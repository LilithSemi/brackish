const std = @import("std");
const Environment = @import("Environment.zig");
const Executable = @import("Executable.zig");
const linux = std.os.linux;
const macho = std.macho;

test "run enters the guest dylinker with Darwin argc on its stack" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "bin");
    try tmp.dir.createDirPath(io, "usr/lib");
    const executable = testImage(false);
    const dylinker = testImage(true);
    try tmp.dir.writeFile(io, .{ .sub_path = "bin/sh", .data = &executable });
    try tmp.dir.writeFile(io, .{ .sub_path = "usr/lib/dyld", .data = &dylinker });
    var root_path: [linux.PATH_MAX]u8 = undefined;
    const len = try tmp.dir.realPath(io, &root_path);
    const environment = try Environment.open(io, std.testing.allocator, root_path[0..len]);
    defer environment.deinit();
    const program = try Executable.open(&environment, "/bin/sh");
    defer program.deinit();
    try std.testing.expectEqual(@as(u8, 3), try program.run(&.{ "-c", "exit" }));
    try std.testing.expectEqual(@as(u8, 1), try program.run(&.{}));
    try std.testing.expectError(error.GuestExecutableNotFound, environment.run("/../proc/self/exe", &.{}));
}

fn testImage(is_dylinker: bool) [512]u8 {
    const arm = @import("builtin").cpu.arch == .aarch64;
    const base = 0x100000000;
    const entry_offset = 448;
    const state_words = if (arm) 68 else 42;
    const command_len: u32 = if (is_dylinker) 16 + 4 * state_words else 32;
    var bytes: [512]u8 = @splat(0);
    const header: macho.mach_header_64 = .{
        .cputype = if (arm) macho.CPU_TYPE_ARM64 else macho.CPU_TYPE_X86_64,
        .cpusubtype = if (arm) 0 else 3,
        .filetype = if (is_dylinker) macho.MH_DYLINKER else macho.MH_EXECUTE,
        .ncmds = 2,
        .sizeofcmds = @sizeOf(macho.segment_command_64) + command_len,
        .flags = if (is_dylinker) 0 else macho.MH_PIE,
    };
    const text: macho.segment_command_64 = .{
        .cmd = .SEGMENT_64,
        .cmdsize = @sizeOf(macho.segment_command_64),
        .segname = "__TEXT".* ++ @as([10]u8, @splat(0)),
        .vmaddr = base,
        .vmsize = std.heap.pageSize(),
        .filesize = bytes.len,
        .initprot = .{ .READ = true, .EXEC = true },
    };
    @memcpy(bytes[0..@sizeOf(macho.mach_header_64)], std.mem.asBytes(&header));
    @memcpy(bytes[@sizeOf(macho.mach_header_64)..][0..@sizeOf(macho.segment_command_64)], std.mem.asBytes(&text));
    const command = bytes[@sizeOf(macho.mach_header_64) + @sizeOf(macho.segment_command_64) ..];
    if (is_dylinker) {
        std.mem.writeInt(u32, command[0..4], @backingInt(macho.LC.UNIXTHREAD), .little);
        std.mem.writeInt(u32, command[4..8], command_len, .little);
        std.mem.writeInt(u32, command[8..12], if (arm) 6 else 4, .little);
        std.mem.writeInt(u32, command[12..16], state_words, .little);
        const pc_offset = 16 + 8 * (if (arm) @as(usize, 32) else 16);
        std.mem.writeInt(u64, command[pc_offset..][0..8], base + entry_offset, .little);
        // Load argc from the kernel stack, then invoke Darwin exit(argc).
        const code: []const u8 = if (arm)
            &.{ 0xe0, 0x07, 0x40, 0xf9, 0x30, 0x00, 0x80, 0xd2, 0x01, 0x10, 0x00, 0xd4 }
        else
            &.{ 0x48, 0x8b, 0x7c, 0x24, 0x08, 0xb8, 0x01, 0x00, 0x00, 0x02, 0x0f, 0x05 };
        @memcpy(bytes[entry_offset..][0..code.len], code);
    } else {
        const dylinker_command: macho.dylinker_command = .{ .cmd = .LOAD_DYLINKER, .cmdsize = command_len, .name = @sizeOf(macho.dylinker_command) };
        @memcpy(command[0..@sizeOf(macho.dylinker_command)], std.mem.asBytes(&dylinker_command));
        const path = "/usr/lib/dyld";
        @memcpy(command[@sizeOf(macho.dylinker_command)..][0..path.len], path);
    }
    return bytes;
}

test "sandbox path resolution holds the symlink target across replacement" {
    const filesystem = @import("filesystem.zig");
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "first", .data = "old" });
    try tmp.dir.writeFile(io, .{ .sub_path = "second", .data = "new" });
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.symlinkat("first", tmp.dir.handle, "alias")));
    const opened = filesystem.PinnedPath.open(tmp.dir.handle, "/alias", .{});
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(opened));
    const pinned: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
    defer pinned.close();

    var path: [linux.PATH_MAX]u8 = undefined;
    try std.testing.expectEqualStrings("/first", try pinned.guestPath(tmp.dir.handle, &path));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.unlinkat(tmp.dir.handle, "alias", 0)));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.symlinkat("second", tmp.dir.handle, "alias")));
    var host: [64]u8 = undefined;
    const reopened = linux.openat(linux.AT.FDCWD, try pinned.hostPath(&host), .{ .CLOEXEC = true }, 0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(reopened));
    defer _ = linux.close(@intCast(reopened));
    var data: [3]u8 = undefined;
    try std.testing.expectEqual(@as(usize, data.len), linux.read(@intCast(reopened), &data, data.len));
    try std.testing.expectEqualStrings("old", &data);
}

test "opening a pinned file checks the resolved object and refuses truncation before I/O" {
    const filesystem = @import("filesystem.zig");
    const sandbox = @import("sandbox_profile.zig");
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "public", .data = "keep" });
    try tmp.dir.writeFile(io, .{ .sub_path = "private", .data = "hidden" });
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.symlinkat("private", tmp.dir.handle, "alias")));

    // Permit reads by default, deny read and write access to /private.
    var blob: [49]u8 = @splat(0);
    std.mem.writeInt(u32, blob[0..4], 0x42535044, .little);
    blob[4] = 1;
    blob[12] = 1;
    blob[16] = 9;
    blob[24] = sandbox.file_read_data | sandbox.file_read_metadata | sandbox.file_write_data;
    blob[28] = @backingInt(sandbox.Action.deny);
    blob[29] = @backingInt(sandbox.Filter.literal);
    blob[36] = 8;
    @memcpy(blob[40..49], "/private\x00");
    const profile = try sandbox.Profile.parse(&blob);

    const alias = filesystem.PinnedPath.open(tmp.dir.handle, "/alias", .{});
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(alias));
    const denied: filesystem.PinnedPath = .{ .fd = @intCast(alias) };
    defer denied.close();
    try std.testing.expectEqual(linux.E.PERM, linux.errno(denied.openRegular(tmp.dir.handle, .{}, profile)));
    try std.testing.expectEqual(linux.E.PERM, linux.errno(denied.openRegular(tmp.dir.handle, .{ .ACCMODE = .WRONLY, .TRUNC = true }, profile)));

    try std.testing.expectEqual(linux.E.PERM, linux.errno(denied.truncate(tmp.dir.handle, 0, profile)));
    var stat: filesystem.Stat64 = undefined;
    try std.testing.expectEqual(linux.E.PERM, linux.errno(denied.access(tmp.dir.handle, 0, 0, profile)));
    try std.testing.expectEqual(linux.E.PERM, linux.errno(denied.readStat(tmp.dir.handle, &stat, profile)));
    const link_fd = filesystem.PinnedPath.open(tmp.dir.handle, "/alias", .{ .NOFOLLOW = true });
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(link_fd));
    const link: filesystem.PinnedPath = .{ .fd = @intCast(link_fd) };
    defer link.close();
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(link.readStat(tmp.dir.handle, &stat, profile)));
    try std.testing.expectEqual(@as(u16, linux.S.IFLNK), stat.mode & linux.S.IFMT);
    var target: [32]u8 = undefined;
    const length = link.readLink(tmp.dir.handle, &target, profile);
    try std.testing.expectEqual(@as(usize, 7), length);
    try std.testing.expectEqualStrings("private", target[0..length]);

    const allowed_path = filesystem.PinnedPath.open(tmp.dir.handle, "/public", .{});
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(allowed_path));
    const allowed: filesystem.PinnedPath = .{ .fd = @intCast(allowed_path) };
    defer allowed.close();
    const descriptor = allowed.openRegular(tmp.dir.handle, .{}, profile);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(descriptor));
    defer _ = linux.close(@intCast(descriptor));
    var content: [6]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 4), linux.read(@intCast(descriptor), &content, content.len));
    try std.testing.expectEqualStrings("keep", content[0..4]);

    const unchanged = denied.openRegular(tmp.dir.handle, .{}, null);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(unchanged));
    defer _ = linux.close(@intCast(unchanged));
    const descriptor_path = filesystem.PinnedPath.openDescriptor(linux.getpid(), tmp.dir.handle, @intCast(unchanged));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(descriptor_path));
    const pinned_descriptor: filesystem.PinnedPath = .{ .fd = @intCast(descriptor_path) };
    defer pinned_descriptor.close();
    try std.testing.expectEqual(linux.E.PERM, linux.errno(pinned_descriptor.readStat(tmp.dir.handle, &stat, profile)));
    try std.testing.expectEqual(@as(usize, 6), linux.read(@intCast(unchanged), &content, content.len));
    try std.testing.expectEqualStrings("hidden", &content);
}

test "exclusive creation checks the pinned parent and leaves denied names absent" {
    const filesystem = @import("filesystem.zig");
    const sandbox = @import("sandbox_profile.zig");
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "checked", .default_dir);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.symlinkat("checked", tmp.dir.handle, "alias")));

    const denied_name = "/checked/denied";
    var blob: [40 + denied_name.len + 1]u8 = @splat(0);
    std.mem.writeInt(u32, blob[0..4], 0x42535044, .little);
    blob[4] = 1;
    blob[12] = 1;
    blob[16] = denied_name.len + 1;
    blob[24] = @intCast(sandbox.file_write_create);
    blob[28] = @backingInt(sandbox.Action.deny);
    blob[29] = @backingInt(sandbox.Filter.literal);
    blob[36] = denied_name.len;
    @memcpy(blob[40..][0..denied_name.len], denied_name);
    const profile = try sandbox.Profile.parse(&blob);

    const fd = filesystem.PinnedPath.open(tmp.dir.handle, "/alias", .{ .DIRECTORY = true });
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(fd));
    const parent: filesystem.PinnedPath = .{ .fd = @intCast(fd) };
    defer parent.close();
    try std.testing.expect(!parent.permitsChild(tmp.dir.handle, "denied", sandbox.file_write_create, profile));
    try std.testing.expect(parent.permitsChild(tmp.dir.handle, "allowed", sandbox.file_write_create, profile));
    const flags: linux.O = .{ .CREAT = true, .ACCMODE = .WRONLY };
    try std.testing.expectEqual(linux.E.PERM, linux.errno(parent.createRegular(tmp.dir.handle, "denied", flags, 0o600, profile)));
    try std.testing.expectEqual(linux.E.NOENT, linux.errno(linux.faccessat(parent.fd, "denied", 0, 0)));

    const created = parent.createRegular(tmp.dir.handle, "allowed", flags, 0o600, profile);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(created));
    defer _ = linux.close(@intCast(created));
    try std.testing.expectEqual(linux.E.EXIST, linux.errno(parent.createRegular(tmp.dir.handle, "allowed", flags, 0o600, profile)));
    const reopened = filesystem.PinnedPath.openWithPolicy(tmp.dir.handle, "/alias/allowed", flags, 0o600, profile);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(reopened));
    defer _ = linux.close(@intCast(reopened));
    try std.testing.expectEqual(linux.E.PERM, linux.errno(filesystem.PinnedPath.openWithPolicy(tmp.dir.handle, "/alias/denied", flags, 0o600, profile)));
    const at_root = filesystem.PinnedPath.openWithPolicy(tmp.dir.handle, "root-file", flags, 0o600, profile);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(at_root));
    defer _ = linux.close(@intCast(at_root));
    const via_alias = filesystem.PinnedPath.openWithPolicy(tmp.dir.handle, "/alias/new", flags, 0o600, profile);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(via_alias));
    defer _ = linux.close(@intCast(via_alias));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.faccessat(parent.fd, "new", 0, 0)));
}
