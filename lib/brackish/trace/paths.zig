//! Resolve guest paths and do file, directory and descriptor operations for the guest.

const std = @import("std");
const linux = std.os.linux;
const filesystem = @import("../filesystem.zig");
const guest_process = @import("../process.zig");
const terminal = @import("../terminal.zig");
const sysctl = @import("../sysctl.zig");
const sandbox_profile = @import("../sandbox_profile.zig");
const attrlist = @import("../attrlist.zig");
const mounts = @import("../mounts.zig");
const trace = @import("../trace.zig");
const trace_gpu = @import("gpu.zig");
const trace_guest_memory = @import("guest_memory.zig");

const logRenderMetadataDenial = trace_gpu.logRenderMetadataDenial;
const readGuest = trace_guest_memory.readGuest;
const writeGuest = trace_guest_memory.writeGuest;
const DarwinTimeval = trace.DarwinTimeval;
const bsdNumber = trace.bsdNumber;
const syscallError = trace.syscallError;

pub fn readGuestPath(pid: linux.pid_t, input: usize, path: []u8) error{ Fault, NameTooLong }![:0]u8 {
    var offset: usize = 0;
    var address = input;
    while (offset < path.len) {
        const page_size = std.heap.pageSize();
        const chunk = path[offset..][0..@min(path.len - offset, page_size - address % page_size)];
        if (!readGuest(pid, address, chunk)) return error.Fault;
        if (std.mem.indexOfScalar(u8, chunk, 0)) |end| return path[0 .. offset + end :0];
        offset += chunk.len;
        address = std.math.add(usize, address, chunk.len) catch return error.Fault;
    }
    return error.NameTooLong;
}

pub const WorkingDirectory = struct {
    storage: [linux.PATH_MAX]u8 = @splat(0),
    len: usize = 1,

    pub fn path(self: *const WorkingDirectory) []const u8 {
        return self.storage[0..self.len];
    }

    pub fn init(initial: []const u8) !WorkingDirectory {
        if (initial.len == 0 or initial[0] != '/' or initial.len >= linux.PATH_MAX)
            return error.InvalidGuestWorkingDirectory;
        var cwd: WorkingDirectory = .{ .len = initial.len };
        @memcpy(cwd.storage[0..initial.len], initial);
        return cwd;
    }
};

pub fn resolveGuestPath(pid: linux.pid_t, input: usize, cwd: []const u8, path: *[linux.PATH_MAX]u8) error{ Fault, NameTooLong }![:0]u8 {
    const name = try readGuestPath(pid, input, path);
    return anchorGuestPath(name, cwd, path);
}

pub fn anchorGuestPath(name: [:0]u8, cwd: []const u8, path: *[linux.PATH_MAX]u8) error{NameTooLong}![:0]u8 {
    if (name.len == 0 or name[0] == '/' or std.mem.eql(u8, cwd, "/")) return name;
    const prefix = cwd.len + 1;
    if (name.len >= path.len - prefix) return error.NameTooLong;
    std.mem.copyBackwards(u8, path[prefix .. prefix + name.len + 1], name[0 .. name.len + 1]);
    @memcpy(path[0..cwd.len], cwd);
    path[cwd.len] = '/';
    return path[0 .. prefix + name.len :0];
}

pub fn guestDirectoryPath(pid: linux.pid_t, fd: linux.fd_t, root: linux.fd_t, output: *[linux.PATH_MAX]u8) error{ BadDescriptor, NotDirectory }![:0]const u8 {
    if (fd < 0 or fd == root) return error.BadDescriptor;
    var buffer: [64]u8 = undefined;
    const link = std.fmt.bufPrintSentinel(&buffer, "/proc/{d}/fd/{d}", .{ pid, fd }, 0) catch unreachable;
    var stat: filesystem.Stat64 = undefined;
    if (linux.errno(stat.read(linux.AT.FDCWD, link, 0)) != .SUCCESS) return error.BadDescriptor;
    if (stat.mode & 0o170000 != 0o040000) return error.NotDirectory;
    return filesystem.descriptorPath(pid, fd, root, output) catch return error.BadDescriptor;
}

pub fn directoryError(err: error{ BadDescriptor, NotDirectory }) isize {
    return syscallError(if (err == error.NotDirectory) .NOTDIR else .BADF);
}

pub fn guestPathBase(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, dirfd: linux.fd_t, first: u8, buffer: *[linux.PATH_MAX]u8) error{ BadDescriptor, NotDirectory }![]const u8 {
    if (dirfd == -2 or first == '/' or first == 0) return cwd;
    return guestDirectoryPath(pid, dirfd, root, buffer);
}

pub fn guestExtendedAttributes(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, number: usize, args: [6]usize, policy: ?sandbox_profile.Profile) isize {
    const prefix = "user.brackish.";
    const operation = (number - bsdNumber(234)) / 2;
    const by_descriptor = (number - bsdNumber(234)) % 2 != 0;
    const flags = args[
        switch (operation) {
            0, 1 => 5,
            2 => 2,
            3 => 3,
            else => unreachable,
        }
    ];
    const nofollow: usize = if (by_descriptor) 0 else 1;
    const creation: usize = if (operation == 1) 6 else 0;
    if (flags & ~(nofollow | creation) != 0 or flags & 6 == 6)
        return syscallError(.INVAL);
    if (operation < 2 and args[4] != 0) return syscallError(.OPNOTSUPP);

    const opened = if (by_descriptor)
        filesystem.PinnedPath.openDescriptor(pid, root, @bitCast(@as(u32, @truncate(args[0]))))
    else path: {
        var buffer: [linux.PATH_MAX]u8 = undefined;
        const path = resolveGuestPath(pid, args[0], cwd, &buffer) catch |err|
            return syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG);
        break :path filesystem.PinnedPath.open(root, path, .{ .NOFOLLOW = flags & 1 != 0 });
    };
    if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
    const object: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
    defer object.close();
    var path_buffer: [linux.PATH_MAX]u8 = undefined;
    const path = object.guestPath(root, &path_buffer) catch return syscallError(.PERM);
    const permission: u32 = if (operation == 1 or operation == 2) sandbox_profile.file_write_data else sandbox_profile.file_read_data;
    if (policy) |profile| {
        if (!(profile.permits(permission, .{ .path = path }) catch false)) return syscallError(.PERM);
    }
    var stat: filesystem.Stat64 = undefined;
    const queried = stat.read(object.fd, "", linux.AT.EMPTY_PATH);
    if (linux.errno(queried) != .SUCCESS) return @bitCast(queried);
    const kind = stat.mode & linux.S.IFMT;
    if (kind != linux.S.IFREG and kind != linux.S.IFDIR) return syscallError(.OPNOTSUPP);
    var alias_buffer: [64]u8 = undefined;
    const alias = object.hostPath(&alias_buffer) catch return syscallError(.NAMETOOLONG);

    const allocator = std.heap.page_allocator;
    const limit = 64 * 1024; // Linux xattr value and list limit.
    if (operation == 3) {
        const list = allocator.alloc(u8, limit) catch return syscallError(.NOMEM);
        defer allocator.free(list);
        const count = linux.listxattr(alias, list.ptr, list.len);
        if (linux.errno(count) != .SUCCESS) return @bitCast(count);
        var offset: usize = 0;
        var length: usize = 0;
        while (offset < count) {
            const name_length = std.mem.indexOfScalar(u8, list[offset..count], 0) orelse return syscallError(.IO);
            const end = offset + name_length + 1;
            if (std.mem.startsWith(u8, list[offset..end], prefix)) {
                const name = list[offset + prefix.len .. end];
                std.mem.copyForwards(u8, list[length..][0..name.len], name);
                length += name.len;
            }
            offset = end;
        }
        if (args[2] == 0) return @intCast(length);
        if (args[2] < length) return syscallError(.RANGE);
        return if (length == 0 or writeGuest(pid, args[1], list[0..length])) @intCast(length) else syscallError(.FAULT);
    }

    var name_buffer: [prefix.len + 128]u8 = undefined;
    @memcpy(name_buffer[0..prefix.len], prefix);
    const name = readGuestPath(pid, args[1], name_buffer[prefix.len..]) catch |err|
        return syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG);
    if (name.len == 0) return syscallError(.INVAL);
    const host_name = name_buffer[0 .. prefix.len + name.len :0];
    if (operation == 2) return @bitCast(linux.removexattr(alias, host_name));
    if (operation == 1 and args[3] > limit) return syscallError(.@"2BIG");
    const value = allocator.alloc(u8, @min(args[3], limit)) catch return syscallError(.NOMEM);
    defer allocator.free(value);
    if (operation == 1) {
        if (value.len != 0 and !readGuest(pid, args[2], value)) return syscallError(.FAULT);
        return @bitCast(linux.setxattr(alias, host_name, value.ptr, value.len, (flags & 6) >> 1));
    }
    const count = linux.getxattr(alias, host_name, value.ptr, value.len);
    if (linux.errno(count) != .SUCCESS or value.len == 0) return @bitCast(count);
    return if (count == 0 or writeGuest(pid, args[2], value[0..count])) @intCast(count) else syscallError(.FAULT);
}

pub fn changeGuestDirectory(pid: linux.pid_t, root: linux.fd_t, cwd: *WorkingDirectory, address: usize) isize {
    var buffer: [linux.PATH_MAX]u8 = undefined;
    const path = resolveGuestPath(pid, address, cwd.path(), &buffer) catch |err|
        return syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG);
    const opened = filesystem.PinnedPath.open(root, path, .{ .DIRECTORY = true });
    if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
    const object: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
    defer object.close();
    const canonical = object.guestPath(root, &buffer) catch return syscallError(.NOENT);
    cwd.* = WorkingDirectory.init(canonical) catch return syscallError(.NAMETOOLONG);
    return 0;
}

fn openGuestPath(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, input: usize, nofollow: bool) usize {
    var buffer: [linux.PATH_MAX]u8 = undefined;
    const path = resolveGuestPath(pid, input, cwd, &buffer) catch |err|
        return @bitCast(syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG));
    const how: filesystem.OpenHow = .init(.{ .PATH = true, .CLOEXEC = true, .NOFOLLOW = nofollow });
    return how.open(root, path.ptr);
}

pub fn guestTruncate(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, input: usize, length: usize, policy: ?sandbox_profile.Profile) isize {
    if (@as(isize, @bitCast(length)) < 0) return syscallError(.INVAL);
    var guest_path: [linux.PATH_MAX]u8 = undefined;
    const path = resolveGuestPath(pid, input, cwd, &guest_path) catch |err|
        return syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG);
    const opened = filesystem.PinnedPath.open(root, path, .{});
    if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
    const object: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
    defer object.close();
    return @bitCast(object.truncate(root, length, policy));
}

pub fn duplicateGuestDescriptor(process: linux.pid_t, descriptor: linux.fd_t) usize {
    const owner = linux.pidfd_open(process, 0);
    if (linux.errno(owner) != .SUCCESS) return owner;
    defer _ = linux.close(@intCast(owner));
    return linux.pidfd_getfd(@intCast(owner), descriptor, 0);
}

pub fn duplicateThreadDescriptor(process: linux.pid_t, thread: linux.pid_t, descriptor: linux.fd_t) usize {
    const result = duplicateGuestDescriptor(process, descriptor);
    if (linux.errno(result) != .SRCH or process == thread) return result;

    // The thread group leader can retire while its siblings still share the
    // descriptor table. PIDFD_THREAD is the Linux pidfd_open O_EXCL flag.
    const owner = linux.pidfd_open(thread, @as(u32, @bitCast(linux.O{ .EXCL = true })));
    if (linux.errno(owner) != .SUCCESS) return owner;
    defer _ = linux.close(@intCast(owner));
    return linux.pidfd_getfd(@intCast(owner), descriptor, 0);
}

pub fn prepareSharedMemory(pid: linux.pid_t, root: linux.fd_t, unlink: bool, scratch: usize, args: [6]usize, opened_args: *[6]usize) isize {
    const directory = filesystem.shared_memory_directory;
    var buffer: [linux.PATH_MAX]u8 = undefined;
    const raw = readGuestPath(pid, args[0], &buffer) catch |err|
        return syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG);
    if (raw.len > 31) return syscallError(.NAMETOOLONG); // Darwin PSHMNAMLEN.
    if (raw.len == 0) return syscallError(.INVAL);
    // XNU treats shared-memory names as opaque strings. Encode every byte
    // so slashes and dot components cannot address paths on the host.
    var encoded: [2 * 31 + 1]u8 = undefined;
    const digits = "0123456789abcdef";
    for (raw, 0..) |byte, index| {
        encoded[2 * index] = digits[byte >> 4];
        encoded[2 * index + 1] = digits[byte & 0xf];
    }
    encoded[2 * raw.len] = 0;
    const name = encoded[0 .. 2 * raw.len :0];

    if (unlink) {
        const how: filesystem.OpenHow = .init(.{ .PATH = true, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true });
        const opened = how.open(root, directory);
        if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
        const fd: linux.fd_t = @intCast(opened);
        defer _ = linux.close(fd);
        return @bitCast(linux.unlinkat(fd, name.ptr, 0));
    }

    const flags: u32 = @truncate(args[1]);
    const access: std.posix.ACCMODE = switch (flags & 3) {
        0 => .RDONLY,
        2 => .RDWR,
        else => return syscallError(.INVAL),
    };
    if (flags & ~@as(u32, 0x01000e03) != 0 or (access == .RDONLY and flags & 0x400 != 0))
        return syscallError(.INVAL);
    const open_flags: linux.O = .{
        .ACCMODE = access,
        .CREAT = flags & 0x200 != 0,
        .TRUNC = flags & 0x400 != 0,
        .EXCL = flags & 0x800 != 0,
        .CLOEXEC = true,
        .NOFOLLOW = true,
    };
    var how: filesystem.OpenHow = .init(open_flags);
    how.resolve |= filesystem.OpenHow.no_symlinks;
    if (open_flags.CREAT) {
        const created = linux.mkdirat(root, directory, 0o700);
        switch (linux.errno(created)) {
            .SUCCESS, .EXIST => {},
            else => return @bitCast(created),
        }
        how.mode = args[2] & 0o777;
    }
    var path_buffer: [filesystem.shared_memory_directory.len + 1 + 2 * 31 + 1]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&path_buffer, "{s}/{s}", .{ directory, name }, 0) catch unreachable;
    const stored_path = scratch + @sizeOf(filesystem.OpenHow);
    if (!writeGuest(pid, scratch, std.mem.asBytes(&how)) or
        !writeGuest(pid, stored_path, path[0 .. path.len + 1])) return syscallError(.FAULT);
    opened_args.* = .{ @intCast(root), stored_path, scratch, @sizeOf(filesystem.OpenHow), 0, 0 };
    return 0;
}

pub fn guestChmod(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, dirfd: linux.fd_t, input: usize, mode: usize, flags: usize, policy: ?sandbox_profile.Profile) isize {
    if (flags & ~@as(usize, 0x20) != 0) return syscallError(.INVAL);
    var first: [1]u8 = undefined;
    if (!readGuest(pid, input, &first)) return syscallError(.FAULT);
    var directory: [linux.PATH_MAX]u8 = undefined;
    const base = guestPathBase(pid, root, cwd, dirfd, first[0], &directory) catch |err| return directoryError(err);
    const nofollow = flags & 0x20 != 0;
    const opened = openGuestPath(pid, root, base, input, nofollow);
    if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
    const object: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
    defer object.close();
    if (!object.permits(root, chmodOperations(mode), policy)) return syscallError(.PERM);
    if (nofollow) {
        var stat: filesystem.Stat64 = undefined;
        const status = stat.read(object.fd, "", linux.AT.EMPTY_PATH);
        if (linux.errno(status) != .SUCCESS) return @bitCast(status);
        if (stat.mode & 0o170000 == 0o120000) return syscallError(.OPNOTSUPP);
    }
    // The O_PATH descriptor pins the verified inode even if the guest path is renamed.
    var buffer: [64]u8 = undefined;
    const path = object.hostPath(&buffer) catch unreachable;
    return @bitCast(linux.fchmodat(linux.AT.FDCWD, path, @intCast(mode & 0o7777)));
}

fn chmodOperations(mode: usize) u32 {
    return sandbox_profile.file_write_attr |
        (if (mode & 0o6000 != 0) sandbox_profile.file_write_setugid else 0);
}

pub fn guestFchmod(process: linux.pid_t, thread: linux.pid_t, root: linux.fd_t, descriptor: linux.fd_t, mode: usize, profile: sandbox_profile.Profile) isize {
    const copied = duplicateThreadDescriptor(process, thread, descriptor);
    if (linux.errno(copied) != .SUCCESS) return @bitCast(copied);
    const object: filesystem.PinnedPath = .{ .fd = @intCast(copied) };
    defer object.close();
    if (!object.permits(root, chmodOperations(mode), profile)) return syscallError(.PERM);
    return @bitCast(linux.fchmod(object.fd, @intCast(mode & 0o7777)));
}

pub fn changeGuestOwner(pid: linux.pid_t, root: linux.fd_t, object: filesystem.PinnedPath, uid: u32, gid: u32, policy: ?sandbox_profile.Profile) isize {
    if (!object.permits(root, sandbox_profile.file_write_attr, policy)) return syscallError(.PERM);
    const caller = guest_process.bindCredentials(pid) orelse return syscallError(.PERM);
    const tracer = guest_process.bindCredentials(linux.getpid()) orelse return syscallError(.PERM);
    if (caller.effective_capabilities != tracer.effective_capabilities) return syscallError(.PERM);
    return @bitCast(linux.fchownat(object.fd, "", uid, gid, linux.AT.EMPTY_PATH | linux.AT.SYMLINK_NOFOLLOW));
}

pub fn guestChown(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, dirfd: linux.fd_t, input: usize, uid: u32, gid: u32, flags: usize, policy: ?sandbox_profile.Profile) isize {
    if (flags & ~@as(usize, 0x20) != 0) return syscallError(.INVAL);
    var first: [1]u8 = undefined;
    if (!readGuest(pid, input, &first)) return syscallError(.FAULT);
    var directory: [linux.PATH_MAX]u8 = undefined;
    const base = guestPathBase(pid, root, cwd, dirfd, first[0], &directory) catch |err| return directoryError(err);
    const opened = openGuestPath(pid, root, base, input, flags & 0x20 != 0);
    if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
    const object: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
    defer object.close();
    return changeGuestOwner(pid, root, object, uid, gid, policy);
}

const PathMutation = union(enum) {
    unlink,
    rmdir,
    mkdir: linux.mode_t,
    mkfifo: linux.mode_t,
    rename: struct {
        path: usize,
        cwd: []const u8,
        directory: linux.fd_t = -2,
        flags: linux.RENAME = .{},
    },
    symlink: usize,
};

pub fn mutateGuestPathAt(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, dirfd_arg: usize, path: usize, mutation: PathMutation, profile: ?sandbox_profile.Profile) isize {
    const dirfd: linux.fd_t = @bitCast(@as(u32, @truncate(dirfd_arg)));
    var first: [1]u8 = undefined;
    if (!readGuest(pid, path, &first)) return syscallError(.FAULT);
    if (first[0] == 0) return syscallError(.NOENT);
    var buffer: [linux.PATH_MAX]u8 = undefined;
    const directory = guestPathBase(pid, root, cwd, dirfd, first[0], &buffer) catch |err| return directoryError(err);
    return mutateGuestPath(pid, root, directory, path, mutation, profile);
}

pub fn mutateGuestPath(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, source: usize, mutation: PathMutation, profile: ?sandbox_profile.Profile) isize {
    var from_buffer: [linux.PATH_MAX]u8 = undefined;
    const from = resolveGuestPath(pid, source, cwd, &from_buffer) catch |err|
        return syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG);
    if (from.len == 0) return syscallError(.NOENT);
    if (std.mem.trimEnd(u8, from, "/").len == 0)
        return syscallError(switch (mutation) {
            .mkdir, .mkfifo, .symlink => .EXIST,
            .rmdir, .rename => .BUSY,
            .unlink => .PERM,
        });
    const from_file = std.Io.Dir.path.basename(from);
    if (from_file.len == 0 or std.mem.eql(u8, from_file, "..") or std.mem.eql(u8, from_file, "."))
        return syscallError(.INVAL);
    const from_parent = openParent(root, from);
    if (linux.errno(from_parent) != .SUCCESS) return @bitCast(from_parent);
    const from_fd: linux.fd_t = @intCast(from_parent);
    defer _ = linux.close(from_fd);
    const from_dir: filesystem.PinnedPath = .{ .fd = from_fd };
    const from_operations: u32 = switch (mutation) {
        .mkdir, .mkfifo, .symlink => sandbox_profile.file_write_create,
        .unlink, .rmdir => sandbox_profile.file_write_unlink,
        .rename => |destination| sandbox_profile.file_write_unlink |
            (if (destination.flags.EXCHANGE) sandbox_profile.file_write_create else 0),
    };
    if (profile != null and from[from.len - 1] == '/' and mutation != .mkdir)
        return syscallError(.OPNOTSUPP);
    if (!from_dir.permitsChild(root, from_file, from_operations, profile))
        return syscallError(.PERM);
    const from_name: [*:0]const u8 = from.ptr + (@intFromPtr(from_file.ptr) - @intFromPtr(from.ptr));
    if (profile != null and mutation == .rename) {
        // Moving a directory can change the names of protected descendants.
        var info: filesystem.Stat64 = undefined;
        const status = info.read(from_fd, from_name, linux.AT.SYMLINK_NOFOLLOW);
        if (linux.errno(status) != .SUCCESS) return @bitCast(status);
        if (info.mode & linux.S.IFMT == linux.S.IFDIR or mutation.rename.flags.EXCHANGE)
            return syscallError(.OPNOTSUPP);
    }
    switch (mutation) {
        .mkdir => |mode| return @bitCast(linux.mkdirat(from_fd, from_name, mode)),
        .mkfifo => |mode| return @bitCast(linux.mknodat(from_fd, from_name, linux.S.IFIFO | mode, 0)),
        .rmdir => return @bitCast(linux.unlinkat(from_fd, from_name, linux.AT.REMOVEDIR)),
        .unlink => return @bitCast(linux.unlinkat(from_fd, from_name, 0)),
        .symlink => |target_address| {
            var target_buffer: [linux.PATH_MAX]u8 = undefined;
            const target = readGuestPath(pid, target_address, &target_buffer) catch |err|
                return syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG);
            return @bitCast(linux.symlinkat(target.ptr, from_fd, from_name));
        },
        .rename => |destination| {
            var to_buffer: [linux.PATH_MAX]u8 = undefined;
            const raw = readGuestPath(pid, destination.path, &to_buffer) catch |err|
                return syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG);
            var base_buffer: [linux.PATH_MAX]u8 = undefined;
            const base = guestPathBase(pid, root, destination.cwd, destination.directory, raw[0], &base_buffer) catch |err|
                return directoryError(err);
            const to = anchorGuestPath(raw, base, &to_buffer) catch return syscallError(.NAMETOOLONG);
            if (to.len == 0) return syscallError(.NOENT);
            if (std.mem.trimEnd(u8, to, "/").len == 0) return syscallError(.BUSY);
            const to_file = std.Io.Dir.path.basename(to);
            if (to_file.len == 0 or std.mem.eql(u8, to_file, "..") or std.mem.eql(u8, to_file, "."))
                return syscallError(.INVAL);
            const to_parent = openParent(root, to);
            if (linux.errno(to_parent) != .SUCCESS) return @bitCast(to_parent);
            const to_fd: linux.fd_t = @intCast(to_parent);
            defer _ = linux.close(to_fd);
            const to_dir: filesystem.PinnedPath = .{ .fd = to_fd };
            if (profile != null and to[to.len - 1] == '/') return syscallError(.OPNOTSUPP);
            // Without NOREPLACE, the kernel can remove a destination entry.
            const to_operations = sandbox_profile.file_write_create |
                (if (destination.flags.NOREPLACE) 0 else sandbox_profile.file_write_unlink);
            if (!to_dir.permitsChild(root, to_file, to_operations, profile))
                return syscallError(.PERM);
            const to_name = to.ptr + (@intFromPtr(to_file.ptr) - @intFromPtr(to.ptr));
            const result = if (destination.flags.EXCHANGE or destination.flags.NOREPLACE)
                linux.renameat2(from_fd, from_name, to_fd, to_name, destination.flags)
            else
                linux.renameat(from_fd, from_name, to_fd, to_name);
            return @bitCast(result);
        },
    }
}

pub fn guestReadlink(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, dirfd: linux.fd_t, input: usize, output: usize, capacity: usize, policy: ?sandbox_profile.Profile) isize {
    var first: [1]u8 = undefined;
    if (!readGuest(pid, input, &first)) return syscallError(.FAULT);
    var directory: [linux.PATH_MAX]u8 = undefined;
    const base = guestPathBase(pid, root, cwd, dirfd, first[0], &directory) catch |err| return directoryError(err);
    const opened = openGuestPath(pid, root, base, input, true);
    if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
    const object: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
    defer object.close();
    var target: [linux.PATH_MAX]u8 = undefined;
    const count = object.readLink(root, target[0..@min(capacity, target.len)], policy);
    if (linux.errno(count) != .SUCCESS) {
        if (linux.errno(count) == .NOENT) return syscallError(.INVAL);
        return @bitCast(count);
    }
    if (!writeGuest(pid, output, target[0..count])) return syscallError(.FAULT);
    return @intCast(count);
}

pub fn openParent(root: linux.fd_t, path: [:0]const u8) usize {
    var buffer: [linux.PATH_MAX]u8 = undefined;
    const parent = std.Io.Dir.path.dirname(path) orelse ".";
    @memcpy(buffer[0..parent.len], parent);
    buffer[parent.len] = 0;
    const how: filesystem.OpenHow = .init(.{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true });
    return how.open(root, buffer[0..parent.len :0].ptr);
}

fn linkPath(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, descriptor: usize, input: usize, path: *[linux.PATH_MAX]u8) error{ Fault, NameTooLong, BadDescriptor, NotDirectory }![:0]u8 {
    const raw = try readGuestPath(pid, input, path);
    var directory: [linux.PATH_MAX]u8 = undefined;
    const dirfd: linux.fd_t = @bitCast(@as(u32, @truncate(descriptor)));
    const base = try guestPathBase(pid, root, cwd, dirfd, raw[0], &directory);
    return anchorGuestPath(raw, base, path);
}

fn linkPathError(err: error{ Fault, NameTooLong, BadDescriptor, NotDirectory }) isize {
    return syscallError(switch (err) {
        error.Fault => .FAULT,
        error.NameTooLong => .NAMETOOLONG,
        error.BadDescriptor => .BADF,
        error.NotDirectory => .NOTDIR,
    });
}

pub fn guestLink(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, args: [6]usize, profile: ?sandbox_profile.Profile) isize {
    if (args[4] & ~@as(usize, 0x40) != 0) return syscallError(.INVAL);
    var source_buffer: [linux.PATH_MAX]u8 = undefined;
    const source = linkPath(pid, root, cwd, args[0], args[1], &source_buffer) catch |err| return linkPathError(err);
    var target_buffer: [linux.PATH_MAX]u8 = undefined;
    const target = linkPath(pid, root, cwd, args[2], args[3], &target_buffer) catch |err| return linkPathError(err);
    if (source.len == 0 or target.len == 0) return syscallError(.NOENT);
    const from = std.Io.Dir.path.basename(source);
    const to = std.Io.Dir.path.basename(target);
    if (to.len == 0 or std.mem.eql(u8, to, ".") or std.mem.eql(u8, to, "..")) return syscallError(.EXIST);
    if (from.len == 0 or std.mem.eql(u8, from, ".") or std.mem.eql(u8, from, "..")) return syscallError(.PERM);
    const parent = openParent(root, target);
    if (linux.errno(parent) != .SUCCESS) return @bitCast(parent);
    const target_fd: linux.fd_t = @intCast(parent);
    defer _ = linux.close(target_fd);
    const follow = args[4] & 0x40 != 0; // Darwin AT_SYMLINK_FOLLOW.
    if (profile != null) {
        // Use the pinned source branch for a policy-checked hard link.
        if (!follow or target[target.len - 1] == '/') return syscallError(.OPNOTSUPP);
        const directory: filesystem.PinnedPath = .{ .fd = target_fd };
        if (!directory.permitsChild(root, to, sandbox_profile.file_write_create, profile))
            return syscallError(.PERM);
    }
    const target_name = target.ptr + (@intFromPtr(to.ptr) - @intFromPtr(target.ptr));

    if (follow) {
        const how: filesystem.OpenHow = .init(.{ .PATH = true, .CLOEXEC = true });
        const opened = how.open(root, source.ptr);
        if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
        const file: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
        defer file.close();
        if (!file.permits(root, sandbox_profile.file_read_data, profile))
            return syscallError(.PERM);
        var buffer: [64]u8 = undefined;
        const alias = file.hostPath(&buffer) catch unreachable;
        return @bitCast(linux.linkat(linux.AT.FDCWD, alias, target_fd, target_name, linux.AT.SYMLINK_FOLLOW));
    }

    const opened = openParent(root, source);
    if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
    const source_fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(source_fd);
    const source_name = source.ptr + (@intFromPtr(from.ptr) - @intFromPtr(source.ptr));
    return @bitCast(linux.linkat(source_fd, source_name, target_fd, target_name, 0));
}

pub fn guestAccess(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, dirfd: linux.fd_t, path: usize, mode: usize, flags: usize, policy: ?sandbox_profile.Profile) isize {
    if (mode & ~@as(usize, 7) != 0 or flags & ~@as(usize, 0x30) != 0) return syscallError(.INVAL);
    var first: [1]u8 = undefined;
    if (!readGuest(pid, path, &first)) return syscallError(.FAULT);
    var buffer: [linux.PATH_MAX]u8 = undefined;
    const base = guestPathBase(pid, root, cwd, dirfd, first[0], &buffer) catch |err| return directoryError(err);
    const nofollow = flags & 0x20 != 0;
    var path_buffer: [linux.PATH_MAX]u8 = undefined;
    const resolved = resolveGuestPath(pid, path, base, &path_buffer) catch |err|
        return syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG);
    var device_buffer: [64]u8 = undefined;
    if (guestDevicePath(pid, root, resolved, &device_buffer)) |device| {
        if (policy != null) return syscallError(.OPNOTSUPP);
        if (device.descriptor) |fd| {
            const descriptor_flags = guestDescriptorFlags(pid, fd) orelse return syscallError(.BADF);
            if (mode & 1 != 0 or !descriptorAllows(descriptor_flags, mode & 4 != 0, mode & 2 != 0)) return syscallError(.ACCES);
            return 0;
        }
        if (device.read_only and mode & 2 != 0) return syscallError(.ACCES);
        const effective: u32 = if (flags & 0x10 != 0) 0x200 else 0; // Linux AT_EACCESS
        return @bitCast(linux.faccessat(linux.AT.FDCWD, device.path, @intCast(mode), effective));
    }
    const opened = filesystem.PinnedPath.open(root, resolved, .{ .NOFOLLOW = nofollow });
    if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
    const object: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
    defer object.close();
    const effective: u32 = if (flags & 0x10 != 0) 0x200 else 0; // Linux AT_EACCESS
    const symlink: u32 = if (nofollow) linux.AT.SYMLINK_NOFOLLOW else 0;
    return @bitCast(object.access(root, @intCast(mode), effective | symlink, policy));
}

const TerminalAlias = struct {
    name: [24]u8,
    length: usize,
    stat: filesystem.Stat64,
    fd: linux.fd_t,

    fn forProcess(pid: linux.pid_t, root: linux.fd_t) ?TerminalAlias {
        for (0..3) |fd| {
            var proc_path: [64]u8 = undefined;
            const name = std.fmt.bufPrintSentinel(&proc_path, "/proc/{d}/fd/{d}", .{ pid, fd }, 0) catch unreachable;
            var link: [64]u8 = undefined;
            const length = linux.readlinkat(linux.AT.FDCWD, name, &link, link.len);
            if (linux.errno(length) != .SUCCESS) continue;
            const prefix = "/dev/pts/";
            var guest_path: [linux.PATH_MAX]u8 = undefined;
            const actual = filesystem.descriptorPath(pid, @intCast(fd), root, &guest_path) catch link[0..length];
            if (!std.mem.startsWith(u8, actual, prefix)) continue;
            const index = std.fmt.parseInt(u32, actual[prefix.len..], 10) catch continue;
            var alias: TerminalAlias = .{ .name = @splat(0), .length = 0, .stat = undefined, .fd = @intCast(fd) };
            if (linux.errno(alias.stat.read(linux.AT.FDCWD, name, 0)) != .SUCCESS) continue;
            if (alias.stat.mode & linux.S.IFMT != linux.S.IFCHR) continue;
            const rendered = std.fmt.bufPrint(&alias.name, "ttys{d:0>3}", .{index}) catch unreachable;
            alias.length = rendered.len;
            return alias;
        }
        return null;
    }
};

pub fn isGuestDevDirectory(pid: linux.pid_t, root: linux.fd_t, guest_fd: usize) bool {
    const how: filesystem.OpenHow = .init(.{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true });
    const opened = how.open(root, "/dev");
    if (linux.errno(opened) != .SUCCESS) return false;
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    var actual: filesystem.Stat64 = undefined;
    if (linux.errno(actual.read(fd, "", linux.AT.EMPTY_PATH)) != .SUCCESS) return false;
    var buffer: [64]u8 = undefined;
    const name = std.fmt.bufPrintSentinel(&buffer, "/proc/{d}/fd/{d}", .{ pid, @as(u32, @truncate(guest_fd)) }, 0) catch unreachable;
    var opened_stat: filesystem.Stat64 = undefined;
    if (linux.errno(opened_stat.read(linux.AT.FDCWD, name, 0)) != .SUCCESS) return false;
    return actual.ino == opened_stat.ino and actual.dev == opened_stat.dev;
}

fn readGuestPathStat(pid: linux.pid_t, root: linux.fd_t, path: [:0]const u8, nofollow: bool, stat: *filesystem.Stat64, policy: ?sandbox_profile.Profile) usize {
    var device_buffer: [64]u8 = undefined;
    if (guestDevicePath(pid, root, path, &device_buffer)) |device| {
        if (policy != null) return @bitCast(syscallError(.OPNOTSUPP));
        const result = stat.read(linux.AT.FDCWD, device.path, 0);
        if (linux.errno(result) == .SUCCESS and device.read_only) stat.mode &= ~@as(u16, 0o222);
        return result;
    }
    const opened = filesystem.PinnedPath.open(root, path, .{ .NOFOLLOW = nofollow });
    if (linux.errno(opened) != .SUCCESS) return opened;
    const object: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
    defer object.close();
    return object.readStat(root, stat, policy);
}

pub fn guestStat(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, kind: usize, input: usize, out: usize, policy: ?sandbox_profile.Profile, log: *sysctl.KernelMessages) isize {
    var result: usize = undefined;
    var stat: filesystem.Stat64 = undefined;
    if (kind == bsdNumber(339) or kind == bsdNumber(189)) {
        const fd: i32 = @bitCast(@as(u32, @truncate(input)));
        const opened = filesystem.PinnedPath.openDescriptor(pid, root, fd);
        if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
        const object: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
        defer object.close();
        // Darwin allows metadata reads through an already-open descriptor.
        // The pathname policy still applies when the guest opens a new one.
        result = object.readStat(root, &stat, null);
    } else {
        var path_buffer: [linux.PATH_MAX]u8 = undefined;
        const path = resolveGuestPath(pid, input, cwd, &path_buffer) catch |err|
            return syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG);
        result = readGuestPathStat(pid, root, path, kind == bsdNumber(340) or kind == bsdNumber(190), &stat, policy);
        if (linux.errno(result) == .PERM) logRenderMetadataDenial(log, pid, path);
    }
    if (linux.errno(result) != .SUCCESS) return @bitCast(result);
    if (kind == bsdNumber(188) or kind == bsdNumber(189) or kind == bsdNumber(190)) {
        const legacy = filesystem.LegacyStat.fromStat64(stat);
        return if (writeGuest(pid, out, std.mem.asBytes(&legacy))) 0 else syscallError(.FAULT);
    }
    return if (writeGuest(pid, out, std.mem.asBytes(&stat))) 0 else syscallError(.FAULT);
}

pub fn readGuestDescriptorStat(pid: linux.pid_t, root: linux.fd_t, fd: linux.fd_t, stat: *filesystem.Stat64) usize {
    if (fd < 0 or fd == root) return @bitCast(syscallError(.BADF));
    var path: [64]u8 = undefined;
    const name = std.fmt.bufPrintSentinel(&path, "/proc/{d}/fd/{d}", .{ pid, fd }, 0) catch unreachable;
    const result = stat.read(linux.AT.FDCWD, name, 0);
    return if (linux.errno(result) == .NOENT) @bitCast(syscallError(.BADF)) else result;
}

pub fn guestDescriptorInfo(pid: linux.pid_t, fd: linux.fd_t, buffer: []u8) ?[]const u8 {
    var path: [64]u8 = undefined;
    const name = std.fmt.bufPrintSentinel(&path, "/proc/{d}/fdinfo/{d}", .{ pid, fd }, 0) catch unreachable;
    const opened = linux.openat(linux.AT.FDCWD, name, .{ .CLOEXEC = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return null;
    const descriptor: linux.fd_t = @intCast(opened);
    defer _ = linux.close(descriptor);
    const length = linux.read(descriptor, buffer.ptr, buffer.len);
    if (linux.errno(length) != .SUCCESS) return null;
    return buffer[0..length];
}

pub fn guestDescriptorFlags(pid: linux.pid_t, fd: linux.fd_t) ?linux.O {
    var buffer: [256]u8 = undefined;
    const bytes = guestDescriptorInfo(pid, fd, &buffer) orelse return null;
    const start = (std.mem.indexOf(u8, bytes, "\nflags:\t") orelse return null) + "\nflags:\t".len;
    const end = std.mem.indexOfScalarPos(u8, bytes, start, '\n') orelse return null;
    return @bitCast(std.fmt.parseInt(u32, bytes[start..end], 8) catch return null);
}

pub fn descriptorAllows(flags: linux.O, read: bool, write: bool) bool {
    return !flags.PATH and (!read or flags.ACCMODE != .WRONLY) and (!write or flags.ACCMODE != .RDONLY);
}

fn accessBits(fd: linux.fd_t) u32 {
    var bits: u32 = 0;
    for ([_]u32{ 4, 2, 1 }) |mode| {
        if (linux.errno(linux.faccessat(fd, "", mode, linux.AT.EMPTY_PATH)) == .SUCCESS) bits |= mode;
    }
    return bits;
}

fn countEntries(object: filesystem.PinnedPath) u32 {
    var host: [64]u8 = undefined;
    const pinned = object.hostPath(&host) catch return 0;
    const opened = linux.openat(linux.AT.FDCWD, pinned, .{ .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return 0;
    const directory: linux.fd_t = @intCast(opened);
    defer _ = linux.close(directory);
    var buffer: [8192]u8 = undefined;
    var count: u32 = 0;
    while (true) {
        const length = linux.getdents64(directory, &buffer, buffer.len);
        if (linux.errno(length) != .SUCCESS or length == 0) return count;
        var at: usize = 0;
        while (at < length) {
            const entry: *align(1) linux.dirent64 = @ptrCast(&buffer[at]);
            const name = std.mem.sliceTo(@as([*:0]const u8, @ptrCast(&buffer[at + @offsetOf(linux.dirent64, "name")])), 0);
            at += entry.reclen;
            if (!std.mem.eql(u8, name, ".") and !std.mem.eql(u8, name, "..")) count += 1;
        }
    }
}

fn parentInode(root: linux.fd_t, path: []const u8) ?u64 {
    var buffer: [linux.PATH_MAX]u8 = undefined;
    const parent = std.Io.Dir.path.dirname(path) orelse "/";
    const terminated = std.fmt.bufPrintSentinel(&buffer, "{s}", .{parent}, 0) catch return null;
    const opened = filesystem.PinnedPath.open(root, terminated, .{});
    if (linux.errno(opened) != .SUCCESS) return null;
    const object: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
    defer object.close();
    var stat: filesystem.Stat64 = undefined;
    if (linux.errno(stat.read(object.fd, "", linux.AT.EMPTY_PATH)) != .SUCCESS) return null;
    return stat.ino;
}

fn pathAttrExtra(root: linux.fd_t, path: [:0]const u8, nofollow: bool, request: attrlist.Request, stat: *const filesystem.Stat64, policy: ?sandbox_profile.Profile) attrlist.Extra {
    const leaf = std.Io.Dir.path.basename(path);
    var extra: attrlist.Extra = .{ .name = if (leaf.len == 0) "/" else leaf };
    if (request.common & (attrlist.common.parent_id | attrlist.common.parent_object_id) != 0)
        extra.parent_id = parentInode(root, path) orelse stat.ino;
    const wants_count = stat.mode & linux.S.IFMT == linux.S.IFDIR and request.dir & 0x2 != 0;
    if (request.common & attrlist.common.user_access == 0 and !wants_count) return extra;
    const opened = filesystem.PinnedPath.open(root, path, .{ .NOFOLLOW = nofollow });
    if (linux.errno(opened) != .SUCCESS) return extra;
    const object: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
    defer object.close();
    if (request.common & attrlist.common.user_access != 0) extra.user_access = accessBits(object.fd);
    if (wants_count and object.permits(root, sandbox_profile.file_read_data, policy)) extra.entry_count = countEntries(object);
    return extra;
}

pub fn guestGetattrlist(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, number: usize, args: [6]usize, policy: ?sandbox_profile.Profile) isize {
    const at = number == bsdNumber(476);
    const arguments = args[@intFromBool(at)..];
    const options = arguments[4];
    if (arguments[3] < 4 or options & ~@as(usize, 13) != 0) return syscallError(.INVAL);
    var request_bytes: [24]u8 = undefined;
    if (!readGuest(pid, arguments[1], &request_bytes)) return syscallError(.FAULT);
    const request = attrlist.Request.parse(&request_bytes) catch return syscallError(.INVAL);
    if (!request.supported()) return syscallError(.INVAL);

    var path_buffer: [linux.PATH_MAX]u8 = undefined;
    var stat: filesystem.Stat64 = undefined;
    const nofollow = options & 1 != 0;
    const path = if (number == bsdNumber(228)) blk: {
        const fd: linux.fd_t = @bitCast(@as(u32, @truncate(arguments[0])));
        const opened = filesystem.PinnedPath.openDescriptor(pid, root, fd);
        if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
        const object: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
        defer object.close();
        const result = object.readStat(root, &stat, policy);
        if (linux.errno(result) != .SUCCESS) return @bitCast(result);
        if (stat.mode & linux.S.IFMT == linux.S.IFSOCK) return syscallError(.INVAL);
        const needs_path = request.common & (attrlist.common.name | attrlist.common.user_access |
            attrlist.common.parent_id | attrlist.common.parent_object_id) != 0 or request.dir & 0x2 != 0 or request.volume != 0;
        break :blk if (!needs_path)
            ""
        else
            object.guestPath(root, &path_buffer) catch return syscallError(.NOENT);
    } else blk: {
        var base_buffer: [linux.PATH_MAX]u8 = undefined;
        const name = readGuestPath(pid, arguments[0], &path_buffer) catch |err|
            return syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG);
        const base = if (at) base: {
            const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
            break :base guestPathBase(pid, root, cwd, fd, if (name.len == 0) 0 else name[0], &base_buffer) catch |err|
                return directoryError(err);
        } else cwd;
        const resolved = anchorGuestPath(name, base, &path_buffer) catch return syscallError(.NAMETOOLONG);
        const result = readGuestPathStat(pid, root, resolved, nofollow, &stat, policy);
        if (linux.errno(result) != .SUCCESS) return @bitCast(result);
        break :blk resolved;
    };

    var extra = pathAttrExtra(root, path, nofollow and number != bsdNumber(228), request, &stat, policy);
    if (request.volume != 0) {
        const opened = filesystem.PinnedPath.open(root, path, .{ .NOFOLLOW = nofollow and number != bsdNumber(228) });
        if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
        const object: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
        defer object.close();
        var volume_stat: filesystem.Statfs64 = undefined;
        if (linux.errno(volume_stat.read(object.fd)) != .SUCCESS) return syscallError(.IO);
        nameVolume(&volume_stat, root, object.fd, path);
        const mount_point = std.mem.sliceTo(&volume_stat.mounted_on, 0);
        const leaf = std.Io.Dir.path.basename(mount_point);
        const block: u64 = volume_stat.block_size;
        extra.volume = .{
            .size = volume_stat.blocks * block,
            .free = volume_stat.blocks_free * block,
            .available = volume_stat.blocks_available * block,
            .io_block_size = @intCast(volume_stat.io_size),
            .mount_point = mount_point,
            .name = if (leaf.len == 0) "Macintosh HD" else leaf,
            .mount_flags = volume_stat.flags,
        };
    }
    var record: [linux.PATH_MAX + 192]u8 = undefined;
    const packed_record = attrlist.encode(request, &stat, extra, .{ .pack_invalid = options & 8 != 0 }, &record) catch
        return syscallError(.RANGE);
    const length = packed_record.len;
    const copied = @min(arguments[3], length);
    std.mem.writeInt(u32, record[0..4], @intCast(if (options & 4 != 0) length else copied), .little);
    return if (writeGuest(pid, arguments[2], record[0..copied])) 0 else syscallError(.FAULT);
}

/// getattrlistbulk: pack the next entries of a directory descriptor. Returns the entry count.
pub fn guestGetattrlistbulk(pid: linux.pid_t, process: linux.pid_t, root: linux.fd_t, args: [6]usize, policy: ?sandbox_profile.Profile) isize {
    const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
    if (fd < 0 or fd == root) return syscallError(.BADF);
    const options = args[4];
    if (options & ~@as(usize, 8) != 0) return syscallError(.INVAL);
    var request_bytes: [24]u8 = undefined;
    if (!readGuest(pid, args[1], &request_bytes)) return syscallError(.FAULT);
    const request = attrlist.Request.parse(&request_bytes) catch return syscallError(.INVAL);
    if (!request.supported() or request.common & attrlist.common.name == 0 or
        request.common & attrlist.common.returned == 0) return syscallError(.INVAL);

    const copied = duplicateThreadDescriptor(process, pid, fd);
    if (linux.errno(copied) != .SUCCESS) return @bitCast(copied);
    const dir: filesystem.PinnedPath = .{ .fd = @intCast(copied) };
    defer dir.close();
    var dir_stat: filesystem.Stat64 = undefined;
    if (linux.errno(dir_stat.read(dir.fd, "", linux.AT.EMPTY_PATH)) != .SUCCESS) return syscallError(.BADF);
    if (dir_stat.mode & linux.S.IFMT != linux.S.IFDIR) return syscallError(.NOTDIR);
    if (!dir.permits(root, sandbox_profile.file_read_data, policy)) return syscallError(.PERM);

    const capacity = @min(args[3], 1 << 20);
    var out: [64 * 1024]u8 = undefined;
    const limit = @min(capacity, out.len);
    const parent_ino = dir_stat.ino;

    var position = linux.lseek(dir.fd, 0, linux.SEEK.CUR);
    if (linux.errno(position) != .SUCCESS) return syscallError(.BADF);
    var raw: [8192]u8 = undefined;
    const batch = linux.getdents64(dir.fd, &raw, raw.len);
    if (linux.errno(batch) != .SUCCESS) return @bitCast(batch);

    var used: usize = 0;
    var count: isize = 0;
    var at: usize = 0;
    while (at < batch) {
        const entry: *align(1) linux.dirent64 = @ptrCast(&raw[at]);
        const name = std.mem.sliceTo(@as([*:0]const u8, @ptrCast(&raw[at + @offsetOf(linux.dirent64, "name")])), 0);
        at += entry.reclen;
        if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) {
            position = @intCast(entry.off);
            continue;
        }
        var stat: filesystem.Stat64 = std.mem.zeroes(filesystem.Stat64);
        var extra: attrlist.Extra = .{ .name = name, .parent_id = parent_ino };
        var name_z: [256]u8 = undefined;
        const terminated = std.fmt.bufPrintSentinel(&name_z, "{s}", .{name}, 0) catch continue;
        const status = if (dir.permitsChild(root, name, sandbox_profile.file_read_metadata, policy))
            stat.read(dir.fd, terminated, linux.AT.SYMLINK_NOFOLLOW)
        else
            @as(usize, @bitCast(syscallError(.PERM)));
        if (linux.errno(status) != .SUCCESS) {
            stat = std.mem.zeroes(filesystem.Stat64);
            extra.error_code = @intCast(trace.darwinErrno(linux.errno(status)));
        } else {
            if (request.common & attrlist.common.user_access != 0)
                extra.user_access = childAccess(dir.fd, terminated);
            if (stat.mode & linux.S.IFMT == linux.S.IFDIR and request.dir & 0x2 != 0)
                extra.entry_count = childEntryCount(dir.fd, terminated);
        }
        const encoded = attrlist.encode(request, &stat, extra, .{ .pack_invalid = options & 8 != 0, .bulk = true }, out[used..limit]) catch {
            if (count == 0) return syscallError(.RANGE);
            break;
        };
        used += encoded.len;
        count += 1;
        position = @intCast(entry.off);
    }
    // The next call starts after the last entry that fit.
    _ = linux.lseek(dir.fd, @intCast(position), linux.SEEK.SET);
    if (used != 0 and !writeGuest(pid, args[2], out[0..used])) return syscallError(.FAULT);
    return count;
}

fn childAccess(directory: linux.fd_t, name: [:0]const u8) u32 {
    var bits: u32 = 0;
    for ([_]u32{ 4, 2, 1 }) |mode| {
        if (linux.errno(linux.faccessat(directory, name, mode, linux.AT.SYMLINK_NOFOLLOW)) == .SUCCESS) bits |= mode;
    }
    return bits;
}

fn childEntryCount(directory: linux.fd_t, name: [:0]const u8) u32 {
    const opened = linux.openat(directory, name, .{ .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return 0;
    const object: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
    defer object.close();
    return countEntries(object);
}

pub fn openGuestDescriptor(pid: linux.pid_t, root: linux.fd_t, fd: linux.fd_t) usize {
    if (fd < 0 or fd == root) return @bitCast(syscallError(.BADF));
    var path: [64]u8 = undefined;
    const name = std.fmt.bufPrintSentinel(&path, "/proc/{d}/fd/{d}", .{ pid, fd }, 0) catch unreachable;
    return linux.openat(linux.AT.FDCWD, name, .{ .PATH = true, .CLOEXEC = true }, 0);
}

pub const DarwinFlock = extern struct {
    start: i64,
    length: i64,
    pid: linux.pid_t,
    kind: i16,
    whence: i16,

    pub fn toLinux(lock: DarwinFlock) ?linux.Flock {
        if (lock.whence < 0 or lock.whence > 2) return null;
        return .{
            .type = switch (lock.kind) {
                1 => linux.F.RDLCK,
                2 => linux.F.UNLCK,
                3 => linux.F.WRLCK,
                else => return null,
            },
            .whence = lock.whence,
            .start = lock.start,
            .len = lock.length,
            .pid = 0,
            ._unused = {},
        };
    }
};

pub fn finishFileLock(pid: linux.pid_t, session: linux.pid_t, scratch: usize, output: usize) bool {
    var host: linux.Flock = undefined;
    if (!readGuest(pid, scratch, std.mem.asBytes(&host))) return false;
    if (host.type == linux.F.UNLCK) {
        const unlocked: i16 = 2;
        return writeGuest(pid, output + @offsetOf(DarwinFlock, "kind"), std.mem.asBytes(&unlocked));
    }
    const guest: DarwinFlock = .{
        .start = host.start,
        .length = host.len,
        .pid = if (guest_process.contains(session, host.pid)) host.pid else -1,
        .kind = if (host.type == linux.F.RDLCK) 1 else 3,
        .whence = host.whence,
    };
    return writeGuest(pid, output, std.mem.asBytes(&guest));
}

pub fn guestUtimes(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, by_fd: bool, target: usize, input: usize, policy: ?sandbox_profile.Profile) isize {
    var times: [2]linux.timespec = undefined;
    if (input != 0) {
        var values: [2]DarwinTimeval = undefined;
        if (!readGuest(pid, input, std.mem.asBytes(&values))) return syscallError(.FAULT);
        for (&times, values) |*time, value| {
            if (value.usec < 0 or value.usec >= std.time.us_per_s) return syscallError(.INVAL);
            time.* = .{ .sec = value.sec, .nsec = @as(i64, value.usec) * std.time.ns_per_us };
        }
    }

    const opened = if (by_fd)
        openGuestDescriptor(pid, root, @bitCast(@as(u32, @truncate(target))))
    else
        openGuestPath(pid, root, cwd, target, false);
    return applyGuestTimes(root, opened, by_fd, if (input == 0) null else &times, policy);
}

pub fn guestSetTimes(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, number: usize, args: [6]usize, policy: ?sandbox_profile.Profile) isize {
    const at = number == bsdNumber(524);
    const by_fd = number == bsdNumber(229);
    const call = if (at) args[1..] else args[0..5];
    const options = call[4];
    if (options & ~@as(usize, 1) != 0) return syscallError(.NOSYS);
    const nofollow = options & 1 != 0; // FSOPT_NOFOLLOW.
    const Attributes = extern struct {
        count: u16,
        reserved: u16,
        common: u32,
        rest: [4]u32,
    };
    var attributes: Attributes = undefined;
    if (!readGuest(pid, call[1], std.mem.asBytes(&attributes))) return syscallError(.FAULT);
    if (attributes.count != 5) return syscallError(.INVAL);
    const modtime: u32 = 0x400;
    const acctime: u32 = 0x1000;
    if (!std.mem.allEqual(u32, &attributes.rest, 0) or attributes.common == 0 or
        attributes.common & ~(modtime | acctime) != 0) return syscallError(.NOSYS);
    const wanted = @as(usize, @popCount(attributes.common));
    var input: [2]linux.timespec = undefined;
    const bytes = std.mem.sliceAsBytes(input[0..wanted]);
    if (call[3] < bytes.len) return syscallError(.INVAL);
    if (!readGuest(pid, call[2], bytes)) return syscallError(.FAULT);
    for (input[0..wanted]) |time| {
        if (time.nsec < 0 or time.nsec >= std.time.ns_per_s) return syscallError(.INVAL);
    }
    const omit = linux.UTIME.OMIT;
    // Darwin packs modification before access time. Linux takes access first.
    const times = [2]linux.timespec{
        if (attributes.common & acctime != 0) input[wanted - 1] else omit,
        if (attributes.common & modtime != 0) input[0] else omit,
    };
    const opened = if (by_fd) blk: {
        const fd: linux.fd_t = @bitCast(@as(u32, @truncate(call[0])));
        break :blk openGuestDescriptor(pid, root, fd);
    } else blk: {
        var first: [1]u8 = undefined;
        if (!readGuest(pid, call[0], &first)) return syscallError(.FAULT);
        var directory: [linux.PATH_MAX]u8 = undefined;
        const dirfd: linux.fd_t = if (at) @bitCast(@as(u32, @truncate(args[0]))) else -2;
        const base = guestPathBase(pid, root, cwd, dirfd, first[0], &directory) catch |err| return directoryError(err);
        break :blk openGuestPath(pid, root, base, call[0], nofollow);
    };
    return applyGuestTimes(root, opened, by_fd, &times, policy);
}

fn applyGuestTimes(root: linux.fd_t, opened: usize, by_fd: bool, times: ?*const [2]linux.timespec, policy: ?sandbox_profile.Profile) isize {
    if (linux.errno(opened) != .SUCCESS) return if (by_fd) syscallError(.BADF) else @bitCast(opened);
    const object: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
    defer object.close();
    if (!object.permits(root, sandbox_profile.file_write_attr, policy)) return syscallError(.PERM);
    return @bitCast(linux.utimensat(object.fd, "", times, linux.AT.EMPTY_PATH));
}

pub fn guestPathconf(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, by_fd: bool, input: usize, name: usize, policy: ?sandbox_profile.Profile) isize {
    const query = std.enums.fromInt(enum(u32) { name_max = 4, path_max = 5, pipe_buf = 6 }, @as(u32, @truncate(name))) orelse return syscallError(.INVAL);
    const opened = if (by_fd)
        openGuestDescriptor(pid, root, @bitCast(@as(u32, @truncate(input))))
    else
        openGuestPath(pid, root, cwd, input, false);
    if (linux.errno(opened) != .SUCCESS) return if (by_fd) syscallError(.BADF) else @bitCast(opened);
    const object: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
    defer object.close();
    if (by_fd) {
        var descriptor_stat: filesystem.Stat64 = undefined;
        const result = descriptor_stat.read(object.fd, "", linux.AT.EMPTY_PATH);
        if (linux.errno(result) != .SUCCESS) return @bitCast(result);
        switch (descriptor_stat.mode & linux.S.IFMT) {
            linux.S.IFIFO, linux.S.IFSOCK => return if (query == .pipe_buf) 512 else syscallError(.INVAL),
            else => {},
        }
    }
    if (!object.permits(root, sandbox_profile.file_read_metadata, policy)) return syscallError(.PERM);
    return switch (query) {
        .name_max => blk: {
            var stat: filesystem.LinuxStatfs = undefined;
            const result = stat.read(object.fd);
            break :blk if (linux.errno(result) == .SUCCESS) @intCast(stat.name_length) else @bitCast(result);
        },
        .path_max => 1024, // Darwin PATH_MAX.
        .pipe_buf => 512, // Darwin PIPE_BUF.
    };
}

/// Name the guest volume of an open file: a host mount below /Users or /Volumes, else the root.
fn nameVolume(stat: *filesystem.Statfs64, root: linux.fd_t, fd: linux.fd_t, guest_path: []const u8) void {
    stat.setGuestRoot();
    const prefix = mounts.volumePrefix(guest_path) orelse return;
    // A bind mount from the same filesystem keeps the device, so the mount ID tells the mounts apart.
    var root_info: linux.Statx = undefined;
    var target: linux.Statx = undefined;
    const mask: linux.STATX = .{ .MNT_ID = true };
    if (linux.errno(linux.statx(root, "", linux.AT.EMPTY_PATH, mask, &root_info)) != .SUCCESS) return;
    if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, mask, &target)) != .SUCCESS) return;
    if (root_info.mnt_id == target.mnt_id) return;
    stat.setGuestVolume(prefix);
}

pub fn guestFstatfs(pid: linux.pid_t, root: linux.fd_t, input: usize, out: usize) isize {
    const fd: linux.fd_t = @bitCast(@as(u32, @truncate(input)));
    const opened = openGuestDescriptor(pid, root, fd);
    if (linux.errno(opened) != .SUCCESS) return syscallError(.BADF);
    defer _ = linux.close(@intCast(opened));
    var stat: filesystem.Statfs64 = undefined;
    const result = stat.read(@intCast(opened));
    if (linux.errno(result) != .SUCCESS) return @bitCast(result);
    var guest_path: [linux.PATH_MAX]u8 = undefined;
    if (filesystem.descriptorPath(pid, fd, root, &guest_path)) |path| {
        nameVolume(&stat, root, @intCast(opened), path);
    } else |_| {}
    stat.setGuestDevices(root, @intCast(opened));
    return if (writeGuest(pid, out, std.mem.asBytes(&stat))) 0 else syscallError(.FAULT);
}

pub fn guestStatfs(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, input: usize, out: usize) isize {
    const opened = openGuestPath(pid, root, cwd, input, false);
    if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    var stat: filesystem.Statfs64 = undefined;
    const result = stat.read(fd);
    if (linux.errno(result) != .SUCCESS) return @bitCast(result);
    var guest_buffer: [linux.PATH_MAX]u8 = undefined;
    const object: filesystem.PinnedPath = .{ .fd = fd };
    if (object.guestPath(root, &guest_buffer)) |path| nameVolume(&stat, root, fd, path) else |_| stat.setGuestRoot();
    stat.setGuestDevices(root, fd);
    return if (writeGuest(pid, out, std.mem.asBytes(&stat))) 0 else syscallError(.FAULT);
}

pub fn darwinFileFlags(result: isize) isize {
    const flags: linux.O = @bitCast(@as(u32, @intCast(result)));
    return @as(isize, @backingInt(flags.ACCMODE)) |
        (if (flags.NONBLOCK) @as(isize, 0x4) else 0) |
        (if (flags.APPEND) @as(isize, 0x8) else 0) |
        (if (flags.ASYNC) @as(isize, 0x40) else 0) |
        (if (flags.SYNC) @as(isize, 0x80) else if (flags.DSYNC) @as(isize, 0x400000) else 0) |
        (if (flags.NOFOLLOW) @as(isize, 0x100) else 0) |
        (if (flags.DIRECTORY) @as(isize, 0x100000) else 0);
}

pub fn guestOpenFlags(flags: u32) ?linux.O {
    const execute = 0x40000000;
    const directory = 0x00100000;
    const event_only = 0x00008000;
    const sync = 0x80;
    const data_sync = 0x00400000;
    if (flags & event_only != 0) {
        const accepted = event_only | directory | 0x01000000 | 0x20000 | 0x100 | 4;
        if (flags & ~@as(u32, accepted) != 0) return null;
        return .{
            .PATH = true,
            .DIRECTORY = flags & directory != 0,
            .CLOEXEC = flags & 0x01000000 != 0,
            .NOFOLLOW = flags & 0x100 != 0,
        };
    }
    if (flags & execute != 0) {
        // Darwin O_SEARCH opens a directory for use as a lookup base.
        const search = execute | directory;
        // O_NOCTTY and O_NONBLOCK have no effect on a search-only directory.
        const accepted = search | 0x01000000 | 0x20000 | 0x100 | 4;
        if (flags & search != search or flags & ~@as(u32, accepted) != 0) return null;
        return .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = flags & 0x01000000 != 0, .NOFOLLOW = flags & 0x100 != 0 };
    }
    const accepted = 0x01000000 | directory | 0x20000 | 0xf00 | 0xf | sync | data_sync;
    if (flags & ~@as(u32, accepted) != 0 or flags & 3 == 3) return null;
    return .{
        .ACCMODE = @fromBackingInt(@intCast(flags & 3)),
        .CLOEXEC = flags & 0x01000000 != 0,
        .DIRECTORY = flags & directory != 0,
        .NOFOLLOW = flags & 0x100 != 0,
        .NOCTTY = flags & 0x20000 != 0,
        .NONBLOCK = flags & 4 != 0,
        .APPEND = flags & 8 != 0,
        .SYNC = flags & sync != 0,
        .DSYNC = flags & (sync | data_sync) != 0,
        .CREAT = flags & 0x200 != 0,
        .TRUNC = flags & 0x400 != 0,
        .EXCL = flags & 0x800 != 0,
    };
}

pub fn guestRestrictedDirents(pid: linux.pid_t, process: linux.pid_t, root: linux.fd_t, args: [6]usize, profile: sandbox_profile.Profile) !isize {
    const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
    if (fd < 0 or fd == root) return syscallError(.BADF);
    const copied = duplicateThreadDescriptor(process, pid, fd);
    if (linux.errno(copied) != .SUCCESS) return @bitCast(copied);
    const dir: filesystem.PinnedPath = .{ .fd = @intCast(copied) };
    defer dir.close();
    if (!dir.permits(root, sandbox_profile.file_read_data, profile))
        return syscallError(.PERM);
    var buffer: [16 * 1024]u8 = undefined;
    const count = linux.getdents64(dir.fd, &buffer, @intCast(@min(args[2] / 2, buffer.len)));
    if (linux.errno(count) != .SUCCESS) return @bitCast(count);
    var name: [linux.PATH_MAX]u8 = undefined;
    const canonical = dir.guestPath(root, &name) catch return syscallError(.PERM);
    return writeDirents(pid, root, .{ .host = buffer[0..count] }, count, args[1], args[2], args[3], std.mem.eql(u8, canonical, "/dev"));
}

const DirentSource = union(enum) {
    guest: usize,
    host: []const u8,

    fn read(self: DirentSource, pid: linux.pid_t, offset: usize, bytes: []u8) bool {
        switch (self) {
            .guest => |address| return readGuest(pid, address + offset, bytes),
            .host => |buffer| {
                @memcpy(bytes, buffer[offset..][0..bytes.len]);
                return true;
            },
        }
    }
};

pub fn writeDirents(pid: linux.pid_t, root: linux.fd_t, source: DirentSource, count: usize, guest_buffer: usize, capacity: usize, position: usize, dev_directory: bool) !isize {
    var record: [1048]u8 = undefined;
    var consumed: usize = 0;
    var produced: usize = 0;
    var cookie: u64 = 0;
    var dot_entry = false;
    const usable = capacity -| (if (capacity >= 1024) @as(usize, 4) else 0);
    while (consumed < count) {
        var header: [19]u8 = undefined;
        if (count - consumed < header.len or !source.read(pid, consumed, &header))
            return error.InvalidHostDirent;
        const length = std.mem.readInt(u16, header[16..18], .little);
        if (length <= header.len or length > count - consumed or length - header.len > record.len - 21)
            return error.InvalidHostDirent;
        const names = record[21..][0 .. length - header.len];
        if (!source.read(pid, consumed + header.len, names)) return error.InvalidHostDirent;
        const name_size = std.mem.indexOfScalar(u8, names, 0) orelse return error.InvalidHostDirent;
        if (name_size == 1 and names[0] == '.') dot_entry = true;
        const out_length = std.mem.alignForward(usize, 22 + name_size, 4);
        if (out_length > usable - produced) return error.GuestDirentOverflow;

        @memcpy(record[0..16], header[0..16]);
        cookie = std.mem.readInt(u64, header[8..16], .little);
        std.mem.writeInt(u16, record[16..18], @intCast(out_length), .little);
        std.mem.writeInt(u16, record[18..20], @intCast(name_size), .little);
        record[20] = header[18];
        @memset(record[21 + name_size .. out_length], 0);
        const out_address = std.math.add(usize, guest_buffer, produced) catch return syscallError(.FAULT);
        if (!writeGuest(pid, out_address, record[0..out_length])) return syscallError(.FAULT);
        produced += out_length;
        consumed += length;
    }
    if (dot_entry and dev_directory) {
        if (TerminalAlias.forProcess(pid, root)) |alias| {
            const size = std.mem.alignForward(usize, 22 + alias.length, 4);
            if (size <= usable - produced) {
                @memset(record[0..size], 0);
                std.mem.writeInt(u64, record[0..8], alias.stat.ino, .little);
                std.mem.writeInt(u64, record[8..16], cookie, .little);
                std.mem.writeInt(u16, record[16..18], @intCast(size), .little);
                std.mem.writeInt(u16, record[18..20], @intCast(alias.length), .little);
                record[20] = 2; // DT_CHR
                @memcpy(record[21..][0..alias.length], alias.name[0..alias.length]);
                const address = std.math.add(usize, guest_buffer, produced) catch return syscallError(.FAULT);
                if (!writeGuest(pid, address, record[0..size])) return syscallError(.FAULT);
                produced += size;
            }
        }
    }
    if (!writeGuest(pid, position, std.mem.asBytes(&cookie))) return syscallError(.FAULT);
    if (capacity >= 1024) {
        const flags: u32 = @intFromBool(count == 0);
        const out_address = std.math.add(usize, guest_buffer, usable) catch return syscallError(.FAULT);
        if (!writeGuest(pid, out_address, std.mem.asBytes(&flags))) return syscallError(.FAULT);
    }
    return @intCast(produced);
}

/// Open a guest directory for statfs without following links.
fn openVolume(root: linux.fd_t, mount_point: []const u8) usize {
    var buffer: [linux.PATH_MAX]u8 = undefined;
    if (mount_point.len >= buffer.len) return @bitCast(syscallError(.NAMETOOLONG));
    @memcpy(buffer[0..mount_point.len], mount_point);
    buffer[mount_point.len] = 0;
    const how: filesystem.OpenHow = .init(.{ .PATH = true, .CLOEXEC = true });
    return how.open(root, @ptrCast(&buffer));
}

pub fn guestMounts(pid: linux.pid_t, root: linux.fd_t, out: usize, length: usize) isize {
    const capacity: i32 = @bitCast(@as(u32, @truncate(length)));
    if (capacity < 0) return syscallError(.INVAL);
    var root_buffer: [64]u8 = undefined;
    var root_path: [linux.PATH_MAX]u8 = undefined;
    const link = std.fmt.bufPrintSentinel(&root_buffer, "/proc/self/fd/{d}", .{root}, 0) catch unreachable;
    const root_length = linux.readlink(link, &root_path, root_path.len);
    var info: [64 * 1024]u8 = undefined;
    var entries: [32]mounts.Entry = undefined;
    const volumes = volumes: {
        if (linux.errno(root_length) != .SUCCESS) break :volumes entries[0..0];
        const opened = linux.open("/proc/self/mountinfo", .{ .CLOEXEC = true }, 0);
        if (linux.errno(opened) != .SUCCESS) break :volumes entries[0..0];
        defer _ = linux.close(@intCast(opened));
        var used: usize = 0;
        while (used < info.len) {
            const got = linux.read(@intCast(opened), info[used..].ptr, info.len - used);
            if (linux.errno(got) != .SUCCESS or got == 0) break;
            used += got;
        }
        break :volumes mounts.guestVolumes(info[0..used], root_path[0..root_length], &entries);
    };
    // The root and each volume after it. A devfs entry would match the root in df, because /dev shares its host device.
    const total: usize = @max(volumes.len, 1);
    if (out == 0) return @intCast(total);
    const fit = @min(total, @as(usize, @intCast(capacity)) / @sizeOf(filesystem.Statfs64));
    var written: usize = 0;
    while (written < fit) : (written += 1) {
        var stat: filesystem.Statfs64 = undefined;
        const fd: linux.fd_t = if (written == 0) root else opened: {
            const result = openVolume(root, volumes[written].mount_point);
            if (linux.errno(result) != .SUCCESS) return @bitCast(result);
            break :opened @intCast(result);
        };
        defer if (written != 0) {
            _ = linux.close(fd);
        };
        const result = stat.read(fd);
        if (linux.errno(result) != .SUCCESS) return @bitCast(result);
        stat.setGuestRoot();
        if (written != 0) stat.setGuestVolume(volumes[written].mount_point);
        if (!writeGuest(pid, out + written * @sizeOf(filesystem.Statfs64), std.mem.asBytes(&stat))) return syscallError(.FAULT);
    }
    return @intCast(fit);
}

pub fn guestDeviceType(pid: linux.pid_t, process: linux.pid_t, root: linux.fd_t, fd: linux.fd_t, address: usize) isize {
    var stat: filesystem.Stat64 = undefined;
    const status = readGuestDescriptorStat(pid, root, fd, &stat);
    if (linux.errno(status) != .SUCCESS) return @bitCast(status);
    const kind: i32 = switch (stat.mode & linux.S.IFMT) {
        linux.S.IFBLK => 2, // D_DISK
        linux.S.IFCHR => blk: {
            const opened = duplicateThreadDescriptor(process, pid, fd);
            if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
            const device: linux.fd_t = @intCast(opened);
            defer _ = linux.close(device);
            var termios: terminal.KernelTermios = undefined;
            const result = linux.ioctl(device, 0x5401, @intFromPtr(&termios)); // TCGETS
            break :blk switch (linux.errno(result)) {
                .SUCCESS => 3, // D_TTY
                .NOTTY => 0, // Character device without a specific Darwin type.
                else => return @bitCast(result),
            };
        },
        else => return syscallError(.NOTTY),
    };
    return if (writeGuest(pid, address, std.mem.asBytes(&kind))) 0 else syscallError(.FAULT);
}

pub fn guestTermios(pid: linux.pid_t, process: linux.pid_t, root: linux.fd_t, descriptor: usize, command: usize, address: usize) isize {
    const guest_fd: i32 = @bitCast(@as(u32, @truncate(descriptor)));
    if (guest_fd < 0 or guest_fd == root) return syscallError(.BADF);
    const opened = duplicateThreadDescriptor(process, pid, guest_fd);
    if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    var current: terminal.KernelTermios = undefined;
    const result = linux.ioctl(fd, 0x5401, @intFromPtr(&current)); // TCGETS
    if (linux.errno(result) != .SUCCESS) return @bitCast(result);
    if (command == 0x40487413) {
        const guest = current.toDarwin();
        return if (writeGuest(pid, address, std.mem.asBytes(&guest))) 0 else syscallError(.FAULT);
    }
    var guest: terminal.DarwinTermios = undefined;
    if (!readGuest(pid, address, std.mem.asBytes(&guest))) return syscallError(.FAULT);
    current.applyDarwin(guest);
    const request_number: u32 = 0x5402 + @as(u32, @intCast((command & 0xff) - 20));
    // The tracer may be in a background process group while the guest owns
    // the terminal. Do not stop the host job for a guest termios update.
    var mask = linux.sigemptyset();
    var previous: linux.sigset_t = undefined;
    linux.sigaddset(&mask, .TTOU);
    const masked = linux.sigprocmask(linux.SIG.BLOCK, &mask, &previous);
    if (linux.errno(masked) != .SUCCESS) return @bitCast(masked);
    defer _ = linux.sigprocmask(linux.SIG.SETMASK, &previous, null);
    return @bitCast(linux.ioctl(fd, request_number, @intFromPtr(&current)));
}

const DeviceAlias = struct {
    path: [:0]const u8,
    read_only: bool = false,
    descriptor: ?linux.fd_t = null,
};

pub fn guestDevicePath(pid: linux.pid_t, root: linux.fd_t, path: []const u8, output: *[64]u8) ?DeviceAlias {
    const name = std.mem.trimStart(u8, path, "/");
    // The guest console is the launch's diagnostic stream.
    const descriptor: ?linux.fd_t = if (std.mem.eql(u8, name, "dev/stdin"))
        0
    else if (std.mem.eql(u8, name, "dev/stdout"))
        1
    else if (std.mem.eql(u8, name, "dev/stderr") or std.mem.eql(u8, name, "dev/console"))
        2
    else if (std.mem.startsWith(u8, name, "dev/fd/")) blk: {
        const number = name["dev/fd/".len..];
        if (number.len == 0) return null;
        for (number) |digit| {
            if (!std.ascii.isDigit(digit)) return null;
        }
        const fd = std.fmt.parseInt(linux.fd_t, number, 10) catch return null;
        if (fd == root) return null;
        break :blk fd;
    } else null;
    if (descriptor) |fd| return .{
        .path = std.fmt.bufPrintSentinel(output, "/proc/{d}/fd/{d}", .{ pid, fd }, 0) catch unreachable,
        .descriptor = fd,
    };
    for ([_][:0]const u8{ "/dev/null", "/dev/zero", "/dev/tty" }) |host| {
        if (std.mem.eql(u8, name, host[1..])) return .{ .path = host };
    }
    for ([_][:0]const u8{ "/dev/random", "/dev/urandom" }) |host| {
        if (std.mem.eql(u8, name, host[1..])) return .{ .path = host, .read_only = true };
    }
    if (!std.mem.startsWith(u8, name, "dev/ttys")) return null;
    const alias = TerminalAlias.forProcess(pid, root) orelse return null;
    if (!std.mem.eql(u8, name["dev/".len..], alias.name[0..alias.length])) return null;
    return .{ .path = std.fmt.bufPrintSentinel(output, "/proc/{d}/fd/{d}", .{ pid, alias.fd }, 0) catch return null };
}
