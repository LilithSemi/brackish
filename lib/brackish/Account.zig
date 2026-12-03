const std = @import("std");
const linux = std.os.linux;
const filesystem = @import("filesystem.zig");
const Account = @This();

login: []const u8,
host_home: [:0]const u8,
guest_home: [:0]const u8,
uid: u32,
gid: u32,

pub fn fromEnvironment(allocator: std.mem.Allocator, env: *const std.process.Environ.Map) !?Account {
    const login = env.get("USER") orelse env.get("LOGNAME") orelse return null;
    const home = env.get("HOME") orelse return null;
    if (login.len == 0 or login.len > 64 or login[0] == '.' or home.len < 2 or home[0] != '/') return null;
    for (login) |ch| {
        if (!std.ascii.isAlphanumeric(ch) and ch != '_' and ch != '-' and ch != '.') return null;
    }
    return .{
        .login = login,
        .host_home = try allocator.dupeSentinel(u8, home, 0),
        .guest_home = try std.fmt.allocPrintSentinel(allocator, "/Users/{s}", .{login}, 0),
        .uid = linux.getuid(),
        .gid = linux.getgid(),
    };
}

pub fn stage(self: Account, io: std.Io, allocator: std.mem.Allocator, lower: [:0]const u8, workspace: [:0]const u8) !void {
    var root = try std.Io.Dir.cwd().openDir(io, lower, .{});
    defer root.close(io);
    const upper = try std.fs.path.join(allocator, &.{ workspace, "upper" });
    defer allocator.free(upper);
    var stage_dir = try std.Io.Dir.cwd().createDirPathOpen(io, upper, .{});
    defer stage_dir.close(io);
    const etc = filesystem.configurationDirectory(root.handle) catch return error.InvalidGuestAccountDatabase;
    try stage_dir.createDirPath(io, etc);
    try stage_dir.createDirPath(io, self.guest_home[1..]);
    try self.stageDatabase(io, allocator, root, stage_dir, "etc/passwd", if (etc.len == 3) "etc/passwd" else "private/etc/passwd", false);
    try self.stageDatabase(io, allocator, root, stage_dir, "etc/group", if (etc.len == 3) "etc/group" else "private/etc/group", true);
}

fn stageDatabase(self: Account, io: std.Io, allocator: std.mem.Allocator, root: std.Io.Dir, upper: std.Io.Dir, path: [:0]const u8, destination: []const u8, group: bool) !void {
    const how: filesystem.OpenHow = .init(.{ .CLOEXEC = true, .NONBLOCK = true });
    const opened = how.open(root.handle, path);
    const old = switch (linux.errno(opened)) {
        .NOENT => "",
        .SUCCESS => blk: {
            const file: std.Io.File = .{ .handle = @intCast(opened), .flags = .{ .nonblocking = true } };
            defer file.close(io);
            if ((try file.stat(io)).kind != .file) return error.InvalidGuestAccountDatabase;
            var reader = file.reader(io, &.{});
            break :blk try reader.interface.allocRemaining(allocator, .limited(1024 * 1024));
        },
        else => return error.InvalidGuestAccountDatabase,
    };
    defer if (old.len != 0) allocator.free(old);
    var data: std.ArrayList(u8) = .empty;
    defer data.deinit(allocator);
    var matching_group = false;
    var lines = std.mem.splitScalar(u8, old, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        var fields = std.mem.splitScalar(u8, line, ':');
        const name = fields.next().?;
        _ = fields.next();
        const number = std.fmt.parseInt(u32, fields.next() orelse "", 10) catch null;
        if (!group and (number == self.uid or std.mem.eql(u8, name, self.login))) continue;
        if (group and number == self.gid) matching_group = true;
        try data.appendSlice(allocator, line);
        try data.append(allocator, '\n');
    }
    if (!group or !matching_group) {
        const line = if (group) blk: {
            if (hostGroupName(io, allocator, self.gid)) |name| {
                defer allocator.free(name);
                break :blk try std.fmt.allocPrint(allocator, "{s}:*:{d}:{s}\n", .{ name, self.gid, self.login });
            }
            break :blk try std.fmt.allocPrint(allocator, "hostgroup-{d}:*:{d}:{s}\n", .{ self.gid, self.gid, self.login });
        } else try std.fmt.allocPrint(allocator, "{s}:*:{d}:{d}:{s}:{s}:/bin/zsh\n", .{ self.login, self.uid, self.gid, self.login, self.guest_home });
        defer allocator.free(line);
        try data.appendSlice(allocator, line);
    }
    try upper.writeFile(io, .{ .sub_path = destination, .data = data.items });
}

fn hostGroupName(io: std.Io, allocator: std.mem.Allocator, gid: u32) ?[]u8 {
    const data = std.Io.Dir.cwd().readFileAlloc(io, "/etc/group", allocator, .limited(1024 * 1024)) catch return null;
    defer allocator.free(data);
    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |line| {
        var fields = std.mem.splitScalar(u8, line, ':');
        const name = fields.next().?;
        _ = fields.next();
        const number = std.fmt.parseInt(u32, fields.next() orelse continue, 10) catch continue;
        if (number == gid and name.len != 0 and name[0] != '#') return allocator.dupe(u8, name) catch null;
    }
    return null;
}

pub fn mountHome(self: Account, root_fd: linux.fd_t) !void {
    const flags: linux.O = .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true };
    const source = linux.openat(linux.AT.FDCWD, self.host_home, flags, 0);
    if (linux.errno(source) != .SUCCESS) return error.HostHomeUnavailable;
    defer _ = linux.close(@intCast(source));
    const how: filesystem.OpenHow = .{ .flags = @as(u32, @bitCast(flags)), .resolve = 0x10 | 0x02 | filesystem.OpenHow.no_symlinks };
    const destination = how.open(root_fd, self.guest_home);
    if (linux.errno(destination) != .SUCCESS) return error.GuestHomeUnavailable;
    defer _ = linux.close(@intCast(destination));
    var from_buf: [64]u8 = undefined;
    var to_buf: [64]u8 = undefined;
    const from = try std.fmt.bufPrintSentinel(&from_buf, "/proc/self/fd/{d}", .{source}, 0);
    const to = try std.fmt.bufPrintSentinel(&to_buf, "/proc/self/fd/{d}", .{destination}, 0);
    var resolved: [linux.PATH_MAX]u8 = undefined;
    const length = linux.readlinkat(linux.AT.FDCWD, from, &resolved, resolved.len);
    if (linux.errno(length) != .SUCCESS or (length == 1 and resolved[0] == '/')) return error.HostHomeUnavailable;
    // Recursive, because a user namespace refuses a plain bind over locked submounts such as gvfs.
    if (linux.errno(linux.mount(from, to, null, linux.MS.BIND | linux.MS.REC, 0)) != .SUCCESS) return error.GuestHomeMountFailed;
}
