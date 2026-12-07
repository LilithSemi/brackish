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

fn validLogin(login: []const u8) bool {
    if (login.len == 0 or login.len > 64 or login[0] == '.') return false;
    for (login) |ch| {
        if (!std.ascii.isAlphanumeric(ch) and ch != '_' and ch != '-' and ch != '.') return false;
    }
    return true;
}

/// Add the account to the account databases of a running guest root and
/// create its home directory. A second call replaces the same entries.
pub fn stageInRoot(self: Account, io: std.Io, allocator: std.mem.Allocator, root: std.Io.Dir) !void {
    const etc = filesystem.configurationDirectory(root.handle) catch return error.InvalidGuestAccountDatabase;
    try root.createDirPath(io, self.guest_home[1..]);
    try self.stageDatabase(io, allocator, root, root, "etc/passwd", if (etc.len == 3) "etc/passwd" else "private/etc/passwd", false);
    try self.stageDatabase(io, allocator, root, root, "etc/group", if (etc.len == 3) "etc/group" else "private/etc/group", true);
}

/// Mount the host home at the guest home, unless it is there already.
pub fn ensureHome(self: Account, root_fd: linux.fd_t) !void {
    const flags: linux.O = .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true };
    var host: linux.Statx = undefined;
    if (linux.errno(linux.statx(linux.AT.FDCWD, self.host_home, 0, .{ .INO = true }, &host)) != .SUCCESS)
        return error.HostHomeUnavailable;
    const how: filesystem.OpenHow = .{ .flags = @as(u32, @bitCast(flags)), .resolve = 0x10 | 0x02 | filesystem.OpenHow.no_symlinks };
    const guest = how.open(root_fd, self.guest_home);
    if (linux.errno(guest) == .SUCCESS) {
        defer _ = linux.close(@intCast(guest));
        var mounted: linux.Statx = undefined;
        if (linux.errno(linux.statx(@intCast(guest), "", linux.AT.EMPTY_PATH, .{ .INO = true }, &mounted)) == .SUCCESS and
            mounted.dev_major == host.dev_major and mounted.dev_minor == host.dev_minor and mounted.ino == host.ino)
            return;
    }
    try self.mountHome(root_fd);
}

/// The caller of an exec job. The daemon finds it from the peer credentials
/// of the client socket and the host account databases. The tracer runs the
/// job with this identity.
pub const Caller = struct {
    pub const max_groups = 32;
    pub const prefix = "ACCOUNT=";

    uid: u32,
    gid: u32,
    groups: [max_groups]u32 = undefined,
    group_count: usize = 0,
    /// Empty when the host has no account for the user ID.
    login: []const u8 = "",
    host_home: []const u8 = "",

    pub fn supplementary(self: *const Caller) []const u32 {
        return self.groups[0..self.group_count];
    }

    /// Find the login, the home and the groups of a user on the host.
    pub fn fromHost(io: std.Io, allocator: std.mem.Allocator, uid: u32, gid: u32) Caller {
        var caller: Caller = .{ .uid = uid, .gid = gid };
        const cwd = std.Io.Dir.cwd();
        const users = cwd.readFileAlloc(io, "/etc/passwd", allocator, .limited(4 * 1024 * 1024)) catch return caller;
        var lines = std.mem.splitScalar(u8, users, '\n');
        while (lines.next()) |line| {
            var fields = std.mem.splitScalar(u8, line, ':');
            const login = fields.next() orelse continue;
            _ = fields.next();
            const number = std.fmt.parseInt(u32, fields.next() orelse continue, 10) catch continue;
            if (number != uid) continue;
            for (0..2) |_| _ = fields.next();
            const home = fields.next() orelse continue;
            if (!validLogin(login) or home.len < 2 or home[0] != '/') break;
            caller.login = login;
            caller.host_home = home;
            break;
        }
        if (caller.login.len == 0) return caller;
        const groups = cwd.readFileAlloc(io, "/etc/group", allocator, .limited(4 * 1024 * 1024)) catch return caller;
        lines = std.mem.splitScalar(u8, groups, '\n');
        while (lines.next()) |line| {
            var fields = std.mem.splitScalar(u8, line, ':');
            _ = fields.next() orelse continue;
            _ = fields.next();
            const number = std.fmt.parseInt(u32, fields.next() orelse continue, 10) catch continue;
            var members = std.mem.splitScalar(u8, fields.next() orelse continue, ',');
            while (members.next()) |member| {
                if (!std.mem.eql(u8, member, caller.login)) continue;
                if (caller.group_count == max_groups) return caller;
                caller.groups[caller.group_count] = number;
                caller.group_count += 1;
                break;
            }
        }
        return caller;
    }

    /// "ACCOUNT=uid:gid:login:home:group,group"
    pub fn encode(self: *const Caller, buffer: []u8) ![]const u8 {
        var writer: std.Io.Writer = .fixed(buffer);
        try writer.print(prefix ++ "{d}:{d}:{s}:{s}:", .{ self.uid, self.gid, self.login, self.host_home });
        for (self.supplementary(), 0..) |group, index| {
            if (index != 0) try writer.writeByte(',');
            try writer.print("{d}", .{group});
        }
        return writer.buffered();
    }

    /// Parse a field that `encode` wrote. The login and the home are slices of the field.
    pub fn parse(field: []const u8) !Caller {
        if (!std.mem.startsWith(u8, field, prefix)) return error.InvalidJobRequest;
        var fields = std.mem.splitScalar(u8, field[prefix.len..], ':');
        var caller: Caller = .{
            .uid = std.fmt.parseInt(u32, fields.next() orelse return error.InvalidJobRequest, 10) catch return error.InvalidJobRequest,
            .gid = std.fmt.parseInt(u32, fields.next() orelse return error.InvalidJobRequest, 10) catch return error.InvalidJobRequest,
            .login = fields.next() orelse return error.InvalidJobRequest,
            .host_home = fields.next() orelse return error.InvalidJobRequest,
        };
        const groups = fields.next() orelse return error.InvalidJobRequest;
        if (fields.next() != null) return error.InvalidJobRequest;
        if (caller.login.len != 0 and (!validLogin(caller.login) or caller.host_home.len < 2 or caller.host_home[0] != '/'))
            return error.InvalidJobRequest;
        if (caller.login.len == 0 and caller.host_home.len != 0) return error.InvalidJobRequest;
        if (groups.len != 0) {
            var numbers = std.mem.splitScalar(u8, groups, ',');
            while (numbers.next()) |number| {
                if (caller.group_count == max_groups) return error.InvalidJobRequest;
                caller.groups[caller.group_count] = std.fmt.parseInt(u32, number, 10) catch return error.InvalidJobRequest;
                caller.group_count += 1;
            }
        }
        return caller;
    }

    /// The guest account, or null when the host has no account for the user ID.
    pub fn account(self: *const Caller, allocator: std.mem.Allocator) !?Account {
        if (self.login.len == 0) return null;
        return .{
            .login = self.login,
            .host_home = try allocator.dupeSentinel(u8, self.host_home, 0),
            .guest_home = try std.fmt.allocPrintSentinel(allocator, "/Users/{s}", .{self.login}, 0),
            .uid = self.uid,
            .gid = self.gid,
        };
    }
};

test "caller round trip" {
    var caller: Caller = .{ .uid = 1000, .gid = 100, .login = "ross", .host_home = "/home/ross" };
    caller.groups[0] = 1;
    caller.groups[1] = 131;
    caller.group_count = 2;
    var buffer: [256]u8 = undefined;
    const field = try caller.encode(&buffer);
    try std.testing.expectEqualStrings("ACCOUNT=1000:100:ross:/home/ross:1,131", field);
    const parsed = try Caller.parse(field);
    try std.testing.expectEqual(@as(u32, 1000), parsed.uid);
    try std.testing.expectEqualStrings("ross", parsed.login);
    try std.testing.expectEqualSlices(u32, &.{ 1, 131 }, parsed.supplementary());
    const unknown = try Caller.parse("ACCOUNT=4242:4242:::");
    try std.testing.expectEqual(@as(usize, 0), unknown.login.len);
    try std.testing.expectError(error.InvalidJobRequest, Caller.parse("ACCOUNT=1:1:../x:/h:"));
    try std.testing.expectError(error.InvalidJobRequest, Caller.parse("ACCOUNT=1:1:a:/h:2:3"));
}
