const std = @import("std");
const linux = std.os.linux;

pub const system_state = "/var/run/brackish";
pub const system_socket = "/run/brackish.sock";

fn userDirectory(init: std.process.Init, variable: []const u8, fallback: []const u8) ![]const u8 {
    const allocator = init.arena.allocator();
    if (init.environ_map.get(variable)) |path| {
        if (std.fs.path.isAbsolute(path)) return std.fs.path.join(allocator, &.{ path, "brackish" });
    }
    const home = init.environ_map.get("HOME") orelse return error.MissingHomeDirectory;
    if (!std.fs.path.isAbsolute(home)) return error.InvalidHomeDirectory;
    return std.fs.path.join(allocator, &.{ home, fallback, "brackish" });
}

pub fn userOverlays(init: std.process.Init) ![]const u8 {
    return std.fs.path.join(init.arena.allocator(), &.{ try userDirectory(init, "XDG_CACHE_HOME", ".cache"), "overlays" });
}

pub fn state(init: std.process.Init) ![]const u8 {
    if (init.environ_map.get("BRACKISH_DAEMON_DIR")) |directory| {
        if (!std.fs.path.isAbsolute(directory)) return error.InvalidDaemonDirectory;
        return directory;
    }
    if (linux.geteuid() == 0) return system_state;
    return userDirectory(init, "XDG_CACHE_HOME", ".cache");
}

fn baseParent(init: std.process.Init) ![]const u8 {
    if (init.environ_map.get("BRACKISH_DAEMON_DIR") != null or linux.geteuid() == 0) return state(init);
    return userDirectory(init, "XDG_DATA_HOME", ".local/share");
}

pub fn validName(name: []const u8) bool {
    if (name.len == 0 or name.len > 64) return false;
    for (name) |ch| {
        if (!std.ascii.isAlphanumeric(ch) and ch != '-' and ch != '_') return false;
    }
    return true;
}

pub fn imageDirectory(init: std.process.Init) ![]const u8 {
    return std.fs.path.join(init.arena.allocator(), &.{ try baseParent(init), "images" });
}

pub fn imagePath(init: std.process.Init, name: []const u8) ![]const u8 {
    const allocator = init.arena.allocator();
    if (std.mem.eql(u8, name, "default"))
        return std.fs.path.join(allocator, &.{ try baseParent(init), "base" });
    if (!validName(name)) return error.InvalidImageName;
    return std.fs.path.join(allocator, &.{ try imageDirectory(init), name });
}

pub fn lockImages(init: std.process.Init) !linux.fd_t {
    const path = try state(init);
    _ = try std.Io.Dir.cwd().createDirPathStatus(init.io, path, .fromMode(0o700));
    const folder = try std.Io.Dir.openDirAbsolute(init.io, path, .{ .follow_symlinks = false });
    defer folder.close(init.io);
    const opened = linux.openat(folder.handle, "images.lock", .{ .CREAT = true, .CLOEXEC = true, .NOFOLLOW = true, .ACCMODE = .RDWR }, 0o600);
    if (linux.errno(opened) != .SUCCESS) return error.ImageLockUnavailable;
    const fd: linux.fd_t = @intCast(opened);
    errdefer _ = linux.close(fd);
    while (true) {
        switch (linux.errno(linux.flock(fd, 2))) {
            .SUCCESS => return fd,
            .INTR => continue,
            else => return error.ImageLockUnavailable,
        }
    }
}

pub fn readInstanceRoot(init: std.process.Init, dir: std.Io.Dir) ![]const u8 {
    const root = try dir.readFileAlloc(init.io, "base-path", init.arena.allocator(), .limited(linux.PATH_MAX - 1));
    if (!std.fs.path.isAbsolute(root) or std.mem.indexOfScalar(u8, root, 0) != null)
        return error.InvalidInstance;
    return root;
}

pub fn checkImageReferences(init: std.process.Init, image: []const u8) !void {
    const io = init.io;
    const paths = try std.fs.path.join(init.arena.allocator(), &.{ try state(init), "overlays", "instances" });
    const folder = std.Io.Dir.openDirAbsolute(io, paths, .{ .iterate = true, .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return,
        else => return err,
    };
    defer folder.close(io);
    var entries = folder.iterate();
    while (try entries.next(io)) |entry| {
        if (entry.kind != .directory or !validName(entry.name)) continue;
        const instance = folder.openDir(io, entry.name, .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => continue,
            else => return err,
        };
        defer instance.close(io);
        const root = readInstanceRoot(init, instance) catch |err| switch (err) {
            error.FileNotFound => continue,
            else => return err,
        };
        var buffer: [linux.PATH_MAX]u8 = undefined;
        const count = std.Io.Dir.realPathFileAbsolute(io, root, &buffer) catch |err| switch (err) {
            error.FileNotFound => continue,
            else => return err,
        };
        const resolved = buffer[0..count];
        if (std.mem.eql(u8, image, resolved) or (std.mem.startsWith(u8, resolved, image) and resolved[image.len] == '/'))
            return error.ImageInUse;
    }
}

pub fn listImages(init: std.process.Init, context: anytype, comptime emit: anytype) !void {
    const io = init.io;
    const default = try imagePath(init, "default");
    if (std.Io.Dir.openDirAbsolute(io, default, .{ .follow_symlinks = false })) |dir| {
        dir.close(io);
        const line = try std.fmt.allocPrint(init.arena.allocator(), "default\t{s}\n", .{default});
        try emit(context, line);
    } else |err| switch (err) {
        error.FileNotFound, error.NotDir, error.SymLinkLoop => {},
        else => return err,
    }

    const paths = try imageDirectory(init);
    const dir = std.Io.Dir.openDirAbsolute(io, paths, .{ .iterate = true, .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return,
        else => return err,
    };
    defer dir.close(io);
    var entries = dir.iterate();
    while (try entries.next(io)) |entry| {
        if (entry.kind != .directory or !validName(entry.name) or std.mem.eql(u8, entry.name, "default")) continue;
        const line = try std.fmt.allocPrint(init.arena.allocator(), "{s}\t{s}/{s}\n", .{ entry.name, paths, entry.name });
        try emit(context, line);
    }
}

pub fn socket(init: std.process.Init) ![:0]const u8 {
    if (init.environ_map.get("BRACKISH_DAEMON_DIR") == null and linux.geteuid() == 0) return system_socket;
    return std.fmt.allocPrintSentinel(init.arena.allocator(), "{s}/control.sock", .{try state(init)}, 0);
}
