const std = @import("std");
const linux = std.os.linux;
const guest_launch = @import("guest_launch.zig");

pub fn removeImage(init: std.process.Init, name: []const u8) !void {
    const storage = @import("storage.zig");
    const path = try storage.imagePath(init, name);
    const lock = try storage.lockImages(init);
    defer _ = linux.close(lock);
    const dir = std.Io.Dir.openDirAbsolute(init.io, path, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound, error.NotDir, error.SymLinkLoop => return error.ImageNotFound,
        else => return err,
    };
    defer dir.close(init.io);
    var buffer: [linux.PATH_MAX]u8 = undefined;
    const size = try dir.realPath(init.io, &buffer);
    try storage.checkImageReferences(init, buffer[0..size]);
    const cwd = std.Io.Dir.cwd();
    cwd.deleteTree(init.io, path) catch |err| switch (err) {
        error.AccessDenied, error.PermissionDenied => {
            try cwd.setFilePermissions(init.io, path, .fromMode(0o700), .{ .follow_symlinks = false });
            try guest_launch.makeWorkspaceDirectoriesWritable(init, path);
            try cwd.deleteTree(init.io, path);
        },
        else => return err,
    };
}

pub fn importImage(init: std.process.Init, path: []const u8, name: []const u8) !void {
    try @import("import_image.zig").run(init, path, try @import("storage.zig").imagePath(init, name));
}

pub fn writeImageLine(io: std.Io, line: []const u8) !void {
    try std.Io.File.stdout().writeStreamingAll(io, line);
}
