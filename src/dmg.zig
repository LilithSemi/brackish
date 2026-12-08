//! `brackish dmg attach|detach`: runs hdiutil in the guest on a host disk image.

const std = @import("std");
const brackish = @import("brackish");
const daemon = @import("daemon.zig");
const storage = @import("storage.zig");

const images = "/private/var/run/brackish/images/";

pub fn run(init: std.process.Init, args: []const [:0]const u8) !u8 {
    if (args.len != 3 or !storage.validName(args[1])) return error.InvalidRequest;
    const allocator = init.arena.allocator();
    if (std.mem.eql(u8, args[0], "detach"))
        return daemon.runClient(init, &.{ "exec", args[1], "/usr/bin/hdiutil", "detach", args[2] });
    if (!std.mem.eql(u8, args[0], "attach")) return error.InvalidRequest;

    const source = try std.Io.Dir.cwd().realPathFileAlloc(init.io, args[2], allocator);
    var name_buffer: [128]u8 = undefined;
    const destination = try std.fmt.allocPrintSentinel(allocator, "{s}{s}", .{ images, guestName(std.fs.path.basename(source), &name_buffer) }, 0);
    const spec: brackish.VolumeSpec = .{ .source = source, .destination = destination, .read_only = true };
    var text: [std.os.linux.PATH_MAX * 2 + 8]u8 = undefined;
    _ = brackish.VolumeSpec.parse(spec.format(&text) catch return error.InvalidVolume) catch return error.InvalidVolume;
    const code = try daemon.runMountRequest(init, args[1], spec, true);
    if (code != 0) return code;
    return daemon.runClient(init, &.{ "exec", args[1], "/usr/bin/hdiutil", "attach", destination });
}

/// The file name in the guest. Characters that a volume spec or a shell treats in a special way become `_`.
fn guestName(name: []const u8, buffer: []u8) []const u8 {
    const length = @min(name.len, buffer.len);
    for (name[0..length], buffer[0..length]) |ch, *out| {
        out.* = if (std.ascii.isAlphanumeric(ch) or ch == '.' or ch == '-' or ch == '_' or ch == ' ') ch else '_';
    }
    if (length == 0) return "image.dmg";
    if (buffer[0] == '.') buffer[0] = '_';
    return buffer[0..length];
}
