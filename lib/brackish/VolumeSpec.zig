//! A guest volume: a host path or a named volume mounted at a guest path.

const std = @import("std");
const linux = std.os.linux;

const VolumeSpec = @This();

/// An absolute host path or a volume name.
source: []const u8,
destination: []const u8,
read_only: bool,

pub fn validName(name: []const u8) bool {
    if (name.len == 0 or name.len > 64) return false;
    for (name) |ch| {
        if (!std.ascii.isAlphanumeric(ch) and ch != '-' and ch != '_') return false;
    }
    return true;
}

pub fn isPath(self: VolumeSpec) bool {
    return self.source[0] == '/';
}

/// A guest path that is absolute, is not the root and has no `.` or `..` component.
pub fn validDestination(path: []const u8) bool {
    if (path.len < 2 or path.len >= linux.PATH_MAX or path[0] != '/') return false;
    if (std.mem.findAny(u8, path, &.{ 0, '\n', ':' }) != null) return false;
    var parts = std.mem.splitScalar(u8, path, '/');
    var named = false;
    while (parts.next()) |part| {
        if (std.mem.eql(u8, part, "..") or std.mem.eql(u8, part, ".")) return false;
        if (part.len != 0) named = true;
    }
    return named;
}

fn validPath(path: []const u8) bool {
    return path.len < linux.PATH_MAX and std.mem.findAny(u8, path, &.{ 0, '\n', ':' }) == null;
}

/// Reads `SRC:DST[:ro|:rw]` or a lone volume name. The saved line is `SRC:DST:MODE`.
pub fn parse(text: []const u8) error{InvalidVolume}!VolumeSpec {
    var parts = std.mem.splitScalar(u8, text, ':');
    const source = parts.first();
    const destination = parts.next();
    const mode = parts.next();
    if (parts.next() != null) return error.InvalidVolume;
    if (source.len == 0) return error.InvalidVolume;
    if (source[0] == '/') {
        if (!validPath(source)) return error.InvalidVolume;
    } else if (!validName(source)) return error.InvalidVolume;
    const read_only = if (mode) |value|
        if (std.mem.eql(u8, value, "ro")) true else if (std.mem.eql(u8, value, "rw")) false else return error.InvalidVolume
    else
        false;
    if (destination) |value| {
        if (!validDestination(value)) return error.InvalidVolume;
        return .{ .source = source, .destination = value, .read_only = read_only };
    }
    if (source[0] == '/') return error.InvalidVolume;
    return .{ .source = source, .destination = "", .read_only = false };
}

/// True for a lone volume name that has no destination yet.
pub fn needsDefault(self: VolumeSpec) bool {
    return self.destination.len == 0;
}

/// The saved line for this volume. A lone volume name gets `/Volumes/NAME`.
pub fn format(self: VolumeSpec, buffer: []u8) error{InvalidVolume}![]const u8 {
    const mode = if (self.read_only) "ro" else "rw";
    const written = if (self.needsDefault())
        std.fmt.bufPrint(buffer, "{s}:/Volumes/{s}:{s}", .{ self.source, self.source, mode })
    else
        std.fmt.bufPrint(buffer, "{s}:{s}:{s}", .{ self.source, self.destination, mode });
    return written catch error.InvalidVolume;
}

test "a host path with a destination and a mode" {
    const spec = try parse("/srv/data:/Volumes/data:ro");
    try std.testing.expectEqualStrings("/srv/data", spec.source);
    try std.testing.expectEqualStrings("/Volumes/data", spec.destination);
    try std.testing.expect(spec.read_only);
    try std.testing.expect(spec.isPath());
}

test "the mode defaults to rw" {
    const spec = try parse("/srv/data:/Volumes/data");
    try std.testing.expect(!spec.read_only);
    try std.testing.expect(!(try parse("/srv/data:/Volumes/data:rw")).read_only);
}

test "a volume name with a destination" {
    const spec = try parse("cache:/var/cache:rw");
    try std.testing.expect(!spec.isPath());
    try std.testing.expectEqualStrings("cache", spec.source);
}

test "a lone volume name mounts below /Volumes" {
    const spec = try parse("cache");
    try std.testing.expect(spec.needsDefault());
    var buffer: [128]u8 = undefined;
    try std.testing.expectEqualStrings("cache:/Volumes/cache:rw", try spec.format(&buffer));
}

test "the saved line parses back to the same volume" {
    var buffer: [128]u8 = undefined;
    const line = try (try parse("/srv/data:/Volumes/data:ro")).format(&buffer);
    try std.testing.expectEqualStrings("/srv/data:/Volumes/data:ro", line);
    const again = try parse(line);
    try std.testing.expectEqualStrings("/Volumes/data", again.destination);
    try std.testing.expect(again.read_only);
}

test "bad volumes are refused" {
    const bad = [_][]const u8{
        "",
        "/srv/data",
        "relative/dir:/Volumes/x",
        "cache:Volumes/x",
        "cache:/",
        "cache://",
        "cache:/a/../b",
        "cache:/..",
        "cache:/a/./b",
        "cache:/Volumes/x:ro:extra",
        "cache:/Volumes/x:readonly",
        "bad name:/Volumes/x",
        "/srv/data:/Volumes/x\x00y",
    };
    for (bad) |text| try std.testing.expectError(error.InvalidVolume, parse(text));
}
