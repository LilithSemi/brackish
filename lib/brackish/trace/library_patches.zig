//! Instruction patches for guest libraries. Each library file is scanned once,
//! and later mappings of the same file get the same patches.

const std = @import("std");
const linux = std.os.linux;

pub const Key = struct {
    device_major: u32,
    device_minor: u32,
    inode: u64,
    size: u64,
    modified_seconds: i64,
    modified_nanoseconds: u32,
    offset: u64,
    length: u64,
};

pub const Patch = struct {
    offset: u32,
    instruction: u32,
};

pub const Cache = struct {
    entries: std.AutoHashMapUnmanaged(Key, []const Patch) = .empty,

    pub fn deinit(self: *Cache, allocator: std.mem.Allocator) void {
        var values = self.entries.valueIterator();
        while (values.next()) |patches| allocator.free(patches.*);
        self.entries.deinit(allocator);
    }

    pub fn get(self: *const Cache, key: Key) ?[]const Patch {
        return self.entries.get(key);
    }

    /// The cache owns `patches` after a successful call.
    pub fn put(self: *Cache, allocator: std.mem.Allocator, key: Key, patches: []const Patch) !void {
        const entry = try self.entries.getOrPut(allocator, key);
        if (entry.found_existing) allocator.free(entry.value_ptr.*);
        entry.value_ptr.* = patches;
    }
};

/// The file behind descriptor `fd` of the guest process, or null when it is
/// not a regular file.
pub fn identify(pid: linux.pid_t, fd: usize, offset: usize, length: usize) ?Key {
    if (fd > std.math.maxInt(i32)) return null;
    var path: [64]u8 = undefined;
    const name = std.fmt.bufPrintSentinel(&path, "/proc/{d}/fd/{d}", .{ pid, fd }, 0) catch return null;
    var stat: linux.Statx = undefined;
    const mask: linux.STATX = .{ .TYPE = true, .INO = true, .SIZE = true, .MTIME = true };
    if (linux.errno(linux.statx(linux.AT.FDCWD, name, 0, mask, &stat)) != .SUCCESS) return null;
    if (stat.mode & linux.S.IFMT != linux.S.IFREG) return null;
    return .{
        .device_major = stat.dev_major,
        .device_minor = stat.dev_minor,
        .inode = stat.ino,
        .size = stat.size,
        .modified_seconds = stat.mtime.sec,
        .modified_nanoseconds = stat.mtime.nsec,
        .offset = offset,
        .length = length,
    };
}

test "a key gives back the patches stored for it" {
    const allocator = std.testing.allocator;
    var cache: Cache = .{};
    defer cache.deinit(allocator);
    const key: Key = .{ .device_major = 0, .device_minor = 1, .inode = 2, .size = 3, .modified_seconds = 4, .modified_nanoseconds = 5, .offset = 0, .length = 3 };
    try std.testing.expect(cache.get(key) == null);
    const patches = try allocator.dupe(Patch, &.{.{ .offset = 8, .instruction = 0xd503201f }});
    try cache.put(allocator, key, patches);
    try std.testing.expectEqualSlices(Patch, patches, cache.get(key).?);
    var other = key;
    other.offset = 0x4000;
    try std.testing.expect(cache.get(other) == null);
}

test "a regular file has an identity and a pipe has none" {
    var pipe: [2]i32 = undefined;
    try std.testing.expectEqual(.SUCCESS, linux.errno(linux.pipe2(&pipe, .{ .CLOEXEC = true })));
    defer for (pipe) |fd| {
        _ = linux.close(fd);
    };
    try std.testing.expect(identify(linux.getpid(), @intCast(pipe[0]), 0, 1) == null);
    const opened = linux.openat(linux.AT.FDCWD, "/proc/self/exe", .{ .CLOEXEC = true }, 0);
    try std.testing.expectEqual(.SUCCESS, linux.errno(opened));
    defer _ = linux.close(@intCast(opened));
    const key = identify(linux.getpid(), opened, 0x4000, 0x8000).?;
    try std.testing.expectEqual(@as(u64, 0x4000), key.offset);
    try std.testing.expect(key.size != 0);
}
