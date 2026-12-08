const std = @import("std");
const linux = std.os.linux;
const Cgroup = @import("Cgroup.zig");

// Darwin vm_statistics64, including the REV3 fields.
pub const VmStatistics = extern struct {
    free: u32 = 0,
    active: u32 = 0,
    inactive: u32 = 0,
    wired: u32 = 0,
    zero_fill: u64 = 0,
    reactivations: u64 = 0,
    pageins: u64 = 0,
    pageouts: u64 = 0,
    faults: u64 = 0,
    cow_faults: u64 = 0,
    lookups: u64 = 0,
    hits: u64 = 0,
    purges: u64 = 0,
    purgeable: u32 = 0,
    speculative: u32 = 0,
    decompressions: u64 = 0,
    compressions: u64 = 0,
    swapins: u64 = 0,
    swapouts: u64 = 0,
    compressor_pages: u32 = 0,
    throttled: u32 = 0,
    external: u32 = 0,
    internal: u32 = 0,
    uncompressed_pages: u64 = 0,
    swapped: u64 = 0,
    tag_storage: [11]u64 = @splat(0),
};

pub fn vmStatistics() ?VmStatistics {
    const opened = linux.openat(linux.AT.FDCWD, "/proc/vmstat", .{ .CLOEXEC = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return null;
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    var buffer: [16384]u8 = undefined;
    var length: usize = 0;
    while (length < buffer.len) {
        const count = linux.read(fd, buffer[length..].ptr, buffer.len - length);
        switch (linux.errno(count)) {
            .INTR => continue,
            .SUCCESS => {},
            else => return null,
        }
        if (count == 0) break;
        length += count;
    }

    var stats: VmStatistics = .{};
    var shared: u32 = 0;
    var lines = std.mem.splitScalar(u8, buffer[0..length], '\n');
    while (lines.next()) |line| {
        const separator = std.mem.indexOfScalar(u8, line, ' ') orelse continue;
        const key = line[0..separator];
        const value = std.fmt.parseInt(u64, line[separator + 1 ..], 10) catch continue;
        const pages: u32 = @intCast(@min(value, std.math.maxInt(u32)));
        if (std.mem.eql(u8, key, "nr_free_pages")) stats.free = pages;
        if (std.mem.eql(u8, key, "nr_active_anon") or std.mem.eql(u8, key, "nr_active_file")) stats.active +|= pages;
        if (std.mem.eql(u8, key, "nr_inactive_anon") or std.mem.eql(u8, key, "nr_inactive_file")) stats.inactive +|= pages;
        if (std.mem.eql(u8, key, "nr_mlock")) stats.wired = pages;
        if (std.mem.eql(u8, key, "pgactivate")) stats.reactivations = value;
        if (std.mem.eql(u8, key, "pgfault")) stats.faults = value;
        if (std.mem.eql(u8, key, "pswpin")) stats.swapins = value;
        if (std.mem.eql(u8, key, "pswpout")) stats.swapouts = value;
        if (std.mem.eql(u8, key, "nr_anon_pages")) stats.internal = pages;
        if (std.mem.eql(u8, key, "nr_file_pages")) stats.external = pages;
        if (std.mem.eql(u8, key, "nr_shmem")) shared = pages;
    }
    stats.external -|= shared;
    stats.internal +|= shared;
    if (Cgroup.ownMemoryLimit()) |limit| {
        if (Cgroup.ownMemoryCurrent()) |current| {
            const room: u64 = (limit -| current) / std.heap.pageSize();
            stats.free = @intCast(@min(stats.free, room));
        }
    }
    return stats;
}
