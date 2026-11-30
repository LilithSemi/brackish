const std = @import("std");
const linux = std.os.linux;

pub const max_count = @sizeOf(linux.cpu_set_t) * 8;

pub const Topology = struct {
    logical: u32 = 1,
    physical: u32 = 1,

    pub fn detect() Topology {
        var mask: linux.cpu_set_t = undefined;
        if (linux.errno(linux.sched_getaffinity(0, @sizeOf(linux.cpu_set_t), &mask)) != .SUCCESS) return .{};
        var cores: std.StaticBitSet(max_count) = .empty;
        var result: Topology = .{ .logical = 0, .physical = 0 };
        for (std.mem.asBytes(&mask), 0..) |byte, i| {
            var remaining = byte;
            while (remaining != 0) {
                const index = i * 8 + @ctz(remaining);
                remaining &= remaining - 1;
                result.logical += 1;
                const core = firstSibling(index) orelse index;
                cores.set(core);
            }
        }
        result.physical = @intCast(cores.count());
        return if (result.logical != 0) result else .{};
    }
};

fn firstSibling(cpu: usize) ?usize {
    var name: [96]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&name, "/sys/devices/system/cpu/cpu{d}/topology/thread_siblings_list", .{cpu}, 0) catch return null;
    const opened = linux.openat(linux.AT.FDCWD, path, .{ .CLOEXEC = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return null;
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    var buffer: [32]u8 = undefined;
    const count = linux.read(fd, &buffer, buffer.len);
    if (linux.errno(count) != .SUCCESS or count == 0) return null;
    const text = buffer[0..count];
    const end = std.mem.indexOfAny(u8, text, "-,\n") orelse return null;
    const first = std.fmt.parseInt(usize, text[0..end], 10) catch return null;
    return if (first < max_count) first else null;
}
