const std = @import("std");
const linux = std.os.linux;

const arm = @import("builtin").cpu.arch == .aarch64;
const base = if (arm) 0x0000000fffffc000 else 0x00007fffffe00000;
const readonly_base = if (arm) 0x0000000fffff4000 else base;

pub fn install(topology: @import("cpu.zig").Topology) !void {
    const page_size = std.heap.pageSize();
    const start = std.mem.alignBackward(usize, readonly_base, page_size);
    const end = std.mem.alignForward(usize, base + 0x1000, page_size);
    const address: [*]u8 = @ptrFromInt(start);
    const result = linux.mmap(address, end - start, .{ .READ = true, .WRITE = true }, .{
        .TYPE = .PRIVATE,
        .ANONYMOUS = true,
        .FIXED_NOREPLACE = true,
    }, -1, 0);
    if (linux.errno(result) != .SUCCESS) return error.CommpageMapFailed;
    errdefer _ = linux.munmap(@ptrFromInt(result), end - start);
    if (result != start) return error.CommpageAddressUnavailable;

    // Darwin commpage layout from XNU's arm and i386 cpu_capabilities.h.
    // Keep optional CPU features and tracing disabled until implemented.
    const standard = address[base - start ..][0..0x1000];
    const readonly = address[readonly_base - start ..][0..0x1000];
    const shift: u8 = @intCast(@ctz(page_size));
    std.mem.writeInt(u16, standard[0x1e..][0..2], if (arm) 3 else 14, .little);
    std.mem.writeInt(u16, standard[0x26..][0..2], 64, .little);
    const logical: u8 = @intCast(@min(topology.logical, std.math.maxInt(u8)));
    const physical: u8 = @intCast(@min(topology.physical, std.math.maxInt(u8)));
    standard[0x22] = logical;
    standard[0x34..0x37].* = .{ logical, physical, logical };
    if (arm) {
        standard[0x25] = shift;
        standard[0x37] = shift;
        readonly[0x25] = shift;
        readonly[0x37] = shift;
    } else {
        standard[0x4d] = shift;
        standard[0x4e] = shift;
    }
    if (@import("process.zig").bootTimeMicros()) |boot_time| {
        if (boot_time > 0) {
            // _COMM_PAGE_BOOTTIME_USEC. LibSystem reads this twice around
            // gettimeofday for CLOCK_MONOTONIC, falling back to sysctl when zero.
            const offset = if (arm) 0xa0 else 0xc8;
            std.mem.writeInt(u64, standard[offset..][0..8], @intCast(boot_time), .little);
            if (arm) std.mem.writeInt(u64, readonly[offset..][0..8], @intCast(boot_time), .little);
        }
    }
    if (linux.errno(linux.mprotect(address, end - start, .{ .READ = true })) != .SUCCESS)
        return error.CommpageProtectFailed;
}
