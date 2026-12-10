const std = @import("std");
const linux = std.os.linux;

const arm = @import("builtin").cpu.arch == .aarch64;
pub const base = if (arm) 0x0000000fffffc000 else 0x00007fffffe00000;
const readonly_base = if (arm) 0x0000000fffff4000 else base;

/// Stack bytes below the installer frame that the caller can still use.
const live_stack_below = 64 * 1024;

/// Map the Darwin commpage. The x86_64 commpage is near the top of the
/// address space, where the host main stack can be. If `live_stack_top` is
/// set, the caller does not return above it. Then the installer can replace
/// stack pages that are above it or below the caller's live frames.
pub fn install(topology: @import("cpu.zig").Topology, live_stack_top: ?usize) !void {
    const page_size = std.heap.pageSize();
    const start = std.mem.alignBackward(usize, readonly_base, page_size);
    const end = std.mem.alignForward(usize, base + 0x1000, page_size);
    const address: [*]u8 = @ptrFromInt(start);
    var flags: linux.MAP = .{ .TYPE = .PRIVATE, .ANONYMOUS = true, .FIXED_NOREPLACE = true };
    var result = linux.mmap(address, end - start, .{ .READ = true, .WRITE = true }, flags, -1, 0);
    if (linux.errno(result) == .EXIST) {
        const top = live_stack_top orelse return error.CommpageAddressUnavailable;
        const live_bottom = @frameAddress() -| live_stack_below;
        if (start < top and end > live_bottom) return error.CommpageAddressUnavailable;
        flags.FIXED_NOREPLACE = false;
        flags.FIXED = true;
        result = linux.mmap(address, end - start, .{ .READ = true, .WRITE = true }, flags, -1, 0);
    }
    if (linux.errno(result) != .SUCCESS) return error.CommpageMapFailed;
    errdefer _ = linux.munmap(@ptrFromInt(result), end - start);
    if (result != start) return error.CommpageAddressUnavailable;

    // Darwin commpage layout from XNU's arm and i386 cpu_capabilities.h.
    // Keep optional CPU features and tracing disabled until implemented.
    const standard = address[base - start ..][0..0x1000];
    const readonly = address[readonly_base - start ..][0..0x1000];
    const shift: u8 = @intCast(@ctz(@import("GuestPages.zig").darwin_page));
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
        // Nanotime data: ns = (tsc * scale) >> 32. The tracer gives a TSC
        // of two counts per CLOCK_MONOTONIC nanosecond.
        std.mem.writeInt(u32, standard[0x58..][0..4], timestamp_scale, .little);
        std.mem.writeInt(u32, standard[0x68..][0..4], 1, .little);
    }
    if (arm) publishTime(standard);
    if (@import("process.zig").bootTimeMicros()) |boot_time| {
        if (boot_time > 0) {
            // _COMM_PAGE_BOOTTIME_USEC. LibSystem reads this twice around
            // gettimeofday for CLOCK_MONOTONIC, falling back to sysctl when zero.
            const offset = if (arm) 0xa0 else 0xc8;
            std.mem.writeInt(u64, standard[offset..][0..8], @intCast(boot_time), .little);
            if (arm) std.mem.writeInt(u64, readonly[offset..][0..8], @intCast(boot_time), .little);
        }
    }
    if (arm) {
        const gate = @import("syscall_gate.zig");
        gate.install(@ptrCast(&standard[gate.commpage_offset]));
    }
    if (linux.errno(linux.mprotect(address, end - start, .{ .READ = true })) != .SUCCESS)
        return error.CommpageProtectFailed;
    // Make rdtsc fault, so that the tracer can supply the guest timebase.
    if (!arm and linux.errno(linux.prctl(pr_set_tsc, pr_tsc_sigsegv, 0, 0, 0)) != .SUCCESS)
        return error.TimestampTrapFailed;
}

/// Let arm64 guests read Mach time and the time of day without a trap. Mach time is
/// the generic timer count, CNTVCT_EL0, which Linux lets user space read.
fn publishTime(standard: *[0x1000]u8) void {
    std.mem.writeInt(u64, standard[0x88..][0..8], 0, .little); // _COMM_PAGE_TIMEBASE_OFFSET
    standard[0x90] = 1; // _COMM_PAGE_USER_TIMEBASE: USER_TIMEBASE_SPEC
    std.mem.writeInt(u64, standard[0x98..][0..8], 0, .little); // _COMM_PAGE_CONT_TIMEBASE

    // _COMM_PAGE_NEWTIMEOFDAY_DATA. LibSystem adds scale * delta as a 64.64 fraction of a
    // second and falls back to a syscall when delta reaches Ticks_per_sec. A maximum
    // Ticks_per_sec keeps one sample valid for the life of the process.
    var wall: linux.timespec = undefined;
    const tick = counter();
    if (linux.errno(linux.clock_gettime(.REALTIME, &wall)) != .SUCCESS) return;
    const fraction: u64 = @intCast((@as(u128, @intCast(wall.nsec)) << 64) / std.time.ns_per_s);
    const scale: u64 = @intCast((@as(u128, 1) << 64) / counterFrequency());
    const data = [5]u64{ tick, @intCast(wall.sec), fraction, scale, std.math.maxInt(u64) };
    for (data, 0..) |value, index| std.mem.writeInt(u64, standard[0x120 + index * 8 ..][0..8], value, .little);
}

/// The arm64 generic timer count, which is guest Mach time.
pub fn counter() u64 {
    if (!arm) return 0;
    return asm volatile ("isb\n mrs %[count], cntvct_el0"
        : [count] "=r" (-> u64),
    );
}

/// Generic timer counts per second.
pub fn counterFrequency() u64 {
    if (!arm) return std.time.ns_per_s;
    return asm volatile ("mrs %[frequency], cntfrq_el0"
        : [frequency] "=r" (-> u64),
    );
}

/// The guest Mach timebase as numer / denom nanoseconds per tick.
pub fn machTimebase() [2]u32 {
    if (!arm) return .{ 1, 1 }; // x86_64 guests count nanoseconds.
    const frequency = counterFrequency();
    const divisor = std.math.gcd(std.time.ns_per_s, frequency);
    return .{ @intCast(std.time.ns_per_s / divisor), @intCast(frequency / divisor) };
}

/// Guest Mach time now.
pub fn machNow() u64 {
    return if (arm) counter() else monotonicNanoseconds();
}

/// Convert a Mach time span to nanoseconds.
pub fn machToNanoseconds(ticks: u64) u64 {
    if (!arm) return ticks;
    return @intCast(@min(std.math.maxInt(u64), @as(u128, ticks) * std.time.ns_per_s / counterFrequency()));
}

/// Convert a nanosecond span to Mach time.
pub fn nanosecondsToMach(nanoseconds: u64) u64 {
    if (!arm) return nanoseconds;
    return @intCast(@min(std.math.maxInt(u64), @as(u128, nanoseconds) * counterFrequency() / std.time.ns_per_s));
}

/// Convert an absolute guest Mach time to CLOCK_MONOTONIC nanoseconds.
pub fn machToMonotonic(deadline: u64) u64 {
    if (!arm) return deadline;
    const now_ticks = counter();
    const now = monotonicNanoseconds();
    return if (deadline >= now_ticks)
        now +| machToNanoseconds(deadline - now_ticks)
    else
        now -| machToNanoseconds(now_ticks - deadline);
}

/// Convert CLOCK_MONOTONIC nanoseconds to an absolute guest Mach time.
pub fn monotonicToMach(nanoseconds: u64) u64 {
    if (!arm) return nanoseconds;
    const now_ticks = counter();
    const now = monotonicNanoseconds();
    return if (nanoseconds >= now)
        now_ticks +| nanosecondsToMach(nanoseconds - now)
    else
        now_ticks -| nanosecondsToMach(now - nanoseconds);
}

fn monotonicNanoseconds() u64 {
    var now: linux.timespec = undefined;
    if (linux.errno(linux.clock_gettime(.MONOTONIC, &now)) != .SUCCESS) return 0;
    return @intCast(now.sec * std.time.ns_per_s + now.nsec);
}

/// The rdtsc trap stays set after execve. Host code that a guest executes,
/// such as the guest exec handoff, must enable rdtsc before it reads a clock.
pub fn enableTimestampCounter() void {
    if (!arm) _ = linux.prctl(pr_set_tsc, pr_tsc_enable, 0, 0, 0);
}

/// The emulated x86_64 TSC counts at this rate per nanosecond.
pub const timestamp_counts_per_ns = 2;
const timestamp_scale: u32 = (1 << 32) / timestamp_counts_per_ns;
const pr_set_tsc = 26;
const pr_tsc_enable = 1;
const pr_tsc_sigsegv = 2;

test "commpage replaces a stale mapping only outside the live stack and publishes the timebase" {
    const page_size = std.heap.pageSize();
    const start = std.mem.alignBackward(usize, readonly_base, page_size);
    const end = std.mem.alignForward(usize, base + 0x1000, page_size);
    // The stale mapping must not cover this test's own frames.
    const frame = @frameAddress();
    if (frame + 1024 * 1024 > start and frame < end + 1024 * 1024) return error.SkipZigTest;
    const pid = linux.fork();
    if (linux.errno(pid) != .SUCCESS) return error.ForkFailed;
    if (pid == 0) {
        const stale = linux.mmap(@ptrFromInt(start), end - start, .{ .READ = true, .WRITE = true }, .{
            .TYPE = .PRIVATE,
            .ANONYMOUS = true,
            .FIXED = true,
        }, -1, 0);
        if (stale != start) linux.exit(1);
        const topology: @import("cpu.zig").Topology = .{};
        if (install(topology, null)) |_| linux.exit(2) else |err| if (err != error.CommpageAddressUnavailable) linux.exit(3);
        // Live frames below the commpage extend up to a caller above it.
        if (frame < start) {
            if (install(topology, end)) |_| linux.exit(4) else |err| if (err != error.CommpageAddressUnavailable) linux.exit(5);
        }
        install(topology, start) catch linux.exit(6);
        const version: *const u16 = @ptrFromInt(base + 0x1e);
        if (version.* != (if (arm) 3 else 14)) linux.exit(7);
        if (arm) {
            const user_timebase: *const u8 = @ptrFromInt(base + 0x90);
            const timestamp: *const u64 = @ptrFromInt(base + 0x120);
            const per_second: *const u64 = @ptrFromInt(base + 0x140);
            if (user_timebase.* != 1 or timestamp.* == 0 or timestamp.* > counter() or per_second.* != std.math.maxInt(u64)) linux.exit(10);
        }
        if (!arm) {
            const scale: *const u32 = @ptrFromInt(base + 0x58);
            const generation: *const u32 = @ptrFromInt(base + 0x68);
            if (scale.* != 1 << 31 or generation.* != 1) linux.exit(8);
            var mode: u32 = 0;
            _ = linux.prctl(25, @intFromPtr(&mode), 0, 0, 0); // PR_GET_TSC
            if (mode != pr_tsc_sigsegv) linux.exit(9);
            enableTimestampCounter();
        }
        linux.exit(0);
    }
    var status: i32 = undefined;
    while (linux.errno(linux.waitpid(@intCast(pid), &status, 0)) == .INTR) {}
    try std.testing.expectEqual(@as(i32, 0), status);
}
