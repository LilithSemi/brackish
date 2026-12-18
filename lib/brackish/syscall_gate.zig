//! A gate page and a plain descriptor map for arm64 guests. A guest library
//! can run a few syscalls at the gate without a tracer stop when the seccomp
//! filter allows them. The tracer keeps the map of descriptors that are safe
//! for those calls.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const guest_memory = @import("trace/guest_memory.zig");
const commpage = @import("commpage.zig");
pub const Area = @import("mach_server/Area.zig");

/// Read and execute page that holds `svc #0` and `ret`.
pub const gate_base: usize = 0x0000000ffff00000;
/// Read and write page, bit n is descriptor n.
pub const bitmap_base: usize = 0x0000000ffff10000;
pub const region_size: usize = 64 * 1024;
/// The program counter that seccomp reports after `svc #0` at `gate_base`.
pub const gate_return: usize = gate_base + 4;
/// Offset of a u64 in the commpage. It is `gate_base` when the gate is installed, else 0.
pub const commpage_offset: usize = 0xff0;
/// Offset of a u32 in the commpage. It is the name of the task clock port, or 0 when the task has none.
pub const clock_port_offset: usize = 0xff8;
pub const descriptor_limit: usize = region_size * 8;

/// read, write, pread64, pwrite64, lseek, restart_syscall, rt_sigprocmask, gettimeofday, clock_gettime
/// A timed futex wait that the tracer interrupts restarts through restart_syscall.
/// It only continues the interrupted call of the same thread, so it adds no access.
/// gettid is not in the list. The descriptor notification filter uses it as its trigger call.
pub const allowed = [_]u32{ 63, 64, 67, 68, 62, 128, 135, 169, 113 };

const svc_zero: u32 = 0xd4000001;
const ret: u32 = 0xd65f03c0;

/// Map the gate and the map. The commpage slot stays 0 after a failure.
pub fn install(slot: *align(1) u64) void {
    slot.* = 0;
    const flags: linux.MAP = .{ .TYPE = .PRIVATE, .ANONYMOUS = true, .FIXED_NOREPLACE = true };
    const gate = linux.mmap(@ptrFromInt(gate_base), region_size, .{ .READ = true, .WRITE = true }, flags, -1, 0);
    if (linux.errno(gate) != .SUCCESS or gate != gate_base) return;
    const bitmap = linux.mmap(@ptrFromInt(bitmap_base), region_size, .{ .READ = true, .WRITE = true }, flags, -1, 0);
    if (linux.errno(bitmap) != .SUCCESS or bitmap != bitmap_base) {
        _ = linux.munmap(@ptrFromInt(gate_base), region_size);
        if (linux.errno(bitmap) == .SUCCESS) _ = linux.munmap(@ptrFromInt(bitmap), region_size);
        return;
    }
    const code: [*]align(4) u32 = @ptrFromInt(gate_base);
    code[0] = svc_zero;
    code[1] = ret;
    if (linux.errno(linux.mprotect(@ptrFromInt(gate_base), region_size, .{ .READ = true, .EXEC = true })) != .SUCCESS) {
        _ = linux.munmap(@ptrFromInt(gate_base), region_size);
        _ = linux.munmap(@ptrFromInt(bitmap_base), region_size);
        return;
    }
    // The areas are optional. Without them the registration trap fails and threads use the trap path.
    const areas = linux.mmap(@ptrFromInt(Area.base), Area.count * Area.size, .{ .READ = true, .WRITE = true }, flags, -1, 0);
    if (linux.errno(areas) == .SUCCESS and areas != Area.base) _ = linux.munmap(@ptrFromInt(areas), Area.count * Area.size);
    slot.* = gate_base;
}

/// True when the guest has the gate page installed.
pub fn installed(pid: linux.pid_t) bool {
    var slot: [8]u8 = undefined;
    if (!guest_memory.readGuest(pid, commpage.base + commpage_offset, &slot)) return false;
    return std.mem.readInt(u64, &slot, .little) == gate_base;
}

/// Write the clock port name to the read-only commpage slot. A guest without a gate is ignored.
pub fn publishClockPort(pid: linux.pid_t, name: u32) void {
    if (comptime builtin.cpu.arch != .aarch64) return;
    if (!installed(pid)) return;
    var bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &bytes, name, .little);
    _ = guest_memory.writeGuestForced(pid, commpage.base + clock_port_offset, &bytes);
}

/// Set or clear the plain bit of one guest descriptor. Descriptors at or above
/// `descriptor_limit`, unreadable guests and guests without a gate are ignored.
pub fn markPlain(pid: linux.pid_t, fd: usize, plain: bool) void {
    if (comptime builtin.cpu.arch != .aarch64) return;
    if (fd >= descriptor_limit) return;
    if (!installed(pid)) return;
    const address = bitmap_base + fd / 8;
    var byte: [1]u8 = undefined;
    if (!guest_memory.readGuest(pid, address, &byte)) return;
    const bit: u8 = @as(u8, 1) << @intCast(fd % 8);
    byte[0] = if (plain) byte[0] | bit else byte[0] & ~bit;
    _ = guest_memory.writeGuest(pid, address, &byte);
}

pub const Instruction = extern struct { code: u16, yes: u8 = 0, no: u8 = 0, value: u32 };

const load_word = 0x20;
const jump_always = 0x05;
const jump_equal = 0x15;
const jump_at_least = 0x35;
const return_constant = 0x06;
const nr_offset = @offsetOf(linux.SECCOMP.data, "nr");
const ip_offset = @offsetOf(linux.SECCOMP.data, "instruction_pointer");
const args_offset = @offsetOf(linux.SECCOMP.data, "arg0");

const sys_fcntl = 25;
const sys_futex = 98;
const sys_statx = 291;
const at_empty_path = 0x1000;
/// F_GETFD and F_GETFL. F_SETFD stays with the tracer, which keeps guarded descriptors.
const fcntl_commands = [_]u32{ 1, 3 };
/// FUTEX_WAIT_PRIVATE, FUTEX_WAKE_PRIVATE, FUTEX_WAIT, FUTEX_WAKE and FUTEX_WAIT_BITSET.
/// The shared forms serve the wake memfd that the tracer maps in each task.
const futex_operations = [_]u32{ 128, 129, 0, 1, 9 };

const dispatch_at = 5 + allowed.len;
const statx_at = dispatch_at + 4;
const statx_checks_at = statx_at + 4;
const fcntl_at = statx_checks_at + 8;
const futex_at = fcntl_at + 3 + fcntl_commands.len;
const allow_at = futex_at + 3 + futex_operations.len;
const base_at = allow_at + 1;

pub const filter_length = base_at + 8;

fn argument(index: usize, high: bool) u32 {
    return @intCast(args_offset + index * 8 + @as(usize, @intFromBool(high)) * 4);
}

fn equal(at: usize, value: u32, yes: usize, no: usize) Instruction {
    return .{ .code = jump_equal, .yes = @intCast(yes - at - 1), .no = @intCast(no - at - 1), .value = value };
}

fn atLeast(at: usize, value: u32, yes: usize, no: usize) Instruction {
    return .{ .code = jump_at_least, .yes = @intCast(yes - at - 1), .no = @intCast(no - at - 1), .value = value };
}

/// Allow the call when argument 1 is one of `commands`, else leave it to the tracer.
fn checkCommands(program: []Instruction, at: usize, comptime commands: []const u32) void {
    program[at] = .{ .code = load_word, .value = argument(1, true) };
    program[at + 1] = equal(at + 1, 0, at + 2, base_at);
    program[at + 2] = .{ .code = load_word, .value = argument(1, false) };
    for (commands, 0..) |command, index| {
        const next = at + 3 + index;
        program[next] = equal(next, command, allow_at, if (index == commands.len - 1) base_at else next + 1);
    }
}

/// The filter allows `allowed` at the gate and stops every other syscall.
/// statx at the gate takes a descriptor from 0 to INT_MAX, a null path and AT_EMPTY_PATH.
/// fcntl at the gate takes the commands in `fcntl_commands`.
/// futex at the gate takes the operations in `futex_operations`.
/// `notify_number` with `marker` in argument 2 is the one syscall that the notification filter decides.
/// A Darwin trap keeps the x8 of its caller, so x8 can hold `notify_number` by chance. Without the marker the call stops in the tracer.
pub fn filter(comptime notify_number: u32, comptime marker: u64) [filter_length]Instruction {
    var program: [filter_length]Instruction = undefined;
    program[0] = .{ .code = load_word, .value = ip_offset };
    program[1] = equal(1, @truncate(gate_return), 2, base_at);
    program[2] = .{ .code = load_word, .value = ip_offset + 4 };
    program[3] = equal(3, @truncate(gate_return >> 32), 4, base_at);
    program[4] = .{ .code = load_word, .value = nr_offset };
    for (allowed, 0..) |number, index| program[5 + index] = equal(5 + index, number, allow_at, 6 + index);
    program[dispatch_at] = equal(dispatch_at, sys_statx, statx_at, dispatch_at + 1);
    program[dispatch_at + 1] = equal(dispatch_at + 1, sys_fcntl, fcntl_at, dispatch_at + 2);
    program[dispatch_at + 2] = equal(dispatch_at + 2, sys_futex, futex_at, dispatch_at + 3);
    program[dispatch_at + 3] = .{ .code = jump_always, .value = @intCast(base_at - dispatch_at - 4) };
    program[statx_at] = .{ .code = load_word, .value = argument(0, true) };
    program[statx_at + 1] = equal(statx_at + 1, 0, statx_at + 2, base_at);
    program[statx_at + 2] = .{ .code = load_word, .value = argument(0, false) };
    program[statx_at + 3] = atLeast(statx_at + 3, 0x80000000, base_at, statx_checks_at);
    const statx_checks = [_]struct { index: usize, high: bool, value: u32 }{
        .{ .index = 1, .high = false, .value = 0 },
        .{ .index = 1, .high = true, .value = 0 },
        .{ .index = 2, .high = false, .value = at_empty_path },
        .{ .index = 2, .high = true, .value = 0 },
    };
    for (statx_checks, 0..) |check, step| {
        const at = statx_checks_at + step * 2;
        program[at] = .{ .code = load_word, .value = argument(check.index, check.high) };
        program[at + 1] = equal(at + 1, check.value, if (step == statx_checks.len - 1) allow_at else at + 2, base_at);
    }
    checkCommands(&program, fcntl_at, &fcntl_commands);
    checkCommands(&program, futex_at, &futex_operations);
    program[allow_at] = .{ .code = return_constant, .value = linux.SECCOMP.RET.ALLOW };
    program[base_at] = .{ .code = load_word, .value = nr_offset };
    program[base_at + 1] = equal(base_at + 1, notify_number, base_at + 2, base_at + 7);
    program[base_at + 2] = .{ .code = load_word, .value = argument(2, false) };
    program[base_at + 3] = equal(base_at + 3, @truncate(marker), base_at + 4, base_at + 7);
    program[base_at + 4] = .{ .code = load_word, .value = argument(2, true) };
    program[base_at + 5] = equal(base_at + 5, @truncate(marker >> 32), base_at + 6, base_at + 7);
    program[base_at + 6] = .{ .code = return_constant, .value = linux.SECCOMP.RET.ALLOW };
    program[base_at + 7] = .{ .code = return_constant, .value = linux.SECCOMP.RET.TRACE };
    return program;
}

// The shim imports this file, so it cannot import descriptor_notification.zig. The tracer passes the real marker.
const test_marker: u64 = 0x5a17_c0de_9b3e_4d21;

fn run(program: []const Instruction, number: u32, pc: u64) u32 {
    return runWith(program, number, pc, .{ 0, 0, 0, 0, 0, 0 });
}

fn runWith(program: []const Instruction, number: u32, pc: u64, arguments: [6]u64) u32 {
    var data: linux.SECCOMP.data = std.mem.zeroes(linux.SECCOMP.data);
    data.nr = @intCast(number);
    data.instruction_pointer = pc;
    data.arg0 = arguments[0];
    data.arg1 = arguments[1];
    data.arg2 = arguments[2];
    data.arg3 = arguments[3];
    data.arg4 = arguments[4];
    data.arg5 = arguments[5];
    const bytes = std.mem.asBytes(&data);
    var accumulator: u32 = 0;
    var index: usize = 0;
    while (true) {
        const instruction = program[index];
        index += 1;
        switch (instruction.code) {
            load_word => accumulator = std.mem.readInt(u32, bytes[instruction.value..][0..4], .little),
            jump_always => index += instruction.value,
            jump_equal => index += if (accumulator == instruction.value) instruction.yes else instruction.no,
            jump_at_least => index += if (accumulator >= instruction.value) instruction.yes else instruction.no,
            return_constant => return instruction.value,
            else => unreachable,
        }
    }
}

test "the filter allows only the listed calls at the gate" {
    const program = filter(8193, test_marker);
    const allow = linux.SECCOMP.RET.ALLOW;
    const trace = linux.SECCOMP.RET.TRACE;
    for (allowed) |number| try std.testing.expectEqual(allow, run(&program, number, gate_return));
    try std.testing.expectEqual(trace, run(&program, 56, gate_return)); // openat
    try std.testing.expectEqual(allow, run(&program, 135, gate_return)); // rt_sigprocmask
    try std.testing.expectEqual(trace, run(&program, 134, gate_return)); // rt_sigaction
    try std.testing.expectEqual(trace, run(&program, 178, gate_return)); // gettid
    try std.testing.expectEqual(trace, run(&program, 135, 0x1000));
    try std.testing.expectEqual(allow, run(&program, 113, gate_return)); // clock_gettime
    try std.testing.expectEqual(trace, run(&program, 114, gate_return)); // clock_getres
    try std.testing.expectEqual(allow, run(&program, 128, gate_return)); // restart_syscall
    try std.testing.expectEqual(trace, run(&program, 128, 0x1000));
    try std.testing.expectEqual(trace, run(&program, 63, 0x1000)); // read elsewhere
    try std.testing.expectEqual(trace, run(&program, 63, gate_return + (1 << 32)));
    try std.testing.expectEqual(trace, run(&program, 63, gate_base));
    const marked: [6]u64 = .{ 0, 0x1729, test_marker, 0, 0, 0 };
    try std.testing.expectEqual(allow, runWith(&program, 8193, 0x1000, marked));
    try std.testing.expectEqual(allow, runWith(&program, 8193, gate_return, marked));
}

test "a trap with the notification number in x8 and no marker stops in the tracer" {
    const program = filter(8193, test_marker);
    const trace = linux.SECCOMP.RET.TRACE;
    try std.testing.expectEqual(trace, run(&program, 8193, 0x1000));
    try std.testing.expectEqual(trace, runWith(&program, 8193, 0x1000, .{ 3, 0x7000, 1, 0, 0, 0 }));
    try std.testing.expectEqual(trace, runWith(&program, 8193, 0x1000, .{ 0, 0, test_marker & 0xffffffff, 0, 0, 0 }));
    try std.testing.expectEqual(trace, runWith(&program, 8193, 0x1000, .{ 0, 0, test_marker & ~@as(u64, 0xffffffff), 0, 0, 0 }));
    try std.testing.expectEqual(trace, runWith(&program, 8192, 0x1000, .{ 0, 0, test_marker, 0, 0, 0 }));
    // On arm64 seccomp reads argument 0 from orig_x0, which a ptrace register write does not change on all kernels.
    try std.testing.expectEqual(trace, runWith(&program, 8193, 0x1000, .{ test_marker, 0, 0, 0, 0, 0 }));
}

test "statx at the gate takes only a descriptor with an empty path" {
    const program = filter(8193, test_marker);
    const allow = linux.SECCOMP.RET.ALLOW;
    const trace = linux.SECCOMP.RET.TRACE;
    const empty: [6]u64 = .{ 5, 0, at_empty_path, 0xfff, 0x1000, 0 };
    try std.testing.expectEqual(allow, runWith(&program, sys_statx, gate_return, empty));
    var path = empty;
    path[1] = 0x1000;
    try std.testing.expectEqual(trace, runWith(&program, sys_statx, gate_return, path));
    path[1] = 1 << 32;
    try std.testing.expectEqual(trace, runWith(&program, sys_statx, gate_return, path));
    var flags = empty;
    flags[2] = 0;
    try std.testing.expectEqual(trace, runWith(&program, sys_statx, gate_return, flags));
    flags[2] = at_empty_path | 0x100; // AT_SYMLINK_NOFOLLOW
    try std.testing.expectEqual(trace, runWith(&program, sys_statx, gate_return, flags));
    flags[2] = at_empty_path | (1 << 32);
    try std.testing.expectEqual(trace, runWith(&program, sys_statx, gate_return, flags));
    try std.testing.expectEqual(trace, runWith(&program, sys_statx, 0x1000, empty));
    var cwd = empty;
    cwd[0] = @as(u64, @bitCast(@as(i64, -100)));
    try std.testing.expectEqual(trace, runWith(&program, sys_statx, gate_return, cwd));
    cwd[0] = 0xffffff9c;
    try std.testing.expectEqual(trace, runWith(&program, sys_statx, gate_return, cwd));
    cwd[0] = 5 | (1 << 32);
    try std.testing.expectEqual(trace, runWith(&program, sys_statx, gate_return, cwd));
    cwd[0] = 0x7fffffff;
    try std.testing.expectEqual(allow, runWith(&program, sys_statx, gate_return, cwd));
}

test "fcntl at the gate takes only the descriptor flag reads" {
    const program = filter(8193, test_marker);
    const allow = linux.SECCOMP.RET.ALLOW;
    const trace = linux.SECCOMP.RET.TRACE;
    for ([_]u64{ 1, 3 }) |command|
        try std.testing.expectEqual(allow, runWith(&program, sys_fcntl, gate_return, .{ 5, command, 0, 0, 0, 0 }));
    // F_DUPFD, F_SETFD, F_SETFL, locks and F_DUPFD_CLOEXEC
    for ([_]u64{ 0, 2, 4, 5, 6, 7, 12, 0x400, 1 << 32 | 1, 1 << 32 | 3 }) |command| try std.testing.expectEqual(trace, runWith(&program, sys_fcntl, gate_return, .{ 5, command, 0, 0, 0, 0 }));
    try std.testing.expectEqual(trace, runWith(&program, sys_fcntl, 0x1000, .{ 5, 1, 0, 0, 0, 0 }));
}

test "futex at the gate takes only the wait and wake operations" {
    const program = filter(8193, test_marker);
    const allow = linux.SECCOMP.RET.ALLOW;
    const trace = linux.SECCOMP.RET.TRACE;
    for ([_]u64{ 128, 129, 0, 1, 9 }) |operation|
        try std.testing.expectEqual(allow, runWith(&program, sys_futex, gate_return, .{ 0x1000, operation, 0, 0, 0, 0 }));
    // FUTEX_REQUEUE, FUTEX_LOCK_PI, FUTEX_WAKE_OP, private forms other than wait and wake, and wide operations
    for ([_]u64{ 3, 6, 130, 137, 138, 131, 1 << 32 | 128, 1 << 32 | 129, 1 << 32 | 9, 1 << 32 }) |operation| try std.testing.expectEqual(trace, runWith(&program, sys_futex, gate_return, .{ 0x1000, operation, 0, 0, 0, 0 }));
    try std.testing.expectEqual(trace, runWith(&program, sys_futex, 0x1000, .{ 0x1000, 128, 0, 0, 0, 0 }));
}
