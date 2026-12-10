//! A gate page and a plain descriptor map for arm64 guests. A guest library
//! can run a few syscalls at the gate without a tracer stop when the seccomp
//! filter allows them. The tracer keeps the map of descriptors that are safe
//! for those calls.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const guest_memory = @import("trace/guest_memory.zig");
const commpage = @import("commpage.zig");

/// Read and execute page that holds `svc #0` and `ret`.
pub const gate_base: usize = 0x0000000ffff00000;
/// Read and write page, bit n is descriptor n.
pub const bitmap_base: usize = 0x0000000ffff10000;
pub const region_size: usize = 64 * 1024;
/// The program counter that seccomp reports after `svc #0` at `gate_base`.
pub const gate_return: usize = gate_base + 4;
/// Offset of a u64 in the commpage. It is `gate_base` when the gate is installed, else 0.
pub const commpage_offset: usize = 0xff0;
pub const descriptor_limit: usize = region_size * 8;

/// read, write, pread64, pwrite64, lseek, futex, restart_syscall
/// A timed futex wait that the tracer interrupts restarts through restart_syscall.
/// It only continues the interrupted call of the same thread, so it adds no access.
pub const allowed = [_]u32{ 63, 64, 67, 68, 62, 98, 128 };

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
    slot.* = gate_base;
}

/// Set or clear the plain bit of one guest descriptor. Descriptors at or above
/// `descriptor_limit`, unreadable guests and guests without a gate are ignored.
pub fn markPlain(pid: linux.pid_t, fd: usize, plain: bool) void {
    if (comptime builtin.cpu.arch != .aarch64) return;
    if (fd >= descriptor_limit) return;
    var slot: [8]u8 = undefined;
    if (!guest_memory.readGuest(pid, commpage.base + commpage_offset, &slot)) return;
    if (std.mem.readInt(u64, &slot, .little) != gate_base) return;
    const address = bitmap_base + fd / 8;
    var byte: [1]u8 = undefined;
    if (!guest_memory.readGuest(pid, address, &byte)) return;
    const bit: u8 = @as(u8, 1) << @intCast(fd % 8);
    byte[0] = if (plain) byte[0] | bit else byte[0] & ~bit;
    _ = guest_memory.writeGuest(pid, address, &byte);
}

pub const Instruction = extern struct { code: u16, yes: u8 = 0, no: u8 = 0, value: u32 };

const load_word = 0x20;
const jump_equal = 0x15;
const return_constant = 0x06;
const nr_offset = @offsetOf(linux.SECCOMP.data, "nr");
const ip_offset = @offsetOf(linux.SECCOMP.data, "instruction_pointer");

pub const filter_length = 10 + allowed.len;

/// The filter allows `allowed` at the gate and stops every other syscall.
/// `notify_number` is the one syscall that the notification filter decides.
pub fn filter(comptime notify_number: u32) [filter_length]Instruction {
    const base = 6 + allowed.len; // the program for calls outside the gate
    var program: [filter_length]Instruction = undefined;
    program[0] = .{ .code = load_word, .value = ip_offset };
    program[1] = .{ .code = jump_equal, .no = @intCast(base - 2), .value = @truncate(gate_return) };
    program[2] = .{ .code = load_word, .value = ip_offset + 4 };
    program[3] = .{ .code = jump_equal, .no = @intCast(base - 4), .value = @truncate(gate_return >> 32) };
    program[4] = .{ .code = load_word, .value = nr_offset };
    for (allowed, 0..) |number, index|
        program[5 + index] = .{ .code = jump_equal, .yes = @intCast(allowed.len - index - 1), .no = if (index == allowed.len - 1) 1 else 0, .value = number };
    program[5 + allowed.len] = .{ .code = return_constant, .value = linux.SECCOMP.RET.ALLOW };
    program[base] = .{ .code = load_word, .value = nr_offset };
    program[base + 1] = .{ .code = jump_equal, .no = 1, .value = notify_number };
    program[base + 2] = .{ .code = return_constant, .value = linux.SECCOMP.RET.ALLOW };
    program[base + 3] = .{ .code = return_constant, .value = linux.SECCOMP.RET.TRACE };
    return program;
}

fn run(program: []const Instruction, number: u32, pc: u64) u32 {
    var data: linux.SECCOMP.data = std.mem.zeroes(linux.SECCOMP.data);
    data.nr = @intCast(number);
    data.instruction_pointer = pc;
    const bytes = std.mem.asBytes(&data);
    var accumulator: u32 = 0;
    var index: usize = 0;
    while (true) {
        const instruction = program[index];
        index += 1;
        switch (instruction.code) {
            load_word => accumulator = std.mem.readInt(u32, bytes[instruction.value..][0..4], .little),
            jump_equal => index += if (accumulator == instruction.value) instruction.yes else instruction.no,
            return_constant => return instruction.value,
            else => unreachable,
        }
    }
}

test "the filter allows only the listed calls at the gate" {
    const program = filter(8193);
    const allow = linux.SECCOMP.RET.ALLOW;
    const trace = linux.SECCOMP.RET.TRACE;
    for (allowed) |number| try std.testing.expectEqual(allow, run(&program, number, gate_return));
    try std.testing.expectEqual(trace, run(&program, 56, gate_return)); // openat
    try std.testing.expectEqual(allow, run(&program, 128, gate_return)); // restart_syscall
    try std.testing.expectEqual(trace, run(&program, 128, 0x1000));
    try std.testing.expectEqual(trace, run(&program, 63, 0x1000)); // read elsewhere
    try std.testing.expectEqual(trace, run(&program, 63, gate_return + (1 << 32)));
    try std.testing.expectEqual(trace, run(&program, 63, gate_base));
    try std.testing.expectEqual(allow, run(&program, 8193, 0x1000));
    try std.testing.expectEqual(allow, run(&program, 8193, gate_return));
}
