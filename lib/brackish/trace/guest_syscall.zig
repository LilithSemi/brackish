//! Run one Linux syscall in a guest thread that is in a ptrace stop. The thread runs
//! `svc #0` at the gate page, which stops for the tracer because the gate does not allow
//! the call. Then the thread goes back to its saved registers.

const std = @import("std");
const linux = std.os.linux;
const ptrace = linux.PTRACE;
const trace = @import("../trace.zig");
const syscall_gate = @import("../syscall_gate.zig");

/// Any stop other than the two that the injection waits for goes back to `queue`
/// and the injection ends with `error.StopReturned`. The thread then waits for the main loop.
pub fn run(pid: linux.pid_t, saved: *trace.Registers, number: usize, args: [6]usize, queue: *trace.StopQueue) !usize {
    if (!syscall_gate.installed(pid)) return error.NoGate;
    var regs = saved.*;
    regs.pc = syscall_gate.gate_base;
    regs.x[8] = number;
    for (args, 0..) |value, index| regs.x[index] = value;
    try trace.writeRegisters(pid, &regs);
    var restore = true;
    defer if (restore) {
        // The syscall number must be -1 so that the kernel cannot restart the call.
        trace.writeRegisters(pid, saved) catch {};
        var none: i32 = -1;
        var iov: std.posix.iovec = .{ .base = @ptrCast(&none), .len = @sizeOf(i32) };
        trace.request(ptrace.SETREGSET, pid, 0x404, @intFromPtr(&iov)) catch {}; // NT_ARM_SYSTEM_CALL
    };
    try trace.request(ptrace.CONT, pid, 0, 0);
    try waitStop(pid, .seccomp, queue, &restore);
    try trace.request(ptrace.SYSCALL, pid, 0, 0);
    try waitStop(pid, .syscall_exit, queue, &restore);
    try trace.readRegisters(pid, &regs);
    return regs.x[0];
}

const wall: u32 = 0x40000000;

const Want = enum { seccomp, syscall_exit };

fn waitStop(pid: linux.pid_t, want: Want, queue: *trace.StopQueue, restore: *bool) !void {
    while (true) {
        var raw: i32 = undefined;
        const result = linux.waitpid(pid, &raw, wall);
        if (linux.errno(result) == .INTR) continue;
        if (linux.errno(result) != .SUCCESS) {
            restore.* = false;
            return error.TraceeUnavailable;
        }
        const status: u32 = @bitCast(raw);
        const stopped = linux.W.IFSTOPPED(status);
        const signal = status >> 8 & 0xFF;
        const event = status >> 16;
        if (stopped) switch (want) {
            .seccomp => if (event == ptrace.EVENT.SECCOMP) return,
            .syscall_exit => if (event == 0 and signal == (@backingInt(linux.SIG.TRAP) | 0x80)) return,
        };
        queue.pushFront(.{ .pid = pid, .status = raw });
        // A thread that left its image has registers that are not the saved ones.
        restore.* = stopped and event != ptrace.EVENT.EXEC;
        return error.StopReturned;
    }
}
