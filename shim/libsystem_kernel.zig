//! Brackish wrapper for libsystem_kernel. The original library is re-exported,
//! and symbols defined here take its place.

const gate = @import("syscall_gate");
const darwin_errno = @import("darwin_errno");
const darwin_stat = @import("darwin_stat");
const linux = @import("std").os.linux;

export const brackish_shim_version: u32 = 4;

const commpage_end: usize = 0x0000000fffffc000;
const int_max: usize = 0x7fffffff;

extern fn cerror(code: c_int) isize;
extern fn cerror_nocancel(code: c_int) isize;

fn gateReady() bool {
    const slot: *const volatile u64 = @ptrFromInt(commpage_end + gate.commpage_offset);
    return slot.* == gate.gate_base;
}

fn plain(fd: c_int) bool {
    if (fd < 0 or fd >= gate.descriptor_limit) return false;
    const bits: [*]const volatile u8 = @ptrFromInt(gate.bitmap_base);
    const index: usize = @intCast(fd);
    return (bits[index / 8] >> @intCast(index % 8)) & 1 != 0;
}

fn linuxCall(number: usize, a: usize, b: usize, c: usize, d: usize) isize {
    return linuxCall5(number, a, b, c, d, 0);
}

fn linuxCall5(number: usize, a: usize, b: usize, c: usize, d: usize, e: usize) isize {
    var second: usize = undefined;
    return asm volatile ("blr %[gate]"
        : [ret] "={x0}" (-> isize),
          [second] "={x1}" (second),
        : [gate] "r" (gate.gate_base),
          [number] "{x8}" (number),
          [a] "{x0}" (a),
          [b] "{x1}" (b),
          [c] "{x2}" (c),
          [d] "{x3}" (d),
          [e] "{x4}" (e),
        : .{ .x30 = true, .memory = true });
}

fn darwinResult(result: isize) isize {
    if (result >= 0 or result < -4095) return result;
    return cerror_nocancel(darwin_errno.fromLinux(@intCast(-result)));
}

/// Cancellable entry points end in cerror, which exits a cancelled thread. The others use cerror_nocancel.
fn darwinTrap(comptime cancel: bool, number: usize, a: usize, b: usize, c: usize, d: usize) isize {
    // Carry set means the kernel put a Darwin errno in x0.
    var value: isize = undefined;
    var failed: usize = undefined;
    var second: usize = undefined;
    asm volatile ("svc #0x80\n cset %[failed], cs"
        : [value] "={x0}" (value),
          [failed] "=r" (failed),
          [second] "={x1}" (second),
        : [number] "{x16}" (number),
          [a] "{x0}" (a),
          [b] "{x1}" (b),
          [c] "{x2}" (c),
          [d] "{x3}" (d),
        : .{ .memory = true, .nzcv = true });
    if (failed != 0) {
        const code: c_int = @intCast(value);
        return if (cancel) cerror(code) else cerror_nocancel(code);
    }
    return value;
}

fn word(fd: c_int) usize {
    return @bitCast(@as(isize, fd));
}

fn transfer(comptime cancel: bool, comptime linux_number: usize, comptime darwin_number: usize, fd: c_int, buffer: usize, count: usize) isize {
    if (count <= int_max and gateReady() and plain(fd))
        return darwinResult(linuxCall(linux_number, word(fd), buffer, count, 0));
    return darwinTrap(cancel, darwin_number, word(fd), buffer, count, 0);
}

fn transferAt(comptime cancel: bool, comptime linux_number: usize, comptime darwin_number: usize, fd: c_int, buffer: usize, count: usize, offset: i64) isize {
    const position: usize = @bitCast(@as(isize, offset));
    if (count <= int_max and gateReady() and plain(fd))
        return darwinResult(linuxCall(linux_number, word(fd), buffer, count, position));
    return darwinTrap(cancel, darwin_number, word(fd), buffer, count, position);
}

export fn read(fd: c_int, buffer: [*]u8, count: usize) isize {
    return transfer(true, 63, 3, fd, @intFromPtr(buffer), count);
}

export fn __read_nocancel(fd: c_int, buffer: [*]u8, count: usize) isize {
    return transfer(false, 63, 396, fd, @intFromPtr(buffer), count);
}

export fn write(fd: c_int, buffer: [*]const u8, count: usize) isize {
    return transfer(true, 64, 4, fd, @intFromPtr(buffer), count);
}

export fn __write_nocancel(fd: c_int, buffer: [*]const u8, count: usize) isize {
    return transfer(false, 64, 397, fd, @intFromPtr(buffer), count);
}

export fn pread(fd: c_int, buffer: [*]u8, count: usize, offset: i64) isize {
    return transferAt(true, 67, 153, fd, @intFromPtr(buffer), count, offset);
}

export fn __pread_nocancel(fd: c_int, buffer: [*]u8, count: usize, offset: i64) isize {
    return transferAt(false, 67, 414, fd, @intFromPtr(buffer), count, offset);
}

export fn pwrite(fd: c_int, buffer: [*]const u8, count: usize, offset: i64) isize {
    return transferAt(true, 68, 154, fd, @intFromPtr(buffer), count, offset);
}

export fn __pwrite_nocancel(fd: c_int, buffer: [*]const u8, count: usize, offset: i64) isize {
    return transferAt(false, 68, 415, fd, @intFromPtr(buffer), count, offset);
}

/// Darwin and Linux use different numbers for SEEK_HOLE and SEEK_DATA, so only the
/// first three whence values take the gate.
export fn lseek(fd: c_int, offset: i64, whence: c_int) i64 {
    const position: usize = @bitCast(@as(isize, offset));
    if (whence >= 0 and whence <= 2 and gateReady() and plain(fd))
        return darwinResult(linuxCall(62, word(fd), position, @intCast(whence), 0));
    return darwinTrap(true, 199, word(fd), position, @bitCast(@as(isize, whence)), 0);
}

const futex_wait_private: usize = 128;
const futex_wake_private: usize = 129;
const linux_eagain: isize = 11;
const ulock_no_errno: u32 = 0x01000000;
const ulock_wake_all: u32 = 0x100;
const ulock_wait_flags: u32 = 0x20000;
const ulock_unfair_wait_flags: u32 = 0x10000 | 0x40000;
const ulock_non_owner: u32 = 0x400;

/// The gate takes only the private 32-bit opcodes. Flag checks match the trap path,
/// so every request that the trap path rejects goes to the trap path.
fn ulockFast(operation: u32, address: usize, flags: u32) bool {
    const opcode = operation & 0xff;
    return gateReady() and (opcode == 1 or opcode == 2) and operation & ~(0xff | ulock_no_errno | flags) == 0 and
        address != 0 and address % 4 == 0;
}

fn ulockResult(operation: u32, result: isize) isize {
    if (operation & ulock_no_errno == 0) return darwinResult(result);
    if (result >= 0 or result < -4095) return result;
    return -@as(isize, darwin_errno.fromLinux(@intCast(-result)));
}

export fn __ulock_wait(operation: u32, address: usize, value: u64, timeout: u32) c_int {
    if (!ulockFast(operation, address, ulock_wait_flags | if (operation & 0xff == 2) ulock_unfair_wait_flags else 0) or value > 0xffffffff)
        return @intCast(darwinTrap(false, 515, operation, address, value, timeout));
    var limit: [2]isize = .{ timeout / 1000000, timeout % 1000000 * 1000 };
    const pointer: usize = if (timeout != 0) @intFromPtr(&limit) else 0;
    var result = linuxCall(98, address, futex_wait_private, value, pointer);
    if (result == -linux_eagain or result >= 0) return 0;
    if (result <= -512 and result >= -516) result = -4;
    return @intCast(ulockResult(operation, result));
}

export fn __ulock_wake(operation: u32, address: usize, value: u64) c_int {
    if (!ulockFast(operation, address, ulock_wake_all | if (operation & 0xff == 2) ulock_non_owner else 0))
        return @intCast(darwinTrap(false, 516, operation, address, value, 0));
    const all = operation & 0xff == 2 or operation & ulock_wake_all != 0;
    const result = linuxCall(98, address, futex_wake_private, if (all) int_max else 1, 0);
    if (result > 0) return 0;
    if (result == 0) return @intCast(ulockResult(operation, -2));
    return @intCast(ulockResult(operation, result));
}

/// Linux before 6.11 refuses a null path in statx with EFAULT.
const linux_efault: isize = 14;

/// The caller passes the output buffer of a Darwin `struct stat`.
fn fstatCall(fd: c_int, out: *darwin_stat.Stat64) c_int {
    if (gateReady() and plain(fd)) {
        var info: linux.Statx = undefined;
        const result = linuxCall5(291, word(fd), 0, 0x1000, darwin_stat.statx_mask, @intFromPtr(&info));
        if (result == 0) {
            out.* = .fromStatx(&info);
            return 0;
        }
        if (result != -linux_efault) return @intCast(darwinResult(result));
    }
    return @intCast(darwinTrap(false, 339, word(fd), @intFromPtr(out), 0, 0));
}

export fn fstat(fd: c_int, out: *darwin_stat.Stat64) c_int {
    return fstatCall(fd, out);
}

export fn fstat64(fd: c_int, out: *darwin_stat.Stat64) c_int {
    return fstatCall(fd, out);
}

/// Commands whose argument is a pointer. The original library reads the argument
/// of any other command as a signed 32-bit integer.
fn pointerCommand(command: c_int) bool {
    return switch (command) {
        7...10, 42...44, 49, 50, 52, 56, 57, 59, 61, 65, 66, 71, 72, 75, 78, 83, 90...105 => true,
        else => false,
    };
}

fn fcntlCall(comptime cancel: bool, fd: c_int, command: c_int, argument: usize) c_int {
    if ((command == 1 or command == 3) and gateReady() and plain(fd)) {
        const result = linuxCall(25, word(fd), @intCast(command), 0, 0);
        if (command == 3 and result >= 0) {
            const flags: linux.O = @bitCast(@as(u32, @intCast(result)));
            return @intCast(darwin_stat.fileFlags(flags));
        }
        return @intCast(darwinResult(result));
    }
    return @intCast(darwinTrap(cancel, if (cancel) 92 else 406, word(fd), @bitCast(@as(isize, command)), argument, 0));
}

export fn fcntl(fd: c_int, command: c_int, ...) callconv(.c) c_int {
    var arguments = @cVaStart();
    defer @cVaEnd(&arguments);
    const argument: usize = if (pointerCommand(command))
        @cVaArg(&arguments, usize)
    else
        @bitCast(@as(isize, @cVaArg(&arguments, c_int)));
    return fcntlCall(true, fd, command, argument);
}

export fn __fcntl_nocancel(fd: c_int, command: c_int, argument: usize) c_int {
    return fcntlCall(false, fd, command, argument);
}
