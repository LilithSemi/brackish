//! Brackish wrapper for libsystem_kernel. The original library is re-exported,
//! and symbols defined here take its place.

const gate = @import("syscall_gate");
const darwin_errno = @import("darwin_errno");

export const brackish_shim_version: u32 = 2;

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
