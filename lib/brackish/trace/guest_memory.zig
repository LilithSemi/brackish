//! Read and write the memory of a traced guest process.

const std = @import("std");
const linux = std.os.linux;

pub fn writeGuest(pid: linux.pid_t, address: usize, bytes: []const u8) bool {
    if (address == 0) return false;
    const local: std.posix.iovec_const = .{ .base = bytes.ptr, .len = bytes.len };
    const remote: std.posix.iovec_const = .{ .base = @ptrFromInt(address), .len = bytes.len };
    return linux.process_vm_writev(pid, &.{local}, &.{remote}, 0) == bytes.len;
}

pub fn readGuest(pid: linux.pid_t, address: usize, bytes: []u8) bool {
    if (address == 0) return false;
    const local: std.posix.iovec = .{ .base = bytes.ptr, .len = bytes.len };
    const remote: std.posix.iovec_const = .{ .base = @ptrFromInt(address), .len = bytes.len };
    return linux.process_vm_readv(pid, &.{local}, &.{remote}, 0) == bytes.len;
}

pub fn copyGuestMemory(pid: linux.pid_t, source: usize, destination: usize, size: usize) bool {
    if (size == 0) return true;
    const source_end = std.math.add(usize, source, size) catch return false;
    _ = std.math.add(usize, destination, size) catch return false;
    const backward = destination > source and destination < source_end;
    var buffer: [16 * 1024]u8 = undefined;
    var copied: usize = 0;
    while (copied < size) {
        const length = @min(buffer.len, size - copied);
        const offset = if (backward) size - copied - length else copied;
        const bytes = buffer[0..length];
        if (!readGuest(pid, source + offset, bytes) or !writeGuest(pid, destination + offset, bytes)) return false;
        copied += length;
    }
    return true;
}

/// Write to guest memory that is not writable, such as an executable page. One write covers all bytes.
pub fn writeGuestForced(pid: linux.pid_t, address: usize, bytes: []const u8) bool {
    var name: [32]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&name, "/proc/{d}/mem", .{pid}, 0) catch return false;
    const opened = linux.openat(linux.AT.FDCWD, path, .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return false;
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    return linux.pwrite(fd, bytes.ptr, bytes.len, @intCast(address)) == bytes.len;
}

/// Order guest memory writes before the stores that follow, such as a reply word change.
pub fn fullFence() void {
    switch (@import("builtin").cpu.arch) {
        .aarch64 => asm volatile ("dmb ish" ::: .{ .memory = true }),
        .x86_64 => asm volatile ("mfence" ::: .{ .memory = true }),
        else => @compileError("no fence for this architecture"),
    }
}
