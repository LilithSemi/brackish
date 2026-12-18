//! Brackish wrapper for libsystem_kernel. The original library is re-exported,
//! and symbols defined here take its place.

const gate = @import("syscall_gate");
const darwin_errno = @import("darwin_errno");
const darwin_signal = @import("darwin_signal");
const darwin_stat = @import("darwin_stat");
const linux = @import("std").os.linux;
const maxInt = @import("std").math.maxInt;

export const brackish_shim_version: u32 = 10;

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
    return linuxCall6(number, a, b, c, d, e, 0);
}

fn linuxCall6(number: usize, a: usize, b: usize, c: usize, d: usize, e: usize, f: usize) isize {
    var second: usize = undefined;
    // The gate call changes x30. A function without other calls does not save it, so keep it in x17.
    return asm volatile ("mov x17, x30\n blr %[gate]\n mov x30, x17"
        : [ret] "={x0}" (-> isize),
          [second] "={x1}" (second),
        : [gate] "r" (gate.gate_base),
          [number] "{x8}" (number),
          [a] "{x0}" (a),
          [b] "{x1}" (b),
          [c] "{x2}" (c),
          [d] "{x3}" (d),
          [e] "{x4}" (e),
          [f] "{x5}" (f),
        : .{ .x17 = true, .memory = true });
}

fn darwinResult(result: isize) isize {
    if (result >= 0 or result < -4095) return result;
    return cerror_nocancel(darwin_errno.fromLinux(@intCast(-result)));
}

/// Cancellable entry points end in cerror, which exits a cancelled thread. The others use cerror_nocancel.
fn darwinTrap(comptime cancel: bool, number: usize, a: usize, b: usize, c: usize, d: usize) isize {
    return darwinTrap5(cancel, number, a, b, c, d, 0);
}

fn darwinTrap5(comptime cancel: bool, number: usize, a: usize, b: usize, c: usize, d: usize, e: usize) isize {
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
          [e] "{x4}" (e),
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

/// A wait on a 32-bit value. The timeout is in nanoseconds, 0 means no timeout.
/// The result is null when the trap path must serve the request.
fn ulockWait(operation: u32, address: usize, value: u64, nanoseconds: u64) ?c_int {
    if (!ulockFast(operation, address, ulock_wait_flags | if (operation & 0xff == 2) ulock_unfair_wait_flags else 0)) return null;
    if (value > 0xffffffff) return 0;
    var limit: [2]isize = .{ @intCast(nanoseconds / 1000000000), @intCast(nanoseconds % 1000000000) };
    const pointer: usize = if (nanoseconds != 0) @intFromPtr(&limit) else 0;
    var result = linuxCall(98, address, futex_wait_private, value, pointer);
    if (result == -linux_eagain or result >= 0) return 0;
    if (result <= -512 and result >= -516) result = -4;
    return @intCast(ulockResult(operation, result));
}

export fn __ulock_wait(operation: u32, address: usize, value: u64, timeout: u32) c_int {
    return ulockWait(operation, address, value, @as(u64, timeout) * 1000) orelse
        @intCast(darwinTrap(false, 515, operation, address, value, timeout));
}

export fn __ulock_wait2(operation: u32, address: usize, value: u64, timeout: u64, value2: u64) c_int {
    return ulockWait(operation, address, value, timeout) orelse
        @intCast(darwinTrap5(false, 544, operation, address, value, timeout, value2));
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

const sys_rt_sigprocmask = 135;
const sys_gettimeofday = 169;
const linux_sigset_size = 8;

/// Darwin masks have 32 bits and Linux masks 64. A request with `set` and an invalid `how` goes to the trap path.
fn sigmaskCall(comptime number: usize, how: c_int, set: ?*const u32, old: ?*u32) c_int {
    if (!gateReady() or (set != null and (how < 1 or how > 3)))
        return @intCast(darwinTrap(false, number, @bitCast(@as(isize, how)), @intFromPtr(set), @intFromPtr(old), 0));
    var request: u64 = if (set) |bits| darwin_signal.hostMask(bits.*) else 0;
    var previous: u64 = 0;
    // Linux ignores `how` when `set` is null. SIG_BLOCK, SIG_UNBLOCK and SIG_SETMASK are 0 to 2.
    const result = linuxCall(sys_rt_sigprocmask, if (set != null) @intCast(how - 1) else 0, if (set != null) @intFromPtr(&request) else 0, @intFromPtr(&previous), linux_sigset_size);
    if (result < 0) return @intCast(darwinResult(result));
    if (old) |output| output.* = darwin_signal.darwinMask(previous);
    return 0;
}

export fn sigprocmask(how: c_int, set: ?*const u32, old: ?*u32) c_int {
    return sigmaskCall(48, how, set, old);
}

export fn __pthread_sigmask(how: c_int, set: ?*const u32, old: ?*u32) c_int {
    return sigmaskCall(329, how, set, old);
}

export fn __disable_threadsignal(_: c_int) c_int {
    return 0;
}

/// The guest never has a pending cancellation, so only a bad action fails.
export fn __pthread_canceled(action: u32) c_int {
    return if (action == 1 or action == 2) 0 else @intCast(cerror_nocancel(22));
}

const bsdthread_ctl_set_self: usize = 0x100;

/// Only a valid BSDTHREAD_CTL_SET_SELF succeeds here. The trap path reports every error.
fn setSelfValid(qos: usize, voucher: usize, flags: usize) bool {
    const set_qos = 1;
    const set_voucher = 2;
    if (flags & ~@as(usize, set_qos | set_voucher) != 0) return false;
    if (flags & set_qos != 0) {
        const class = qos & 0x003fff00;
        if (class > 0x2000 or @popCount(class) > 1) return false;
    }
    return flags & set_voucher == 0 or voucher == 0;
}

export fn __bsdthread_ctl(command: usize, a: usize, b: usize, c: usize) c_int {
    if (command == bsdthread_ctl_set_self and setSelfValid(a, b, c)) return 0;
    return @intCast(darwinTrap(false, 478, command, a, b, c));
}

/// Linux writes a 16-byte timeval whose upper 4 bytes of the microseconds are 0,
/// which is the layout of the Darwin timeval and its padding. The timezone layouts match.
export fn __gettimeofday(time: ?*anyopaque, zone: ?*anyopaque) c_int {
    if (!gateReady()) return @intCast(darwinTrap(false, 116, @intFromPtr(time), @intFromPtr(zone), 0, 0));
    return @intCast(darwinResult(linuxCall(sys_gettimeofday, @intFromPtr(time), @intFromPtr(zone), 0, 0)));
}

const MachTimespec = extern struct { seconds: u32, nanoseconds: i32 };

const ClockTimeRequest = extern struct {
    bits: u32,
    size: u32,
    remote: u32,
    local: u32,
    voucher: u32,
    id: i32,
};

const ClockTimeReply = extern struct {
    bits: u32,
    size: u32,
    remote: u32,
    local: u32,
    voucher: u32,
    id: i32,
    ndr: [8]u8,
    code: i32,
    time: MachTimespec,
};

extern fn mach_msg_destroy(header: *anyopaque) void;
extern fn mig_get_reply_port() u32;
extern fn mig_put_reply_port(port: u32) void;
extern fn mig_dealloc_reply_port(port: u32) void;

const mach_send_msg = 1;
const mach_rcv_msg = 2;
const mach_msg_complex = 0x80000000;
const mach_notify_send_once = 0x46;
const mig_type_error = -300;
const mig_reply_mismatch = -301;
const mig_server_died = -308;
const send_invalid_errors = [_]c_int{ 0x10000002, 0x10000003, 0x10000010 };

/// The MIG user stub of clock_get_time, which the shim replaces.
fn clockTimeMessage(clock: u32, out: *MachTimespec) c_int {
    const Message = extern union {
        request: ClockTimeRequest,
        reply: ClockTimeReply,
        space: [96]u8,
    };
    var message: Message align(8) = undefined;
    const port = mig_get_reply_port();
    message.request = .{ .bits = 19 | (21 << 8), .size = @sizeOf(ClockTimeRequest), .remote = clock, .local = port, .voucher = 0, .id = 1000 };
    const status = mach_msg(@ptrCast(&message), mach_send_msg | mach_rcv_msg, @sizeOf(ClockTimeRequest), @sizeOf(Message), port, 0, 0);
    if (status != 0) {
        for (send_invalid_errors) |invalid| {
            if (status == invalid) {
                mig_put_reply_port(port);
                return status;
            }
        }
        mig_dealloc_reply_port(port);
        return status;
    }
    const reply = &message.reply;
    if (reply.id != 1100) {
        mach_msg_destroy(&message);
        return if (reply.id == mach_notify_send_once) mig_server_died else mig_reply_mismatch;
    }
    const error_size = 36;
    if (reply.bits & mach_msg_complex != 0 or (reply.size != @sizeOf(ClockTimeReply) and (reply.size != error_size or reply.code == 0))) {
        mach_msg_destroy(&message);
        return mig_type_error;
    }
    if (reply.code != 0) return reply.code;
    out.* = reply.time;
    return 0;
}

export fn clock_get_time(clock: u32, out: *MachTimespec) c_int {
    const slot: *const volatile u32 = @ptrFromInt(commpage_end + gate.clock_port_offset);
    if (clock != 0 and gateReady() and slot.* == clock) {
        var now: linux.timespec = undefined;
        if (linuxCall(113, @intFromEnum(linux.CLOCK.MONOTONIC), @intFromPtr(&now), 0, 0) == 0) {
            out.* = .{ .seconds = @intCast(now.sec), .nanoseconds = @intCast(now.nsec) };
            return 0;
        }
    }
    return clockTimeMessage(clock, out);
}

const area_layout = gate.Area;

fn tsdBase() usize {
    return asm volatile ("mrs %[base], tpidr_el0"
        : [base] "=r" (-> usize),
    );
}

/// A Mach trap. The kernel may change x1 on return.
fn machTrap4(number: u32, a: usize, b: usize, c: usize, d: usize) usize {
    var second: usize = undefined;
    return asm volatile ("svc #0x80"
        : [ret] "={x0}" (-> usize),
          [second] "={x1}" (second),
        : [number] "{x16}" (0 -% @as(usize, number)),
          [a] "{x0}" (a),
          [b] "{x1}" (b),
          [c] "{x2}" (c),
          [d] "{x3}" (d),
        : .{ .memory = true, .nzcv = true });
}

fn machTrap(number: u32, a: usize) usize {
    return machTrap4(number, a, 0, 0, 0);
}

/// The request area of the calling thread. A thread registers on its first call.
fn ownArea() ?*volatile area_layout.Area {
    if (!gateReady()) return null;
    const tsd = tsdBase();
    if (tsd == 0) return null;
    const slot: *volatile u64 = @ptrFromInt(tsd + area_layout.tsd_slot * @sizeOf(u64));
    const value = slot.*;
    if (value == area_layout.no_area) return null;
    if (value != 0 and value <= area_layout.count) {
        const found: *volatile area_layout.Area = @ptrFromInt(area_layout.address(value - 1));
        if (found.owner == tsd) return found;
    }
    const id = machTrap(area_layout.register_trap, tsd);
    if (id == 0 or id > area_layout.count) {
        slot.* = area_layout.no_area;
        return null;
    }
    slot.* = id;
    return @ptrFromInt(area_layout.address(id - 1));
}

const futex_wait_shared: usize = 0;
const futex_wake_shared: usize = 1;
const futex_wait_bitset_shared: usize = 9;

const Reply = struct { status: area_layout.Status, result: i64 };

/// Post a call in the own area and wait for the reply. The caller has set `busy`.
/// A signal handler that starts during a call gets a free area from the tracer, and the tracer
/// puts the area back when the handler returns.
fn post(area: *volatile area_layout.Area, call: area_layout.Call, number: u32, args: [6]usize, data: [3]u64) Reply {
    area.call = call;
    area.number = number;
    for (args, 0..) |value, index| area.args[index] = value;
    const words: *volatile [3]u64 = @ptrCast(@alignCast(&area.data));
    for (data, 0..) |value, index| words[index] = value;
    const sequence = area.request +% 1;
    @atomicStore(u32, @volatileCast(&area.request), sequence, .release);
    const bit = @as(u64, 1) << @intCast(area.id % 64);
    _ = @atomicRmw(u64, @as(*u64, @ptrFromInt(area.pending)), .Or, bit, .release);
    _ = @atomicRmw(u32, @as(*u32, @ptrFromInt(area.doorbell)), .Add, 1, .release);
    _ = linuxCall(98, area.doorbell, futex_wake_shared, 1, 0);
    const reply_word: *u32 = @ptrFromInt(area.reply_word);
    while (@atomicLoad(u32, @volatileCast(&area.reply), .acquire) != sequence) {
        const seen = @atomicLoad(u32, reply_word, .acquire);
        if (@atomicLoad(u32, @volatileCast(&area.reply), .acquire) == sequence) break;
        _ = linuxCall(98, area.reply_word, futex_wait_shared, seen, 0);
    }
    return .{ .status = area.status, .result = area.result };
}

/// Post a Mach call to the server and wait for its reply. Null means use the trap.
/// `last` holds the arguments after the sixth.
fn serverCall(call: area_layout.Call, number: u32, args: [6]usize, last: [2]usize) ?i64 {
    const area = ownArea() orelse return null;
    // A call that finds the area busy uses the trap.
    if (area.busy != 0) return null;
    area.busy = 1;
    defer area.busy = 0;
    const reply = post(area, call, number, args, .{ last[0], last[1], 0 });
    if (reply.status != .answered) return null;
    return reply.result;
}

fn monotonicNow() u64 {
    var now: linux.timespec = undefined;
    if (linuxCall(113, @backingInt(linux.CLOCK.MONOTONIC), @intFromPtr(&now), 0, 0) != 0) return 0;
    return @as(u64, @intCast(now.sec)) * 1_000_000_000 + @as(u64, @intCast(now.nsec));
}

/// A mach_msg2_trap receive through the server. When the server answers `wait`, the thread sleeps
/// on its reply word until a waker changes it or the wake deadline passes, then posts again.
/// Null means use the trap. Then the timeout in `args` is what is left of it.
fn serverReceive(args: *[8]usize) ?i64 {
    const area = ownArea() orelse return null;
    if (area.busy != 0) return null;
    area.busy = 1;
    defer area.busy = 0;
    area.abort = 0;
    const reply_word: *u32 = @ptrFromInt(area.reply_word);
    var deadline: u64 = 0;
    while (true) {
        const seen = @atomicLoad(u32, reply_word, .acquire);
        const reply = post(area, .mach_msg, mach_msg2_trap, args[0..6].*, .{ args[6], args[7], deadline });
        switch (reply.status) {
            .answered => return reply.result,
            .wait => {},
            else => {
                if (deadline != 0 and deadline != maxInt(u64) and args[1] & message_receive_timeout != 0) {
                    const now = monotonicNow();
                    const left = if (deadline > now) deadline - now else 0;
                    args[7] = @min((left + 999_999) / 1_000_000, maxInt(u32));
                }
                return null;
            },
        }
        const words: *volatile [4]u64 = @ptrCast(@alignCast(&area.data));
        deadline = words[3];
        if (area.abort == 0) {
            var until: linux.timespec = undefined;
            var timeout: usize = 0;
            if (reply.result != maxInt(i64)) {
                until = .{ .sec = @divTrunc(reply.result, 1_000_000_000), .nsec = @rem(reply.result, 1_000_000_000) };
                timeout = @intFromPtr(&until);
            }
            _ = linuxCall6(98, area.reply_word, futex_wait_bitset_shared, seen +% 1, timeout, 0, maxInt(u32));
            _ = @atomicLoad(u32, reply_word, .acquire);
        }
        if (area.abort != 0) {
            area.abort = 0;
            _ = post(area, .cancel_wait, 0, @splat(0), @splat(0));
            return message_receive_interrupted;
        }
    }
}

const send_invalid_dest: c_int = 0x10000003;
const port_subsystem = 3200;

fn trapResult(value: usize) c_int {
    return @truncate(@as(isize, @bitCast(value)));
}

/// The MIG user stub of one mach_port routine. `words` is the request body after the NDR record.
/// The reply has an optional out word.
fn portMessage(routine: u32, task: u32, words: []const u32, out: ?*u32) c_int {
    var message: [24]u32 align(8) = @splat(0);
    const port = mig_get_reply_port();
    const request_size: u32 = @intCast(32 + words.len * 4);
    message[0] = 19 | (21 << 8);
    message[1] = request_size;
    message[2] = task;
    message[3] = port;
    message[5] = port_subsystem + routine;
    message[7] = 1;
    for (words, 0..) |value, index| message[8 + index] = value;
    const status = mach_msg(@ptrCast(&message), mach_send_msg | mach_rcv_msg, request_size, @sizeOf(@TypeOf(message)), port, 0, 0);
    if (status != 0) {
        for (send_invalid_errors) |invalid| {
            if (status == invalid) {
                mig_put_reply_port(port);
                return status;
            }
        }
        mig_dealloc_reply_port(port);
        return status;
    }
    const error_size = 36;
    const reply_size: u32 = if (out != null) 40 else 36;
    const code: c_int = @bitCast(message[8]);
    if (message[5] != port_subsystem + routine + 100) {
        mach_msg_destroy(&message);
        return if (message[5] == mach_notify_send_once) mig_server_died else mig_reply_mismatch;
    }
    if (message[0] & mach_msg_complex != 0 or (message[1] != reply_size and (message[1] != error_size or code == 0))) {
        mach_msg_destroy(&message);
        return mig_type_error;
    }
    if (code != 0) return code;
    if (out) |name| name.* = message[9];
    return 0;
}

export fn mach_port_allocate(task: u32, right: u32, name: *u32) c_int {
    if (serverCall(.port_trap, 16, .{ task, right, @intFromPtr(name), 0, 0, 0 }, @splat(0))) |result| return @truncate(result);
    const result = trapResult(machTrap4(16, task, right, @intFromPtr(name), 0));
    if (result == send_invalid_dest) return portMessage(4, task, &.{right}, name);
    return result;
}

export fn mach_port_deallocate(task: u32, name: u32) c_int {
    if (serverCall(.port_trap, 18, .{ task, name, 0, 0, 0, 0 }, @splat(0))) |result| return @truncate(result);
    const result = trapResult(machTrap4(18, task, name, 0, 0));
    if (result == send_invalid_dest) return portMessage(6, task, &.{name}, null);
    return result;
}

export fn mach_port_mod_refs(task: u32, name: u32, right: u32, delta: c_int) c_int {
    if (serverCall(.port_trap, 19, .{ task, name, right, @as(u32, @bitCast(delta)), 0, 0 }, @splat(0))) |result| return @truncate(result);
    const result = trapResult(machTrap4(19, task, name, right, @bitCast(@as(isize, delta))));
    if (result == send_invalid_dest) return portMessage(8, task, &.{ name, right, @bitCast(delta) }, null);
    return result;
}

export fn mach_port_move_member(task: u32, member: u32, after: u32) c_int {
    if (serverCall(.port_trap, 20, .{ task, member, after, 0, 0, 0 }, @splat(0))) |result| return @truncate(result);
    const result = trapResult(machTrap4(20, task, member, after, 0));
    if (result == send_invalid_dest) return portMessage(12, task, &.{ member, after }, null);
    return result;
}

export fn mach_port_insert_member(task: u32, name: u32, set: u32) c_int {
    if (serverCall(.port_trap, 22, .{ task, name, set, 0, 0, 0 }, @splat(0))) |result| return @truncate(result);
    const result = trapResult(machTrap4(22, task, name, set, 0));
    if (result == send_invalid_dest) return portMessage(26, task, &.{ name, set }, null);
    return result;
}

export fn mach_port_extract_member(task: u32, name: u32, set: u32) c_int {
    if (serverCall(.port_trap, 23, .{ task, name, set, 0, 0, 0 }, @splat(0))) |result| return @truncate(result);
    const result = trapResult(machTrap4(23, task, name, set, 0));
    if (result == send_invalid_dest) return portMessage(27, task, &.{ name, set }, null);
    return result;
}

export fn mach_port_construct(task: u32, options: *const [6]u32, context: u64, name: *u32) c_int {
    if (serverCall(.port_trap, 24, .{ task, @intFromPtr(options), context, @intFromPtr(name), 0, 0 }, @splat(0))) |result| return @truncate(result);
    const result = trapResult(machTrap4(24, task, @intFromPtr(options), context, @intFromPtr(name)));
    if (result == send_invalid_dest) {
        const body: [8]u32 = options.* ++ .{ @as(u32, @truncate(context)), @as(u32, @truncate(context >> 32)) };
        return portMessage(31, task, &body, name);
    }
    return result;
}

export fn mach_port_destruct(task: u32, name: u32, delta: c_int, guard: u64) c_int {
    if (serverCall(.port_trap, 25, .{ task, name, @as(u32, @bitCast(delta)), guard, 0, 0 }, @splat(0))) |result| return @truncate(result);
    const result = trapResult(machTrap4(25, task, name, @bitCast(@as(isize, delta)), guard));
    if (result == send_invalid_dest) return portMessage(32, task, &.{ name, @bitCast(delta), @as(u32, @truncate(guard)), @as(u32, @truncate(guard >> 32)) }, null);
    return result;
}

const MessageHeader = extern struct {
    bits: u32,
    size: u32,
    remote: u32,
    local: u32,
    voucher: u32,
    id: i32,
};

const MessageVector = extern struct {
    data: u64,
    receive_address: u64,
    send_size: u32,
    receive_size: u32,
};

const message_send: u64 = 0x1;
const message_receive: u64 = 0x2;
const message_send_interrupt: u64 = 0x40;
const message_receive_interrupt: u64 = 0x400;
const message_receive_timeout: u64 = 0x100;
const message_receive_sync_wait: u64 = 0x4000;
const message_vector: u64 = 0x100000000;
const message_send_any: u64 = 0x800000000;
const message_send_interrupted: c_int = 0x10000007;
const message_receive_interrupted: c_int = 0x10004005;
const mach_msg2_trap: usize = 47;

/// mach_msg2_trap. The tracer can change any argument register, so all of them are outputs.
fn machMessage2Trap(args: [8]usize) c_int {
    var x1: usize = undefined;
    var x2: usize = undefined;
    var x3: usize = undefined;
    var x4: usize = undefined;
    var x5: usize = undefined;
    var x6: usize = undefined;
    var x7: usize = undefined;
    var x16: usize = undefined;
    const result = asm volatile ("svc #0x80"
        : [ret] "={x0}" (-> usize),
          [x1] "={x1}" (x1),
          [x2] "={x2}" (x2),
          [x3] "={x3}" (x3),
          [x4] "={x4}" (x4),
          [x5] "={x5}" (x5),
          [x6] "={x6}" (x6),
          [x7] "={x7}" (x7),
          [x16] "={x16}" (x16),
        : [number] "{x16}" (0 -% mach_msg2_trap),
          [a0] "{x0}" (args[0]),
          [a1] "{x1}" (args[1]),
          [a2] "{x2}" (args[2]),
          [a3] "{x3}" (args[3]),
          [a4] "{x4}" (args[4]),
          [a5] "{x5}" (args[5]),
          [a6] "{x6}" (args[6]),
          [a7] "{x7}" (args[7]),
        : .{ .memory = true, .nzcv = true, .x8 = true });
    return trapResult(result);
}

fn optionsAfterInterruption(option64: u64) u64 {
    var options = option64;
    if (options & message_send != 0 and options & message_receive != 0) options &= ~message_receive_sync_wait;
    return options & ~(message_send_interrupt | message_receive_interrupt | message_send);
}

/// The body of mach_msg2_internal in libsyscall, with a server call before the first trap.
fn machMessage2(data: usize, option64: u64, bits_and_send_size: u64, remote_and_local: u64, voucher_and_id: u64, descriptors_and_receive_name: u64, receive_size_and_priority: u64, timeout: u64) c_int {
    const args: [8]usize = .{ data, option64 & ~(message_send_interrupt | message_receive_interrupt), bits_and_send_size, remote_and_local, voucher_and_id, descriptors_and_receive_name, receive_size_and_priority, timeout };
    // The server answers only a send or a receive alone, without a vector.
    const kind = option64 & (message_send | message_receive | message_vector);
    // After a wait in the shim, the first trap gets the time that is left of the timeout.
    var first = args;
    const served = if (kind == message_send)
        serverCall(.mach_msg, mach_msg2_trap, args[0..6].*, args[6..8].*)
    else if (kind == message_receive)
        serverReceive(&first)
    else
        null;
    var result: c_int = if (served) |value| @truncate(value) else machMessage2Trap(first);
    if (result == 0) return 0;
    if (option64 & message_send_interrupt == 0) {
        while (result == message_send_interrupted) result = machMessage2Trap(args);
    }
    if (option64 & message_receive_interrupt == 0) {
        var retry = args;
        retry[1] = optionsAfterInterruption(option64);
        retry[2] = bits_and_send_size & 0xffffffff;
        while (result == message_receive_interrupted) result = machMessage2Trap(retry);
    }
    return result;
}

export fn mach_msg2_internal(data: ?*anyopaque, option64: u64, bits_and_send_size: u64, remote_and_local: u64, voucher_and_id: u64, descriptors_and_receive_name: u64, receive_size_and_priority: u64, timeout: u64) c_int {
    return machMessage2(@intFromPtr(data), option64, bits_and_send_size, remote_and_local, voucher_and_id, descriptors_and_receive_name, receive_size_and_priority, timeout);
}

fn pair(low: u32, high: u32) u64 {
    return @as(u64, high) << 32 | low;
}

/// The inline mach_msg2 of the XNU message.h header.
fn machMessage2Header(data: usize, option64: u64, header: MessageHeader, send_size: u32, receive_size: u32, receive_name: u32, timeout: u64, priority: u32) c_int {
    const base: *const MessageHeader = if (option64 & message_vector != 0)
        @ptrFromInt(@as(*const MessageVector, @ptrFromInt(data)).data)
    else
        @ptrFromInt(data);
    const descriptors: u32 = if (option64 & message_send != 0 and base.bits & mach_msg_complex != 0)
        @as(*const u32, @ptrFromInt(@intFromPtr(base) + @sizeOf(MessageHeader))).*
    else
        0;
    return machMessage2(data, option64, pair(header.bits, send_size), pair(header.remote, header.local), pair(header.voucher, @bitCast(header.id)), pair(descriptors, receive_name), pair(receive_size, priority), timeout);
}

export fn mach_msg_overwrite(message: *MessageHeader, option: c_int, send_size: u32, receive_limit: u32, receive_name: u32, timeout: u32, notify: u32, receive_message: ?*MessageHeader, _: u32) c_int {
    var option64: u64 = @bitCast(@as(i64, option));
    var priority: u32 = 0;
    var vectors: [2]MessageVector = undefined;
    var aux: [128]u8 align(8) = undefined;
    // A separate receive buffer needs the vector form.
    if (option64 & message_receive != 0 and receive_message != null) {
        option64 |= message_vector;
        vectors[0] = .{ .data = @intFromPtr(message), .receive_address = @intFromPtr(receive_message), .send_size = send_size, .receive_size = receive_limit };
        vectors[1] = .{ .data = @intFromPtr(&aux), .receive_address = 0, .send_size = 0, .receive_size = aux.len };
    }
    if (option64 & message_send != 0) priority = notify;
    if (option64 & message_receive != 0 and option64 & message_send == 0 and option64 & message_receive_sync_wait != 0)
        message.remote = notify;
    option64 |= message_send_any;
    if (option64 & message_vector != 0)
        return machMessage2Header(@intFromPtr(&vectors), option64, message.*, 2, 2, receive_name, timeout, priority);
    return machMessage2Header(@intFromPtr(message), option64, message.*, send_size, receive_limit, receive_name, timeout, priority);
}

export fn mach_msg(message: *MessageHeader, option: c_int, send_size: u32, receive_size: u32, receive_name: u32, timeout: u32, notify: u32) c_int {
    return mach_msg_overwrite(message, option, send_size, receive_size, receive_name, timeout, notify, null, 0);
}
