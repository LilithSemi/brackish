// A descriptor returned through seccomp is installed in the blocked task
// and returned from that same syscall by the kernel.
const std = @import("std");
const linux = std.os.linux;
const seccomp = linux.SECCOMP;

pub const Notification = seccomp.notif;
pub const syscall_number = 8193;
/// Argument 2 of the descriptor call. The filter sends the call to the listener only with this value.
/// On arm64 seccomp reads argument 0 from orig_x0, and a ptrace register write does not change it on all kernels.
/// Arguments 1 to 5 come from the registers that the tracer writes.
pub const call_marker: u64 = 0x5a17_c0de_9b3e_4d21;

pub fn receive(listener: linux.fd_t, notification: *Notification) linux.E {
    @memset(std.mem.asBytes(notification), 0);
    return linux.errno(linux.ioctl(listener, seccomp.IOCTL_NOTIF.RECV, @intFromPtr(notification)));
}

pub fn returnDescriptor(listener: linux.fd_t, id: u64, descriptor: linux.fd_t, close_on_exec: bool) linux.E {
    if (descriptor < 0) return .BADF;
    const request: seccomp.notif_addfd = .{
        .id = id,
        .flags = seccomp.ADDFD_FLAG.SEND,
        .srcfd = @intCast(descriptor),
        .newfd = 0,
        .newfd_flags = if (close_on_exec) @as(u32, @bitCast(linux.O{ .CLOEXEC = true })) else 0,
    };
    return linux.errno(linux.ioctl(listener, seccomp.IOCTL_NOTIF.ADDFD, @intFromPtr(&request)));
}

pub fn returnError(listener: linux.fd_t, id: u64, reason: linux.E) linux.E {
    if (reason == .SUCCESS) return .INVAL;
    const response: seccomp.notif_resp = .{
        .id = id,
        .val = 0,
        .@"error" = -@as(i32, @intCast(@backingInt(reason))),
        .flags = 0,
    };
    return linux.errno(linux.ioctl(listener, seccomp.IOCTL_NOTIF.SEND, @intFromPtr(&response)));
}

const Rights = extern struct {
    header: linux.cmsghdr,
    fd: linux.fd_t,

    const size = @offsetOf(Rights, "fd") + @sizeOf(linux.fd_t);
    const socket = linux.SOL.SOCKET;
    const descriptor = 1; // SCM_RIGHTS
};

// Only trusted bootstrap code owns the sending endpoint.
pub fn announceListener(channel: linux.fd_t) bool {
    const installed = installFilter(syscall_number, call_marker);
    const listener: linux.fd_t = if (linux.errno(installed) == .SUCCESS) @intCast(installed) else -1;
    defer if (listener >= 0) {
        _ = linux.close(listener);
    };
    const payload = [1]u8{@intFromBool(listener >= 0)};
    const buffers = [1]std.posix.iovec_const{.{ .base = &payload, .len = payload.len }};
    const rights: Rights = .{
        .header = .{ .len = Rights.size, .level = Rights.socket, .type = Rights.descriptor },
        .fd = listener,
    };
    const message: linux.msghdr_const = .{
        .name = null,
        .namelen = 0,
        .iov = &buffers,
        .iovlen = buffers.len,
        .control = if (listener >= 0) &rights else null,
        .controllen = if (listener >= 0) @sizeOf(Rights) else 0,
        .flags = 0,
    };
    while (true) {
        const result = linux.sendmsg(channel, &message, linux.MSG.NOSIGNAL);
        if (linux.errno(result) == .INTR) continue;
        return result == payload.len;
    }
}

pub fn takeListener(channel: linux.fd_t) !?linux.fd_t {
    var payload: [1]u8 = undefined;
    var buffers = [1]std.posix.iovec{.{ .base = &payload, .len = payload.len }};
    var rights = std.mem.zeroes(Rights);
    var message: linux.msghdr = .{
        .name = null,
        .namelen = 0,
        .iov = &buffers,
        .iovlen = buffers.len,
        .control = &rights,
        .controllen = @sizeOf(Rights),
        .flags = 0,
    };
    while (true) {
        const count = linux.recvmsg(channel, &message, linux.MSG.CMSG_CLOEXEC);
        if (linux.errno(count) == .INTR) continue;
        if (count != payload.len) return error.DescriptorBootstrapFailed;
        break;
    }
    const listener: ?linux.fd_t = if (message.controllen >= Rights.size and
        rights.header.level == Rights.socket and rights.header.type == Rights.descriptor)
        rights.fd
    else
        null;
    errdefer if (listener) |fd| {
        _ = linux.close(fd);
    };
    if (message.flags & (linux.MSG.TRUNC | linux.MSG.CTRUNC) != 0)
        return error.DescriptorBootstrapFailed;
    switch (payload[0]) {
        0 => if (message.controllen != 0) return error.DescriptorBootstrapFailed,
        1 => if (listener == null or rights.header.len != Rights.size) return error.DescriptorBootstrapFailed,
        else => return error.DescriptorBootstrapFailed,
    }
    return listener;
}

pub fn complete(listener: linux.fd_t, task: linux.pid_t, cookie: usize, descriptor: linux.fd_t, close_on_exec: bool, log: ?*@import("sysctl.zig").KernelMessages) !void {
    var watched = [1]linux.pollfd{.{ .fd = listener, .events = linux.POLL.IN, .revents = 0 }};
    for (0..100) |_| {
        const ready = linux.poll(&watched, 1, 50);
        if (linux.errno(ready) == .INTR) continue;
        if (ready == 0) {
            // Let the normal trace loop handle a signal or syscall stop that
            // won the race with seccomp. WNOWAIT leaves it queued.
            var stop: linux.siginfo_t = std.mem.zeroes(linux.siginfo_t);
            const result = linux.waitid(.PID, task, &stop, linux.W.STOPPED | linux.W.EXITED | linux.W.NOHANG | linux.W.NOWAIT, null);
            if (linux.errno(result) == .SUCCESS and @backingInt(stop.signo) != 0) return;
            continue;
        }
        if (ready != 1 or watched[0].revents & linux.POLL.IN == 0)
            return error.DescriptorNotificationMissing;
        var notification: Notification = undefined;
        switch (receive(listener, &notification)) {
            .INTR, .NOENT => continue,
            .SUCCESS => {},
            else => return error.DescriptorNotificationFailed,
        }
        if (notification.pid != @as(u32, @intCast(task)) or notification.data.nr != syscall_number or notification.data.arg1 != cookie) {
            if (log) |messages| messages.print("Seatbelt: thread {d} rejected descriptor notification from thread {d}\n", .{ task, notification.pid });
            if (returnError(listener, notification.id, .PERM) != .SUCCESS)
                return error.DescriptorNotificationFailed;
            continue;
        }
        const outcome = returnDescriptor(listener, notification.id, descriptor, close_on_exec);
        if (outcome != .SUCCESS and outcome != .NOENT) {
            if (log) |messages| messages.print("Seatbelt: thread {d} descriptor delivery failed ({s})\n", .{ task, @tagName(outcome) });
            if (returnError(listener, notification.id, outcome) != .SUCCESS)
                return error.DescriptorNotificationFailed;
        }
        return;
    }
    return error.DescriptorNotificationMissing;
}

fn installFilter(number: u32, marker: u64) usize {
    const Instruction = extern struct { code: u16, yes: u8 = 0, no: u8 = 0, value: u32 };
    const Program = extern struct { length: u16, instructions: [*]const Instruction };
    const instructions = [_]Instruction{
        .{ .code = 0x20, .value = @offsetOf(seccomp.data, "nr") },
        .{ .code = 0x15, .no = 5, .value = number },
        .{ .code = 0x20, .value = @offsetOf(seccomp.data, "arg2") },
        .{ .code = 0x15, .no = 3, .value = @truncate(marker) },
        .{ .code = 0x20, .value = @offsetOf(seccomp.data, "arg2") + 4 },
        .{ .code = 0x15, .no = 1, .value = @truncate(marker >> 32) },
        .{ .code = 0x06, .value = seccomp.RET.USER_NOTIF },
        .{ .code = 0x06, .value = seccomp.RET.ALLOW },
    };
    const program: Program = .{ .length = instructions.len, .instructions = &instructions };
    const privilege = linux.prctl(@backingInt(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0);
    if (linux.errno(privilege) != .SUCCESS) return privilege;
    return linux.seccomp(seccomp.SET_MODE_FILTER, seccomp.FILTER_FLAG.NEW_LISTENER, &program);
}

test "seccomp returns only the descriptor selected for the matching notification" {
    const Worker = struct {
        listener: std.atomic.Value(i32) = .init(0),
        file_ok: bool = false,
        error_ok: bool = false,
        plain_ok: bool = false,

        fn run(self: *@This()) void {
            const result = installFilter(@backingInt(linux.SYS.gettid), call_marker);
            if (linux.errno(result) != .SUCCESS) {
                self.listener.store(-1, .release);
                return;
            }
            self.listener.store(@intCast(result), .release);
            const tid: usize = @intCast(linux.gettid());
            const low = call_marker & 0xffffffff;
            const high = call_marker & ~@as(u64, 0xffffffff);
            self.plain_ok = linux.syscall3(.gettid, 0, 0, 0) == tid and linux.syscall3(.gettid, call_marker, 0, 0) == tid and
                linux.syscall3(.gettid, 0, 0, low) == tid and linux.syscall3(.gettid, 0, 0, high) == tid;
            const opened = linux.syscall3(.gettid, 0, 0, call_marker);
            if (linux.errno(opened) != .SUCCESS) return;
            const fd: linux.fd_t = @intCast(opened);
            defer _ = linux.close(fd);
            var bytes: [4]u8 = undefined;
            self.file_ok = linux.read(fd, &bytes, bytes.len) == bytes.len and
                std.mem.eql(u8, &bytes, "kept") and linux.fcntl(fd, linux.F.GETFD, 0) == 1;
            self.error_ok = linux.errno(linux.syscall3(.gettid, 0, 0, call_marker)) == .PERM;
        }
    };

    var fixture = std.testing.tmpDir(.{});
    defer fixture.cleanup();
    try fixture.dir.writeFile(std.testing.io, .{ .sub_path = "file", .data = "kept" });
    const descriptor = linux.openat(fixture.dir.handle, "file", .{ .CLOEXEC = true }, 0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(descriptor));
    defer _ = linux.close(@intCast(descriptor));

    var worker: Worker = .{};
    const thread = try std.Thread.spawn(.{}, Worker.run, .{&worker});
    var joined = false;
    defer if (!joined) thread.join();
    var listener = worker.listener.load(.acquire);
    while (listener == 0) {
        _ = linux.sched_yield();
        listener = worker.listener.load(.acquire);
    }
    if (listener < 0) return error.SkipZigTest;
    defer _ = linux.close(listener);
    var watched = [1]linux.pollfd{.{ .fd = listener, .events = linux.POLL.IN, .revents = 0 }};
    try std.testing.expectEqual(@as(usize, 1), linux.poll(&watched, 1, 5000));
    var note: Notification = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, receive(listener, &note));
    try std.testing.expectEqual(@as(i32, @backingInt(linux.SYS.gettid)), note.data.nr);
    try std.testing.expectEqual(linux.E.NOENT, returnDescriptor(listener, note.id +% 1, @intCast(descriptor), true));
    try std.testing.expectEqual(linux.E.SUCCESS, returnDescriptor(listener, note.id, @intCast(descriptor), true));
    try std.testing.expectEqual(@as(usize, 1), linux.poll(&watched, 1, 5000));
    try std.testing.expectEqual(linux.E.SUCCESS, receive(listener, &note));
    try std.testing.expectEqual(linux.E.SUCCESS, returnError(listener, note.id, .PERM));
    thread.join();
    joined = true;
    try std.testing.expect(worker.file_ok);
    try std.testing.expect(worker.error_ok);
    try std.testing.expect(worker.plain_ok);
}

test "ptrace syscall rewrite reaches the descriptor listener" {
    const descriptor_call = syscall_number;
    const cookie = 0x1729aabb;
    var handoff: [2]linux.fd_t = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC, 0, &handoff)));
    const child_result = linux.fork();
    if (linux.errno(child_result) != .SUCCESS) {
        _ = linux.close(handoff[0]);
        _ = linux.close(handoff[1]);
        return error.ForkFailed;
    }
    if (child_result == 0) {
        _ = linux.close(handoff[0]);
        if (!announceListener(handoff[1])) linux.exit(1);
        _ = linux.close(handoff[1]);
        if (linux.errno(linux.ptrace(linux.PTRACE.TRACEME, 0, 0, 0, 0)) != .SUCCESS) linux.exit(2);
        _ = linux.kill(linux.getpid(), .STOP);
        // The tracer writes the marker. The child passes another value, as a guest does.
        const installed = linux.syscall3(.gettid, 0, cookie, 0x1234);
        if (linux.errno(installed) != .SUCCESS or installed > std.math.maxInt(linux.fd_t)) linux.exit(3);
        var payload: [4]u8 = undefined;
        if (linux.read(@intCast(installed), &payload, payload.len) != payload.len or
            !std.mem.eql(u8, &payload, "kept")) linux.exit(4);
        linux.exit(0);
    }
    const child: linux.pid_t = @intCast(child_result);
    var reaped = false;
    defer if (!reaped) {
        _ = linux.kill(child, .KILL);
        var ignored: i32 = undefined;
        _ = linux.waitpid(child, &ignored, 0);
    };
    _ = linux.close(handoff[1]);
    defer _ = linux.close(handoff[0]);
    const listener = try takeListener(handoff[0]) orelse return error.SkipZigTest;
    defer _ = linux.close(listener);
    try std.testing.expectEqual(@as(usize, 1), linux.fcntl(listener, linux.F.GETFD, 0));

    var status: i32 = undefined;
    try std.testing.expectEqual(child_result, linux.waitpid(child, &status, 0));
    try std.testing.expectEqual(@as(i32, 0x137f), status);

    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.ptrace(linux.PTRACE.SETOPTIONS, child, 0, linux.PTRACE.O.TRACESYSGOOD, 0)));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.ptrace(linux.PTRACE.SYSCALL, child, 0, 0, 0)));
    try std.testing.expectEqual(child_result, linux.waitpid(child, &status, 0));
    try std.testing.expectEqual(@as(i32, 0x857f), status);
    try rewriteSyscall(child, descriptor_call, call_marker);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.ptrace(linux.PTRACE.SYSCALL, child, 0, 0, 0)));
    var fixture = std.testing.tmpDir(.{});
    defer fixture.cleanup();
    try fixture.dir.writeFile(std.testing.io, .{ .sub_path = "file", .data = "kept" });
    const descriptor = linux.openat(fixture.dir.handle, "file", .{ .CLOEXEC = true }, 0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(descriptor));
    defer _ = linux.close(@intCast(descriptor));
    try complete(listener, child, cookie, @intCast(descriptor), true, null);
    try std.testing.expectEqual(child_result, linux.waitpid(child, &status, 0));
    reaped = status & 0xff != 0x7f;
    try std.testing.expectEqual(@as(i32, 0x857f), status);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.ptrace(linux.PTRACE.CONT, child, 0, 0, 0)));
    try std.testing.expectEqual(child_result, linux.waitpid(child, &status, 0));
    reaped = status & 0xff != 0x7f;
    try std.testing.expectEqual(@as(i32, 0), status);
}

/// Change the syscall number and argument 2 of a tracee at its syscall entry
/// stop. The tracer writes the marker in the same way.
fn rewriteSyscall(child: linux.pid_t, number: u32, marker: u64) !void {
    // x2 is word 2 of the arm64 NT_PRSTATUS set. rdx is word 12 and orig_rax word 15 on x86_64.
    const arm = @import("builtin").cpu.arch == .aarch64;
    var regs: [34]usize = undefined;
    const length: usize = if (arm) 34 * @sizeOf(usize) else 27 * @sizeOf(usize);
    var iov: std.posix.iovec = .{ .base = @ptrCast(&regs), .len = length };
    if (linux.errno(linux.ptrace(linux.PTRACE.GETREGSET, child, 1, @intFromPtr(&iov), 0)) != .SUCCESS) return error.TraceFailed;
    regs[if (arm) 2 else 12] = marker;
    if (!arm) regs[15] = number;
    if (linux.errno(linux.ptrace(linux.PTRACE.SETREGSET, child, 1, @intFromPtr(&iov), 0)) != .SUCCESS) return error.TraceFailed;
    if (!arm) return;
    var value: i32 = @intCast(number);
    var call: std.posix.iovec = .{ .base = @ptrCast(&value), .len = @sizeOf(i32) };
    if (linux.errno(linux.ptrace(linux.PTRACE.SETREGSET, child, 0x404, @intFromPtr(&call), 0)) != .SUCCESS) // NT_ARM_SYSTEM_CALL
        return error.TraceFailed;
}
