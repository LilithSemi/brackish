const std = @import("std");
const linux = std.os.linux;

const SocketAddress = linux.sockaddr.un;
const address_length = @offsetOf(SocketAddress, "path") + 1 + 16;
const backlog = 4;
const scm_rights = 1;
const add_seals = 1033;
const seals = 1 | 2 | 4; // Seal the seal set, shrinking, and growing.

pub const Rendezvous = struct {
    listener: linux.fd_t,
    address: SocketAddress,
    pub const length = address_length;

    pub fn init() !Rendezvous {
        var address: SocketAddress = .{ .path = @splat(0) };
        const name = address.path[1..][0..16];
        if (linux.getrandom(name.ptr, name.len, 0) != name.len) return error.RandomUnavailable;

        const result = linux.socket(linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0);
        if (linux.errno(result) != .SUCCESS) return error.SocketUnavailable;
        const listener: linux.fd_t = @intCast(result);
        errdefer _ = linux.close(listener);
        if (linux.errno(linux.bind(listener, @ptrCast(&address), length)) != .SUCCESS or
            linux.errno(linux.listen(listener, backlog)) != .SUCCESS)
            return error.SocketUnavailable;
        return .{ .listener = listener, .address = address };
    }

    pub fn deinit(self: Rendezvous) void {
        _ = linux.close(self.listener);
    }

    // The tracing loop calls this after the intended task's connect completes.
    pub fn send(self: Rendezvous, task: linux.pid_t, backing: linux.fd_t) !void {
        for (0..backlog + 1) |_| {
            const accepted = linux.accept4(self.listener, null, null, linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK);
            switch (linux.errno(accepted)) {
                .INTR => continue,
                .SUCCESS => {},
                else => return error.ConnectionUnavailable,
            }
            const connection: linux.fd_t = @intCast(accepted);
            defer _ = linux.close(connection);
            var credentials: extern struct { pid: linux.pid_t, uid: linux.uid_t, gid: linux.gid_t } = undefined;
            var size: linux.socklen_t = @sizeOf(@TypeOf(credentials));
            if (linux.errno(linux.getsockopt(connection, linux.SOL.SOCKET, linux.SO.PEERCRED, std.mem.asBytes(&credentials), &size)) != .SUCCESS or
                size != @sizeOf(@TypeOf(credentials)) or credentials.pid != task)
                continue;

            const control: Control = .{
                .header = .{ .len = Control.length, .level = linux.SOL.SOCKET, .type = scm_rights },
                .fd = backing,
            };
            const byte: u8 = 0;
            const buffers = [_]std.posix.iovec_const{.{ .base = @ptrCast(&byte), .len = 1 }};
            const message: linux.msghdr_const = .{
                .name = null,
                .namelen = 0,
                .iov = &buffers,
                .iovlen = buffers.len,
                .control = &control,
                .controllen = @sizeOf(Control),
                .flags = 0,
            };
            if (linux.sendmsg(connection, &message, linux.MSG.NOSIGNAL) != 1) return error.DescriptorUnavailable;
            return;
        }
        return error.ConnectionUnavailable;
    }
};

pub const Control = extern struct {
    header: linux.cmsghdr,
    fd: linux.fd_t,

    pub const length = @offsetOf(Control, "fd") + @sizeOf(linux.fd_t);
};

pub fn receive(socket: linux.fd_t) !linux.fd_t {
    var byte: u8 = undefined;
    var control: Control = std.mem.zeroes(Control);
    var buffers = [_]std.posix.iovec{.{ .base = @ptrCast(&byte), .len = 1 }};
    var message: linux.msghdr = .{
        .name = null,
        .namelen = 0,
        .iov = &buffers,
        .iovlen = buffers.len,
        .control = &control,
        .controllen = @sizeOf(Control),
        .flags = 0,
    };
    if (linux.recvmsg(socket, &message, linux.MSG.CMSG_CLOEXEC | linux.MSG.DONTWAIT) != 1 or
        message.controllen < Control.length or control.header.len != Control.length or
        control.header.level != linux.SOL.SOCKET or control.header.type != scm_rights or control.fd < 0)
        return error.DescriptorUnavailable;
    return control.fd;
}

pub fn create() !linux.fd_t {
    const result = linux.memfd_create("brackish-mach-memory", linux.MFD.CLOEXEC | linux.MFD.ALLOW_SEALING);
    if (linux.errno(result) != .SUCCESS) return error.MemoryBackingUnavailable;
    return @intCast(result);
}

pub fn sizeAndSeal(fd: linux.fd_t, size: usize) !void {
    if (linux.errno(linux.ftruncate(fd, @intCast(size))) != .SUCCESS) return error.MemoryBackingUnavailable;
    if (linux.errno(linux.fcntl(fd, add_seals, seals)) != .SUCCESS) return error.MemoryBackingUnavailable;
}

pub fn allocate(size: usize) !linux.fd_t {
    const fd = try create();
    errdefer _ = linux.close(fd);
    try sizeAndSeal(fd, size);
    return fd;
}

test "a peer-checked transfer shares the memory object after closing the descriptors" {
    const page = std.heap.pageSize();
    var backing = try allocate(page);
    defer if (backing >= 0) {
        _ = linux.close(backing);
    };
    const rendezvous = try Rendezvous.init();
    defer rendezvous.deinit();

    const parent = linux.mmap(null, page, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED }, backing, 0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(parent));
    defer _ = linux.munmap(@ptrFromInt(parent), page);

    const client_result = linux.socket(linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC, 0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(client_result));
    const client: linux.fd_t = @intCast(client_result);
    defer _ = linux.close(client);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.connect(client, @ptrCast(&rendezvous.address), Rendezvous.length)));
    try std.testing.expectError(error.ConnectionUnavailable, rendezvous.send(0, backing));
    var byte: u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), linux.read(client, @ptrCast(&byte), 1));

    const peer_result = linux.socket(linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC, 0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(peer_result));
    const peer: linux.fd_t = @intCast(peer_result);
    defer _ = linux.close(peer);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.connect(peer, @ptrCast(&rendezvous.address), Rendezvous.length)));
    try rendezvous.send(linux.getpid(), backing);
    _ = linux.close(backing);
    backing = -1;

    var control: Control = std.mem.zeroes(Control);
    var buffers = [_]std.posix.iovec{.{ .base = @ptrCast(&byte), .len = 1 }};
    var message: linux.msghdr = .{
        .name = null,
        .namelen = 0,
        .iov = &buffers,
        .iovlen = buffers.len,
        .control = &control,
        .controllen = @sizeOf(Control),
        .flags = 0,
    };
    try std.testing.expectEqual(@as(usize, 1), linux.recvmsg(peer, &message, linux.MSG.CMSG_CLOEXEC));
    try std.testing.expectEqual(@as(usize, Control.length), control.header.len);
    try std.testing.expectEqual(linux.E.PERM, linux.errno(linux.ftruncate(control.fd, 0)));
    const alias = linux.mmap(null, page, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED }, control.fd, 0);
    _ = linux.close(control.fd);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(alias));
    defer _ = linux.munmap(@ptrFromInt(alias), page);
    @as(*u32, @ptrFromInt(alias)).* = 0x12345678;
    try std.testing.expectEqual(@as(u32, 0x12345678), @as(*u32, @ptrFromInt(parent)).*);
}
