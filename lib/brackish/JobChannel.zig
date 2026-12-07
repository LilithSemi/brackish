//! Private transport between the daemon and a container's resident tracer.
const std = @import("std");
const linux = std.os.linux;

pub const max_payload = 64 * 1024;
pub const max_arguments = 1024;
/// A job field from `brackish exec --host-dotfiles`. The guest zsh then reads the
/// dotfiles of the mounted home.
pub const host_dotfiles_field = "DOTFILES=host";
pub const Descriptors = [4]linux.fd_t; // stdio, then the daemon client
const max_descriptors = 11;
const control_offset = @sizeOf(linux.cmsghdr);

fn controlLength(count: usize) usize {
    return control_offset + count * @sizeOf(linux.fd_t);
}

const Rights = extern struct {
    header: linux.cmsghdr = .{ .len = 0, .level = linux.SOL.SOCKET, .type = 1 },
    descriptors: [max_descriptors]linux.fd_t = @splat(-1),
};

pub fn send(fd: linux.fd_t, payload: []const u8, descriptors: []const linux.fd_t) !void {
    if (payload.len == 0 or payload.len > max_payload) return error.InvalidJobRequest;
    if (descriptors.len == 0 or descriptors.len > max_descriptors)
        return error.InvalidJobRequest;
    var rights: Rights = .{};
    rights.header.len = controlLength(descriptors.len);
    @memcpy(rights.descriptors[0..descriptors.len], descriptors);
    var vector: std.posix.iovec_const = .{ .base = payload.ptr, .len = payload.len };
    var message = std.mem.zeroes(linux.msghdr_const);
    message.iov = @ptrCast(&vector);
    message.iovlen = 1;
    message.control = &rights;
    message.controllen = std.mem.alignForward(usize, rights.header.len, @alignOf(Rights));
    while (true) {
        const result = linux.sendmsg(fd, &message, linux.MSG.NOSIGNAL | linux.MSG.DONTWAIT);
        switch (linux.errno(result)) {
            .INTR => continue,
            .AGAIN => return error.JobChannelBusy,
            .SUCCESS => if (result == payload.len) return,
            else => {},
        }
        return error.JobChannelUnavailable;
    }
}

pub fn reply(fd: linux.fd_t, payload: []const u8) void {
    while (linux.errno(linux.sendto(fd, payload.ptr, payload.len, linux.MSG.NOSIGNAL | linux.MSG.DONTWAIT, null, 0)) == .INTR) {}
}

pub const Request = struct {
    payload: []const u8,
    descriptors: [max_descriptors]linux.fd_t,
    descriptor_count: usize,

    pub fn files(self: *const Request) []const linux.fd_t {
        return self.descriptors[0..self.descriptor_count];
    }

    pub fn deinit(self: Request) void {
        for (self.files()) |fd| _ = linux.close(fd);
    }
};

pub fn receive(fd: linux.fd_t, buffer: *[max_payload]u8) !?Request {
    var rights: Rights = .{ .descriptors = @splat(-1) };
    var vector: std.posix.iovec = .{ .base = buffer, .len = buffer.len };
    var message = std.mem.zeroes(linux.msghdr);
    message.iov = @ptrCast(&vector);
    message.iovlen = 1;
    message.control = &rights;
    message.controllen = @sizeOf(Rights);
    const count = while (true) {
        const result = linux.recvmsg(fd, &message, linux.MSG.DONTWAIT | linux.MSG.CMSG_CLOEXEC);
        switch (linux.errno(result)) {
            .INTR => continue,
            .AGAIN => return null,
            .SUCCESS => break result,
            else => return error.JobChannelUnavailable,
        }
    };
    errdefer for (rights.descriptors) |descriptor| {
        if (descriptor >= 0) _ = linux.close(descriptor);
    };
    if (count == 0) return error.JobChannelClosed;
    if (message.flags & (linux.MSG.TRUNC | linux.MSG.CTRUNC) != 0 or
        rights.header.len < controlLength(1) or
        rights.header.len > @sizeOf(Rights) or rights.header.len > message.controllen or
        (rights.header.len - control_offset) % @sizeOf(linux.fd_t) != 0 or
        rights.header.level != linux.SOL.SOCKET or rights.header.type != 1)
        return error.InvalidJobRequest;
    return .{
        .payload = buffer[0..count],
        .descriptors = rights.descriptors,
        .descriptor_count = (rights.header.len - control_offset) / @sizeOf(linux.fd_t),
    };
}

pub fn decodeArguments(payload: []const u8, argv: *[max_arguments][*:0]const u8) ![]const [*:0]const u8 {
    if (payload.len == 0 or payload[0] != '/') return error.InvalidJobRequest;
    var count: usize = 0;
    var rest = payload;
    while (rest.len > 0) {
        if (count == max_arguments) return error.InvalidJobRequest;
        const end = std.mem.indexOfScalar(u8, rest, 0) orelse return error.InvalidJobRequest;
        argv[count] = rest[0..end :0].ptr;
        count += 1;
        rest = rest[end + 1 ..];
    }
    return argv[0..count];
}

test "job channel transfers arguments and close-on-exec descriptors" {
    var pipe: [2]linux.fd_t = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.pipe2(&pipe, .{ .CLOEXEC = true })));
    defer for (pipe) |fd| {
        _ = linux.close(fd);
    };
    var endpoints: [2]linux.fd_t = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC, 0, &endpoints)));
    defer for (endpoints) |fd| {
        _ = linux.close(fd);
    };
    var buffer: [max_payload]u8 = undefined;
    try std.testing.expect((try receive(endpoints[1], &buffer)) == null);
    try send(endpoints[0], "/bin/echo\x00\x00one two\x00", &.{ pipe[0], pipe[1], pipe[1], endpoints[0], pipe[0] });
    const request = (try receive(endpoints[1], &buffer)).?;
    defer request.deinit();
    var argv: [max_arguments][*:0]const u8 = undefined;
    const args = try decodeArguments(request.payload, &argv);
    try std.testing.expectEqual(@as(usize, 3), args.len);
    try std.testing.expectEqualStrings("", std.mem.span(args[1]));
    try std.testing.expectEqualStrings("one two", std.mem.span(args[2]));
    try std.testing.expectError(error.InvalidJobRequest, decodeArguments("/bin/echo", &argv));
    try std.testing.expectEqual(@as(usize, 5), request.files().len);
    for (request.files()) |fd|
        try std.testing.expectEqual(@as(usize, linux.FD_CLOEXEC), linux.fcntl(fd, linux.F.GETFD, 0));
}
