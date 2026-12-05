const std = @import("std");
const chorus = @import("chorus");
const linux = std.os.linux;
const AudioOutput = @This();

pub const socket_name = "audio-brackish";
const period_frames = 512;
const packet_bytes = period_frames * 2 * @sizeOf(f32);
const queue_periods = 4;
const start_periods = 3;

context: *chorus.Context,
fd: linux.fd_t,
packets: [queue_periods][packet_bytes]u8 = undefined,
head: usize = 0,
queued: usize = 0,
offset: usize = 0,
playing: bool = false,
priming_bytes: usize = 0,

/// Bind within a private Brackish workspace. The caller owns the pathname.
pub fn bind(path: []const u8) !linux.fd_t {
    var address: linux.sockaddr.un = .{ .path = @splat(0) };
    if (path.len >= address.path.len) return error.AudioSocketPathTooLong;
    @memcpy(address.path[0..path.len], path);
    const opened = linux.socket(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0);
    if (linux.errno(opened) != .SUCCESS) return error.AudioSocketUnavailable;
    const fd: linux.fd_t = @intCast(opened);
    errdefer _ = linux.close(fd);
    if (linux.errno(linux.bind(fd, @ptrCast(&address), @sizeOf(linux.sockaddr.un))) != .SUCCESS)
        return error.AudioSocketUnavailable;
    return fd;
}

/// BRACKISH_AUDIO=0 turns audio output off.
pub fn enabled(env: *const std.process.Environ.Map) bool {
    const value = env.get("BRACKISH_AUDIO") orelse return true;
    return !std.mem.eql(u8, value, "0");
}

/// The socket must be nonblocking and remain open until deinit returns.
pub fn init(self: *AudioOutput, io: std.Io, env: *const std.process.Environ.Map, fd: linux.fd_t) !void {
    if (!enabled(env)) return error.AudioDisabled;
    const context = try chorus.Context.init(std.heap.page_allocator, io, .{
        .app_name = "Brackish",
        .environ = env,
        .backend = .pipewire,
    });
    errdefer context.deinit();
    self.* = .{ .context = context, .fd = fd };
    const stream = try context.openStream(.{
        .direction = .playback,
        .format = .{ .sample = .f32, .rate = 48000, .channels = .stereo },
        .latency_frames = period_frames,
        .callback = .{ .ctx = self, .func = render },
    });
    try stream.start();
}

pub fn dispatch(self: *AudioOutput) !void {
    if (try self.context.dispatch() == .disconnected) return error.AudioDisconnected;
}

pub fn deinit(self: *AudioOutput) void {
    self.context.deinit();
}

fn render(user: ?*anyopaque, _: *chorus.Stream, buffer: chorus.Stream.Buffer) chorus.Stream.Status {
    const self: *AudioOutput = @ptrCast(@alignCast(user.?));
    self.fill(buffer.bytes);
    return .@"continue";
}

fn refill(self: *AudioOutput) void {
    // Bound socket work even if a sender floods the queue with malformed packets.
    for (0..queue_periods) |_| {
        if (self.queued == queue_periods) break;
        const tail = (self.head + self.queued) % queue_periods;
        const length = linux.recvfrom(self.fd, &self.packets[tail], packet_bytes, linux.MSG.TRUNC, null, null);
        if (linux.errno(length) != .SUCCESS) break;
        if (length == packet_bytes) self.queued += 1;
    }
}

fn fill(self: *AudioOutput, dest: []u8) void {
    if (dest.len == 0) return;
    self.refill();
    if (!self.playing and self.queued < start_periods) {
        // A short sound can contain fewer than start_periods packets.
        // Give it a bounded wait, starting only once a packet arrives.
        if (self.queued == 0 or self.priming_bytes < (start_periods - 1) * packet_bytes) {
            if (self.queued != 0) self.priming_bytes +|= dest.len;
            @memset(dest, 0);
            return;
        }
    }
    self.playing = true;
    var output = dest;
    while (output.len != 0) {
        if (self.queued == 0 and output.len < dest.len) self.refill();
        if (self.queued == 0) {
            self.playing = false;
            self.priming_bytes = 0;
            @memset(output, 0);
            return;
        }
        const size = @min(output.len, packet_bytes - self.offset);
        @memcpy(output[0..size], self.packets[self.head][self.offset..][0..size]);
        self.offset += size;
        output = output[size..];
        if (self.offset == packet_bytes) {
            self.offset = 0;
            self.head = (self.head + 1) % queue_periods;
            self.queued -= 1;
        }
    }
}

test "BRACKISH_AUDIO=0 disables audio" {
    var env: std.process.Environ.Map = .init(std.testing.allocator);
    defer env.deinit();
    try std.testing.expect(enabled(&env));
    try env.put("BRACKISH_AUDIO", "1");
    try std.testing.expect(enabled(&env));
    try env.put("BRACKISH_AUDIO", "0");
    try std.testing.expect(!enabled(&env));
}

test "audio periods survive callback boundaries and short delivery gaps" {
    var sockets: [2]linux.fd_t = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.NONBLOCK, 0, &sockets)));
    defer for (sockets) |fd| {
        _ = linux.close(fd);
    };
    var self: AudioOutput = .{ .context = undefined, .fd = sockets[1] };
    var buffer: [packet_bytes / 2]u8 = undefined;
    const silence: [buffer.len]u8 = @splat(0);
    const periods = [_][packet_bytes]u8{ @splat(0x3f), @splat(0x21), @splat(0x51) };
    try std.testing.expectEqual(packet_bytes, linux.write(sockets[0], &periods[0], packet_bytes));
    self.fill(&buffer);
    try std.testing.expectEqualSlices(u8, &silence, &buffer);
    for (periods[1..]) |*period| {
        try std.testing.expectEqual(packet_bytes, linux.write(sockets[0], period, packet_bytes));
    }
    for (0..periods.len * 2) |part| {
        self.fill(&buffer);
        try std.testing.expectEqualSlices(u8, periods[part / 2][0..buffer.len], &buffer);
    }
    self.fill(&buffer);
    try std.testing.expectEqualSlices(u8, &silence, &buffer);

    try std.testing.expectEqual(packet_bytes, linux.write(sockets[0], &periods[1], packet_bytes));
    for (0..(start_periods - 1) * packet_bytes / buffer.len) |_| {
        self.fill(&buffer);
        try std.testing.expectEqualSlices(u8, &silence, &buffer);
    }
    self.fill(&buffer);
    try std.testing.expectEqualSlices(u8, periods[1][0..buffer.len], &buffer);
}
