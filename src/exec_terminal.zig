const std = @import("std");
const linux = std.os.linux;

const ExecTerminal = @This();

master: linux.fd_t,
slave: linux.fd_t,
original: linux.termios,
size: std.posix.winsize = std.mem.zeroes(std.posix.winsize),

pub fn open() !?ExecTerminal {
    const original = std.posix.tcgetattr(0) catch return null;
    _ = std.posix.tcgetattr(1) catch return null;
    _ = std.posix.tcgetattr(2) catch return null;
    const opened = linux.openat(linux.AT.FDCWD, "/dev/ptmx", .{ .ACCMODE = .RDWR, .NOCTTY = true, .CLOEXEC = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return error.ExecTerminalUnavailable;
    const master: linux.fd_t = @intCast(opened);
    errdefer _ = linux.close(master);
    const unlock: c_int = 0;
    if (linux.errno(linux.ioctl(master, 0x40045431, @intFromPtr(&unlock))) != .SUCCESS) // TIOCSPTLCK
        return error.ExecTerminalUnavailable;
    const peer_flags: linux.O = .{ .ACCMODE = .RDWR, .NOCTTY = true, .CLOEXEC = true };
    const peer = linux.ioctl(master, 0x5441, @as(u32, @bitCast(peer_flags))); // TIOCGPTPEER
    if (linux.errno(peer) != .SUCCESS) return error.ExecTerminalUnavailable;
    const slave: linux.fd_t = @intCast(peer);
    errdefer _ = linux.close(slave);
    try std.posix.tcsetattr(slave, .NOW, original);
    var terminal: ExecTerminal = .{ .master = master, .slave = slave, .original = original };
    terminal.resize();
    return terminal;
}

pub fn close(self: *ExecTerminal) void {
    if (self.slave >= 0) _ = linux.close(self.slave);
    _ = linux.close(self.master);
}

fn resize(self: *ExecTerminal) void {
    var size: std.posix.winsize = undefined;
    if (linux.errno(linux.ioctl(0, linux.T.IOCGWINSZ, @intFromPtr(&size))) != .SUCCESS or std.meta.eql(size, self.size)) return;
    if (linux.errno(linux.ioctl(self.master, linux.T.IOCSWINSZ, @intFromPtr(&size))) == .SUCCESS)
        self.size = size;
}

pub fn relay(self: *ExecTerminal, io: std.Io, control: linux.fd_t) !void {
    _ = linux.close(self.slave);
    self.slave = -1;
    var raw = self.original;
    raw.iflag = .{};
    raw.oflag.OPOST = false;
    raw.cflag.CSIZE = .CS8;
    raw.cflag.PARENB = false;
    raw.lflag = .{};
    raw.cc[@backingInt(linux.V.MIN)] = 1;
    raw.cc[@backingInt(linux.V.TIME)] = 0;
    try std.posix.tcsetattr(0, .NOW, raw);
    defer std.posix.tcsetattr(0, .NOW, self.original) catch {};
    var fds = [_]std.posix.pollfd{
        .{ .fd = control, .events = std.posix.POLL.IN, .revents = 0 },
        .{ .fd = self.master, .events = std.posix.POLL.IN, .revents = 0 },
        .{ .fd = 0, .events = std.posix.POLL.IN, .revents = 0 },
    };
    const pty: std.Io.File = .{ .handle = self.master, .flags = .{ .nonblocking = false } };
    var bytes: [4096]u8 = undefined;
    while (true) {
        _ = try std.posix.poll(&fds, 100);
        self.resize();
        if (fds[1].revents & std.posix.POLL.IN != 0) {
            const count = linux.read(self.master, &bytes, bytes.len);
            switch (linux.errno(count)) {
                .SUCCESS => if (count > 0) {
                    try std.Io.File.stdout().writeStreamingAll(io, bytes[0..count]);
                    continue;
                },
                .INTR => continue,
                .IO => {},
                else => return error.ExecTerminalReadFailed,
            }
        }
        if (fds[0].revents != 0) return;
        if (fds[1].revents & std.posix.POLL.HUP != 0) fds[1].fd = -1;
        if (fds[2].revents & std.posix.POLL.IN != 0) {
            const count = linux.read(0, &bytes, bytes.len);
            switch (linux.errno(count)) {
                .SUCCESS => if (count > 0) {
                    try pty.writeStreamingAll(io, bytes[0..count]);
                } else {
                    fds[2].fd = -1;
                },
                .INTR => {},
                else => return error.ExecTerminalReadFailed,
            }
        } else if (fds[2].revents != 0) fds[2].fd = -1;
    }
}
