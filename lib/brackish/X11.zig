//! Host X11 displays for guest clients. A `window` job passes the host socket
//! and cookie. The tracer then connects guest sockets that name
//! /tmp/.X11-unix/X<n> to that host socket.
const std = @import("std");
const linux = std.os.linux;
const filesystem = @import("filesystem.zig");

pub const display_limit = 128;
const cookie_name = "MIT-MAGIC-COOKIE-1";
const cookie_limit = 64;
const family_local = 256;
const family_wild = 0xffff;
const socket_prefix = "/tmp/.X11-unix/X";
const job_prefix = "X11=";
pub const field_capacity = job_prefix.len + 4 + 2 * cookie_limit + 1;

/// The display number of a local DISPLAY value such as ":0", ":1.0" or "unix:2".
pub fn displayNumber(display: []const u8) !u8 {
    const colon = std.mem.lastIndexOfScalar(u8, display, ':') orelse return error.UnsupportedX11Display;
    const host = display[0..colon];
    if (host.len != 0 and !std.mem.eql(u8, host, "unix")) return error.UnsupportedX11Display;
    const rest = display[colon + 1 ..];
    const end = std.mem.indexOfScalar(u8, rest, '.') orelse rest.len;
    const number = std.fmt.parseInt(u8, rest[0..end], 10) catch return error.UnsupportedX11Display;
    if (number >= display_limit) return error.UnsupportedX11Display;
    return number;
}

pub fn socketPath(buffer: *[32]u8, number: u8) [:0]const u8 {
    return std.fmt.bufPrintSentinel(buffer, socket_prefix ++ "{d}", .{number}, 0) catch unreachable;
}

pub const Cookie = struct {
    bytes: [cookie_limit]u8 = undefined,
    len: usize = 0,

    pub fn slice(self: *const Cookie) []const u8 {
        return self.bytes[0..self.len];
    }
};

const Entry = struct { family: u16, address: []const u8, number: []const u8, name: []const u8, data: []const u8 };

fn nextEntry(contents: []const u8, offset: *usize) ?Entry {
    var fields: [5][]const u8 = undefined;
    if (contents.len - offset.* < 2) return null;
    const family = std.mem.readInt(u16, contents[offset.*..][0..2], .big);
    offset.* += 2;
    for (fields[1..]) |*field| {
        if (contents.len - offset.* < 2) return null;
        const length = std.mem.readInt(u16, contents[offset.*..][0..2], .big);
        offset.* += 2;
        if (contents.len - offset.* < length) return null;
        field.* = contents[offset.*..][0..length];
        offset.* += length;
    }
    return .{ .family = family, .address = fields[1], .number = fields[2], .name = fields[3], .data = fields[4] };
}

/// Find the MIT cookie for a local display in the contents of an Xauthority file.
pub fn findCookie(contents: []const u8, hostname: []const u8, number: u8) ?Cookie {
    var digits: [3]u8 = undefined;
    const wanted = std.fmt.bufPrint(&digits, "{d}", .{number}) catch unreachable;
    var offset: usize = 0;
    while (nextEntry(contents, &offset)) |entry| {
        const local = entry.family == family_wild or
            (entry.family == family_local and std.mem.eql(u8, entry.address, hostname));
        if (!local or !std.mem.eql(u8, entry.number, wanted) or !std.mem.eql(u8, entry.name, cookie_name)) continue;
        if (entry.data.len == 0 or entry.data.len > cookie_limit) continue;
        var cookie: Cookie = .{ .len = entry.data.len };
        @memcpy(cookie.bytes[0..entry.data.len], entry.data);
        return cookie;
    }
    return null;
}

/// One Xauthority entry that matches any host, so the guest hostname does not matter.
fn encodeAuthority(buffer: []u8, number: u8, cookie: []const u8) []const u8 {
    var digits: [3]u8 = undefined;
    const text = std.fmt.bufPrint(&digits, "{d}", .{number}) catch unreachable;
    var length: usize = 0;
    std.mem.writeInt(u16, buffer[0..2], family_wild, .big);
    length += 2;
    for ([_][]const u8{ "", text, cookie_name, cookie }) |field| {
        std.mem.writeInt(u16, buffer[length..][0..2], @intCast(field.len), .big);
        @memcpy(buffer[length + 2 ..][0..field.len], field);
        length += 2 + field.len;
    }
    return buffer[0..length];
}

pub const JobField = struct {
    number: u8,
    cookie: Cookie = .{},

    /// "X11=<number>", then ",<hex cookie>" when the host has a cookie.
    pub fn encode(self: *const JobField, buffer: *[field_capacity]u8) [:0]const u8 {
        var hex: [2 * cookie_limit]u8 = undefined;
        const cookie = self.cookie.slice();
        for (cookie, 0..) |byte, index| _ = std.fmt.bufPrint(hex[index * 2 ..][0..2], "{x:0>2}", .{byte}) catch unreachable;
        return (if (cookie.len == 0)
            std.fmt.bufPrintSentinel(buffer, job_prefix ++ "{d}", .{self.number}, 0)
        else
            std.fmt.bufPrintSentinel(buffer, job_prefix ++ "{d},{s}", .{ self.number, hex[0 .. cookie.len * 2] }, 0)) catch unreachable;
    }

    /// Parse a job payload field. Returns null when the field is not an X11 field.
    pub fn parse(field: []const u8) !?JobField {
        if (!std.mem.startsWith(u8, field, job_prefix)) return null;
        const value = field[job_prefix.len..];
        const comma = std.mem.indexOfScalar(u8, value, ',') orelse value.len;
        const number = std.fmt.parseInt(u8, value[0..comma], 10) catch return error.InvalidJobRequest;
        if (number >= display_limit) return error.InvalidJobRequest;
        var result: JobField = .{ .number = number };
        if (comma == value.len) return result;
        const hex = value[comma + 1 ..];
        if (hex.len == 0 or hex.len % 2 != 0 or hex.len > 2 * cookie_limit) return error.InvalidJobRequest;
        const bytes = std.fmt.hexToBytes(&result.cookie.bytes, hex) catch return error.InvalidJobRequest;
        result.cookie.len = bytes.len;
        return result;
    }
};

/// Write the cookie for the guest and return the XAUTHORITY guest path.
pub fn writeAuthority(root: linux.fd_t, number: u8, cookie: []const u8, path_buffer: *[48]u8) ![:0]const u8 {
    const path = std.fmt.bufPrintSentinel(path_buffer, "/tmp/.brackish-Xauthority-{d}", .{number}, 0) catch unreachable;
    var how: filesystem.OpenHow = .init(.{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .NOFOLLOW = true, .CLOEXEC = true });
    how.mode = 0o600;
    const opened = how.open(root, path.ptr);
    if (linux.errno(opened) != .SUCCESS) return error.X11AuthorityUnavailable;
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    var buffer: [128]u8 = undefined;
    const bytes = encodeAuthority(&buffer, number, cookie);
    const written = linux.write(fd, bytes.ptr, bytes.len);
    if (linux.errno(written) != .SUCCESS or written != bytes.len) return error.X11AuthorityUnavailable;
    return path;
}

/// Host X11 sockets that the tracer received, by display number.
pub const Sockets = struct {
    fds: [display_limit]linux.fd_t = @splat(-1),

    /// Keep a copy of the host socket. A later window replaces an earlier one.
    pub fn attach(self: *Sockets, number: u8, socket: linux.fd_t) !void {
        std.debug.assert(number < display_limit);
        var stat: linux.Statx = undefined;
        if (linux.errno(linux.statx(socket, "", linux.AT.EMPTY_PATH, .{ .TYPE = true }, &stat)) != .SUCCESS or
            stat.mode & linux.S.IFMT != linux.S.IFSOCK) return error.InvalidX11Socket;
        const copy = linux.fcntl(socket, linux.F.DUPFD_CLOEXEC, 3);
        if (linux.errno(copy) != .SUCCESS) return error.InvalidX11Socket;
        if (self.fds[number] >= 0) _ = linux.close(self.fds[number]);
        self.fds[number] = @intCast(copy);
    }

    pub fn deinit(self: *Sockets) void {
        for (&self.fds) |*fd| {
            if (fd.* >= 0) _ = linux.close(fd.*);
            fd.* = -1;
        }
    }

    /// The host socket for a guest path from the root, or null.
    pub fn find(self: *const Sockets, path: []const u8) ?linux.fd_t {
        const relative = if (std.mem.startsWith(u8, path, "/")) path[1..] else path;
        const tail = if (std.mem.startsWith(u8, relative, "private/tmp/")) relative["private/".len..] else relative;
        if (!std.mem.startsWith(u8, tail, socket_prefix[1..])) return null;
        const number = std.fmt.parseInt(u8, tail[socket_prefix.len - 1 ..], 10) catch return null;
        if (number >= display_limit or self.fds[number] < 0) return null;
        return self.fds[number];
    }
};

test "displayNumber accepts local displays only" {
    try std.testing.expectEqual(@as(u8, 0), try displayNumber(":0"));
    try std.testing.expectEqual(@as(u8, 1), try displayNumber(":1.0"));
    try std.testing.expectEqual(@as(u8, 2), try displayNumber("unix:2"));
    try std.testing.expectError(error.UnsupportedX11Display, displayNumber("localhost:10.0"));
    try std.testing.expectError(error.UnsupportedX11Display, displayNumber(":128"));
    try std.testing.expectError(error.UnsupportedX11Display, displayNumber("wayland-0"));
}

test "findCookie reads local and wild entries" {
    var buffer: [128]u8 = undefined;
    const cookie: [16]u8 = @splat(0xab);
    const wild = encodeAuthority(&buffer, 3, &cookie);
    try std.testing.expectEqualSlices(u8, &cookie, findCookie(wild, "other", 3).?.slice());
    try std.testing.expect(findCookie(wild, "other", 4) == null);

    var local: [128]u8 = undefined;
    @memcpy(local[0..wild.len], wild);
    std.mem.writeInt(u16, local[0..2], family_local, .big);
    try std.testing.expect(findCookie(local[0..wild.len], "host", 3) == null);
    try std.testing.expect(findCookie(local[0 .. wild.len - 1], "", 3) == null);
}

test "JobField round trip" {
    var field: JobField = .{ .number = 5, .cookie = .{ .len = 2 } };
    field.cookie.bytes[0..2].* = .{ 0x01, 0xfe };
    var buffer: [field_capacity]u8 = undefined;
    const text = field.encode(&buffer);
    try std.testing.expectEqualStrings("X11=5,01fe", text);
    const parsed = (try JobField.parse(text)).?;
    try std.testing.expectEqual(@as(u8, 5), parsed.number);
    try std.testing.expectEqualSlices(u8, &.{ 0x01, 0xfe }, parsed.cookie.slice());
    try std.testing.expect((try JobField.parse("TERM=xterm")) == null);
    try std.testing.expectError(error.InvalidJobRequest, JobField.parse("X11=1,abc"));
}

test "Sockets.find maps guest socket paths" {
    var sockets: Sockets = .{};
    sockets.fds[0] = 7;
    try std.testing.expectEqual(@as(?linux.fd_t, 7), sockets.find("/tmp/.X11-unix/X0"));
    try std.testing.expectEqual(@as(?linux.fd_t, 7), sockets.find("/private/tmp/.X11-unix/X0"));
    try std.testing.expect(sockets.find("/tmp/.X11-unix/X1") == null);
    try std.testing.expect(sockets.find("/tmp/.X11-unix/X0x") == null);
    try std.testing.expectEqual(@as(?linux.fd_t, 7), sockets.find("tmp/.X11-unix/X0"));
}
