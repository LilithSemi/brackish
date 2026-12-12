//! Translate socket control messages between the Darwin and Linux layouts.

const std = @import("std");

pub const darwin_header = 12;
pub const linux_header = 16;
/// Size of the Linux side buffer for one message.
pub const capacity = 1032;

const sol_socket_darwin = 0xffff;
const sol_socket_linux = 1;
const ip = 0;
const ipv6 = 41;

const Shape = enum { same, narrow };

const Entry = struct {
    from_level: u32,
    from_type: u32,
    to_level: u32,
    to_type: u32,
    shape: Shape = .same,
};

// A Linux IP_TOS message is the one Darwin calls IP_RECVTOS when it is received.
const to_darwin = [_]Entry{
    .{ .from_level = sol_socket_linux, .from_type = 1, .to_level = sol_socket_darwin, .to_type = 1 },
    .{ .from_level = ip, .from_type = 1, .to_level = ip, .to_type = 27 },
    .{ .from_level = ip, .from_type = 2, .to_level = ip, .to_type = 24, .shape = .narrow },
    .{ .from_level = ip, .from_type = 8, .to_level = ip, .to_type = 26 },
    .{ .from_level = ipv6, .from_type = 67, .to_level = ipv6, .to_type = 36 },
    .{ .from_level = ipv6, .from_type = 50, .to_level = ipv6, .to_type = 46 },
    .{ .from_level = ipv6, .from_type = 52, .to_level = ipv6, .to_type = 47 },
};

const to_linux = [_]Entry{
    .{ .from_level = sol_socket_darwin, .from_type = 1, .to_level = sol_socket_linux, .to_type = 1 },
    .{ .from_level = ip, .from_type = 3, .to_level = ip, .to_type = 1 },
    .{ .from_level = ip, .from_type = 26, .to_level = ip, .to_type = 8 },
    .{ .from_level = ipv6, .from_type = 36, .to_level = ipv6, .to_type = 67 },
    .{ .from_level = ipv6, .from_type = 46, .to_level = ipv6, .to_type = 50 },
};

fn find(table: []const Entry, level: u32, kind: u32) ?Entry {
    for (table) |entry| {
        if (entry.from_level == level and entry.from_type == kind) return entry;
    }
    return null;
}

/// Convert the control data of a Darwin send to the Linux layout. Return the
/// number of bytes written to `out`. A descriptor equal to `root` is refused.
pub fn toLinuxLayout(input: []const u8, out: *[capacity]u8, root: i32) error{ Invalid, Unsupported, BadDescriptor }!usize {
    var read: usize = 0;
    var written: usize = 0;
    while (read < input.len) {
        if (input.len - read < darwin_header) return error.Invalid;
        const length = std.mem.readInt(u32, input[read..][0..4], .little);
        const level = std.mem.readInt(u32, input[read..][4..8], .little);
        const kind = std.mem.readInt(u32, input[read..][8..12], .little);
        if (length < darwin_header or length > input.len - read) return error.Invalid;
        const entry = find(&to_linux, level, kind) orelse return error.Unsupported;
        const data = input[read + darwin_header ..][0 .. length - darwin_header];
        if (entry.to_level == sol_socket_linux) {
            if (data.len % 4 != 0) return error.Invalid;
            var index: usize = 0;
            while (index < data.len) : (index += 4) {
                if (std.mem.readInt(i32, data[index..][0..4], .little) == root) return error.BadDescriptor;
            }
        }
        const end = written + linux_header + data.len;
        if (end > capacity) return error.Invalid;
        @memset(out[written..std.mem.alignForward(usize, end, 8)], 0);
        std.mem.writeInt(u64, out[written..][0..8], end - written, .little);
        std.mem.writeInt(u32, out[written..][8..12], entry.to_level, .little);
        std.mem.writeInt(u32, out[written..][12..16], entry.to_type, .little);
        @memcpy(out[written + linux_header .. end], data);
        written = std.mem.alignForward(usize, end, 8);
        read += std.mem.alignForward(usize, length, 4);
    }
    return written;
}

pub const DarwinControl = struct {
    length: usize,
    truncated: bool,
};

/// Convert the control data of a Linux receive to the Darwin layout. Messages
/// that do not fit in `out` or have no Darwin equivalent are dropped.
pub fn toDarwinLayout(input: []const u8, out: []u8) DarwinControl {
    var read: usize = 0;
    var written: usize = 0;
    var truncated = false;
    while (input.len - read >= linux_header) {
        const length = std.mem.readInt(u64, input[read..][0..8], .little);
        const level = std.mem.readInt(u32, input[read..][8..12], .little);
        const kind = std.mem.readInt(u32, input[read..][12..16], .little);
        if (length < linux_header or length > input.len - read) {
            truncated = true;
            break;
        }
        const data = input[read + linux_header ..][0 .. length - linux_header];
        read += @min(input.len - read, std.mem.alignForward(usize, length, 8));
        const entry = find(&to_darwin, level, kind) orelse {
            truncated = true;
            continue;
        };
        const size = if (entry.shape == .narrow) @min(data.len, 1) else data.len;
        const space = std.mem.alignForward(usize, darwin_header + size, 4);
        if (out.len - written < space) {
            truncated = true;
            continue;
        }
        @memset(out[written..][0..space], 0);
        std.mem.writeInt(u32, out[written..][0..4], @intCast(darwin_header + size), .little);
        std.mem.writeInt(u32, out[written..][4..8], entry.to_level, .little);
        std.mem.writeInt(u32, out[written..][8..12], entry.to_type, .little);
        @memcpy(out[written + darwin_header ..][0..size], data[0..size]);
        written += space;
    }
    return .{ .length = written, .truncated = truncated };
}

fn linuxMessage(out: []u8, level: u32, kind: u32, data: []const u8) usize {
    const length = linux_header + data.len;
    const space = std.mem.alignForward(usize, length, 8);
    @memset(out[0..space], 0);
    std.mem.writeInt(u64, out[0..8], length, .little);
    std.mem.writeInt(u32, out[8..12], level, .little);
    std.mem.writeInt(u32, out[12..16], kind, .little);
    @memcpy(out[linux_header..length], data);
    return space;
}

test "Linux TOS and packet info become IP_RECVTOS and IP_PKTINFO" {
    var input: [128]u8 = undefined;
    var used = linuxMessage(&input, ip, 1, &.{0x2a});
    const info = [12]u8{ 1, 0, 0, 0, 127, 0, 0, 1, 127, 0, 0, 1 };
    used += linuxMessage(input[used..], ip, 8, &info);
    var out: [64]u8 = undefined;
    const result = toDarwinLayout(input[0..used], &out);
    try std.testing.expect(!result.truncated);
    try std.testing.expectEqual(@as(usize, 16 + 24), result.length);
    try std.testing.expectEqual(@as(u32, 13), std.mem.readInt(u32, out[0..4], .little));
    try std.testing.expectEqual(@as(u32, 27), std.mem.readInt(u32, out[8..12], .little));
    try std.testing.expectEqual(@as(u8, 0x2a), out[12]);
    try std.testing.expectEqual(@as(u32, 24), std.mem.readInt(u32, out[16..20], .little));
    try std.testing.expectEqual(@as(u32, 26), std.mem.readInt(u32, out[24..28], .little));
    try std.testing.expectEqualSlices(u8, &info, out[28..40]);
}

test "Linux TTL narrows to one byte and unknown messages are dropped" {
    var input: [64]u8 = undefined;
    var used = linuxMessage(&input, ip, 2, &.{ 64, 0, 0, 0 });
    used += linuxMessage(input[used..], 1, 29, &.{ 1, 0, 0, 0 });
    var out: [64]u8 = undefined;
    const result = toDarwinLayout(input[0..used], &out);
    try std.testing.expect(result.truncated);
    try std.testing.expectEqual(@as(usize, 16), result.length);
    try std.testing.expectEqual(@as(u32, 13), std.mem.readInt(u32, out[0..4], .little));
    try std.testing.expectEqual(@as(u8, 64), out[12]);
}

test "a message that does not fit sets truncation" {
    var input: [64]u8 = undefined;
    const used = linuxMessage(&input, ipv6, 67, &.{ 2, 0, 0, 0 });
    var out: [15]u8 = undefined;
    const result = toDarwinLayout(input[0..used], &out);
    try std.testing.expect(result.truncated);
    try std.testing.expectEqual(@as(usize, 0), result.length);
}

test "Darwin IP_TOS and IPV6_TCLASS become the Linux messages" {
    var input: [32]u8 = @splat(0);
    std.mem.writeInt(u32, input[0..4], 13, .little);
    std.mem.writeInt(u32, input[8..12], 3, .little);
    input[12] = 2;
    std.mem.writeInt(u32, input[16..20], 16, .little);
    std.mem.writeInt(u32, input[20..24], ipv6, .little);
    std.mem.writeInt(u32, input[24..28], 36, .little);
    std.mem.writeInt(u32, input[28..32], 2, .little);
    var out: [capacity]u8 align(8) = undefined;
    const used = try toLinuxLayout(&input, &out, -1);
    try std.testing.expectEqual(@as(usize, 24 + 24), used);
    try std.testing.expectEqual(@as(u64, 17), std.mem.readInt(u64, out[0..8], .little));
    try std.testing.expectEqual(@as(u32, 1), std.mem.readInt(u32, out[12..16], .little));
    try std.testing.expectEqual(@as(u8, 2), out[16]);
    try std.testing.expectEqual(@as(u32, 67), std.mem.readInt(u32, out[36..40], .little));
}

test "descriptors, unknown levels and the root descriptor" {
    var input: [20]u8 = @splat(0);
    std.mem.writeInt(u32, input[0..4], 16, .little);
    std.mem.writeInt(u32, input[4..8], sol_socket_darwin, .little);
    std.mem.writeInt(u32, input[8..12], 1, .little);
    std.mem.writeInt(i32, input[12..16], 7, .little);
    var out: [capacity]u8 align(8) = undefined;
    try std.testing.expectEqual(@as(usize, 24), try toLinuxLayout(input[0..16], &out, 3));
    try std.testing.expectError(error.BadDescriptor, toLinuxLayout(input[0..16], &out, 7));
    std.mem.writeInt(u32, input[8..12], 9, .little);
    try std.testing.expectError(error.Unsupported, toLinuxLayout(input[0..16], &out, 3));
    try std.testing.expectError(error.Invalid, toLinuxLayout(input[0..10], &out, 3));
}
