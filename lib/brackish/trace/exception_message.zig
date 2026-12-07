//! Encode the Mach message that tells a handler about an exception.
//! The payload starts after the 24-byte message header.

const std = @import("std");

const wide_codes: u32 = 0x8000_0000; // MACH_EXCEPTION_CODES
const send_right: u8 = 17; // MACH_MSG_TYPE_PORT_SEND
const port_descriptor_size = 12;

pub const Behavior = struct {
    /// The message carries the thread and the task right.
    identity: bool,
    /// The message carries the thread state and the reply can replace it.
    state: bool,
    /// The codes are 64 bits wide.
    wide: bool,

    /// Decode EXCEPTION_DEFAULT, EXCEPTION_STATE or EXCEPTION_STATE_IDENTITY
    /// with the optional MACH_EXCEPTION_CODES bit.
    pub fn parse(bits: u32) ?Behavior {
        const wide = bits & wide_codes != 0;
        return switch (bits & ~wide_codes) {
            1 => .{ .identity = true, .state = false, .wide = wide },
            2 => .{ .identity = false, .state = true, .wide = wide },
            3 => .{ .identity = true, .state = true, .wide = wide },
            else => null,
        };
    }

    /// The message id of exception_raise, exception_raise_state and
    /// exception_raise_state_identity, or the mach_ variant of each.
    pub fn id(self: Behavior) u32 {
        const base: u32 = if (self.wide) 2405 else 2401;
        if (self.identity and self.state) return base + 2;
        return base + @intFromBool(self.state);
    }
};

pub const Rights = struct { thread: u32, task: u32 };

/// Return the payload for one exception. The caller frees it.
pub fn encode(allocator: std.mem.Allocator, behavior: Behavior, kind: u32, codes: [2]u64, rights: Rights, flavor: u32, state: []const u8) std.mem.Allocator.Error![]u8 {
    const code_size: usize = if (behavior.wide) 8 else 4;
    const ports: usize = if (behavior.identity) 4 + 2 * port_descriptor_size else 0;
    const state_size: usize = if (behavior.state) 8 + state.len else 0;
    const payload = try allocator.alloc(u8, ports + 16 + 2 * code_size + state_size);
    @memset(payload, 0);
    var offset: usize = 0;
    if (behavior.identity) {
        std.mem.writeInt(u32, payload[0..4], 2, .little);
        for ([_]u32{ rights.thread, rights.task }, 0..) |name, index| {
            const descriptor = payload[4 + index * port_descriptor_size ..][0..port_descriptor_size];
            std.mem.writeInt(u32, descriptor[0..4], name, .little);
            descriptor[10] = send_right;
        }
        offset = ports;
    }
    payload[offset + 4] = 1; // NDR little-endian integer representation.
    std.mem.writeInt(u32, payload[offset + 8 ..][0..4], kind, .little);
    std.mem.writeInt(u32, payload[offset + 12 ..][0..4], codes.len, .little);
    offset += 16;
    for (codes) |code| {
        if (behavior.wide)
            std.mem.writeInt(u64, payload[offset..][0..8], code, .little)
        else
            std.mem.writeInt(u32, payload[offset..][0..4], @truncate(code), .little);
        offset += code_size;
    }
    if (behavior.state) {
        std.mem.writeInt(u32, payload[offset..][0..4], flavor, .little);
        std.mem.writeInt(u32, payload[offset + 4 ..][0..4], @intCast(state.len / 4), .little);
        @memcpy(payload[offset + 8 ..], state);
    }
    return payload;
}

test "behaviors select the message id" {
    const state = Behavior.parse(2 | wide_codes).?;
    try std.testing.expectEqual(@as(u32, 2406), state.id());
    try std.testing.expectEqual(@as(u32, 2407), Behavior.parse(3 | wide_codes).?.id());
    try std.testing.expectEqual(@as(u32, 2401), Behavior.parse(1).?.id());
    try std.testing.expectEqual(@as(u32, 2403), Behavior.parse(3).?.id());
    try std.testing.expect(Behavior.parse(0) == null);
    try std.testing.expect(Behavior.parse(4) == null);
}

test "identity message carries two port descriptors before the record" {
    const allocator = std.testing.allocator;
    const words = [_]u8{ 1, 0, 0, 0, 2, 0, 0, 0 };
    const payload = try encode(allocator, Behavior.parse(3 | wide_codes).?, 1, .{ 5, 0x10 }, .{ .thread = 0x80000007, .task = 0x40000009 }, 1, &words);
    defer allocator.free(payload);
    try std.testing.expectEqual(@as(u32, 2), std.mem.readInt(u32, payload[0..4], .little));
    try std.testing.expectEqual(@as(u32, 0x80000007), std.mem.readInt(u32, payload[4..8], .little));
    try std.testing.expectEqual(@as(u8, send_right), payload[14]);
    try std.testing.expectEqual(@as(u32, 0x40000009), std.mem.readInt(u32, payload[16..20], .little));
    try std.testing.expectEqual(@as(u8, 1), payload[32]);
    try std.testing.expectEqual(@as(u32, 1), std.mem.readInt(u32, payload[36..40], .little));
    try std.testing.expectEqual(@as(u64, 0x10), std.mem.readInt(u64, payload[52..60], .little));
    try std.testing.expectEqual(@as(u32, 2), std.mem.readInt(u32, payload[64..68], .little));
    try std.testing.expectEqual(payload.len, 68 + words.len);
}

test "state message has no descriptors and narrow codes" {
    const allocator = std.testing.allocator;
    const payload = try encode(allocator, Behavior.parse(2).?, 6, .{ 1, 2 }, .{ .thread = 0, .task = 0 }, 6, &.{});
    defer allocator.free(payload);
    try std.testing.expectEqual(@as(usize, 16 + 8 + 8), payload.len);
    try std.testing.expectEqual(@as(u32, 6), std.mem.readInt(u32, payload[8..12], .little));
    try std.testing.expectEqual(@as(u32, 2), std.mem.readInt(u32, payload[20..24], .little));
}

test "default message ends after the codes" {
    const allocator = std.testing.allocator;
    const payload = try encode(allocator, Behavior.parse(1 | wide_codes).?, 1, .{ 1, 2 }, .{ .thread = 1, .task = 2 }, 0, &.{});
    defer allocator.free(payload);
    try std.testing.expectEqual(@as(usize, 28 + 16 + 16), payload.len);
}
