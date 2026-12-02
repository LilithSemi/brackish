const std = @import("std");
const Dictionary = @import("xpc_dictionary.zig").Dictionary;

const header_size = 16;
const magic = 0xD2FEA02366B39A41;

pub const Frame = struct {
    message: Dictionary,
    remaining: []const u8,

    // Match PureDarwin liblaunch's little-endian stream header. A socket
    // read can contain part of a frame or multiple consecutive frames.
    pub fn read(bytes: []const u8, limit: usize) !?Frame {
        if (bytes.len < header_size) return null;
        if (std.mem.readInt(u64, bytes[0..8], .little) != magic)
            return error.InvalidLaunchMessage;
        const length = std.mem.readInt(u64, bytes[8..16], .little);
        if (length <= header_size or length > limit)
            return error.InvalidLaunchMessage;
        if (length > bytes.len) return null;
        const end: usize = @intCast(length);
        return .{
            .message = try Dictionary.parse(bytes[header_size..end]),
            .remaining = bytes[end..],
        };
    }

    pub fn removeLabel(frame: Frame) !?[:0]const u8 {
        const entry = (try frame.message.find("RemoveJob")) orelse return null;
        const label = try entry.string();
        if (label.len == 0) return error.InvalidLaunchMessage;
        return label;
    }

    pub fn submittedJob(frame: Frame, index: usize) !?Dictionary {
        const entry = (try frame.message.find("SubmitJob")) orelse return null;
        // liblaunch accepts a dictionary for submit and an array for load.
        switch (entry.kind) {
            15 => return if (index == 0) try entry.dictionary() else null,
            14 => {
                const jobs = try entry.array();
                var buffer: [20]u8 = undefined;
                const key = std.fmt.bufPrint(&buffer, "{d}", .{index}) catch unreachable;
                const job = (try jobs.find(key)) orelse return null;
                return try job.dictionary();
            },
            else => return error.InvalidLaunchMessage,
        }
    }
};

test "liblaunch stream frames preserve partial and following messages" {
    const zeros8: [8]u8 = @splat(0);
    const zeros7: [7]u8 = @splat(0);
    const payload =
        "\x6c\x00\x00\x0f" ++ zeros8 ++ "\x1a" ++ zeros7 ++
        "\x03\x0a\x00\x05" ++ zeros7 ++ "RemoveJob\x00test\x00";
    var bytes: [header_size + payload.len + 1]u8 = undefined;
    std.mem.writeInt(u64, bytes[0..8], magic, .little);
    std.mem.writeInt(u64, bytes[8..16], bytes.len - 1, .little);
    @memcpy(bytes[header_size .. bytes.len - 1], payload);
    bytes[bytes.len - 1] = 0x42;

    try std.testing.expect((try Frame.read(bytes[0..7], bytes.len)) == null);
    try std.testing.expect((try Frame.read(bytes[0 .. bytes.len - 2], bytes.len)) == null);
    try std.testing.expectError(error.InvalidLaunchMessage, Frame.read(&bytes, header_size));
    const frame = (try Frame.read(&bytes, bytes.len)).?;
    try std.testing.expectEqualStrings("test", (try frame.removeLabel()).?);
    try std.testing.expectEqualSlices(u8, &.{0x42}, frame.remaining);
}

test "liblaunch submit contains the guest job dictionary" {
    const zeros8: [8]u8 = @splat(0);
    const zeros7: [7]u8 = @splat(0);
    const zeros10: [10]u8 = @splat(0);
    const payload =
        "\x6c\x00\x00\x0f" ++ zeros8 ++ "\x4b" ++ zeros7 ++
        "\x0f\x0a\x00\x36" ++ zeros7 ++ "SubmitJob\x00" ++
        "\x6c\x00\x00\x0f" ++ zeros8 ++ "\x22" ++ zeros7 ++
        "\x03\x06\x00\x05" ++ zeros7 ++ "Label\x00test\x00" ++
        "\xff\x01" ++ zeros10;
    var bytes: [header_size + payload.len]u8 = undefined;
    std.mem.writeInt(u64, bytes[0..8], magic, .little);
    std.mem.writeInt(u64, bytes[8..16], bytes.len, .little);
    @memcpy(bytes[header_size..], payload);

    const frame = (try Frame.read(&bytes, bytes.len)).?;
    const job = (try frame.submittedJob(0)).?;
    try std.testing.expectEqualStrings("test", try (try job.find("Label")).?.string());
    try std.testing.expect((try frame.submittedJob(1)) == null);
}
