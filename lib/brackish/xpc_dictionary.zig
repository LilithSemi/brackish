const std = @import("std");

// Nested libnv headers count the entire remaining message. An NVLIST_UP
// marker, not the parent pair's size, identifies the end of a child list.
const header_size = 20;
const pair_size = 11;
const dictionary_type = 15;
const nested_end = &([_]u8{ 255, 1 } ++ @as([10]u8, @splat(0)));
const ParseError = error{InvalidDictionary};

pub const Dictionary = struct {
    bytes: []const u8,
    nested: bool,

    pub fn parse(bytes: []const u8) ParseError!Dictionary {
        if (bytes.len < header_size or bytes[3] != dictionary_type) return error.InvalidDictionary;
        _ = try scan(bytes, null, 0, false);
        return .{ .bytes = bytes, .nested = false };
    }

    pub const Entry = struct {
        kind: u8,
        bytes: []const u8,
        endian: std.builtin.Endian,

        pub fn dictionary(self: Entry) ParseError!Dictionary {
            if (self.kind != dictionary_type) return error.InvalidDictionary;
            return .{ .bytes = self.bytes, .nested = true };
        }

        pub fn array(self: Entry) ParseError!Dictionary {
            if (self.kind != 14) return error.InvalidDictionary;
            return .{ .bytes = self.bytes, .nested = true };
        }

        pub fn unsigned(self: Entry) ParseError!u64 {
            if (self.kind != 8 or self.bytes.len != 8) return error.InvalidDictionary;
            return std.mem.readInt(u64, self.bytes[0..8], self.endian);
        }

        pub fn binary(self: Entry) ParseError![]const u8 {
            if (self.kind != 5) return error.InvalidDictionary;
            return self.bytes;
        }

        pub fn string(self: Entry) ParseError![:0]const u8 {
            if (self.kind != 3 or self.bytes.len == 0) return error.InvalidDictionary;
            const value = self.bytes[0 .. self.bytes.len - 1];
            if (self.bytes[value.len] != 0 or std.mem.indexOfScalar(u8, value, 0) != null)
                return error.InvalidDictionary;
            return self.bytes[0..value.len :0];
        }
    };

    pub fn find(self: Dictionary, key: []const u8) ParseError!?Entry {
        return (try scan(self.bytes, key, 0, self.nested)).entry;
    }
};

const Scan = struct { remaining: []const u8, entry: ?Dictionary.Entry };

fn scan(bytes: []const u8, key: ?[]const u8, depth: usize, nested: bool) ParseError!Scan {
    if (depth >= 32 or bytes.len < header_size or bytes[0] != 0x6c or bytes[1] != 0 or
        bytes[2] & 0x7f != 0 or bytes[3] < 13 or bytes[3] > dictionary_type)
        return error.InvalidDictionary;
    const endian: std.builtin.Endian = if (bytes[2] & 0x80 != 0) .big else .little;
    var remaining = bytes[header_size..];
    if (std.mem.readInt(u64, bytes[4..12], endian) != 0 or
        std.mem.readInt(u64, bytes[12..20], endian) != remaining.len)
        return error.InvalidDictionary;

    var found: ?Dictionary.Entry = null;
    const terminator = if (endian == .little) nested_end else &([_]u8{ 255, 0, 1 } ++ @as([9]u8, @splat(0)));
    while (remaining.len != 0) {
        if (remaining[0] == 255) {
            if (!nested or !std.mem.startsWith(u8, remaining, terminator)) return error.InvalidDictionary;
            return .{ .remaining = remaining[terminator.len..], .entry = found };
        }
        if (remaining.len < pair_size) return error.InvalidDictionary;
        const kind = remaining[0];
        if (kind == 0 or kind > dictionary_type) return error.InvalidDictionary;
        const name_size = std.mem.readInt(u16, remaining[1..3], endian);
        const size = std.mem.readInt(u64, remaining[3..11], endian);
        remaining = remaining[pair_size..];
        if (name_size == 0 or name_size > remaining.len) return error.InvalidDictionary;
        const name = remaining[0 .. name_size - 1];
        if (remaining[name_size - 1] != 0 or std.mem.indexOfScalar(u8, name, 0) != null)
            return error.InvalidDictionary;
        remaining = remaining[name_size..];
        if (size > remaining.len) return error.InvalidDictionary;
        const data_size: usize = @intCast(size);
        const data = if (kind >= 13) remaining else remaining[0..data_size];
        if (kind >= 13) {
            if (data.len < header_size or data[3] != kind) return error.InvalidDictionary;
            remaining = (try scan(data, null, depth + 1, true)).remaining;
        } else {
            remaining = remaining[data_size..];
        }
        if (key == null or !std.mem.eql(u8, name, key.?)) continue;
        if (found != null) return error.InvalidDictionary;
        found = .{ .kind = kind, .bytes = data, .endian = endian };
    }
    if (nested) return error.InvalidDictionary;
    return .{ .remaining = remaining, .entry = found };
}

test "packed XPC dictionary locates nested fields and rejects truncated messages" {
    const zeros7: [7]u8 = @splat(0);
    const zeros8: [8]u8 = @splat(0);
    // Captured from a guest xpc_pipe_routine request.
    const input =
        "\x6c\x00\x00\x0f" ++ zeros8 ++ "\x5e" ++ zeros7 ++
        "\x0f\x06\x00\x41" ++ zeros7 ++ "query\x00" ++
        "\x6c\x00\x00\x0f" ++ zeros8 ++ "\x39" ++ zeros7 ++
        "\x03\x02\x00\x03" ++ zeros7 ++ "k\x00" ++ "ok\x00" ++
        nested_end.* ++
        "\x08\x0a\x00\x08" ++ zeros7 ++ "operation\x00" ++ "\x01" ++ zeros7;
    const request = try Dictionary.parse(input);
    const query = try (try request.find("query")).?.dictionary();
    try std.testing.expectEqualStrings("ok\x00", (try query.find("k")).?.bytes);
    try std.testing.expectEqual(1, try (try request.find("operation")).?.unsigned());
    try std.testing.expectError(error.InvalidDictionary, Dictionary.parse(input[0 .. input.len - 1]));
}
