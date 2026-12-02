const std = @import("std");
const Xpc = @import("xpc_dictionary.zig");

pub const Reply = union(enum) {
    empty,
    changed: bool,
    data: []const u8,
    attributes: struct { account: []const u8, service: []const u8, data: ?[]const u8 },
    failure: i32,

    pub fn encode(self: Reply, output: []u8) error{ReplyTooLarge}![]const u8 {
        switch (self) {
            .empty => {
                _ = try dictionaryHeader(output, 0);
                return output[0..20];
            },
            .changed => |changed| {
                const value = [_]u8{@intFromBool(changed)};
                return singleEntry(output, 2, "status", &value);
            },
            .data => |data| {
                var der_header: [2 + @sizeOf(usize)]u8 = undefined;
                der_header[0] = 4; // DER OCTET STRING.
                const header_size: usize = if (data.len < 128) size: {
                    der_header[1] = @intCast(data.len);
                    break :size 2;
                } else size: {
                    var bytes: [@sizeOf(usize)]u8 = undefined;
                    std.mem.writeInt(usize, &bytes, data.len, .big);
                    const first = std.mem.indexOfNone(u8, &bytes, &.{0}).?;
                    const length = bytes[first..];
                    der_header[1] = 0x80 | @as(u8, @intCast(length.len));
                    @memcpy(der_header[2..][0..length.len], length);
                    break :size 2 + length.len;
                };
                const size = std.math.add(usize, header_size, data.len) catch return error.ReplyTooLarge;
                const body = try dictionaryHeader(output, 18 +| size);
                const payload = try entry(body, 5, "status", size);
                @memcpy(payload[0..header_size], der_header[0..header_size]);
                @memcpy(payload[header_size..], data);
                return output[0 .. 20 + body.len];
            },
            .attributes => |attrs| {
                const Field = struct { name: []const u8, tag: u8, value: []const u8 };
                const fields = [_]Field{
                    .{ .name = "acct", .tag = 0x0c, .value = attrs.account },
                    .{ .name = "class", .tag = 0x0c, .value = "genp" },
                    .{ .name = "svce", .tag = 0x0c, .value = attrs.service },
                    .{ .name = "v_Data", .tag = 4, .value = attrs.data orelse "" },
                };
                const included = fields[0..if (attrs.data == null) 3 else 4];
                var contents: usize = 0;
                for (included) |field| contents += derSize(derSize(field.name.len) + derSize(field.value.len));
                const size = derSize(contents);
                const body = try dictionaryHeader(output, 18 + size);
                var payload = try entry(body, 5, "status", size);
                derHeader(&payload, 0x31, contents);
                for (included) |field| {
                    derHeader(&payload, 0x30, derSize(field.name.len) + derSize(field.value.len));
                    derField(&payload, 0x0c, field.name);
                    derField(&payload, field.tag, field.value);
                }
                return output[0 .. 20 + body.len];
            },
            .failure => |code| {
                const domain = "NSOSStatusErrorDomain\x00";
                const domain_pair = 11 + "domain".len + 1 + domain.len;
                const code_pair = 11 + "code".len + 1 + 8;
                const inner_size = 20 + domain_pair + code_pair;
                const outer_size = 11 + "error".len + 1 + inner_size + 12;
                const body = try dictionaryHeader(output, outer_size);
                _ = try entry(body, 15, "error", inner_size);
                const error_pair = 11 + "error".len + 1;
                const pairs = try dictionaryHeader(body[error_pair..], domain_pair + code_pair + 12);
                @memcpy(try entry(pairs, 3, "domain", domain.len), domain);
                const error_code = try entry(pairs[domain_pair..], 9, "code", 8);
                std.mem.writeInt(i64, error_code[0..8], code, .little);
                const end = body[body.len - 12 ..];
                @memset(end, 0);
                end[0] = 255;
                end[1] = 1;
                return output[0 .. 20 + outer_size];
            },
        }
    }
};

fn lengthBytes(length: usize) usize {
    return if (length < 128) 1 else 1 + (@as(usize, @bitSizeOf(usize)) - @clz(length) + 7) / 8;
}

fn derSize(length: usize) usize {
    return 1 + lengthBytes(length) + length;
}

fn derHeader(buffer: *[]u8, tag: u8, length: usize) void {
    const width = lengthBytes(length);
    buffer.*[0] = tag;
    if (width == 1) {
        buffer.*[1] = @intCast(length);
    } else {
        buffer.*[1] = 0x80 | @as(u8, @intCast(width - 1));
        var bytes: [@sizeOf(usize)]u8 = undefined;
        std.mem.writeInt(usize, &bytes, length, .big);
        @memcpy(buffer.*[2 .. 1 + width], bytes[bytes.len - (width - 1) ..]);
    }
    buffer.* = buffer.*[1 + width ..];
}

fn derField(buffer: *[]u8, tag: u8, value: []const u8) void {
    derHeader(buffer, tag, value.len);
    @memcpy(buffer.*[0..value.len], value);
    buffer.* = buffer.*[value.len..];
}

fn dictionaryHeader(output: []u8, size: usize) error{ReplyTooLarge}![]u8 {
    if (output.len < 20 or size > output.len - 20) return error.ReplyTooLarge;
    @memset(output[0..20], 0);
    output[0] = 0x6c;
    output[3] = 15;
    std.mem.writeInt(u64, output[12..20], size, .little);
    return output[20..][0..size];
}

fn entry(output: []u8, kind: u8, key: []const u8, size: usize) error{ReplyTooLarge}![]u8 {
    const offset = 11 + key.len + 1;
    if (output.len < offset or size > output.len - offset) return error.ReplyTooLarge;
    output[0] = kind;
    std.mem.writeInt(u16, output[1..3], @intCast(key.len + 1), .little);
    std.mem.writeInt(u64, output[3..11], size, .little);
    @memcpy(output[11..][0..key.len], key);
    output[offset - 1] = 0;
    return output[offset..][0..size];
}

fn singleEntry(output: []u8, kind: u8, key: []const u8, value: []const u8) error{ReplyTooLarge}![]const u8 {
    const size = 11 + key.len + 1 + value.len;
    const body = try dictionaryHeader(output, size);
    @memcpy(try entry(body, kind, key, value.len), value);
    return output[0 .. 20 + size];
}

test "encode Keychain success, binary result, and OSStatus error" {
    var buffer: [256]u8 = undefined;
    const empty = try Reply.encode(.empty, &buffer);
    try std.testing.expectEqual(@as(usize, 20), empty.len);
    _ = try Xpc.Dictionary.parse(empty);

    const data = try (Reply{ .data = "test" }).encode(&buffer);
    const result = try Xpc.Dictionary.parse(data);
    try std.testing.expectEqualStrings("\x04\x04test", try (try result.find("status")).?.binary());

    const err = try (Reply{ .failure = -25300 }).encode(&buffer);
    const message = try Xpc.Dictionary.parse(err);
    const failure = try (try message.find("error")).?.dictionary();
    try std.testing.expectEqualStrings("NSOSStatusErrorDomain\x00", (try failure.find("domain")).?.bytes);
    const code = (try failure.find("code")).?;
    try std.testing.expectEqual(@as(i64, -25300), std.mem.readInt(i64, code.bytes[0..8], code.endian));
}
