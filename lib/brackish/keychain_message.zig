const std = @import("std");
const mach = @import("mach.zig");
const Request = @import("keychain_request.zig").Request;
const Reply = @import("keychain_reply.zig").Reply;
const SecretService = @import("SecretService.zig");

// Offsets in the payload after the 24-byte Mach header.
const payload_size = 56;
const data_offset = 4;
const ports_offset = 20;
const sequence_offset = 40;
const request_limit = 64 * 1024;

pub const Call = struct {
    sequence: u64,
    request: Request,

    pub fn handle(
        self: Call,
        allocator: std.mem.Allocator,
        backend: *SecretService,
        guest: []const u8,
        application: []const u8,
    ) !mach.LocalMessage {
        const query = self.request.genericPassword() catch return self.unsupportedReply(allocator);
        const key: SecretService.Key = .{
            .guest = guest,
            .application = application,
            .service_name = query.service,
            .account = query.account,
        };
        switch (self.request.operation) {
            .add => {
                try backend.add(key, query.data.?);
                return self.encodeReply(allocator, if (query.return_data) .{ .data = query.data.? } else .empty);
            },
            .copy_matching => {
                const secret = (try backend.lookup(key)) orelse
                    return self.encodeReply(allocator, item_not_found);
                defer backend.freeSecret(secret);
                if (query.return_attributes) return self.encodeReply(allocator, .{ .attributes = .{
                    .account = query.account,
                    .service = query.service,
                    .data = if (query.return_data) secret else null,
                } });
                return self.encodeReply(allocator, if (query.return_data) .{ .data = secret } else .empty);
            },
            .update, .delete => {
                const changed = try switch (self.request.operation) {
                    .update => backend.update(key, query.data.?),
                    else => backend.remove(key),
                };
                return self.encodeReply(allocator, if (changed) .{ .changed = true } else item_not_found);
            },
        }
    }

    pub fn decode(message: mach.LocalMessage) error{ InvalidMessage, InvalidDictionary, InvalidPropertyList, UnsupportedOperation }!Call {
        const payload = message.payload;
        const regions = message.out_of_line orelse return error.InvalidMessage;
        if (message.descriptors) |descriptors| {
            if (descriptors.len != 0) return error.InvalidMessage;
        }
        if (message.id != 0 or message.reply_target == null or payload.len != payload_size or regions.len != 1)
            return error.InvalidMessage;
        const region = regions[0];
        if (region.descriptor_offset != data_offset or region.bytes.len > request_limit or
            std.mem.readInt(u32, payload[0..4], .little) != 2 or
            payload[data_offset + 11] != 1 or payload[ports_offset + 11] != 2 or
            std.mem.readInt(u32, payload[ports_offset + 12 ..][0..4], .little) != 0 or
            std.mem.readInt(u32, payload[data_offset + 12 ..][0..4], .little) != region.bytes.len)
            return error.InvalidMessage;
        const sequence = std.mem.readInt(u64, payload[sequence_offset..][0..8], .little);
        if (sequence == 0) return error.InvalidMessage;
        return .{ .sequence = sequence, .request = try Request.parse(region.bytes) };
    }

    /// Answers a request that the host bridge cannot serve. The bridge keeps only
    /// generic passwords, so a search or a delete of other items finds nothing.
    pub fn unsupportedReply(self: Call, allocator: std.mem.Allocator) error{ OutOfMemory, ReplyTooLarge }!mach.LocalMessage {
        return self.encodeReply(allocator, switch (self.request.operation) {
            .copy_matching, .delete => item_not_found,
            .add, .update => .{ .failure = -50 }, // errSecParam
        });
    }

    pub fn encodeReply(self: Call, allocator: std.mem.Allocator, value: Reply) error{ OutOfMemory, ReplyTooLarge }!mach.LocalMessage {
        const size = switch (value) {
            .data => |data| data.len,
            .attributes => |attrs| attrs.account.len +| attrs.service.len +| (if (attrs.data) |data| data.len else 0),
            else => 0,
        };
        if (size > request_limit) return error.ReplyTooLarge;
        const scratch = try allocator.alloc(u8, size + 256);
        defer {
            std.crypto.secureZero(u8, scratch);
            allocator.free(scratch);
        }
        const result = try value.encode(scratch);
        const bytes = try allocator.dupe(u8, result);
        errdefer allocator.free(bytes);
        const regions = try allocator.alloc(mach.LocalMessage.OutOfLine, 1);
        errdefer allocator.free(regions);
        regions[0] = .{ .bytes = bytes, .descriptor_offset = data_offset };
        const payload = try allocator.alloc(u8, payload_size);
        @memset(payload, 0);
        std.mem.writeInt(u32, payload[0..4], 2, .little);
        payload[data_offset + 9] = 1; // MACH_MSG_VIRTUAL_COPY.
        payload[data_offset + 11] = 1; // MACH_MSG_OOL_DESCRIPTOR.
        std.mem.writeInt(u32, payload[data_offset + 12 ..][0..4], @intCast(bytes.len), .little);
        payload[ports_offset + 9] = 1;
        payload[ports_offset + 10] = 20; // MACH_MSG_TYPE_MAKE_SEND.
        payload[ports_offset + 11] = 2; // MACH_MSG_OOL_PORTS_DESCRIPTOR.
        std.mem.writeInt(u64, payload[sequence_offset..][0..8], self.sequence, .little);
        return .{
            .id = 0,
            .payload = payload,
            .out_of_line = regions,
            .reply_target = null,
            .reply_disposition = 0,
            .received_disposition = 17,
        };
    }
};

const item_not_found: Reply = .{ .failure = -25300 };

pub fn backendFailure(err: anyerror) Reply {
    return .{ .failure = switch (err) {
        error.DuplicateKeychainItem => -25299,
        error.SecretServicePromptRequired => -25308,
        else => -25291,
    } };
}

test {
    std.testing.refAllDecls(Call);
}

test "Keychain reply carries the request sequence and one OOL payload" {
    const allocator = std.testing.allocator;
    const call: Call = .{ .sequence = 42, .request = undefined };
    const reply = try call.encodeReply(allocator, .{ .data = "test" });
    defer reply.deinit(allocator);
    try std.testing.expectEqual(42, std.mem.readInt(u64, reply.payload[sequence_offset..][0..8], .little));
    const region = reply.out_of_line.?[0];
    try std.testing.expectEqual(data_offset, region.descriptor_offset);
    try std.testing.expectEqual(region.bytes.len, std.mem.readInt(u32, reply.payload[data_offset + 12 ..][0..4], .little));
    try std.testing.expectError(error.InvalidMessage, Call.decode(reply));
}

test "An unsupported search finds nothing and an unsupported add fails" {
    const allocator = std.testing.allocator;
    var call: Call = .{ .sequence = 7, .request = undefined };
    for ([_]@TypeOf(call.request.operation){ .copy_matching, .delete, .add, .update }) |operation| {
        call.request.operation = operation;
        const reply = try call.unsupportedReply(allocator);
        defer reply.deinit(allocator);
        const expected = try call.encodeReply(allocator, if (operation == .copy_matching or operation == .delete) item_not_found else .{ .failure = -50 });
        defer expected.deinit(allocator);
        try std.testing.expectEqualSlices(u8, expected.out_of_line.?[0].bytes, reply.out_of_line.?[0].bytes);
    }
}
