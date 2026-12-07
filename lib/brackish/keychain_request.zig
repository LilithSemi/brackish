const std = @import("std");
const Xpc = @import("xpc_dictionary.zig");
const ParseError = error{ InvalidDictionary, InvalidPropertyList, UnsupportedOperation };

pub const Operation = enum(u64) { add = 0, copy_matching = 1, update = 2, delete = 3 };

pub const Request = struct {
    operation: Operation,
    query: PropertyList,
    attributes: ?PropertyList = null,

    pub fn parse(bytes: []const u8) ParseError!Request {
        const message = try Xpc.Dictionary.parse(bytes);
        const operation = try (try message.find("operation") orelse return error.InvalidDictionary).unsigned();
        if (operation > @backingInt(Operation.delete)) return error.UnsupportedOperation;
        const query = try (try message.find("query") orelse return error.InvalidDictionary).binary();
        const attributes = if (operation == @backingInt(Operation.update))
            try PropertyList.parse(try (try message.find("attributesToUpdate") orelse return error.InvalidDictionary).binary())
        else
            null;
        return .{ .operation = @fromBackingInt(@intCast(operation)), .query = try PropertyList.parse(query), .attributes = attributes };
    }

    pub const GenericPassword = struct {
        account: []const u8,
        service: []const u8,
        data: ?[]const u8,
        return_data: bool,
        return_attributes: bool,
    };

    pub fn genericPassword(self: Request) (ParseError || error{UnsupportedQuery})!GenericPassword {
        const class = try requiredString(self.query, "class");
        if (!std.mem.eql(u8, class, "genp")) return error.UnsupportedQuery;
        const account = try requiredString(self.query, "acct");
        const service = try requiredString(self.query, "svce");
        var query = self.query;
        while (try query.next()) |pair| {
            if (std.mem.eql(u8, pair.name, "class") or std.mem.eql(u8, pair.name, "acct") or
                std.mem.eql(u8, pair.name, "svce") or std.mem.eql(u8, pair.name, "agrp")) continue;
            if (self.operation == .add and std.mem.eql(u8, pair.name, "v_Data")) continue;
            if (self.operation == .add and std.mem.eql(u8, pair.name, "labl")) continue;
            // Secret Service enforces access through the host collection lock.
            // Only the matching macOS accessibility class is supported here.
            if (self.operation == .add and std.mem.eql(u8, pair.name, "pdmn") and
                std.mem.eql(u8, try pair.value.string(), "ak")) continue;
            if ((self.operation == .copy_matching or self.operation == .add) and
                std.mem.eql(u8, pair.name, "r_Data")) continue;
            if (self.operation == .copy_matching and std.mem.eql(u8, pair.name, "m_Limit")) continue;
            if (self.operation == .copy_matching and std.mem.eql(u8, pair.name, "r_Attributes")) continue;
            // A reference to a generic password is its attribute dictionary.
            if (self.operation == .copy_matching and std.mem.eql(u8, pair.name, "r_Ref")) continue;
            return error.UnsupportedQuery;
        }
        // PureDarwin's legacy wrapper uses this marker for its default keychain.
        // The host lookup still uses the guest root and executable identity.
        if (try self.query.find("agrp")) |group| {
            if (!std.mem.eql(u8, try group.string(), "com.apple.puredarwin.shared")) return error.UnsupportedQuery;
        }
        if (try self.query.find("m_Limit")) |limit| {
            if (!std.mem.eql(u8, try limit.string(), "m_LimitOne")) return error.UnsupportedQuery;
        }
        if (try self.query.find("labl")) |label| {
            if (!std.mem.eql(u8, try label.string(), service)) return error.UnsupportedQuery;
        }
        const return_data = try returnFlag(self.query, "r_Data");
        const return_attributes = try returnFlag(self.query, "r_Attributes") or try returnFlag(self.query, "r_Ref");
        const data = switch (self.operation) {
            .add => try self.query.find("v_Data") orelse return error.UnsupportedQuery,
            .update => update: {
                var attrs = self.attributes orelse return error.UnsupportedQuery;
                const entry = try attrs.next() orelse return error.UnsupportedQuery;
                if (!std.mem.eql(u8, entry.name, "v_Data") or try attrs.next() != null) return error.UnsupportedQuery;
                break :update entry.value;
            },
            else => null,
        };
        if (data) |value| {
            if (value.tag != 4) return error.InvalidPropertyList;
        }
        return .{ .account = account, .service = service, .data = if (data) |value| value.bytes else null, .return_data = return_data, .return_attributes = return_attributes };
    }
};

fn returnFlag(list: PropertyList, key: []const u8) ParseError!bool {
    const value = try list.find(key) orelse return false;
    if (value.tag != 1 or value.bytes.len != 1) return error.InvalidPropertyList;
    return value.bytes[0] != 0;
}

fn requiredString(list: PropertyList, key: []const u8) (ParseError || error{UnsupportedQuery})![]const u8 {
    const value = try list.find(key) orelse return error.UnsupportedQuery;
    return value.string();
}

pub const PropertyList = struct {
    entries: []const u8,

    fn parse(bytes: []const u8) ParseError!PropertyList {
        var remaining = bytes;
        const root = try take(&remaining);
        if (root.tag != 0x31 or remaining.len != 0) return error.InvalidPropertyList;
        return .{ .entries = root.bytes };
    }

    pub fn find(self: PropertyList, key: []const u8) ParseError!?Value {
        var list = self;
        var found: ?Value = null;
        while (try list.next()) |pair| {
            if (!std.mem.eql(u8, key, pair.name)) continue;
            if (found != null) return error.InvalidPropertyList;
            found = pair.value;
        }
        return found;
    }

    /// Write the attribute names into `out`, separated by commas, for diagnostics.
    pub fn names(self: PropertyList, out: []u8) []const u8 {
        var list = self;
        var len: usize = 0;
        while (list.next() catch null) |pair| {
            const need = pair.name.len + 1;
            if (len + need > out.len) break;
            if (len != 0) {
                out[len] = ',';
                len += 1;
            }
            @memcpy(out[len..][0..pair.name.len], pair.name);
            len += pair.name.len;
        }
        return out[0..len];
    }

    fn next(self: *PropertyList) ParseError!?struct { name: []const u8, value: Value } {
        if (self.entries.len == 0) return null;
        const pair = try take(&self.entries);
        if (pair.tag != 0x30) return error.InvalidPropertyList;
        var fields = pair.bytes;
        const name = try take(&fields);
        const value = try take(&fields);
        if (fields.len != 0) return error.InvalidPropertyList;
        return .{ .name = try name.string(), .value = value };
    }
};

pub const Value = struct {
    tag: u8,
    bytes: []const u8,

    fn string(self: Value) ParseError![]const u8 {
        if (self.tag != 0x0c or !std.unicode.utf8ValidateSlice(self.bytes) or
            std.mem.indexOfScalar(u8, self.bytes, 0) != null) return error.InvalidPropertyList;
        return self.bytes;
    }
};

fn take(remaining: *[]const u8) ParseError!Value {
    const bytes = remaining.*;
    if (bytes.len < 2 or bytes[0] & 0x1f == 0x1f) return error.InvalidPropertyList;
    var header: usize = 2;
    var size: usize = bytes[1];
    if (size >= 128) {
        const count = size & 0x7f;
        if (count == 0 or count > @sizeOf(usize) or count > bytes.len - header or bytes[header] == 0)
            return error.InvalidPropertyList;
        size = 0;
        for (bytes[header..][0..count]) |byte| size = (size << 8) | byte;
        if (size < 128) return error.InvalidPropertyList;
        header += count;
    }
    if (size > bytes.len - header) return error.InvalidPropertyList;
    remaining.* = bytes[header + size ..];
    return .{ .tag = bytes[0], .bytes = bytes[header..][0..size] };
}

test "decode a captured SecItemAdd query" {
    const zero7: [7]u8 = @splat(0);
    const zero8: [8]u8 = @splat(0);
    const message = "\x6c\x00\x00\x0f" ++ zero8 ++ "\x87" ++ zero7 ++
        "\x08\x0a\x00\x08" ++ zero7 ++ "operation\x00" ++ zero8 ++
        "\x05\x06\x00\x59" ++ zero7 ++ "query\x00" ++
        "\x31\x57\x30\x0d\x0c\x05class\x0c\x04genp" ++
        "\x30\x0f\x0c\x04acct\x0c\x07fixture" ++
        "\x30\x18\x0c\x06v_Data\x04\x0efixture value\x00" ++
        "\x30\x1b\x0c\x04svce\x0c\x13brackish.secd.probe";
    const request = try Request.parse(message);
    try std.testing.expectEqual(.add, request.operation);
    const account = (try request.query.find("acct")).?;
    try std.testing.expectEqual(0x0c, account.tag);
    try std.testing.expectEqualStrings("fixture", account.bytes);
    const password = (try request.query.find("v_Data")).?;
    try std.testing.expectEqual(0x04, password.tag);
    try std.testing.expectEqualStrings("fixture value\x00", password.bytes);
    const parsed = try request.genericPassword();
    try std.testing.expectEqualStrings("brackish.secd.probe", parsed.service);
    try std.testing.expectEqualStrings("fixture", parsed.account);
    try std.testing.expectEqualStrings("fixture value\x00", parsed.data.?);

    const labeled = try std.mem.concat(std.testing.allocator, u8, &.{
        request.query.entries,
        "\x30\x1b\x0c\x04labl\x0c\x13brackish.secd.probe",
    });
    defer std.testing.allocator.free(labeled);
    const legacy_labeled: Request = .{ .operation = .add, .query = .{ .entries = labeled } };
    try std.testing.expectEqualStrings(parsed.service, (try legacy_labeled.genericPassword()).service);
}

test "generic password lookup requires one exact service and account" {
    const class = "\x30\x0d\x0c\x05class\x0c\x04genp";
    const account = "\x30\x09\x0c\x04acct\x0c\x01a";
    const service = "\x30\x09\x0c\x04svce\x0c\x01s";
    const data_flag = "\x30\x0b\x0c\x06r_Data\x01\x01\xff";
    var request: Request = .{
        .operation = .copy_matching,
        .query = .{ .entries = class ++ account ++ service ++ data_flag },
    };
    const query = try request.genericPassword();
    try std.testing.expectEqualStrings("a", query.account);
    try std.testing.expectEqualStrings("s", query.service);
    try std.testing.expect(query.return_data);
    request.query.entries = class ++ service;
    try std.testing.expectError(error.UnsupportedQuery, request.genericPassword());
    request.query.entries = class ++ account ++ service ++ account;
    try std.testing.expectError(error.InvalidPropertyList, request.genericPassword());
    request.query.entries = class ++ account ++ service ++ "\x30\x09\x0c\x04agrp\x0c\x01g";
    try std.testing.expectError(error.UnsupportedQuery, request.genericPassword());
    request.query.entries = class ++ account ++ service ++ "\x30\x23\x0c\x04agrp\x0c\x1bcom.apple.puredarwin.shared" ++ data_flag;
    try std.testing.expect((try request.genericPassword()).return_data);
}

test "a reference request returns the attributes of one item" {
    const class = "\x30\x0d\x0c\x05class\x0c\x04genp";
    const account = "\x30\x09\x0c\x04acct\x0c\x01a";
    const service = "\x30\x09\x0c\x04svce\x0c\x01s";
    const reference = "\x30\x0a\x0c\x05r_Ref\x01\x01\xff";
    const limit = "\x30\x15\x0c\x07m_Limit\x0c\x0am_LimitOne";
    var request: Request = .{
        .operation = .copy_matching,
        .query = .{ .entries = class ++ account ++ service ++ reference ++ limit },
    };
    const query = try request.genericPassword();
    try std.testing.expect(query.return_attributes);
    try std.testing.expect(!query.return_data);
    request.operation = .delete;
    try std.testing.expectError(error.UnsupportedQuery, request.genericPassword());
}
