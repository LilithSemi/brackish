const std = @import("std");
const dbus = @import("dbus");
const SecretService = @This();
const Bus = dbus.stream_client.Bus;
const destination = "org.freedesktop.secrets";
const service = "org.freedesktop.Secret.Service";
const collection = "org.freedesktop.Secret.Collection";
const item = "org.freedesktop.Secret.Item";
const properties_interface = "org.freedesktop.DBus.Properties";
const root = "/org/freedesktop/secrets";
const collection_label = "Brackish";
const timeout: std.Io.Timeout = .{ .duration = .{
    .raw = .fromSeconds(5),
    .clock = .awake,
} };

bus: Bus,
collection_path: []u8,
session_path: []u8,

pub const Host = struct {
    io: std.Io,
    address: std.Io.net.UnixAddress,
    guest_scope: [64]u8,

    pub fn init(io: std.Io, socket: []const u8, guest_root: []const u8) !Host {
        const directory = try std.Io.Dir.cwd().openDir(io, guest_root, .{});
        defer directory.close(io);
        var path: [std.os.linux.PATH_MAX]u8 = undefined;
        const length = try directory.realPath(io, &path);
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(path[0..length], &digest, .{});
        return .{
            .io = io,
            .address = try .init(socket),
            .guest_scope = std.fmt.bytesToHex(digest, .lower),
        };
    }

    pub fn connect(self: Host, allocator: std.mem.Allocator) !SecretService {
        return SecretService.open(allocator, self.io, self.address);
    }

    /// Call from a host worker that can wait for user interaction.
    pub fn connectInteractive(self: Host, allocator: std.mem.Allocator) !SecretService {
        return openWithWindow(allocator, self.io, self.address, "");
    }
};

pub const Key = struct {
    guest: []const u8,
    application: []const u8,
    service_name: []const u8,
    account: []const u8,
};

pub fn open(gpa: std.mem.Allocator, io: std.Io, address: std.Io.net.UnixAddress) !SecretService {
    return openWithWindow(gpa, io, address, null);
}

fn openWithWindow(gpa: std.mem.Allocator, io: std.Io, address: std.Io.net.UnixAddress, window_id: ?[]const u8) !SecretService {
    var bus = try Bus.connect(gpa, io, address, std.os.linux.geteuid(), timeout);
    errdefer bus.deinit();
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(gpa);
    var writer = dbus.Writer.init(gpa, &body, dbus.stream_client.endian);
    const collection_path = try findCollection(&bus) orelse try createCollection(&bus, window_id);
    errdefer gpa.free(collection_path);

    try writer.string("plain");
    try writer.beginVariant("s");
    try writer.string("");
    const session = try call(&bus, root, service, "OpenSession", "sv", body.items, "vo");
    defer session.deinit(gpa);
    var reader = dbus.Reader.init(session.message.body, session.message.endian);
    const output = try reader.readValue(gpa, "v");
    defer dbus.unmarshal.freeValue(gpa, output);
    const session_path = try gpa.dupe(u8, try reader.objectPath());
    return .{ .bus = bus, .collection_path = collection_path, .session_path = session_path };
}

pub fn deinit(self: *SecretService) void {
    const gpa = self.bus.gpa;
    self.bus.deinit();
    gpa.free(self.collection_path);
    gpa.free(self.session_path);
    self.* = undefined;
}

fn call(bus: *Bus, path: []const u8, interface: []const u8, member: []const u8, signature: []const u8, body: []const u8, expected: []const u8) !dbus.stream_client.Frame {
    const result = try bus.call(.{
        .msg_type = .method_call,
        .serial = 0,
        .path = path,
        .interface = interface,
        .member = member,
        .destination = destination,
        .body_signature = if (signature.len == 0) null else signature,
        .body = body,
    }, timeout, null);
    errdefer result.deinit(bus.gpa);
    if (result.message.msg_type != .method_return) return error.SecretServiceMethodFailed;
    if (!std.mem.eql(u8, result.message.body_signature orelse "", expected))
        return error.InvalidSecretServiceReply;
    return result;
}

fn ownedCollectionPath(gpa: std.mem.Allocator, path: []const u8) ![]u8 {
    if (!std.mem.startsWith(u8, path, root ++ "/collection/"))
        return error.InvalidSecretServiceReply;
    return gpa.dupe(u8, path);
}

fn getProperty(bus: *Bus, path: []const u8, interface: []const u8, name: []const u8) !dbus.stream_client.Frame {
    const gpa = bus.gpa;
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(gpa);
    var writer = dbus.Writer.init(gpa, &body, dbus.stream_client.endian);
    try writer.string(interface);
    try writer.string(name);
    return call(bus, path, properties_interface, "Get", "ss", body.items, "v");
}

fn findCollection(bus: *Bus) !?[]u8 {
    const gpa = bus.gpa;
    const reply = try getProperty(bus, root, service, "Collections");
    defer reply.deinit(gpa);
    var reader = dbus.Reader.init(reply.message.body, reply.message.endian);
    const paths = try reader.readValue(gpa, "v");
    defer dbus.unmarshal.freeValue(gpa, paths);
    if (paths.variant.* != .array) return error.InvalidSecretServiceReply;
    var match: ?[]const u8 = null;
    for (paths.variant.array) |entry| {
        if (entry != .object_path) return error.InvalidSecretServiceReply;
        const path = entry.object_path;
        const label_reply = try getProperty(bus, path, collection, "Label");
        defer label_reply.deinit(gpa);
        var label_reader = dbus.Reader.init(label_reply.message.body, label_reply.message.endian);
        const label = try label_reader.readValue(gpa, "v");
        defer dbus.unmarshal.freeValue(gpa, label);
        if (label.variant.* != .string) return error.InvalidSecretServiceReply;
        if (!std.mem.eql(u8, label.variant.string, collection_label)) continue;
        if (match != null) return error.AmbiguousKeychainCollection;
        match = path;
    }
    return if (match) |path| try ownedCollectionPath(gpa, path) else null;
}

fn createCollection(bus: *Bus, window_id: ?[]const u8) ![]u8 {
    const gpa = bus.gpa;
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(gpa);
    var writer = dbus.Writer.init(gpa, &body, dbus.stream_client.endian);
    const properties = try writer.beginArray(8);
    try writer.beginStruct();
    try writer.string("org.freedesktop.Secret.Collection.Label");
    try writer.beginVariant("s");
    try writer.string(collection_label);
    writer.endArray(properties);
    try writer.string("");
    const reply = try call(bus, root, service, "CreateCollection", "a{sv}s", body.items, "oo");
    defer reply.deinit(gpa);
    var reader = dbus.Reader.init(reply.message.body, reply.message.endian);
    const path = try reader.objectPath();
    const prompt = try reader.objectPath();
    if (!std.mem.eql(u8, prompt, "/")) {
        const window = window_id orelse return error.SecretServicePromptRequired;
        const owner = reply.message.sender orelse return error.InvalidSecretServiceReply;
        return completeCollectionPrompt(bus, owner, prompt, window);
    }
    return ownedCollectionPath(gpa, path);
}

const CollectionPrompt = struct {
    allocator: std.mem.Allocator,
    result: ?anyerror![]u8 = null,

    fn completed(context: *anyopaque, message: *const dbus.Message) void {
        const self: *CollectionPrompt = @ptrCast(@alignCast(context));
        if (self.result == null) self.result = readCompletion(self.allocator, message);
    }

    fn readCompletion(allocator: std.mem.Allocator, message: *const dbus.Message) ![]u8 {
        if (!std.mem.eql(u8, message.body_signature orelse "", "bv"))
            return error.InvalidSecretServiceReply;
        var reader = dbus.Reader.init(message.body, message.endian);
        if (try reader.boolean()) return error.SecretServicePromptDismissed;
        const result = try reader.readValue(allocator, "v");
        defer dbus.unmarshal.freeValue(allocator, result);
        if (result.variant.* != .object_path) return error.InvalidSecretServiceReply;
        return ownedCollectionPath(allocator, result.variant.object_path);
    }
};

fn completeCollectionPrompt(bus: *Bus, owner: []const u8, path: []const u8, window_id: []const u8) ![]u8 {
    const interface = "org.freedesktop.Secret.Prompt";
    if (!std.mem.startsWith(u8, owner, ":") or !std.mem.startsWith(u8, path, root ++ "/prompt/"))
        return error.InvalidSecretServiceReply;
    var completion: CollectionPrompt = .{ .allocator = bus.gpa };
    errdefer if (completion.result) |result| {
        if (result) |collection_path| bus.gpa.free(collection_path) else |_| {}
    };
    const handler: dbus.stream_client.SignalHandler = .{
        .rule = .{ .msg_type = .signal, .sender = owner, .interface = interface, .path = path, .member = "Completed" },
        .callback = CollectionPrompt.completed,
        .context = &completion,
    };
    try bus.addMatch(handler.rule, timeout);
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(bus.gpa);
    var writer = dbus.Writer.init(bus.gpa, &body, dbus.stream_client.endian);
    try writer.string(window_id);
    var request: dbus.Message = .{
        .msg_type = .method_call,
        .serial = 0,
        .destination = owner,
        .interface = interface,
        .path = path,
        .member = "Prompt",
        .body_signature = "s",
        .body = body.items,
    };
    const reply = try bus.call(request, timeout, handler);
    defer reply.deinit(bus.gpa);
    if (reply.message.msg_type != .method_return) return error.SecretServiceMethodFailed;
    const interaction: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(120), .clock = .awake } };
    const deadline = interaction.toDeadline(bus.io);
    while (completion.result == null) {
        bus.dispatchSignal(deadline, handler) catch |err| {
            request.member = "Dismiss";
            request.body_signature = null;
            request.body = &.{};
            if (bus.call(request, timeout, null)) |dismiss| dismiss.deinit(bus.gpa) else |_| {}
            return err;
        };
    }
    return completion.result.?;
}

fn attributes(writer: *dbus.Writer, key: Key) !void {
    const array = try writer.beginArray(8);
    const fields = .{
        .{ "xdg:schema", "com.lilithsemi.Brackish.Keychain" },
        .{ "guest", key.guest },
        .{ "application", key.application },
        .{ "service", key.service_name },
        .{ "account", key.account },
    };
    inline for (fields) |field| {
        try writer.beginStruct();
        try writer.string(field[0]);
        try writer.string(field[1]);
    }
    writer.endArray(array);
}

fn find(self: *SecretService, key: Key) !?[]u8 {
    const gpa = self.bus.gpa;
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(gpa);
    var writer = dbus.Writer.init(gpa, &body, dbus.stream_client.endian);
    try attributes(&writer, key);
    const reply = try call(&self.bus, self.collection_path, collection, "SearchItems", "a{ss}", body.items, "ao");
    defer reply.deinit(gpa);
    var reader = dbus.Reader.init(reply.message.body, reply.message.endian);
    const paths = try reader.readValue(gpa, "ao");
    defer dbus.unmarshal.freeValue(gpa, paths);
    if (paths.array.len == 0) return null;
    if (paths.array.len != 1) return error.AmbiguousKeychainItem;
    const path = paths.array[0].object_path;
    if (!std.mem.startsWith(u8, path, self.collection_path) or
        path.len <= self.collection_path.len or path[self.collection_path.len] != '/')
        return error.InvalidSecretServiceReply;
    return try gpa.dupe(u8, path);
}

pub fn lookup(self: *SecretService, key: Key) !?[]u8 {
    const gpa = self.bus.gpa;
    const path = try self.find(key) orelse return null;
    defer gpa.free(path);
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(gpa);
    var writer = dbus.Writer.init(gpa, &body, dbus.stream_client.endian);
    try writer.objectPath(self.session_path);
    const reply = try call(&self.bus, path, item, "GetSecret", "o", body.items, "(oayays)");
    defer reply.deinit(gpa);
    var reader = dbus.Reader.init(reply.message.body, reply.message.endian);
    try reader.@"align"(8);
    if (!std.mem.eql(u8, try reader.objectPath(), self.session_path)) return error.InvalidSecretServiceReply;
    const params = try reader.readValue(gpa, "ay");
    defer dbus.unmarshal.freeValue(gpa, params);
    if (params.array.len != 0) return error.InvalidSecretServiceReply;
    const value = try reader.readValue(gpa, "ay");
    defer dbus.unmarshal.freeValue(gpa, value);
    const bytes = try gpa.alloc(u8, value.array.len);
    for (value.array, bytes) |*component, *byte| {
        byte.* = component.byte;
        component.byte = 0;
    }
    return bytes;
}

pub fn freeSecret(self: *SecretService, bytes: []u8) void {
    std.crypto.secureZero(u8, bytes);
    self.bus.gpa.free(bytes);
}

fn writeSecret(writer: *dbus.Writer, session_path: []const u8, value: []const u8) !void {
    try writer.beginStruct();
    try writer.objectPath(session_path);
    const params = try writer.beginArray(1);
    writer.endArray(params);
    const bytes = try writer.beginArray(1);
    for (value) |byte| try writer.byte(byte);
    writer.endArray(bytes);
    try writer.string("application/octet-stream");
}

pub fn add(self: *SecretService, key: Key, value: []const u8) !void {
    const gpa = self.bus.gpa;
    if (try self.find(key)) |path| {
        gpa.free(path);
        return error.DuplicateKeychainItem;
    }
    var body: std.ArrayList(u8) = .empty;
    defer {
        std.crypto.secureZero(u8, body.items);
        body.deinit(gpa);
    }
    var writer = dbus.Writer.init(gpa, &body, dbus.stream_client.endian);
    const properties = try writer.beginArray(8);
    try writer.beginStruct();
    try writer.string("org.freedesktop.Secret.Item.Label");
    try writer.beginVariant("s");
    try writer.string("Brackish Keychain item");
    try writer.beginStruct();
    try writer.string("org.freedesktop.Secret.Item.Attributes");
    try writer.beginVariant("a{ss}");
    try attributes(&writer, key);
    writer.endArray(properties);
    try writeSecret(&writer, self.session_path, value);
    try writer.boolean(false);
    const reply = try call(&self.bus, self.collection_path, collection, "CreateItem", "a{sv}(oayays)b", body.items, "oo");
    defer reply.deinit(gpa);
    var reader = dbus.Reader.init(reply.message.body, reply.message.endian);
    const path = try reader.objectPath();
    if (!std.mem.eql(u8, try reader.objectPath(), "/")) return error.SecretServicePromptRequired;
    if (std.mem.eql(u8, path, "/")) return error.InvalidSecretServiceReply;
}

pub fn update(self: *SecretService, key: Key, value: []const u8) !bool {
    const gpa = self.bus.gpa;
    const path = try self.find(key) orelse return false;
    defer gpa.free(path);
    var body: std.ArrayList(u8) = .empty;
    defer {
        std.crypto.secureZero(u8, body.items);
        body.deinit(gpa);
    }
    var writer = dbus.Writer.init(gpa, &body, dbus.stream_client.endian);
    try writeSecret(&writer, self.session_path, value);
    const reply = try call(&self.bus, path, item, "SetSecret", "(oayays)", body.items, "");
    defer reply.deinit(gpa);
    return true;
}

pub fn remove(self: *SecretService, key: Key) !bool {
    const gpa = self.bus.gpa;
    const path = try self.find(key) orelse return false;
    defer gpa.free(path);
    const reply = try call(&self.bus, path, item, "Delete", "", &.{}, "o");
    defer reply.deinit(gpa);
    var reader = dbus.Reader.init(reply.message.body, reply.message.endian);
    if (!std.mem.eql(u8, try reader.objectPath(), "/")) return error.SecretServicePromptRequired;
    return true;
}

test {
    std.testing.refAllDecls(SecretService);
    std.testing.refAllDecls(Host);
}

test "collection prompt decodes the returned object path and cancellation" {
    const allocator = std.testing.allocator;
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(allocator);
    var writer = dbus.Writer.init(allocator, &body, dbus.stream_client.endian);
    try writer.boolean(false);
    try writer.beginVariant("o");
    const expected = root ++ "/collection/brackish";
    try writer.objectPath(expected);
    var signal: dbus.Message = .{
        .msg_type = .signal,
        .serial = 1,
        .body_signature = "bv",
        .body = body.items,
        .endian = dbus.stream_client.endian,
    };
    const path = try CollectionPrompt.readCompletion(allocator, &signal);
    defer allocator.free(path);
    try std.testing.expectEqualStrings(expected, path);
    body.clearRetainingCapacity();
    try writer.boolean(true);
    try writer.beginVariant("s");
    try writer.string("");
    signal.body = body.items;
    try std.testing.expectError(error.SecretServicePromptDismissed, CollectionPrompt.readCompletion(allocator, &signal));
}
