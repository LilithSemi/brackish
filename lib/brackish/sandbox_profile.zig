// Compiled PureDarwin sandbox profiles as defined in libsandbox/sandbox_profile.h.
const std = @import("std");

pub const max_size = 4 * 1024 * 1024;
const magic = 0x42535044;
const header_size = 24;
const rule_size = 16;
const legacy_operations = 0x3ff;
pub const file_read_data = 0x001;
pub const file_read_metadata = 0x002;
pub const file_write_data = 0x004;
pub const file_write_create: u32 = 0x008;
pub const file_write_unlink: u32 = 0x010;
pub const file_write_setugid: u32 = 0x020;
pub const file_write_attr: u32 = 0x040;
pub const file_operations = 0x07f;
pub const process_exec = 0x080;
pub const network_outbound: u32 = 0x100;
pub const network_inbound: u32 = 0x200;
pub const signal_version = 2;
pub const mach_lookup_version = 3;
pub const transport_version = 4;
pub const iokit_open_version = 5;
pub const signal_operation = 0x400;
pub const mach_lookup_operation = 0x800;
pub const iokit_open_operation = 0x1000;

pub const Action = enum(u8) { allow, deny };

pub const Filter = enum(u8) {
    any,
    literal,
    subpath,
    regex,
    ip,
    ip_localhost,
    unix_literal,
    signal_self,
    signal_same_sandbox,
    mach_global_name,
    mach_local_name,
    tcp,
    tcp_localhost,
    udp,
    udp_localhost,
    xpc_service_name,
    xpc_service_regex,
    iokit_connection,
};

pub const Subject = union(enum) {
    path: []const u8,
    unix_socket: []const u8,
    ip: struct { loopback: bool, protocol: u8 = 0 },
    signal: struct { self: bool, same_sandbox: bool },
    mach_service: struct { name: []const u8, local: bool },
    xpc_service: []const u8,
    // A Mach lookup made by libxpc. The service is null when the name is another process's instance.
    xpc_lookup: struct { name: []const u8, service: ?[]const u8 },
    iokit_connection: []const u8,

    fn pathName(self: Subject) ?[]const u8 {
        return switch (self) {
            .path, .unix_socket => |name| name,
            else => null,
        };
    }
};

pub const Rule = struct {
    operations: u32,
    action: Action,
    filter: Filter,
    pattern: []const u8,
};

pub const Profile = struct {
    version: u32,
    default_action: Action,
    rules: []const u8,
    strings: []const u8,

    pub fn parse(bytes: []const u8) error{InvalidProfile}!Profile {
        if (bytes.len < header_size or bytes.len > max_size or word(bytes, 0) != magic)
            return error.InvalidProfile;
        const version = word(bytes, 4);
        if (version < 1 or version > iokit_open_version) return error.InvalidProfile;
        const action = std.enums.fromInt(Action, word(bytes, 8)) orelse return error.InvalidProfile;
        const count = word(bytes, 12);
        const strings_size = word(bytes, 16);
        if (count > (bytes.len - header_size) / rule_size) return error.InvalidProfile;
        const strings_offset = header_size + @as(usize, count) * rule_size;
        if (bytes.len - strings_offset != strings_size) return error.InvalidProfile;
        const profile: Profile = .{
            .version = version,
            .default_action = action,
            .rules = bytes[header_size..strings_offset],
            .strings = bytes[strings_offset..],
        };
        for (0..count) |index| _ = try profile.decodeRule(index);
        return profile;
    }

    pub fn ruleCount(self: Profile) usize {
        return self.rules.len / rule_size;
    }

    pub fn rule(self: Profile, index: usize) Rule {
        return self.decodeRule(index) catch unreachable;
    }

    /// True when the profile allows the IOAccelerator connection that stands for the guest GPU.
    pub fn permitsAccelerator(self: Profile) bool {
        if (self.version < iokit_open_version) return false;
        return self.permits(iokit_open_operation, .{ .iokit_connection = "IOAccelerator" }) catch false;
    }

    pub fn permitsSignal(self: Profile, self_target: bool, same_sandbox: bool) bool {
        if (self.version < signal_version) return true;
        return self.permits(signal_operation, .{
            .signal = .{ .self = self_target, .same_sandbox = same_sandbox },
        }) catch false;
    }

    // Each requested operation must pass. The most recent matching rule
    // determines the result separately for each operation.
    pub fn permits(self: Profile, operations: u32, subject: Subject) RegexError!bool {
        var allowed: u32 = if (self.default_action == .allow) operations else 0;
        for (0..self.ruleCount()) |index| {
            const entry = self.rule(index);
            const covered = entry.operations & operations;
            if (covered == 0 or !try matches(entry, subject)) continue;
            switch (entry.action) {
                .allow => allowed |= covered,
                .deny => allowed &= ~covered,
            }
        }
        return allowed == operations;
    }

    // Walk backwards so an unconditional rule can settle its operations
    // without considering earlier rules that it overrides.
    pub fn allowsUnconditionally(self: Profile, operations: u32) bool {
        var remaining = operations;
        var index = self.ruleCount();
        while (index != 0 and remaining != 0) {
            index -= 1;
            const entry = self.rule(index);
            const covered = entry.operations & remaining;
            if (covered == 0) continue;
            if (entry.action == .deny) return false;
            if (entry.filter == .any) remaining &= ~covered;
        }
        return remaining == 0 or self.default_action == .allow;
    }

    pub fn hasFilteredRules(self: Profile, operation: u32) bool {
        for (0..self.ruleCount()) |index| {
            const entry = self.rule(index);
            if (entry.operations & operation != 0 and entry.filter != .any) return true;
        }
        return false;
    }

    pub fn hasXpcRules(self: Profile) bool {
        for (0..self.ruleCount()) |index| {
            const filter = self.rule(index).filter;
            if (filter == .xpc_service_name or filter == .xpc_service_regex) return true;
        }
        return false;
    }

    fn decodeRule(self: Profile, index: usize) error{InvalidProfile}!Rule {
        const bytes = self.rules[index * rule_size ..][0..rule_size];
        const operations = word(bytes, 0);
        const allowed = legacy_operations |
            (if (self.version >= signal_version) @as(u32, signal_operation) else 0) |
            (if (self.version >= mach_lookup_version) @as(u32, mach_lookup_operation) else 0) |
            (if (self.version >= iokit_open_version) @as(u32, iokit_open_operation) else 0);
        if (operations == 0 or operations & ~allowed != 0) return error.InvalidProfile;
        const action = std.enums.fromInt(Action, bytes[4]) orelse return error.InvalidProfile;
        const filter = std.enums.fromInt(Filter, bytes[5]) orelse return error.InvalidProfile;
        if (operations & process_exec != 0) switch (filter) {
            .any, .literal, .subpath, .regex => {},
            else => return error.InvalidProfile,
        };
        if (operations & iokit_open_operation != 0 and filter != .any and filter != .iokit_connection)
            return error.InvalidProfile;
        const pattern = switch (filter) {
            .any, .ip, .ip_localhost => "",
            .tcp, .tcp_localhost, .udp, .udp_localhost => blk: {
                if (self.version < transport_version or operations & ~(network_inbound | network_outbound) != 0)
                    return error.InvalidProfile;
                break :blk "";
            },
            .signal_self, .signal_same_sandbox => blk: {
                if (self.version < signal_version or operations != signal_operation) return error.InvalidProfile;
                break :blk "";
            },
            .literal, .subpath, .regex, .unix_literal, .mach_global_name, .mach_local_name, .xpc_service_name, .xpc_service_regex, .iokit_connection => blk: {
                if (filter == .iokit_connection and operations != iokit_open_operation) return error.InvalidProfile;
                if ((filter == .mach_global_name or filter == .mach_local_name or filter == .xpc_service_name or filter == .xpc_service_regex) and
                    (self.version < mach_lookup_version or operations != mach_lookup_operation))
                    return error.InvalidProfile;
                const offset = word(bytes, 8);
                const len = word(bytes, 12);
                if (offset >= self.strings.len or len >= self.strings.len - offset)
                    return error.InvalidProfile;
                const text = self.strings[offset..][0..len];
                if (self.strings[@as(usize, offset) + len] != 0 or std.mem.indexOfScalar(u8, text, 0) != null)
                    return error.InvalidProfile;
                break :blk text;
            },
        };
        return .{ .operations = operations, .action = action, .filter = filter, .pattern = pattern };
    }
};

fn matches(rule_entry: Rule, subject: Subject) RegexError!bool {
    const pattern = rule_entry.pattern;
    return switch (rule_entry.filter) {
        .any => true,
        .literal => if (subject.pathName()) |path| std.mem.eql(u8, path, pattern) else false,
        .subpath => if (subject.pathName()) |path| withinSubpath(path, pattern) else false,
        .unix_literal => subject == .unix_socket and std.mem.eql(u8, subject.unix_socket, pattern),
        .ip => subject == .ip,
        .ip_localhost => subject == .ip and subject.ip.loopback,
        .tcp => subject == .ip and subject.ip.protocol == 6,
        .tcp_localhost => subject == .ip and subject.ip.protocol == 6 and subject.ip.loopback,
        .udp => subject == .ip and subject.ip.protocol == 17,
        .udp_localhost => subject == .ip and subject.ip.protocol == 17 and subject.ip.loopback,
        .signal_self => subject == .signal and subject.signal.self,
        .signal_same_sandbox => subject == .signal and subject.signal.same_sandbox,
        .mach_global_name, .mach_local_name => machName(subject, rule_entry.filter == .mach_local_name, pattern),
        .xpc_service_name => if (xpcService(subject)) |service| std.mem.eql(u8, service, pattern) else false,
        .xpc_service_regex => if (xpcService(subject)) |service| try regexMatches(pattern, service) else false,
        .iokit_connection => subject == .iokit_connection and std.mem.eql(u8, subject.iokit_connection, pattern),
        .regex => if (subject.pathName()) |path| try regexMatches(pattern, path) else false,
    };
}

test "IOKit connection filters preserve the operation and exact name" {
    const name = "IOAccelerator";
    var bytes: [header_size + rule_size + name.len + 1]u8 = @splat(0);
    std.mem.writeInt(u32, bytes[0..4], magic, .little);
    bytes[4] = iokit_open_version;
    bytes[8] = @backingInt(Action.deny);
    bytes[12] = 1;
    bytes[16] = name.len + 1;
    std.mem.writeInt(u32, bytes[24..28], iokit_open_operation, .little);
    bytes[29] = @backingInt(Filter.iokit_connection);
    bytes[36] = name.len;
    @memcpy(bytes[40..][0..name.len], name);
    const profile = try Profile.parse(&bytes);
    try std.testing.expect(try profile.permits(iokit_open_operation, .{ .iokit_connection = name }));
    try std.testing.expect(!try profile.permits(iokit_open_operation, .{ .iokit_connection = "IOFramebuffer" }));
    try std.testing.expect(!try profile.permits(iokit_open_operation, .{ .path = name }));
    bytes[4] = transport_version;
    try std.testing.expectError(error.InvalidProfile, Profile.parse(&bytes));
    bytes[4] = iokit_open_version;
    std.mem.writeInt(u32, bytes[24..28], file_read_data, .little);
    try std.testing.expectError(error.InvalidProfile, Profile.parse(&bytes));
}

test "XPC service filters do not grant access to Mach bootstrap names" {
    const name = "org.puredarwin.example";
    var bytes: [header_size + rule_size + name.len + 1]u8 = @splat(0);
    std.mem.writeInt(u32, bytes[0..4], magic, .little);
    bytes[4] = mach_lookup_version;
    bytes[8] = @backingInt(Action.deny);
    bytes[12] = 1;
    bytes[16] = name.len + 1;
    std.mem.writeInt(u32, bytes[24..28], mach_lookup_operation, .little);
    bytes[29] = @backingInt(Filter.xpc_service_name);
    bytes[36] = name.len;
    @memcpy(bytes[40..][0..name.len], name);
    const profile = try Profile.parse(&bytes);
    try std.testing.expect(try profile.permits(mach_lookup_operation, .{ .xpc_service = name }));
    try std.testing.expect(!try profile.permits(mach_lookup_operation, .{ .mach_service = .{ .name = name, .local = false } }));
    try std.testing.expect(!try profile.permits(mach_lookup_operation, .{ .mach_service = .{ .name = name, .local = true } }));
    bytes[29] = @backingInt(Filter.xpc_service_regex);
    const regex_profile = try Profile.parse(&bytes);
    try std.testing.expect(try regex_profile.permits(mach_lookup_operation, .{ .xpc_service = name }));
    try std.testing.expect(!try regex_profile.permits(mach_lookup_operation, .{ .mach_service = .{ .name = name, .local = false } }));
    try std.testing.expect(!try regex_profile.permits(mach_lookup_operation, .{ .mach_service = .{ .name = name, .local = true } }));
}

test "transport filters preserve protocol, loopback and profile version" {
    var bytes: [header_size + rule_size]u8 = @splat(0);
    std.mem.writeInt(u32, bytes[0..4], magic, .little);
    bytes[4] = transport_version;
    bytes[8] = @backingInt(Action.deny);
    bytes[12] = 1;
    std.mem.writeInt(u32, bytes[24..28], network_outbound, .little);
    bytes[29] = @backingInt(Filter.tcp_localhost);
    const profile = try Profile.parse(&bytes);
    try std.testing.expect(try profile.permits(network_outbound, .{ .ip = .{ .protocol = 6, .loopback = true } }));
    try std.testing.expect(!try profile.permits(network_outbound, .{ .ip = .{ .protocol = 17, .loopback = true } }));
    try std.testing.expect(!try profile.permits(network_outbound, .{ .ip = .{ .protocol = 6, .loopback = false } }));
    bytes[4] = mach_lookup_version;
    try std.testing.expectError(error.InvalidProfile, Profile.parse(&bytes));
    bytes[4] = transport_version;
    std.mem.writeInt(u32, bytes[24..28], file_read_data, .little);
    try std.testing.expectError(error.InvalidProfile, Profile.parse(&bytes));
}

const RegexError = error{ InvalidRegex, RegexBudgetExhausted };

fn regexMatches(pattern: []const u8, text: []const u8) RegexError!bool {
    var budget: usize = 4096;
    if (std.mem.startsWith(u8, pattern, "^")) return regexMatchAt(pattern[1..], text, &budget);
    for (0..text.len + 1) |offset| {
        if (try regexMatchAt(pattern, text[offset..], &budget)) return true;
    }
    return false;
}

fn spendRegexBudget(budget: *usize) error{RegexBudgetExhausted}!void {
    if (budget.* == 0) return error.RegexBudgetExhausted;
    budget.* -= 1;
}

fn regexMatchAt(initial_pattern: []const u8, initial_text: []const u8, budget: *usize) RegexError!bool {
    var pattern = initial_pattern;
    var text = initial_text;
    while (true) {
        try spendRegexBudget(budget);
        if (pattern.len == 0) return true;
        if (std.mem.eql(u8, pattern, "$")) return text.len == 0;
        const len = try regexAtomLength(pattern, budget);
        const atom = pattern[0..len];
        pattern = pattern[len..];
        const quantifier: u8 = if (pattern.len == 0) 0 else pattern[0];
        if (quantifier == '*' or quantifier == '+' or quantifier == '?') {
            var count: usize = 0;
            while (count < text.len and (quantifier != '?' or count == 0) and
                try regexAtomMatches(atom, text[count], budget))
            {
                count += 1;
            }
            const minimum: usize = if (quantifier == '+') 1 else 0;
            while (count >= minimum) : (count -= 1) {
                if (try regexMatchAt(pattern[1..], text[count..], budget)) return true;
                if (count == 0) break;
            }
            return false;
        }
        if (text.len == 0 or !try regexAtomMatches(atom, text[0], budget)) return false;
        text = text[1..];
    }
}

fn regexAtomLength(pattern: []const u8, budget: *usize) RegexError!usize {
    switch (pattern[0]) {
        '\\' => return if (pattern.len > 1) 2 else error.InvalidRegex,
        '[' => {
            var index: usize = 1;
            if (index < pattern.len and pattern[index] == '^') index += 1;
            if (index < pattern.len and pattern[index] == ']') index += 1;
            while (index < pattern.len) : (index += 1) {
                try spendRegexBudget(budget);
                switch (pattern[index]) {
                    ']' => return index + 1,
                    '\\' => index += 1,
                    else => {},
                }
            }
            return error.InvalidRegex;
        },
        else => return 1,
    }
}

fn regexAtomMatches(atom: []const u8, byte: u8, budget: *usize) error{RegexBudgetExhausted}!bool {
    try spendRegexBudget(budget);
    return switch (atom[0]) {
        '.' => true,
        '\\' => atom[1] == byte,
        '[' => regexClassMatches(atom[1 .. atom.len - 1], byte, budget),
        else => atom[0] == byte,
    };
}

fn regexClassMatches(class: []const u8, byte: u8, budget: *usize) error{RegexBudgetExhausted}!bool {
    const negated = std.mem.startsWith(u8, class, "^");
    var index: usize = @intFromBool(negated);
    while (index < class.len) {
        try spendRegexBudget(budget);
        if (class[index] == '\\' and index + 1 < class.len) index += 1;
        const low = class[index];
        index += 1;
        if (index + 1 < class.len and class[index] == '-') {
            const high = class[index + 1];
            if (byte >= low and byte <= high) return !negated;
            index += 2;
        } else if (byte == low) {
            return !negated;
        }
    }
    return negated;
}

fn machName(subject: Subject, local: bool, pattern: []const u8) bool {
    return switch (subject) {
        .mach_service => |service| service.local == local and std.mem.eql(u8, service.name, pattern),
        .xpc_lookup => |lookup| !local and std.mem.eql(u8, lookup.name, pattern),
        else => false,
    };
}

fn xpcService(subject: Subject) ?[]const u8 {
    return switch (subject) {
        .xpc_service => |service| service,
        .xpc_lookup => |lookup| lookup.service,
        else => null,
    };
}

/// The XPC service a Mach name stands for. The instance of a bundle service is named
/// `<service>.xpc.<pid>` and belongs to its own process only. Returns null for another process's instance.
pub fn xpcServiceOf(name: []const u8, own_pid: i64) ?[]const u8 {
    const marker = std.mem.indexOf(u8, name, ".xpc.") orelse return name;
    if (marker == 0) return name;
    const pid = std.fmt.parseInt(i64, name[marker + 5 ..], 10) catch return null;
    return if (pid == own_pid) name[0..marker] else null;
}

fn withinSubpath(path: []const u8, parent: []const u8) bool {
    if (std.mem.eql(u8, parent, "/")) return std.mem.startsWith(u8, path, "/");
    return std.mem.startsWith(u8, path, parent) and
        (path.len == parent.len or path[parent.len] == '/');
}

fn word(bytes: []const u8, offset: usize) u32 {
    return std.mem.readInt(u32, bytes[offset..][0..4], .little);
}

test "decodes a signal rule and rejects it in a version one profile" {
    var blob: [header_size + rule_size]u8 = @splat(0);
    std.mem.writeInt(u32, blob[0..4], magic, .little);
    std.mem.writeInt(u32, blob[4..8], 2, .little);
    std.mem.writeInt(u32, blob[12..16], 1, .little);
    std.mem.writeInt(u32, blob[24..28], signal_operation, .little);
    blob[29] = @backingInt(Filter.signal_same_sandbox);
    const profile = try Profile.parse(&blob);
    try std.testing.expectEqual(Filter.signal_same_sandbox, profile.rule(0).filter);
    std.mem.writeInt(u32, blob[4..8], 1, .little);
    try std.testing.expectError(error.InvalidProfile, Profile.parse(&blob));
}

test "rules override earlier rules only for operations and subjects they match" {
    var blob: [header_size + 3 * rule_size + 6]u8 = @splat(0);
    std.mem.writeInt(u32, blob[0..4], magic, .little);
    std.mem.writeInt(u32, blob[4..8], 1, .little);
    std.mem.writeInt(u32, blob[12..16], 3, .little);
    std.mem.writeInt(u32, blob[16..20], 6, .little);
    const rules = blob[header_size..][0 .. 3 * rule_size];
    std.mem.writeInt(u32, rules[0..4], 3, .little);
    rules[4] = @backingInt(Action.deny);
    std.mem.writeInt(u32, rules[16..20], 3, .little);
    rules[21] = @backingInt(Filter.subpath);
    std.mem.writeInt(u32, rules[28..32], 5, .little);
    std.mem.writeInt(u32, rules[32..36], 2, .little);
    rules[36] = @backingInt(Action.deny);
    rules[37] = @backingInt(Filter.literal);
    std.mem.writeInt(u32, rules[44..48], 5, .little);
    @memcpy(blob[header_size + 3 * rule_size ..], "/work\x00");
    const profile = try Profile.parse(&blob);
    try std.testing.expect(try profile.permits(3, .{ .path = "/work/file" }));
    try std.testing.expect(try profile.permits(1, .{ .path = "/work" }));
    try std.testing.expect(!try profile.permits(3, .{ .path = "/work" }));
    try std.testing.expect(!try profile.permits(1, .{ .path = "/work-other/file" }));
    try std.testing.expect(!profile.allowsUnconditionally(file_read_data));
    try std.testing.expect(!profile.allowsUnconditionally(file_read_metadata));
    rules[37] = @backingInt(Filter.any);
    rules[36] = @backingInt(Action.allow);
    try std.testing.expect(profile.allowsUnconditionally(file_read_metadata));
    try std.testing.expect(!profile.allowsUnconditionally(file_read_data | file_read_metadata));
}

test "matches PureDarwin path regex syntax and bounds backtracking" {
    try std.testing.expect(try regexMatches("^/tmp/[a-z]+[0-9]?\\.log$", "/tmp/chock2.log"));
    try std.testing.expect(!try regexMatches("^/tmp/[a-z]+[0-9]?\\.log$", "/tmp/chock22.log"));
    try std.testing.expect(try regexMatches("/[^/]+$", "/tmp/chock"));
    try std.testing.expect(!try regexMatches("/[^/]+$", "/tmp/chock/"));
    try std.testing.expect(try regexMatches("^[]a]*$", "]aa"));
    try std.testing.expectError(error.RegexBudgetExhausted, regexMatches("^a*a*a*a*a*a*z$", "aaaaaaaaaaaaaaaaa"));
}

// Exact bootstrap service rules after the last unconditional lookup rule.
pub const NamedMach = struct {
    const limit = 32;
    const max_name = 127;
    pub const max_wire = limit * (max_name + 2) * 2;

    const Entry = struct {
        name: [max_name]u8,
        length: u8,
        local: bool,
        denied: bool,
    };

    entries: [limit]Entry = undefined,
    count: usize = 0,

    pub fn append(self: *NamedMach, name: []const u8, local: bool, denied: bool) !void {
        if (name.len == 0 or name.len > max_name or self.count == limit) return error.InvalidMachRule;
        var entry: Entry = .{ .name = undefined, .length = @intCast(name.len), .local = local, .denied = denied };
        @memcpy(entry.name[0..name.len], name);
        self.entries[self.count] = entry;
        self.count += 1;
    }

    pub fn denies(self: *const NamedMach, name: []const u8, local: bool, default_denial: bool) bool {
        var index = self.count;
        while (index != 0) {
            index -= 1;
            const entry = &self.entries[index];
            if (entry.local == local and std.mem.eql(u8, name, entry.name[0..entry.length])) return entry.denied;
        }
        return default_denial;
    }

    pub fn encode(self: *const NamedMach, output: *[max_wire]u8) []const u8 {
        var cursor: usize = 0;
        for (self.entries[0..self.count]) |entry| {
            const flags = @as(u8, @intFromBool(entry.local)) | (@as(u8, @intFromBool(entry.denied)) << 1);
            for ([_]u8{ entry.length, flags }) |byte| {
                output[cursor..][0..2].* = std.fmt.bytesToHex([_]u8{byte}, .lower);
                cursor += 2;
            }
            for (entry.name[0..entry.length]) |byte| {
                output[cursor..][0..2].* = std.fmt.bytesToHex([_]u8{byte}, .lower);
                cursor += 2;
            }
        }
        return output[0..cursor];
    }

    pub fn decode(wire: []const u8) !NamedMach {
        if (wire.len > max_wire) return error.InvalidMachRule;
        var result: NamedMach = .{};
        var remaining = wire;
        while (remaining.len != 0) {
            if (remaining.len < 4) return error.InvalidMachRule;
            var header: [2]u8 = undefined;
            _ = try std.fmt.hexToBytes(&header, remaining[0..4]);
            const length: usize = header[0];
            if (length == 0 or length > max_name or header[1] > 3 or remaining.len - 4 < length * 2)
                return error.InvalidMachRule;
            var name: [max_name]u8 = undefined;
            _ = try std.fmt.hexToBytes(name[0..length], remaining[4..][0 .. length * 2]);
            if (std.mem.indexOfScalar(u8, name[0..length], 0) != null) return error.InvalidMachRule;
            try result.append(name[0..length], header[1] & 1 != 0, header[1] & 2 != 0);
            remaining = remaining[4 + length * 2 ..];
        }
        return result;
    }
};

test "named Mach rules preserve order and scope through exec encoding" {
    var policy: NamedMach = .{};
    try policy.append("service.a", false, true);
    try policy.append("service.a", false, false);
    try policy.append("service.a", true, true);
    var bytes: [NamedMach.max_wire]u8 = undefined;
    const restored = try NamedMach.decode(policy.encode(&bytes));
    try std.testing.expect(!restored.denies("service.a", false, true));
    try std.testing.expect(restored.denies("service.a", true, false));
    try std.testing.expect(restored.denies("service.b", false, true));
}

// Linux exec arguments cannot contain NUL. Keep the binary profile intact
// and bound its representation to the tracer's exec scratch capacity.
pub const ExecProfile = struct {
    // Keep the hex-encoded profile below Linux's single-argument limit even
    // on 4 KiB hosts. The exec scratch slot also holds the launcher arguments.
    pub const max_bytes = 32 * 1024;
    pub const max_wire = 2 * max_bytes;

    pub fn encode(profile: []const u8, output: *[max_wire]u8) ![]const u8 {
        if (profile.len > max_bytes) return error.ProfileTooLarge;
        _ = try Profile.parse(profile);
        const digits = "0123456789abcdef";
        for (profile, 0..) |byte, index| {
            output[index * 2] = digits[byte >> 4];
            output[index * 2 + 1] = digits[byte & 15];
        }
        return output[0 .. profile.len * 2];
    }

    pub fn decode(wire: []const u8, output: *[max_bytes]u8) ![]const u8 {
        if (wire.len > max_wire or wire.len % 2 != 0) return error.InvalidProfile;
        const bytes = std.fmt.hexToBytes(output, wire) catch return error.InvalidProfile;
        _ = try Profile.parse(bytes);
        return bytes;
    }
};

test "compiled exec profiles retain default action and path rules" {
    const literal = "/allowed";
    var blob: [40 + literal.len + 1]u8 = @splat(0);
    std.mem.writeInt(u32, blob[0..4], magic, .little);
    blob[4] = 1;
    blob[8] = @backingInt(Action.deny);
    blob[12] = 1;
    blob[16] = literal.len + 1;
    blob[24] = file_read_data;
    blob[29] = @backingInt(Filter.literal);
    blob[36] = literal.len;
    @memcpy(blob[40..][0..literal.len], literal);
    var wire: [ExecProfile.max_wire]u8 = undefined;
    const encoded = try ExecProfile.encode(&blob, &wire);
    var storage: [ExecProfile.max_bytes]u8 = undefined;
    const restored = try ExecProfile.decode(encoded, &storage);
    try std.testing.expectEqualSlices(u8, &blob, restored);
    const profile = try Profile.parse(restored);
    try std.testing.expect(try profile.permits(file_read_data, .{ .path = literal }));
    try std.testing.expect(!try profile.permits(file_read_data, .{ .path = "/denied" }));
    try std.testing.expectError(error.InvalidProfile, ExecProfile.decode(encoded[1..], &storage));
}

test "an XPC lookup matches service rules and global name rules, and only its own bundle instance" {
    try std.testing.expectEqualStrings("org.example.svc", xpcServiceOf("org.example.svc", 7).?);
    try std.testing.expectEqualStrings("org.example.svc", xpcServiceOf("org.example.svc.xpc.7", 7).?);
    try std.testing.expect(xpcServiceOf("org.example.svc.xpc.8", 7) == null);
    try std.testing.expect(xpcServiceOf("org.example.svc.xpc.x", 7) == null);
    const name = "org.example.svc";
    var bytes: [header_size + rule_size + name.len + 1]u8 = @splat(0);
    std.mem.writeInt(u32, bytes[0..4], magic, .little);
    bytes[4] = mach_lookup_version;
    bytes[8] = @backingInt(Action.deny);
    bytes[12] = 1;
    bytes[16] = name.len + 1;
    std.mem.writeInt(u32, bytes[24..28], mach_lookup_operation, .little);
    bytes[29] = @backingInt(Filter.xpc_service_name);
    bytes[36] = name.len;
    @memcpy(bytes[40..][0..name.len], name);
    const profile = try Profile.parse(&bytes);
    try std.testing.expect(try profile.permits(mach_lookup_operation, .{ .xpc_lookup = .{ .name = name, .service = name } }));
    try std.testing.expect(!try profile.permits(mach_lookup_operation, .{ .xpc_lookup = .{ .name = name, .service = null } }));
    try std.testing.expect(!try profile.permits(mach_lookup_operation, .{ .mach_service = .{ .name = name, .local = false } }));
    bytes[29] = @backingInt(Filter.mach_global_name);
    const global = try Profile.parse(&bytes);
    try std.testing.expect(try global.permits(mach_lookup_operation, .{ .xpc_lookup = .{ .name = name, .service = name } }));
    try std.testing.expect(!try global.permits(mach_lookup_operation, .{ .xpc_lookup = .{ .name = "other", .service = "other" } }));
}
