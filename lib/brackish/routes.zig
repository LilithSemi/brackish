//! Render Linux interfaces and IPv4 routes as Darwin routing records.
const std = @import("std");
const linux = std.os.linux;

const Request = extern struct {
    name: [16]u8,
    value: [24]u8,
};

const max_interfaces = 128;
const max_link_size = 136;
pub const capacity = max_interfaces * (max_link_size + 52 + max_link_size + 76 + max_link_size);
const InterfaceSet = std.StaticBitSet(1 << 16);

pub fn ipv4Routes(output: []u8) ?[]const u8 {
    var contents: [64 * 1024]u8 = undefined;
    const table = readProcTable("/proc/net/route", &contents) orelse return null;
    var lines = std.mem.tokenizeScalar(u8, table, '\n');
    _ = lines.next() orelse return null; // column headers

    const opened = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(opened) != .SUCCESS) return null;
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);

    var length: usize = 0;
    while (lines.next()) |line| {
        var fields = std.mem.tokenizeAny(u8, line, " \t");
        const name = fields.next() orelse return null;
        const destination = parseRouteHex(&fields) orelse return null;
        const gateway = parseRouteHex(&fields) orelse return null;
        const flags = parseRouteHex(&fields) orelse return null;
        for (0..3) |_| _ = fields.next() orelse return null; // RefCnt, Use, Metric
        const mask = parseRouteHex(&fields) orelse return null;

        if (name.len >= 16) return null;
        var request: Request = .{ .name = @splat(0), .value = undefined };
        @memcpy(request.name[0..name.len], name);
        if (linux.errno(linux.ioctl(fd, 0x8933, @intFromPtr(&request))) != .SUCCESS) continue; // SIOCGIFINDEX
        const index = std.math.cast(u16, std.mem.readInt(u32, request.value[0..4], .little)) orelse return null;

        const via_gateway = flags & 2 != 0;
        const gateway_size = if (via_gateway) 16 else std.mem.alignForward(usize, 8 + name.len, 4);
        const record_size = 92 + 16 + gateway_size + 16;
        if (record_size > output.len - length) return null;
        const record = output[length..][0..record_size];
        @memset(record, 0);
        std.mem.writeInt(u16, record[0..2], @intCast(record_size), .little);
        record[2] = 5; // RTM_VERSION
        record[3] = 4; // RTM_GET
        std.mem.writeInt(u16, record[4..6], index, .little);
        const darwin_flags = (flags & 7) | (if (flags & 0x200 != 0) @as(u32, 8) else 0);
        std.mem.writeInt(u32, record[8..12], darwin_flags, .little); // UP, GATEWAY, HOST, REJECT
        std.mem.writeInt(u32, record[12..16], 7, .little); // DST, GATEWAY, NETMASK
        writeRouteIPv4(record[92..108], destination);
        const next_hop = record[108..][0..gateway_size];
        if (via_gateway) {
            writeRouteIPv4(next_hop, gateway);
        } else {
            next_hop[0] = @intCast(8 + name.len);
            next_hop[1] = 18; // AF_LINK
            std.mem.writeInt(u16, next_hop[2..4], index, .little);
            next_hop[4] = linkType(fd, name, &request);
            next_hop[5] = @intCast(name.len);
            @memcpy(next_hop[8..][0..name.len], name);
        }
        writeRouteIPv4(record[108 + gateway_size ..], mask);
        length += record_size;
    }
    return output[0..length];
}

fn parseRouteHex(fields: *std.mem.TokenIterator(u8, .any)) ?u32 {
    return std.fmt.parseInt(u32, fields.next() orelse return null, 16) catch null;
}

fn writeRouteIPv4(bytes: []u8, address: u32) void {
    var octets: [4]u8 = undefined;
    std.mem.writeInt(u32, &octets, address, .little);
    sockaddr(bytes, &octets);
}

pub fn interfaces(output: *[capacity]u8, family: u32, interface_index: u32) ?[]const u8 {
    const opened = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(opened) != .SUCCESS) return null;
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);

    var requests: [max_interfaces]Request = undefined;
    var list: extern struct { length: c_int, requests: [*]Request } = .{
        .length = @sizeOf(@TypeOf(requests)),
        .requests = &requests,
    };
    if (linux.errno(linux.ioctl(fd, 0x8912, @intFromPtr(&list))) != .SUCCESS or
        list.length < 0 or list.length >= @sizeOf(@TypeOf(requests))) return null;

    var records: [capacity]u8 = undefined;
    var length: usize = 0;
    var emitted: InterfaceSet = .empty;
    for (requests[0 .. @as(usize, @intCast(list.length)) / @sizeOf(Request)]) |request| {
        var details = request;
        if (linux.errno(linux.ioctl(fd, 0x8933, @intFromPtr(&details))) != .SUCCESS) continue; // SIOCGIFINDEX
        const index = std.math.cast(u16, std.mem.readInt(u32, details.value[0..4], .little)) orelse continue;
        const flags = interfaceFlags(fd, &details) orelse continue;
        if (linux.errno(linux.ioctl(fd, 0x891b, @intFromPtr(&details))) != .SUCCESS) continue; // SIOCGIFNETMASK

        const name = std.mem.sliceTo(&request.name, 0);
        length += linkRecord(records[length..], fd, name, flags, index);
        emitted.set(index);

        const address = records[length..][0..52];
        @memset(address, 0);
        header(address, 0xc, 0x24, 0, index); // RTM_NEWADDR, RTA_NETMASK | RTA_IFA
        sockaddr(address[20..36], details.value[4..8]);
        sockaddr(address[36..52], request.value[4..8]);
        length += address.len;
    }
    length += ipv6Interfaces(fd, records[length..], &emitted) orelse return null;
    length += unaddressedInterfaces(fd, records[length..], &emitted);
    const size = groupInterfaces(records[0..length], output, family, interface_index);
    return output[0..size];
}

fn groupInterfaces(records: []const u8, output: []u8, family: u32, interface_index: u32) usize {
    var emitted: InterfaceSet = .empty;
    var links = RouteRecords{ .remaining = records };
    var written: usize = 0;
    while (links.next()) |link| {
        if (link[3] != 0xe) continue;
        const index = std.mem.readInt(u16, link[12..14], .little);
        if ((interface_index != 0 and interface_index != index) or emitted.isSet(index)) continue;
        emitted.set(index);
        @memcpy(output[written..][0..link.len], link);
        written += link.len;
        var addresses = links;
        while (addresses.next()) |address| {
            if (address[3] != 0xc or std.mem.readInt(u16, address[12..14], .little) != index) continue;
            if (family != 0 and address[21] != family) continue;
            @memcpy(output[written..][0..address.len], address);
            written += address.len;
        }
    }
    return written;
}

const RouteRecords = struct {
    remaining: []const u8,

    fn next(self: *RouteRecords) ?[]const u8 {
        if (self.remaining.len == 0) return null;
        const size = std.mem.readInt(u16, self.remaining[0..2], .little);
        const record = self.remaining[0..size];
        self.remaining = self.remaining[size..];
        return record;
    }
};

fn interfaceFlags(fd: linux.fd_t, details: *Request) ?u32 {
    if (linux.errno(linux.ioctl(fd, 0x8913, @intFromPtr(details))) != .SUCCESS) return null; // SIOCGIFFLAGS
    const host_flags = std.mem.readInt(u16, details.value[0..2], .little);
    return darwinInterfaceFlags(host_flags);
}

pub fn darwinInterfaceFlags(host_flags: u16) u16 {
    return (host_flags & 0x03df) | (if (host_flags & 0x1000 != 0) @as(u16, 0x8000) else 0);
}

fn linkRecord(output: []u8, socket: linux.fd_t, name: []const u8, flags: u32, index: u16) usize {
    const link_size = std.mem.alignForward(usize, 8 + name.len, 4);
    const interface = output[0 .. 112 + link_size];
    @memset(interface, 0);
    header(interface, 0xe, 0x10, flags, index); // RTM_IFINFO, RTA_IFP
    var request: Request = .{ .name = @splat(0), .value = undefined };
    @memcpy(request.name[0..name.len], name);
    const kind = linkType(socket, name, &request);
    interface[16] = kind; // ifm_data.ifi_type
    if (linux.errno(linux.ioctl(socket, 0x8921, @intFromPtr(&request))) == .SUCCESS) // SIOCGIFMTU
        @memcpy(interface[24..28], request.value[0..4]); // ifm_data.ifi_mtu
    interface[112] = @intCast(8 + name.len);
    interface[113] = 18; // AF_LINK
    std.mem.writeInt(u16, interface[114..116], index, .little);
    interface[116] = kind;
    interface[117] = @intCast(name.len);
    @memcpy(interface[120..][0..name.len], name);
    return interface.len;
}

fn linkType(socket: linux.fd_t, name: []const u8, request: *Request) u8 {
    if (linux.errno(linux.ioctl(socket, 0x8927, @intFromPtr(request))) != .SUCCESS) return 0; // SIOCGIFHWADDR
    const hardware = std.mem.readInt(u16, request.value[0..2], .little);
    if (hardware == 772) return 24; // ARPHRD_LOOPBACK -> IFT_LOOP
    if (hardware != 1) return 0; // ARPHRD_ETHER

    var buffer: [64]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&buffer, "/sys/class/net/{s}/phy80211", .{name}, 0) catch return 0;
    // cfg80211 exposes this link independently of the interface's name.
    if (linux.errno(linux.faccessat(linux.AT.FDCWD, path.ptr, 0, 0)) == .SUCCESS)
        return 71; // IANA ifType ieee80211
    return 6; // IFT_ETHER
}

fn readIPv6Addresses(contents: []u8) ?[]const u8 {
    return readProcTable("/proc/net/if_inet6", contents);
}

fn readProcTable(path: [:0]const u8, contents: []u8) ?[]const u8 {
    const opened = linux.openat(linux.AT.FDCWD, path.ptr, .{ .CLOEXEC = true }, 0);
    if (linux.errno(opened) == .NOENT) return "";
    if (linux.errno(opened) != .SUCCESS) return null;
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    var used: usize = 0;
    while (used < contents.len) {
        const count = linux.read(fd, contents[used..].ptr, contents.len - used);
        switch (linux.errno(count)) {
            .SUCCESS => if (count == 0) return contents[0..used],
            .INTR => continue,
            else => return null,
        }
        used += count;
    }
    return null;
}

pub fn ipv6AddressFlags(interface: []const u8, address: *const [16]u8, scope_id: u32) error{ Unavailable, NotFound }!u32 {
    var contents: [max_interfaces * 80]u8 = undefined;
    var lines = std.mem.tokenizeScalar(u8, readIPv6Addresses(&contents) orelse return error.Unavailable, '\n');
    while (lines.next()) |line| {
        var fields = std.mem.tokenizeAny(u8, line, " \t");
        const hex = fields.next() orelse continue;
        const index = std.fmt.parseInt(u32, fields.next() orelse continue, 16) catch continue;
        _ = fields.next() orelse continue; // prefix
        _ = fields.next() orelse continue; // scope
        const flags = std.fmt.parseInt(u32, fields.next() orelse continue, 16) catch continue;
        const name = fields.next() orelse continue;
        if (!std.mem.eql(u8, interface, name) or (scope_id != 0 and scope_id != index) or hex.len != 32) continue;
        var ip: [16]u8 = undefined;
        _ = std.fmt.hexToBytes(&ip, hex) catch continue;
        if (!std.mem.eql(u8, address, &ip)) continue;
        // IFA_F_TEMPORARY, NODAD, OPTIMISTIC, DADFAILED, DEPRECATED, TENTATIVE.
        return ((flags & 0x01) << 7) | ((flags & 0x02) << 4) | ((flags & 0x04) << 7) |
            ((flags & 0x08) >> 1) | (flags & 0x20) >> 1 | ((flags & 0x40) >> 5);
    }
    return error.NotFound;
}

fn ipv6Interfaces(socket: linux.fd_t, output: []u8, emitted: *InterfaceSet) ?usize {
    var contents: [max_interfaces * 80]u8 = undefined;
    const addresses = readIPv6Addresses(&contents) orelse return null;
    var length: usize = 0;
    var lines = std.mem.tokenizeScalar(u8, addresses, '\n');
    while (lines.next()) |line| {
        var fields = std.mem.tokenizeAny(u8, line, " \t");
        const hex = fields.next() orelse continue;
        const index = std.fmt.parseInt(u16, fields.next() orelse continue, 16) catch continue;
        const prefix = std.fmt.parseInt(u8, fields.next() orelse continue, 16) catch continue;
        const scope = std.fmt.parseInt(u8, fields.next() orelse continue, 16) catch continue;
        _ = fields.next() orelse continue; // Linux address flags
        const name = fields.next() orelse continue;
        if (hex.len != 32 or prefix > 128 or name.len >= 16) continue;
        var ip: [16]u8 = undefined;
        _ = std.fmt.hexToBytes(&ip, hex) catch continue;
        var details: Request = .{ .name = @splat(0), .value = undefined };
        @memcpy(details.name[0..name.len], name);
        const flags = interfaceFlags(socket, &details) orelse continue;
        if (output.len - length < max_link_size + 76) return null;
        length += linkRecord(output[length..], socket, name, flags, index);
        emitted.set(index);
        const record = output[length..][0..76];
        @memset(record, 0);
        header(record, 0xc, 0x24, 0, index);
        record[20] = 28;
        record[21] = 30; // Darwin AF_INET6
        for (record[28..44], 0..) |*byte, i| {
            const bits = @min(8, prefix -| @as(u8, @intCast(i * 8)));
            byte.* = @truncate(@as(u16, 0xff00) >> @as(u4, @intCast(bits)));
        }
        record[48] = 28;
        record[49] = 30;
        @memcpy(record[56..72], &ip);
        if (scope == 0x20) std.mem.writeInt(u32, record[72..76], index, .little); // link-local
        length += record.len;
    }
    return length;
}

fn unaddressedInterfaces(socket: linux.fd_t, output: []u8, emitted: *InterfaceSet) usize {
    // Unlike SIOCGIFCONF and if_inet6, this lists links with no addresses.
    const opened = linux.openat(linux.AT.FDCWD, "/proc/net/dev", .{ .CLOEXEC = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return 0;
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);

    var contents: [max_interfaces * 256]u8 = undefined;
    var used: usize = 0;
    while (used < contents.len) {
        const count = linux.read(fd, contents[used..].ptr, contents.len - used);
        switch (linux.errno(count)) {
            .SUCCESS => if (count == 0) break,
            .INTR => continue,
            else => return 0,
        }
        used += count;
    }

    var length: usize = 0;
    var lines = std.mem.splitScalar(u8, contents[0..used], '\n');
    while (lines.next()) |line| {
        const separator = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..separator], " \t");
        if (name.len == 0 or name.len >= 16) continue;
        var details: Request = .{ .name = @splat(0), .value = undefined };
        @memcpy(details.name[0..name.len], name);
        if (linux.errno(linux.ioctl(socket, 0x8933, @intFromPtr(&details))) != .SUCCESS) continue; // SIOCGIFINDEX
        const index = std.math.cast(u16, std.mem.readInt(u32, details.value[0..4], .little)) orelse continue;
        if (emitted.isSet(index)) continue;
        const flags = interfaceFlags(socket, &details) orelse continue;
        if (output.len - length < max_link_size) break;
        length += linkRecord(output[length..], socket, name, flags, index);
        emitted.set(index);
    }
    return length;
}

fn header(bytes: []u8, kind: u8, addresses: u32, flags: u32, index: u16) void {
    std.mem.writeInt(u16, bytes[0..2], @intCast(bytes.len), .little);
    bytes[2] = 5; // RTM_VERSION
    bytes[3] = kind;
    std.mem.writeInt(u32, bytes[4..8], addresses, .little);
    std.mem.writeInt(u32, bytes[8..12], flags, .little);
    std.mem.writeInt(u16, bytes[12..14], index, .little);
}

fn sockaddr(bytes: []u8, address: *const [4]u8) void {
    bytes[0] = 16;
    bytes[1] = linux.AF.INET;
    @memcpy(bytes[4..8], address);
}
