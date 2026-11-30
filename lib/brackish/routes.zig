//! Render Linux interface addresses as Darwin NET_RT_IFLIST records.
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

pub fn interfaces(output: *[capacity]u8) ?[]const u8 {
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

    var length: usize = 0;
    var emitted: InterfaceSet = .empty;
    for (requests[0 .. @as(usize, @intCast(list.length)) / @sizeOf(Request)]) |request| {
        var details = request;
        if (linux.errno(linux.ioctl(fd, 0x8933, @intFromPtr(&details))) != .SUCCESS) continue; // SIOCGIFINDEX
        const index = std.math.cast(u16, std.mem.readInt(u32, details.value[0..4], .little)) orelse continue;
        const flags = interfaceFlags(fd, &details) orelse continue;
        if (linux.errno(linux.ioctl(fd, 0x891b, @intFromPtr(&details))) != .SUCCESS) continue; // SIOCGIFNETMASK

        const name = std.mem.sliceTo(&request.name, 0);
        length += linkRecord(output[length..], name, flags, index);
        emitted.set(index);

        const address = output[length..][0..52];
        @memset(address, 0);
        header(address, 0xc, 0x24, 0, index); // RTM_NEWADDR, RTA_NETMASK | RTA_IFA
        sockaddr(address[20..36], details.value[4..8]);
        sockaddr(address[36..52], request.value[4..8]);
        length += address.len;
    }
    length += ipv6Interfaces(fd, output[length..], &emitted) orelse return null;
    length += unaddressedInterfaces(fd, output[length..], &emitted);
    return output[0..length];
}

fn interfaceFlags(fd: linux.fd_t, details: *Request) ?u32 {
    if (linux.errno(linux.ioctl(fd, 0x8913, @intFromPtr(details))) != .SUCCESS) return null; // SIOCGIFFLAGS
    const host_flags = std.mem.readInt(u16, details.value[0..2], .little);
    return (host_flags & 0x00df) | (if (host_flags & 0x1000 != 0) @as(u32, 0x8000) else 0);
}

fn linkRecord(output: []u8, name: []const u8, flags: u32, index: u16) usize {
    const link_size = std.mem.alignForward(usize, 8 + name.len, 4);
    const interface = output[0 .. 112 + link_size];
    @memset(interface, 0);
    header(interface, 0xe, 0x10, flags, index); // RTM_IFINFO, RTA_IFP
    interface[112] = @intCast(8 + name.len);
    interface[113] = 18; // AF_LINK
    std.mem.writeInt(u16, interface[114..116], index, .little);
    interface[116] = linkType(name);
    interface[117] = @intCast(name.len);
    @memcpy(interface[120..][0..name.len], name);
    return interface.len;
}

fn linkType(name: []const u8) u8 {
    var buffer: [64]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&buffer, "/sys/class/net/{s}/phy80211", .{name}, 0) catch return 0;
    // cfg80211 exposes this link independently of the interface's name.
    if (linux.errno(linux.faccessat(linux.AT.FDCWD, path.ptr, 0, 0)) == .SUCCESS)
        return 71; // IANA ifType ieee80211
    return 0;
}

fn ipv6Interfaces(socket: linux.fd_t, output: []u8, emitted: *InterfaceSet) ?usize {
    const opened = linux.openat(linux.AT.FDCWD, "/proc/net/if_inet6", .{ .CLOEXEC = true }, 0);
    if (linux.errno(opened) == .NOENT) return 0;
    if (linux.errno(opened) != .SUCCESS) return null;
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    var contents: [max_interfaces * 80]u8 = undefined;
    var used: usize = 0;
    while (used < contents.len) {
        const count = linux.read(fd, contents[used..].ptr, contents.len - used);
        switch (linux.errno(count)) {
            .SUCCESS => if (count == 0) break,
            .INTR => continue,
            else => return null,
        }
        used += count;
    }
    if (used == contents.len) return null;

    var length: usize = 0;
    var lines = std.mem.tokenizeScalar(u8, contents[0..used], '\n');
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
        length += linkRecord(output[length..], name, flags, index);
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
        length += linkRecord(output[length..], name, flags, index);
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
