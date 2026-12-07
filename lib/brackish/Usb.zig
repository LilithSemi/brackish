//! Pure USB passthrough logic: descriptor parsing, device matching, location IDs,
//! pipe references and the usbfs error map. Nothing here touches the host.

const std = @import("std");

pub const io_return = struct {
    pub const success: u32 = 0;
    pub const err: u32 = 0xe00002bc;
    pub const bad_argument: u32 = 0xe00002c2;
    pub const no_device: u32 = 0xe00002c0;
    pub const exclusive_access: u32 = 0xe00002c5;
    pub const unsupported: u32 = 0xe00002c7;
    pub const not_open: u32 = 0xe00002cd;
    pub const no_memory: u32 = 0xe00002bd;
    pub const timeout: u32 = 0xe00002d6;
    pub const overrun: u32 = 0xe00002e8;
    pub const aborted: u32 = 0xe00002eb;
    pub const not_found: u32 = 0xe00002f0;
    pub const pipe_stalled: u32 = 0xe000404f;
    pub const transaction_timeout: u32 = 0xe0004051;
    pub const no_async_port: u32 = 0xe000405f;
};

/// The timeout in milliseconds for a synchronous transfer. The completion timeout wins over the no-data
/// timeout. Zero means the guest asked for no timeout.
pub fn syncTimeoutMs(completion: u64, no_data: u64) u64 {
    return if (completion != 0) completion else no_data;
}

/// The IOReturn code for a failed usbfs ioctl.
pub fn ioReturnFromErrno(code: std.os.linux.E) u32 {
    return switch (code) {
        .SUCCESS => io_return.success,
        .PIPE => io_return.pipe_stalled,
        .TIMEDOUT => io_return.transaction_timeout,
        .NODEV, .SHUTDOWN, .NOENT => io_return.no_device,
        .BUSY => io_return.exclusive_access,
        .OVERFLOW => io_return.overrun,
        else => io_return.err,
    };
}

/// The IOReturn code for the status of a completed usbfs URB. Linux stores a negative errno.
pub fn ioReturnFromUrbStatus(status: i32) u32 {
    if (status == 0) return io_return.success;
    const code: std.os.linux.E = @fromBackingInt(@intCast(@as(u16, @intCast(@min(-@as(i64, status), 4095)))));
    return switch (code) {
        .NOENT, .CONNRESET => io_return.aborted,
        .TIME => io_return.transaction_timeout,
        .PROTO, .ILSEQ, .COMM => io_return.err,
        else => ioReturnFromErrno(code),
    };
}

/// The device descriptor fields that the registry and the allowlist need.
pub const DeviceDescriptor = struct {
    usb_version: u16,
    class: u8,
    subclass: u8,
    protocol: u8,
    max_packet_zero: u8,
    vendor: u16,
    product: u16,
    release: u16,
    manufacturer_index: u8,
    product_index: u8,
    serial_index: u8,
    configurations: u8,

    pub const length = 18;

    pub fn parse(raw: []const u8) ?DeviceDescriptor {
        if (raw.len < length or raw[0] != length or raw[1] != 1) return null;
        return .{
            .usb_version = std.mem.readInt(u16, raw[2..4], .little),
            .class = raw[4],
            .subclass = raw[5],
            .protocol = raw[6],
            .max_packet_zero = raw[7],
            .vendor = std.mem.readInt(u16, raw[8..10], .little),
            .product = std.mem.readInt(u16, raw[10..12], .little),
            .release = std.mem.readInt(u16, raw[12..14], .little),
            .manufacturer_index = raw[14],
            .product_index = raw[15],
            .serial_index = raw[16],
            .configurations = raw[17],
        };
    }
};

pub const transfer_control = 0;
pub const transfer_isochronous = 1;
pub const transfer_bulk = 2;
pub const transfer_interrupt = 3;
pub const direction_out = 0;
pub const direction_in = 1;
pub const direction_any = 3;

pub const Pipe = struct {
    address: u8,
    transfer: u8,
    max_packet: u16,
    interval: u8,

    pub fn number(pipe: Pipe) u8 {
        return pipe.address & 0x0f;
    }

    pub fn direction(pipe: Pipe) u8 {
        return if (pipe.address & 0x80 != 0) direction_in else direction_out;
    }
};

pub const max_pipes = 30;

pub const Pipes = struct {
    items: [max_pipes]Pipe = undefined,
    len: usize = 0,

    /// Pipe reference 1 is the first endpoint of the interface, as the IOUSBLib API numbers them.
    pub fn byReference(pipes: *const Pipes, reference: u8) ?Pipe {
        if (reference == 0 or reference > pipes.len) return null;
        return pipes.items[reference - 1];
    }

    pub fn referenceOf(pipes: *const Pipes, address: u8) ?u8 {
        for (pipes.items[0..pipes.len], 1..) |pipe, reference| {
            if (pipe.address == address) return @intCast(reference);
        }
        return null;
    }
};

pub const Interface = struct {
    number: u8,
    alternate: u8,
    endpoints: u8,
    class: u8,
    subclass: u8,
    protocol: u8,
    string_index: u8,
    /// Offset of the interface descriptor inside its configuration descriptor.
    offset: usize,
};

pub const max_interfaces = 32;

/// Walks the descriptors of one configuration.
pub const Configuration = struct {
    raw: []const u8,

    pub fn parse(raw: []const u8) ?Configuration {
        if (raw.len < 9 or raw[0] != 9 or raw[1] != 2) return null;
        const total = std.mem.readInt(u16, raw[2..4], .little);
        if (total < 9 or total > raw.len) return null;
        return .{ .raw = raw[0..total] };
    }

    pub fn value(config: Configuration) u8 {
        return config.raw[5];
    }

    pub fn interfaceCount(config: Configuration) u8 {
        return config.raw[4];
    }

    fn next(config: Configuration, offset: usize) ?usize {
        if (offset + 2 > config.raw.len) return null;
        const step = config.raw[offset];
        if (step < 2 or offset + step > config.raw.len) return null;
        return offset + step;
    }

    /// Every interface descriptor, alternate settings included, in descriptor order.
    pub fn interfaces(config: Configuration, out: *[max_interfaces]Interface) []const Interface {
        var count: usize = 0;
        var offset: usize = config.raw[0];
        while (offset + 9 <= config.raw.len and count < out.len) {
            if (config.raw[offset + 1] == 4 and config.raw[offset] >= 9) {
                const d = config.raw[offset..];
                out[count] = .{
                    .number = d[2],
                    .alternate = d[3],
                    .endpoints = d[4],
                    .class = d[5],
                    .subclass = d[6],
                    .protocol = d[7],
                    .string_index = d[8],
                    .offset = offset,
                };
                count += 1;
            }
            offset = config.next(offset) orelse break;
        }
        return out[0..count];
    }

    /// The endpoints of one alternate setting of an interface.
    pub fn pipes(config: Configuration, interface_number: u8, alternate: u8) Pipes {
        var result: Pipes = .{};
        var inside = false;
        var offset: usize = config.raw[0];
        while (offset + 2 <= config.raw.len) {
            const kind = config.raw[offset + 1];
            if (kind == 4 and config.raw[offset] >= 9) {
                inside = config.raw[offset + 2] == interface_number and config.raw[offset + 3] == alternate;
            } else if (kind == 5 and inside and config.raw[offset] >= 7 and result.len < max_pipes) {
                const d = config.raw[offset..];
                result.items[result.len] = .{
                    .address = d[2],
                    .transfer = d[3] & 3,
                    .max_packet = std.mem.readInt(u16, d[4..6], .little),
                    .interval = d[6],
                };
                result.len += 1;
            }
            offset = config.next(offset) orelse break;
        }
        return result;
    }
};

/// The nth configuration descriptor in the blob that sysfs and usbfs return after the device descriptor.
pub fn configurationAt(descriptors: []const u8, index: usize) ?Configuration {
    if (descriptors.len < DeviceDescriptor.length) return null;
    var offset: usize = DeviceDescriptor.length;
    var current: usize = 0;
    while (offset + 9 <= descriptors.len) {
        const config = Configuration.parse(descriptors[offset..]) orelse return null;
        if (current == index) return config;
        offset += config.raw.len;
        current += 1;
    }
    return null;
}

/// Apple builds a location ID from the bus number in the top byte, then one nibble per hub port.
pub fn locationId(bus: u8, ports: []const u8) u32 {
    var id: u32 = @as(u32, bus) << 24;
    var shift: u5 = 20;
    for (ports) |port| {
        id |= @as(u32, port & 0x0f) << shift;
        if (shift == 0) break;
        shift -= 4;
    }
    return id;
}

pub const max_path = 24;

/// A device name from sysfs, such as 1-1.1: the bus and the hub ports.
pub const DevicePath = struct {
    bus: u8,
    ports: [8]u8 = @splat(0),
    depth: u8 = 0,
    text: [max_path]u8 = @splat(0),
    text_len: u8 = 0,

    pub fn name(path: *const DevicePath) []const u8 {
        return path.text[0..path.text_len];
    }

    /// Root hubs (usb1) have no port, so they return null.
    pub fn parse(text: []const u8) ?DevicePath {
        if (text.len == 0 or text.len > max_path) return null;
        const dash = std.mem.indexOfScalar(u8, text, '-') orelse return null;
        var path: DevicePath = .{ .bus = std.fmt.parseInt(u8, text[0..dash], 10) catch return null };
        var parts = std.mem.splitScalar(u8, text[dash + 1 ..], '.');
        while (parts.next()) |part| {
            if (path.depth == path.ports.len) return null;
            path.ports[path.depth] = std.fmt.parseInt(u8, part, 10) catch return null;
            path.depth += 1;
        }
        @memcpy(path.text[0..text.len], text);
        path.text_len = @intCast(text.len);
        return path;
    }

    pub fn location(path: *const DevicePath) u32 {
        return locationId(path.bus, path.ports[0..path.depth]);
    }
};

pub const Speed = enum(u8) { low = 0, full = 1, high = 2, super = 3, super_plus = 4 };

/// What the guest and the allowlist see of one host device.
pub const DeviceInfo = struct {
    path: DevicePath,
    bus: u8,
    address: u8,
    vendor: u16,
    product: u16,
    serial: [32]u8 = @splat(0),
    serial_len: u8 = 0,

    pub fn serialText(info: *const DeviceInfo) []const u8 {
        return info.serial[0..info.serial_len];
    }
};

/// One allowlist rule. A rule names a device by vendor and product, by bus and port path, or by serial number.
pub const Rule = union(enum) {
    vendor_product: struct { vendor: u16, product: u16 },
    port: DevicePath,
    serial: struct { text: [32]u8, len: u8 },

    pub fn parse(spec: []const u8) ?Rule {
        if (std.mem.startsWith(u8, spec, "serial=")) {
            const value = spec["serial=".len..];
            if (value.len == 0 or value.len > 32) return null;
            var rule: Rule = .{ .serial = .{ .text = @splat(0), .len = @intCast(value.len) } };
            @memcpy(rule.serial.text[0..value.len], value);
            return rule;
        }
        if (std.mem.indexOfScalar(u8, spec, ':')) |colon| {
            const vendor = std.fmt.parseInt(u16, spec[0..colon], 16) catch return null;
            const product = std.fmt.parseInt(u16, spec[colon + 1 ..], 16) catch return null;
            return .{ .vendor_product = .{ .vendor = vendor, .product = product } };
        }
        const path = DevicePath.parse(spec) orelse return null;
        return .{ .port = path };
    }

    pub fn matches(rule: Rule, info: *const DeviceInfo) bool {
        return switch (rule) {
            .vendor_product => |value| value.vendor == info.vendor and value.product == info.product,
            .port => |value| std.mem.eql(u8, value.name(), info.path.name()),
            .serial => |value| std.mem.eql(u8, value.text[0..value.len], info.serialText()),
        };
    }

    pub fn format(rule: Rule, buffer: []u8) ![]const u8 {
        return switch (rule) {
            .vendor_product => |value| std.fmt.bufPrint(buffer, "{x:0>4}:{x:0>4}", .{ value.vendor, value.product }),
            .port => |value| std.fmt.bufPrint(buffer, "{s}", .{value.name()}),
            .serial => |value| std.fmt.bufPrint(buffer, "serial={s}", .{value.text[0..value.len]}),
        };
    }
};

pub const max_rules = 16;

pub const Allowlist = struct {
    rules: [max_rules]Rule = undefined,
    len: usize = 0,

    pub fn add(list: *Allowlist, rule: Rule) error{Full}!void {
        for (list.rules[0..list.len]) |existing| {
            if (std.meta.eql(existing, rule)) return;
        }
        if (list.len == max_rules) return error.Full;
        list.rules[list.len] = rule;
        list.len += 1;
    }

    pub fn remove(list: *Allowlist, rule: Rule) bool {
        for (list.rules[0..list.len], 0..) |existing, index| {
            if (!std.meta.eql(existing, rule)) continue;
            list.rules[index] = list.rules[list.len - 1];
            list.len -= 1;
            return true;
        }
        return false;
    }

    pub fn allows(list: *const Allowlist, info: *const DeviceInfo) bool {
        for (list.rules[0..list.len]) |rule| {
            if (rule.matches(info)) return true;
        }
        return false;
    }
};

/// The keys of a matching dictionary that the IOUSBDevice and IOUSBInterface registry entries answer.
pub const Matching = struct {
    pub const Class = enum { any, device, interface };
    class: Class = .any,
    vendor: ?u32 = null,
    product: ?u32 = null,
    interface_class: ?u32 = null,
    interface_number: ?u32 = null,

    fn integerAfter(xml: []const u8, key: []const u8) ?u32 {
        var from: usize = 0;
        while (std.mem.indexOfPos(u8, xml, from, key)) |at| {
            from = at + key.len;
            if (!std.mem.startsWith(u8, xml[from..], "</key>")) continue;
            var cursor = from + "</key>".len;
            while (cursor < xml.len and (xml[cursor] == ' ' or xml[cursor] == '\n' or xml[cursor] == '\t')) cursor += 1;
            if (!std.mem.startsWith(u8, xml[cursor..], "<integer")) return null;
            const open_end = std.mem.indexOfScalarPos(u8, xml, cursor, '>') orelse return null;
            const close = std.mem.indexOfPos(u8, xml, open_end, "</integer>") orelse return null;
            return std.fmt.parseInt(u32, xml[open_end + 1 .. close], 0) catch null;
        }
        return null;
    }

    fn stringAfter(xml: []const u8, key: []const u8) ?[]const u8 {
        var from: usize = 0;
        while (std.mem.indexOfPos(u8, xml, from, key)) |at| {
            from = at + key.len;
            if (!std.mem.startsWith(u8, xml[from..], "</key><string>")) continue;
            const start = from + "</key><string>".len;
            const end = std.mem.indexOfPos(u8, xml, start, "</string>") orelse return null;
            return xml[start..end];
        }
        return null;
    }

    /// Reads the XML form of a matching dictionary. Returns null when the dictionary names another class.
    pub fn parse(xml: []const u8) ?Matching {
        var result: Matching = .{};
        const class_text = stringAfter(xml, "<key>IOProviderClass") orelse stringAfter(xml, "<key>IOClass") orelse return null;
        if (std.mem.eql(u8, class_text, "IOUSBDevice") or std.mem.eql(u8, class_text, "IOUSBHostDevice")) {
            result.class = .device;
        } else if (std.mem.eql(u8, class_text, "IOUSBInterface") or std.mem.eql(u8, class_text, "IOUSBHostInterface")) {
            result.class = .interface;
        } else return null;
        result.vendor = integerAfter(xml, "<key>idVendor");
        result.product = integerAfter(xml, "<key>idProduct");
        result.interface_class = integerAfter(xml, "<key>bInterfaceClass");
        result.interface_number = integerAfter(xml, "<key>bInterfaceNumber");
        return result;
    }

    pub fn matchesDevice(m: Matching, vendor: u16, product: u16) bool {
        if (m.class == .interface) return false;
        if (m.vendor) |value| if (value != vendor) return false;
        if (m.product) |value| if (value != product) return false;
        return true;
    }

    pub fn matchesInterface(m: Matching, vendor: u16, product: u16, class: u8, number: u8) bool {
        if (m.class == .device) return false;
        if (m.vendor) |value| if (value != vendor) return false;
        if (m.product) |value| if (value != product) return false;
        if (m.interface_class) |value| if (value != class) return false;
        if (m.interface_number) |value| if (value != number) return false;
        return true;
    }
};

pub const find_dont_care: u16 = 0xffff;

// usbfs ioctl numbers and records (linux/usbdevice_fs.h, 64-bit layout).
pub const CtrlTransfer = extern struct {
    request_type: u8,
    request: u8,
    value: u16,
    index: u16,
    length: u16,
    timeout: u32,
    data: u64,
};

pub const BulkTransfer = extern struct {
    endpoint: u32,
    length: u32,
    timeout: u32,
    data: u64,
};

pub const SetInterface = extern struct { interface: u32, altsetting: u32 };

pub const IoctlRequest = extern struct { interface: i32, code: i32, data: u64 };

pub const DisconnectClaim = extern struct {
    interface: u32,
    flags: u32,
    driver: [256]u8,
};

pub const Urb = extern struct {
    type: u8,
    endpoint: u8,
    status: i32,
    flags: u32,
    buffer: u64,
    buffer_length: i32,
    actual_length: i32,
    start_frame: i32,
    stream_id: u32,
    error_count: i32,
    signr: u32,
    usercontext: u64,

    pub const type_interrupt = 1;
    pub const type_control = 2;
    pub const type_bulk = 3;
};

pub const Ioctl = struct {
    const linux = std.os.linux;
    pub const control = linux.IOCTL.IOWR('U', 0, CtrlTransfer);
    pub const bulk = linux.IOCTL.IOWR('U', 2, BulkTransfer);
    pub const reset_endpoint = linux.IOCTL.IOR('U', 3, u32);
    pub const set_interface = linux.IOCTL.IOR('U', 4, SetInterface);
    pub const set_configuration = linux.IOCTL.IOR('U', 5, u32);
    pub const submit_urb = linux.IOCTL.IOR('U', 10, Urb);
    pub const discard_urb = linux.IOCTL.IO('U', 11);
    pub const reap_urb_ndelay = linux.IOCTL.IOW('U', 13, u64);
    pub const claim_interface = linux.IOCTL.IOR('U', 15, u32);
    pub const release_interface = linux.IOCTL.IOR('U', 16, u32);
    pub const ioctl = linux.IOCTL.IOWR('U', 18, IoctlRequest);
    pub const clear_halt = linux.IOCTL.IOR('U', 21, u32);
    pub const reset = linux.IOCTL.IO('U', 20);
    pub const disconnect_claim = linux.IOCTL.IOR('U', 27, DisconnectClaim);
    pub const connect = linux.IOCTL.IO('U', 23);
};

/// Parses the text of a sysfs hex attribute, such as idVendor.
pub fn parseHexAttribute(text: []const u8, comptime T: type) ?T {
    return std.fmt.parseInt(T, std.mem.trim(u8, text, " \n"), 16) catch null;
}

pub fn parseDecimalAttribute(text: []const u8, comptime T: type) ?T {
    return std.fmt.parseInt(T, std.mem.trim(u8, text, " \n"), 10) catch null;
}

/// The speed in Mbit/s that sysfs reports, as an IOUSB speed code.
pub fn speedFromSysfs(text: []const u8) Speed {
    const trimmed = std.mem.trim(u8, text, " \n");
    if (std.mem.eql(u8, trimmed, "1.5")) return .low;
    if (std.mem.eql(u8, trimmed, "12")) return .full;
    if (std.mem.eql(u8, trimmed, "480")) return .high;
    if (std.mem.eql(u8, trimmed, "5000")) return .super;
    return .super_plus;
}

test "errno map covers the design table" {
    const E = std.os.linux.E;
    try std.testing.expectEqual(io_return.pipe_stalled, ioReturnFromErrno(.PIPE));
    try std.testing.expectEqual(io_return.transaction_timeout, ioReturnFromErrno(.TIMEDOUT));
    try std.testing.expectEqual(io_return.no_device, ioReturnFromErrno(.NODEV));
    try std.testing.expectEqual(io_return.exclusive_access, ioReturnFromErrno(.BUSY));
    try std.testing.expectEqual(io_return.overrun, ioReturnFromErrno(.OVERFLOW));
    try std.testing.expectEqual(io_return.err, ioReturnFromErrno(E.IO));
    try std.testing.expectEqual(@as(u32, 0xe000404f), io_return.pipe_stalled);
}

const sample_descriptors = [_]u8{
    // device descriptor of an FTDI FT232H
    18, 1, 0x00, 0x02, 0x00, 0x00, 0x00, 0x40, 0x03, 0x04, 0x15, 0x60, 0x00, 0x10, 1,    2,    3,    1,
    // configuration with one interface and two bulk endpoints
    9,  2, 32,   0,    1,    1,    0,    0x80, 0x2d, 9,    4,    0,    0,    2,    0xff, 0xff, 0xff, 2,
    7,  5, 0x81, 2,    0x40, 0,    0,    7,    5,    0x02, 2,    0x40, 0,    0,
};

test "device descriptor fields" {
    const d = DeviceDescriptor.parse(&sample_descriptors).?;
    try std.testing.expectEqual(@as(u16, 0x0403), d.vendor);
    try std.testing.expectEqual(@as(u16, 0x6015), d.product);
    try std.testing.expectEqual(@as(u8, 1), d.configurations);
    try std.testing.expect(DeviceDescriptor.parse(sample_descriptors[0..10]) == null);
}

test "pipe references follow endpoint order" {
    const config = configurationAt(&sample_descriptors, 0).?;
    try std.testing.expectEqual(@as(u8, 1), config.value());
    var table: [max_interfaces]Interface = undefined;
    const interfaces = config.interfaces(&table);
    try std.testing.expectEqual(@as(usize, 1), interfaces.len);
    try std.testing.expectEqual(@as(u8, 0xff), interfaces[0].class);
    const pipes = config.pipes(0, 0);
    try std.testing.expectEqual(@as(usize, 2), pipes.len);
    const first = pipes.byReference(1).?;
    try std.testing.expectEqual(@as(u8, 0x81), first.address);
    try std.testing.expectEqual(direction_in, first.direction());
    try std.testing.expectEqual(transfer_bulk, first.transfer);
    try std.testing.expectEqual(@as(u8, 2), pipes.referenceOf(0x02).?);
    try std.testing.expect(pipes.byReference(0) == null);
    try std.testing.expect(pipes.byReference(3) == null);
    try std.testing.expectEqual(@as(usize, 0), config.pipes(0, 1).len);
    try std.testing.expect(configurationAt(&sample_descriptors, 1) == null);
}

test "location ID packs the bus and the hub ports" {
    try std.testing.expectEqual(@as(u32, 0x01100000), locationId(1, &.{1}));
    try std.testing.expectEqual(@as(u32, 0x01110000), locationId(1, &.{ 1, 1 }));
    try std.testing.expectEqual(@as(u32, 0x03000000), locationId(3, &.{}));
    const path = DevicePath.parse("1-1.1").?;
    try std.testing.expectEqual(@as(u8, 1), path.bus);
    try std.testing.expectEqual(@as(u8, 2), path.depth);
    try std.testing.expectEqual(@as(u32, 0x01110000), path.location());
    try std.testing.expect(DevicePath.parse("usb1") == null);
    try std.testing.expect(DevicePath.parse("1-x") == null);
}

fn testInfo(name: []const u8, vendor: u16, product: u16, serial: []const u8) DeviceInfo {
    var info: DeviceInfo = .{ .path = DevicePath.parse(name).?, .bus = 1, .address = 2, .vendor = vendor, .product = product };
    @memcpy(info.serial[0..serial.len], serial);
    info.serial_len = @intCast(serial.len);
    return info;
}

test "allowlist rules match by vendor and product, port or serial" {
    const ulx = testInfo("1-1.1", 0x0403, 0x6015, "D01641");
    const digilent = testInfo("3-3", 0x0403, 0x6010, "210203AF54AC");
    var list: Allowlist = .{};
    try list.add(Rule.parse("1-1.1").?);
    try std.testing.expect(list.allows(&ulx));
    try std.testing.expect(!list.allows(&digilent));
    try std.testing.expect(list.remove(Rule.parse("1-1.1").?));
    try std.testing.expect(!list.allows(&ulx));
    try list.add(Rule.parse("serial=D01641").?);
    try std.testing.expect(list.allows(&ulx));
    try std.testing.expect(!list.allows(&digilent));
    try list.add(Rule.parse("0403:6010").?);
    try std.testing.expect(list.allows(&digilent));
    try std.testing.expect(Rule.parse("zz:12") == null);
    try std.testing.expect(Rule.parse("serial=") == null);
    try list.add(Rule.parse("0403:6010").?);
    try std.testing.expectEqual(@as(usize, 2), list.len);
    var buffer: [40]u8 = undefined;
    try std.testing.expectEqualStrings("0403:6010", try Rule.parse("0403:6010").?.format(&buffer));
}

test "matching dictionary reads class and integer keys" {
    const xml = "<dict><key>IOProviderClass</key><string>IOUSBDevice</string><key>idVendor</key><integer size=\"32\" ID=\"0\">1027</integer><key>idProduct</key><integer>0x6015</integer></dict>";
    const m = Matching.parse(xml).?;
    try std.testing.expectEqual(Matching.Class.device, m.class);
    try std.testing.expect(m.matchesDevice(0x0403, 0x6015));
    try std.testing.expect(!m.matchesDevice(0x0403, 0x6010));
    try std.testing.expect(!m.matchesInterface(0x0403, 0x6015, 0xff, 0));
    try std.testing.expect(Matching.parse("<dict><key>IOProviderClass</key><string>IOPCIDevice</string></dict>") == null);
    const interface = Matching.parse("<dict><key>IOClass</key><string>IOUSBInterface</string><key>bInterfaceNumber</key><integer>1</integer></dict>").?;
    try std.testing.expect(interface.matchesInterface(1, 2, 0xff, 1));
    try std.testing.expect(!interface.matchesInterface(1, 2, 0xff, 0));
}

test "usbfs structures keep the kernel layout" {
    try std.testing.expectEqual(@as(usize, 56), @sizeOf(Urb));
    try std.testing.expectEqual(@as(usize, 24), @sizeOf(CtrlTransfer));
    try std.testing.expectEqual(@as(usize, 24), @sizeOf(BulkTransfer));
    try std.testing.expectEqual(@as(u32, 0xc0185500), Ioctl.control);
    try std.testing.expectEqual(@as(u32, 0x8038550a), Ioctl.submit_urb);
    try std.testing.expectEqual(@as(u32, 0x5517), Ioctl.connect);
}

test "URB status maps a discard to aborted" {
    try std.testing.expectEqual(io_return.success, ioReturnFromUrbStatus(0));
    try std.testing.expectEqual(io_return.aborted, ioReturnFromUrbStatus(-2));
    try std.testing.expectEqual(io_return.pipe_stalled, ioReturnFromUrbStatus(-32));
    try std.testing.expectEqual(io_return.overrun, ioReturnFromUrbStatus(-75));
    try std.testing.expectEqual(io_return.no_device, ioReturnFromUrbStatus(-19));
}

test "sync timeout keeps the value the guest asked for" {
    try std.testing.expectEqual(@as(u64, 0), syncTimeoutMs(0, 0));
    try std.testing.expectEqual(@as(u64, 5000), syncTimeoutMs(5000, 0));
    try std.testing.expectEqual(@as(u64, 3000), syncTimeoutMs(0, 3000));
    try std.testing.expectEqual(@as(u64, 60000), syncTimeoutMs(60000, 500));
}
