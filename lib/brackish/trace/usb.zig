//! The IOUSBDevice and IOUSBInterface registry entries and their user clients, on top of usbfs.
//! The tracer owns every usbfs descriptor. A guest process never sees one.

const std = @import("std");
const linux = std.os.linux;
const mach = @import("../mach.zig");
const registry = @import("../iokit_registry.zig");
const sandbox_profile = @import("../sandbox_profile.zig");
const sysctl = @import("../sysctl.zig");
const trace = @import("../trace.zig");
const Usb = @import("../Usb.zig");
const trace_guest_memory = @import("guest_memory.zig");
const trace_mach = @import("mach.zig");
const trace_processes = @import("processes.zig");

const readGuest = trace_guest_memory.readGuest;
const writeGuest = trace_guest_memory.writeGuest;
const allocateLocalPort = trace_mach.allocateLocalPort;
const removeLocalPort = trace_mach.removeLocalPort;
const wakeMachReceivers = trace_mach.wakeMachReceivers;
const GuestSandbox = trace_processes.GuestSandbox;
const TraceProcesses = trace.TraceProcesses;
const TraceState = trace.TraceState;
const scratch_slots = trace.scratch_slots;

const device_plugin_uuid = "9DC7B780-9EC0-11D4-A54F-000A27052861";
const interface_plugin_uuid = "2D9786C6-9EF3-11D4-AD51-000A27052861";
const plugin_path = "IOUSBFamily.kext/Contents/PlugIns/IOUSBLib.bundle";
const sysfs_devices = "/sys/bus/usb/devices";

const max_devices = 8;
const max_connections = 24;
const max_iterators = 32;
const max_notifications = 16;
const max_in_flight = 32;
// Linux exposes the device descriptor followed by the configuration data.
const blob_capacity = Usb.DeviceDescriptor.length + std.math.maxInt(u16);
const max_events = 32;
const method_inband_limit = 4096;
const transfer_limit = 1 << 20;
const no_device = 0xe00002c0;
const not_found = 0xe00002f0;
const unsupported = 0xe00002c7;
const interface_none: u8 = 0xff;
const registry_id_base: u64 = 0x200000000;

const get_matching_services_id = 2804;
const get_matching_service_id = 2873;
const add_notification_id = 2868;
const iterator_next_id = 2802;
const iterator_reset_id = 2803;
const class_id = 2800;
const conforms_id = 2801;
const get_property_id = 2805;
const get_property_plane_id = 2855;
const get_properties_id = 2811;
const parent_iterator_id = 2814;
const child_iterator_id = 2813;
const registry_entry_id = 2871;
const service_close_id = 2816;
const service_open_id = 2862;
const connect_method_id = 2865;
const connect_async_method_id = 2866;

/// Returned by handle when the guest thread must wait for a reply that the tracer queues later.
pub const deferred: isize = std.math.minInt(isize);

const Event = struct { added: bool, key: u16, vendor: u16, product: u16 };

const Transfer = struct {
    urb: Usb.Urb,
    next: ?*Transfer = null,
    buffer: []u8,
    key: u16,
    task: linux.pid_t,
    generation: u32,
    wake: u32,
    reference: [8]u64,
    reference_count: u8,
    guest_address: usize,
    skip: usize,
    sync: ?Sync = null,
    deadline: u64 = 0,
    timed_out: bool = false,
};

/// What a parked synchronous call needs to build its reply when the URB finishes.
const Sync = struct {
    id: u32,
    reply_port: u32,
    ool: bool,
    input: bool,
    scalar_reply: bool,
    inband_capacity: u32,
    scalar_capacity: u32,
    ool_output: u64,
};

/// One thread reaps the finished URBs of every open device. A thread cannot start after the tracer joined a
/// guest PID namespace, so the host starts it before the first guest runs.
const Reaper = struct {
    thread: std.Thread,
    host: *Host,
    epoll_fd: linux.fd_t,
    stop_fd: linux.fd_t,

    const stop_tag = std.math.maxInt(u64);

    fn run(reaper: *Reaper) void {
        // The tracer reads SIGCHLD from a signalfd. This thread must never take that signal.
        const everything = linux.sigfillset();
        _ = linux.sigprocmask(linux.SIG.BLOCK, &everything, null);
        var events: [8]linux.epoll_event = undefined;
        while (true) {
            const waited = linux.epoll_wait(reaper.epoll_fd, &events, events.len, -1);
            switch (linux.errno(waited)) {
                .SUCCESS => {},
                .INTR => continue,
                else => return,
            }
            for (events[0..waited]) |event| {
                if (event.data.u64 == stop_tag) return;
                reaper.host.reapDescriptor(@intCast(event.data.u64));
            }
        }
    }
};

const Device = struct {
    present: bool = false,
    info: Usb.DeviceInfo = undefined,
    descriptor: Usb.DeviceDescriptor = undefined,
    blob: [blob_capacity]u8 = undefined,
    blob_len: usize = 0,
    speed: Usb.Speed = .high,
    product: [48]u8 = undefined,
    product_len: u8 = 0,
    manufacturer: [48]u8 = undefined,
    manufacturer_len: u8 = 0,
    fd: linux.fd_t = -1,
    fd_refs: u16 = 0,
    device_owner: u8 = 0,
    claims: [Usb.max_interfaces]u8 = @splat(0),
    detached: u32 = 0,
    in_flight: [max_in_flight]?*Transfer = @splat(null),

    fn key(device: *const Device) u16 {
        return (@as(u16, device.info.bus) << 8) | device.info.address;
    }

    fn productName(device: *const Device) []const u8 {
        return device.product[0..device.product_len];
    }

    fn blobSlice(device: *const Device) []const u8 {
        return device.blob[0..device.blob_len];
    }

    fn activeConfiguration(device: *const Device, host: *const Host) ?Usb.Configuration {
        const value = host.readNumber(device, "bConfigurationValue", u8, 10) orelse 1;
        var index: usize = 0;
        while (Usb.configurationAt(device.blobSlice(), index)) |config| : (index += 1) {
            if (config.value() == value) return config;
        }
        return Usb.configurationAt(device.blobSlice(), 0);
    }
};

const Connection = struct {
    used: bool = false,
    task: linux.pid_t = 0,
    port: u32 = 0,
    key: u16 = 0,
    interface: u8 = interface_none,
    alternate: u8 = 0,
    open: bool = false,
    holds_fd: bool = false,
};

const Entry = struct { key: u16, interface: u8 };

const Iterator = struct {
    used: bool = false,
    task: linux.pid_t = 0,
    entries: [Usb.max_interfaces + 1]Entry = undefined,
    count: u8 = 0,
    cursor: u8 = 0,
};

const Notification = struct {
    used: bool = false,
    task: linux.pid_t = 0,
    generation: u32 = 0,
    wake: u32 = 0,
    iterator_port: u32 = 0,
    iterator_slot: u8 = 0,
    kind: u32 = 0,
    matching: Usb.Matching = .{},
    reference: [8]u64 = @splat(0),
    reference_count: u8 = 0,
};

/// Per-instance USB state: the allowlist, the host devices that match it, and every open user client.
pub const Host = struct {
    allowlist: Usb.Allowlist = .{},
    devices: [max_devices]Device = @splat(.{}),
    connections: [max_connections]Connection = @splat(.{}),
    iterators: [max_iterators]Iterator = @splat(.{}),
    notifications: [max_notifications]Notification = @splat(.{}),
    events: [max_events]Event = undefined,
    event_count: usize = 0,
    scanned: u64 = 0,
    dirty: bool = true,
    uevents: linux.fd_t = -1,
    lock: std.atomic.Value(bool) = .init(false),
    reap_lock: std.atomic.Value(bool) = .init(false),
    reaper: ?*Reaper = null,
    done: ?*Transfer = null,
    in_flight_count: std.atomic.Value(u32) = .init(0),

    pub fn deinit(host: *Host) void {
        host.releaseAll();
        host.stopReaper();
        if (host.uevents >= 0) _ = linux.close(host.uevents);
        host.uevents = -1;
    }

    /// True while the tracer has to poll for completions or hotplug events.
    pub fn needsPolling(host: *const Host) bool {
        if (host.in_flight_count.load(.acquire) != 0) return true;
        for (host.notifications) |notification| {
            if (notification.used) return true;
        }
        for (&host.devices) |*device| {
            if (device.fd >= 0) return true;
        }
        return false;
    }

    fn pushDone(host: *Host, transfer: *Transfer) void {
        while (host.lock.cmpxchgWeak(false, true, .acquire, .monotonic) != null) std.atomic.spinLoopHint();
        transfer.next = host.done;
        host.done = transfer;
        host.lock.store(false, .release);
    }

    fn takeDone(host: *Host) ?*Transfer {
        while (host.lock.cmpxchgWeak(false, true, .acquire, .monotonic) != null) std.atomic.spinLoopHint();
        const list = host.done;
        host.done = null;
        host.lock.store(false, .release);
        return list;
    }

    // Device inventory

    fn nowMs() u64 {
        var now: linux.timespec = undefined;
        if (linux.errno(linux.clock_gettime(.MONOTONIC, &now)) != .SUCCESS) return 0;
        return @intCast(now.sec * 1000 + @divTrunc(now.nsec, 1_000_000));
    }

    fn readText(directory: []const u8, name: []const u8, out: []u8) ?[]const u8 {
        var path: [96]u8 = undefined;
        const text = std.fmt.bufPrintSentinel(&path, "{s}/{s}/{s}", .{ sysfs_devices, directory, name }, 0) catch return null;
        const opened = linux.openat(linux.AT.FDCWD, text, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        if (linux.errno(opened) != .SUCCESS) return null;
        const fd: linux.fd_t = @intCast(opened);
        defer _ = linux.close(fd);
        const count = linux.read(fd, out.ptr, out.len);
        if (linux.errno(count) != .SUCCESS) return null;
        return std.mem.trimEnd(u8, out[0..count], "\n");
    }

    fn readNumber(host: *const Host, device: *const Device, name: []const u8, comptime T: type, base: u8) ?T {
        _ = host;
        var buffer: [32]u8 = undefined;
        const text = readText(device.info.path.name(), name, &buffer) orelse return null;
        return std.fmt.parseInt(T, std.mem.trim(u8, text, " \n"), base) catch null;
    }

    fn readDevice(directory: []const u8) ?Device {
        var device: Device = .{};
        var scratch: [64]u8 = undefined;
        const path = Usb.DevicePath.parse(directory) orelse return null;
        const vendor = Usb.parseHexAttribute(readText(directory, "idVendor", &scratch) orelse return null, u16) orelse return null;
        const product = Usb.parseHexAttribute(readText(directory, "idProduct", &scratch) orelse return null, u16) orelse return null;
        const bus = Usb.parseDecimalAttribute(readText(directory, "busnum", &scratch) orelse return null, u8) orelse return null;
        const address = Usb.parseDecimalAttribute(readText(directory, "devnum", &scratch) orelse return null, u8) orelse return null;
        device.info = .{ .path = path, .bus = bus, .address = address, .vendor = vendor, .product = product };
        if (readText(directory, "serial", &scratch)) |serial| {
            const length = @min(serial.len, device.info.serial.len);
            @memcpy(device.info.serial[0..length], serial[0..length]);
            device.info.serial_len = @intCast(length);
        }
        return device;
    }

    fn fillDevice(device: *Device, directory: []const u8) bool {
        var scratch: [64]u8 = undefined;
        var path: [96]u8 = undefined;
        const text = std.fmt.bufPrintSentinel(&path, "{s}/{s}/descriptors", .{ sysfs_devices, directory }, 0) catch return false;
        const opened = linux.openat(linux.AT.FDCWD, text, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        if (linux.errno(opened) != .SUCCESS) return false;
        const fd: linux.fd_t = @intCast(opened);
        defer _ = linux.close(fd);
        while (device.blob_len < device.blob.len) {
            const remaining = device.blob[device.blob_len..];
            const count = linux.read(fd, remaining.ptr, remaining.len);
            switch (linux.errno(count)) {
                .SUCCESS => {
                    if (count == 0) break;
                    device.blob_len += count;
                },
                .INTR => continue,
                else => return false,
            }
        }
        device.descriptor = Usb.DeviceDescriptor.parse(device.blobSlice()) orelse return false;
        if (readText(directory, "speed", &scratch)) |speed| device.speed = Usb.speedFromSysfs(speed);
        if (readText(directory, "product", &scratch)) |name| {
            const length = @min(name.len, device.product.len);
            @memcpy(device.product[0..length], name[0..length]);
            device.product_len = @intCast(length);
        }
        if (readText(directory, "manufacturer", &scratch)) |name| {
            const length = @min(name.len, device.manufacturer.len);
            @memcpy(device.manufacturer[0..length], name[0..length]);
            device.manufacturer_len = @intCast(length);
        }
        return true;
    }

    const NameList = struct { names: [64][Usb.max_path + 1]u8 = undefined, lengths: [64]u8 = undefined, count: usize = 0 };

    fn listNames(list: *NameList) void {
        const opened = linux.openat(linux.AT.FDCWD, sysfs_devices, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
        if (linux.errno(opened) != .SUCCESS) return;
        const fd: linux.fd_t = @intCast(opened);
        defer _ = linux.close(fd);
        var buffer: [4096]u8 align(8) = undefined;
        while (true) {
            const count = linux.getdents64(fd, &buffer, buffer.len);
            if (linux.errno(count) != .SUCCESS or count == 0) return;
            var offset: usize = 0;
            while (offset < count) {
                const entry: *const linux.dirent64 = @ptrCast(@alignCast(&buffer[offset]));
                offset += entry.reclen;
                const name = std.mem.sliceTo(@as([*:0]const u8, @ptrCast(&buffer[offset - entry.reclen + 19])), 0);
                if (name.len == 0 or name.len > Usb.max_path or std.mem.indexOfScalar(u8, name, ':') != null) continue;
                if (name[0] < '1' or name[0] > '9' or std.mem.indexOfScalar(u8, name, '-') == null) continue;
                if (list.count == list.names.len) return;
                @memcpy(list.names[list.count][0..name.len], name);
                list.lengths[list.count] = @intCast(name.len);
                list.count += 1;
            }
        }
    }

    fn pushEvent(host: *Host, event: Event) void {
        if (host.event_count == max_events) return;
        host.events[host.event_count] = event;
        host.event_count += 1;
    }

    /// Rebuilds the table of host devices that the allowlist admits and records the changes as events.
    pub fn refresh(host: *Host, force: bool) void {
        const now = nowMs();
        if (!force and !host.dirty and now -% host.scanned < 1000) return;
        host.scanned = now;
        host.dirty = false;
        var list: NameList = .{};
        listNames(&list);
        var seen: [max_devices]bool = @splat(false);
        for (0..list.count) |index| {
            const directory = list.names[index][0..list.lengths[index]];
            var found = readDevice(directory) orelse continue;
            if (!host.allowlist.allows(&found.info)) continue;
            var existing: ?usize = null;
            for (&host.devices, 0..) |*device, slot| {
                if (device.present and device.key() == found.key()) existing = slot;
            }
            if (existing) |slot| {
                seen[slot] = true;
                continue;
            }
            const slot = for (&host.devices, 0..) |*device, slot| {
                if (!device.present and device.fd < 0) break slot;
            } else continue;
            if (!fillDevice(&found, directory)) continue;
            found.present = true;
            host.devices[slot] = found;
            seen[slot] = true;
            host.pushEvent(.{ .added = true, .key = found.key(), .vendor = found.info.vendor, .product = found.info.product });
        }
        for (&host.devices, 0..) |*device, slot| {
            if (!device.present or seen[slot]) continue;
            host.pushEvent(.{ .added = false, .key = device.key(), .vendor = device.info.vendor, .product = device.info.product });
            device.present = false;
            host.dropDevice(device);
        }
    }

    fn findDevice(host: *Host, key: u16) ?*Device {
        for (&host.devices) |*device| {
            if (device.present and device.key() == key) return device;
        }
        return null;
    }

    fn openDeviceFd(device: *Device) error{ OpenFailed, PermissionDenied }!void {
        if (device.fd >= 0) return;
        var path: [32]u8 = undefined;
        const text = std.fmt.bufPrintSentinel(&path, "/dev/bus/usb/{d:0>3}/{d:0>3}", .{ device.info.bus, device.info.address }, 0) catch unreachable;
        const opened = linux.openat(linux.AT.FDCWD, text, .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
        switch (linux.errno(opened)) {
            .SUCCESS => {},
            .ACCES, .PERM => return error.PermissionDenied,
            else => return error.OpenFailed,
        }
        device.fd = @intCast(opened);
    }

    /// Starts the reaper thread. Without it, deliver reaps finished URBs from the tracer thread.
    pub fn start(host: *Host) void {
        if (host.reaper != null) return;
        const allocator = std.heap.page_allocator;
        const reaper = allocator.create(Reaper) catch return;
        const poller = linux.epoll_create1(linux.EPOLL.CLOEXEC);
        const stop = linux.eventfd(0, linux.EFD.CLOEXEC);
        if (linux.errno(poller) != .SUCCESS or linux.errno(stop) != .SUCCESS) {
            if (linux.errno(poller) == .SUCCESS) _ = linux.close(@intCast(poller));
            if (linux.errno(stop) == .SUCCESS) _ = linux.close(@intCast(stop));
            allocator.destroy(reaper);
            return;
        }
        var interest: linux.epoll_event = .{ .events = linux.EPOLL.IN, .data = .{ .u64 = Reaper.stop_tag } };
        _ = linux.epoll_ctl(@intCast(poller), linux.EPOLL.CTL_ADD, @intCast(stop), &interest);
        reaper.* = .{ .thread = undefined, .host = host, .epoll_fd = @intCast(poller), .stop_fd = @intCast(stop) };
        reaper.thread = std.Thread.spawn(.{}, Reaper.run, .{reaper}) catch {
            _ = linux.close(reaper.epoll_fd);
            _ = linux.close(reaper.stop_fd);
            allocator.destroy(reaper);
            return;
        };
        host.reaper = reaper;
    }

    fn stopReaper(host: *Host) void {
        const reaper = host.reaper orelse return;
        const one: u64 = 1;
        _ = linux.write(reaper.stop_fd, std.mem.asBytes(&one).ptr, 8);
        reaper.thread.join();
        _ = linux.close(reaper.epoll_fd);
        _ = linux.close(reaper.stop_fd);
        std.heap.page_allocator.destroy(reaper);
        host.reaper = null;
    }

    fn lockReap(host: *Host) void {
        while (host.reap_lock.cmpxchgWeak(false, true, .acquire, .monotonic) != null) std.atomic.spinLoopHint();
    }

    fn unlockReap(host: *Host) void {
        host.reap_lock.store(false, .release);
    }

    /// Moves every finished URB of one descriptor to the done list.
    fn reapDescriptor(host: *Host, fd: linux.fd_t) void {
        host.lockReap();
        defer host.unlockReap();
        for (&host.devices) |*device| {
            if (device.fd != fd) continue;
            while (true) {
                var finished: u64 = 0;
                const reaped = linux.ioctl(fd, Usb.Ioctl.reap_urb_ndelay, @intFromPtr(&finished));
                switch (linux.errno(reaped)) {
                    .SUCCESS => host.pushDone(@ptrFromInt(finished)),
                    .NODEV => {
                        host.unwatch(fd);
                        return;
                    },
                    else => return,
                }
            }
        }
    }

    fn watch(host: *Host, fd: linux.fd_t) void {
        const reaper = host.reaper orelse return;
        var interest: linux.epoll_event = .{ .events = linux.EPOLL.OUT, .data = .{ .u64 = @intCast(fd) } };
        _ = linux.epoll_ctl(reaper.epoll_fd, linux.EPOLL.CTL_ADD, fd, &interest);
    }

    fn unwatch(host: *Host, fd: linux.fd_t) void {
        const reaper = host.reaper orelse return;
        _ = linux.epoll_ctl(reaper.epoll_fd, linux.EPOLL.CTL_DEL, fd, null);
    }

    fn discardAll(device: *Device) void {
        for (device.in_flight) |maybe| {
            const transfer = maybe orelse continue;
            _ = linux.ioctl(device.fd, Usb.Ioctl.discard_urb, @intFromPtr(&transfer.urb));
        }
    }

    /// Cancels every transfer of a device, closes its descriptor and frees the transfers.
    fn closeDevice(host: *Host, device: *Device) void {
        if (device.fd >= 0) {
            discardAll(device);
            host.lockReap();
            host.unwatch(device.fd);
            _ = linux.close(device.fd);
            device.fd = -1;
            host.unlockReap();
        }
        var list = host.takeDone();
        while (list) |transfer| {
            list = transfer.next;
            if (transfer.key == device.key() and transfer.sync == null) freeTransfer(host, device, transfer) else host.pushDone(transfer);
        }
        for (&device.in_flight) |*slot| {
            const transfer = slot.* orelse continue;
            slot.* = null;
            if (transfer.sync != null) {
                transfer.urb.status = -@as(i32, @backingInt(linux.E.NODEV));
                host.pushDone(transfer);
                continue;
            }
            std.heap.page_allocator.free(transfer.buffer);
            std.heap.page_allocator.destroy(transfer);
            _ = host.in_flight_count.fetchSub(1, .release);
        }
    }

    /// Reaps from the tracer thread when no reaper thread runs.
    fn reapInline(host: *Host) void {
        if (host.reaper != null) return;
        for (&host.devices) |*device| {
            if (device.fd >= 0) host.reapDescriptor(device.fd);
        }
    }

    fn freeTransfer(host: *Host, device: ?*Device, transfer: *Transfer) void {
        if (device) |owner| {
            for (&owner.in_flight) |*slot| {
                if (slot.* == transfer) slot.* = null;
            }
        }
        std.heap.page_allocator.free(transfer.buffer);
        std.heap.page_allocator.destroy(transfer);
        _ = host.in_flight_count.fetchSub(1, .release);
    }

    fn dropDevice(host: *Host, device: *Device) void {
        for (&host.connections) |*connection| {
            if (!connection.used or connection.key != device.key()) continue;
            connection.open = false;
            connection.holds_fd = false;
        }
        host.closeDevice(device);
        device.fd_refs = 0;
        device.claims = @splat(0);
        device.device_owner = 0;
        device.detached = 0;
    }

    // Claims

    fn claimInterface(device: *Device, number: u8) u32 {
        var claim: Usb.DisconnectClaim = .{ .interface = number, .flags = 0, .driver = @splat(0) };
        const code = linux.errno(linux.ioctl(device.fd, Usb.Ioctl.disconnect_claim, @intFromPtr(&claim)));
        if (code != .SUCCESS) return Usb.ioReturnFromErrno(code);
        device.detached |= @as(u32, 1) << @intCast(number);
        return Usb.io_return.success;
    }

    /// Gives the interface back to the host driver. A device that no host driver wants stays unbound.
    fn releaseInterface(device: *Device, number: u8) void {
        var value: u32 = number;
        _ = linux.ioctl(device.fd, Usb.Ioctl.release_interface, @intFromPtr(&value));
        const bit = @as(u32, 1) << @intCast(number);
        if (device.detached & bit == 0) return;
        var request: Usb.IoctlRequest = .{ .interface = number, .code = @bitCast(Usb.Ioctl.connect), .data = 0 };
        _ = linux.ioctl(device.fd, Usb.Ioctl.ioctl, @intFromPtr(&request));
        device.detached &= ~bit;
    }

    fn closeConnection(host: *Host, index: usize) void {
        const connection = &host.connections[index];
        if (!connection.used) return;
        defer connection.* = .{};
        const device = host.findDeviceAny(connection.key) orelse return;
        const owner: u8 = @intCast(index + 1);
        if (connection.interface != interface_none) {
            if (device.claims[connection.interface] == owner) {
                if (device.fd >= 0) releaseInterface(device, connection.interface);
                device.claims[connection.interface] = 0;
            }
        } else if (device.device_owner == owner) device.device_owner = 0;
        if (!connection.holds_fd) return;
        device.fd_refs -= 1;
        if (device.fd_refs == 0) {
            host.closeDevice(device);
        }
    }

    fn findDeviceAny(host: *Host, key: u16) ?*Device {
        for (&host.devices) |*device| {
            if (device.key() == key and (device.present or device.fd >= 0)) return device;
        }
        return null;
    }

    pub fn releaseTask(host: *Host, task: linux.pid_t) void {
        for (&host.connections, 0..) |*connection, index| {
            if (connection.used and connection.task == task) host.closeConnection(index);
        }
        for (&host.iterators) |*iterator| {
            if (iterator.used and iterator.task == task) iterator.used = false;
        }
        for (&host.notifications) |*notification| {
            if (notification.used and notification.task == task) notification.used = false;
        }
    }

    /// Closes every user client so host drivers come back. The daemon asks for this before it stops the instance.
    pub fn releaseAll(host: *Host) void {
        for (0..max_connections) |index| host.closeConnection(index);
        for (&host.notifications) |*notification| notification.used = false;
    }

    // Registry entries

    fn interfaceEntries(host: *Host, device: *Device, out: *[Usb.max_interfaces]Usb.Interface) []const Usb.Interface {
        const config = device.activeConfiguration(host) orelse return &.{};
        const all = config.interfaces(out);
        var count: usize = 0;
        for (all) |interface| {
            if (interface.alternate != 0) continue;
            out[count] = interface;
            count += 1;
        }
        return out[0..count];
    }

    fn fillIterator(host: *Host, iterator: *Iterator, match: Usb.Matching) void {
        iterator.count = 0;
        iterator.cursor = 0;
        for (&host.devices) |*device| {
            if (!device.present) continue;
            if (match.class != .interface and match.matchesDevice(device.info.vendor, device.info.product)) {
                if (iterator.count < iterator.entries.len) {
                    iterator.entries[iterator.count] = .{ .key = device.key(), .interface = interface_none };
                    iterator.count += 1;
                }
            }
            if (match.class == .device) continue;
            var table: [Usb.max_interfaces]Usb.Interface = undefined;
            for (host.interfaceEntries(device, &table)) |interface| {
                if (!match.matchesInterface(device.info.vendor, device.info.product, interface.class, interface.number)) continue;
                if (iterator.count < iterator.entries.len) {
                    iterator.entries[iterator.count] = .{ .key = device.key(), .interface = interface.number };
                    iterator.count += 1;
                }
            }
        }
    }

    fn newIterator(host: *Host, task: linux.pid_t) ?u8 {
        for (&host.iterators, 0..) |*iterator, index| {
            if (iterator.used) continue;
            iterator.* = .{ .used = true, .task = task };
            return @intCast(index);
        }
        return null;
    }
};

// Property XML

const Value = union(enum) {
    int: u64,
    text: []const u8,
    plugin: struct { uuid: []const u8, path: []const u8 },
};

const Pair = struct { name: []const u8, value: Value };

fn appendEscaped(property: *mach.IOKitProperty, text: []const u8) bool {
    for (text) |byte| {
        const ok = switch (byte) {
            '&' => property.append("&amp;"),
            '<' => property.append("&lt;"),
            '>' => property.append("&gt;"),
            0x20...0x25, 0x27...0x3b, 0x3d, 0x3f...0x7e => property.append(&.{byte}),
            else => property.append("?"),
        };
        if (!ok) return false;
    }
    return true;
}

fn appendValue(property: *mach.IOKitProperty, value: Value) bool {
    switch (value) {
        .int => |number| {
            var buffer: [48]u8 = undefined;
            const text = std.fmt.bufPrint(&buffer, "<integer size=\"{d}\">{d}</integer>", .{ if (number > std.math.maxInt(u32)) @as(u8, 64) else 32, number }) catch return false;
            return property.append(text);
        },
        .text => |text| return property.append("<string>") and appendEscaped(property, text) and property.append("</string>"),
        .plugin => |plugin| return property.append("<dict><key>") and property.append(plugin.uuid) and property.append("</key><string>") and
            property.append(plugin.path) and property.append("</string></dict>"),
    }
}

fn appendPairs(property: *mach.IOKitProperty, pairs: []const Pair) bool {
    if (!property.append("<dict>")) return false;
    for (pairs) |pair| {
        if (!(property.append("<key>") and property.append(pair.name) and property.append("</key>") and appendValue(property, pair.value))) return false;
    }
    return property.append("</dict>\x00");
}

fn appendSingle(property: *mach.IOKitProperty, value: Value) bool {
    return appendValue(property, value) and property.append("\x00");
}

const Pairs = struct {
    items: [40]Pair = undefined,
    len: usize = 0,

    fn add(pairs: *Pairs, name: []const u8, value: Value) void {
        if (pairs.len == pairs.items.len) return;
        pairs.items[pairs.len] = .{ .name = name, .value = value };
        pairs.len += 1;
    }

    fn find(pairs: *const Pairs, name: []const u8) ?Value {
        for (pairs.items[0..pairs.len]) |pair| {
            if (std.mem.eql(u8, pair.name, name)) return pair.value;
        }
        return null;
    }
};

fn devicePairs(device: *const Device, pairs: *Pairs) void {
    const d = device.descriptor;
    pairs.add("IOClass", .{ .text = "IOUSBDevice" });
    pairs.add("IOUserClientClass", .{ .text = "IOUSBDeviceUserClient" });
    pairs.add("idVendor", .{ .int = d.vendor });
    pairs.add("idProduct", .{ .int = d.product });
    pairs.add("bcdDevice", .{ .int = d.release });
    pairs.add("bDeviceClass", .{ .int = d.class });
    pairs.add("bDeviceSubClass", .{ .int = d.subclass });
    pairs.add("bDeviceProtocol", .{ .int = d.protocol });
    pairs.add("iManufacturer", .{ .int = d.manufacturer_index });
    pairs.add("iProduct", .{ .int = d.product_index });
    pairs.add("iSerialNumber", .{ .int = d.serial_index });
    pairs.add("bNumConfigurations", .{ .int = d.configurations });
    pairs.add("Device Speed", .{ .int = @backingInt(device.speed) });
    pairs.add("Bus Power Available", .{ .int = 250 });
    pairs.add("USB Address", .{ .int = device.info.address });
    pairs.add("locationID", .{ .int = device.info.path.location() });
    if (device.product_len != 0) pairs.add("USB Product Name", .{ .text = device.product[0..device.product_len] });
    if (device.manufacturer_len != 0) pairs.add("USB Vendor Name", .{ .text = device.manufacturer[0..device.manufacturer_len] });
    if (device.info.serial_len != 0) pairs.add("USB Serial Number", .{ .text = device.info.serialText() });
    pairs.add("IOCFPlugInTypes", .{ .plugin = .{ .uuid = device_plugin_uuid, .path = plugin_path } });
}

fn interfacePairs(device: *const Device, interface: Usb.Interface, configuration: u8, pairs: *Pairs) void {
    pairs.add("IOClass", .{ .text = "IOUSBInterface" });
    pairs.add("IOUserClientClass", .{ .text = "IOUSBInterfaceUserClient" });
    pairs.add("bInterfaceClass", .{ .int = interface.class });
    pairs.add("bInterfaceSubClass", .{ .int = interface.subclass });
    pairs.add("bInterfaceProtocol", .{ .int = interface.protocol });
    pairs.add("bInterfaceNumber", .{ .int = interface.number });
    pairs.add("bAlternateSetting", .{ .int = interface.alternate });
    pairs.add("bNumEndpoints", .{ .int = interface.endpoints });
    pairs.add("iInterface", .{ .int = interface.string_index });
    pairs.add("bConfigurationValue", .{ .int = configuration });
    pairs.add("idVendor", .{ .int = device.descriptor.vendor });
    pairs.add("idProduct", .{ .int = device.descriptor.product });
    pairs.add("bcdDevice", .{ .int = device.descriptor.release });
    pairs.add("bNumConfigurations", .{ .int = device.descriptor.configurations });
    pairs.add("locationID", .{ .int = device.info.path.location() });
    pairs.add("IOCFPlugInTypes", .{ .plugin = .{ .uuid = interface_plugin_uuid, .path = plugin_path } });
}

// MIG request and reply forms

fn readString(message: []const u8, cursor: *usize) ?[]const u8 {
    if (message.len < cursor.* + 8) return null;
    if (std.mem.readInt(u32, message[cursor.*..][0..4], .little) != 0) return null;
    const length = std.mem.readInt(u32, message[cursor.* + 4 ..][0..4], .little);
    const start = cursor.* + 8;
    if (length == 0 or length > 4096) return null;
    const end = start + std.mem.alignForward(usize, length, 4);
    if (message.len < end or message[start + length - 1] != 0) return null;
    cursor.* = end;
    return message[start..][0 .. length - 1];
}

const MethodRequest = struct {
    selector: u32,
    scalars: [16]u64 = @splat(0),
    scalar_count: usize,
    inband: []const u8,
    ool_input: u64,
    ool_input_size: u64,
    inband_capacity: u32,
    scalar_capacity: u32,
    ool_output: u64,
    ool_output_size: u64,
    wake: u32 = 0,
    reference: [8]u64 = @splat(0),
    reference_count: u8 = 0,
    asynchronous: bool = false,

    fn parse(message: []const u8, asynchronous: bool) ?MethodRequest {
        var request: MethodRequest = .{
            .selector = 0,
            .scalar_count = 0,
            .inband = &.{},
            .ool_input = 0,
            .ool_input_size = 0,
            .inband_capacity = 0,
            .scalar_capacity = 0,
            .ool_output = 0,
            .ool_output_size = 0,
            .asynchronous = asynchronous,
        };
        var cursor: usize = 32;
        if (asynchronous) {
            if (message.len < 52 or message[3] & 0x80 == 0 or std.mem.readInt(u32, message[24..28], .little) != 1) return null;
            request.wake = std.mem.readInt(u32, message[28..32], .little);
            const count = std.mem.readInt(u32, message[48..52], .little);
            if (count > request.reference.len) return null;
            cursor = 52 + @as(usize, count) * 8;
            if (message.len < cursor + 8) return null;
            for (0..count) |index| request.reference[index] = std.mem.readInt(u64, message[52 + index * 8 ..][0..8], .little);
            request.reference_count = @intCast(count);
        } else if (message.len < 36 or message[3] & 0x80 != 0) return null;
        request.selector = std.mem.readInt(u32, message[cursor..][0..4], .little);
        cursor += 4;
        const scalars = std.mem.readInt(u32, message[cursor..][0..4], .little);
        cursor += 4;
        if (scalars > request.scalars.len or message.len < cursor + @as(usize, scalars) * 8 + 4) return null;
        for (0..scalars) |index| request.scalars[index] = std.mem.readInt(u64, message[cursor + index * 8 ..][0..8], .little);
        request.scalar_count = scalars;
        cursor += @as(usize, scalars) * 8;
        const inband = std.mem.readInt(u32, message[cursor..][0..4], .little);
        cursor += 4;
        if (inband > method_inband_limit or message.len < cursor + std.mem.alignForward(usize, inband, 4)) return null;
        request.inband = message[cursor..][0..inband];
        cursor += std.mem.alignForward(usize, inband, 4);
        if (message.len != cursor + 40) return null;
        request.ool_input = std.mem.readInt(u64, message[cursor..][0..8], .little);
        request.ool_input_size = std.mem.readInt(u64, message[cursor + 8 ..][0..8], .little);
        request.inband_capacity = @min(method_inband_limit, std.mem.readInt(u32, message[cursor + 16 ..][0..4], .little));
        request.scalar_capacity = std.mem.readInt(u32, message[cursor + 20 ..][0..4], .little);
        request.ool_output = std.mem.readInt(u64, message[cursor + 24 ..][0..8], .little);
        request.ool_output_size = std.mem.readInt(u64, message[cursor + 32 ..][0..8], .little);
        return request;
    }
};

const method_reply_max = 36 + 4 + method_inband_limit + 4 + 16 * 8 + 8 + 8;

fn methodReply(id: u32, code: u32, inband: []const u8, scalars: []const u64, ool_size: u64, buffer: *[method_reply_max]u8) []const u8 {
    if (code != 0) return mach.vmReply(id, null, null, code, buffer[0..96]);
    const scalar_offset = 40 + std.mem.alignForward(usize, inband.len, 4);
    const size = scalar_offset + 4 + scalars.len * 8 + 8;
    const bytes = mach.migReply(id, size, false, buffer);
    buffer[28] = 1;
    std.mem.writeInt(u32, buffer[36..40], @intCast(inband.len), .little);
    @memcpy(buffer[40..][0..inband.len], inband);
    std.mem.writeInt(u32, buffer[scalar_offset..][0..4], @intCast(scalars.len), .little);
    for (scalars, 0..) |value, index|
        std.mem.writeInt(u64, buffer[scalar_offset + 4 + index * 8 ..][0..8], value, .little);
    std.mem.writeInt(u64, buffer[scalar_offset + 4 + scalars.len * 8 ..][0..8], ool_size, .little);
    return bytes;
}

fn permitsOpen(policy: ?GuestSandbox, class: []const u8) bool {
    const sandbox = policy orelse return true;
    const profile = sandbox.iokit_policy orelse return false;
    if (profile.version < sandbox_profile.iokit_open_version) return false;
    return profile.permits(sandbox_profile.iokit_open_operation, .{ .iokit_connection = class }) catch false;
}

// Dispatch

pub const Context = struct {
    host: *Host,
    pid: linux.pid_t,
    task_pid: linux.pid_t,
    state: *TraceState,
    task: *TraceState,
    destination: u32,
    id: u32,
    address: usize,
    sent: usize,
    capacity: usize,
    log: *sysctl.KernelMessages,
};

fn writeReply(context: Context, bytes: []const u8) isize {
    if (bytes.len > context.capacity) return mach.receive_too_large;
    return if (writeGuest(context.pid, context.address, bytes)) 0 else mach.invalid_data;
}

fn status(context: Context, code: u32) isize {
    var reply: [96]u8 = undefined;
    return writeReply(context, mach.vmReply(context.id, null, null, code, &reply));
}

fn servicePort(context: Context, kind: @FieldType(mach.LocalPort, "kind"), key: u16, interface: u8) ?u32 {
    var entries = context.task.local_ports.iterator();
    while (entries.next()) |entry| {
        const port = entry.value_ptr;
        if (port.kind == kind and port.usb_key == key and port.usb_interface == interface) {
            port.refs +|= 1;
            return entry.key_ptr.*;
        }
    }
    return allocateLocalPort(context.pid, null, .{ .kind = kind, .refs = 1, .usb_key = key, .usb_interface = interface }, context.task);
}

fn entryPort(context: Context, entry: Entry) ?u32 {
    return servicePort(context, if (entry.interface == interface_none) .usb_device else .usb_interface, entry.key, entry.interface);
}

fn replyPort(context: Context, name: u32) isize {
    var reply: [96]u8 = undefined;
    return writeReply(context, mach.portReply(context.id, name, &reply));
}

/// Answers the IOKit registry requests that name a USB service or a USB connection. Returns null for other requests.
pub fn handle(context: Context) ?isize {
    const host = context.host;
    const port = context.task.local_ports.get(context.destination) orelse return null;
    switch (port.kind) {
        .iokit_main => switch (context.id) {
            get_matching_services_id, get_matching_service_id => return matchingRequest(context),
            add_notification_id => return notificationRequest(context),
            else => return null,
        },
        .usb_iterator => return iteratorRequest(context, port),
        .usb_device, .usb_interface => {
            host.refresh(false);
            return serviceRequest(context, port);
        },
        .usb_device_connection, .usb_interface_connection => return connectionRequest(context, port),
        else => return null,
    }
}

fn matchingRequest(context: Context) ?isize {
    var request: [mach.iokit_matching_request_max]u8 = undefined;
    if (context.sent > request.len or !readGuest(context.pid, context.address, request[0..context.sent])) return null;
    const xml = mach.iokitMatchingPayload(request[0..context.sent]) orelse return null;
    const match = Usb.Matching.parse(xml) orelse return null;
    const host = context.host;
    host.refresh(false);
    const slot = host.newIterator(context.task_pid) orelse return status(context, 0xe00002bd);
    const iterator = &host.iterators[slot];
    host.fillIterator(iterator, match);
    if (context.id == get_matching_service_id) {
        defer iterator.used = false;
        if (iterator.count == 0) return status(context, not_found);
        const name = entryPort(context, iterator.entries[0]) orelse return mach.invalid_data;
        return replyPort(context, name);
    }
    const name = allocateLocalPort(context.pid, null, .{ .kind = .usb_iterator, .refs = 1, .usb_slot = slot + 1 }, context.task) orelse {
        iterator.used = false;
        return mach.invalid_data;
    };
    return replyPort(context, name);
}

fn notificationRequest(context: Context) ?isize {
    var message: [68 + 128 + 4096 + 8 * 8]u8 = undefined;
    if (context.sent > message.len or context.sent < 68 or !readGuest(context.pid, context.address, message[0..context.sent])) return null;
    const bytes = message[0..context.sent];
    if (bytes[3] & 0x80 == 0 or std.mem.readInt(u32, bytes[24..28], .little) != 1 or bytes[38] != 20) return null;
    var cursor: usize = 48;
    const kind_text = readString(bytes, &cursor) orelse return null;
    const matching_text = readString(bytes, &cursor) orelse return null;
    if (cursor + 4 > bytes.len) return null;
    const count = std.mem.readInt(u32, bytes[cursor..][0..4], .little);
    if (count > 8 or bytes.len != cursor + 4 + @as(usize, count) * 8) return null;
    const match = Usb.Matching.parse(matching_text) orelse return null;
    const wake = std.mem.readInt(u32, bytes[28..32], .little);
    const entry = context.task.local_ports.get(wake) orelse return null;
    if (entry.kind != .receive) return null;
    const kind: u32 = if (std.mem.eql(u8, kind_text, "IOServiceTerminate"))
        102
    else if (std.mem.eql(u8, kind_text, "IOServicePublish") or std.mem.eql(u8, kind_text, "IOServiceFirstPublish"))
        100
    else
        101;
    const host = context.host;
    host.refresh(false);
    const slot = for (&host.notifications, 0..) |*notification, index| {
        if (!notification.used) break index;
    } else return status(context, 0xe00002bd);
    const iterator_slot = host.newIterator(context.task_pid) orelse return status(context, 0xe00002bd);
    if (kind != 102) host.fillIterator(&host.iterators[iterator_slot], match) else host.iterators[iterator_slot].count = 0;
    const name = allocateLocalPort(context.pid, null, .{ .kind = .usb_iterator, .refs = 1, .usb_slot = iterator_slot + 1 }, context.task) orelse {
        host.iterators[iterator_slot].used = false;
        return mach.invalid_data;
    };
    const notification = &host.notifications[slot];
    notification.* = .{
        .used = true,
        .task = context.task_pid,
        .generation = context.task.task_generation,
        .wake = wake,
        .iterator_port = name,
        .iterator_slot = iterator_slot,
        .kind = kind,
        .matching = match,
        .reference_count = @intCast(count),
    };
    for (0..count) |index| notification.reference[index] = std.mem.readInt(u64, bytes[cursor + 4 + index * 8 ..][0..8], .little);
    return replyPort(context, name);
}

fn iteratorRequest(context: Context, port: mach.LocalPort) isize {
    if (context.sent != 24) return mach.invalid_data;
    const host = context.host;
    if (port.usb_slot == 0) return status(context, no_device);
    const iterator = &host.iterators[port.usb_slot - 1];
    switch (context.id) {
        iterator_next_id => {
            if (!iterator.used or iterator.cursor >= iterator.count) return status(context, no_device);
            const entry = iterator.entries[iterator.cursor];
            iterator.cursor += 1;
            const name = entryPort(context, entry) orelse return mach.invalid_data;
            return replyPort(context, name);
        },
        iterator_reset_id => {
            iterator.cursor = 0;
            return status(context, 0);
        },
        registry.retain_count_id => {
            var reply: [96]u8 = undefined;
            return writeReply(context, registry.wordReply(context.id, 1, &reply));
        },
        else => return status(context, unsupported),
    }
}

fn serviceName(device: *const Device, interface: u8, buffer: *[48]u8) []const u8 {
    if (interface != interface_none) return std.fmt.bufPrint(buffer, "IOUSBInterface@{d}", .{interface}) catch "IOUSBInterface";
    const name = device.productName();
    if (name.len == 0) return "USB Device";
    const length = @min(name.len, registry.name_max);
    @memcpy(buffer[0..length], name[0..length]);
    return buffer[0..length];
}

fn serviceRequest(context: Context, port: mach.LocalPort) isize {
    const host = context.host;
    const is_device = port.kind == .usb_device;
    const device = host.findDevice(port.usb_key) orelse return status(context, no_device);
    const class_name: []const u8 = if (is_device) "IOUSBDevice" else "IOUSBInterface";
    var reply: [96]u8 = undefined;
    switch (context.id) {
        class_id => {
            if (context.sent != 24) return mach.invalid_data;
            return writeReply(context, mach.iokitClassReply(class_name, &reply));
        },
        conforms_id => {
            var request: [40 + 128]u8 = undefined;
            if (context.sent > request.len or !readGuest(context.pid, context.address, request[0..context.sent])) return mach.invalid_data;
            var cursor: usize = 32;
            const requested = readString(request[0..context.sent], &cursor) orelse return mach.invalid_data;
            const conforms = std.mem.eql(u8, requested, class_name) or std.mem.eql(u8, requested, "IOService") or
                std.mem.eql(u8, requested, "IORegistryEntry") or std.mem.eql(u8, requested, "OSObject");
            return writeReply(context, mach.iokitConformanceReply(conforms, &reply));
        },
        registry.get_name_id, registry.get_name_in_plane_id => {
            var name_buffer: [48]u8 = undefined;
            return writeReply(context, registry.nameReply(context.id, serviceName(device, port.usb_interface, &name_buffer), &reply));
        },
        registry.retain_count_id => return writeReply(context, registry.wordReply(context.id, 1, &reply)),
        registry_entry_id => {
            const id: u64 = registry_id_base + (@as(u64, port.usb_key) << 8) + @as(u64, if (is_device) 0 else port.usb_interface + 1);
            return writeReply(context, mach.iokitRegistryIDReply(context.id, id, &reply));
        },
        get_property_id, get_property_plane_id => return propertyRequest(context, port, device),
        get_properties_id => {
            if (context.sent != 24) return mach.invalid_data;
            var pairs: Pairs = .{};
            if (!fillPairs(host, device, port, &pairs)) return status(context, no_device);
            var property: mach.IOKitProperty = .{};
            if (!appendPairs(&property, pairs.items[0..pairs.len])) return status(context, 0xe00002bd);
            const bytes = mach.iokitPropertyReply(context.id, property.len, &reply);
            if (bytes.len > context.capacity) return mach.receive_too_large;
            if (!writeGuest(context.pid, context.address, bytes)) return mach.invalid_data;
            context.state.iokit_property_data = property;
            context.state.mach_out_of_line = .iokit_property;
            return 0;
        },
        parent_iterator_id, child_iterator_id => {
            const slot = host.newIterator(context.task_pid) orelse return status(context, 0xe00002bd);
            const iterator = &host.iterators[slot];
            if (context.id == parent_iterator_id and !is_device) {
                iterator.entries[0] = .{ .key = port.usb_key, .interface = interface_none };
                iterator.count = 1;
            } else if (context.id == child_iterator_id and is_device) {
                var table: [Usb.max_interfaces]Usb.Interface = undefined;
                for (host.interfaceEntries(device, &table)) |interface| {
                    iterator.entries[iterator.count] = .{ .key = port.usb_key, .interface = interface.number };
                    iterator.count += 1;
                }
            }
            const name = allocateLocalPort(context.pid, null, .{ .kind = .usb_iterator, .refs = 1, .usb_slot = slot + 1 }, context.task) orelse {
                iterator.used = false;
                return mach.invalid_data;
            };
            return replyPort(context, name);
        },
        service_open_id => return openRequest(context, port),
        else => return status(context, unsupported),
    }
}

fn fillPairs(host: *Host, device: *Device, port: mach.LocalPort, pairs: *Pairs) bool {
    if (port.kind == .usb_device) {
        devicePairs(device, pairs);
        return true;
    }
    const config = device.activeConfiguration(host) orelse return false;
    var table: [Usb.max_interfaces]Usb.Interface = undefined;
    for (config.interfaces(&table)) |interface| {
        if (interface.number == port.usb_interface and interface.alternate == 0) {
            interfacePairs(device, interface, config.value(), pairs);
            return true;
        }
    }
    return false;
}

fn propertyRequest(context: Context, port: mach.LocalPort, device: *Device) isize {
    var message: [32 + 2 * (8 + 128) + 4]u8 = undefined;
    if (context.sent > message.len or !readGuest(context.pid, context.address, message[0..context.sent])) return mach.invalid_data;
    var cursor: usize = 32;
    if (context.id == get_property_plane_id) _ = readString(message[0..context.sent], &cursor) orelse return mach.invalid_data;
    const name = readString(message[0..context.sent], &cursor) orelse return mach.invalid_data;
    var pairs: Pairs = .{};
    var reply: [96]u8 = undefined;
    if (!fillPairs(context.host, device, port, &pairs)) return status(context, no_device);
    const value = pairs.find(name) orelse return status(context, not_found);
    var property: mach.IOKitProperty = .{};
    if (!appendSingle(&property, value)) return status(context, 0xe00002bd);
    const bytes = mach.iokitPropertyReply(context.id, property.len, &reply);
    if (bytes.len > context.capacity) return mach.receive_too_large;
    if (!writeGuest(context.pid, context.address, bytes)) return mach.invalid_data;
    context.state.iokit_property_data = property;
    context.state.mach_out_of_line = .iokit_property;
    return 0;
}

fn openRequest(context: Context, port: mach.LocalPort) isize {
    var open_request: [80]u8 = undefined;
    if (context.sent != open_request.len or !readGuest(context.pid, context.address, &open_request)) return mach.invalid_data;
    if (open_request[3] & 0x80 == 0 or std.mem.readInt(u32, open_request[24..28], .little) != 2 or
        std.mem.readInt(u32, open_request[28..32], .little) != mach.task_port or
        std.mem.readInt(u32, open_request[76..80], .little) != 0) return mach.invalid_data;
    var reply: [96]u8 = undefined;
    const is_device = port.kind == .usb_device;
    if (!permitsOpen(context.task.guest_sandbox, if (is_device) "IOUSBDevice" else "IOUSBInterface")) {
        context.log.print("Seatbelt: thread {d} iokit-open IOUSB denied\n", .{context.pid});
        return writeReply(context, mach.vmReply(context.id, null, null, 0xe00002e2, &reply));
    }
    if (context.capacity < 60) return mach.receive_too_large;
    const host = context.host;
    const index = for (&host.connections, 0..) |*connection, index| {
        if (!connection.used) break index;
    } else return status(context, 0xe00002bd);
    const name = allocateLocalPort(context.pid, null, .{
        .kind = if (is_device) .usb_device_connection else .usb_interface_connection,
        .refs = 1,
        .usb_key = port.usb_key,
        .usb_interface = port.usb_interface,
        .usb_slot = @intCast(index + 1),
    }, context.task) orelse return mach.invalid_data;
    host.connections[index] = .{
        .used = true,
        .task = context.task_pid,
        .port = name,
        .key = port.usb_key,
        .interface = if (is_device) interface_none else port.usb_interface,
    };
    const bytes = mach.iokitOpenReply(name, &reply);
    if (!writeGuest(context.pid, context.address, bytes)) {
        host.closeConnection(index);
        removeLocalPort(context.task, name);
        return mach.invalid_data;
    }
    return 0;
}

// User client methods

const Call = struct {
    context: Context,
    host: *Host,
    connection: *Connection,
    connection_index: usize,
    device: *Device,
    request: MethodRequest,
    input: []const u8,
    output: []u8,
    output_len: usize = 0,
    scalars: [8]u64 = @splat(0),
    scalar_len: usize = 0,
    reply_port: u32 = 0,
    deferred: bool = false,

    fn scalar(call: *const Call, index: usize) u64 {
        return call.request.scalars[index];
    }

    fn reply(call: *Call, values: []const u64) void {
        for (values, 0..) |value, index| call.scalars[index] = value;
        call.scalar_len = values.len;
    }

    // IOUSBLib reads registry properties and cached descriptors during setup.
    // Acquire the writable usbfs descriptor when the client accesses hardware.
    fn acquireFd(call: *Call) u32 {
        if (call.connection.holds_fd) return 0;
        Host.openDeviceFd(call.device) catch |err| return if (err == error.PermissionDenied) 0xe00002e2 else no_device;
        if (call.device.fd_refs == 0) call.host.watch(call.device.fd);
        call.device.fd_refs += 1;
        call.connection.holds_fd = true;
        return 0;
    }
};

fn connectionRequest(context: Context, port: mach.LocalPort) isize {
    const host = context.host;
    if (context.id == service_close_id) {
        if (context.sent != 24) return mach.invalid_data;
        if (port.usb_slot != 0) host.closeConnection(port.usb_slot - 1);
        removeLocalPort(context.task, context.destination);
        return status(context, 0);
    }
    const asynchronous = context.id == connect_async_method_id;
    if (context.id != connect_method_id and !asynchronous) return status(context, unsupported);
    var message: [8 + 24 + 12 + 8 + 8 + 16 * 8 + 4 + method_inband_limit + 48 + 64 + 16]u8 = undefined;
    if (context.sent > message.len or !readGuest(context.pid, context.address, message[0..context.sent])) return mach.invalid_data;
    const request = MethodRequest.parse(message[0..context.sent], asynchronous) orelse return mach.invalid_data;
    const connection = &host.connections[port.usb_slot - 1];
    if (!connection.used) return status(context, no_device);
    host.refresh(false);
    const device = host.findDevice(connection.key) orelse return status(context, no_device);

    const allocator = std.heap.page_allocator;
    var input: []const u8 = request.inband;
    var input_owned: ?[]u8 = null;
    defer if (input_owned) |bytes| allocator.free(bytes);
    if (request.ool_input_size != 0) {
        if (request.ool_input_size > transfer_limit) return status(context, Usb.io_return.bad_argument);
        const bytes = allocator.alloc(u8, @intCast(request.ool_input_size)) catch return status(context, 0xe00002bd);
        input_owned = bytes;
        if (!readGuest(context.pid, @intCast(request.ool_input), bytes)) return mach.invalid_data;
        input = bytes;
    }
    const output_capacity: usize = if (request.ool_output_size != 0) @intCast(@min(request.ool_output_size, transfer_limit)) else request.inband_capacity;
    const output = allocator.alloc(u8, @max(output_capacity, 1)) catch return status(context, 0xe00002bd);
    defer allocator.free(output);
    var call: Call = .{
        .context = context,
        .host = host,
        .connection = connection,
        .connection_index = port.usb_slot - 1,
        .device = device,
        .request = request,
        .input = input,
        .output = output[0..output_capacity],
        .reply_port = std.mem.readInt(u32, message[12..16], .little),
    };
    const code = if (port.kind == .usb_device_connection) deviceMethod(&call) else interfaceMethod(&call);
    if (call.deferred and code == 0) return deferred;
    var buffer: [method_reply_max]u8 = undefined;
    const scalar_count = @min(call.scalar_len, request.scalar_capacity);
    var ool_size: u64 = 0;
    var inband: []const u8 = &.{};
    if (code == 0 and request.ool_output_size != 0) {
        if (!writeGuest(context.pid, @intCast(request.ool_output), call.output[0..call.output_len])) return mach.invalid_data;
        ool_size = call.output_len;
    } else if (code == 0) {
        inband = call.output[0..@min(call.output_len, request.inband_capacity)];
    }
    const bytes = methodReply(context.id, code, inband, call.scalars[0..scalar_count], ool_size, &buffer);
    return writeReply(context, bytes);
}

fn ioctlCode(result: usize) u32 {
    return Usb.ioReturnFromErrno(linux.errno(result));
}

fn deviceOpenCheck(call: *Call) u32 {
    return if (call.connection.open) 0 else Usb.io_return.not_open;
}

fn deviceMethod(call: *Call) u32 {
    const device = call.device;
    const selector = call.request.selector;
    const owner: u8 = @intCast(call.connection_index + 1);
    switch (selector) {
        0 => { // Open
            if (device.device_owner != 0 and device.device_owner != owner) return Usb.io_return.exclusive_access;
            const code = call.acquireFd();
            if (code != 0) return code;
            device.device_owner = owner;
            call.connection.open = true;
            return 0;
        },
        1 => { // Close
            if (device.device_owner == owner) device.device_owner = 0;
            call.connection.open = false;
            return 0;
        },
        2 => { // SetConfig
            if (call.request.scalar_count < 1) return Usb.io_return.bad_argument;
            if (!call.connection.open) return Usb.io_return.not_open;
            var value: u32 = @truncate(call.scalar(0));
            return ioctlCode(linux.ioctl(device.fd, Usb.Ioctl.set_configuration, @intFromPtr(&value)));
        },
        3 => { // GetConfig
            const config = device.activeConfiguration(call.host) orelse return Usb.io_return.err;
            call.reply(&.{config.value()});
            return 0;
        },
        4 => return configDescriptor(call),
        6, 7 => return controlRequest(call, selector == 7),
        8 => return createInterfaceIterator(call),
        9 => { // ResetDevice
            if (!call.connection.open) return Usb.io_return.not_open;
            return ioctlCode(linux.ioctl(device.fd, Usb.Ioctl.reset, 0));
        },
        11 => { // AbortPipeZero
            abortEndpoint(device, 0);
            return 0;
        },
        15 => return 0, // SetAsyncPort
        16 => { // GetDeviceInformation
            const connected_enabled: u64 = (1 << 3) | (1 << 4);
            const root_hub: u64 = if (device.info.path.depth == 1) 1 << 1 else 0;
            call.reply(&.{connected_enabled | root_hub});
            return 0;
        },
        17, 18, 19, 20 => {
            call.reply(&.{0});
            return 0;
        },
        else => return Usb.io_return.unsupported,
    }
}

fn configDescriptor(call: *Call) u32 {
    if (call.request.scalar_count < 1) return Usb.io_return.bad_argument;
    const config = Usb.configurationAt(call.device.blobSlice(), @intCast(call.scalar(0))) orelse return Usb.io_return.bad_argument;
    const length = @min(config.raw.len, call.output.len);
    @memcpy(call.output[0..length], config.raw[0..length]);
    call.output_len = length;
    return 0;
}

fn createInterfaceIterator(call: *Call) u32 {
    if (call.request.scalar_count < 4) return Usb.io_return.bad_argument;
    const context = call.context;
    const class_filter = call.scalar(0);
    const subclass_filter = call.scalar(1);
    const protocol_filter = call.scalar(2);
    const alternate_filter = call.scalar(3);
    const host = call.host;
    const slot = host.newIterator(context.task_pid) orelse return Usb.io_return.no_memory;
    const iterator = &host.iterators[slot];
    const config = call.device.activeConfiguration(host) orelse {
        iterator.used = false;
        return Usb.io_return.err;
    };
    var table: [Usb.max_interfaces]Usb.Interface = undefined;
    for (config.interfaces(&table)) |interface| {
        if (class_filter != Usb.find_dont_care and class_filter != interface.class) continue;
        if (subclass_filter != Usb.find_dont_care and subclass_filter != interface.subclass) continue;
        if (protocol_filter != Usb.find_dont_care and protocol_filter != interface.protocol) continue;
        if (alternate_filter != Usb.find_dont_care and alternate_filter != interface.alternate) continue;
        if (alternate_filter == Usb.find_dont_care and interface.alternate != 0) continue;
        iterator.entries[iterator.count] = .{ .key = call.device.key(), .interface = interface.number };
        iterator.count += 1;
    }
    const name = allocateLocalPort(context.pid, null, .{ .kind = .usb_iterator, .refs = 1, .usb_slot = slot + 1 }, context.task) orelse {
        iterator.used = false;
        return Usb.io_return.no_memory;
    };
    call.reply(&.{name});
    return 0;
}

fn abortEndpoint(device: *Device, address: u8) void {
    for (device.in_flight) |maybe| {
        const transfer = maybe orelse continue;
        if (transfer.urb.endpoint != address) continue;
        _ = linux.ioctl(device.fd, Usb.Ioctl.discard_urb, @intFromPtr(&transfer.urb));
    }
}

/// Control requests on endpoint zero, from the device or an interface user client.
fn controlRequest(call: *Call, input: bool) u32 {
    if (call.request.scalar_count < 9) return Usb.io_return.bad_argument;
    const request_type: u8 = @truncate(call.scalar(1));
    const request: u8 = @truncate(call.scalar(2));
    const value: u16 = @truncate(call.scalar(3));
    const index: u16 = @truncate(call.scalar(4));
    const length: u16 = @truncate(call.scalar(5));
    const data_address = call.scalar(6);
    if (call.request.asynchronous) return submitControl(call, request_type, request, value, index, length, data_address, input);
    const timeout = Usb.syncTimeoutMs(call.scalar(8), call.scalar(7));
    const sync = syncReply(call, input, input);
    if (input) {
        if (call.output.len < length) return Usb.io_return.bad_argument;
    } else if (call.input.len < length) return Usb.io_return.bad_argument;
    const buffer = std.heap.page_allocator.alloc(u8, 8 + @as(usize, length)) catch return Usb.io_return.no_memory;
    setupPacket(buffer, request_type, request, value, index, length);
    if (!input) @memcpy(buffer[8..], call.input[0..length]);
    return submit(call, Usb.Urb.type_control, 0, buffer, 8, 0, sync, timeout);
}

fn setupPacket(buffer: []u8, request_type: u8, request: u8, value: u16, index: u16, length: u16) void {
    buffer[0] = request_type;
    buffer[1] = request;
    std.mem.writeInt(u16, buffer[2..4], value, .little);
    std.mem.writeInt(u16, buffer[4..6], index, .little);
    std.mem.writeInt(u16, buffer[6..8], length, .little);
}

fn syncReply(call: *Call, input: bool, scalar_reply: bool) Sync {
    return .{
        .id = call.context.id,
        .reply_port = call.reply_port,
        .ool = call.request.ool_output_size != 0,
        .input = input,
        .scalar_reply = scalar_reply,
        .inband_capacity = call.request.inband_capacity,
        .scalar_capacity = call.request.scalar_capacity,
        .ool_output = call.request.ool_output,
    };
}

fn submitControl(call: *Call, request_type: u8, request: u8, value: u16, index: u16, length: u16, data_address: u64, input: bool) u32 {
    const allocator = std.heap.page_allocator;
    const buffer = allocator.alloc(u8, 8 + @as(usize, length)) catch return Usb.io_return.no_memory;
    setupPacket(buffer, request_type, request, value, index, length);
    if (!input and length != 0 and !readGuest(call.context.pid, @intCast(data_address), buffer[8..])) {
        allocator.free(buffer);
        return Usb.io_return.bad_argument;
    }
    return submit(call, Usb.Urb.type_control, 0, buffer, 8, if (input) @intCast(data_address) else 0, null, 0);
}

fn submit(call: *Call, urb_type: u8, endpoint: u8, buffer: []u8, skip: usize, guest_address: usize, sync: ?Sync, timeout_ms: u64) u32 {
    const allocator = std.heap.page_allocator;
    const code = call.acquireFd();
    if (code != 0) {
        allocator.free(buffer);
        return code;
    }
    const device = call.device;
    const request = call.request;
    const slot = for (&device.in_flight, 0..) |maybe, index| {
        if (maybe == null) break index;
    } else {
        allocator.free(buffer);
        return Usb.io_return.no_memory;
    };
    const transfer = allocator.create(Transfer) catch {
        allocator.free(buffer);
        return Usb.io_return.no_memory;
    };
    transfer.* = .{
        .urb = std.mem.zeroes(Usb.Urb),
        .buffer = buffer,
        .key = device.key(),
        .task = call.context.task_pid,
        .generation = call.context.task.task_generation,
        .wake = request.wake,
        .reference = request.reference,
        .reference_count = request.reference_count,
        .guest_address = guest_address,
        .skip = skip,
        .sync = sync,
        .deadline = if (sync != null and timeout_ms != 0) Host.nowMs() +| timeout_ms else 0,
    };
    transfer.urb.type = urb_type;
    transfer.urb.endpoint = endpoint;
    transfer.urb.buffer = @intFromPtr(buffer.ptr);
    transfer.urb.buffer_length = @intCast(buffer.len);
    transfer.urb.usercontext = @intFromPtr(transfer);
    device.in_flight[slot] = transfer;
    _ = call.host.in_flight_count.fetchAdd(1, .release);
    const result = linux.ioctl(device.fd, Usb.Ioctl.submit_urb, @intFromPtr(&transfer.urb));
    if (linux.errno(result) != .SUCCESS) {
        device.in_flight[slot] = null;
        _ = call.host.in_flight_count.fetchSub(1, .release);
        allocator.free(buffer);
        allocator.destroy(transfer);
        return ioctlCode(result);
    }
    call.deferred = sync != null;
    return 0;
}

fn pipeFor(call: *Call, reference: u64) ?Usb.Pipe {
    const config = call.device.activeConfiguration(call.host) orelse return null;
    const pipes = config.pipes(call.connection.interface, call.connection.alternate);
    if (reference > 255) return null;
    return pipes.byReference(@intCast(reference));
}

fn interfaceMethod(call: *Call) u32 {
    const device = call.device;
    const connection = call.connection;
    const selector = call.request.selector;
    const owner: u8 = @intCast(call.connection_index + 1);
    const number = connection.interface;
    switch (selector) {
        0 => { // Open
            if (device.claims[number] != 0 and device.claims[number] != owner) return Usb.io_return.exclusive_access;
            if (device.claims[number] != owner) {
                const opened = call.acquireFd();
                if (opened != 0) return opened;
                const code = Host.claimInterface(device, number);
                if (code != 0) return code;
                device.claims[number] = owner;
            }
            connection.open = true;
            return 0;
        },
        1 => { // Close
            if (device.claims[number] == owner) {
                Host.releaseInterface(device, number);
                device.claims[number] = 0;
            }
            connection.open = false;
            return 0;
        },
        2 => { // GetDevice
            const name = servicePort(call.context, .usb_device, device.key(), interface_none) orelse return Usb.io_return.no_memory;
            call.reply(&.{name});
            return 0;
        },
        3 => { // SetAlternateInterface
            if (call.request.scalar_count < 1) return Usb.io_return.bad_argument;
            if (!connection.open) return Usb.io_return.not_open;
            var request: Usb.SetInterface = .{ .interface = number, .altsetting = @truncate(call.scalar(0)) };
            const code = ioctlCode(linux.ioctl(device.fd, Usb.Ioctl.set_interface, @intFromPtr(&request)));
            if (code == 0) connection.alternate = @truncate(call.scalar(0));
            return code;
        },
        5 => return pipeProperties(call, false),
        28 => return pipeProperties(call, true),
        29 => return pipePropertiesV3(call),
        6, 7 => return pipeTransfer(call, selector == 6),
        8 => return if (connection.open) 0 else Usb.io_return.not_open, // GetPipeStatus
        9 => { // AbortPipe
            if (call.request.scalar_count < 1) return Usb.io_return.bad_argument;
            if (!connection.open) return Usb.io_return.not_open;
            if (call.scalar(0) == 0) {
                abortEndpoint(device, 0);
                return 0;
            }
            const pipe = pipeFor(call, call.scalar(0)) orelse return Usb.io_return.bad_argument;
            abortEndpoint(device, pipe.address);
            return 0;
        },
        10, 11 => { // ResetPipe, ClearPipeStall
            if (call.request.scalar_count < 1) return Usb.io_return.bad_argument;
            if (!connection.open) return Usb.io_return.not_open;
            const pipe = pipeFor(call, call.scalar(0)) orelse return Usb.io_return.bad_argument;
            if (selector == 10) abortEndpoint(device, pipe.address);
            var endpoint: u32 = pipe.address;
            return ioctlCode(linux.ioctl(device.fd, Usb.Ioctl.clear_halt, @intFromPtr(&endpoint)));
        },
        12, 13 => {
            if (!connection.open) return Usb.io_return.not_open;
            return controlRequest(call, selector == 13);
        },
        14 => return 0, // SetPipePolicy
        16 => return endpointProperties(call),
        22 => return 0, // SetAsyncPort
        27 => return configDescriptor(call),
        31 => { // SupportsStreams
            call.reply(&.{0});
            return 0;
        },
        else => return Usb.io_return.unsupported,
    }
}

fn pipeProperties(call: *Call, extended: bool) u32 {
    if (call.request.scalar_count < 1) return Usb.io_return.bad_argument;
    const reference = call.scalar(0);
    if (reference == 0) {
        const packet: u64 = call.device.blob[7];
        if (extended) call.reply(&.{ Usb.direction_any, 0, Usb.transfer_control, packet, 0, 0, 0, 0 }) else call.reply(&.{ Usb.direction_any, 0, Usb.transfer_control, packet, 0 });
        return 0;
    }
    const pipe = pipeFor(call, reference) orelse return Usb.io_return.bad_argument;
    if (extended) {
        call.reply(&.{ pipe.direction(), pipe.number(), pipe.transfer, pipe.max_packet & 0x7ff, pipe.interval, 0, (pipe.max_packet >> 11) & 3, 0 });
    } else {
        call.reply(&.{ pipe.direction(), pipe.number(), pipe.transfer, pipe.max_packet & 0x7ff, pipe.interval });
    }
    return 0;
}

fn pipePropertiesV3(call: *Call) u32 {
    if (call.request.scalar_count < 2 or call.output.len < 16) return Usb.io_return.bad_argument;
    const pipe = pipeFor(call, call.scalar(0)) orelse return Usb.io_return.bad_argument;
    var out = call.output[0..16];
    @memset(out, 0);
    out[0] = 3;
    out[1] = call.connection.alternate;
    out[2] = pipe.number();
    out[3] = pipe.direction();
    out[4] = pipe.transfer;
    std.mem.writeInt(u16, out[7..9], pipe.max_packet & 0x7ff, .little);
    out[9] = pipe.interval;
    call.output_len = 16;
    return 0;
}

fn endpointProperties(call: *Call) u32 {
    if (call.request.scalar_count < 3) return Usb.io_return.bad_argument;
    const config = call.device.activeConfiguration(call.host) orelse return Usb.io_return.err;
    const pipes = config.pipes(call.connection.interface, @truncate(call.scalar(0)));
    for (pipes.items[0..pipes.len]) |pipe| {
        if (pipe.number() != call.scalar(1) or pipe.direction() != call.scalar(2)) continue;
        call.reply(&.{ pipe.transfer, pipe.max_packet & 0x7ff, pipe.interval });
        return 0;
    }
    return Usb.io_return.not_found;
}

/// ReadPipe and WritePipe: input is [pipeRef, noDataTimeout, completionTimeout, buffer, size].
fn pipeTransfer(call: *Call, read: bool) u32 {
    if (call.request.scalar_count < 5) return Usb.io_return.bad_argument;
    if (!call.connection.open) return Usb.io_return.not_open;
    const pipe = pipeFor(call, call.scalar(0)) orelse return Usb.io_return.bad_argument;
    if (pipe.transfer != Usb.transfer_bulk and pipe.transfer != Usb.transfer_interrupt) return Usb.io_return.unsupported;
    if (read != (pipe.direction() == Usb.direction_in)) return Usb.io_return.bad_argument;
    if (call.request.asynchronous) {
        const size: usize = @intCast(@min(call.scalar(4), transfer_limit));
        const buffer = std.heap.page_allocator.alloc(u8, size) catch return Usb.io_return.no_memory;
        if (!read and size != 0 and !readGuest(call.context.pid, @intCast(call.scalar(3)), buffer)) {
            std.heap.page_allocator.free(buffer);
            return Usb.io_return.bad_argument;
        }
        const kind: u8 = if (pipe.transfer == Usb.transfer_bulk) Usb.Urb.type_bulk else Usb.Urb.type_interrupt;
        return submit(call, kind, pipe.address, buffer, 0, if (read) @intCast(call.scalar(3)) else 0, null, 0);
    }
    const size = if (read) call.output.len else call.input.len;
    const buffer = std.heap.page_allocator.alloc(u8, size) catch return Usb.io_return.no_memory;
    if (!read) @memcpy(buffer, call.input);
    const kind: u8 = if (pipe.transfer == Usb.transfer_bulk) Usb.Urb.type_bulk else Usb.Urb.type_interrupt;
    const timeout = Usb.syncTimeoutMs(call.scalar(2), call.scalar(1));
    return submit(call, kind, pipe.address, buffer, 0, 0, syncReply(call, read, false), timeout);
}

// Completions and hotplug

fn queueMessage(task: *TraceState, task_pid: linux.pid_t, name: u32, id: u32, payload: []const u8, remote_name: u32, processes: *TraceProcesses, words: *[scratch_slots]u32) bool {
    const port = task.local_ports.getPtr(name) orelse return false;
    if (port.kind != .receive or port.message_count >= mach.port_queue_limit_kernel) return false;
    const owned = std.heap.page_allocator.dupe(u8, payload) catch return false;
    port.reserveMessage(std.heap.page_allocator) catch {
        std.heap.page_allocator.free(owned);
        return false;
    };
    port.messages[(port.message_head + port.message_count) % port.messages.len] = .{
        .id = id,
        .reply_target = null,
        .reply_disposition = 0,
        .received_disposition = 17,
        .sender = mach.Sender.kernel,
        .payload = owned,
        .remote_name = remote_name,
    };
    port.message_count += 1;
    wakeMachReceivers(task, task_pid, name, processes, words);
    return true;
}

fn deliverCompletion(host: *Host, transfer: *Transfer, processes: *TraceProcesses, words: *[scratch_slots]u32) void {
    const task = processes.getPtr(transfer.task) orelse return;
    if (task.task_generation != transfer.generation) return;
    const status_code = Usb.ioReturnFromUrbStatus(transfer.urb.status);
    const actual: usize = @intCast(@max(transfer.urb.actual_length, 0));
    if (transfer.guest_address != 0 and actual != 0 and transfer.skip + actual <= transfer.buffer.len) {
        _ = writeGuest(transfer.task, transfer.guest_address, transfer.buffer[transfer.skip..][0..actual]);
    }
    _ = host;
    var payload: [84]u8 = @splat(0);
    std.mem.writeInt(u32, payload[0..4], 12, .little);
    std.mem.writeInt(u32, payload[4..8], 150, .little);
    for (transfer.reference, 0..) |word, index| std.mem.writeInt(u64, payload[8 + index * 8 ..][0..8], word, .little);
    std.mem.writeInt(u32, payload[72..76], status_code, .little);
    std.mem.writeInt(u64, payload[76..84], actual, .little);
    _ = queueMessage(task, transfer.task, transfer.wake, 53, &payload, 0, processes, words);
}

fn deliverSync(transfer: *Transfer, sync: Sync, processes: *TraceProcesses, words: *[scratch_slots]u32) void {
    const task = processes.getPtr(transfer.task) orelse return;
    if (task.task_generation != transfer.generation) return;
    var code = if (transfer.timed_out) Usb.io_return.transaction_timeout else Usb.ioReturnFromUrbStatus(transfer.urb.status);
    const actual: usize = @intCast(@max(transfer.urb.actual_length, 0));
    const data: []const u8 = if (sync.input and transfer.skip + actual <= transfer.buffer.len) transfer.buffer[transfer.skip..][0..actual] else &.{};
    var ool_size: u64 = 0;
    var inband: []const u8 = &.{};
    if (code == 0 and sync.ool) {
        if (!writeGuest(transfer.task, @intCast(sync.ool_output), data)) code = Usb.io_return.bad_argument;
        ool_size = data.len;
    } else if (code == 0) {
        inband = data[0..@min(data.len, sync.inband_capacity)];
    }
    const scalars = [_]u64{0};
    const scalar_count: usize = if (sync.scalar_reply) @min(1, sync.scalar_capacity) else 0;
    var buffer: [method_reply_max]u8 = undefined;
    const bytes = methodReply(sync.id, code, if (code == 0) inband else &.{}, scalars[0..scalar_count], if (code == 0) ool_size else 0, &buffer);
    const size = std.mem.readInt(u32, bytes[4..8], .little);
    const reply_id = std.mem.readInt(u32, bytes[20..24], .little);
    _ = queueMessage(task, transfer.task, sync.reply_port, reply_id, bytes[24..size], 0, processes, words);
}

/// Discards the URBs of synchronous calls whose guest timeout ran out. The reaped URB then reports the timeout.
fn expireTransfers(host: *Host) void {
    const now = Host.nowMs();
    for (&host.devices) |*device| {
        if (device.fd < 0) continue;
        for (device.in_flight) |maybe| {
            const transfer = maybe orelse continue;
            if (transfer.deadline == 0 or transfer.timed_out or now < transfer.deadline) continue;
            const discarded = linux.ioctl(device.fd, Usb.Ioctl.discard_urb, @intFromPtr(&transfer.urb));
            if (linux.errno(discarded) == .SUCCESS) transfer.timed_out = true;
        }
    }
}

fn deliverEvent(host: *Host, event: Event, processes: *TraceProcesses, words: *[scratch_slots]u32) void {
    for (&host.notifications) |*notification| {
        if (!notification.used) continue;
        const wants_add = notification.kind != 102;
        if (wants_add != event.added) continue;
        const task = processes.getPtr(notification.task) orelse {
            notification.used = false;
            continue;
        };
        if (task.task_generation != notification.generation) {
            notification.used = false;
            continue;
        }
        const iterator = &host.iterators[notification.iterator_slot];
        const before = iterator.count;
        if (event.added) {
            var scratch: Iterator = .{ .used = true };
            const live = host.findDevice(event.key);
            if (live != null) host.fillIterator(&scratch, notification.matching);
            for (scratch.entries[0..scratch.count]) |entry| {
                if (entry.key != event.key) continue;
                if (iterator.count == iterator.entries.len) break;
                iterator.entries[iterator.count] = entry;
                iterator.count += 1;
            }
        } else if (notification.matching.matchesDevice(event.vendor, event.product)) {
            if (iterator.count < iterator.entries.len) {
                iterator.entries[iterator.count] = .{ .key = event.key, .interface = interface_none };
                iterator.count += 1;
            }
        }
        if (iterator.count == before) continue;
        var payload: [72]u8 = @splat(0);
        std.mem.writeInt(u32, payload[0..4], 0, .little);
        std.mem.writeInt(u32, payload[4..8], notification.kind, .little);
        for (notification.reference, 0..) |word, index| std.mem.writeInt(u64, payload[8 + index * 8 ..][0..8], word, .little);
        _ = queueMessage(task, notification.task, notification.wake, 53, &payload, notification.iterator_port, processes, words);
    }
}

fn drainUevents(host: *Host) void {
    if (host.uevents < 0) {
        const opened = linux.socket(linux.AF.NETLINK, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 15);
        if (linux.errno(opened) != .SUCCESS) return;
        const fd: linux.fd_t = @intCast(opened);
        var address: linux.sockaddr.nl = .{ .pid = 0, .groups = 1 };
        if (linux.errno(linux.bind(fd, @ptrCast(&address), @sizeOf(@TypeOf(address)))) != .SUCCESS) {
            _ = linux.close(fd);
            return;
        }
        host.uevents = fd;
    }
    var buffer: [2048]u8 = undefined;
    while (true) {
        const count = linux.recvfrom(host.uevents, &buffer, buffer.len, 0, null, null);
        if (linux.errno(count) != .SUCCESS) return;
        if (std.mem.indexOf(u8, buffer[0..count], "SUBSYSTEM=usb") != null) host.dirty = true;
    }
}

/// Runs once per tracer loop pass. Completes transfers, reads uevents and fires matching notifications.
pub fn deliver(host: *Host, processes: *TraceProcesses, words: *[scratch_slots]u32) void {
    host.reapInline();
    expireTransfers(host);
    var list = host.takeDone();
    var reversed: ?*Transfer = null;
    while (list) |transfer| {
        list = transfer.next;
        transfer.next = reversed;
        reversed = transfer;
    }
    while (reversed) |transfer| {
        reversed = transfer.next;
        const device = host.findDeviceAny(transfer.key);
        if (transfer.sync) |sync| deliverSync(transfer, sync, processes, words) else deliverCompletion(host, transfer, processes, words);
        Host.freeTransfer(host, device, transfer);
    }
    var watching = false;
    for (host.notifications) |notification| {
        if (notification.used) watching = true;
    }
    if (watching) drainUevents(host);
    if (host.dirty and watching) host.refresh(true);
    var index: usize = 0;
    while (index < host.event_count) : (index += 1) deliverEvent(host, host.events[index], processes, words);
    host.event_count = 0;
}

// Daemon commands

/// Handles one usb job from the daemon and writes the text reply into the buffer.
pub fn handleJob(host: *Host, command: []const u8, argument: []const u8, out: []u8) []const u8 {
    if (std.mem.eql(u8, command, "attach") or std.mem.eql(u8, command, "detach")) {
        const rule = Usb.Rule.parse(argument) orelse return "Einvalid device spec";
        if (std.mem.eql(u8, command, "attach")) {
            host.allowlist.add(rule) catch return "Eallowlist full";
        } else if (!host.allowlist.remove(rule)) return "Enot on the allowlist";
        host.dirty = true;
        host.refresh(true);
        return "R";
    }
    if (std.mem.eql(u8, command, "release")) {
        host.releaseAll();
        return "R";
    }
    if (std.mem.eql(u8, command, "list")) {
        host.refresh(true);
        var length: usize = 0;
        for (host.allowlist.rules[0..host.allowlist.len]) |rule| {
            var spec: [48]u8 = undefined;
            const text = rule.format(&spec) catch continue;
            const line = std.fmt.bufPrint(out[length..], "allow\t{s}\n", .{text}) catch break;
            length += line.len;
        }
        for (&host.devices) |*device| {
            if (!device.present) continue;
            const line = std.fmt.bufPrint(out[length..], "device\t{s}\t{x:0>4}:{x:0>4}\t{s}\t{s}\n", .{
                device.info.path.name(),                device.info.vendor, device.info.product, device.info.serialText(),
                if (device.fd >= 0) "open" else "free",
            }) catch break;
            length += line.len;
        }
        return out[0..length];
    }
    return "Eunknown usb command";
}

test "device pairs hold the keys that IOUSBLib reads" {
    var device: Device = .{};
    device.info = .{ .path = Usb.DevicePath.parse("1-1.1").?, .bus = 1, .address = 70, .vendor = 0x403, .product = 0x6015 };
    device.descriptor = .{ .usb_version = 0x200, .class = 0, .subclass = 0, .protocol = 0, .max_packet_zero = 64, .vendor = 0x403, .product = 0x6015, .release = 0x1000, .manufacturer_index = 1, .product_index = 2, .serial_index = 3, .configurations = 1 };
    var pairs: Pairs = .{};
    devicePairs(&device, &pairs);
    var property: mach.IOKitProperty = .{};
    try std.testing.expect(appendPairs(&property, pairs.items[0..pairs.len]));
    try std.testing.expect(std.mem.indexOf(u8, property.data(), "<key>idVendor</key><integer size=\"32\">1027</integer>") != null);
    try std.testing.expect(std.mem.indexOf(u8, property.data(), device_plugin_uuid) != null);
    try std.testing.expectEqual(@as(u8, 0), property.data()[property.len - 1]);
    try std.testing.expect(pairs.find("locationID") != null);
}

test "method request parser reads the scalar and struct sizes" {
    var message: [84]u8 = @splat(0);
    std.mem.writeInt(u32, message[32..36], 3, .little);
    std.mem.writeInt(u32, message[64..68], 5, .little);
    const request = MethodRequest.parse(&message, false).?;
    try std.testing.expectEqual(@as(u32, 3), request.selector);
    try std.testing.expectEqual(@as(usize, 0), request.scalar_count);
    try std.testing.expectEqual(@as(u32, 5), request.scalar_capacity);
}

test "method reply carries struct output and scalars" {
    var buffer: [method_reply_max]u8 = undefined;
    const bytes = methodReply(2865, 0, "abc", &.{ 7, 9 }, 0, &buffer);
    try std.testing.expectEqual(@as(u32, 3), std.mem.readInt(u32, bytes[36..40], .little));
    try std.testing.expectEqual(@as(u32, 2), std.mem.readInt(u32, bytes[44..48], .little));
    try std.testing.expectEqual(@as(u64, 9), std.mem.readInt(u64, bytes[56..64], .little));
}
