//! Build the IOKit registry for the guest and map framebuffer memory.

const std = @import("std");
const linux = std.os.linux;
const filesystem = @import("../filesystem.zig");
const mach = @import("../mach.zig");
const registry = @import("../iokit_registry.zig");
const Framebuffer = @import("../Framebuffer.zig");
const memory_backing = @import("../MachMemoryBacking.zig");
const sysctl = @import("../sysctl.zig");
const sandbox_profile = @import("../sandbox_profile.zig");
const trace = @import("../trace.zig");
const trace_guest_memory = @import("guest_memory.zig");
const trace_mach = @import("mach.zig");
const trace_processes = @import("processes.zig");
const trace_usb = @import("usb.zig");

const readGuest = trace_guest_memory.readGuest;
const writeGuest = trace_guest_memory.writeGuest;
const MachBackingMap = trace_mach.MachBackingMap;
const MachMapping = trace_mach.MachMapping;
const allocateLocalPort = trace_mach.allocateLocalPort;
const copyMachMemoryRight = trace_mach.copyMachMemoryRight;
const dropMachMemoryRight = trace_mach.dropMachMemoryRight;
const removeLocalPort = trace_mach.removeLocalPort;
const GuestSandbox = trace_processes.GuestSandbox;
const Registers = trace.Registers;
const TraceProcesses = trace.TraceProcesses;
const TraceState = trace.TraceState;
const setArguments = trace.setArguments;

fn validIOKitMatchingNotification(message: []const u8, binary: bool) bool {
    if (message.len < 68 or message[3] & 0x80 == 0) return false;
    if (std.mem.readInt(u32, message[24..28], .little) != 1 or message[38] != 20 or message[39] != 0)
        return false;
    var offset: usize = 48;
    const limits: [2]usize = .{ 128, if (binary) 4096 else 512 };
    for (limits, 0..) |limit, index| {
        if (offset + 8 > message.len or std.mem.readInt(u32, message[offset..][0..4], .little) != 0)
            return false;
        const count = std.mem.readInt(u32, message[offset + 4 ..][0..4], .little);
        offset += 8;
        if (count == 0 or count > limit or count > message.len - offset) return false;
        if ((index == 0 or !binary) and message[offset + count - 1] != 0) return false;
        offset += std.mem.alignForward(usize, count, 4);
    }
    if (offset + 4 > message.len) return false;
    const references = std.mem.readInt(u32, message[offset..][0..4], .little);
    return references <= 8 and message.len == offset + 4 + @as(usize, references) * 8;
}

fn ioKitRegistryString(message: []const u8, cursor: *usize) ?[]const u8 {
    if (message.len < cursor.* + 8) return null;
    if (std.mem.readInt(u32, message[cursor.*..][0..4], .little) != 0) return null;
    const length = std.mem.readInt(u32, message[cursor.* + 4 ..][0..4], .little);
    const start = cursor.* + 8;
    if (length == 0 or length > 128) return null;
    cursor.* = start + std.mem.alignForward(usize, length, 4);
    if (message.len < cursor.* or message[start + length - 1] != 0) return null;
    return message[start..][0 .. length - 1];
}

fn ioKitMatchesRegistryID(matching: []const u8, registry_id: u64) bool {
    const key = "<key>IORegistryEntryID</key><integer";
    const start = (std.mem.indexOf(u8, matching, key) orelse return false) + key.len;
    const value_start = (std.mem.indexOfScalarPos(u8, matching, start, '>') orelse return false) + 1;
    const value_end = std.mem.indexOfPos(u8, matching, value_start, "</integer>") orelse return false;
    const value = std.fmt.parseInt(u64, matching[value_start..value_end], 0) catch return false;
    return value == registry_id;
}

fn gpuRegistryID(minor: u8, parent: bool) u64 {
    return mach.gpu_registry_id + 2 * @as(u64, minor - 128) + @intFromBool(parent);
}

fn matchingGpu(devices: []const filesystem.RenderDevice, match: mach.GpuMatch, index: usize) ?u8 {
    var remaining = index;
    for (devices) |device| {
        if (match == .agx and !device.asahi) continue;
        if (match == .pci and device.pci == null) continue;
        if (remaining == 0) return device.minor;
        remaining -= 1;
    }
    return null;
}

test "GPU service matching filters a mixed render-node inventory" {
    const devices = [_]filesystem.RenderDevice{
        .{ .minor = 128 },
        .{ .minor = 129, .vendor = 0x106b, .asahi = true },
        .{ .minor = 130, .vendor = 0x1002, .pci = .{
            .address = "0000:03:00.0".*,
            .device = 0x73bf,
            .subsystem_vendor = 0x1002,
            .subsystem_device = 0x73bf,
            .revision = 0,
            .class_code = 0x030000,
        } },
    };
    try std.testing.expectEqual(@as(?u8, 128), matchingGpu(&devices, .all, 0));
    try std.testing.expectEqual(@as(?u8, 129), matchingGpu(&devices, .agx, 0));
    try std.testing.expectEqual(@as(?u8, 130), matchingGpu(&devices, .pci, 0));
    try std.testing.expectEqual(null, matchingGpu(&devices, .agx, 1));
    try std.testing.expectEqual(null, matchingGpu(&devices, .pci, 1));
}

fn registeredDevice(devices: []const filesystem.RenderDevice, minor: ?u8) ?filesystem.RenderDevice {
    for (devices) |device| {
        if (device.minor == minor) return device;
    }
    return null;
}

/// The IOClass of a registry entry that Brackish shows for a render node.
fn registryClassName(kind: @FieldType(mach.LocalPort, "kind"), devices: []const filesystem.RenderDevice, minor: ?u8) ?[]const u8 {
    var accelerator_class: ?[]const u8 = null;
    var pci_parent = false;
    if (kind == .gpu_service or kind == .gpu_device) {
        for (devices) |device| {
            if (device.minor != minor) continue;
            if (device.asahi) accelerator_class = "AGXAccelerator";
            if (device.pci != null) {
                accelerator_class = "IOGraphicsAccelerator2";
                pci_parent = true;
            }
            break;
        }
    }
    return switch (kind) {
        .framebuffer_service => "IOFramebuffer",
        .gpu_service => accelerator_class orelse "IOAccelerator",
        .gpu_device => if (pci_parent) "IOPCIDevice" else "IOPlatformDevice",
        else => null,
    };
}

fn permitsGpuConnection(policy: ?GuestSandbox) bool {
    const sandbox = policy orelse return true;
    const profile = sandbox.iokit_policy orelse return false;
    if (profile.version < sandbox_profile.iokit_open_version) return false;
    return profile.permits(sandbox_profile.iokit_open_operation, .{ .iokit_connection = "IOAccelerator" }) catch false;
}

fn openGpuRenderNode(root_fd: linux.fd_t, minor: u8) ?linux.fd_t {
    var path_buffer: [32]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&path_buffer, "/dev/dri/renderD{d}", .{minor}, 0) catch unreachable;
    const pinned = filesystem.PinnedPath.open(root_fd, path, .{ .NOFOLLOW = true });
    if (linux.errno(pinned) != .SUCCESS) return null;
    const node: filesystem.PinnedPath = .{ .fd = @intCast(pinned) };
    defer node.close();
    var stat: filesystem.Stat64 = undefined;
    if (linux.errno(stat.read(node.fd, "", linux.AT.EMPTY_PATH)) != .SUCCESS) return null;
    const device = filesystem.RenderDevice.fromStat(stat) orelse return null;
    if (device.minor != minor) return null;
    var host_buffer: [64]u8 = undefined;
    const host_path = node.hostPath(&host_buffer) catch return null;
    const opened = linux.openat(linux.AT.FDCWD, host_path, .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
    return if (linux.errno(opened) == .SUCCESS) @intCast(opened) else null;
}

pub fn ioKitRegistry(pid: linux.pid_t, root_fd: linux.fd_t, state: *TraceState, task: *TraceState, display: ?Framebuffer.Session, gpu_devices: []const filesystem.RenderDevice, usb: *trace_usb.Host, destination: u32, id: u32, address: usize, sent: usize, capacity: usize, log: *sysctl.KernelMessages) ?isize {
    if (trace_usb.handle(.{
        .host = usb,
        .pid = pid,
        .task_pid = state.thread_group orelse pid,
        .state = state,
        .task = task,
        .destination = destination,
        .id = id,
        .address = address,
        .sent = sent,
        .capacity = capacity,
        .log = log,
    })) |result| return result;
    const no_device = 0xe00002c0;
    const not_found = 0xe00002f0;
    const port = task.local_ports.get(destination);
    const kind = if (port) |entry| entry.kind else null;
    var reply: [96]u8 = undefined;
    var iterator_entry: @FieldType(mach.LocalPort, "iokit_iterator_entry") = null;
    var device_name: [16]u8 = undefined;
    var gpu_minor: ?u8 = null;
    var gpu_match: ?mach.GpuMatch = null;
    var new_kind: @FieldType(mach.LocalPort, "kind") = switch (id) {
        205 => if (destination == mach.host_port) .iokit_main else return null,
        2800, 2801 => {
            const name = registryClassName(kind orelse return null, gpu_devices, if (port) |entry| entry.iokit_gpu_minor else null) orelse return null;
            const bytes = if (id == 2800) blk: {
                if (sent != 24) return mach.invalid_data;
                break :blk mach.iokitClassReply(name, &reply);
            } else blk: {
                var class_request: [40 + 128]u8 = undefined;
                if (sent > class_request.len or !readGuest(pid, address, class_request[0..sent])) return mach.invalid_data;
                var cursor: usize = 32;
                const requested = ioKitRegistryString(class_request[0..sent], &cursor) orelse return mach.invalid_data;
                if (cursor != sent) return mach.invalid_data;
                const conforms = std.mem.eql(u8, requested, name) or
                    (kind == .gpu_service and std.mem.eql(u8, requested, "IOAccelerator")) or
                    std.mem.eql(u8, requested, "IOService") or
                    std.mem.eql(u8, requested, "IORegistryEntry") or
                    std.mem.eql(u8, requested, "OSObject");
                break :blk mach.iokitConformanceReply(conforms, &reply);
            };
            if (bytes.len > capacity) return mach.receive_too_large;
            return if (writeGuest(pid, address, bytes)) 0 else mach.invalid_data;
        },
        2802, 2803 => if (kind == .iokit_iterator) blk: {
            if (sent != 24) return mach.invalid_data;
            if (id == 2802) {
                const iterator = port.?;
                const selected = if (iterator.iokit_gpu_match) |match|
                    matchingGpu(gpu_devices, match, iterator.iokit_iterator_index)
                else
                    iterator.iokit_gpu_minor;
                const has_entry = if (iterator.iokit_gpu_match != null) selected != null else iterator.iokit_iterator_index == 0;
                if (has_entry) {
                    if (iterator.iokit_iterator_entry) |entry| {
                        gpu_minor = selected;
                        break :blk switch (entry) {
                            .framebuffer_service => .framebuffer_service,
                            .gpu_service => .gpu_service,
                            .gpu_device => .gpu_device,
                            .iokit_main => .iokit_main,
                        };
                    }
                }
            }
            const bytes = mach.vmReply(id, null, null, if (id == 2802) no_device else 0, &reply);
            if (bytes.len > capacity) return mach.receive_too_large;
            if (!writeGuest(pid, address, bytes)) return mach.invalid_data;
            if (id == 2803) task.local_ports.getPtr(destination).?.iokit_iterator_index = 0;
            return 0;
        } else return null,
        2804, 2868, 2873, 2884 => if (kind == .iokit_main) .iokit_iterator else return null,
        registry.get_name_id, registry.get_name_in_plane_id => {
            const name: []const u8 = switch (kind orelse return null) {
                .iokit_main => registry.root_name,
                .framebuffer_service => registry.framebuffer_name,
                .gpu_service => registry.acceleratorName(registeredDevice(gpu_devices, port.?.iokit_gpu_minor)),
                .gpu_device => registry.deviceName(&device_name, port.?.iokit_gpu_minor orelse return mach.invalid_data),
                else => return null,
            };
            if (id == registry.get_name_id) {
                if (sent != 24) return mach.invalid_data;
            } else {
                var plane_request: [40 + 128]u8 = undefined;
                if (sent > plane_request.len or !readGuest(pid, address, plane_request[0..sent])) return mach.invalid_data;
                var cursor: usize = 32;
                _ = ioKitRegistryString(plane_request[0..sent], &cursor) orelse return mach.invalid_data;
                if (cursor != sent) return mach.invalid_data;
            }
            const bytes = registry.nameReply(id, name, &reply);
            if (bytes.len > capacity) return mach.receive_too_large;
            return if (writeGuest(pid, address, bytes)) 0 else mach.invalid_data;
        },
        registry.retain_count_id => switch (kind orelse return null) {
            .iokit_main, .iokit_iterator, .framebuffer_service, .gpu_service, .gpu_device => {
                if (sent != 24) return mach.invalid_data;
                const bytes = registry.wordReply(id, 1, &reply);
                if (bytes.len > capacity) return mach.receive_too_large;
                return if (writeGuest(pid, address, bytes)) 0 else mach.invalid_data;
            },
            else => return null,
        },
        registry.get_root_entry_id => if (kind == .iokit_main) .iokit_main else return null,
        registry.entry_from_path_id => if (kind == .iokit_main) blk: {
            var path_request: [40 + 128]u8 = undefined;
            if (sent > path_request.len or !readGuest(pid, address, path_request[0..sent])) return mach.invalid_data;
            var cursor: usize = 32;
            const path = ioKitRegistryString(path_request[0..sent], &cursor) orelse return mach.invalid_data;
            if (cursor != sent) return mach.invalid_data;
            if (!registry.isRootPath(path)) {
                const bytes = mach.vmReply(id, null, null, not_found, &reply);
                if (bytes.len > capacity) return mach.receive_too_large;
                return if (writeGuest(pid, address, bytes)) 0 else mach.invalid_data;
            }
            break :blk .iokit_main;
        } else return null,
        registry.child_iterator_id => if (kind == .iokit_main or kind == .gpu_device) blk: {
            var plane_request: [40 + 128]u8 = undefined;
            if (sent > plane_request.len or !readGuest(pid, address, plane_request[0..sent])) return mach.invalid_data;
            var cursor: usize = 32;
            const plane = ioKitRegistryString(plane_request[0..sent], &cursor) orelse return mach.invalid_data;
            if (cursor != sent) return mach.invalid_data;
            if (std.mem.eql(u8, plane, "IOService")) {
                if (kind == .iokit_main) {
                    iterator_entry = .gpu_device;
                    gpu_match = .all;
                } else {
                    iterator_entry = .gpu_service;
                    gpu_minor = port.?.iokit_gpu_minor;
                }
            }
            break :blk .iokit_iterator;
        } else return null,
        2814 => if (kind == .gpu_service or kind == .gpu_device) blk: {
            var plane_request: [40 + 128]u8 = undefined;
            if (sent > plane_request.len or !readGuest(pid, address, plane_request[0..sent])) return mach.invalid_data;
            var cursor: usize = 32;
            const plane = ioKitRegistryString(plane_request[0..sent], &cursor) orelse return mach.invalid_data;
            if (cursor != sent) return mach.invalid_data;
            if (kind == .gpu_service and std.mem.eql(u8, plane, "IOService")) {
                iterator_entry = .gpu_device;
                gpu_minor = port.?.iokit_gpu_minor;
            } else if (kind == .gpu_device and std.mem.eql(u8, plane, "IOService")) {
                iterator_entry = .iokit_main;
            }
            break :blk .iokit_iterator;
        } else return null,
        2871 => if (kind == .gpu_service or kind == .gpu_device) {
            if (sent != 24) return mach.invalid_data;
            const bytes = mach.iokitRegistryIDReply(id, gpuRegistryID(port.?.iokit_gpu_minor.?, kind == .gpu_device), &reply);
            if (bytes.len > capacity) return mach.receive_too_large;
            return if (writeGuest(pid, address, bytes)) 0 else mach.invalid_data;
        } else return null,
        2805, 2855 => if (kind == .gpu_service or kind == .gpu_device) {
            var message: [32 + 2 * (8 + 128) + 4]u8 = undefined;
            if (sent > message.len or !readGuest(pid, address, message[0..sent])) return mach.invalid_data;
            var cursor: usize = 32;
            const plane = if (id == 2855) ioKitRegistryString(message[0..sent], &cursor) orelse return mach.invalid_data else "";
            const property = ioKitRegistryString(message[0..sent], &cursor) orelse return mach.invalid_data;
            if (sent != cursor + @as(usize, if (id == 2855) 4 else 0)) return mach.invalid_data;
            const options = if (id == 2855) std.mem.readInt(u32, message[cursor..][0..4], .little) else 0;
            const search_parents = std.mem.eql(u8, plane, "IOService") and options & 3 == 3;
            var numeric: ?u32 = null;
            var text: ?mach.IOKitProperty = null;
            var device_name_buffer: [16]u8 = undefined;
            const class_name = registryClassName(kind.?, gpu_devices, port.?.iokit_gpu_minor).?;
            const entry_name = if (kind == .gpu_device)
                registry.deviceName(&device_name_buffer, port.?.iokit_gpu_minor orelse return mach.invalid_data)
            else
                registry.acceleratorName(registeredDevice(gpu_devices, port.?.iokit_gpu_minor));
            const provider_class = registryClassName(.gpu_device, gpu_devices, port.?.iokit_gpu_minor).?;
            if (std.mem.eql(u8, property, "IOName")) text = mach.IOKitProperty.string(entry_name);
            if (std.mem.eql(u8, property, "IOClass")) text = mach.IOKitProperty.string(class_name);
            if (std.mem.eql(u8, property, "IOProviderClass")) text = mach.IOKitProperty.string(if (kind == .gpu_device) "IOPlatformExpertDevice" else provider_class);
            for (gpu_devices) |device| {
                if (device.minor != port.?.iokit_gpu_minor) continue;
                if (kind == .gpu_device or search_parents or device.asahi) {
                    if (std.mem.eql(u8, property, "vendor-id")) numeric = device.vendor;
                }
                if (kind == .gpu_device or search_parents) {
                    if (std.mem.eql(u8, property, "device-id")) if (device.pci) |pci| {
                        numeric = pci.device;
                    };
                    if (device.pci) |pci| {
                        if (std.mem.eql(u8, property, "subsystem-vendor-id")) numeric = pci.subsystem_vendor;
                        if (std.mem.eql(u8, property, "subsystem-id")) numeric = pci.subsystem_device;
                        if (std.mem.eql(u8, property, "class-code")) numeric = pci.class_code;
                        if (std.mem.eql(u8, property, "revision-id")) numeric = pci.revision;
                    }
                }
                break;
            }
            if (numeric) |value| text = mach.IOKitProperty.numeric(value);
            const bytes = if (text != null) mach.iokitPropertyReply(id, text.?.len, &reply) else mach.vmReply(id, null, null, not_found, &reply);
            if (bytes.len > capacity) return mach.receive_too_large;
            if (!writeGuest(pid, address, bytes)) return mach.invalid_data;
            if (text) |value| {
                state.iokit_property_data = value;
                state.mach_out_of_line = .iokit_property;
            }
            return 0;
        } else return null,
        2811 => if (kind == .gpu_service or kind == .gpu_device) {
            if (sent != 24) return mach.invalid_data;
            var device_name_buffer: [16]u8 = undefined;
            const entry_name = if (kind == .gpu_device)
                registry.deviceName(&device_name_buffer, port.?.iokit_gpu_minor orelse return mach.invalid_data)
            else
                registry.acceleratorName(registeredDevice(gpu_devices, port.?.iokit_gpu_minor));
            const class_name = registryClassName(kind.?, gpu_devices, port.?.iokit_gpu_minor).?;
            const provider = if (kind == .gpu_device) "IOPlatformExpertDevice" else registryClassName(.gpu_device, gpu_devices, port.?.iokit_gpu_minor).?;
            const properties = mach.IOKitProperty.dictionary(&.{
                .{ "IOName", entry_name },
                .{ "IOClass", class_name },
                .{ "IOProviderClass", provider },
            }) orelse return mach.invalid_data;
            const bytes = mach.iokitPropertyReply(id, properties.len, &reply);
            if (bytes.len > capacity) return mach.receive_too_large;
            if (!writeGuest(pid, address, bytes)) return mach.invalid_data;
            state.iokit_property_data = properties;
            state.mach_out_of_line = .iokit_property;
            return 0;
        } else return null,
        2862 => if (kind == .framebuffer_service or kind == .gpu_service) blk: {
            var open_request: [80]u8 = undefined;
            if (sent != open_request.len or !readGuest(pid, address, &open_request)) return mach.invalid_data;
            if (open_request[3] & 0x80 == 0 or std.mem.readInt(u32, open_request[24..28], .little) != 2 or
                std.mem.readInt(u32, open_request[28..32], .little) != mach.task_port or
                std.mem.readInt(u32, open_request[76..80], .little) != 0) return mach.invalid_data;
            const connection_type = std.mem.readInt(u32, open_request[64..68], .little);
            const presenter = kind == .framebuffer_service and connection_type == mach.framebuffer_presenter_type;
            const supported = if (kind == .gpu_service)
                connection_type == mach.gpu_render_connection_type
            else if (presenter)
                display != null and display.?.flip_buffers != null and display.?.flip_queue != null
            else
                connection_type == 0;
            const allowed = (kind != .gpu_service and !presenter) or permitsGpuConnection(task.guest_sandbox);
            if (!supported or !allowed) {
                if (supported and !allowed) log.print("Seatbelt: thread {d} iokit-open IOAccelerator denied (profile version {d})\n", .{
                    pid, if (task.guest_sandbox.?.iokit_policy) |profile| profile.version else 0,
                });
                const bytes = mach.vmReply(id, null, null, if (supported) 0xe00002e2 else 0xe00002c7, &reply);
                if (bytes.len > capacity) return mach.receive_too_large;
                return if (writeGuest(pid, address, bytes)) 0 else mach.invalid_data;
            }
            if (kind == .gpu_service) {
                gpu_minor = port.?.iokit_gpu_minor;
                break :blk .gpu_connection;
            }
            break :blk if (presenter) .framebuffer_presenter else .framebuffer_connection;
        } else return null,
        2865 => if (kind == .gpu_connection) {
            var method_request: [84]u8 = undefined;
            if (sent != method_request.len or !readGuest(pid, address, &method_request) or !mach.gpuFileportRequest(&method_request))
                return mach.invalid_data;
            if (!permitsGpuConnection(task.guest_sandbox)) {
                const bytes = mach.vmReply(id, null, null, 0xe00002e2, &reply);
                if (bytes.len > capacity) return mach.receive_too_large;
                return if (writeGuest(pid, address, bytes)) 0 else mach.invalid_data;
            }
            if (capacity < 60) return mach.receive_too_large;
            const minor = port.?.iokit_gpu_minor.?;
            const fd = openGpuRenderNode(root_fd, minor) orelse {
                log.print("brackish: thread {d} could not open renderD{d} for IOAccelerator\n", .{ pid, minor });
                const bytes = mach.vmReply(id, null, null, no_device, &reply);
                return if (writeGuest(pid, address, bytes)) 0 else mach.invalid_data;
            };
            defer _ = linux.close(fd);
            const name = copyMachMemoryRight(task, .{ .fd = fd, .size = 0, .fileport = true }) orelse return mach.invalid_data;
            const bytes = mach.gpuFileportReply(name, &reply);
            if (!writeGuest(pid, address, bytes)) {
                dropMachMemoryRight(task, name);
                return mach.invalid_data;
            }
            return 0;
        } else if (kind == .framebuffer_presenter) {
            const framebuffer = display orelse return mach.invalid_data;
            const pair = framebuffer.flip_buffers orelse return mach.invalid_data;
            const queue = framebuffer.flip_queue orelse return mach.invalid_data;
            var method_request: [92]u8 = undefined;
            if (sent > method_request.len or !readGuest(pid, address, method_request[0..sent])) return mach.invalid_data;
            const presenter_request = mach.framebufferPresenterRequest(method_request[0..sent]) orelse return mach.invalid_data;
            if (!permitsGpuConnection(task.guest_sandbox)) {
                const bytes = mach.vmReply(id, null, null, 0xe00002e2, &reply);
                if (bytes.len > capacity) return mach.receive_too_large;
                return if (writeGuest(pid, address, bytes)) 0 else mach.invalid_data;
            }
            // Check room before mutating ownership, so failure can be retried.
            const required_capacity: usize = switch (presenter_request) {
                .info => 92,
                .flip => 76,
                .export_fileport => 68,
                .acquire, .cancel => 60,
                .unsupported => 44,
            };
            if (capacity < required_capacity) return mach.receive_too_large;
            const busy = 0xe00002d5;
            var fileport: ?u32 = null;
            const bytes = switch (presenter_request) {
                .info => mach.framebufferPresenterScalars(&.{ pair.geometry.width, pair.geometry.height, pair.pitch, pair.descriptors.len }, &reply),
                .acquire => |index| if (!queue.isEnabled())
                    mach.vmReply(id, null, null, 0xe00002c7, &reply)
                else if (queue.transition(index, .free, .drawing))
                    mach.framebufferPresenterScalars(&.{}, &reply)
                else
                    mach.vmReply(id, null, null, busy, &reply),
                .cancel => |index| if (queue.transition(index, .drawing, .free))
                    mach.framebufferPresenterScalars(&.{}, &reply)
                else
                    mach.vmReply(id, null, null, busy, &reply),
                .flip => |index| if (queue.isEnabled() and queue.transition(index, .drawing, .queued)) blk: {
                    queue.notify(display.?.flip_event_fd);
                    break :blk mach.framebufferPresenterScalars(&.{ 0, 0 }, &reply);
                } else mach.vmReply(id, null, null, busy, &reply),
                .export_fileport => |index| blk: {
                    fileport = copyMachMemoryRight(task, .{ .fd = pair.descriptors[index], .size = 0, .fileport = true }) orelse return mach.invalid_data;
                    break :blk mach.framebufferPresenterScalars(&.{fileport.?}, &reply);
                },
                .unsupported => mach.vmReply(id, null, null, 0xe00002c7, &reply),
            };
            if (bytes.len > capacity or !writeGuest(pid, address, bytes)) {
                if (fileport) |name| dropMachMemoryRight(task, name);
                return if (bytes.len > capacity) mach.receive_too_large else mach.invalid_data;
            }
            return 0;
        } else if (kind == .framebuffer_connection) {
            var method_request: [mach.framebuffer_method_request_max]u8 = undefined;
            if (sent > method_request.len or !readGuest(pid, address, method_request[0..sent])) return mach.invalid_data;
            var method_reply: [mach.framebuffer_method_reply_max]u8 = undefined;
            const framebuffer = display orelse return mach.invalid_data;
            var presented = false;
            const bytes = mach.framebufferMethodReply(method_request[0..sent], framebuffer.geometry, &presented, &method_reply) orelse return mach.invalid_data;
            if (bytes.len > capacity) return mach.receive_too_large;
            if (!writeGuest(pid, address, bytes)) return mach.invalid_data;
            if (presented) framebuffer.notifyPresent();
            return 0;
        } else return null,
        2816 => if (kind == .framebuffer_connection or kind == .framebuffer_presenter or kind == .gpu_connection) {
            if (sent != 24) return mach.invalid_data;
            const bytes = mach.vmReply(id, null, null, 0, &reply);
            if (bytes.len > capacity) return mach.receive_too_large;
            if (!writeGuest(pid, address, bytes)) return mach.invalid_data;
            if (kind != .framebuffer_connection) removeLocalPort(task, destination);
            return 0;
        } else return null,
        else => return null,
    };
    if (id == 205 or id == registry.get_root_entry_id) {
        if (sent != 24) return mach.invalid_data;
    } else if (id == 2868 or id == 2884) {
        var message: [68 + 128 + 4096 + 8 * 8]u8 = undefined;
        if (sent > message.len or !readGuest(pid, address, message[0..sent]) or
            !validIOKitMatchingNotification(message[0..sent], id == 2884))
            return mach.invalid_data;
        const wake_port = std.mem.readInt(u32, message[28..32], .little);
        const wake_entry = task.local_ports.get(wake_port) orelse return mach.invalid_data;
        if (wake_entry.kind != .receive) return mach.invalid_data;
    } else if (id == 2804 or id == 2873) {
        var matching_request: [mach.iokit_matching_request_max]u8 = undefined;
        if (sent > matching_request.len or !readGuest(pid, address, matching_request[0..sent])) return mach.invalid_data;
        const matching = mach.iokitMatchingPayload(matching_request[0..sent]) orelse return mach.invalid_data;
        const matches_framebuffer = display != null and registry.matchesClass(matching, "IOFramebuffer");
        const accelerator: ?mach.GpuMatch = if (registry.matchesClass(matching, "IOAccelerator"))
            .all
        else if (registry.matchesClass(matching, "AGXAccelerator"))
            .agx
        else if (registry.matchesClass(matching, "IOGraphicsAccelerator2"))
            .pci
        else
            null;
        var matched: @FieldType(mach.LocalPort, "iokit_iterator_entry") = if (matches_framebuffer) .framebuffer_service else null;
        if (accelerator) |match| {
            gpu_minor = matchingGpu(gpu_devices, match, 0);
            if (gpu_minor != null) matched = .gpu_service;
        }
        var device_match: ?mach.GpuMatch = null;
        if (matched == null and registry.matchesClass(matching, "IOPCIDevice")) {
            gpu_minor = matchingGpu(gpu_devices, .pci, 0);
            if (gpu_minor != null) {
                matched = .gpu_device;
                device_match = .pci;
            }
        }
        if (matched == null) {
            for (gpu_devices) |device| {
                const minor = device.minor;
                if (ioKitMatchesRegistryID(matching, gpuRegistryID(minor, false))) {
                    gpu_minor = minor;
                    matched = .gpu_service;
                    break;
                }
                if (ioKitMatchesRegistryID(matching, gpuRegistryID(minor, true))) {
                    gpu_minor = minor;
                    matched = .gpu_device;
                    break;
                }
            }
        }
        if (id == 2804) {
            iterator_entry = matched;
            if (matched == .gpu_service) gpu_match = accelerator else if (matched == .gpu_device) gpu_match = device_match;
        } else if (matched) |service| {
            new_kind = switch (service) {
                .framebuffer_service => .framebuffer_service,
                .gpu_service => .gpu_service,
                .gpu_device => .gpu_device,
                .iokit_main => .iokit_main,
            };
        } else {
            const bytes = mach.vmReply(id, null, null, not_found, &reply);
            if (bytes.len > capacity) return mach.receive_too_large;
            return if (writeGuest(pid, address, bytes)) 0 else mach.invalid_data;
        }
    }
    if (capacity < @as(usize, if (id == 2862) 60 else 48)) return mach.receive_too_large;
    if (new_kind == .framebuffer_service or new_kind == .gpu_service or new_kind == .gpu_device) {
        var entries = task.local_ports.iterator();
        while (entries.next()) |entry| {
            if (entry.value_ptr.kind != new_kind or entry.value_ptr.iokit_gpu_minor != gpu_minor) continue;
            const bytes = mach.portReply(id, entry.key_ptr.*, &reply);
            if (!writeGuest(pid, address, bytes)) return mach.invalid_data;
            entry.value_ptr.refs +|= 1;
            if (id == 2802) task.local_ports.getPtr(destination).?.iokit_iterator_index += 1;
            return 0;
        }
    }
    const name = allocateLocalPort(pid, null, .{
        .kind = new_kind,
        .refs = 1,
        .iokit_iterator_entry = iterator_entry,
        .iokit_gpu_minor = gpu_minor,
        .iokit_gpu_match = gpu_match,
    }, task) orelse return mach.invalid_data;
    const bytes = if (id == 2862) mach.iokitOpenReply(name, &reply) else mach.portReply(id, name, &reply);
    if (!writeGuest(pid, address, bytes)) {
        removeLocalPort(task, name);
        return mach.invalid_data;
    }
    if (id == 2802) task.local_ports.getPtr(destination).?.iokit_iterator_index += 1;
    return 0;
}

pub fn mapFramebuffer(pid: linux.pid_t, task_pid: linux.pid_t, regs: *Registers, state: *TraceState, processes: *TraceProcesses, host_number: *i32, display: Framebuffer.Session, connection: u32, message: usize, sent: usize, capacity: usize) isize {
    var map_request: [72]u8 = undefined;
    if (sent != map_request.len or !readGuest(pid, message, &map_request) or
        map_request[3] & 0x80 == 0 or std.mem.readInt(u32, map_request[24..28], .little) != 1 or
        std.mem.readInt(u32, map_request[28..32], .little) != mach.task_port or
        std.mem.readInt(u32, map_request[48..52], .little) != 110 or
        std.mem.readInt(u32, map_request[68..72], .little) != 1) return mach.invalid_data;
    if (capacity < 60) return mach.receive_too_large;

    const size = display.geometry.byteLength();
    const backing = blk: {
        var tasks = processes.iterator();
        while (tasks.next()) |item| {
            const sibling = item.value_ptr;
            if ((sibling.thread_group orelse item.key_ptr.*) == task_pid and (sibling.forking or sibling.spawn != null))
                break :blk null;
        }
        const duplicate = linux.fcntl(display.fd, linux.F.DUPFD_CLOEXEC, 0);
        if (linux.errno(duplicate) != .SUCCESS) break :blk null;
        const rendezvous = memory_backing.Rendezvous.init() catch {
            _ = linux.close(@intCast(duplicate));
            break :blk null;
        };
        break :blk MachBackingMap{ .rendezvous = rendezvous, .backing = @intCast(duplicate), .offset = 0 };
    };
    state.backing_map = backing orelse {
        var reply: [96]u8 = undefined;
        const bytes = mach.framebufferMapReply(null, 0, &reply);
        return if (writeGuest(pid, message, bytes)) 0 else mach.invalid_data;
    };
    state.memory_call = .{
        .message = message,
        .size = size,
        .protection = 3,
        .maximum = 3,
        .inherit_on_fork = false,
        .framebuffer_connection = connection,
    };
    setArguments(regs, .{ linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0, 0, 0, 0 });
    host_number.* = @backingInt(linux.SYS.socket);
    return 0;
}

pub fn unmapFramebuffer(pid: linux.pid_t, regs: *Registers, state: *TraceState, task: *const TraceState, host_number: *i32, geometry: Framebuffer.Geometry, connection: u32, message: usize, sent: usize, capacity: usize) isize {
    var unmap_request: [60]u8 = undefined;
    if (sent != unmap_request.len or !readGuest(pid, message, &unmap_request) or
        unmap_request[3] & 0x80 == 0 or std.mem.readInt(u32, unmap_request[24..28], .little) != 1 or
        std.mem.readInt(u32, unmap_request[28..32], .little) != mach.task_port or
        std.mem.readInt(u32, unmap_request[48..52], .little) != 110) return mach.invalid_data;
    if (capacity < 44) return mach.receive_too_large;
    const address = std.mem.readInt(u64, unmap_request[52..60], .little);
    const size = geometry.byteLength();
    const end = MachMapping.endOf(address, size);
    for (task.mach_mappings.items) |mapping| {
        if (mapping.framebuffer_connection != connection or mapping.start != address or mapping.end != end) continue;
        state.removed_mapping = .{ .start = address, .end = end };
        state.framebuffer_unmap_message = message;
        setArguments(regs, .{ address, size, 0, 0, 0, 0 });
        host_number.* = @backingInt(linux.SYS.munmap);
        return 0;
    }
    var reply: [96]u8 = undefined;
    const bytes = mach.vmReply(2864, null, null, 1, &reply);
    return if (writeGuest(pid, message, bytes)) 0 else mach.invalid_data;
}
