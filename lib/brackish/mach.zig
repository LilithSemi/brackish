const std = @import("std");
const reply_port = 0x303;
const TaskUsage = @import("process.zig").TaskUsage;
const host_memory = @import("host_memory.zig");
const sysctl = @import("sysctl.zig");
const process = @import("process.zig");
const cpu = @import("cpu.zig");

pub const task_port = 0x103;
pub const host_port = 0x203;
pub const thread_port = 0x403;

pub const invalid_destination = 0x10000003;
pub const invalid_data = 0x10000002;
pub const receive_invalid_name = 0x10004002;
pub const receive_too_large = 0x10004004;
pub const receive_port_died = 0x10004009;
pub const receive_vm_space = 0x1000500c;
pub const receive_timed_out = 0x10004003;
pub const vm_read_overwrite_id = 4808;
pub const vm_remap_id = 4813;
pub const memory_entry_create_id = 4817;
pub const memory_entry_map_id = 4811;
pub const memory_port_base: u32 = 0x20000000;
pub const memory_port_limit: u32 = 0x40000000;
pub const port_type_send: u32 = 1 << 16;
pub const port_destroy_id = 3205;
pub const port_get_refs_id = 3207;
pub const port_peek_id = 3209;
pub const port_get_set_status_id = 3211;
pub const port_get_attributes_id = 3217;
pub const port_set_attributes_id = 3218;
pub const port_request_notification_id = 3213;
pub const port_extract_right_id = 3215;
pub const no_senders_notification = 0o106;
pub const port_destroyed_notification = 0o105;
pub const send_once_notification = 0o107;
pub const dead_name_notification = 0o110;
pub const port_deleted_notification = 0o101;
pub const send_possible_notification = 0o102;
// Darwin reserves the low byte for the name generation. Keep task-local
// indexes compact for clients that index dispatch tables by MACH_PORT_INDEX.
pub const local_port_base: u32 = 0x00010003;
pub const local_port_limit: u32 = 0x10000000;
pub const local_port_stride: u32 = 0x100;
pub const bootstrap_port = 0x903;

pub const special_port_slots = 4;

/// Slot in the task's extra special port table. Selectors 7, 9, 10 and 11 hold a port.
pub fn extraSpecialPort(selector: u32) ?usize {
    return switch (selector) {
        7 => 0,
        9 => 1,
        10 => 2,
        11 => 3,
        else => null,
    };
}

pub const Endpoint = struct { task: std.os.linux.pid_t, name: u32 };

pub const Sender = struct {
    pub const kernel: Sender = .{ .from_kernel = true };

    pid: std.os.linux.pid_t = 0,
    uid: u32 = 0,
    euid: u32 = 0,
    gid: u32 = 0,
    egid: u32 = 0,
    pid_version: u32 = 0,
    from_kernel: bool = false,

    pub fn current(pid: std.os.linux.pid_t) Sender {
        if (pid == 0) return .{};
        const linux = std.os.linux;
        return .{ .pid = pid, .uid = linux.getuid(), .euid = linux.geteuid(), .gid = linux.getgid(), .egid = linux.getegid() };
    }
};

pub const Trail = enum(u8) {
    minimal = 8,
    sequence = 12,
    sender = 20,
    audit = 52,
    context = 60,
    access = 68,

    pub fn requested(options: usize) ?Trail {
        if (options >> 28 & 15 != 0) return null;
        return switch (options >> 24 & 15) {
            0 => .minimal,
            1 => .sequence,
            2 => .sender,
            3 => .audit,
            4 => .context,
            7 => .access,
            else => null,
        };
    }

    pub fn write(self: Trail, bytes: []u8, sequence: u32, sender: Sender) usize {
        const size = @backingInt(self);
        @memset(bytes[0..size], 0);
        std.mem.writeInt(u32, bytes[4..8], size, .little);
        if (size >= 12) std.mem.writeInt(u32, bytes[8..12], sequence, .little);
        if (sender.from_kernel) {
            // XNU uses security token {0, 1} and an all-zero audit token.
            if (size >= 20) std.mem.writeInt(u32, bytes[16..20], 1, .little);
            return size;
        }
        if (size >= 20) {
            std.mem.writeInt(u32, bytes[12..16], sender.euid, .little);
            std.mem.writeInt(u32, bytes[16..20], sender.egid, .little);
        }
        if (size >= 52) {
            std.mem.writeInt(u32, bytes[20..24], std.math.maxInt(u32), .little); // no audit login identity
            const identity = [_]u32{ sender.euid, sender.egid, sender.uid, sender.gid, @intCast(sender.pid) };
            for (identity, 0..) |field, index| std.mem.writeInt(u32, bytes[24 + index * 4 ..][0..4], field, .little);
            std.mem.writeInt(u32, bytes[48..52], sender.pid_version, .little);
        }
        return size;
    }
};

test "kernel notifications carry XNU security and audit tokens" {
    var bytes: [52]u8 = undefined;
    try std.testing.expectEqual(bytes.len, Trail.audit.write(&bytes, 7, Sender.kernel));
    try std.testing.expectEqual(@as(u32, 7), std.mem.readInt(u32, bytes[8..12], .little));
    try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, bytes[12..16], .little));
    try std.testing.expectEqual(@as(u32, 1), std.mem.readInt(u32, bytes[16..20], .little));
    try std.testing.expectEqualSlices(u8, &@as([32]u8, @splat(0)), bytes[20..52]);
}

pub const MemoryRight = struct {
    fd: std.os.linux.fd_t,
    size: usize,
    offset: usize = 0,
    maximum: u32 = 3,
    fileport: bool = false,
};

pub const LocalMessage = struct {
    pub const payload_capacity = 64 * 1024;
    pub const complex_bit = 0x80000000;
    pub const port_descriptor_size = 12;
    pub const max_port_descriptors = 64;
    pub const PortDescriptor = union(enum) {
        empty: u8,
        port: struct { endpoint: Endpoint, send_once: bool },
        memory: MemoryRight,
        task: Endpoint,
        receive: ?*LocalPort,

        pub fn deinit(self: PortDescriptor, allocator: std.mem.Allocator) void {
            if (self == .memory) _ = std.os.linux.close(self.memory.fd);
            if (self == .receive) {
                if (self.receive) |port| {
                    port.discardMessages(allocator);
                    allocator.destroy(port);
                }
            }
        }
    };

    pub const OutOfLine = struct {
        bytes: []u8,
        descriptor_offset: usize,
        send_rights: ?[]?Endpoint = null,
        memory_rights: ?[]?MemoryRight = null,
        make_send: bool = false,
        move_send: bool = false,

        pub fn deinit(self: OutOfLine, allocator: std.mem.Allocator) void {
            allocator.free(self.bytes);
            if (self.send_rights) |rights| allocator.free(rights);
            if (self.memory_rights) |rights| {
                for (rights) |right| if (right) |memory| {
                    _ = std.os.linux.close(memory.fd);
                };
                allocator.free(rights);
            }
        }
    };

    id: u32,
    out_of_line: ?[]OutOfLine = null,
    reply_target: ?Endpoint,
    reply_disposition: u32,
    received_disposition: u32,
    sender: Sender = .{},
    payload: []u8,
    descriptors: ?[]PortDescriptor = null,
    /// A local port name that a kernel notification delivers as its remote port.
    remote_name: u32 = 0,
    /// The payload holds port descriptors that already have their final names.
    complex: bool = false,

    pub fn deinit(self: LocalMessage, allocator: std.mem.Allocator) void {
        allocator.free(self.payload);
        if (self.out_of_line) |regions| {
            for (regions) |region| region.deinit(allocator);
            allocator.free(regions);
        }
        if (self.descriptors) |descriptors| {
            for (descriptors) |descriptor| descriptor.deinit(allocator);
            allocator.free(descriptors);
        }
    }
};

pub const port_queue_limit_max = 1024;
pub const port_queue_limit_kernel = 65534;
pub const port_out_of_line_capacity = 16 * 1024 * 1024;

pub const GpuMatch = enum { all, agx, pci };

pub const LocalPort = struct {
    kind: enum { receive, set, dead, send, send_once, task, clock, iokit_main, iokit_iterator, framebuffer_service, gpu_service, gpu_device, gpu_connection, framebuffer_connection, framebuffer_presenter, usb_device, usb_interface, usb_device_connection, usb_interface_connection, usb_iterator } = .receive,
    refs: u16 = 0,
    iokit_iterator_entry: ?enum { framebuffer_service, gpu_service, gpu_device, iokit_main } = null,
    iokit_iterator_index: usize = 0,
    iokit_gpu_minor: ?u8 = null,
    iokit_gpu_match: ?GpuMatch = null,
    usb_key: u16 = 0,
    usb_interface: u8 = 0,
    usb_slot: u8 = 0,
    target: ?Endpoint = null,
    receive_identity: ?Endpoint = null,
    guard: ?u64 = null,
    queue_limit: u32 = 5,
    messages: []LocalMessage = &.{},
    message_head: usize = 0,
    message_count: usize = 0,
    out_of_line_bytes: usize = 0,
    receive_sequence: u32 = 0,
    timer: bool = false,
    deadline: ?u64 = null,
    timer_pending: bool = false,
    semaphore_count: ?u32 = null,
    semaphore_lifo: bool = false,
    make_send_count: u32 = 0,
    no_senders: ?struct { sync: u32, destination: Endpoint } = null,
    port_destroyed_notify: ?Endpoint = null,
    dead_name_notify: ?Endpoint = null,
    send_possible: enum { none, registered, armed } = .none,
    importance_receiver: bool = false,

    pub fn receiveIdentity(self: *const LocalPort, owner: Endpoint) Endpoint {
        return self.receive_identity orelse owner;
    }

    pub fn discardMessages(self: *LocalPort, allocator: std.mem.Allocator) void {
        for (0..self.message_count) |offset|
            self.messages[(self.message_head + offset) % self.messages.len].deinit(allocator);
        allocator.free(self.messages);
        self.messages = &.{};
        self.message_head = 0;
        self.message_count = 0;
        self.out_of_line_bytes = 0;
    }

    pub fn reserveMessage(self: *LocalPort, allocator: std.mem.Allocator) !void {
        if (self.message_count < self.messages.len) return;
        const capacity = @min(port_queue_limit_kernel, @max(4, self.messages.len * 2));
        if (capacity <= self.message_count) return error.QueueFull;
        const messages = try allocator.alloc(LocalMessage, capacity);
        for (messages[0..self.message_count], 0..) |*message, offset|
            message.* = self.messages[(self.message_head + offset) % self.messages.len];
        allocator.free(self.messages);
        self.messages = messages;
        self.message_head = 0;
    }

    pub fn portType(self: LocalPort) u32 {
        if (self.semaphore_count != null) return port_type_send;
        return switch (self.kind) {
            .receive => (1 << 17) | (if (self.refs != 0) port_type_send else 0),
            .set => 1 << 19,
            .send_once => 1 << 18,
            .dead => 1 << 20,
            .send, .task, .clock, .iokit_main, .iokit_iterator, .framebuffer_service, .gpu_service, .gpu_device, .gpu_connection, .framebuffer_connection, .framebuffer_presenter, .usb_device, .usb_interface, .usb_device_connection, .usb_interface_connection, .usb_iterator => port_type_send,
        };
    }

    pub fn references(self: LocalPort, right: u32) u32 {
        return switch (right) {
            0 => if (self.portType() & port_type_send != 0) self.refs else 0,
            1 => @intFromBool(self.kind == .receive),
            2 => @intFromBool(self.kind == .send_once),
            3 => @intFromBool(self.kind == .set),
            4 => if (self.kind == .dead) self.refs else 0,
            else => 0,
        };
    }
};

pub fn migReply(id: u32, size: usize, complex: bool, reply: []u8) []const u8 {
    @memset(reply, 0);
    std.mem.writeInt(u32, reply[0..4], (18 << 8) | @as(u32, if (complex) 0x80000000 else 0), .little);
    std.mem.writeInt(u32, reply[4..8], @intCast(size), .little);
    std.mem.writeInt(u32, reply[12..16], reply_port, .little);
    std.mem.writeInt(u32, reply[20..24], id + 100, .little);
    std.mem.writeInt(u32, reply[size + 4 ..][0..4], 8, .little);
    return reply[0 .. size + 8];
}

pub fn notificationReply(previous: u32, reply: *[96]u8) []const u8 {
    const bytes = migReply(port_request_notification_id, 40, true, reply);
    std.mem.writeInt(u32, reply[24..28], 1, .little);
    std.mem.writeInt(u32, reply[28..32], previous, .little);
    reply[38] = 18; // MACH_MSG_TYPE_PORT_SEND_ONCE
    return bytes;
}

pub fn portRefsReply(refs: ?u32, status: u32, reply: *[96]u8) []const u8 {
    const bytes = migReply(port_get_refs_id, if (refs != null) 40 else 36, false, reply);
    reply[28] = 1;
    std.mem.writeInt(u32, reply[32..36], status, .little);
    if (refs) |count| std.mem.writeInt(u32, reply[36..40], count, .little);
    return bytes;
}

pub fn portPeekReply(sequence: u32, size: u32, id: u32, trailer: Trail, sender: Sender, reply: *[112]u8) []const u8 {
    const trailer_size = @backingInt(trailer);
    const bytes = migReply(port_peek_id, 52 + @as(usize, trailer_size), false, reply);
    reply[28] = 1;
    std.mem.writeInt(u32, reply[36..40], sequence, .little);
    std.mem.writeInt(u32, reply[40..44], size, .little);
    std.mem.writeInt(u32, reply[44..48], id, .little);
    std.mem.writeInt(u32, reply[48..52], trailer_size, .little);
    _ = trailer.write(reply[52..], sequence, sender);
    return bytes;
}

pub fn vmReply(id: u32, output: ?u64, port: ?u32, status: u32, reply: *[96]u8) []const u8 {
    const bytes = migReply(id, if (port != null) 56 else if (output != null) 44 else 36, port != null, reply);
    if (port) |name| {
        std.mem.writeInt(u32, reply[24..28], 1, .little);
        std.mem.writeInt(u32, reply[28..32], name, .little);
        reply[38] = 17;
        reply[44] = 1;
        std.mem.writeInt(u64, reply[48..56], output.?, .little);
    } else {
        reply[28] = 1;
        std.mem.writeInt(u32, reply[32..36], status, .little);
        if (output) |value| std.mem.writeInt(u64, reply[36..44], value, .little);
    }
    return bytes;
}

pub const task_policy_set_id = 3420;
pub const task_policy_get_id = 3421;
pub const task_suppression_policy_count = 16;
pub const task_suppression_reply_size = 44 + task_suppression_policy_count * 4 + 8;

pub fn taskSuppressionReply(get_default: bool, reply: *[task_suppression_reply_size]u8) []const u8 {
    const message_size = task_suppression_reply_size - 8;
    const bytes = migReply(task_policy_get_id, message_size, false, reply);
    reply[28] = 1;
    std.mem.writeInt(u32, reply[36..40], task_suppression_policy_count, .little);
    std.mem.writeInt(u32, reply[message_size - 4 ..][0..4], @intFromBool(get_default), .little);
    return bytes;
}

pub fn taskCategoryReply(role: u32, get_default: bool, reply: *[96]u8) []const u8 {
    const bytes = migReply(task_policy_get_id, 48, false, reply);
    reply[28] = 1;
    std.mem.writeInt(u32, reply[36..40], 1, .little);
    std.mem.writeInt(u32, reply[40..44], role, .little);
    std.mem.writeInt(u32, reply[44..48], @intFromBool(get_default), .little);
    return bytes;
}

pub fn vmRemapReply(address: u64, protection: u32, maximum: u32, status: u32, reply: *[96]u8) []const u8 {
    if (status != 0) return vmReply(vm_remap_id, null, null, status, reply);
    const bytes = migReply(vm_remap_id, 52, false, reply);
    reply[28] = 1;
    std.mem.writeInt(u64, reply[36..44], address, .little);
    std.mem.writeInt(u32, reply[44..48], protection, .little);
    std.mem.writeInt(u32, reply[48..52], maximum, .little);
    return bytes;
}

test "memory entry reply carries a send right and rounded size" {
    var reply: [96]u8 = undefined;
    const bytes = vmReply(memory_entry_create_id, 32768, memory_port_base, 0, &reply);
    try std.testing.expectEqual(@as(usize, 64), bytes.len);
    try std.testing.expectEqual(@as(u32, 0x80001200), std.mem.readInt(u32, bytes[0..4], .little));
    try std.testing.expectEqual(@as(u32, 56), std.mem.readInt(u32, bytes[4..8], .little));
    try std.testing.expectEqual(@as(u32, 4917), std.mem.readInt(u32, bytes[20..24], .little));
    try std.testing.expectEqual(@as(u32, 1), std.mem.readInt(u32, bytes[24..28], .little));
    try std.testing.expectEqual(memory_port_base, std.mem.readInt(u32, bytes[28..32], .little));
    try std.testing.expectEqualSlices(u8, &.{ 17, 0 }, bytes[38..40]);
    try std.testing.expectEqual(@as(u64, 32768), std.mem.readInt(u64, bytes[48..56], .little));
    try std.testing.expectEqual(@as(u32, 8), std.mem.readInt(u32, bytes[60..64], .little));
}

pub const vm_region_64_id = 4816;
pub const vm_region_basic_info_64 = 9;
pub const vm_region_top_info = 12;

pub fn vmRegion64Reply(region: @import("process.zig").Mapping, flavor: u32, reply: *[112]u8) []const u8 {
    const info_count: u32 = if (flavor == vm_region_top_info) 5 else 9;
    const bytes = migReply(vm_region_64_id, 68 + info_count * 4, true, reply);
    std.mem.writeInt(u32, reply[24..28], 1, .little);
    reply[38] = 17; // Null memory-object send right
    reply[44] = 1; // NDR little endian
    std.mem.writeInt(u64, reply[48..56], region.start, .little);
    std.mem.writeInt(u64, reply[56..64], region.end - region.start, .little);
    std.mem.writeInt(u32, reply[64..68], info_count, .little);
    if (flavor == vm_region_top_info) {
        const page_kib = std.heap.pageSize() / 1024;
        // Linux doesn't expose Mach VM object IDs or reference counts.
        std.mem.writeInt(u32, reply[76..80], @intCast(@min(region.private_resident_kib / page_kib, std.math.maxInt(u32))), .little);
        std.mem.writeInt(u32, reply[80..84], @intCast(@min(region.shared_resident_kib / page_kib, std.math.maxInt(u32))), .little);
        reply[84] = if (region.shared) 4 else if (region.shared_resident_kib != 0) 1 else 2; // SM_SHARED, SM_COW, SM_PRIVATE
        return bytes;
    }
    std.mem.writeInt(u32, reply[68..72], region.protection, .little);
    std.mem.writeInt(u32, reply[72..76], region.max_protection, .little);
    std.mem.writeInt(u32, reply[76..80], if (region.shared) 0 else 1, .little);
    std.mem.writeInt(u32, reply[80..84], @intFromBool(region.shared), .little);
    std.mem.writeInt(u64, reply[88..96], region.offset, .little);
    return bytes;
}

pub const task_read_prefix: u32 = 0x40000000;
pub const host_statistics64_id = 219;
pub const host_statistics64_reply_size = 40 + @sizeOf(host_memory.VmStatistics) + 8;

pub const host_kernel_version_id = 201;
pub const host_processor_info_id = 204;
pub const host_special_port_id = 412;
pub const host_processors_id = 407;
pub const processor_info_id = 3002;
pub const host_priv_port = 0x803;
pub const processor_port_base: u32 = 0x10000000;
pub const ProcessorInfo = [5]u32;

pub fn processorBasicInfo(index: u32) ProcessorInfo {
    return .{ @bitCast(sysctl.cpu_type), @bitCast(sysctl.cpu_subtype), 1, index, @intFromBool(index == 0) };
}

pub fn hostProcessorsReply(count: u32, reply: *[96]u8) []const u8 {
    return outOfLinePortsReply(host_processors_id, count, reply);
}

pub const task_threads_id = 3402;
pub const task_set_exception_ports_id = 3413;
pub const task_get_exception_ports_id = 3414;
pub const exception_mask_valid: u32 = 0x3ffe;

pub const ExceptionPortMetadata = struct {
    behavior: u32 = 0,
    flavor: u32 = 0,
};

pub const exception_type_count = 14;
pub const exception_ports_reply_capacity = 424 + 12 * exception_type_count + 8;

pub fn exceptionPortsReply(mask: u32, actions: *const [exception_type_count]ExceptionPortMetadata, reply: *[exception_ports_reply_capacity]u8) []const u8 {
    var groups: [exception_type_count]ExceptionPortMetadata = undefined;
    var masks: [exception_type_count]u32 = undefined;
    var count: usize = 0;
    for (actions, 0..) |action, i| {
        const bit = @as(u32, 1) << @intCast(i);
        if (mask & bit == 0) continue;
        const group = for (groups[0..count], 0..) |existing, j| {
            if (existing.behavior == action.behavior and existing.flavor == action.flavor) break j;
        } else count;
        if (group == count) {
            groups[group] = action;
            masks[group] = 0;
            count += 1;
        }
        masks[group] |= bit;
    }

    // MIG uses 32 fixed port descriptors before the variable-length arrays.
    const bytes = migReply(task_get_exception_ports_id, 424 + 12 * count, true, reply);
    std.mem.writeInt(u32, reply[24..28], 32, .little);
    for (0..32) |i| reply[38 + 12 * i] = 17; // MOVE_SEND, including null descriptors.
    reply[416] = 1; // Little-endian NDR.
    std.mem.writeInt(u32, reply[420..424], @intCast(count), .little);
    for (groups[0..count], masks[0..count], 0..) |group, group_mask, i| {
        std.mem.writeInt(u32, reply[424 + i * 4 ..][0..4], group_mask, .little);
        std.mem.writeInt(u32, reply[424 + (count + i) * 4 ..][0..4], group.behavior, .little);
        std.mem.writeInt(u32, reply[424 + (2 * count + i) * 4 ..][0..4], group.flavor, .little);
    }
    return bytes;
}

pub fn outOfLinePortsReply(id: u32, count: u32, reply: *[96]u8) []const u8 {
    _ = portReply(id, 0, reply);
    const size = 56;
    std.mem.writeInt(u32, reply[4..8], size, .little);
    reply[38] = 17; // MOVE_SEND.
    reply[39] = 2; // MACH_MSG_OOL_PORTS_DESCRIPTOR.
    std.mem.writeInt(u32, reply[40..44], count, .little);
    reply[44..52].* = .{ 0, 0, 0, 0, 1, 0, 0, 0 }; // Little-endian NDR.
    std.mem.writeInt(u32, reply[52..56], count, .little);
    std.mem.writeInt(u32, reply[size + 4 ..][0..4], 8, .little);
    return reply[0 .. size + 8];
}

pub fn portSetStatusReply(count: u32, reply: *[96]u8) []const u8 {
    const bytes = migReply(port_get_set_status_id, 56, true, reply);
    std.mem.writeInt(u32, reply[24..28], 1, .little);
    reply[37] = 1; // MACH_MSG_VIRTUAL_COPY.
    reply[39] = 1; // MACH_MSG_OOL_DESCRIPTOR.
    std.mem.writeInt(u32, reply[40..44], count * @sizeOf(u32), .little);
    reply[44..52].* = .{ 0, 0, 0, 0, 1, 0, 0, 0 };
    std.mem.writeInt(u32, reply[52..56], count, .little);
    return bytes;
}

pub fn portReceiveStatusReply(info: [10]u32, reply: *[96]u8) []const u8 {
    const bytes = migReply(port_get_attributes_id, 80, false, reply);
    reply[28] = 1; // Little-endian NDR.
    std.mem.writeInt(u32, reply[36..40], info.len, .little);
    for (info, 0..) |word, index| {
        std.mem.writeInt(u32, reply[40 + index * 4 ..][0..4], word, .little);
    }
    return bytes;
}

pub fn processorInfoReply(index: u32, reply: *[96]u8) []const u8 {
    _ = portReply(processor_info_id, host_port, reply);
    const info = processorBasicInfo(index);
    const size = 52 + @sizeOf(ProcessorInfo);
    std.mem.writeInt(u32, reply[4..8], size, .little);
    reply[44] = 1;
    std.mem.writeInt(u32, reply[48..52], info.len, .little);
    @memcpy(reply[52..size], std.mem.asBytes(&info));
    std.mem.writeInt(u32, reply[size + 4 ..][0..4], 8, .little);
    return reply[0 .. size + 8];
}

pub fn hostProcessorInfoReply(count: u32, reply: *[96]u8) []const u8 {
    const supported = count != 0;
    const size: usize = if (supported) 60 else 36;
    @memset(reply, 0);
    const complex: u32 = if (supported) 0x80000000 else 0;
    std.mem.writeInt(u32, reply[0..4], complex | (18 << 8), .little);
    std.mem.writeInt(u32, reply[4..8], @intCast(size), .little);
    std.mem.writeInt(u32, reply[12..16], reply_port, .little);
    std.mem.writeInt(u32, reply[20..24], host_processor_info_id + 100, .little);
    if (supported) {
        std.mem.writeInt(u32, reply[24..28], 1, .little); // Descriptor count.
        reply[37] = 1; // MACH_MSG_VIRTUAL_COPY.
        reply[39] = 1; // MACH_MSG_OOL_DESCRIPTOR.
        std.mem.writeInt(u32, reply[40..44], count * @sizeOf(ProcessorInfo), .little);
        reply[48] = 1;
        std.mem.writeInt(u32, reply[52..56], count, .little);
        std.mem.writeInt(u32, reply[56..60], count * @typeInfo(ProcessorInfo).array.len, .little);
    } else {
        reply[28] = 1;
        std.mem.writeInt(u32, reply[32..36], 4, .little);
    }
    std.mem.writeInt(u32, reply[size + 4 ..][0..4], 8, .little);
    return reply[0 .. size + 8];
}

pub fn hostKernelVersionReply(reply: *[96]u8) []const u8 {
    const version = sysctl.kernel_version ++ "\x00";
    const size = 44 + std.mem.alignForward(usize, version.len, 4);
    @memset(reply, 0);
    std.mem.writeInt(u32, reply[0..4], 18 << 8, .little);
    std.mem.writeInt(u32, reply[4..8], @intCast(size), .little);
    std.mem.writeInt(u32, reply[12..16], reply_port, .little);
    std.mem.writeInt(u32, reply[20..24], host_kernel_version_id + 100, .little);
    reply[28] = 1;
    // MIG encodes a variable-length C string with an offset and a byte count.
    std.mem.writeInt(u32, reply[40..44], version.len, .little);
    @memcpy(reply[44..][0..version.len], version);
    std.mem.writeInt(u32, reply[size + 4 ..][0..4], 8, .little);
    return reply[0 .. size + 8];
}

pub fn hostStatistics64Reply(request: *const [40]u8, reply: *[host_statistics64_reply_size]u8) []const u8 {
    const flavor = std.mem.readInt(u32, request[32..36], .little);
    const limit = std.mem.readInt(u32, request[36..40], .little);
    const versions = comptime [_]usize{
        @sizeOf(host_memory.VmStatistics),
        @offsetOf(host_memory.VmStatistics, "tag_storage"),
        @offsetOf(host_memory.VmStatistics, "swapped"),
        @offsetOf(host_memory.VmStatistics, "decompressions"),
    };
    var data_size: usize = 0;
    for (versions) |version| {
        if (version / 4 <= limit) {
            data_size = version;
            break;
        }
    }
    const stats = if (flavor == 4 and data_size != 0) host_memory.vmStatistics() else null;
    const size = if (stats != null) 40 + data_size else 36;
    @memset(reply, 0);
    std.mem.writeInt(u32, reply[0..4], 18 << 8, .little);
    std.mem.writeInt(u32, reply[4..8], @intCast(size), .little);
    std.mem.writeInt(u32, reply[12..16], reply_port, .little);
    std.mem.writeInt(u32, reply[20..24], host_statistics64_id + 100, .little);
    reply[28] = 1;
    if (stats) |value| {
        std.mem.writeInt(u32, reply[36..40], @intCast(data_size / 4), .little);
        @memcpy(reply[40..size], std.mem.asBytes(&value)[0..data_size]);
    } else {
        std.mem.writeInt(u32, reply[32..36], if (flavor != 4 or data_size == 0) 4 else 5, .little);
    }
    std.mem.writeInt(u32, reply[size + 4 ..][0..4], 8, .little);
    return reply[0 .. size + 8];
}

pub fn taskAuditTokenReply(token: [8]u32, reply: *[96]u8) []const u8 {
    const bytes = migReply(3405, 72, false, reply);
    reply[28] = 1;
    std.mem.writeInt(u32, reply[36..40], token.len, .little);
    for (token, 0..) |value, index|
        std.mem.writeInt(u32, reply[40 + index * 4 ..][0..4], value, .little);
    return bytes;
}

pub fn taskInfoReply(request: *const [40]u8, usage: TaskUsage, reply: *[96]u8) []const u8 {
    const flavor = std.mem.readInt(u32, request[32..36], .little);
    const limit = std.mem.readInt(u32, request[36..40], .little);
    const count: u32 = switch (flavor) {
        3 => 4, // TASK_THREAD_TIMES_INFO
        5, 18 => 10, // TASK_BASIC_INFO_64 and TASK_BASIC_INFO_64_2
        else => 0,
    };
    const success = count != 0 and count <= limit;
    const size: u32 = if (success) 40 + count * 4 else 36;
    @memset(reply, 0);
    std.mem.writeInt(u32, reply[0..4], 18 << 8, .little);
    std.mem.writeInt(u32, reply[4..8], size, .little);
    std.mem.writeInt(u32, reply[12..16], reply_port, .little);
    std.mem.writeInt(u32, reply[20..24], 3505, .little);
    reply[28] = 1;
    std.mem.writeInt(u32, reply[32..36], if (success) 0 else 4, .little);
    if (success) {
        std.mem.writeInt(u32, reply[36..40], count, .little);
        if (flavor == 3) {
            std.mem.writeInt(u32, reply[40..44], @truncate(usage.user_us / std.time.us_per_s), .little);
            std.mem.writeInt(u32, reply[44..48], @intCast(usage.user_us % std.time.us_per_s), .little);
            std.mem.writeInt(u32, reply[48..52], @truncate(usage.system_us / std.time.us_per_s), .little);
            std.mem.writeInt(u32, reply[52..56], @intCast(usage.system_us % std.time.us_per_s), .little);
        } else {
            std.mem.writeInt(u64, reply[44..52], usage.virtual_bytes, .little);
            std.mem.writeInt(u64, reply[52..60], usage.resident_bytes, .little);
        }
    }
    std.mem.writeInt(u32, reply[size + 4 ..][0..4], 8, .little);
    return reply[0 .. size + 8];
}

pub fn hostInfoReply(request: *const [40]u8, topology: cpu.Topology, reply: *[96]u8) []const u8 {
    const flavor = std.mem.readInt(u32, request[32..36], .little);
    const limit = std.mem.readInt(u32, request[36..40], .little);
    var storage: sysctl.Storage = undefined;
    const memory = if (flavor == 1)
        if (sysctl.numeric(.{ 6, 24 }, topology, &storage)) |bytes| std.mem.readInt(u64, bytes[0..8], .little) else 0
    else
        0;
    const values: []const u32 = switch (flavor) {
        1 => &.{ topology.logical, topology.logical, @intCast(@min(memory, std.math.maxInt(i32))), @bitCast(sysctl.cpu_type), @bitCast(sysctl.cpu_subtype), 0, topology.physical, topology.physical, topology.logical, topology.logical, @truncate(memory), @truncate(memory >> 32) },
        5 => &.{ 80, 80, 64, 31, 0, 0, 0, 79 },
        else => &.{},
    };
    const success = values.len != 0 and limit >= values.len;
    const size: u32 = if (success) @intCast(40 + values.len * 4) else 36;
    @memset(reply, 0);
    std.mem.writeInt(u32, reply[0..4], 18 << 8, .little); // Received send-once disposition.
    std.mem.writeInt(u32, reply[4..8], size, .little);
    std.mem.writeInt(u32, reply[12..16], reply_port, .little);
    std.mem.writeInt(u32, reply[20..24], 300, .little); // MIG reply ID = request ID + 100.
    reply[28] = 1; // Little-endian NDR integer representation.
    std.mem.writeInt(u32, reply[32..36], if (success) 0 else 5, .little);
    if (success) {
        std.mem.writeInt(u32, reply[36..40], @intCast(values.len), .little);
        for (values, 0..) |value, i| std.mem.writeInt(u32, reply[40 + 4 * i ..][0..4], value, .little);
    }
    std.mem.writeInt(u32, reply[size + 4 ..][0..4], 8, .little);
    return reply[0 .. size + 8];
}

pub const processor_set_port = 0x703;
pub const processor_set_default_id = 213;
pub const processor_set_statistics_id = 4000;
pub const processor_set_info_id = 4009;

pub fn processorSetReply(id: u32, request: *const [40]u8, session: std.os.linux.pid_t, topology: cpu.Topology, reply: *[96]u8) []const u8 {
    const flavor = std.mem.readInt(u32, request[32..36], .little);
    const limit = std.mem.readInt(u32, request[36..40], .little);
    if (id == processor_set_info_id and flavor == 5 and limit >= 2) {
        _ = portReply(id, host_port, reply);
        const size = 60;
        std.mem.writeInt(u32, reply[4..8], size, .little);
        reply[44] = 1;
        std.mem.writeInt(u32, reply[48..52], 2, .little);
        std.mem.writeInt(u32, reply[52..56], topology.logical, .little);
        std.mem.writeInt(u32, reply[56..60], 1, .little); // POLICY_TIMESHARE.
        std.mem.writeInt(u32, reply[size + 4 ..][0..4], 8, .little);
        return reply[0 .. size + 8];
    }

    const success = id == processor_set_statistics_id and flavor == 4 and limit >= 4;
    const size: usize = if (success) 56 else 36;
    @memset(reply, 0);
    std.mem.writeInt(u32, reply[0..4], 18 << 8, .little);
    std.mem.writeInt(u32, reply[4..8], @intCast(size), .little);
    std.mem.writeInt(u32, reply[12..16], reply_port, .little);
    std.mem.writeInt(u32, reply[20..24], id + 100, .little);
    reply[28] = 1;
    if (success) {
        var entries: [256]process.Entry = undefined;
        const tasks = process.snapshot(session, 0, 0, &entries);
        var threads: u32 = 0;
        for (entries[0..tasks]) |entry| threads +|= entry.threads;
        const load = if (sysctl.loadAverages()) |values| values[0] else 0;
        std.mem.writeInt(u32, reply[36..40], 4, .little);
        std.mem.writeInt(u32, reply[40..44], @intCast(tasks), .little);
        std.mem.writeInt(u32, reply[44..48], threads, .little);
        std.mem.writeInt(u32, reply[48..52], load, .little);
    } else {
        std.mem.writeInt(u32, reply[32..36], 4, .little);
    }
    std.mem.writeInt(u32, reply[size + 4 ..][0..4], 8, .little);
    return reply[0 .. size + 8];
}

pub const iokit_matching_request_max = 40 + 512;

/// Return the serialized matching dictionary without its terminator or padding.
pub fn iokitMatchingPayload(request: []const u8) ?[]const u8 {
    if (request.len < 44 or request.len > iokit_matching_request_max) return null;
    if (std.mem.readInt(u32, request[32..36], .little) != 0) return null;
    const count = std.mem.readInt(u32, request[36..40], .little);
    if (count == 0 or count > 512 or request.len != 40 + std.mem.alignForward(usize, count, 4)) return null;
    if (request[39 + count] != 0) return null;
    return request[40 .. 39 + count];
}

pub const framebuffer_method_request_max = 108;
pub const framebuffer_method_reply_max = 232;
pub const framebuffer_presenter_type = 0x70647066; // 'pdpf'

pub const FramebufferPresenterRequest = union(enum) {
    info,
    flip: u1,
    export_fileport: u1,
    acquire: u1,
    cancel: u1,
    unsupported,
};

pub fn framebufferPresenterRequest(message: []const u8) ?FramebufferPresenterRequest {
    if (message.len < 84 or message[3] & 0x80 != 0) return null;
    const selector = std.mem.readInt(u32, message[32..36], .little);
    const input_count = std.mem.readInt(u32, message[36..40], .little);
    if (input_count > 1 or message.len != 84 + @as(usize, input_count) * 8) return null;
    const tail = message[40 + @as(usize, input_count) * 8 ..];
    if (!std.mem.allEqual(u8, tail[0..24], 0) or !std.mem.allEqual(u8, tail[28..44], 0))
        return null;
    const output_count = std.mem.readInt(u32, tail[24..28], .little);
    return switch (selector) {
        0 => if (input_count == 0 and output_count >= 4) .info else null,
        1, 3, 4, 5 => if (input_count == 1 and output_count >= @as(u32, if (selector == 1) 2 else if (selector == 3) 1 else 0)) blk: {
            const index = std.mem.readInt(u64, message[40..48], .little);
            if (index > 1) break :blk null;
            break :blk switch (selector) {
                1 => .{ .flip = @intCast(index) },
                3 => .{ .export_fileport = @intCast(index) },
                4 => .{ .acquire = @intCast(index) },
                5 => .{ .cancel = @intCast(index) },
                else => unreachable,
            };
        } else null,
        else => .unsupported,
    };
}

pub fn framebufferPresenterScalars(values: []const u64, reply: *[96]u8) []const u8 {
    std.debug.assert(values.len <= 4);
    const bytes = migReply(2865, 52 + values.len * 8, false, reply);
    reply[28] = 1;
    std.mem.writeInt(u32, reply[40..44], @intCast(values.len), .little);
    for (values, 0..) |value, i|
        std.mem.writeInt(u64, reply[44 + i * 8 ..][0..8], value, .little);
    return bytes;
}

test "framebuffer presenter accepts info and a bounded fileport slot" {
    var message: [92]u8 = @splat(0);
    std.mem.writeInt(u32, message[64..68], 4, .little);
    try std.testing.expect(framebufferPresenterRequest(message[0..84]).? == .info);

    @memset(&message, 0);
    std.mem.writeInt(u32, message[32..36], 3, .little);
    std.mem.writeInt(u32, message[36..40], 1, .little);
    std.mem.writeInt(u32, message[72..76], 1, .little);
    std.mem.writeInt(u64, message[40..48], 1, .little);
    try std.testing.expectEqual(@as(u1, 1), framebufferPresenterRequest(&message).?.export_fileport);
    std.mem.writeInt(u64, message[40..48], 2, .little);
    try std.testing.expect(framebufferPresenterRequest(&message) == null);

    var reply: [96]u8 = undefined;
    const bytes = framebufferPresenterScalars(&.{ 744, 898, 3008, 2 }, &reply);
    try std.testing.expectEqual(@as(usize, 92), bytes.len);
    try std.testing.expectEqual(@as(u32, 4), std.mem.readInt(u32, bytes[40..44], .little));
    try std.testing.expectEqual(@as(u64, 3008), std.mem.readInt(u64, bytes[60..68], .little));
}

pub fn framebufferMethodReply(message: []const u8, geometry: @import("Framebuffer.zig").Geometry, presented: *bool, reply: *[framebuffer_method_reply_max]u8) ?[]const u8 {
    const Framebuffer = @import("Framebuffer.zig");
    const id = 2865;
    if (message.len < 84 or message[3] & 0x80 != 0) return null;
    const selector = std.mem.readInt(u32, message[32..36], .little);
    const scalar_count = std.mem.readInt(u32, message[36..40], .little);
    if (scalar_count > 3) return null;
    const inline_offset = 40 + @as(usize, scalar_count) * 8;
    if (message.len < inline_offset + 44) return null;
    const inline_size = std.mem.readInt(u32, message[inline_offset..][0..4], .little);
    if (inline_size != @as(u32, if (selector == 11) 16 else 0) or
        message.len != inline_offset + 44 + inline_size) return null;
    const tail = message[inline_offset + 4 + inline_size ..];
    for (&[_]usize{ 0, 8, 24, 32 }) |offset| {
        if (std.mem.readInt(u64, tail[offset..][0..8], .little) != 0) return null;
    }
    const inline_capacity = std.mem.readInt(u32, tail[16..20], .little);
    const scalar_capacity = std.mem.readInt(u32, tail[20..24], .little);

    const mode: u64 = 1;
    const depth: u64 = 0;
    const pixel_information = Framebuffer.PixelInformation.init(geometry);
    const mode_id: u32 = mode;
    const mode_is_valid = scalar_count >= 2 and
        std.mem.readInt(u64, message[40..48], .little) == mode and
        std.mem.readInt(u64, message[48..56], .little) == depth;
    const unsupported = 0xe00002c7;
    const inline_output: []const u8 = switch (selector) {
        1 => if (scalar_count == 3 and mode_is_valid and std.mem.readInt(u64, message[56..64], .little) == 0)
            std.mem.asBytes(&pixel_information)
        else
            return vmReply(id, null, null, unsupported, reply[0..96]),
        2, 4, 6, 11 => &.{},
        7 => std.mem.asBytes(&mode_id),
        else => return vmReply(id, null, null, unsupported, reply[0..96]),
    };
    if ((selector == 4 and (scalar_count != 2 or !mode_is_valid)) or
        (selector != 1 and selector != 4 and scalar_count != 0) or
        inline_output.len > inline_capacity)
        return vmReply(id, null, null, unsupported, reply[0..96]);
    const scalar_output: []const u64 = switch (selector) {
        2 => &.{ mode, depth },
        6 => &.{1},
        else => &.{},
    };
    if (scalar_output.len > scalar_capacity)
        return vmReply(id, null, null, unsupported, reply[0..96]);

    const scalar_offset = 40 + std.mem.alignForward(usize, inline_output.len, 4);
    const size = scalar_offset + 4 + scalar_output.len * 8 + 8;
    const bytes = migReply(id, size, false, reply);
    reply[28] = 1;
    std.mem.writeInt(u32, reply[36..40], @intCast(inline_output.len), .little);
    @memcpy(reply[40..][0..inline_output.len], inline_output);
    std.mem.writeInt(u32, reply[scalar_offset..][0..4], @intCast(scalar_output.len), .little);
    for (scalar_output, 0..) |value, index|
        std.mem.writeInt(u64, reply[scalar_offset + 4 + index * 8 ..][0..8], value, .little);
    presented.* = selector == 11;
    return bytes;
}

pub const gpu_registry_id: u64 = 0x100000001;
/// An XML property value in a bounded buffer. The length counts the closing NUL.
pub const IOKitProperty = struct {
    pub const capacity = 3072;

    bytes: [capacity]u8 = undefined,
    len: u32 = 0,

    pub fn data(property: *const IOKitProperty) []const u8 {
        return property.bytes[0..property.len];
    }

    pub fn append(property: *IOKitProperty, text: []const u8) bool {
        if (property.len + text.len > capacity) return false;
        @memcpy(property.bytes[property.len..][0..text.len], text);
        property.len += @intCast(text.len);
        return true;
    }

    /// An OSData value of four little-endian bytes, the form of vendor-id.
    pub fn numeric(value: u32) IOKitProperty {
        var property: IOKitProperty = .{};
        var raw: [4]u8 = undefined;
        std.mem.writeInt(u32, &raw, value, .little);
        var text: [8]u8 = undefined;
        _ = std.base64.standard.Encoder.encode(&text, &raw);
        _ = property.append("<data>") and property.append(&text) and property.append("</data>\x00");
        return property;
    }

    /// An OSString value.
    pub fn string(text: []const u8) ?IOKitProperty {
        var property: IOKitProperty = .{};
        if (!(property.append("<string>") and property.append(text) and property.append("</string>\x00"))) return null;
        return property;
    }

    /// An OSDictionary that maps each key to a string.
    pub fn dictionary(pairs: []const [2][]const u8) ?IOKitProperty {
        var property: IOKitProperty = .{};
        if (!property.append("<dict>")) return null;
        for (pairs) |pair| {
            if (!(property.append("<key>") and property.append(pair[0]) and property.append("</key><string>") and
                property.append(pair[1]) and property.append("</string>"))) return null;
        }
        if (!property.append("</dict>\x00")) return null;
        return property;
    }
};

pub fn iokitPropertyReply(id: u32, length: u32, reply: *[96]u8) []const u8 {
    const bytes = migReply(id, 56, true, reply);
    std.mem.writeInt(u32, reply[24..28], 1, .little);
    reply[39] = 1; // MACH_MSG_OOL_DESCRIPTOR
    std.mem.writeInt(u32, reply[40..44], length, .little);
    reply[48] = 1;
    std.mem.writeInt(u32, reply[52..56], length, .little);
    return bytes;
}

test "string and dictionary properties end with a NUL" {
    const text = IOKitProperty.string("AGX").?;
    try std.testing.expectEqualStrings("<string>AGX</string>\x00", text.data());
    const pairs = IOKitProperty.dictionary(&.{.{ "IOName", "GFX0" }}).?;
    try std.testing.expectEqualStrings("<dict><key>IOName</key><string>GFX0</string></dict>\x00", pairs.data());
    try std.testing.expectEqualStrings("<data>axAAAA==</data>\x00", IOKitProperty.numeric(0x106b).data());
}

pub fn iokitRegistryIDReply(id: u32, registry_id: u64, reply: *[96]u8) []const u8 {
    const bytes = migReply(id, 44, false, reply);
    reply[28] = 1;
    std.mem.writeInt(u64, reply[36..44], registry_id, .little);
    return bytes;
}

pub fn iokitClassReply(name: []const u8, reply: *[96]u8) []const u8 {
    const count = name.len + 1;
    const bytes = migReply(2800, 44 + std.mem.alignForward(usize, count, 4), false, reply);
    reply[28] = 1;
    std.mem.writeInt(u32, reply[40..44], @intCast(count), .little);
    @memcpy(reply[44..][0..name.len], name);
    return bytes;
}

pub fn iokitConformanceReply(conforms: bool, reply: *[96]u8) []const u8 {
    const bytes = migReply(2801, 40, false, reply);
    reply[28] = 1;
    std.mem.writeInt(u32, reply[36..40], @intFromBool(conforms), .little);
    return bytes;
}

pub fn framebufferMapReply(address: ?usize, size: usize, reply: *[96]u8) []const u8 {
    const mapped = address orelse return vmReply(2863, null, null, 3, reply);
    const bytes = migReply(2863, 52, false, reply);
    reply[28] = 1;
    std.mem.writeInt(u64, reply[36..44], mapped, .little);
    std.mem.writeInt(u64, reply[44..52], size, .little);
    return bytes;
}

// PureDarwin render-node connection type and fileport method.
pub const gpu_render_connection_type = 0x5044524d;

pub fn gpuFileportRequest(message: []const u8) bool {
    if (message.len != 84 or message[3] & 0x80 != 0) return false;
    if (std.mem.readInt(u32, message[32..36], .little) != 0) return false;
    if (std.mem.readInt(u32, message[64..68], .little) != 1) return false;
    return std.mem.allEqual(u8, message[36..64], 0) and std.mem.allEqual(u8, message[68..84], 0);
}

pub fn gpuFileportReply(port: u32, reply: *[96]u8) []const u8 {
    const bytes = migReply(2865, 60, false, reply);
    reply[28] = 1;
    std.mem.writeInt(u32, reply[40..44], 1, .little);
    std.mem.writeInt(u64, reply[44..52], port, .little);
    return bytes;
}

pub fn iokitOpenReply(port: u32, reply: *[96]u8) []const u8 {
    const bytes = migReply(2862, 52, true, reply);
    std.mem.writeInt(u32, reply[24..28], 1, .little);
    std.mem.writeInt(u32, reply[28..32], port, .little);
    reply[38] = 17;
    reply[44] = 1;
    return bytes;
}

pub fn portReply(id: u32, port: u32, reply: *[96]u8) []const u8 {
    @memset(reply, 0);
    const size = 40;
    std.mem.writeInt(u32, reply[0..4], 0x80000000 | (18 << 8), .little);
    std.mem.writeInt(u32, reply[4..8], size, .little);
    std.mem.writeInt(u32, reply[12..16], reply_port, .little);
    std.mem.writeInt(u32, reply[20..24], id + 100, .little);
    std.mem.writeInt(u32, reply[24..28], 1, .little);
    std.mem.writeInt(u32, reply[28..32], port, .little);
    reply[38] = 17; // MOVE_SEND port descriptor.
    std.mem.writeInt(u32, reply[size + 4 ..][0..4], 8, .little);
    return reply[0 .. size + 8];
}

pub fn registeredPortsReply(ports: [3]u32, reply: *[96]u8) []const u8 {
    const bytes = migReply(3404, 64, true, reply);
    std.mem.writeInt(u32, reply[24..28], ports.len, .little);
    for (ports, 0..) |name, index| {
        const offset = 28 + index * LocalMessage.port_descriptor_size;
        std.mem.writeInt(u32, reply[offset..][0..4], name, .little);
        reply[offset + 10] = 17; // MOVE_SEND.
    }
    return bytes;
}

pub fn bootstrapReply(id: u32, port: u32, task: std.os.linux.pid_t, system_service: bool, reply: *[96]u8) []const u8 {
    if (id == 402) {
        const bytes = migReply(id, 64, true, reply);
        reply[24] = 1;
        std.mem.writeInt(u32, reply[28..32], port, .little);
        reply[38] = 16; // MOVE_RECEIVE
        reply[44] = 1; // NDR encoding
        return bytes;
    }
    _ = portReply(id, port, reply);
    const trailer = reply[40..];
    const length = Trail.audit.write(trailer, 0, Sender.current(task));
    if (system_service) {
        // libbootstrap checks the reply's effective UID on privileged lookups.
        std.mem.writeInt(u32, trailer[12..16], 0, .little);
        std.mem.writeInt(u32, trailer[24..28], 0, .little);
    }
    return reply[0 .. 40 + length];
}

pub fn clockTimeReply(reply: *[96]u8) ?[]const u8 {
    const linux = std.os.linux;
    var now: linux.timespec = undefined;
    if (linux.errno(linux.clock_gettime(.MONOTONIC, &now)) != .SUCCESS) return null;
    @memset(reply, 0);
    const size = 44;
    std.mem.writeInt(u32, reply[0..4], 18 << 8, .little);
    std.mem.writeInt(u32, reply[4..8], size, .little);
    std.mem.writeInt(u32, reply[12..16], reply_port, .little);
    std.mem.writeInt(u32, reply[20..24], 1100, .little);
    reply[28] = 1;
    std.mem.writeInt(u32, reply[36..40], @truncate(@as(u64, @intCast(now.sec))), .little);
    std.mem.writeInt(u32, reply[40..44], @intCast(now.nsec), .little);
    std.mem.writeInt(u32, reply[size + 4 ..][0..4], 8, .little);
    return reply[0 .. size + 8];
}
