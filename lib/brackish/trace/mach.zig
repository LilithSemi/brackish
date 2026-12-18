//! Handle Mach messages, ports, port notifications and Mach memory for the guest.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const arm = builtin.cpu.arch == .aarch64;
const SecretService = @import("../SecretService.zig");
const keychain_message = @import("../keychain_message.zig");
const KeychainCall = keychain_message.Call;
const filesystem = @import("../filesystem.zig");
const mach = @import("../mach.zig");
const Framebuffer = @import("../Framebuffer.zig");
const memory_backing = @import("../MachMemoryBacking.zig");
const guest_process = @import("../process.zig");
const cpu = @import("../cpu.zig");
const sysctl = @import("../sysctl.zig");
const trace = @import("../trace.zig");
const exception_message = @import("exception_message.zig");
const trace_bootstrap_session = @import("bootstrap_session.zig");
const trace_events = @import("events.zig");
const trace_foreign_task = @import("foreign_task.zig");
const trace_guest_memory = @import("guest_memory.zig");
const trace_iokit = @import("iokit.zig");
const trace_usb = @import("usb.zig");
const trace_paths = @import("paths.zig");
const trace_pages = @import("pages.zig");
const machLookupDenied = @import("processes.zig").machLookupDenied;
const guestThreadId = @import("processes.zig").guestThreadId;
const GuestPages = @import("../GuestPages.zig");
const syscall_gate = @import("../syscall_gate.zig");
const MachServer = @import("../mach_server/MachServer.zig");
const Area = @import("../mach_server/Area.zig");
const TraceMemory = @import("../TraceMemory.zig");

const EventSource = trace_events.EventSource;
const triggerEventSource = trace_events.triggerEventSource;
const copyGuestMemory = trace_guest_memory.copyGuestMemory;
const readGuest = trace_guest_memory.readGuest;
const writeGuest = trace_guest_memory.writeGuest;
const ioKitRegistry = trace_iokit.ioKitRegistry;
const mapFramebuffer = trace_iokit.mapFramebuffer;
const unmapFramebuffer = trace_iokit.unmapFramebuffer;
const WorkingDirectory = trace_paths.WorkingDirectory;
const Registers = trace.Registers;
const SlotMask = trace.SlotMask;
const TraceProcesses = trace.TraceProcesses;
const TraceState = trace.TraceState;
const configd_service = trace.configd_service;
const host_keychain_endpoint = trace.host_keychain_endpoint;
const machNumber = trace.machNumber;
const monotonicTicks = trace.monotonicTicks;
const notifyd_service = trace.notifyd_service;
const rewindForHostCall = trace.rewindForHostCall;
const scratch_slots = trace.scratch_slots;
const secd_service = trace.secd_service;
const setArguments = trace.setArguments;
const slotBit = trace.slotBit;
const syscallArguments = trace.syscallArguments;
const thread_port_base = trace.thread_port_base;
const thread_port_limit = trace.thread_port_limit;
const updateMachTimer = trace.updateMachTimer;

pub const MachMemoryEntry = struct {
    port: u32,
    object: mach.MemoryRight,
    send_refs: u16 = 1,
};

pub const MachBackingMap = struct {
    rendezvous: memory_backing.Rendezvous,
    backing: linux.fd_t,
    socket: linux.fd_t = -1,
    descriptor: linux.fd_t = -1,
    offset: usize,
    overwrite_address: ?usize = null,
    /// Bytes mapped before the requested file offset when that offset is not on a host page.
    shift: usize = 0,
    /// A guest page plan made the mapping and set its protection.
    planned: bool = false,
    return_descriptor: bool = false,
    descriptor_cloexec: bool = true,
    mapping: isize = -1,
    stage: enum { socket, connect, receive, map, close_descriptor, close_socket } = .socket,

    const Receive = extern struct {
        message: linux.msghdr,
        buffer: std.posix.iovec,
        control: memory_backing.Control,
        byte: u8,
    };

    pub const PageState = struct {
        table: *?GuestPages,
        run: *?trace_pages.Run,
        allocator: std.mem.Allocator,
    };

    /// Start a guest page plan that copies the backing to the target. The map stage gets the target when the plan is done.
    fn startPlan(self: *MachBackingMap, pid: linux.pid_t, planned: trace_pages.Planned, pages: PageState, regs: *Registers) bool {
        var page_run = switch (planned) {
            .failed => return false,
            .run => |value| value,
        };
        self.planned = true;
        const call = (page_run.next(pid) catch return false) orelse {
            pages.table.*.?.commit(pages.allocator, &page_run.plan) catch return false;
            self.mapping = @intCast(page_run.value);
            self.stage = .close_descriptor;
            rewindForHostCall(regs, .close, .{ @intCast(self.descriptor), 0, 0, 0, 0, 0 });
            return true;
        };
        pages.run.* = page_run;
        rewindForHostCall(regs, call.number, call.args);
        return true;
    }

    pub fn deinit(self: MachBackingMap) void {
        self.rendezvous.deinit();
        if (self.backing >= 0) _ = linux.close(self.backing);
    }

    pub fn advance(self: *MachBackingMap, pid: linux.pid_t, group: linux.pid_t, scratch: usize, size: usize, protection: u32, result: isize, regs: *Registers, pages: PageState) bool {
        switch (self.stage) {
            .socket => {
                if (result < 0) return false;
                self.socket = @intCast(result);
                if (writeGuest(pid, scratch, std.mem.asBytes(&self.rendezvous.address))) {
                    self.stage = .connect;
                    rewindForHostCall(regs, .connect, .{ @intCast(self.socket), scratch, memory_backing.Rendezvous.length, 0, 0, 0 });
                    return true;
                }
            },
            .connect => receive: {
                if (result != 0) break :receive;
                self.rendezvous.send(group, self.backing) catch break :receive;
                var request_data = std.mem.zeroes(Receive);
                request_data.message.iov = @ptrFromInt(scratch + @offsetOf(Receive, "buffer"));
                request_data.message.iovlen = 1;
                request_data.message.control = @ptrFromInt(scratch + @offsetOf(Receive, "control"));
                request_data.message.controllen = @sizeOf(memory_backing.Control);
                request_data.buffer = .{ .base = @ptrFromInt(scratch + @offsetOf(Receive, "byte")), .len = 1 };
                if (!writeGuest(pid, scratch, std.mem.asBytes(&request_data))) break :receive;
                self.stage = .receive;
                const flags = linux.MSG.DONTWAIT | (if (self.descriptor_cloexec) @as(u32, linux.MSG.CMSG_CLOEXEC) else 0);
                rewindForHostCall(regs, .recvmsg, .{ @intCast(self.socket), scratch, flags, 0, 0, 0 });
                return true;
            },
            .receive => {
                var request_data: Receive = undefined;
                if (result == 1 and readGuest(pid, scratch, std.mem.asBytes(&request_data)) and
                    request_data.message.controllen >= memory_backing.Control.length and request_data.control.header.len == memory_backing.Control.length and
                    request_data.control.header.level == linux.SOL.SOCKET and request_data.control.header.type == 1 and request_data.control.fd >= 0)
                {
                    self.descriptor = request_data.control.fd;
                    if (self.return_descriptor) {
                        self.mapping = self.descriptor;
                        self.stage = .close_socket;
                        rewindForHostCall(regs, .close, .{ @intCast(self.socket), 0, 0, 0, 0, 0 });
                        return true;
                    }
                    self.stage = .map;
                    if (self.overwrite_address) |target| if (trace_pages.planCopy(pid, pages.table, target, size, protection, self.descriptor, self.offset)) |planned| {
                        if (self.startPlan(pid, planned, pages, regs)) return true;
                        self.mapping = trace.syscallError(.NOMEM);
                        self.stage = .close_descriptor;
                        rewindForHostCall(regs, .close, .{ @intCast(self.descriptor), 0, 0, 0, 0, 0 });
                        return true;
                    };
                    const flags: linux.MAP = .{
                        .TYPE = if (self.overwrite_address != null) .PRIVATE else .SHARED,
                        .FIXED = self.overwrite_address != null,
                    };
                    rewindForHostCall(regs, .mmap, .{ self.overwrite_address orelse 0, size + self.shift, protection, @as(u32, @bitCast(flags)), @intCast(self.descriptor), self.offset - self.shift });
                    return true;
                }
            },
            .map => {
                self.mapping = if (result >= 0) result + @as(isize, @intCast(self.shift)) else result;
                self.stage = .close_descriptor;
                rewindForHostCall(regs, .close, .{ @intCast(self.descriptor), 0, 0, 0, 0, 0 });
                return true;
            },
            .close_descriptor => {},
            .close_socket => return false,
        }
        self.stage = .close_socket;
        rewindForHostCall(regs, .close, .{ @intCast(self.socket), 0, 0, 0, 0, 0 });
        return true;
    }
};

pub const RegisteredPort = union(enum) {
    none,
    endpoint: mach.Endpoint,
    memory: struct { object: mach.MemoryRight, name: u32 },

    pub fn duplicate(self: RegisteredPort) !RegisteredPort {
        if (self != .memory) return self;
        var memory = self.memory;
        const fd = linux.fcntl(memory.object.fd, linux.F.DUPFD_CLOEXEC, 0);
        if (linux.errno(fd) != .SUCCESS) return error.RegisteredPortDuplicateFailed;
        memory.object.fd = @intCast(fd);
        return .{ .memory = memory };
    }

    pub fn release(ports: [3]RegisteredPort) void {
        for (ports) |port| if (port == .memory) {
            _ = linux.close(port.memory.object.fd);
        };
    }
};

pub fn deinitMachMemory(state: *TraceState, allocator: std.mem.Allocator) void {
    for (state.memory_entries.items) |entry| _ = linux.close(entry.object.fd);
    state.memory_entries.deinit(allocator);
    if (state.backing_map) |mapping| mapping.deinit();
    if (state.memory_call) |call| if (call.backing) |backing| backing.release();
}

pub fn dropMachMemoryRight(task: *TraceState, name: u32) void {
    for (task.memory_entries.items, 0..) |*entry, index| {
        if (entry.port != name) continue;
        entry.send_refs -= 1;
        if (entry.send_refs == 0) {
            _ = linux.close(entry.object.fd);
            _ = task.memory_entries.swapRemove(index);
        }
        return;
    }
}

pub fn copyMachMemoryRight(task: *TraceState, object: mach.MemoryRight) ?u32 {
    const name = task.next_memory_port;
    if (name >= mach.memory_port_limit) return null;
    task.memory_entries.ensureUnusedCapacity(std.heap.page_allocator, 1) catch return null;
    const duplicate = linux.fcntl(object.fd, linux.F.DUPFD_CLOEXEC, 0);
    if (linux.errno(duplicate) != .SUCCESS) return null;
    var owned = object;
    owned.fd = @intCast(duplicate);
    task.memory_entries.appendAssumeCapacity(.{ .port = name, .object = owned });
    task.next_memory_port += 1;
    return name;
}

pub fn taskHasMachMapping(processes: *TraceProcesses, group: linux.pid_t) bool {
    var tasks = processes.iterator();
    while (tasks.next()) |entry| {
        const state = entry.value_ptr;
        if ((state.thread_group orelse entry.key_ptr.*) == group and state.memory_call != null) return true;
    }
    return false;
}

fn taskIsForking(processes: *TraceProcesses, group: linux.pid_t) bool {
    var tasks = processes.iterator();
    while (tasks.next()) |entry| {
        const state = entry.value_ptr;
        if ((state.thread_group orelse entry.key_ptr.*) == group and (state.forking or state.spawn != null))
            return true;
    }
    return false;
}

pub const defer_mach_mapping = std.math.minInt(isize);
pub const defer_thread_stop = std.math.minInt(isize) + 1;

pub const ParkedStop = struct {
    status: i32,
    kind: enum { mapping, fork, suspended, thread_stop, mach_exception },
};

pub fn readyParkedStop(processes: *TraceProcesses, status: *i32) ?linux.pid_t {
    var tasks = processes.iterator();
    while (tasks.next()) |entry| {
        const state = entry.value_ptr;
        const parked = state.parked_stop orelse continue;
        const group = state.thread_group orelse entry.key_ptr.*;
        const busy = switch (parked.kind) {
            .mapping => taskIsForking(processes, group),
            .fork => taskHasMachMapping(processes, group),
            .suspended => state.suspend_count != 0 and !state.terminate_requested,
            .thread_stop => waitsForThread(processes, state),
            .mach_exception => machExceptionPending(processes, state),
        };
        if (busy) continue;
        status.* = parked.status;
        return entry.key_ptr.*;
    }
    return null;
}

fn waitsForThread(processes: *TraceProcesses, state: *const TraceState) bool {
    const wait = state.thread_stop_wait orelse return false;
    const target = processes.getPtr(wait.thread) orelse return false;
    return target.exit_status == null and !trace.threadQuiescent(target);
}

pub const MappedMemory = struct {
    fd: linux.fd_t,
    refs: usize = 1,

    pub fn release(self: *MappedMemory) void {
        self.refs -= 1;
        if (self.refs != 0) return;
        _ = linux.close(self.fd);
        std.heap.page_allocator.destroy(self);
    }
};

pub const MachMapping = struct {
    start: usize,
    end: usize,
    maximum: u32,
    inherited: bool,
    framebuffer_connection: ?u32 = null,
    backing: ?*MappedMemory = null,
    offset: usize = 0,

    pub fn deinit(mappings: *std.ArrayList(MachMapping), allocator: std.mem.Allocator) void {
        for (mappings.items) |mapping| if (mapping.backing) |backing| backing.release();
        mappings.deinit(allocator);
    }

    pub fn endOf(start: usize, size: usize) usize {
        const page_mask = GuestPages.darwin_page - 1;
        return ((start +| size) +| page_mask) & ~page_mask;
    }

    pub fn denies(mappings: []const MachMapping, start: usize, end: usize, protection: usize) bool {
        if (start >= end) return false;
        for (mappings) |mapping| {
            if (mapping.start < end and start < mapping.end and protection & ~@as(usize, mapping.maximum) != 0)
                return true;
        }
        return false;
    }

    pub fn remove(mappings: *std.ArrayList(MachMapping), start: usize, end: usize) !void {
        if (start >= end) return;
        var index: usize = 0;
        while (index < mappings.items.len) {
            const mapping = mappings.items[index];
            if (mapping.start >= end or start >= mapping.end) {
                index += 1;
                continue;
            }
            if (mapping.start < start and mapping.end > end) {
                var tail = mapping;
                tail.start = end;
                tail.offset += end - mapping.start;
                try mappings.append(std.heap.page_allocator, tail);
                if (tail.backing) |backing| backing.refs += 1;
            }
            if (mapping.start < start) {
                mappings.items[index].end = start;
            } else if (mapping.end > end) {
                mappings.items[index].start = end;
                mappings.items[index].offset += end - mapping.start;
            } else {
                _ = mappings.swapRemove(index);
                if (mapping.backing) |backing| backing.release();
                continue;
            }
            index += 1;
        }
    }
};

test "partially replacing a Mach mapping preserves protection on either side" {
    const page = std.heap.pageSize();
    var mappings: std.ArrayList(MachMapping) = .empty;
    defer mappings.deinit(std.heap.page_allocator);
    try mappings.append(std.heap.page_allocator, .{ .start = page, .end = 4 * page, .maximum = 1, .inherited = true });
    try MachMapping.remove(&mappings, 2 * page, 3 * page);
    try std.testing.expectEqual(@as(usize, 2), mappings.items.len);
    try std.testing.expect(MachMapping.denies(mappings.items, page, 2 * page, 3));
    try std.testing.expect(!MachMapping.denies(mappings.items, 2 * page, 3 * page, 3));
    try std.testing.expect(MachMapping.denies(mappings.items, 3 * page, 4 * page, 3));
    try std.testing.expect(!MachMapping.denies(mappings.items, page, 4 * page, 1));
    for (mappings.items) |mapping| try std.testing.expect(mapping.inherited);
}

pub const BootstrapRegistry = std.StringHashMapUnmanaged(mach.Endpoint);
const bootstrap_service_limit = 128;

pub fn removeBootstrapServices(registry: *BootstrapRegistry, allocator: std.mem.Allocator, task: linux.pid_t) void {
    var names: [bootstrap_service_limit][]const u8 = undefined;
    var count: usize = 0;
    var entries = registry.iterator();
    while (entries.next()) |entry| {
        if (entry.value_ptr.task != task) continue;
        names[count] = entry.key_ptr.*;
        count += 1;
    }
    for (names[0..count]) |name| {
        _ = registry.remove(name);
        allocator.free(name);
    }
}

pub const MachSendWait = struct {
    registers: Registers,
    destination: mach.Endpoint,
    deadline: u64,
    slot: usize,
    bypass_limit: bool,
};

pub const MachReceive = struct {
    slot: usize = 0,
    name: u32,
    address: usize,
    size: u32,
    deadline: u64,
    trailer: mach.Trail,
    large: bool,
    large_identity: bool,
    workqueue: bool = false,
    mapping_address: usize = 0,
    mapping_length: usize = 0,
};

pub fn allocateLocalPort(pid: linux.pid_t, output: ?usize, port: mach.LocalPort, task: *TraceState) ?u32 {
    const name = task.mach_space.?.next_local_port;
    if (name >= mach.local_port_limit) return null;
    task.mach_space.?.local_ports.ensureUnusedCapacity(std.heap.page_allocator, 1) catch return null;
    if (output) |address| {
        if (!writeGuest(pid, address, std.mem.asBytes(&name))) return null;
    }
    task.mach_space.?.local_ports.putAssumeCapacity(name, port);
    task.mach_space.?.next_local_port += mach.local_port_stride;
    return name;
}

test "local Mach port names use distinct Darwin indexes" {
    var server = MachServer.init(std.heap.page_allocator);
    defer server.deinit();
    var task: TraceState = .{ .working_directory = try WorkingDirectory.init("/"), .mach_space = try server.createTask(10) };
    const first = allocateLocalPort(0, null, .{}, &task).?;
    const second = allocateLocalPort(0, null, .{}, &task).?;
    try std.testing.expectEqual((first >> 8) + 1, second >> 8);
}

fn reportLargeMachMessage(pid: linux.pid_t, receive: MachReceive, member: u32, message_size: u32) isize {
    if (receive.large_identity and receive.size >= 16) {
        const address = std.math.add(usize, receive.address, 12) catch return mach.invalid_data;
        if (!writeGuest(pid, address, std.mem.asBytes(&member))) return mach.invalid_data;
    }
    if (receive.size >= 8) {
        const address = std.math.add(usize, receive.address, 4) catch return mach.invalid_data;
        if (!writeGuest(pid, address, std.mem.asBytes(&message_size))) return mach.invalid_data;
    }
    return mach.receive_too_large;
}

fn popLocalMessage(port: *mach.LocalPort) void {
    const message = port.messages[port.message_head];
    if (message.out_of_line) |regions| for (regions) |region| {
        port.out_of_line_bytes -= region.bytes.len;
    };
    message.deinit(std.heap.page_allocator);
    port.receive_sequence +%= 1;
    port.message_count -= 1;
    port.message_head = (port.message_head + 1) % port.messages.len;
}

const PortEntry = std.AutoHashMapUnmanaged(u32, mach.LocalPort).Entry;

/// A port receives from itself. A port set gives its members in the order they joined.
fn nextReceiveEntry(task: *TraceState, receive: *MachReceive, receiver: *mach.LocalPort, cursor: *usize) ?PortEntry {
    if (receiver.kind != .set) {
        if (cursor.* != 0) return null;
        cursor.* = 1;
        return .{ .key_ptr = &receive.name, .value_ptr = receiver };
    }
    while (cursor.* < task.mach_space.?.port_memberships.items.len) {
        const link = task.mach_space.?.port_memberships.items[cursor.*];
        cursor.* += 1;
        if (link.set != receive.name) continue;
        if (task.mach_space.?.local_ports.getEntry(link.port)) |entry| return entry;
    }
    return null;
}

pub fn receiveLocalMachMessage(pid: linux.pid_t, task: *TraceState, receive: MachReceive) isize {
    var copy = receive;
    return receiveLocalMachMessageWithMapping(pid, task, &copy);
}

pub fn receiveLocalMachMessageWithMapping(pid: linux.pid_t, task: *TraceState, receive: *MachReceive) isize {
    const receiver = task.mach_space.?.local_ports.getPtr(receive.name) orelse return mach.receive_invalid_name;
    if (receiver.kind != .receive and receiver.kind != .set) return mach.receive_invalid_name;
    var cursor: usize = 0;
    while (nextReceiveEntry(task, receive, receiver, &cursor)) |entry| {
        const port = entry.value_ptr;
        if (port.message_count != 0) {
            const member = entry.key_ptr.*;
            const queued = &port.messages[port.message_head];
            const message_size = 24 + queued.payload.len;
            const trailer = std.mem.alignForward(usize, message_size, 4);
            const length = trailer + @as(usize, @backingInt(receive.trailer));
            if (receive.size < length) {
                if (receive.large) return reportLargeMachMessage(pid, receive.*, member, @intCast(message_size));
                popLocalMessage(port);
                return mach.receive_too_large;
            }
            const page = std.heap.pageSize();
            if (queued.out_of_line) |regions| {
                if (receive.workqueue and regions.len != 0)
                    return reportLargeMachMessage(pid, receive.*, member, @intCast(message_size));
                var mapping_length: usize = 0;
                for (regions) |region| mapping_length += std.mem.alignForward(usize, region.bytes.len, page);
                if (receive.mapping_length != mapping_length)
                    return -@as(isize, @intCast(mapping_length));
            }
            var small: [512]u8 = undefined;
            const allocator = std.heap.page_allocator;
            const message = if (length <= small.len) small[0..length] else allocator.alloc(u8, length) catch return mach.receive_vm_space;
            defer if (length > small.len) allocator.free(message);
            @memset(message[0..trailer], 0);
            _ = receive.trailer.write(message[trailer..], port.receive_sequence, queued.sender);
            const reply_target = queued.reply_target;
            const reply_disposition = queued.reply_disposition;
            const disposition = queued.received_disposition;
            const has_out_of_line = queued.out_of_line != null;
            std.mem.writeInt(u32, message[4..8], @intCast(message_size), .little);
            std.mem.writeInt(u32, message[12..16], member, .little);
            std.mem.writeInt(u32, message[20..24], queued.id, .little);
            @memcpy(message[24..message_size], queued.payload);
            var installed_small: [mach.LocalMessage.max_port_descriptors]u32 = undefined;
            var required = installed_small.len;
            if (queued.out_of_line) |regions| for (regions) |region| {
                if (region.send_rights) |rights| required += rights.len;
            };
            const installed = if (required == installed_small.len)
                &installed_small
            else
                allocator.alloc(u32, required) catch return mach.receive_vm_space;
            defer if (required != installed_small.len) allocator.free(installed);
            var installed_count: usize = 0;
            var delivered = false;
            defer if (!delivered) {
                for (installed[0..installed_count]) |name| {
                    if (name >= mach.memory_port_base and name < mach.memory_port_limit)
                        dropMachMemoryRight(task, name)
                    else
                        task.mach_space.?.removePort(name);
                }
            };
            if (queued.out_of_line) |regions| {
                var address = receive.mapping_address;
                for (regions) |region| {
                    if (!writeGuest(pid, address, region.bytes)) return mach.invalid_data;
                    if (region.send_rights) |rights| {
                        for (rights, 0..) |right, index| {
                            const name = if (right) |endpoint|
                                allocateLocalPort(pid, null, .{ .kind = .send, .refs = 1, .target = endpoint }, task) orelse return mach.receive_vm_space
                            else if (region.memory_rights.?[index]) |memory|
                                copyMachMemoryRight(task, memory) orelse return mach.receive_vm_space
                            else
                                continue;
                            installed[installed_count] = name;
                            installed_count += 1;
                            if (!writeGuest(pid, address + index * @sizeOf(u32), std.mem.asBytes(&name))) return mach.invalid_data;
                        }
                    }
                    const offset = 24 + region.descriptor_offset;
                    std.mem.writeInt(u64, message[offset..][0..8], address, .little);
                    address += std.mem.alignForward(usize, region.bytes.len, page);
                }
            }
            const inline_start = installed_count;
            const descriptors = queued.descriptors;
            if (descriptors) |rights| {
                var port_offsets: [mach.LocalMessage.max_port_descriptors]usize = undefined;
                var region_offsets: [mach.LocalMessage.max_port_descriptors]usize = undefined;
                const layout = parseMachDescriptorLayout(queued.payload, &port_offsets, &region_offsets).?;
                for (rights, layout.ports) |right, offset| {
                    const descriptor = message[24 + offset ..][0..mach.LocalMessage.port_descriptor_size];
                    @memset(descriptor, 0);
                    if (right == .empty) {
                        descriptor[10] = right.empty;
                        continue;
                    }
                    const name = (switch (right) {
                        .empty => unreachable,
                        .memory => |object| copyMachMemoryRight(task, object),
                        .task => |target| allocateLocalPort(pid, null, .{ .kind = .task, .refs = 1, .target = target }, task),
                        .receive => allocateLocalPort(pid, null, .{}, task),
                        .port => |port_right| allocateLocalPort(pid, null, if (port_right.send_once)
                            .{ .kind = .send_once, .target = port_right.endpoint }
                        else
                            .{ .kind = .send, .refs = 1, .target = port_right.endpoint }, task),
                    }) orelse return mach.receive_vm_space;
                    installed[installed_count] = name;
                    installed_count += 1;
                    std.mem.writeInt(u32, descriptor[0..4], name, .little);
                    descriptor[10] = switch (right) {
                        .receive => 16,
                        .port => |sent| if (sent.send_once) 18 else 17,
                        else => 17,
                    };
                }
            }
            const reply = if (reply_target) |target|
                allocateLocalPort(pid, null, if (reply_disposition == 18)
                    .{ .kind = .send_once, .target = target }
                else
                    .{ .kind = .send, .refs = 1, .target = target }, task) orelse return mach.receive_vm_space
            else
                0;
            const complex: u32 = if (descriptors != null or has_out_of_line or queued.complex) mach.LocalMessage.complex_bit else 0;
            std.mem.writeInt(u32, message[0..4], complex | (disposition << 8) | reply_disposition, .little);
            std.mem.writeInt(u32, message[8..12], if (reply != 0) reply else queued.remote_name, .little);
            if (!writeGuest(pid, receive.address, message[0..length])) {
                if (reply != 0) task.mach_space.?.removePort(reply);
                return mach.invalid_data;
            }
            if (reply == 0 and queued.remote_name != 0) {
                if (task.mach_space.?.local_ports.getPtr(queued.remote_name)) |remote| remote.refs +|= 1;
            }
            delivered = true;
            if (descriptors) |rights| {
                var index: usize = inline_start;
                for (rights) |right| {
                    if (right == .empty) continue;
                    // Publish the receive right only after copying the message out.
                    if (right == .receive) {
                        const moved = right.receive.?;
                        task.mach_space.?.local_ports.getPtr(installed[index]).?.* = moved.*;
                        if (moved.no_senders != null) task.mach_space.?.has_port_notification_watch = true;
                        moved.messages = &.{};
                        moved.message_count = 0;
                        moved.out_of_line_bytes = 0;
                    }
                    index += 1;
                }
            }
            if (has_out_of_line) receive.mapping_length = 0;
            popLocalMessage(task.mach_space.?.local_ports.getPtr(member).?);
            return 0;
        }
        if (!port.timer) continue;
        if (port.deadline != null) updateMachTimer(port, monotonicTicks());
        if (!port.timer_pending) continue;
        var message: [48 + @as(usize, @backingInt(mach.Trail.access))]u8 = @splat(0);
        const length = 48 + receive.trailer.write(message[48..], port.receive_sequence, mach.Sender.kernel);
        if (length > receive.size) {
            if (receive.large) return reportLargeMachMessage(pid, receive.*, entry.key_ptr.*, 48);
            port.receive_sequence +%= 1;
            port.timer_pending = false;
            return mach.receive_too_large;
        }
        std.mem.writeInt(u32, message[0..4], 17 << 8, .little);
        std.mem.writeInt(u32, message[4..8], 48, .little);
        std.mem.writeInt(u32, message[12..16], entry.key_ptr.*, .little);
        if (!writeGuest(pid, receive.address, message[0..length])) return mach.invalid_data;
        port.receive_sequence +%= 1;
        port.timer_pending = false;
        return 0;
    }
    return mach.receive_timed_out;
}

pub fn localMachPort(pid: linux.pid_t, group: linux.pid_t, number: usize, args: [6]usize, task: *TraceState, processes: *TraceProcesses, words: *[scratch_slots]u32) isize {
    const invalid_name = 15;
    const invalid_right = 17;
    const invalid_value = 18;
    const invalid_argument = 4;
    const allocator = std.heap.page_allocator;
    if (number == machNumber(16) or number == machNumber(24)) {
        var port: mach.LocalPort = .{};
        const construct = number == machNumber(24);
        if (construct) {
            var options: [24]u8 = undefined;
            if (!readGuest(pid, args[1], &options)) return 1;
            const flags = std.mem.readInt(u32, options[0..4], .little);
            // 0x8000 is MPO_EXCEPTION_PORT. XNU uses it to mark a port for
            // exception messages. Brackish has no exception port policy, thus
            // the port is an ordinary receive right.
            if (flags & ~@as(u32, 0x8033) != 0 or (flags & 0x20 != 0 and flags & 1 == 0)) return invalid_argument;
            if (flags & 1 != 0) port.guard = args[2];
            if (flags & 2 != 0) {
                port.queue_limit = std.mem.readInt(u32, options[4..8], .little);
                if (port.queue_limit > mach.port_queue_limit_max) return invalid_value;
            }
            if (flags & 0x10 != 0) port.refs = 1;
        } else switch (args[1]) {
            1 => {},
            3 => port.kind = .set,
            else => return invalid_value,
        }
        const address = if (construct) args[3] else args[2];
        var current: u32 = undefined;
        if (!readGuest(pid, address, std.mem.asBytes(&current)) or !writeGuest(pid, address, std.mem.asBytes(&current))) return 1;
        return if (allocateLocalPort(pid, address, port, task) != null) 0 else 6;
    }

    const name: u32 = @intCast(args[1]);
    const port = task.mach_space.?.local_ports.getPtr(name) orelse return invalid_name;
    if (number == machNumber(18) and port.kind == .send_once) {
        if (queuePortNotification(processes, words, port.target.?, mach.send_once_notification, null) == .retry)
            return 6; // KERN_RESOURCE_SHORTAGE.
        task.mach_space.?.removePort(name);
        return 0;
    }
    switch (number) {
        machNumber(76) => {
            const kind = port.portType();
            return if (writeGuest(pid, args[2], std.mem.asBytes(&kind))) 0 else 1;
        },
        machNumber(20), machNumber(22), machNumber(23) => {
            if (port.kind != .receive) return invalid_right;
            const move = number == machNumber(20);
            const extract = number == machNumber(23);
            const set_name: u32 = @truncate(args[2]);
            if (set_name != 0 or !move) {
                const set = task.mach_space.?.local_ports.get(set_name) orelse return invalid_name;
                if (set.kind != .set) return invalid_right;
            }
            if (!move) {
                for (task.mach_space.?.port_memberships.items, 0..) |member, i| {
                    if (member.port != name or member.set != set_name) continue;
                    if (!extract) return 11; // KERN_ALREADY_IN_SET
                    _ = task.mach_space.?.port_memberships.swapRemove(i);
                    return 0;
                }
                if (extract) return 12; // KERN_NOT_IN_SET
            }
            if (set_name != 0) task.mach_space.?.port_memberships.ensureUnusedCapacity(allocator, 1) catch return 6;
            if (move) task.mach_space.?.removeMemberships(name);
            if (set_name != 0) task.mach_space.?.port_memberships.appendAssumeCapacity(.{ .port = name, .set = set_name });
            return 0;
        },
        machNumber(21) => {
            if (port.kind != .receive or args[1] != args[2] or args[3] != 20) return invalid_right;
            port.refs +|= 1;
            port.make_send_count +%= 1;
            return 0;
        },
        else => {},
    }
    const destruct = number == machNumber(25);
    const deallocate = number == machNumber(18);
    const delta: i32 = if (deallocate) -1 else @bitCast(@as(u32, @truncate(if (destruct) args[2] else args[3])));
    if (destruct or (!deallocate and (args[2] == 1 or args[2] == 3))) {
        if (destruct) {
            if (port.kind != .receive) return invalid_right;
            if (args[3] != (port.guard orelse 0)) return invalid_argument;
            if (delta > 0 or delta < -@as(i32, port.refs)) return invalid_value;
            port.refs = @intCast(@as(i32, port.refs) + delta);
        } else {
            if ((args[2] == 1 and port.kind != .receive) or (args[2] == 3 and port.kind != .set)) return invalid_right;
            if (delta == 0) return 0;
            if (delta != -1) return invalid_value;
            if (port.guard != null) return invalid_argument;
        }
        if (port.port_destroyed_notify) |target| {
            switch (queuePortDestroyed(processes, words, task, group, name, port, target)) {
                .queued => return 0,
                .retry => {
                    if (destruct) port.refs = @intCast(@as(i32, port.refs) - delta);
                    return 6; // KERN_RESOURCE_SHORTAGE.
                },
                .dropped => {},
            }
        }
        task.mach_space.?.removeMemberships(name);
        if (port.refs != 0 or port.dead_name_notify != null) {
            port.discardMessages(allocator);
            port.kind = .dead;
            port.guard = null;
        } else task.mach_space.?.removePort(name);
        return 0;
    }
    const right: usize = if (deallocate) (if (port.kind == .dead) 4 else 0) else args[2];
    if (port.references(@truncate(right)) == 0 or (right != 0 and right != 4)) return invalid_right;
    const refs = @as(i64, port.refs) + delta;
    const maximum: i64 = std.math.maxInt(u16);
    if (delta < -maximum or delta > maximum or refs < 0) return invalid_value;
    if (refs == 0 and (port.kind == .send or port.kind == .receive)) {
        if (port.dead_name_notify) |target| {
            if (queuePortNotification(processes, words, target, mach.port_deleted_notification, name) == .retry)
                return 6; // KERN_RESOURCE_SHORTAGE.
            if (port.kind == .receive) port.dead_name_notify = null;
        }
    }
    if (port.refs != maximum or refs == 0) port.refs = @intCast(@min(maximum, refs));
    if (port.kind != .receive and port.refs == 0) task.mach_space.?.removePort(name);
    return 0;
}

/// The time a waiting receive must look again: its deadline or the first timer of the port or of a set member.
fn machWakeDeadline(task: *TraceState, receive: MachReceive) u64 {
    var wake = receive.deadline;
    const receiver = task.mach_space.?.local_ports.getPtr(receive.name) orelse return wake;
    if (receiver.deadline) |deadline| wake = @min(wake, deadline);
    if (receiver.kind != .set) return wake;
    for (task.mach_space.?.port_memberships.items) |membership| {
        if (membership.set != receive.name) continue;
        const member = task.mach_space.?.local_ports.getPtr(membership.port) orelse continue;
        if (member.deadline) |deadline| wake = @min(wake, deadline);
    }
    return wake;
}

pub fn machWaitArguments(pid: linux.pid_t, task: *TraceState, receive: MachReceive, scratch_address: usize, word: *u32) ?[6]usize {
    const wake = machWakeDeadline(task, receive);
    var timeout: usize = 0;
    if (wake != std.math.maxInt(u64)) {
        const until: linux.kernel_timespec = .{ .sec = @intCast(wake / std.time.ns_per_s), .nsec = @intCast(wake % std.time.ns_per_s) };
        if (!writeGuest(pid, scratch_address, std.mem.asBytes(&until))) return null;
        timeout = scratch_address;
    }
    @atomicStore(u32, word, 0, .release);
    const operation: u32 = @bitCast(linux.FUTEX_OP{ .cmd = .WAIT_BITSET, .private = false });
    return .{ @intFromPtr(word), operation, 0, timeout, 0, std.math.maxInt(u32) };
}

pub fn pendingMachMember(task: *TraceState, name: u32, check_timers: bool) ?u32 {
    const receiver = task.mach_space.?.local_ports.getPtr(name) orelse return null;
    if (receiver.kind != .set) {
        if (check_timers and receiver.timer) updateMachTimer(receiver, monotonicTicks());
        return if (receiver.message_count != 0 or (check_timers and receiver.timer_pending)) name else null;
    }
    var ports = task.mach_space.?.local_ports.iterator();
    while (ports.next()) |entry| {
        const member = entry.key_ptr.*;
        const port = entry.value_ptr;
        if (port.message_count == 0 and !(check_timers and port.timer)) continue;
        if (!task.mach_space.?.portMatches(name, member)) continue;
        if (check_timers and port.timer) updateMachTimer(port, monotonicTicks());
        if (port.message_count != 0 or (check_timers and port.timer_pending)) return member;
    }
    return null;
}

fn peekMachPort(task: *TraceState, body: *const [48]u8, reply: *[96]u8, peek_reply: *[112]u8) []const u8 {
    const name = std.mem.readInt(u32, body[32..36], .little);
    const options = std.mem.readInt(u32, body[36..40], .little);
    const requested_sequence = std.mem.readInt(u32, body[40..44], .little);
    const capacity = std.mem.readInt(u32, body[44..48], .little);
    const id = mach.port_peek_id;
    if (name == 0 or name == std.math.maxInt(u32)) return mach.vmReply(id, null, null, 17, reply);
    const trailer = mach.Trail.requested(options) orelse return mach.vmReply(id, null, null, 18, reply);
    if (@backingInt(trailer) > @backingInt(mach.Trail.audit) or @backingInt(trailer) > capacity)
        return mach.vmReply(id, null, null, 18, reply);
    const port = task.mach_space.?.local_ports.getPtr(name) orelse return mach.vmReply(id, null, null, 15, reply);
    if (port.kind != .receive) return mach.vmReply(id, null, null, 17, reply);
    const sequence = if (requested_sequence == 0) port.receive_sequence else requested_sequence;
    const index = sequence -% port.receive_sequence;
    if (index < port.message_count) {
        const message = &port.messages[(port.message_head + index) % port.messages.len];
        return mach.portPeekReply(sequence, @intCast(24 + message.payload.len), message.id, trailer, message.sender, peek_reply);
    }
    if (port.timer and index == 0) {
        updateMachTimer(port, monotonicTicks());
        if (port.timer_pending) return mach.portPeekReply(sequence, 48, 0, trailer, mach.Sender.kernel, peek_reply);
    }
    return mach.vmReply(id, null, null, 5, reply); // KERN_FAILURE: no matching message.
}

pub fn wakeMachReceivers(task: *TraceState, member: u32, processes: *TraceProcesses, words: *[scratch_slots]u32) void {
    for (task.event_sources.items) |source| {
        if (source.filter == EventSource.mach_filter and task.mach_space.?.portMatches(@intCast(source.ident), member))
            _ = triggerEventSource(source.descriptor);
    }
    for (task.mach_space.?.mach_receivers.items) |pid| {
        const thread = processes.getPtr(pid) orelse continue;
        std.debug.assert(thread.timer_wait != null or thread.shim_wait != null);
        if (thread.timer_wait) |receive| {
            if (task.mach_space.?.portMatches(receive.name, member)) {
                const word = &words[receive.slot];
                @atomicStore(u32, word, 1, .release);
                _ = linux.futex_3arg(word, .{ .cmd = .WAKE, .private = false }, 1);
            }
        }
        if (thread.shim_wait) |wait| {
            if (task.mach_space.?.portMatches(wait.name, member)) bumpReplyWord(words, wait.area);
        }
    }
}

/// Change the reply word of an area and wake the thread that sleeps on it.
pub fn bumpReplyWord(words: *[scratch_slots]u32, area: u16) void {
    const word: *u32 = @ptrFromInt(TraceMemory.replyWordFromMachWords(@intFromPtr(words), area));
    _ = @atomicRmw(u32, word, .Add, 1, .release);
    _ = linux.futex_3arg(word, .{ .cmd = .WAKE, .private = false }, 1);
}

/// End the shim wait of a thread. The thread stays a receiver while it has a trap wait.
pub fn endShimWait(pid: linux.pid_t, state: *TraceState, task_state: *TraceState) void {
    if (state.shim_wait == null) return;
    state.shim_wait = null;
    if (state.timer_wait == null) task_state.mach_space.?.untrackReceiver(pid);
}

/// thread_abort for a thread in a shim wait. The shim sees `abort` when its sleep ends.
fn abortShimWait(thread: linux.pid_t, target: *TraceState, task_state: *TraceState, words: *[scratch_slots]u32) void {
    const area = target.shim_wait.?.area;
    const one: u32 = 1;
    _ = writeGuest(thread, Area.address(area) + Area.abort_offset, std.mem.asBytes(&one));
    trace_guest_memory.fullFence();
    endShimWait(thread, target, task_state);
    bumpReplyWord(words, area);
}

pub fn sameEndpoint(a: mach.Endpoint, b: mach.Endpoint) bool {
    return a.task == b.task and a.name == b.name;
}

pub fn guestMachPortAttributes(pid: linux.pid_t, group: linux.pid_t, task: *TraceState, processes: *TraceProcesses, args: [6]usize) isize {
    if (args[0] != mach.task_port) return mach.invalid_destination;
    const name: u32 = @truncate(args[1]);
    const port = task.mach_space.?.local_ports.getPtr(name) orelse return 15; // KERN_INVALID_NAME
    if (port.kind != .receive or port.semaphore_count != null) return 17; // KERN_INVALID_RIGHT
    var available: u32 = undefined;
    if (!readGuest(pid, args[4], std.mem.asBytes(&available))) return mach.invalid_data;
    const count: u32 = switch (args[2]) {
        1 => 1, // MACH_PORT_LIMITS_INFO
        2 => 10, // MACH_PORT_RECEIVE_STATUS
        else => return 4, // KERN_INVALID_ARGUMENT
    };
    if (available < count) return 6; // KERN_RESOURCE_SHORTAGE
    var info: [10]u32 = undefined;
    if (count == 1) {
        info[0] = port.queue_limit;
    } else {
        var sets: u32 = 0;
        for (task.mach_space.?.port_memberships.items) |membership| {
            if (membership.port == name) sets += 1;
        }
        const identity = port.receiveIdentity(.{ .task = group, .name = name });
        info = .{
            sets,
            port.receive_sequence,
            port.make_send_count,
            port.queue_limit,
            @intCast(port.message_count),
            0, // Outstanding send-once rights are not counted here.
            @intFromBool(port.refs != 0 or hasMachSendRights(processes, identity)),
            0, // No port-deleted notification.
            @intFromBool(port.no_senders != null),
            (if (port.guard != null) @as(u32, 2) else 0) | (if (port.importance_receiver) @as(u32, 8) else 0),
        };
    }
    if (!writeGuest(pid, args[3], std.mem.sliceAsBytes(info[0..count])) or
        !writeGuest(pid, args[4], std.mem.asBytes(&count))) return mach.invalid_data;
    return 0;
}

fn machReceiveOwner(processes: *TraceProcesses, identity: mach.Endpoint) ?mach.Endpoint {
    if (processes.getPtr(identity.task)) |task| {
        const found = if (task.mach_space) |space| space.local_ports.getPtr(identity.name) else null;
        if (found) |port| {
            if (port.kind == .receive and sameEndpoint(port.receiveIdentity(identity), identity))
                return identity;
        }
    }
    var tasks = processes.iterator();
    while (tasks.next()) |task| {
        const space = task.value_ptr.mach_space orelse continue;
        var ports = space.local_ports.iterator();
        while (ports.next()) |entry| {
            const port = entry.value_ptr;
            if (port.kind == .receive and port.receive_identity != null and sameEndpoint(port.receive_identity.?, identity))
                return .{ .task = task.key_ptr.*, .name = entry.key_ptr.* };
        }
    }
    return null;
}

fn machReceiveInTransit(processes: *TraceProcesses, identity: mach.Endpoint) ?*mach.LocalPort {
    var tasks = processes.valueIterator();
    while (tasks.next()) |task| {
        const space = task.mach_space orelse continue;
        var ports = space.local_ports.valueIterator();
        while (ports.next()) |port| {
            for (0..port.message_count) |offset| {
                const message = &port.messages[(port.message_head + offset) % port.messages.len];
                for (message.descriptors orelse continue) |right| {
                    if (right == .receive) {
                        const moved = right.receive.?;
                        if (sameEndpoint(moved.receive_identity.?, identity)) return moved;
                    }
                }
            }
        }
    }
    return null;
}

test "Mach send routing resolves the current owner of a receive identity" {
    const allocator = std.testing.allocator;
    var processes: TraceProcesses = .empty;
    defer processes.deinit(allocator);
    const cwd = try WorkingDirectory.init("/");
    var server = MachServer.init(allocator);
    defer server.deinit();
    try processes.put(allocator, 10, .{ .working_directory = cwd, .mach_space = try server.createTask(10) });
    try processes.put(allocator, 20, .{ .working_directory = cwd, .mach_space = try server.createTask(20) });
    const old = processes.getPtr(10).?;
    const current = processes.getPtr(20).?;
    const identity: mach.Endpoint = .{ .task = 10, .name = 30 };
    const new_owner: mach.Endpoint = .{ .task = 20, .name = 40 };
    try old.mach_space.?.local_ports.put(allocator, 30, .{});
    try std.testing.expectEqual(identity, machReceiveOwner(&processes, identity).?);
    old.mach_space.?.local_ports.getPtr(30).?.* = .{ .kind = .send, .refs = 1, .target = identity };
    try current.mach_space.?.local_ports.put(allocator, 40, .{ .receive_identity = identity });
    try std.testing.expectEqual(new_owner, machReceiveOwner(&processes, identity).?);
    try std.testing.expect(machReceiveOwner(&processes, new_owner) == null);
    _ = current.mach_space.?.local_ports.remove(40);
    try std.testing.expect(machReceiveOwner(&processes, identity) == null);
}

fn hasMachSendRights(processes: *TraceProcesses, endpoint: mach.Endpoint) bool {
    var tasks = processes.valueIterator();
    while (tasks.next()) |task| {
        if (task.bootstrap_port == .endpoint and sameEndpoint(task.bootstrap_port.endpoint, endpoint))
            return true;
        for (task.special_ports) |special| {
            if (special != null and sameEndpoint(special.?, endpoint)) return true;
        }
        for (task.registered_ports) |registered| {
            if (registered == .endpoint and sameEndpoint(registered.endpoint, endpoint)) return true;
        }
        // The task keeps one send right for each exception handler.
        for (task.exception_handlers ++ task.thread_exception_handlers) |held| {
            if (held != null and sameEndpoint(held.?.port, endpoint)) return true;
        }
        const space = task.mach_space orelse continue;
        var ports = space.local_ports.valueIterator();
        while (ports.next()) |port| {
            if (port.kind == .send and port.refs != 0) {
                if (port.target) |target| {
                    if (sameEndpoint(target, endpoint)) return true;
                }
            }
            for (0..port.message_count) |offset| {
                const message = &port.messages[(port.message_head + offset) % port.messages.len];
                if (message.reply_disposition == 17 and sameEndpoint(message.reply_target.?, endpoint)) return true;
                if (message.out_of_line) |regions| for (regions) |region| {
                    for (region.send_rights orelse continue) |right| {
                        if (right != null and sameEndpoint(right.?, endpoint)) return true;
                    }
                };
                if (message.descriptors) |descriptors| {
                    for (descriptors) |right| {
                        if (right == .port and !right.port.send_once and sameEndpoint(right.port.endpoint, endpoint)) return true;
                    }
                }
            }
        }
    }
    return false;
}

fn queuePortDestroyed(processes: *TraceProcesses, words: *[scratch_slots]u32, task: *TraceState, group: linux.pid_t, name: u32, port: *mach.LocalPort, target: mach.Endpoint) enum { queued, dropped, retry } {
    const owner = machReceiveOwner(processes, target) orelse return .dropped;
    const destination_task = processes.getPtr(owner.task).?;
    const destination = destination_task.mach_space.?.local_ports.getPtr(owner.name).?;
    if (destination == port) return .dropped;
    if (destination.message_count == mach.port_queue_limit_kernel) return .retry;
    const allocator = std.heap.page_allocator;
    destination.reserveMessage(allocator) catch return .retry;
    const payload = allocator.alloc(u8, 4 + mach.LocalMessage.port_descriptor_size) catch return .retry;
    const descriptors = allocator.alloc(mach.LocalMessage.PortDescriptor, 1) catch {
        allocator.free(payload);
        return .retry;
    };
    const moved = allocator.create(mach.LocalPort) catch {
        allocator.free(descriptors);
        allocator.free(payload);
        return .retry;
    };
    @memset(payload, 0);
    std.mem.writeInt(u32, payload[0..4], 1, .little);
    payload[14] = 16; // MOVE_RECEIVE.
    const identity = port.receiveIdentity(.{ .task = group, .name = name });
    moved.* = port.*;
    moved.receive_identity = identity;
    moved.refs = 0;
    moved.guard = null;
    moved.dead_name_notify = null;
    moved.port_destroyed_notify = null;
    moved.send_possible = .none;
    descriptors[0] = .{ .receive = moved };
    destination.messages[(destination.message_head + destination.message_count) % destination.messages.len] = .{
        .id = mach.port_destroyed_notification,
        .sender = mach.Sender.kernel,
        .reply_target = null,
        .reply_disposition = 0,
        .received_disposition = 18,
        .payload = payload,
        .descriptors = descriptors,
    };
    destination.message_count += 1;
    const refs = port.refs;
    port.* = .{ .kind = .send, .refs = refs, .target = identity, .dead_name_notify = port.dead_name_notify, .send_possible = port.send_possible };
    // The old name has lost its receive right even though the port survives.
    wakeMachReceivers(task, name, processes, words);
    task.mach_space.?.removeMemberships(name);
    if (refs == 0) task.mach_space.?.removePort(name);
    wakeMachReceivers(destination_task, owner.name, processes, words);
    return .queued;
}

fn queuePortNotification(processes: *TraceProcesses, words: *[scratch_slots]u32, target: mach.Endpoint, id: u32, value: ?u32) enum { queued, dropped, retry } {
    // The handler destroyed the reply right of an exception without a reply.
    if (target.task == 0 and id == mach.send_once_notification and declineMachException(processes, target.name)) return .queued;
    const owner = machReceiveOwner(processes, target);
    const receiver_task = if (owner) |receiver| processes.getPtr(receiver.task).? else null;
    const port = if (owner) |receiver|
        receiver_task.?.mach_space.?.local_ports.getPtr(receiver.name).?
    else
        machReceiveInTransit(processes, target) orelse return .dropped;
    if (port.message_count == mach.port_queue_limit_kernel) {
        if (receiver_task) |receiver| {
            receiver.mach_space.?.notification_queue_full = true;
            receiver.mach_space.?.notice_waiting = true;
        }
        return .retry;
    }
    const allocator = std.heap.page_allocator;
    port.reserveMessage(allocator) catch return .retry;
    const payload = allocator.alloc(u8, if (value != null) 12 else 0) catch return .retry;
    if (value) |body| {
        @memset(payload, 0);
        payload[4] = 1; // NDR little-endian integer representation.
        std.mem.writeInt(u32, payload[8..12], body, .little);
    }
    port.messages[(port.message_head + port.message_count) % port.messages.len] = .{
        .id = id,
        .sender = mach.Sender.kernel,
        .reply_target = null,
        .reply_disposition = 0,
        .received_disposition = 18,
        .payload = payload,
    };
    port.message_count += 1;
    if (owner) |receiver|
        wakeMachReceivers(receiver_task.?, receiver.name, processes, words);
    return .queued;
}

/// Let each blocked sender retry when its destination queue has room.
fn wakeSendWaiters(processes: *TraceProcesses, words: *[scratch_slots]u32) void {
    var receivers = processes.valueIterator();
    while (receivers.next()) |receiver| {
        if (receiver.mach_space) |space| space.notification_queue_full = false;
    }
    var senders = processes.valueIterator();
    while (senders.next()) |sender| {
        const waiting = sender.mach_send_wait orelse continue;
        if (machReceiveOwner(processes, waiting.destination)) |owner| {
            const receiver = processes.getPtr(owner.task).?;
            const destination = receiver.mach_space.?.local_ports.getPtr(owner.name).?;
            const limit = if (waiting.bypass_limit) mach.port_queue_limit_kernel else destination.queue_limit;
            if (destination.message_count >= limit) {
                receiver.mach_space.?.notification_queue_full = true;
                continue;
            }
        }
        const word = &words[waiting.slot];
        @atomicStore(u32, word, 1, .release);
        _ = linux.futex_4arg(word, .{ .cmd = .WAKE, .private = false }, 1, null);
    }
}

fn deliverSendPossible(processes: *TraceProcesses, words: *[scratch_slots]u32, owner: mach.Endpoint, port: *mach.LocalPort, target: mach.Endpoint) void {
    const watched = port.target orelse port.receiveIdentity(owner);
    const owner_endpoint = machReceiveOwner(processes, watched);
    const receiver = if (owner_endpoint) |destination|
        processes.getPtr(destination.task).?.mach_space.?.local_ports.getPtr(destination.name)
    else
        machReceiveInTransit(processes, watched);
    if (receiver) |queue| {
        if (queue.message_count >= queue.queue_limit) {
            if (owner_endpoint) |destination|
                processes.getPtr(destination.task).?.mach_space.?.notification_queue_full = true;
        }
        if (queue.message_count < queue.queue_limit and
            queuePortNotification(processes, words, target, mach.send_possible_notification, owner.name) != .retry)
        {
            port.dead_name_notify = null;
            port.send_possible = .none;
        }
    }
}

/// Wake blocked senders and send the armed send-possible notices. A notice
/// that waits for room in a full notify queue needs the full scan.
pub fn deliverQueueNotifications(processes: *TraceProcesses, words: *[scratch_slots]u32) void {
    var waiting = processes.valueIterator();
    while (waiting.next()) |task| {
        if (task.mach_space) |space| if (space.notice_waiting) return deliverPortNotifications(processes, words);
    }
    wakeSendWaiters(processes, words);
    var tasks = processes.iterator();
    while (tasks.next()) |task_entry| {
        const task = task_entry.value_ptr;
        const space = task.mach_space orelse continue;
        if (!space.has_send_possible_armed) continue;
        space.has_send_possible_armed = false;
        var ports = space.local_ports.iterator();
        while (ports.next()) |entry| {
            const port = entry.value_ptr;
            const target = port.dead_name_notify orelse continue;
            if (port.send_possible != .armed or port.kind == .dead) continue;
            deliverSendPossible(processes, words, .{ .task = task_entry.key_ptr.*, .name = entry.key_ptr.* }, port, target);
            if (port.send_possible == .armed) space.has_send_possible_armed = true;
        }
    }
}

pub fn deliverReceiveNotifications(processes: *TraceProcesses, words: *[scratch_slots]u32, too_large: bool) void {
    if (too_large) deliverPortNotifications(processes, words) else deliverQueueNotifications(processes, words);
}

pub fn deliverPortNotifications(processes: *TraceProcesses, words: *[scratch_slots]u32) void {
    var waiting = processes.valueIterator();
    while (waiting.next()) |task| {
        if (task.mach_space) |space| space.notice_waiting = false;
    }
    wakeSendWaiters(processes, words);
    var tasks = processes.iterator();
    while (tasks.next()) |task_entry| {
        const task = task_entry.value_ptr;
        const space = task.mach_space orelse continue;
        if (!space.has_port_notification_watch) continue;
        space.has_port_notification_watch = false;
        var ports = space.local_ports.iterator();
        while (ports.next()) |entry| {
            const port = entry.value_ptr;
            if (port.dead_name_notify) |target| {
                space.has_port_notification_watch = true;
                if (port.kind == .send and port.target != null and
                    machReceiveOwner(processes, port.target.?) == null and machReceiveInTransit(processes, port.target.?) == null)
                {
                    port.kind = .dead;
                    port.target = null;
                }
                if (port.kind == .dead) switch (queuePortNotification(processes, words, target, mach.dead_name_notification, entry.key_ptr.*)) {
                    .queued => {
                        port.refs +|= 1;
                        port.dead_name_notify = null;
                    },
                    .dropped => port.dead_name_notify = null,
                    .retry => {},
                };
                if (port.send_possible == .armed and port.kind != .dead)
                    deliverSendPossible(processes, words, .{ .task = task_entry.key_ptr.*, .name = entry.key_ptr.* }, port, target);
            }
            const notification = port.no_senders orelse continue;
            if (port.kind != .receive) continue;
            space.has_port_notification_watch = true;
            if (port.make_send_count < notification.sync or port.refs != 0) continue;
            const endpoint: mach.Endpoint = .{ .task = task_entry.key_ptr.*, .name = entry.key_ptr.* };
            if (hasMachSendRights(processes, port.receiveIdentity(endpoint))) continue;
            if (queuePortNotification(processes, words, notification.destination, mach.no_senders_notification, port.make_send_count) != .retry)
                port.no_senders = null;
        }
    }
}

pub fn machReceiveMappingArguments(length: usize) [6]usize {
    const flags: linux.MAP = .{ .TYPE = .PRIVATE, .ANONYMOUS = true };
    return .{ 0, length, 3, @as(u32, @bitCast(flags)), std.math.maxInt(usize), 0 };
}

/// Tell mach_msg2_trap from mach_msg_trap by the trap number.
fn isMachMessage2(regs: Registers) bool {
    if (arm) return @as(i32, @bitCast(@as(u32, @truncate(regs.x[16])))) == -47;
    return regs.orig_rax == machNumber(47);
}

/// mach_msg2_trap has eight arguments. Darwin x86_64 passes the last two on
/// the user stack, after the return address.
fn machMessageArguments(pid: linux.pid_t, regs: Registers) ?[8]usize {
    if (arm) return regs.x[0..8].*;
    var args: [8]usize = @splat(0);
    args[0..6].* = syscallArguments(regs);
    if (isMachMessage2(regs) and !readGuest(pid, regs.rsp +% @sizeOf(usize), std.mem.sliceAsBytes(args[6..8]))) return null;
    return args;
}

const ReceiveStart = union(enum) {
    done: isize,
    /// The message has out-of-line memory and needs a host mapping of this length first.
    map: usize,
    /// Nothing is ready and the deadline is not yet.
    wait,
};

/// Make the receive of a mach_msg call and take a message that is ready.
/// A `deadline_given` of 0 means the deadline comes from the timeout argument.
fn startMachReceive(pid: linux.pid_t, task_state: *TraceState, args: [8]usize, msg2: bool, receive_size: u32, deadline_given: u64, receive: *MachReceive) ReceiveStart {
    const now = monotonicTicks();
    const timeout: u64 = if (msg2) @as(u32, @truncate(args[7])) else @as(u32, @truncate(args[5]));
    const computed = if (args[1] & 0x100 != 0) now +| (timeout * std.time.ns_per_ms) else std.math.maxInt(u64);
    const deadline = if (deadline_given != 0) deadline_given else computed;
    receive.* = .{
        .name = @truncate(if (msg2) args[5] >> 32 else args[4]),
        .address = args[0],
        .size = receive_size,
        .deadline = deadline,
        .trailer = mach.Trail.requested(args[1]) orelse return .{ .done = mach.invalid_data },
        .large = args[1] & 4 != 0,
        .large_identity = args[1] & 8 != 0,
    };
    const received = receiveLocalMachMessage(pid, task_state, receive.*);
    if (received < 0) return .{ .map = @intCast(-received) };
    if (received != mach.receive_timed_out or deadline <= now) return .{ .done = received };
    return .wait;
}

/// The work after a mach_msg call of the caller task. True when it delivered notifications.
pub fn afterMachMessage(task_state: *TraceState, result: isize, processes: *TraceProcesses, words: *[scratch_slots]u32) bool {
    if (result != mach.receive_too_large and !task_state.mach_space.?.notification_queue_full) return false;
    deliverReceiveNotifications(processes, words, result == mach.receive_too_large);
    return true;
}

fn beginMachReceive(pid: linux.pid_t, regs: *Registers, state: *TraceState, task_state: *TraceState, scratch_address: usize, host_number: *i32, processes: *TraceProcesses, words: *[scratch_slots]u32, args: [8]usize, receive_size: u32) isize {
    var receive: MachReceive = undefined;
    switch (startMachReceive(pid, task_state, args, isMachMessage2(regs.*), receive_size, 0, &receive)) {
        .done => |result| return result,
        .map => |length| {
            state.mach_receive_mapping = .{ .receive = receive, .length = length };
            setArguments(regs, machReceiveMappingArguments(length));
            host_number.* = @backingInt(linux.SYS.mmap);
            return 0;
        },
        .wait => {},
    }
    var used: SlotMask = 0;
    var tasks = processes.valueIterator();
    while (tasks.next()) |thread| {
        if (thread.timer_wait) |waiting| used |= slotBit(waiting.slot);
        if (thread.mach_send_wait) |waiting| used |= slotBit(waiting.slot);
    }
    receive.slot = @ctz(~used);
    if (receive.slot == scratch_slots) return mach.receive_vm_space;
    const wait_args = machWaitArguments(pid, task_state, receive, scratch_address, &words[receive.slot]) orelse return mach.invalid_data;
    task_state.mach_space.?.trackReceiver(pid) catch return mach.receive_vm_space;
    setArguments(regs, wait_args);
    host_number.* = @backingInt(linux.SYS.futex);
    state.timer_wait = receive;
    return 0;
}

fn bootstrapMessage(pid: linux.pid_t, task_pid: linux.pid_t, task: *TraceState, registry: *BootstrapRegistry, processes: *TraceProcesses, id: u32, address: usize, sent_size: usize, capacity: usize, config_pid: ?linux.pid_t, notify_pid: ?linux.pid_t, host_keychain: bool) isize {
    const allocator = std.heap.page_allocator;
    if (trace_bootstrap_session.handles(id)) return trace_bootstrap_session.message(pid, id, address, sent_size, capacity);
    var input: [188]u8 = undefined;
    var reply: [96]u8 = undefined;
    const expected: usize = switch (id) {
        402 => 168,
        404 => 188,
        else => return mach.invalid_destination,
    };
    if (sent_size != expected or !readGuest(pid, address, input[0..expected])) return mach.invalid_data;
    const flags = std.mem.readInt(u64, input[expected - 8 ..][0..8], .little);
    const privileged_server: u64 = 1 << 3; // BOOTSTRAP_PRIVILEGED_SERVER
    const xpc_service: u64 = 1 << 8; // BOOTSTRAP_XPC_SERVICE
    if (flags & ~(if (id == 404) privileged_server | xpc_service else 0) != 0) return mach.invalid_data;
    if (id == 404 and std.mem.readInt(u32, input[160..164], .little) != 0) return mach.invalid_data;
    const end = std.mem.indexOfScalar(u8, input[32..160], 0) orelse return mach.invalid_data;
    if (end == 0) return mach.invalid_data;
    const service = input[32..][0..end];
    const privileged_pid = if (std.mem.eql(u8, service, configd_service))
        config_pid
    else if (std.mem.eql(u8, service, notifyd_service))
        notify_pid
    else
        null;
    if (id == 404) {
        if (task.guest_sandbox) |*policy| {
            const asker = task.namespace_pid orelse task_pid;
            const denied = machLookupDenied(policy, service, false, false, asker);
            if (denied and (flags & xpc_service == 0 or machLookupDenied(policy, service, false, true, asker))) {
                const result = mach.vmReply(id, null, null, 1100, &reply); // BOOTSTRAP_NOT_PRIVILEGED.
                if (result.len > capacity) return mach.receive_too_large;
                return if (writeGuest(pid, address, result)) 0 else mach.invalid_data;
            }
        }
    }
    const existing = registry.get(service);
    const registered = if (existing) |candidate| endpoint: {
        if (machReceiveOwner(processes, candidate) != null) break :endpoint candidate;
        if (registry.fetchRemove(service)) |removed| allocator.free(removed.key);
        break :endpoint null;
    } else null;
    const endpoint = registered orelse if (id == 404 and host_keychain and std.mem.eql(u8, service, secd_service))
        host_keychain_endpoint
    else
        null;
    // Only session-managed daemons may satisfy these privileged lookups.
    const trusted_service = if (endpoint) |owner| privileged_pid == owner.task else false;
    const error_code: u32 = if (id == 402 and privileged_pid != null and task_pid != privileged_pid.?)
        1100
    else if (id == 402 and endpoint != null)
        1101
    else if (id == 404 and endpoint == null)
        1102
    else if (flags & privileged_server != 0 and trace.guestEuid(task) != 0 and !trusted_service)
        1100
    else
        0;
    if (error_code != 0) {
        const result = mach.vmReply(id, null, null, error_code, &reply);
        if (result.len > capacity) return mach.receive_too_large;
        return if (writeGuest(pid, address, result)) 0 else mach.invalid_data;
    }
    if (capacity < (if (id == 402) @as(usize, 72) else 92)) return mach.receive_too_large;
    if (id == 402 and registry.count() >= bootstrap_service_limit) return mach.receive_vm_space;
    const owned_name = if (id == 402) allocator.dupe(u8, service) catch return mach.receive_vm_space else null;
    if (owned_name != null) registry.ensureUnusedCapacity(allocator, 1) catch {
        allocator.free(owned_name.?);
        return mach.receive_vm_space;
    };
    const port = allocateLocalPort(pid, null, if (endpoint) |target| .{ .kind = .send, .refs = 1, .target = target } else .{}, task) orelse {
        if (owned_name) |key| allocator.free(key);
        return mach.receive_vm_space;
    };
    const bytes = mach.bootstrapReply(id, port, if (endpoint) |target| target.task else task_pid, trusted_service, &reply);
    if (!writeGuest(pid, address, bytes)) {
        task.mach_space.?.removePort(port);
        if (owned_name) |key| allocator.free(key);
        return mach.invalid_data;
    }
    if (owned_name) |key| registry.putAssumeCapacity(key, .{ .task = task_pid, .name = port });
    return 0;
}

const lookup_secd_id = 404;

/// True when a bootstrap look up must reach the host keychain bridge instead of launchd.
fn hostKeychainLookup(host_keychain: bool, to_launchd_root: bool, id: u32, service: []const u8) bool {
    return host_keychain and to_launchd_root and id == lookup_secd_id and std.mem.eql(u8, service, secd_service);
}

fn launchdRootBootstrap(processes: *TraceProcesses) ?mach.Endpoint {
    var tasks = processes.valueIterator();
    while (tasks.next()) |task| {
        if (task.guest_init) if (task.launchd_root_bootstrap) |root| return root;
    }
    return null;
}

/// Answers a look up of the security service that goes to launchd. Returns null for every other message.
fn launchdKeychainLookup(pid: linux.pid_t, task_pid: linux.pid_t, task: *TraceState, processes: *TraceProcesses, destination: u32, id: u32, address: usize, sent_size: usize, capacity: usize, kernel_log: *sysctl.KernelMessages) ?isize {
    const right = task.mach_space.?.local_ports.get(destination) orelse return null;
    const target = right.target orelse return null;
    const root = launchdRootBootstrap(processes) orelse return null;
    var input: [188]u8 = undefined;
    if (id != lookup_secd_id or sent_size != input.len or !readGuest(pid, address, &input)) return null;
    const end = std.mem.indexOfScalar(u8, input[32..160], 0) orelse return null;
    if (!hostKeychainLookup(true, sameEndpoint(target, root), id, input[32..][0..end])) return null;
    var reply: [96]u8 = undefined;
    if (task.guest_sandbox) |*policy| {
        const asker = task.namespace_pid orelse task_pid;
        const flags = std.mem.readInt(u64, input[180..188], .little);
        const xpc_service: u64 = 1 << 8; // BOOTSTRAP_XPC_SERVICE
        if (machLookupDenied(policy, secd_service, false, false, asker) and
            (flags & xpc_service == 0 or machLookupDenied(policy, secd_service, false, true, asker)))
        {
            const result = mach.vmReply(id, null, null, 1100, &reply); // BOOTSTRAP_NOT_PRIVILEGED.
            if (result.len > capacity) return mach.receive_too_large;
            return if (writeGuest(pid, address, result)) 0 else mach.invalid_data;
        }
    }
    if (capacity < 92) return mach.receive_too_large;
    const port = allocateLocalPort(pid, null, .{ .kind = .send, .refs = 1, .target = host_keychain_endpoint }, task) orelse return mach.receive_vm_space;
    const bytes = mach.bootstrapReply(id, port, host_keychain_endpoint.task, false, &reply);
    if (!writeGuest(pid, address, bytes)) {
        task.mach_space.?.removePort(port);
        return mach.invalid_data;
    }
    kernel_log.print("Keychain: pid {d} security service look up served by host bridge\n", .{task_pid});
    return 0;
}

test "host keychain lookup decision" {
    try std.testing.expect(hostKeychainLookup(true, true, 404, secd_service));
    try std.testing.expect(!hostKeychainLookup(false, true, 404, secd_service));
    try std.testing.expect(!hostKeychainLookup(true, false, 404, secd_service));
    try std.testing.expect(!hostKeychainLookup(true, true, 402, secd_service));
    try std.testing.expect(!hostKeychainLookup(true, true, 404, "com.apple.trustd"));
}

pub fn builtinSendRefs(task: *TraceState, processes: *TraceProcesses, group: linux.pid_t, name: u32) ?*u16 {
    if (name == mach.task_port) return &task.mach_space.?.task_port_refs;
    if (name == mach.host_port) return &task.mach_space.?.host_port_refs;
    if (name == mach.thread_port) return &task.thread_port_refs;
    if (name < thread_port_base or name >= thread_port_limit or task.mach_space.?.local_ports.contains(name)) return null;
    var entries = processes.valueIterator();
    while (entries.next()) |thread| {
        if (thread.thread_port_name == name and thread.thread_group == group and thread.exit_status == null)
            return &thread.thread_port_refs;
    }
    return null;
}

pub fn builtinSendModRefs(refs: *u16, deallocate: bool, args: [6]usize) isize {
    if (refs.* == 0) return 15; // KERN_INVALID_NAME
    if (!deallocate and args[2] != 0) return 17; // KERN_INVALID_RIGHT
    const delta: i32 = if (deallocate) -1 else @bitCast(@as(u32, @truncate(args[3])));
    const maximum = std.math.maxInt(u16);
    const count = @as(i64, refs.*) + delta;
    if (delta < -@as(i32, maximum) or delta > maximum or count < 0) return 18; // KERN_INVALID_VALUE
    if (refs.* != maximum or count == 0) refs.* = @intCast(@min(maximum, count));
    return 0;
}

fn parseMachPortDescriptors(payload: []const u8, offsets: []const usize, task: *const TraceState, pid: linux.pid_t, header_move: ?u32, destination: mach.Endpoint, reply: ?mach.Endpoint, destination_in_transit: bool, output: []mach.LocalMessage.PortDescriptor) ?[]mach.LocalMessage.PortDescriptor {
    const count = offsets.len;
    const size = mach.LocalMessage.port_descriptor_size;
    for (output[0..count], offsets, 0..) |*right, descriptor_offset, index| {
        const descriptor = payload[descriptor_offset..][0..size];
        const name = std.mem.readInt(u32, descriptor[0..4], .little);
        if (name == 0) {
            right.* = .{ .empty = switch (descriptor[10]) {
                16 => 16,
                17, 19, 20 => 17,
                18, 21 => 18,
                else => return null,
            } };
            continue;
        }
        var moves: usize = 1 + @as(usize, @intFromBool(header_move == name));
        if (descriptor[10] == 17) {
            for (0..index) |previous_index| {
                const previous = payload[offsets[previous_index]..][0..size];
                if (previous[10] == 17 and std.mem.readInt(u32, previous[0..4], .little) == name) moves += 1;
            }
        }
        if (name == mach.task_port) {
            if ((descriptor[10] != 17 and descriptor[10] != 19) or task.mach_space.?.task_port_refs == 0 or
                (descriptor[10] == 17 and moves > task.mach_space.?.task_port_refs)) return null;
            right.* = .{ .task = .{ .task = pid, .name = task.task_generation } };
            continue;
        }
        if (name >= mach.memory_port_base and name < mach.memory_port_limit) {
            if (descriptor[10] != 17 and descriptor[10] != 19) return null;
            for (task.memory_entries.items) |entry| {
                if (entry.port != name) continue;
                if (descriptor[10] == 17 and moves > entry.send_refs) return null;
                right.* = .{ .memory = entry.object };
                break;
            } else return null;
            continue;
        }
        const port = task.mach_space.?.local_ports.getPtr(name) orelse return null;
        if (port.timer) return null;
        if (port.kind == .task) {
            if ((descriptor[10] != 17 and descriptor[10] != 19) or port.refs == 0 or
                (descriptor[10] == 17 and moves > port.refs)) return null;
            right.* = .{ .task = port.target.? };
            continue;
        }
        switch (descriptor[10]) {
            16 => { // MOVE_RECEIVE
                const identity = port.receiveIdentity(.{ .task = pid, .name = name });
                if (destination_in_transit or port.kind != .receive or port.semaphore_count != null or
                    port.guard != null or sameEndpoint(identity, destination) or
                    (reply != null and sameEndpoint(identity, reply.?))) return null;
                for (0..count) |other_index| {
                    if (other_index == index) continue;
                    const other = payload[offsets[other_index]..][0..size];
                    if (std.mem.readInt(u32, other[0..4], .little) == name) return null;
                }
                // Keep transfer messages out of an in-transit queue so
                // ownership stays acyclic and a dropped message can free it.
                for (0..port.message_count) |offset| {
                    const queued = &port.messages[(port.message_head + offset) % port.messages.len];
                    for (queued.descriptors orelse continue) |other| {
                        if (other == .receive) return null;
                    }
                }
                right.* = .{ .receive = null };
                continue;
            },
            17, 19 => {
                if ((port.kind != .receive and port.kind != .send) or port.refs == 0) return null;
                if (descriptor[10] == 17) {
                    if (port.semaphore_count != null) return null;
                    if (moves > port.refs) return null;
                }
            },
            18 => { // MOVE_SEND_ONCE
                if (port.kind != .send_once or port.target == null or header_move == name) return null;
                for (0..index) |previous_index| {
                    const previous = payload[offsets[previous_index]..][0..size];
                    if (previous[10] == 18 and std.mem.readInt(u32, previous[0..4], .little) == name) return null;
                }
            },
            20, 21 => if (port.kind != .receive or port.semaphore_count != null) return null,
            else => return null,
        }
        right.* = .{ .port = .{
            .endpoint = port.target orelse port.receiveIdentity(.{ .task = pid, .name = name }),
            .send_once = descriptor[10] == 18 or descriptor[10] == 21,
        } };
    }
    return output[0..count];
}

const MachDescriptorLayout = struct { ports: []const usize, regions: []const usize };

fn parseMachDescriptorLayout(payload: []const u8, port_offsets: *[mach.LocalMessage.max_port_descriptors]usize, region_offsets: *[mach.LocalMessage.max_port_descriptors]usize) ?MachDescriptorLayout {
    if (payload.len < 4) return null;
    const count = std.mem.readInt(u32, payload[0..4], .little);
    if (count > mach.LocalMessage.max_port_descriptors) return null;
    var offset: usize = 4;
    var port_count: usize = 0;
    var region_count: usize = 0;
    for (0..count) |_| {
        if (payload.len - offset < 12) return null;
        switch (payload[offset + 11]) {
            0 => {
                port_offsets[port_count] = offset;
                port_count += 1;
                offset += 12;
            },
            1, 2, 3 => { // OOL memory, OOL ports, OOL volatile memory.
                if (payload.len - offset < 16) return null;
                region_offsets[region_count] = offset;
                region_count += 1;
                offset += 16;
            },
            else => return null,
        }
    }
    return .{ .ports = port_offsets[0..port_count], .regions = region_offsets[0..region_count] };
}

const MachSendSpace = struct { task: *const TraceState, group: linux.pid_t };

fn copyMachOutOfLine(pid: linux.pid_t, allocator: std.mem.Allocator, payload: []u8, offsets: []const usize, queued_bytes: usize, sender_unmap: ?*@FieldType(TraceState, "removed_mapping"), space: ?MachSendSpace) ![]mach.LocalMessage.OutOfLine {
    var regions: [mach.LocalMessage.max_port_descriptors]mach.LocalMessage.OutOfLine = undefined;
    var used: usize = 0;
    errdefer for (regions[0..used]) |region| region.deinit(allocator);
    var copied: usize = 0;
    for (offsets) |offset| {
        const descriptor = payload[offset..][0..16];
        const port_array = descriptor[11] == 2;
        const count = std.mem.readInt(u32, descriptor[12..16], .little);
        const size = if (port_array) @as(usize, count) * @sizeOf(u32) else count;
        if (descriptor[8] > 1 or descriptor[9] > 1) return error.InvalidDescriptor;
        if (size > mach.port_out_of_line_capacity - copied) return error.InvalidDescriptor;
        copied += size;
        if (copied > mach.port_out_of_line_capacity - queued_bytes) return error.QueueFull;
        const source = std.mem.readInt(u64, descriptor[0..8], .little);
        if (descriptor[8] == 1 and size != 0) {
            const unmap = sender_unmap orelse return error.InvalidDescriptor;
            if (unmap.* != null) return error.InvalidDescriptor;
            const page = GuestPages.darwin_page;
            const start = std.mem.alignBackward(usize, source, page);
            const end = std.math.add(usize, source, size) catch return error.InvalidDescriptor;
            const rounded_end = std.mem.alignBackward(usize, std.math.add(usize, end, page - 1) catch return error.InvalidDescriptor, page);
            unmap.* = .{ .start = start, .end = rounded_end };
        }
        @memset(descriptor[0..8], 0);
        if (size == 0) continue;
        const bytes = try allocator.alloc(u8, size);
        regions[used] = .{ .bytes = bytes, .descriptor_offset = offset };
        used += 1;
        if (!readGuest(pid, source, bytes)) return error.InvalidDescriptor;
        if (port_array) {
            const sender = space orelse return error.InvalidDescriptor;
            const make_send = descriptor[10] == 20;
            const move_send = descriptor[10] == 17;
            if (!make_send and !move_send and descriptor[10] != 19) return error.InvalidDescriptor;
            const rights = try allocator.alloc(?mach.Endpoint, count);
            regions[used - 1].send_rights = rights;
            regions[used - 1].make_send = make_send;
            regions[used - 1].move_send = move_send;
            const memory_rights = try allocator.alloc(?mach.MemoryRight, count);
            @memset(memory_rights, null);
            regions[used - 1].memory_rights = memory_rights;
            for (rights, 0..) |*right, index| {
                const name = std.mem.readInt(u32, bytes[index * 4 ..][0..4], .little);
                if (name == 0 or name == std.math.maxInt(u32)) {
                    right.* = null;
                    continue;
                }
                var moves: usize = 1;
                if (move_send) for (0..index) |previous| {
                    if (std.mem.readInt(u32, bytes[previous * 4 ..][0..4], .little) == name) moves += 1;
                };
                if (name >= mach.memory_port_base and name < mach.memory_port_limit) {
                    if (make_send) return error.InvalidDescriptor;
                    right.* = null;
                    for (sender.task.memory_entries.items) |entry| {
                        if (entry.port != name) continue;
                        if (move_send and moves > entry.send_refs) return error.InvalidDescriptor;
                        const duplicate = linux.fcntl(entry.object.fd, linux.F.DUPFD_CLOEXEC, 0);
                        if (linux.errno(duplicate) != .SUCCESS) return error.OutOfMemory;
                        memory_rights[index] = entry.object;
                        memory_rights[index].?.fd = @intCast(duplicate);
                        break;
                    } else return error.InvalidDescriptor;
                    continue;
                }
                const port = sender.task.mach_space.?.local_ports.getPtr(name) orelse return error.InvalidDescriptor;
                if (port.timer or port.semaphore_count != null or
                    (port.kind != .receive and (make_send or port.kind != .send)) or
                    (!make_send and port.refs == 0) or (move_send and moves > port.refs)) return error.InvalidDescriptor;
                right.* = port.target orelse port.receiveIdentity(.{ .task = sender.group, .name = name });
            }
            descriptor[10] = 17; // Copyout produces send rights.
        }
    }
    return allocator.dupe(mach.LocalMessage.OutOfLine, regions[0..used]);
}

fn logMachMapShortage(log: *sysctl.KernelMessages, pid: linux.pid_t, reason: []const u8) void {
    var buffer: [128]u8 = undefined;
    const line = std.fmt.bufPrint(&buffer, "Mach: pid {d} vm_map failed ({s})\n", .{ pid, reason }) catch return;
    log.append(line);
}

pub const KeychainJob = struct {
    /// The host serves one request at a time, and a request can wait for a user
    /// prompt. A request holds at most 64 KiB, so a full queue holds at most 512 KiB.
    pub const queue_limit = 8;
    /// errSecInteractionNotAllowed. The client sees a temporary failure and does
    /// not replace an item that it did not find.
    const busy_status = -25308;

    const Result = struct {
        message: ?mach.LocalMessage = null,
        failure: ?anyerror = null,
    };

    /// The reply port of a client and the task generation that sent the request.
    const Client = struct {
        recipient: mach.Endpoint,
        identity: mach.Endpoint,
        generation: u32,

        /// The reply port of the client, while the task that sent the request has it.
        /// An exec removes the ports of a task, so a request from before an exec has none.
        fn replyPort(self: Client, processes: *TraceProcesses) ?*mach.LocalPort {
            const task = processes.getPtr(self.recipient.task) orelse return null;
            if (task.task_generation != self.generation) return null;
            const space = task.mach_space orelse return null;
            const port = space.local_ports.getPtr(self.recipient.name) orelse return null;
            const identity = port.receiveIdentity(self.recipient);
            if (port.kind != .receive or identity.task != self.identity.task or identity.name != self.identity.name) return null;
            return port;
        }

        fn alive(self: Client, processes: *TraceProcesses) bool {
            return self.replyPort(processes) != null;
        }
    };

    const Request = struct {
        call: KeychainCall,
        regions: []mach.LocalMessage.OutOfLine,
        executable: [32]u8,
        client: Client,
    };

    const Queue = struct {
        items: [queue_limit]Request = undefined,
        head: usize = 0,
        count: usize = 0,

        fn push(self: *Queue, request: Request) error{QueueFull}!void {
            if (self.count == queue_limit) return error.QueueFull;
            self.items[(self.head + self.count) % queue_limit] = request;
            self.count += 1;
        }

        /// Removes the oldest request of a live client. Frees the requests of clients that exited.
        fn popLive(self: *Queue, processes: *TraceProcesses) ?Request {
            while (self.count != 0) {
                const request = self.items[self.head];
                self.head = (self.head + 1) % queue_limit;
                self.count -= 1;
                if (request.client.alive(processes)) return request;
                freeRequest(request.regions);
            }
            return null;
        }

        /// Frees the requests of clients that exited and keeps the order of the others.
        fn prune(self: *Queue, processes: *TraceProcesses) void {
            var kept: usize = 0;
            for (0..self.count) |offset| {
                const request = self.items[(self.head + offset) % queue_limit];
                if (!request.client.alive(processes)) {
                    freeRequest(request.regions);
                    continue;
                }
                self.items[(self.head + kept) % queue_limit] = request;
                kept += 1;
            }
            self.count = kept;
        }

        fn clear(self: *Queue) void {
            while (self.count != 0) {
                freeRequest(self.items[self.head].regions);
                self.head = (self.head + 1) % queue_limit;
                self.count -= 1;
            }
        }
    };

    ready: std.atomic.Value(bool) = .init(false),
    future: ?std.Io.Future(Result) = null,
    client: Client = undefined,
    queue: Queue = .{},
    lost_replies: u32 = 0,

    /// Returns false when only one worker started. The bridge then works, but the
    /// next request can need a new thread, which fails after the namespace change.
    pub fn prepare(io: std.Io) !bool {
        // The tracer selects the guest PID namespace for future children
        // when dispatching its first job. Linux rejects new threads after
        // that, so create the workers before then. A finished job can keep
        // its worker for a short time after the tracer reads the result, so
        // the next job needs a second worker.
        var started: std.atomic.Value(u32) = .init(0);
        var first = try io.concurrent(warmWorker, .{&started});
        var second = io.concurrent(warmWorker, .{&started}) catch {
            started.store(2, .release);
            first.await(io);
            return false;
        };
        first.await(io);
        second.await(io);
        return true;
    }

    fn warmWorker(started: *std.atomic.Value(u32)) void {
        _ = started.fetchAdd(1, .acq_rel);
        while (started.load(.acquire) < 2) std.atomic.spinLoopHint();
    }

    fn work(ready: *std.atomic.Value(bool), host: SecretService.Host, call: KeychainCall, regions: []mach.LocalMessage.OutOfLine, executable: [32]u8) Result {
        defer ready.store(true, .release);
        const allocator = std.heap.page_allocator;
        defer freeRequest(regions);
        var backend = host.connectInteractive(allocator) catch |err| return .{
            .message = call.encodeReply(allocator, keychain_message.backendFailure(err)) catch null,
            .failure = err,
        };
        defer backend.deinit();
        const application = std.fmt.bytesToHex(executable, .lower);
        const message = call.handle(allocator, &backend, &host.guest_scope, &application) catch |err| return .{
            .message = call.encodeReply(allocator, keychain_message.backendFailure(err)) catch null,
            .failure = err,
        };
        return .{ .message = message };
    }

    fn freeRequest(regions: []mach.LocalMessage.OutOfLine) void {
        const allocator = std.heap.page_allocator;
        for (regions) |region| {
            std.crypto.secureZero(u8, region.bytes);
            allocator.free(region.bytes);
        }
        allocator.free(regions);
    }

    pub fn cancel(self: *KeychainJob, io: std.Io) void {
        if (self.future) |*future| {
            const result = future.cancel(io);
            if (result.message) |message| message.deinit(std.heap.page_allocator);
            self.future = null;
        }
        self.queue.clear();
    }

    /// Adds the request after it removes the requests of clients that exited.
    /// Returns false when the queue is still full.
    fn admit(self: *KeychainJob, request: Request, processes: *TraceProcesses) bool {
        self.queue.prune(processes);
        self.queue.push(request) catch return false;
        return true;
    }

    /// Takes the request, and serves it now or after the requests before it.
    fn submit(self: *KeychainJob, host: SecretService.Host, request: Request, processes: *TraceProcesses, words: *[scratch_slots]u32, log: *sysctl.KernelMessages) void {
        if (!self.admit(request, processes)) {
            self.fail(request, busy_status, processes, words, log);
            freeRequest(request.regions);
            return;
        }
        self.startNext(host, processes, words, log);
    }

    fn startNext(self: *KeychainJob, host: SecretService.Host, processes: *TraceProcesses, words: *[scratch_slots]u32, log: *sysctl.KernelMessages) void {
        while (self.future == null) {
            const request = self.queue.popLive(processes) orelse return;
            self.client = request.client;
            self.ready.store(false, .monotonic);
            self.future = host.io.concurrent(work, .{ &self.ready, host, request.call, request.regions, request.executable }) catch |err| {
                self.fail(request, keychain_message.backendFailure(err).failure, processes, words, log);
                freeRequest(request.regions);
                continue;
            };
        }
    }

    /// Puts an error reply on the reply port of the client.
    fn fail(self: *KeychainJob, request: Request, status: i32, processes: *TraceProcesses, words: *[scratch_slots]u32, log: *sysctl.KernelMessages) void {
        const reply = request.call.encodeReply(std.heap.page_allocator, .{ .failure = status }) catch {
            self.lose(request.client, "reply not encoded", processes, log);
            return;
        };
        self.send(request.client, reply, processes, words, log);
    }

    fn send(self: *KeychainJob, client: Client, reply: mach.LocalMessage, processes: *TraceProcesses, words: *[scratch_slots]u32, log: *sysctl.KernelMessages) void {
        if (queueKeychainMessage(processes, words, client.recipient, client.identity, client.generation, reply)) return;
        reply.deinit(std.heap.page_allocator);
        self.lose(client, "reply port full or no memory", processes, log);
    }

    /// Logs a client that waits for a reply that does not come. A client that
    /// exited waits for nothing. The log has the 1st, 2nd, 4th, 8th and so on.
    fn lose(self: *KeychainJob, client: Client, reason: []const u8, processes: *TraceProcesses, log: *sysctl.KernelMessages) void {
        if (!client.alive(processes)) return;
        self.lost_replies +|= 1;
        if (!std.math.isPowerOfTwo(self.lost_replies)) return;
        log.print("Keychain: pid {d} gets no reply ({s}), {d} lost replies\n", .{ client.recipient.task, reason, self.lost_replies });
    }

    pub fn deliver(self: *KeychainJob, host: SecretService.Host, processes: *TraceProcesses, words: *[scratch_slots]u32, log: *sysctl.KernelMessages) void {
        const future = if (self.future) |*future| future else return;
        if (!self.ready.load(.acquire)) return;
        const result = future.await(host.io);
        self.future = null;
        if (result.failure) |err| switch (err) {
            error.DuplicateKeychainItem => {},
            else => log.print("Keychain: host request failed ({s})\n", .{@errorName(err)}),
        };
        if (result.message) |reply|
            self.send(self.client, reply, processes, words, log)
        else
            self.lose(self.client, "reply not encoded", processes, log);
        self.startNext(host, processes, words, log);
    }

    /// True while a request runs on the host or waits for it.
    pub fn busy(self: *const KeychainJob) bool {
        return self.future != null or self.queue.count != 0;
    }
};

const KeychainTestTask = struct {
    server: MachServer,
    processes: TraceProcesses = .empty,

    const reply_name = 7;

    fn init(self: *KeychainTestTask) void {
        self.* = .{ .server = MachServer.init(std.testing.allocator) };
    }

    fn deinit(self: *KeychainTestTask) void {
        var pids = self.processes.keyIterator();
        while (pids.next()) |pid| self.drain(pid.*);
        self.processes.deinit(std.testing.allocator);
        self.server.deinit();
    }

    /// A task with a receive port at `reply_name`.
    fn add(self: *KeychainTestTask, pid: linux.pid_t, generation: u32) !void {
        const allocator = std.testing.allocator;
        try self.processes.put(allocator, pid, .{
            .working_directory = try WorkingDirectory.init("/"),
            .task_generation = generation,
            .mach_space = try self.server.createTask(pid),
        });
        try self.processes.getPtr(pid).?.mach_space.?.local_ports.put(allocator, reply_name, .{ .kind = .receive });
    }

    /// Frees the replies on the reply port. The bridge allocates them from the page allocator.
    fn drain(self: *KeychainTestTask, pid: linux.pid_t) void {
        const port = self.processes.getPtr(pid).?.mach_space.?.local_ports.getPtr(reply_name) orelse return;
        port.discardMessages(std.heap.page_allocator);
    }

    /// Removes the task as an exit does.
    fn remove(self: *KeychainTestTask, pid: linux.pid_t) void {
        self.drain(pid);
        _ = self.processes.remove(pid);
        self.server.removeTask(pid);
    }
};

fn testKeychainRequest(sequence: u64, task: linux.pid_t, generation: u32) !KeychainJob.Request {
    const allocator = std.heap.page_allocator;
    const regions = try allocator.alloc(mach.LocalMessage.OutOfLine, 1);
    regions[0] = .{ .bytes = try allocator.dupe(u8, "query"), .descriptor_offset = 4 };
    const endpoint: mach.Endpoint = .{ .task = task, .name = KeychainTestTask.reply_name };
    return .{
        .call = .{ .sequence = sequence, .request = undefined },
        .regions = regions,
        .executable = @splat(0),
        .client = .{ .recipient = endpoint, .identity = endpoint, .generation = generation },
    };
}

test "keychain queue serves requests in order" {
    var tasks: KeychainTestTask = undefined;
    tasks.init();
    defer tasks.deinit();
    try tasks.add(10, 1);
    var queue: KeychainJob.Queue = .{};
    defer queue.clear();
    for (1..4) |sequence| try queue.push(try testKeychainRequest(sequence, 10, 1));
    for (1..4) |sequence| {
        const request = queue.popLive(&tasks.processes).?;
        defer KeychainJob.freeRequest(request.regions);
        try std.testing.expectEqual(sequence, request.call.sequence);
    }
    try std.testing.expect(queue.popLive(&tasks.processes) == null);
}

test "keychain queue refuses a request when it is full" {
    var tasks: KeychainTestTask = undefined;
    tasks.init();
    defer tasks.deinit();
    try tasks.add(10, 1);
    var job: KeychainJob = .{};
    defer job.queue.clear();
    for (0..KeychainJob.queue_limit) |sequence| try std.testing.expect(job.admit(try testKeychainRequest(sequence + 1, 10, 1), &tasks.processes));
    const extra = try testKeychainRequest(99, 10, 1);
    defer KeychainJob.freeRequest(extra.regions);
    try std.testing.expect(!job.admit(extra, &tasks.processes));
    const first = job.queue.popLive(&tasks.processes).?;
    KeychainJob.freeRequest(first.regions);
    try std.testing.expectEqual(1, first.call.sequence);
    try std.testing.expect(job.admit(try testKeychainRequest(100, 10, 1), &tasks.processes));
    try std.testing.expectEqual(KeychainJob.queue_limit, job.queue.count);
}

test "keychain queue makes space from the requests of clients that exited" {
    var tasks: KeychainTestTask = undefined;
    tasks.init();
    defer tasks.deinit();
    try tasks.add(10, 1);
    try tasks.add(20, 2);
    var job: KeychainJob = .{};
    defer job.queue.clear();
    for (0..KeychainJob.queue_limit) |index| {
        const pid: linux.pid_t = if (index % 2 == 0) 10 else 20;
        try std.testing.expect(job.admit(try testKeychainRequest(index + 1, pid, if (pid == 10) 1 else 2), &tasks.processes));
    }
    tasks.remove(20);
    try std.testing.expect(job.admit(try testKeychainRequest(100, 10, 1), &tasks.processes));
    try std.testing.expectEqual(KeychainJob.queue_limit / 2 + 1, job.queue.count);
    for ([_]u64{ 1, 3, 5, 7, 100 }) |sequence| {
        const request = job.queue.popLive(&tasks.processes).?;
        defer KeychainJob.freeRequest(request.regions);
        try std.testing.expectEqual(sequence, request.call.sequence);
    }
}

test "keychain queue skips the requests of a client that exited" {
    var tasks: KeychainTestTask = undefined;
    tasks.init();
    defer tasks.deinit();
    try tasks.add(10, 1);
    try tasks.add(20, 2);
    var queue: KeychainJob.Queue = .{};
    defer queue.clear();
    try queue.push(try testKeychainRequest(1, 10, 1));
    try queue.push(try testKeychainRequest(2, 20, 2));
    try queue.push(try testKeychainRequest(3, 30, 3));
    try queue.push(try testKeychainRequest(4, 10, 1));
    try queue.push(try testKeychainRequest(5, 20, 2));
    // A new task with the same PID is a different client.
    tasks.remove(10);
    try tasks.add(10, 4);
    try queue.push(try testKeychainRequest(6, 20, 2));
    const request = queue.popLive(&tasks.processes).?;
    defer KeychainJob.freeRequest(request.regions);
    try std.testing.expectEqual(2, request.call.sequence);
    // An exec removes the reply port.
    tasks.server.execTask(20);
    try std.testing.expect(queue.popLive(&tasks.processes) == null);
    try std.testing.expectEqual(0, queue.count);
}

test "keychain failure reply reaches the reply port of the client" {
    var tasks: KeychainTestTask = undefined;
    tasks.init();
    defer tasks.deinit();
    try tasks.add(10, 1);
    var words: [scratch_slots]u32 = @splat(0);
    var log: sysctl.KernelMessages = .{};
    var job: KeychainJob = .{};
    const request = try testKeychainRequest(42, 10, 1);
    defer KeychainJob.freeRequest(request.regions);
    job.fail(request, KeychainJob.busy_status, &tasks.processes, &words, &log);
    const port = tasks.processes.getPtr(10).?.mach_space.?.local_ports.getPtr(KeychainTestTask.reply_name).?;
    try std.testing.expectEqual(1, port.message_count);
    const expected = try request.call.encodeReply(std.testing.allocator, .{ .failure = KeychainJob.busy_status });
    defer expected.deinit(std.testing.allocator);
    const reply = port.messages[port.message_head];
    try std.testing.expectEqualSlices(u8, expected.payload, reply.payload);
    try std.testing.expectEqualSlices(u8, expected.out_of_line.?[0].bytes, reply.out_of_line.?[0].bytes);
    try std.testing.expectEqual(0, job.lost_replies);
    // A client that exited gets no reply and no log line.
    tasks.remove(10);
    job.fail(request, KeychainJob.busy_status, &tasks.processes, &words, &log);
    try std.testing.expectEqual(0, job.lost_replies);
}

/// Puts a keychain reply on the reply port of the client. Returns false when the port is gone or full.
fn queueKeychainMessage(processes: *TraceProcesses, words: *[scratch_slots]u32, recipient: mach.Endpoint, expected: mach.Endpoint, generation: u32, reply: mach.LocalMessage) bool {
    const client: KeychainJob.Client = .{ .recipient = recipient, .identity = expected, .generation = generation };
    const port = client.replyPort(processes) orelse return false;
    if (port.message_count == mach.port_queue_limit_kernel) return false;
    const bytes = reply.out_of_line.?[0].bytes.len;
    if (bytes > mach.port_out_of_line_capacity - port.out_of_line_bytes) return false;
    port.reserveMessage(std.heap.page_allocator) catch return false;
    port.messages[(port.message_head + port.message_count) % port.messages.len] = reply;
    port.message_count += 1;
    port.out_of_line_bytes += bytes;
    wakeMachReceivers(processes.getPtr(recipient.task).?, recipient.name, processes, words);
    return true;
}

/// Serves a message to the security service through the host bridge. With `bridge_only`
/// the bridge is the only server, so it also answers requests it cannot serve.
fn queueHostKeychainReply(pid: linux.pid_t, address: usize, sent_size: usize, id: u32, bits: u32, reply_identity: ?mach.Endpoint, reply_name: u32, task_pid: linux.pid_t, task: *TraceState, host: SecretService.Host, job: *KeychainJob, kernel_log: *sysctl.KernelMessages, bridge_only: bool, processes: *TraceProcesses, words: *[scratch_slots]u32) ?isize {
    const executable = task.executable_identity orelse return null;
    const target = reply_identity orelse return null;
    const port = task.mach_space.?.local_ports.getPtr(reply_name) orelse return null;
    var payload: [56]u8 = undefined;
    if (id != 0 or bits & mach.LocalMessage.complex_bit == 0 or sent_size != 24 + payload.len or
        !readGuest(pid, address + 24, &payload)) return null;
    const count = std.mem.readInt(u32, payload[16..20], .little);
    if (count == 0 or count > 64 * 1024 or payload[15] != 1 or payload[31] != 2)
        return null;
    const allocator = std.heap.page_allocator;
    const regions = copyMachOutOfLine(pid, allocator, &payload, &.{ 4, 20 }, 0, null, null) catch return null;
    var submitted = false;
    defer if (!submitted) KeychainJob.freeRequest(regions);
    const call = KeychainCall.decode(.{
        .id = id,
        .payload = &payload,
        .out_of_line = regions,
        .reply_target = target,
        .reply_disposition = 0,
        .received_disposition = 17,
    }) catch return null;
    const supported = if (call.request.genericPassword()) |_| true else |err| unsupported: {
        if (!task.keychain_query_logged) {
            task.keychain_query_logged = true;
            const persistent = ((call.request.query.find("r_PersistentRef") catch null) != null or
                (call.request.query.find("v_PersistentRef") catch null) != null);
            var names: [120]u8 = undefined;
            kernel_log.print("Keychain: pid {d} {s} not handled by host bridge ({s}{s}) query: {s}, later queries of this process not logged\n", .{
                task_pid, @tagName(call.request.operation), @errorName(err), if (persistent) ", persistent reference" else "", call.request.query.names(&names),
            });
        }
        break :unsupported false;
    };
    if (!supported and !bridge_only) return null;
    if (task.guest_sandbox) |policy| {
        if (policy.named_mach.denies(secd_service, false, policy.mach_lookup_denied))
            return mach.invalid_destination;
    }
    // libxpc ignores a failed send and waits for the reply forever.
    if (!supported) {
        const reply = call.unsupportedReply(allocator) catch return mach.receive_vm_space;
        if (!queueKeychainMessage(processes, words, .{ .task = task_pid, .name = reply_name }, target, task.task_generation, reply)) {
            reply.deinit(allocator);
            return 0x10000004; // MACH_SEND_TIMED_OUT
        }
        return 0;
    }
    if (port.message_count >= port.queue_limit) return 0x10000004; // MACH_SEND_TIMED_OUT
    submitted = true;
    job.submit(host, .{
        .call = call,
        .regions = regions,
        .executable = executable,
        .client = .{ .recipient = .{ .task = task_pid, .name = reply_name }, .identity = target, .generation = task.task_generation },
    }, processes, words, kernel_log);
    return 0;
}

fn auditPidVersion(task: *const TraceState) u32 {
    return if (task.audit_pid_version != 0) task.audit_pid_version else task.task_generation;
}

fn guestTaskInfo(pid: linux.pid_t, task: *const TraceState, message: *const [40]u8, reply: *[96]u8) ?[]const u8 {
    if (std.mem.readInt(u32, message[32..36], .little) == 15) { // TASK_AUDIT_TOKEN
        if (std.mem.readInt(u32, message[36..40], .little) < 8)
            return mach.vmReply(3405, null, null, 4, reply);
        var token = guest_process.auditToken(pid, auditPidVersion(task)) orelse return null;
        if (task.namespace_pid) |guest_pid| token[5] = @intCast(guest_pid);
        if (task.guest_init) @memset(token[1..5], 0);
        return mach.taskAuditTokenReply(token, reply);
    }
    const usage = guest_process.taskUsage(pid) orelse return null;
    return mach.taskInfoReply(message, usage, reply);
}

fn writeReplyCode(pid: linux.pid_t, address: usize, receive_size: u32, id: u32, code: u32) isize {
    var reply: [96]u8 = undefined;
    const bytes = mach.vmReply(id, null, null, code, &reply);
    if (bytes.len > receive_size) return mach.receive_too_large;
    return if (writeGuest(pid, address, bytes)) 0 else mach.invalid_data;
}

/// thread_create_running on the caller's task. A host clone starts the
/// thread, and the reply is written when the clone returns.
fn createMachThread(pid: linux.pid_t, regs: *Registers, state: *TraceState, processes: *TraceProcesses, host_number: *i32, address: usize, sent_size: u64, receive_size: u32) isize {
    const header_size = 40; // Header, NDR record, flavor and count.
    const state_size = 272; // ARM_THREAD_STATE64
    if (!arm) return writeReplyCode(pid, address, receive_size, 3412, 4); // KERN_INVALID_ARGUMENT
    if (sent_size != header_size + state_size) return mach.invalid_data;
    var request: [header_size + state_size]u8 = undefined;
    if (!readGuest(pid, address, &request)) return mach.invalid_data;
    const flavor = std.mem.readInt(u32, request[32..36], .little);
    const count = std.mem.readInt(u32, request[36..40], .little);
    if (flavor != 6 or count != state_size / 4) return writeReplyCode(pid, address, receive_size, 3412, 4);

    var words: [33]u64 = undefined;
    for (&words, 0..) |*word, index| word.* = std.mem.readInt(u64, request[header_size + index * 8 ..][0..8], .little);
    const machine: trace.MachThreadState = .{ .x = words[0..29].*, .fp = words[29], .lr = words[30], .sp = words[31], .pc = words[32] };
    const slot = @ctz(trace.availableThreadSlots(processes));
    if (slot == scratch_slots) return writeReplyCode(pid, address, receive_size, 3412, 6); // KERN_RESOURCE_SHORTAGE

    state.new_thread = .{ .slot = slot, .mach_state = machine };
    state.mach_thread_reply = .{ .address = address, .receive_size = receive_size };
    setArguments(regs, .{ trace.pthread_clone_flags, machine.sp, 0, 0, 0, 0 });
    host_number.* = @backingInt(linux.SYS.clone);
    return 0;
}

/// thread_terminate on the caller's own thread. The thread exits and gets no reply.
fn terminateMachThread(regs: *Registers, state: *TraceState, host_number: *i32, sent_size: u64) isize {
    if (sent_size != 24) return mach.invalid_data;
    state.terminating_thread = true;
    setArguments(regs, .{ 0, 0, 0, 0, 0, 0 });
    host_number.* = @backingInt(linux.SYS.exit);
    return 0;
}

/// thread_terminate, thread_get_state, thread_set_state, thread_suspend,
/// thread_resume, thread_abort and thread_abort_safely on a thread of the
/// caller's task. A message that must see the target stopped returns
/// defer_thread_stop until the target stops.
fn threadMessage(pid: linux.pid_t, state: *TraceState, processes: *TraceProcesses, words: *[scratch_slots]u32, task_pid: linux.pid_t, destination: u32, id: u32, address: usize, sent_size: u64, receive_size: u32) ?isize {
    if (id != 3600 and id != thread_set_exception_ports_id and (id < 3603 or id > 3608)) return null;
    const waited = state.thread_stop_wait;
    state.thread_stop_wait = null;
    const thread = guestThreadId(processes, task_pid, destination) orelse return null;
    const target = processes.getPtr(thread).?;
    if (id == thread_set_exception_ports_id) {
        const request = readExceptionPortsRequest(pid, address, sent_size) orelse return mach.invalid_data;
        const caller_task = processes.getPtr(task_pid) orelse state;
        const change = exceptionPortsChange(caller_task, task_pid, request);
        const written = writeReplyCode(pid, address, receive_size, id, change.code);
        if (written != 0 or change.code != 0) return written;
        setExceptionHandlers(&target.thread_exception_handlers, request.mask, change.handler);
        return 0;
    }
    const self = thread == pid;
    const replay = if (waited) |wait| wait.thread == thread else false;
    if (id != 3603 and id != 3604 and sent_size != 24) return mach.invalid_data;
    switch (id) {
        3600 => {
            if (target.workqueue_worker != null) return writeReplyCode(pid, address, receive_size, id, 5); // KERN_FAILURE
            target.terminate_requested = true;
            target.exit_instruction = syscallInstruction(state.syscall_registers);
            // A blocked syscall must end, so the thread can exit at its syscall exit.
            if (target.pending) {
                trace.request(linux.PTRACE.INTERRUPT, thread, 0, 0) catch {};
            } else if (!target.newborn) trace.interruptThread(thread, target);
            return writeReplyCode(pid, address, receive_size, id, 0);
        },
        3605 => {
            if (!replay) {
                target.suspend_count = std.math.add(u32, target.suspend_count, 1) catch
                    return writeReplyCode(pid, address, receive_size, id, 5);
                if (!self and holdThread(thread, target)) {
                    state.thread_stop_wait = .{ .thread = thread, .holds = false };
                    return defer_thread_stop;
                }
            }
            return writeReplyCode(pid, address, receive_size, id, 0);
        },
        3607, 3608 => {
            // A blocked syscall ends with EINTR, or MACH_RCV_INTERRUPTED for mach_msg.
            // A receive that waits in the shim sees `abort` in its area.
            if (!self and target.shim_wait != null) {
                abortShimWait(thread, target, processes.getPtr(task_pid) orelse state, words);
            } else if (!self and target.pending) trace.request(linux.PTRACE.INTERRUPT, thread, 0, 0) catch {};
            return writeReplyCode(pid, address, receive_size, id, 0);
        },
        3606 => {
            if (target.suspend_count == 0) return writeReplyCode(pid, address, receive_size, id, 5);
            target.suspend_count -= 1;
            return writeReplyCode(pid, address, receive_size, id, 0);
        },
        else => {
            if (!arm or (self and id == 3604)) return writeReplyCode(pid, address, receive_size, id, 4);
            if (!self and !replay and !trace.threadQuiescent(target)) {
                target.suspend_count = std.math.add(u32, target.suspend_count, 1) catch
                    return writeReplyCode(pid, address, receive_size, id, 5);
                if (!target.newborn) trace.interruptThread(thread, target);
                state.thread_stop_wait = .{ .thread = thread, .holds = true };
                return defer_thread_stop;
            }
            defer if (replay and waited.?.holds) {
                target.suspend_count -= 1;
            };
            return if (id == 3603)
                getThreadState(pid, thread, target, self, address, sent_size, receive_size)
            else
                setThreadState(pid, thread, target, address, sent_size, receive_size);
        },
    }
}

/// Interrupt a thread that has a new suspend. Returns true when the caller
/// must wait for the thread to stop.
fn holdThread(thread: linux.pid_t, target: *TraceState) bool {
    if (trace.threadQuiescent(target)) return false;
    if (!target.newborn) trace.interruptThread(thread, target);
    return true;
}

fn syscallInstruction(registers: Registers) usize {
    return if (arm) registers.pc - 4 else registers.rip - 2;
}

/// The registers the target thread has in guest code. A thread in a syscall
/// shows its registers from the syscall entry.
fn threadRegisters(thread: linux.pid_t, target: *const TraceState, self: bool) ?Registers {
    if (target.replaced_registers) |replaced| return replaced;
    if (self or target.pending) return target.syscall_registers;
    var registers: Registers = undefined;
    trace.readRegisters(thread, &registers) catch return null;
    return registers;
}

const arm_state_count: u32 = 68; // ARM_THREAD_STATE64_COUNT
const arm_unified_count = arm_state_count + 2; // ARM_THREAD_STATE_COUNT

/// Find the flavor and the offset of the ARM_THREAD_STATE64 words.
/// ARM_THREAD_STATE puts its own flavor and count first.
fn armStateHeader(flavor: u32) ?usize {
    return switch (flavor) {
        6 => 0, // ARM_THREAD_STATE64
        1 => 8, // ARM_THREAD_STATE
        else => null,
    };
}

fn getThreadState(pid: linux.pid_t, thread: linux.pid_t, target: *const TraceState, self: bool, address: usize, sent_size: u64, receive_size: u32) isize {
    var request: [40]u8 = undefined;
    if (sent_size != request.len or !readGuest(pid, address, &request)) return mach.invalid_data;
    const flavor = std.mem.readInt(u32, request[32..36], .little);
    const capacity = std.mem.readInt(u32, request[36..40], .little);
    const header = armStateHeader(flavor) orelse return writeReplyCode(pid, address, receive_size, 3603, 4);
    const count: u32 = if (header == 0) arm_state_count else arm_unified_count;
    if (capacity < count) return writeReplyCode(pid, address, receive_size, 3603, 4);
    const registers = threadRegisters(thread, target, self) orelse return writeReplyCode(pid, address, receive_size, 3603, 5);

    const size = 40 + count * 4;
    if (size > receive_size) return mach.receive_too_large;
    var reply: [40 + arm_unified_count * 4 + 8]u8 = undefined;
    _ = mach.migReply(3603, size, false, &reply);
    reply[28] = 1; // NDR int representation
    std.mem.writeInt(u32, reply[36..40], count, .little);
    _ = encodeArmState(registers, flavor, reply[40..][0 .. arm_unified_count * 4]);
    return if (writeGuest(pid, address, reply[0..size])) 0 else mach.invalid_data;
}

/// Write the thread state of `flavor` into `out`. Returns the count of 32-bit
/// words, or null for a flavor that is not an ARM thread state.
fn encodeArmState(registers: Registers, flavor: u32, out: *[arm_unified_count * 4]u8) ?u32 {
    const header = armStateHeader(flavor) orelse return null;
    if (header != 0) {
        std.mem.writeInt(u32, out[0..4], 6, .little);
        std.mem.writeInt(u32, out[4..8], arm_state_count, .little);
    }
    const state = out[header..];
    for (registers.x[0..31], 0..) |value, index| std.mem.writeInt(u64, state[index * 8 ..][0..8], value, .little);
    std.mem.writeInt(u64, state[248..256], registers.sp, .little);
    std.mem.writeInt(u64, state[256..264], registers.pc, .little);
    std.mem.writeInt(u32, state[264..268], @truncate(registers.pstate), .little);
    std.mem.writeInt(u32, state[268..272], 0, .little);
    return if (header == 0) arm_state_count else arm_unified_count;
}

/// Read a thread state of `flavor` with `count` words into `registers`.
/// Returns false when the flavor, the count or the inner header is not valid.
fn decodeArmState(flavor: u32, count: u32, bytes: []const u8, registers: *Registers) bool {
    const header = armStateHeader(flavor) orelse return false;
    const expected: u32 = if (header == 0) arm_state_count else arm_unified_count;
    if (count != expected or bytes.len != @as(usize, count) * 4) return false;
    if (header != 0 and std.mem.readInt(u32, bytes[0..4], .little) != 6) return false;
    const state = bytes[header..];
    for (&registers.x, 0..) |*value, index| value.* = std.mem.readInt(u64, state[index * 8 ..][0..8], .little);
    registers.sp = std.mem.readInt(u64, state[248..256], .little);
    registers.pc = std.mem.readInt(u64, state[256..264], .little);
    // Only the condition flags come from the guest.
    const flags_mask: usize = 0xf000_0000;
    const cpsr = std.mem.readInt(u32, state[264..268], .little);
    registers.pstate = (registers.pstate & ~flags_mask) | (cpsr & flags_mask);
    return true;
}

fn setThreadState(pid: linux.pid_t, thread: linux.pid_t, target: *TraceState, address: usize, sent_size: u64, receive_size: u32) isize {
    var request: [40 + arm_unified_count * 4]u8 = undefined;
    if (sent_size < 40 or sent_size > request.len or !readGuest(pid, address, request[0..@intCast(sent_size)])) return mach.invalid_data;
    const flavor = std.mem.readInt(u32, request[32..36], .little);
    const count = std.mem.readInt(u32, request[36..40], .little);
    if (armStateHeader(flavor) == null or sent_size != 40 + @as(u64, count) * 4)
        return writeReplyCode(pid, address, receive_size, 3604, 4);
    var registers = threadRegisters(thread, target, false) orelse return writeReplyCode(pid, address, receive_size, 3604, 5);
    if (!decodeArmState(flavor, count, request[40..@intCast(sent_size)], &registers))
        return writeReplyCode(pid, address, receive_size, 3604, 4);
    if (target.pending) {
        target.replaced_registers = registers;
    } else {
        trace.writeRegisters(thread, &registers) catch return writeReplyCode(pid, address, receive_size, 3604, 5);
    }
    return writeReplyCode(pid, address, receive_size, 3604, 0);
}

const thread_set_exception_ports_id = 3613;
/// Task 0 endpoints belong to the tracer. The reply right of an exception
/// message names one of these endpoints.
const exception_reply_base: u32 = 0x4558_0000;
const exception_reply_count: u32 = 0x1_0000;
var next_exception_reply: u32 = 0;

/// The port and the message format for one exception type.
pub const MachExceptionHandler = struct {
    port: mach.Endpoint,
    behavior: u32,
    flavor: u32,
};

/// A thread that stopped on a fault and waits for its exception reply.
pub const MachExceptionWait = struct {
    pub const Level = enum { thread, task };

    reply: u32,
    port: mach.Endpoint,
    id: u32,
    level: Level,
    /// The reply carries a thread state for the faulting thread.
    state: bool,
    outcome: ?enum { handled, declined } = null,
};

const ExceptionPortsRequest = struct { name: u32, mask: u32, behavior: u32, flavor: u32 };

/// Read a task_set_exception_ports or thread_set_exception_ports request.
/// Both have one port descriptor, then the mask, the behavior and the flavor.
fn readExceptionPortsRequest(pid: linux.pid_t, address: usize, sent_size: u64) ?ExceptionPortsRequest {
    var body: [60]u8 = undefined;
    if (sent_size != body.len or !readGuest(pid, address, &body) or body[3] & 0x80 == 0 or
        std.mem.readInt(u32, body[24..28], .little) != 1 or body[38] != 19 or body[39] != 0)
        return null;
    return .{
        .name = std.mem.readInt(u32, body[28..32], .little),
        .mask = std.mem.readInt(u32, body[48..52], .little),
        .behavior = std.mem.readInt(u32, body[52..56], .little),
        .flavor = std.mem.readInt(u32, body[56..60], .little),
    };
}

/// Check a request against the caller's port space. A null port name removes
/// the handlers. Returns the KERN code and the new handler.
fn exceptionPortsChange(task: *TraceState, task_pid: linux.pid_t, request: ExceptionPortsRequest) struct { code: u32, handler: ?MachExceptionHandler } {
    if (request.mask & ~mach.exception_mask_valid != 0) return .{ .code = 4, .handler = null }; // KERN_INVALID_ARGUMENT
    switch (request.flavor) {
        0...7, 9, 10, 14...17, 27 => {},
        else => return .{ .code = 4, .handler = null },
    }
    if (request.name == 0) return .{ .code = 0, .handler = null };
    // A behavior with a thread state needs an ARM thread state flavor.
    const behavior = exception_message.Behavior.parse(request.behavior) orelse return .{ .code = 4, .handler = null };
    if (!arm or (behavior.state and armStateHeader(request.flavor) == null))
        return .{ .code = 46, .handler = null }; // KERN_NOT_SUPPORTED
    const port = task.mach_space.?.local_ports.getPtr(request.name) orelse return .{ .code = 4, .handler = null };
    if ((port.kind != .receive and port.kind != .send) or port.refs == 0) return .{ .code = 4, .handler = null };
    return .{ .code = 0, .handler = .{
        .port = port.target orelse port.receiveIdentity(.{ .task = task_pid, .name = request.name }),
        .behavior = request.behavior,
        .flavor = request.flavor,
    } };
}

fn setExceptionHandlers(handlers: *[mach.exception_type_count]?MachExceptionHandler, mask: u32, handler: ?MachExceptionHandler) void {
    for (handlers, 0..) |*slot, index| {
        if (mask & (@as(u32, 1) << @intCast(index)) != 0) slot.* = handler;
    }
}

const MachException = struct { kind: u32, codes: [2]u64 };

/// The exception XNU raises for the fault of a signal. A signal that another
/// process sent, and a signal that is not a fault, have no exception.
fn machExceptionFor(pid: linux.pid_t, signal: u8, info: *const linux.siginfo_t, registers: Registers) ?MachException {
    if (!arm or info.code <= 0) return null;
    const address: u64 = @intFromPtr(info.fields.sigfault.addr);
    if (signal == @backingInt(linux.SIG.SEGV)) {
        // SEGV_ACCERR is KERN_PROTECTION_FAILURE. Others are KERN_INVALID_ADDRESS.
        return .{ .kind = 1, .codes = .{ if (info.code == 2) 2 else 1, address } }; // EXC_BAD_ACCESS
    }
    if (signal == @backingInt(linux.SIG.BUS)) {
        // BUS_ADRALN is EXC_ARM_DA_ALIGN.
        return .{ .kind = 1, .codes = .{ if (info.code == 1) 0x101 else 1, address } };
    }
    const breakpoint = signal == @backingInt(linux.SIG.TRAP);
    if (!breakpoint and signal != @backingInt(linux.SIG.ILL)) return null;
    if (breakpoint and info.code != 1) return null; // Only TRAP_BRKPT comes from a BRK instruction.
    // XNU gives the instruction as the subcode.
    var instruction: u32 = 0;
    _ = readGuest(pid, registers.pc, std.mem.asBytes(&instruction));
    // EXC_BREAKPOINT with EXC_ARM_BREAKPOINT, or EXC_BAD_INSTRUCTION with EXC_ARM_UNDEFINED.
    return .{ .kind = if (breakpoint) 6 else 2, .codes = .{ 1, instruction } };
}

/// Send the exception of a fault signal to the handler of the thread, else
/// to the handler of its task, from `first` on. Returns true when a handler
/// got the message. The thread then stays stopped until the reply.
pub fn raiseMachException(processes: *TraceProcesses, words: *[scratch_slots]u32, thread: linux.pid_t, state: *TraceState, task: *TraceState, signal: u8, info: *const linux.siginfo_t, registers: Registers, first: MachExceptionWait.Level) bool {
    if (!arm) return false;
    const exception = machExceptionFor(thread, signal, info, registers) orelse return false;
    var level = first;
    while (true) {
        const handlers = if (level == .thread) &state.thread_exception_handlers else &task.exception_handlers;
        if (handlers[exception.kind]) |handler| {
            if (queueMachException(processes, words, handler, exception, registers, thread, state)) |wait| {
                state.mach_exception = wait;
                state.mach_exception.?.level = level;
                return true;
            }
        }
        if (level == .task) return false;
        level = .task;
    }
}

/// Queue the exception message of the handler behavior, as the kernel sends it.
fn queueMachException(processes: *TraceProcesses, words: *[scratch_slots]u32, handler: MachExceptionHandler, exception: MachException, registers: Registers, thread: linux.pid_t, faulting: *TraceState) ?MachExceptionWait {
    const behavior = exception_message.Behavior.parse(handler.behavior) orelse return null;
    const owner = machReceiveOwner(processes, handler.port) orelse return null;
    const receiver_task = processes.getPtr(owner.task).?;
    const port = receiver_task.mach_space.?.local_ports.getPtr(owner.name).?;
    if (port.message_count >= mach.port_queue_limit_kernel) return null;
    const allocator = std.heap.page_allocator;
    port.reserveMessage(allocator) catch return null;
    var state_bytes: [arm_unified_count * 4]u8 = undefined;
    const count = if (behavior.state) encodeArmState(registers, handler.flavor, &state_bytes) orelse return null else 0;
    const group = faulting.thread_group orelse thread;
    const rights: exception_message.Rights = if (owner.task == group)
        .{ .thread = faulting.thread_port_name, .task = mach.task_port }
    else
        .{ .thread = trace_foreign_task.thread_name_prefix | @as(u32, @intCast(thread)), .task = mach.task_read_prefix | @as(u32, @intCast(group)) };
    const payload = exception_message.encode(allocator, behavior, exception.kind, exception.codes, rights, handler.flavor, state_bytes[0 .. count * 4]) catch return null;
    next_exception_reply = (next_exception_reply + 1) % exception_reply_count;
    const reply = exception_reply_base + next_exception_reply;
    const id = behavior.id();
    port.messages[(port.message_head + port.message_count) % port.messages.len] = .{
        .id = id,
        .sender = mach.Sender.kernel,
        .reply_target = .{ .task = 0, .name = reply },
        .reply_disposition = 18, // The handler gets a send-once right.
        .received_disposition = 17,
        .payload = payload,
        .complex = behavior.identity,
    };
    port.message_count += 1;
    wakeMachReceivers(receiver_task, owner.name, processes, words);
    return .{ .reply = reply, .port = handler.port, .id = id, .level = .thread, .state = behavior.state };
}

fn machExceptionWait(processes: *TraceProcesses, reply: u32) ?struct { thread: linux.pid_t, wait: *MachExceptionWait } {
    if (reply < exception_reply_base or reply - exception_reply_base >= exception_reply_count) return null;
    var threads = processes.iterator();
    while (threads.next()) |entry| {
        if (entry.value_ptr.mach_exception) |*pending| {
            if (pending.reply == reply and pending.outcome == null) return .{ .thread = entry.key_ptr.*, .wait = pending };
        }
    }
    return null;
}

/// Apply the handler's reply to the thread that waits for it. A reply with
/// KERN_SUCCESS sets the thread state. Another code lets the signal continue.
/// Returns null when the reply right does not belong to an exception.
fn finishMachException(processes: *TraceProcesses, reply: u32, pid: linux.pid_t, address: usize, sent_size: u64) ?isize {
    const found = machExceptionWait(processes, reply) orelse return null;
    found.wait.outcome = .declined;
    // Header, NDR record and return code, then flavor, count and state.
    var message: [44 + arm_unified_count * 4]u8 = undefined;
    if (sent_size < 36 or sent_size > message.len or !readGuest(pid, address, message[0..@intCast(sent_size)]))
        return mach.invalid_data;
    const id = std.mem.readInt(u32, message[20..24], .little);
    const code = std.mem.readInt(u32, message[32..36], .little);
    if (id != found.wait.id + 100 or code != 0) return 0;
    if (!found.wait.state) {
        found.wait.outcome = .handled;
        return 0;
    }
    if (sent_size < 44) return 0;
    const flavor = std.mem.readInt(u32, message[36..40], .little);
    const count = std.mem.readInt(u32, message[40..44], .little);
    var registers: Registers = undefined;
    trace.readRegisters(found.thread, &registers) catch return 0;
    if (!decodeArmState(flavor, count, message[44..@intCast(sent_size)], &registers)) return 0;
    trace.writeRegisters(found.thread, &registers) catch return 0;
    found.wait.outcome = .handled;
    return 0;
}

fn declineMachException(processes: *TraceProcesses, reply: u32) bool {
    const found = machExceptionWait(processes, reply) orelse return false;
    found.wait.outcome = .declined;
    return true;
}

/// True while the parked thread waits for a reply that can still come. The
/// reply can no longer come when the handler port is gone and no task holds
/// the reply right.
fn machExceptionPending(processes: *TraceProcesses, state: *TraceState) bool {
    const wait = if (state.mach_exception) |*pending| pending else return false;
    if (wait.outcome != null) return false;
    if (machReceiveOwner(processes, wait.port) != null) return true;
    const right: mach.Endpoint = .{ .task = 0, .name = wait.reply };
    var tasks = processes.valueIterator();
    while (tasks.next()) |task| {
        const space = task.mach_space orelse continue;
        var ports = space.local_ports.valueIterator();
        while (ports.next()) |port| {
            if (port.kind == .send_once and port.target != null and sameEndpoint(port.target.?, right)) return true;
        }
    }
    wait.outcome = .declined;
    return false;
}

/// A send to a local port whose header passed the checks.
const LocalSend = struct {
    address: usize,
    options: usize,
    sent_size: usize,
    message_id: u64,
    timeout: u32,
    bits: u32,
    destination: u32,
    right: *mach.LocalPort,
    identity: mach.Endpoint,
    reply_target: u32,
    reply_identity: ?mach.Endpoint,
    reply_disposition: u32,

    fn disposition(send: LocalSend) u32 {
        return send.bits & 0xff;
    }

    fn local(send: LocalSend) u32 {
        return (send.bits >> 8) & 0xff;
    }

    fn moveSend(send: LocalSend) bool {
        return send.disposition() == 17;
    }

    fn once(send: LocalSend) bool {
        return send.disposition() == 18;
    }

    fn makeSend(send: LocalSend) bool {
        return send.disposition() == 20;
    }

    fn makeOnce(send: LocalSend) bool {
        return send.disposition() == 21;
    }

    /// Send-once rights go past the queue limit of the port.
    fn queueLimit(send: LocalSend, port: *const mach.LocalPort) usize {
        return if (send.once() or send.makeOnce()) mach.port_queue_limit_kernel else port.queue_limit;
    }
};

const LocalSendCheck = union(enum) { send: LocalSend, failed: isize };

/// Check the header of a send to a local port. `header` is the guest header of a
/// mach_msg_trap call and null for mach_msg2_trap, which has it in the arguments.
fn checkLocalSend(task_state: *TraceState, task_pid: linux.pid_t, args: [8]usize, header: ?*const [24]u8) LocalSendCheck {
    const msg2 = header == null;
    const sent_size = if (msg2) args[2] >> 32 else args[2];
    if (sent_size < 24 or sent_size > 24 + mach.LocalMessage.payload_capacity) return .{ .failed = mach.invalid_data };
    const bits: u32 = if (header) |bytes| std.mem.readInt(u32, bytes[0..4], .little) else @truncate(args[2]);
    const destination: u32 = if (header) |bytes| std.mem.readInt(u32, bytes[8..12], .little) else @truncate(args[3]);
    const destination_right = task_state.mach_space.?.local_ports.getPtr(destination) orelse return .{ .failed = mach.invalid_destination };
    const disposition = bits & 0xff;
    const move_send = disposition == 17; // MOVE_SEND
    const once = disposition == 18; // MOVE_SEND_ONCE
    const make_send = disposition == 20;
    const make_once = disposition == 21;
    if (!move_send and !once and disposition != 19 and !make_send and !make_once) return .{ .failed = mach.invalid_data }; // COPY_SEND
    if (bits & ~@as(u32, 0xffff | mach.LocalMessage.complex_bit) != 0) return .{ .failed = mach.invalid_data };
    const local = (bits >> 8) & 0xff;
    const reply_disposition: u32 = switch (local) {
        0 => 0,
        20 => 17, // MAKE_SEND becomes PORT_SEND
        21 => 18, // MAKE_SEND_ONCE becomes PORT_SEND_ONCE
        else => return .{ .failed = mach.invalid_data },
    };
    const reply_target: u32 = if (local == 0) 0 else if (header) |bytes| std.mem.readInt(u32, bytes[12..16], .little) else @truncate(args[3] >> 32);
    const reply_identity = if (local != 0) blk: {
        const response_port = task_state.mach_space.?.local_ports.getPtr(reply_target) orelse return .{ .failed = mach.invalid_data };
        if (response_port.kind != .receive or response_port.semaphore_count != null) return .{ .failed = mach.invalid_data };
        break :blk response_port.receiveIdentity(.{ .task = task_pid, .name = reply_target });
    } else null;
    if (once and destination_right.kind != .send_once) return .{ .failed = mach.invalid_destination };
    if (make_send or make_once) {
        if (destination_right.kind != .receive) return .{ .failed = mach.invalid_destination };
    } else if (!once and (destination_right.kind != .receive and destination_right.kind != .send or destination_right.refs == 0))
        return .{ .failed = mach.invalid_destination };
    return .{ .send = .{
        .address = args[0],
        .options = args[1],
        .sent_size = sent_size,
        .message_id = if (header) |bytes| std.mem.readInt(u32, bytes[20..24], .little) else args[4] >> 32,
        .timeout = @truncate(if (msg2) args[7] else args[5]),
        .bits = bits,
        .destination = destination,
        .right = destination_right,
        .identity = destination_right.target orelse destination_right.receiveIdentity(.{ .task = task_pid, .name = destination }),
        .reply_target = reply_target,
        .reply_identity = reply_identity,
        .reply_disposition = reply_disposition,
    } };
}

const LocalRoute = union(enum) {
    queue: struct { port: *mach.LocalPort, endpoint: ?mach.Endpoint },
    /// The queue is full and the sender must wait until the deadline.
    wait: struct { owner: mach.Endpoint, deadline: u64 },
    failed: isize,
};

/// Find the queue of a local send. `retry_deadline` is the deadline of a send that waited before.
fn routeLocalSend(task_state: *TraceState, send: LocalSend, retry_deadline: ?u64, processes: *TraceProcesses) LocalRoute {
    const endpoint = machReceiveOwner(processes, send.identity);
    const port = if (endpoint) |owner|
        processes.getPtr(owner.task).?.mach_space.?.local_ports.getPtr(owner.name).?
    else
        machReceiveInTransit(processes, send.identity) orelse return .{ .failed = mach.invalid_destination };
    if (port.kind != .receive or port.semaphore_count != null) return .{ .failed = mach.invalid_destination };
    if (port.message_count >= port.queue_limit and send.options & 0x80 != 0 and send.right.send_possible == .registered) {
        send.right.send_possible = .armed;
        task_state.mach_space.?.has_send_possible_armed = true;
        if (endpoint) |owner| processes.getPtr(owner.task).?.mach_space.?.notification_queue_full = true;
    }
    if (port.message_count < send.queueLimit(port)) return .{ .queue = .{ .port = port, .endpoint = endpoint } };
    const now = monotonicTicks();
    const deadline = retry_deadline orelse if (send.options & 0x10 != 0)
        now +| (@as(u64, send.timeout) * std.time.ns_per_ms)
    else
        std.math.maxInt(u64);
    if (now >= deadline) return .{ .failed = 0x10000004 }; // MACH_SEND_TIMED_OUT.
    const owner = endpoint orelse return .{ .failed = 0x1000000d }; // MACH_SEND_NO_BUFFER.
    return .{ .wait = .{ .owner = owner, .deadline = deadline } };
}

/// Put a local send on the queue of `port` and wake its receivers. The result is 0 when the message is on the queue.
fn queueLocalSend(pid: linux.pid_t, task_state: *TraceState, task_pid: linux.pid_t, send: LocalSend, port: *mach.LocalPort, endpoint: ?mach.Endpoint, sender_unmap: ?*@FieldType(TraceState, "removed_mapping"), processes: *TraceProcesses, wake_words: *[scratch_slots]u32) isize {
    const payload_address = std.math.add(usize, send.address, 24) catch return mach.invalid_data;
    const allocator = std.heap.page_allocator;
    port.reserveMessage(allocator) catch return mach.receive_vm_space;
    const payload = allocator.alloc(u8, send.sent_size - 24) catch return mach.receive_vm_space;
    if (payload.len != 0 and !readGuest(pid, payload_address, payload)) {
        allocator.free(payload);
        return mach.invalid_data;
    }
    var port_offsets: [mach.LocalMessage.max_port_descriptors]usize = undefined;
    var region_offsets: [mach.LocalMessage.max_port_descriptors]usize = undefined;
    const layout: MachDescriptorLayout = if (send.bits & mach.LocalMessage.complex_bit != 0)
        parseMachDescriptorLayout(payload, &port_offsets, &region_offsets) orelse {
            allocator.free(payload);
            return mach.invalid_data;
        }
    else
        .{ .ports = &.{}, .regions = &.{} };
    const out_of_line = if (layout.regions.len != 0)
        copyMachOutOfLine(pid, allocator, payload, layout.regions, port.out_of_line_bytes, sender_unmap, .{ .task = task_state, .group = task_pid }) catch |err| {
            allocator.free(payload);
            return switch (err) {
                error.OutOfMemory => mach.receive_vm_space,
                error.QueueFull => 0x10000004, // MACH_SEND_TIMED_OUT
                else => mach.invalid_data,
            };
        }
    else
        null;
    var queued = false;
    defer if (!queued) {
        if (out_of_line) |regions| {
            for (regions) |region| region.deinit(allocator);
            allocator.free(regions);
        }
    };
    const descriptors = if (send.bits & mach.LocalMessage.complex_bit != 0 and (layout.ports.len != 0 or out_of_line == null)) descriptors: {
        var rights: [mach.LocalMessage.max_port_descriptors]mach.LocalMessage.PortDescriptor = undefined;
        const parsed = parseMachPortDescriptors(payload, layout.ports, task_state, task_pid, if (send.moveSend() or send.once()) send.destination else null, send.identity, send.reply_identity, endpoint == null, &rights) orelse {
            allocator.free(payload);
            return mach.invalid_data;
        };
        const retained = allocator.dupe(mach.LocalMessage.PortDescriptor, parsed) catch {
            allocator.free(payload);
            return mach.receive_vm_space;
        };
        for (retained, 0..) |*right, index| {
            const staged = switch (right.*) {
                .memory => blk: {
                    const duplicate = linux.fcntl(right.memory.fd, linux.F.DUPFD_CLOEXEC, 0);
                    if (linux.errno(duplicate) != .SUCCESS) break :blk false;
                    right.memory.fd = @intCast(duplicate);
                    break :blk true;
                },
                .receive => blk: {
                    const moved = allocator.create(mach.LocalPort) catch break :blk false;
                    moved.* = .{};
                    right.receive = moved;
                    break :blk true;
                },
                else => true,
            };
            if (!staged) {
                for (retained[0..index]) |prior| prior.deinit(allocator);
                allocator.free(retained);
                allocator.free(payload);
                return mach.receive_vm_space;
            }
        }
        break :descriptors retained;
    } else null;
    for (layout.regions) |offset| {
        const descriptor = payload[offset..][0..16];
        // XNU derives the receiver's deallocate bit from the copy mode.
        if (descriptor[11] != 2) descriptor[8] = @intFromBool(descriptor[9] == 1);
    }
    const sender_pid = task_state.namespace_pid orelse task_pid;
    var sender: mach.Sender = if (task_state.guest_init) .{ .pid = sender_pid } else mach.Sender.current(sender_pid);
    sender.pid_version = auditPidVersion(task_state);
    port.messages[(port.message_head + port.message_count) % port.messages.len] = .{
        .id = @truncate(send.message_id),
        .out_of_line = out_of_line,
        .reply_target = send.reply_identity,
        .reply_disposition = send.reply_disposition,
        .received_disposition = if (send.once() or send.makeOnce()) 18 else 17,
        .sender = sender,
        .payload = payload,
        .descriptors = descriptors,
    };
    port.message_count += 1;
    queued = true;
    if (out_of_line) |regions| for (regions) |region| {
        port.out_of_line_bytes += region.bytes.len;
        if (region.make_send) {
            for (region.send_rights.?, 0..) |right, index| {
                if (right == null) continue;
                const name = std.mem.readInt(u32, region.bytes[index * 4 ..][0..4], .little);
                task_state.mach_space.?.local_ports.getPtr(name).?.make_send_count +%= 1;
            }
        }
        if (region.move_send) {
            for (region.send_rights.?, region.memory_rights.?, 0..) |right, memory, index| {
                const name = std.mem.readInt(u32, region.bytes[index * 4 ..][0..4], .little);
                if (memory != null) {
                    dropMachMemoryRight(task_state, name);
                } else if (right != null) {
                    const held = task_state.mach_space.?.local_ports.getPtr(name).?;
                    held.refs -= 1;
                    if (held.kind == .send and held.refs == 0) task_state.mach_space.?.removePort(name);
                }
            }
        }
    };
    if (send.makeSend()) port.make_send_count +%= 1;
    if (send.local() == 20) task_state.mach_space.?.local_ports.getPtr(send.reply_target).?.make_send_count +%= 1;
    if (descriptors) |rights| {
        const size = mach.LocalMessage.port_descriptor_size;
        for (rights, layout.ports) |transferred, offset| {
            if (transferred == .empty) continue;
            const descriptor = payload[offset..][0..size];
            const name = std.mem.readInt(u32, descriptor[0..4], .little);
            if (transferred == .receive) {
                const right = task_state.mach_space.?.local_ports.getPtr(name).?;
                const moved = transferred.receive.?;
                moved.* = right.*;
                const moved_identity = right.receiveIdentity(.{ .task = task_pid, .name = name });
                moved.receive_identity = moved_identity;
                moved.refs = 0;
                moved.dead_name_notify = null;
                moved.send_possible = .none;
                const refs = right.refs;
                right.* = .{ .kind = .send, .refs = refs, .target = moved_identity, .dead_name_notify = right.dead_name_notify, .send_possible = right.send_possible };
                wakeMachReceivers(task_state, name, processes, wake_words);
                task_state.mach_space.?.removeMemberships(name);
                // Removing a different entry does not relocate hash-map values.
                if (refs == 0) task_state.mach_space.?.removePort(name);
                continue;
            }
            if (descriptor[10] == 18) {
                task_state.mach_space.?.removePort(name);
                continue;
            }
            if (descriptor[10] != 17 and descriptor[10] != 20) continue;
            if (descriptor[10] == 20) {
                task_state.mach_space.?.local_ports.getPtr(name).?.make_send_count +%= 1;
                continue;
            }
            if (transferred == .memory) {
                dropMachMemoryRight(task_state, name);
                continue;
            }
            if (name == mach.task_port) {
                task_state.mach_space.?.task_port_refs -= 1;
                continue;
            }
            const right = task_state.mach_space.?.local_ports.getPtr(name).?;
            right.refs -= 1;
            if ((right.kind == .send or right.kind == .task) and right.refs == 0) task_state.mach_space.?.removePort(name);
        }
    }
    if (send.once()) {
        task_state.mach_space.?.removePort(send.destination);
    } else if (send.moveSend()) {
        send.right.refs -= 1;
        if (send.right.kind == .send and send.right.refs == 0)
            task_state.mach_space.?.removePort(send.destination);
        deliverPortNotifications(processes, wake_words);
    }
    if (endpoint) |owner|
        wakeMachReceivers(processes.getPtr(owner.task).?, owner.name, processes, wake_words);
    return 0;
}

/// The message that a receive on `name` takes first, without the timer messages.
fn firstQueuedMessage(task: *TraceState, name: u32, receiver: *mach.LocalPort) ?*const mach.LocalMessage {
    if (receiver.kind != .set) return if (receiver.message_count != 0) &receiver.messages[receiver.message_head] else null;
    for (task.mach_space.?.port_memberships.items) |link| {
        if (link.set != name) continue;
        const port = task.mach_space.?.local_ports.getPtr(link.port) orelse continue;
        if (port.message_count != 0) return &port.messages[port.message_head];
    }
    return null;
}

/// The answer of the Mach server to a mach_msg call.
pub const Served = union(enum) {
    trap,
    done: isize,
    /// The thread sleeps in the shim until `wake` or a wake of its reply word.
    /// Then it posts the receive again with `deadline`.
    wait: struct { wake: u64, deadline: u64 },
};

/// A receive post of a shim. `deadline` is 0 on the first post.
pub const ShimReceive = struct { area: u16, deadline: u64 };

fn writeTraceWake(trace_wake: linux.fd_t) void {
    if (trace_wake < 0) return;
    const increment: u64 = 1;
    _ = linux.write(trace_wake, std.mem.asBytes(&increment), @sizeOf(u64));
}

/// Answer a receive on a port or port set of the caller task. A receive that must wait makes the
/// thread a receiver with a shim wait. A message with port rights or out-of-line memory uses the trap.
fn serveMachReceive(pid: linux.pid_t, state: *TraceState, task_state: *TraceState, args: [8]usize, shim: ShimReceive, processes: *TraceProcesses, words: *[scratch_slots]u32, trace_wake: linux.fd_t) Served {
    const name: u32 = @truncate(args[5] >> 32);
    const continued = shim.deadline != 0;
    const receiver = task_state.mach_space.?.local_ports.getPtr(name);
    const receives = if (receiver) |port| port.kind == .receive or port.kind == .set else false;
    // After a wait, a name that is gone gives MACH_RCV_PORT_DIED below, as on the trap path.
    if (!receives and !continued) return .trap;
    if (receives) {
        if (firstQueuedMessage(task_state, name, receiver.?)) |message| {
            if (message.complex or message.descriptors != null or message.out_of_line != null) return .trap;
        }
    }
    var receive: MachReceive = undefined;
    var result = switch (startMachReceive(pid, task_state, args, true, @truncate(args[6]), shim.deadline, &receive)) {
        .done => |value| value,
        .map => return .trap,
        .wait => {
            task_state.mach_space.?.trackReceiver(pid) catch return .trap;
            state.shim_wait = .{ .name = receive.name, .area = shim.area };
            if (afterMachMessage(task_state, mach.receive_timed_out, processes, words)) writeTraceWake(trace_wake);
            return .{ .wait = .{ .wake = machWakeDeadline(task_state, receive), .deadline = receive.deadline } };
        },
    };
    if (continued and result == mach.receive_invalid_name) result = mach.receive_port_died;
    // A notification can go to a port that a workqueue worker watches.
    if (afterMachMessage(task_state, result, processes, words)) writeTraceWake(trace_wake);
    return .{ .done = result };
}

/// Answer a mach_msg2_trap call on the Mach server thread.
/// Only a simple send to a receive right of the same task and a receive of the same task are
/// answered here. `keychain_bootstrap` is the bootstrap registry when the host keychain is on.
/// A served send to a port that a workqueue worker watches, and a served receive that sends
/// notifications, write `trace_wake`, so the trace loop scans the sources.
pub fn serveMachMessage(pid: linux.pid_t, state: *TraceState, task_state: *TraceState, args: [8]usize, shim: ShimReceive, processes: *TraceProcesses, words: *[scratch_slots]u32, keychain_bootstrap: ?*const BootstrapRegistry, trace_wake: linux.fd_t) Served {
    const message_vector: usize = 0x100000000;
    const options = args[1];
    if (options & message_vector != 0 or task_state.mach_space == null) return .trap;
    if (options & 3 == 2) return serveMachReceive(pid, state, task_state, args, shim, processes, words, trace_wake);
    if (options & 3 != 1) return .trap;
    if (@as(u32, @truncate(args[2])) & mach.LocalMessage.complex_bit != 0) return .trap;
    const space = task_state.mach_space.?;
    const destination: u32 = @truncate(args[3]);
    if (destination == mach.host_port or destination == space.clock_port or !space.local_ports.contains(destination)) return .trap;
    const task_pid = state.thread_group orelse pid;
    const send = switch (checkLocalSend(task_state, task_pid, args, null)) {
        .send => |value| value,
        .failed => |code| return .{ .done = code },
    };
    // Exception replies and the built-in keychain endpoint have task 0.
    if (send.identity.task == 0) return .trap;
    if (keychain_bootstrap) |registry| {
        if (registry.get(secd_service)) |service| {
            if (std.meta.eql(send.identity, service) and send.disposition() == 19 and send.message_id == 0) return .trap;
        }
    }
    const owner = machReceiveOwner(processes, send.identity) orelse return .trap;
    if (owner.task != task_pid) return .trap;
    const port = space.local_ports.getPtr(owner.name) orelse return .trap;
    if (port.message_count >= send.queueLimit(port) and (options & 0x10 == 0 or send.timeout != 0)) return .trap;
    const result = switch (routeLocalSend(task_state, send, null, processes)) {
        .queue => |target| queueLocalSend(pid, task_state, task_pid, send, target.port, target.endpoint, null, processes, words),
        .failed => |code| code,
        .wait => return .trap,
    };
    _ = afterMachMessage(task_state, result, processes, words);
    if (result == 0 and task_state.workqueue.watchesPort(space, owner.name)) writeTraceWake(trace_wake);
    return .{ .done = result };
}

pub fn guestMachMessage(pid: linux.pid_t, regs: *Registers, session: linux.pid_t, root_fd: linux.fd_t, state: *TraceState, task_state: *TraceState, siblings: *const cpu.Siblings, scratch_address: usize, host_number: *i32, processes: *TraceProcesses, wake_words: *[scratch_slots]u32, bootstrap: *BootstrapRegistry, framebuffer_session: ?Framebuffer.Session, gpu_devices: []const filesystem.RenderDevice, usb: *trace_usb.Host, config_pid: ?linux.pid_t, notify_pid: ?linux.pid_t, kernel_log: *sysctl.KernelMessages, keychain_host: ?SecretService.Host, keychain_job: *KeychainJob) isize {
    const retry_deadline = state.mach_send_deadline;
    state.mach_send_deadline = null;
    const msg2 = isMachMessage2(regs.*);
    const args = machMessageArguments(pid, regs.*) orelse return mach.invalid_data;
    const address = args[0];
    const options = args[1];
    const receive_size: u32 = if (msg2) @truncate(args[6]) else @truncate(args[3]);
    if (options & 3 == 2)
        return beginMachReceive(pid, regs, state, task_state, scratch_address, host_number, processes, wake_words, args, receive_size);
    if (options & 3 == 0) return mach.invalid_destination;
    var request_bytes: [40]u8 = undefined;
    if (!msg2 and (args[2] < 24 or !readGuest(pid, address, request_bytes[0..24]))) return mach.invalid_data;
    const sent_size = if (msg2) args[2] >> 32 else args[2];
    const destination: u32 = if (msg2) @truncate(args[3]) else std.mem.readInt(u32, request_bytes[8..12], .little);
    if (destination == mach.host_port and task_state.mach_space.?.host_port_refs == 0) return mach.invalid_destination;
    const message_id = if (msg2) args[4] >> 32 else std.mem.readInt(u32, request_bytes[20..24], .little);
    const task_pid = state.thread_group orelse pid;
    if (destination == mach.bootstrap_port and options & 3 == 3)
        return bootstrapMessage(pid, task_pid, task_state, bootstrap, processes, @truncate(message_id), address, sent_size, receive_size, config_pid, notify_pid, keychain_host != null);
    if (keychain_host != null and options & 3 == 3 and message_id == lookup_secd_id) {
        if (launchdKeychainLookup(pid, task_pid, task_state, processes, destination, @truncate(message_id), address, sent_size, receive_size, kernel_log)) |result| return result;
    }
    if (options & 3 == 3 and message_id <= std.math.maxInt(u32)) {
        const id: u32 = @intCast(message_id);
        if (destination == mach.task_port and id == 3412)
            return createMachThread(pid, regs, state, processes, host_number, address, sent_size, receive_size);
        if (destination == state.thread_port_name and id == 3600)
            return terminateMachThread(regs, state, host_number, sent_size);
        if ((destination >= thread_port_base and destination < thread_port_limit) or destination == mach.thread_port) {
            if (threadMessage(pid, state, processes, wake_words, task_pid, destination, id, address, sent_size, receive_size)) |result| return result;
        }
        if (trace_foreign_task.message(.{
            .pid = pid,
            .session = session,
            .state = state,
            .processes = processes,
            .destination = destination,
            .id = id,
            .address = address,
            .sent_size = sent_size,
            .receive_size = receive_size,
        })) |result| return result;
        if (framebuffer_session) |display| {
            if (task_state.mach_space.?.local_ports.get(destination)) |port| {
                if (port.kind == .framebuffer_connection) switch (id) {
                    2863 => return mapFramebuffer(pid, task_pid, regs, state, processes, host_number, display, destination, address, sent_size, receive_size),
                    2864 => return unmapFramebuffer(pid, regs, state, task_state, host_number, display.geometry, destination, address, sent_size, receive_size),
                    else => {},
                };
            }
        }
        if (ioKitRegistry(pid, root_fd, state, task_state, framebuffer_session, gpu_devices, usb, destination, id, address, sent_size, receive_size, kernel_log)) |result| {
            if (result == trace_usb.deferred) return beginMachReceive(pid, regs, state, task_state, scratch_address, host_number, processes, wake_words, args, receive_size);
            return result;
        }
        if (id == 3405) { // task_info: a task name permits metadata queries.
            if (task_state.mach_space.?.local_ports.getPtr(destination)) |right| {
                if (right.kind == .task) {
                    const identity = right.target orelse return mach.invalid_destination;
                    const owner = processes.getPtr(identity.task) orelse return mach.invalid_destination;
                    if (right.refs == 0 or owner.task_generation != identity.name or owner.exit_status != null)
                        return mach.invalid_destination;
                    var info_request: [40]u8 = undefined;
                    if (sent_size != info_request.len or !readGuest(pid, address, &info_request) or info_request[3] & 0x80 != 0)
                        return mach.invalid_data;
                    var reply: [96]u8 = undefined;
                    const bytes = guestTaskInfo(identity.task, owner, &info_request, &reply) orelse return mach.invalid_destination;
                    if (bytes.len > receive_size) return mach.receive_too_large;
                    return if (writeGuest(pid, address, bytes)) 0 else mach.invalid_data;
                }
            }
        }
    }
    if (task_state.mach_space.?.clock_port == destination) {
        if (message_id != 1000 or options & 3 != 3) return mach.invalid_destination;
        if (sent_size != 24) return mach.invalid_data;
        var reply: [96]u8 = undefined;
        const bytes = mach.clockTimeReply(&reply) orelse return mach.invalid_data;
        if (bytes.len > receive_size) return mach.receive_too_large;
        return if (writeGuest(pid, address, bytes)) 0 else mach.invalid_data;
    }
    if (options & 3 == 1 or task_state.mach_space.?.local_ports.contains(destination)) {
        const send = switch (checkLocalSend(task_state, task_pid, args, if (msg2) null else request_bytes[0..24])) {
            .send => |value| value,
            .failed => |code| return code,
        };
        if (send.once() and send.identity.task == 0) {
            if (finishMachException(processes, send.identity.name, pid, address, sent_size)) |result| {
                task_state.mach_space.?.removePort(destination);
                if (result != 0 or options & 3 == 1) return result;
                return beginMachReceive(pid, regs, state, task_state, scratch_address, host_number, processes, wake_words, args, receive_size);
            }
        }
        if (keychain_host) |host| {
            const builtin_keychain = std.meta.eql(send.identity, host_keychain_endpoint);
            const registered_keychain = if (bootstrap.get(secd_service)) |service| std.meta.eql(send.identity, service) else false;
            if ((builtin_keychain or registered_keychain) and send.disposition() == 19 and message_id == 0) {
                if (queueHostKeychainReply(pid, address, sent_size, 0, send.bits, send.reply_identity, send.reply_target, task_pid, task_state, host, keychain_job, kernel_log, builtin_keychain, processes, wake_words)) |result| {
                    if (result != 0 or options & 3 == 1) return result;
                    return beginMachReceive(pid, regs, state, task_state, scratch_address, host_number, processes, wake_words, args, receive_size);
                }
            }
            if (builtin_keychain) return mach.invalid_destination;
        }
        const target = switch (routeLocalSend(task_state, send, retry_deadline, processes)) {
            .queue => |value| value,
            .failed => |code| return code,
            .wait => |waiting| {
                var used: SlotMask = 0;
                var threads = processes.valueIterator();
                while (threads.next()) |thread| {
                    if (thread.timer_wait) |waiter| used |= slotBit(waiter.slot);
                    if (thread.mach_send_wait) |waiter| used |= slotBit(waiter.slot);
                }
                const slot = @ctz(~used);
                if (slot == scratch_slots) return 0x1000000d;
                var until_address: usize = 0;
                if (waiting.deadline != std.math.maxInt(u64)) {
                    const until: linux.kernel_timespec = .{ .sec = @intCast(waiting.deadline / std.time.ns_per_s), .nsec = @intCast(waiting.deadline % std.time.ns_per_s) };
                    if (!writeGuest(pid, scratch_address, std.mem.asBytes(&until))) return mach.invalid_data;
                    until_address = scratch_address;
                }
                const word = &wake_words[slot];
                @atomicStore(u32, word, 0, .release);
                const operation: u32 = @bitCast(linux.FUTEX_OP{ .cmd = .WAIT_BITSET, .private = false });
                state.mach_send_wait = .{ .registers = regs.*, .destination = send.identity, .deadline = waiting.deadline, .slot = slot, .bypass_limit = send.once() or send.makeOnce() };
                processes.getPtr(waiting.owner.task).?.mach_space.?.notification_queue_full = true;
                setArguments(regs, .{ @intFromPtr(word), operation, 0, until_address, 0, std.math.maxInt(u32) });
                host_number.* = @backingInt(linux.SYS.futex);
                return 0;
            },
        };
        var sender_unmap: @FieldType(TraceState, "removed_mapping") = null;
        const queued = queueLocalSend(pid, task_state, task_pid, send, target.port, target.endpoint, if (options & 3 == 1) &sender_unmap else null, processes, wake_words);
        if (queued != 0) return queued;
        if (sender_unmap) |range| unmap: {
            state.removed_mapping = range;
            // Without a host call the send itself is the result.
            state.emulated_result = 0;
            var call: trace_pages.Call = .{ .number = .munmap, .args = .{ range.start, range.end - range.start, 0, 0, 0, 0 } };
            if (trace_pages.planRange(pid, &task_state.guest_pages, range.start, range.end - range.start, null)) |planned| switch (planned) {
                .failed => break :unmap,
                .run => |planned_run| {
                    var page_run = planned_run;
                    call = (page_run.next(pid) catch break :unmap) orelse {
                        task_state.guest_pages.?.commit(std.heap.page_allocator, &page_run.plan) catch {};
                        break :unmap;
                    };
                    state.page_run = page_run;
                },
            };
            state.emulated_result = null;
            setArguments(regs, call.args);
            host_number.* = @intCast(@backingInt(call.number));
        }
        if (options & 3 == 1) return 0;
        return beginMachReceive(pid, regs, state, task_state, scratch_address, host_number, processes, wake_words, args, receive_size);
    }
    var reply: [96]u8 = undefined;
    var stats_reply: [mach.host_statistics64_reply_size]u8 = undefined;
    var peek_reply: [112]u8 = undefined;
    var suppression_reply: [mach.task_suppression_reply_size]u8 = undefined;
    var out_of_line: @FieldType(TraceState, "mach_out_of_line") = null;
    var returns_host_port = false;
    var task_category: ?u32 = null;
    const bytes = if (destination == mach.task_port and message_id == 3403) blk: { // mach_ports_register3
        var input: [64]u8 = undefined;
        if (sent_size != input.len or !readGuest(pid, address, &input) or std.mem.readInt(u32, input[24..28], .little) != 3)
            return mach.invalid_data;
        var registered: [3]RegisteredPort = @splat(.none);
        var committed = false;
        defer if (!committed) RegisteredPort.release(registered);
        for (&registered, 0..) |*slot, index| {
            const offset = 28 + index * mach.LocalMessage.port_descriptor_size;
            if (input[offset + 10] != 19 or input[offset + 11] != 0) return mach.invalid_data;
            const name = std.mem.readInt(u32, input[offset..][0..4], .little);
            if (name == 0) continue;
            for (task_state.memory_entries.items) |entry| {
                if (entry.port != name) continue;
                slot.* = (RegisteredPort{ .memory = .{ .object = entry.object, .name = name } }).duplicate() catch
                    break :blk mach.vmReply(3403, null, null, 6, &reply);
                break;
            }
            if (slot.* != .none) continue;
            const port = task_state.mach_space.?.local_ports.getPtr(name) orelse break :blk mach.vmReply(3403, null, null, 17, &reply);
            if ((port.kind != .send and port.kind != .receive) or port.refs == 0 or port.semaphore_count != null)
                break :blk mach.vmReply(3403, null, null, 17, &reply);
            slot.* = .{ .endpoint = port.target orelse port.receiveIdentity(.{ .task = task_pid, .name = name }) };
        }
        const message = mach.vmReply(3403, null, null, 0, &reply);
        if (message.len > receive_size) return mach.receive_too_large;
        if (!writeGuest(pid, address, message)) return mach.invalid_data;
        RegisteredPort.release(task_state.registered_ports);
        task_state.registered_ports = registered;
        committed = true;
        deliverPortNotifications(processes, wake_words);
        return 0;
    } else if (destination == mach.task_port and message_id == 3404) blk: { // mach_ports_lookup3
        if (sent_size != 24) return mach.invalid_data;
        var names: [3]u32 = @splat(0);
        var delivered = false;
        defer if (!delivered) for (names) |name| {
            if (name >= mach.memory_port_base and name < mach.memory_port_limit)
                dropMachMemoryRight(task_state, name)
            else if (name != 0)
                task_state.mach_space.?.removePort(name);
        };
        for (&task_state.registered_ports, &names) |*slot, *name| switch (slot.*) {
            .none => {},
            .endpoint => |target| {
                if (machReceiveOwner(processes, target) == null and machReceiveInTransit(processes, target) == null) continue;
                name.* = allocateLocalPort(pid, null, .{ .kind = .send, .refs = 1, .target = target }, task_state) orelse
                    break :blk mach.vmReply(3404, null, null, 6, &reply);
            },
            .memory => |*memory| {
                for (task_state.memory_entries.items) |*entry| {
                    if (entry.port != memory.name) continue;
                    if (entry.send_refs == std.math.maxInt(u16)) break :blk mach.vmReply(3404, null, null, 6, &reply);
                    entry.send_refs += 1;
                    name.* = entry.port;
                    break;
                } else {
                    name.* = copyMachMemoryRight(task_state, memory.object) orelse break :blk mach.vmReply(3404, null, null, 6, &reply);
                    memory.name = name.*;
                }
            },
        };
        const message = mach.registeredPortsReply(names, &reply);
        if (message.len > receive_size) return mach.receive_too_large;
        if (!writeGuest(pid, address, message)) return mach.invalid_data;
        delivered = true;
        return 0;
    } else if (destination == mach.task_port and message_id == 3409) blk: { // task_get_special_port
        if (sent_size != 36 or !readGuest(pid, address, request_bytes[0..36])) return mach.invalid_data;
        const selector = std.mem.readInt(u32, request_bytes[32..36], .little);
        if (mach.extraSpecialPort(selector)) |index| {
            const target = task_state.special_ports[index] orelse break :blk mach.portReply(3409, 0, &reply);
            if (machReceiveOwner(processes, target) == null and machReceiveInTransit(processes, target) == null)
                break :blk mach.portReply(3409, 0, &reply);
            const port_name = allocateLocalPort(pid, null, .{ .kind = .send, .refs = 1, .target = target }, task_state) orelse
                break :blk mach.vmReply(3409, null, null, 6, &reply);
            const message = mach.portReply(3409, port_name, &reply);
            if (message.len > receive_size or !writeGuest(pid, address, message)) {
                task_state.mach_space.?.removePort(port_name);
                return if (message.len > receive_size) mach.receive_too_large else mach.invalid_data;
            }
            return 0;
        }
        const name: u32 = switch (selector) {
            1 => mach.task_port,
            2 => mach.host_port,
            4 => switch (task_state.bootstrap_port) {
                .builtin => mach.bootstrap_port,
                .none, .endpoint => 0,
            },
            else => break :blk mach.vmReply(3409, null, null, 4, &reply), // KERN_INVALID_ARGUMENT
        };
        returns_host_port = name == mach.host_port;
        if (selector != 4 or task_state.bootstrap_port != .endpoint) break :blk mach.portReply(3409, name, &reply);
        const target = task_state.bootstrap_port.endpoint;
        const owner = machReceiveOwner(processes, target) orelse break :blk mach.portReply(3409, 0, &reply);
        const local = owner.task == task_pid;
        const port_name = if (local) owner.name else allocateLocalPort(pid, null, .{
            .kind = .send,
            .refs = 1,
            .target = target,
        }, task_state) orelse break :blk mach.vmReply(3409, null, null, 6, &reply);
        const message = mach.portReply(3409, port_name, &reply);
        var delivered = false;
        defer if (!local and !delivered) task_state.mach_space.?.removePort(port_name);
        if (message.len > receive_size) return mach.receive_too_large;
        if (!writeGuest(pid, address, message)) return mach.invalid_data;
        if (local) task_state.mach_space.?.local_ports.getPtr(port_name).?.refs +|= 1;
        delivered = true;
        return 0;
    } else if (destination == mach.task_port and message_id == 3410) blk: { // task_set_special_port
        var request_bytes_with_port: [52]u8 = undefined;
        if (sent_size != request_bytes_with_port.len or !readGuest(pid, address, &request_bytes_with_port)) return mach.invalid_data;
        const request_body = &request_bytes_with_port;
        if (std.mem.readInt(u32, request_body[24..28], .little) != 1 or request_body[38] != 19 or request_body[39] != 0)
            return mach.invalid_data;
        const selector = std.mem.readInt(u32, request_body[48..52], .little);
        const extra = mach.extraSpecialPort(selector);
        if (selector != 4 and extra == null) break :blk mach.vmReply(3410, null, null, 4, &reply);
        const name = std.mem.readInt(u32, request_body[28..32], .little);
        if (extra) |index| {
            var target: ?mach.Endpoint = null;
            if (name != 0) {
                const port = task_state.mach_space.?.local_ports.getPtr(name) orelse break :blk mach.vmReply(3410, null, null, 17, &reply);
                if ((port.kind != .receive and port.kind != .send) or port.refs == 0 or port.semaphore_count != null)
                    break :blk mach.vmReply(3410, null, null, 17, &reply);
                target = port.target orelse port.receiveIdentity(.{ .task = task_pid, .name = name });
            }
            const message = mach.vmReply(3410, null, null, 0, &reply);
            if (message.len > receive_size) return mach.receive_too_large;
            if (!writeGuest(pid, address, message)) return mach.invalid_data;
            task_state.special_ports[index] = target;
            deliverPortNotifications(processes, wake_words);
            return 0;
        }
        const replacement: @FieldType(TraceState, "bootstrap_port") = if (name == 0) .none else replacement: {
            const port = task_state.mach_space.?.local_ports.getPtr(name) orelse break :blk mach.vmReply(3410, null, null, 17, &reply); // KERN_INVALID_RIGHT
            if ((port.kind != .receive and port.kind != .send) or port.refs == 0 or port.semaphore_count != null)
                break :blk mach.vmReply(3410, null, null, 17, &reply);
            break :replacement .{ .endpoint = port.target orelse port.receiveIdentity(.{ .task = task_pid, .name = name }) };
        };
        const message = mach.vmReply(3410, null, null, 0, &reply);
        if (message.len > receive_size) return mach.receive_too_large;
        if (!writeGuest(pid, address, message)) return mach.invalid_data;
        if (task_state.guest_init and replacement == .endpoint and task_state.launchd_root_bootstrap == null)
            task_state.launchd_root_bootstrap = replacement.endpoint;
        task_state.bootstrap_port = replacement;
        deliverPortNotifications(processes, wake_words);
        return 0;
    } else if (destination == mach.task_port and message_id == mach.task_set_exception_ports_id) blk: {
        const request = readExceptionPortsRequest(pid, address, sent_size) orelse return mach.invalid_data;
        const change = exceptionPortsChange(task_state, task_pid, request);
        if (change.code != 0) break :blk mach.vmReply(@intCast(message_id), null, null, change.code, &reply);
        const message = mach.vmReply(@intCast(message_id), null, null, 0, &reply);
        if (message.len > receive_size) return mach.receive_too_large;
        if (!writeGuest(pid, address, message)) return mach.invalid_data;
        setExceptionHandlers(&task_state.exception_handlers, request.mask, change.handler);
        for (&task_state.exception_port_metadata, 0..) |*action, i| {
            if (request.mask & (@as(u32, 1) << @intCast(i)) != 0) action.* = .{ .behavior = request.behavior, .flavor = request.flavor };
        }
        // Handlers that left may have held the last send right of a port.
        deliverPortNotifications(processes, wake_words);
        return 0;
    } else if (destination == mach.task_port and message_id == mach.task_get_exception_ports_id) blk: {
        var body: [36]u8 = undefined;
        if (sent_size != body.len or !readGuest(pid, address, &body) or body[3] & 0x80 != 0)
            return mach.invalid_data;
        const mask = std.mem.readInt(u32, body[32..36], .little);
        if (mask & ~mach.exception_mask_valid != 0) break :blk mach.vmReply(@intCast(message_id), null, null, 4, &reply);
        var exception_reply: [mach.exception_ports_reply_capacity]u8 = undefined;
        const message = mach.exceptionPortsReply(mask, &task_state.exception_port_metadata, &exception_reply);
        if (message.len > receive_size) return mach.receive_too_large;
        return if (writeGuest(pid, address, message)) 0 else mach.invalid_data;
    } else if (destination == mach.task_port and message_id == mach.port_extract_right_id) blk: {
        if (sent_size != request_bytes.len or !readGuest(pid, address, &request_bytes)) return mach.invalid_data;
        const name = std.mem.readInt(u32, request_bytes[32..36], .little);
        const disposition = std.mem.readInt(u32, request_bytes[36..40], .little);
        const port = task_state.mach_space.?.local_ports.getPtr(name) orelse
            break :blk mach.vmReply(mach.port_extract_right_id, null, null, 15, &reply); // KERN_INVALID_NAME
        switch (disposition) {
            19 => if ((port.kind != .send and port.kind != .receive) or port.refs == 0)
                break :blk mach.vmReply(mach.port_extract_right_id, null, null, 17, &reply),
            20, 21 => if (port.kind != .receive or port.semaphore_count != null)
                break :blk mach.vmReply(mach.port_extract_right_id, null, null, 17, &reply),
            else => break :blk mach.vmReply(mach.port_extract_right_id, null, null, 4, &reply),
        }
        if (disposition == 21) { // MAKE_SEND_ONCE
            if (receive_size < 48) return mach.receive_too_large;
            const identity = port.receiveIdentity(.{ .task = task_pid, .name = name });
            const extracted = allocateLocalPort(pid, null, .{ .kind = .send_once, .target = identity }, task_state) orelse
                break :blk mach.vmReply(mach.port_extract_right_id, null, null, 6, &reply);
            const message = mach.portReply(mach.port_extract_right_id, extracted, &reply);
            reply[38] = 18; // MACH_MSG_TYPE_PORT_SEND_ONCE
            if (!writeGuest(pid, address, message)) {
                task_state.mach_space.?.removePort(extracted);
                return mach.invalid_data;
            }
            return 0;
        }
        const message = mach.portReply(mach.port_extract_right_id, name, &reply);
        if (message.len > receive_size) return mach.receive_too_large;
        if (!writeGuest(pid, address, message)) return mach.invalid_data;
        // The reply arrives in the same IPC space, so the send right coalesces with the original name.
        port.refs +|= 1;
        if (disposition == 20) port.make_send_count +%= 1;
        return 0;
    } else if (destination == mach.task_port and message_id == mach.port_destroy_id) blk: {
        var body: [36]u8 = undefined;
        if (sent_size != body.len or !readGuest(pid, address, &body) or body[3] & 0x80 != 0)
            return mach.invalid_data;
        const id = mach.port_destroy_id;
        const name = std.mem.readInt(u32, body[32..36], .little);
        const message = mach.vmReply(id, null, null, 0, &reply);
        if (message.len > receive_size) return mach.receive_too_large;
        const port = task_state.mach_space.?.local_ports.getPtr(name) orelse
            break :blk mach.vmReply(id, null, null, 15, &reply); // KERN_INVALID_NAME
        if (port.guard != null)
            break :blk mach.vmReply(id, null, null, 17, &reply); // KERN_INVALID_RIGHT
        if (port.kind == .send_once) {
            const status = localMachPort(pid, task_pid, machNumber(18), .{ mach.task_port, name, 0, 0, 0, 0 }, task_state, processes, wake_words);
            if (status != 0) break :blk mach.vmReply(id, null, null, @intCast(status), &reply);
        } else {
            if (port.dead_name_notify) |target| {
                if (queuePortNotification(processes, wake_words, target, mach.port_deleted_notification, name) == .retry)
                    break :blk mach.vmReply(id, null, null, 6, &reply);
                port.dead_name_notify = null;
            }
            if (port.kind == .receive) if (port.port_destroyed_notify) |target| {
                const refs = port.refs;
                port.refs = 0;
                switch (queuePortDestroyed(processes, wake_words, task_state, task_pid, name, port, target)) {
                    .queued => {
                        deliverPortNotifications(processes, wake_words);
                        break :blk message;
                    },
                    .retry => {
                        port.refs = refs;
                        break :blk mach.vmReply(id, null, null, 6, &reply);
                    },
                    .dropped => {},
                }
            };
            wakeMachReceivers(task_state, name, processes, wake_words);
            task_state.mach_space.?.removeMemberships(name);
            task_state.mach_space.?.removePort(name);
        }
        deliverPortNotifications(processes, wake_words);
        break :blk message;
    } else if (destination == mach.task_port and message_id == mach.port_get_refs_id) blk: {
        if (sent_size != request_bytes.len or !readGuest(pid, address, &request_bytes)) return mach.invalid_data;
        const name = std.mem.readInt(u32, request_bytes[32..36], .little);
        const right = std.mem.readInt(u32, request_bytes[36..40], .little);
        if (builtinSendRefs(task_state, processes, task_pid, name)) |refs| {
            if (right >= 6) break :blk mach.portRefsReply(null, 18, &reply);
            if (refs.* == 0) break :blk mach.portRefsReply(null, 15, &reply);
            break :blk mach.portRefsReply(if (right == 0) refs.* else 0, 0, &reply);
        }
        if ((name >= mach.local_port_base and name < mach.local_port_limit) or
            (name >= thread_port_base and name < thread_port_limit))
        {
            if (right >= 6) break :blk mach.portRefsReply(null, 18, &reply);
            const port = task_state.mach_space.?.local_ports.get(name) orelse break :blk mach.portRefsReply(null, 15, &reply);
            break :blk mach.portRefsReply(port.references(right), 0, &reply);
        }
        if (name < mach.memory_port_base or name >= mach.memory_port_limit) return mach.invalid_destination;
        if (right >= 6) break :blk mach.portRefsReply(null, 18, &reply); // KERN_INVALID_VALUE
        for (task_state.memory_entries.items) |entry| {
            if (entry.port == name) break :blk mach.portRefsReply(if (right == 0) entry.send_refs else 0, 0, &reply);
        }
        break :blk mach.portRefsReply(null, 15, &reply); // KERN_INVALID_NAME
    } else if (destination == mach.task_port and message_id == mach.port_peek_id) blk: {
        var body: [48]u8 = undefined;
        if (sent_size != body.len or !readGuest(pid, address, &body)) return mach.invalid_data;
        break :blk peekMachPort(task_state, &body, &reply, &peek_reply);
    } else if (destination == mach.task_port and message_id == mach.port_get_set_status_id) {
        var body: [36]u8 = undefined;
        if (sent_size != body.len or !readGuest(pid, address, &body)) return mach.invalid_data;
        const name = std.mem.readInt(u32, body[32..36], .little);
        const port = task_state.mach_space.?.local_ports.get(name);
        if (port == null or port.?.kind != .set) {
            const failure = mach.vmReply(mach.port_get_set_status_id, null, null, if (port == null) 15 else 17, &reply);
            if (failure.len > receive_size) return mach.receive_too_large;
            return if (writeGuest(pid, address, failure)) 0 else mach.invalid_data;
        }
        var count: u32 = 0;
        for (task_state.mach_space.?.port_memberships.items) |membership| {
            if (membership.set == name) count += 1;
        }
        const response = mach.portSetStatusReply(count, &reply);
        if (response.len > receive_size) return mach.receive_too_large;
        if (count == 0) return if (writeGuest(pid, address, response)) 0 else mach.invalid_data;
        const allocator = std.heap.page_allocator;
        const members = allocator.alloc(u32, count) catch return mach.receive_vm_space;
        var kept = false;
        defer if (!kept) allocator.free(members);
        var index: usize = 0;
        for (task_state.mach_space.?.port_memberships.items) |membership| {
            if (membership.set != name) continue;
            members[index] = membership.port;
            index += 1;
        }
        if (!writeGuest(pid, address, response)) return mach.invalid_data;
        state.mach_port_set_members = members;
        state.mach_out_of_line = .port_set_members;
        kept = true;
        return 0;
    } else if (destination == mach.task_port and message_id == mach.port_get_attributes_id) blk: {
        var body: [44]u8 = undefined;
        if (sent_size != body.len or !readGuest(pid, address, &body)) return mach.invalid_data;
        const id = mach.port_get_attributes_id;
        const name = std.mem.readInt(u32, body[32..36], .little);
        const flavor = std.mem.readInt(u32, body[36..40], .little);
        const count = std.mem.readInt(u32, body[40..44], .little);
        if (flavor != 2 or count < 10) break :blk mach.vmReply(id, null, null, 4, &reply);
        const port = task_state.mach_space.?.local_ports.get(name) orelse break :blk mach.vmReply(id, null, null, 15, &reply);
        if (port.kind != .receive) break :blk mach.vmReply(id, null, null, 17, &reply);
        var sets: u32 = 0;
        for (task_state.mach_space.?.port_memberships.items) |membership| {
            if (membership.port == name) sets += 1;
        }
        break :blk mach.portReceiveStatusReply(.{
            sets, port.receive_sequence,        port.make_send_count,                             port.queue_limit,                      @intCast(port.message_count),
            0,    @intFromBool(port.refs != 0), @intFromBool(port.port_destroyed_notify != null), @intFromBool(port.no_senders != null), 0,
        }, &reply);
    } else if (destination == mach.task_port and message_id == mach.port_set_attributes_id) blk: {
        var body: [48]u8 = undefined;
        if ((sent_size != 44 and sent_size != body.len) or !readGuest(pid, address, body[0..sent_size])) return mach.invalid_data;
        const name = std.mem.readInt(u32, body[32..36], .little);
        const flavor = std.mem.readInt(u32, body[36..40], .little);
        const count = std.mem.readInt(u32, body[40..44], .little);
        if (sent_size != 44 + @as(usize, count) * 4) return mach.invalid_data;
        const limit = if (count == 1) std.mem.readInt(u32, body[44..48], .little) else 0;
        if (!((flavor == 1 and count == 1 and limit <= mach.port_queue_limit_max) or (flavor == 5 and count == 0)))
            break :blk mach.vmReply(mach.port_set_attributes_id, null, null, 4, &reply); // KERN_INVALID_ARGUMENT
        const port = task_state.mach_space.?.local_ports.getPtr(name) orelse
            break :blk mach.vmReply(mach.port_set_attributes_id, null, null, 15, &reply); // KERN_INVALID_NAME
        if (port.kind != .receive or port.semaphore_count != null)
            break :blk mach.vmReply(mach.port_set_attributes_id, null, null, 17, &reply); // KERN_INVALID_RIGHT
        if (flavor == 5 and port.timer)
            break :blk mach.vmReply(mach.port_set_attributes_id, null, null, 4, &reply);
        const message = mach.vmReply(mach.port_set_attributes_id, null, null, 0, &reply);
        if (message.len > receive_size) return mach.receive_too_large;
        if (!writeGuest(pid, address, message)) return mach.invalid_data;
        if (flavor == 1) port.queue_limit = limit else port.importance_receiver = true;
        return 0;
    } else if (destination == mach.task_port and message_id == mach.port_request_notification_id) blk: {
        var body: [60]u8 = undefined;
        if (sent_size != body.len or !readGuest(pid, address, &body)) return mach.invalid_data;
        const notify = std.mem.readInt(u32, body[28..32], .little);
        const name = std.mem.readInt(u32, body[48..52], .little);
        const id = std.mem.readInt(u32, body[52..56], .little);
        const sync = std.mem.readInt(u32, body[56..60], .little);
        const send_possible = id == mach.send_possible_notification;
        const dead_name = id == mach.dead_name_notification or send_possible;
        const destroyed = id == mach.port_destroyed_notification;
        if (std.mem.readInt(u32, body[24..28], .little) != 1 or body[39] != 0 or
            (!dead_name and !destroyed and id != mach.no_senders_notification) or (notify != 0 and body[38] != 21) or
            (destroyed and (sync != 0 or notify == name)))
            break :blk mach.vmReply(mach.port_request_notification_id, null, null, 4, &reply);
        const watched = task_state.mach_space.?.local_ports.getPtr(name) orelse
            break :blk mach.vmReply(mach.port_request_notification_id, null, null, 15, &reply);
        if ((!dead_name and watched.kind != .receive) or
            (dead_name and watched.kind != .send and watched.kind != .dead and watched.kind != .receive) or watched.semaphore_count != null)
            break :blk mach.vmReply(mach.port_request_notification_id, null, null, 17, &reply);
        if (dead_name) {
            const live = watched.kind == .receive or if (watched.target) |target|
                machReceiveOwner(processes, target) != null or machReceiveInTransit(processes, target) != null
            else
                false;
            if (!live and (sync == 0 or notify == 0))
                break :blk mach.vmReply(mach.port_request_notification_id, null, null, 4, &reply);
        }
        const notify_destination = if (notify != 0) destination: {
            const receiver = task_state.mach_space.?.local_ports.getPtr(notify) orelse
                break :blk mach.vmReply(mach.port_request_notification_id, null, null, 15, &reply);
            if (receiver.kind != .receive or receiver.semaphore_count != null)
                break :blk mach.vmReply(mach.port_request_notification_id, null, null, 17, &reply);
            break :destination receiver.receiveIdentity(.{ .task = task_pid, .name = notify });
        } else null;
        if (receive_size < 48) return mach.receive_too_large;
        const previous_destination = if (destroyed) watched.port_destroyed_notify else if (dead_name) watched.dead_name_notify else if (watched.no_senders) |old| old.destination else null;
        const previous = if (previous_destination) |old|
            allocateLocalPort(pid, null, .{ .kind = .send_once, .target = old }, task_state) orelse
                break :blk mach.vmReply(mach.port_request_notification_id, null, null, 6, &reply)
        else
            0;
        const bytes = mach.notificationReply(previous, &reply);
        if (!writeGuest(pid, address, bytes)) {
            if (previous != 0) task_state.mach_space.?.removePort(previous);
            return mach.invalid_data;
        }
        const port = task_state.mach_space.?.local_ports.getPtr(name).?;
        if (destroyed) {
            port.port_destroyed_notify = notify_destination;
        } else if (dead_name) {
            port.dead_name_notify = notify_destination;
            port.send_possible = if (!send_possible or notify_destination == null) .none else if (sync != 0) .armed else .registered;
            if (port.send_possible == .armed) task_state.mach_space.?.has_send_possible_armed = true;
        } else {
            port.no_senders = if (notify_destination) |receiver| .{ .sync = sync, .destination = receiver } else null;
        }
        if (notify_destination != null) {
            task_state.mach_space.?.has_port_notification_watch = true;
            deliverPortNotifications(processes, wake_words);
        }
        return 0;
    } else if (destination == mach.task_port and message_id == mach.vm_read_overwrite_id) blk: {
        var body: [56]u8 = undefined;
        if (sent_size != body.len or !readGuest(pid, address, &body)) return mach.invalid_data;
        const source = std.mem.readInt(u64, body[32..40], .little);
        const size = std.mem.readInt(u64, body[40..48], .little);
        const target = std.mem.readInt(u64, body[48..56], .little);
        if (receive_size < 52) return mach.receive_too_large;
        const copied = copyGuestMemory(pid, source, target, size);
        break :blk mach.vmReply(mach.vm_read_overwrite_id, if (copied) size else null, null, if (copied) 0 else 1, &reply);
    } else if (destination == mach.task_port and message_id == mach.vm_remap_id) blk: {
        var body: [92]u8 = undefined;
        if (sent_size != body.len or !readGuest(pid, address, &body)) return mach.invalid_data;
        if (receive_size < 60) return mach.receive_too_large;
        const target = std.mem.readInt(u64, body[48..56], .little);
        const size = std.mem.readInt(u64, body[56..64], .little);
        const mask = std.mem.readInt(u64, body[64..72], .little);
        const flags = std.mem.readInt(u32, body[72..76], .little);
        const source = std.mem.readInt(u64, body[76..84], .little);
        const copy = std.mem.readInt(u32, body[84..88], .little);
        const inheritance = std.mem.readInt(u32, body[88..92], .little);
        const page = GuestPages.darwin_page;
        if (std.mem.readInt(u32, body[24..28], .little) != 1 or
            std.mem.readInt(u32, body[28..32], .little) != mach.task_port or body[39] != 0 or
            target == 0 or target % page != 0 or source % page != 0 or size == 0 or size % page != 0 or
            size > 0x10000000000 or target > std.math.maxInt(usize) - size or
            mask >= std.heap.pageSize() or !std.math.isPowerOfTwo(mask + 1) or
            flags & 0x00ffffff != 0x4000 or copy != 1 or inheritance > 2)
            break :blk mach.vmRemapReply(0, 0, 0, 4, &reply);
        const region = guest_process.nextMappingBasic(pid, source) orelse
            break :blk mach.vmRemapReply(0, 0, 0, 1, &reply);
        if (source < region.start or size > region.end - source or region.protection & 1 == 0)
            break :blk mach.vmRemapReply(0, 0, 0, 1, &reply);
        var maximum = region.max_protection;
        for (task_state.mach_mappings.items) |mapping| {
            if (mapping.start < source + size and source < mapping.end)
                maximum &= mapping.maximum;
        }
        if (taskIsForking(processes, task_pid)) return defer_mach_mapping;
        // Finish copying before replacing the destination, including overlapping ranges.
        const fd = memory_backing.allocate(size) catch break :blk mach.vmRemapReply(0, 0, 0, 6, &reply);
        var transferred = false;
        defer {
            if (!transferred) _ = linux.close(fd);
        }
        const snapshot = linux.mmap(null, size, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED }, fd, 0);
        if (linux.errno(snapshot) != .SUCCESS) break :blk mach.vmRemapReply(0, 0, 0, 6, &reply);
        const buffer: [*]u8 = @ptrFromInt(snapshot);
        const copied = readGuest(pid, source, buffer[0..size]);
        _ = linux.munmap(buffer, size);
        if (!copied) break :blk mach.vmRemapReply(0, 0, 0, 1, &reply);

        const rendezvous = memory_backing.Rendezvous.init() catch break :blk mach.vmRemapReply(0, 0, 0, 6, &reply);
        trace.releaseIslands(pid, &task_state.islands, target, target + size, std.heap.page_allocator);
        state.backing_map = .{ .rendezvous = rendezvous, .backing = fd, .offset = 0, .overwrite_address = target };
        transferred = true;
        state.memory_call = .{
            .message = address,
            .size = size,
            .protection = region.protection,
            .maximum = maximum,
            .inherit_on_fork = inheritance != 2,
            .remap = true,
        };
        setArguments(regs, .{ linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0, 0, 0, 0 });
        host_number.* = @backingInt(linux.SYS.socket);
        return 0;
    } else if (destination == mach.task_port and message_id == mach.memory_entry_create_id) blk: {
        var memory_request: [68]u8 = undefined;
        if (sent_size != memory_request.len or !readGuest(pid, address, &memory_request)) return mach.invalid_data;
        const size = std.mem.readInt(u64, memory_request[48..56], .little);
        const offset = std.mem.readInt(u64, memory_request[56..64], .little);
        const raw_permission = std.mem.readInt(u32, memory_request[64..68], .little);
        // MAP_MEM_VM_SHARE on a read-only request shares the mapping the same way a plain one does.
        const permission = if (raw_permission == (1 | 0x400000)) 1 else raw_permission;
        const parent = std.mem.readInt(u32, memory_request[28..32], .little);
        const page = GuestPages.darwin_page;
        if (parent != 0 or size == 0 or size > 0x10000000000 or offset % page != 0 or
            (permission != 1 and (permission != 0x020003 or offset != 0)))
            break :blk mach.vmReply(mach.memory_entry_create_id, null, null, 4, &reply);
        if (receive_size < 64) return mach.receive_too_large;
        if (!writeGuest(pid, address, &memory_request)) return mach.invalid_data;
        const port = task_state.next_memory_port;
        if (port == mach.memory_port_limit)
            break :blk mach.vmReply(mach.memory_entry_create_id, null, null, 6, &reply);
        const rounded = std.mem.alignForward(usize, size, page);
        task_state.memory_entries.ensureUnusedCapacity(std.heap.page_allocator, 1) catch
            break :blk mach.vmReply(mach.memory_entry_create_id, null, null, 6, &reply);
        const object: mach.MemoryRight = if (permission == 1) read_only: {
            for (task_state.mach_mappings.items) |mapping| {
                if (offset < mapping.start or offset >= mapping.end or rounded > mapping.end - offset) continue;
                const backing = mapping.backing orelse continue;
                if (mapping.maximum & 1 == 0) break;
                var path: [64]u8 = undefined;
                const name = std.fmt.bufPrintSentinel(&path, "/proc/self/fd/{d}", .{backing.fd}, 0) catch unreachable;
                const fd = linux.openat(linux.AT.FDCWD, name, .{ .CLOEXEC = true }, 0);
                if (linux.errno(fd) != .SUCCESS) break :blk mach.vmReply(mach.memory_entry_create_id, null, null, 6, &reply);
                break :read_only .{ .fd = @intCast(fd), .size = rounded, .offset = mapping.offset + (offset - mapping.start), .maximum = 1 };
            }
            break :blk mach.vmReply(mach.memory_entry_create_id, null, null, 4, &reply);
        } else .{
            .fd = memory_backing.allocate(rounded) catch break :blk mach.vmReply(mach.memory_entry_create_id, null, null, 6, &reply),
            .size = rounded,
        };
        const bytes = mach.vmReply(mach.memory_entry_create_id, rounded, port, 0, &reply);
        if (!writeGuest(pid, address, bytes)) {
            _ = linux.close(object.fd);
            return mach.invalid_data;
        }
        task_state.memory_entries.appendAssumeCapacity(.{ .port = port, .object = object });
        task_state.next_memory_port += 1;
        return 0;
    } else if (destination == mach.task_port and message_id == mach.memory_entry_map_id) blk: {
        var memory_request: [100]u8 = undefined;
        if (sent_size != memory_request.len or !readGuest(pid, address, &memory_request)) return mach.invalid_data;
        const name = std.mem.readInt(u32, memory_request[28..32], .little);
        const size = std.mem.readInt(u64, memory_request[56..64], .little);
        const mask = std.mem.readInt(u64, memory_request[64..72], .little);
        const flags = std.mem.readInt(u32, memory_request[72..76], .little);
        const offset = std.mem.readInt(u64, memory_request[76..84], .little);
        const copy = std.mem.readInt(u32, memory_request[84..88], .little);
        const protection = std.mem.readInt(u32, memory_request[88..92], .little);
        const maximum = std.mem.readInt(u32, memory_request[92..96], .little);
        const inheritance = std.mem.readInt(u32, memory_request[96..100], .little);
        const page = GuestPages.darwin_page;
        if (size == 0 or size > 0x10000000000 or offset % page != 0 or
            (name != 0 and mask >= std.heap.pageSize()) or !std.math.isPowerOfTwo(mask + 1) or flags & 0x00ffffff != 1 or copy != 0 or
            protection & ~maximum != 0 or maximum & ~@as(u32, 7) != 0 or inheritance > 2)
            break :blk mach.vmReply(mach.memory_entry_map_id, null, null, 4, &reply);
        if (receive_size < 52) return mach.receive_too_large;
        if (!writeGuest(pid, address, &memory_request)) return mach.invalid_data;
        if (name == 0) {
            if (offset != 0) break :blk mach.vmReply(mach.memory_entry_map_id, null, null, 4, &reply);
            var mapping_flags: linux.MAP = .{ .TYPE = if (inheritance == 0) .SHARED else .PRIVATE, .ANONYMOUS = true };
            const page_size = std.heap.pageSize();
            const alignment = @max(page_size, mask + 1);
            var start: usize = 0;
            if (alignment > page_size) {
                // JavaScriptCore reserves regions aligned to their own size.
                // Linux cannot align an mmap, thus put the region at an
                // aligned address in the guest arena, as vm_allocate does.
                // KERN_NO_SPACE lets the caller try a smaller region.
                const candidate = std.mem.alignForward(usize, task_state.vm_cursor, alignment);
                const limit = 0x1000000000;
                if (candidate >= limit or size > limit - candidate)
                    break :blk mach.vmReply(mach.memory_entry_map_id, null, null, 3, &reply);
                task_state.vm_cursor = candidate + std.mem.alignForward(usize, size, page_size);
                start = candidate;
                mapping_flags.FIXED_NOREPLACE = true;
            }
            const mapping_args: [6]usize = .{ start, size, 3, @as(u32, @bitCast(mapping_flags)), std.math.maxInt(usize), 0 };
            if (alignment > page_size) state.mmap_retry = .{ .args = mapping_args, .alignment = alignment };
            setArguments(regs, mapping_args);
            host_number.* = @backingInt(linux.SYS.mmap);
        } else {
            if ((maximum != 1 and maximum != 3) or inheritance == 1)
                break :blk mach.vmReply(mach.memory_entry_map_id, null, null, 4, &reply);
            const object = for (task_state.memory_entries.items) |entry| {
                if (entry.port != name or entry.object.fileport) continue;
                if (maximum & ~entry.object.maximum != 0)
                    break :blk mach.vmReply(mach.memory_entry_map_id, null, null, 17, &reply); // KERN_INVALID_RIGHT
                if (offset < entry.object.size and size <= entry.object.size - offset)
                    break entry.object;
            } else break :blk mach.vmReply(mach.memory_entry_map_id, null, null, 4, &reply);
            if (taskIsForking(processes, task_pid)) return defer_mach_mapping;
            const duplicate = linux.fcntl(object.fd, linux.F.DUPFD_CLOEXEC, 0);
            if (linux.errno(duplicate) != .SUCCESS) {
                logMachMapShortage(kernel_log, pid, @tagName(linux.errno(duplicate)));
                break :blk mach.vmReply(mach.memory_entry_map_id, null, null, 6, &reply);
            }
            const rendezvous = memory_backing.Rendezvous.init() catch {
                _ = linux.close(@intCast(duplicate));
                logMachMapShortage(kernel_log, pid, "descriptor transfer setup failed");
                break :blk mach.vmReply(mach.memory_entry_map_id, null, null, 6, &reply);
            };
            const file_offset = object.offset + offset;
            state.backing_map = .{ .rendezvous = rendezvous, .backing = @intCast(duplicate), .offset = file_offset, .shift = file_offset % std.heap.pageSize() };
            setArguments(regs, .{ linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0, 0, 0, 0 });
            host_number.* = @backingInt(linux.SYS.socket);
        }
        state.memory_call = .{
            .message = address,
            .size = size,
            .protection = protection,
            .maximum = maximum,
            .inherit_on_fork = inheritance != 2,
        };
        return 0;
    } else if (destination == mach.host_port and message_id == 200) blk: {
        if (sent_size < request_bytes.len or !readGuest(pid, address, &request_bytes))
            return mach.invalid_data;
        break :blk mach.hostInfoReply(&request_bytes, cpu.detectWith(siblings), &reply);
    } else if (destination == mach.host_port and message_id == mach.host_kernel_version_id) blk: {
        if (sent_size != 24) return mach.invalid_data;
        break :blk mach.hostKernelVersionReply(&reply);
    } else if (destination == mach.host_port and message_id == mach.host_processor_info_id) blk: {
        if (sent_size != 36 or !readGuest(pid, address, request_bytes[0..36])) return mach.invalid_data;
        const supported = std.mem.readInt(u32, request_bytes[32..36], .little) == 1;
        if (supported) out_of_line = .processor_info;
        break :blk mach.hostProcessorInfoReply(if (supported) cpu.detectWith(siblings).logical else 0, &reply);
    } else if (destination == mach.host_port and message_id == mach.host_special_port_id) blk: {
        if (sent_size != 40 or !readGuest(pid, address, &request_bytes)) return mach.invalid_data;
        if (std.mem.readInt(i32, request_bytes[32..36], .little) != -1 or
            std.mem.readInt(u32, request_bytes[36..40], .little) != 2) return mach.invalid_destination;
        break :blk mach.portReply(mach.host_special_port_id, mach.host_priv_port, &reply);
    } else if (destination == mach.host_priv_port and message_id == mach.host_processors_id) blk: {
        if (sent_size != 24) return mach.invalid_data;
        out_of_line = .processor_ports;
        break :blk mach.hostProcessorsReply(cpu.detectWith(siblings).logical, &reply);
    } else if (message_id == mach.processor_info_id and destination -% mach.processor_port_base < cpu.detectWith(siblings).logical) blk: {
        if (sent_size != 40 or !readGuest(pid, address, &request_bytes)) return mach.invalid_data;
        if (std.mem.readInt(u32, request_bytes[32..36], .little) != 1 or
            std.mem.readInt(u32, request_bytes[36..40], .little) < @typeInfo(mach.ProcessorInfo).array.len) return mach.invalid_data;
        returns_host_port = true;
        break :blk mach.processorInfoReply(destination - mach.processor_port_base, &reply);
    } else if (destination == mach.host_port and message_id == mach.host_statistics64_id) blk: {
        if (sent_size < request_bytes.len or !readGuest(pid, address, &request_bytes)) return mach.invalid_data;
        break :blk mach.hostStatistics64Reply(&request_bytes, &stats_reply);
    } else if (destination == mach.host_port and message_id == mach.processor_set_default_id) blk: {
        if (sent_size != 24) return mach.invalid_data;
        break :blk mach.portReply(mach.processor_set_default_id, mach.processor_set_port, &reply);
    } else if (destination == mach.processor_set_port and (message_id == mach.processor_set_info_id or message_id == mach.processor_set_statistics_id)) blk: {
        if (sent_size < request_bytes.len or !readGuest(pid, address, &request_bytes)) return mach.invalid_data;
        const response = mach.processorSetReply(@intCast(message_id), &request_bytes, session, cpu.detectWith(siblings), &reply);
        returns_host_port = response[3] & 0x80 != 0;
        break :blk response;
    } else if (destination == mach.host_port and message_id == 206) {
        if (sent_size < 36 or !readGuest(pid, address, request_bytes[0..36]))
            return mach.invalid_data;
        const clock_id = std.mem.readInt(u32, request_bytes[32..36], .little);
        if (clock_id != 0) return mach.invalid_destination;
        if (receive_size < 48) return mach.receive_too_large;
        const existing = task_state.mach_space.?.clock_port;
        const name = existing orelse allocateLocalPort(pid, null, .{ .kind = .clock }, task_state) orelse return mach.receive_vm_space;
        if (!writeGuest(pid, address, mach.portReply(206, name, &reply))) {
            if (existing == null) task_state.mach_space.?.removePort(name);
            return mach.invalid_data;
        }
        task_state.mach_space.?.clock_port = name;
        if (existing == null) syscall_gate.publishClockPort(pid, name);
        task_state.mach_space.?.clock_slot_stale = false;
        task_state.mach_space.?.local_ports.getPtr(name).?.refs +|= 1;
        return 0;
    } else if (destination == mach.task_port and (message_id == mach.task_policy_set_id or message_id == mach.task_policy_get_id)) blk: {
        if (task_state.mach_space.?.task_port_refs == 0) return mach.invalid_destination;
        const id: u32 = @intCast(message_id);
        const setting = id == mach.task_policy_set_id;
        var policy_request: [40 + 16 * 4]u8 = undefined;
        if (sent_size < 40 or sent_size > policy_request.len or
            !readGuest(pid, address, policy_request[0..sent_size]) or policy_request[3] & 0x80 != 0)
            return mach.invalid_data;
        const flavor = std.mem.readInt(u32, policy_request[32..36], .little);
        const count = std.mem.readInt(u32, policy_request[36..40], .little);
        if (count == 0 or count > 16)
            break :blk mach.vmReply(id, null, null, 4, &reply);
        if (sent_size != (if (setting) 40 + @as(usize, count) * 4 else @as(usize, 44)))
            return mach.invalid_data;
        const value = std.mem.readInt(u32, policy_request[40..44], .little);
        // Guest tasks have no Darwin suppression policy applied.
        if (flavor == 3 and !setting and count == mach.task_suppression_policy_count)
            break :blk mach.taskSuppressionReply(value != 0, &suppression_reply);
        if (flavor != 1)
            break :blk mach.vmReply(id, null, null, 4, &reply);
        if (!setting)
            break :blk mach.taskCategoryReply(if (value != 0) 0 else task_state.task_category, value != 0, &reply);
        // These are the unprivileged foreground, background and default roles.
        if (value != 1 and value != 2 and value != 7)
            break :blk mach.vmReply(id, null, null, 4, &reply);
        task_category = value;
        break :blk mach.vmReply(id, null, null, 0, &reply);
    } else if (destination == mach.task_port and message_id == mach.task_threads_id) blk: {
        if (sent_size != 24) return mach.invalid_data;
        out_of_line = .task_threads;
        break :blk mach.outOfLinePortsReply(mach.task_threads_id, 0, &reply);
    } else if (destination == mach.task_port and message_id == 3418) {
        if (sent_size != request_bytes.len or !readGuest(pid, address, &request_bytes))
            return mach.invalid_data;
        const policy = std.mem.readInt(u32, request_bytes[32..36], .little);
        const count = std.mem.readInt(i32, request_bytes[36..40], .little);
        if ((policy != 0 and policy != 2) or count < 0) return mach.invalid_data;
        if (receive_size < 48) return mach.receive_too_large;
        const name = allocateLocalPort(pid, null, .{ .refs = 1, .semaphore_count = @intCast(count), .semaphore_lifo = policy == 2 }, task_state) orelse return mach.invalid_data;
        const message = mach.portReply(3418, name, &reply);
        if (!writeGuest(pid, address, message)) {
            task_state.mach_space.?.removePort(name);
            return mach.invalid_data;
        }
        return 0;
    } else if (destination == mach.task_port and message_id == 3419) {
        if (sent_size != request_bytes.len or !readGuest(pid, address, &request_bytes)) return mach.invalid_data;
        if (std.mem.readInt(u32, request_bytes[24..28], .little) != 1 or request_bytes[39] != 0) return mach.invalid_data;
        const name = std.mem.readInt(u32, request_bytes[28..32], .little);
        const port = task_state.mach_space.?.local_ports.get(name);
        const exists = port != null and port.?.semaphore_count != null;
        const message = mach.vmReply(3419, null, null, if (exists) 0 else 4, &reply);
        if (message.len > receive_size) return mach.receive_too_large;
        if (!writeGuest(pid, address, message)) return mach.invalid_data;
        if (exists) {
            task_state.mach_space.?.removePort(name);
            state.destroyed_semaphore = name;
        }
        return 0;
    } else if (message_id == mach.vm_region_64_id and destination == mach.task_port) blk: {
        var region_request: [48]u8 = undefined;
        if (sent_size != region_request.len or !readGuest(pid, address, &region_request)) return mach.invalid_data;
        const flavor = std.mem.readInt(u32, region_request[40..44], .little);
        const count = std.mem.readInt(u32, region_request[44..48], .little);
        const required: u32 = switch (flavor) {
            mach.vm_region_basic_info_64 => 9,
            mach.vm_region_top_info => 5,
            else => break :blk mach.vmReply(mach.vm_region_64_id, null, null, 4, &reply),
        };
        if (count < required) break :blk mach.vmReply(mach.vm_region_64_id, null, null, 4, &reply);
        const cursor = std.mem.readInt(u64, region_request[32..40], .little);
        const mapping = (if (flavor == mach.vm_region_basic_info_64)
            guest_process.nextMappingBasic(task_pid, cursor)
        else
            guest_process.nextMapping(task_pid, cursor)) orelse
            break :blk mach.vmReply(mach.vm_region_64_id, null, null, 1, &reply);
        break :blk mach.vmRegion64Reply(mapping, flavor, &peek_reply);
    } else if (message_id == 3405 and (destination == mach.task_port or destination & 0xc0000000 == mach.task_read_prefix)) blk: {
        const target: linux.pid_t = if (destination == mach.task_port) pid else @intCast(destination & ~mach.task_read_prefix);
        if (target != pid and !guest_process.contains(session, target)) return mach.invalid_destination;
        if (sent_size < request_bytes.len or !readGuest(pid, address, &request_bytes)) return mach.invalid_data;
        if (destination == mach.task_port)
            break :blk guestTaskInfo(task_pid, task_state, &request_bytes, &reply) orelse return mach.invalid_destination;
        const usage = guest_process.taskUsage(target) orelse return mach.invalid_destination;
        break :blk mach.taskInfoReply(&request_bytes, usage, &reply);
    } else return mach.invalid_destination;
    if (bytes.len > receive_size) return mach.receive_too_large;
    if (!writeGuest(pid, address, bytes)) return mach.invalid_data;
    if (returns_host_port) task_state.mach_space.?.host_port_refs +|= 1;
    if (task_category) |role| task_state.task_category = role;
    state.mach_out_of_line = out_of_line;
    return 0;
}
