//! Handle Darwin socket, event queue, memory and time syscalls at syscall entry.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const arm = builtin.cpu.arch == .aarch64;
const filesystem = @import("../filesystem.zig");
const sandbox_profile = @import("../sandbox_profile.zig");
const overlay = @import("../overlay.zig");
const trace = @import("../trace.zig");
const trace_events = @import("events.zig");
const trace_guest_memory = @import("guest_memory.zig");
const trace_mach = @import("mach.zig");
const trace_paths = @import("paths.zig");
const trace_processes = @import("processes.zig");
const trace_sockets = @import("sockets.zig");

const DarwinEvent64 = trace_events.DarwinEvent64;
const DarwinEventQos = trace_events.DarwinEventQos;
const EventFormat = trace_events.EventFormat;
const EventRegistration = trace_events.EventRegistration;
const EventSource = trace_events.EventSource;
const changeEventSource = trace_events.changeEventSource;
const drainWorkloop = trace_events.drainWorkloop;
const finishWorkqueueChange = trace_events.finishWorkqueueChange;
const preparePoll = trace_events.preparePoll;
const prepareSelect = trace_events.prepareSelect;
const resolveGuestPid = trace_events.resolveGuestPid;
const select_timeout_offset = trace_events.select_timeout_offset;
const readGuest = trace_guest_memory.readGuest;
const writeGuest = trace_guest_memory.writeGuest;
const MachMapping = trace_mach.MachMapping;
const deliverQueueNotifications = trace_mach.deliverQueueNotifications;
const guestDescriptorFlags = trace_paths.guestDescriptorFlags;
const prepareSharedMemory = trace_paths.prepareSharedMemory;
const GuestSandbox = trace_processes.GuestSandbox;
const hostSignalMask = trace_processes.hostSignalMask;
const waitSignalMask = trace_processes.waitSignalMask;
const DarwinSocketMessage = trace_sockets.DarwinSocketMessage;
const InetDatagram = trace_sockets.InetDatagram;
const LinuxPeerCredentials = trace_sockets.LinuxPeerCredentials;
const SocketLinger = trace_sockets.SocketLinger;
const bindPinnedUnixSocket = trace_sockets.bindPinnedUnixSocket;
const connectPinnedUnixSocket = trace_sockets.connectPinnedUnixSocket;
const darwin_af_inet6 = trace_sockets.darwin_af_inet6;
const filteredInetSocket = trace_sockets.filteredInetSocket;
const prepareSocketAddress = trace_sockets.prepareSocketAddress;
const prepareSocketAddressOutput = trace_sockets.prepareSocketAddressOutput;
const prepareSocketControl = trace_sockets.prepareSocketControl;
const sendAuthorizedUnixMessage = trace_sockets.sendAuthorizedUnixMessage;
const socketAddressWritable = trace_sockets.socketAddressWritable;
const socketFlags = trace_sockets.socketFlags;
const socketNoSigpipe = trace_sockets.socketNoSigpipe;
const socketSigpipeOption = trace_sockets.socketSigpipeOption;
const socket_address_length_offset = trace_sockets.socket_address_length_offset;
const socket_control_offset = trace_sockets.socket_control_offset;
const socket_message_address_offset = trace_sockets.socket_message_address_offset;
const SyscallContext = trace.SyscallContext;
const SyscallEntry = trace.SyscallEntry;
const SyscallOutcome = trace.SyscallOutcome;
const DarwinTimeval = trace.DarwinTimeval;
const availableThreadSlots = trace.availableThreadSlots;
const bsdNumber = trace.bsdNumber;
const guestGettimeofday = trace.guestGettimeofday;
const guestMappingPlan = trace.guestMappingPlan;
const scratch_slots = trace.scratch_slots;
const setArguments = trace.setArguments;
const startIdleEventWorker = trace.startIdleEventWorker;
const syscallError = trace.syscallError;
const wakeWorkloopWaiter = trace.wakeWorkloopWaiter;
const workloopWaitArguments = trace.workloopWaitArguments;
const workqueueStackArguments = trace.workqueueStackArguments;
const workqueue_event_capacity = trace.workqueue_event_capacity;
const workqueue_stack_size = trace.workqueue_stack_size;

/// True for the session Wayland socket, with or without the /private prefix.
fn isDisplaySocket(path: []const u8) bool {
    const runtime_path = if (std.mem.startsWith(u8, path, "/private/")) path["/private".len..] else path;
    if (!std.mem.startsWith(u8, runtime_path, overlay.guest_runtime_parent ++ "/")) return false;
    return std.mem.startsWith(u8, std.Io.Dir.path.basename(path), "wayland-");
}

// A process that may look up the window server also uses the display socket and shared memory.
fn reachesWindowServer(sandbox: ?GuestSandbox, pid: linux.pid_t) bool {
    const policy = sandbox orelse return false;
    return !trace_processes.machLookupDenied(&policy, "com.apple.windowserver.active", false, false, pid);
}

test "display socket paths" {
    try std.testing.expect(isDisplaySocket("/private/var/run/user/1000/wayland-0"));
    try std.testing.expect(isDisplaySocket("/var/run/user/1000/wayland-1"));
    try std.testing.expect(!isDisplaySocket("/var/run/user/1000/other"));
    try std.testing.expect(!isDisplaySocket("/tmp/wayland-0"));
    try std.testing.expect(!isDisplaySocket("/private/tmp/wayland-0"));
}

/// Return null when no arm handles the syscall number.
pub fn dispatch(ctx: *const SyscallContext, syscall_entry: *const SyscallEntry) !?SyscallOutcome {
    const state = ctx.state;
    const task_state = ctx.task_state;
    const stopped_pid = ctx.stopped_pid;
    const regs = ctx.regs;
    const processes = ctx.processes;
    const allocator = ctx.allocator;
    const kernel_log = ctx.kernel_log;
    const root_fd = ctx.root_fd;
    const session = ctx.session;
    const socket_signal_options = ctx.socket_signal_options;
    const unix_bindings = ctx.unix_bindings;
    const mach_wake_words = ctx.mach_wake_words;
    const workloop_wake_words = ctx.workloop_wake_words;
    const scratch_address = ctx.scratch_address;
    const scratch_size = ctx.scratch_size;
    const number = syscall_entry.number;
    const args = syscall_entry.args;
    const host_number = syscall_entry.host_number;
    const filesystem_policy = syscall_entry.filesystem_policy;
    switch (number) {
        bsdNumber(116) => state.emulated_result = guestGettimeofday(stopped_pid, args),
        bsdNumber(294) => {
            // No shared region is installed. The all-ones sentinel
            // disables map_with_linking, which is already unavailable.
            state.emulated_result = if (args[0] == std.math.maxInt(usize)) 0 else syscallError(.INVAL);
        },
        bsdNumber(83), bsdNumber(86) => interval_timer: {
            const set = number == bsdNumber(83);
            const selector: u32 = @truncate(args[0]);
            if (selector > 2) {
                state.emulated_result = syscallError(.INVAL);
                break :interval_timer;
            }
            const output = if (set) args[2] else args[1];
            if (output == 0 and (!set or args[1] == 0)) {
                state.emulated_result = if (set) 0 else syscallError(.FAULT);
                break :interval_timer;
            }
            if (output != 0) {
                var original: [2]DarwinTimeval = undefined;
                if (!readGuest(stopped_pid, output, std.mem.asBytes(&original)) or
                    !writeGuest(stopped_pid, output, std.mem.asBytes(&original)))
                {
                    state.emulated_result = syscallError(.FAULT);
                    break :interval_timer;
                }
                state.return_interval_timer = output;
            }
            if (set and args[1] != 0) {
                var incoming: [2]DarwinTimeval = undefined;
                if (!readGuest(stopped_pid, args[1], std.mem.asBytes(&incoming))) {
                    state.emulated_result = syscallError(.FAULT);
                    break :interval_timer;
                }
                var host: [2]linux.timeval = undefined;
                for (&host, incoming) |*item, value| {
                    item.* = .{ .sec = value.sec, .usec = value.usec };
                }
                const input_address = scratch_address + @sizeOf(@TypeOf(host));
                if (!writeGuest(stopped_pid, input_address, std.mem.asBytes(&host))) return error.GuestScratchUnavailable;
                setArguments(regs, .{ selector, input_address, if (output == 0) 0 else scratch_address, 0, 0, 0 });
                host_number.* = @backingInt(linux.SYS.setitimer);
            } else {
                setArguments(regs, .{ selector, scratch_address, 0, 0, 0, 0 });
                host_number.* = @backingInt(linux.SYS.getitimer);
            }
            state.restore_args = args;
        },
        bsdNumber(75) => advice_call: {
            const advice: u32 = switch (@as(u32, @truncate(args[2]))) {
                0 => linux.MADV.NORMAL,
                1 => linux.MADV.RANDOM,
                2 => linux.MADV.SEQUENTIAL,
                3 => linux.MADV.WILLNEED,
                // Darwin's hint preserves contents. Linux DONTNEED
                // can immediately discard private dirty pages.
                4 => linux.MADV.COLD,
                5 => linux.MADV.FREE,
                // ZERO_WIRED_PAGES, FREE_REUSABLE, FREE_REUSE and CAN_REUSE only let the kernel reclaim pages.
                6, 7, 8, 9 => {
                    state.emulated_result = 0;
                    break :advice_call;
                },
                else => {
                    state.emulated_result = syscallError(.INVAL);
                    break :advice_call;
                },
            };
            // A guest range can cover part of a host page. Only whole host pages take the hint.
            const host_page = std.heap.pageSize();
            const start = std.mem.alignForward(usize, args[0], host_page);
            const end = std.mem.alignBackward(usize, args[0] +| args[1], host_page);
            if (end <= start) {
                state.emulated_result = 0;
                break :advice_call;
            }
            var host_args = args;
            host_args[0] = start;
            host_args[1] = end - start;
            host_args[2] = advice;
            setArguments(regs, host_args);
            state.restore_args = args;
            host_number.* = @backingInt(linux.SYS.madvise);
        },
        bsdNumber(93), bsdNumber(394), bsdNumber(395), bsdNumber(407) => select_call: {
            var host_args: [6]usize = undefined;
            const precise = number == bsdNumber(394) or number == bsdNumber(395);
            const prepared = prepareSelect(stopped_pid, root_fd, scratch_address, args, precise, &host_args);
            if (prepared != 0) {
                state.emulated_result = prepared;
                break :select_call;
            }
            if (precise and args[5] != 0) {
                var darwin_mask: u32 = undefined;
                if (!readGuest(stopped_pid, args[5], std.mem.asBytes(&darwin_mask))) {
                    state.emulated_result = syscallError(.FAULT);
                    break :select_call;
                }
                const mask = hostSignalMask(darwin_mask);
                const wait_mask = waitSignalMask(mask, &task_state.signal_actions);
                const mask_address = scratch_address + select_timeout_offset + @sizeOf(linux.kernel_timespec);
                const descriptor = [2]usize{ mask_address, @sizeOf(linux.sigset_t) };
                host_args[5] = mask_address + @sizeOf(linux.sigset_t);
                if (!writeGuest(stopped_pid, mask_address, std.mem.asBytes(&wait_mask)) or
                    !writeGuest(stopped_pid, host_args[5], std.mem.asBytes(&descriptor)))
                    return error.GuestScratchUnavailable;
                state.suspend_mask = mask;
            }
            setArguments(regs, host_args);
            state.restore_args = args;
            state.return_select = true;
            host_number.* = @backingInt(linux.SYS.pselect6);
        },
        bsdNumber(362) => {
            state.return_event_queue = true;
            setArguments(regs, .{ 0, 0, 0, 0, 0, 0 });
            state.restore_args = args;
            host_number.* = @backingInt(linux.SYS.epoll_create1);
        },
        bsdNumber(375) => workloop_call: {
            var flags: u32 = if (arm) @truncate(regs.x[7]) else undefined;
            if (!arm and !readGuest(stopped_pid, regs.rsp +% (2 * @sizeOf(usize)), std.mem.asBytes(&flags))) {
                state.emulated_result = syscallError(.FAULT);
                break :workloop_call;
            }
            if (flags & 0x400 == 0 or flags & 0x60000 == 0x60000) {
                state.emulated_result = syscallError(.INVAL);
                break :workloop_call;
            }
            if (args[4] != 0 and flags & 2 == 0 and state.bound_workloop != args[0]) {
                state.emulated_result = syscallError(.XDEV);
                break :workloop_call;
            }
            const polling = flags & 2 == 0 and args[4] != 0;
            var changes: [workqueue_event_capacity]DarwinEventQos = undefined;
            if (flags & ~@as(u32, 0x60403) != 0 or args[2] > changes.len or
                (polling and (flags & 1 == 0 or flags & 0x40000 != 0)))
            {
                state.emulated_result = syscallError(.NOSYS);
                break :workloop_call;
            }
            const batch = changes[0..args[2]];
            if (batch.len != 0 and !readGuest(stopped_pid, args[1], std.mem.sliceAsBytes(batch))) {
                state.emulated_result = syscallError(.FAULT);
                break :workloop_call;
            }
            var receipts: usize = 0;
            var added: ?DarwinEventQos = null;
            for (batch, 0..) |submitted, index| {
                var event = submitted;
                event.flags &= ~@as(u16, 0x40);
                const port = task_state.mach_space.?.local_ports.getPtr(std.math.cast(u32, event.ident) orelse 0);
                const waits_for_owner = event.filter == -17 and event.fflags == 4;
                const result = if (waits_for_owner and (event.ident != state.thread_port_name or index + 1 != batch.len or submitted.flags & 0x40 != 0))
                    syscallError(.INVAL)
                else if ((event.filter == -1 or event.filter == -2) and (flags & 0x60000 == 0 or polling))
                    task_state.workqueue.changeDescriptor(allocator, state.thread_group orelse stopped_pid, stopped_pid, root_fd, args[0], event)
                else
                    task_state.workqueue.changeWorkloop(allocator, stopped_pid, session, args[0], flags, event, port, if (event.filter == -5) trace_events.resolveProcessEventTarget(processes, task_state, event.ident) else null);
                var receipt_args = args;
                receipt_args[3] = std.math.add(usize, args[3], receipts * @sizeOf(DarwinEventQos)) catch {
                    state.emulated_result = syscallError(.FAULT);
                    break :workloop_call;
                };
                receipt_args[4] -= receipts;
                if (result == 0)
                    wakeWorkloopWaiter(processes, workloop_wake_words, state.thread_group orelse stopped_pid, args[0], event);
                if (waits_for_owner and result == 0 and receipts == 0) {
                    @atomicStore(u32, &workloop_wake_words[state.scratch_slot], 0, .release);
                    state.workloop_wait = .{ .id = args[0], .event = submitted, .receipt = if (args[4] == 0) 0 else args[3] };
                }
                // A drain still reports failed changes through the
                // event list before processing ready events.
                const count = finishWorkqueueChange(stopped_pid, receipt_args, flags | 2, submitted, if (waits_for_owner and result == 1) 0 else result);
                if (count < 0) {
                    state.emulated_result = if (receipts == 0) count else @intCast(receipts);
                    break :workloop_call;
                }
                receipts += @intCast(count);
                if (result == 0 and event.flags & 1 != 0 and event.flags & 0xa == 0) added = event;
            }
            state.emulated_result = @intCast(receipts);
            defer if (state.workloop_wait != null and state.workqueue_start == null) {
                state.restore_args = args;
                state.emulated_result = null;
                setArguments(regs, workloopWaitArguments(&workloop_wake_words[state.scratch_slot]));
                host_number.* = @backingInt(linux.SYS.futex);
            };
            if (polling and receipts == 0 and state.workloop_wait == null) {
                var available: usize = if (arm) regs.x[6] else undefined;
                if (!arm and !readGuest(stopped_pid, regs.rsp +% @sizeOf(usize), std.mem.asBytes(&available))) {
                    state.emulated_result = syscallError(.FAULT);
                    break :workloop_call;
                }
                state.emulated_result = drainWorkloop(stopped_pid, state.thread_group orelse stopped_pid, state.thread_port_name, task_state, args, available);
                if (task_state.mach_space.?.notification_queue_full) deliverQueueNotifications(processes, mach_wake_words);
                break :workloop_call;
            }
            const event = added orelse break :workloop_call;
            if (receipts != 0) break :workloop_call;
            const registration = task_state.pthread_registration orelse break :workloop_call;
            const length = startIdleEventWorker(processes, stopped_pid, state, registration, event) orelse
                break :workloop_call;
            state.emulated_result = null;
            state.restore_args = args;
            setArguments(regs, workqueueStackArguments(length));
            host_number.* = @backingInt(linux.SYS.mmap);
        },
        bsdNumber(363), bsdNumber(369), bsdNumber(374) => kevent_call: {
            const format: EventFormat = .fromSyscall(number);
            const flags: u32 = if (state.event_batch) |batch| batch.flags else switch (format) {
                .standard => 0,
                .extended => @truncate(args[5]),
                .qos => if (arm) @truncate(regs.x[7]) else blk: {
                    var stack_flags: u32 = undefined;
                    if (!readGuest(stopped_pid, regs.rsp +% (2 * @sizeOf(usize)), std.mem.asBytes(&stack_flags))) {
                        state.emulated_result = syscallError(.FAULT);
                        break :kevent_call;
                    }
                    break :blk stack_flags;
                },
            };
            if (format == .qos and flags & 0x20 != 0) { // KEVENT_FLAG_WORKQ
                const registration = task_state.pthread_registration orelse {
                    state.emulated_result = syscallError(.INVAL);
                    break :kevent_call;
                };
                if (!task_state.workqueue.open or flags & ~@as(u32, 0x23) != 0 or args[2] != 1) {
                    state.emulated_result = syscallError(.NOSYS);
                    break :kevent_call;
                }
                var change: DarwinEventQos = undefined;
                if (!readGuest(stopped_pid, args[1], std.mem.asBytes(&change))) {
                    state.emulated_result = syscallError(.FAULT);
                    break :kevent_call;
                }
                if (change.filter == -1 or change.filter == -2 or change.filter == -5 or change.filter == -8) {
                    const submitted = change;
                    change.flags &= ~@as(u16, 0x40);
                    const ident = std.math.cast(u32, change.ident) orelse 0;
                    const result = switch (change.filter) {
                        -1, -2 => task_state.workqueue.changeDescriptor(allocator, state.thread_group orelse stopped_pid, stopped_pid, root_fd, null, change),
                        -5 => task_state.workqueue.changeWorkloop(allocator, stopped_pid, session, null, 0, change, null, trace_events.resolveProcessEventTarget(processes, task_state, change.ident)),
                        -8 => task_state.workqueue.changeMach(allocator, change, task_state.mach_space.?.local_ports.getPtr(ident)),
                        else => unreachable,
                    };
                    state.emulated_result = finishWorkqueueChange(stopped_pid, args, flags, submitted, result);
                    if ((change.filter == -1 or change.filter == -2 or change.filter == -5) and result == 0 and state.emulated_result.? == 0 and
                        change.flags & 1 != 0 and change.flags & 0xa == 0)
                    {
                        if (startIdleEventWorker(processes, stopped_pid, state, registration, change)) |length| {
                            state.emulated_result = null;
                            state.restore_args = args;
                            setArguments(regs, workqueueStackArguments(length));
                            host_number.* = @backingInt(linux.SYS.mmap);
                        }
                    }
                    break :kevent_call;
                }
                if (change.filter != -10 or change.xflags != 0 or change.fflags & ~@as(u32, 0x01000000) != 0) {
                    state.emulated_result = finishWorkqueueChange(stopped_pid, args, flags, change, syscallError(.NOSYS));
                    break :kevent_call;
                }
                const submitted = change;
                change.flags &= ~@as(u16, 0x40); // EV_RECEIPT
                const events = &task_state.workqueue.user_events;
                var existing: ?*?DarwinEventQos = null;
                var existing_index: usize = 0;
                var unused: ?*?DarwinEventQos = null;
                for (events, 0..) |*event, index| {
                    if (event.*) |entry| {
                        if (entry.ident == change.ident) {
                            existing = event;
                            existing_index = index;
                        }
                    } else if (unused == null) unused = event;
                }
                if ((change.flags == 0x21 or change.flags == 0x25) and change.fflags == 0) { // EV_ADD | EV_CLEAR, optionally EV_ENABLE
                    const slot = existing orelse unused orelse {
                        state.emulated_result = finishWorkqueueChange(stopped_pid, args, flags, submitted, syscallError(.NOMEM));
                        break :kevent_call;
                    };
                    change.flags = 0x20;
                    slot.* = change;
                    state.emulated_result = finishWorkqueueChange(stopped_pid, args, flags, submitted, 0);
                    break :kevent_call;
                }
                const slot = existing orelse {
                    state.emulated_result = finishWorkqueueChange(stopped_pid, args, flags, submitted, syscallError(.NOENT));
                    break :kevent_call;
                };
                if (change.flags == 2 and change.fflags == 0) { // EV_DELETE
                    slot.* = null;
                    task_state.workqueue.pending_manager_events[existing_index] = null;
                    state.emulated_result = finishWorkqueueChange(stopped_pid, args, flags, submitted, 0);
                    break :kevent_call;
                }
                if (submitted.flags != 0 or change.fflags != 0x01000000) { // NOTE_TRIGGER
                    state.emulated_result = finishWorkqueueChange(stopped_pid, args, flags, submitted, syscallError(.NOSYS));
                    break :kevent_call;
                }
                const event = slot.*.?;
                const priority: u32 = @bitCast(event.qos);
                const manager: usize = if (priority & 0x02000000 != 0) 0x100000 else 0;
                if (manager != 0) {
                    const group = state.thread_group orelse stopped_pid;
                    var threads = processes.iterator();
                    while (threads.next()) |thread| {
                        const sibling = thread.value_ptr;
                        if ((sibling.thread_group orelse thread.key_ptr.*) != group) continue;
                        const running = if (sibling.workqueue_worker) |worker| worker.worker_flags orelse 0 else 0;
                        const starting = if (sibling.workqueue_start) |pending|
                            if (!pending.child_registered and pending.stage != .cleanup) pending.launch.worker_flags orelse 0 else 0
                        else
                            0;
                        if ((starting | if (sibling.workqueue_retiring) @as(usize, 0) else running) & manager == 0) continue;
                        task_state.workqueue.pending_manager_events[existing_index] = event;
                        state.emulated_result = 0;
                        break :kevent_call;
                    }
                }
                const slot_index = @ctz(availableThreadSlots(processes));
                if (slot_index == scratch_slots) {
                    state.emulated_result = finishWorkqueueChange(stopped_pid, args, flags, submitted, syscallError(.AGAIN));
                    break :kevent_call;
                }
                const qos_bits = (priority & 0x003fff00) >> 8;
                const qos = if (@popCount(qos_bits) == 1 and qos_bits <= 32) @ctz(qos_bits) + 1 else 4;
                const page = std.heap.pageSize();
                const length = page + workqueue_stack_size + std.mem.alignForward(usize, registration.object_size, page);
                state.workqueue_start = .{
                    .launch = .{
                        .registration = registration,
                        .args = @splat(0),
                        .slot = slot_index,
                        .worker_flags = 0x2c4000 | manager | qos, // KEVENT, NEWSPI, TSD_BASE_SET, QoS
                        .worker_event = event,
                    },
                    .length = length,
                    .remaining_slots = 0,
                };
                state.restore_args = args;
                setArguments(regs, workqueueStackArguments(length));
                host_number.* = @backingInt(linux.SYS.mmap);
                break :kevent_call;
            }
            if (flags & ~@as(u32, 3) != 0) {
                state.emulated_result = syscallError(.NOSYS);
                break :kevent_call;
            }
            const queue_fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
            const queue = task_state.event_queues.get(queue_fd) orelse {
                state.emulated_result = syscallError(.BADF);
                break :kevent_call;
            };
            if (args[2] > std.math.maxInt(i32) or args[4] > scratch_size / @sizeOf(linux.epoll_event)) {
                state.emulated_result = syscallError(.INVAL);
                break :kevent_call;
            }
            const change_index = if (state.event_batch) |batch| batch.next else 0;
            if (change_index < args[2]) {
                if (state.event_batch == null) state.event_batch = .{ .args = args, .number = number, .flags = flags };
                var input: DarwinEvent64 = .{ .event = undefined };
                var qos: DarwinEventQos = undefined;
                const bytes = switch (format) {
                    .standard => std.mem.asBytes(&input.event)[0..],
                    .extended => std.mem.asBytes(&input)[0..],
                    .qos => std.mem.asBytes(&qos)[0..],
                };
                const address = std.math.add(usize, args[1], change_index * bytes.len) catch {
                    state.emulated_result = syscallError(.FAULT);
                    break :kevent_call;
                };
                if (args[1] == 0 or !readGuest(stopped_pid, address, bytes)) {
                    state.emulated_result = syscallError(.FAULT);
                    break :kevent_call;
                }
                var change = if (format == .qos) qos.event() else input.event;
                state.event_batch.?.change = change;
                // Timer leeway is advisory. Linux timerfd uses the
                // requested deadline without extra coalescing.
                const timer_leeway = change.filter == -7 and change.fflags & 0x10 != 0;
                if (timer_leeway) {
                    if (format == .qos) qos.ext[1] = 0 else input.ext[1] = 0;
                }
                const has_extensions = if (format == .qos)
                    qos.xflags != 0 or !std.mem.allEqual(u64, &qos.ext, 0)
                else
                    !std.mem.allEqual(u64, &input.ext, 0);
                const mach_event = change.filter == EventSource.mach_filter;
                if (has_extensions and !(mach_event and format == .extended)) {
                    state.emulated_result = syscallError(.NOSYS);
                    break :kevent_call;
                }
                change.flags &= ~@as(u16, 0x40); // EV_RECEIPT affects output, not registration.
                if (change.filter == -7 or change.filter == -5 or change.filter == EventSource.user_filter or
                    change.filter == EventSource.signal_filter or change.filter == EventSource.vnode_filter or mach_event)
                {
                    const target = if (change.filter == -5) resolveGuestPid(processes, task_state, change.ident) else null;
                    const target_state = if (target) |target_pid| processes.getPtr(target_pid) else null;
                    state.emulated_result = changeEventSource(stopped_pid, state.thread_group orelse stopped_pid, root_fd, session, queue_fd, queue, change, input.ext, task_state, target, target_state, allocator, ctx.inotify_pool);
                    break :kevent_call;
                }
                const descriptor_flags: u16 = 0x3b7; // ADD, DELETE, ENABLE, ONESHOT, CLEAR, DISPATCH2, VANISHED
                if ((change.filter != -1 and change.filter != -2) or
                    (change.fflags != 0 and (change.fflags != 1 or change.data != 1)) or
                    change.flags & ~descriptor_flags != 0 or change.flags & 7 == 0)
                {
                    state.emulated_result = syscallError(.NOSYS);
                    break :kevent_call;
                }
                const descriptor = std.math.cast(linux.fd_t, change.ident) orelse {
                    state.emulated_result = syscallError(.BADF);
                    break :kevent_call;
                };
                if (descriptor == root_fd) {
                    state.emulated_result = syscallError(.BADF);
                    break :kevent_call;
                }
                const entries = &task_state.event_registrations;
                const existing = EventRegistration.find(entries.items, queue, descriptor);
                var entry = if (existing) |index| entries.items[index] else EventRegistration{ .queue = queue, .descriptor = descriptor };
                const direction = if (change.filter == -1) &entry.read else &entry.write;
                const deleting = change.flags & 2 != 0;
                const adding = change.flags & 1 != 0;
                if ((deleting or !adding) and direction.* == null) {
                    state.emulated_result = syscallError(.NOENT);
                    break :kevent_call;
                }
                if (deleting) {
                    direction.* = null;
                } else if (adding) {
                    direction.* = .{ .user_data = change.user_data, .flags = change.flags & 0x1b0 };
                }
                if (entry.read != null and entry.write != null and
                    ((entry.read.?.flags | entry.write.?.flags) & 0x90 != 0 or
                        (entry.read.?.flags ^ entry.write.?.flags) & 0x20 != 0))
                {
                    // epoll applies edge and one-shot modes to the whole descriptor.
                    state.emulated_result = syscallError(.NOSYS);
                    break :kevent_call;
                }
                const event_flags = if (entry.read orelse entry.write) |registration| registration.flags else 0;
                const mask: u32 = (if (entry.read != null) @as(u32, linux.EPOLL.IN | linux.EPOLL.RDHUP) else 0) |
                    (if (entry.write != null) @as(u32, linux.EPOLL.OUT) else 0) |
                    (if (event_flags & 0x90 != 0) linux.EPOLL.ONESHOT else 0) |
                    (if (event_flags & 0x20 != 0) linux.EPOLL.ET else 0);
                const op: usize = if (mask == 0) linux.EPOLL.CTL_DEL else if (existing != null) linux.EPOLL.CTL_MOD else linux.EPOLL.CTL_ADD;
                var event: linux.epoll_event = std.mem.zeroes(linux.epoll_event);
                event.events = mask;
                event.data.u64 = @intCast(descriptor);
                if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&event))) return error.GuestScratchUnavailable;
                setArguments(regs, .{ @intCast(queue_fd), op, @intCast(descriptor), scratch_address, 0, 0 });
                state.event_change = entry;
                state.restore_args = args;
                host_number.* = @backingInt(linux.SYS.epoll_ctl);
            } else if (args[4] > 0 and flags & 2 == 0) {
                state.event_batch = null;
                var milliseconds: usize = @bitCast(@as(isize, -1));
                const timeout_at = if (flags & 1 != 0) 0 else switch (format) {
                    .standard => args[5],
                    .qos => 0,
                    .extended => if (arm) regs.x[6] else blk: {
                        var address: usize = undefined;
                        if (!readGuest(stopped_pid, regs.rsp +% @sizeOf(usize), std.mem.asBytes(&address))) {
                            state.emulated_result = syscallError(.FAULT);
                            break :kevent_call;
                        }
                        break :blk address;
                    },
                };
                if (flags & 1 != 0) milliseconds = 0; // KEVENT_FLAG_IMMEDIATE.
                if (timeout_at != 0) {
                    var timeout: linux.kernel_timespec = undefined;
                    if (!readGuest(stopped_pid, timeout_at, std.mem.asBytes(&timeout))) {
                        state.emulated_result = syscallError(.FAULT);
                        break :kevent_call;
                    }
                    if (timeout.sec < 0 or timeout.nsec < 0 or timeout.nsec >= std.time.ns_per_s) {
                        state.emulated_result = syscallError(.INVAL);
                        break :kevent_call;
                    }
                    const seconds: usize = @intCast(timeout.sec);
                    const fraction: usize = @intCast(@divTrunc(timeout.nsec + std.time.ns_per_ms - 1, std.time.ns_per_ms));
                    milliseconds = @min(std.math.maxInt(i32), seconds *| 1000 +| fraction);
                }
                setArguments(regs, .{ @intCast(queue_fd), scratch_address, args[4], milliseconds, 0, 0 });
                state.restore_args = args;
                state.return_events = .{ .queue = queue, .format = format };
                host_number.* = @backingInt(linux.SYS.epoll_pwait);
            } else {
                state.emulated_result = 0;
            }
        },
        bsdNumber(105), bsdNumber(118) => socket_option: {
            const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
            if (fd < 0 or fd == root_fd) {
                state.emulated_result = syscallError(.BADF);
                break :socket_option;
            }
            const get = number == bsdNumber(118);
            const ipv4_bound = args[1] == linux.IPPROTO.IP and args[2] == 25;
            const ipv6_bound = args[1] == linux.IPPROTO.IPV6 and args[2] == 125;
            if (ipv4_bound or ipv6_bound) {
                const length_address = scratch_address + @sizeOf(u32);
                const length: u32 = @sizeOf(u32);
                if (get) {
                    var capacity: u32 = undefined;
                    if (!readGuest(stopped_pid, args[4], std.mem.asBytes(&capacity))) {
                        state.emulated_result = syscallError(.FAULT);
                        break :socket_option;
                    }
                    if (!writeGuest(stopped_pid, length_address, std.mem.asBytes(&length))) return error.GuestScratchUnavailable;
                    state.socket_interface = .{ .get = @min(capacity, length) };
                } else {
                    if (@as(u32, @truncate(args[4])) < length) {
                        state.emulated_result = syscallError(.INVAL);
                        break :socket_option;
                    }
                    var index: [4]u8 = undefined;
                    if (!readGuest(stopped_pid, args[3], &index)) {
                        state.emulated_result = syscallError(.FAULT);
                        break :socket_option;
                    }
                    std.mem.reverse(u8, &index); // Linux expects the index in network byte order.
                    if (!writeGuest(stopped_pid, scratch_address, &index)) return error.GuestScratchUnavailable;
                    state.socket_interface = .set;
                }
                const option: u32 = if (ipv4_bound) 50 else 76; // IP_UNICAST_IF / IPV6_UNICAST_IF
                setArguments(regs, .{ args[0], args[1], option, scratch_address, if (get) length_address else length, 0 });
                state.restore_args = args;
                host_number.* = if (get) @backingInt(linux.SYS.getsockopt) else @backingInt(linux.SYS.setsockopt);
                break :socket_option;
            }
            if (args[1] == 0xffff) { // Darwin SOL_SOCKET.
                if (args[2] == 0x0080) { // Legacy SO_LINGER uses 100 Hz ticks.
                    const linger_size = @sizeOf(SocketLinger);
                    const length_address = scratch_address + linger_size;
                    const length: u32 = linger_size;
                    if (get) {
                        var capacity: u32 = undefined;
                        if (!readGuest(stopped_pid, args[4], std.mem.asBytes(&capacity))) {
                            state.emulated_result = syscallError(.FAULT);
                            break :socket_option;
                        }
                        if (!writeGuest(stopped_pid, length_address, std.mem.asBytes(&length))) return error.GuestScratchUnavailable;
                        state.return_socket_linger_ticks = @min(capacity, linger_size);
                    } else {
                        if (@as(u32, @truncate(args[4])) < linger_size) {
                            state.emulated_result = syscallError(.INVAL);
                            break :socket_option;
                        }
                        var linger: SocketLinger = undefined;
                        if (!readGuest(stopped_pid, args[3], std.mem.asBytes(&linger))) {
                            state.emulated_result = syscallError(.FAULT);
                            break :socket_option;
                        }
                        // Linux accepts whole seconds. Round up so close does not
                        // time out before the guest requested.
                        const ticks = @max(0, linger.duration);
                        linger.duration = @divTrunc(ticks, 100) + @intFromBool(@mod(ticks, 100) != 0);
                        if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&linger))) return error.GuestScratchUnavailable;
                    }
                    setArguments(regs, .{ args[0], linux.SOL.SOCKET, linux.SO.LINGER, scratch_address, if (get) length_address else linger_size, 0 });
                    state.restore_args = args;
                    host_number.* = if (get) @backingInt(linux.SYS.getsockopt) else @backingInt(linux.SYS.setsockopt);
                    break :socket_option;
                }
                if (args[2] == 0x1022) { // SO_NOSIGPIPE.
                    state.emulated_result = socketSigpipeOption(stopped_pid, root_fd, fd, get, args, socket_signal_options, allocator);
                    break :socket_option;
                }
                if (args[2] == 0x1005 or args[2] == 0x1006) {
                    const option: u32 = if (args[2] == 0x1005) linux.SO.SNDTIMEO else linux.SO.RCVTIMEO;
                    const length_address = scratch_address + @sizeOf(linux.timeval);
                    const length: u32 = @sizeOf(linux.timeval);
                    if (get) {
                        var capacity: u32 = undefined;
                        if (!readGuest(stopped_pid, args[4], std.mem.asBytes(&capacity))) {
                            state.emulated_result = syscallError(.FAULT);
                            break :socket_option;
                        }
                        if (!writeGuest(stopped_pid, length_address, std.mem.asBytes(&length))) return error.GuestScratchUnavailable;
                        state.return_socket_timeout = @min(capacity, @sizeOf(DarwinTimeval));
                    } else {
                        if (@as(u32, @truncate(args[4])) < @sizeOf(DarwinTimeval)) {
                            state.emulated_result = syscallError(.INVAL);
                            break :socket_option;
                        }
                        var guest: DarwinTimeval = undefined;
                        if (!readGuest(stopped_pid, args[3], std.mem.asBytes(&guest))) {
                            state.emulated_result = syscallError(.FAULT);
                            break :socket_option;
                        }
                        if (guest.sec < 0 or guest.usec < 0 or guest.usec >= std.time.us_per_s) {
                            state.emulated_result = syscallError(.DOM);
                            break :socket_option;
                        }
                        const host: linux.timeval = .{ .sec = guest.sec, .usec = guest.usec };
                        if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&host))) return error.GuestScratchUnavailable;
                    }
                    setArguments(regs, .{ args[0], linux.SOL.SOCKET, option, scratch_address, if (get) length_address else length, 0 });
                    state.restore_args = args;
                    host_number.* = if (get) @backingInt(linux.SYS.getsockopt) else @backingInt(linux.SYS.setsockopt);
                    break :socket_option;
                }
                const option: u32 = switch (args[2]) {
                    0x0002 => linux.SO.ACCEPTCONN,
                    0x0004 => linux.SO.REUSEADDR,
                    0x0008 => linux.SO.KEEPALIVE,
                    0x0020 => linux.SO.BROADCAST,
                    0x0100 => linux.SO.OOBINLINE,
                    0x0200 => linux.SO.REUSEPORT,
                    0x1001 => linux.SO.SNDBUF,
                    0x1002 => linux.SO.RCVBUF,
                    0x1007 => linux.SO.ERROR,
                    0x1008 => linux.SO.TYPE,
                    0x1080 => linux.SO.LINGER,
                    else => {
                        state.emulated_result = syscallError(.NOPROTOOPT);
                        break :socket_option;
                    },
                };
                if (get and option == linux.SO.ERROR) {
                    var length: u32 = undefined;
                    if (!readGuest(stopped_pid, args[4], std.mem.asBytes(&length))) {
                        state.emulated_result = syscallError(.FAULT);
                        break :socket_option;
                    }
                    if (length < @sizeOf(u32)) {
                        state.emulated_result = syscallError(.INVAL);
                        break :socket_option;
                    }
                    state.return_socket_error = true;
                }
                setArguments(regs, .{ args[0], linux.SOL.SOCKET, option, args[3], args[4], 0 });
                state.restore_args = args;
                host_number.* = if (get) @backingInt(linux.SYS.getsockopt) else @backingInt(linux.SYS.setsockopt);
                break :socket_option;
            }
            if (args[1] == linux.IPPROTO.IP and args[2] == 28) { // IP_DONTFRAG is IP_MTU_DISCOVER on Linux.
                const length_address = scratch_address + @sizeOf(u32);
                const length: u32 = @sizeOf(u32);
                if (get) {
                    var capacity: u32 = undefined;
                    if (!readGuest(stopped_pid, args[4], std.mem.asBytes(&capacity))) {
                        state.emulated_result = syscallError(.FAULT);
                        break :socket_option;
                    }
                    if (!writeGuest(stopped_pid, length_address, std.mem.asBytes(&length))) return error.GuestScratchUnavailable;
                    state.return_socket_dont_fragment = @min(capacity, length);
                } else {
                    if (@as(u32, @truncate(args[4])) < length) {
                        state.emulated_result = syscallError(.INVAL);
                        break :socket_option;
                    }
                    var enabled: u32 = undefined;
                    if (!readGuest(stopped_pid, args[3], std.mem.asBytes(&enabled))) {
                        state.emulated_result = syscallError(.FAULT);
                        break :socket_option;
                    }
                    const mode: u32 = if (enabled != 0) 2 else 0; // IP_PMTUDISC_DO or IP_PMTUDISC_DONT
                    if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&mode))) return error.GuestScratchUnavailable;
                }
                setArguments(regs, .{ args[0], args[1], 10, scratch_address, if (get) length_address else length, 0 });
                state.restore_args = args;
                host_number.* = if (get) @backingInt(linux.SYS.getsockopt) else @backingInt(linux.SYS.setsockopt);
                break :socket_option;
            }
            const ip_option: ?u32 = switch (args[1]) {
                linux.IPPROTO.IP => switch (args[2]) {
                    3 => linux.IP.TOS,
                    4 => linux.IP.TTL,
                    9 => linux.IP.MULTICAST_IF,
                    10 => linux.IP.MULTICAST_TTL,
                    11 => linux.IP.MULTICAST_LOOP,
                    12 => linux.IP.ADD_MEMBERSHIP,
                    13 => linux.IP.DROP_MEMBERSHIP,
                    24 => linux.IP.RECVTTL,
                    26 => linux.IP.PKTINFO,
                    27 => linux.IP.RECVTOS,
                    else => null,
                },
                linux.IPPROTO.TCP => switch (args[2]) {
                    1 => linux.TCP.NODELAY,
                    2 => linux.TCP.MAXSEG,
                    0x10 => linux.TCP.KEEPIDLE,
                    0x101 => linux.TCP.KEEPINTVL,
                    0x102 => linux.TCP.KEEPCNT,
                    else => null,
                },
                linux.IPPROTO.IPV6 => switch (args[2]) {
                    4 => linux.IPV6.UNICAST_HOPS,
                    9 => linux.IPV6.MULTICAST_IF,
                    10 => linux.IPV6.MULTICAST_HOPS,
                    11 => linux.IPV6.MULTICAST_LOOP,
                    12 => linux.IPV6.ADD_MEMBERSHIP,
                    13 => linux.IPV6.DROP_MEMBERSHIP,
                    27 => linux.IPV6.V6ONLY,
                    35 => linux.IPV6.RECVTCLASS,
                    36 => linux.IPV6.TCLASS,
                    37 => linux.IPV6.RECVHOPLIMIT,
                    61 => linux.IPV6.RECVPKTINFO,
                    62 => linux.IPV6.DONTFRAG,
                    else => null,
                },
                else => null,
            };
            if (ip_option) |option| {
                setArguments(regs, .{ args[0], args[1], option, args[3], args[4], 0 });
                state.restore_args = args;
                host_number.* = if (get) @backingInt(linux.SYS.getsockopt) else @backingInt(linux.SYS.setsockopt);
                break :socket_option;
            }
            if (!get or args[1] != 0 or (args[2] != 1 and args[2] != 2)) {
                state.emulated_result = syscallError(.NOPROTOOPT);
                break :socket_option;
            }
            const len: u32 = @sizeOf(LinuxPeerCredentials);
            const length_address = scratch_address + len;
            if (!writeGuest(stopped_pid, length_address, std.mem.asBytes(&len))) return error.GuestScratchUnavailable;
            setArguments(regs, .{ args[0], linux.SOL.SOCKET, linux.SO.PEERCRED, scratch_address, length_address, 0 });
            state.restore_args = args;
            state.return_peer_credentials = true;
            host_number.* = @backingInt(linux.SYS.getsockopt);
        },
        bsdNumber(97) => {
            const unix = args[0] == linux.AF.UNIX;
            const ipv4 = args[0] == linux.AF.INET;
            const ipv6 = args[0] == darwin_af_inet6;
            if (!unix and !ipv4 and !ipv6) {
                state.emulated_result = syscallError(.AFNOSUPPORT);
            } else if (args[1] != linux.SOCK.STREAM and args[1] != linux.SOCK.DGRAM and !(unix and args[1] == linux.SOCK.SEQPACKET)) {
                state.emulated_result = syscallError(.PROTOTYPE);
            } else if (args[2] != 0 and (unix or (args[2] != 6 and args[2] != 17))) {
                state.emulated_result = syscallError(.PROTONOSUPPORT);
            } else {
                if (ipv6) {
                    setArguments(regs, .{ linux.AF.INET6, args[1], args[2], 0, 0, 0 });
                    state.restore_args = args;
                }
                host_number.* = @backingInt(linux.SYS.socket);
            }
        },
        bsdNumber(98), bsdNumber(104), bsdNumber(409) => address_socket: {
            const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
            if (fd < 0 or fd == root_fd) {
                state.emulated_result = syscallError(.BADF);
                break :address_socket;
            }
            const binding = number == bsdNumber(104);
            const blocked = GuestSandbox.blocksNetwork(task_state.guest_sandbox, binding);
            const operation = if (binding) sandbox_profile.network_inbound else sandbox_profile.network_outbound;
            const network_policy = if (blocked) if (task_state.guest_sandbox.?.socket_policy) |policy|
                if (policy.hasFilteredRules(operation)) policy else null
            else
                null else null;
            if (blocked and network_policy == null) {
                state.emulated_result = syscallError(.PERM);
                kernel_log.print("Seatbelt: pid {d} {s} denied by network policy\n", .{ state.thread_group orelse stopped_pid, if (binding) "bind" else "connect" });
                break :address_socket;
            }
            if (network_policy) |policy| {
                if (filteredInetSocket(stopped_pid, state.thread_group orelse stopped_pid, fd, args[1], @truncate(args[2]), binding, null, policy)) |result| {
                    state.emulated_result = result;
                    if (result == syscallError(.PERM))
                        kernel_log.print("Seatbelt: pid {d} {s} denied by address policy\n", .{ state.thread_group orelse stopped_pid, if (binding) "bind" else "connect" });
                    break :address_socket;
                }
                if (binding) {
                    state.emulated_result = syscallError(.PERM);
                    break :address_socket;
                }
            }
            if (binding) unix_bindings.ensureUnusedCapacity(allocator, processes.count()) catch {
                state.emulated_result = syscallError(.NOMEM);
                break :address_socket;
            };
            const result = prepareSocketAddress(stopped_pid, root_fd, task_state.working_directory.path(), args, binding, scratch_address, state, ctx.x11_sockets);
            if (result < 0) {
                state.emulated_result = result;
                break :address_socket;
            }
            if (binding and filesystem_policy != null) if (state.pending_socket_bind) |pending| {
                const leaf = std.Io.Dir.path.basename(std.mem.sliceTo(&pending.alias, 0));
                const parent: filesystem.PinnedPath = .{ .fd = pending.directory };
                if (!parent.permitsChild(root_fd, leaf, sandbox_profile.file_write_create, filesystem_policy)) {
                    state.emulated_result = syscallError(.PERM);
                    break :address_socket;
                }
            };
            // A profile without a network rule for the path leaves the file policy to decide.
            if (!binding and network_policy == null and filesystem_policy != null) if (state.socket_path_fd) |target| {
                const pinned: filesystem.PinnedPath = .{ .fd = target };
                if (!pinned.permits(root_fd, sandbox_profile.file_read_metadata, filesystem_policy)) {
                    state.emulated_result = syscallError(.PERM);
                    kernel_log.print("Seatbelt: pid {d} connect denied by file policy\n", .{state.thread_group orelse stopped_pid});
                    break :address_socket;
                }
            };
            if (network_policy) |profile| {
                state.emulated_result = syscallError(.PERM);
                const target = state.socket_path_fd orelse break :address_socket;
                const pinned: filesystem.PinnedPath = .{ .fd = target };
                var path_buffer: [linux.PATH_MAX]u8 = undefined;
                const path = pinned.guestPath(root_fd, &path_buffer) catch break :address_socket;
                const display_socket = isDisplaySocket(path) and reachesWindowServer(task_state.guest_sandbox, stopped_pid);
                if (!pinned.permits(root_fd, sandbox_profile.file_read_metadata, filesystem_policy) or
                    !(display_socket or (profile.permits(sandbox_profile.network_outbound, .{ .unix_socket = path }) catch false)))
                {
                    kernel_log.print("Seatbelt: pid {d} connect {s} denied\n", .{ state.thread_group orelse stopped_pid, path });
                    break :address_socket;
                }
                task_state.authorized_unix_streams.ensureUnusedCapacity(allocator, 1) catch {
                    state.emulated_result = syscallError(.NOMEM);
                    break :address_socket;
                };
                var authorized: ?u64 = null;
                state.emulated_result = connectPinnedUnixSocket(stopped_pid, state.thread_group orelse stopped_pid, fd, target, true, &authorized) orelse syscallError(.OPNOTSUPP);
                if (authorized) |cookie| task_state.authorized_unix_streams.putAssumeCapacity(cookie, {});
                break :address_socket;
            }
            if (filesystem_policy == null) if (state.pending_socket_bind) |*pending| {
                if (bindPinnedUnixSocket(stopped_pid, state.thread_group orelse stopped_pid, fd, pending)) |bound| {
                    state.emulated_result = bound;
                    break :address_socket;
                }
            };
            if (!binding) if (state.socket_path_fd) |target| {
                if (connectPinnedUnixSocket(stopped_pid, state.thread_group orelse stopped_pid, fd, target, state.connecting_session_socket, null)) |connected| {
                    state.emulated_result = connected;
                    break :address_socket;
                }
            };
            setArguments(regs, .{ args[0], scratch_address, @intCast(result), 0, 0, 0 });
            state.restore_args = args;
            host_number.* = if (binding) @backingInt(linux.SYS.bind) else @backingInt(linux.SYS.connect);
        },
        bsdNumber(31), bsdNumber(32), bsdNumber(106), bsdNumber(30), bsdNumber(404) => socket_address_output: {
            if (number != bsdNumber(31) and number != bsdNumber(32) and
                GuestSandbox.blocksNetwork(task_state.guest_sandbox, true))
            {
                state.emulated_result = syscallError(.PERM);
                break :socket_address_output;
            }
            const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
            if (fd < 0 or fd == root_fd) {
                state.emulated_result = syscallError(.BADF);
            } else if (number == bsdNumber(106)) {
                host_number.* = @backingInt(linux.SYS.listen);
            } else {
                var host_args: [6]usize = .{ args[0], 0, 0, 0, 0, 0 };
                const accept = number == bsdNumber(30) or number == bsdNumber(404);
                // Darwin inherits O_NONBLOCK from the listening socket.
                // Linux accept4 needs an explicit flag for the new fd.
                if (accept) {
                    if (guestDescriptorFlags(stopped_pid, fd)) |flags| {
                        if (flags.NONBLOCK) host_args[3] = linux.SOCK.NONBLOCK;
                    }
                }
                if (!accept or args[1] != 0) {
                    if (!prepareSocketAddressOutput(stopped_pid, scratch_address, args[1], args[2])) {
                        state.emulated_result = syscallError(.FAULT);
                        break :socket_address_output;
                    }
                    host_args[1] = scratch_address;
                    host_args[2] = scratch_address + socket_address_length_offset;
                    state.return_socket_address = .{ .address = args[1], .length = args[2] };
                }
                setArguments(regs, host_args);
                state.restore_args = args;
                host_number.* = switch (number) {
                    bsdNumber(31) => @backingInt(linux.SYS.getpeername),
                    bsdNumber(32) => @backingInt(linux.SYS.getsockname),
                    else => @backingInt(linux.SYS.accept4),
                };
            }
        },
        bsdNumber(266), bsdNumber(267) => shm_call: {
            // Shared memory currently maps to files under the root.
            // Avoid opening those files through unchecked guest arguments.
            if (filesystem_policy != null and !reachesWindowServer(task_state.guest_sandbox, stopped_pid)) {
                state.emulated_result = syscallError(.OPNOTSUPP);
                break :shm_call;
            }
            const unlink = number == bsdNumber(267);
            var host_args: [6]usize = undefined;
            const prepared = prepareSharedMemory(stopped_pid, root_fd, unlink, scratch_address, args, &host_args);
            if (unlink or prepared != 0) {
                state.emulated_result = prepared;
            } else {
                setArguments(regs, host_args);
                state.restore_args = args;
                host_number.* = @backingInt(linux.SYS.openat2);
            }
        },
        bsdNumber(65), bsdNumber(405) => {
            const flags: u32 = @truncate(args[2]);
            if (flags & ~@as(u32, 0x13) != 0 or flags & 0x11 == 0x11) {
                state.emulated_result = syscallError(.INVAL);
            } else {
                var host_args = args;
                host_args[2] = flags & 3 | (flags & 0x10) >> 2; // Darwin MS_SYNC is 0x10, Linux uses 0x4.
                setArguments(regs, host_args);
                state.restore_args = args;
                host_number.* = @backingInt(linux.SYS.msync);
            }
        },
        bsdNumber(27), bsdNumber(28), bsdNumber(401), bsdNumber(402) => socket_message: {
            const sending = number == bsdNumber(28) or number == bsdNumber(402);
            const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
            if (fd < 0 or fd == root_fd) {
                state.emulated_result = syscallError(.BADF);
                break :socket_message;
            }
            var flags = socketFlags(@truncate(args[2]), sending) orelse {
                state.emulated_result = syscallError(.OPNOTSUPP);
                break :socket_message;
            };
            if (sending and socketNoSigpipe(stopped_pid, root_fd, args[0], socket_signal_options)) flags |= linux.MSG.NOSIGNAL;
            var message: DarwinSocketMessage = undefined;
            if (!readGuest(stopped_pid, args[1], std.mem.asBytes(&message))) {
                state.emulated_result = syscallError(.FAULT);
                break :socket_message;
            }
            if (sending and GuestSandbox.blocksNetwork(task_state.guest_sandbox, false)) {
                state.emulated_result = sendAuthorizedUnixMessage(stopped_pid, state.thread_group orelse stopped_pid, root_fd, fd, flags, message, task_state);
                break :socket_message;
            }
            if (message.vector_count < 0 or message.vector_count > 1024) {
                state.emulated_result = syscallError(.MSGSIZE);
                break :socket_message;
            }
            if (!sending and !writeGuest(stopped_pid, args[1], std.mem.asBytes(&message))) {
                state.emulated_result = syscallError(.FAULT);
                break :socket_message;
            }
            const control_len = prepareSocketControl(stopped_pid, root_fd, fd, scratch_address, message, sending) catch |err| {
                state.emulated_result = syscallError(switch (err) {
                    error.Fault => .FAULT,
                    error.Invalid => .INVAL,
                    error.Unsupported => .OPNOTSUPP,
                    error.BadDescriptor => .BADF,
                });
                break :socket_message;
            };
            var header: [@sizeOf(linux.msghdr)]u8 = @splat(0);
            if (message.name != 0) {
                const scratch_name = scratch_address + socket_message_address_offset;
                var name_len: u32 = 0;
                if (sending) {
                    const address_args: [6]usize = .{ args[0], message.name, message.name_len, 0, 0, 0 };
                    const length = prepareSocketAddress(stopped_pid, root_fd, task_state.working_directory.path(), address_args, false, scratch_name, state, ctx.x11_sockets);
                    if (length < 0) {
                        state.emulated_result = length;
                        break :socket_message;
                    }
                    name_len = @intCast(length);
                } else {
                    if (!socketAddressWritable(stopped_pid, message.name, message.name_len)) {
                        state.emulated_result = syscallError(.FAULT);
                        break :socket_message;
                    }
                    name_len = socket_address_length_offset;
                }
                std.mem.writeInt(usize, header[@offsetOf(linux.msghdr, "name")..][0..@sizeOf(usize)], scratch_name, .little);
                std.mem.writeInt(u32, header[@offsetOf(linux.msghdr, "namelen")..][0..4], name_len, .little);
            }
            std.mem.writeInt(usize, header[@offsetOf(linux.msghdr, "iov")..][0..@sizeOf(usize)], message.vectors, .little);
            std.mem.writeInt(usize, header[@offsetOf(linux.msghdr, "iovlen")..][0..@sizeOf(usize)], @intCast(message.vector_count), .little);
            if (control_len != 0) {
                std.mem.writeInt(usize, header[@offsetOf(linux.msghdr, "control")..][0..@sizeOf(usize)], scratch_address + socket_control_offset, .little);
                std.mem.writeInt(usize, header[@offsetOf(linux.msghdr, "controllen")..][0..@sizeOf(usize)], control_len, .little);
            }
            if (!writeGuest(stopped_pid, scratch_address, &header)) return error.GuestScratchUnavailable;
            setArguments(regs, .{ args[0], scratch_address, flags, 0, 0, 0 });
            state.restore_args = args;
            state.return_socket_message = if (sending) null else message;
            host_number.* = @intCast(@backingInt(if (sending) linux.SYS.sendmsg else linux.SYS.recvmsg));
        },
        bsdNumber(29), bsdNumber(403), bsdNumber(133), bsdNumber(413) => socket_io: {
            const sending = number == bsdNumber(133) or number == bsdNumber(413);
            const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
            if (fd < 0 or fd == root_fd) {
                state.emulated_result = syscallError(.BADF);
                break :socket_io;
            }
            var flags = socketFlags(@truncate(args[3]), sending) orelse {
                state.emulated_result = syscallError(.OPNOTSUPP);
                break :socket_io;
            };
            if (sending and socketNoSigpipe(stopped_pid, root_fd, args[0], socket_signal_options)) flags |= linux.MSG.NOSIGNAL;
            if (sending and args[4] != 0 and GuestSandbox.blocksNetwork(task_state.guest_sandbox, false)) {
                state.emulated_result = syscallError(.PERM);
                if (task_state.guest_sandbox.?.socket_policy) |policy| {
                    if (policy.hasFilteredRules(sandbox_profile.network_outbound)) {
                        const datagram: InetDatagram = .{ .address = args[1], .size = args[2], .flags = flags };
                        state.emulated_result = filteredInetSocket(stopped_pid, state.thread_group orelse stopped_pid, fd, args[4], @truncate(args[5]), false, datagram, policy) orelse syscallError(.PERM);
                    }
                }
                break :socket_io;
            }
            var host_args = args;
            host_args[3] = flags;
            host_args[5] = 0;
            if (args[4] != 0) {
                if (sending) {
                    const address_args: [6]usize = .{ args[0], args[4], args[5], 0, 0, 0 };
                    const length = prepareSocketAddress(stopped_pid, root_fd, task_state.working_directory.path(), address_args, false, scratch_address, state, ctx.x11_sockets);
                    if (length < 0) {
                        state.emulated_result = length;
                        break :socket_io;
                    }
                    host_args[5] = @intCast(length);
                } else {
                    if (!prepareSocketAddressOutput(stopped_pid, scratch_address, args[4], args[5])) {
                        state.emulated_result = syscallError(.FAULT);
                        break :socket_io;
                    }
                    host_args[5] = scratch_address + socket_address_length_offset;
                    state.return_socket_address = .{ .address = args[4], .length = args[5] };
                }
                host_args[4] = scratch_address;
            }
            setArguments(regs, host_args);
            state.restore_args = args;
            host_number.* = @intCast(@backingInt(if (sending) linux.SYS.sendto else linux.SYS.recvfrom));
        },
        bsdNumber(134) => {
            const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
            if (fd < 0 or fd == root_fd) {
                state.emulated_result = syscallError(.BADF);
            } else {
                host_number.* = @backingInt(linux.SYS.shutdown);
            }
        },
        bsdNumber(230), bsdNumber(417) => poll_call: {
            const host_args = preparePoll(stopped_pid, root_fd, scratch_address, scratch_size, args) catch |err| {
                state.emulated_result = syscallError(switch (err) {
                    error.Fault => .FAULT,
                    error.Invalid => .INVAL,
                    error.OutOfMemory => .NOMEM,
                });
                break :poll_call;
            };
            setArguments(regs, host_args);
            state.restore_args = args;
            state.return_poll = true;
            host_number.* = @backingInt(linux.SYS.ppoll);
        },
        bsdNumber(135) => {
            // Darwin and Linux share the AF_UNIX domain and these socket types.
            if (args[0] != 1) {
                state.emulated_result = syscallError(.AFNOSUPPORT);
            } else if (args[1] != 1 and args[1] != 2 and args[1] != 5) {
                state.emulated_result = syscallError(.PROTOTYPE);
            } else if (args[2] != 0) {
                state.emulated_result = syscallError(.PROTONOSUPPORT);
            } else {
                host_number.* = @backingInt(linux.SYS.socketpair);
            }
        },
        bsdNumber(197) => {
            const flags = args[3];
            const guest_page: usize = if (arm) 0x4000 else 0x1000;
            if (flags & 3 == 0 or flags & 3 == 3 or args[2] & ~@as(usize, 7) != 0 or args[1] == 0 or
                (flags & 0x1000 == 0 and args[5] % guest_page != 0))
            {
                state.emulated_result = syscallError(.INVAL);
            } else {
                const host_flags: linux.MAP = .{
                    .TYPE = if (flags & 1 != 0) .SHARED else .PRIVATE,
                    .FIXED = flags & 0x10 != 0,
                    .ANONYMOUS = flags & 0x1000 != 0,
                };
                var mapped_args = args;
                if (guestMappingPlan(stopped_pid, task_state, args, host_flags)) |planned| {
                    switch (planned) {
                        .failed => |code| state.emulated_result = syscallError(code),
                        .run => |planned_run| {
                            var page_run = planned_run;
                            if (page_run.next(stopped_pid) catch null) |call| {
                                setArguments(regs, call.args);
                                host_number.* = @intCast(@backingInt(call.number));
                                state.restore_args = args;
                                state.page_run = page_run;
                            } else {
                                try task_state.guest_pages.?.commit(allocator, &page_run.plan);
                                state.emulated_result = @intCast(page_run.value);
                            }
                            if (host_flags.FIXED)
                                state.removed_mapping = .{ .start = args[0], .end = MachMapping.endOf(args[0], args[1]), .mmap = true };
                            state.translate_mapping = arm and args[2] & 4 != 0 and !host_flags.ANONYMOUS and host_flags.TYPE == .PRIVATE;
                        },
                    }
                } else if (arm and !host_flags.FIXED) {
                    const length = args[1];
                    const page_size = std.heap.pageSize();
                    const hint = std.mem.alignBackward(usize, args[0], page_size);
                    if (length == 0) {
                        state.emulated_result = syscallError(.NOMEM);
                    } else if (hint >= page_size and length <= std.math.maxInt(usize) - hint) {
                        mapped_args[0] = hint;
                    } else if (length <= 0x1000000000 - task_state.vm_cursor) {
                        mapped_args[0] = task_state.vm_cursor;
                        task_state.vm_cursor += std.mem.alignForward(usize, length, page_size);
                    } else mapped_args[0] = 0;
                }
                if (state.emulated_result == null and state.page_run == null) {
                    var mapping_flags = host_flags;
                    if (arm and !host_flags.FIXED and mapped_args[0] != 0) mapping_flags.FIXED_NOREPLACE = true;
                    mapped_args[3] = @as(u32, @bitCast(mapping_flags));
                    if (mapping_flags.FIXED_NOREPLACE)
                        state.mmap_retry = .{ .args = mapped_args, .alignment = std.heap.pageSize(), .allow_kernel_choice = true };
                    setArguments(regs, mapped_args);
                    state.restore_args = args;
                    host_number.* = @backingInt(linux.SYS.mmap);
                    if (host_flags.FIXED)
                        state.removed_mapping = .{ .start = args[0], .end = MachMapping.endOf(args[0], args[1]), .mmap = true };
                    state.translate_mapping = arm and args[2] & 4 != 0 and !host_flags.ANONYMOUS and host_flags.TYPE == .PRIVATE;
                }
            }
        },
        else => return null,
    }
    return .proceed;
}
