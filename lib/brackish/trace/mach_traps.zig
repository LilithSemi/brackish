//! Handle Darwin Mach traps at syscall entry.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const arm = builtin.cpu.arch == .aarch64;
const cpu = @import("../cpu.zig");
const GuestPages = @import("../GuestPages.zig");
const commpage = @import("../commpage.zig");
const guest_process = @import("../process.zig");
const mach = @import("../mach.zig");
const trace = @import("../trace.zig");
const trace_events = @import("events.zig");
const trace_guest_memory = @import("guest_memory.zig");
const trace_foreign_task = @import("foreign_task.zig");
const trace_mach = @import("mach.zig");
const trace_pages = @import("pages.zig");
const Area = @import("../mach_server/Area.zig");
const TraceMemory = @import("../TraceMemory.zig");
const syscall_gate = @import("../syscall_gate.zig");

const resolveGuestPid = trace_events.resolveGuestPid;
const readGuest = trace_guest_memory.readGuest;
const writeGuest = trace_guest_memory.writeGuest;
const MachMapping = trace_mach.MachMapping;
const allocateLocalPort = trace_mach.allocateLocalPort;
const builtinSendModRefs = trace_mach.builtinSendModRefs;
const builtinSendRefs = trace_mach.builtinSendRefs;
const defer_mach_mapping = trace_mach.defer_mach_mapping;
const defer_thread_stop = trace_mach.defer_thread_stop;
const deliverPortNotifications = trace_mach.deliverPortNotifications;
const deliverReceiveNotifications = trace_mach.deliverReceiveNotifications;
const guestMachMessage = trace_mach.guestMachMessage;
const guestMachPortAttributes = trace_mach.guestMachPortAttributes;
const localMachPort = trace_mach.localMachPort;
const sameEndpoint = trace_mach.sameEndpoint;
const wakeMachReceivers = trace_mach.wakeMachReceivers;
const SyscallContext = trace.SyscallContext;
const SyscallEntry = trace.SyscallEntry;
const SyscallOutcome = trace.SyscallOutcome;
const TraceProcesses = trace.TraceProcesses;
const TraceState = trace.TraceState;
const guestMachTimer = trace.guestMachTimer;
const machNumber = trace.machNumber;
const nextSemaphoreSlot = trace.nextSemaphoreSlot;
const pageAllocation = trace.pageAllocation;
const prepareSemaphoreWait = trace.prepareSemaphoreWait;
const scratch_slots = trace.scratch_slots;
const semaphoreOwner = trace.semaphoreOwner;
const setArguments = trace.setArguments;
const thread_port_base = trace.thread_port_base;
const thread_port_limit = trace.thread_port_limit;
const wakeSemaphoreWaiters = trace.wakeSemaphoreWaiters;

pub fn dispatch(ctx: *const SyscallContext, syscall_entry: *const SyscallEntry) !SyscallOutcome {
    const state = ctx.state;
    const task_state = ctx.task_state;
    const stopped_pid = ctx.stopped_pid;
    const regs = ctx.regs;
    const processes = ctx.processes;
    const allocator = ctx.allocator;
    const kernel_log = ctx.kernel_log;
    const root_fd = ctx.root_fd;
    const session = ctx.session;
    const raw_status = ctx.raw_status;
    const semaphore_sequence = ctx.semaphore_sequence;
    const config_pid = ctx.config_pid;
    const notify_pid = ctx.notify_pid;
    const gpu_devices = ctx.gpu_devices;
    const wake_words = ctx.wake_words;
    const mach_wake_words = ctx.mach_wake_words;
    const scratch_address = ctx.scratch_address;
    const parked_stops = ctx.parked_stops;
    const bootstrap = ctx.bootstrap;
    const desktop_job = ctx.desktop_job;
    const framebuffer_session = ctx.framebuffer_session;
    const keychain_host = ctx.keychain_host;
    const keychain_job = ctx.keychain_job;
    const number = syscall_entry.number;
    const args = syscall_entry.args;
    const host_number = syscall_entry.host_number;
    if (number == machNumber(Area.register_trap)) {
        state.emulated_result = @intCast(registerArea(ctx, args[0]));
    }
    if (number == machNumber(61)) {
        const option: u32 = @truncate(args[1]);
        switch (option) {
            0, 1, 4 => host_number.* = @backingInt(linux.SYS.sched_yield),
            2, 3, 5 => {
                // Dispatch contention takes microseconds. Other waits take milliseconds.
                const interval: u64 = @as(u32, @truncate(args[2]));
                const ns = interval * if (option == 3) @as(u64, std.time.ns_per_us) else std.time.ns_per_ms;
                const duration: linux.kernel_timespec = .{
                    .sec = @intCast(ns / std.time.ns_per_s),
                    .nsec = @intCast(ns % std.time.ns_per_s),
                };
                if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&duration))) return error.GuestScratchUnavailable;
                setArguments(regs, .{ scratch_address, 0, 0, 0, 0, 0 });
                state.restore_args = args;
                state.thread_switch_wait = true;
                host_number.* = @backingInt(linux.SYS.nanosleep);
            },
            else => state.emulated_result = 4, // KERN_INVALID_ARGUMENT
        }
    }
    if (number == machNumber(59) or number == machNumber(60)) {
        // Nothing else waits in the tracee's own run queue, so a switch is a yield.
        host_number.* = @backingInt(linux.SYS.sched_yield);
    }
    if (number == machNumber(11)) {
        // Only memory made purgable can change state, and no allocation is purgable.
        const control: u32 = @truncate(args[2]);
        var probe: [1]u8 = undefined;
        state.emulated_result = if (@as(u32, @truncate(args[0])) != mach.task_port or control > 3)
            4 // KERN_INVALID_ARGUMENT
        else if (control == 2)
            0
        else if (!readGuest(stopped_pid, args[1], &probe))
            1 // KERN_INVALID_ADDRESS
        else
            4;
    }
    if (number == machNumber(28)) {
        task_state.mach_space.?.task_port_refs +|= 1;
        state.emulated_result = mach.task_port;
    }
    if (number == machNumber(44)) {
        const target = resolveGuestPid(processes, task_state, @as(u32, @truncate(args[1]))) orelse 0;
        const candidate = processes.getPtr(target);
        var granted = false;
        if (args[0] == mach.task_port and task_state.mach_space.?.task_port_refs != 0) {
            if (candidate) |owner| {
                if (owner.thread_group == null and owner.task_generation != 0 and
                    owner.exit_status == null and !owner.host_exec and guest_process.contains(session, target))
                {
                    const identity: mach.Endpoint = .{ .task = target, .name = owner.task_generation };
                    var ports = task_state.mach_space.?.local_ports.iterator();
                    while (ports.next()) |entry| {
                        const right = entry.value_ptr;
                        if (right.kind != .task or !sameEndpoint(right.target.?, identity)) continue;
                        if (writeGuest(stopped_pid, args[2], std.mem.asBytes(entry.key_ptr))) {
                            right.refs +|= 1;
                            granted = true;
                        }
                        break;
                    } else {
                        granted = allocateLocalPort(stopped_pid, args[2], .{ .kind = .task, .refs = 1, .target = identity }, task_state) != null;
                    }
                }
            }
        }
        if (!granted) _ = writeGuest(stopped_pid, args[2], &.{ 0, 0, 0, 0 });
        state.emulated_result = if (granted) 0 else 5;
    }
    if (number == machNumber(45)) {
        const target = resolveGuestPid(processes, task_state, @as(u32, @truncate(args[1]))) orelse 0;
        const own = state.thread_group orelse stopped_pid;
        const live = trace_foreign_task.liveTask(processes, target);
        const allowed = args[0] == mach.task_port and task_state.mach_space.?.task_port_refs != 0 and live;
        const name: u32 = if (!allowed) 0 else if (target == own) mach.task_port else mach.task_read_prefix | @as(u32, @intCast(target));
        if (allowed and target == own) task_state.mach_space.?.task_port_refs +|= 1;
        _ = writeGuest(stopped_pid, args[2], std.mem.asBytes(&name));
        state.emulated_result = if (allowed) 0 else 5; // KERN_SUCCESS / KERN_FAILURE
    }
    if (number == machNumber(46)) {
        const name: u32 = @truncate(args[0]);
        const group = state.thread_group orelse stopped_pid;
        const host_target = if (name == mach.task_port and task_state.mach_space.?.task_port_refs != 0)
            group
        else if (trace_foreign_task.isTaskName(name))
            (if (trace_foreign_task.knownTask(processes, trace_foreign_task.taskPid(name))) trace_foreign_task.taskPid(name) else -1)
        else if (task_state.mach_space.?.local_ports.getPtr(name)) |right| target: {
            if (right.kind != .task) break :target -1;
            const identity = right.target orelse break :target -1;
            const owner = processes.getPtr(identity.task) orelse break :target -1;
            break :target if (owner.task_generation == identity.name and owner.exit_status == null) identity.task else -1;
        } else -1;
        const target = if (host_target >= 0)
            trace_foreign_task.guestPid(processes, host_target, task_state.namespace_pid != null) orelse -1
        else
            host_target;
        // XNU reports the lookup result even when PID copyout fails.
        _ = writeGuest(stopped_pid, args[1], std.mem.asBytes(&target));
        state.emulated_result = if (target == -1) 5 else 0; // KERN_FAILURE / KERN_SUCCESS
    }
    if (number == machNumber(29)) {
        task_state.mach_space.?.host_port_refs +|= 1;
        state.emulated_result = mach.host_port;
    }
    if (number == machNumber(26))
        state.emulated_result = allocateLocalPort(stopped_pid, null, .{}, task_state) orelse 0;
    // MIG's synchronous reply port starts with a receive right
    // and one send reference, consumed by its usual destructor.
    if (number == machNumber(50))
        state.emulated_result = allocateLocalPort(stopped_pid, null, .{ .refs = 1 }, task_state) orelse 0;
    // The libSystem wrapper retries this trap as a MIG request.
    if (number == machNumber(77)) state.emulated_result = mach.invalid_destination;
    if (number == machNumber(27)) {
        state.thread_port_refs +|= 1;
        state.emulated_result = state.thread_port_name;
    }
    if (number == machNumber(33) or number == machNumber(34) or number == machNumber(36) or
        number == machNumber(37) or number == machNumber(38) or number == machNumber(39))
    semaphore: {
        const name: u32 = @truncate(args[0]);
        const group = state.thread_group orelse stopped_pid;
        const right = task_state.mach_space.?.local_ports.getPtr(name) orelse {
            state.emulated_result = 15; // KERN_INVALID_NAME
            break :semaphore;
        };
        const endpoint = right.target orelse mach.Endpoint{ .task = group, .name = name };
        const port = semaphoreOwner(processes, endpoint) orelse {
            state.emulated_result = 4; // KERN_INVALID_ARGUMENT
            break :semaphore;
        };
        const permits = if (port.semaphore_count) |*count| count else {
            state.emulated_result = 4; // KERN_INVALID_ARGUMENT
            break :semaphore;
        };
        if (number == machNumber(33) or number == machNumber(34)) {
            const all = number == machNumber(34);
            if (!wakeSemaphoreWaiters(processes, wake_words, endpoint, 0, all, port.semaphore_lifo) and !all)
                permits.* +|= 1;
            state.emulated_result = 0;
            break :semaphore;
        }
        const combined = number == machNumber(37) or number == machNumber(39);
        const timed = number == machNumber(38) or number == machNumber(39);
        const seconds = args[if (combined) 2 else 1];
        const nanoseconds = args[if (combined) 3 else 2];
        var timeout: usize = 0;
        if (timed) {
            if (nanoseconds >= std.time.ns_per_s or seconds > std.math.maxInt(u32)) {
                state.emulated_result = 18; // KERN_INVALID_VALUE
                break :semaphore;
            }
            const duration: linux.kernel_timespec = .{ .sec = @intCast(seconds), .nsec = @intCast(nanoseconds) };
            if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&duration))) return error.GuestScratchUnavailable;
            timeout = scratch_address;
        }
        const signal_name: u32 = @truncate(args[1]);
        const signal_endpoint = if (combined) signal: {
            const signal_right = task_state.mach_space.?.local_ports.getPtr(signal_name) orelse {
                state.emulated_result = 15; // KERN_INVALID_NAME
                break :semaphore;
            };
            const target = signal_right.target orelse mach.Endpoint{ .task = group, .name = signal_name };
            if (semaphoreOwner(processes, target) == null) {
                state.emulated_result = 4; // KERN_INVALID_ARGUMENT
                break :semaphore;
            }
            break :signal target;
        } else null;
        // Publish this wait before signaling, including when both names match.
        defer if (signal_endpoint) |target| {
            const owner = semaphoreOwner(processes, target).?;
            if (!wakeSemaphoreWaiters(processes, wake_words, target, 0, false, owner.semaphore_lifo))
                owner.semaphore_count.? +|= 1;
        };
        if (permits.* != 0) {
            permits.* -= 1;
            state.emulated_result = 0;
            break :semaphore;
        }
        if (timed and seconds == 0 and nanoseconds == 0) {
            state.emulated_result = 49; // KERN_OPERATION_TIMED_OUT
            break :semaphore;
        }
        const slot = nextSemaphoreSlot(processes) orelse {
            state.emulated_result = 6; // KERN_RESOURCE_SHORTAGE
            break :semaphore;
        };
        prepareSemaphoreWait(regs, state, wake_words, slot, endpoint, semaphore_sequence, timeout);
        host_number.* = @backingInt(linux.SYS.futex);
    }
    if (number == machNumber(40)) {
        state.emulated_result = guestMachPortAttributes(stopped_pid, state.thread_group orelse stopped_pid, task_state, processes, args);
    }
    if (number == machNumber(89)) {
        const timebase = commpage.machTimebase();
        state.emulated_result = if (writeGuest(stopped_pid, args[0], std.mem.asBytes(&timebase))) 0 else 1;
    }
    if (number == machNumber(90)) {
        const wake = commpage.machToMonotonic(args[0]);
        const deadline: linux.kernel_timespec = .{
            .sec = @intCast(wake / std.time.ns_per_s),
            .nsec = @intCast(wake % std.time.ns_per_s),
        };
        if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&deadline))) return error.GuestScratchUnavailable;
        setArguments(regs, .{ @backingInt(linux.clockid_t.MONOTONIC), 1, scratch_address, 0, 0, 0 }); // TIMER_ABSTIME
        state.restore_args = args;
        state.mach_deadline_wait = true;
        host_number.* = @backingInt(linux.SYS.clock_nanosleep);
    }
    if (number == machNumber(3) or number == machNumber(4)) {
        // The same count the commpage gives. Continuous time equals absolute time.
        state.emulated_result = @bitCast(commpage.machNow());
    }
    if (number == machNumber(47) or number == machNumber(31)) {
        const result = guestMachMessage(stopped_pid, regs, session, root_fd, state, task_state, ctx.siblings, scratch_address, host_number, processes, mach_wake_words, bootstrap, if (desktop_job.*) |desktop| desktop.display else framebuffer_session, gpu_devices, ctx.usb, config_pid.*, notify_pid.*, kernel_log, keychain_host, keychain_job);
        if (result == defer_mach_mapping) {
            // Keep the tracee at this stop until fork has finished
            // taking its descriptor-table and mapping snapshots.
            state.parked_stop = .{ .status = raw_status, .kind = .mapping };
            parked_stops.* += 1;
            return .next_event;
        }
        if (result == defer_thread_stop) {
            // Keep the caller at this stop until the target thread stops.
            state.parked_stop = .{ .status = raw_status, .kind = .thread_stop };
            parked_stops.* += 1;
            return .next_event;
        }
        if (result == mach.receive_too_large or task_state.mach_space.?.notification_queue_full)
            deliverReceiveNotifications(processes, mach_wake_words, result == mach.receive_too_large);
        if (state.destroyed_semaphore) |name| {
            state.destroyed_semaphore = null;
            _ = wakeSemaphoreWaiters(processes, wake_words, .{ .task = state.thread_group orelse stopped_pid, .name = name }, 37, true, false); // KERN_TERMINATED
        }
        if (state.memory_call != null or state.framebuffer_unmap_message != null or state.timer_wait != null or state.mach_send_wait != null or state.mach_receive_mapping != null or state.removed_mapping != null or
            state.mach_thread_reply != null or state.terminating_thread)
        {
            state.restore_args = args;
        } else if (state.mach_out_of_line) |kind| {
            const flags: linux.MAP = .{ .TYPE = .PRIVATE, .ANONYMOUS = true };
            const bytes = switch (kind) {
                .processor_info => cpu.detectWith(ctx.siblings).logical * @sizeOf(mach.ProcessorInfo),
                .processor_ports => cpu.detectWith(ctx.siblings).logical * @sizeOf(u32),
                .task_threads => scratch_slots * @sizeOf(u32),
                .iokit_property => state.iokit_property_data.len,
                .port_set_members => state.mach_port_set_members.?.len * @sizeOf(u32),
            };
            setArguments(regs, .{ 0, bytes, 3, @as(u32, @bitCast(flags)), std.math.maxInt(usize), 0 });
            state.restore_args = args;
            host_number.* = @backingInt(linux.SYS.mmap);
        } else state.emulated_result = result;
    }
    if (number == machNumber(91)) {
        state.emulated_result = allocateLocalPort(stopped_pid, null, .{ .timer = true, .queue_limit = 1 }, task_state) orelse 0;
    } else if (number == machNumber(92) or number == machNumber(93) or number == machNumber(94) or number == machNumber(95)) {
        wakeMachReceivers(task_state, @truncate(args[0]), processes, mach_wake_words);
        state.emulated_result = guestMachTimer(stopped_pid, number, args, task_state);
    }
    if (ownTaskPortTrap(stopped_pid, state, task_state, number, args, processes, mach_wake_words)) |result| state.emulated_result = result;
    const memory_port = args[1] >= mach.memory_port_base and args[1] < mach.memory_port_limit;
    const port_type = number == machNumber(76);
    const mod_refs = number == machNumber(19);
    if ((number == machNumber(18) or mod_refs or port_type) and args[0] == mach.task_port and memory_port) {
        state.emulated_result = 15; // KERN_INVALID_NAME
        for (task_state.memory_entries.items, 0..) |*entry, index| {
            if (entry.port != args[1]) continue;
            if (port_type) {
                state.emulated_result = if (writeGuest(stopped_pid, args[2], std.mem.asBytes(&mach.port_type_send))) 0 else 1;
                break;
            }
            if (mod_refs and args[2] != 0) {
                state.emulated_result = 17; // KERN_INVALID_RIGHT
                break;
            }
            const delta: i64 = if (mod_refs) @as(i32, @bitCast(@as(u32, @truncate(args[3])))) else -1;
            const maximum: i64 = std.math.maxInt(u16);
            const refs = @as(i64, entry.send_refs) + delta;
            if (delta > maximum or delta < -maximum or refs < 0) {
                state.emulated_result = 18; // KERN_INVALID_VALUE
                break;
            }
            if (refs != 0) {
                // A saturated send right stays pegged until all refs are removed at once.
                if (entry.send_refs != maximum) entry.send_refs = @intCast(@min(refs, maximum));
                state.emulated_result = 0;
                break;
            }
            _ = linux.close(entry.object.fd);
            _ = task_state.memory_entries.swapRemove(index);
            state.emulated_result = 0;
            break;
        }
    }
    if (number == machNumber(12) or number == machNumber(14)) {
        const protect = number == machNumber(14);
        const page_size = std.heap.pageSize();
        const start = std.mem.alignBackward(usize, args[1], page_size);
        const end = std.math.add(usize, args[1], args[2]) catch 0;
        if (@as(u32, @truncate(args[0])) != mach.task_port or end < start or
            (protect and (args[3] != 0 or args[4] & ~@as(usize, 7) != 0)))
        {
            state.emulated_result = 4;
        } else if (args[2] == 0) {
            state.emulated_result = 0;
        } else if (protect and
            MachMapping.denies(task_state.mach_mappings.items, start, MachMapping.endOf(start, end - start), args[4]))
        {
            state.emulated_result = 2; // KERN_PROTECTION_FAILURE
        } else {
            const guest_start = std.mem.alignBackward(usize, args[1], GuestPages.darwin_page);
            const guest_end = std.mem.alignForward(usize, end, GuestPages.darwin_page);
            const planned = trace_pages.planRange(stopped_pid, &task_state.guest_pages, guest_start, guest_end - guest_start, if (protect) args[4] else null);
            if (planned) |plan| switch (plan) {
                .failed => state.emulated_result = if (protect) 2 else 1, // KERN_PROTECTION_FAILURE, KERN_INVALID_ADDRESS
                .run => |planned_run| {
                    var page_run = planned_run;
                    if (page_run.next(stopped_pid) catch null) |call| {
                        setArguments(regs, call.args);
                        host_number.* = @intCast(@backingInt(call.number));
                        state.restore_args = args;
                        state.vm_status = true;
                        state.page_run = page_run;
                    } else {
                        try task_state.guest_pages.?.commit(allocator, &page_run.plan);
                        state.emulated_result = 0;
                    }
                },
            } else {
                setArguments(regs, .{ start, end - start, args[4], 0, 0, 0 });
                state.restore_args = args;
                state.vm_status = true;
                host_number.* = if (protect) @backingInt(linux.SYS.mprotect) else @backingInt(linux.SYS.munmap);
            }
            if (!protect) state.removed_mapping = .{ .start = guest_start, .end = MachMapping.endOf(guest_start, guest_end - guest_start) };
        }
    }
    if (number == machNumber(10) or number == machNumber(15)) {
        const is_map = number == machNumber(15);
        const flags_word = if (is_map) args[4] else args[3];
        const vm_flags = flags_word & 0x00ffffff;
        const anywhere = vm_flags == 1;
        const overwrite = vm_flags == 0x4000; // VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE
        const protection = if (is_map) args[5] else 3;
        const mask = if (is_map) args[3] else 0;
        if (@as(u32, @truncate(args[0])) != mach.task_port or (is_map and args[2] == 0) or (vm_flags != 0 and !anywhere and !overwrite) or protection & ~@as(usize, 7) != 0 or
            mask > 0xffffffff or !std.math.isPowerOfTwo(mask + 1) or args[2] > 0x10000000000)
        {
            state.emulated_result = 4; // KERN_INVALID_ARGUMENT
        } else if (args[2] == 0) {
            const address: usize = 0;
            state.emulated_result = if (writeGuest(stopped_pid, args[1], std.mem.asBytes(&address))) 0 else 1;
        } else {
            var original: usize = undefined;
            if (!readGuest(stopped_pid, args[1], std.mem.asBytes(&original)) or !writeGuest(stopped_pid, args[1], std.mem.asBytes(&original))) {
                state.emulated_result = 1; // KERN_INVALID_ADDRESS
            } else if (!anywhere and args[2] > std.math.maxInt(usize) - original) {
                state.emulated_result = 4; // KERN_INVALID_ARGUMENT
            } else if (pageAllocation(stopped_pid, &task_state.guest_pages, anywhere, original, args[2], mask, protection, overwrite)) |planned| switch (planned) {
                .failed => state.emulated_result = 3, // KERN_NO_SPACE
                .run => |planned_run| {
                    var page_run = planned_run;
                    if (page_run.next(stopped_pid)) |maybe_call| {
                        if (maybe_call) |call| {
                            setArguments(regs, call.args);
                            host_number.* = @intCast(@backingInt(call.number));
                            state.vm_allocate = args;
                            state.page_run = page_run;
                            if (overwrite)
                                state.removed_mapping = .{ .start = page_run.value, .end = MachMapping.endOf(page_run.value, args[2]), .mmap = true };
                        } else {
                            try task_state.guest_pages.?.commit(allocator, &page_run.plan);
                            state.emulated_result = if (writeGuest(stopped_pid, args[1], std.mem.asBytes(&page_run.value))) 0 else 1;
                        }
                    } else |_| state.emulated_result = 3;
                },
            } else {
                state.vm_allocate = args;
                const page_size = std.heap.pageSize();
                const alignment = @max(page_size, mask + 1);
                const candidate = std.mem.alignForward(usize, task_state.vm_cursor, alignment);
                const limit = 0x1000000000;
                const fits_arena = candidate < limit and args[2] <= limit - candidate;
                const choose_address = anywhere and (mask >= page_size or (arm and fits_arena));
                const address = if (!anywhere)
                    std.mem.alignBackward(usize, original, page_size)
                else if (choose_address)
                    candidate
                else
                    0;
                const length = if (anywhere) args[2] else args[2] + (original - address);
                if ((!anywhere and (address == 0 or address & mask != 0)) or
                    (choose_address and !fits_arena))
                {
                    state.vm_allocate = null;
                    state.emulated_result = 3;
                } else {
                    if (choose_address) task_state.vm_cursor = address + std.mem.alignForward(usize, args[2], page_size);
                    const flags: linux.MAP = .{
                        .TYPE = .PRIVATE,
                        .ANONYMOUS = true,
                        .FIXED = overwrite,
                        .FIXED_NOREPLACE = (!anywhere and !overwrite) or choose_address,
                    };
                    const mapping_args: [6]usize = .{ address, length, protection, @as(u32, @bitCast(flags)), std.math.maxInt(usize), 0 };
                    if (choose_address)
                        state.mmap_retry = .{ .args = mapping_args, .alignment = alignment, .allow_kernel_choice = alignment == page_size };
                    setArguments(regs, mapping_args);
                    host_number.* = @backingInt(linux.SYS.mmap);
                    if (overwrite)
                        state.removed_mapping = .{ .start = address, .end = MachMapping.endOf(address, length), .mmap = true };
                }
            }
        }
    }
    return .proceed;
}

/// Give the calling thread a request area. The result is the id plus 1, or 0 when the thread has none.
fn registerArea(ctx: *const SyscallContext, owner: usize) usize {
    if (!arm or !syscall_gate.installed(ctx.stopped_pid)) return 0;
    const id = ctx.mach_server.registerThread(ctx.stopped_pid) orelse return 0;
    const wake = @intFromPtr(ctx.wake_words);
    const fields: [5]u64 = .{ owner, id, TraceMemory.replyWord(wake, id), TraceMemory.doorbell(wake), TraceMemory.pending(wake, id) };
    const zero: [8]u8 = @splat(0);
    const address = Area.address(id);
    if (!writeGuest(ctx.stopped_pid, address, &zero) or
        !writeGuest(ctx.stopped_pid, address + Area.reply_offset, zero[0..4]) or
        !writeGuest(ctx.stopped_pid, address + Area.header_offset, std.mem.sliceAsBytes(&fields)))
    {
        _ = ctx.mach_server.unregisterThread(ctx.stopped_pid);
        return 0;
    }
    return @as(usize, id) + 1;
}

/// Answer a port call on the own task port. Null means this call is not handled here.
pub fn ownTaskPortTrap(pid: linux.pid_t, state: *TraceState, task_state: *TraceState, number: usize, args: [6]usize, processes: *TraceProcesses, mach_words: *[scratch_slots]u32) ?isize {
    if (args[0] != mach.task_port) return null;
    var result: ?isize = null;
    if (number == machNumber(18) or number == machNumber(19) or number == machNumber(76)) {
        if (builtinSendRefs(task_state, processes, state.thread_group orelse pid, @truncate(args[1]))) |refs| {
            result = if (number == machNumber(76))
                (if (refs.* == 0) 15 else if (writeGuest(pid, args[2], std.mem.asBytes(&mach.port_type_send))) 0 else 1)
            else
                builtinSendModRefs(refs, number == machNumber(18), args);
        }
    }
    const local_name = (args[1] >= mach.local_port_base and args[1] < mach.local_port_limit) or
        (args[1] >= thread_port_base and args[1] < thread_port_limit and result == null);
    if (number == machNumber(16) or number == machNumber(24) or
        (local_name and (number == machNumber(18) or number == machNumber(19) or
            number == machNumber(20) or number == machNumber(21) or number == machNumber(22) or number == machNumber(23) or
            number == machNumber(25) or number == machNumber(76))))
    {
        const status = localMachPort(pid, state.thread_group orelse pid, number, args, task_state, processes, mach_words);
        result = status;
        if (status == 0 and (number == machNumber(19) or number == machNumber(25))) {
            if (number == machNumber(25) or ((args[2] == 1 or args[2] == 3) and @as(i32, @bitCast(@as(u32, @truncate(args[3])))) == -1))
                wakeMachReceivers(task_state, @truncate(args[1]), processes, mach_words);
        }
        if (status == 0 and (number == machNumber(18) or number == machNumber(19) or number == machNumber(25)))
            deliverPortNotifications(processes, mach_words);
    }
    return result;
}
