//! Translate the Linux result to the Darwin result at syscall exit.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const ptrace = linux.PTRACE;
const arm = builtin.cpu.arch == .aarch64;
const GuestPages = @import("../GuestPages.zig");
const commpage = @import("../commpage.zig");
const cpu = @import("../cpu.zig");
const filesystem = @import("../filesystem.zig");
const guest_process = @import("../process.zig");
const mach = @import("../mach.zig");
const syscall_gate = @import("../syscall_gate.zig");
const trace = @import("../trace.zig");
const trace_events = @import("events.zig");
const trace_gpu = @import("gpu.zig");
const trace_guest_memory = @import("guest_memory.zig");
const trace_mach = @import("mach.zig");
const trace_pages = @import("pages.zig");
const trace_paths = @import("paths.zig");
const trace_processes = @import("processes.zig");
const trace_sockets = @import("sockets.zig");

const DarwinEventQos = trace_events.DarwinEventQos;
const EventRegistration = trace_events.EventRegistration;
const closeEventDescriptor = trace_events.closeEventDescriptor;
const finishEvents = trace_events.finishEvents;
const finishPoll = trace_events.finishPoll;
const finishSelect = trace_events.finishSelect;
const resumeWorkqueueWorker = trace_events.resumeWorkqueueWorker;
const writeEvent = trace_events.writeEvent;
const DrmPrimeHandle = trace_gpu.DrmPrimeHandle;
const readGuest = trace_guest_memory.readGuest;
const writeGuest = trace_guest_memory.writeGuest;
const MachMapping = trace_mach.MachMapping;
const MappedMemory = trace_mach.MappedMemory;
const afterMachMessage = trace_mach.afterMachMessage;
const builtinSendRefs = trace_mach.builtinSendRefs;
const machReceiveMappingArguments = trace_mach.machReceiveMappingArguments;
const machWaitArguments = trace_mach.machWaitArguments;
const receiveLocalMachMessage = trace_mach.receiveLocalMachMessage;
const receiveLocalMachMessageWithMapping = trace_mach.receiveLocalMachMessageWithMapping;
const darwinFileFlags = trace_paths.darwinFileFlags;
const finishFileLock = trace_paths.finishFileLock;
const isGuestDevDirectory = trace_paths.isGuestDevDirectory;
const readGuestDescriptorStat = trace_paths.readGuestDescriptorStat;
const writeDirents = trace_paths.writeDirents;
const DarwinFaultInfo = trace_processes.DarwinFaultInfo;
const GuestSignal = trace_processes.GuestSignal;
const SpawnPlan = trace_processes.SpawnPlan;
const darwinSignalMask = trace_processes.darwinSignalMask;
const darwinWaitSignal = trace_processes.darwinWaitSignal;
const fatalWaitKey = trace_processes.fatalWaitKey;
const finishResourceUsage = trace_processes.finishResourceUsage;
const finishWaitStatus = trace_processes.finishWaitStatus;
const spawnResult = trace_processes.spawnResult;
const SocketLinger = trace_sockets.SocketLinger;
const finishPeerCredentials = trace_sockets.finishPeerCredentials;
const finishSocketAddress = trace_sockets.finishSocketAddress;
const finishSocketMessage = trace_sockets.finishSocketMessage;
const SyscallContext = trace.SyscallContext;
const SyscallEntry = trace.SyscallEntry;
const SyscallOutcome = trace.SyscallOutcome;
const DarwinTimeval = trace.DarwinTimeval;
const LinuxSemaphoreSet = trace.LinuxSemaphoreSet;
const availableThreadSlots = trace.availableThreadSlots;
const bsdNumber = trace.bsdNumber;
const darwinErrno = trace.darwinErrno;
const drainKernelLog = trace.drainKernelLog;
const monotonicTicks = trace.monotonicTicks;
const pthread_clone_flags = trace.pthread_clone_flags;
const readRegisters = trace.readRegisters;
const request = trace.request;
const resumeTracee = trace.resumeTracee;
const rewindForHostCall = trace.rewindForHostCall;
const scratch_slots = trace.scratch_slots;
const setArguments = trace.setArguments;
const syscallArguments = trace.syscallArguments;
const syscallError = trace.syscallError;
const translateLibraryMapping = trace.translateLibraryMapping;
const library_patches = trace.library_patches;
const workloopWaitArguments = trace.workloopWaitArguments;
const workqueueStackArguments = trace.workqueueStackArguments;
const workqueue_event_capacity = trace.workqueue_event_capacity;
const workqueue_stack_size = trace.workqueue_stack_size;
const writeRegisters = trace.writeRegisters;

/// Idle workers keep their scratch slot, so the pool stops growing below this many free slots.
const idle_slot_reserve = 64;

pub fn finish(ctx: *const SyscallContext) !SyscallOutcome {
    const state = ctx.state;
    const task_state = ctx.task_state;
    const stopped_pid = ctx.stopped_pid;
    const regs = ctx.regs;
    const processes = ctx.processes;
    const allocator = ctx.allocator;
    const kernel_log = ctx.kernel_log;
    const root_fd = ctx.root_fd;
    const session = ctx.session;
    const named_semaphores = ctx.named_semaphores;
    const unix_bindings = ctx.unix_bindings;
    const service = ctx.service;
    const mach_wake_words = ctx.mach_wake_words;
    const workloop_wake_words = ctx.workloop_wake_words;
    const scratch_address = ctx.scratch_address;
    const fatal_child_signals = ctx.fatal_child_signals;
    if (!state.pending) return error.UnexpectedSyscallStop;
    if (state.tty_signal_mask) |*mask| {
        request(ptrace.SETSIGMASK, stopped_pid, @sizeOf(linux.sigset_t), @intFromPtr(mask)) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
        state.tty_signal_mask = null;
    }
    readRegisters(stopped_pid, regs) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
    if (task_state.mach_space.?.clock_slot_stale) {
        task_state.mach_space.?.clock_slot_stale = false;
        syscall_gate.publishClockPort(stopped_pid, 0);
    }
    if (state.terminate_requested) state.terminating_thread = true;
    if (state.terminating_thread) {
        // Finish unmapping the thread stack on guest pages, then exit. The syscall
        // wrapper is still mapped after discarding the stack.
        var call: trace_pages.Call = .{ .number = .exit, .args = .{ 0, 0, 0, 0, 0, 0 } };
        if (state.page_run) |*page_run| {
            if (page_run.next(stopped_pid) catch null) |next| {
                call = next;
            } else {
                try task_state.guest_pages.?.commit(allocator, &page_run.plan);
                state.page_run = null;
            }
        }
        rewindForHostCall(regs, call.number, call.args);
        writeRegisters(stopped_pid, regs) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
        resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
        return .next_event;
    }
    var result: isize = state.emulated_result orelse @bitCast(if (arm) regs.x[0] else regs.rax);
    if (state.return_semaphore_set) |output| {
        if (result == 0) {
            var host: LinuxSemaphoreSet = undefined;
            if (readGuest(stopped_pid, scratch_address, std.mem.asBytes(&host))) {
                const guest = host.darwin();
                if (!writeGuest(stopped_pid, output, std.mem.asBytes(&guest))) result = syscallError(.FAULT);
            } else result = syscallError(.FAULT);
        }
    }
    if (state.psynch_cond) |cond| {
        state.psynch_cond = null;
        switch (cond) {
            .signal => if (result >= 0) {
                result = 0;
            },
            .wait => if (result == 0 or result == syscallError(.AGAIN)) {
                result = 0x100; // One completed waiter advances Darwin's S generation.
            },
            .unlock => |wait_args| if (result >= 0) {
                state.psynch_cond = .wait;
                rewindForHostCall(regs, .futex, wait_args);
                writeRegisters(stopped_pid, regs) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
                resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
                return .next_event;
            },
        }
        state.private_cond_wait = null;
    }
    if (state.psynch_mutex_wait) |waiting| {
        // Both a wake and a generation change before sleeping
        // require rechecking the same Darwin ticket.
        if (result == 0 or result == syscallError(.AGAIN)) {
            var generation: u32 = undefined;
            if (!readGuest(stopped_pid, waiting.address, std.mem.asBytes(&generation))) {
                result = syscallError(.FAULT);
            } else if (waiting.isReady(generation)) {
                result = 0;
            } else {
                setArguments(regs, state.restore_args.?);
                if (arm) {
                    regs.x[8] = std.math.maxInt(usize);
                    regs.x[16] = bsdNumber(301);
                    regs.pc -= 4;
                } else {
                    regs.rax = bsdNumber(301);
                    regs.rip -= 2;
                }
                writeRegisters(stopped_pid, regs) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
                state.pending = false;
                resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
                return .next_event;
            }
        }
    }
    if (state.psynch_rw_wait) |waiting| {
        // A wake or a changed word means the ticket must be checked again at entry.
        if (result == 0 or result == syscallError(.AGAIN)) {
            setArguments(regs, state.restore_args.?);
            if (arm) {
                regs.x[8] = std.math.maxInt(usize);
                regs.x[16] = waiting.number;
                regs.pc -= 4;
            } else {
                regs.rax = waiting.number;
                regs.rip -= 2;
            }
            writeRegisters(stopped_pid, regs) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
            state.pending = false;
            resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
            return .next_event;
        }
    }
    if (state.writing_kernel_log) {
        state.writing_kernel_log = false;
        if (service) |daemon| drainKernelLog(daemon.log, kernel_log);
    }
    if (state.mmap_retry) |*retry| {
        if (linux.errno(@as(usize, @bitCast(result))) == .EXIST and (retry.remaining != 0 or retry.allow_kernel_choice)) {
            const length = std.mem.alignForward(usize, retry.args[1], std.heap.pageSize());
            const start = guest_process.nextMappingGap(stopped_pid, task_state.vm_cursor, length, retry.alignment) orelse
                std.mem.alignForward(usize, task_state.vm_cursor, retry.alignment);
            const limit = 0x1000000000;
            const use_arena = retry.remaining != 0 and start < limit and length <= limit - start;
            const use_kernel = !use_arena and retry.allow_kernel_choice;
            if (use_arena) {
                task_state.vm_cursor = start + length;
                retry.args[0] = start;
                retry.remaining -= 1;
            } else if (use_kernel) {
                var flags: linux.MAP = @bitCast(@as(u32, @truncate(retry.args[3])));
                flags.FIXED_NOREPLACE = false;
                retry.args[0] = 0;
                retry.args[3] = @as(u32, @bitCast(flags));
                retry.remaining = 0;
                retry.allow_kernel_choice = false;
            }
            if (use_arena or use_kernel) {
                rewindForHostCall(regs, .mmap, retry.args);
                writeRegisters(stopped_pid, regs) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
                resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
                return .next_event;
            }
        }
        state.mmap_retry = null;
    }
    if (state.open_lock) |*lock| open_lock: {
        // Darwin closes the new descriptor when the lock fails.
        const next: linux.SYS = switch (lock.stage) {
            .open => if (result >= 0) next: {
                lock.descriptor = @intCast(result);
                break :next .flock;
            } else break :open_lock,
            .lock => if (result < 0) next: {
                lock.failure = if (result <= -512 and result >= -516) syscallError(.INTR) else result;
                break :next .close;
            } else {
                result = lock.descriptor;
                break :open_lock;
            },
            .close => {
                result = lock.failure;
                break :open_lock;
            },
        };
        lock.stage = if (next == .flock) .lock else .close;
        const fd: usize = @intCast(lock.descriptor);
        rewindForHostCall(regs, next, .{ fd, if (next == .flock) lock.operation else 0, 0, 0, 0, 0 });
        writeRegisters(stopped_pid, regs) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
        resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
        return .next_event;
    }
    state.open_lock = null;
    if (state.mark_plain_open) {
        state.mark_plain_open = false;
        if (result >= 0 and isRegularDescriptor(stopped_pid, @intCast(result)))
            syscall_gate.markPlain(stopped_pid, @intCast(result), true);
    }
    if (state.workqueue_return) {
        state.workqueue_return = false;
        if (state.workqueue_return_event) |event| {
            state.workqueue_return_event = null;
            resumeWorkqueueWorker(ctx.workers, stopped_pid, state, event, state.bound_workloop) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
        } else if (state.workqueue_worker.?.worker_event != null and task_state.workqueue.hasSources()) {
            try ctx.workers.park(stopped_pid);
            state.workqueue_parked = true;
        } else if (state.workqueue_worker.?.worker_event == null and @popCount(availableThreadSlots(processes)) >= idle_slot_reserve) {
            try ctx.workers.idle.append(ctx.workers.allocator, stopped_pid);
            state.workqueue_idle_since = monotonicTicks();
            state.workqueue_retiring = true;
        } else {
            resumeWorkqueueWorker(ctx.workers, stopped_pid, state, null, null) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
        }
        return .next_event;
    }
    if (state.workqueue_start) |*pending| workqueue_start: {
        const page = std.heap.pageSize();
        switch (pending.stage) {
            .mapping => {
                if (result < 0) {
                    state.workqueue_start = null;
                    break :workqueue_start;
                }
                pending.base = @intCast(result);
                pending.stage = .guard;
                rewindForHostCall(regs, .mprotect, .{ pending.base, page, 0, 0, 0, 0 });
            },
            .guard, .cloning => {
                if (result < 0) {
                    pending.failure = result;
                    pending.stage = .cleanup;
                    state.new_thread = null;
                    rewindForHostCall(regs, .munmap, .{ pending.base, pending.length, 0, 0, 0, 0 });
                } else if (pending.stage == .guard) {
                    const stack_low = pending.base + page;
                    const stack_top = stack_low + workqueue_stack_size;
                    pending.launch.args = .{ stack_low, 0, stack_top, stack_top, 0, 0 };
                    if (pending.launch.worker_event) |event| {
                        // Libdispatch reuses the returned event array
                        // for deferred changes. Reserve the full XNU
                        // array below the pthread object.
                        const bytes = workqueue_event_capacity * @sizeOf(DarwinEventQos);
                        const address = stack_top - std.mem.alignForward(usize, bytes, 16);
                        if (!writeGuest(stopped_pid, address, std.mem.asBytes(&event))) return error.GuestThreadStorageUnavailable;
                        pending.launch.args[1] = if (pending.launch.worker_idle) 0 else 1;
                        pending.launch.args[2] = address;
                        pending.launch.args[4] = address;
                    }
                    pending.stage = .cloning;
                    state.new_thread = pending.launch;
                    rewindForHostCall(regs, .clone, .{ pthread_clone_flags, stack_top, 0, 0, 0, 0 });
                } else if (pending.remaining_slots == 0) {
                    state.workqueue_start = null;
                    if (state.workloop_wait != null) {
                        rewindForHostCall(regs, .futex, workloopWaitArguments(&workloop_wake_words[state.scratch_slot]));
                    } else break :workqueue_start;
                } else {
                    state.new_thread = null;
                    pending.launch.slot = @ctz(pending.remaining_slots);
                    pending.remaining_slots &= pending.remaining_slots - 1;
                    pending.stage = .mapping;
                    pending.child_registered = false;
                    rewindForHostCall(regs, .mmap, workqueueStackArguments(pending.length));
                }
            },
            .cleanup => {
                result = pending.failure;
                state.workqueue_start = null;
                break :workqueue_start;
            },
        }
        writeRegisters(stopped_pid, regs) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
        resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
        return .next_event;
    }
    if (state.workloop_wait) |waiting| {
        state.workloop_wait = null;
        if (@atomicLoad(u32, &workloop_wake_words[state.scratch_slot], .acquire) != 0) {
            result = 0;
        } else if (waiting.receipt != 0 and (result == syscallError(.INTR) or result <= -512 and result >= -516)) {
            var receipt = waiting.event;
            receipt.flags |= 0x4000; // EV_ERROR
            receipt.data = @intCast(darwinErrno(.INTR));
            result = if (writeGuest(stopped_pid, waiting.receipt, std.mem.asBytes(&receipt))) 1 else syscallError(.FAULT);
        }
    }
    if (state.semaphore_wait) |waiting| {
        state.semaphore_wait = null;
        if (waiting.endpoint.task == 0) named_semaphores.finishWait(waiting.endpoint.name);
        result = waiting.result orelse if (waiting.endpoint.task == 0)
            syscallError(.INTR)
        else if (result == syscallError(.TIMEDOUT))
            49 // KERN_OPERATION_TIMED_OUT
        else
            14; // KERN_ABORTED
    }
    if (state.mach_deadline_wait) {
        state.mach_deadline_wait = false;
        result = if (result == 0) 0 else 14; // KERN_ABORTED
    }
    if (state.mach_receive_mapping) |mapping| {
        state.mach_receive_mapping = null;
        if (mapping.cleanup_result) |saved| {
            result = saved;
        } else if (result < 0) {
            result = mach.receive_vm_space;
        } else {
            var receive = mapping.receive;
            receive.mapping_address = @intCast(result);
            receive.mapping_length = mapping.length;
            result = receiveLocalMachMessageWithMapping(stopped_pid, task_state, &receive);
            if (result != 0 or receive.mapping_length != 0) {
                // The receive clears mapping_length when ownership transfers.
                state.mach_receive_mapping = .{
                    .receive = receive,
                    .length = mapping.length,
                    .cleanup_result = if (result < 0) mach.receive_vm_space else result,
                };
                rewindForHostCall(regs, .munmap, .{ receive.mapping_address, mapping.length, 0, 0, 0, 0 });
                writeRegisters(stopped_pid, regs) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
                resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
                return .next_event;
            }
        }
    }
    if (state.mach_send_wait) |waiting| {
        state.mach_send_wait = null;
        if (result == 0 or result == syscallError(.AGAIN)) {
            state.mach_send_deadline = waiting.deadline;
            regs.* = waiting.registers;
            if (arm) {
                regs.x[8] = std.math.maxInt(usize);
                regs.pc -= 4;
            } else {
                regs.rax = regs.orig_rax;
                regs.rip -= 2;
            }
            state.pending = false;
            writeRegisters(stopped_pid, regs) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
            resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
            return .next_event;
        }
        result = if (result == syscallError(.TIMEDOUT)) 0x10000004 else 0x10000007;
    }
    if (state.timer_wait) |receive| {
        state.timer_wait = null;
        if (state.shim_wait == null) task_state.mach_space.?.untrackReceiver(stopped_pid);
        if (result == 0 or result == syscallError(.AGAIN) or result == syscallError(.TIMEDOUT)) {
            result = receiveLocalMachMessage(stopped_pid, task_state, receive);
            if (result == mach.receive_invalid_name) result = mach.receive_port_died;
            if (result < 0) {
                const length: usize = @intCast(-result);
                state.mach_receive_mapping = .{ .receive = receive, .length = length };
                rewindForHostCall(regs, .mmap, machReceiveMappingArguments(length));
                writeRegisters(stopped_pid, regs) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
                resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
                return .next_event;
            }
            _ = afterMachMessage(task_state, result, processes, mach_wake_words);
            if (result == mach.receive_timed_out and monotonicTicks() < receive.deadline) {
                const wait_args = machWaitArguments(stopped_pid, task_state, receive, scratch_address, &mach_wake_words[receive.slot]) orelse return error.GuestScratchUnavailable;
                task_state.mach_space.?.trackReceiver(stopped_pid) catch return error.OutOfMemory;
                state.timer_wait = receive;
                rewindForHostCall(regs, .futex, wait_args);
                writeRegisters(stopped_pid, regs) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
                resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
                return .next_event;
            }
        } else {
            result = 0x10004005; // MACH_RCV_INTERRUPTED
        }
    }
    if (state.mach_thread_reply) |pending| {
        // thread_create_running: the clone result becomes a MIG reply.
        var reply: [96]u8 = undefined;
        const message = if (result >= 0 and pending.port != 0)
            mach.portReply(3412, pending.port, &reply)
        else
            mach.vmReply(3412, null, null, 6, &reply); // KERN_RESOURCE_SHORTAGE
        result = if (message.len > pending.receive_size)
            mach.receive_too_large
        else if (writeGuest(stopped_pid, pending.address, message)) 0 else mach.invalid_data;
        state.mach_thread_reply = null;
        state.new_thread = null;
    } else if (state.new_thread) |launch| {
        if (result >= 0) result = if (launch.worker_flags == null) @bitCast(launch.args[3]) else 0;
        state.new_thread = null;
    }
    if (state.page_run) |*page_run| page: {
        if (linux.errno(@as(usize, @bitCast(result))) != .SUCCESS) {
            state.page_run = null;
            break :page;
        }
        const call = page_run.next(stopped_pid) catch {
            state.page_run = null;
            result = syscallError(.FAULT);
            break :page;
        };
        if (call) |host_call| {
            rewindForHostCall(regs, host_call.number, host_call.args);
            writeRegisters(stopped_pid, regs) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
            resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
            return .next_event;
        }
        try task_state.guest_pages.?.commit(allocator, &page_run.plan);
        result = @intCast(page_run.value);
        state.page_run = null;
    }
    if (state.removed_mapping) |range| {
        if (result == 0 or (range.mmap and result >= 0))
            try MachMapping.remove(&task_state.mach_mappings, range.start, range.end);
    }
    if (state.backing_map) |*mapping| {
        const call = state.memory_call;
        if (mapping.advance(stopped_pid, state.thread_group orelse stopped_pid, scratch_address, if (call) |value| value.size else 0, if (call) |value| value.protection else 0, result, regs, .{ .table = &task_state.guest_pages, .run = &state.page_run, .allocator = allocator })) {
            writeRegisters(stopped_pid, regs) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
            resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
            return .next_event;
        }
        result = mapping.mapping;
        if (state.memory_call) |*value| value.planned = mapping.planned;
        if (call) |value| {
            if (result >= 0 and value.remap) {
                const start: usize = @intCast(result);
                try MachMapping.remove(&task_state.mach_mappings, start, MachMapping.endOf(start, value.size));
            } else if (result >= 0 and value.framebuffer_connection == null) {
                const backing = try std.heap.page_allocator.create(MappedMemory);
                backing.* = .{ .fd = mapping.backing };
                state.memory_call.?.backing = backing;
                state.memory_call.?.offset = mapping.offset;
                mapping.backing = -1;
            }
        }
        mapping.deinit();
        state.backing_map = null;
    }
    if (state.memory_call) |call| {
        if (state.memory_advice) |*advice| {
            if (result != 0 and advice.stage != .cleanup) {
                advice.stage = .cleanup;
                const unmap: GuestPages.Range = if (call.planned) .{ .start = advice.address, .end = advice.address + advice.size } else advice.host;
                rewindForHostCall(regs, .munmap, .{ unmap.start, unmap.len(), 0, 0, 0, 0 });
                writeRegisters(stopped_pid, regs) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
                resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
                return .next_event;
            }
            if (result == 0 and advice.stage == .inheritance and call.protection != 3 and !call.planned) {
                advice.stage = .protection;
                rewindForHostCall(regs, .mprotect, .{ advice.host.start, advice.host.len(), call.protection, 0, 0, 0 });
                writeRegisters(stopped_pid, regs) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
                resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
                return .next_event;
            }
            result = if (advice.stage == .cleanup) syscallError(.NOMEM) else @bitCast(advice.address);
            if (arm) regs.x[8] = advice.syscall_register;
            state.memory_advice = null;
        } else if (result >= 0) {
            const size = call.size;
            if (size != 0) {
                const address: usize = @intCast(result);
                const host_page = std.heap.pageSize();
                const host: GuestPages.Range = .{ .start = std.mem.alignBackward(usize, address, host_page), .end = std.mem.alignForward(usize, address + size, host_page) };
                state.memory_advice = .{ .address = address, .size = size, .host = host, .syscall_register = if (arm) regs.x[8] else 0 };
                const advice: usize = if (call.inherit_on_fork) linux.MADV.DOFORK else linux.MADV.DONTFORK;
                rewindForHostCall(regs, .madvise, .{ host.start, host.len(), advice, 0, 0, 0 });
                writeRegisters(stopped_pid, regs) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
                resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
                return .next_event;
            }
        }
    }
    if (state.positioned_write) |*write| {
        switch (write.stage) {
            .opening => if (result >= 0) {
                write.descriptor = @intCast(result);
                write.args[0] = write.descriptor;
                write.stage = .writing;
                rewindForHostCall(regs, .pwritev, write.args);
                writeRegisters(stopped_pid, regs) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
                resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
                return .next_event;
            },
            .writing => {
                write.result = result;
                write.stage = .closing;
                rewindForHostCall(regs, .close, .{ write.descriptor, 0, 0, 0, 0, 0 });
                writeRegisters(stopped_pid, regs) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
                resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
                return .next_event;
            },
            .closing => result = write.result,
        }
        request(ptrace.SETSIGMASK, stopped_pid, @sizeOf(linux.sigset_t), @intFromPtr(&write.mask)) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
        if (arm) regs.x[8] = write.syscall_register;
        state.positioned_write = null;
    }
    if (state.return_interval_timer) |output| {
        if (result == 0) {
            var host: [2]linux.timeval = undefined;
            if (!readGuest(stopped_pid, scratch_address, std.mem.asBytes(&host))) {
                result = syscallError(.FAULT);
            } else {
                var values: [2]DarwinTimeval = undefined;
                for (&values, host) |*item, value| {
                    item.* = .{ .sec = value.sec, .usec = @intCast(value.usec) };
                }
                if (!writeGuest(stopped_pid, output, std.mem.asBytes(&values))) result = syscallError(.FAULT);
            }
        }
    }
    const retried_unix_socket = state.unix_socket_retry != null;
    if (state.unix_socket_retry) |*retry| {
        const call: ?SpawnPlan.HostCall = switch (retry.stage) {
            .open => if (result >= 0) call: {
                retry.target = @intCast(result);
                const close: SpawnPlan.HostCall = .{ .number = .close, .args = .{ retry.target, 0, 0, 0, 0, 0 } };
                var original: filesystem.Stat64 = undefined;
                var reopened: filesystem.Stat64 = undefined;
                if (linux.errno(original.read(state.socket_path_fd.?, "", linux.AT.EMPTY_PATH)) != .SUCCESS or
                    linux.errno(readGuestDescriptorStat(stopped_pid, root_fd, @intCast(retry.target), &reopened)) != .SUCCESS or
                    original.dev != reopened.dev or original.ino != reopened.ino)
                {
                    retry.stage = .close;
                    retry.result = syscallError(.AGAIN);
                    break :call close;
                }
                var address: linux.sockaddr.un = .{ .path = @splat(0) };
                const path = if (state.pending_socket_bind) |*binding| path: {
                    const leaf = std.Io.Dir.path.basename(std.mem.sliceTo(&binding.alias, 0));
                    break :path std.fmt.bufPrintSentinel(&address.path, "/proc/{d}/fd/{d}/{s}", .{ stopped_pid, retry.target, leaf }, 0) catch {
                        retry.stage = .close;
                        retry.result = syscallError(.NAMETOOLONG);
                        break :call close;
                    };
                } else std.fmt.bufPrintSentinel(&address.path, "/proc/self/fd/{d}", .{retry.target}, 0) catch unreachable;
                const length = @offsetOf(linux.sockaddr.un, "path") + path.len + 1;
                if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&address)[0..length])) {
                    retry.stage = .close;
                    retry.result = syscallError(.FAULT);
                    break :call close;
                }
                if (state.pending_socket_bind) |*binding| binding.alias = address.path;
                retry.stage = .socket_call;
                break :call .{ .number = retry.operation, .args = .{ retry.socket, scratch_address, length, 0, 0, 0 } };
            } else null,
            .socket_call => call: {
                retry.stage = .close;
                retry.result = result;
                break :call .{ .number = .close, .args = .{ retry.target, 0, 0, 0, 0, 0 } };
            },
            .close => null,
        };
        if (call) |next| {
            rewindForHostCall(regs, next.number, next.args);
            try writeRegisters(stopped_pid, regs);
            try resumeTracee(stopped_pid, state);
            return .next_event;
        }
        if (retry.stage == .close) result = retry.result;
        if (arm) regs.x[8] = retry.syscall_register;
        state.unix_socket_retry = null;
    }
    if (state.socket_path_fd) |fd| {
        if (!retried_unix_socket and result == syscallError(.ACCES) and task_state.guest_sandbox == null) retry: {
            // A guest exec may lose access to the tracer's procfs links.
            // Reopen the same socket or bind parent under the guest credentials.
            const args = state.restore_args orelse break :retry;
            const pinned: filesystem.PinnedPath = .{ .fd = fd };
            var buffer: [linux.PATH_MAX]u8 = undefined;
            const path = pinned.guestPath(root_fd, &buffer) catch break :retry;
            const how: filesystem.OpenHow = .init(.{ .PATH = true, .CLOEXEC = true });
            const path_address = scratch_address + @sizeOf(filesystem.OpenHow);
            if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&how)) or
                !writeGuest(stopped_pid, path_address, path[0 .. path.len + 1])) break :retry;
            state.unix_socket_retry = .{
                .operation = if (state.pending_socket_bind != null) .bind else .connect,
                .socket = args[0],
                .syscall_register = if (arm) regs.x[8] else 0,
            };
            rewindForHostCall(regs, .openat2, .{ @intCast(root_fd), path_address, scratch_address, @sizeOf(filesystem.OpenHow), 0, 0 });
            try writeRegisters(stopped_pid, regs);
            try resumeTracee(stopped_pid, state);
            return .next_event;
        }
        // Keep a bound socket's alias unique and reversible for this tracer.
        if (result == 0 and state.pending_socket_bind != null) {
            unix_bindings.appendAssumeCapacity(state.pending_socket_bind.?);
        } else {
            _ = linux.close(fd);
        }
        state.socket_path_fd = null;
        state.pending_socket_bind = null;
    }
    if (state.return_thread_usage) {
        var usage: linux.kernel_timespec = undefined;
        result = if (result == 0 and readGuest(stopped_pid, scratch_address, std.mem.asBytes(&usage)))
            @bitCast(commpage.nanosecondsToMach(@intCast(usage.sec *| std.time.ns_per_s +| usage.nsec)))
        else
            0;
    }
    if (state.return_rusage) |kind| {
        const args = state.restore_args orelse syscallArguments(regs.*);
        const written = switch (kind) {
            .current => result != 0 or finishResourceUsage(stopped_pid, args[1]),
            .child => result <= 0 or finishResourceUsage(stopped_pid, args[3]),
        };
        if (!written) result = syscallError(.FAULT);
    }
    if (state.vm_allocate) |args| {
        const mapped: usize = @bitCast(result);
        setArguments(regs, args);
        result = if (linux.errno(mapped) != .SUCCESS)
            3 // KERN_NO_SPACE
        else if (!writeGuest(stopped_pid, args[1], std.mem.asBytes(&mapped)))
            1 // KERN_INVALID_ADDRESS
        else
            0;
    }
    if (state.restore_args) |args| {
        if (state.translate_mapping and linux.errno(@as(usize, @bitCast(result))) == .SUCCESS)
            try translateLibraryMapping(stopped_pid, @bitCast(result), args[1], library_patches.identify(stopped_pid, args[4], args[5], args[1]), ctx.patch_cache, allocator);
        setArguments(regs, args);
        if (state.memory_call) |mapping| {
            state.memory_call = null;
            defer if (mapping.backing) |backing| backing.release();
            const value: usize = @bitCast(result);
            const success = linux.errno(value) == .SUCCESS;
            var reply: [96]u8 = undefined;
            if (success) {
                try task_state.mach_mappings.append(allocator, .{
                    .start = value,
                    .end = MachMapping.endOf(value, mapping.size),
                    .maximum = mapping.maximum,
                    .inherited = mapping.inherit_on_fork,
                    .framebuffer_connection = mapping.framebuffer_connection,
                    .backing = mapping.backing,
                    .offset = mapping.offset,
                });
                if (mapping.backing) |backing| backing.refs += 1;
            }
            const bytes = if (mapping.remap)
                mach.vmRemapReply(value, mapping.protection, mapping.maximum, if (success) 0 else 3, &reply)
            else if (mapping.framebuffer_connection != null)
                mach.framebufferMapReply(if (success) value else null, mapping.size, &reply)
            else
                mach.vmReply(mach.memory_entry_map_id, if (success) value else null, null, if (success) 0 else 3, &reply);
            result = if (writeGuest(stopped_pid, mapping.message, bytes)) 0 else mach.invalid_data;
        }
        if (state.framebuffer_unmap_message) |message| {
            state.framebuffer_unmap_message = null;
            var reply: [96]u8 = undefined;
            const bytes = mach.vmReply(2864, null, null, if (result == 0) 0 else 1, &reply);
            result = if (writeGuest(stopped_pid, message, bytes)) 0 else mach.invalid_data;
        }
        if (state.return_wait_status and result > 0) {
            const fatal = if (fatalWaitKey(fatal_child_signals, @intCast(result))) |child| fatal_child_signals.fetchRemove(child) else null;
            if (args[1] != 0 and !finishWaitStatus(stopped_pid, args[1], if (fatal) |entry| entry.value.signal else null))
                result = syscallError(.FAULT);
        }
        if (state.return_waitid_info and result == 0) {
            var host: linux.siginfo_t = undefined;
            if (!readGuest(stopped_pid, scratch_address, std.mem.asBytes(&host))) return error.GuestScratchUnavailable;
            const child = host.fields.common.first.piduid;
            if (child.pid != 0) {
                const exited = host.code >= @backingInt(linux.CLD.EXITED) and host.code <= @backingInt(linux.CLD.DUMPED);
                const fatal_key = if (exited) fatalWaitKey(fatal_child_signals, child.pid) else null;
                const fatal = if (fatal_key) |key| fatal_child_signals.get(key).?.signal else null;
                const child_status = host.fields.common.second.sigchld.status;
                const child_info: DarwinFaultInfo = .{
                    .signo = @backingInt(GuestSignal.child),
                    .code = if (fatal != null) @backingInt(linux.CLD.KILLED) else host.code,
                    .pid = child.pid,
                    .uid = child.uid,
                    .status = if (fatal) |sig| darwinWaitSignal(sig) else if (host.code == @backingInt(linux.CLD.EXITED)) child_status else darwinWaitSignal(@truncate(@as(u32, @bitCast(child_status)))),
                };
                if (fatal_key != null and args[3] & 0x20 == 0 and args[2] != 0) _ = fatal_child_signals.remove(fatal_key.?);
                if (!writeGuest(stopped_pid, args[2], std.mem.asBytes(&child_info))) result = syscallError(.FAULT);
            }
        }
        if (state.mach_out_of_line) |kind| {
            defer if (state.mach_port_set_members) |members| {
                std.heap.page_allocator.free(members);
                state.mach_port_set_members = null;
            };
            const topology = cpu.detectWith(ctx.siblings);
            var processor_info: [cpu.max_count]mach.ProcessorInfo = undefined;
            var ports: [@max(cpu.max_count, scratch_slots)]u32 = undefined;
            const bytes: []const u8 = switch (kind) {
                .processor_info => blk: {
                    for (processor_info[0..topology.logical], 0..) |*item, index| item.* = mach.processorBasicInfo(@intCast(index));
                    break :blk std.mem.sliceAsBytes(processor_info[0..topology.logical]);
                },
                .processor_ports => blk: {
                    for (ports[0..topology.logical], 0..) |*port, index| port.* = mach.processor_port_base + @as(u32, @intCast(index));
                    break :blk std.mem.sliceAsBytes(ports[0..topology.logical]);
                },
                .iokit_property => state.iokit_property_data.data(),
                .port_set_members => std.mem.sliceAsBytes(state.mach_port_set_members.?),
                .task_threads => blk: {
                    const group = state.thread_group orelse stopped_pid;
                    var count: usize = 0;
                    var threads = processes.iterator();
                    while (threads.next()) |entry| {
                        const thread = entry.value_ptr;
                        if ((thread.thread_group orelse entry.key_ptr.*) != group or thread.exit_status != null or thread.host_exec or thread.newborn) continue;
                        ports[count] = thread.thread_port_name;
                        count += 1;
                    }
                    var thread_reply: [96]u8 = undefined;
                    const message = mach.outOfLinePortsReply(mach.task_threads_id, @intCast(count), &thread_reply);
                    if (!writeGuest(stopped_pid, args[0], message)) break :blk &.{};
                    break :blk std.mem.sliceAsBytes(ports[0..count]);
                },
            };
            const mapped: usize = @bitCast(result);
            result = if (linux.errno(mapped) != .SUCCESS)
                mach.receive_vm_space
            else if (bytes.len != 0 and writeGuest(stopped_pid, mapped, bytes) and
                writeGuest(stopped_pid, args[0] + 28, std.mem.asBytes(&mapped)))
                0
            else
                mach.invalid_data;
            if (kind == .task_threads and result == 0) {
                const group = state.thread_group orelse stopped_pid;
                for (ports[0 .. bytes.len / @sizeOf(u32)]) |name| {
                    if (builtinSendRefs(task_state, processes, group, name)) |refs| refs.* +|= 1;
                }
            }
        }
        if (state.return_dirents and result >= 0)
            result = try writeDirents(stopped_pid, root_fd, .{ .guest = scratch_address }, @intCast(result), args[1], args[2], args[3], isGuestDevDirectory(stopped_pid, root_fd, args[0]));
        if (state.return_poll and result >= 0 and !finishPoll(stopped_pid, scratch_address, args[0], @truncate(args[1])))
            result = syscallError(.FAULT);
        if (state.return_select and result >= 0 and !finishSelect(stopped_pid, scratch_address, args))
            result = syscallError(.FAULT);
        if (state.return_socket_message) |message| {
            if (result >= 0 and !finishSocketMessage(stopped_pid, scratch_address, args[1], message, unix_bindings.items))
                result = syscallError(.FAULT);
        }
        if (state.return_peer_credentials and result == 0)
            result = finishPeerCredentials(stopped_pid, scratch_address, args);
        if (state.return_pending_signals and result == 0) {
            var pending: linux.sigset_t = undefined;
            if (!readGuest(stopped_pid, scratch_address, std.mem.asBytes(&pending))) {
                result = syscallError(.FAULT);
            } else {
                const mask = darwinSignalMask(&pending);
                if (!writeGuest(stopped_pid, args[0], std.mem.asBytes(&mask))) result = syscallError(.FAULT);
            }
        }
        if (state.return_waited_signal and result > 0) {
            const signal_number: u32 = darwinWaitSignal(@intCast(result));
            result = if (args[1] == 0 or writeGuest(stopped_pid, args[1], std.mem.asBytes(&signal_number))) 0 else syscallError(.FAULT);
        }
        if (state.return_socket_error and result == 0) {
            var code: u32 = undefined;
            if (!readGuest(stopped_pid, args[3], std.mem.asBytes(&code))) {
                result = syscallError(.FAULT);
            } else {
                code = @intCast(darwinErrno(std.enums.fromInt(linux.E, code) orelse .IO));
                if (!writeGuest(stopped_pid, args[3], std.mem.asBytes(&code)))
                    result = syscallError(.FAULT);
            }
        }
        if (state.return_socket_timeout) |length| {
            if (result == 0) {
                var host: linux.timeval = undefined;
                if (!readGuest(stopped_pid, scratch_address, std.mem.asBytes(&host))) {
                    result = syscallError(.FAULT);
                } else {
                    const guest: DarwinTimeval = .{ .sec = host.sec, .usec = @intCast(host.usec) };
                    if ((args[3] != 0 and !writeGuest(stopped_pid, args[3], std.mem.asBytes(&guest)[0..length])) or
                        !writeGuest(stopped_pid, args[4], std.mem.asBytes(&length))) result = syscallError(.FAULT);
                }
            }
        }
        if (state.return_socket_linger_ticks) |length| {
            if (result == 0) {
                var linger: SocketLinger = undefined;
                if (!readGuest(stopped_pid, scratch_address, std.mem.asBytes(&linger))) return error.GuestScratchUnavailable;
                linger.duration *|= 100;
                if ((args[3] != 0 and !writeGuest(stopped_pid, args[3], std.mem.asBytes(&linger)[0..length])) or
                    !writeGuest(stopped_pid, args[4], std.mem.asBytes(&length))) result = syscallError(.FAULT);
            }
        }
        if (state.socket_interface) |interface| switch (interface) {
            .set => if (result == syscallError(.ADDRNOTAVAIL)) {
                result = syscallError(.NXIO);
            },
            .get => |length| if (result == 0) {
                var index: [4]u8 = undefined;
                if (!readGuest(stopped_pid, scratch_address, &index)) return error.GuestScratchUnavailable;
                std.mem.reverse(u8, &index);
                if ((args[3] != 0 and length != 0 and !writeGuest(stopped_pid, args[3], index[0..length])) or
                    !writeGuest(stopped_pid, args[4], std.mem.asBytes(&length))) result = syscallError(.FAULT);
            },
        };
        if (state.return_socket_dont_fragment) |length| {
            if (result == 0) {
                var mode: u32 = undefined;
                if (!readGuest(stopped_pid, scratch_address, std.mem.asBytes(&mode))) return error.GuestScratchUnavailable;
                const enabled: u32 = @intFromBool(mode == 2 or mode == 3);
                if ((args[3] != 0 and length != 0 and !writeGuest(stopped_pid, args[3], std.mem.asBytes(&enabled)[0..length])) or
                    !writeGuest(stopped_pid, args[4], std.mem.asBytes(&length))) result = syscallError(.FAULT);
            }
        }
        if (state.return_socket_address) |output| {
            if (result >= 0 and !finishSocketAddress(stopped_pid, scratch_address, output.address, output.length, unix_bindings.items))
                result = syscallError(.FAULT);
        }
        if (state.return_events) |events| {
            if (result >= 0)
                result = finishEvents(stopped_pid, state.thread_group orelse stopped_pid, scratch_address, @intCast(result), args, task_state, events.queue, events.format);
        }
    }
    if (state.event_change) |entry| {
        if (result == 0) {
            const entries = &task_state.event_registrations;
            if (EventRegistration.find(entries.items, entry.queue, entry.descriptor)) |index| {
                if (entry.read == null and entry.write == null) {
                    _ = entries.swapRemove(index);
                } else entries.items[index] = entry;
            } else try entries.append(allocator, entry);
        }
    }
    if (state.event_batch) |*batch| {
        if (batch.change) |change| {
            const wants_receipt = change.flags & 0x40 != 0;
            if (batch.output_count < batch.args[4] and (wants_receipt or result < 0)) {
                var receipt = change;
                receipt.flags |= 0x4000; // EV_ERROR.
                receipt.data = if (result < 0) @intCast(darwinErrno(linux.errno(@as(usize, @bitCast(result))))) else 0;
                if (writeEvent(stopped_pid, batch.args[3], batch.output_count, &receipt, batch.format())) {
                    batch.output_count += 1;
                    result = 0;
                } else {
                    result = syscallError(.FAULT);
                }
            }
        }
        batch.change = null;
        batch.next += 1;
        const scan = batch.args[4] > 0 and batch.output_count == 0 and !batch.errorsOnly();
        if (result == 0 and (batch.next < batch.args[2] or scan)) {
            // Each Linux epoll_ctl must run in the guest so its
            // registrations use the guest's descriptor numbers.
            // Replay the trap with the original Darwin arguments
            // until all changes, then the wait, have completed.
            setArguments(regs, batch.args);
            if (arm) {
                regs.x[8] = std.math.maxInt(usize);
                regs.x[16] = batch.number;
                regs.pc -= 4;
            } else {
                regs.rax = batch.number;
                regs.rip -= 2;
            }
            writeRegisters(stopped_pid, regs) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
            state.pending = false;
            resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
            return .next_event;
        }
        if (result == 0) result = @intCast(batch.output_count);
        state.event_batch = null;
    }
    if (state.vm_status and result != 0) result = 1; // KERN_INVALID_ADDRESS
    if (state.thread_switch_wait) {
        // XNU reports success when either the timer or a signal ends the wait.
        result = switch (result) {
            0, syscallError(.INTR), -516 => 0, // ERESTART_RESTARTBLOCK
            else => 4,
        };
    }
    if (state.return_file_flags and result >= 0) result = darwinFileFlags(result);
    if (state.return_pty_name and result == 0) {
        var index: u32 = undefined;
        if (!readGuest(stopped_pid, scratch_address, std.mem.asBytes(&index))) return error.GuestScratchUnavailable;
        var name: [128]u8 = @splat(0);
        _ = std.fmt.bufPrintSentinel(&name, "/dev/pts/{d}", .{index}, 0) catch unreachable;
        if (!writeGuest(stopped_pid, state.restore_args.?[2], &name)) result = syscallError(.FAULT);
    }
    if (state.return_file_lock and result == 0) {
        const args = state.restore_args orelse unreachable;
        if (!finishFileLock(stopped_pid, session, scratch_address, args[2])) result = syscallError(.FAULT);
    }
    if (state.return_timeout and result == 0) result = syscallError(.TIMEDOUT);
    if (result >= 0) {
        if (state.return_event_queue) {
            const fd: linux.fd_t = @intCast(result);
            try task_state.event_queues.put(allocator, fd, task_state.next_event_queue);
            task_state.next_event_queue += 1;
        }
        if (state.duplicate_descriptor) |from| {
            const to: linux.fd_t = @intCast(result);
            const queue = task_state.event_queues.get(from);
            if (task_state.event_queues.contains(to)) closeEventDescriptor(task_state, to);
            if (queue) |id| try task_state.event_queues.put(allocator, to, id);
        }
    }
    if (state.return_dup_target) |target| if (result >= 0) {
        result = target;
    };
    if (state.return_pipe and result == 0) {
        var descriptors: [2]u32 = undefined;
        if (!readGuest(stopped_pid, scratch_address, std.mem.asBytes(&descriptors)))
            return error.GuestScratchUnavailable;
        result = descriptors[0];
        if (arm) regs.x[1] = descriptors[1] else regs.rdx = descriptors[1];
    }
    if (state.return_interface_info) |kind| {
        if (result == syscallError(.NODEV)) result = syscallError(.NXIO);
        if (result == 0) {
            var data: [4]u8 = undefined;
            const length: usize = if (kind == .flags) 2 else 4;
            if (!readGuest(stopped_pid, scratch_address + 16, data[0..length])) return error.GuestScratchUnavailable;
            if (kind == .flags) {
                const flags = @import("../routes.zig").darwinInterfaceFlags(std.mem.readInt(u16, data[0..2], .little));
                std.mem.writeInt(u16, data[0..2], flags, .little);
            }
            if (!writeGuest(stopped_pid, state.restore_args.?[2] + 16, data[0..length])) result = syscallError(.FAULT);
        }
    }
    if (state.return_drm_prime and result == 0) {
        const original = state.restore_args.?;
        const exporting = original[1] == 0xc00c642d;
        var output: DrmPrimeHandle = undefined;
        if (!readGuest(stopped_pid, scratch_address, std.mem.asBytes(&output))) return error.GuestScratchUnavailable;
        const field: usize = if (exporting) @offsetOf(DrmPrimeHandle, "fd") else @offsetOf(DrmPrimeHandle, "handle");
        if (!writeGuest(stopped_pid, original[2] + field, std.mem.asBytes(&output)[field..][0..4]))
            result = syscallError(.FAULT);
    }
    if (state.descriptor_guard_change) |change| {
        state.descriptor_guard_change = null;
        if (result == 0) {
            if (change.guard) |guard|
                try task_state.guarded_descriptors.put(allocator, change.fd, guard)
            else
                _ = task_state.guarded_descriptors.remove(change.fd);
        }
    }
    if (state.forking) {
        if (arm) regs.x[1] = @intFromBool(result == 0) else regs.rdx = @intFromBool(result == 0);
        state.forking = false;
    }
    if (state.spawn) |*spawn| {
        if (result > 0) {
            const child: linux.pid_t = @intCast(result);
            if (spawn.outcome) |outcome| {
                result = spawnResult(stopped_pid, child, spawn.pid_address, outcome);
            } else {
                spawn.child = child;
                state.pending = false;
                writeRegisters(stopped_pid, regs) catch |err| if (err != error.TraceeUnavailable) return err;
                return .next_event;
            }
        }
        state.spawn = null;
    }
    // Linux's internal restart results can be observed before a
    // ptrace signal stop. Surface EINTR to the Darwin caller. The signal
    // stop that follows rewinds a BSD syscall when XNU would restart it.
    // ERESTART_RESTARTBLOCK keeps EINTR, because nanosleep would sleep again
    // for its whole time.
    switch (result) {
        -512, -513, -514 => {
            if (state.ulock == null and trace.isBsdSyscall(state.syscall_registers))
                state.interrupted_syscall = .{ .code = result, .registers = state.syscall_registers };
            result = syscallError(.INTR);
        },
        -516 => result = syscallError(.INTR),
        else => {},
    }
    if (state.ulock) |operation| switch (operation) {
        .wait => if (result >= 0 or result == syscallError(.AGAIN)) {
            result = 0; // XNU also succeeds when the value has already changed.
        },
        .wake => if (result >= 0) {
            result = if (result == 0) syscallError(.NOENT) else 0;
        },
    };
    if (result != syscallError(.INTR)) state.suspend_mask = null;
    const failed = !state.return_plain_value and result < 0 and result >= -4095;
    const errno_value = if (failed)
        state.darwin_errno_override orelse darwinErrno(linux.errno(@as(usize, @bitCast(result))))
    else
        0;
    const value: usize = if (!failed) @bitCast(result) else if (state.ulock_no_errno) 0 -% errno_value else errno_value;
    const carry: usize = if (arm) 1 << 29 else 1;
    const error_carry = if (failed and !state.ulock_no_errno) carry else 0;
    if (arm) {
        regs.x[0] = value;
        regs.pstate = (regs.pstate & ~carry) | error_carry;
    } else {
        regs.rax = value;
        regs.eflags = (regs.eflags & ~carry) | error_carry;
    }
    writeRegisters(stopped_pid, regs) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
    state.pending = false;
    return .proceed;
}

fn isRegularDescriptor(pid: linux.pid_t, fd: usize) bool {
    var path: [48:0]u8 = undefined;
    _ = std.fmt.bufPrintSentinel(&path, "/proc/{d}/fd/{d}", .{ pid, fd }, 0) catch return false;
    var stat: linux.Statx = undefined;
    if (linux.errno(linux.statx(linux.AT.FDCWD, &path, 0, .{ .TYPE = true }, &stat)) != .SUCCESS) return false;
    return stat.mode & linux.S.IFMT == linux.S.IFREG;
}
