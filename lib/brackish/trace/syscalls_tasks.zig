//! Handle Darwin process, thread, signal and synchronization syscalls at syscall entry.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const arm = builtin.cpu.arch == .aarch64;
const cpu = @import("../cpu.zig");
const filesystem = @import("../filesystem.zig");
const guest_process = @import("../process.zig");
const mach = @import("../mach.zig");
const sandbox_profile = @import("../sandbox_profile.zig");
const trace = @import("../trace.zig");
const trace_events = @import("events.zig");
const trace_guest_memory = @import("guest_memory.zig");
const trace_mach = @import("mach.zig");
const trace_pages = @import("pages.zig");
const trace_paths = @import("paths.zig");
const trace_processes = @import("processes.zig");

const DarwinEventQos = trace_events.DarwinEventQos;
const Workqueue = trace_events.Workqueue;
const resolveGuestPid = trace_events.resolveGuestPid;
const readGuest = trace_guest_memory.readGuest;
const writeGuest = trace_guest_memory.writeGuest;
const taskHasMachMapping = trace_mach.taskHasMachMapping;
const guestAccess = trace_paths.guestAccess;
const readGuestPath = trace_paths.readGuestPath;
const resolveGuestPath = trace_paths.resolveGuestPath;
const GuestSignal = trace_processes.GuestSignal;
const SpawnPlan = trace_processes.SpawnPlan;
const checkGuestSandbox = trace_processes.checkGuestSandbox;
const guestGetLogin = trace_processes.guestGetLogin;
const guestKillGroup = trace_processes.guestKillGroup;
const guestKillProcess = trace_processes.guestKillProcess;
const guestProcInfo = trace_processes.guestProcInfo;
const guestResourceLimit = trace_processes.guestResourceLimit;
const guestSignalAction = trace_processes.guestSignalAction;
const guestSignalMask = trace_processes.guestSignalMask;
const guestThreadId = trace_processes.guestThreadId;
const hostSignal = trace_processes.hostSignal;
const hostSignalMask = trace_processes.hostSignalMask;
const installGuestSandbox = trace_processes.installGuestSandbox;
const sandboxAllowsSignal = trace_processes.sandboxAllowsSignal;
const validateSpawn = trace_processes.validateSpawn;
const waitSignalMask = trace_processes.waitSignalMask;
const writeExecArguments = trace_processes.writeExecArguments;
const SyscallContext = trace.SyscallContext;
const SyscallEntry = trace.SyscallEntry;
const SyscallOutcome = trace.SyscallOutcome;
const DarwinSemaphoreSet = trace.DarwinSemaphoreSet;
const LinuxSemaphoreSet = trace.LinuxSemaphoreSet;
const NamedSemaphores = trace.NamedSemaphores;
const PsynchMutexTicket = trace.PsynchMutexTicket;
const PthreadRegistration = trace.PthreadRegistration;
const SlotMask = trace.SlotMask;
const availableThreadSlots = trace.availableThreadSlots;
const bsdNumber = trace.bsdNumber;
const darwinErrno = trace.darwinErrno;
const drainKernelLog = trace.drainKernelLog;
const guestSysctl = trace.guestSysctl;
const nextSemaphoreSlot = trace.nextSemaphoreSlot;
const prepareSemaphoreWait = trace.prepareSemaphoreWait;
const psynchMutexWakeArguments = trace.psynchMutexWakeArguments;
const pthread_clone_flags = trace.pthread_clone_flags;
const scratch_slots = trace.scratch_slots;
const setArguments = trace.setArguments;
const slotBit = trace.slotBit;
const syscallError = trace.syscallError;
const wakeSemaphoreWaiters = trace.wakeSemaphoreWaiters;
const wakeWorkloopWaiter = trace.wakeWorkloopWaiter;
const workqueueStackArguments = trace.workqueueStackArguments;
const workqueue_event_capacity = trace.workqueue_event_capacity;
const workqueue_stack_size = trace.workqueue_stack_size;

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
    const main_pid = ctx.main_pid;
    const starts_launchd = ctx.starts_launchd;
    const private_ipc = ctx.private_ipc;
    const profiles = ctx.profiles;
    const raw_status = ctx.raw_status;
    const next_sandbox_id = ctx.next_sandbox_id;
    const named_semaphores = ctx.named_semaphores;
    const semaphore_sequence = ctx.semaphore_sequence;
    const services = ctx.services;
    const config_pid = ctx.config_pid;
    const configd_identity = ctx.configd_identity;
    const descriptor_listener = ctx.descriptor_listener;
    const gpu_devices = ctx.gpu_devices;
    const kernel_identity = ctx.kernel_identity;
    const wake_words = ctx.wake_words;
    const cond_wake_words = ctx.cond_wake_words;
    const workloop_wake_words = ctx.workloop_wake_words;
    const scratch_address = ctx.scratch_address;
    const scratch_size = ctx.scratch_size;
    const parked_stops = ctx.parked_stops;
    const powering_off = ctx.powering_off;
    const number = syscall_entry.number;
    const args = syscall_entry.args;
    const host_number = syscall_entry.host_number;
    const filesystem_policy = syscall_entry.filesystem_policy;
    switch (number) {
        bsdNumber(55) => { // reboot
            const halt = args[0] & 0x08 != 0; // RB_HALT
            if (!starts_launchd or !halt) {
                state.emulated_result = syscallError(.OPNOTSUPP);
            } else if (!task_state.guest_init or task_state.guest_sandbox != null) {
                state.emulated_result = syscallError(.PERM);
            } else {
                powering_off.* = true;
                kernel_log.append("brackish: guest requested power-off\n");
                state.emulated_result = if (linux.errno(linux.kill(main_pid, .KILL)) == .SUCCESS)
                    0
                else
                    syscallError(.SRCH);
            }
        },
        bsdNumber(268), bsdNumber(270) => {
            // The profile format does not yet encode named semaphore rules.
            state.emulated_result = if (task_state.guest_sandbox != null)
                syscallError(.PERM)
            else
                named_semaphores.lookup(stopped_pid, args[0], args, task_state, number == bsdNumber(270), allocator);
        },
        bsdNumber(269), bsdNumber(271)...bsdNumber(273), bsdNumber(420) => named_sem: {
            const handle = args[0] -| NamedSemaphores.handle_base;
            state.emulated_result = syscallError(.INVAL);
            if (args[0] < NamedSemaphores.handle_base or handle >= task_state.named_semaphore_handles.items.len)
                break :named_sem;
            const index = task_state.named_semaphore_handles.items[handle] orelse break :named_sem;
            const item = &named_semaphores.entries.items[index].?;
            const endpoint: mach.Endpoint = .{ .task = 0, .name = index };
            state.emulated_result = 0;
            switch (number) {
                bsdNumber(269) => {
                    task_state.named_semaphore_handles.items[handle] = null;
                    item.references -= 1;
                    named_semaphores.collect(index);
                },
                bsdNumber(273) => {
                    if (!wakeSemaphoreWaiters(processes, wake_words, endpoint, 0, false, false)) {
                        if (item.value == NamedSemaphores.value_max) {
                            state.emulated_result = syscallError(.OVERFLOW);
                        } else item.value += 1;
                    }
                },
                else => {
                    if (item.value != 0) {
                        item.value -= 1;
                        break :named_sem;
                    }
                    if (number == bsdNumber(272)) {
                        state.emulated_result = syscallError(.AGAIN);
                        break :named_sem;
                    }
                    const slot = nextSemaphoreSlot(processes) orelse {
                        state.emulated_result = syscallError(.AGAIN);
                        break :named_sem;
                    };
                    item.waiters += 1;
                    state.emulated_result = null;
                    prepareSemaphoreWait(regs, state, wake_words, slot, endpoint, semaphore_sequence, 0);
                    host_number.* = @backingInt(linux.SYS.futex);
                },
            }
        },
        bsdNumber(301), bsdNumber(302) => psynch_mutex: {
            if (args[0] == 0) {
                state.emulated_result = syscallError(.INVAL);
                break :psynch_mutex;
            }
            // pthread_mutex_t aligns its 64-bit sequence pair
            // upward from the m_seq field at byte offset 32.
            const address = std.math.add(usize, args[0], 39) catch {
                state.emulated_result = syscallError(.FAULT);
                break :psynch_mutex;
            };
            const unlock_generation = (address & ~@as(usize, 7)) + 4;
            const flags: u32 = @truncate(args[4]);
            const private = (flags & 0x30) != 0x10;
            const waking = number == bsdNumber(302);
            if (waking) {
                setArguments(regs, psynchMutexWakeArguments(unlock_generation, flags, @truncate(args[2])));
                state.restore_args = args;
                host_number.* = @backingInt(linux.SYS.futex);
                break :psynch_mutex;
            }
            const op: u32 = @bitCast(linux.FUTEX_OP{ .cmd = .WAIT_BITSET, .private = private });
            // Fairshare includes the current owner's ticket.
            const owner: u32 = if ((flags >> 6) & 7 == 1) 0x100 else 0;
            const ticket: u32 = @as(u32, @truncate(args[1])) & 0xffffff00;
            const ticket_mask = @as(u32, 1) << @as(u5, @truncate(ticket >> 8));
            var generation: u32 = undefined;
            if (!readGuest(stopped_pid, unlock_generation, std.mem.asBytes(&generation))) {
                state.emulated_result = syscallError(.FAULT);
                break :psynch_mutex;
            }
            const waiting: PsynchMutexTicket = .{ .address = unlock_generation, .number = ticket, .owner = owner };
            if (waiting.isReady(generation)) {
                state.emulated_result = 0;
                break :psynch_mutex;
            }
            state.psynch_mutex_wait = waiting;
            setArguments(regs, .{ unlock_generation, op, generation, 0, 0, ticket_mask });
            state.restore_args = args;
            host_number.* = @backingInt(linux.SYS.futex);
        },
        bsdNumber(303), bsdNumber(304), bsdNumber(305) => psynch_cond: {
            const waiting = number == bsdNumber(305);
            const broadcast = number == bsdNumber(303);
            const sequence = std.math.add(usize, args[0], 24) catch {
                state.emulated_result = syscallError(.FAULT);
                break :psynch_cond;
            };
            if (args[0] == 0 or sequence & 3 != 0 or sequence > std.math.maxInt(usize) - 8) {
                state.emulated_result = syscallError(.INVAL);
                break :psynch_cond;
            }
            const unlock_generation = sequence + (if (sequence & 7 == 0) @as(usize, 8) else 0);
            var options: u32 = undefined;
            if (!readGuest(stopped_pid, args[0] + 12, std.mem.asBytes(&options))) {
                state.emulated_result = syscallError(.FAULT);
                break :psynch_cond;
            }
            const private = options >> 30 != 1;
            const op: u32 = @bitCast(linux.FUTEX_OP{ .cmd = if (waiting) .WAIT else .WAKE, .private = private });
            if (!waiting) {
                const target: u32 = if (broadcast) 0 else @truncate(args[3]);
                if (private) {
                    const group = state.thread_group orelse stopped_pid;
                    var threads = processes.iterator();
                    while (threads.next()) |entry| {
                        const thread = entry.value_ptr;
                        const pending = thread.private_cond_wait orelse continue;
                        if ((thread.thread_group orelse entry.key_ptr.*) != group or pending.address != unlock_generation) continue;
                        if (target != 0 and thread.thread_port_name != target) continue;
                        const word = &cond_wake_words[pending.slot];
                        @atomicStore(u32, word, 1, .release);
                        _ = linux.futex_3arg(word, .{ .cmd = .WAKE, .private = false }, 1);
                    }
                    state.emulated_result = 0;
                    break :psynch_cond;
                }
                if (target != 0) {
                    state.emulated_result = syscallError(.NOSYS);
                    break :psynch_cond;
                }
                // The guest publishes U before trapping. Waking
                // only one futex waiter could pick a later arrival
                // instead of a waiter already present at signal.
                setArguments(regs, .{ unlock_generation, op, std.math.maxInt(i32), 0, 0, 0 });
                state.psynch_cond = .signal;
                state.restore_args = args;
                host_number.* = @backingInt(linux.SYS.futex);
                break :psynch_cond;
            }
            var timeout: [2]usize = undefined;
            if (arm) {
                timeout = .{ regs.x[6], regs.x[7] };
            } else if (!readGuest(stopped_pid, regs.rsp +% @sizeOf(usize), std.mem.asBytes(&timeout))) {
                state.emulated_result = syscallError(.FAULT);
                break :psynch_cond;
            }
            const seconds: i64 = @bitCast(timeout[0]);
            const nanoseconds: u32 = @truncate(timeout[1]);
            if (seconds < 0 or nanoseconds >= std.time.ns_per_s) {
                state.emulated_result = syscallError(.INVAL);
                break :psynch_cond;
            }
            const duration: linux.kernel_timespec = .{ .sec = seconds, .nsec = nanoseconds };
            const timed = seconds != 0 or nanoseconds != 0;
            if (timed and !writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&duration))) return error.GuestScratchUnavailable;
            var wait_args: [6]usize = .{ unlock_generation, op, @as(u32, @truncate(args[2])), if (timed) scratch_address else 0, 0, 0 };
            var mutex_wake: ?[6]usize = null;
            if (args[3] != 0) {
                const mutex = std.math.add(usize, args[3], 39) catch {
                    state.emulated_result = syscallError(.FAULT);
                    break :psynch_cond;
                };
                mutex_wake = psynchMutexWakeArguments((mutex & ~@as(usize, 7)) + 4, @truncate(args[5]), @truncate(args[4] >> 32));
            }
            if (private) {
                var generation: u32 = undefined;
                if (!readGuest(stopped_pid, unlock_generation, std.mem.asBytes(&generation))) {
                    state.emulated_result = syscallError(.FAULT);
                    break :psynch_cond;
                }
                var used: SlotMask = 0;
                var threads = processes.valueIterator();
                while (threads.next()) |thread| {
                    if (thread.private_cond_wait) |pending| used |= slotBit(pending.slot);
                }
                const slot = @ctz(~used);
                if (slot == scratch_slots) {
                    state.emulated_result = syscallError(.AGAIN);
                    break :psynch_cond;
                }
                const word = &cond_wake_words[slot];
                @atomicStore(u32, word, @intFromBool(generation != @as(u32, @truncate(args[2]))), .release);
                wait_args[0] = @intFromPtr(word);
                wait_args[1] = @as(u32, @bitCast(linux.FUTEX_OP{ .cmd = .WAIT, .private = false }));
                wait_args[2] = 0;
                state.private_cond_wait = .{ .address = unlock_generation, .slot = slot };
            }
            if (mutex_wake) |wake_args| {
                setArguments(regs, wake_args);
                state.psynch_cond = .{ .unlock = wait_args };
            } else {
                setArguments(regs, wait_args);
                state.psynch_cond = .wait;
            }
            state.restore_args = args;
            host_number.* = @backingInt(linux.SYS.futex);
        },
        bsdNumber(312) => state.emulated_result = 0, // No separately queued preposts.
        bsdNumber(306), bsdNumber(307) => psynch_rw_wait: {
            const sequence = trace.rwlockSequenceAddress(args[0]);
            var words: [2]u32 = undefined;
            if (args[0] == 0 or sequence == null or !readGuest(stopped_pid, sequence.?, std.mem.asBytes(&words))) {
                state.emulated_result = syscallError(.FAULT);
                break :psynch_rw_wait;
            }
            const waiting: trace.PsynchRwTicket = .{
                .number = number,
                .ticket = @as(u32, @truncate(args[1])) & trace.PsynchRwTicket.count_mask,
                .exclusive = number == bsdNumber(307),
            };
            if (waiting.grant(words[0], words[1])) |value| {
                state.emulated_result = value;
                break :psynch_rw_wait;
            }
            const shared = @as(u32, @truncate(args[4])) & 0x10 != 0;
            const op: u32 = @bitCast(linux.FUTEX_OP{ .cmd = .WAIT, .private = !shared });
            state.psynch_rw_wait = waiting;
            setArguments(regs, .{ sequence.?, op, words[0], 0, 0, 0 });
            state.restore_args = args;
            host_number.* = @backingInt(linux.SYS.futex);
        },
        bsdNumber(308) => psynch_rw_unlock: {
            const sequence = trace.rwlockSequenceAddress(args[0]);
            if (args[0] == 0 or sequence == null) {
                state.emulated_result = syscallError(.FAULT);
                break :psynch_rw_unlock;
            }
            const shared = @as(u32, @truncate(args[4])) & 0x10 != 0;
            const op: u32 = @bitCast(linux.FUTEX_OP{ .cmd = .WAKE, .private = !shared });
            setArguments(regs, .{ sequence.?, op, std.math.maxInt(i32), 0, 0, 0 });
            state.psynch_cond = .signal; // The woken count is not a Darwin result.
            state.restore_args = args;
            host_number.* = @backingInt(linux.SYS.futex);
        },
        bsdNumber(50), bsdNumber(177), bsdNumber(179), bsdNumber(322), bsdNumber(332) => state.emulated_result = 0,
        bsdNumber(167) => state.emulated_result = if (task_state.guest_sandbox != null)
            syscallError(.PERM)
        else
            guestNullfsMount(ctx, args),
        bsdNumber(159) => state.emulated_result = if (task_state.guest_sandbox != null)
            syscallError(.PERM)
        else
            guestNullfsUnmount(ctx, args[0]),
        // The groups of the process stay as they are.
        bsdNumber(80), bsdNumber(243), bsdNumber(440), bsdNumber(483) => state.emulated_result = syscallError(.PERM),
        bsdNumber(126), bsdNumber(127) => host_number.* = if (number == bsdNumber(126)) @backingInt(linux.SYS.setreuid) else @backingInt(linux.SYS.setregid),
        bsdNumber(89) => {
            var limit: linux.rlimit = undefined;
            const result = linux.prlimit(stopped_pid, .NOFILE, null, &limit);
            state.emulated_result = if (linux.errno(result) == .SUCCESS)
                @intCast(@min(limit.cur, std.math.maxInt(i32)))
            else
                @bitCast(result);
        },
        bsdNumber(96), bsdNumber(100) => priority: {
            const which: u32 = @truncate(args[0]);
            if (which > 2) {
                state.emulated_result = 0; // The background policies are hints.
                break :priority;
            }
            const target = priorityTarget(processes, task_state, stopped_pid, which, @truncate(args[1])) orelse {
                state.emulated_result = syscallError(.SRCH);
                break :priority;
            };
            if (number == bsdNumber(96)) {
                const value: i32 = @bitCast(@as(u32, @truncate(args[2])));
                const result = linux.syscall3(.setpriority, which, target, @bitCast(@as(isize, value)));
                state.emulated_result = if (linux.errno(result) == .SUCCESS) 0 else @bitCast(result);
                break :priority;
            }
            // The Linux call answers 20 minus the nice value.
            const result = linux.syscall2(.getpriority, which, target);
            if (linux.errno(result) == .SUCCESS) {
                state.emulated_result = 20 - @as(isize, @intCast(result));
                state.return_plain_value = true;
            } else state.emulated_result = @bitCast(result);
        },
        bsdNumber(142) => {
            const uuid = hostUuid();
            state.emulated_result = if (writeGuest(stopped_pid, args[0], &uuid)) 0 else syscallError(.FAULT);
        },
        // No code signing state exists, so a status buffer reads back as zeros.
        bsdNumber(169), bsdNumber(170) => {
            const zeros: [256]u8 = @splat(0);
            state.emulated_result = if (args[2] == 0 or args[3] == 0 or writeGuest(stopped_pid, args[2], zeros[0..@min(args[3], zeros.len)]))
                0
            else
                syscallError(.FAULT);
        },
        // A sigreturn without a context only changes the alternate stack mark.
        bsdNumber(184) => state.emulated_result = if (args[0] == 0) 0 else syscallError(.INVAL),
        bsdNumber(520), bsdNumber(521) => abort_payload: {
            const terminate = number == bsdNumber(520);
            const first: usize = @intFromBool(terminate);
            const caller = state.thread_group orelse stopped_pid;
            if (terminate) {
                const target: linux.pid_t = @bitCast(@as(u32, @truncate(args[0])));
                if (target != (task_state.namespace_pid orelse caller)) {
                    state.emulated_result = if (resolveGuestPid(processes, task_state, @intCast(@max(target, 0)))) |host_target|
                        guestKillProcess(processes, if (starts_launchd) main_pid else session, caller, host_target, 9, task_state.guest_sandbox)
                    else
                        syscallError(.SRCH);
                    break :abort_payload;
                }
            }
            var reason_buffer: [200:0]u8 = undefined;
            const reason = readGuestPath(stopped_pid, args[4 + first], &reason_buffer) catch "";
            kernel_log.print("brackish: the program aborted (namespace {d}, code 0x{x}): {s}\n", .{ args[first], args[1 + first], reason });
            setArguments(regs, .{ 134, 0, 0, 0, 0, 0 });
            host_number.* = @backingInt(linux.SYS.exit_group);
        },
        bsdNumber(515), bsdNumber(516), bsdNumber(544) => ulock_call: {
            const waking = number == bsdNumber(516);
            const operation: u32 = @truncate(args[0]);
            const opcode: u32 = operation & 0xff;
            const unfair = opcode == 2;
            const wide = opcode == 5 or opcode == 6;
            const private = opcode == 1 or unfair or opcode == 5;
            const no_errno: u32 = 0x01000000;
            const wake_all: u32 = 0x100;
            const wait_hints: u32 = 0x10000 | 0x40000; // Workqueue contention and adaptive spinning.
            const cancel_point: u32 = 0x20000;
            const allow_non_owner: u32 = 0x400;
            const allowed_flags = no_errno | (if (waking)
                wake_all | (if (unfair) allow_non_owner else 0)
            else
                cancel_point | (if (unfair) wait_hints else 0));
            state.ulock_no_errno = operation & no_errno != 0;
            const alignment: usize = if (wide) @alignOf(u64) else @alignOf(u32);
            if ((!wide and !unfair and opcode != 1 and opcode != 3) or operation & ~(0xff | allowed_flags) != 0 or
                args[1] == 0 or args[1] % alignment != 0)
            {
                state.emulated_result = syscallError(.INVAL);
                break :ulock_call;
            }
            const futex_op: linux.FUTEX_OP = .{ .cmd = if (waking) .WAKE else .WAIT, .private = private };
            const command: u32 = @bitCast(futex_op);
            if (waking) {
                // XNU reports remaining waiters to the lock acquirer.
                // Wake all unfair-lock waiters so losers can set the
                // contention bit again before re-entering the futex.
                const count: usize = if (unfair or operation & wake_all != 0) std.math.maxInt(i32) else 1;
                setArguments(regs, .{ args[1], command, count, 0, 0, 0 });
                host_number.* = @backingInt(linux.SYS.futex);
            } else {
                if (!wide and args[2] > std.math.maxInt(u32)) {
                    state.emulated_result = 0; // A 32-bit value cannot match.
                    break :ulock_call;
                }
                const ns = if (number == bsdNumber(515)) @as(u64, @as(u32, @truncate(args[3]))) * std.time.ns_per_us else args[3];
                // Linux supports 32-bit futex words. For a Darwin
                // 64-bit word, wait on both halves and wake at its
                // base address. waitv rechecks both after our read.
                var timeout_address = scratch_address;
                if (wide) {
                    var current: u64 = undefined;
                    if (!readGuest(stopped_pid, args[1], std.mem.asBytes(&current))) {
                        state.emulated_result = syscallError(.FAULT);
                        break :ulock_call;
                    }
                    if (current != args[2]) {
                        state.emulated_result = 0;
                        break :ulock_call;
                    }
                    const flags: linux.FUTEX2_FLAGS = .{ .size = .U32, .private = private };
                    const waiters = [2]linux.futex2_waitone{
                        .{ .val = @as(u32, @truncate(args[2])), .uaddr = args[1], .flags = flags },
                        .{ .val = args[2] >> 32, .uaddr = args[1] + 4, .flags = flags },
                    };
                    if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&waiters))) return error.GuestScratchUnavailable;
                    timeout_address += @sizeOf(@TypeOf(waiters));
                }
                if (ns != 0) {
                    var timeout: linux.kernel_timespec = .{
                        .sec = @intCast(ns / std.time.ns_per_s),
                        .nsec = @intCast(ns % std.time.ns_per_s),
                    };
                    if (wide) {
                        var now: linux.timespec = undefined;
                        const sampled = linux.clock_gettime(.MONOTONIC, &now);
                        if (linux.errno(sampled) != .SUCCESS) {
                            state.emulated_result = @bitCast(sampled);
                            break :ulock_call;
                        }
                        timeout.nsec += now.nsec;
                        timeout.sec += now.sec + @divTrunc(timeout.nsec, std.time.ns_per_s);
                        timeout.nsec = @mod(timeout.nsec, std.time.ns_per_s);
                    }
                    if (!writeGuest(stopped_pid, timeout_address, std.mem.asBytes(&timeout))) return error.GuestScratchUnavailable;
                }
                const timeout_ptr = if (ns != 0) timeout_address else 0;
                if (wide) {
                    setArguments(regs, .{ scratch_address, 2, 0, timeout_ptr, @backingInt(linux.clockid_t.MONOTONIC), 0 });
                    host_number.* = @backingInt(linux.SYS.futex_waitv);
                } else {
                    setArguments(regs, .{ args[1], command, args[2], timeout_ptr, 0, 0 });
                    host_number.* = @backingInt(linux.SYS.futex);
                }
            }
            state.restore_args = args;
            state.ulock = if (waking) .wake else .wait;
        },
        bsdNumber(81) => {
            setArguments(regs, .{ 0, 0, 0, 0, 0, 0 });
            state.restore_args = args;
            host_number.* = @backingInt(linux.SYS.getpgid);
        },
        bsdNumber(82) => host_number.* = @backingInt(linux.SYS.setpgid),
        bsdNumber(151), bsdNumber(310) => {
            const target: linux.pid_t = @bitCast(@as(u32, @truncate(args[0])));
            if (target == 0 or (if (task_state.namespace_pid != null)
                target > 0 and resolveGuestPid(processes, task_state, @intCast(target)) != null
            else
                processes.contains(target) or guest_process.contains(session, target)))
            {
                host_number.* = if (number == bsdNumber(310)) @backingInt(linux.SYS.getsid) else @backingInt(linux.SYS.getpgid);
            } else {
                state.emulated_result = syscallError(.SRCH);
            }
        },
        // XNU without CONFIG_AUDIT rejects the audit syscalls.
        // Guest credential trailers are independent of audit sessions.
        bsdNumber(350), bsdNumber(351), bsdNumber(353), bsdNumber(354), bsdNumber(357), bsdNumber(358), bsdNumber(359), bsdNumber(428), bsdNumber(429), bsdNumber(432) => state.emulated_result = syscallError(.NOSYS),
        bsdNumber(333) => {
            // Darwin libc queries this after EINTR. A successful
            // query means cancellation was pending and consumed.
            state.emulated_result = switch (@as(u32, @truncate(args[0]))) {
                1, 2 => 0, // Enable or disable cancellation.
                else => syscallError(.INVAL), // No cancellation pending.
            };
        },
        bsdNumber(286) => state.emulated_result = syscallError(.SRCH), // gettid: no thread has an assumed identity.
        bsdNumber(331) => state.emulated_result = 0, // __disable_threadsignal
        bsdNumber(46) => {
            state.emulated_result = syscallError(.INVAL);
            if (GuestSignal.fromDarwin(@truncate(args[0]))) |kind|
                state.emulated_result = guestSignalAction(stopped_pid, kind, &task_state.signal_actions[@backingInt(kind)], args[1], args[2]);
        },
        bsdNumber(328) => pthread_signal: {
            const group = state.thread_group orelse stopped_pid;
            if (!sandboxAllowsSignal(processes, task_state.guest_sandbox, group, group)) {
                state.emulated_result = syscallError(.PERM);
                break :pthread_signal;
            }
            const requested_signal: u32 = @truncate(args[1]);
            const host_signal = hostSignal(requested_signal) orelse {
                state.emulated_result = syscallError(if (requested_signal > 31) .INVAL else .NOSYS);
                break :pthread_signal;
            };
            const target = guestThreadId(processes, group, @truncate(args[0])) orelse {
                state.emulated_result = syscallError(.SRCH);
                break :pthread_signal;
            };
            // The call runs inside the guest PID namespace, so it needs the ids seen there.
            const nested = task_state.namespace_pid != null;
            const group_id = if (nested) task_state.namespace_pid.? else group;
            const target_id = if (nested) guest_process.nestedPid(target) orelse {
                state.emulated_result = syscallError(.SRCH);
                break :pthread_signal;
            } else target;
            setArguments(regs, .{ @intCast(group_id), @intCast(target_id), @backingInt(host_signal), 0, 0, 0 });
            state.restore_args = args;
            host_number.* = @backingInt(linux.SYS.tgkill);
        },
        bsdNumber(48), bsdNumber(329) => state.emulated_result = guestSignalMask(stopped_pid, args),
        bsdNumber(53) => state.emulated_result = state.signal_stack.configure(stopped_pid, if (arm) regs.sp else regs.rsp, args[0], args[1]),
        bsdNumber(111), bsdNumber(410) => {
            const mask = hostSignalMask(@truncate(args[0]));
            const wait_mask = waitSignalMask(mask, &task_state.signal_actions);
            if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&wait_mask))) return error.GuestScratchUnavailable;
            state.suspend_mask = mask;
            setArguments(regs, .{ scratch_address, @sizeOf(linux.sigset_t), 0, 0, 0, 0 });
            state.restore_args = args;
            host_number.* = @backingInt(linux.SYS.rt_sigsuspend);
        },
        bsdNumber(52) => {
            if (args[0] == 0) {
                state.emulated_result = 0;
            } else {
                setArguments(regs, .{ scratch_address, @sizeOf(linux.sigset_t), 0, 0, 0, 0 });
                state.restore_args = args;
                state.return_pending_signals = true;
                host_number.* = @backingInt(linux.SYS.rt_sigpending);
            }
        },
        bsdNumber(330), bsdNumber(422) => sigwait_call: {
            var guest_mask: u32 = undefined;
            if (args[0] == 0) {
                state.emulated_result = syscallError(.INVAL);
                break :sigwait_call;
            }
            if (!readGuest(stopped_pid, args[0], std.mem.asBytes(&guest_mask))) {
                state.emulated_result = syscallError(.FAULT);
                break :sigwait_call;
            }
            const unmaskable = (@as(u32, 1) << (9 - 1)) | (@as(u32, 1) << (17 - 1));
            const mask = hostSignalMask(guest_mask & ~unmaskable);
            if (std.mem.allEqual(@TypeOf(mask[0]), &mask, 0)) {
                state.emulated_result = syscallError(.INVAL);
                break :sigwait_call;
            }
            if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&mask))) return error.GuestScratchUnavailable;
            setArguments(regs, .{ scratch_address, 0, 0, @sizeOf(linux.sigset_t), 0, 0 });
            state.restore_args = args;
            state.return_waited_signal = true;
            host_number.* = @backingInt(linux.SYS.rt_sigtimedwait);
        },
        // Guest IDs reflect the launching account. Applications may
        // drop privileges to that account even if none were granted.
        bsdNumber(23), bsdNumber(183) => {
            const uid: linux.uid_t = @truncate(args[0]);
            state.emulated_result = if (uid == trace.guestUid(task_state) and uid == trace.guestEuid(task_state)) 0 else syscallError(.PERM);
        },
        bsdNumber(181), bsdNumber(182) => {
            const gid: linux.gid_t = @truncate(args[0]);
            state.emulated_result = if (gid == trace.guestGid(task_state) and gid == trace.guestEgid(task_state)) 0 else syscallError(.PERM);
        },
        // configd's startup credential check is scoped to this
        // exact service process. Linux still sees the user's UID.
        bsdNumber(24) => {
            const launchd_configd = task_state.namespace_pid != null and
                configd_identity != null and task_state.executable_identity != null and
                std.mem.eql(u8, &configd_identity.?, &task_state.executable_identity.?);
            state.emulated_result = if (config_pid.* == (state.thread_group orelse stopped_pid) or launchd_configd) 0 else trace.guestUid(task_state);
        },
        bsdNumber(25) => state.emulated_result = trace.guestEuid(task_state),
        bsdNumber(43) => state.emulated_result = trace.guestEgid(task_state),
        bsdNumber(47) => state.emulated_result = trace.guestGid(task_state),
        bsdNumber(49) => state.emulated_result = guestGetLogin(stopped_pid, root_fd, trace.guestUid(task_state), args[0], @truncate(args[1])),
        bsdNumber(79) => {
            const capacity: i32 = @bitCast(@as(u32, @truncate(args[0])));
            const group = trace.guestEgid(task_state);
            state.emulated_result = if (capacity < 0)
                syscallError(.INVAL)
            else if (capacity == 0 or writeGuest(stopped_pid, args[1], std.mem.asBytes(&group)))
                1
            else
                syscallError(.FAULT);
        },
        bsdNumber(538), bsdNumber(539) => {
            const target = resolveGuestPid(processes, task_state, @as(u32, @truncate(args[1]))) orelse 0;
            const valid = args[0] == mach.task_port and guest_process.contains(session, target);
            const port = if (valid) mach.task_read_prefix | @as(u32, @intCast(target)) else 0;
            state.emulated_result = if (!writeGuest(stopped_pid, args[2], std.mem.asBytes(&port)))
                syscallError(.FAULT)
            else if (valid) 0 else syscallError(.INVAL);
        },
        bsdNumber(39) => {
            if (task_state.namespace_pid != null) {
                host_number.* = @backingInt(linux.SYS.getppid);
            } else {
                var entry: [1]guest_process.Entry = undefined;
                const found = guest_process.snapshot(session, 1, @intCast(state.thread_group orelse stopped_pid), &entry) == 1;
                state.emulated_result = if (found) entry[0].parent else 0;
            }
        },
        bsdNumber(202), bsdNumber(274) => state.emulated_result = guestSysctl(stopped_pid, if (starts_launchd) main_pid else session, session, processes, task_state, number, args, cpu.detectWith(ctx.siblings), gpu_devices, kernel_identity),
        bsdNumber(336) => {
            if (args[0] == 4) for (services) |item| {
                if (item) |daemon| drainKernelLog(daemon.log, kernel_log);
            };
            state.emulated_result = guestProcInfo(stopped_pid, root_fd, if (starts_launchd) main_pid else session, session, processes, task_state, args, kernel_log);
        },
        bsdNumber(194), bsdNumber(195) => state.emulated_result = guestResourceLimit(stopped_pid, args[0], args[1], number == bsdNumber(195)),
        bsdNumber(482) => { // thread_selfusage, in Mach timebase units.
            setArguments(regs, .{ @backingInt(linux.clockid_t.THREAD_CPUTIME_ID), scratch_address, 0, 0, 0, 0 });
            state.restore_args = args;
            state.return_thread_usage = true;
            host_number.* = @backingInt(linux.SYS.clock_gettime);
        },
        bsdNumber(37) => kill_call: {
            const target: linux.pid_t = @bitCast(@as(u32, @truncate(args[0])));
            const requested_signal: u32 = @truncate(args[1]);
            const caller = state.thread_group orelse stopped_pid;
            const policy = task_state.guest_sandbox;
            if (target == (task_state.namespace_pid orelse caller)) {
                if (!sandboxAllowsSignal(processes, policy, caller, caller)) {
                    state.emulated_result = syscallError(.PERM);
                    break :kill_call;
                }
                const host_signal = hostSignal(requested_signal) orelse {
                    state.emulated_result = syscallError(if (requested_signal > 31) .INVAL else .NOSYS);
                    break :kill_call;
                };
                // The stopped task is its own target. Sending from it
                // preserves the sender identity in the signal frame.
                setArguments(regs, .{ @intCast(target), @backingInt(host_signal), 0, 0, 0, 0 });
                state.restore_args = args;
                host_number.* = @backingInt(linux.SYS.kill);
                break :kill_call;
            }
            const process_root = if (starts_launchd) main_pid else session;
            if (target <= 0) {
                var host_target = target;
                if (task_state.namespace_pid != null and target < -1 and target != std.math.minInt(linux.pid_t)) {
                    var tasks = processes.iterator();
                    while (tasks.next()) |entry| {
                        if (entry.value_ptr.namespace_pid == null or guest_process.nestedGroup(entry.key_ptr.*) != @as(u32, @intCast(-target))) continue;
                        const group = linux.getpgid(entry.key_ptr.*);
                        if (linux.errno(group) == .SUCCESS and group != 0) {
                            host_target = -@as(linux.pid_t, @intCast(group));
                            break;
                        }
                    } else {
                        state.emulated_result = syscallError(.SRCH);
                        break :kill_call;
                    }
                }
                state.emulated_result = guestKillGroup(processes, process_root, caller, host_target, requested_signal, policy);
            } else if (resolveGuestPid(processes, task_state, @intCast(target))) |host_target| {
                state.emulated_result = guestKillProcess(processes, process_root, caller, host_target, requested_signal, policy);
            } else {
                state.emulated_result = syscallError(.SRCH);
            }
        },
        bsdNumber(381) => mac_syscall: {
            var policy: [32]u8 = undefined; // XNU MAC_MAX_POLICY_NAME.
            const name = readGuestPath(stopped_pid, args[0], &policy) catch |err| {
                state.emulated_result = syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG);
                break :mac_syscall;
            };
            if (std.mem.eql(u8, name, "Sandbox")) {
                state.emulated_result = switch (args[1]) {
                    0 => installGuestSandbox(stopped_pid, state.thread_group orelse stopped_pid, args[2], next_sandbox_id, &task_state.guest_sandbox, profiles.allocator(), kernel_log),
                    2 => checkGuestSandbox(processes, stopped_pid, state.thread_group orelse stopped_pid, task_state, args[2]),
                    else => syscallError(.NOSYS),
                };
                break :mac_syscall;
            }
            if (std.mem.eql(u8, name, "AMFI") and args[1] == 90) {
                var policy_args: [2]u64 = undefined;
                if (!readGuest(stopped_pid, args[2], std.mem.asBytes(&policy_args))) {
                    state.emulated_result = syscallError(.FAULT);
                    break :mac_syscall;
                }
                // Ordinary guest bundles may resolve their Mach-O load paths.
                // Keep restricted and encrypted images, and environment overrides, disabled.
                const allow_at_path: u64 = 1;
                const flags: u64 = if (policy_args[0] == 0) allow_at_path else 0;
                state.emulated_result = if (writeGuest(stopped_pid, policy_args[1], std.mem.asBytes(&flags))) 0 else syscallError(.FAULT);
                break :mac_syscall;
            }
            state.emulated_result = syscallError(.NOSYS);
            state.darwin_errno_override = 103; // ENOPOLICY
        },
        bsdNumber(334), bsdNumber(423) => {
            const semaphore = task_state.mach_space.?.local_ports.get(@truncate(args[0]));
            if (semaphore != null and semaphore.?.semaphore_count != null and args[1] == 0 and args[2] == 1 and args[3] == 1 and
                args[4] <= std.math.maxInt(i64) and args[5] < std.time.ns_per_s)
            {
                const duration: linux.kernel_timespec = .{ .sec = @intCast(args[4]), .nsec = @intCast(args[5]) };
                if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&duration))) return error.GuestScratchUnavailable;
                setArguments(regs, .{ scratch_address, 0, 0, 0, 0, 0 });
                state.restore_args = args;
                state.return_timeout = true;
                host_number.* = @backingInt(linux.SYS.nanosleep);
            }
        },
        bsdNumber(2), bsdNumber(66) => {
            if (taskHasMachMapping(processes, state.thread_group orelse stopped_pid)) {
                state.parked_stop = .{ .status = raw_status, .kind = .fork };
                parked_stops.* += 1;
                return .next_event;
            }
            state.forking = true;
            if (arm) {
                setArguments(regs, .{ @backingInt(linux.SIG.CHLD), 0, 0, 0, 0, 0 });
                state.restore_args = args;
                host_number.* = @backingInt(linux.SYS.clone);
            } else host_number.* = @backingInt(linux.SYS.fork);
        },
        bsdNumber(7), bsdNumber(400) => {
            if (args[2] & ~@as(usize, 0x13) == 0) {
                var wait_args = args;
                wait_args[2] = (args[2] & 3) | ((args[2] & 0x10) >> 1);
                setArguments(regs, wait_args);
                state.restore_args = args;
                state.return_wait_status = true;
                if (args[3] != 0) state.return_rusage = .child;
                host_number.* = @backingInt(linux.SYS.wait4);
            }
        },
        bsdNumber(173), bsdNumber(416) => {
            const selector: u32 = @truncate(args[0]);
            const id: i32 = @bitCast(@as(u32, @truncate(args[1])));
            const options: u32 = @truncate(args[3]);
            if (selector > 2 or (selector != 0 and id < 0) or options == 0 or options & ~@as(u32, 0x3d) != 0) {
                state.emulated_result = syscallError(.INVAL);
            } else if (selector != 0 and id == 0) {
                // Darwin matches ID zero literally. Linux treats PGID zero as the caller's group.
                state.emulated_result = syscallError(.CHILD);
            } else {
                const host_options = (options & 5) | ((options & 0x18) >> 1) |
                    (if (options & 0x20 != 0 or args[2] == 0) @as(u32, linux.W.NOWAIT) else 0);
                setArguments(regs, .{ selector, if (selector == 0) 0 else @intCast(id), scratch_address, host_options, 0, 0 });
                state.restore_args = args;
                state.return_waitid_info = true;
                host_number.* = @backingInt(linux.SYS.waitid);
            }
        },
        bsdNumber(117) => {
            const who: i32 = @bitCast(@as(u32, @truncate(args[0])));
            if (who != linux.rusage.SELF and who != linux.rusage.CHILDREN) {
                state.emulated_result = syscallError(.INVAL);
            } else {
                state.return_rusage = .current;
                host_number.* = @backingInt(linux.SYS.getrusage);
            }
        },
        bsdNumber(254) => semctl: {
            if (!private_ipc) {
                state.emulated_result = syscallError(.NOSYS);
                break :semctl;
            }
            const command: usize = switch (@as(u32, @truncate(args[2]))) {
                0 => 0, // IPC_RMID
                3 => 14, // GETNCNT
                4 => 11, // GETPID
                5 => 12, // GETVAL
                6 => 13, // GETALL
                7 => 15, // GETZCNT
                8 => 16, // SETVAL
                9 => 17, // SETALL
                1, 2 => {
                    const set = @as(u32, @truncate(args[2])) == 1;
                    if (set) {
                        var guest: DarwinSemaphoreSet = undefined;
                        if (!readGuest(stopped_pid, args[3], std.mem.asBytes(&guest))) {
                            state.emulated_result = syscallError(.FAULT);
                            break :semctl;
                        }
                        const host: LinuxSemaphoreSet = .{ .uid = guest.uid, .gid = guest.gid, .mode = guest.mode };
                        if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&host))) {
                            state.emulated_result = syscallError(.FAULT);
                            break :semctl;
                        }
                    } else state.return_semaphore_set = args[3];
                    setArguments(regs, .{ args[0], args[1], if (set) 1 else 2, scratch_address, 0, 0 });
                    state.restore_args = args;
                    host_number.* = @backingInt(linux.SYS.semctl);
                    break :semctl;
                },
                else => {
                    state.emulated_result = syscallError(.INVAL);
                    break :semctl;
                },
            };
            setArguments(regs, .{ args[0], args[1], command, args[3], 0, 0 });
            state.restore_args = args;
            host_number.* = @backingInt(linux.SYS.semctl);
        },
        bsdNumber(255) => {
            if (private_ipc) {
                host_number.* = @backingInt(linux.SYS.semget);
            } else state.emulated_result = syscallError(.NOSYS);
        },
        bsdNumber(256) => {
            if (private_ipc) {
                // Run in the guest so blocking and SEM_UNDO follow its lifetime.
                setArguments(regs, .{ args[0], args[1], @as(u32, @truncate(args[2])), 0, 0, 0 });
                state.restore_args = args;
                host_number.* = @backingInt(linux.SYS.semtimedop);
            } else state.emulated_result = syscallError(.NOSYS);
        },
        bsdNumber(59), bsdNumber(244) => exec_call: {
            const mask = if (task_state.guest_sandbox) |policy| blk: {
                if (!policy.exec_allowed) {
                    state.emulated_result = syscallError(.PERM);
                    break :exec_call;
                }
                break :blk policy.execMask();
            } else 0;
            const spawn = number == bsdNumber(244);
            var replace = !spawn;
            var plan: SpawnPlan = .{};
            var child_cwd = task_state.working_directory;
            var exec_capacity = scratch_size;
            if (spawn) {
                const validation = validateSpawn(stopped_pid, root_fd, args[2], &replace, &plan, &child_cwd, scratch_address, &exec_capacity, filesystem_policy != null);
                if (validation != 0) {
                    state.emulated_result = validation;
                    break :exec_call;
                }
                if (!replace and taskHasMachMapping(processes, state.thread_group orelse stopped_pid)) {
                    state.parked_stop = .{ .status = raw_status, .kind = .fork };
                    parked_stops.* += 1;
                    return .next_event;
                }
                if (!replace and args[0] != 0) {
                    var original: [@sizeOf(linux.pid_t)]u8 = undefined;
                    if (!readGuest(stopped_pid, args[0], &original) or !writeGuest(stopped_pid, args[0], &original)) {
                        state.emulated_result = syscallError(.FAULT);
                        break :exec_call;
                    }
                }
            }
            // A non-leader exec needs a new tracer. A restricted
            // guest cannot bootstrap a second inherited listener.
            if (replace and filesystem_policy != null and descriptor_listener != null and
                state.thread_group != null and state.thread_group.? != stopped_pid)
            {
                state.emulated_result = syscallError(.OPNOTSUPP);
                break :exec_call;
            }
            const guest_args = if (spawn) [3]usize{ args[1], args[3], args[4] } else args[0..3].*;
            const access = guestAccess(stopped_pid, root_fd, child_cwd.path(), -2, guest_args[0], 1, 0, null);
            if (access != 0) {
                state.emulated_result = access;
            } else {
                var executable_buffer: [linux.PATH_MAX]u8 = undefined;
                const executable_path = resolveGuestPath(stopped_pid, guest_args[0], child_cwd.path(), &executable_buffer) catch |err| {
                    state.emulated_result = syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG);
                    break :exec_call;
                };
                if (executable_path.len == 0) {
                    state.emulated_result = syscallError(.NOENT);
                    break :exec_call;
                }
                var absolute_buffer: [linux.PATH_MAX]u8 = undefined;
                const absolute = if (executable_path[0] == '/') executable_path else std.fmt.bufPrintSentinel(&absolute_buffer, "/{s}", .{executable_path}, 0) catch null;
                if (absolute) |path| {
                    if (task_state.guest_sandbox) |policy| {
                        if (policy.exec_path_policy) |profile| {
                            const opened = filesystem.PinnedPath.open(root_fd, path, .{});
                            if (linux.errno(opened) != .SUCCESS) {
                                state.emulated_result = @bitCast(opened);
                                break :exec_call;
                            }
                            const pinned: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
                            defer pinned.close();
                            if (!pinned.permits(root_fd, sandbox_profile.process_exec, profile)) {
                                state.emulated_result = syscallError(.PERM);
                                break :exec_call;
                            }
                        }
                    }
                    var wire: [sandbox_profile.NamedMach.max_wire]u8 = undefined;
                    const named_mach = if (task_state.guest_sandbox) |*policy| policy.named_mach.encode(&wire) else "";
                    const profile_wire = if (task_state.guest_sandbox) |*policy| policy.profile_wire else "";
                    if (writeExecArguments(stopped_pid, root_fd, session, scratch_address, exec_capacity, path, child_cwd.path(), guest_args[1], guest_args[2], mask, named_mach, profile_wire)) |exec_args| {
                        state.restore_args = args;
                        if (replace) {
                            setArguments(regs, exec_args);
                            host_number.* = @backingInt(linux.SYS.execve);
                        } else {
                            plan.exec_args = exec_args;
                            state.spawn = .{ .plan = plan, .pid_address = args[0] };
                            if (arm) {
                                setArguments(regs, .{ @backingInt(linux.SIG.CHLD), 0, 0, 0, 0, 0 });
                                host_number.* = @backingInt(linux.SYS.clone);
                            } else host_number.* = @backingInt(linux.SYS.fork);
                        }
                    } else state.emulated_result = syscallError(.@"2BIG");
                } else state.emulated_result = syscallError(.NAMETOOLONG);
            }
        },
        bsdNumber(366) => register: {
            if (task_state.pthread_registration != null) {
                state.emulated_result = syscallError(.INVAL);
                break :register;
            }
            task_state.pthread_registration = PthreadRegistration.read(stopped_pid, args) catch |err| {
                state.emulated_result = syscallError(if (err == error.Fault) .FAULT else .INVAL);
                break :register;
            };
            state.emulated_result = Workqueue.registration_features;
        },
        bsdNumber(367) => {
            if (task_state.pthread_registration == null) {
                state.emulated_result = syscallError(.INVAL);
            } else {
                task_state.workqueue.open = true;
                state.emulated_result = 0;
            }
        },
        bsdNumber(368) => workqueue_call: {
            const named = args[0] == 0x100 and state.bound_workloop != null;
            if ((args[0] == 0x40 or named) and args[2] != 0 and
                state.workqueue_worker != null and state.workqueue_worker.?.worker_event != null)
            {
                var changes: [workqueue_event_capacity]DarwinEventQos = undefined;
                if (args[2] > changes.len) {
                    state.emulated_result = syscallError(.INVAL);
                    break :workqueue_call;
                }
                const batch = changes[0..args[2]];
                if (!readGuest(stopped_pid, args[1], std.mem.sliceAsBytes(batch))) {
                    state.emulated_result = syscallError(.FAULT);
                    break :workqueue_call;
                }
                for (batch) |change| {
                    const port = if (change.filter == -8)
                        task_state.mach_space.?.local_ports.getPtr(std.math.cast(u32, change.ident) orelse 0)
                    else
                        null;
                    const result = if (change.filter == -1 or change.filter == -2)
                        task_state.workqueue.changeDescriptor(allocator, state.thread_group orelse stopped_pid, stopped_pid, root_fd, if (named) state.bound_workloop else null, change)
                    else if (named)
                        task_state.workqueue.changeWorkloop(allocator, stopped_pid, session, state.bound_workloop.?, 0, change, port, if (change.filter == -5) trace_events.resolveProcessEventTarget(processes, task_state, change.ident) else null)
                    else switch (change.filter) {
                        -5 => task_state.workqueue.changeWorkloop(allocator, stopped_pid, session, null, 0, change, null, trace_events.resolveProcessEventTarget(processes, task_state, change.ident)),
                        -7 => task_state.workqueue.changeTimer(allocator, change),
                        -8 => task_state.workqueue.changeMach(allocator, change, port),
                        -10 => if (state.workqueue_worker.?.worker_flags.? & 0x100000 != 0)
                            task_state.workqueue.deferManagerTrigger(change)
                        else
                            syscallError(.NOSYS),
                        else => syscallError(.NOSYS),
                    };
                    if (named and change.filter == -17 and result == syscallError(.STALE)) {
                        // XNU returns a stale dequeue as an
                        // EV_ERROR event so libdispatch can retry
                        // using the current queue state.
                        var event = change;
                        if (!readGuest(stopped_pid, event.ext[1], std.mem.asBytes(&event.ext[3]))) {
                            state.emulated_result = syscallError(.FAULT);
                            break :workqueue_call;
                        }
                        event.flags |= 0x4000; // EV_ERROR
                        event.data = @intCast(darwinErrno(.STALE));
                        state.workqueue_return_event = event;
                        break;
                    }
                    if (result < 0) {
                        state.emulated_result = result;
                        break :workqueue_call;
                    }
                    if (named)
                        wakeWorkloopWaiter(processes, workloop_wake_words, state.thread_group orelse stopped_pid, state.bound_workloop.?, change);
                }
                state.workqueue_return = true;
                state.emulated_result = 0;
                break :workqueue_call;
            }
            if (state.workqueue_worker != null and
                (args[0] == 4 or
                    (args[0] == 0x40 and args[2] == 0 and state.workqueue_worker.?.worker_event != null) or
                    (args[0] == 0x100 and args[2] == 0 and state.bound_workloop != null)))
            {
                state.workqueue_return = true;
                state.emulated_result = 0;
                break :workqueue_call;
            }
            if ((args[0] == 0x20 or args[0] == 0x30) and task_state.workqueue.open) {
                const registration = task_state.pthread_registration orelse unreachable;
                const priority: u32 = @truncate(args[3]);
                const cooperative = args[0] == 0x30; // WQOPS_QUEUE_REQTHREADS2
                const overcommit = priority & 0x80000000 != 0;
                const qos_bits = (priority & 0x003fff00) >> 8;
                const count: u32 = @truncate(args[2]);
                if (count == 0 or count > std.math.maxInt(u16) or @popCount(qos_bits) != 1 or qos_bits > 32 or registration.tsd_offset == 0) {
                    state.emulated_result = syscallError(.INVAL);
                    break :workqueue_call;
                }
                if (cooperative) {
                    if (count != 1) {
                        state.darwin_errno_override = 45; // ENOTSUP
                        state.emulated_result = syscallError(.OPNOTSUPP);
                        break :workqueue_call;
                    }
                    if (overcommit) {
                        state.emulated_result = syscallError(.INVAL);
                        break :workqueue_call;
                    }
                }
                const worker_flags: usize = 0x244000 | (@as(usize, @ctz(qos_bits)) + 1) |
                    (if (overcommit) @as(usize, 0x10000) else 0) |
                    (if (cooperative) @as(usize, 0x1000000) else 0);
                const reused = try trace_events.reuseIdleWorkers(ctx.workers, processes, state.thread_group orelse stopped_pid, count, worker_flags);
                if (reused == count) {
                    state.emulated_result = 0;
                    break :workqueue_call;
                }
                const remaining = count - reused;
                var free_slots = availableThreadSlots(processes);
                if (remaining > @popCount(free_slots)) {
                    state.emulated_result = if (reused != 0) 0 else syscallError(.AGAIN);
                    break :workqueue_call;
                }
                var reserved: SlotMask = 0;
                for (0..remaining) |_| {
                    const bit = free_slots & (0 -% free_slots);
                    reserved |= bit;
                    free_slots ^= bit;
                }
                const slot = @ctz(reserved);
                const page = std.heap.pageSize();
                const length = page + workqueue_stack_size + std.mem.alignForward(usize, registration.object_size, page);
                state.workqueue_start = .{
                    .launch = .{ .registration = registration, .args = @splat(0), .slot = slot, .worker_flags = worker_flags },
                    .length = length,
                    .remaining_slots = reserved & (reserved - 1),
                };
                setArguments(regs, workqueueStackArguments(length));
                state.restore_args = args;
                host_number.* = @backingInt(linux.SYS.mmap);
                break :workqueue_call;
            }
            const result = if (task_state.pthread_registration == null)
                syscallError(.INVAL)
            else
                task_state.workqueue.configure(stopped_pid, args);
            if (result == syscallError(.OPNOTSUPP)) state.darwin_errno_override = 45; // ENOTSUP
            state.emulated_result = result;
        },
        bsdNumber(478) => state.emulated_result = switch (args[0]) {
            0x100 => set_self: { // BSDTHREAD_CTL_SET_SELF
                const set_qos = 1;
                const set_voucher = 2;
                const flags = args[3];
                if (flags & ~@as(usize, set_qos | set_voucher) != 0)
                    break :set_self syscallError(.OPNOTSUPP);
                if (flags & set_qos != 0) {
                    const qos = args[1] & 0x003fff00;
                    if (qos > 0x2000 or @popCount(qos) > 1)
                        break :set_self syscallError(.INVAL);
                }
                // libpthread commits the effective priority to its TSD
                // after a successful QoS update.
                if (flags & set_voucher != 0 and args[2] != 0)
                    break :set_self syscallError(.NOENT);
                break :set_self 0;
            },
            0x800 => parallelism: { // BSDTHREAD_CTL_QOS_MAX_PARALLELISM
                const logical = 1;
                const realtime = 2;
                const cluster_shared_resource = 4;
                const qos = args[1];
                const flags = args[2];
                if (flags & ~@as(usize, logical | realtime | cluster_shared_resource) != 0)
                    break :parallelism syscallError(.INVAL);
                if (flags & cluster_shared_resource != 0) {
                    // Linux aliases ENOTSUP and EOPNOTSUPP. Darwin does not.
                    state.darwin_errno_override = 45;
                    break :parallelism syscallError(.OPNOTSUPP);
                }
                if (if (flags & realtime != 0) qos != 0 else qos == 0 or qos >= 7)
                    break :parallelism syscallError(.INVAL);
                const topology = cpu.detectWith(ctx.siblings);
                break :parallelism @intCast(if (flags & logical != 0) topology.logical else topology.physical);
            },
            else => syscallError(.NOSYS),
        },
        bsdNumber(360) => create_thread: {
            const registration = task_state.pthread_registration orelse {
                state.emulated_result = syscallError(.INVAL);
                break :create_thread;
            };
            if (args[2] == 0 or args[2] & 15 != 0 or args[3] == 0 or args[4] & 0x21000000 != 0x01000000 or
                registration.tsd_offset == 0 or args[3] > std.math.maxInt(usize) - registration.object_size)
            {
                state.emulated_result = syscallError(.INVAL);
                break :create_thread;
            }
            const slot = @ctz(availableThreadSlots(processes));
            if (slot == scratch_slots) {
                state.emulated_result = syscallError(.AGAIN);
                break :create_thread;
            }
            state.new_thread = .{ .registration = registration, .args = args, .slot = slot };
            state.restore_args = args;
            setArguments(regs, .{ pthread_clone_flags, args[2], 0, 0, 0, 0 });
            host_number.* = @backingInt(linux.SYS.clone);
        },
        bsdNumber(361) => {
            if (args[3] == 0) {
                if (args[2] == state.thread_port_name) state.thread_port_refs -|= 1;
                state.terminating_thread = true;
                // The loader owns the initial stack. Only release
                // stacks allocated for secondary pthreads here.
                const unmap_stack = state.thread_group != null and args[1] != 0;
                var call: trace_pages.Call = .{ .number = .exit, .args = .{ 0, 0, 0, 0, 0, 0 } };
                if (unmap_stack) call = .{ .number = .munmap, .args = .{ args[0], args[1], 0, 0, 0, 0 } };
                // A stack that is not whole host pages is unmapped one guest page plan at a time.
                if (unmap_stack) if (trace_pages.planRange(stopped_pid, &task_state.guest_pages, args[0], args[1], null)) |planned| switch (planned) {
                    .failed => call = .{ .number = .exit, .args = .{ 0, 0, 0, 0, 0, 0 } },
                    .run => |planned_run| {
                        var page_run = planned_run;
                        if (page_run.next(stopped_pid) catch null) |next| {
                            call = next;
                            state.page_run = page_run;
                        } else {
                            try task_state.guest_pages.?.commit(allocator, &page_run.plan);
                            call = .{ .number = .exit, .args = .{ 0, 0, 0, 0, 0, 0 } };
                        }
                    },
                };
                setArguments(regs, call.args);
                state.restore_args = args;
                host_number.* = @intCast(@backingInt(call.number));
            } else state.emulated_result = syscallError(.NOSYS);
        },
        else => return null,
    }
    return .proceed;
}

fn priorityTarget(processes: *const trace.TraceProcesses, task_state: *const trace.TraceState, pid: linux.pid_t, which: u32, who: u32) ?usize {
    if (who != 0) {
        if (which != 0) return who;
        return @intCast(resolveGuestPid(processes, task_state, who) orelse return null);
    }
    return switch (which) {
        0 => @intCast(pid),
        1 => blk: {
            const group = linux.getpgid(pid);
            break :blk if (linux.errno(group) == .SUCCESS) group else null;
        },
        else => trace.guestEuid(task_state),
    };
}

/// Return the machine identifier as 16 bytes. A missing or short identifier
/// keeps a fixed filler for the bytes that are not present.
pub fn hostUuid() [16]u8 {
    var text: [64]u8 = @splat(0);
    const opened = linux.open("/etc/machine-id", .{}, 0);
    var length: usize = 0;
    if (linux.errno(opened) == .SUCCESS) {
        const fd: linux.fd_t = @intCast(opened);
        const count = linux.read(fd, &text, text.len - 1);
        if (linux.errno(count) == .SUCCESS) length = count;
        _ = linux.close(fd);
    }
    return uuidFromMachineId(text[0..length]);
}

fn uuidFromMachineId(text: []const u8) [16]u8 {
    var uuid: [16]u8 = undefined;
    for (&uuid, 0..) |*byte, index| {
        byte.* = if (text.len >= 2 * index + 2)
            std.fmt.parseInt(u8, text[2 * index ..][0..2], 16) catch @intCast(0x10 + index)
        else
            @intCast(0x10 + index);
    }
    return uuid;
}

test "machine identifier maps to uuid bytes" {
    const uuid = uuidFromMachineId("00ff7a1c");
    try std.testing.expectEqualSlices(u8, &.{ 0x00, 0xff, 0x7a, 0x1c, 0x14, 0x15 }, uuid[0..6]);
    try std.testing.expectEqual(@as(u8, 0x1f), uuid[15]);
    try std.testing.expectEqual(@as(u8, 0x10), uuidFromMachineId("zz")[0]);
}

const nullfs_read_only = 0x1; // MNT_RDONLY

/// mount(2) of the nullfs type. The data is a 64-bit flags word and then the NUL-terminated lower path.
fn guestNullfsMount(ctx: *const SyscallContext, args: [6]usize) isize {
    const pid = ctx.stopped_pid;
    const cwd = ctx.task_state.working_directory.path();
    var type_buffer: [16]u8 = undefined;
    const fs_type = readGuestPath(pid, args[0], &type_buffer) catch return syscallError(.PERM);
    if (!std.mem.eql(u8, fs_type, "nullfs") or @as(u32, @truncate(args[2])) & nullfs_read_only == 0)
        return syscallError(.PERM);
    var destination_buffer: [linux.PATH_MAX]u8 = undefined;
    const destination = resolveGuestPath(pid, args[1], cwd, &destination_buffer) catch return syscallError(.PERM);
    var lower_buffer: [linux.PATH_MAX]u8 = undefined;
    const lower = readGuestPath(pid, std.math.add(usize, args[3], 8) catch return syscallError(.FAULT), &lower_buffer) catch |err| return switch (err) {
        error.Fault => syscallError(.FAULT),
        error.NameTooLong => syscallError(.NAMETOOLONG),
    };
    if (lower.len == 0 or lower[0] != '/') return syscallError(.INVAL);
    ctx.nullfs_mounts.mount(ctx.root_fd, lower, destination) catch |err| return switch (err) {
        error.VolumeBusy => syscallError(.BUSY),
        error.LowerUnavailable => syscallError(.NOENT),
        else => syscallError(.PERM),
    };
    return 0;
}

/// unmount(2) of a mount that guestNullfsMount made.
fn guestNullfsUnmount(ctx: *const SyscallContext, input: usize) isize {
    var buffer: [linux.PATH_MAX]u8 = undefined;
    const path = resolveGuestPath(ctx.stopped_pid, input, ctx.task_state.working_directory.path(), &buffer) catch return syscallError(.PERM);
    ctx.nullfs_mounts.unmount(ctx.root_fd, path) catch return syscallError(.PERM);
    return 0;
}
