//! Handle kqueue events, workqueue sources, select and poll for the guest.

const std = @import("std");
const linux = std.os.linux;
const commpage = @import("../commpage.zig");
const ptrace = linux.PTRACE;
const mach = @import("../mach.zig");
const TaskSpace = @import("../mach_server/TaskSpace.zig");
const guest_process = @import("../process.zig");
const trace = @import("../trace.zig");
const trace_guest_memory = @import("guest_memory.zig");
const trace_mach = @import("mach.zig");
const trace_paths = @import("paths.zig");
const trace_processes = @import("processes.zig");

const readGuest = trace_guest_memory.readGuest;
const writeGuest = trace_guest_memory.writeGuest;
const deliverReceiveNotifications = trace_mach.deliverReceiveNotifications;
const pendingMachMember = trace_mach.pendingMachMember;
const receiveLocalMachMessage = trace_mach.receiveLocalMachMessage;
const WorkingDirectory = trace_paths.WorkingDirectory;
const duplicateThreadDescriptor = trace_paths.duplicateThreadDescriptor;
const openGuestDescriptor = trace_paths.openGuestDescriptor;
const hostSignal = trace_processes.hostSignal;
const DarwinTimeval = trace.DarwinTimeval;
const Registers = trace.Registers;
const TraceProcesses = trace.TraceProcesses;
const TraceState = trace.TraceState;
const bsdNumber = trace.bsdNumber;
const darwinErrno = trace.darwinErrno;
const readRegisters = trace.readRegisters;
const request = trace.request;
const resumeTracee = trace.resumeTracee;
const scratch_slots = trace.scratch_slots;
const setPthreadEntry = trace.setPthreadEntry;
const syscallError = trace.syscallError;
const writeRegisters = trace.writeRegisters;

/// Worker threads that the scan of workqueue sources visits. A list can name a
/// thread that has left or moved on, and the scan drops it then.
pub const WorkerRegistry = struct {
    allocator: std.mem.Allocator,
    /// Workers that wait at syscall exit for an event.
    parked: std.ArrayList(linux.pid_t) = .empty,
    /// Workers that a workloop resumed. A workloop with a running worker gets no second one.
    bound: std.ArrayList(linux.pid_t) = .empty,
    /// Returned workers that wait at syscall exit for the next thread request, oldest first.
    idle: std.ArrayList(linux.pid_t) = .empty,
    idle_window: u64 = 5 * std.time.ns_per_s,

    pub fn deinit(self: *WorkerRegistry) void {
        self.parked.deinit(self.allocator);
        self.bound.deinit(self.allocator);
        self.idle.deinit(self.allocator);
    }

    pub fn park(self: *WorkerRegistry, pid: linux.pid_t) !void {
        if (std.mem.indexOfScalar(linux.pid_t, self.parked.items, pid) == null) try self.parked.append(self.allocator, pid);
    }

    fn bind(self: *WorkerRegistry, pid: linux.pid_t) !void {
        if (std.mem.indexOfScalar(linux.pid_t, self.bound.items, pid) == null) try self.bound.append(self.allocator, pid);
    }

    fn pruneBound(self: *WorkerRegistry, processes: *TraceProcesses) void {
        var index: usize = 0;
        while (index < self.bound.items.len) {
            const worker = processes.getPtr(self.bound.items[index]);
            if (worker != null and worker.?.bound_workloop != null) index += 1 else _ = self.bound.orderedRemove(index);
        }
    }

    fn workloopBusy(self: *const WorkerRegistry, processes: *TraceProcesses, group: ?linux.pid_t, id: ?u64) bool {
        for (self.bound.items) |pid| {
            const sibling = processes.getPtr(pid) orelse continue;
            if (!sibling.workqueue_parked and sibling.thread_group == group and sibling.bound_workloop == id) return true;
        }
        return false;
    }
};

pub const Workqueue = struct {
    const WorkloopSource = struct {
        id: ?u64,
        event: DarwinEventQos,
        enabled: bool,
        process_fd: ?linux.fd_t = null,
        process_target: ?linux.pid_t = null,
        exit_status: ?u32 = null,

        fn takeExit(self: *const WorkloopSource) ?DarwinEventQos {
            const fd = self.process_fd orelse return null;
            var poll = [_]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
            if (linux.poll(&poll, 1, 0) != 1 or poll[0].revents & linux.POLL.IN == 0) return null;
            var event = self.event;
            event.flags = (event.flags & 0x100) | 0x8010; // EV_EOF | EV_ONESHOT
            event.fflags = EventSource.note_exit;
            event.data = 0;
            if (self.event.fflags & EventSource.note_exit_status != 0) {
                event.data = self.exit_status orelse return null;
                event.fflags |= EventSource.note_exit_status;
            }
            return event;
        }

        fn finishExit(slot: *?WorkloopSource) void {
            const source = &slot.*.?;
            _ = linux.close(source.process_fd.?);
            if (source.event.flags & 0x180 == 0x180) {
                // libdispatch acknowledges a dispatch-once registration
                // with a later EV_DELETE for the same user data.
                source.process_fd = null;
                source.enabled = false;
            } else slot.* = null;
        }
    };
    const DescriptorSource = struct {
        event: DarwinEventQos,
        poller: ?linux.fd_t,
        workloop: ?u64,
        vanished: bool = false,
        vanished_pending: bool = false,

        fn take(self: *DescriptorSource, process: linux.pid_t, thread: linux.pid_t) ?DarwinEventQos {
            if (self.vanished_pending) {
                self.vanished_pending = false;
                var event = self.event;
                event.flags = 0x390; // EV_DISPATCH2 | EV_ONESHOT | EV_VANISHED
                event.fflags = 0;
                event.data = 0;
                return event;
            }
            const fd = self.poller orelse return null;
            var events: [1]linux.epoll_event = undefined;
            if (linux.epoll_wait(fd, &events, 1, 0) != 1) return null;
            var event = self.event;
            event.flags &= 0x1a0;
            const eof = events[0].events & (linux.EPOLL.HUP | linux.EPOLL.RDHUP | linux.EPOLL.ERR) != 0;
            event.data = if (event.filter == -1)
                readableBytes(process, thread, @intCast(event.ident))
            else if (!eof)
                writableSocketBytes(process, thread, @intCast(event.ident))
            else
                0;
            if (eof)
                event.flags |= 0x8000; // EV_EOF
            if (event.flags & 0x80 != 0) {
                _ = linux.close(fd);
                self.poller = null;
            }
            return event;
        }
    };
    // Legacy dispatch workers and the QoS operations required by libpthread.
    const feature_kevent = 0x40;
    const feature_workloop = 0x80;
    pub const registration_features = 0x4000001f | feature_kevent | feature_workloop;
    open: bool = false,
    serial_offset: u64 = 0,
    label_offset: u64 = 0,
    user_events: [16]?DarwinEventQos = @splat(null),
    pending_manager_events: [16]?DarwinEventQos = @splat(null),
    timers: std.ArrayList(?TimerSource) = .empty,
    descriptor_sources: std.ArrayList(?DescriptorSource) = .empty,
    next_descriptor_source: usize = 0,
    mach_events: std.ArrayList(?MachSource) = .empty,
    workloops: std.ArrayList(?WorkloopSource) = .empty,

    const TimerSource = struct { event: DarwinEventQos, fd: linux.fd_t };
    const MachSource = struct { event: DarwinEventQos, enabled: bool };

    pub fn closeSources(self: *Workqueue, allocator: std.mem.Allocator) void {
        for (self.workloops.items) |slot| {
            if (slot) |entry| if (entry.process_fd) |fd| {
                _ = linux.close(fd);
            };
        }
        self.workloops.deinit(allocator);
        self.workloops = .empty;
        for (self.timers.items) |timer| if (timer) |entry| {
            _ = linux.close(entry.fd);
        };
        self.timers.deinit(allocator);
        self.timers = .empty;
        self.mach_events.deinit(allocator);
        self.mach_events = .empty;
        for (self.descriptor_sources.items) |slot| if (slot) |entry| {
            if (entry.poller) |fd| _ = linux.close(fd);
        };
        self.descriptor_sources.deinit(allocator);
        self.descriptor_sources = .empty;
        self.next_descriptor_source = 0;
    }

    pub fn hasSources(self: *const Workqueue) bool {
        for (&self.pending_manager_events) |event| if (event != null) return true;
        for (self.timers.items) |timer| if (timer != null) return true;
        for (self.descriptor_sources.items) |slot| if (slot) |entry| {
            if (entry.poller != null or entry.vanished_pending) return true;
        };
        for (self.mach_events.items) |slot| if (slot) |entry| {
            if (entry.enabled) return true;
        };
        for (self.workloops.items) |slot| if (slot) |entry| {
            if (entry.enabled) return true;
        };
        return false;
    }

    /// True when an enabled Mach source of a workqueue worker waits for messages on `name`.
    pub fn watchesPort(self: *const Workqueue, space: *const TaskSpace, name: u32) bool {
        for (self.mach_events.items) |slot| if (slot) |entry| {
            if (entry.enabled and space.portMatches(@truncate(entry.event.ident), name)) return true;
        };
        for (self.workloops.items) |slot| if (slot) |entry| {
            if (entry.enabled and entry.event.filter == EventSource.mach_filter and space.portMatches(@truncate(entry.event.ident), name)) return true;
        };
        return false;
    }

    pub fn deferManagerTrigger(self: *Workqueue, change: DarwinEventQos) isize {
        if (change.flags != 0 or change.fflags != 0x01000000 or change.xflags != 0 or
            !std.mem.allEqual(u64, &change.ext, 0)) return syscallError(.NOSYS);
        for (&self.user_events, 0..) |slot, index| {
            const event = slot orelse continue;
            if (event.ident != change.ident) continue;
            if (@as(u32, @bitCast(event.qos)) & 0x02000000 == 0) return syscallError(.NOSYS);
            self.pending_manager_events[index] = event;
            return 0;
        }
        return syscallError(.NOENT);
    }

    pub fn changeWorkloop(self: *Workqueue, allocator: std.mem.Allocator, pid: linux.pid_t, session: linux.pid_t, id: ?u64, flags: u32, change: DarwinEventQos, port: ?*const mach.LocalPort, target: ?ProcessEventTarget) isize {
        if (id == 0 or id == std.math.maxInt(u64)) return syscallError(.INVAL);
        if (id == null and change.filter != -5) return syscallError(.NOSYS);
        const sync_wake = change.filter == -17 and change.fflags & 0x8000000f == 8;
        const sync_wait = change.filter == -17 and change.fflags == 4;
        const supported_flags: u16 = if (sync_wake or sync_wait) 0x3af else 0x3a7;
        if (change.xflags != 0 or change.flags & ~supported_flags != 0 or change.flags & 7 == 0)
            return syscallError(.NOSYS);
        switch (change.filter) {
            -5 => if (!std.mem.allEqual(u64, &change.ext, 0)) return syscallError(.NOSYS),
            -8 => if (!std.mem.allEqual(u64, &change.ext, 0) or
                (change.fflags != 0 and !supportsMachReceiveEvent(change.fflags))) return syscallError(.NOSYS),
            -17 => {
                if (sync_wake) {
                    // A wake can record an owner before a waiter registers.
                    // A synchronous wait itself still requires a blocking path.
                    if (change.ident == id or
                        (change.flags != 9 and change.flags != 6) or
                        (change.flags == 9 and change.fflags & ~@as(u32, 0x188) != 0) or
                        (change.flags == 6 and change.fflags != 0x28))
                        return syscallError(.NOSYS);
                } else if (sync_wait) {
                    if (change.ident == id or change.flags != 9) return syscallError(.INVAL);
                } else if (change.ident != id or change.fflags & 1 == 0 or change.fflags & ~@as(u32, 0x191) != 0) {
                    return syscallError(.NOSYS);
                }
                if (change.ext[0] != 0 or
                    (change.fflags & 0x80 != 0 and change.ext[1] == 0))
                    return syscallError(.NOSYS);
                if (change.ext[1] != 0 and (change.ext[2] != 0 or change.fflags & 0x80 != 0)) {
                    var observed: u64 = undefined;
                    if (!readGuest(pid, change.ext[1], std.mem.asBytes(&observed))) return syscallError(.FAULT);
                    if ((observed ^ change.ext[3]) & change.ext[2] != 0)
                        return if (change.fflags & 0x100 != 0) 0 else syscallError(.STALE);
                }
            },
            else => return syscallError(.NOSYS),
        }
        var exists = false;
        var existing: ?usize = null;
        var unused: ?usize = null;
        for (self.workloops.items, 0..) |slot, i| {
            if (slot) |entry| {
                if (entry.id != id) continue;
                exists = true;
                if (entry.event.filter == change.filter and entry.event.ident == change.ident and entry.event.user_data == change.user_data) existing = i;
            } else if (unused == null) unused = i;
        }
        if (flags & 0x20000 != 0 and !exists) return syscallError(.NOENT);
        if (flags & 0x40000 != 0 and exists) return syscallError(.EXIST);
        if (change.flags & 2 != 0) {
            if (existing) |index| {
                if (self.workloops.items[index].?.process_fd) |fd| _ = linux.close(fd);
                self.workloops.items[index] = null;
            } else if (change.flags & 1 == 0) {
                return syscallError(.NOENT);
            }
            // XNU treats EV_ADD | EV_DELETE on a workloop as a soft delete.
            return 0;
        }
        const adding = change.flags & 1 != 0;
        const index = existing orelse if (adding) unused orelse self.workloops.items.len else return syscallError(.NOENT);
        if (change.filter == -8) {
            const entry = port orelse return syscallError(.NOENT);
            if (entry.kind != .receive and entry.kind != .set) return syscallError(.INVAL);
        }
        if (index == self.workloops.items.len)
            self.workloops.append(allocator, null) catch return syscallError(.NOMEM);
        if (sync_wait and existing != null and self.workloops.items[index].?.event.fflags & 8 != 0) return 1;
        if (adding) {
            var source: WorkloopSource = .{ .id = id, .event = change, .enabled = !(sync_wake or sync_wait) };
            if (change.filter == -5) {
                const process = target orelse return syscallError(.SRCH);
                if (change.fflags & EventSource.note_exit_status != 0 and process.state == null) return syscallError(.SRCH);
                var host_change = change.event();
                host_change.ident = @intCast(process.pid);
                const opened = openProcessEvent(session, host_change, process.state);
                if (opened < 0) return opened;
                source.process_fd = @intCast(opened);
                source.process_target = process.pid;
                source.exit_status = if (process.state) |entry| entry.exit_status else null;
                if (self.workloops.items[index]) |old| if (old.process_fd) |fd| {
                    _ = linux.close(fd);
                };
            }
            self.workloops.items[index] = source;
        } else self.workloops.items[index].?.enabled = true;
        return 0;
    }

    fn hasSynchronousOwner(self: *const Workqueue, pid: linux.pid_t, id: u64, servicing_port: u32) bool {
        for (self.workloops.items) |slot| {
            const source = slot orelse continue;
            if (source.id != id or source.event.filter != -17 or source.event.fflags & 0x80 == 0) continue;
            // NOTE_WL_DISCOVER_OWNER points to libdispatch's queue state.
            // Its low word contains the owner port and two lock flags.
            var queue_state: u64 = undefined;
            if (!readGuest(pid, source.event.ext[1], std.mem.asBytes(&queue_state))) continue;
            const owner = @as(u32, @truncate(queue_state)) & 0xfffffffc;
            if (owner != 0 and owner != servicing_port & 0xfffffffc) return true;
        }
        return false;
    }

    pub fn changeMach(self: *Workqueue, allocator: std.mem.Allocator, change: DarwinEventQos, port: ?*const mach.LocalPort) isize {
        if (change.xflags != 0 or !std.mem.allEqual(u64, &change.ext, 0) or
            change.flags & ~@as(u16, 0x3a7) != 0 or change.flags & 7 == 0)
            return syscallError(.NOSYS);
        var existing: ?usize = null;
        var unused: ?usize = null;
        for (self.mach_events.items, 0..) |slot, i| {
            if (slot) |entry| {
                if (entry.event.ident == change.ident and entry.event.user_data == change.user_data) existing = i;
            } else if (unused == null) unused = i;
        }
        if (change.flags & 2 != 0) {
            self.mach_events.items[existing orelse return syscallError(.NOENT)] = null;
            return 0;
        }
        const adding = change.flags & 1 != 0;
        const index = existing orelse if (adding) unused orelse self.mach_events.items.len else return syscallError(.NOENT);
        const entry = port orelse return syscallError(.NOENT);
        if (entry.kind != .receive and entry.kind != .set) return syscallError(.INVAL);
        if (adding) {
            if (!supportsMachReceiveEvent(change.fflags)) return syscallError(.NOSYS);
            const source: MachSource = .{ .event = change, .enabled = true };
            if (index == self.mach_events.items.len)
                self.mach_events.append(allocator, source) catch return syscallError(.NOMEM)
            else
                self.mach_events.items[index] = source;
        } else {
            self.mach_events.items[index].?.enabled = true;
        }
        return 0;
    }

    pub fn closeDescriptorSources(self: *Workqueue, fd: linux.fd_t) void {
        if (fd < 0) return;
        for (self.descriptor_sources.items) |*slot| {
            const entry = if (slot.*) |*source| source else continue;
            if (entry.event.ident != @as(usize, @intCast(fd))) continue;
            if (entry.vanished) continue;
            if (entry.poller) |poller| _ = linux.close(poller);
            if (entry.event.flags & 0x380 == 0x380) {
                entry.vanished = true;
                entry.vanished_pending = entry.poller != null;
                entry.poller = null;
            } else slot.* = null;
        }
    }

    pub fn changeDescriptor(self: *Workqueue, allocator: std.mem.Allocator, process: linux.pid_t, thread: linux.pid_t, root_fd: linux.fd_t, workloop: ?u64, change: DarwinEventQos) isize {
        if (workloop == 0 or workloop == std.math.maxInt(u64)) return syscallError(.INVAL);
        const fd = std.math.cast(linux.fd_t, change.ident) orelse return syscallError(.BADF);
        if (fd == root_fd) return syscallError(.BADF);
        if (change.xflags != 0 or !std.mem.allEqual(u64, &change.ext, 0) or
            (change.fflags != 0 and (change.fflags != 1 or change.data != 1)) or
            change.flags & ~@as(u16, 0x3af) != 0 or change.flags & 0xf == 0)
            return syscallError(.NOSYS);
        var existing: ?usize = null;
        var unused: ?usize = null;
        for (self.descriptor_sources.items, 0..) |slot, i| {
            if (slot) |entry| {
                if (entry.workloop == workloop and entry.event.filter == change.filter and
                    entry.event.ident == change.ident and entry.event.user_data == change.user_data) existing = i;
            } else if (unused == null) unused = i;
        }
        if (change.flags & 2 != 0) {
            const index = existing orelse return syscallError(.NOENT);
            if (self.descriptor_sources.items[index].?.poller) |poller| _ = linux.close(poller);
            self.descriptor_sources.items[index] = null;
            return 0;
        }
        const adding = change.flags & 1 != 0;
        const index = existing orelse if (adding) unused orelse self.descriptor_sources.items.len else return syscallError(.NOENT);
        if (index == self.descriptor_sources.items.len)
            self.descriptor_sources.append(allocator, null) catch return syscallError(.NOMEM);
        const event = if (adding) change else self.descriptor_sources.items[index].?.event;
        if (change.flags & 8 != 0) { // EV_DISABLE
            if (self.descriptor_sources.items[index]) |*entry| {
                if (entry.poller) |poller| _ = linux.close(poller);
                entry.poller = null;
                entry.vanished_pending = false;
                if (adding and !entry.vanished) entry.event = event;
            } else {
                const duplicate = duplicateThreadDescriptor(process, thread, fd);
                if (linux.errno(duplicate) != .SUCCESS) return @bitCast(duplicate);
                _ = linux.close(@intCast(duplicate));
                self.descriptor_sources.items[index] = .{ .event = event, .poller = null, .workloop = workloop };
            }
            return 0;
        }
        if (self.descriptor_sources.items[index]) |*entry| {
            if (entry.vanished) {
                entry.vanished_pending = true;
                return 0;
            }
        }
        const duplicate = duplicateThreadDescriptor(process, thread, fd);
        if (linux.errno(duplicate) != .SUCCESS) return @bitCast(duplicate);
        defer _ = linux.close(@intCast(duplicate));
        const opened = linux.epoll_create1(linux.EPOLL.CLOEXEC);
        if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
        const poller: linux.fd_t = @intCast(opened);
        const readiness: u32 = if (event.filter == -1) linux.EPOLL.IN | linux.EPOLL.RDHUP else linux.EPOLL.OUT;
        var interest: linux.epoll_event = .{
            .events = readiness | (if (event.flags & 0x20 != 0) linux.EPOLL.ET else 0),
            .data = .{ .u64 = 0 },
        };
        const registered = linux.epoll_ctl(poller, linux.EPOLL.CTL_ADD, @intCast(duplicate), &interest);
        if (linux.errno(registered) != .SUCCESS) {
            _ = linux.close(poller);
            return @bitCast(registered);
        }
        if (self.descriptor_sources.items[index]) |old| if (old.poller) |previous| {
            _ = linux.close(previous);
        };
        self.descriptor_sources.items[index] = .{ .event = event, .poller = poller, .workloop = workloop };
        return 0;
    }

    pub fn changeTimer(self: *Workqueue, allocator: std.mem.Allocator, change: DarwinEventQos) isize {
        if (change.xflags != 0 or change.ext[0] != 0 or change.ext[2] != 0 or change.ext[3] != 0 or
            (change.ext[1] != 0 and change.fflags & 0x10 == 0) or
            (change.flags != 2 and change.flags != 0x12 and
                (change.flags & 1 == 0 or change.flags & ~@as(u16, 0x35) != 0)))
            return syscallError(.NOSYS);
        var available: ?usize = null;
        var existing: ?usize = null;
        for (self.timers.items, 0..) |timer, index| {
            if (timer) |entry| {
                if (entry.event.ident == change.ident) existing = index;
            } else if (available == null) available = index;
        }
        if (change.flags & 2 != 0) {
            if (existing) |index| {
                _ = linux.close(self.timers.items[index].?.fd);
                self.timers.items[index] = null;
            }
            return 0;
        }
        const opened = openTimerEvent(change.event());
        if (opened < 0) return opened;
        const timer: TimerSource = .{ .event = change, .fd = @intCast(opened) };
        if (existing orelse available) |index| {
            if (self.timers.items[index]) |entry| _ = linux.close(entry.fd);
            self.timers.items[index] = timer;
        } else {
            self.timers.append(allocator, timer) catch {
                _ = linux.close(timer.fd);
                return syscallError(.NOMEM);
            };
        }
        return 0;
    }

    pub fn configure(self: *Workqueue, pid: linux.pid_t, args: [6]usize) isize {
        switch (@as(u32, @truncate(args[0]))) {
            0x010 => { // WQOPS_QUEUE_NEWSPISUPP
                const offset: i32 = @bitCast(@as(u32, @truncate(args[2])));
                self.serial_offset = @bitCast(@as(i64, offset));
            },
            0x400 => { // WQOPS_SETUP_DISPATCH
                var bytes: [24]u8 = @splat(0);
                const length = @min(bytes.len, @as(u32, @truncate(args[2])));
                if (length != 0 and !readGuest(pid, args[1], bytes[0..length])) return syscallError(.FAULT);
                const version = std.mem.readInt(u32, bytes[0..4], .little);
                const flags = std.mem.readInt(u32, bytes[4..8], .little);
                if (version == 0 or flags != 0) return syscallError(.OPNOTSUPP);
                self.serial_offset = std.mem.readInt(u64, bytes[8..16], .little);
                if (version >= 2) self.label_offset = std.mem.readInt(u64, bytes[16..24], .little);
            },
            else => return syscallError(.NOSYS),
        }
        return 0;
    }
};

test "workqueue retains more than sixteen Mach receive sources" {
    var queue: Workqueue = .{};
    const allocator = std.testing.allocator;
    defer queue.closeSources(allocator);
    const port: mach.LocalPort = .{};
    var change: DarwinEventQos = .{ .ident = 0, .filter = -8, .flags = 1, .user_data = 0, .fflags = 0xe, .data = 0 };
    for (1..25) |ident| {
        change.ident = ident;
        try std.testing.expectEqual(@as(isize, 0), queue.changeMach(allocator, change, &port));
    }
    try std.testing.expectEqual(@as(usize, 24), queue.mach_events.items.len);
    change.flags = 2;
    for (1..25) |ident| {
        change.ident = ident;
        try std.testing.expectEqual(@as(isize, 0), queue.changeMach(allocator, change, null));
    }
    try std.testing.expect(!queue.hasSources());
}

test "worker registry lists a worker once and finds a busy workloop" {
    const allocator = std.testing.allocator;
    var processes: TraceProcesses = .empty;
    defer processes.deinit(allocator);
    var workers: WorkerRegistry = .{ .allocator = allocator };
    defer workers.deinit();
    try processes.put(allocator, 10, .{ .working_directory = try WorkingDirectory.init("/"), .thread_group = 1, .bound_workloop = 7 });
    try processes.put(allocator, 11, .{ .working_directory = try WorkingDirectory.init("/"), .thread_group = 1, .workqueue_parked = true });
    try workers.park(11);
    try workers.park(11);
    try std.testing.expectEqual(@as(usize, 1), workers.parked.items.len);
    try workers.bind(10);
    try workers.bind(10);
    try std.testing.expectEqual(@as(usize, 1), workers.bound.items.len);
    try std.testing.expect(workers.workloopBusy(&processes, 1, 7));
    try std.testing.expect(!workers.workloopBusy(&processes, 1, 8));
    try std.testing.expect(!workers.workloopBusy(&processes, 2, 7));
    processes.getPtr(10).?.workqueue_parked = true;
    try std.testing.expect(!workers.workloopBusy(&processes, 1, 7));
    processes.getPtr(10).?.bound_workloop = null;
    workers.pruneBound(&processes);
    try std.testing.expectEqual(@as(usize, 0), workers.bound.items.len);
}

test "workqueue retains more than sixteen named workloops" {
    var queue: Workqueue = .{};
    const allocator = std.testing.allocator;
    defer queue.closeSources(allocator);
    var change: DarwinEventQos = .{ .ident = 0, .filter = -17, .flags = 1, .user_data = 0, .fflags = 1, .data = 0 };
    for (1..25) |id| {
        change.ident = id;
        try std.testing.expectEqual(@as(isize, 0), queue.changeWorkloop(allocator, 0, 0, id, 0, change, null, null));
    }
    try std.testing.expectEqual(@as(usize, 24), queue.workloops.items.len);
    change.flags = 2;
    for (1..25) |id| {
        change.ident = id;
        try std.testing.expectEqual(@as(isize, 0), queue.changeWorkloop(allocator, 0, 0, id, 0, change, null, null));
    }
    try std.testing.expect(!queue.hasSources());
}

test "workqueue supports concurrent timers beyond the original slot limit" {
    var queue: Workqueue = .{};
    const allocator = std.testing.allocator;
    defer queue.closeSources(allocator);
    var change: DarwinEventQos = .{ .ident = 0, .filter = -7, .flags = 1, .user_data = 0, .fflags = 0, .data = 1000 };
    for (1..25) |ident| {
        change.ident = ident;
        try std.testing.expectEqual(@as(isize, 0), queue.changeTimer(allocator, change));
    }
    try std.testing.expectEqual(@as(usize, 24), queue.timers.items.len);
    change.flags = 2;
    for (1..25) |ident| {
        change.ident = ident;
        try std.testing.expectEqual(@as(isize, 0), queue.changeTimer(allocator, change));
    }
    try std.testing.expect(!queue.hasSources());
}

test "disabling a workqueue descriptor preserves its registration" {
    var queue: Workqueue = .{};
    const allocator = std.testing.allocator;
    defer queue.closeSources(allocator);
    const opened = linux.epoll_create1(linux.EPOLL.CLOEXEC);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(opened));
    const poller: linux.fd_t = @intCast(opened);
    var event: DarwinEventQos = .{ .ident = 4, .filter = -2, .flags = 0x185, .user_data = 7, .fflags = 0, .data = 0 };
    queue.descriptor_sources.append(allocator, .{ .event = event, .poller = poller, .workloop = 42 }) catch |err| {
        _ = linux.close(poller);
        return err;
    };

    event.flags = 0x188; // EV_DISPATCH2 | EV_DISABLE
    try std.testing.expectEqual(@as(isize, 0), queue.changeDescriptor(allocator, 0, 0, -1, 42, event));
    try std.testing.expect(queue.descriptor_sources.items[0].?.poller == null);
    try std.testing.expect(!queue.hasSources());

    event.flags = 0x182; // EV_DISPATCH2 | EV_DELETE
    try std.testing.expectEqual(@as(isize, 0), queue.changeDescriptor(allocator, 0, 0, -1, 42, event));
    try std.testing.expect(queue.descriptor_sources.items[0] == null);
}

test "closed dispatch read stays registered until its cancellation" {
    var queue: Workqueue = .{};
    var event: DarwinEventQos = .{ .ident = 4, .filter = -1, .flags = 0x385, .user_data = 7, .fflags = 0, .data = 0 };
    defer queue.closeSources(std.testing.allocator);
    try queue.descriptor_sources.append(std.testing.allocator, .{ .event = event, .poller = null, .workloop = 42 });

    queue.closeDescriptorSources(4);
    try std.testing.expect(queue.descriptor_sources.items[0].?.vanished);
    try std.testing.expect(!queue.hasSources());

    event.flags = 0x184; // EV_DISPATCH2 | EV_ENABLE
    try std.testing.expectEqual(@as(isize, 0), queue.changeDescriptor(std.testing.allocator, 0, 0, -1, 42, event));
    try std.testing.expect(queue.hasSources());
    const delivery = queue.descriptor_sources.items[0].?.take(0, 0).?;
    try std.testing.expectEqual(@as(u16, 0x390), delivery.flags);
    try std.testing.expect(!queue.hasSources());

    event.flags = 0x186; // EV_DISPATCH2 | EV_ENABLE | EV_DELETE
    try std.testing.expectEqual(@as(isize, 0), queue.changeDescriptor(std.testing.allocator, 0, 0, -1, 42, event));
    try std.testing.expect(queue.descriptor_sources.items[0] == null);
}

const DarwinEvent = extern struct {
    ident: usize,
    filter: i16,
    flags: u16 = 0,
    fflags: u32 = 0,
    data: isize = 0,
    user_data: usize,
};

pub const DarwinEvent64 = extern struct {
    event: DarwinEvent,
    ext: [2]u64 = .{ 0, 0 },
};

pub const DarwinEventQos = extern struct {
    ident: u64,
    filter: i16,
    flags: u16,
    qos: i32 = 0,
    user_data: u64,
    fflags: u32,
    xflags: u32 = 0,
    data: i64,
    ext: [4]u64 = @splat(0),

    pub fn event(self: DarwinEventQos) DarwinEvent {
        return .{ .ident = self.ident, .filter = self.filter, .flags = self.flags, .fflags = self.fflags, .data = self.data, .user_data = self.user_data };
    }
};

pub const EventFormat = enum {
    standard,
    extended,
    qos,

    pub fn fromSyscall(number: usize) EventFormat {
        return switch (number) {
            bsdNumber(369) => .extended,
            bsdNumber(374) => .qos,
            else => .standard,
        };
    }
};

pub const EventBatch = struct {
    args: [6]usize,
    number: usize,
    flags: u32,
    next: usize = 0,
    output_count: usize = 0,
    change: ?DarwinEvent = null,

    pub fn format(self: EventBatch) EventFormat {
        return .fromSyscall(self.number);
    }

    pub fn errorsOnly(self: EventBatch) bool {
        return self.flags & 2 != 0;
    }
};

pub const EventRegistration = struct {
    queue: u64,
    descriptor: linux.fd_t,
    read: ?Direction = null,
    write: ?Direction = null,

    const Direction = struct { user_data: usize, flags: u16 };

    pub fn find(entries: []const EventRegistration, queue: u64, descriptor: linux.fd_t) ?usize {
        for (entries, 0..) |entry, index| {
            if (entry.queue == queue and entry.descriptor == descriptor) return index;
        }
        return null;
    }
};

pub const EventSource = struct {
    const tag = @as(u64, 1) << 63;
    pub const note_exit: u32 = 0x80000000;
    const note_exit_status: u32 = 0x04000000;
    const note_exit_detail: u32 = 0x02000000;
    pub const note_fork: u32 = 0x40000000;
    pub const note_exec: u32 = 0x20000000;
    const lifecycle_notes = note_exit_detail | note_fork | note_exec;
    pub const user_filter: i16 = -10;
    pub const signal_filter: i16 = -6;
    pub const mach_filter: i16 = -8;
    pub const vnode_filter: i16 = -4;
    const note_trigger: u32 = 0x01000000;
    const user_flag_mask: u32 = 0x00ffffff;

    queue: u64,
    ident: usize,
    descriptor: linux.fd_t,
    user_data: usize,
    oneshot: bool,
    filter: i16,
    report_exit_status: bool,
    exit_status: ?u32,
    process_generation: ?u32 = null,
    process_target: ?linux.pid_t = null,
    process_notes: u32 = 0,
    pending_process_notes: u32 = 0,
    user_flags: u32 = 0,
    user_value: isize = 0,
    clear: bool = false,
    vnode: ?VnodeWatch = null,
    mach_options: u32 = 0,
    mach_buffer: [2]u64 = @splat(0),

    fn remove(sources: *std.ArrayList(EventSource), index: usize) void {
        sources.swapRemove(index).deinit();
    }

    pub fn deinit(self: EventSource) void {
        if (self.vnode) |watch| {
            // Closing a duplicate kqueue FD does not remove the epoll entry
            // while other aliases exist. Detach before reusing the instance.
            const detached = linux.errno(linux.epoll_ctl(watch.queue_fd, linux.EPOLL.CTL_DEL, self.descriptor, null));
            _ = linux.close(watch.queue_fd);
            if (detached == .SUCCESS and linux.errno(linux.inotify_rm_watch(self.descriptor, watch.id)) == .SUCCESS) {
                watch.pool.release(self.descriptor);
            } else _ = linux.close(self.descriptor);
            _ = linux.close(watch.file);
        } else _ = linux.close(self.descriptor);
    }
};

/// Reuse idle inotify instances within a tracer. Closing an instance can
/// wait for kernel notification cleanup when a guest rebuilds its kqueues.
pub const InotifyPool = struct {
    idle: [1024]linux.fd_t = undefined,
    count: usize = 0,

    pub fn deinit(self: *InotifyPool) void {
        for (self.idle[0..self.count]) |fd| _ = linux.close(fd);
    }

    fn acquire(self: *InotifyPool) usize {
        if (self.count == 0) return linux.inotify_init1(linux.IN.CLOEXEC | linux.IN.NONBLOCK);
        self.count -= 1;
        return @intCast(self.idle[self.count]);
    }

    fn release(self: *InotifyPool, fd: linux.fd_t) void {
        if (self.count < self.idle.len) {
            var buffer: [4096]u8 = undefined;
            while (true) switch (linux.errno(linux.read(fd, &buffer, buffer.len))) {
                .SUCCESS, .INTR => continue,
                .AGAIN => {
                    self.idle[self.count] = fd;
                    self.count += 1;
                    return;
                },
                else => break,
            };
        }
        _ = linux.close(fd);
    }
};

test "reusing an inotify instance clears events from its previous watch" {
    var pool: InotifyPool = .{};
    defer pool.deinit();
    const opened = pool.acquire();
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(opened));
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    const watch = linux.inotify_add_watch(fd, "/proc/self/exe", linux.IN.MODIFY);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(watch));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.inotify_rm_watch(fd, @intCast(watch))));
    pool.release(fd);
    try std.testing.expectEqual(opened, pool.acquire());
    var buffer: [@sizeOf(linux.inotify_event)]u8 = undefined;
    try std.testing.expectEqual(linux.E.AGAIN, linux.errno(linux.read(fd, &buffer, buffer.len)));
}

pub fn publishProcessEvent(processes: *TraceProcesses, pid: linux.pid_t, generation: u32, note: u32, exit_status: ?u32) void {
    var watchers = processes.valueIterator();
    while (watchers.next()) |watcher| {
        for (watcher.event_sources.items) |*source| {
            if (source.process_target != pid) continue;
            if (source.process_generation != generation) continue;
            if (exit_status) |status| source.exit_status = status;
            const requested = if (exit_status != null)
                note | EventSource.note_exit_status | EventSource.note_exit_detail
            else
                note;
            source.pending_process_notes |= requested & source.process_notes;
            if (source.pending_process_notes != 0 or exit_status != null)
                _ = triggerEventSource(source.descriptor);
        }
    }
}

const VnodeWatch = struct {
    const delete: u32 = 0x01;
    const write: u32 = 0x02;
    const extend: u32 = 0x04;
    const attrib: u32 = 0x08;
    const link: u32 = 0x10;
    const rename: u32 = 0x20;
    const revoke: u32 = 0x40;

    file: linux.fd_t,
    queue_fd: linux.fd_t,
    id: linux.fd_t,
    pool: *InotifyPool,
    notes: u32,
    size: u64,
    links: u32,

    fn open(pid: linux.pid_t, root: linux.fd_t, queue_fd: linux.fd_t, pool: *InotifyPool, change: DarwinEvent, out: *?VnodeWatch) isize {
        const notes = change.fflags;
        if (notes == 0 or notes & ~@as(u32, 0x7f) != 0) return syscallError(.NOSYS);
        if (change.flags & 0x30 == 0) return syscallError(.NOSYS); // EV_CLEAR or EV_ONESHOT.
        const fd = std.math.cast(linux.fd_t, change.ident) orelse return syscallError(.BADF);
        const opened = openGuestDescriptor(pid, root, fd);
        if (linux.errno(opened) != .SUCCESS) return syscallError(.BADF);
        const file: linux.fd_t = @intCast(opened);
        defer if (out.* == null) {
            _ = linux.close(file);
        };
        var stat: linux.Statx = undefined;
        const queried = linux.statx(file, "", linux.AT.EMPTY_PATH, .{ .TYPE = true, .SIZE = true, .NLINK = true }, &stat);
        if (linux.errno(queried) != .SUCCESS) return @bitCast(queried);
        const kind = stat.mode & linux.S.IFMT;
        if (kind != linux.S.IFREG and kind != linux.S.IFDIR) return syscallError(.OPNOTSUPP);
        const mask = inotifyMask(notes, kind);
        const created = pool.acquire();
        if (linux.errno(created) != .SUCCESS) return @bitCast(created);
        const descriptor: linux.fd_t = @intCast(created);
        var buffer: [64]u8 = undefined;
        const path = std.fmt.bufPrintSentinel(&buffer, "/proc/self/fd/{d}", .{file}, 0) catch unreachable;
        const installed = linux.inotify_add_watch(descriptor, path, mask);
        if (linux.errno(installed) != .SUCCESS) {
            _ = linux.close(descriptor);
            return @bitCast(installed);
        }
        out.* = .{
            .file = file,
            .queue_fd = queue_fd,
            .id = @intCast(installed),
            .pool = pool,
            .notes = notes,
            .size = stat.size,
            .links = stat.nlink,
        };
        return descriptor;
    }

    fn inotifyMask(notes: u32, kind: u32) u32 {
        var mask: u32 = 0;
        if (notes & (write | extend) != 0) mask |= linux.IN.MODIFY;
        if (notes & write != 0 and kind == linux.S.IFDIR) mask |= linux.IN.CREATE | linux.IN.DELETE | linux.IN.MOVE;
        if (notes & (delete | attrib | link) != 0) mask |= linux.IN.ATTRIB | linux.IN.DELETE_SELF;
        if (notes & rename != 0) mask |= linux.IN.MOVE_SELF;
        // inotify reports unmounts to every watch. A revoke-only request
        // still needs an ordinary event in the registration mask.
        if (mask == 0) mask = linux.IN.ATTRIB;
        return mask;
    }

    fn read(self: *VnodeWatch, descriptor: linux.fd_t) u32 {
        var bytes: [4096]u8 = undefined;
        const count = linux.read(descriptor, &bytes, bytes.len);
        if (linux.errno(count) != .SUCCESS) return 0;
        var mask: u32 = 0;
        var offset: usize = 0;
        while (offset + @sizeOf(linux.inotify_event) <= count) {
            const record = bytes[offset..];
            mask |= std.mem.readInt(u32, record[4..8], .little);
            offset += @sizeOf(linux.inotify_event) + std.mem.readInt(u32, record[12..16], .little);
        }
        var notes: u32 = 0;
        if (mask & (linux.IN.MODIFY | linux.IN.CREATE | linux.IN.DELETE | linux.IN.MOVE) != 0) notes |= write;
        if (mask & linux.IN.ATTRIB != 0) notes |= attrib;
        if (mask & linux.IN.MOVE_SELF != 0) notes |= rename;
        if (mask & linux.IN.DELETE_SELF != 0) notes |= delete;
        if (mask & linux.IN.UNMOUNT != 0) notes |= revoke;
        var stat: linux.Statx = undefined;
        const queried = linux.statx(self.file, "", linux.AT.EMPTY_PATH, .{ .SIZE = true, .NLINK = true }, &stat);
        if (linux.errno(queried) == .SUCCESS) {
            if (stat.size > self.size) notes |= extend;
            if (stat.nlink != self.links) {
                notes |= link;
                if (stat.nlink == 0) notes |= delete;
            }
            self.size = stat.size;
            self.links = stat.nlink;
        }
        return notes & self.notes;
    }
};

pub fn triggerEventSource(descriptor: linux.fd_t) isize {
    const increment: u64 = 1;
    const written = linux.write(descriptor, std.mem.asBytes(&increment), @sizeOf(u64));
    return if (linux.errno(written) == .AGAIN or linux.errno(written) == .SUCCESS) 0 else @bitCast(written);
}

fn updateUserEvent(source: *EventSource, change: DarwinEvent) isize {
    if (change.fflags & 0x3e000000 != 0) return syscallError(.INVAL);
    if (change.fflags & EventSource.note_trigger != 0) {
        const result = triggerEventSource(source.descriptor);
        if (result != 0) return result;
    }
    const bits = change.fflags & EventSource.user_flag_mask;
    source.user_flags = switch (change.fflags >> 30) {
        0 => source.user_flags,
        1 => source.user_flags & bits,
        2 => source.user_flags | bits,
        else => bits,
    };
    source.user_value = change.data;
    if (change.flags & 1 != 0) {
        source.user_data = change.user_data;
        source.clear = change.flags & 0x20 != 0;
        source.oneshot = change.flags & 0x10 != 0;
    }
    return 0;
}

// Daemon exec processes are siblings of launchd in the host process tree.
pub fn jobSnapshotRoots(processes: *const TraceProcesses, caller: *const TraceState, storage: []linux.pid_t) []const linux.pid_t {
    if (caller.namespace_pid == null) return storage[0..0];
    var count: usize = 0;
    var tasks = processes.iterator();
    while (count < storage.len) {
        const entry = tasks.next() orelse break;
        if (entry.value_ptr.job_client == null or entry.value_ptr.namespace_pid == null) continue;
        storage[count] = entry.key_ptr.*;
        count += 1;
    }
    return storage[0..count];
}

pub fn resolveGuestPid(processes: *const TraceProcesses, caller: *const TraceState, ident: usize) ?linux.pid_t {
    const requested = std.math.cast(linux.pid_t, ident) orelse return null;
    if (requested <= 0) return null;
    if (caller.namespace_pid == null) return requested;
    // The initial guest and its descendants share one child PID namespace.
    var tasks = processes.iterator();
    while (tasks.next()) |entry| {
        if (entry.value_ptr.namespace_pid == requested) return entry.key_ptr.*;
    }
    return null;
}

const ProcessEventTarget = struct {
    pid: linux.pid_t,
    state: ?*const TraceState,
};

pub fn resolveProcessEventTarget(processes: *const TraceProcesses, caller: *const TraceState, ident: usize) ?ProcessEventTarget {
    const pid = resolveGuestPid(processes, caller, ident) orelse return null;
    return .{ .pid = pid, .state = processes.getPtr(pid) };
}

test "workloop process watch keeps the guest PID and opens the host PID" {
    const allocator = std.testing.allocator;
    const host_pid = linux.getpid();
    const guest_pid: linux.pid_t = if (host_pid == 1) 2 else 1;
    var processes: TraceProcesses = .empty;
    defer processes.deinit(allocator);
    try processes.put(allocator, host_pid, .{
        .working_directory = try WorkingDirectory.init("/"),
        .namespace_pid = guest_pid,
    });
    const caller = processes.getPtr(host_pid).?;
    const change: DarwinEventQos = .{
        .ident = @intCast(guest_pid),
        .filter = -5,
        .flags = 1,
        .fflags = EventSource.note_exit,
        .user_data = 0,
        .data = 0,
    };
    var queue: Workqueue = .{};
    defer queue.closeSources(allocator);
    const target = resolveProcessEventTarget(&processes, caller, change.ident);
    try std.testing.expectEqual(@as(isize, 0), queue.changeWorkloop(allocator, host_pid, 0, null, 0, change, null, target));
    const source = queue.workloops.items[0].?;
    try std.testing.expectEqual(@as(?linux.pid_t, host_pid), source.process_target);
    try std.testing.expectEqual(change.ident, source.event.ident);
}

pub fn changeEventSource(pid: linux.pid_t, process: linux.pid_t, root: linux.fd_t, session: linux.pid_t, queue_fd: linux.fd_t, queue: u64, change: DarwinEvent, mach_buffer: [2]u64, task: *TraceState, target: ?linux.pid_t, target_state: ?*const TraceState, allocator: std.mem.Allocator, pool: *InotifyPool) isize {
    const sources = &task.event_sources;
    var existing: ?usize = null;
    for (sources.items, 0..) |source, index| {
        if (source.queue == queue and source.ident == change.ident and source.filter == change.filter) {
            existing = index;
            break;
        }
    }
    if (change.flags & ~@as(u16, 0x20) == 2) { // EV_DELETE may also carry EV_CLEAR.
        EventSource.remove(sources, existing orelse return syscallError(.NOENT));
        return 0;
    }
    const process_exit = change.filter == -5;
    if (process_exit and target == null) return syscallError(.SRCH);
    const user = change.filter == EventSource.user_filter;
    const signal_event = change.filter == EventSource.signal_filter;
    const vnode = change.filter == EventSource.vnode_filter;
    const mach_event = change.filter == EventSource.mach_filter;
    // Timer readiness is cleared by reading the timerfd.
    const allowed_flags: u16 = 0x35;
    if (change.flags & ~allowed_flags != 0) return syscallError(.NOSYS);
    if (user and existing != null) return updateUserEvent(&sources.items[existing.?], change);
    if (change.flags & 1 == 0) return syscallError(if (user) .NOENT else .NOSYS);
    if (signal_event and (change.fflags != 0 or change.ident == 0 or change.ident > 31 or hostSignal(@intCast(change.ident)) == null))
        return syscallError(.INVAL);
    if (mach_event) {
        const name = std.math.cast(u32, change.ident) orelse return syscallError(.INVAL);
        const port = task.mach_space.?.local_ports.getPtr(name) orelse return syscallError(.NOENT);
        if ((port.kind != .receive and port.kind != .set) or change.fflags & ~@as(u32, 0x0f00000e) != 0 or
            (change.fflags & 2 != 0 and (mach.Trail.requested(change.fflags) == null or mach_buffer[0] == 0 or
                mach_buffer[1] == 0 or mach_buffer[1] > std.math.maxInt(u32))))
            return syscallError(.INVAL);
    }
    const report_exit_status = process_exit and change.fflags & EventSource.note_exit_status != 0;
    const lifecycle = process_exit and change.fflags & EventSource.lifecycle_notes != 0;
    if (lifecycle and change.fflags & ~(EventSource.note_exit | EventSource.note_exit_status | EventSource.lifecycle_notes) != 0)
        return syscallError(.NOSYS);
    if (lifecycle and (target_state == null or target_state.?.thread_group != null)) return syscallError(.SRCH);
    if (report_exit_status and target_state == null) return syscallError(.SRCH);
    sources.ensureUnusedCapacity(allocator, 1) catch return syscallError(.NOMEM);
    const opened_queue = duplicateThreadDescriptor(process, pid, queue_fd);
    if (linux.errno(opened_queue) != .SUCCESS) return @bitCast(opened_queue);
    const host_queue: linux.fd_t = @intCast(opened_queue);
    var queue_transferred = false;
    defer if (!queue_transferred) {
        _ = linux.close(host_queue);
    };
    var watch: ?VnodeWatch = null;
    const opened: isize = if (process_exit and !lifecycle) blk: {
        var host_change = change;
        host_change.ident = @intCast(target.?);
        break :blk openProcessEvent(session, host_change, target_state);
    } else if (user or signal_event or mach_event or lifecycle)
        @bitCast(linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK))
    else if (vnode)
        VnodeWatch.open(pid, root, host_queue, pool, change, &watch)
    else
        openTimerEvent(change);
    if (opened < 0) return opened;
    const descriptor: linux.fd_t = @intCast(opened);
    var installed = false;
    defer if (!installed) {
        _ = linux.close(descriptor);
        if (watch) |file_watch| _ = linux.close(file_watch.file);
    };
    var source: EventSource = .{
        .queue = queue,
        .ident = change.ident,
        .descriptor = descriptor,
        .user_data = change.user_data,
        .oneshot = (process_exit and !lifecycle) or change.flags & 0x10 != 0 or (change.filter == -7 and change.fflags & 8 != 0),
        .filter = change.filter,
        .report_exit_status = report_exit_status,
        .exit_status = if (target_state) |watched| watched.exit_status else null,
        .process_generation = if (lifecycle) target_state.?.task_generation else null,
        .process_target = target,
        .process_notes = if (lifecycle) change.fflags else 0,
        .pending_process_notes = if (lifecycle and target_state.?.exit_status != null)
            change.fflags & (EventSource.note_exit | EventSource.note_exit_status | EventSource.note_exit_detail)
        else
            0,
        .user_flags = if (user) change.fflags & EventSource.user_flag_mask else 0,
        .vnode = watch,
        .clear = (vnode or mach_event) and change.flags & 0x20 != 0,
        .mach_options = change.fflags,
        .mach_buffer = mach_buffer,
    };
    if (user) {
        const updated = updateUserEvent(&source, change);
        if (updated != 0) return updated;
    }
    if (mach_event and pendingMachMember(task, @intCast(change.ident), false) != null)
        _ = triggerEventSource(descriptor);
    if (lifecycle and source.exit_status != null)
        _ = triggerEventSource(descriptor);
    var event: linux.epoll_event = .{ .events = linux.EPOLL.IN, .data = .{ .u64 = EventSource.tag | @as(u64, @intCast(descriptor)) } };
    const registered = linux.epoll_ctl(host_queue, linux.EPOLL.CTL_ADD, descriptor, &event);
    if (linux.errno(registered) != .SUCCESS) return @bitCast(registered);
    if (existing) |index| EventSource.remove(sources, index);
    sources.appendAssumeCapacity(source);
    installed = true;
    queue_transferred = watch != null;
    return 0;
}

fn openProcessEvent(session: linux.pid_t, change: DarwinEvent, tracked: ?*const TraceState) isize {
    if (change.fflags & EventSource.note_exit == 0 or
        change.fflags & ~(EventSource.note_exit | EventSource.note_exit_status) != 0)
        return syscallError(.NOSYS);
    const target = std.math.cast(linux.pid_t, change.ident) orelse return syscallError(.SRCH);
    if (target <= 0) return syscallError(.SRCH);
    const opened = linux.pidfd_open(target, 0);
    if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
    // A spawned process is already in the trace table before its loader
    // sets the guest name that the /proc snapshot uses to identify it.
    const belongs_to_session = if (tracked) |state|
        state.thread_group == null
    else
        guest_process.contains(session, target);
    if (!belongs_to_session) {
        _ = linux.close(@intCast(opened));
        return syscallError(.SRCH);
    }
    return @intCast(opened);
}

fn openTimerEvent(change: DarwinEvent) isize {
    const absolute = change.fflags & 0x008 != 0;
    const continuous = change.fflags & 0x080 != 0;
    const mach_time = change.fflags & 0x100 != 0;
    if (change.fflags & ~@as(u32, 0x1ff) != 0) return syscallError(.NOSYS);
    const unit: u64 = switch (change.fflags & 0x107) {
        0 => std.time.ns_per_ms,
        1 => std.time.ns_per_s,
        2 => std.time.ns_per_us,
        4, 0x100 => 1,
        else => return syscallError(.INVAL),
    };
    if (absolute and change.data < 0) return syscallError(.INVAL);
    const amount: u64 = @intCast(@max(change.data, 0));
    const scaled = if (!mach_time)
        std.math.mul(u64, amount, unit) catch return syscallError(.RANGE)
    else if (absolute)
        commpage.machToMonotonic(amount)
    else
        commpage.machToNanoseconds(amount);
    // XNU delivers nonpositive interval timers immediately, without repeating.
    const duration = @max(1, scaled);
    const interval: linux.timespec = .{ .sec = @intCast(duration / std.time.ns_per_s), .nsec = @intCast(duration % std.time.ns_per_s) };
    const oneshot = absolute or change.data <= 0 or change.flags & 0x10 != 0;
    const spec: linux.itimerspec = .{ .it_value = interval, .it_interval = if (oneshot) .{ .sec = 0, .nsec = 0 } else interval };
    const clock: linux.timerfd_clockid_t = if (absolute and !mach_time) .REALTIME else if (continuous) .BOOTTIME else .MONOTONIC;
    const opened_timer = linux.timerfd_create(clock, .{ .CLOEXEC = true, .NONBLOCK = true });
    if (linux.errno(opened_timer) != .SUCCESS) return @bitCast(opened_timer);
    const descriptor: linux.fd_t = @intCast(opened_timer);
    const armed = linux.timerfd_settime(descriptor, .{ .ABSTIME = absolute }, &spec, null);
    if (linux.errno(armed) != .SUCCESS) {
        _ = linux.close(descriptor);
        return @bitCast(armed);
    }
    return descriptor;
}

pub fn writeEvent(pid: linux.pid_t, output: usize, index: usize, event: *const DarwinEvent, format: EventFormat) bool {
    return writeEventWithExt(pid, output, index, event, format, .{ 0, 0 });
}

fn writeEventWithExt(pid: linux.pid_t, output: usize, index: usize, event: *const DarwinEvent, format: EventFormat, ext: [2]u64) bool {
    const extended: DarwinEvent64 = .{ .event = event.*, .ext = ext };
    const qos: DarwinEventQos = .{
        .ident = event.ident,
        .filter = event.filter,
        .flags = event.flags,
        .user_data = event.user_data,
        .fflags = event.fflags,
        .data = event.data,
        .ext = .{ ext[0], ext[1], 0, 0 },
    };
    const bytes = switch (format) {
        .standard => std.mem.asBytes(event)[0..],
        .extended => std.mem.asBytes(&extended)[0..],
        .qos => std.mem.asBytes(&qos)[0..],
    };
    const address = std.math.add(usize, output, index * bytes.len) catch return false;
    return writeGuest(pid, address, bytes);
}

pub fn finishWorkqueueChange(pid: linux.pid_t, args: [6]usize, flags: u32, event: DarwinEventQos, result: isize) isize {
    if (args[4] == 0 or (event.flags & 0x40 == 0 and (flags & 2 == 0 or result >= 0))) return result;
    var receipt = event;
    receipt.flags |= 0x4000; // EV_ERROR
    receipt.data = if (result < 0) @intCast(darwinErrno(linux.errno(@as(usize, @bitCast(result))))) else 0;
    return if (writeGuest(pid, args[3], std.mem.asBytes(&receipt))) 1 else syscallError(.FAULT);
}

fn readableBytes(process: linux.pid_t, thread: linux.pid_t, descriptor: linux.fd_t) isize {
    const opened = duplicateThreadDescriptor(process, thread, descriptor);
    if (linux.errno(opened) != .SUCCESS) return 0;
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    var bytes: i32 = 0;
    const result = linux.ioctl(fd, 0x541b, @intFromPtr(&bytes)); // FIONREAD
    return if (linux.errno(result) == .SUCCESS) @max(0, bytes) else 1;
}

fn writableSocketBytes(process: linux.pid_t, thread: linux.pid_t, descriptor: linux.fd_t) isize {
    const opened = duplicateThreadDescriptor(process, thread, descriptor);
    if (linux.errno(opened) != .SUCCESS) return 0;
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);

    var capacity: i32 = 0;
    var size: u32 = @sizeOf(i32);
    const queried = linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.SNDBUF, std.mem.asBytes(&capacity), &size);
    if (linux.errno(queried) != .SUCCESS or size != @sizeOf(i32) or capacity <= 0) return 0;
    var queued: i32 = 0;
    if (linux.errno(linux.ioctl(fd, linux.SIOCOUTQ, @intFromPtr(&queued))) != .SUCCESS) return 0;

    // Linux and Darwin account for send buffers differently. Use the Linux
    // buffer size and queued bytes to estimate the space reported by EVFILT_WRITE.
    return @max(0, @as(isize, capacity) - @max(0, queued));
}

pub fn closeEventDescriptor(task: *TraceState, fd: linux.fd_t) void {
    var closed_queue: ?u64 = null;
    if (task.event_queues.fetchRemove(fd)) |removed| {
        closed_queue = removed.value;
        var queues = task.event_queues.valueIterator();
        while (queues.next()) |queue| {
            if (queue.* == removed.value) {
                closed_queue = null;
                break;
            }
        }
    }
    const entries = &task.event_registrations;
    var index = entries.items.len;
    while (index != 0) {
        index -= 1;
        const entry = entries.items[index];
        if (entry.queue == closed_queue or entry.descriptor == fd) _ = entries.swapRemove(index);
    }
    const sources = &task.event_sources;
    index = sources.items.len;
    while (index != 0) {
        index -= 1;
        const source = sources.items[index];
        if (source.queue == closed_queue or (source.vnode != null and fd >= 0 and source.ident == @as(usize, @intCast(fd))))
            EventSource.remove(sources, index);
    }
}

test "closing a kqueue alias preserves registrations until the last close" {
    const allocator = std.testing.allocator;
    var task: TraceState = .{ .working_directory = try WorkingDirectory.init("/") };
    defer task.event_queues.deinit(allocator);
    defer task.event_registrations.deinit(allocator);

    try task.event_queues.put(allocator, 4, 0);
    try task.event_queues.put(allocator, 5, 0);
    try task.event_queues.put(allocator, 6, 1);
    try task.event_registrations.appendSlice(allocator, &.{
        .{ .queue = 0, .descriptor = 10 },
        .{ .queue = 1, .descriptor = 11 },
    });

    closeEventDescriptor(&task, 4);
    try std.testing.expect(EventRegistration.find(task.event_registrations.items, 0, 10) != null);
    closeEventDescriptor(&task, 5);
    try std.testing.expect(EventRegistration.find(task.event_registrations.items, 0, 10) == null);
    try std.testing.expect(EventRegistration.find(task.event_registrations.items, 1, 11) != null);
}

pub fn finishEvents(pid: linux.pid_t, process: linux.pid_t, scratch: usize, ready: usize, args: [6]usize, task: *TraceState, queue: u64, format: EventFormat) isize {
    const entries = task.event_registrations.items;
    const sources = &task.event_sources;
    var count: usize = 0;
    for (0..ready) |index| {
        var host: linux.epoll_event = undefined;
        if (!readGuest(pid, scratch + index * @sizeOf(linux.epoll_event), std.mem.asBytes(&host)))
            return syscallError(.FAULT);
        if (host.data.u64 & EventSource.tag != 0) {
            const descriptor: linux.fd_t = @bitCast(@as(u32, @truncate(host.data.u64)));
            for (sources.items, 0..) |*source, source_index| {
                if (source.queue != queue or source.descriptor != descriptor) continue;
                var event: DarwinEvent = .{
                    .ident = source.ident,
                    .filter = source.filter,
                    .flags = if (source.oneshot) 0x10 else 0,
                    .user_data = source.user_data,
                };
                var ext: [2]u64 = @splat(0);
                if (source.filter == EventSource.mach_filter) {
                    var count_pending: u64 = undefined;
                    _ = linux.read(descriptor, std.mem.asBytes(&count_pending), @sizeOf(u64));
                    const name: u32 = @intCast(source.ident);
                    const member = pendingMachMember(task, name, false) orelse break;
                    event.data = member;
                    if (source.mach_options & 2 != 0) {
                        const options = source.mach_options;
                        const result = receiveLocalMachMessage(pid, task, .{
                            .name = name,
                            .address = source.mach_buffer[0],
                            .size = @intCast(source.mach_buffer[1]),
                            .deadline = 0,
                            .trailer = mach.Trail.requested(options).?,
                            .large = options & 4 != 0,
                            .large_identity = options & 8 != 0,
                            .workqueue = true,
                        });
                        event.fflags = @intCast(result);
                        ext = source.mach_buffer;
                        if (result == 0) {
                            var size: [4]u8 = undefined;
                            if (!readGuest(pid, ext[0] + 4, &size)) return syscallError(.FAULT);
                            ext[1] = std.mem.readInt(u32, &size, .little);
                        }
                    }
                    if (source.clear) {
                        event.flags |= 0x20; // EV_CLEAR.
                    } else if (pendingMachMember(task, name, false) != null) {
                        _ = triggerEventSource(descriptor);
                    }
                } else if (source.process_generation != null) {
                    var counter: u64 = undefined;
                    if (linux.read(descriptor, std.mem.asBytes(&counter), @sizeOf(u64)) != @sizeOf(u64)) break;
                    event.fflags = source.pending_process_notes;
                    source.pending_process_notes = 0;
                    event.flags |= 0x20; // EV_CLEAR.
                    if (source.exit_status) |status| {
                        event.flags |= 0x8010; // EV_EOF | EV_ONESHOT.
                        source.oneshot = true;
                        if (source.report_exit_status) event.data = status;
                    }
                } else if (source.filter == -5) {
                    event.flags |= 0x8000; // EV_EOF.
                    event.fflags = EventSource.note_exit;
                    if (source.report_exit_status) {
                        event.data = source.exit_status orelse continue;
                        event.fflags |= EventSource.note_exit_status;
                    }
                } else if (source.vnode) |*watch| {
                    event.fflags = watch.read(descriptor);
                    if (event.fflags == 0) break;
                    if (source.clear) event.flags |= 0x20;
                } else if (source.filter == EventSource.user_filter) {
                    event.fflags = source.user_flags;
                    event.data = source.user_value;
                    if (source.clear) {
                        var counter: u64 = undefined;
                        if (linux.read(descriptor, std.mem.asBytes(&counter), @sizeOf(u64)) != @sizeOf(u64)) break;
                        event.flags |= 0x20;
                    }
                } else {
                    var occurrences: u64 = undefined;
                    if (linux.read(descriptor, std.mem.asBytes(&occurrences), @sizeOf(u64)) != @sizeOf(u64)) break;
                    event.data = @intCast(@min(occurrences, std.math.maxInt(isize)));
                    if (source.filter == EventSource.signal_filter) event.flags |= 0x20; // EV_CLEAR.
                }
                if (source.oneshot) EventSource.remove(sources, source_index);
                if (!writeEventWithExt(pid, args[3], count, &event, format, ext)) return syscallError(.FAULT);
                count += 1;
                break;
            }
            if (count == args[4]) return @intCast(count);
            continue;
        }
        const descriptor = host.data.fd;
        const entry = &entries[EventRegistration.find(entries, queue, descriptor) orelse continue];
        const hangup = host.events & linux.EPOLL.HUP != 0;
        const error_ready = host.events & linux.EPOLL.ERR != 0;
        const directions = [_]struct { filter: i16, mask: u32, user: ?EventRegistration.Direction }{
            .{ .filter = -1, .mask = linux.EPOLL.IN | linux.EPOLL.RDHUP, .user = entry.read },
            .{ .filter = -2, .mask = linux.EPOLL.OUT, .user = entry.write },
        };
        for (directions) |direction| {
            const registration = direction.user orelse continue;
            const eof = hangup or (direction.filter == -1 and host.events & linux.EPOLL.RDHUP != 0);
            if (!eof and !error_ready and host.events & direction.mask == 0) continue;
            const event: DarwinEvent = .{
                .ident = @intCast(descriptor),
                .filter = direction.filter,
                .flags = registration.flags | (if (eof or error_ready) @as(u16, 0x8000) else 0),
                .data = if (direction.filter == -1)
                    readableBytes(process, pid, descriptor)
                else if (!eof and !error_ready)
                    writableSocketBytes(process, pid, descriptor)
                else
                    0,
                .user_data = registration.user_data,
            };
            if (!writeEvent(pid, args[3], count, &event, format)) return syscallError(.FAULT);
            if (registration.flags & 0x10 != 0) {
                // EPOLLONESHOT disarms the Linux entry. Keep its descriptor
                // slot so a new EV_ADD can rearm it with EPOLL_CTL_MOD.
                if (direction.filter == -1) entry.read = null else entry.write = null;
            }
            count += 1;
            if (count == args[4]) return @intCast(count);
        }
    }
    return @intCast(count);
}

const poll_common = 0xff;
const darwin_poll_wrband = 0x100;
const linux_poll_wrband = 0x200;
const select_set_capacity = 1024 / 8;
pub const select_timeout_offset = 3 * select_set_capacity;

fn selectSetBytes(nfds: usize) usize {
    return std.mem.alignForward(usize, nfds, 32) / 8;
}

pub fn prepareSelect(pid: linux.pid_t, root: linux.fd_t, scratch: usize, args: [6]usize, precise: bool, host: *[6]usize) isize {
    const nfds: i32 = @bitCast(@as(u32, @truncate(args[0])));
    if (nfds < 0 or nfds > select_set_capacity * 8) return syscallError(.INVAL);
    host.* = .{ @intCast(nfds), 0, 0, 0, 0, 0 };
    const bytes = selectSetBytes(@intCast(nfds));
    for (1..4) |index| {
        if (args[index] == 0 or bytes == 0) continue;
        var bits: [select_set_capacity]u8 = @splat(0);
        if (!readGuest(pid, args[index], bits[0..bytes])) return syscallError(.FAULT);
        if (root >= 0 and root < nfds) {
            const fd: usize = @intCast(root);
            if (bits[fd / 8] & (@as(u8, 1) << @intCast(fd % 8)) != 0) return syscallError(.BADF);
        }
        const address = scratch + (index - 1) * select_set_capacity;
        // Linux rounds its copy to a 64-bit word. The upper bytes start zero.
        if (!writeGuest(pid, address, bits[0..std.mem.alignForward(usize, bytes, 8)])) return syscallError(.FAULT);
        host[index] = address;
    }
    if (args[4] != 0) {
        var duration: linux.kernel_timespec = undefined;
        if (precise) {
            if (!readGuest(pid, args[4], std.mem.asBytes(&duration))) return syscallError(.FAULT);
        } else {
            var incoming: DarwinTimeval = undefined;
            if (!readGuest(pid, args[4], std.mem.asBytes(&incoming))) return syscallError(.FAULT);
            duration = .{ .sec = incoming.sec, .nsec = @as(i64, incoming.usec) * std.time.ns_per_us };
        }
        if (duration.sec < 0 or duration.nsec < 0 or duration.nsec >= std.time.ns_per_s) return syscallError(.INVAL);
        host[4] = scratch + select_timeout_offset;
        if (!writeGuest(pid, host[4], std.mem.asBytes(&duration))) return syscallError(.FAULT);
    }
    return 0;
}

pub fn finishSelect(pid: linux.pid_t, scratch: usize, args: [6]usize) bool {
    const bytes = selectSetBytes(@as(u32, @truncate(args[0])));
    if (bytes == 0) return true;
    var bits: [select_set_capacity]u8 = undefined;
    for (1..4) |index| {
        if (args[index] == 0) continue;
        const address = scratch + (index - 1) * select_set_capacity;
        if (!readGuest(pid, address, bits[0..bytes]) or !writeGuest(pid, args[index], bits[0..bytes])) return false;
    }
    return true;
}

pub fn preparePoll(pid: linux.pid_t, root: linux.fd_t, scratch: usize, capacity: usize, args: [6]usize) error{ Fault, Invalid, OutOfMemory }![6]usize {
    const count: u32 = @truncate(args[1]);
    const timeout: i32 = @bitCast(@as(u32, @truncate(args[2])));
    if (timeout < -1 or count > (capacity - @sizeOf(linux.kernel_timespec)) / @sizeOf(linux.pollfd)) return error.Invalid;
    const timeout_address = scratch + capacity - @sizeOf(linux.kernel_timespec);
    if (timeout >= 0) {
        const duration: linux.kernel_timespec = .{
            .sec = @divTrunc(timeout, 1000),
            .nsec = @mod(timeout, 1000) * std.time.ns_per_ms,
        };
        if (!writeGuest(pid, timeout_address, std.mem.asBytes(&duration))) return error.Fault;
    }
    if (count != 0) {
        const entries = try std.heap.page_allocator.alloc(linux.pollfd, count);
        defer std.heap.page_allocator.free(entries);
        const bytes = std.mem.sliceAsBytes(entries);
        if (!readGuest(pid, args[0], bytes)) return error.Fault;
        for (entries) |*entry| {
            if (entry.fd == root) entry.fd = std.math.maxInt(linux.fd_t);
            entry.events = (entry.events & poll_common) |
                (if (entry.events & darwin_poll_wrband != 0) @as(i16, linux_poll_wrband) else 0);
        }
        if (!writeGuest(pid, scratch, bytes)) return error.Fault;
    }
    return .{ scratch, count, if (timeout >= 0) timeout_address else 0, 0, 0, 0 };
}

pub fn finishPoll(pid: linux.pid_t, scratch: usize, output: usize, count: u32) bool {
    for (0..count) |index| {
        const offset = index * @sizeOf(linux.pollfd) + @offsetOf(linux.pollfd, "revents");
        var events: i16 = undefined;
        if (!readGuest(pid, scratch + offset, std.mem.asBytes(&events))) return false;
        events = (events & poll_common) |
            (if (events & linux_poll_wrband != 0) @as(i16, darwin_poll_wrband) else 0);
        const address = std.math.add(usize, output, offset) catch return false;
        if (!writeGuest(pid, address, std.mem.asBytes(&events))) return false;
    }
    return true;
}

pub fn resumeWorkqueueWorker(workers: *WorkerRegistry, pid: linux.pid_t, state: *TraceState, event: ?DarwinEventQos, workloop_id: ?u64) !void {
    if (workloop_id != null) try workers.bind(pid);
    var regs: Registers = undefined;
    try readRegisters(pid, &regs);
    var launch = state.workqueue_worker.?;
    launch.worker_flags.? |= 0x20000; // WQ_FLAG_THREAD_REUSE
    launch.args[1] = std.math.maxInt(usize); // WORKQ_EXIT_THREAD_NKEVENT
    if (event) |item| {
        if (!writeGuest(pid, launch.args[4], std.mem.asBytes(&item))) return error.GuestThreadStorageUnavailable;
        launch.args[1] = 1;
        if (item.filter == -8 and item.ext[0] != 0) launch.args[2] = @intCast(item.ext[0]);
    }
    if (workloop_id) |id| {
        const id_address = launch.args[4] - @sizeOf(u64);
        if (!writeGuest(pid, id_address, std.mem.asBytes(&id))) return error.GuestThreadStorageUnavailable;
        launch.args[2] = std.mem.alignBackward(usize, id_address, 16);
        const priority: u32 = @bitCast(event.?.qos);
        const qos_bits = (priority & 0x003fff00) >> 8;
        const qos = if (@popCount(qos_bits) == 1 and qos_bits <= 32) @ctz(qos_bits) + 1 else 4;
        launch.worker_flags.? = 0x664000 | @as(usize, qos); // WORKLOOP, REUSE, NEWSPI, TSD_BASE_SET, QoS
    }
    setPthreadEntry(&regs, state.thread_port_name, launch);
    try writeRegisters(pid, &regs);
    state.pending = false;
    state.workqueue_parked = false;
    state.workqueue_retiring = event == null;
    state.bound_workloop = workloop_id;
    if (trace.wantsStop(state)) trace.interruptThread(pid, state);
    try resumeTracee(pid, state);
}

pub fn reuseIdleWorkers(workers: *WorkerRegistry, processes: *TraceProcesses, group: linux.pid_t, count: u32, worker_flags: usize) !u32 {
    var reused: u32 = 0;
    var index = workers.idle.items.len;
    while (index > 0 and reused < count) {
        index -= 1;
        const pid = workers.idle.items[index];
        const worker = processes.getPtr(pid) orelse {
            _ = workers.idle.orderedRemove(index);
            continue;
        };
        if (worker.workqueue_idle_since == null) {
            _ = workers.idle.orderedRemove(index);
            continue;
        }
        if ((worker.thread_group orelse pid) != group or trace.wantsStop(worker)) continue;
        _ = workers.idle.orderedRemove(index);
        worker.workqueue_idle_since = null;
        worker.workqueue_worker.?.worker_flags = worker_flags;
        resumeIdleWorker(pid, worker) catch |err| switch (err) {
            error.TraceeUnavailable => continue,
            else => return err,
        };
        reused += 1;
    }
    return reused;
}

fn resumeIdleWorker(pid: linux.pid_t, state: *TraceState) !void {
    var regs: Registers = undefined;
    try readRegisters(pid, &regs);
    var launch = state.workqueue_worker.?;
    launch.worker_flags.? |= 0x20000; // WQ_FLAG_THREAD_REUSE
    launch.args[1] = 0;
    setPthreadEntry(&regs, state.thread_port_name, launch);
    try writeRegisters(pid, &regs);
    state.pending = false;
    state.workqueue_retiring = false;
    if (trace.wantsStop(state)) trace.interruptThread(pid, state);
    try resumeTracee(pid, state);
}

pub fn reapIdleWorkers(workers: *WorkerRegistry, processes: *TraceProcesses, now: u64) !?u64 {
    var next: ?u64 = null;
    var index: usize = 0;
    while (index < workers.idle.items.len) {
        const pid = workers.idle.items[index];
        const worker = processes.getPtr(pid) orelse {
            _ = workers.idle.orderedRemove(index);
            continue;
        };
        const since = worker.workqueue_idle_since orelse {
            _ = workers.idle.orderedRemove(index);
            continue;
        };
        const due = since +| workers.idle_window;
        if (due > now) {
            next = @min(next orelse due, due);
            index += 1;
            continue;
        }
        _ = workers.idle.orderedRemove(index);
        worker.workqueue_idle_since = null;
        resumeWorkqueueWorker(workers, pid, worker, null, null) catch |err| if (err != error.TraceeUnavailable) return err;
    }
    return next;
}

fn supportsMachReceiveEvent(flags: u32) bool {
    return flags & 0xe == 0xe and flags & ~@as(u32, 0x0f00081e) == 0 and mach.Trail.requested(flags) != null;
}

fn takeWorkqueueMachEvent(pid: linux.pid_t, task: *TraceState, event_address: usize) ?DarwinEventQos {
    for (task.workqueue.mach_events.items) |*slot| {
        const source = if (slot.*) |*entry| entry else continue;
        if (!source.enabled) continue;
        if (!task.mach_space.?.local_ports.contains(@intCast(source.event.ident))) {
            slot.* = null;
            continue;
        }
        const event = receiveWorkqueueMachEvent(pid, task, event_address, source.event) orelse continue;
        if (event.flags & 0x80 != 0) source.enabled = false;
        return event;
    }
    return null;
}

fn receiveWorkqueueMachEvent(pid: linux.pid_t, task: *TraceState, event_address: usize, source: DarwinEventQos) ?DarwinEventQos {
    const capacity = 32 * 1024;
    return receiveWorkqueueMachEventInto(pid, task, event_address - capacity, capacity, source);
}

fn receiveWorkqueueMachEventInto(pid: linux.pid_t, task: *TraceState, message_address: usize, capacity: u32, source: DarwinEventQos) ?DarwinEventQos {
    var event = source;
    const result = receiveLocalMachMessage(pid, task, .{
        .name = @intCast(event.ident),
        .address = message_address,
        .size = capacity,
        .deadline = 0,
        .trailer = mach.Trail.requested(event.fflags).?,
        .large = true,
        .large_identity = true,
        .workqueue = true,
    });
    if (result == mach.receive_timed_out or result == 0x10004002) return null;
    event.fflags = @intCast(result);
    event.flags &= 0x1a0;
    if (result == 0 or result == mach.receive_too_large) {
        var header: [24]u8 = undefined;
        if (!readGuest(pid, message_address, &header)) return null;
        event.data = std.mem.readInt(u32, header[12..16], .little);
        event.ext[0] = message_address;
        event.ext[1] = std.mem.readInt(u32, header[4..8], .little);
    }
    return event;
}

pub fn drainWorkloop(pid: linux.pid_t, process: linux.pid_t, servicing_port: u32, task: *TraceState, args: [6]usize, available: usize) isize {
    const id = args[0];
    if (task.workqueue.hasSynchronousOwner(pid, id, servicing_port)) return 0;
    var capacity: usize = 0;
    if (args[5] != 0 and available != 0 and !readGuest(pid, available, std.mem.asBytes(&capacity))) return syscallError(.FAULT);
    var count: usize = 0;
    var used: usize = 0;

    const source_count = task.workqueue.descriptor_sources.items.len;
    const first_source = task.workqueue.next_descriptor_source;
    for (0..source_count) |offset| {
        if (count == args[4]) break;
        const index = (first_source + offset) % source_count;
        const slot = &task.workqueue.descriptor_sources.items[index];
        const source = if (slot.*) |*entry| entry else continue;
        if (source.workloop != id) continue;
        const event = source.take(process, pid) orelse continue;
        if (!writeGuest(pid, args[3] +% count * @sizeOf(DarwinEventQos), std.mem.asBytes(&event))) return syscallError(.FAULT);
        task.workqueue.next_descriptor_source = (index + 1) % source_count;
        count += 1;
    }
    for (task.workqueue.workloops.items) |*slot| {
        if (count == args[4]) break;
        const source = if (slot.*) |*entry| entry else continue;
        if (!source.enabled or source.id != id) continue;
        var event = source.event;
        event.flags &= 0x1a0;
        if (event.filter == -5) {
            event = source.takeExit() orelse continue;
            Workqueue.WorkloopSource.finishExit(slot);
        } else if (event.filter == -17) {
            source.enabled = false;
        } else if (event.fflags != 0) {
            if (args[5] == 0 or used >= capacity) continue;
            const address = std.math.add(usize, args[5], used) catch return syscallError(.FAULT);
            event = receiveWorkqueueMachEventInto(pid, task, address, @intCast(@min(capacity - used, 32 * 1024)), event) orelse continue;
            if (event.fflags == 0) {
                const trailer = mach.Trail.requested(source.event.fflags).?;
                used += @min(capacity - used, std.mem.alignForward(usize, event.ext[1], 4) + @backingInt(trailer));
            }
            if (event.flags & 0x80 != 0) source.enabled = false;
        } else {
            const name: u32 = @intCast(event.ident);
            event.data = pendingMachMember(task, name, false) orelse continue;
            if (event.flags & 0x80 != 0) source.enabled = false;
        }
        if (!writeGuest(pid, args[3] +% count * @sizeOf(DarwinEventQos), std.mem.asBytes(&event))) return syscallError(.FAULT);
        count += 1;
    }
    if (used != 0) {
        const remaining = capacity - used;
        if (!writeGuest(pid, available, std.mem.asBytes(&remaining))) return syscallError(.FAULT);
    }
    return @intCast(count);
}

pub fn serviceWorkqueueSources(processes: *TraceProcesses, mach_words: *[scratch_slots]u32, workers: *WorkerRegistry) !bool {
    workers.pruneBound(processes);
    var index: usize = 0;
    while (index < workers.parked.items.len) {
        const pid = workers.parked.items[index];
        const worker = processes.getPtr(pid) orelse {
            _ = workers.parked.orderedRemove(index);
            continue;
        };
        if (!worker.workqueue_parked) {
            _ = workers.parked.orderedRemove(index);
            continue;
        }
        const group = processes.getPtr(worker.thread_group.?) orelse {
            _ = workers.parked.orderedRemove(index);
            continue;
        };
        var ready: ?DarwinEventQos = null;
        if (worker.workqueue_worker.?.worker_flags.? & 0x100000 != 0) {
            for (&group.workqueue.pending_manager_events) |*pending| {
                ready = pending.* orelse continue;
                pending.* = null;
                break;
            }
        }
        if (ready == null) for (group.workqueue.timers.items) |*slot| {
            const timer = slot.* orelse continue;
            var count: u64 = 0;
            if (linux.read(timer.fd, @ptrCast(&count), @sizeOf(u64)) != @sizeOf(u64)) continue;
            var event = timer.event;
            event.data = @intCast(@min(count, std.math.maxInt(i64)));
            event.fflags = 0;
            if (event.flags & 0x10 != 0 or timer.event.fflags & 8 != 0) {
                _ = linux.close(timer.fd);
                slot.* = null;
            }
            ready = event;
            break;
        };
        var workloop_id: ?u64 = null;
        if (ready == null) for (0..group.workqueue.descriptor_sources.items.len) |offset| {
            const index_source = (group.workqueue.next_descriptor_source + offset) % group.workqueue.descriptor_sources.items.len;
            const slot = &group.workqueue.descriptor_sources.items[index_source];
            const source = if (slot.*) |*value| value else continue;
            if (source.workloop) |id| {
                if (group.workqueue.hasSynchronousOwner(pid, id, 0)) continue;
                if (workers.workloopBusy(processes, worker.thread_group, id)) continue;
            }
            ready = source.take(worker.thread_group.?, pid) orelse continue;
            workloop_id = source.workloop;
            // A socket can stay ready after delivery. Give other sources a turn.
            group.workqueue.next_descriptor_source = (index_source + 1) % group.workqueue.descriptor_sources.items.len;
            break;
        };
        if (ready == null) {
            ready = takeWorkqueueMachEvent(pid, group, worker.workqueue_worker.?.args[4]);
            if (ready) |event| {
                if (event.fflags == mach.receive_too_large or group.mach_space.?.notification_queue_full)
                    deliverReceiveNotifications(processes, mach_words, event.fflags == mach.receive_too_large);
            }
        }
        if (ready == null) for (group.workqueue.workloops.items) |*slot| {
            const source = if (slot.*) |*value| value else continue;
            if (!source.enabled) continue;
            const id = source.id orelse {
                ready = source.takeExit() orelse continue;
                Workqueue.WorkloopSource.finishExit(slot);
                break;
            };
            if (group.workqueue.hasSynchronousOwner(pid, id, 0)) continue;
            if (workers.workloopBusy(processes, worker.thread_group, id)) continue;
            if (source.event.filter == -5) {
                ready = source.takeExit() orelse continue;
                workloop_id = source.id;
                Workqueue.WorkloopSource.finishExit(slot);
                break;
            }
            if (source.event.filter == -17) {
                var event = source.event;
                event.flags &= 0x1a0;
                source.enabled = false;
                workloop_id = source.id;
                ready = event;
                break;
            }
            const name: u32 = @intCast(source.event.ident);
            if (!group.mach_space.?.local_ports.contains(name)) {
                slot.* = null;
                continue;
            }
            if (source.event.fflags != 0) {
                const event = receiveWorkqueueMachEvent(pid, group, worker.workqueue_worker.?.args[4], source.event) orelse continue;
                if (event.fflags == mach.receive_too_large or group.mach_space.?.notification_queue_full)
                    deliverReceiveNotifications(processes, mach_words, event.fflags == mach.receive_too_large);
                if (event.flags & 0x80 != 0) source.enabled = false;
                workloop_id = source.id;
                ready = event;
                break;
            }
            const member = pendingMachMember(group, name, true) orelse continue;
            var event = source.event;
            event.flags &= 0x1a0;
            event.data = member;
            if (event.flags & 0x80 != 0) source.enabled = false;
            workloop_id = source.id;
            ready = event;
            break;
        };
        if (ready != null or !group.workqueue.hasSources()) {
            resumeWorkqueueWorker(workers, pid, worker, ready, workloop_id) catch |err| switch (err) {
                error.TraceeUnavailable => worker.workqueue_parked = false,
                else => return err,
            };
        }
        if (worker.workqueue_parked) index += 1 else _ = workers.parked.orderedRemove(index);
    }
    return workers.parked.items.len != 0;
}

test "idle worker reap returns the next due time and prunes missing workers" {
    const allocator = std.testing.allocator;
    var processes: TraceProcesses = .empty;
    defer processes.deinit(allocator);
    var workers: WorkerRegistry = .{ .allocator = allocator };
    defer workers.deinit();
    const second = std.time.ns_per_s;
    try processes.put(allocator, 10, .{ .working_directory = try WorkingDirectory.init("/"), .workqueue_idle_since = 0 });
    try processes.put(allocator, 11, .{ .working_directory = try WorkingDirectory.init("/"), .workqueue_idle_since = 4 * second });
    try workers.idle.appendSlice(allocator, &.{ 10, 12, 11 });
    const next = try reapIdleWorkers(&workers, &processes, 4 * second + second / 2);
    try std.testing.expectEqual(@as(?u64, 5 * second), next);
    try std.testing.expectEqualSlices(linux.pid_t, &.{ 10, 11 }, workers.idle.items);
    processes.getPtr(10).?.workqueue_idle_since = null;
    try std.testing.expectEqual(@as(?u64, 9 * second), try reapIdleWorkers(&workers, &processes, 4 * second + second / 2));
    try std.testing.expectEqualSlices(linux.pid_t, &.{11}, workers.idle.items);
}
