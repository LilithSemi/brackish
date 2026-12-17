//! The Mach state of all guest tasks of one trace.
const std = @import("std");
const linux = std.os.linux;
const TaskSpace = @import("TaskSpace.zig");
const Area = @import("Area.zig");
const MachServer = @This();

allocator: std.mem.Allocator,
mutex: Mutex = .{},
spaces: std.AutoHashMapUnmanaged(linux.pid_t, *TaskSpace) = .empty,
area_owners: [Area.count]linux.pid_t = @splat(0),

const Mutex = struct {
    next: std.atomic.Value(u32) = .init(0),
    serving: std.atomic.Value(u32) = .init(0),

    fn lock(self: *Mutex) void {
        // Lock and unlock each write one counter and then read the other, so both need seq_cst.
        const ticket = self.next.fetchAdd(1, .seq_cst);
        while (true) {
            const now = self.serving.load(.seq_cst);
            if (now == ticket) return;
            _ = linux.futex_4arg(&self.serving.raw, .{ .cmd = .WAIT, .private = true }, now, null);
        }
    }

    fn unlock(self: *Mutex) void {
        const now = self.serving.fetchAdd(1, .seq_cst) +% 1;
        if (self.next.load(.seq_cst) != now)
            _ = linux.futex_3arg(&self.serving.raw, .{ .cmd = .WAKE, .private = true }, std.math.maxInt(i32));
    }
};

pub fn init(allocator: std.mem.Allocator) MachServer {
    return .{ .allocator = allocator };
}

pub fn deinit(self: *MachServer) void {
    var spaces = self.spaces.valueIterator();
    while (spaces.next()) |space_ptr| {
        space_ptr.*.deinit(self.allocator);
        self.allocator.destroy(space_ptr.*);
    }
    self.spaces.deinit(self.allocator);
}

pub fn registerThread(self: *MachServer, tid: linux.pid_t) ?u16 {
    if (self.areaOf(tid)) |id| return id;
    for (&self.area_owners, 0..) |*owner, id| {
        if (owner.* != 0) continue;
        owner.* = tid;
        return @intCast(id);
    }
    return null;
}

pub fn unregisterThread(self: *MachServer, tid: linux.pid_t) ?u16 {
    const id = self.areaOf(tid) orelse return null;
    self.area_owners[id] = 0;
    return id;
}

pub fn areaOf(self: *const MachServer, tid: linux.pid_t) ?u16 {
    for (self.area_owners, 0..) |owner, id| if (owner == tid) return @intCast(id);
    return null;
}

pub fn areaOwner(self: *const MachServer, id: usize) ?linux.pid_t {
    if (id >= Area.count or self.area_owners[id] == 0) return null;
    return self.area_owners[id];
}

pub fn createTask(self: *MachServer, pid: linux.pid_t) error{OutOfMemory}!*TaskSpace {
    return self.insert(pid, .{});
}

pub fn forkTask(self: *MachServer, parent: linux.pid_t, child: linux.pid_t) error{ OutOfMemory, UnknownTask }!*TaskSpace {
    const source = self.spaces.get(parent) orelse return error.UnknownTask;
    return self.insert(child, TaskSpace.forkChild(source));
}

pub fn execTask(self: *MachServer, pid: linux.pid_t) void {
    if (self.spaces.get(pid)) |found| found.afterExec(self.allocator);
}

pub fn removeTask(self: *MachServer, pid: linux.pid_t) void {
    const removed = self.spaces.fetchRemove(pid) orelse return;
    removed.value.deinit(self.allocator);
    self.allocator.destroy(removed.value);
}

pub fn space(self: *MachServer, pid: linux.pid_t) ?*TaskSpace {
    return self.spaces.get(pid);
}

pub fn lock(self: *MachServer) void {
    self.mutex.lock();
}

pub fn unlock(self: *MachServer) void {
    self.mutex.unlock();
}

fn insert(self: *MachServer, pid: linux.pid_t, initial: TaskSpace) error{OutOfMemory}!*TaskSpace {
    const created = try self.allocator.create(TaskSpace);
    errdefer self.allocator.destroy(created);
    created.* = initial;
    const entry = try self.spaces.getOrPut(self.allocator, pid);
    if (entry.found_existing) {
        entry.value_ptr.*.deinit(self.allocator);
        self.allocator.destroy(entry.value_ptr.*);
    }
    entry.value_ptr.* = created;
    return created;
}

test "a forked task gets its own space and exit frees it" {
    var server = init(std.testing.allocator);
    defer server.deinit();
    const parent = try server.createTask(10);
    parent.clock_port = 0x103;
    const child = try server.forkTask(10, 11);
    try std.testing.expect(child != parent);
    try std.testing.expect(child.clock_slot_stale);
    try std.testing.expectEqual(child, server.space(11).?);
    server.removeTask(11);
    try std.testing.expectEqual(@as(?*TaskSpace, null), server.space(11));
    try std.testing.expectError(error.UnknownTask, server.forkTask(12, 13));
}

test "exec keeps the space of the pid and resets it" {
    var server = init(std.testing.allocator);
    defer server.deinit();
    const space_ptr = try server.createTask(10);
    try space_ptr.local_ports.put(std.testing.allocator, 0x103, .{});
    server.execTask(10);
    try std.testing.expectEqual(space_ptr, server.space(10).?);
    try std.testing.expectEqual(@as(usize, 0), space_ptr.local_ports.count());
}

test "the lock keeps two threads from racing" {
    const Shared = struct {
        server: MachServer,
        counter: u32 = 0,

        fn run(shared: *@This()) void {
            for (0..100000) |_| {
                shared.server.lock();
                shared.counter += 1;
                shared.server.unlock();
            }
        }
    };
    var shared: Shared = .{ .server = init(std.testing.allocator) };
    defer shared.server.deinit();
    const other = try std.Thread.spawn(.{}, Shared.run, .{&shared});
    Shared.run(&shared);
    other.join();
    try std.testing.expectEqual(@as(u32, 200000), shared.counter);
}

test "the lock serves waiters in order" {
    const Shared = struct {
        server: MachServer,
        order: [3]u32 = @splat(0),
        count: u32 = 0,
        started: std.atomic.Value(u32) = .init(0),

        fn run(shared: *@This(), index: u32) void {
            _ = shared.started.fetchAdd(1, .release);
            shared.server.lock();
            shared.order[shared.count] = index;
            shared.count += 1;
            shared.server.unlock();
        }
    };
    var shared: Shared = .{ .server = init(std.testing.allocator) };
    defer shared.server.deinit();
    shared.server.lock();
    const first = try std.Thread.spawn(.{}, Shared.run, .{ &shared, 1 });
    while (shared.server.mutex.next.load(.acquire) != 2) std.atomic.spinLoopHint();
    const second = try std.Thread.spawn(.{}, Shared.run, .{ &shared, 2 });
    while (shared.server.mutex.next.load(.acquire) != 3) std.atomic.spinLoopHint();
    shared.server.unlock();
    shared.server.lock();
    shared.order[shared.count] = 0;
    shared.count += 1;
    shared.server.unlock();
    first.join();
    second.join();
    try std.testing.expectEqualSlices(u32, &.{ 1, 2, 0 }, &shared.order);
}

test "threads get distinct area ids that are reused after unregistering" {
    var server = MachServer.init(std.testing.allocator);
    defer server.deinit();
    const first = server.registerThread(100).?;
    const second = server.registerThread(101).?;
    try std.testing.expect(first != second);
    try std.testing.expectEqual(first, server.registerThread(100).?);
    try std.testing.expectEqual(@as(?linux.pid_t, 101), server.areaOwner(second));
    try std.testing.expectEqual(first, server.unregisterThread(100).?);
    try std.testing.expectEqual(@as(?linux.pid_t, null), server.areaOwner(first));
    try std.testing.expectEqual(@as(?u16, null), server.unregisterThread(100));
    try std.testing.expectEqual(first, server.registerThread(102).?);
}
