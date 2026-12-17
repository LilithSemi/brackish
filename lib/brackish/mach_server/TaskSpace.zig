//! The Mach port space of one guest task.
const std = @import("std");
const linux = std.os.linux;
const mach = @import("../mach.zig");
const TaskSpace = @This();

pub const Membership = struct { port: u32, set: u32 };

local_ports: std.AutoHashMapUnmanaged(u32, mach.LocalPort) = .empty,
next_local_port: u32 = mach.local_port_base,
port_memberships: std.ArrayList(Membership) = .empty,
/// The threads of this task that wait for a Mach message.
mach_receivers: std.ArrayList(linux.pid_t) = .empty,
clock_port: ?u32 = null,
/// The commpage clock port slot holds a name that the task does not own.
clock_slot_stale: bool = false,
host_port_refs: u16 = 0,
task_port_refs: u16 = 1,
has_port_notification_watch: bool = false,
has_send_possible_armed: bool = false,
notice_waiting: bool = false,
notification_queue_full: bool = false,

pub fn deinit(self: *TaskSpace, allocator: std.mem.Allocator) void {
    var ports = self.local_ports.valueIterator();
    while (ports.next()) |port| port.discardMessages(allocator);
    self.local_ports.deinit(allocator);
    self.port_memberships.deinit(allocator);
    self.mach_receivers.deinit(allocator);
    self.* = undefined;
}

/// A forked task gets no ports. Its commpage copy can still name the parent clock port.
pub fn forkChild(parent: *const TaskSpace) TaskSpace {
    return .{
        .next_local_port = parent.next_local_port,
        .clock_slot_stale = parent.clock_port != null or parent.clock_slot_stale,
    };
}

pub fn afterExec(self: *TaskSpace, allocator: std.mem.Allocator) void {
    const next = self.next_local_port;
    self.deinit(allocator);
    self.* = .{ .next_local_port = next };
}

pub fn removePort(self: *TaskSpace, name: u32) void {
    if (self.clock_port == name) {
        self.clock_port = null;
        self.clock_slot_stale = true;
    }
    if (self.local_ports.getPtr(name)) |port| port.discardMessages(std.heap.page_allocator);
    _ = self.local_ports.remove(name);
}

pub fn removeMemberships(self: *TaskSpace, name: u32) void {
    var index: usize = 0;
    while (index < self.port_memberships.items.len) {
        const member = self.port_memberships.items[index];
        if (member.port == name or member.set == name) {
            _ = self.port_memberships.swapRemove(index);
        } else index += 1;
    }
}

pub fn portMatches(self: *const TaskSpace, receiver: u32, member: u32) bool {
    if (receiver == member) return true;
    for (self.port_memberships.items) |link| {
        if (link.set == receiver and link.port == member) return true;
    }
    return false;
}

/// Adds the thread to the blocked receivers of the task.
pub fn trackReceiver(self: *TaskSpace, pid: linux.pid_t) error{OutOfMemory}!void {
    for (self.mach_receivers.items) |listed| if (listed == pid) return;
    try self.mach_receivers.append(std.heap.page_allocator, pid);
}

pub fn untrackReceiver(self: *TaskSpace, pid: linux.pid_t) void {
    for (self.mach_receivers.items, 0..) |listed, index| {
        if (listed != pid) continue;
        _ = self.mach_receivers.swapRemove(index);
        return;
    }
}

test "a forked space keeps the name counter and marks a published clock port stale" {
    var parent: TaskSpace = .{ .next_local_port = mach.local_port_base + 5 * mach.local_port_stride, .clock_port = 0x103 };
    const child = forkChild(&parent);
    try std.testing.expectEqual(parent.next_local_port, child.next_local_port);
    try std.testing.expect(child.clock_slot_stale);
    try std.testing.expectEqual(@as(?u32, null), child.clock_port);
    try std.testing.expectEqual(@as(u16, 1), child.task_port_refs);
    try std.testing.expectEqual(@as(usize, 0), child.local_ports.count());
}

test "exec frees the ports and keeps only the name counter" {
    const allocator = std.heap.page_allocator;
    var space: TaskSpace = .{ .host_port_refs = 3, .notice_waiting = true };
    try space.local_ports.put(allocator, 0x103, .{});
    try space.port_memberships.append(allocator, .{ .port = 0x103, .set = 0x203 });
    space.next_local_port = 0x403;
    space.afterExec(allocator);
    try std.testing.expectEqual(@as(u32, 0x403), space.next_local_port);
    try std.testing.expectEqual(@as(u16, 0), space.host_port_refs);
    try std.testing.expect(!space.notice_waiting);
    try std.testing.expectEqual(@as(usize, 0), space.local_ports.count());
    space.deinit(allocator);
}

test "removing a port drops its memberships and its clock role" {
    const allocator = std.heap.page_allocator;
    var space: TaskSpace = .{};
    defer space.deinit(allocator);
    try space.local_ports.put(allocator, 0x103, .{});
    try space.port_memberships.append(allocator, .{ .port = 0x103, .set = 0x203 });
    space.clock_port = 0x103;
    try std.testing.expect(space.portMatches(0x203, 0x103));
    space.removeMemberships(0x103);
    space.removePort(0x103);
    try std.testing.expect(!space.portMatches(0x203, 0x103));
    try std.testing.expect(space.clock_slot_stale);
    try std.testing.expectEqual(@as(?u32, null), space.clock_port);
}

test "a receiver is tracked once and untracked once" {
    var space: TaskSpace = .{};
    defer space.deinit(std.heap.page_allocator);
    try space.trackReceiver(7);
    try space.trackReceiver(7);
    try std.testing.expectEqual(@as(usize, 1), space.mach_receivers.items.len);
    space.untrackReceiver(7);
    try std.testing.expectEqual(@as(usize, 0), space.mach_receivers.items.len);
}
