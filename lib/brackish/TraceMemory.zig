//! Memory shared by the tracer and its guest tasks.
const std = @import("std");
const linux = std.os.linux;
const arm = @import("builtin").cpu.arch == .aarch64;
const backing = @import("MachMemoryBacking.zig");
const TraceMemory = @This();

pub const Layout = extern struct {
    scratch: usize = 0,
    wake: usize = 0,
    restorer: usize = 0,
};

layout: Layout,
wake_fd: linux.fd_t,
slots: usize,

pub fn init(slots: usize) !TraceMemory {
    const fd = backing.allocate(std.heap.pageSize()) catch return error.GuestScratchUnavailable;
    errdefer _ = linux.close(fd);
    return .{ .layout = try map(slots, .{}, fd), .wake_fd = fd, .slots = slots };
}

pub fn deinit(self: TraceMemory) void {
    self.unmap();
    _ = linux.close(self.wake_fd);
}

fn unmap(self: TraceMemory) void {
    _ = linux.munmap(@ptrFromInt(self.layout.scratch), scratchSize() * self.slots);
    _ = linux.munmap(@ptrFromInt(self.layout.wake), std.heap.pageSize());
    if (arm) _ = linux.munmap(@ptrFromInt(self.layout.restorer), scratchSize());
}

pub fn scratchSize() usize {
    // Allow the same exec handoff on 4 KiB and 16 KiB hosts.
    return @max(std.heap.pageSize() * 8, 128 * 1024);
}

/// Restore the layout in another address space using the same wake backing.
pub fn map(slots: usize, layout: Layout, wake_fd: linux.fd_t) !Layout {
    const page = std.heap.pageSize();
    const scratch_size = scratchSize() * slots;
    const scratch = try mapRegion(layout.scratch, scratch_size, -1);
    errdefer _ = linux.munmap(@ptrFromInt(scratch), scratch_size);
    const wake = try mapRegion(layout.wake, page, wake_fd);
    errdefer _ = linux.munmap(@ptrFromInt(wake), page);
    const restorer = if (arm) try mapRegion(layout.restorer, scratchSize(), -1) else 0;
    errdefer if (arm) {
        _ = linux.munmap(@ptrFromInt(restorer), scratchSize());
    };
    if (arm) {
        @as(*u32, @ptrFromInt(restorer)).* = 0xd4200000; // brk #0
        if (linux.errno(linux.mprotect(@ptrFromInt(restorer), scratchSize(), .{ .READ = true, .EXEC = true })) != .SUCCESS)
            return error.GuestScratchUnavailable;
    }
    return .{ .scratch = scratch, .wake = wake, .restorer = restorer };
}

fn mapRegion(address: usize, size: usize, fd: linux.fd_t) !usize {
    const mapped = linux.mmap(
        if (address != 0) @ptrFromInt(address) else null,
        size,
        .{ .READ = true, .WRITE = true },
        .{ .TYPE = if (fd >= 0) .SHARED else .PRIVATE, .ANONYMOUS = fd < 0, .FIXED_NOREPLACE = address != 0 },
        fd,
        0,
    );
    if (linux.errno(mapped) != .SUCCESS) return error.GuestScratchUnavailable;
    if (address != 0 and mapped != address) {
        _ = linux.munmap(@ptrFromInt(mapped), size);
        return error.GuestScratchUnavailable;
    }
    return mapped;
}

test "restoring trace mappings refuses to replace a live mapping and shares wake words" {
    const initial = try init(2);
    defer initial.deinit();
    try std.testing.expectError(error.GuestScratchUnavailable, map(2, initial.layout, initial.wake_fd));

    const wake: *u32 = @ptrFromInt(initial.layout.wake);
    wake.* = 42;
    const alias: TraceMemory = .{
        .layout = try map(2, .{}, initial.wake_fd),
        .wake_fd = initial.wake_fd,
        .slots = 2,
    };
    defer alias.unmap();
    const alias_wake: *u32 = @ptrFromInt(alias.layout.wake);
    try std.testing.expectEqual(@as(u32, 42), alias_wake.*);
    alias_wake.* = 43;
    try std.testing.expectEqual(@as(u32, 43), wake.*);

    const child = linux.fork();
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(child));
    if (child == 0) {
        initial.unmap();
        const restored = map(initial.slots, initial.layout, initial.wake_fd) catch linux.exit(1);
        if (!std.meta.eql(initial.layout, restored)) linux.exit(2);
        const restored_wake: *u32 = @ptrFromInt(restored.wake);
        if (restored_wake.* != 43) linux.exit(3);
        restored_wake.* = 44;
        linux.exit(0);
    }
    var status: i32 = undefined;
    while (true) {
        const waited = linux.waitpid(@intCast(child), &status, 0);
        if (linux.errno(waited) == .INTR) continue;
        try std.testing.expectEqual(child, waited);
        break;
    }
    try std.testing.expectEqual(@as(i32, 0), status);
    try std.testing.expectEqual(@as(u32, 44), wake.*);
}
