//! Memory shared by the tracer and its guest tasks.
const std = @import("std");
const linux = std.os.linux;
const arm = @import("builtin").cpu.arch == .aarch64;
const backing = @import("MachMemoryBacking.zig");
const TraceMemory = @This();

pub const max_slots = 512;
const wake_word_groups = 6;
const mach_group = 1;
const reply_group = 4;
const control_group = 5;

pub const Layout = extern struct {
    scratch: usize = 0,
    wake: usize = 0,
    restorer: usize = 0,
};

layout: Layout,
wake_fd: linux.fd_t,
slots: usize,

pub fn init(slots: usize) !TraceMemory {
    if (slots == 0 or slots > max_slots) return error.GuestScratchUnavailable;
    const fd = backing.allocate(wakeSize(slots)) catch return error.GuestScratchUnavailable;
    errdefer _ = linux.close(fd);
    return .{ .layout = try map(slots, .{}, fd), .wake_fd = fd, .slots = slots };
}

pub fn deinit(self: TraceMemory) void {
    self.unmap();
    _ = linux.close(self.wake_fd);
}

fn unmap(self: TraceMemory) void {
    _ = linux.munmap(@ptrFromInt(self.layout.scratch), scratchSize() * self.slots);
    _ = linux.munmap(@ptrFromInt(self.layout.wake), wakeSize(self.slots));
    _ = linux.munmap(@ptrFromInt(self.layout.restorer), scratchSize());
}

pub fn scratchSize() usize {
    // Hold the pointers of an exec at the guest argument limit on all host page sizes.
    return @max(std.heap.pageSize() * 8, @import("process.zig").argument_limit * 2);
}

fn wakeSize(slots: usize) usize {
    return std.mem.alignForward(usize, slots * wake_word_groups * @sizeOf(u32), std.heap.pageSize());
}

/// The wait words of Mach receives and sends.
pub fn machWords(wake: usize) usize {
    return wake + mach_group * max_slots * @sizeOf(u32);
}

/// The reply word of an area, found from the address of the Mach wait words.
pub fn replyWordFromMachWords(mach_words: usize, id: usize) usize {
    return replyWord(mach_words - machWords(0), id);
}

/// The word that the server changes after each reply to the thread with this id.
pub fn replyWord(wake: usize, id: usize) usize {
    return wake + (reply_group * max_slots + id) * @sizeOf(u32);
}

/// The word that a guest thread changes after it posts a request.
pub fn doorbell(wake: usize) usize {
    return wake + control_group * max_slots * @sizeOf(u32);
}

/// The u64 that holds the pending bit of this id. The bit is `id % 64`.
pub fn pending(wake: usize, id: usize) usize {
    return doorbell(wake) + 64 + (id / 64) * @sizeOf(u64);
}

test "the control words fit in the wake memfd" {
    try std.testing.expect(pending(0, max_slots - 1) + @sizeOf(u64) <= wakeSize(max_slots));
    try std.testing.expect(replyWord(0, max_slots - 1) + @sizeOf(u32) <= doorbell(0));
}

/// Restore the layout in another address space using the same wake backing.
pub fn map(slots: usize, layout: Layout, wake_fd: linux.fd_t) !Layout {
    if (slots == 0 or slots > max_slots) return error.GuestScratchUnavailable;
    const scratch_size = scratchSize() * slots;
    const wake_size = wakeSize(slots);
    const scratch = try mapRegion(layout.scratch, scratch_size, -1);
    errdefer _ = linux.munmap(@ptrFromInt(scratch), scratch_size);
    const wake = try mapRegion(layout.wake, wake_size, wake_fd);
    errdefer _ = linux.munmap(@ptrFromInt(wake), wake_size);
    const restorer = try mapRegion(layout.restorer, scratchSize(), -1);
    errdefer _ = linux.munmap(@ptrFromInt(restorer), scratchSize());
    if (arm) {
        @as(*u32, @ptrFromInt(restorer)).* = 0xd4200000; // brk #0
    } else {
        @as(*u8, @ptrFromInt(restorer)).* = 0xcc; // int3
    }
    if (linux.errno(linux.mprotect(@ptrFromInt(restorer), scratchSize(), .{ .READ = true, .EXEC = true })) != .SUCCESS)
        return error.GuestScratchUnavailable;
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
    const initial = try init(max_slots);
    defer initial.deinit();
    try std.testing.expectError(error.GuestScratchUnavailable, map(initial.slots, initial.layout, initial.wake_fd));

    const last_word = (initial.slots * wake_word_groups - 1) * @sizeOf(u32);
    const wake: *u32 = @ptrFromInt(initial.layout.wake + last_word);
    wake.* = 42;
    const alias: TraceMemory = .{
        .layout = try map(initial.slots, .{}, initial.wake_fd),
        .wake_fd = initial.wake_fd,
        .slots = initial.slots,
    };
    defer alias.unmap();
    const alias_wake: *u32 = @ptrFromInt(alias.layout.wake + last_word);
    try std.testing.expectEqual(@as(u32, 42), alias_wake.*);
    alias_wake.* = 43;
    try std.testing.expectEqual(@as(u32, 43), wake.*);

    const child = linux.fork();
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(child));
    if (child == 0) {
        initial.unmap();
        const restored = map(initial.slots, initial.layout, initial.wake_fd) catch linux.exit(1);
        if (!std.meta.eql(initial.layout, restored)) linux.exit(2);
        const restored_wake: *u32 = @ptrFromInt(restored.wake + last_word);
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
