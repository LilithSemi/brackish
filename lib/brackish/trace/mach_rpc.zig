//! A tracer thread that answers Mach calls that guest threads post in their request areas.
const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const trace = @import("../trace.zig");
const Area = @import("../mach_server/Area.zig");
const MachServer = @import("../mach_server/MachServer.zig");
const TraceMemory = @import("../TraceMemory.zig");
const guest_memory = @import("guest_memory.zig");
const mach = @import("../mach.zig");
const mach_traps = @import("mach_traps.zig");
const trace_paths = @import("paths.zig");
const syscall_gate = @import("../syscall_gate.zig");

pub const Context = struct {
    server: *MachServer,
    processes: *trace.TraceProcesses,
    mach_words: *[trace.scratch_slots]u32,
    wake: usize,
    area_base: usize = Area.base,
    running: std.atomic.Value(bool) = .init(true),
};

pub fn run(ctx: *Context) void {
    const doorbell: *u32 = @ptrFromInt(TraceMemory.doorbell(ctx.wake));
    while (ctx.running.load(.acquire)) {
        const seen = @atomicLoad(u32, doorbell, .acquire);
        var found = false;
        for (0..Area.count / 64) |word| {
            const bits_word: *u64 = @ptrFromInt(TraceMemory.pending(ctx.wake, word * 64));
            var bits = @atomicRmw(u64, bits_word, .Xchg, 0, .acq_rel);
            while (bits != 0) : (bits &= bits - 1) {
                found = true;
                serve(ctx, word * 64 + @ctz(bits));
            }
        }
        if (!found) _ = linux.futex_4arg(doorbell, .{ .cmd = .WAIT, .private = false }, seen, null);
    }
}

pub fn stop(ctx: *Context) void {
    ctx.running.store(false, .release);
    const doorbell: *u32 = @ptrFromInt(TraceMemory.doorbell(ctx.wake));
    _ = @atomicRmw(u32, doorbell, .Add, 1, .release);
    _ = linux.futex_4arg(doorbell, .{ .cmd = .WAKE, .private = false }, std.math.maxInt(i32), null);
}

fn fullFence() void {
    switch (builtin.cpu.arch) {
        .aarch64 => asm volatile ("dmb ish" ::: .{ .memory = true }),
        .x86_64 => asm volatile ("mfence" ::: .{ .memory = true }),
        else => @compileError("no fence for this architecture"),
    }
}

fn serve(ctx: *Context, id: usize) void {
    ctx.server.lock();
    defer ctx.server.unlock();
    const tid = ctx.server.areaOwner(id) orelse return;
    const address = ctx.area_base + id * Area.size;
    var area: Area.Area = undefined;
    const head = std.mem.asBytes(&area)[0..Area.header_offset];
    if (!guest_memory.readGuest(tid, address, head)) return;
    if (area.request == area.reply) return;
    const result = answer(ctx, tid, &area);
    area.status = if (result != null) .answered else .use_trap;
    area.result = result orelse 0;
    const server_bytes = std.mem.asBytes(&area)[Area.server_offset..Area.header_offset];
    if (!guest_memory.writeGuest(tid, address + Area.server_offset, server_bytes)) return;
    // The reply number must become visible after the status and the result.
    fullFence();
    if (!guest_memory.writeGuest(tid, address + Area.reply_offset, std.mem.asBytes(&area.request))) return;
    const word: *u32 = @ptrFromInt(TraceMemory.replyWord(ctx.wake, id));
    _ = @atomicRmw(u32, word, .Add, 1, .release);
    _ = linux.futex_4arg(word, .{ .cmd = .WAKE, .private = false }, 1, null);
}

fn answer(ctx: *Context, tid: linux.pid_t, area: *const Area.Area) ?i64 {
    if (area.call != .port_trap) return null;
    const state = ctx.processes.getPtr(tid) orelse return null;
    const task_state = ctx.processes.getPtr(state.thread_group orelse tid) orelse return null;
    if (task_state.mach_space == null) return null;
    inline for (.{ 16, 18, 19, 20, 22, 23, 24, 25 }) |ordinal| {
        if (area.number == ordinal) {
            const result = mach_traps.ownTaskPortTrap(tid, state, task_state, trace.machNumber(ordinal), area.args, ctx.processes, ctx.mach_words);
            if (task_state.mach_space.?.clock_slot_stale) {
                task_state.mach_space.?.clock_slot_stale = false;
                syscall_gate.publishClockPort(tid, 0);
            }
            return result;
        }
    }
    return null;
}

test "the server answers an allocate call" {
    const memory = try TraceMemory.init(trace.scratch_slots);
    defer memory.deinit();
    var server = MachServer.init(std.heap.page_allocator);
    defer server.deinit();
    const pid = linux.gettid();
    _ = try server.createTask(pid);
    var processes: trace.TraceProcesses = .empty;
    defer processes.deinit(std.heap.page_allocator);
    try processes.put(std.heap.page_allocator, pid, .{
        .working_directory = try trace_paths.WorkingDirectory.init("/"),
        .mach_space = server.space(pid),
    });
    const id = server.registerThread(pid).?;
    try std.testing.expectEqual(@as(u16, 0), id);
    var area: Area.Area align(4096) = .{};
    var name: u32 = 0;
    area.call = .port_trap;
    area.number = 16;
    area.args = .{ mach.task_port, 1, @intFromPtr(&name), 0, 0, 0 };
    area.request = 1;
    var ctx: Context = .{ .server = &server, .processes = &processes, .mach_words = @ptrFromInt(memory.layout.wake), .wake = memory.layout.wake, .area_base = @intFromPtr(&area) };
    serve(&ctx, id);
    try std.testing.expectEqual(area.request, area.reply);
    try std.testing.expectEqual(Area.Status.answered, area.status);
    try std.testing.expectEqual(@as(i64, 0), area.result);
    try std.testing.expect(name >= mach.local_port_base and name < mach.local_port_limit);
}

test "stop ends the server thread" {
    const memory = try TraceMemory.init(trace.scratch_slots);
    defer memory.deinit();
    var server = MachServer.init(std.testing.allocator);
    defer server.deinit();
    var processes: trace.TraceProcesses = .empty;
    var ctx: Context = .{ .server = &server, .processes = &processes, .mach_words = @ptrFromInt(memory.layout.wake), .wake = memory.layout.wake };
    const thread = try std.Thread.spawn(.{}, run, .{&ctx});
    stop(&ctx);
    thread.join();
}
