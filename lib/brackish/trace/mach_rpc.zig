//! A tracer thread that answers Mach calls that guest threads post in their request areas.
const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const trace = @import("../trace.zig");
const Area = @import("../mach_server/Area.zig");
const MachServer = @import("../mach_server/MachServer.zig");
const TraceMemory = @import("../TraceMemory.zig");
const guest_memory = @import("guest_memory.zig");

pub const Context = struct {
    server: *MachServer,
    processes: *trace.TraceProcesses,
    mach_words: *[trace.scratch_slots]u32,
    wake: usize,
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
    var area: Area.Area = undefined;
    const head = std.mem.asBytes(&area)[0..Area.header_offset];
    if (!guest_memory.readGuest(tid, Area.address(id), head)) return;
    if (area.request == area.reply) return;
    const result = answer(ctx, tid, &area);
    area.status = if (result != null) .answered else .use_trap;
    area.result = result orelse 0;
    const server_bytes = std.mem.asBytes(&area)[Area.server_offset..Area.header_offset];
    if (!guest_memory.writeGuest(tid, Area.address(id) + Area.server_offset, server_bytes)) return;
    // The reply number must become visible after the status and the result.
    fullFence();
    if (!guest_memory.writeGuest(tid, Area.address(id) + Area.reply_offset, std.mem.asBytes(&area.request))) return;
    const word: *u32 = @ptrFromInt(TraceMemory.replyWord(ctx.wake, id));
    _ = @atomicRmw(u32, word, .Add, 1, .release);
    _ = linux.futex_4arg(word, .{ .cmd = .WAKE, .private = false }, 1, null);
}

fn answer(ctx: *Context, tid: linux.pid_t, area: *const Area.Area) ?i64 {
    _ = ctx;
    _ = tid;
    _ = area;
    return null;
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
