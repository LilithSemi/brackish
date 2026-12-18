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
const trace_mach = @import("mach.zig");
const trace_paths = @import("paths.zig");
const syscall_gate = @import("../syscall_gate.zig");

pub const Context = struct {
    server: *MachServer,
    processes: *trace.TraceProcesses,
    mach_words: *[trace.scratch_slots]u32,
    wake: usize,
    area_base: usize = Area.base,
    /// The bootstrap registry when the host keychain is on.
    keychain_bootstrap: ?*const trace_mach.BootstrapRegistry = null,
    /// An eventfd that ends the sleep of the trace loop, -1 for none.
    trace_wake: linux.fd_t = -1,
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

const Reply = struct { status: Area.Status, result: i64, deadline: u64 = 0 };

fn serve(ctx: *Context, id: usize) void {
    ctx.server.lock();
    defer ctx.server.unlock();
    const tid = ctx.server.areaOwner(id) orelse return;
    const address = ctx.area_base + id * Area.size;
    var area: Area.Area = undefined;
    const head = std.mem.asBytes(&area)[0..Area.header_offset];
    if (!guest_memory.readGuest(tid, address, head)) return;
    if (area.request == area.reply) return;
    const reply = answer(ctx, @intCast(id), tid, address, &area);
    area.status = reply.status;
    area.result = reply.result;
    if (reply.status == .wait and !guest_memory.writeGuest(tid, address + Area.deadline_offset, std.mem.asBytes(&reply.deadline))) return;
    const server_bytes = std.mem.asBytes(&area)[Area.server_offset..Area.header_offset];
    if (!guest_memory.writeGuest(tid, address + Area.server_offset, server_bytes)) return;
    // The reply number must become visible after the status, the result and the deadline.
    guest_memory.fullFence();
    if (!guest_memory.writeGuest(tid, address + Area.reply_offset, std.mem.asBytes(&area.request))) return;
    trace_mach.bumpReplyWord(ctx.mach_words, @intCast(id));
}

fn answer(ctx: *Context, id: u16, tid: linux.pid_t, address: usize, area: *const Area.Area) Reply {
    const use_trap: Reply = .{ .status = .use_trap, .result = 0 };
    const state = ctx.processes.getPtr(tid) orelse return use_trap;
    const task_state = ctx.processes.getPtr(state.thread_group orelse tid) orelse return use_trap;
    if (task_state.mach_space == null) return use_trap;
    // A thread that posts a call does not wait in a receive.
    trace_mach.endShimWait(tid, state, task_state);
    const reply: Reply = switch (area.call) {
        .port_trap => if (portTrap(ctx, tid, state, task_state, area)) |result| .{ .status = .answered, .result = result } else use_trap,
        .mach_msg => message: {
            var last: [3]u64 = undefined;
            if (!guest_memory.readGuest(tid, address + Area.data_offset, std.mem.asBytes(&last))) return use_trap;
            const shim: trace_mach.ShimReceive = .{ .area = id, .deadline = last[2] };
            break :message switch (trace_mach.serveMachMessage(tid, state, task_state, area.args ++ last[0..2].*, shim, ctx.processes, ctx.mach_words, ctx.keychain_bootstrap, ctx.trace_wake)) {
                .trap => use_trap,
                .done => |result| .{ .status = .answered, .result = result },
                .wait => |wait| .{ .status = .wait, .result = @intCast(@min(wait.wake, std.math.maxInt(i64))), .deadline = wait.deadline },
            };
        },
        .cancel_wait => .{ .status = .answered, .result = 0 },
        else => use_trap,
    };
    if (task_state.mach_space.?.clock_slot_stale) {
        task_state.mach_space.?.clock_slot_stale = false;
        syscall_gate.publishClockPort(tid, 0);
    }
    return reply;
}

fn portTrap(ctx: *Context, tid: linux.pid_t, state: *trace.TraceState, task_state: *trace.TraceState, area: *const Area.Area) ?isize {
    inline for (.{ 16, 18, 19, 20, 22, 23, 24, 25 }) |ordinal| {
        if (area.number == ordinal)
            return mach_traps.ownTaskPortTrap(tid, state, task_state, trace.machNumber(ordinal), area.args, ctx.processes, ctx.mach_words);
    }
    return null;
}

/// Prepare the area of a thread for a signal handler. The caller holds the server lock.
/// A posted call gets the use_trap answer, so the server writes nothing into the frame of a call
/// that the handler leaves with siglongjmp. A shim wait ends. When the thread is in a call, the
/// area is saved and freed for the handler, and the result goes back at the handler return.
pub fn enterSignalHandler(server: *MachServer, pid: linux.pid_t, state: *trace.TraceState, task_state: *trace.TraceState, words: *[trace.scratch_slots]u32) ?Area.Saved {
    const id = server.areaOf(pid) orelse return null;
    const address = Area.address(id);
    const waited = state.shim_wait != null;
    if (task_state.mach_space != null) trace_mach.endShimWait(pid, state, task_state);
    // A futex wait that restarts after the handler sees a new value and returns.
    defer if (waited) trace_mach.bumpReplyWord(words, id);
    var area: Area.Area = undefined;
    const head = std.mem.asBytes(&area)[0..Area.header_offset];
    if (!guest_memory.readGuest(pid, address, head) or area.busy == 0) return null;
    if (area.request != area.reply) {
        area.status = .use_trap;
        area.result = 0;
        if (!guest_memory.writeGuest(pid, address + Area.server_offset, std.mem.asBytes(&area)[Area.server_offset..Area.header_offset])) return null;
        guest_memory.fullFence();
        area.reply = area.request;
        if (!guest_memory.writeGuest(pid, address + Area.reply_offset, std.mem.asBytes(&area.reply))) return null;
        trace_mach.bumpReplyWord(words, id);
    }
    var saved: Area.Saved = .{ .id = id, .head = head.*, .tail = undefined };
    if (!guest_memory.readGuest(pid, address + Area.abort_offset, &saved.tail)) return null;
    // A receive that waits in the shim then gives MACH_RCV_INTERRUPTED, as a trap receive does.
    if (area.call == .mach_msg) std.mem.writeInt(u32, saved.tail[0..4], 1, .little);
    const free: u32 = 0;
    if (!guest_memory.writeGuest(pid, address + @offsetOf(Area.Area, "busy"), std.mem.asBytes(&free))) return null;
    return saved;
}

/// Put back the area that `enterSignalHandler` saved, when the handler returns.
pub fn leaveSignalHandler(pid: linux.pid_t, state: *trace.TraceState, task_state: *trace.TraceState, saved: Area.Saved) void {
    if (task_state.mach_space != null) trace_mach.endShimWait(pid, state, task_state);
    const address = Area.address(saved.id);
    _ = guest_memory.writeGuest(pid, address, &saved.head);
    _ = guest_memory.writeGuest(pid, address + Area.abort_offset, &saved.tail);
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
    var ctx: Context = .{ .server = &server, .processes = &processes, .mach_words = @ptrFromInt(TraceMemory.machWords(memory.layout.wake)), .wake = memory.layout.wake, .area_base = @intFromPtr(&area) };
    serve(&ctx, id);
    try std.testing.expectEqual(area.request, area.reply);
    try std.testing.expectEqual(Area.Status.answered, area.status);
    try std.testing.expectEqual(@as(i64, 0), area.result);
    try std.testing.expect(name >= mach.local_port_base and name < mach.local_port_limit);
}

test "the server answers a send to an own port and leaves other sends to the trap" {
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
    const name = trace_mach.allocateLocalPort(pid, null, .{ .refs = 1, .queue_limit = 1 }, processes.getPtr(pid).?).?;
    const id = server.registerThread(pid).?;
    var message: [32]u8 align(8) = @splat(0x5a);
    var area: Area.Area align(4096) = .{};
    area.call = .mach_msg;
    area.number = 47;
    // COPY_SEND, a 32 byte message, MACH_SEND_TIMEOUT with a timeout of 0.
    area.args = .{ @intFromPtr(&message), 0x11, 19 | (32 << 32), name, @as(u64, 4141) << 32, 0 };
    var ctx: Context = .{ .server = &server, .processes = &processes, .mach_words = @ptrFromInt(TraceMemory.machWords(memory.layout.wake)), .wake = memory.layout.wake, .area_base = @intFromPtr(&area) };
    const port = server.space(pid).?.local_ports.getPtr(name).?;

    area.request = 1;
    serve(&ctx, id);
    try std.testing.expectEqual(Area.Status.answered, area.status);
    try std.testing.expectEqual(@as(i64, 0), area.result);
    try std.testing.expectEqual(@as(usize, 1), port.message_count);

    area.request = 2;
    serve(&ctx, id);
    try std.testing.expectEqual(Area.Status.answered, area.status);
    try std.testing.expectEqual(@as(i64, 0x10000004), area.result);
    try std.testing.expectEqual(@as(usize, 1), port.message_count);

    // A full queue without a timeout waits, so the trap path must take it.
    area.args[1] = 0x1;
    area.request = 3;
    serve(&ctx, id);
    try std.testing.expectEqual(Area.Status.use_trap, area.status);

    area.args[1] = 0x11;
    area.args[2] |= mach.LocalMessage.complex_bit;
    area.request = 4;
    serve(&ctx, id);
    try std.testing.expectEqual(Area.Status.use_trap, area.status);
    try std.testing.expectEqual(@as(usize, 1), port.message_count);
}

test "the server answers a receive that does not wait" {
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
    const name = trace_mach.allocateLocalPort(pid, null, .{ .refs = 1 }, processes.getPtr(pid).?).?;
    const id = server.registerThread(pid).?;
    var message: [32]u8 align(8) = @splat(0x5a);
    var area: Area.Area align(4096) = .{};
    area.call = .mach_msg;
    area.number = 47;
    area.args = .{ @intFromPtr(&message), 0x1, 19 | (32 << 32), name, @as(u64, 4141) << 32, 0 };
    var ctx: Context = .{ .server = &server, .processes = &processes, .mach_words = @ptrFromInt(TraceMemory.machWords(memory.layout.wake)), .wake = memory.layout.wake, .area_base = @intFromPtr(&area) };
    const port = server.space(pid).?.local_ports.getPtr(name).?;
    area.request = 1;
    serve(&ctx, id);
    try std.testing.expectEqual(@as(i64, 0), area.result);

    // MACH_RCV_MSG with MACH_RCV_TIMEOUT and a timeout of 0.
    var buffer: [64]u8 align(8) = @splat(0);
    area.args = .{ @intFromPtr(&buffer), 0x102, 0, 0, 0, @as(u64, name) << 32 };
    std.mem.writeInt(u64, area.data[0..8], buffer.len, .little);
    std.mem.writeInt(u64, area.data[8..16], 0, .little);
    area.request = 2;
    serve(&ctx, id);
    try std.testing.expectEqual(Area.Status.answered, area.status);
    try std.testing.expectEqual(@as(i64, 0), area.result);
    try std.testing.expectEqual(@as(u32, 32), std.mem.readInt(u32, buffer[4..8], .little));
    try std.testing.expectEqual(name, std.mem.readInt(u32, buffer[12..16], .little));
    try std.testing.expectEqual(@as(u32, 4141), std.mem.readInt(u32, buffer[20..24], .little));
    try std.testing.expectEqualSlices(u8, message[24..32], buffer[24..32]);
    try std.testing.expectEqual(@as(usize, 0), port.message_count);

    area.request = 3;
    serve(&ctx, id);
    try std.testing.expectEqual(Area.Status.answered, area.status);
    try std.testing.expectEqual(@as(i64, mach.receive_timed_out), area.result);
}

test "a receive that must wait gets a wait answer and a send wakes it" {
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
    const state = processes.getPtr(pid).?;
    const name = trace_mach.allocateLocalPort(pid, null, .{ .refs = 1 }, state).?;
    const id = server.registerThread(pid).?;
    var area: Area.Area align(4096) = .{};
    var ctx: Context = .{ .server = &server, .processes = &processes, .mach_words = @ptrFromInt(TraceMemory.machWords(memory.layout.wake)), .wake = memory.layout.wake, .area_base = @intFromPtr(&area) };
    const word: *u32 = @ptrFromInt(TraceMemory.replyWord(memory.layout.wake, id));

    // MACH_RCV_MSG without a timeout on an empty port.
    var buffer: [64]u8 align(8) = @splat(0);
    area.call = .mach_msg;
    area.number = 47;
    area.args = .{ @intFromPtr(&buffer), 0x2, 0, 0, 0, @as(u64, name) << 32 };
    std.mem.writeInt(u64, area.data[0..8], buffer.len, .little);
    area.request = 1;
    serve(&ctx, id);
    try std.testing.expectEqual(Area.Status.wait, area.status);
    try std.testing.expectEqual(@as(i64, std.math.maxInt(i64)), area.result);
    const deadline = std.mem.readInt(u64, area.data[24..32], .little);
    try std.testing.expectEqual(@as(u64, std.math.maxInt(u64)), deadline);
    try std.testing.expectEqual(@as(u32, 1), word.*);
    try std.testing.expectEqual(@as(?trace.ShimWait, .{ .name = name, .area = id }), state.shim_wait);
    try std.testing.expectEqual(@as(usize, 1), server.space(pid).?.mach_receivers.items.len);

    // A send through the shared send path changes the reply word of the waiting thread.
    var message: [32]u8 align(8) = @splat(0x5a);
    const send_args: [8]usize = .{ @intFromPtr(&message), 0x11, 19 | (32 << 32), name, @as(u64, 4141) << 32, 0, 0, 0 };
    const sent = trace_mach.serveMachMessage(pid, state, state, send_args, .{ .area = id, .deadline = 0 }, &processes, ctx.mach_words, null, -1);
    try std.testing.expectEqual(trace_mach.Served{ .done = 0 }, sent);
    try std.testing.expectEqual(@as(u32, 2), word.*);

    // The shim posts again with the deadline and gets the message.
    std.mem.writeInt(u64, area.data[16..24], deadline, .little);
    area.request = 2;
    serve(&ctx, id);
    try std.testing.expectEqual(Area.Status.answered, area.status);
    try std.testing.expectEqual(@as(i64, 0), area.result);
    try std.testing.expectEqual(@as(u32, 4141), std.mem.readInt(u32, buffer[20..24], .little));
    try std.testing.expectEqual(@as(?trace.ShimWait, null), state.shim_wait);
    try std.testing.expectEqual(@as(usize, 0), server.space(pid).?.mach_receivers.items.len);

    // A deadline that has passed gives MACH_RCV_TIMED_OUT.
    area.args[1] = 0x102;
    std.mem.writeInt(u64, area.data[16..24], 1, .little);
    area.request = 3;
    serve(&ctx, id);
    try std.testing.expectEqual(Area.Status.answered, area.status);
    try std.testing.expectEqual(@as(i64, mach.receive_timed_out), area.result);

    // A cancel ends a wait.
    area.args[1] = 0x2;
    std.mem.writeInt(u64, area.data[16..24], 0, .little);
    area.request = 4;
    serve(&ctx, id);
    try std.testing.expectEqual(Area.Status.wait, area.status);
    area.call = .cancel_wait;
    area.request = 5;
    serve(&ctx, id);
    try std.testing.expectEqual(Area.Status.answered, area.status);
    try std.testing.expectEqual(@as(?trace.ShimWait, null), state.shim_wait);
    try std.testing.expectEqual(@as(usize, 0), server.space(pid).?.mach_receivers.items.len);
}

test "stop ends the server thread" {
    const memory = try TraceMemory.init(trace.scratch_slots);
    defer memory.deinit();
    var server = MachServer.init(std.testing.allocator);
    defer server.deinit();
    var processes: trace.TraceProcesses = .empty;
    var ctx: Context = .{ .server = &server, .processes = &processes, .mach_words = @ptrFromInt(TraceMemory.machWords(memory.layout.wake)), .wake = memory.layout.wake };
    const thread = try std.Thread.spawn(.{}, run, .{&ctx});
    stop(&ctx);
    thread.join();
}
