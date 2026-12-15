//! Answer Mach messages sent to the task and thread ports of other guest processes.
//! The state comes from /proc. A task port of another process is task_read_prefix plus its pid.

const std = @import("std");
const linux = std.os.linux;
const mach = @import("../mach.zig");
const guest_process = @import("../process.zig");
const trace = @import("../trace.zig");
const trace_guest_memory = @import("guest_memory.zig");

const readGuest = trace_guest_memory.readGuest;
const writeGuest = trace_guest_memory.writeGuest;
const TraceProcesses = trace.TraceProcesses;
const TraceState = trace.TraceState;

pub const processor_set_name_port: u32 = mach.processor_set_port;
pub const processor_set_control_port: u32 = 0x713;
pub const thread_name_prefix: u32 = 0x80000000;

const host_processor_sets_id = 419;
const host_processor_set_priv_id = 420;
const processor_set_tasks_id = 4005;
const processor_set_threads_id = 4006;
const processor_set_tasks_flavor_id = 4010;
const task_threads_id = 3402;
const task_info_id = 3405;
const thread_info_id = 3612;
const vm_region_recurse_id = 4815;
const vm_region_id = 4816;
const vm_read_id = 4804;
const vm_write_id = 4806;
const vm_read_overwrite_id = 4808;

const max_names = 4096;
const max_read = 64 * 1024 * 1024;
const kern_invalid_address = 1;
const kern_protection_failure = 2;
const kern_invalid_argument = 4;
const kern_resource_shortage = 6;
const kern_no_space = 8;
const kern_invalid_task = 16;

pub const Context = struct {
    pid: linux.pid_t,
    session: linux.pid_t,
    state: *TraceState,
    processes: *TraceProcesses,
    destination: u32,
    id: u32,
    address: usize,
    sent_size: usize,
    receive_size: u32,
};

const Stat = struct {
    state: u8,
    minor_faults: u64,
    major_faults: u64,
    user_ticks: u64,
    system_ticks: u64,
    nice: i64,
    start_ticks: u64,
    virtual_bytes: u64,
    resident_pages: u64,
};

pub fn isTaskName(name: u32) bool {
    return name & 0xc0000000 == mach.task_read_prefix;
}

pub fn taskPid(name: u32) linux.pid_t {
    return @intCast(name & ~mach.task_read_prefix);
}

fn isThreadName(name: u32) bool {
    return name & 0xf0000000 == thread_name_prefix;
}

/// Return the Mach result for a message this file handles, or null for any other message.
pub fn message(ctx: Context) ?isize {
    const id = ctx.id;
    if (ctx.destination == mach.host_port and (id == host_processor_sets_id or id == host_processor_set_priv_id))
        return hostMessage(ctx);
    if ((ctx.destination == processor_set_name_port or ctx.destination == processor_set_control_port) and
        (id == processor_set_tasks_id or id == processor_set_tasks_flavor_id or id == processor_set_threads_id))
        return processorSetMessage(ctx);
    if (isTaskName(ctx.destination)) return taskMessage(ctx);
    if (id == thread_info_id) {
        if (isThreadName(ctx.destination)) return threadInfo(ctx, @intCast(ctx.destination & ~thread_name_prefix), false);
        if (ownThread(ctx)) |tid| return threadInfo(ctx, tid, tid == ctx.pid);
    }
    return null;
}

fn ownThread(ctx: Context) ?linux.pid_t {
    if (ctx.destination == mach.thread_port or ctx.destination == ctx.state.thread_port_name) return ctx.pid;
    const group = ctx.state.thread_group orelse ctx.pid;
    var threads = ctx.processes.iterator();
    while (threads.next()) |entry| {
        const thread = entry.value_ptr;
        if (thread.thread_port_name != ctx.destination) continue;
        if ((thread.thread_group orelse entry.key_ptr.*) == group) return entry.key_ptr.*;
    }
    return null;
}

fn readFile(path: [:0]const u8, buffer: []u8) ?[]const u8 {
    const fd = linux.openat(linux.AT.FDCWD, path.ptr, .{ .CLOEXEC = true }, 0);
    if (linux.errno(fd) != .SUCCESS) return null;
    defer _ = linux.close(@intCast(fd));
    const length = linux.read(@intCast(fd), buffer.ptr, buffer.len);
    if (linux.errno(length) != .SUCCESS) return null;
    return buffer[0..length];
}

fn readStat(pid: linux.pid_t) ?Stat {
    var path: [48]u8 = undefined;
    var buffer: [2048]u8 = undefined;
    const name = std.fmt.bufPrintSentinel(&path, "/proc/{d}/stat", .{pid}, 0) catch unreachable;
    const text = readFile(name, &buffer) orelse return null;
    const start = std.mem.indexOfScalar(u8, text, '(') orelse return null;
    const end = std.mem.lastIndexOfScalar(u8, text, ')') orelse return null;
    if (end <= start or !std.mem.startsWith(u8, text[start + 1 .. end], guest_process.name_prefix)) return null;
    var fields = std.mem.tokenizeScalar(u8, text[end + 1 ..], ' ');
    var values: [22]u64 = @splat(0);
    var nice: i64 = 0;
    const state = (fields.next() orelse return null)[0];
    for (1..22) |index| {
        const field = fields.next() orelse return null;
        if (index == 16) nice = std.fmt.parseInt(i64, field, 10) catch return null;
        values[index] = std.fmt.parseInt(u64, field, 10) catch 0;
    }
    return .{
        .state = state,
        .minor_faults = values[7],
        .major_faults = values[9],
        .user_ticks = values[11],
        .system_ticks = values[12],
        .nice = nice,
        .start_ticks = values[19],
        .virtual_bytes = values[20],
        .resident_pages = values[21],
    };
}

fn ticksPerSecond() u64 {
    const ticks = linux.getauxval(std.elf.AT.CLKTCK);
    return if (ticks == 0) 100 else ticks;
}

fn timeValue(words: []u32, ticks: u64) void {
    const per_second = ticksPerSecond();
    words[0] = @truncate(ticks / per_second);
    words[1] = @intCast((ticks % per_second) * std.time.us_per_s / per_second);
}

fn putU64(words: []u32, value: u64) void {
    words[0] = @truncate(value);
    words[1] = @truncate(value >> 32);
}

fn contextSwitches(pid: linux.pid_t) u32 {
    var path: [48]u8 = undefined;
    var buffer: [2048]u8 = undefined;
    const name = std.fmt.bufPrintSentinel(&path, "/proc/{d}/status", .{pid}, 0) catch unreachable;
    const text = readFile(name, &buffer) orelse return 0;
    var total: u64 = 0;
    inline for (.{ "voluntary_ctxt_switches:", "nonvoluntary_ctxt_switches:" }) |key| {
        if (std.mem.indexOf(u8, text, key)) |at| {
            const rest = std.mem.trimStart(u8, text[at + key.len ..], " \t");
            const stop = std.mem.indexOfScalar(u8, rest, '\n') orelse rest.len;
            total += std.fmt.parseInt(u64, rest[0..stop], 10) catch 0;
        }
    }
    return @truncate(total);
}

fn reply(ctx: Context, bytes: []const u8) isize {
    if (bytes.len > ctx.receive_size) return mach.receive_too_large;
    return if (writeGuest(ctx.pid, ctx.address, bytes)) 0 else mach.invalid_data;
}

fn status(ctx: Context, id: u32, code: u32) isize {
    var buffer: [96]u8 = undefined;
    return reply(ctx, mach.vmReply(id, null, null, code, &buffer));
}

fn infoReply(ctx: Context, words: []const u32, buffer: *[256]u8) isize {
    const size = 40 + words.len * 4;
    const bytes = mach.migReply(ctx.id, size, false, buffer);
    buffer[28] = 1;
    std.mem.writeInt(u32, buffer[36..40], @intCast(words.len), .little);
    for (words, 0..) |word, index| std.mem.writeInt(u32, buffer[40 + index * 4 ..][0..4], word, .little);
    return reply(ctx, bytes);
}

fn taskMessage(ctx: Context) ?isize {
    const target = taskPid(ctx.destination);
    switch (ctx.id) {
        task_info_id, task_threads_id, vm_region_id, vm_region_recurse_id, vm_read_id, vm_write_id, vm_read_overwrite_id => {},
        else => return null,
    }
    if (!knownTask(ctx.processes, target)) return mach.invalid_destination;
    return switch (ctx.id) {
        task_info_id => taskInfo(ctx, target),
        task_threads_id => taskThreads(ctx, target),
        vm_region_id => vmRegion(ctx, target),
        vm_region_recurse_id => vmRegionRecurse(ctx, target),
        vm_read_id => vmRead(ctx, target),
        vm_read_overwrite_id => vmReadOverwrite(ctx, target),
        else => vmWrite(ctx, target),
    };
}

fn taskInfo(ctx: Context, target: linux.pid_t) isize {
    var request: [40]u8 = undefined;
    if (ctx.sent_size != request.len or !readGuest(ctx.pid, ctx.address, &request)) return mach.invalid_data;
    const flavor = std.mem.readInt(u32, request[32..36], .little);
    const count = std.mem.readInt(u32, request[36..40], .little);
    const stat = readStat(target) orelse return status(ctx, task_info_id, kern_invalid_task);
    const page = std.heap.pageSize();
    const resident = residentBytes(target) orelse stat.resident_pages * page;
    var words: [40]u32 = @splat(0);
    var length: usize = undefined;
    switch (flavor) {
        5, 18 => { // TASK_BASIC_INFO_64
            words[0] = @intFromBool(stat.state == 'T');
            putU64(words[1..3], stat.virtual_bytes);
            putU64(words[3..5], resident);
            timeValue(words[5..7], stat.user_ticks);
            timeValue(words[7..9], stat.system_ticks);
            words[9] = 1;
            length = 10;
        },
        20 => { // MACH_TASK_BASIC_INFO
            putU64(words[0..2], stat.virtual_bytes);
            putU64(words[2..4], resident);
            putU64(words[4..6], resident);
            timeValue(words[6..8], stat.user_ticks);
            timeValue(words[8..10], stat.system_ticks);
            words[10] = 1;
            words[11] = @intFromBool(stat.state == 'T');
            length = 12;
        },
        3 => { // TASK_THREAD_TIMES_INFO
            timeValue(words[0..2], stat.user_ticks);
            timeValue(words[2..4], stat.system_ticks);
            length = 4;
        },
        2 => { // TASK_EVENTS_INFO
            words[0] = @truncate(stat.minor_faults + stat.major_faults);
            words[1] = @truncate(stat.major_faults);
            words[7] = contextSwitches(target);
            length = 8;
        },
        10 => { // TASK_SCHED_TIMESHARE_INFO
            words[0] = 63;
            words[1] = 31;
            words[2] = @bitCast(@as(i32, @intCast(31 - @divTrunc(stat.nice, 2))));
            length = 5;
        },
        22, 23 => { // TASK_VM_INFO
            putU64(words[0..2], stat.virtual_bytes);
            words[3] = @intCast(page);
            putU64(words[4..6], resident);
            putU64(words[6..8], resident);
            putU64(words[12..14], resident);
            putU64(words[36..38], resident);
            length = 38;
        },
        else => return status(ctx, task_info_id, kern_invalid_argument),
    }
    if (count < length) {
        if (flavor != 22 and flavor != 23) return status(ctx, task_info_id, kern_no_space);
        length = count;
    }
    var buffer: [256]u8 = undefined;
    return infoReply(ctx, words[0..length], &buffer);
}

fn threadIds(pid: linux.pid_t, output: []linux.pid_t) usize {
    var path: [48]u8 = undefined;
    const name = std.fmt.bufPrintSentinel(&path, "/proc/{d}/task", .{pid}, 0) catch unreachable;
    const fd = linux.openat(linux.AT.FDCWD, name.ptr, .{ .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(fd) != .SUCCESS) return 0;
    defer _ = linux.close(@intCast(fd));
    var buffer: [4096]u8 align(8) = undefined;
    var count: usize = 0;
    while (true) {
        const length = linux.getdents64(@intCast(fd), &buffer, buffer.len);
        if (linux.errno(length) != .SUCCESS or length == 0) break;
        var offset: usize = 0;
        while (offset < length) {
            const entry: *align(1) linux.dirent64 = @ptrCast(&buffer[offset]);
            offset += entry.reclen;
            const entry_name = std.mem.sliceTo(@as([*:0]const u8, @ptrCast(&entry.name)), 0);
            const tid = std.fmt.parseInt(linux.pid_t, entry_name, 10) catch continue;
            if (count == output.len) return count;
            output[count] = tid;
            count += 1;
        }
    }
    return count;
}

/// Hand the guest an out-of-line array of names. The tracer maps the array at syscall exit.
fn outOfLineNames(ctx: Context, id: u32, names: []const u32) isize {
    const allocator = std.heap.page_allocator;
    var buffer: [96]u8 = undefined;
    const bytes = mach.outOfLinePortsReply(id, @intCast(names.len), &buffer);
    if (bytes.len > ctx.receive_size) return mach.receive_too_large;
    const copy = allocator.dupe(u32, if (names.len == 0) &.{0} else names) catch return status(ctx, id, kern_resource_shortage);
    if (!writeGuest(ctx.pid, ctx.address, bytes)) {
        allocator.free(copy);
        return mach.invalid_data;
    }
    if (ctx.state.mach_port_set_members) |old| allocator.free(old);
    ctx.state.mach_port_set_members = copy;
    ctx.state.mach_out_of_line = .port_set_members;
    return 0;
}

fn taskThreads(ctx: Context, target: linux.pid_t) isize {
    var tids: [max_names]linux.pid_t = undefined;
    var names: [max_names]u32 = undefined;
    const count = threadIds(target, &tids);
    if (count == 0) return status(ctx, task_threads_id, kern_invalid_task);
    for (tids[0..count], names[0..count]) |tid, *name| name.* = thread_name_prefix | @as(u32, @intCast(tid));
    return outOfLineNames(ctx, task_threads_id, names[0..count]);
}

fn runState(code: u8) u32 {
    return switch (code) {
        'R' => 1, // TH_STATE_RUNNING
        'T', 't' => 2, // TH_STATE_STOPPED
        'D' => 4, // TH_STATE_UNINTERRUPTIBLE
        'Z', 'X' => 5, // TH_STATE_HALTED
        else => 3, // TH_STATE_WAITING
    };
}

fn threadInfo(ctx: Context, tid: linux.pid_t, running: bool) isize {
    var request: [40]u8 = undefined;
    if (ctx.sent_size != request.len or !readGuest(ctx.pid, ctx.address, &request)) return mach.invalid_data;
    const flavor = std.mem.readInt(u32, request[32..36], .little);
    const count = std.mem.readInt(u32, request[36..40], .little);
    const stat = readStat(tid) orelse return status(ctx, thread_info_id, kern_invalid_argument);
    var words: [16]u32 = @splat(0);
    var length: usize = undefined;
    switch (flavor) {
        3 => { // THREAD_BASIC_INFO
            timeValue(words[0..2], stat.user_ticks);
            timeValue(words[2..4], stat.system_ticks);
            const per_second = ticksPerSecond();
            var uptime: linux.timespec = undefined;
            _ = linux.clock_gettime(.BOOTTIME, &uptime);
            const now = @as(u64, @intCast(uptime.sec)) * per_second;
            const age = if (now > stat.start_ticks) now - stat.start_ticks else 1;
            words[4] = @intCast(@min(1000, (stat.user_ticks + stat.system_ticks) * 1000 / @max(age, 1)));
            words[5] = 1;
            words[6] = if (running) 1 else runState(stat.state);
            words[8] = @intFromBool(stat.state == 'T');
            length = 10;
        },
        10 => { // THREAD_SCHED_TIMESHARE_INFO
            words[0] = 63;
            words[1] = 31;
            words[2] = @bitCast(@as(i32, @intCast(31 - @divTrunc(stat.nice, 2))));
            length = 5;
        },
        4 => { // THREAD_IDENTIFIER_INFO
            putU64(words[0..2], @intCast(tid));
            length = 6;
        },
        else => return status(ctx, thread_info_id, kern_invalid_argument),
    }
    if (count < length) return status(ctx, thread_info_id, kern_no_space);
    var buffer: [256]u8 = undefined;
    return infoReply(ctx, words[0..length], &buffer);
}

fn shareMode(region: guest_process.Mapping) u32 {
    if (region.shared) return 4; // SM_SHARED
    if (region.private_resident_kib + region.shared_resident_kib == 0) return 3; // SM_EMPTY
    return if (region.shared_resident_kib != 0) 1 else 2; // SM_COW, SM_PRIVATE
}

fn pages(kib: u64) u32 {
    return @intCast(@min(kib * 1024 / std.heap.pageSize(), std.math.maxInt(u32)));
}

fn vmRegion(ctx: Context, target: linux.pid_t) isize {
    var request: [48]u8 = undefined;
    if (ctx.sent_size != request.len or !readGuest(ctx.pid, ctx.address, &request)) return mach.invalid_data;
    const cursor = std.mem.readInt(u64, request[32..40], .little);
    const flavor = std.mem.readInt(u32, request[40..44], .little);
    const count = std.mem.readInt(u32, request[44..48], .little);
    const region = (if (flavor == 9)
        guest_process.nextMappingBasic(target, cursor)
    else
        guest_process.nextMapping(target, cursor)) orelse return status(ctx, vm_region_id, kern_invalid_address);
    var words: [10]u32 = @splat(0);
    var length: usize = undefined;
    switch (flavor) {
        9 => { // VM_REGION_BASIC_INFO_64
            words[0] = region.protection;
            words[1] = region.max_protection;
            words[2] = if (region.shared) 0 else 1;
            words[3] = @intFromBool(region.shared);
            putU64(words[5..7], region.offset);
            length = 9;
        },
        12 => { // VM_REGION_TOP_INFO
            words[0] = @truncate(region.start >> 12);
            words[1] = 1;
            words[2] = pages(region.private_resident_kib);
            words[3] = pages(region.shared_resident_kib);
            words[4] = shareMode(region);
            length = 5;
        },
        10 => { // VM_REGION_EXTENDED_INFO
            words[0] = region.protection;
            words[2] = pages(region.private_resident_kib + region.shared_resident_kib);
            words[6] = 1;
            words[7] = shareMode(region) << 16;
            length = 10;
        },
        else => return status(ctx, vm_region_id, kern_invalid_argument),
    }
    if (count < length) return status(ctx, vm_region_id, kern_invalid_argument);
    var buffer: [128]u8 = undefined;
    const size = 68 + length * 4;
    const bytes = mach.migReply(vm_region_id, size, true, &buffer);
    std.mem.writeInt(u32, buffer[24..28], 1, .little);
    buffer[38] = 17;
    buffer[44] = 1;
    std.mem.writeInt(u64, buffer[48..56], region.start, .little);
    std.mem.writeInt(u64, buffer[56..64], region.end - region.start, .little);
    std.mem.writeInt(u32, buffer[64..68], @intCast(length), .little);
    for (words[0..length], 0..) |word, index| std.mem.writeInt(u32, buffer[68 + index * 4 ..][0..4], word, .little);
    return reply(ctx, bytes);
}

fn vmRegionRecurse(ctx: Context, target: linux.pid_t) isize {
    var request: [48]u8 = undefined;
    if (ctx.sent_size != request.len or !readGuest(ctx.pid, ctx.address, &request)) return mach.invalid_data;
    const cursor = std.mem.readInt(u64, request[32..40], .little);
    const count = std.mem.readInt(u32, request[44..48], .little);
    const region = guest_process.nextMapping(target, cursor) orelse return status(ctx, vm_region_recurse_id, kern_invalid_address);
    var words: [19]u32 = @splat(0);
    words[0] = region.protection;
    words[1] = region.max_protection;
    words[2] = if (region.shared) 0 else 1;
    putU64(words[3..5], region.offset);
    words[6] = pages(region.private_resident_kib + region.shared_resident_kib);
    words[10] = 1;
    words[11] = shareMode(region) << 24;
    words[14] = @truncate(region.start >> 12);
    var length: usize = 19;
    if (count < length) {
        if (count < 16) return status(ctx, vm_region_recurse_id, kern_invalid_argument);
        length = count;
    }
    var buffer: [160]u8 = undefined;
    const size = 60 + length * 4;
    const bytes = mach.migReply(vm_region_recurse_id, size, false, &buffer);
    buffer[28] = 1;
    std.mem.writeInt(u64, buffer[36..44], region.start, .little);
    std.mem.writeInt(u64, buffer[44..52], region.end - region.start, .little);
    std.mem.writeInt(u32, buffer[52..56], 0, .little);
    std.mem.writeInt(u32, buffer[56..60], @intCast(length), .little);
    for (words[0..length], 0..) |word, index| std.mem.writeInt(u32, buffer[60 + index * 4 ..][0..4], word, .little);
    return reply(ctx, bytes);
}

fn copyFrom(target: linux.pid_t, address: u64, bytes: []u8) u32 {
    var done: usize = 0;
    while (done < bytes.len) {
        const chunk = @min(bytes.len - done, 1 << 20);
        const local: std.posix.iovec = .{ .base = bytes[done..].ptr, .len = chunk };
        const remote: std.posix.iovec_const = .{ .base = @ptrFromInt(address + done), .len = chunk };
        const moved = linux.process_vm_readv(target, &.{local}, &.{remote}, 0);
        switch (linux.errno(moved)) {
            .SUCCESS => if (moved == 0) return kern_invalid_address,
            .PERM, .ACCES => return kern_protection_failure,
            else => return kern_invalid_address,
        }
        done += moved;
    }
    return 0;
}

fn vmRead(ctx: Context, target: linux.pid_t) isize {
    var request: [48]u8 = undefined;
    if (ctx.sent_size != request.len or !readGuest(ctx.pid, ctx.address, &request)) return mach.invalid_data;
    const address = std.mem.readInt(u64, request[32..40], .little);
    const size = std.mem.readInt(u64, request[40..48], .little);
    if (size == 0 or size > max_read or address +% size < address) return status(ctx, vm_read_id, kern_invalid_argument);
    const allocator = std.heap.page_allocator;
    const words = allocator.alloc(u32, std.math.divCeil(usize, size, 4) catch unreachable) catch
        return status(ctx, vm_read_id, kern_resource_shortage);
    const bytes = std.mem.sliceAsBytes(words);
    @memset(bytes, 0);
    const failure = copyFrom(target, address, bytes[0..size]);
    if (failure != 0) {
        allocator.free(words);
        return status(ctx, vm_read_id, failure);
    }
    var buffer: [96]u8 = undefined;
    const message_bytes = mach.migReply(vm_read_id, 56, true, &buffer);
    std.mem.writeInt(u32, buffer[24..28], 1, .little);
    buffer[36] = 1; // deallocate
    buffer[37] = 1; // MACH_MSG_VIRTUAL_COPY
    buffer[39] = 1; // MACH_MSG_OOL_DESCRIPTOR
    std.mem.writeInt(u32, buffer[40..44], @intCast(size), .little);
    buffer[48] = 1;
    std.mem.writeInt(u32, buffer[52..56], @intCast(size), .little);
    if (message_bytes.len > ctx.receive_size) {
        allocator.free(words);
        return mach.receive_too_large;
    }
    if (!writeGuest(ctx.pid, ctx.address, message_bytes)) {
        allocator.free(words);
        return mach.invalid_data;
    }
    if (ctx.state.mach_port_set_members) |old| allocator.free(old);
    ctx.state.mach_port_set_members = words;
    ctx.state.mach_out_of_line = .port_set_members;
    return 0;
}

fn vmReadOverwrite(ctx: Context, target: linux.pid_t) isize {
    var request: [56]u8 = undefined;
    if (ctx.sent_size != request.len or !readGuest(ctx.pid, ctx.address, &request)) return mach.invalid_data;
    const address = std.mem.readInt(u64, request[32..40], .little);
    const size = std.mem.readInt(u64, request[40..48], .little);
    const destination = std.mem.readInt(u64, request[48..56], .little);
    if (size == 0 or size > max_read) return status(ctx, vm_read_overwrite_id, kern_invalid_argument);
    var chunk: [4096]u8 = undefined;
    var done: u64 = 0;
    while (done < size) {
        const length: usize = @intCast(@min(chunk.len, size - done));
        const failure = copyFrom(target, address + done, chunk[0..length]);
        if (failure != 0) return status(ctx, vm_read_overwrite_id, failure);
        if (!writeGuest(ctx.pid, destination + done, chunk[0..length])) return status(ctx, vm_read_overwrite_id, kern_invalid_address);
        done += length;
    }
    var buffer: [96]u8 = undefined;
    return reply(ctx, mach.vmReply(vm_read_overwrite_id, size, null, 0, &buffer));
}

fn vmWrite(ctx: Context, target: linux.pid_t) isize {
    var request: [64]u8 = undefined;
    if (ctx.sent_size != request.len or !readGuest(ctx.pid, ctx.address, &request)) return mach.invalid_data;
    const source = std.mem.readInt(u64, request[28..36], .little);
    const size = std.mem.readInt(u32, request[40..44], .little);
    const address = std.mem.readInt(u64, request[52..60], .little);
    if (size == 0 or size > max_read) return status(ctx, vm_write_id, kern_invalid_argument);
    var chunk: [4096]u8 = undefined;
    var done: usize = 0;
    while (done < size) {
        const length = @min(chunk.len, size - done);
        if (!readGuest(ctx.pid, source + done, chunk[0..length])) return status(ctx, vm_write_id, kern_invalid_address);
        const local: std.posix.iovec_const = .{ .base = &chunk, .len = length };
        const remote: std.posix.iovec_const = .{ .base = @ptrFromInt(address + done), .len = length };
        const moved = linux.process_vm_writev(target, &.{local}, &.{remote}, 0);
        if (linux.errno(moved) != .SUCCESS or moved != length) return status(ctx, vm_write_id, kern_invalid_address);
        done += length;
    }
    return status(ctx, vm_write_id, 0);
}

fn hostMessage(ctx: Context) isize {
    if (ctx.id == host_processor_sets_id) {
        if (ctx.sent_size != 24) return mach.invalid_data;
        return outOfLineNames(ctx, ctx.id, &.{processor_set_name_port});
    }
    var buffer: [96]u8 = undefined;
    return reply(ctx, mach.portReply(ctx.id, processor_set_control_port, &buffer));
}

fn residentBytes(pid: linux.pid_t) ?u64 {
    var path: [48]u8 = undefined;
    var buffer: [1024]u8 = undefined;
    const name = std.fmt.bufPrintSentinel(&path, "/proc/{d}/smaps_rollup", .{pid}, 0) catch unreachable;
    const text = readFile(name, &buffer) orelse return null;
    const at = std.mem.indexOf(u8, text, "\nRss:") orelse return null;
    var fields = std.mem.tokenizeAny(u8, text[at + 5 ..], " \tk\n");
    return (std.fmt.parseInt(u64, fields.next() orelse return null, 10) catch return null) * 1024;
}

fn processorSetMessage(ctx: Context) isize {
    var names: [max_names]u32 = undefined;
    var length: usize = 0;
    const own = ctx.state.thread_group orelse ctx.pid;
    var tasks = ctx.processes.iterator();
    while (tasks.next()) |entry| {
        const task = entry.value_ptr;
        if (task.thread_group != null or task.host_exec) continue;
        const host = entry.key_ptr.*;
        if (ctx.id == processor_set_threads_id) {
            var tids: [512]linux.pid_t = undefined;
            for (tids[0..threadIds(host, &tids)]) |tid| {
                if (length == names.len) break;
                names[length] = thread_name_prefix | @as(u32, @intCast(tid));
                length += 1;
            }
        } else {
            if (length == names.len) break;
            names[length] = if (host == own) mach.task_port else mach.task_read_prefix | @as(u32, @intCast(host));
            length += 1;
        }
    }
    return outOfLineNames(ctx, ctx.id, names[0..length]);
}

pub fn liveTask(processes: *const TraceProcesses, pid: linux.pid_t) bool {
    const task = processes.getPtr(pid) orelse return false;
    return task.thread_group == null and task.exit_status == null and !task.host_exec;
}

/// A task of the tracer's table, or a child of one that has exited and is not yet waited for.
pub fn knownTask(processes: *const TraceProcesses, pid: linux.pid_t) bool {
    if (processes.getPtr(pid)) |task| return task.thread_group == null and !task.host_exec;
    return zombieParent(processes, pid) != null;
}

fn zombieParent(processes: *const TraceProcesses, pid: linux.pid_t) ?linux.pid_t {
    var path: [48]u8 = undefined;
    var buffer: [1024]u8 = undefined;
    const name = std.fmt.bufPrintSentinel(&path, "/proc/{d}/stat", .{pid}, 0) catch unreachable;
    const text = readFile(name, &buffer) orelse return null;
    const start = std.mem.indexOfScalar(u8, text, '(') orelse return null;
    const end = std.mem.lastIndexOfScalar(u8, text, ')') orelse return null;
    if (!std.mem.startsWith(u8, text[start + 1 .. end], guest_process.name_prefix)) return null;
    var fields = std.mem.tokenizeScalar(u8, text[end + 1 ..], ' ');
    if ((fields.next() orelse return null)[0] != 'Z') return null;
    const parent = std.fmt.parseInt(linux.pid_t, fields.next() orelse return null, 10) catch return null;
    return if (processes.contains(parent)) parent else null;
}

/// Find the host pid of an exited child that is not yet waited for, by its pid in the guest namespace.
pub fn zombieHostPid(processes: *const TraceProcesses, guest_pid: u32) ?linux.pid_t {
    var tasks = processes.iterator();
    while (tasks.next()) |entry| {
        if (entry.value_ptr.thread_group != null) continue;
        var path: [64]u8 = undefined;
        var buffer: [1024]u8 = undefined;
        const children_path = std.fmt.bufPrintSentinel(&path, "/proc/{d}/task/{d}/children", .{ entry.key_ptr.*, entry.key_ptr.* }, 0) catch unreachable;
        const children = readFile(children_path, &buffer) orelse continue;
        var list = std.mem.tokenizeScalar(u8, children, ' ');
        while (list.next()) |item| {
            const child = std.fmt.parseInt(linux.pid_t, std.mem.trim(u8, item, " \n"), 10) catch continue;
            if (processes.contains(child) or zombieParent(processes, child) == null) continue;
            var status_buffer: [1024]u8 = undefined;
            const status_path = std.fmt.bufPrintSentinel(&path, "/proc/{d}/status", .{child}, 0) catch unreachable;
            const text = readFile(status_path, &status_buffer) orelse continue;
            const at = std.mem.indexOf(u8, text, "NSpid:") orelse continue;
            const line = text[at + 6 ..][0 .. std.mem.indexOfScalar(u8, text[at + 6 ..], 10) orelse continue];
            var ids = std.mem.tokenizeAny(u8, line, " \t");
            var last: ?u32 = null;
            while (ids.next()) |id| last = std.fmt.parseInt(u32, id, 10) catch null;
            if (last == guest_pid) return child;
        }
    }
    return null;
}

/// The pid of a known task in the guest namespace.
pub fn guestPid(processes: *const TraceProcesses, pid: linux.pid_t, namespaced: bool) ?i32 {
    if (!namespaced) return pid;
    if (processes.getPtr(pid)) |task| return task.namespace_pid;
    return if (guest_process.nestedPid(pid)) |nested| nested else null;
}
