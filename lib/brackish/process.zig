const std = @import("std");
const linux = std.os.linux;

pub const name_prefix = "bk:";
pub const record_size = 648;
pub const argument_limit = 256 * 1024;
const eproc_offset = 296;

pub const BsdShortInfo = extern struct {
    pid: u32,
    parent: u32,
    group: u32,
    status: u32,
    command: [16]u8,
    flags: u32,
    uid: u32,
    gid: u32,
    real_uid: u32,
    real_gid: u32,
    saved_uid: u32,
    saved_gid: u32,
    reserved: u32 = 0,
};

pub const Entry = struct {
    pid: u32,
    parent: u32,
    host_parent: u32,
    group: u32,
    tty: u32,
    state: u8,
    threads: u32,
    start_us: i64,
    name: [16]u8,

    pub fn encode(self: Entry) [record_size]u8 {
        var bytes: [record_size]u8 = @splat(0);
        std.mem.writeInt(i64, bytes[0..8], @divFloor(self.start_us, std.time.us_per_s), .little);
        std.mem.writeInt(i32, bytes[8..12], @intCast(@mod(self.start_us, std.time.us_per_s)), .little);
        std.mem.writeInt(u32, bytes[32..36], if (self.tty == 0) 0 else 2, .little); // P_CONTROLT
        bytes[36] = self.state;
        std.mem.writeInt(u32, bytes[40..44], self.pid, .little);
        @memcpy(bytes[243..259], &self.name);
        std.mem.writeInt(u32, bytes[eproc_offset + 264 ..][0..4], self.parent, .little);
        std.mem.writeInt(u32, bytes[eproc_offset + 268 ..][0..4], self.group, .little);
        std.mem.writeInt(u32, bytes[eproc_offset + 276 ..][0..4], if (self.tty == 0) std.math.maxInt(u32) else self.tty, .little);
        return bytes;
    }

    pub fn bsdInfo(self: Entry, host_pid: linux.pid_t) ?[136]u8 {
        var path: [64]u8 = undefined;
        const target = std.fmt.bufPrintSentinel(&path, "/proc/{d}/status", .{host_pid}, 0) catch unreachable;
        var buffer: [4096]u8 = undefined;
        const status = readProc(target, &buffer) orelse return null;
        const uid = credentialIds(status, "\nUid:") orelse return null;
        const gid = credentialIds(status, "\nGid:") orelse return null;
        const slots = statusField(status, "\nFDSize:") orelse return null;
        const descriptor_capacity = std.fmt.parseInt(u32, std.mem.trim(u8, slots, " \t"), 10) catch return null;
        var bytes: [136]u8 = @splat(0);
        std.mem.writeInt(u32, bytes[0..4], if (self.tty == 0) 0x10 else 0x90, .little);
        std.mem.writeInt(u32, bytes[4..8], self.state, .little);
        std.mem.writeInt(u32, bytes[12..16], self.pid, .little);
        std.mem.writeInt(u32, bytes[16..20], self.parent, .little);
        for ([_]u32{ uid[1], gid[1], uid[0], gid[0], uid[2], gid[2] }, 0..) |id, index|
            std.mem.writeInt(u32, bytes[20 + index * 4 ..][0..4], id, .little);
        @memcpy(bytes[48..64], &self.name);
        std.mem.writeInt(u32, bytes[96..100], descriptor_capacity, .little);
        std.mem.writeInt(u32, bytes[100..104], self.group, .little);
        std.mem.writeInt(u32, bytes[108..112], if (self.tty == 0) std.math.maxInt(u32) else self.tty, .little);
        std.mem.writeInt(i64, bytes[120..128], @divFloor(self.start_us, std.time.us_per_s), .little);
        std.mem.writeInt(i64, bytes[128..136], @mod(self.start_us, std.time.us_per_s), .little);
        return bytes;
    }

    pub fn bsdShortInfo(self: Entry, host_pid: linux.pid_t, did_exec: bool) ?BsdShortInfo {
        var path: [64]u8 = undefined;
        const target = std.fmt.bufPrintSentinel(&path, "/proc/{d}/status", .{host_pid}, 0) catch unreachable;
        var buffer: [4096]u8 = undefined;
        const status = readProc(target, &buffer) orelse return null;
        const uid = credentialIds(status, "\nUid:") orelse return null;
        const gid = credentialIds(status, "\nGid:") orelse return null;
        return .{
            .pid = self.pid,
            .parent = self.parent,
            .group = self.group,
            .status = self.state,
            .command = self.name,
            .flags = 0x10 | (if (self.tty != 0) @as(u32, 0x80) else 0) | (if (did_exec) @as(u32, 0x4000) else 0),
            .uid = uid[1],
            .gid = gid[1],
            .real_uid = uid[0],
            .real_gid = gid[0],
            .saved_uid = uid[2],
            .saved_gid = gid[2],
        };
    }
};

fn credentialIds(status: []const u8, key: []const u8) ?[3]u32 {
    var fields = std.mem.tokenizeAny(u8, statusField(status, key) orelse return null, " \t");
    var ids: [3]u32 = undefined;
    for (&ids) |*id| id.* = std.fmt.parseInt(u32, fields.next() orelse return null, 10) catch return null;
    return ids;
}

pub fn markGuest(path: []const u8) void {
    var name: [16]u8 = @splat(0);
    const base = std.Io.Dir.path.basename(path);
    @memcpy(name[0..name_prefix.len], name_prefix);
    const len = @min(base.len, name.len - name_prefix.len - 1);
    @memcpy(name[name_prefix.len..][0..len], base[0..len]);
    _ = linux.prctl(15, @intFromPtr(&name), 0, 0, 0); // PR_SET_NAME
}

const SnapshotTask = struct { pid: linux.pid_t, guest_parent: u32 };

fn collectChildren(pid: linux.pid_t, tid: linux.pid_t, guest_parent: u32, tasks: []SnapshotTask) usize {
    var path: [64]u8 = undefined;
    var bytes: [4096]u8 = undefined;
    const children = std.fmt.bufPrintSentinel(&path, "/proc/{d}/task/{d}/children", .{ pid, tid }, 0) catch unreachable;
    const data = readProc(children, &bytes) orelse return 0;
    var fields = std.mem.tokenizeAny(u8, data, " \n");
    var count: usize = 0;
    while (count < tasks.len) {
        const child = std.fmt.parseInt(linux.pid_t, fields.next() orelse break, 10) catch continue;
        tasks[count] = .{ .pid = child, .guest_parent = guest_parent };
        count += 1;
    }
    return count;
}

fn collectOtherThreadsChildren(pid: linux.pid_t, guest_parent: u32, tasks: []SnapshotTask) usize {
    var path: [64]u8 = undefined;
    const directory = std.fmt.bufPrintSentinel(&path, "/proc/{d}/task", .{pid}, 0) catch unreachable;
    const opened = linux.openat(linux.AT.FDCWD, directory, .{ .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return 0;
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    var count: usize = 0;
    var bytes: [4096]u8 = undefined;
    while (count < tasks.len) {
        const size = linux.getdents64(fd, &bytes, bytes.len);
        if (linux.errno(size) == .INTR) continue;
        if (linux.errno(size) != .SUCCESS or size == 0) break;
        var offset: usize = 0;
        while (offset + 19 < size and count < tasks.len) {
            const length = std.mem.readInt(u16, bytes[offset + 16 ..][0..2], .little);
            if (length < 20 or length > size - offset) break;
            const name = bytes[offset + 19 .. offset + length];
            offset += length;
            const end = std.mem.indexOfScalar(u8, name, 0) orelse continue;
            const tid = std.fmt.parseInt(linux.pid_t, name[0..end], 10) catch continue;
            if (tid != pid)
                count += collectChildren(pid, tid, guest_parent, tasks[count..]);
        }
    }
    return count;
}

pub fn snapshot(session: linux.pid_t, selector: u32, flag: u32, output: []Entry) usize {
    return snapshotView(session, false, selector, flag, output);
}

pub fn snapshotView(session: linux.pid_t, isolated: bool, selector: u32, flag: u32, output: []Entry) usize {
    return snapshotViewWithRoots(session, &.{}, isolated, selector, flag, output);
}

pub fn snapshotViewWithRoots(session: linux.pid_t, roots: []const linux.pid_t, isolated: bool, selector: u32, flag: u32, output: []Entry) usize {
    const boot_us = bootTimeMicros();
    const ticks_per_second = linux.getauxval(std.elf.AT.CLKTCK);
    var tasks: [256]SnapshotTask = undefined;
    tasks[0] = .{ .pid = session, .guest_parent = 0 };
    var pending: usize = 1;
    for (roots[0..@min(roots.len, tasks.len - 1)]) |root| {
        tasks[pending] = .{ .pid = root, .guest_parent = 0 };
        pending += 1;
    }
    var visited: usize = 0;
    var count: usize = 0;
    while (visited < pending and count < output.len) : (visited += 1) {
        const task = tasks[visited];
        const pid = task.pid;
        var path: [64]u8 = undefined;
        var bytes: [4096]u8 = undefined;
        const stat_path = std.fmt.bufPrintSentinel(&path, "/proc/{d}/stat", .{pid}, 0) catch unreachable;
        const guest = if (readProc(stat_path, &bytes)) |stat| parseStat(pid, task.guest_parent, stat, boot_us, ticks_per_second) else null;
        const guest_parent = if (guest) |entry| entry.pid else task.guest_parent;
        pending += collectChildren(pid, pid, guest_parent, tasks[pending..]);
        if (guest == null or guest.?.threads > 1)
            pending += collectOtherThreadsChildren(pid, guest_parent, tasks[pending..]);
        var entry = guest orelse continue;
        if (isolated) {
            entry.pid = @intCast(nestedPid(pid) orelse continue);
            entry.parent = if (entry.parent == 0) 0 else @intCast(nestedPid(@intCast(entry.parent)) orelse 0);
            entry.group = nestedGroup(pid) orelse 0;
        }
        const matches = switch (selector) {
            0 => true,
            1 => entry.pid == flag,
            2 => entry.group == flag,
            4 => entry.tty == flag,
            5, 6 => uid: {
                const status_path = std.fmt.bufPrintSentinel(&path, "/proc/{d}/status", .{pid}, 0) catch unreachable;
                const status = readProc(status_path, &bytes) orelse break :uid false;
                const ids = credentialIds(status, "\nUid:") orelse break :uid false;
                break :uid ids[if (selector == 5) 1 else 0] == flag;
            },
            else => false,
        };
        if (matches) {
            output[count] = entry;
            count += 1;
        }
    }
    return count;
}

/// Return the entry of one guest process without a walk of the whole tree.
/// The result matches snapshotViewWithRoots with selector 1 for the same pid.
pub fn lookupView(session: linux.pid_t, roots: []const linux.pid_t, isolated: bool, pid: linux.pid_t) ?Entry {
    if (pid <= 0) return null;
    const boot_us = bootTimeMicros();
    const ticks_per_second = linux.getauxval(std.elf.AT.CLKTCK);
    var path: [64]u8 = undefined;
    var bytes: [4096]u8 = undefined;
    const status_path = std.fmt.bufPrintSentinel(&path, "/proc/{d}/status", .{pid}, 0) catch unreachable;
    const status = readProc(status_path, &bytes) orelse return null;
    // A snapshot lists thread group leaders only.
    const group_leader = std.fmt.parseInt(linux.pid_t, std.mem.trim(u8, statusField(status, "\nTgid:") orelse return null, " \t"), 10) catch return null;
    if (group_leader != pid) return null;
    const stat_path = std.fmt.bufPrintSentinel(&path, "/proc/{d}/stat", .{pid}, 0) catch unreachable;
    var entry = parseStat(pid, 0, readProc(stat_path, &bytes) orelse return null, boot_us, ticks_per_second) orelse return null;
    var guest_parent: u32 = 0;
    var current = pid;
    var parent: linux.pid_t = @intCast(entry.host_parent);
    var depth: usize = 0;
    while (!isWalkRoot(session, roots, current)) : (depth += 1) {
        if (parent <= 0 or depth == 4096) return null;
        const parent_path = std.fmt.bufPrintSentinel(&path, "/proc/{d}/stat", .{parent}, 0) catch unreachable;
        const stat = readProc(parent_path, &bytes) orelse return null;
        if (guest_parent == 0 and parseStat(parent, 0, stat, null, 0) != null) guest_parent = @intCast(parent);
        current = parent;
        parent = parentOfStat(stat) orelse return null;
    }
    entry.parent = guest_parent;
    if (isolated) {
        entry.pid = @intCast(nestedPid(pid) orelse return null);
        entry.parent = if (entry.parent == 0) 0 else @intCast(nestedPid(@intCast(entry.parent)) orelse 0);
        entry.group = nestedGroup(pid) orelse 0;
    }
    return entry;
}

fn isWalkRoot(session: linux.pid_t, roots: []const linux.pid_t, pid: linux.pid_t) bool {
    return pid == session or std.mem.indexOfScalar(linux.pid_t, roots, pid) != null;
}

fn parentOfStat(stat: []const u8) ?linux.pid_t {
    const end = std.mem.lastIndexOfScalar(u8, stat, ')') orelse return null;
    var fields = std.mem.tokenizeScalar(u8, stat[end + 1 ..], ' ');
    _ = fields.next() orelse return null;
    return std.fmt.parseInt(linux.pid_t, fields.next() orelse return null, 10) catch null;
}

pub fn contains(session: linux.pid_t, pid: linux.pid_t) bool {
    return lookupView(session, &.{}, false, pid) != null;
}

pub fn reenteredChild(session: linux.pid_t, launcher: linux.pid_t) ?linux.pid_t {
    if (launcher <= 0 or launcher == session) return null;
    var entries: [256]Entry = undefined;
    const count = snapshot(session, 0, 0, &entries);
    for (entries[0..count]) |entry| {
        if (entry.host_parent == launcher and entry.parent != entry.host_parent)
            return @intCast(entry.pid);
    }
    return null;
}

pub fn arguments(session: linux.pid_t, tracer_session: linux.pid_t, roots: []const linux.pid_t, pid: u32, output: *[argument_limit]u8) ?[]const u8 {
    var entry: [1]Entry = undefined;
    var source = pid;
    var path: [64]u8 = undefined;
    var data: [argument_limit]u8 = undefined;
    const exec_argv0 = @import("startup.zig").exec_argv0;
    var bytes: []const u8 = undefined;
    while (true) {
        entry[0] = lookupView(session, roots, false, @intCast(source)) orelse return null;
        const own_command = std.fmt.bufPrintSentinel(&path, "/proc/{d}/cmdline", .{source}, 0) catch unreachable;
        if (readProc(own_command, &data)) |own_bytes| {
            if (std.mem.startsWith(u8, own_bytes, exec_argv0 ++ "\x00")) {
                bytes = own_bytes;
                break;
            }
        }
        // Fork-only children inherit their executable and argument vector.
        // A dedicated exec tracer can also hold the reentry arguments.
        if (entry[0].parent == 0 or entry[0].host_parent != entry[0].parent) {
            const launcher_command = std.fmt.bufPrintSentinel(&path, "/proc/{d}/cmdline", .{entry[0].host_parent}, 0) catch unreachable;
            bytes = readProc(launcher_command, &data) orelse return null;
            break;
        }
        source = entry[0].parent;
    }
    if (bytes.len == 0 or bytes[bytes.len - 1] != 0) return null;
    var fields = std.mem.splitScalar(u8, bytes, 0);
    const launcher = fields.next() orelse return null;
    const reentry = std.mem.eql(u8, launcher, exec_argv0);
    if (!reentry) return null;
    _ = fields.next() orelse return null; // Root descriptor or root path.
    const requested = fields.next() orelse "";
    const executable = if (!reentry and requested.len == 0) "/bin/sh" else requested;
    if (executable.len == 0 or executable[0] != '/') return null;
    const argv_start = @sizeOf(u32) + executable.len + 1;
    if (argv_start > output.len) return null;
    var end = argv_start;
    // Reentry carries guest argv followed by guest environment strings. Use
    // the encoded count to stop before the environment.
    const limit = if (reentry) blk: {
        const encoded_session = fields.next() orelse return null;
        if ((std.fmt.parseInt(linux.pid_t, encoded_session, 10) catch return null) != tracer_session) return null;
        _ = fields.next() orelse return null; // Working directory.
        const argc = std.fmt.parseInt(u32, fields.next() orelse return null, 10) catch return null;
        _ = fields.next() orelse return null; // Exec policy mask.
        _ = fields.next() orelse return null; // Named Mach policy.
        _ = fields.next() orelse return null; // Filesystem policy.
        break :blk argc;
    } else std.math.maxInt(u32);
    var argc: u32 = 0;
    while (argc < limit) : (argc += 1) {
        const arg = (if (!reentry and argc == 0) executable else fields.next() orelse break);
        if (arg.ptr == bytes.ptr + bytes.len) break;
        if (output.len - end <= arg.len) return null;
        @memcpy(output[end..][0..arg.len], arg);
        end += arg.len + 1;
        output[end - 1] = 0;
    }
    if (reentry and argc != limit) return null;
    std.mem.writeInt(u32, output[0..4], argc, .little);
    @memcpy(output[4..][0..executable.len], executable);
    output[argv_start - 1] = 0;
    return output[0..end];
}

// At PTRACE_EVENT_EXEC the new image has loaded, but no launcher code has run.
pub fn verifyExecLauncher(pid: linux.pid_t, root: linux.fd_t, session: linux.pid_t, expected_mask: u8, expected_named_mach: []const u8, expected_profile_wire: []const u8) bool {
    var path: [64]u8 = undefined;
    const image_path = std.fmt.bufPrintSentinel(&path, "/proc/{d}/exe", .{pid}, 0) catch return false;
    var expected: linux.Statx = undefined;
    var actual: linux.Statx = undefined;
    if (linux.errno(linux.statx(linux.AT.FDCWD, "/proc/self/exe", 0, .{ .INO = true }, &expected)) != .SUCCESS or
        linux.errno(linux.statx(linux.AT.FDCWD, image_path, 0, .{ .INO = true }, &actual)) != .SUCCESS)
        return false;
    if (!expected.mask.INO or !actual.mask.INO or
        expected.ino != actual.ino or expected.dev_major != actual.dev_major or expected.dev_minor != actual.dev_minor)
        return false;

    const environment_path = std.fmt.bufPrintSentinel(&path, "/proc/{d}/environ", .{pid}, 0) catch return false;
    var environment: [1]u8 = undefined;
    if ((readProc(environment_path, &environment) orelse return false).len != 0) return false;

    const arguments_path = std.fmt.bufPrintSentinel(&path, "/proc/{d}/cmdline", .{pid}, 0) catch return false;
    const sandbox = @import("sandbox_profile.zig");
    var argument_buffer: [2 * linux.PATH_MAX + sandbox.NamedMach.max_wire + sandbox.ExecProfile.max_wire + 128]u8 = undefined;
    const command_line = readProc(arguments_path, &argument_buffer) orelse return false;
    var fields = std.mem.splitScalar(u8, command_line, 0);
    const marker = fields.next() orelse return false;
    const root_arg = fields.next() orelse return false;
    const executable = fields.next() orelse return false;
    const session_arg = fields.next() orelse return false;
    _ = fields.next() orelse return false; // Working directory.
    _ = fields.next() orelse return false; // Guest argc.
    const policy = fields.next() orelse return false;
    const named_mach = fields.next() orelse return false;
    const profile_wire = fields.next() orelse return false;
    return fields.next() != null and
        std.mem.eql(u8, marker, @import("startup.zig").exec_argv0) and
        (std.fmt.parseInt(linux.fd_t, root_arg, 10) catch return false) == root and
        (std.fmt.parseInt(linux.pid_t, session_arg, 10) catch return false) == session and
        (std.fmt.parseInt(u8, policy, 10) catch return false) == expected_mask and
        std.mem.eql(u8, named_mach, expected_named_mach) and
        std.mem.eql(u8, profile_wire, expected_profile_wire) and
        std.mem.startsWith(u8, executable, "/");
}

fn readProc(path: [:0]const u8, buffer: []u8) ?[]const u8 {
    const result = linux.openat(linux.AT.FDCWD, path.ptr, .{ .CLOEXEC = true }, 0);
    if (linux.errno(result) != .SUCCESS) return null;
    const fd: linux.fd_t = @intCast(result);
    defer _ = linux.close(fd);
    var length: usize = 0;
    while (length < buffer.len) {
        const remaining = buffer[length..];
        const count = linux.read(fd, remaining.ptr, remaining.len);
        if (linux.errno(count) == .INTR) continue;
        if (linux.errno(count) != .SUCCESS) return null;
        if (count == 0) break;
        length += count;
    }
    return buffer[0..length];
}

/// Return the innermost PID when the process sits in a child PID namespace.
pub fn nestedPid(pid: linux.pid_t) ?linux.pid_t {
    return nestedId(linux.pid_t, pid, "\nNSpid:");
}

pub fn nestedGroup(pid: linux.pid_t) ?u32 {
    return nestedId(u32, pid, "\nNSpgid:");
}

fn nestedId(comptime T: type, pid: linux.pid_t, field: []const u8) ?T {
    var path: [64]u8 = undefined;
    const target = std.fmt.bufPrintSentinel(&path, "/proc/{d}/status", .{pid}, 0) catch unreachable;
    var buffer: [4096]u8 = undefined;
    const status = readProc(target, &buffer) orelse return null;
    var ids = std.mem.tokenizeAny(u8, statusField(status, field) orelse return null, " \t");
    _ = ids.next();
    var inner = ids.next() orelse return null;
    while (ids.next()) |id| inner = id;
    return std.fmt.parseInt(T, inner, 10) catch null;
}

/// The guest runtime has no audit login or audit session. Credentials come from
/// the tracked process, and pid_version identifies its current executable image.
pub fn auditToken(pid: linux.pid_t, pid_version: u32) ?[8]u32 {
    var path: [64]u8 = undefined;
    const target_path = std.fmt.bufPrintSentinel(&path, "/proc/{d}/status", .{pid}, 0) catch return null;
    var buffer: [4096]u8 = undefined;
    const status = readProc(target_path, &buffer) orelse return null;
    var users = std.mem.tokenizeAny(u8, statusField(status, "\nUid:") orelse return null, " \t");
    var groups = std.mem.tokenizeAny(u8, statusField(status, "\nGid:") orelse return null, " \t");
    const uid = std.fmt.parseInt(u32, users.next() orelse return null, 10) catch return null;
    const euid = std.fmt.parseInt(u32, users.next() orelse return null, 10) catch return null;
    const gid = std.fmt.parseInt(u32, groups.next() orelse return null, 10) catch return null;
    const egid = std.fmt.parseInt(u32, groups.next() orelse return null, 10) catch return null;
    return .{ std.math.maxInt(u32), euid, egid, uid, gid, @intCast(pid), 0, pid_version };
}

pub const BindCredentials = struct { effective_capabilities: u64, umask: u32 };

pub fn bindCredentials(pid: linux.pid_t) ?BindCredentials {
    var path: [64]u8 = undefined;
    const target_path = std.fmt.bufPrintSentinel(&path, "/proc/{d}/status", .{pid}, 0) catch return null;
    var source_buffer: [4096]u8 = undefined;
    var target_buffer: [4096]u8 = undefined;
    const source = readProc("/proc/thread-self/status", &source_buffer) orelse return null;
    const target = readProc(target_path, &target_buffer) orelse return null;
    for ([_][]const u8{ "\nUid:", "\nGid:", "\nGroups:" }) |key| {
        const a = statusField(source, key) orelse return null;
        const b = statusField(target, key) orelse return null;
        if (!std.mem.eql(u8, a, b)) return null;
    }
    const caps = statusField(target, "\nCapEff:") orelse return null;
    const mask = statusField(target, "\nUmask:") orelse return null;
    return .{
        .effective_capabilities = std.fmt.parseInt(u64, std.mem.trim(u8, caps, " \t"), 16) catch return null,
        .umask = std.fmt.parseInt(u32, std.mem.trim(u8, mask, " \t"), 8) catch return null,
    };
}

fn statusField(status: []const u8, key: []const u8) ?[]const u8 {
    const start = (std.mem.indexOf(u8, status, key) orelse return null) + key.len;
    const end = std.mem.indexOfScalarPos(u8, status, start, '\n') orelse return null;
    return status[start..end];
}

pub fn nextMappingGap(pid: linux.pid_t, cursor: usize, length: usize, alignment: usize) ?usize {
    var path: [64]u8 = undefined;
    var buffer: [64 * 1024]u8 = undefined;
    const maps = std.fmt.bufPrintSentinel(&path, "/proc/{d}/maps", .{pid}, 0) catch unreachable;
    var lines = std.mem.splitScalar(u8, readProc(maps, &buffer) orelse return null, '\n');
    var candidate = std.mem.alignForward(usize, cursor, alignment);
    while (lines.next()) |line| {
        const bounds = line[0 .. std.mem.indexOfScalar(u8, line, ' ') orelse continue];
        const dash = std.mem.indexOfScalar(u8, bounds, '-') orelse continue;
        const start = std.fmt.parseInt(usize, bounds[0..dash], 16) catch continue;
        const end = std.fmt.parseInt(usize, bounds[dash + 1 ..], 16) catch continue;
        if (end <= candidate) continue;
        if (start >= candidate and length <= start - candidate) break;
        candidate = std.mem.alignForward(usize, end, alignment);
    }
    return candidate;
}

pub fn mappedImage(pid: linux.pid_t, address: usize, buffer: []u8) ?struct { name: []const u8, offset: usize } {
    const region = fileRegion(pid, address, buffer) orelse return null;
    return .{ .name = std.fs.path.basename(region.path), .offset = region.offset + (address - region.start) };
}

const MapQuery = extern struct {
    size: u64 = @sizeOf(MapQuery),
    query_flags: u64 = covering_or_next,
    query_addr: u64,
    vma_start: u64 = 0,
    vma_end: u64 = 0,
    vma_flags: u64 = 0,
    vma_page_size: u64 = 0,
    vma_offset: u64 = 0,
    inode: u64 = 0,
    dev_major: u32 = 0,
    dev_minor: u32 = 0,
    vma_name_size: u32 = 0,
    build_id_size: u32 = 0,
    vma_name_addr: u64 = 0,
    build_id_addr: u64 = 0,

    const covering_or_next = 0x10;
    const shared_flag = 0x8;
};

const MapLookup = union(enum) { found: MapQuery, none, unsupported };

fn queryMap(pid: linux.pid_t, address: usize) MapLookup {
    var path: [64]u8 = undefined;
    const maps = std.fmt.bufPrintSentinel(&path, "/proc/{d}/maps", .{pid}, 0) catch unreachable;
    const opened = linux.openat(linux.AT.FDCWD, maps.ptr, .{ .CLOEXEC = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return .none;
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    var query: MapQuery = .{ .query_addr = address };
    return switch (linux.errno(linux.ioctl(fd, linux.IOCTL.IOWR('f', 17, MapQuery), @intFromPtr(&query)))) {
        .SUCCESS => .{ .found = query },
        .NOENT => .none,
        else => .unsupported,
    };
}

pub const Span = struct { start: usize, end: usize, protection: u32, shared: bool = false };

/// Return the mapping that holds `address`, or else the next one above it. One ioctl on the maps
/// file finds it. A kernel without that ioctl gets the result from a scan of the file.
pub fn mappingSpan(pid: linux.pid_t, address: usize) ?Span {
    switch (queryMap(pid, address)) {
        .found => |query| return .{
            .start = query.vma_start,
            .end = query.vma_end,
            .protection = @intCast(query.vma_flags & 7),
            .shared = query.vma_flags & MapQuery.shared_flag != 0,
        },
        .none => return null,
        .unsupported => {},
    }
    const mapping = nextMapping(pid, address) orelse return null;
    return .{ .start = mapping.start, .end = mapping.end, .protection = mapping.protection & 7, .shared = mapping.shared };
}

pub const Mapping = struct {
    start: usize,
    end: usize,
    offset: u64,
    protection: u32,
    max_protection: u32,
    shared: bool,
    private_resident_kib: u64 = 0,
    shared_resident_kib: u64 = 0,
};

pub fn nextMapping(pid: linux.pid_t, address: usize) ?Mapping {
    var path: [64]u8 = undefined;
    const maps = std.fmt.bufPrintSentinel(&path, "/proc/{d}/smaps", .{pid}, 0) catch unreachable;
    const result = linux.openat(linux.AT.FDCWD, maps.ptr, .{ .CLOEXEC = true }, 0);
    if (linux.errno(result) != .SUCCESS) return null;
    const fd: linux.fd_t = @intCast(result);
    defer _ = linux.close(fd);
    var buffer: [8192]u8 = undefined;
    var pending: usize = 0;
    var region: ?Mapping = null;
    while (pending < buffer.len) {
        const count = linux.read(fd, buffer[pending..].ptr, buffer.len - pending);
        if (linux.errno(count) == .INTR) continue;
        if (linux.errno(count) != .SUCCESS or count == 0) return region;
        const length = pending + count;
        var start: usize = 0;
        while (std.mem.indexOfScalarPos(u8, buffer[0..length], start, '\n')) |end| {
            const line = buffer[start..end];
            start = end + 1;
            if (region) |*mapping| {
                if (std.mem.startsWith(u8, line, "Private_Clean:") or std.mem.startsWith(u8, line, "Private_Dirty:")) {
                    mapping.private_resident_kib +|= smapsKib(line);
                } else if (std.mem.startsWith(u8, line, "Shared_Clean:") or std.mem.startsWith(u8, line, "Shared_Dirty:")) {
                    mapping.shared_resident_kib +|= smapsKib(line);
                }
                if (!std.mem.startsWith(u8, line, "VmFlags:")) continue;
                var flags = std.mem.tokenizeAny(u8, line["VmFlags:".len..], " \t");
                while (flags.next()) |flag| {
                    if (std.mem.eql(u8, flag, "mr")) mapping.max_protection |= 1;
                    if (std.mem.eql(u8, flag, "mw")) mapping.max_protection |= 2;
                    if (std.mem.eql(u8, flag, "me")) mapping.max_protection |= 4;
                }
                return region;
            }
            region = parseMapping(line, address);
        }
        pending = length - start;
        std.mem.copyForwards(u8, buffer[0..pending], buffer[start..length]);
    }
    return region;
}

/// Like nextMapping, but the resident sizes are zero. One ioctl on the maps file finds a private
/// mapping. The smaps scan reads every mapping below the address, which costs about one
/// microsecond for each mapping of the process. A private mapping allows all protections, a
/// shared one needs its flags from smaps.
pub fn nextMappingBasic(pid: linux.pid_t, address: usize) ?Mapping {
    switch (queryMap(pid, address)) {
        .found => |query| if (query.vma_flags & MapQuery.shared_flag == 0) return .{
            .start = query.vma_start,
            .end = query.vma_end,
            .offset = query.vma_offset,
            .protection = @intCast(query.vma_flags & 7),
            .max_protection = 7,
            .shared = false,
        },
        .none => return null,
        .unsupported => {},
    }
    return nextMapping(pid, address);
}

fn smapsKib(line: []const u8) u64 {
    var fields = std.mem.tokenizeAny(u8, line, " \t");
    _ = fields.next();
    return std.fmt.parseInt(u64, fields.next() orelse return 0, 10) catch 0;
}

fn parseMapping(line: []const u8, address: usize) ?Mapping {
    var fields = std.mem.tokenizeScalar(u8, line, ' ');
    const bounds = fields.next() orelse return null;
    const dash = std.mem.indexOfScalar(u8, bounds, '-') orelse return null;
    const end = std.fmt.parseInt(usize, bounds[dash + 1 ..], 16) catch return null;
    if (address >= end) return null;
    const start = std.fmt.parseInt(usize, bounds[0..dash], 16) catch return null;
    const perms = fields.next() orelse return null;
    if (perms.len != 4) return null;
    const offset = std.fmt.parseInt(u64, fields.next() orelse return null, 16) catch return null;
    const protection = @as(u32, @intFromBool(perms[0] == 'r')) |
        (@as(u32, @intFromBool(perms[1] == 'w')) << 1) |
        (@as(u32, @intFromBool(perms[2] == 'x')) << 2);
    return .{ .start = start, .end = end, .offset = offset, .protection = protection, .max_protection = protection, .shared = perms[3] == 's' };
}

pub fn fileRegion(pid: linux.pid_t, address: usize, buffer: []u8) ?struct { start: usize, end: usize, offset: usize, path: []const u8 } {
    var path: [64]u8 = undefined;
    const maps = std.fmt.bufPrintSentinel(&path, "/proc/{d}/maps", .{pid}, 0) catch unreachable;
    const result = linux.openat(linux.AT.FDCWD, maps.ptr, .{ .CLOEXEC = true }, 0);
    if (linux.errno(result) != .SUCCESS) return null;
    const fd: linux.fd_t = @intCast(result);
    defer _ = linux.close(fd);
    var pending: usize = 0;
    while (pending < buffer.len) {
        const count = linux.read(fd, buffer[pending..].ptr, buffer.len - pending);
        if (linux.errno(count) == .INTR) continue;
        if (linux.errno(count) != .SUCCESS or count == 0) return null;
        const length = pending + count;
        var cursor: usize = 0;
        while (std.mem.indexOfScalarPos(u8, buffer[0..length], cursor, '\n')) |line_end| {
            const line = buffer[cursor..line_end];
            cursor = line_end + 1;
            var fields = std.mem.tokenizeScalar(u8, line, ' ');
            const bounds = fields.next() orelse continue;
            const dash = std.mem.indexOfScalar(u8, bounds, '-') orelse continue;
            const start = std.fmt.parseInt(usize, bounds[0..dash], 16) catch continue;
            const end = std.fmt.parseInt(usize, bounds[dash + 1 ..], 16) catch continue;
            if (address < start or address >= end) continue;
            _ = fields.next() orelse return null;
            const offset = std.fmt.parseInt(usize, fields.next() orelse return null, 16) catch return null;
            _ = fields.next() orelse return null; // device
            _ = fields.next() orelse return null; // inode
            const file = std.mem.trimStart(u8, fields.rest(), " ");
            if (file.len == 0 or file[0] != '/') return null;
            return .{ .start = start, .end = end, .offset = offset, .path = file };
        }
        pending = length - cursor;
        std.mem.copyForwards(u8, buffer[0..pending], buffer[cursor..length]);
    }
    return null;
}

pub const TaskUsage = struct {
    virtual_bytes: u64,
    resident_bytes: u64,
    user_us: u64,
    system_us: u64,

    pub fn taskInfo(self: TaskUsage, entry: Entry) [96]u8 {
        var bytes: [96]u8 = @splat(0);
        const user_time = self.user_us * std.time.ns_per_us;
        const system_time = self.system_us * std.time.ns_per_us;
        std.mem.writeInt(u64, bytes[0..8], self.virtual_bytes, .little);
        std.mem.writeInt(u64, bytes[8..16], self.resident_bytes, .little);
        std.mem.writeInt(u64, bytes[16..24], user_time, .little);
        std.mem.writeInt(u64, bytes[24..32], system_time, .little);
        // The runtime currently runs a single thread in each guest task.
        std.mem.writeInt(u64, bytes[32..40], user_time, .little);
        std.mem.writeInt(u64, bytes[40..48], system_time, .little);
        std.mem.writeInt(u32, bytes[84..88], entry.threads, .little);
        std.mem.writeInt(u32, bytes[88..92], @intFromBool(entry.state == 2), .little);
        return bytes;
    }

    pub fn threadInfo(self: TaskUsage, entry: Entry) [112]u8 {
        var bytes: [112]u8 = @splat(0);
        std.mem.writeInt(u64, bytes[0..8], self.user_us * std.time.ns_per_us, .little);
        std.mem.writeInt(u64, bytes[8..16], self.system_us * std.time.ns_per_us, .little);
        const run_state: u32 = switch (entry.state) {
            2 => 1, // TH_STATE_RUNNING
            4 => 2, // TH_STATE_STOPPED
            5 => 5, // TH_STATE_HALTED
            else => 3, // TH_STATE_WAITING
        };
        std.mem.writeInt(u32, bytes[24..28], run_state, .little);
        return bytes;
    }
};

pub fn taskUsage(pid: linux.pid_t) ?TaskUsage {
    var path: [64]u8 = undefined;
    var buffer: [4096]u8 = undefined;
    const stat_path = std.fmt.bufPrintSentinel(&path, "/proc/{d}/stat", .{pid}, 0) catch unreachable;
    const stat = readProc(stat_path, &buffer) orelse return null;
    const start = std.mem.indexOfScalar(u8, stat, '(') orelse return null;
    const end = std.mem.lastIndexOfScalar(u8, stat, ')') orelse return null;
    if (end <= start or !std.mem.startsWith(u8, stat[start + 1 .. end], name_prefix)) return null;
    var fields = std.mem.tokenizeScalar(u8, stat[end + 1 ..], ' ');
    for (3..14) |_| _ = fields.next() orelse return null;
    const user_ticks = std.fmt.parseInt(u64, fields.next() orelse return null, 10) catch return null;
    const system_ticks = std.fmt.parseInt(u64, fields.next() orelse return null, 10) catch return null;
    for (16..23) |_| _ = fields.next() orelse return null;
    const virtual_bytes = std.fmt.parseInt(u64, fields.next() orelse return null, 10) catch return null;
    const rss_pages = std.fmt.parseInt(i64, fields.next() orelse return null, 10) catch return null;
    const ticks_per_second = linux.getauxval(std.elf.AT.CLKTCK);
    if (ticks_per_second == 0) return null;
    return .{
        .virtual_bytes = virtual_bytes,
        .resident_bytes = @as(u64, @intCast(@max(0, rss_pages))) * std.heap.pageSize(),
        .user_us = user_ticks * std.time.us_per_s / ticks_per_second,
        .system_us = system_ticks * std.time.us_per_s / ticks_per_second,
    };
}

pub fn bootTimeMicros() ?i64 {
    var realtime: linux.timespec = undefined;
    var uptime: linux.timespec = undefined;
    if (linux.errno(linux.clock_gettime(.REALTIME, &realtime)) != .SUCCESS) return null;
    if (linux.errno(linux.clock_gettime(.BOOTTIME, &uptime)) != .SUCCESS) return null;
    return (realtime.sec - uptime.sec) * std.time.us_per_s +
        @divFloor(realtime.nsec - uptime.nsec, std.time.ns_per_us);
}

fn parseStat(pid: linux.pid_t, guest_parent: u32, stat: []const u8, boot_us: ?i64, ticks_per_second: usize) ?Entry {
    const start = std.mem.indexOfScalar(u8, stat, '(') orelse return null;
    const end = std.mem.lastIndexOfScalar(u8, stat, ')') orelse return null;
    if (end <= start or end + 1 >= stat.len) return null;
    const comm = stat[start + 1 .. end];
    if (!std.mem.startsWith(u8, comm, name_prefix)) return null;
    var fields = std.mem.tokenizeScalar(u8, stat[end + 1 ..], ' ');
    const state = fields.next() orelse return null;
    const host_parent = std.fmt.parseInt(u32, fields.next() orelse return null, 10) catch return null;
    const group = std.fmt.parseInt(u32, fields.next() orelse return null, 10) catch return null;
    _ = fields.next() orelse return null; // Session ID.
    const tty: u32 = @bitCast(std.fmt.parseInt(i32, fields.next() orelse return null, 10) catch return null);
    for (8..20) |_| _ = fields.next() orelse return null;
    const threads = std.fmt.parseInt(u32, fields.next() orelse return null, 10) catch return null;
    _ = fields.next() orelse return null; // Interval timer.
    const start_ticks = std.fmt.parseInt(u64, fields.next() orelse return null, 10) catch return null;
    const major = (tty >> 8) & 0xfff;
    const minor = (tty & 0xff) | ((tty >> 12) & 0xfff00);
    var entry: Entry = .{
        .pid = @intCast(pid),
        .parent = guest_parent,
        .host_parent = host_parent,
        .group = group,
        .tty = (major << 24) | minor,
        .threads = threads,
        .start_us = if (boot_us != null and ticks_per_second != 0)
            boot_us.? + @as(i64, @intCast(start_ticks * std.time.us_per_s / ticks_per_second))
        else
            0,
        .state = switch (state[0]) {
            'R', 't' => 2, // A ptrace stop is internal to the runtime.
            'T' => 4,
            'Z' => 5,
            else => 3,
        },
        .name = @splat(0),
    };
    const guest_name = comm[name_prefix.len..];
    @memcpy(entry.name[0..guest_name.len], guest_name);
    return entry;
}

test "mappingSpan matches the scanned mapping" {
    const pid = linux.getpid();
    const page = std.heap.pageSize();
    const probe = std.mem.alignBackward(usize, @intFromPtr(&pid), page);
    const span = mappingSpan(pid, probe) orelse return error.TestUnexpectedResult;
    const scanned = nextMapping(pid, probe) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(scanned.start, span.start);
    try std.testing.expectEqual(scanned.end, span.end);
    try std.testing.expectEqual(scanned.protection & 7, span.protection);
    try std.testing.expectEqual(scanned.shared, span.shared);
    const gap = mappingSpan(pid, span.end - 1) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(span.start, gap.start);
    try std.testing.expectEqual(null, mappingSpan(pid, std.math.maxInt(usize) - page + 1));
}

test "nextMappingBasic matches the scanned mapping" {
    const pid = linux.getpid();
    const page = std.heap.pageSize();
    const probe = std.mem.alignBackward(usize, @intFromPtr(&pid), page);
    const quick = nextMappingBasic(pid, probe) orelse return error.TestUnexpectedResult;
    const scanned = nextMapping(pid, probe) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(scanned.start, quick.start);
    try std.testing.expectEqual(scanned.end, quick.end);
    try std.testing.expectEqual(scanned.offset, quick.offset);
    try std.testing.expectEqual(scanned.protection, quick.protection);
    try std.testing.expectEqual(scanned.max_protection, quick.max_protection);
    try std.testing.expectEqual(scanned.shared, quick.shared);
}

test "lookupView matches the snapshot of one process" {
    markGuest("lookup_test");
    const pid = linux.getpid();
    var walked: [1]Entry = undefined;
    try std.testing.expectEqual(@as(usize, 1), snapshot(pid, 1, @intCast(pid), &walked));
    const found = lookupView(pid, &.{}, false, pid) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualDeep(walked[0], found);
    try std.testing.expect(lookupView(pid, &.{}, false, 0) == null);
    try std.testing.expect(lookupView(pid + 1000000, &.{}, false, pid + 1000000) == null);
}
