//! Cgroup v2 files that the tracer and the daemon read for an instance.

const std = @import("std");
const linux = std.os.linux;

const production_root = "/sys/fs/cgroup";

fn unifiedPath(text: []const u8) ?[]const u8 {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "0::")) return line["0::".len..];
    }
    return null;
}

/// Sets the CPU affinity of every thread that is in the cgroup at `path` now.
pub fn applyCpus(path: []const u8, set: linux.cpu_set_t) error{CgroupUnavailable}!void {
    var file_path: [linux.PATH_MAX]u8 = undefined;
    const threads = std.fmt.bufPrintSentinel(&file_path, "{s}/cgroup.threads", .{path}, 0) catch return error.CgroupUnavailable;
    const opened = linux.openat(linux.AT.FDCWD, threads, .{ .CLOEXEC = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return error.CgroupUnavailable;
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    var buffer: [4096]u8 = undefined;
    var carried: usize = 0;
    while (true) {
        const count = linux.read(fd, buffer[carried..].ptr, buffer.len - carried);
        if (linux.errno(count) != .SUCCESS) return error.CgroupUnavailable;
        if (count == 0) break;
        const filled = carried + count;
        const complete = if (std.mem.lastIndexOfScalar(u8, buffer[0..filled], '\n')) |last| last + 1 else 0;
        var lines = std.mem.tokenizeScalar(u8, buffer[0..complete], '\n');
        while (lines.next()) |line| {
            const tid = std.fmt.parseInt(linux.pid_t, line, 10) catch continue;
            const result = linux.syscall3(.sched_setaffinity, @as(u32, @bitCast(tid)), @sizeOf(linux.cpu_set_t), @intFromPtr(&set));
            switch (linux.errno(result)) {
                .SUCCESS, .SRCH => {},
                else => return error.CgroupUnavailable,
            }
        }
        carried = filled - complete;
        std.mem.copyForwards(u8, buffer[0..carried], buffer[complete..filled]);
    }
}

fn readOwn(file: []const u8) ?u64 {
    var cgroup_buffer: [4096]u8 = undefined;
    const opened = linux.openat(linux.AT.FDCWD, "/proc/self/cgroup", .{ .CLOEXEC = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return null;
    const list_fd: linux.fd_t = @intCast(opened);
    const length = linux.read(list_fd, &cgroup_buffer, cgroup_buffer.len);
    _ = linux.close(list_fd);
    if (linux.errno(length) != .SUCCESS) return null;
    const relative = unifiedPath(cgroup_buffer[0..length]) orelse return null;
    var path_buffer: [linux.PATH_MAX]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&path_buffer, "{s}{s}/{s}", .{ production_root, relative, file }, 0) catch return null;
    const file_opened = linux.openat(linux.AT.FDCWD, path, .{ .CLOEXEC = true }, 0);
    if (linux.errno(file_opened) != .SUCCESS) return null;
    const fd: linux.fd_t = @intCast(file_opened);
    defer _ = linux.close(fd);
    var value: [64]u8 = undefined;
    const count = linux.read(fd, &value, value.len);
    if (linux.errno(count) != .SUCCESS) return null;
    return std.fmt.parseInt(u64, std.mem.trimEnd(u8, value[0..count], "\n"), 10) catch null;
}

/// The memory limit of the cgroup of this process. Null when there is no limit.
pub fn ownMemoryLimit() ?u64 {
    return readOwn("memory.max");
}

pub fn ownMemoryCurrent() ?u64 {
    return readOwn("memory.current");
}

test "applyCpus keeps the affinity a thread already has" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var current: linux.cpu_set_t = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.sched_getaffinity(0, @sizeOf(linux.cpu_set_t), &current)));
    var line: [32]u8 = undefined;
    const tid = std.fmt.bufPrint(&line, "{d}\n", .{linux.gettid()}) catch unreachable;
    try tmp.dir.writeFile(io, .{ .sub_path = "cgroup.threads", .data = tid });
    var root_buffer: [linux.PATH_MAX]u8 = undefined;
    const root = root_buffer[0..try tmp.dir.realPath(io, &root_buffer)];
    try applyCpus(root, current);
    try std.testing.expectError(error.CgroupUnavailable, applyCpus("/nonexistent-brackish-test", current));
}

test "the unified line names the cgroup" {
    try std.testing.expectEqualStrings("/user.slice/me.service", unifiedPath("1:name=systemd:/x\n0::/user.slice/me.service\n").?);
    try std.testing.expectEqual(@as(?[]const u8, null), unifiedPath("1:name=systemd:/x\n"));
}
