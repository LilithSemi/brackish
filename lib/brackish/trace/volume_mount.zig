//! The mount job: bind a host directory or file into the guest root.

const std = @import("std");
const linux = std.os.linux;
const filesystem = @import("../filesystem.zig");
const JobChannel = @import("../JobChannel.zig");
const VolumeSpec = @import("../VolumeSpec.zig");

pub const prefix = "mount\x00";

/// Runs one mount job. The reply goes to the client descriptor.
pub fn handle(job: JobChannel.Request, root: linux.fd_t) void {
    const client = job.descriptors[3];
    mount(job, root) catch |err| {
        var message: [96]u8 = undefined;
        return JobChannel.reply(client, std.fmt.bufPrint(&message, "E{s}", .{@errorName(err)}) catch "EVolumeMountFailed");
    };
    JobChannel.reply(client, "K");
}

const Source = struct {
    fd: linux.fd_t,
    directory: bool,
};

fn mount(job: JobChannel.Request, root: linux.fd_t) !void {
    var fields = std.mem.splitScalar(u8, job.payload[prefix.len..], 0);
    const destination = fields.first();
    const mode = fields.next() orelse return error.InvalidJobRequest;
    if (fields.next() != null or !VolumeSpec.validDestination(destination)) return error.InvalidJobRequest;
    const read_only = std.mem.eql(u8, mode, "ro");
    if (!read_only and !std.mem.eql(u8, mode, "rw")) return error.InvalidJobRequest;
    const guest_path = job.payload[prefix.len..][0..destination.len :0];

    const source = try reopenSource(job.descriptors[0]);
    defer _ = linux.close(source.fd);
    const point = try openMountPoint(root, destination, source.directory);
    var from_buffer: [32]u8 = undefined;
    const from = std.fmt.bufPrintSentinel(&from_buffer, "/proc/self/fd/{d}", .{source.fd}, 0) catch unreachable;
    {
        defer _ = linux.close(point);
        var to_buffer: [32]u8 = undefined;
        const to = std.fmt.bufPrintSentinel(&to_buffer, "/proc/self/fd/{d}", .{point}, 0) catch unreachable;
        // Recursive, because a user namespace refuses a plain bind over locked submounts.
        if (linux.errno(linux.mount(from, to, null, linux.MS.BIND | linux.MS.REC, 0)) != .SUCCESS)
            return error.VolumeMountFailed;
    }
    // The descriptor of the mount point still names the covered directory, so the new mount is opened again.
    const how: filesystem.OpenHow = .{
        .flags = @as(u32, @bitCast(linux.O{ .PATH = true, .CLOEXEC = true })),
        .resolve = 0x10 | 0x02 | filesystem.OpenHow.no_symlinks,
    };
    const opened = how.open(root, guest_path);
    if (linux.errno(opened) != .SUCCESS) return error.VolumeMountFailed;
    const mounted: linux.fd_t = @intCast(opened);
    defer _ = linux.close(mounted);
    // mount_setattr only adds flags, so the locked flags of the source stay, and AT_RECURSIVE covers the submounts.
    const nosuid_nodev = 0x2 | 0x4;
    var attributes: MountAttributes = .{ .set = nosuid_nodev | @as(u64, if (read_only) 0x1 else 0) };
    const result = linux.syscall5(.mount_setattr, @as(u32, @bitCast(mounted)), @intFromPtr(""), linux.AT.EMPTY_PATH | linux.AT.RECURSIVE, @intFromPtr(&attributes), @sizeOf(MountAttributes));
    if (linux.errno(result) != .SUCCESS) {
        var to_buffer: [32]u8 = undefined;
        const to = std.fmt.bufPrintSentinel(&to_buffer, "/proc/self/fd/{d}", .{mounted}, 0) catch unreachable;
        _ = linux.umount2(to, linux.MNT.DETACH);
        return error.VolumeRemountFailed;
    }
}

/// The kernel's struct mount_attr.
const MountAttributes = extern struct {
    set: u64,
    clear: u64 = 0,
    propagation: u64 = 0,
    userns_fd: u64 = 0,
};

/// Opens the source again by its path in this namespace. A bind from the passed descriptor fails across namespaces.
fn reopenSource(passed: linux.fd_t) !Source {
    var link_buffer: [32]u8 = undefined;
    const link = std.fmt.bufPrintSentinel(&link_buffer, "/proc/self/fd/{d}", .{passed}, 0) catch unreachable;
    var path: [linux.PATH_MAX:0]u8 = undefined;
    const length = linux.readlinkat(linux.AT.FDCWD, link, &path, path.len);
    if (linux.errno(length) != .SUCCESS or length == path.len or path[0] != '/') return error.VolumeSourceUnavailable;
    path[length] = 0;
    const opened = linux.openat(linux.AT.FDCWD, &path, .{ .PATH = true, .CLOEXEC = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return error.VolumeSourceUnavailable;
    const fd: linux.fd_t = @intCast(opened);
    errdefer _ = linux.close(fd);
    const mask: linux.STATX = .{ .TYPE = true, .INO = true };
    var first: linux.Statx = undefined;
    var second: linux.Statx = undefined;
    if (linux.errno(linux.statx(passed, "", linux.AT.EMPTY_PATH, mask, &first)) != .SUCCESS or
        linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, mask, &second)) != .SUCCESS)
        return error.VolumeSourceUnavailable;
    if (first.dev_major != second.dev_major or first.dev_minor != second.dev_minor or first.ino != second.ino)
        return error.VolumeSourceChanged;
    return switch (second.mode & linux.S.IFMT) {
        linux.S.IFDIR => .{ .fd = fd, .directory = true },
        linux.S.IFREG => .{ .fd = fd, .directory = false },
        else => error.VolumeSourceUnsupported,
    };
}

/// Opens the guest path below the root without following links. Missing directories are made.
/// The last part is a directory or an empty file.
fn openMountPoint(root: linux.fd_t, path: []const u8, directory: bool) !linux.fd_t {
    var current = root;
    var parts = std.mem.tokenizeScalar(u8, path, '/');
    while (parts.next()) |part| {
        const last = parts.peek() == null;
        var name: [256:0]u8 = undefined;
        if (part.len >= name.len) return error.VolumeDestinationUnavailable;
        @memcpy(name[0..part.len], part);
        name[part.len] = 0;
        const next = try openOrCreate(current, name[0..part.len :0], last and !directory);
        if (current != root) _ = linux.close(current);
        current = next;
    }
    return current;
}

fn openOrCreate(parent: linux.fd_t, name: [:0]const u8, file: bool) !linux.fd_t {
    const flags: linux.O = .{ .PATH = true, .CLOEXEC = true, .NOFOLLOW = true, .DIRECTORY = !file };
    for (0..2) |_| {
        const opened = linux.openat(parent, name, flags, 0);
        switch (linux.errno(opened)) {
            .SUCCESS => {
                const fd: linux.fd_t = @intCast(opened);
                errdefer _ = linux.close(fd);
                var info: linux.Statx = undefined;
                if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true }, &info)) != .SUCCESS)
                    return error.VolumeDestinationUnavailable;
                const kind = info.mode & linux.S.IFMT;
                const want: u32 = if (file) linux.S.IFREG else linux.S.IFDIR;
                if (kind != want) return error.VolumeDestinationUnavailable;
                return fd;
            },
            .NOENT => {
                if (file) {
                    const created = linux.openat(parent, name, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true, .NOFOLLOW = true }, 0o644);
                    if (linux.errno(created) != .SUCCESS and linux.errno(created) != .EXIST) return error.VolumeDestinationUnavailable;
                    if (linux.errno(created) == .SUCCESS) _ = linux.close(@intCast(created));
                } else {
                    const made = linux.mkdirat(parent, name, 0o755);
                    if (linux.errno(made) != .SUCCESS and linux.errno(made) != .EXIST) return error.VolumeDestinationUnavailable;
                }
            },
            else => return error.VolumeDestinationUnavailable,
        }
    }
    return error.VolumeDestinationUnavailable;
}
