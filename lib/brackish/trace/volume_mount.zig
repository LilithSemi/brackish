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

pub const Source = struct {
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
    try bind(root, source.fd, source.directory, guest_path, read_only, 0);
}

/// Binds the source over the guest destination. The destination is made when it is missing.
pub fn bind(root: linux.fd_t, source: linux.fd_t, directory: bool, guest_path: [:0]const u8, read_only: bool, extra_attributes: u64) !void {
    const point = try openMountPoint(root, guest_path, directory);
    var from_buffer: [32]u8 = undefined;
    const from = std.fmt.bufPrintSentinel(&from_buffer, "/proc/self/fd/{d}", .{source}, 0) catch unreachable;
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
    var attributes: MountAttributes = .{ .set = nosuid_nodev | extra_attributes | @as(u64, if (read_only) 0x1 else 0) };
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
pub fn reopenSource(passed: linux.fd_t) !Source {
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

/// The mounts that a guest made with the nullfs type, so that only these can be unmounted.
pub const Nullfs = struct {
    const capacity = 16;
    const name_limit = 255;
    const parent = "/Volumes/";

    const Entry = struct {
        bytes: [parent.len + name_limit]u8 = undefined,
        len: usize = 0,

        fn path(self: *const Entry) []const u8 {
            return self.bytes[0..self.len];
        }
    };

    entries: [capacity]Entry = @splat(.{}),

    /// The destination without a trailing slash when it is exactly /Volumes/NAME.
    pub fn destinationName(destination: []const u8) ?[]const u8 {
        if (!std.mem.startsWith(u8, destination, parent)) return null;
        const trimmed = std.mem.trimEnd(u8, destination, "/");
        const name = trimmed[@min(parent.len, trimmed.len)..];
        if (name.len == 0 or name.len > name_limit or std.mem.indexOfScalar(u8, name, '/') != null) return null;
        if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return null;
        return trimmed;
    }

    fn find(self: *const Nullfs, destination: []const u8) ?usize {
        for (self.entries, 0..) |entry, index| {
            if (entry.len != 0 and std.mem.eql(u8, entry.path(), destination)) return index;
        }
        return null;
    }

    /// Binds the lower directory read-only over /Volumes/NAME and records the mount.
    pub fn mount(self: *Nullfs, root: linux.fd_t, lower: [:0]const u8, destination: []const u8) !void {
        const point = destinationName(destination) orelse return error.InvalidDestination;
        if (self.find(point) != null) return error.VolumeBusy;
        const free = for (self.entries, 0..) |entry, index| {
            if (entry.len == 0) break index;
        } else return error.TooManyMounts;
        const how: filesystem.OpenHow = .init(.{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true });
        const opened = how.open(root, lower);
        if (linux.errno(opened) != .SUCCESS) return error.LowerUnavailable;
        const source: linux.fd_t = @intCast(opened);
        defer _ = linux.close(source);
        var guest_path: [parent.len + name_limit:0]u8 = undefined;
        @memcpy(guest_path[0..point.len], point);
        guest_path[point.len] = 0;
        try bind(root, source, true, guest_path[0..point.len :0], true, 0);
        @memcpy(self.entries[free].bytes[0..point.len], point);
        self.entries[free].len = point.len;
    }

    /// Detaches a mount that mount made and forgets it.
    pub fn unmount(self: *Nullfs, root: linux.fd_t, destination: []const u8) !void {
        const point = destinationName(destination) orelse return error.NotNullfsMount;
        const index = self.find(point) orelse return error.NotNullfsMount;
        var guest_path: [parent.len + name_limit:0]u8 = undefined;
        @memcpy(guest_path[0..point.len], point);
        guest_path[point.len] = 0;
        const how: filesystem.OpenHow = .{
            .flags = @as(u32, @bitCast(linux.O{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true })),
            .resolve = 0x10 | 0x02 | filesystem.OpenHow.no_symlinks,
        };
        const opened = how.open(root, &guest_path);
        if (linux.errno(opened) != .SUCCESS) return error.NotNullfsMount;
        const fd: linux.fd_t = @intCast(opened);
        defer _ = linux.close(fd);
        var to_buffer: [32]u8 = undefined;
        const to = std.fmt.bufPrintSentinel(&to_buffer, "/proc/self/fd/{d}", .{fd}, 0) catch unreachable;
        if (linux.errno(linux.umount2(to, linux.MNT.DETACH)) != .SUCCESS) return error.UnmountFailed;
        self.entries[index].len = 0;
    }
};

test "nullfs destinations are one component below /Volumes" {
    try std.testing.expectEqualStrings("/Volumes/Disk", Nullfs.destinationName("/Volumes/Disk").?);
    try std.testing.expectEqualStrings("/Volumes/Disk", Nullfs.destinationName("/Volumes/Disk/").?);
    try std.testing.expect(Nullfs.destinationName("/Volumes") == null);
    try std.testing.expect(Nullfs.destinationName("/Volumes/") == null);
    try std.testing.expect(Nullfs.destinationName("/Volumes/a/b") == null);
    try std.testing.expect(Nullfs.destinationName("/Volumes/..") == null);
    try std.testing.expect(Nullfs.destinationName("/Volumes/.") == null);
    try std.testing.expect(Nullfs.destinationName("/tmp/a") == null);
}
