//! Find and check GPU render and NVIDIA device descriptors for the guest.

const std = @import("std");
const linux = std.os.linux;
const filesystem = @import("../filesystem.zig");
const sysctl = @import("../sysctl.zig");
const trace_paths = @import("paths.zig");

const readGuestDescriptorStat = trace_paths.readGuestDescriptorStat;

pub fn logRenderMetadataDenial(log: *sysctl.KernelMessages, pid: linux.pid_t, path: []const u8) void {
    const prefix = "/dev/dri/renderD";
    if (!std.mem.startsWith(u8, path, prefix)) return;
    const minor = std.fmt.parseInt(u8, path[prefix.len..], 10) catch return;
    if (minor < 128) return;
    log.print("Seatbelt: thread {d} renderD{d} metadata denied\n", .{ pid, minor });
}

pub fn renderDescriptor(pid: linux.pid_t, root: linux.fd_t, fd: linux.fd_t, devices: []const filesystem.RenderDevice) ?filesystem.RenderDevice {
    var stat: filesystem.Stat64 = undefined;
    if (linux.errno(readGuestDescriptorStat(pid, root, fd, &stat)) != .SUCCESS) return null;
    if (stat.mode & linux.S.IFMT != linux.S.IFCHR or stat.rdev >> 24 != 226) return null;
    const minor = stat.rdev & 0xffffff;
    for (devices) |device| {
        if (device.minor == minor) return device;
    }
    return null;
}

pub fn nvidiaDescriptor(pid: linux.pid_t, root: linux.fd_t, fd: linux.fd_t) bool {
    var stat: filesystem.Stat64 = undefined;
    if (linux.errno(readGuestDescriptorStat(pid, root, fd, &stat)) != .SUCCESS) return false;
    var buffer: [24]u8 = undefined;
    return filesystem.nvidiaNodePath(stat, &buffer) != null;
}

/// NVIDIA RM escapes are all _IOWR('F', nr, T), which Darwin and Linux encode the same way.
pub fn nvidiaIoctl(command: usize) bool {
    return command >> 30 == 3 and (command >> 8) & 0xff == 'F';
}

test "nvidia ioctls match only read-write 'F' commands" {
    try std.testing.expect(nvidiaIoctl(0xc04846d2)); // NV_ESC_CHECK_VERSION_STR
    try std.testing.expect(nvidiaIoctl(0xc020462b)); // NV_ESC_RM_ALLOC
    try std.testing.expect(!nvidiaIoctl(0x4004667a)); // FIODTYPE
    try std.testing.expect(!nvidiaIoctl(0x804846d2));
    try std.testing.expect(!nvidiaIoctl(0xc0406400)); // DRM_IOCTL_VERSION
    try std.testing.expect(!nvidiaIoctl(0x1c04846d2));
}

pub fn guestRenderDevices(root: linux.fd_t, devices: *[128]filesystem.RenderDevice) []const filesystem.RenderDevice {
    var count: usize = 0;
    var render_path: [40]u8 = undefined;
    const directory: filesystem.OpenHow = .init(.{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true });
    const dri = directory.open(root, "/dev/dri");
    if (linux.errno(dri) != .SUCCESS) return &.{};
    defer _ = linux.close(@intCast(dri));
    for (128..256) |candidate| {
        const path = std.fmt.bufPrintSentinel(&render_path, "renderD{d}", .{candidate}, 0) catch unreachable;
        const opened = linux.openat(@intCast(dri), path.ptr, .{ .PATH = true, .CLOEXEC = true, .NOFOLLOW = true }, 0);
        if (linux.errno(opened) != .SUCCESS) continue;
        const fd: linux.fd_t = @intCast(opened);
        defer _ = linux.close(fd);
        var stat: filesystem.Stat64 = undefined;
        if (linux.errno(stat.read(fd, "", linux.AT.EMPTY_PATH)) != .SUCCESS) continue;
        const device = filesystem.RenderDevice.fromStat(stat) orelse continue;
        if (device.minor != candidate) continue;
        devices[count] = device;
        count += 1;
    }
    return devices[0..count];
}

pub const DrmPrimeHandle = extern struct { handle: u32, flags: u32, fd: linux.fd_t };

/// sync_file ioctls on a fd from DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD. Read-write commands encode the same on Darwin and Linux.
/// The write-only SET_DEADLINE has Darwin's bit 31 in place of Linux's bit 30.
pub fn syncFileIoctl(command: usize) ?usize {
    return switch (command) {
        0xc0303e03, // SYNC_IOC_MERGE
        0xc0383e04, // SYNC_IOC_FILE_INFO
        0x40103e05,
        => command,
        0x80103e05 => 0x40103e05, // SYNC_IOC_SET_DEADLINE
        else => null,
    };
}

test "sync_file ioctls map to the Linux encoding" {
    try std.testing.expectEqual(@as(?usize, 0xc0303e03), syncFileIoctl(0xc0303e03));
    try std.testing.expectEqual(@as(?usize, 0x40103e05), syncFileIoctl(0x80103e05));
    try std.testing.expectEqual(@as(?usize, null), syncFileIoctl(0xc0406400));
}

/// True when the descriptor is a Linux sync_file.
pub fn syncFileDescriptor(pid: linux.pid_t, fd: linux.fd_t) bool {
    var path: [64]u8 = undefined;
    const name = std.fmt.bufPrintSentinel(&path, "/proc/{d}/fd/{d}", .{ pid, fd }, 0) catch unreachable;
    var target: [32]u8 = undefined;
    const length = linux.readlink(name, &target, target.len);
    if (linux.errno(length) != .SUCCESS) return false;
    return std.mem.eql(u8, target[0..length], "anon_inode:sync_file");
}
