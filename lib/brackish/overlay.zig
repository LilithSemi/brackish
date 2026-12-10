const std = @import("std");
const linux = std.os.linux;
const filesystem = @import("filesystem.zig");
const library_overlay = @import("library_overlay.zig");
pub const guest_wayland_name = "wayland-brackish";
pub const guest_dbus_name = "dbus-brackish";
pub const guest_runtime_parent = "/var/run/user";

fn runtimePath(buffer: *[64]u8) ![:0]const u8 {
    return std.fmt.bufPrintSentinel(buffer, guest_runtime_parent ++ "/{d}", .{linux.geteuid()}, 0);
}

pub fn mountWaylandSocket(root: linux.fd_t, source: [:0]const u8) !void {
    return mountRuntimeSocket(root, source, guest_wayland_name) catch |err| switch (err) {
        error.InvalidSocketPath => error.InvalidWaylandDisplayPath,
        error.SocketNotFound => error.WaylandDisplayNotFound,
        error.InvalidSocket => error.InvalidWaylandSocket,
        error.SocketMountTargetUnavailable => error.WaylandMountTargetUnavailable,
        error.SocketMountFailed => error.WaylandSocketMountFailed,
        else => |other| other,
    };
}

pub fn mountInputFifo(root: linux.fd_t, source: [:0]const u8, name: [:0]const u8) !void {
    const opened = linux.openat(linux.AT.FDCWD, source, .{ .PATH = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return error.DesktopInputDeviceUnavailable;
    const fifo: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fifo);
    if (fileType(fifo) != linux.S.IFIFO) return error.DesktopInputDeviceUnavailable;

    const dev = try openGuestDirectory(root, "/dev");
    defer _ = linux.close(dev);
    const created = linux.openat(dev, name, .{ .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600);
    switch (linux.errno(created)) {
        .SUCCESS => _ = linux.close(@intCast(created)),
        .EXIST => {},
        else => return error.DesktopInputDeviceUnavailable,
    }
    const target = linux.openat(dev, name, .{ .PATH = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (linux.errno(target) != .SUCCESS) return error.DesktopInputDeviceUnavailable;
    const destination: linux.fd_t = @intCast(target);
    defer _ = linux.close(destination);
    const kind = fileType(destination) orelse return error.DesktopInputDeviceUnavailable;
    if (kind != linux.S.IFREG and kind != linux.S.IFCHR and kind != linux.S.IFIFO)
        return error.DesktopInputDeviceUnavailable;
    var from_buffer: [64]u8 = undefined;
    var to_buffer: [64]u8 = undefined;
    const from = try std.fmt.bufPrintSentinel(&from_buffer, "/proc/self/fd/{d}", .{fifo}, 0);
    const to = try std.fmt.bufPrintSentinel(&to_buffer, "/proc/self/fd/{d}", .{destination}, 0);
    if (linux.errno(linux.mount(from, to, null, linux.MS.BIND, 0)) != .SUCCESS)
        return error.DesktopInputDeviceUnavailable;
}

pub fn mountRuntimeSocket(root: linux.fd_t, source: [:0]const u8, name: [:0]const u8) !void {
    if (source.len == 0 or source[0] != '/' or std.mem.indexOfScalar(u8, source, 0) != null)
        return error.InvalidSocketPath;
    const opened = linux.openat(linux.AT.FDCWD, source, .{ .PATH = true, .CLOEXEC = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return error.SocketNotFound;
    const socket: linux.fd_t = @intCast(opened);
    defer _ = linux.close(socket);
    if (fileType(socket) != linux.S.IFSOCK) return error.InvalidSocket;

    var runtime_buffer: [64]u8 = undefined;
    const runtime = try openGuestDirectory(root, try runtimePath(&runtime_buffer));
    defer _ = linux.close(runtime);
    const created = linux.openat(runtime, name, .{ .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600);
    switch (linux.errno(created)) {
        .SUCCESS => _ = linux.close(@intCast(created)),
        .EXIST => {},
        else => return error.SocketMountTargetUnavailable,
    }
    const target = linux.openat(runtime, name, .{ .PATH = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (linux.errno(target) != .SUCCESS) return error.SocketMountTargetUnavailable;
    const destination: linux.fd_t = @intCast(target);
    defer _ = linux.close(destination);
    if (fileType(destination) != linux.S.IFREG) return error.SocketMountTargetUnavailable;

    var socket_buffer: [64]u8 = undefined;
    var target_buffer: [64]u8 = undefined;
    const from = try std.fmt.bufPrintSentinel(&socket_buffer, "/proc/self/fd/{d}", .{socket}, 0);
    const to = try std.fmt.bufPrintSentinel(&target_buffer, "/proc/self/fd/{d}", .{destination}, 0);
    if (linux.errno(linux.mount(from, to, null, linux.MS.BIND, 0)) != .SUCCESS)
        return error.SocketMountFailed;
}

pub fn mountAvailableRenderNodes(root: linux.fd_t) void {
    const opened = linux.openat(linux.AT.FDCWD, "/dev/dri", .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return;
    const directory: linux.fd_t = @intCast(opened);
    defer _ = linux.close(directory);
    for (128..256) |candidate| {
        var filename: [24]u8 = undefined;
        const name = std.fmt.bufPrintSentinel(&filename, "renderD{d}", .{candidate}, 0) catch unreachable;
        const node = linux.openat(directory, name, .{ .PATH = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
        if (linux.errno(node) != .SUCCESS) continue;
        const source: linux.fd_t = @intCast(node);
        defer _ = linux.close(source);
        var stat: filesystem.Stat64 = undefined;
        if (linux.errno(stat.read(source, "", linux.AT.EMPTY_PATH)) != .SUCCESS) continue;
        const device = filesystem.RenderDevice.fromStat(stat) orelse continue;
        if (device.minor != candidate) continue;
        if (linux.errno(linux.faccessat(source, "", linux.R_OK | linux.W_OK, linux.AT.EMPTY_PATH | 0x200)) != .SUCCESS) // AT_EACCESS
            continue;
        const dev = openGuestDirectory(root, "/dev") catch return;
        defer _ = linux.close(dev);
        makeGuestDirectory(dev, "dri", 0o755) catch return;
        const dri = openGuestDirectory(root, "/dev/dri") catch return;
        defer _ = linux.close(dri);
        mountDeviceNode(dri, source, name) catch continue;
    }
}

/// Mount the NVIDIA RM control node and its GPU nodes. GPU nodes are useless without the control node.
pub fn mountAvailableNvidiaNodes(root: linux.fd_t) void {
    const dev = openGuestDirectory(root, "/dev") catch return;
    defer _ = linux.close(dev);
    mountNvidiaNode(dev, "nvidiactl", filesystem.nvidia_control_minor) catch return;
    for (0..filesystem.nvidia_max_gpus) |minor| {
        var filename: [16]u8 = undefined;
        const name = std.fmt.bufPrintSentinel(&filename, "nvidia{d}", .{minor}, 0) catch unreachable;
        mountNvidiaNode(dev, name, @intCast(minor)) catch continue;
    }
}

fn mountNvidiaNode(dev: linux.fd_t, name: [:0]const u8, minor: u32) !void {
    var path: [24]u8 = undefined;
    const host = std.fmt.bufPrintSentinel(&path, "/dev/{s}", .{name}, 0) catch unreachable;
    const node = linux.openat(linux.AT.FDCWD, host, .{ .PATH = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (linux.errno(node) != .SUCCESS) return error.NvidiaNodeUnavailable;
    const source: linux.fd_t = @intCast(node);
    defer _ = linux.close(source);
    var stat: filesystem.Stat64 = undefined;
    if (linux.errno(stat.read(source, "", linux.AT.EMPTY_PATH)) != .SUCCESS or
        stat.mode & linux.S.IFMT != linux.S.IFCHR or stat.rdev != filesystem.nvidia_major << 24 | minor)
        return error.NvidiaNodeUnavailable;
    if (linux.errno(linux.faccessat(source, "", linux.R_OK | linux.W_OK, linux.AT.EMPTY_PATH | 0x200)) != .SUCCESS) // AT_EACCESS
        return error.NvidiaNodeUnavailable;
    try mountDeviceNode(dev, source, name);
}

fn mountDeviceNode(directory: linux.fd_t, source: linux.fd_t, name: [:0]const u8) !void {
    // A restarted instance keeps the placeholder from its last start in the upper directory.
    var created = linux.openat(directory, name, .{ .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600);
    const placeholder = linux.errno(created) == .EXIST;
    if (placeholder) created = linux.openat(directory, name, .{ .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (linux.errno(created) != .SUCCESS) return error.DeviceNodeMountFailed;
    const destination: linux.fd_t = @intCast(created);
    defer _ = linux.close(destination);
    if (placeholder and fileType(destination) != linux.S.IFREG) return error.DeviceNodeMountFailed;
    errdefer if (!placeholder) {
        _ = linux.unlinkat(directory, name, 0);
    };
    var source_buffer: [64]u8 = undefined;
    var target_buffer: [64]u8 = undefined;
    const from = try std.fmt.bufPrintSentinel(&source_buffer, "/proc/self/fd/{d}", .{source}, 0);
    const to = try std.fmt.bufPrintSentinel(&target_buffer, "/proc/self/fd/{d}", .{destination}, 0);
    if (linux.errno(linux.mount(from, to, null, linux.MS.BIND, 0)) != .SUCCESS)
        return error.DeviceNodeMountFailed;
}

fn fileType(fd: linux.fd_t) ?u16 {
    var stat: linux.Statx = undefined;
    const result = linux.statx(fd, "", linux.AT.EMPTY_PATH, @bitCast(@as(u32, 1)), &stat);
    if (linux.errno(result) != .SUCCESS or !stat.mask.TYPE) return null;
    return stat.mode & linux.S.IFMT;
}

fn canonicalDirectory(path: [:0]const u8, buffer: *[linux.PATH_MAX]u8) ![:0]u8 {
    const opened = linux.openat(linux.AT.FDCWD, path, .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return error.OverlayDirectoryUnavailable;
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    var label: [64]u8 = undefined;
    const link = try std.fmt.bufPrintSentinel(&label, "/proc/self/fd/{d}", .{fd}, 0);
    const length = linux.readlinkat(linux.AT.FDCWD, link, buffer, buffer.len);
    if (linux.errno(length) != .SUCCESS or length >= buffer.len) return error.OverlayDirectoryUnavailable;
    buffer[length] = 0;
    const result = buffer[0..length :0];
    if (std.mem.indexOfAny(u8, result, ":,\\\n") != null) return error.InvalidOverlayPath;
    return result;
}

fn makeDirectory(workspace: [:0]const u8, name: []const u8, path: *[linux.PATH_MAX]u8) ![:0]u8 {
    const directory = try std.fmt.bufPrintSentinel(path, "{s}/{s}", .{ workspace, name }, 0);
    switch (linux.errno(linux.mkdirat(linux.AT.FDCWD, directory, 0o700))) {
        .SUCCESS, .EXIST => {},
        else => return error.OverlayDirectoryUnavailable,
    }
    const opened = linux.openat(linux.AT.FDCWD, directory, .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true, .NOFOLLOW = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return error.OverlayDirectoryUnavailable;
    _ = linux.close(@intCast(opened));
    return directory;
}

/// Make a directory that every guest user must pass through, such as /dev
/// or /nix. A job can run as another user than the daemon.
fn makeSharedDirectory(workspace: [:0]const u8, name: []const u8, path: *[linux.PATH_MAX]u8) ![:0]u8 {
    const directory = try makeDirectory(workspace, name, path);
    if (linux.errno(linux.fchmodat(linux.AT.FDCWD, directory, 0o755)) != .SUCCESS) return error.OverlayDirectoryUnavailable;
    return directory;
}

fn mountTemporaryDirectory(root: [:0]const u8, name: []const u8, extra_flags: u32) !void {
    var buffer: [linux.PATH_MAX]u8 = undefined;
    const path = try makeDirectory(root, name, &buffer);
    // POSIX shared memory is one namespace for all guest users, as on Darwin.
    // Each object keeps its own mode.
    const options = "mode=1777";
    const flags = linux.MS.NOSUID | linux.MS.NODEV | extra_flags;
    if (linux.errno(linux.mount("tmpfs", path, "tmpfs", flags, @intFromPtr(options.ptr))) != .SUCCESS)
        return error.TemporaryDirectoryMountFailed;
}

fn openGuestDirectory(root: linux.fd_t, path: [:0]const u8) !linux.fd_t {
    const how: filesystem.OpenHow = .init(.{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true });
    const result = how.open(root, path.ptr);
    return switch (linux.errno(result)) {
        .SUCCESS => @intCast(result),
        .NOENT => error.RuntimeDirectoryNotFound,
        else => error.RuntimeDirectoryUnavailable,
    };
}

fn makeGuestDirectory(root: linux.fd_t, name: [:0]const u8, mode: linux.mode_t) !void {
    switch (linux.errno(linux.mkdirat(root, name, mode))) {
        .SUCCESS, .EXIST => {},
        else => return error.RuntimeDirectoryUnavailable,
    }
}

fn prepareRuntimeParents(lower: [:0]const u8, upper: [:0]const u8) !void {
    try prepareWritableGuestPath(lower, upper, guest_runtime_parent, &.{ guest_runtime_parent, "/var/run", "/var", "/" }, 0o755);
}

fn prepareUserFolders(lower: [:0]const u8, upper: [:0]const u8) !void {
    const directory = "/private/var/folders";
    try prepareWritableGuestPath(lower, upper, directory, &.{ directory, "/private/var", "/private", "/" }, 0o755);
    // The lower layer is read-only. libSystem makes the per-user folders in this directory.
    const shared = directory ++ "/pd";
    try prepareWritableGuestPath(lower, upper, shared, &.{ shared, directory, "/private/var", "/private", "/" }, 0o1777);
}

fn prepareSecurityDirectory(lower: [:0]const u8, upper: [:0]const u8) !void {
    var buffer: [linux.PATH_MAX]u8 = undefined;
    const secd = try std.fmt.bufPrintSentinel(&buffer, "{s}/usr/libexec/secd", .{lower}, 0);
    if (linux.errno(linux.faccessat(linux.AT.FDCWD, secd, linux.X_OK, 0)) != .SUCCESS) return;
    const directory = "/var/db/secd";
    try prepareWritableGuestPath(lower, upper, directory, &.{ directory, "/var/db", "/var", "/" }, 0o700);
}

const launch_overrides_directory = "/var/db/launchd/com.apple.launchd";
const launch_overrides = "overrides.plist";
// The desktop session starts with a desktop job. diskarbitrationd exits at once for a guest user, and a lookup
// of its service would wait for it for ever. sshd cannot make host keys as a guest user, and launchd starts it
// again each time it exits.
const launch_overrides_contents =
    \\<?xml version="1.0" encoding="UTF-8"?>
    \\<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
    \\<plist version="1.0">
    \\<dict>
    \\  <key>org.puredarwin.argon</key>
    \\  <dict>
    \\    <key>Disabled</key>
    \\    <true/>
    \\  </dict>
    \\  <key>com.apple.diskarbitrationd</key>
    \\  <dict>
    \\    <key>Disabled</key>
    \\    <true/>
    \\  </dict>
    \\  <key>org.puredarwin.sshd</key>
    \\  <dict>
    \\    <key>Disabled</key>
    \\    <true/>
    \\  </dict>
    \\</dict>
    \\</plist>
    \\
;

fn hasLaunchDaemons(lower: [:0]const u8) bool {
    var buffer: [linux.PATH_MAX]u8 = undefined;
    const plist = std.fmt.bufPrintSentinel(&buffer, "{s}/System/Library/LaunchDaemons/", .{lower}, 0) catch return false;
    return linux.errno(linux.faccessat(linux.AT.FDCWD, plist, linux.F_OK, 0)) == .SUCCESS;
}

fn prepareLaunchOverrides(lower: [:0]const u8, upper: [:0]const u8) !void {
    if (!hasLaunchDaemons(lower)) return;
    const directory = launch_overrides_directory;
    try prepareWritableGuestPath(lower, upper, directory, &.{ directory, "/var/db/launchd", "/var/db", "/var", "/" }, 0o755);
}

/// An existing overrides file stays as it is.
fn writeLaunchOverrides(merged: [:0]const u8, lower: [:0]const u8) !void {
    if (!hasLaunchDaemons(lower)) return;
    const opened = linux.openat(linux.AT.FDCWD, merged, .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return error.RuntimeDirectoryUnavailable;
    const root: linux.fd_t = @intCast(opened);
    defer _ = linux.close(root);
    const directory = try openGuestDirectory(root, launch_overrides_directory);
    defer _ = linux.close(directory);
    const created = linux.openat(directory, launch_overrides, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true, .CLOEXEC = true }, 0o644);
    switch (linux.errno(created)) {
        .SUCCESS => {},
        .EXIST => return,
        else => return error.OverlayDirectoryUnavailable,
    }
    const file: linux.fd_t = @intCast(created);
    defer _ = linux.close(file);
    if (linux.errno(linux.write(file, launch_overrides_contents.ptr, launch_overrides_contents.len)) != .SUCCESS)
        return error.OverlayDirectoryUnavailable;
}

fn prepareWritableGuestPath(lower: [:0]const u8, upper: [:0]const u8, target: []const u8, prefixes: []const [:0]const u8, leaf_mode: linux.mode_t) !void {
    const flags: linux.O = .{ .PATH = true, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true };
    const lower_opened = linux.openat(linux.AT.FDCWD, lower, flags, 0);
    if (linux.errno(lower_opened) != .SUCCESS) return error.RuntimeDirectoryUnavailable;
    const lower_fd: linux.fd_t = @intCast(lower_opened);
    defer _ = linux.close(lower_fd);

    // Stage writable copies of the ancestors, including when /var or run is a
    // guest symlink. Root ownership in the lower layer may be unmapped.
    var canonical: [linux.PATH_MAX]u8 = undefined;
    var path: [linux.PATH_MAX]u8 = undefined;
    const relative = for (prefixes) |prefix| {
        const fd = openGuestDirectory(lower_fd, prefix) catch |err| switch (err) {
            error.RuntimeDirectoryNotFound => continue,
            else => return err,
        };
        defer _ = linux.close(fd);
        var link: [64]u8 = undefined;
        const proc_path = try std.fmt.bufPrintSentinel(&link, "/proc/self/fd/{d}", .{fd}, 0);
        const length = linux.readlinkat(linux.AT.FDCWD, proc_path, &canonical, canonical.len);
        if (linux.errno(length) != .SUCCESS or length >= canonical.len or !overlaps(lower, canonical[0..length]))
            return error.RuntimeDirectoryUnavailable;
        const parent = std.mem.trim(u8, canonical[lower.len..length], "/");
        const tail = std.mem.trim(u8, target[prefix.len..], "/");
        break try std.fmt.bufPrint(&path, "{s}/{s}", .{ parent, tail });
    } else return error.RuntimeDirectoryUnavailable;

    const upper_opened = linux.openat(linux.AT.FDCWD, upper, flags, 0);
    if (linux.errno(upper_opened) != .SUCCESS) return error.RuntimeDirectoryUnavailable;
    var directory: linux.fd_t = @intCast(upper_opened);
    defer _ = linux.close(directory);
    var parts = std.mem.tokenizeScalar(u8, relative, '/');
    while (parts.next()) |part| {
        var buffer: [linux.PATH_MAX]u8 = undefined;
        const name = try std.fmt.bufPrintSentinel(&buffer, "{s}", .{part}, 0);
        try makeGuestDirectory(directory, name, if (parts.peek() == null) leaf_mode else 0o755);
        const next = linux.openat(directory, name, flags, 0);
        if (linux.errno(next) != .SUCCESS) return error.RuntimeDirectoryUnavailable;
        _ = linux.close(directory);
        directory = @intCast(next);
        // The daemon's umask must not strip write access from shared sticky
        // directories. Repair existing upper layers on startup as well.
        if (parts.peek() == null and leaf_mode == 0o1777 and
            linux.errno(linux.fchmodat(directory, ".", leaf_mode)) != .SUCCESS)
            return error.RuntimeDirectoryUnavailable;
    }
}

fn mountRuntimeDirectory(merged: [:0]const u8) !void {
    const opened = linux.openat(linux.AT.FDCWD, merged, .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return error.RuntimeDirectoryUnavailable;
    const root: linux.fd_t = @intCast(opened);
    defer _ = linux.close(root);
    const user = try openGuestDirectory(root, guest_runtime_parent);
    defer _ = linux.close(user);
    var uid_buffer: [16]u8 = undefined;
    const uid = try std.fmt.bufPrintSentinel(&uid_buffer, "{d}", .{linux.geteuid()}, 0);
    try makeGuestDirectory(user, uid, 0o700);
    const opened_target = linux.openat(user, uid, .{ .PATH = true, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (linux.errno(opened_target) != .SUCCESS) return error.RuntimeDirectoryUnavailable;
    const target_fd: linux.fd_t = @intCast(opened_target);
    defer _ = linux.close(target_fd);
    var target_buffer: [64]u8 = undefined;
    const target = try std.fmt.bufPrintSentinel(&target_buffer, "/proc/self/fd/{d}", .{target_fd}, 0);
    const flags = linux.MS.NOSUID | linux.MS.NODEV | linux.MS.NOEXEC;
    if (linux.errno(linux.mount("tmpfs", target, "tmpfs", flags, @intFromPtr("mode=0700".ptr))) != .SUCCESS)
        return error.TemporaryDirectoryMountFailed;
    var runtime_buffer: [64]u8 = undefined;
    const runtime = try openGuestDirectory(root, try runtimePath(&runtime_buffer));
    defer _ = linux.close(runtime);
    try makeGuestDirectory(runtime, "zsh", 0o700);
}

fn mountNixStore(root: [:0]const u8) !void {
    const source = "/nix/store";
    const flags: linux.O = .{ .PATH = true, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true };
    const opened = linux.openat(linux.AT.FDCWD, source, flags, 0);
    switch (linux.errno(opened)) {
        .NOENT, .NOTDIR => return,
        .SUCCESS => {},
        else => return error.NixStoreUnavailable,
    }
    defer _ = linux.close(@intCast(opened));
    var nix_buffer: [linux.PATH_MAX]u8 = undefined;
    const nix = try makeSharedDirectory(root, "nix", &nix_buffer);
    var store_buffer: [linux.PATH_MAX]u8 = undefined;
    const store = try makeSharedDirectory(nix, "store", &store_buffer);

    var from_buffer: [64]u8 = undefined;
    const from = try std.fmt.bufPrintSentinel(&from_buffer, "/proc/self/fd/{d}", .{opened}, 0);
    if (linux.errno(linux.mount(from, store, null, linux.MS.BIND, 0)) != .SUCCESS)
        return error.NixStoreMountFailed;
    const options = linux.MS.BIND | linux.MS.REMOUNT | linux.MS.RDONLY | linux.MS.NOSUID | linux.MS.NODEV;
    if (linux.errno(linux.mount(null, store, null, options, 0)) != .SUCCESS) {
        _ = linux.umount2(store, linux.MNT.DETACH);
        return error.NixStoreReadOnlyMountFailed;
    }
}

fn writeMap(path: [:0]const u8, value: []const u8) !void {
    const opened = linux.openat(linux.AT.FDCWD, path, .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return error.OverlayIdMappingFailed;
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    if (linux.write(fd, value.ptr, value.len) != value.len) return error.OverlayIdMappingFailed;
}

/// Enter new user, mount and IPC namespaces where every ID maps to itself.
/// A process in a new user namespace has no capabilities in the parent
/// namespace, so it can map only its own ID. A helper that stays in the
/// parent namespace writes the full mapping, as newuidmap does.
fn unshareWithIdentityMap() !void {
    // Read the maps before the fork. Each range becomes a range that maps to
    // itself, so the new namespace sees the same IDs as this one.
    var maps: [2][identity_map_capacity]u8 = undefined;
    var lengths: [2]usize = undefined;
    for ([_][:0]const u8{ "/proc/self/uid_map", "/proc/self/gid_map" }, &maps, &lengths) |path, *map, *length|
        length.* = try identityMap(path, map);
    var gate: [2]linux.fd_t = undefined;
    if (linux.errno(linux.pipe2(&gate, .{ .CLOEXEC = true })) != .SUCCESS) return error.OverlayIdMappingFailed;
    const parent = linux.getpid();
    const forked = linux.fork();
    if (linux.errno(forked) != .SUCCESS) {
        _ = linux.close(gate[0]);
        _ = linux.close(gate[1]);
        return error.OverlayIdMappingFailed;
    }
    if (forked == 0) {
        _ = linux.close(gate[1]);
        var byte: u8 = undefined;
        while (true) {
            const count = linux.read(gate[0], @ptrCast(&byte), 1);
            if (linux.errno(count) == .INTR) continue;
            if (count != 1) linux.exit(1); // The parent could not unshare.
            break;
        }
        var path_buffer: [64]u8 = undefined;
        for ([_][]const u8{ "uid_map", "gid_map" }, maps, lengths) |name, map, length| {
            const path = std.fmt.bufPrintSentinel(&path_buffer, "/proc/{d}/{s}", .{ parent, name }, 0) catch linux.exit(1);
            writeMap(path, map[0..length]) catch linux.exit(1);
        }
        linux.exit(0);
    }
    _ = linux.close(gate[0]);
    const unshared = linux.errno(linux.unshare(linux.CLONE.NEWUSER | linux.CLONE.NEWNS | linux.CLONE.NEWIPC)) == .SUCCESS;
    if (unshared) _ = linux.write(gate[1], "m", 1);
    _ = linux.close(gate[1]);
    var raw_status: i32 = 0;
    while (true) {
        const result = linux.waitpid(@intCast(forked), &raw_status, 0);
        if (linux.errno(result) == .INTR) continue;
        if (linux.errno(result) != .SUCCESS) return error.OverlayIdMappingFailed;
        break;
    }
    if (!unshared) return error.OverlayNamespaceUnavailable;
    const status: u32 = @bitCast(raw_status);
    if (!linux.W.IFEXITED(status) or linux.W.EXITSTATUS(status) != 0) return error.OverlayIdMappingFailed;
}

/// The kernel allows 340 ranges in a map.
const identity_map_capacity = 340 * 3 * 11;

/// Read an ID map of this namespace and write each range as a range that
/// maps to itself. Returns the length of the new map.
fn identityMap(path: [:0]const u8, out: *[identity_map_capacity]u8) !usize {
    var input: [identity_map_capacity]u8 = undefined;
    const opened = linux.openat(linux.AT.FDCWD, path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return error.OverlayIdMappingFailed;
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    const count = linux.read(fd, &input, input.len);
    if (linux.errno(count) != .SUCCESS or count == 0 or count == input.len) return error.OverlayIdMappingFailed;
    return identityRanges(input[0..count], out) orelse error.OverlayIdMappingFailed;
}

fn identityRanges(map: []const u8, out: []u8) ?usize {
    var writer: std.Io.Writer = .fixed(out);
    var lines = std.mem.tokenizeScalar(u8, map, '\n');
    while (lines.next()) |line| {
        var fields = std.mem.tokenizeAny(u8, line, " \t");
        const inside = fields.next() orelse return null;
        _ = fields.next() orelse return null;
        const length = fields.next() orelse return null;
        writer.print("{s} {s} {s}\n", .{ inside, inside, length }) catch return null;
    }
    return writer.buffered().len;
}

test "an identity map keeps the IDs of this namespace" {
    var out: [128]u8 = undefined;
    const length = identityRanges("         0       1000          1\n         1     100000      65536\n", &out).?;
    try std.testing.expectEqualStrings("0 0 1\n1 1 65536\n", out[0..length]);
    const host = identityRanges("         0          0 4294967295\n", &out).?;
    try std.testing.expectEqualStrings("0 0 4294967295\n", out[0..host]);
}

fn overlaps(parent: []const u8, child: []const u8) bool {
    return std.mem.eql(u8, parent, "/") or std.mem.eql(u8, parent, child) or
        (child.len > parent.len and std.mem.startsWith(u8, child, parent) and child[parent.len] == '/');
}

fn prepareTemporaryDirectory(lower: [:0]const u8, upper: [:0]const u8) !void {
    var lower_tmp: [linux.PATH_MAX]u8 = undefined;
    const path = try std.fmt.bufPrintSentinel(&lower_tmp, "{s}/tmp", .{lower}, 0);
    var link: [64]u8 = undefined;
    const length = linux.readlinkat(linux.AT.FDCWD, path, &link, link.len);
    var scratch: [linux.PATH_MAX]u8 = undefined;
    const temporary = if (linux.errno(length) == .SUCCESS) temporary: {
        const target = link[0..length];
        if (!std.mem.eql(u8, target, "private/tmp") and !std.mem.eql(u8, target, "/private/tmp")) return;
        var private_buffer: [linux.PATH_MAX]u8 = undefined;
        const private = try makeDirectory(upper, "private", &private_buffer);
        // Other users must reach /private/tmp through /private.
        if (linux.errno(linux.fchmodat(linux.AT.FDCWD, private, 0o755)) != .SUCCESS) return error.OverlayDirectoryUnavailable;
        break :temporary try makeDirectory(private, "tmp", &scratch);
    } else switch (linux.errno(length)) {
        .NOENT, .INVAL => try makeDirectory(upper, "tmp", &scratch),
        else => return error.OverlayDirectoryUnavailable,
    };
    // As on Darwin, every user can make files in /tmp, but only remove their own.
    if (linux.errno(linux.fchmodat(linux.AT.FDCWD, temporary, 0o1777)) != .SUCCESS) return error.OverlayDirectoryUnavailable;
}

fn prepareHomeDirectory(lower: [:0]const u8, upper: [:0]const u8) !void {
    var path: [linux.PATH_MAX]u8 = undefined;
    const lower_var = try std.fmt.bufPrintSentinel(&path, "{s}/var", .{lower}, 0);
    const directory_flags: linux.O = .{ .PATH = true, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true };
    const var_result = linux.openat(linux.AT.FDCWD, lower_var, directory_flags, 0);
    if (linux.errno(var_result) != .SUCCESS) return;
    const var_fd: linux.fd_t = @intCast(var_result);
    defer _ = linux.close(var_fd);
    const home_result = linux.openat(var_fd, "root", directory_flags, 0);
    if (linux.errno(home_result) != .SUCCESS) return;
    const home_fd: linux.fd_t = @intCast(home_result);
    defer _ = linux.close(home_fd);

    const upper_var = try std.fmt.bufPrintSentinel(&path, "{s}/var", .{upper}, 0);
    switch (linux.errno(linux.mkdirat(linux.AT.FDCWD, upper_var, 0o755))) {
        .SUCCESS, .EXIST => {},
        else => return error.OverlayDirectoryUnavailable,
    }
    const upper_result = linux.openat(linux.AT.FDCWD, upper_var, directory_flags, 0);
    // An explicit upper-layer path can intentionally redirect the guest home.
    switch (linux.errno(upper_result)) {
        .SUCCESS => {},
        .LOOP, .NOTDIR => return,
        else => return error.OverlayDirectoryUnavailable,
    }
    const upper_fd: linux.fd_t = @intCast(upper_result);
    defer _ = linux.close(upper_fd);
    switch (linux.errno(linux.mkdirat(upper_fd, "root", 0o700))) {
        .SUCCESS, .EXIST => {},
        else => return error.OverlayDirectoryUnavailable,
    }

    // A packaged .cache directory may itself be read-only even after the
    // home directory is writable. Keep a lower-layer symlink in place.
    const cache = linux.openat(home_fd, ".cache", directory_flags, 0);
    switch (linux.errno(cache)) {
        .SUCCESS => _ = linux.close(@intCast(cache)),
        .NOENT => {},
        else => return,
    }
    const upper_home = linux.openat(upper_fd, "root", directory_flags, 0);
    switch (linux.errno(upper_home)) {
        .SUCCESS => {},
        .LOOP, .NOTDIR => return,
        else => return error.OverlayDirectoryUnavailable,
    }
    const upper_home_fd: linux.fd_t = @intCast(upper_home);
    defer _ = linux.close(upper_home_fd);
    switch (linux.errno(linux.mkdirat(upper_home_fd, ".cache", 0o700))) {
        .SUCCESS, .EXIST => {},
        else => return error.OverlayDirectoryUnavailable,
    }
}

/// Mount in a private user and mount namespace. Call before starting host threads.
pub fn mount(lower_path: [:0]const u8, workspace_path: [:0]const u8, expose_host_store: bool, merged_buffer: *[linux.PATH_MAX]u8) ![:0]const u8 {
    var lower_buffer: [linux.PATH_MAX]u8 = undefined;
    var workspace_buffer: [linux.PATH_MAX]u8 = undefined;
    const lower = try canonicalDirectory(lower_path, &lower_buffer);
    const workspace = try canonicalDirectory(workspace_path, &workspace_buffer);
    if (overlaps(lower, workspace) or overlaps(workspace, lower)) return error.OverlappingOverlayPaths;
    var upper_buffer: [linux.PATH_MAX]u8 = undefined;
    var work_buffer: [linux.PATH_MAX]u8 = undefined;
    const upper = try makeDirectory(workspace, "upper", &upper_buffer);
    try prepareTemporaryDirectory(lower, upper);
    try prepareHomeDirectory(lower, upper);
    try prepareRuntimeParents(lower, upper);
    try prepareWritableGuestPath(lower, upper, "/var/tmp", &.{ "/var/tmp", "/var", "/" }, 0o1777);
    try prepareUserFolders(lower, upper);
    try prepareSecurityDirectory(lower, upper);
    try prepareLaunchOverrides(lower, upper);
    try prepareWritableGuestPath(lower, upper, library_overlay.overlay_root, &.{ library_overlay.overlay_root, "/System/Library/Brackish", "/System/Library", "/System", "/" }, 0o755);
    try prepareWritableGuestPath(lower, upper, library_overlay.original_root, &.{ library_overlay.original_root, "/System/Library/Brackish", "/System/Library", "/System", "/" }, 0o755);
    var dev_buffer: [linux.PATH_MAX]u8 = undefined;
    const dev = try makeSharedDirectory(upper, "dev", &dev_buffer);
    var pts_buffer: [linux.PATH_MAX]u8 = undefined;
    _ = try makeSharedDirectory(dev, "pts", &pts_buffer);
    var ptmx_buffer: [linux.PATH_MAX]u8 = undefined;
    const ptmx = try std.fmt.bufPrintSentinel(&ptmx_buffer, "{s}/ptmx", .{dev}, 0);
    switch (linux.errno(linux.symlinkat("pts/ptmx", linux.AT.FDCWD, ptmx))) {
        .SUCCESS => {},
        .EXIST => {
            var target: [9]u8 = undefined;
            const length = linux.readlinkat(linux.AT.FDCWD, ptmx, &target, target.len);
            if (length != "pts/ptmx".len or !std.mem.eql(u8, target[0..length], "pts/ptmx"))
                return error.PseudoterminalMountFailed;
        },
        else => return error.PseudoterminalMountFailed,
    }
    const work = try makeDirectory(workspace, "work", &work_buffer);
    const merged = try makeDirectory(workspace, "root", merged_buffer);
    var options_buffer: [3 * linux.PATH_MAX + 64]u8 = undefined;
    const options = try std.fmt.bufPrintSentinel(&options_buffer, "userxattr,lowerdir={s},upperdir={s},workdir={s}", .{ lower, upper, work }, 0);
    const uid = linux.geteuid();
    const gid = linux.getegid();
    var mapping: [32]u8 = undefined;
    if (uid == 0) {
        // Root maps every ID to itself, so exec jobs can run as other users
        // and their files keep their owners on the host. The namespace gives
        // root no more than it has outside.
        try unshareWithIdentityMap();
    } else {
        if (linux.errno(linux.unshare(linux.CLONE.NEWUSER | linux.CLONE.NEWNS | linux.CLONE.NEWIPC)) != .SUCCESS)
            return error.OverlayNamespaceUnavailable;
        // An unprivileged user can map only its own IDs.
        try writeMap("/proc/self/uid_map", try std.fmt.bufPrint(&mapping, "{d} {d} 1\n", .{ uid, uid }));
        try writeMap("/proc/self/setgroups", "deny\n");
        try writeMap("/proc/self/gid_map", try std.fmt.bufPrint(&mapping, "{d} {d} 1\n", .{ gid, gid }));
    }
    if (linux.errno(linux.mount(null, "/", null, linux.MS.PRIVATE | linux.MS.REC, 0)) != .SUCCESS)
        return error.OverlayNamespaceUnavailable;
    if (linux.errno(linux.mount("overlay", merged, "overlay", 0, @intFromPtr(options.ptr))) != .SUCCESS)
        return error.OverlayMountFailed;
    const pts = try std.fmt.bufPrintSentinel(&pts_buffer, "{s}/dev/pts", .{merged}, 0);
    const pts_options = "newinstance,ptmxmode=0666,mode=0620";
    if (linux.errno(linux.mount("devpts", pts, "devpts", linux.MS.NOSUID | linux.MS.NOEXEC, @intFromPtr(pts_options.ptr))) != .SUCCESS)
        return error.PseudoterminalMountFailed;
    try mountRuntimeDirectory(merged);
    try writeLaunchOverrides(merged, lower);
    var shipped_buffer: [linux.PATH_MAX]u8 = undefined;
    if (library_overlay.shippedDirectory(&shipped_buffer)) |shipped| try library_overlay.install(shipped, merged);
    try mountTemporaryDirectory(merged, filesystem.shared_memory_directory, 0);
    if (expose_host_store) try mountNixStore(merged);
    return merged;
}
