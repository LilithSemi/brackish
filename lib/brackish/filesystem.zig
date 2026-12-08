const std = @import("std");
const linux = std.os.linux;
const sandbox_profile = @import("sandbox_profile.zig");
pub const shared_memory_directory = ".brackish-shm";

pub fn configurationDirectory(root: linux.fd_t) ![]const u8 {
    var link: [linux.PATH_MAX]u8 = undefined;
    const length = linux.readlinkat(root, "etc", &link, link.len);
    return switch (linux.errno(length)) {
        .INVAL, .NOENT => "etc",
        .SUCCESS => if (std.mem.eql(u8, link[0..length], "/private/etc") or
            std.mem.eql(u8, link[0..length], "private/etc")) "private/etc" else error.InvalidGuestConfigurationDirectory,
        else => error.InvalidGuestConfigurationDirectory,
    };
}

pub const OpenHow = extern struct {
    pub const no_symlinks: u64 = 0x04; // RESOLVE_NO_SYMLINKS

    flags: u64,
    mode: u64 = 0,
    resolve: u64 = 0x10 | 0x02, // RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS

    pub fn init(flags: linux.O) OpenHow {
        return .{ .flags = @as(u32, @bitCast(flags)) };
    }

    pub fn open(how: *const OpenHow, root: linux.fd_t, path: [*:0]const u8) usize {
        return linux.syscall4(.openat2, @as(u32, @bitCast(root)), @intFromPtr(path), @intFromPtr(how), @sizeOf(OpenHow));
    }
};

pub fn readLoginName(root: linux.fd_t, uid: linux.uid_t, login: []u8) void {
    const how: OpenHow = .init(.{ .CLOEXEC = true, .NONBLOCK = true });
    const opened = how.open(root, "/etc/passwd");
    if (linux.errno(opened) != .SUCCESS) return;
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);

    var stat: Stat64 = undefined;
    if (linux.errno(stat.read(fd, "", linux.AT.EMPTY_PATH)) != .SUCCESS or
        stat.mode & linux.S.IFMT != linux.S.IFREG) return;

    var chunk: [4096]u8 = undefined;
    var prefix: [1024]u8 = undefined;
    var used: usize = 0;
    var remaining: usize = 1024 * 1024;
    while (remaining != 0) {
        const count = linux.read(fd, &chunk, @min(chunk.len, remaining));
        if (linux.errno(count) == .INTR) continue;
        if (linux.errno(count) != .SUCCESS) return;
        remaining -= count;
        for (chunk[0..count]) |byte| {
            if (byte == '\n') {
                if (copyLoginName(prefix[0..used], uid, login)) return;
                used = 0;
            } else if (used < prefix.len) {
                prefix[used] = byte;
                used += 1;
            }
        }
        if (count == 0) {
            _ = copyLoginName(prefix[0..used], uid, login);
            return;
        }
    }
}

fn copyLoginName(line: []const u8, uid: linux.uid_t, login: []u8) bool {
    if (line.len == 0 or line[0] == '#') return false;
    var fields = std.mem.splitScalar(u8, line, ':');
    const name = fields.next().?;
    _ = fields.next() orelse return false;
    const user = std.fmt.parseInt(linux.uid_t, fields.next() orelse return false, 10) catch return false;
    _ = fields.next() orelse return false;
    if (user != uid or name.len == 0 or name.len >= login.len or std.mem.indexOfScalar(u8, name, 0) != null)
        return false;
    @memcpy(login[0..name.len], name);
    login[name.len] = 0;
    return true;
}

pub const RenderDevice = struct {
    minor: u8,
    vendor: ?u32 = null,
    asahi: bool = false,
    pci: ?Pci = null,

    pub const Pci = struct {
        address: [12]u8,
        device: u16,
        subsystem_vendor: u16,
        subsystem_device: u16,
        revision: u16,
        class_code: ?u32 = null,
    };

    pub fn fromStat(stat: Stat64) ?RenderDevice {
        if (asahiRenderMinor(stat)) |minor| return .{ .minor = @intCast(minor), .vendor = 0x106b, .asahi = true };
        if (stat.mode & linux.S.IFMT != linux.S.IFCHR or stat.rdev >> 24 != 226) return null;
        const minor = stat.rdev & 0xffffff;
        if (minor < 128 or minor > 255) return null;
        return .{
            .minor = @intCast(minor),
            .vendor = if (pciIdentifier(minor, "vendor")) |vendor| vendor else null,
            .pci = pciDevice(minor),
        };
    }

    fn pciDevice(minor: u32) ?Pci {
        return .{
            .address = pciAddress(minor) orelse return null,
            .device = pciIdentifier(minor, "device") orelse return null,
            .subsystem_vendor = pciIdentifier(minor, "subsystem_vendor") orelse return null,
            .subsystem_device = pciIdentifier(minor, "subsystem_device") orelse return null,
            .revision = pciIdentifier(minor, "revision") orelse return null,
            .class_code = pciField(u32, minor, "class"),
        };
    }

    fn pciAddress(minor: u32) ?[12]u8 {
        var buffer: [64]u8 = undefined;
        const path = std.fmt.bufPrintSentinel(&buffer, "/sys/dev/char/226:{d}/device", .{minor}, 0) catch return null;
        var link: [linux.PATH_MAX]u8 = undefined;
        const length = linux.readlinkat(linux.AT.FDCWD, path, &link, link.len);
        if (linux.errno(length) != .SUCCESS or length >= link.len) return null;
        const name = std.fs.path.basename(link[0..length]);
        if (name.len != 12) return null;
        for (name, "0000:00:00.0") |byte, pattern| {
            if (pattern == '0') {
                if (!std.ascii.isHex(byte)) return null;
            } else if (byte != pattern) return null;
        }
        return name[0..12].*;
    }

    fn pciIdentifier(minor: u32, field: []const u8) ?u16 {
        return pciField(u16, minor, field);
    }

    fn pciField(comptime T: type, minor: u32, field: []const u8) ?T {
        var buffer: [64]u8 = undefined;
        const path = std.fmt.bufPrintSentinel(&buffer, "/sys/dev/char/226:{d}/device/{s}", .{ minor, field }, 0) catch return null;
        const opened = linux.openat(linux.AT.FDCWD, path, .{ .CLOEXEC = true }, 0);
        if (linux.errno(opened) != .SUCCESS) return null;
        const fd: linux.fd_t = @intCast(opened);
        defer _ = linux.close(fd);
        var content: [16]u8 = undefined;
        const length = linux.read(fd, &content, content.len);
        if (linux.errno(length) != .SUCCESS or length == content.len) return null;
        return std.fmt.parseInt(T, std.mem.trimEnd(u8, content[0..length], "\n"), 0) catch null;
    }
};

pub fn asahiRenderMinor(stat: Stat64) ?u32 {
    if (stat.mode & linux.S.IFMT != linux.S.IFCHR) return null;
    const major = stat.rdev >> 24;
    const minor = stat.rdev & 0xffffff;
    if (major != 226 or minor < 128 or minor > 255) return null;
    var path: [64]u8 = undefined;
    const driver = std.fmt.bufPrintSentinel(&path, "/sys/dev/char/{d}:{d}/device/driver", .{ major, minor }, 0) catch return null;
    var link: [256]u8 = undefined;
    const length = linux.readlinkat(linux.AT.FDCWD, driver, &link, link.len);
    if (linux.errno(length) != .SUCCESS or length >= link.len or
        !std.mem.eql(u8, std.fs.path.basename(link[0..length]), "asahi")) return null;
    return minor;
}

pub const nvidia_major = 195;
pub const nvidia_control_minor = 255;
/// NVIDIA's RM module numbers GPU nodes below its modeset (254) and control (255) nodes.
pub const nvidia_max_gpus = 32;

/// Return the guest path of an NVIDIA RM control or GPU node. The modeset node is excluded.
pub fn nvidiaNodePath(stat: Stat64, buffer: *[24]u8) ?[:0]const u8 {
    if (stat.mode & linux.S.IFMT != linux.S.IFCHR or stat.rdev >> 24 != nvidia_major) return null;
    const minor = stat.rdev & 0xffffff;
    if (minor == nvidia_control_minor) return std.fmt.bufPrintSentinel(buffer, "/dev/nvidiactl", .{}, 0) catch unreachable;
    if (minor >= nvidia_max_gpus) return null;
    return std.fmt.bufPrintSentinel(buffer, "/dev/nvidia{d}", .{minor}, 0) catch unreachable;
}

pub fn descriptorPath(pid: linux.pid_t, fd: linux.fd_t, root: linux.fd_t, output: *[linux.PATH_MAX]u8) ![:0]const u8 {
    var label: [64]u8 = undefined;
    const fd_link = try std.fmt.bufPrintSentinel(&label, "/proc/{d}/fd/{d}", .{ pid, fd }, 0);
    const length = linux.readlinkat(linux.AT.FDCWD, fd_link, output, output.len);
    if (linux.errno(length) != .SUCCESS or length == output.len) return error.LookupFailed;
    const actual = output[0..length];
    const path = try guestPathFromHost(root, actual);
    if (path.len == 1) return "/";
    output[length] = 0;
    return output[length - path.len .. length :0];
}

pub fn guestPathFromHost(root: linux.fd_t, actual: []const u8) ![]const u8 {
    var root_path: [linux.PATH_MAX]u8 = undefined;
    var label: [64]u8 = undefined;
    const root_link = try std.fmt.bufPrintSentinel(&label, "/proc/self/fd/{d}", .{root}, 0);
    const base_len = linux.readlinkat(linux.AT.FDCWD, root_link, &root_path, root_path.len);
    if (linux.errno(base_len) != .SUCCESS or base_len == root_path.len) return error.LookupFailed;
    const base = root_path[0..base_len];
    if (std.mem.endsWith(u8, actual, " (deleted)")) return error.LookupFailed;
    if (std.mem.eql(u8, base, actual)) return "/";
    const prefix_len = if (std.mem.eql(u8, base, "/")) 0 else base_len;
    if (!std.mem.startsWith(u8, actual, base) or actual.len <= prefix_len or actual[prefix_len] != '/')
        return error.OutsideGuestRoot;
    return actual[prefix_len..];
}

// An O_PATH descriptor pins the resolved object without opening it for I/O.
pub const PinnedPath = struct {
    fd: linux.fd_t,

    pub fn open(root: linux.fd_t, path: [:0]const u8, flags: linux.O) usize {
        const how: OpenHow = .init(.{
            .PATH = true,
            .CLOEXEC = true,
            .DIRECTORY = flags.DIRECTORY,
            .NOFOLLOW = flags.NOFOLLOW,
        });
        return how.open(root, path.ptr);
    }

    pub fn openDescriptor(pid: linux.pid_t, root: linux.fd_t, descriptor: linux.fd_t) usize {
        if (descriptor < 0 or descriptor == root) return errnoResult(.BADF);
        var buffer: [64]u8 = undefined;
        const name = std.fmt.bufPrintSentinel(&buffer, "/proc/{d}/fd/{d}", .{ pid, descriptor }, 0) catch unreachable;
        const opened = linux.openat(linux.AT.FDCWD, name, .{ .PATH = true, .CLOEXEC = true }, 0);
        return if (linux.errno(opened) == .NOENT) errnoResult(.BADF) else opened;
    }

    pub fn close(self: PinnedPath) void {
        _ = linux.close(self.fd);
    }

    pub fn guestPath(self: PinnedPath, root: linux.fd_t, output: *[linux.PATH_MAX]u8) ![:0]const u8 {
        return descriptorPath(linux.getpid(), self.fd, root, output);
    }

    // A restricted open always resolves the rule against the descriptor,
    // then opens that same object. Failure to authorise never falls back to
    // the original path.
    pub fn openRegular(self: PinnedPath, root: linux.fd_t, requested: linux.O, policy: ?sandbox_profile.Profile) usize {
        if (requested.CREAT or requested.EXCL or requested.PATH)
            return errnoResult(.OPNOTSUPP);
        var info: Stat64 = undefined;
        const status = info.read(self.fd, "", linux.AT.EMPTY_PATH);
        if (linux.errno(status) != .SUCCESS) return status;
        if (info.mode & linux.S.IFMT == linux.S.IFLNK) return errnoResult(.LOOP);
        if (requested.DIRECTORY and info.mode & linux.S.IFMT != linux.S.IFDIR)
            return errnoResult(.NOTDIR);
        const kind = info.mode & linux.S.IFMT;
        const read_directory = kind == linux.S.IFDIR and requested.ACCMODE == .RDONLY and !requested.TRUNC;
        // The tracer must never wait for the other endpoint to open a FIFO.
        const nonblocking_fifo = kind == linux.S.IFIFO and requested.NONBLOCK and !requested.TRUNC;
        const gpu_node = kind != linux.S.IFREG and self.isGpuNode(root, info, requested);
        if (kind != linux.S.IFREG and !read_directory and !nonblocking_fifo and !gpu_node)
            return errnoResult(.OPNOTSUPP);

        // A profile that grants the IOAccelerator connection grants the GPU device nodes too.
        const granted = gpu_node and (if (policy) |profile| profile.permitsAccelerator() else true);
        if (!granted and !self.permits(root, accessOperations(requested), policy))
            return errnoResult(.PERM);

        var buffer: [64]u8 = undefined;
        const pinned = self.hostPath(&buffer) catch return errnoResult(.NAMETOOLONG);
        var flags = requested;
        flags.CLOEXEC = true;
        flags.NOFOLLOW = false; // The procfs link names the already-resolved object.
        return linux.openat(linux.AT.FDCWD, pinned, flags, 0);
    }

    fn isGpuNode(self: PinnedPath, root: linux.fd_t, info: Stat64, flags: linux.O) bool {
        if (flags.TRUNC) return false;
        var node_buffer: [32]u8 = undefined;
        const node = if (RenderDevice.fromStat(info)) |device|
            std.fmt.bufPrint(&node_buffer, "/dev/dri/renderD{d}", .{device.minor}) catch unreachable
        else
            nvidiaNodePath(info, node_buffer[0..24]) orelse return false;
        var path_buffer: [linux.PATH_MAX]u8 = undefined;
        const path = self.guestPath(root, &path_buffer) catch return false;
        return std.mem.eql(u8, path, node);
    }

    pub fn permits(self: PinnedPath, root: linux.fd_t, operations: u32, policy: ?sandbox_profile.Profile) bool {
        const profile = policy orelse return true;
        var buffer: [linux.PATH_MAX]u8 = undefined;
        const canonical = self.guestPath(root, &buffer) catch return false;
        return profile.permits(operations, .{ .path = canonical }) catch false;
    }

    pub fn truncate(self: PinnedPath, root: linux.fd_t, length: usize, policy: ?sandbox_profile.Profile) usize {
        if (!self.permits(root, sandbox_profile.file_write_data, policy))
            return errnoResult(.PERM);
        var buffer: [64]u8 = undefined;
        const pinned = self.hostPath(&buffer) catch unreachable;
        return linux.syscall2(.truncate, @intFromPtr(pinned.ptr), length);
    }

    pub fn readLink(self: PinnedPath, root: linux.fd_t, target: []u8, policy: ?sandbox_profile.Profile) usize {
        if (!self.permits(root, sandbox_profile.file_read_metadata, policy))
            return errnoResult(.PERM);
        return linux.readlinkat(self.fd, "", target.ptr, target.len);
    }

    pub fn access(self: PinnedPath, root: linux.fd_t, mode: u32, flags: u32, policy: ?sandbox_profile.Profile) usize {
        if (!self.permits(root, sandbox_profile.file_read_metadata, policy))
            return errnoResult(.PERM);
        return linux.faccessat(self.fd, "", mode, linux.AT.EMPTY_PATH | flags);
    }

    pub fn readStat(self: PinnedPath, root: linux.fd_t, stat: *Stat64, policy: ?sandbox_profile.Profile) usize {
        if (!self.permits(root, sandbox_profile.file_read_metadata, policy))
            return errnoResult(.PERM);
        return stat.read(self.fd, "", linux.AT.EMPTY_PATH);
    }

    pub fn openWithPolicy(root: linux.fd_t, path: [:0]const u8, requested: linux.O, mode: u32, profile: sandbox_profile.Profile) usize {
        if (!(requested.CREAT and requested.EXCL)) {
            const opened = open(root, path, requested);
            const status = linux.errno(opened);
            if (status == .SUCCESS) {
                const object: PinnedPath = .{ .fd = @intCast(opened) };
                defer object.close();
                if (requested.PATH) {
                    if (!object.permits(root, accessOperations(requested), profile)) return errnoResult(.PERM);
                    return linux.fcntl(object.fd, linux.F.DUPFD_CLOEXEC, 0);
                }
                var flags = requested;
                flags.CREAT = false;
                return object.openRegular(root, flags, profile);
            }
            if (status != .NOENT or !requested.CREAT) return opened;
        }

        const parent_end = if (std.mem.lastIndexOfScalar(u8, path, '/')) |slash| slash + 1 else 0;
        const leaf = path[parent_end..];
        var parent_buffer: [linux.PATH_MAX]u8 = undefined;
        const parent_name = if (parent_end == 0)
            "."
        else
            std.fmt.bufPrintSentinel(&parent_buffer, "{s}", .{path[0..parent_end]}, 0) catch
                return errnoResult(.NAMETOOLONG);
        const opened = open(root, parent_name, .{ .DIRECTORY = true });
        if (linux.errno(opened) != .SUCCESS) return opened;
        const parent: PinnedPath = .{ .fd = @intCast(opened) };
        defer parent.close();
        return parent.createRegular(root, leaf, requested, mode, profile);
    }

    fn accessOperations(flags: linux.O) u32 {
        var operations: u32 = 0;
        if (flags.ACCMODE != .WRONLY) operations |= sandbox_profile.file_read_data;
        if (flags.ACCMODE != .RDONLY or flags.TRUNC) operations |= sandbox_profile.file_write_data;
        return operations;
    }

    pub fn createRegular(self: PinnedPath, root: linux.fd_t, leaf: [:0]const u8, requested: linux.O, mode: u32, profile: sandbox_profile.Profile) usize {
        if (!requested.CREAT or requested.PATH or requested.DIRECTORY)
            return errnoResult(.INVAL);
        if (leaf.len == 0 or std.mem.indexOfScalar(u8, leaf, '/') != null or
            std.mem.indexOfScalar(u8, leaf, 0) != null or
            std.mem.eql(u8, leaf, ".") or std.mem.eql(u8, leaf, ".."))
            return errnoResult(.INVAL);

        const operations = sandbox_profile.file_write_create | accessOperations(requested);
        if (!self.permitsChild(root, leaf, operations, profile))
            return errnoResult(.PERM);

        // Exclusive creation prevents an existing entry from being opened
        // after the check for permission to create a new one.
        var flags = requested;
        flags.CLOEXEC = true;
        flags.EXCL = true;
        flags.NOFOLLOW = true;
        return linux.openat(self.fd, leaf, flags, mode);
    }

    pub fn permitsChild(self: PinnedPath, root: linux.fd_t, leaf: []const u8, operations: u32, policy: ?sandbox_profile.Profile) bool {
        const profile = policy orelse return true;
        if (leaf.len == 0 or std.mem.indexOfScalar(u8, leaf, '/') != null or
            std.mem.indexOfScalar(u8, leaf, 0) != null or
            std.mem.eql(u8, leaf, ".") or std.mem.eql(u8, leaf, "..")) return false;
        var parent_buffer: [linux.PATH_MAX]u8 = undefined;
        const parent = self.guestPath(root, &parent_buffer) catch return false;
        var path_buffer: [linux.PATH_MAX]u8 = undefined;
        const separator = if (parent.len == 1) "" else "/";
        const canonical = std.fmt.bufPrint(&path_buffer, "{s}{s}{s}", .{ parent, separator, leaf }) catch return false;
        return profile.permits(operations, .{ .path = canonical }) catch false;
    }

    fn errnoResult(code: linux.E) usize {
        return @bitCast(-@as(isize, @intCast(@backingInt(code))));
    }

    pub fn hostPath(self: PinnedPath, buffer: *[64]u8) ![:0]const u8 {
        return std.fmt.bufPrintSentinel(buffer, "/proc/self/fd/{d}", .{self.fd}, 0);
    }
};

/// The ID that Linux shows for an ID that the user namespace does not map.
const overflow_id = 65534;

// Darwin's LP64 stat64 layout has 32-bit device numbers and 16-bit mode/link count.
pub const Stat64 = extern struct {
    const Time = extern struct {
        seconds: i64,
        nanoseconds: i64,

        fn fromLinux(time: linux.statx_timestamp) Time {
            return .{ .seconds = time.sec, .nanoseconds = time.nsec };
        }
    };

    dev: u32,
    mode: u16,
    nlink: u16,
    ino: u64,
    uid: u32,
    gid: u32,
    rdev: u32,
    padding: u32 = 0,
    atime: Time,
    mtime: Time,
    ctime: Time,
    btime: Time,
    size: i64,
    blocks: i64,
    block_size: i32,
    flags: u32 = 0,
    gen: u32 = 0,
    spare: i32 = 0,
    qspare: [2]i64 = .{ 0, 0 },

    pub fn read(out: *Stat64, fd: linux.fd_t, path: [*:0]const u8, flags: u32) usize {
        var stat: linux.Statx = undefined;
        const result = linux.statx(fd, path, flags, @bitCast(@as(u32, 0xfff)), &stat);
        if (linux.errno(result) != .SUCCESS) return result;
        out.* = .{
            .dev = device(stat.dev_major, stat.dev_minor),
            .mode = stat.mode,
            .nlink = @intCast(@min(stat.nlink, std.math.maxInt(u16))),
            .ino = stat.ino,
            .uid = guestId(stat.uid),
            .gid = guestId(stat.gid),
            .rdev = device(stat.rdev_major, stat.rdev_minor),
            .atime = .fromLinux(stat.atime),
            .mtime = .fromLinux(stat.mtime),
            .ctime = .fromLinux(stat.ctime),
            .btime = if (stat.mask.BTIME) .fromLinux(stat.btime) else .{ .seconds = 0, .nanoseconds = 0 },
            .size = @intCast(@min(stat.size, std.math.maxInt(i64))),
            .blocks = @intCast(@min(stat.blocks, std.math.maxInt(i64))),
            .block_size = @intCast(@min(stat.blksize, std.math.maxInt(i32))),
        };
        return 0;
    }

    fn device(major: u32, minor: u32) u32 {
        return (major << 24) | (minor & 0xffffff);
    }

    /// An ID that the user namespace does not map is the overflow ID. Those
    /// files belong to the host system image, so the guest sees root as owner.
    fn guestId(id: u32) u32 {
        return if (id == overflow_id) 0 else id;
    }
};

pub const LegacyStat = extern struct {
    dev: u32,
    ino: u32,
    mode: u16,
    nlink: u16,
    uid: u32,
    gid: u32,
    rdev: u32,
    atime: Stat64.Time,
    mtime: Stat64.Time,
    ctime: Stat64.Time,
    size: i64,
    blocks: i64,
    block_size: i32,
    flags: u32,
    gen: u32,
    spare: i32 = 0,
    qspare: [2]i64 = .{ 0, 0 },

    pub fn fromStat64(stat: Stat64) LegacyStat {
        return .{
            .dev = stat.dev,
            .ino = @truncate(stat.ino),
            .mode = stat.mode,
            .nlink = stat.nlink,
            .uid = stat.uid,
            .gid = stat.gid,
            .rdev = stat.rdev,
            .atime = stat.atime,
            .mtime = stat.mtime,
            .ctime = stat.ctime,
            .size = stat.size,
            .blocks = stat.blocks,
            .block_size = stat.block_size,
            .flags = stat.flags,
            .gen = stat.gen,
        };
    }
};

comptime {
    if (@sizeOf(Stat64) != 144 or @offsetOf(Stat64, "size") != 96)
        @compileError("incorrect Darwin stat64 layout");
    if (@sizeOf(LegacyStat) != 120 or @offsetOf(LegacyStat, "size") != 72)
        @compileError("incorrect Darwin legacy stat layout");
}

pub const LinuxStatfs = extern struct {
    kind: u64,
    block_size: u64,
    blocks: u64,
    blocks_free: u64,
    blocks_available: u64,
    files: u64,
    files_free: u64,
    fsid: [2]i32,
    name_length: u64,
    fragment_size: u64,
    flags: u64,
    spare: [4]u64,

    pub fn read(out: *LinuxStatfs, fd: linux.fd_t) usize {
        return linux.syscall2(.fstatfs, @as(u32, @bitCast(fd)), @intFromPtr(out));
    }
};

pub const Statfs64 = extern struct {
    block_size: u32,
    io_size: i32,
    blocks: u64,
    blocks_free: u64,
    blocks_available: u64,
    files: u64,
    files_free: u64,
    fsid: [2]i32,
    owner: u32 = 0,
    kind: u32 = 0,
    flags: u32 = 0,
    subtype: u32 = 0,
    fs_name: [16]u8 = @splat(0),
    mounted_on: [1024]u8 = @splat(0),
    mounted_from: [1024]u8 = @splat(0),
    flags_ext: u32 = 0,
    spare: [7]u32 = @splat(0),

    pub fn setGuestRoot(out: *Statfs64) void {
        @memcpy(out.fs_name[0.."brackish".len], "brackish");
        @memcpy(out.mounted_from[0.."puredarwin".len], "puredarwin");
        out.mounted_on[0] = '/';
        out.flags |= 0x4000; // MNT_ROOTFS
    }

    /// Report a host mount below /Users or /Volumes as its own local volume.
    pub fn setGuestVolume(out: *Statfs64, mount_point: []const u8) void {
        out.fs_name = @splat(0);
        out.mounted_on = @splat(0);
        out.mounted_from = @splat(0);
        @memcpy(out.fs_name[0.."brackish".len], "brackish");
        const length = @min(mount_point.len, out.mounted_on.len - 1);
        @memcpy(out.mounted_on[0..length], mount_point[0..length]);
        @memcpy(out.mounted_from[0..length], mount_point[0..length]);
        out.flags = (out.flags & ~@as(u32, 0x4000)) | 0x1000; // not MNT_ROOTFS, MNT_LOCAL
    }

    /// Report the guest /dev directory as the devfs mount that XNU makes at boot.
    pub fn setGuestDevices(out: *Statfs64, root: linux.fd_t, fd: linux.fd_t) void {
        var devices: Stat64 = undefined;
        var target: Stat64 = undefined;
        if (linux.errno(devices.read(root, "dev", 0)) != .SUCCESS) return;
        if (linux.errno(target.read(fd, "", linux.AT.EMPTY_PATH)) != .SUCCESS) return;
        if (devices.dev != target.dev or devices.ino != target.ino) return;
        out.fs_name = @splat(0);
        out.mounted_on = @splat(0);
        out.mounted_from = @splat(0);
        @memcpy(out.fs_name[0.."devfs".len], "devfs");
        @memcpy(out.mounted_on[0.."/dev".len], "/dev");
        @memcpy(out.mounted_from[0.."devfs".len], "devfs");
        out.flags &= ~@as(u32, 0x4000 | 0x1000); // MNT_ROOTFS, MNT_LOCAL
    }

    pub fn read(out: *Statfs64, fd: linux.fd_t) usize {
        var host: LinuxStatfs = undefined;
        const result = host.read(fd);
        if (linux.errno(result) != .SUCCESS) return result;
        out.* = .{
            .block_size = @intCast(@min(host.fragment_size, std.math.maxInt(u32))),
            .io_size = @intCast(@min(@max(host.block_size, 4096), std.math.maxInt(i32))),
            .blocks = host.blocks,
            .blocks_free = host.blocks_free,
            .blocks_available = host.blocks_available,
            .files = host.files,
            .files_free = host.files_free,
            .fsid = host.fsid,
            .flags = @as(u32, @truncate(host.flags)) & 1, // MNT_RDONLY
        };
        switch (host.kind) {
            0xef53, // ext2/ext3/ext4
            0x58465342, // XFS
            0x9123683e, // Btrfs
            0x01021994, // tmpfs
            0x794c7630, // overlayfs
            => out.flags |= 0x1000, // MNT_LOCAL
            else => {},
        }
        return 0;
    }
};

test "a guest volume keeps its own mount point" {
    var stat: Statfs64 = std.mem.zeroes(Statfs64);
    stat.flags = 0x4000 | 0x1000;
    stat.setGuestVolume("/Users/ross");
    try std.testing.expectEqualStrings("/Users/ross", std.mem.sliceTo(&stat.mounted_on, 0));
    try std.testing.expectEqualStrings("/Users/ross", std.mem.sliceTo(&stat.mounted_from, 0));
    try std.testing.expectEqualStrings("brackish", std.mem.sliceTo(&stat.fs_name, 0));
    try std.testing.expectEqual(@as(u32, 0x1000), stat.flags);
}

test "nvidia node paths cover the control and GPU nodes but not modeset" {
    var stat = std.mem.zeroes(Stat64);
    stat.mode = linux.S.IFCHR;
    var buffer: [24]u8 = undefined;
    stat.rdev = nvidia_major << 24 | 255;
    try std.testing.expectEqualStrings("/dev/nvidiactl", nvidiaNodePath(stat, &buffer).?);
    stat.rdev = nvidia_major << 24 | 0;
    try std.testing.expectEqualStrings("/dev/nvidia0", nvidiaNodePath(stat, &buffer).?);
    stat.rdev = nvidia_major << 24 | 31;
    try std.testing.expectEqualStrings("/dev/nvidia31", nvidiaNodePath(stat, &buffer).?);
    stat.rdev = nvidia_major << 24 | 254;
    try std.testing.expectEqual(null, nvidiaNodePath(stat, &buffer));
    stat.rdev = nvidia_major << 24 | 32;
    try std.testing.expectEqual(null, nvidiaNodePath(stat, &buffer));
    stat.rdev = 226 << 24 | 128;
    try std.testing.expectEqual(null, nvidiaNodePath(stat, &buffer));
    stat.rdev = nvidia_major << 24 | 255;
    stat.mode = linux.S.IFREG;
    try std.testing.expectEqual(null, nvidiaNodePath(stat, &buffer));
}

test "files of the host system image show root as owner" {
    try std.testing.expectEqual(@as(u32, 0), Stat64.guestId(65534));
    try std.testing.expectEqual(@as(u32, 1000), Stat64.guestId(1000));
    try std.testing.expectEqual(@as(u32, 0), Stat64.guestId(0));
}
