//! The metallib cache of mtlcompilerd, kept on the host and shared by the instances of one user and image.
//! The host layout is `cache/mtlcompilerd/<uid>/<image key>/<mslc version>` below the daemon folder.

const std = @import("std");
const linux = std.os.linux;
const filesystem = @import("filesystem.zig");
const volume_mount = @import("trace/volume_mount.zig");

pub const key_length = 32;
const store_parent = "cache";
const store_name = "mtlcompilerd";
const compiler_service = "/usr/libexec/mtlcompilerd";
const version_file = "/usr/share/mslc/version";
/// mtlcompilerd keeps at most this many bytes of the version as its folder name.
const version_limit = 63;
const lock_exclusive = 2;
const lock_no_wait = 4;
const lock_release = 8;
const resolve_beneath = 0x08;
const resolve_no_symlinks = 0x04;
const resolve_no_magic_links = 0x02;
const resolve_in_root = 0x10;
const attribute_no_exec = 0x8;
const attribute_no_symlink_follow = 0x200000;

/// The image folder of one user, open in the daemon. Only the instance that holds the lock writes to it.
pub const Host = struct {
    fd: linux.fd_t,
    read_only: bool,
    /// The IDs that a root daemon gives to new folders.
    owner: ?[2]u32,
};

/// What tells one image from another: its real path and the identity of its root folder.
pub const Identity = struct {
    device_major: u32,
    device_minor: u32,
    inode: u64,
    birth_seconds: i64,
};

/// A new import gets a new root folder, so it also gets a new key.
pub fn imageKey(real_path: []const u8, identity: Identity) [key_length]u8 {
    var hash: std.crypto.hash.sha2.Sha256 = .init(.{});
    hash.update(real_path);
    hash.update(&.{0});
    var fields: [4 + 4 + 8 + 8]u8 = undefined;
    std.mem.writeInt(u32, fields[0..4], identity.device_major, .little);
    std.mem.writeInt(u32, fields[4..8], identity.device_minor, .little);
    std.mem.writeInt(u64, fields[8..16], identity.inode, .little);
    std.mem.writeInt(i64, fields[16..24], identity.birth_seconds, .little);
    hash.update(&fields);
    const digest = hash.finalResult();
    return std.fmt.bytesToHex(digest[0 .. key_length / 2], .lower);
}

/// The name of the folder of a user below `cache/mtlcompilerd`.
pub fn userName(uid: u32, buffer: *[10]u8) []const u8 {
    return std.fmt.bufPrint(buffer, "{d}", .{uid}) catch unreachable;
}

/// The key of the image at a root folder.
pub fn keyOf(root: linux.fd_t) ![key_length]u8 {
    var info: linux.Statx = undefined;
    if (linux.errno(linux.statx(root, "", linux.AT.EMPTY_PATH, .{ .TYPE = true, .INO = true, .BTIME = true }, &info)) != .SUCCESS)
        return error.ImageUnavailable;
    if (info.mode & linux.S.IFMT != linux.S.IFDIR) return error.ImageUnavailable;
    var path: [linux.PATH_MAX]u8 = undefined;
    const length = try descriptorPath(root, &path);
    if (length == 0 or path[0] != '/') return error.ImageUnavailable;
    return imageKey(path[0..length], .{
        .device_major = info.dev_major,
        .device_minor = info.dev_minor,
        .inode = info.ino,
        .birth_seconds = if (info.mask.BTIME) info.btime.sec else 0,
    });
}

/// Opens the folder of the user and the image, and makes the missing parts. No part can be a link.
/// The user folder must belong to the user and have mode 0700, also when it was there before.
/// The first instance that opens the folder gets the lock, later instances read only.
/// Null when the image has no mtlcompilerd.
pub fn open(folder: linux.fd_t, image_root: [:0]const u8, uid: u32, gid: u32, give_owner: bool) !?Host {
    const opened_root = linux.openat(linux.AT.FDCWD, image_root, .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(opened_root) != .SUCCESS) return error.ImageUnavailable;
    const root: linux.fd_t = @intCast(opened_root);
    defer _ = linux.close(root);
    if (!(try hasRegularFile(root, compiler_service))) return null;
    const key = try keyOf(root);
    const owner: ?[2]u32 = if (give_owner) .{ uid, gid } else null;

    const parent = try openFolder(folder, store_parent, 0o700, null);
    defer _ = linux.close(parent);
    const store = try openFolder(parent, store_name, 0o700, null);
    defer _ = linux.close(store);
    var name_buffer: [10]u8 = undefined;
    var user_name: [11:0]u8 = undefined;
    const user = userName(uid, &name_buffer);
    @memcpy(user_name[0..user.len], user);
    user_name[user.len] = 0;
    const user_folder = try openFolder(store, user_name[0..user.len :0], 0o700, owner);
    defer _ = linux.close(user_folder);
    try requirePrivate(user_folder, uid);
    var key_name: [key_length:0]u8 = undefined;
    @memcpy(&key_name, &key);
    key_name[key_length] = 0;
    const fd = try openFolder(user_folder, &key_name, 0o700, owner);
    errdefer _ = linux.close(fd);
    // Instances have their own PID namespaces, so two mtlcompilerd processes can use the same temporary
    // file name. One writer at a time prevents this.
    for (0..8) |_| {
        switch (linux.errno(linux.flock(fd, lock_exclusive | lock_no_wait))) {
            .SUCCESS => return .{ .fd = fd, .read_only = false, .owner = owner },
            .AGAIN => return .{ .fd = fd, .read_only = true, .owner = owner },
            .INTR => continue,
            else => return error.ShaderCacheUnavailable,
        }
    }
    return error.ShaderCacheUnavailable;
}

/// Makes a folder below the parent when it is missing and opens it. A link or another file type is refused.
fn openFolder(parent: linux.fd_t, name: [:0]const u8, mode: linux.mode_t, owner: ?[2]u32) !linux.fd_t {
    const made = linux.mkdirat(parent, name, mode);
    const created = switch (linux.errno(made)) {
        .SUCCESS => true,
        .EXIST => false,
        else => return error.ShaderCacheUnavailable,
    };
    if (created) if (owner) |ids| {
        if (linux.errno(linux.fchownat(parent, name, ids[0], ids[1], linux.AT.SYMLINK_NOFOLLOW)) != .SUCCESS) {
            _ = linux.unlinkat(parent, name, linux.AT.REMOVEDIR);
            return error.ShaderCacheUnavailable;
        }
    };
    const how: filesystem.OpenHow = .{
        .flags = @as(u32, @bitCast(linux.O{ .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true })),
        .resolve = resolve_beneath | resolve_no_symlinks | resolve_no_magic_links,
    };
    const opened = how.open(parent, name);
    if (linux.errno(opened) != .SUCCESS) return error.ShaderCacheUnavailable;
    return @intCast(opened);
}

fn requirePrivate(fd: linux.fd_t, uid: u32) !void {
    var info: linux.Statx = undefined;
    if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true, .MODE = true, .UID = true }, &info)) != .SUCCESS)
        return error.ShaderCacheUnavailable;
    if (info.mode & linux.S.IFMT != linux.S.IFDIR or info.uid != uid or info.mode & 0o7777 != 0o700)
        return error.ShaderCacheNotPrivate;
}

/// Tests for a regular file in the guest root without opening it for reading.
fn hasRegularFile(root: linux.fd_t, path: [*:0]const u8) !bool {
    const how: filesystem.OpenHow = .init(.{ .PATH = true, .CLOEXEC = true });
    const opened = how.open(root, path);
    switch (linux.errno(opened)) {
        .SUCCESS => {},
        .NOENT, .NOTDIR => return false,
        else => return error.CompilerServiceUnavailable,
    }
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    var info: linux.Statx = undefined;
    if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true }, &info)) != .SUCCESS)
        return error.CompilerServiceUnavailable;
    return info.mode & linux.S.IFMT == linux.S.IFREG;
}

/// The folder name that mtlcompilerd gives the cache of an mslc version. Null when the name is not usable.
pub fn versionName(text: ?[]const u8) ?[]const u8 {
    const value = text orelse return "unversioned";
    if (value.len == 0) return "unversioned";
    const kept = value[0..@min(value.len, version_limit)];
    const name = kept[0 .. std.mem.findAny(u8, kept, &.{ 0, '\n', '/' }) orelse kept.len];
    if (name.len == 0 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return null;
    return name;
}

/// What the mount did, for the one console line.
pub const Outcome = enum { mounted, mounted_read_only, no_compiler };

/// Binds the host folder of the guest's mslc version over the folder that mtlcompilerd uses for it.
/// The rest of /var/db/mtlcompilerd stays in the instance, because mtlcompilerd removes the other entries there
/// when it starts. The writer first removes the `.failed` entries and the temporary files of killed compiles.
/// A writer that does not mount gives the lock back.
pub fn mount(root: linux.fd_t, host: Host) !Outcome {
    errdefer if (!host.read_only) {
        _ = linux.flock(host.fd, lock_release);
    };
    if (!(try hasRegularFile(root, compiler_service))) {
        if (!host.read_only) _ = linux.flock(host.fd, lock_release);
        return .no_compiler;
    }
    var version: [version_limit]u8 = undefined;
    const name = versionName(try readVersion(root, &version)) orelse return error.CompilerVersionUnusable;

    var guest_buffer: [64 + version_limit:0]u8 = undefined;
    const database = try guestDatabasePath(root);
    const guest_path = std.fmt.bufPrintSentinel(&guest_buffer, "{s}/mtlcompilerd/{s}", .{ database, name }, 0) catch
        return error.ShaderCacheUnavailable;

    const source = try volume_mount.reopenSource(host.fd);
    defer _ = linux.close(source.fd);
    if (!source.directory) return error.ShaderCacheUnavailable;
    var version_name: [version_limit:0]u8 = undefined;
    @memcpy(version_name[0..name.len], name);
    version_name[name.len] = 0;
    // The same mode that mtlcompilerd gives its own folders.
    const cache = try openFolder(source.fd, version_name[0..name.len :0], 0o755, host.owner);
    defer _ = linux.close(cache);
    if (!host.read_only) _ = try removeStale(cache);
    try volume_mount.bind(root, cache, true, guest_path, host.read_only, attribute_no_exec | attribute_no_symlink_follow);
    return if (host.read_only) .mounted_read_only else .mounted;
}

/// Reads the version file of the guest. Null when there is none. A file that is not regular is refused,
/// so a FIFO cannot stop the start.
fn readVersion(root: linux.fd_t, buffer: *[version_limit]u8) !?[]const u8 {
    const how: filesystem.OpenHow = .init(.{ .NONBLOCK = true, .NOCTTY = true, .CLOEXEC = true });
    const opened = how.open(root, version_file);
    switch (linux.errno(opened)) {
        .SUCCESS => {},
        .NOENT, .NOTDIR => return null,
        else => return error.CompilerVersionUnavailable,
    }
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    var info: linux.Statx = undefined;
    if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true }, &info)) != .SUCCESS or
        info.mode & linux.S.IFMT != linux.S.IFREG)
        return error.CompilerVersionUnavailable;
    const count = linux.read(fd, buffer, buffer.len);
    if (linux.errno(count) != .SUCCESS) return error.CompilerVersionUnavailable;
    return buffer[0..count];
}

/// The guest path of /var/db. PureDarwin has /var as a link to private/var. Any other link is refused,
/// so the mount point stays where mtlcompilerd looks.
fn guestDatabasePath(root: linux.fd_t) ![]const u8 {
    var target: [16]u8 = undefined;
    const length = linux.readlinkat(root, "var", &target, target.len);
    const path: [:0]const u8 = switch (linux.errno(length)) {
        .SUCCESS => if (isPrivateVar(target[0..length])) "/private/var/db" else return error.ShaderCacheUnavailable,
        .INVAL => "/var/db",
        else => return error.ShaderCacheUnavailable,
    };
    const how: filesystem.OpenHow = .{
        .flags = @as(u32, @bitCast(linux.O{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true })),
        .resolve = resolve_in_root | resolve_no_symlinks | resolve_no_magic_links,
    };
    const opened = how.open(root, path);
    if (linux.errno(opened) != .SUCCESS) return error.ShaderCacheUnavailable;
    _ = linux.close(@intCast(opened));
    return path;
}

fn isPrivateVar(target: []const u8) bool {
    return std.mem.eql(u8, target, "private/var") or std.mem.eql(u8, target, "/private/var");
}

/// Removes the `.failed` entries and the temporary files that a killed compile left. Only regular files are
/// removed. Returns the count.
pub fn removeStale(folder: linux.fd_t) !usize {
    const opened = linux.openat(folder, ".", .{ .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return error.ShaderCacheUnavailable;
    const listing: linux.fd_t = @intCast(opened);
    defer _ = linux.close(listing);
    var removed: usize = 0;
    var buffer: [4096]u8 align(@alignOf(linux.dirent64)) = undefined;
    // Each pass removes what it saw. Later passes see what is left.
    for (0..1 << 20) |_| {
        const count = linux.getdents64(listing, &buffer, buffer.len);
        if (linux.errno(count) != .SUCCESS) return error.ShaderCacheUnavailable;
        if (count == 0) return removed;
        var offset: usize = 0;
        while (offset < count) {
            const entry: *const linux.dirent64 = @ptrCast(@alignCast(&buffer[offset]));
            if (entry.reclen == 0 or offset + entry.reclen > count) return error.ShaderCacheUnavailable;
            const name_bytes: [*:0]const u8 = @ptrCast(&buffer[offset + @offsetOf(linux.dirent64, "name")]);
            const name = std.mem.span(name_bytes);
            offset += entry.reclen;
            if (!isStale(name)) continue;
            var info: linux.Statx = undefined;
            if (linux.errno(linux.statx(listing, name_bytes, linux.AT.SYMLINK_NOFOLLOW, .{ .TYPE = true }, &info)) != .SUCCESS) continue;
            if (info.mode & linux.S.IFMT != linux.S.IFREG) continue;
            if (linux.errno(linux.unlinkat(listing, name_bytes, 0)) == .SUCCESS) removed += 1;
        }
    }
    return removed;
}

/// A `.failed` entry, or the temporary `<key>.metallib.<pid>` or `<key>.failed.<pid>` of a compile.
fn isStale(name: []const u8) bool {
    if (std.mem.endsWith(u8, name, ".failed")) return true;
    const dot = std.mem.lastIndexOfScalar(u8, name, '.') orelse return false;
    const pid = name[dot + 1 ..];
    if (pid.len == 0) return false;
    for (pid) |ch| if (!std.ascii.isDigit(ch)) return false;
    const base = name[0..dot];
    return std.mem.endsWith(u8, base, ".metallib") or std.mem.endsWith(u8, base, ".failed");
}

fn descriptorPath(fd: linux.fd_t, out: []u8) !usize {
    var link_buffer: [32]u8 = undefined;
    const link = std.fmt.bufPrintSentinel(&link_buffer, "/proc/self/fd/{d}", .{fd}, 0) catch unreachable;
    const length = linux.readlinkat(linux.AT.FDCWD, link, out.ptr, out.len);
    if (linux.errno(length) != .SUCCESS or length == out.len) return error.ImageUnavailable;
    return length;
}

test "the image key depends on the path and on the root folder" {
    const identity: Identity = .{ .device_major = 0, .device_minor = 35, .inode = 4096, .birth_seconds = 1797459699 };
    const key = imageKey("/nix/store/abc-puredarwin-system-tree-0.1", identity);
    try std.testing.expectEqualSlices(u8, &key, &imageKey("/nix/store/abc-puredarwin-system-tree-0.1", identity));
    try std.testing.expect(!std.mem.eql(u8, &key, &imageKey("/nix/store/abd-puredarwin-system-tree-0.1", identity)));
    var imported = identity;
    imported.inode += 1;
    try std.testing.expect(!std.mem.eql(u8, &key, &imageKey("/nix/store/abc-puredarwin-system-tree-0.1", imported)));
    var rebuilt = identity;
    rebuilt.birth_seconds += 1;
    try std.testing.expect(!std.mem.eql(u8, &key, &imageKey("/nix/store/abc-puredarwin-system-tree-0.1", rebuilt)));
    for (key) |ch| try std.testing.expect(std.ascii.isHex(ch) and !std.ascii.isUpper(ch));
}

test "the image key separates the path from the identity" {
    const a = imageKey("/images/a", .{ .device_major = 1, .device_minor = 2, .inode = 3, .birth_seconds = 4 });
    const b = imageKey("/images/a\x01", .{ .device_major = 0, .device_minor = 2, .inode = 3, .birth_seconds = 4 });
    try std.testing.expect(!std.mem.eql(u8, &a, &b));
}

test "the user folder name is the decimal uid" {
    var buffer: [10]u8 = undefined;
    try std.testing.expectEqualStrings("1000", userName(1000, &buffer));
    try std.testing.expectEqualStrings("0", userName(0, &buffer));
    try std.testing.expectEqualStrings("4294967295", userName(std.math.maxInt(u32), &buffer));
}

test "the key of a folder follows its real path" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "image");
    try tmp.dir.symLink(io, "image", "link", .{ .is_directory = true });
    const image = try tmp.dir.openDir(io, "image", .{});
    defer image.close(io);
    const link = try tmp.dir.openDir(io, "link", .{});
    defer link.close(io);
    try std.testing.expectEqualSlices(u8, &(try keyOf(image.handle)), &(try keyOf(link.handle)));
}

test "the folder name follows mtlcompilerd" {
    try std.testing.expectEqualStrings("e6d0a1bd3cf7de44", versionName("e6d0a1bd3cf7de44\n").?);
    try std.testing.expectEqualStrings("unversioned", versionName(null).?);
    try std.testing.expectEqualStrings("unversioned", versionName("").?);
    try std.testing.expectEqualStrings("a", versionName("a/b").?);
    try std.testing.expectEqualStrings("a", versionName("a\x00b").?);
    const long: [80]u8 = @splat('x');
    try std.testing.expectEqual(@as(usize, version_limit), versionName(&long).?.len);
    try std.testing.expect(versionName("\nabc") == null);
    try std.testing.expect(versionName("..") == null);
    try std.testing.expect(versionName(".") == null);
}

/// A daemon folder and an image with mtlcompilerd, for the open tests.
const TestStore = struct {
    tmp: std.testing.TmpDir,
    image: [linux.PATH_MAX:0]u8,
    image_len: usize,

    fn init() !TestStore {
        const io = std.testing.io;
        var store: TestStore = .{ .tmp = std.testing.tmpDir(.{}), .image = undefined, .image_len = 0 };
        errdefer store.tmp.cleanup();
        try store.tmp.dir.createDirPath(io, "daemon");
        try store.tmp.dir.createDirPath(io, "image/usr/libexec");
        try store.tmp.dir.writeFile(io, .{ .sub_path = "image/usr/libexec/mtlcompilerd", .data = "" });
        const image = try store.tmp.dir.openDir(io, "image", .{});
        defer image.close(io);
        store.image_len = try image.realPath(io, &store.image);
        store.image[store.image_len] = 0;
        return store;
    }

    fn daemon(self: *TestStore) !std.Io.Dir {
        return self.tmp.dir.openDir(std.testing.io, "daemon", .{});
    }

    fn imagePath(self: *const TestStore) [:0]const u8 {
        return self.image[0..self.image_len :0];
    }
};

test "the cache folder is below the uid and the image key, and a second open reads only" {
    const io = std.testing.io;
    var store: TestStore = try .init();
    defer store.tmp.cleanup();
    const daemon = try store.daemon();
    defer daemon.close(io);
    const uid = linux.geteuid();
    const first = (try open(daemon.handle, store.imagePath(), uid, linux.getegid(), false)).?;
    try std.testing.expect(!first.read_only);
    const second = (try open(daemon.handle, store.imagePath(), uid, linux.getegid(), false)).?;
    try std.testing.expect(second.read_only);
    _ = linux.close(second.fd);
    _ = linux.close(first.fd);
    const third = (try open(daemon.handle, store.imagePath(), uid, linux.getegid(), false)).?;
    defer _ = linux.close(third.fd);
    try std.testing.expect(!third.read_only);

    var expected: [linux.PATH_MAX]u8 = undefined;
    var name_buffer: [10]u8 = undefined;
    const image = try std.Io.Dir.cwd().openDir(io, store.imagePath(), .{});
    defer image.close(io);
    const relative = try std.fmt.bufPrint(&expected, "cache/mtlcompilerd/{s}/{s}", .{ userName(uid, &name_buffer), &(try keyOf(image.handle)) });
    var info: linux.Statx = undefined;
    var relative_z: [linux.PATH_MAX:0]u8 = undefined;
    @memcpy(relative_z[0..relative.len], relative);
    relative_z[relative.len] = 0;
    try std.testing.expectEqual(.SUCCESS, linux.errno(linux.statx(daemon.handle, relative_z[0..relative.len :0], linux.AT.SYMLINK_NOFOLLOW, .{ .TYPE = true }, &info)));
    try std.testing.expectEqual(@as(u32, linux.S.IFDIR), info.mode & linux.S.IFMT);
}

test "a user folder that others can open is refused" {
    const io = std.testing.io;
    var store: TestStore = try .init();
    defer store.tmp.cleanup();
    const daemon = try store.daemon();
    defer daemon.close(io);
    const uid = linux.geteuid();
    var name_buffer: [10]u8 = undefined;
    var path: [64]u8 = undefined;
    const user = try std.fmt.bufPrint(&path, "cache/mtlcompilerd/{s}", .{userName(uid, &name_buffer)});
    try daemon.createDirPath(io, user);
    try daemon.setFilePermissions(io, user, .fromMode(0o755), .{});
    try std.testing.expectError(error.ShaderCacheNotPrivate, open(daemon.handle, store.imagePath(), uid, linux.getegid(), false));
}

test "a link in the cache path is refused" {
    const io = std.testing.io;
    var store: TestStore = try .init();
    defer store.tmp.cleanup();
    const daemon = try store.daemon();
    defer daemon.close(io);
    try store.tmp.dir.createDirPath(io, "elsewhere");
    try daemon.symLink(io, "../elsewhere", "cache", .{ .is_directory = true });
    try std.testing.expectError(error.ShaderCacheUnavailable, open(daemon.handle, store.imagePath(), linux.geteuid(), linux.getegid(), false));
}

test "an image without mtlcompilerd gets no cache folder" {
    const io = std.testing.io;
    var store: TestStore = try .init();
    defer store.tmp.cleanup();
    try store.tmp.dir.deleteFile(io, "image/usr/libexec/mtlcompilerd");
    const daemon = try store.daemon();
    defer daemon.close(io);
    try std.testing.expect((try open(daemon.handle, store.imagePath(), linux.geteuid(), linux.getegid(), false)) == null);
    try std.testing.expectError(error.FileNotFound, daemon.access(io, "cache", .{}));
}

test "each mslc version gets its own folder below the image" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const first = try openFolder(tmp.dir.handle, "e6d0a1bd3cf7de44", 0o755, null);
    defer _ = linux.close(first);
    const second = try openFolder(tmp.dir.handle, "unversioned", 0o755, null);
    defer _ = linux.close(second);
    try tmp.dir.writeFile(io, .{ .sub_path = "e6d0a1bd3cf7de44/a.metallib", .data = "x" });
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "unversioned/a.metallib", .{}));
    try tmp.dir.symLink(io, "e6d0a1bd3cf7de44", "linked", .{ .is_directory = true });
    try std.testing.expectError(error.ShaderCacheUnavailable, openFolder(tmp.dir.handle, "linked", 0o755, null));
}

test "the writer removes failed entries and temporary files, and keeps the rest" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    for ([_][]const u8{ "a.metallib", "b.failed", "c.metallib.12", "d.failed.7", "e.metallib.x", "f.txt.3" }) |name|
        try tmp.dir.writeFile(io, .{ .sub_path = name, .data = "x" });
    try tmp.dir.createDirPath(io, "g.failed");
    try tmp.dir.symLink(io, "a.metallib", "h.failed", .{});
    try std.testing.expectEqual(@as(usize, 3), try removeStale(tmp.dir.handle));
    for ([_][]const u8{ "b.failed", "c.metallib.12", "d.failed.7" }) |name|
        try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, name, .{ .follow_symlinks = false }));
    for ([_][]const u8{ "a.metallib", "e.metallib.x", "f.txt.3", "g.failed", "h.failed" }) |name|
        try tmp.dir.access(io, name, .{ .follow_symlinks = false });
}

test "only the PureDarwin /var link is accepted" {
    try std.testing.expect(isPrivateVar("private/var"));
    try std.testing.expect(isPrivateVar("/private/var"));
    try std.testing.expect(!isPrivateVar("/Users/ross"));
    try std.testing.expect(!isPrivateVar("private/var/.."));
}
