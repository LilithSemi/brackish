const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const filesystem = @import("filesystem.zig");

pub const overlay_root = "/System/Library/Brackish/Overlay";
pub const original_root = "/System/Library/Brackish/Original";

const shipped_suffix = "/../lib/brackish/aarch64";

pub fn shippedDirectory(buffer: *[linux.PATH_MAX]u8) ?[:0]const u8 {
    if (builtin.cpu.arch != .aarch64) return null;
    var exe: [linux.PATH_MAX]u8 = undefined;
    const length = linux.readlink("/proc/self/exe", &exe, exe.len);
    if (linux.errno(length) != .SUCCESS) return null;
    const directory = std.fs.path.dirname(exe[0..length]) orelse return null;
    const path = std.fmt.bufPrintSentinel(buffer, "{s}" ++ shipped_suffix, .{directory}, 0) catch return null;
    const opened = linux.openat(linux.AT.FDCWD, path, .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return null;
    _ = linux.close(@intCast(opened));
    return path;
}

const Entry = struct {
    name: [:0]const u8,
    kind: u8,
};

/// Walks the entries of a directory descriptor, skipping "." and "..".
const Entries = struct {
    fd: linux.fd_t,
    bytes: [4096]u8 align(8) = undefined,
    offset: usize = 0,
    size: usize = 0,

    fn next(self: *Entries) !?Entry {
        while (true) {
            if (self.offset >= self.size) {
                const count = linux.getdents64(self.fd, &self.bytes, self.bytes.len);
                if (linux.errno(count) == .INTR) continue;
                if (linux.errno(count) != .SUCCESS) return error.LibraryOverlayUnavailable;
                if (count == 0) return null;
                self.offset = 0;
                self.size = count;
            }
            const record = self.bytes[self.offset..self.size];
            const length = std.mem.readInt(u16, record[16..18], .little);
            if (length < 20 or length > record.len) return error.LibraryOverlayUnavailable;
            self.offset += length;
            const name_end = std.mem.indexOfScalarPos(u8, record[0..length], 19, 0) orelse return error.LibraryOverlayUnavailable;
            const name = record[19..name_end :0];
            if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
            return .{ .name = name, .kind = record[18] };
        }
    }
};

pub const Table = struct {
    paths: std.ArrayList([]const u8),

    /// A library listed under the overlay directory is kept when the root
    /// holds the same path, so a wrapper never loads without its image file.
    pub fn load(allocator: std.mem.Allocator, root_fd: linux.fd_t) !Table {
        var table: Table = .{ .paths = .empty };
        errdefer table.deinit(allocator);
        var relative: [linux.PATH_MAX]u8 = undefined;
        try table.walk(allocator, root_fd, &relative, 0);
        return table;
    }

    fn walk(table: *Table, allocator: std.mem.Allocator, root_fd: linux.fd_t, relative: *[linux.PATH_MAX]u8, used: usize) !void {
        var path_buffer: [linux.PATH_MAX]u8 = undefined;
        const path = try std.fmt.bufPrintSentinel(&path_buffer, "{s}{s}", .{ overlay_root, relative[0..used] }, 0);
        const how: filesystem.OpenHow = .init(.{ .DIRECTORY = true, .CLOEXEC = true });
        const opened = how.open(root_fd, path);
        switch (linux.errno(opened)) {
            .SUCCESS => {},
            .NOENT, .NOTDIR => return,
            else => return error.LibraryOverlayUnavailable,
        }
        const directory: linux.fd_t = @intCast(opened);
        defer _ = linux.close(directory);
        var entries: Entries = .{ .fd = directory };
        while (try entries.next()) |entry| {
            const child = std.fmt.bufPrint(relative[used..], "/{s}", .{entry.name}) catch return error.NameTooLong;
            const end = used + child.len;
            switch (entry.kind) {
                linux.DT.DIR => try table.walk(allocator, root_fd, relative, end),
                linux.DT.REG => {
                    const image = try std.fmt.bufPrintSentinel(&path_buffer, "{s}", .{relative[0..end]}, 0);
                    const present: filesystem.OpenHow = .init(.{ .PATH = true, .CLOEXEC = true });
                    const found = present.open(root_fd, image);
                    if (linux.errno(found) != .SUCCESS) continue;
                    _ = linux.close(@intCast(found));
                    const owned = try allocator.dupe(u8, relative[0..end]);
                    errdefer allocator.free(owned);
                    try table.paths.append(allocator, owned);
                },
                else => {},
            }
        }
    }

    pub fn contains(self: *const Table, path: []const u8) bool {
        for (self.paths.items) |known| if (std.mem.eql(u8, known, path)) return true;
        return false;
    }

    pub fn deinit(self: *Table, allocator: std.mem.Allocator) void {
        for (self.paths.items) |path| allocator.free(path);
        self.paths.deinit(allocator);
    }
};

pub const Rewrite = union(enum) { none, overlay };

pub fn rewrite(table: *const Table, path: []const u8, caller_is_dyld: bool, out: *[linux.PATH_MAX]u8) struct { kind: Rewrite, path: []const u8 } {
    if (!caller_is_dyld or !table.contains(path)) return .{ .kind = .none, .path = path };
    const joined = std.fmt.bufPrint(out, "{s}{s}", .{ overlay_root, path }) catch return .{ .kind = .none, .path = path };
    return .{ .kind = .overlay, .path = joined };
}

/// Copies the regular files of the source tree under the overlay directory
/// of the merged root. A copy that exists already is replaced. Each image
/// file gets a second copy under the original directory, because dyld names
/// a loaded file by the path of its descriptor and a wrapper would otherwise
/// find itself again as the library it re-exports.
pub fn install(source: [:0]const u8, merged: [:0]const u8) !void {
    var target_buffer: [linux.PATH_MAX]u8 = undefined;
    const target = try std.fmt.bufPrintSentinel(&target_buffer, "{s}{s}", .{ merged, overlay_root }, 0);
    try makeParents(target);
    const opened = linux.openat(linux.AT.FDCWD, source, .{ .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return error.LibraryOverlayUnavailable;
    defer _ = linux.close(@intCast(opened));
    const destination = linux.openat(linux.AT.FDCWD, target, .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(destination) != .SUCCESS) return error.LibraryOverlayUnavailable;
    defer _ = linux.close(@intCast(destination));
    try copyTree(@intCast(opened), @intCast(destination));

    const originals = try std.fmt.bufPrintSentinel(&target_buffer, "{s}{s}", .{ merged, original_root }, 0);
    try makeParents(originals);
    const original = linux.openat(linux.AT.FDCWD, originals, .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(original) != .SUCCESS) return error.LibraryOverlayUnavailable;
    defer _ = linux.close(@intCast(original));
    const image = linux.openat(linux.AT.FDCWD, merged, .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(image) != .SUCCESS) return error.LibraryOverlayUnavailable;
    defer _ = linux.close(@intCast(image));
    _ = linux.lseek(@intCast(opened), 0, linux.SEEK.SET);
    try mirrorImages(@intCast(opened), @intCast(image), @intCast(original));
}

fn mirrorImages(shipped: linux.fd_t, image: linux.fd_t, original: linux.fd_t) !void {
    var entries: Entries = .{ .fd = shipped };
    while (try entries.next()) |entry| switch (entry.kind) {
        linux.DT.DIR => {
            const image_directory = linux.openat(image, entry.name, .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0);
            if (linux.errno(image_directory) != .SUCCESS) continue;
            defer _ = linux.close(@intCast(image_directory));
            switch (linux.errno(linux.mkdirat(original, entry.name, 0o755))) {
                .SUCCESS, .EXIST => {},
                else => return error.LibraryOverlayUnavailable,
            }
            const shipped_directory = linux.openat(shipped, entry.name, .{ .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
            if (linux.errno(shipped_directory) != .SUCCESS) return error.LibraryOverlayUnavailable;
            defer _ = linux.close(@intCast(shipped_directory));
            const original_directory = linux.openat(original, entry.name, .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0);
            if (linux.errno(original_directory) != .SUCCESS) return error.LibraryOverlayUnavailable;
            defer _ = linux.close(@intCast(original_directory));
            try mirrorImages(@intCast(shipped_directory), @intCast(image_directory), @intCast(original_directory));
        },
        linux.DT.REG => {
            if (linux.errno(linux.faccessat(image, entry.name, linux.F_OK, 0)) != .SUCCESS) continue;
            try copyFile(image, original, entry.name);
        },
        else => {},
    };
}

fn makeParents(path: [:0]const u8) !void {
    var buffer: [linux.PATH_MAX]u8 = undefined;
    var end: usize = 1;
    while (end <= path.len) : (end += 1) {
        if (end != path.len and path[end] != '/') continue;
        @memcpy(buffer[0..end], path[0..end]);
        buffer[end] = 0;
        switch (linux.errno(linux.mkdirat(linux.AT.FDCWD, buffer[0..end :0], 0o755))) {
            .SUCCESS, .EXIST => {},
            else => return error.LibraryOverlayUnavailable,
        }
    }
}

fn copyTree(source: linux.fd_t, destination: linux.fd_t) !void {
    var entries: Entries = .{ .fd = source };
    while (try entries.next()) |entry| switch (entry.kind) {
        linux.DT.DIR => {
            switch (linux.errno(linux.mkdirat(destination, entry.name, 0o755))) {
                .SUCCESS, .EXIST => {},
                else => return error.LibraryOverlayUnavailable,
            }
            const from = linux.openat(source, entry.name, .{ .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
            if (linux.errno(from) != .SUCCESS) return error.LibraryOverlayUnavailable;
            defer _ = linux.close(@intCast(from));
            const to = linux.openat(destination, entry.name, .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0);
            if (linux.errno(to) != .SUCCESS) return error.LibraryOverlayUnavailable;
            defer _ = linux.close(@intCast(to));
            try copyTree(@intCast(from), @intCast(to));
        },
        linux.DT.REG => try copyFile(source, destination, entry.name),
        else => {},
    };
}

fn copyFile(source: linux.fd_t, destination: linux.fd_t, name: [:0]const u8) !void {
    const from = linux.openat(source, name, .{ .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (linux.errno(from) != .SUCCESS) return error.LibraryOverlayUnavailable;
    defer _ = linux.close(@intCast(from));
    var stat: linux.Statx = undefined;
    if (linux.errno(linux.statx(@intCast(from), "", linux.AT.EMPTY_PATH, .{ .SIZE = true }, &stat)) != .SUCCESS)
        return error.LibraryOverlayUnavailable;
    var temporary_buffer: [256]u8 = undefined;
    const temporary = try std.fmt.bufPrintSentinel(&temporary_buffer, ".{s}.tmp", .{name}, 0);
    _ = linux.unlinkat(destination, temporary, 0);
    const created = linux.openat(destination, temporary, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true, .CLOEXEC = true }, 0o644);
    if (linux.errno(created) != .SUCCESS) return error.LibraryOverlayUnavailable;
    const to: linux.fd_t = @intCast(created);
    defer _ = linux.close(to);
    errdefer _ = linux.unlinkat(destination, temporary, 0);
    var remaining: usize = @intCast(stat.size);
    while (remaining != 0) {
        const count = linux.copy_file_range(@intCast(from), null, to, null, remaining, 0);
        if (linux.errno(count) == .INTR) continue;
        if (linux.errno(count) == .XDEV) break;
        if (linux.errno(count) != .SUCCESS or count == 0) return error.LibraryOverlayUnavailable;
        remaining -= count;
    } else return finishCopy(destination, temporary, name);
    // A different file system refuses copy_file_range, so read and write.
    var chunk: [16 * 1024]u8 = undefined;
    while (remaining != 0) {
        const count = linux.read(@intCast(from), &chunk, @min(chunk.len, remaining));
        if (linux.errno(count) == .INTR) continue;
        if (linux.errno(count) != .SUCCESS or count == 0) return error.LibraryOverlayUnavailable;
        var written: usize = 0;
        while (written != count) {
            const result = linux.write(to, chunk[written..].ptr, count - written);
            if (linux.errno(result) == .INTR) continue;
            if (linux.errno(result) != .SUCCESS) return error.LibraryOverlayUnavailable;
            written += result;
        }
        remaining -= count;
    }
    return finishCopy(destination, temporary, name);
}

fn finishCopy(destination: linux.fd_t, temporary: [:0]const u8, name: [:0]const u8) !void {
    if (linux.errno(linux.renameat(destination, temporary, destination, name)) != .SUCCESS)
        return error.LibraryOverlayUnavailable;
}

test "dyld gets the overlay copy and other callers get the image file" {
    var table: Table = .{ .paths = .empty };
    defer table.deinit(std.testing.allocator);
    try table.paths.append(std.testing.allocator, try std.testing.allocator.dupe(u8, "/usr/lib/system/libsystem_kernel.dylib"));
    var buffer: [linux.PATH_MAX]u8 = undefined;
    const dyld = rewrite(&table, "/usr/lib/system/libsystem_kernel.dylib", true, &buffer);
    try std.testing.expectEqual(Rewrite.overlay, dyld.kind);
    try std.testing.expectEqualStrings("/System/Library/Brackish/Overlay/usr/lib/system/libsystem_kernel.dylib", dyld.path);
    const other = rewrite(&table, "/usr/lib/system/libsystem_kernel.dylib", false, &buffer);
    try std.testing.expectEqual(Rewrite.none, other.kind);
}

test "a path that is not shipped is left alone" {
    var table: Table = .{ .paths = .empty };
    defer table.deinit(std.testing.allocator);
    var buffer: [linux.PATH_MAX]u8 = undefined;
    try std.testing.expectEqual(Rewrite.none, rewrite(&table, "/usr/lib/libobjc.A.dylib", true, &buffer).kind);
}

test "load keeps only libraries that have an image file" {
    const io = std.testing.io;
    var root = std.testing.tmpDir(.{});
    defer root.cleanup();
    try root.dir.createDirPath(io, "System/Library/Brackish/Overlay/usr/lib");
    try root.dir.createDirPath(io, "usr/lib");
    try root.dir.writeFile(io, .{ .sub_path = "System/Library/Brackish/Overlay/usr/lib/a.dylib", .data = "a" });
    try root.dir.writeFile(io, .{ .sub_path = "System/Library/Brackish/Overlay/usr/lib/b.dylib", .data = "b" });
    try root.dir.writeFile(io, .{ .sub_path = "usr/lib/a.dylib", .data = "o" });
    var table = try Table.load(std.testing.allocator, root.dir.handle);
    defer table.deinit(std.testing.allocator);
    try std.testing.expect(table.contains("/usr/lib/a.dylib"));
    try std.testing.expect(!table.contains("/usr/lib/b.dylib"));
    try std.testing.expectEqual(@as(usize, 1), table.paths.items.len);
}

test "a root without the overlay directory gives an empty table" {
    var root = std.testing.tmpDir(.{});
    defer root.cleanup();
    var table = try Table.load(std.testing.allocator, root.dir.handle);
    defer table.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 0), table.paths.items.len);
}

test "install copies the tree, replaces an older copy and mirrors the image" {
    const io = std.testing.io;
    var source = std.testing.tmpDir(.{});
    defer source.cleanup();
    var merged = std.testing.tmpDir(.{});
    defer merged.cleanup();
    try source.dir.createDirPath(io, "usr/lib/system");
    try source.dir.writeFile(io, .{ .sub_path = "usr/lib/system/x.dylib", .data = "new contents" });
    try merged.dir.createDirPath(io, "System/Library/Brackish/Overlay/usr/lib/system");
    try merged.dir.writeFile(io, .{ .sub_path = "System/Library/Brackish/Overlay/usr/lib/system/x.dylib", .data = "old" });
    try merged.dir.createDirPath(io, "usr/lib/system");
    try merged.dir.writeFile(io, .{ .sub_path = "usr/lib/system/x.dylib", .data = "image" });
    var source_buffer: [linux.PATH_MAX]u8 = undefined;
    var merged_buffer: [linux.PATH_MAX]u8 = undefined;
    const source_path = source_buffer[0..try source.dir.realPath(io, &source_buffer)];
    const merged_path = merged_buffer[0..try merged.dir.realPath(io, &merged_buffer)];
    source_buffer[source_path.len] = 0;
    merged_buffer[merged_path.len] = 0;
    try install(source_buffer[0..source_path.len :0], merged_buffer[0..merged_path.len :0]);
    var contents: [32]u8 = undefined;
    const copy = try merged.dir.readFile(io, "System/Library/Brackish/Overlay/usr/lib/system/x.dylib", &contents);
    try std.testing.expectEqualStrings("new contents", copy);
    const image = try merged.dir.readFile(io, "System/Library/Brackish/Original/usr/lib/system/x.dylib", &contents);
    try std.testing.expectEqualStrings("image", image);
}
