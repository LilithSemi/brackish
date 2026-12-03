const std = @import("std");
const brackish = @import("brackish");
const Ext4 = brackish.Ext4;

pub fn run(init: std.process.Init, image_path: []const u8, destination: []const u8) !void {
    const io = init.io;
    const allocator = init.arena.allocator();
    const image = try brackish.DiskImage.open(io, .cwd(), image_path);
    defer image.close();
    const fs = try Ext4.open(image, try image.ext4Root(allocator));

    const name = std.fs.path.basename(destination);
    if (name.len == 0 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, ".."))
        return error.InvalidImportDestination;
    const parent_path = std.fs.path.dirname(destination) orelse ".";
    const parent = try std.Io.Dir.cwd().createDirPathOpen(io, parent_path, .{ .permissions = .fromMode(0o700) });
    defer parent.close(io);
    var nonce: u64 = undefined;
    io.random(std.mem.asBytes(&nonce));
    var stage_buffer: [48]u8 = undefined;
    const stage = try std.fmt.bufPrint(&stage_buffer, ".brackish-import-{x}", .{nonce});
    try parent.createDir(io, stage, .fromMode(0o700));
    errdefer parent.deleteTree(io, stage) catch {};

    const root = try parent.openDir(io, stage, .{ .follow_symlinks = false });
    defer root.close(io);
    var importer: Importer = .{
        .fs = fs,
        .allocator = allocator,
        .io = io,
        .root = root,
        .file_buffer = try allocator.alloc(u8, 128 * 1024),
    };
    errdefer importer.restoreWritableDirectories();
    try importer.directory(2, root, "", 0);

    // Retain owner access for rollback until the entire tree has been staged.
    for (importer.modes.items) |entry|
        try root.setFilePermissions(io, entry.path, .fromMode(entry.mode), .{ .follow_symlinks = false });
    try parent.renamePreserve(stage, parent, name, io);
}

const Importer = struct {
    fs: Ext4,
    allocator: std.mem.Allocator,
    io: std.Io,
    root: std.Io.Dir,
    file_buffer: []u8,
    directories: std.AutoHashMapUnmanaged(u32, void) = .empty,
    hardlinks: std.AutoHashMapUnmanaged(u32, []const u8) = .empty,
    modes: std.ArrayList(struct { path: []const u8, mode: u16 }) = .empty,

    fn directory(self: *Importer, number: u32, dir: std.Io.Dir, prefix: []const u8, depth: usize) anyerror!void {
        if (depth > 64 or self.directories.contains(number)) return error.InvalidExt4DirectoryTree;
        try self.directories.put(self.allocator, number, {});
        const node = try self.fs.inode(number);
        if (node.kind() != 0x4000 or node.size % Ext4.block_size != 0 or node.size == 0 or
            node.size / Ext4.block_size > self.fs.blocks)
            return error.InvalidExt4Directory;
        const blocks = std.math.cast(u32, node.size / Ext4.block_size) orelse return error.Ext4FileTooLarge;
        var bytes: [Ext4.block_size]u8 = undefined;
        for (0..blocks) |logical| {
            if (!try self.fs.readDataBlock(node, @intCast(logical), &bytes)) return error.InvalidExt4Directory;
            var remaining: []const u8 = &bytes;
            while (remaining.len != 0) {
                if (remaining.len < 8) return error.InvalidExt4Directory;
                const length = std.mem.readInt(u16, remaining[4..6], .little);
                const name_len = remaining[6];
                if (length < 8 or length > remaining.len or length % 4 != 0 or name_len > length - 8)
                    return error.InvalidExt4Directory;
                const child = std.mem.readInt(u32, remaining[0..4], .little);
                const name = remaining[8..][0..name_len];
                remaining = remaining[length..];
                if (child == 0 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
                if (name.len == 0 or std.mem.indexOfAny(u8, name, "/\x00") != null)
                    return error.InvalidExt4Directory;
                try self.entry(child, dir, prefix, name, depth);
            }
        }
        const path = if (prefix.len == 0) "." else prefix;
        try self.modes.append(self.allocator, .{ .path = path, .mode = node.mode & 0o1777 });
    }

    fn entry(self: *Importer, number: u32, parent: std.Io.Dir, prefix: []const u8, name: []const u8, depth: usize) !void {
        const node = try self.fs.inode(number);
        switch (node.kind()) {
            0x4000 => {
                const path = try std.fs.path.join(self.allocator, &.{ prefix, name });
                try parent.createDir(self.io, name, .fromMode(0o700));
                const subdir = try parent.openDir(self.io, name, .{ .follow_symlinks = false });
                defer subdir.close(self.io);
                try self.directory(number, subdir, path, depth + 1);
            },
            0x8000 => {
                if (self.hardlinks.get(number)) |first| {
                    try self.root.hardLink(first, parent, name, self.io, .{});
                    return;
                }
                try self.regular(node, parent, name);
                if (node.links > 1) {
                    const path = try std.fs.path.join(self.allocator, &.{ prefix, name });
                    try self.hardlinks.put(self.allocator, number, path);
                }
            },
            0xa000 => {
                var bytes: [Ext4.block_size]u8 = undefined;
                if (node.size == 0 or node.size >= bytes.len) return error.InvalidExt4Symlink;
                const length: usize = @intCast(node.size);
                const target = if (length < node.inline_blocks.len and node.flags & 0x80000 == 0)
                    node.inline_blocks[0..length]
                else if (try self.fs.readDataBlock(node, 0, &bytes))
                    bytes[0..length]
                else
                    return error.InvalidExt4Symlink;
                if (std.mem.indexOfScalar(u8, target, 0) != null) return error.InvalidExt4Symlink;
                try parent.symLink(self.io, target, name, .{});
            },
            else => return error.UnsupportedExt4InodeType,
        }
    }

    fn regular(self: *Importer, node: Ext4.Inode, parent: std.Io.Dir, name: []const u8) !void {
        const blocks = std.math.cast(u32, try std.math.divCeil(u64, node.size, Ext4.block_size)) orelse
            return error.Ext4FileTooLarge;
        const file = try parent.createFile(self.io, name, .{ .exclusive = true, .permissions = .fromMode(0o600) });
        defer file.close(self.io);
        const bytes = self.file_buffer;
        var logical: u64 = 0;
        while (logical < blocks) {
            const extent = try self.fs.dataRun(node, @intCast(logical), blocks);
            if (extent.first_physical_block) |first| {
                const begin = logical * Ext4.block_size;
                const end = @min(node.size, extent.end_logical_block * Ext4.block_size);
                var offset = begin;
                while (offset < end) {
                    const length: usize = @intCast(@min(end - offset, bytes.len));
                    const physical = first + (offset - begin) / Ext4.block_size;
                    try self.fs.readPhysical(physical, bytes[0..length]);
                    try file.writePositionalAll(self.io, bytes[0..length], offset);
                    offset += length;
                }
            }
            logical = extent.end_logical_block;
        }
        try file.setLength(self.io, node.size);
        try file.setPermissions(self.io, .fromMode(node.mode & 0o777));
    }

    fn restoreWritableDirectories(self: *Importer) void {
        var i = self.modes.items.len;
        while (i != 0) {
            i -= 1;
            self.root.setFilePermissions(self.io, self.modes.items[i].path, .fromMode(0o700), .{ .follow_symlinks = false }) catch {};
        }
    }
};
