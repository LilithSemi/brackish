//! Read-only ext4 access for the root partition of a PureDarwin image.
const std = @import("std");
const DiskImage = @import("DiskImage.zig");
const Ext4 = @This();

pub const block_size = 4096;

image: DiskImage,
partition: DiskImage.Partition,
blocks: u64,
inodes: u32,
inodes_per_group: u32,
inode_size: u16,
descriptor_size: u16,

pub const Inode = struct {
    mode: u16,
    links: u16,
    size: u64,
    flags: u32,
    inline_blocks: [60]u8,

    pub fn kind(self: Inode) u16 {
        return self.mode & 0xf000;
    }
};

pub fn open(image: DiskImage, partition: DiskImage.Partition) !Ext4 {
    var super: [1024]u8 = undefined;
    try partition.read(image, 1024, &super);
    if (int(u16, super[56..58]) != 0xef53) return error.InvalidExt4;
    if (int(u32, super[24..28]) != 2 or int(u32, super[20..24]) != 0)
        return error.UnsupportedExt4BlockSize;
    const incompat = int(u32, super[96..100]);
    const read_only = int(u32, super[100..104]);
    // Filesystem type directory entries, extents, 64-bit descriptors,
    // flexible block groups, and the metadata checksum seed.
    if (incompat & ~@as(u32, 0x22c2) != 0 or incompat & 0x2 == 0 or read_only & 0x200 != 0)
        return error.UnsupportedExt4Features;
    if (int(u16, super[58..60]) & 1 == 0) return error.Ext4NeedsRecovery;
    const wide = incompat & 0x80 != 0;
    const blocks = @as(u64, int(u32, super[4..8])) |
        (if (wide) @as(u64, int(u32, super[336..340])) << 32 else 0);
    const inodes = int(u32, super[0..4]);
    const blocks_per_group = int(u32, super[32..36]);
    const inodes_per_group = int(u32, super[40..44]);
    const inode_size = int(u16, super[88..90]);
    const descriptor_size = if (wide) int(u16, super[254..256]) else 32;
    if (blocks < 2 or blocks > partition.size / block_size or blocks_per_group == 0 or inodes < 2 or
        inodes_per_group == 0 or inode_size < 128 or inode_size > block_size or
        !std.math.isPowerOfTwo(inode_size) or
        (wide and descriptor_size < 64) or descriptor_size > block_size or !std.math.isPowerOfTwo(descriptor_size))
        return error.InvalidExt4;
    const groups = std.math.divCeil(u64, blocks, blocks_per_group) catch unreachable;
    const inode_groups = std.math.divCeil(u64, inodes, inodes_per_group) catch unreachable;
    if (inode_groups > groups or groups > (blocks - 1) * block_size / descriptor_size)
        return error.InvalidExt4;
    return .{
        .image = image,
        .partition = partition,
        .blocks = blocks,
        .inodes = inodes,
        .inodes_per_group = inodes_per_group,
        .inode_size = inode_size,
        .descriptor_size = descriptor_size,
    };
}

pub fn inode(self: Ext4, number: u32) !Inode {
    if (number == 0 or number > self.inodes) return error.InvalidExt4Inode;
    const index = number - 1;
    const group = index / self.inodes_per_group;
    const slot = index % self.inodes_per_group;
    const table_offset = block_size + @as(u64, group) * self.descriptor_size;
    var descriptor: [64]u8 = undefined;
    try self.read(table_offset, descriptor[0..@min(self.descriptor_size, descriptor.len)]);
    const table_block = @as(u64, int(u32, descriptor[8..12])) |
        (if (self.descriptor_size >= 64) @as(u64, int(u32, descriptor[40..44])) << 32 else 0);
    if (table_block == 0 or table_block >= self.blocks) return error.InvalidExt4Inode;
    var raw: [128]u8 = undefined;
    try self.read(table_block * block_size + @as(u64, slot) * self.inode_size, &raw);
    const mode = int(u16, raw[0..2]);
    if (mode == 0 or int(u16, raw[26..28]) == 0) return error.InvalidExt4Inode;
    return .{
        .mode = mode,
        .links = int(u16, raw[26..28]),
        .size = @as(u64, int(u32, raw[4..8])) | @as(u64, int(u32, raw[108..112])) << 32,
        .flags = int(u32, raw[32..36]),
        .inline_blocks = raw[40..100].*,
    };
}

pub const DataRun = struct {
    first_physical_block: ?u64,
    end_logical_block: u64,
};

/// Find the next part of a file at `logical`, including holes and unwritten extents.
pub fn dataRun(self: Ext4, node: Inode, logical: u32, file_end: u64) !DataRun {
    if (file_end <= logical) return error.InvalidExt4Extent;
    if (node.flags & 0x80000 == 0) return error.UnsupportedExt4BlockMap;
    var depth = int(u16, node.inline_blocks[6..8]);
    if (depth > 5) return error.InvalidExt4Extent;
    var next_block: [block_size]u8 = undefined;
    var bytes: []const u8 = &node.inline_blocks;
    var limit = file_end;
    while (true) {
        if (int(u16, bytes[0..2]) != 0xf30a or int(u16, bytes[6..8]) != depth)
            return error.InvalidExt4Extent;
        const count = int(u16, bytes[2..4]);
        const capacity = int(u16, bytes[4..6]);
        if (count > capacity or capacity > (bytes.len - 12) / 12)
            return error.InvalidExt4Extent;
        var previous: ?u32 = null;
        var match: ?*const [12]u8 = null;
        for (0..count) |i| {
            const entry = bytes[12 + 12 * i ..][0..12];
            const first = int(u32, entry[0..4]);
            if (previous) |last| if (first <= last) return error.InvalidExt4Extent;
            previous = first;
            if (first <= logical) {
                match = entry;
            } else {
                limit = @min(limit, first);
            }
        }
        const entry = match orelse return .{ .first_physical_block = null, .end_logical_block = limit };
        if (depth == 0) {
            const encoded_length = int(u16, entry[4..6]);
            if (encoded_length == 0) return error.InvalidExt4Extent;
            const unwritten = encoded_length > 32768;
            const length = if (unwritten) encoded_length - 32768 else encoded_length;
            const start = @as(u64, int(u16, entry[6..8])) << 32 | int(u32, entry[8..12]);
            if (start == 0 or start >= self.blocks or length > self.blocks - start)
                return error.InvalidExt4Extent;
            const first = int(u32, entry[0..4]);
            const displacement = logical - first;
            if (displacement >= length) return .{ .first_physical_block = null, .end_logical_block = limit };
            return .{
                .first_physical_block = if (unwritten) null else start + displacement,
                .end_logical_block = @min(limit, @as(u64, first) + length),
            };
        }
        const child = @as(u64, int(u16, entry[8..10])) << 32 | int(u32, entry[4..8]);
        if (child == 0 or child >= self.blocks) return error.InvalidExt4Extent;
        try self.read(child * block_size, &next_block);
        bytes = &next_block;
        depth -= 1;
    }
}

pub fn readDataBlock(self: Ext4, node: Inode, logical: u32, bytes: *[block_size]u8) !bool {
    const run = try self.dataRun(node, logical, @as(u64, logical) + 1);
    try self.readPhysical(run.first_physical_block orelse return false, bytes);
    return true;
}

pub fn readPhysical(self: Ext4, physical: u64, bytes: []u8) !void {
    if (physical >= self.blocks) return error.ReadOutsideExt4;
    try self.read(physical * block_size, bytes);
}

fn read(self: Ext4, offset: u64, bytes: []u8) !void {
    const size = self.blocks * block_size;
    if (offset > size or bytes.len > size - offset) return error.ReadOutsideExt4;
    try self.partition.read(self.image, offset, bytes);
}

fn int(comptime T: type, bytes: *const [@sizeOf(T)]u8) T {
    return std.mem.readInt(T, bytes, .little);
}
