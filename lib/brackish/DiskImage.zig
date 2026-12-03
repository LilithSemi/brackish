//! Read-only partition access for raw PureDarwin disk images.
const std = @import("std");
const DiskImage = @This();

io: std.Io,
file: std.Io.File,
size: u64,

pub const Partition = struct {
    offset: u64,
    size: u64,

    pub fn read(self: Partition, image: DiskImage, offset: u64, dest: []u8) !void {
        if (offset > self.size or dest.len > self.size - offset) return error.ReadOutsidePartition;
        try image.read(try std.math.add(u64, self.offset, offset), dest);
    }
};

pub fn open(io: std.Io, dir: std.Io.Dir, path: []const u8) !DiskImage {
    const file = try dir.openFile(io, path, .{});
    errdefer file.close(io);
    const stat = try file.stat(io);
    if (stat.kind != .file) return error.ExpectedRegularImageFile;
    return .{ .io = io, .file = file, .size = stat.size };
}

pub fn close(self: DiskImage) void {
    self.file.close(self.io);
}

fn read(self: DiskImage, offset: u64, dest: []u8) !void {
    if (offset > self.size or dest.len > self.size - offset) return error.TruncatedImage;
    if (try self.file.readPositionalAll(self.io, dest, offset) != dest.len) return error.TruncatedImage;
}

// PureDarwin uses the Linux filesystem data GUID
// (0fc63daf-8483-4772-8e79-3d69d8477de4) for its ext4 root.
pub fn ext4Root(self: DiskImage, allocator: std.mem.Allocator) !Partition {
    var header: [4096]u8 = undefined;
    const sector: u64 = for ([_]usize{ 512, 4096 }) |candidate| {
        if (self.size < 2 * candidate) continue;
        try self.read(candidate, header[0..candidate]);
        if (std.mem.eql(u8, header[0..8], "EFI PART")) break candidate;
    } else return error.ExpectedGpt;
    if (int(u32, header[8..12]) != 0x10000) return error.UnsupportedGptRevision;

    const header_size = int(u32, header[12..16]);
    if (header_size < 92 or header_size > sector) return error.InvalidGpt;
    const header_crc = int(u32, header[16..20]);
    @memset(header[16..20], 0);
    if (std.hash.Crc32.hash(header[0..header_size]) != header_crc) return error.InvalidGptChecksum;

    const sectors = self.size / sector;
    const first_usable = int(u64, header[40..48]);
    const last_usable = int(u64, header[48..56]);
    if (self.size % sector != 0 or int(u64, header[24..32]) != 1 or
        int(u64, header[32..40]) != sectors - 1 or
        first_usable > last_usable or last_usable >= sectors - 1)
        return error.InvalidGpt;

    const table_sector = int(u64, header[72..80]);
    const count = int(u32, header[80..84]);
    const entry_size = int(u32, header[84..88]);
    if (table_sector < 2 or table_sector >= first_usable or count == 0 or
        entry_size < 128 or !std.math.isPowerOfTwo(entry_size))
        return error.InvalidGpt;
    const table_size = @as(u64, count) * entry_size;
    if (table_size > (first_usable - table_sector) * sector) return error.InvalidGpt;
    if (table_size > 16 * 1024 * 1024) return error.PartitionTableTooLarge;
    const table = try allocator.alloc(u8, @intCast(table_size));
    defer allocator.free(table);
    try self.read(table_sector * sector, table);
    if (std.hash.Crc32.hash(table) != int(u32, header[88..92])) return error.InvalidGptChecksum;

    const linux_guid = "\xaf\x3d\xc6\x0f\x83\x84\x72\x47\x8e\x79\x3d\x69\xd8\x47\x7d\xe4";
    var root: ?Partition = null;
    var entries = std.mem.window(u8, table, entry_size, entry_size);
    while (entries.next()) |entry| {
        if (!std.mem.eql(u8, entry[0..16], linux_guid)) continue;
        const first = int(u64, entry[32..40]);
        const last = int(u64, entry[40..48]);
        if (first < first_usable or last > last_usable or first > last) return error.InvalidGpt;
        const partition: Partition = .{ .offset = first * sector, .size = (last - first + 1) * sector };
        if (partition.size < 1082) continue;
        var magic: [2]u8 = undefined;
        try partition.read(self, 1080, &magic);
        if (int(u16, &magic) != 0xef53) continue;
        if (root != null) return error.AmbiguousRootPartition;
        root = partition;
    }
    return root orelse error.Ext4RootNotFound;
}

fn int(comptime T: type, bytes: *const [@sizeOf(T)]u8) T {
    return std.mem.readInt(T, bytes, .little);
}
