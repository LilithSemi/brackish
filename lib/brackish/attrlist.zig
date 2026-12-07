//! Pack getattrlist and getattrlistbulk records in the order of the caller's bitmaps.

const std = @import("std");
const linux = std.os.linux;
const filesystem = @import("filesystem.zig");

pub const bitmap_count = 5;

pub const common = struct {
    pub const name = 0x1;
    pub const device_id = 0x2;
    pub const fs_id = 0x4;
    pub const object_type = 0x8;
    pub const object_tag = 0x10;
    pub const object_id = 0x20;
    pub const permanent_id = 0x40;
    pub const parent_object_id = 0x80;
    pub const created = 0x200;
    pub const modified = 0x400;
    pub const changed = 0x800;
    pub const accessed = 0x1000;
    pub const owner = 0x8000;
    pub const group = 0x10000;
    pub const access_mask = 0x20000;
    pub const flags = 0x40000;
    pub const user_access = 0x200000;
    pub const file_id = 0x2000000;
    pub const parent_id = 0x4000000;
    pub const @"error" = 0x20000000;
    pub const returned = 0x80000000;
    pub const known: u32 = name | device_id | fs_id | object_type | object_tag | object_id | permanent_id |
        parent_object_id | created | modified | changed | accessed | owner | group | access_mask | flags |
        user_access | file_id | parent_id | @"error" | returned;
};

pub const volume = struct {
    pub const fs_type = 0x1;
    pub const size = 0x4;
    pub const space_free = 0x8;
    pub const space_available = 0x10;
    pub const io_block_size = 0x80;
    pub const mount_point = 0x1000;
    pub const name = 0x2000;
    pub const mount_flags = 0x4000;
    pub const capabilities = 0x20000;
    pub const space_used = 0x800000;
    pub const attributes = 0x40000000;
    pub const info = 0x80000000;
    pub const known: u32 = fs_type | size | space_free | space_available | io_block_size | mount_point | name |
        mount_flags | capabilities | space_used | attributes | info;
};

pub const Volume = struct {
    size: u64,
    free: u64,
    available: u64,
    io_block_size: u32,
    mount_point: []const u8,
    name: []const u8,
    mount_flags: u32,
};

pub const dir_known: u32 = 0x3f;
pub const file_known: u32 = 0x1 | 0x2 | 0x4 | 0x8 | 0x20 | 0x80 | 0x200 | 0x400 | 0x1000 | 0x2000;

const object_tag_other = 16;

/// The five bitmaps of a Darwin attrlist, without the count and reserved words.
pub const Request = struct {
    common: u32 = 0,
    volume: u32 = 0,
    dir: u32 = 0,
    file: u32 = 0,
    fork: u32 = 0,

    /// Read the 24 byte guest structure.
    pub fn parse(bytes: *const [24]u8) error{Invalid}!Request {
        if (std.mem.readInt(u16, bytes[0..2], .little) != bitmap_count) return error.Invalid;
        return .{
            .common = std.mem.readInt(u32, bytes[4..8], .little),
            .volume = std.mem.readInt(u32, bytes[8..12], .little),
            .dir = std.mem.readInt(u32, bytes[12..16], .little),
            .file = std.mem.readInt(u32, bytes[16..20], .little),
            .fork = std.mem.readInt(u32, bytes[20..24], .little),
        };
    }

    /// Volume requests need ATTR_VOL_INFO and no dir or file bits. Fork bits and unknown bits are not answered.
    pub fn supported(request: Request) bool {
        if (request.fork != 0 or request.common & ~common.known != 0) return false;
        if (request.volume != 0)
            return request.volume & volume.info != 0 and request.volume & ~volume.known == 0 and
                request.dir == 0 and request.file == 0;
        return request.dir & ~dir_known == 0 and request.file & ~file_known == 0;
    }
};

/// Values that a stat does not hold. The caller fills them in.
pub const Extra = struct {
    name: []const u8,
    /// Directory entries without "." and "..".
    entry_count: u32 = 0,
    /// R_OK 4, W_OK 2 and X_OK 1 for the calling user.
    user_access: u32 = 0,
    parent_id: u64 = 0,
    /// A Darwin errno for an entry that could not be read, 0 otherwise.
    error_code: u32 = 0,
    volume: ?Volume = null,
};

pub const Options = struct {
    /// FSOPT_PACK_INVAL_ATTRS.
    pack_invalid: bool = false,
    /// getattrlistbulk entries end on an 8 byte boundary.
    bulk: bool = false,
};

pub const Error = error{NoSpace};

const Cursor = struct {
    out: []u8,
    at: usize = 0,

    fn put(cursor: *Cursor, comptime T: type, value: T) Error!void {
        if (cursor.out.len - cursor.at < @sizeOf(T)) return error.NoSpace;
        std.mem.writeInt(T, cursor.out[cursor.at..][0..@sizeOf(T)], value, .little);
        cursor.at += @sizeOf(T);
    }

    fn time(cursor: *Cursor, stamp: anytype) Error!void {
        try cursor.put(i64, stamp.seconds);
        try cursor.put(i64, stamp.nanoseconds);
    }
};

fn objectType(mode: u16) u32 {
    return switch (mode & linux.S.IFMT) {
        linux.S.IFREG => 1,
        linux.S.IFDIR => 2,
        linux.S.IFBLK => 3,
        linux.S.IFCHR => 4,
        linux.S.IFLNK => 5,
        linux.S.IFSOCK => 6,
        linux.S.IFIFO => 7,
        else => 0,
    };
}

/// Write one record into out and return it. The first word holds the record length.
pub fn encode(request: Request, stat: *const filesystem.Stat64, extra: Extra, options: Options, out: []u8) Error![]u8 {
    @memset(out, 0);
    const is_dir = stat.mode & linux.S.IFMT == linux.S.IFDIR;
    const failed = extra.error_code != 0;
    var returned = request.common & common.known;
    var dir = if (is_dir) request.dir & dir_known else 0;
    var file = if (is_dir) 0 else request.file & file_known;
    var vol = if (extra.volume != null) request.volume & volume.known else 0;
    if (failed) {
        returned = (request.common & common.name) | common.@"error" | common.returned;
        dir = 0;
        file = 0;
        vol = 0;
    } else if (!options.pack_invalid) {
        returned &= ~@as(u32, common.@"error");
    }

    var cursor: Cursor = .{ .out = out };
    try cursor.put(u32, 0);
    if (request.common & common.returned != 0) {
        for ([_]u32{ returned, vol, dir, file, 0 }) |word| try cursor.put(u32, word);
    }
    if (returned & common.@"error" != 0) try cursor.put(u32, extra.error_code);
    const name_ref = cursor.at;
    if (returned & common.name != 0) {
        if (cursor.out.len - cursor.at < 8) return error.NoSpace;
        cursor.at += 8;
    }
    var references: VolumeReferences = .{};
    if (!failed) try packFields(&cursor, returned, vol, dir, file, stat, extra, &references);

    if (returned & common.name != 0) try putReference(&cursor, name_ref, extra.name);
    if (references.mount_point) |at| try putReference(&cursor, at, extra.volume.?.mount_point);
    if (references.name) |at| try putReference(&cursor, at, extra.volume.?.name);
    var length = cursor.at;
    if (options.bulk) length = std.mem.alignForward(usize, length, 8);
    if (length > out.len) return error.NoSpace;
    std.mem.writeInt(u32, out[0..4], @intCast(length), .little);
    return out[0..length];
}

fn putReference(cursor: *Cursor, reference_at: usize, text: []const u8) Error!void {
    const length = text.len + 1;
    if (cursor.out.len - cursor.at < length) return error.NoSpace;
    std.mem.writeInt(u32, cursor.out[reference_at..][0..4], @intCast(cursor.at - reference_at), .little);
    std.mem.writeInt(u32, cursor.out[reference_at + 4 ..][0..4], @intCast(length), .little);
    @memcpy(cursor.out[cursor.at..][0..text.len], text);
    cursor.at += std.mem.alignForward(usize, length, 4);
}

const VolumeReferences = struct { mount_point: ?usize = null, name: ?usize = null };

fn packVolume(cursor: *Cursor, bits: u32, info: ?Volume) Error!VolumeReferences {
    const v = info orelse return .{};
    var references: VolumeReferences = .{};
    // Darwin: symbolic links, hard links, sparse files, case sensitive and preserving, fast statfs, 2 TB files.
    const format: u32 = 0x2 | 0x4 | 0x40 | 0x100 | 0x200 | 0x400 | 0x800;
    if (bits & volume.fs_type != 0) try cursor.put(u32, 0);
    if (bits & volume.size != 0) try cursor.put(i64, @intCast(v.size));
    if (bits & volume.space_free != 0) try cursor.put(i64, @intCast(v.free));
    if (bits & volume.space_available != 0) try cursor.put(i64, @intCast(v.available));
    if (bits & volume.io_block_size != 0) try cursor.put(u32, v.io_block_size);
    if (bits & volume.mount_point != 0) {
        if (cursor.out.len - cursor.at < 8) return error.NoSpace;
        references.mount_point = cursor.at;
        cursor.at += 8;
    }
    if (bits & volume.name != 0) {
        if (cursor.out.len - cursor.at < 8) return error.NoSpace;
        references.name = cursor.at;
        cursor.at += 8;
    }
    if (bits & volume.mount_flags != 0) try cursor.put(u32, v.mount_flags);
    if (bits & volume.capabilities != 0) {
        for ([_]u32{ format, 0, 0, 0, format, 0, 0, 0 }) |word| try cursor.put(u32, word);
    }
    if (bits & volume.space_used != 0) try cursor.put(i64, @intCast(v.size -| v.free));
    if (bits & volume.attributes != 0) {
        const valid = [_]u32{ common.known, volume.known, dir_known, file_known, 0 };
        for (valid ++ valid) |word| try cursor.put(u32, word);
    }
    return references;
}

fn packFields(cursor: *Cursor, returned: u32, vol: u32, dir: u32, file: u32, stat: *const filesystem.Stat64, extra: Extra, references: *VolumeReferences) Error!void {
    if (returned & common.device_id != 0) try cursor.put(u32, stat.dev);
    if (returned & common.fs_id != 0) {
        try cursor.put(u32, stat.dev);
        try cursor.put(u32, 0);
    }
    if (returned & common.object_type != 0) try cursor.put(u32, objectType(stat.mode));
    if (returned & common.object_tag != 0) try cursor.put(u32, object_tag_other);
    // fsobj_id_t holds an object number and a generation.
    if (returned & common.object_id != 0) {
        try cursor.put(u32, @truncate(stat.ino));
        try cursor.put(u32, 0);
    }
    if (returned & common.permanent_id != 0) {
        try cursor.put(u32, @truncate(stat.ino));
        try cursor.put(u32, 0);
    }
    if (returned & common.parent_object_id != 0) {
        try cursor.put(u32, @truncate(extra.parent_id));
        try cursor.put(u32, 0);
    }
    if (returned & common.created != 0) try cursor.time(stat.btime);
    if (returned & common.modified != 0) try cursor.time(stat.mtime);
    if (returned & common.changed != 0) try cursor.time(stat.ctime);
    if (returned & common.accessed != 0) try cursor.time(stat.atime);
    if (returned & common.owner != 0) try cursor.put(u32, stat.uid);
    if (returned & common.group != 0) try cursor.put(u32, stat.gid);
    if (returned & common.access_mask != 0) try cursor.put(u32, stat.mode);
    if (returned & common.flags != 0) try cursor.put(u32, stat.flags);
    if (returned & common.user_access != 0) try cursor.put(u32, extra.user_access);
    if (returned & common.file_id != 0) try cursor.put(u64, stat.ino);
    if (returned & common.parent_id != 0) try cursor.put(u64, extra.parent_id);

    references.* = try packVolume(cursor, vol, extra.volume);

    const allocated: i64 = stat.blocks *| 512;
    if (dir & 0x1 != 0) try cursor.put(u32, stat.nlink);
    if (dir & 0x2 != 0) try cursor.put(u32, extra.entry_count);
    if (dir & 0x4 != 0) try cursor.put(u32, 0);
    if (dir & 0x8 != 0) try cursor.put(i64, allocated);
    if (dir & 0x10 != 0) try cursor.put(u32, @intCast(@max(stat.block_size, 0)));
    if (dir & 0x20 != 0) try cursor.put(i64, stat.size);

    if (file & 0x1 != 0) try cursor.put(u32, stat.nlink);
    if (file & 0x2 != 0) try cursor.put(i64, stat.size);
    if (file & 0x4 != 0) try cursor.put(i64, allocated);
    if (file & 0x8 != 0) try cursor.put(u32, @intCast(@max(stat.block_size, 0)));
    if (file & 0x20 != 0) try cursor.put(u32, stat.rdev);
    if (file & 0x80 != 0) try cursor.put(u32, 1);
    if (file & 0x200 != 0) try cursor.put(i64, stat.size);
    if (file & 0x400 != 0) try cursor.put(i64, allocated);
    if (file & 0x1000 != 0) try cursor.put(i64, 0);
    if (file & 0x2000 != 0) try cursor.put(i64, 0);
}

fn testStat(mode: u16) filesystem.Stat64 {
    const Time = @FieldType(filesystem.Stat64, "atime");
    const stamp: Time = .{ .seconds = 100, .nanoseconds = 7 };
    return .{
        .dev = 5,
        .mode = mode,
        .nlink = 3,
        .ino = 0x1_0000_0042,
        .uid = 501,
        .gid = 20,
        .rdev = 0,
        .atime = stamp,
        .mtime = stamp,
        .ctime = stamp,
        .btime = stamp,
        .size = 1000,
        .blocks = 2,
        .block_size = 4096,
    };
}

test "name only record puts the text after its reference" {
    var out: [64]u8 = undefined;
    const stat = testStat(linux.S.IFREG | 0o644);
    const record = try encode(.{ .common = common.name }, &stat, .{ .name = "abc" }, .{}, &out);
    try std.testing.expectEqual(@as(usize, 16), record.len);
    try std.testing.expectEqual(@as(u32, 16), std.mem.readInt(u32, record[0..4], .little));
    try std.testing.expectEqual(@as(u32, 8), std.mem.readInt(u32, record[4..8], .little));
    try std.testing.expectEqual(@as(u32, 4), std.mem.readInt(u32, record[8..12], .little));
    try std.testing.expectEqualStrings("abc\x00", record[12..16]);
}

test "fields follow bit order after the returned set" {
    var out: [128]u8 = undefined;
    const stat = testStat(linux.S.IFDIR | 0o755);
    const request: Request = .{
        .common = common.returned | common.object_type | common.fs_id | common.file_id,
        .dir = 0x2 | 0x1,
        .file = 0x2,
    };
    const record = try encode(request, &stat, .{ .name = "", .entry_count = 9 }, .{}, &out);
    try std.testing.expectEqual(@as(usize, 4 + 20 + 8 + 4 + 8 + 8), record.len);
    try std.testing.expectEqual(@as(u32, 0x3), std.mem.readInt(u32, record[12..16], .little));
    try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, record[16..20], .little));
    try std.testing.expectEqual(@as(u32, 5), std.mem.readInt(u32, record[24..28], .little));
    try std.testing.expectEqual(@as(u32, 2), std.mem.readInt(u32, record[32..36], .little));
    try std.testing.expectEqual(@as(u64, 0x1_0000_0042), std.mem.readInt(u64, record[36..44], .little));
    try std.testing.expectEqual(@as(u32, 3), std.mem.readInt(u32, record[44..48], .little));
    try std.testing.expectEqual(@as(u32, 9), std.mem.readInt(u32, record[48..52], .little));
}

test "bulk entries pad to eight bytes and failed entries keep name and error" {
    var out: [64]u8 = undefined;
    const stat = testStat(linux.S.IFREG);
    const request: Request = .{ .common = common.returned | common.name | common.object_type };
    const good = try encode(request, &stat, .{ .name = "a" }, .{ .bulk = true }, &out);
    try std.testing.expectEqual(@as(usize, 0), good.len % 8);
    var bad_out: [64]u8 = undefined;
    const bad = try encode(request, &stat, .{ .name = "a", .error_code = 13 }, .{ .bulk = true }, &bad_out);
    try std.testing.expectEqual(@as(u32, 13), std.mem.readInt(u32, bad[24..28], .little));
    try std.testing.expectEqual(@as(u32, common.name | common.@"error" | common.returned), std.mem.readInt(u32, bad[4..8], .little));
}

test "a small buffer reports no space" {
    var out: [8]u8 = undefined;
    const stat = testStat(linux.S.IFREG);
    try std.testing.expectError(error.NoSpace, encode(.{ .common = common.name }, &stat, .{ .name = "long name" }, .{}, &out));
}

test "requests with volume, fork or unknown bits are unsupported" {
    try std.testing.expect((Request{ .common = common.name, .file = 0x2 }).supported());
    try std.testing.expect(!(Request{ .volume = 1 }).supported());
    try std.testing.expect(!(Request{ .fork = 1 }).supported());
    try std.testing.expect(!(Request{ .common = 0x100 }).supported());
    var bytes: [24]u8 = @splat(0);
    bytes[0] = 5;
    try std.testing.expectEqual(Request{}, try Request.parse(&bytes));
    bytes[0] = 4;
    try std.testing.expectError(error.Invalid, Request.parse(&bytes));
}

test "volume space record packs sizes in bit order" {
    var out: [128]u8 = undefined;
    const stat = testStat(linux.S.IFDIR | 0o755);
    const info: Volume = .{
        .size = 1000 * 4096,
        .free = 600 * 4096,
        .available = 500 * 4096,
        .io_block_size = 4096,
        .mount_point = "/Users/ross",
        .name = "ross",
        .mount_flags = 0x1000,
    };
    const request: Request = .{ .volume = volume.info | volume.size | volume.space_free | volume.space_available | volume.space_used };
    try std.testing.expect(request.supported());
    const record = try encode(request, &stat, .{ .name = "", .volume = info }, .{}, &out);
    try std.testing.expectEqual(@as(usize, 4 + 4 * 8), record.len);
    try std.testing.expectEqual(@as(i64, 1000 * 4096), std.mem.readInt(i64, record[4..12], .little));
    try std.testing.expectEqual(@as(i64, 600 * 4096), std.mem.readInt(i64, record[12..20], .little));
    try std.testing.expectEqual(@as(i64, 500 * 4096), std.mem.readInt(i64, record[20..28], .little));
    try std.testing.expectEqual(@as(i64, 400 * 4096), std.mem.readInt(i64, record[28..36], .little));
}

test "volume mount point and name follow the fixed data" {
    var out: [128]u8 = undefined;
    const stat = testStat(linux.S.IFDIR | 0o755);
    const info: Volume = .{ .size = 1, .free = 1, .available = 1, .io_block_size = 4096, .mount_point = "/", .name = "Macintosh HD", .mount_flags = 0x5000 };
    const request: Request = .{ .volume = volume.info | volume.mount_point | volume.name };
    const record = try encode(request, &stat, .{ .name = "", .volume = info }, .{}, &out);
    const point_offset = std.mem.readInt(i32, record[4..8], .little);
    const point = record[4 + @as(usize, @intCast(point_offset)) ..][0..2];
    try std.testing.expectEqualStrings("/\x00", point);
    const name_offset = std.mem.readInt(i32, record[12..16], .little);
    try std.testing.expectEqualStrings("Macintosh HD", record[12 + @as(usize, @intCast(name_offset)) ..][0..12]);
    try std.testing.expectEqual(@as(u32, 13), std.mem.readInt(u32, record[16..20], .little));
}

test "volume requests without info or with file bits are refused" {
    try std.testing.expect(!(Request{ .volume = volume.size }).supported());
    try std.testing.expect(!(Request{ .volume = volume.info | volume.size, .file = 0x1 }).supported());
    try std.testing.expect(!(Request{ .volume = volume.info | 0x2 }).supported());
}
