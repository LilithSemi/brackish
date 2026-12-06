const std = @import("std");
const linux = std.os.linux;
const macho = std.macho;
const arm_sha1 = @import("ArmSha1.zig");
const arm_sha256 = @import("ArmSha256.zig");

/// The file identity and signature location of one verified Mach-O slice.
/// A change to the file contents changes the size, the modification time or
/// the status change time. The layout has no padding, thus the key bytes
/// are always defined for the hash and the compare.
const CacheKey = extern struct {
    inode: u64,
    size: u64,
    modified_seconds: i64,
    changed_seconds: i64,
    slice_offset: u64,
    blob_offset: u64,
    blob_size: u64,
    device_major: u32,
    device_minor: u32,
    modified_nanoseconds: u32,
    changed_nanoseconds: u32,
};

comptime {
    std.debug.assert(@sizeOf(CacheKey) == 7 * 8 + 4 * 4);
}

const CacheEntry = struct {
    key: CacheKey,
    covered: u64,
};

/// The tracer verifies the same dylibs for each exec. This cache keeps the
/// results for the life of the tracer, which uses one thread. A key can go
/// into one of `cache_ways` slots after its hash slot, thus two hot files
/// with the same hash slot do not remove each other.
const cache_capacity = 512;
const cache_ways = 4;
var cache: [cache_capacity]?CacheEntry = @splat(null);
var cache_victim: usize = 0;

fn cacheKey(fd: linux.fd_t, slice_offset: u64, blob_offset: u64, blob_size: u64) ?CacheKey {
    var stat: linux.Statx = undefined;
    const mask: linux.STATX = .{ .TYPE = true, .INO = true, .SIZE = true, .MTIME = true, .CTIME = true };
    if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, mask, &stat)) != .SUCCESS) return null;
    if (!stat.mask.TYPE or !stat.mask.INO or !stat.mask.SIZE or !stat.mask.MTIME or !stat.mask.CTIME) return null;
    if (stat.mode & linux.S.IFMT != linux.S.IFREG) return null;
    // File times use a coarse clock. A write soon after a check can keep the
    // same times, thus do not cache a file that changed recently.
    var now: linux.timespec = undefined;
    if (linux.errno(linux.clock_gettime(.REALTIME_COARSE, &now)) != .SUCCESS) return null;
    if (now.sec - stat.ctime.sec < 2 or now.sec - stat.mtime.sec < 2) return null;
    return .{
        .device_major = stat.dev_major,
        .device_minor = stat.dev_minor,
        .inode = stat.ino,
        .size = stat.size,
        .modified_seconds = stat.mtime.sec,
        .modified_nanoseconds = stat.mtime.nsec,
        .changed_seconds = stat.ctime.sec,
        .changed_nanoseconds = stat.ctime.nsec,
        .slice_offset = slice_offset,
        .blob_offset = blob_offset,
        .blob_size = blob_size,
    };
}

fn cacheSlot(key: *const CacheKey) usize {
    return @intCast(std.hash.Wyhash.hash(0, std.mem.asBytes(key)) % cache_capacity);
}

/// Like `coveredLength`, but use the result of an earlier check of the same
/// unchanged file. Only successful checks go into the cache.
pub fn coveredLengthCached(fd: linux.fd_t, slice_offset: u64, blob_offset: u64, blob_size: u64) ?u64 {
    const key = cacheKey(fd, slice_offset, blob_offset, blob_size) orelse
        return coveredLength(fd, slice_offset, blob_offset, blob_size);
    const first = cacheSlot(&key);
    var empty: ?usize = null;
    for (0..cache_ways) |way| {
        const slot = (first + way) % cache_capacity;
        if (cache[slot]) |entry| {
            if (std.mem.eql(u8, std.mem.asBytes(&entry.key), std.mem.asBytes(&key))) return entry.covered;
        } else if (empty == null) empty = slot;
    }
    const covered = coveredLength(fd, slice_offset, blob_offset, blob_size) orelse return null;
    const slot = empty orelse slot: {
        cache_victim = (cache_victim + 1) % cache_ways;
        break :slot (first + cache_victim) % cache_capacity;
    };
    cache[slot] = .{ .key = key, .covered = covered };
    return covered;
}

/// Check the primary CodeDirectory's page hashes. This establishes coverage,
/// without making a trust decision about the signer.
pub fn coveredLength(fd: linux.fd_t, slice_offset: u64, blob_offset: u64, blob_size: u64) ?u64 {
    const start = std.math.add(u64, slice_offset, blob_offset) catch return null;
    if (blob_size < 12 or start > std.math.maxInt(i64) or blob_size > std.math.maxInt(i64) - start) return null;

    var header: [12]u8 = undefined;
    if (!readAt(fd, start, &header)) return null;
    if (word(header[0..4]) != macho.CSMAGIC_EMBEDDED_SIGNATURE) return null;
    const length = word(header[4..8]);
    const count = word(header[8..12]);
    if (length < header.len or length > blob_size or count > (length - header.len) / 8) return null;

    for (0..count) |index| {
        var slot: [8]u8 = undefined;
        if (!readAt(fd, start + header.len + index * slot.len, &slot)) return null;
        if (word(slot[0..4]) != macho.CSSLOT_CODEDIRECTORY) continue;
        const offset = word(slot[4..8]);
        if (offset < header.len + @as(u64, count) * slot.len or offset >= length) return null;
        return verifyDirectory(fd, slice_offset, blob_offset, start + offset, length - offset);
    }
    return null;
}

fn verifyDirectory(fd: linux.fd_t, slice_offset: u64, blob_offset: u64, start: u64, available: u64) ?u64 {
    var directory: [64]u8 = undefined;
    const prefix_len = @min(available, directory.len);
    if (prefix_len < 44 or !readAt(fd, start, directory[0..prefix_len])) return null;
    if (word(directory[0..4]) != macho.CSMAGIC_CODEDIRECTORY) return null;
    const length = word(directory[4..8]);
    const version = word(directory[8..12]);
    const hashes = word(directory[16..20]);
    const slots = word(directory[28..32]);
    if (length < 44 or length > available or hashes < 44 or hashes > length) return null;
    if (version >= 0x20100 and (length < 48 or word(directory[44..48]) != 0)) return null;
    var limit: u64 = word(directory[32..36]);
    if (version >= 0x20300) {
        if (length < 64) return null;
        if (limit == 0) limit = std.mem.readInt(u64, directory[56..64], .big);
    }
    if (limit == 0 or limit > blob_offset) return null;

    const hash_size: usize = directory[36];
    const hash_type = directory[37];
    const expected_size: u8 = switch (hash_type) {
        1, 3 => 20,
        2 => 32,
        4 => 48,
        else => return null,
    };
    if (hash_size != expected_size or slots > (length - hashes) / hash_size) return null;
    const page_shift = directory[39];
    if (page_shift > 16) return null;
    const page_size = if (page_shift == 0) limit else @as(u64, 1) << @intCast(page_shift);
    if ((limit - 1) / page_size + 1 != slots) return null;

    const fast_sha1 = hash_type == 1 and arm_sha1.available();
    // Read consecutive CodeDirectory hashes together while keeping memory bounded.
    const batch_slots = 64;
    var expected_hashes: [batch_slots * 48]u8 = undefined;
    var code: [64 * 1024]u8 = undefined;
    const pages_per_read = if (page_shift == 0) 1 else code.len / page_size;
    for (0..slots) |index| {
        const slot = index % batch_slots;
        if (slot == 0) {
            const batch_size = @min(batch_slots, slots - index) * hash_size;
            if (!readAt(fd, start + hashes + index * hash_size, expected_hashes[0..batch_size])) return null;
        }
        const expected = expected_hashes[slot * hash_size ..][0..hash_size];
        const offset = index * page_size;
        const amount = @min(page_size, limit - offset);
        const code_at = slice_offset + offset;
        const page_in_batch = index % pages_per_read;
        const bytes = if (page_shift != 0) bytes: {
            if (page_in_batch == 0) {
                const batch_size = @min(code.len, limit - offset);
                if (!readAt(fd, code_at, code[0..batch_size])) return null;
            }
            break :bytes code[page_in_batch * page_size ..][0..amount];
        } else null;
        const valid = switch (hash_type) {
            1 => verifyPage(std.crypto.hash.Sha1, fd, code_at, amount, bytes, expected, fast_sha1),
            2, 3 => verifyPage(std.crypto.hash.sha2.Sha256, fd, code_at, amount, bytes, expected, false),
            4 => verifyPage(std.crypto.hash.sha2.Sha384, fd, code_at, amount, bytes, expected, false),
            else => unreachable,
        };
        if (!valid) return null;
    }
    return limit;
}

fn verifyPage(comptime Hash: type, fd: linux.fd_t, start: u64, length: u64, page: ?[]const u8, expected: []const u8, fast_sha1: bool) bool {
    if (page) |bytes| {
        const digest = if (arm_sha1.supported_arch and Hash == std.crypto.hash.Sha1 and fast_sha1)
            arm_sha1.hash(bytes)
        else if (arm_sha256.supported_arch and Hash == std.crypto.hash.sha2.Sha256 and arm_sha256.available())
            arm_sha256.hash(bytes)
        else digest: {
            var result: [Hash.digest_length]u8 = undefined;
            Hash.hash(bytes, &result, .{});
            break :digest result;
        };
        return std.mem.eql(u8, expected, digest[0..expected.len]);
    }
    var buffer: [16384]u8 = undefined;
    const digest = if (arm_sha1.supported_arch and Hash == std.crypto.hash.Sha1 and fast_sha1 and length <= buffer.len) digest: {
        const bytes = buffer[0..length];
        if (!readAt(fd, start, bytes)) return false;
        break :digest arm_sha1.hash(bytes);
    } else digest: {
        var hasher = Hash.init(.{});
        var cursor: u64 = 0;
        while (cursor < length) {
            const chunk = buffer[0..@min(buffer.len, length - cursor)];
            if (!readAt(fd, start + cursor, chunk)) return false;
            hasher.update(chunk);
            cursor += chunk.len;
        }
        break :digest hasher.finalResult();
    };
    return std.mem.eql(u8, expected, digest[0..expected.len]);
}

fn word(bytes: *const [4]u8) u32 {
    return std.mem.readInt(u32, bytes, .big);
}

fn readAt(fd: linux.fd_t, offset: u64, bytes: []u8) bool {
    var consumed: usize = 0;
    while (consumed < bytes.len) {
        const count = linux.pread(fd, bytes[consumed..].ptr, bytes.len - consumed, @intCast(offset + consumed));
        switch (linux.errno(count)) {
            .INTR => continue,
            .SUCCESS => if (count == 0) return false,
            else => return false,
        }
        consumed += count;
    }
    return true;
}

test "verify a code directory with more than 255 bytes of page hashes" {
    const page_size = 256;
    const pages = 65;
    const Hash = std.crypto.hash.sha2.Sha256;
    const code_size = page_size * pages;
    const directory_size = 44 + pages * Hash.digest_length;
    const blob_size = 20 + directory_size;
    var file: [code_size + blob_size]u8 = @splat(0);
    const blob = file[code_size..];
    std.mem.writeInt(u32, blob[0..4], macho.CSMAGIC_EMBEDDED_SIGNATURE, .big);
    std.mem.writeInt(u32, blob[4..8], blob_size, .big);
    std.mem.writeInt(u32, blob[8..12], 1, .big);
    std.mem.writeInt(u32, blob[16..20], 20, .big);
    const directory = blob[20..];
    std.mem.writeInt(u32, directory[0..4], macho.CSMAGIC_CODEDIRECTORY, .big);
    std.mem.writeInt(u32, directory[4..8], directory_size, .big);
    std.mem.writeInt(u32, directory[16..20], 44, .big);
    std.mem.writeInt(u32, directory[28..32], pages, .big);
    std.mem.writeInt(u32, directory[32..36], code_size, .big);
    directory[36] = Hash.digest_length;
    directory[37] = 2;
    directory[39] = 8;
    var digest: [Hash.digest_length]u8 = undefined;
    Hash.hash(file[0..page_size], &digest, .{});
    for (0..pages) |index| {
        @memcpy(directory[44 + index * digest.len ..][0..digest.len], &digest);
    }
    const opened = linux.memfd_create("brackish-signature-test", linux.MFD.CLOEXEC);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(opened));
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    try std.testing.expectEqual(file.len, linux.write(fd, &file, file.len));
    try std.testing.expectEqual(@as(?u64, code_size), coveredLength(fd, 0, code_size, blob_size));
    try std.testing.expectEqual(@as(?u64, code_size), coveredLengthCached(fd, 0, code_size, blob_size));
    try std.testing.expectEqual(@as(usize, 1), linux.pwrite(fd, "x", 1, code_size - 1));
    try std.testing.expectEqual(@as(?u64, null), coveredLength(fd, 0, code_size, blob_size));
    // The file changed recently, thus the cache does not give the old result.
    try std.testing.expectEqual(@as(?u64, null), coveredLengthCached(fd, 0, code_size, blob_size));
}
