const std = @import("std");
const linux = std.os.linux;
const macho = std.macho;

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

    const hash_size = directory[36];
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

    for (0..slots) |index| {
        const offset = index * page_size;
        const amount = @min(page_size, limit - offset);
        const code_at = slice_offset + offset;
        const hash_at = start + hashes + index * hash_size;
        const valid = switch (hash_type) {
            1 => verifyPage(std.crypto.hash.Sha1, fd, code_at, amount, hash_at, hash_size),
            2, 3 => verifyPage(std.crypto.hash.sha2.Sha256, fd, code_at, amount, hash_at, hash_size),
            4 => verifyPage(std.crypto.hash.sha2.Sha384, fd, code_at, amount, hash_at, hash_size),
            else => unreachable,
        };
        if (!valid) return null;
    }
    return limit;
}

fn verifyPage(comptime Hash: type, fd: linux.fd_t, start: u64, length: u64, hash_at: u64, hash_size: usize) bool {
    var hasher = Hash.init(.{});
    var buffer: [16384]u8 = undefined;
    var cursor: u64 = 0;
    while (cursor < length) {
        const chunk = buffer[0..@min(buffer.len, length - cursor)];
        if (!readAt(fd, start + cursor, chunk)) return false;
        hasher.update(chunk);
        cursor += chunk.len;
    }
    var expected: [Hash.digest_length]u8 = undefined;
    const digest = hasher.finalResult();
    return readAt(fd, hash_at, expected[0..hash_size]) and
        std.mem.eql(u8, expected[0..hash_size], digest[0..hash_size]);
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
