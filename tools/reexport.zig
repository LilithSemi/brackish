//! Turns a dylib's load of an install name into a re-export and signs the pages again.

const std = @import("std");
const macho = std.macho;

const lc_load_dylib: u32 = 0xc;
const lc_reexport_dylib: u32 = 0x8000001f;
const lc_code_signature: u32 = 0x1d;
const mh_no_reexported_dylibs: u32 = 0x100000;
const dylib_name_offset = 24;

pub fn reexport(bytes: []u8, install_name: []const u8) !void {
    if (bytes.len < @sizeOf(macho.mach_header_64)) return error.NotMachO;
    var header = std.mem.bytesToValue(macho.mach_header_64, bytes[0..@sizeOf(macho.mach_header_64)]);
    if (header.magic != macho.MH_MAGIC_64) return error.NotMachO;
    var found = false;
    var signature: ?macho.linkedit_data_command = null;
    var offset: usize = @sizeOf(macho.mach_header_64);
    for (0..header.ncmds) |_| {
        if (offset + @sizeOf(macho.load_command) > bytes.len) return error.Truncated;
        const load = std.mem.bytesToValue(macho.load_command, bytes[offset..][0..@sizeOf(macho.load_command)]);
        const cmd: u32 = @intFromEnum(load.cmd);
        if (load.cmdsize < @sizeOf(macho.load_command) or offset + load.cmdsize > bytes.len) return error.Truncated;
        if (cmd == lc_load_dylib and load.cmdsize > dylib_name_offset) {
            const name = std.mem.sliceTo(bytes[offset + dylib_name_offset ..][0 .. load.cmdsize - dylib_name_offset], 0);
            if (std.mem.eql(u8, name, install_name)) {
                std.mem.writeInt(u32, bytes[offset..][0..4], lc_reexport_dylib, .little);
                found = true;
            }
        }
        if (cmd == lc_code_signature and load.cmdsize >= @sizeOf(macho.linkedit_data_command))
            signature = std.mem.bytesToValue(macho.linkedit_data_command, bytes[offset..][0..@sizeOf(macho.linkedit_data_command)]);
        offset += load.cmdsize;
    }
    if (!found) return error.AliasNotLoaded;
    header.flags &= ~mh_no_reexported_dylibs;
    @memcpy(bytes[0..@sizeOf(macho.mach_header_64)], std.mem.asBytes(&header));
    if (signature) |command| try signPages(bytes, command.dataoff, command.datasize);
}

fn signPages(bytes: []u8, data_offset: u32, data_size: u32) !void {
    if (data_size < 12 or @as(u64, data_offset) + data_size > bytes.len) return error.BadSignature;
    const blob = bytes[data_offset..][0..data_size];
    if (readBig(blob[0..4]) != macho.CSMAGIC_EMBEDDED_SIGNATURE) return error.BadSignature;
    const count = readBig(blob[8..12]);
    if (count > (data_size - 12) / 8) return error.BadSignature;
    for (0..count) |index| {
        const slot = blob[12 + index * 8 ..][0..8];
        if (readBig(slot[0..4]) != macho.CSSLOT_CODEDIRECTORY) continue;
        const start = readBig(slot[4..8]);
        if (start >= data_size or data_size - start < 44) return error.BadSignature;
        return signDirectory(bytes, blob[start..]);
    }
    return error.BadSignature;
}

fn signDirectory(bytes: []u8, directory: []u8) !void {
    if (readBig(directory[0..4]) != macho.CSMAGIC_CODEDIRECTORY) return error.BadSignature;
    const hashes = readBig(directory[16..20]);
    const slots = readBig(directory[28..32]);
    const limit = readBig(directory[32..36]);
    if (directory[37] != 2 or directory[36] != std.crypto.hash.sha2.Sha256.digest_length) return error.UnsupportedHash;
    if (directory[39] == 0 or directory[39] > 16) return error.BadSignature;
    const page_size = @as(u64, 1) << @intCast(directory[39]);
    if (limit > bytes.len or hashes > directory.len or slots > (directory.len - hashes) / 32) return error.BadSignature;
    if ((@as(u64, limit) + page_size - 1) / page_size != slots) return error.BadSignature;
    for (0..slots) |index| {
        const from = index * page_size;
        const page = bytes[from..@min(from + page_size, limit)];
        std.crypto.hash.sha2.Sha256.hash(page, directory[hashes + index * 32 ..][0..32], .{});
    }
}

fn readBig(bytes: *const [4]u8) u32 {
    return std.mem.readInt(u32, bytes, .big);
}

pub fn main(init: std.process.Init) !void {
    const allocator = init.arena.allocator();
    const args = try init.minimal.args.toSlice(allocator);
    if (args.len != 4) return error.Usage;
    const bytes = try std.Io.Dir.cwd().readFileAlloc(init.io, args[1], allocator, .limited(64 * 1024 * 1024));
    try reexport(bytes, args[2]);
    try std.Io.Dir.cwd().writeFile(init.io, .{ .sub_path = args[3], .data = bytes });
}

const alias = "/System/Library/Brackish/Original/usr/lib/system/libsystem_kernel.dylib";
const test_page_size = 4096;
const code_limit = 9000;

fn testImage(allocator: std.mem.Allocator) ![]u8 {
    const image = try allocator.alloc(u8, code_limit + 164);
    errdefer allocator.free(image);
    for (image[0..code_limit], 0..) |*byte, index| byte.* = @truncate(index *% 7 +% 3);
    @memset(image[code_limit..], 0);

    const commands_size = 24 + 80 + 16;
    var header: macho.mach_header_64 = std.mem.zeroes(macho.mach_header_64);
    header.magic = macho.MH_MAGIC_64;
    header.ncmds = 2;
    header.sizeofcmds = commands_size;
    header.flags = 0x100000;
    @memcpy(image[0..@sizeOf(macho.mach_header_64)], std.mem.asBytes(&header));

    var offset: usize = @sizeOf(macho.mach_header_64);
    @memset(image[offset..][0..commands_size], 0);
    std.mem.writeInt(u32, image[offset..][0..4], 0xc, .little);
    std.mem.writeInt(u32, image[offset + 4 ..][0..4], 104, .little);
    std.mem.writeInt(u32, image[offset + 8 ..][0..4], 24, .little);
    @memcpy(image[offset + 24 ..][0..alias.len], alias);
    offset += 104;
    std.mem.writeInt(u32, image[offset..][0..4], 0x1d, .little);
    std.mem.writeInt(u32, image[offset + 4 ..][0..4], 16, .little);
    std.mem.writeInt(u32, image[offset + 8 ..][0..4], code_limit, .little);
    std.mem.writeInt(u32, image[offset + 12 ..][0..4], 164, .little);

    const blob = image[code_limit..];
    std.mem.writeInt(u32, blob[0..4], 0xfade0cc0, .big);
    std.mem.writeInt(u32, blob[4..8], 164, .big);
    std.mem.writeInt(u32, blob[8..12], 1, .big);
    std.mem.writeInt(u32, blob[12..16], 0, .big);
    std.mem.writeInt(u32, blob[16..20], 20, .big);
    const directory = blob[20..];
    std.mem.writeInt(u32, directory[0..4], 0xfade0c02, .big);
    std.mem.writeInt(u32, directory[4..8], 144, .big);
    std.mem.writeInt(u32, directory[8..12], 0x20100, .big);
    std.mem.writeInt(u32, directory[16..20], 48, .big);
    std.mem.writeInt(u32, directory[28..32], 3, .big);
    std.mem.writeInt(u32, directory[32..36], code_limit, .big);
    directory[36] = 32;
    directory[37] = 2;
    directory[39] = 12;
    return image;
}

fn loadCommandFor(image: []const u8, name: []const u8) ?macho.load_command {
    const header = std.mem.bytesToValue(macho.mach_header_64, image[0..@sizeOf(macho.mach_header_64)]);
    var offset: usize = @sizeOf(macho.mach_header_64);
    for (0..header.ncmds) |_| {
        const load = std.mem.bytesToValue(macho.load_command, image[offset..][0..@sizeOf(macho.load_command)]);
        const cmd = @intFromEnum(load.cmd);
        if (cmd == 0xc or cmd == 0x8000001f) {
            const found = std.mem.sliceTo(image[offset + 24 ..][0 .. load.cmdsize - 24], 0);
            if (std.mem.eql(u8, found, name)) return load;
        }
        offset += load.cmdsize;
    }
    return null;
}

fn hashesMatch(image: []const u8) bool {
    var page: usize = 0;
    while (page * test_page_size < code_limit) : (page += 1) {
        const bytes = image[page * test_page_size ..][0..@min(test_page_size, code_limit - page * test_page_size)];
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(bytes, &digest, .{});
        const slot = image[code_limit + 20 + 48 + page * 32 ..][0..32];
        if (!std.mem.eql(u8, &digest, slot)) return false;
    }
    return true;
}

test "the alias load becomes a re-export and the page hashes match" {
    const image = try testImage(std.testing.allocator);
    defer std.testing.allocator.free(image);
    try std.testing.expect(!hashesMatch(image));
    try reexport(image, alias);
    const header = std.mem.bytesToValue(macho.mach_header_64, image[0..@sizeOf(macho.mach_header_64)]);
    try std.testing.expectEqual(@as(u32, 0), header.flags & 0x100000);
    try std.testing.expectEqual(@as(u32, 0x8000001f), @intFromEnum(loadCommandFor(image, alias).?.cmd));
    try std.testing.expect(hashesMatch(image));
}

test "a missing alias is an error" {
    const image = try testImage(std.testing.allocator);
    defer std.testing.allocator.free(image);
    try std.testing.expectError(error.AliasNotLoaded, reexport(image, "/no/such/library.dylib"));
}
