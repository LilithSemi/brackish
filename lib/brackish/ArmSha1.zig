const std = @import("std");
const builtin = @import("builtin");

const Lanes = @Vector(4, u32);
pub const supported_arch = builtin.cpu.arch == .aarch64 and builtin.zig_backend != .stage2_c;

pub fn available() bool {
    return supported_arch and std.os.linux.getauxval(std.elf.AT.HWCAP) & (1 << 5) != 0; // HWCAP_SHA1.
}

pub fn hash(bytes: []const u8) [20]u8 {
    var abcd: Lanes = .{ 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476 };
    var e: u32 = 0xc3d2e1f0;
    var tail = bytes;
    while (tail.len >= 64) : (tail = tail[64..]) compress(&abcd, &e, tail[0..64]);

    var padding: [128]u8 = @splat(0);
    @memcpy(padding[0..tail.len], tail);
    padding[tail.len] = 0x80;
    const padded_len: usize = if (tail.len < 56) 64 else 128;
    std.mem.writeInt(u64, padding[padded_len - 8 ..][0..8], @as(u64, bytes.len) *% 8, .big);
    compress(&abcd, &e, padding[0..64]);
    if (padded_len == 128) compress(&abcd, &e, padding[64..128]);

    var digest: [20]u8 = undefined;
    inline for (0..4) |i| std.mem.writeInt(u32, digest[i * 4 ..][0..4], abcd[i], .big);
    std.mem.writeInt(u32, digest[16..20], e, .big);
    return digest;
}

fn compress(abcd: *Lanes, e: *u32, block: *const [64]u8) void {
    var words: [4]Lanes = undefined;
    inline for (0..4) |group| {
        inline for (0..4) |lane| {
            words[group][lane] = std.mem.readInt(u32, block[(group * 4 + lane) * 4 ..][0..4], .big);
        }
    }

    var state = abcd.*;
    var last = e.*;
    const constants = [_]u32{ 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xca62c1d6 };
    inline for (0..20) |round| {
        const index = round % 4;
        const next_last = asm (
            \\.arch_extension sha2
            \\sha1h %[result:s], %[state:s]
            : [result] "=w" (-> u32),
            : [state] "w" (state),
        );
        const round_words = words[index] +% @as(Lanes, @splat(constants[round / 5]));
        const instruction = switch (round / 5) {
            0 => "sha1c",
            2 => "sha1m",
            else => "sha1p",
        };
        state = asm (".arch_extension sha2\n\t" ++ instruction ++ " %[result:q], %[last:s], %[words].4s"
            : [result] "=w" (-> Lanes),
            : [state] "0" (state),
              [last] "w" (last),
              [words] "w" (round_words),
        );
        last = next_last;
        if (round < 16) {
            words[index] = asm (
                \\.arch_extension sha2
                \\sha1su0 %[result].4s, %[next].4s, %[third].4s
                \\sha1su1 %[result].4s, %[fourth].4s
                : [result] "=&w" (-> Lanes),
                : [current] "0" (words[index]),
                  [next] "w" (words[(index + 1) % 4]),
                  [third] "w" (words[(index + 2) % 4]),
                  [fourth] "w" (words[(index + 3) % 4]),
            );
        }
    }
    abcd.* +%= state;
    e.* +%= last;
}

test "hardware SHA-1 matches the standard library at block and page boundaries" {
    if (!supported_arch or !available()) return error.SkipZigTest;
    var input: [16 * 1024 + 1]u8 = undefined;
    var random = std.Random.DefaultPrng.init(42);
    random.random().bytes(&input);
    for ([_]usize{ 0, 1, 55, 56, 63, 64, 65, 119, 120, 4096, 16383, 16384 }) |length| {
        const bytes = input[1..][0..length];
        var expected: [20]u8 = undefined;
        std.crypto.hash.Sha1.hash(bytes, &expected, .{});
        try std.testing.expectEqual(expected, hash(bytes));
    }
}
