//! SHA-256 with the ARMv8 SHA2 instructions. Brackish builds for the
//! baseline CPU, thus the standard library uses its software rounds. This
//! file finds the instructions at run time.
const std = @import("std");
const builtin = @import("builtin");

const Lanes = @Vector(4, u32);
pub const supported_arch = builtin.cpu.arch == .aarch64 and builtin.zig_backend != .stage2_c;

/// 0 when not known yet, 1 without the SHA2 instructions, 2 with them.
var support = std.atomic.Value(u8).init(0);

pub fn available() bool {
    if (!supported_arch) return false;
    switch (support.load(.monotonic)) {
        1 => return false,
        2 => return true,
        else => {},
    }
    const present = std.os.linux.getauxval(std.elf.AT.HWCAP) & (1 << 6) != 0; // HWCAP_SHA2.
    support.store(if (present) 2 else 1, .monotonic);
    return present;
}

/// Hash with the SHA2 instructions when the CPU has them, else with the
/// standard library.
pub fn hashAny(bytes: []const u8) [32]u8 {
    if (available()) return hash(bytes);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &digest, .{});
    return digest;
}

/// The caller must make sure that `available` is true.
pub fn hash(bytes: []const u8) [32]u8 {
    var state: [2]Lanes = .{
        .{ 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a },
        .{ 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 },
    };
    var tail = bytes;
    while (tail.len >= 64) : (tail = tail[64..]) compress(&state, tail[0..64]);

    var padding: [128]u8 = @splat(0);
    @memcpy(padding[0..tail.len], tail);
    padding[tail.len] = 0x80;
    const padded_len: usize = if (tail.len < 56) 64 else 128;
    std.mem.writeInt(u64, padding[padded_len - 8 ..][0..8], @as(u64, bytes.len) *% 8, .big);
    compress(&state, padding[0..64]);
    if (padded_len == 128) compress(&state, padding[64..128]);

    var digest: [32]u8 = undefined;
    inline for (0..2) |half| {
        inline for (0..4) |lane| std.mem.writeInt(u32, digest[(half * 4 + lane) * 4 ..][0..4], state[half][lane], .big);
    }
    return digest;
}

const round_constants = [64]u32{
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

fn compress(state: *[2]Lanes, block: *const [64]u8) void {
    var words: [16]Lanes = undefined;
    inline for (0..4) |group| {
        inline for (0..4) |lane| {
            words[group][lane] = std.mem.readInt(u32, block[(group * 4 + lane) * 4 ..][0..4], .big);
        }
    }

    var abcd = state[0];
    var efgh = state[1];
    inline for (0..16) |round| {
        if (round > 3) {
            words[round] = asm (
                \\.arch_extension sha2
                \\sha256su0 %[result].4s, %[next].4s
                \\sha256su1 %[result].4s, %[third].4s, %[fourth].4s
                : [result] "=&w" (-> Lanes),
                : [current] "0" (words[round - 4]),
                  [next] "w" (words[round - 3]),
                  [third] "w" (words[round - 2]),
                  [fourth] "w" (words[round - 1]),
            );
        }
        const round_words = words[round] +% @as(Lanes, round_constants[round * 4 ..][0..4].*);
        const previous = abcd;
        abcd = asm (
            \\.arch_extension sha2
            \\sha256h %[result:q], %[efgh:q], %[words].4s
            : [result] "=w" (-> Lanes),
            : [abcd] "0" (abcd),
              [efgh] "w" (efgh),
              [words] "w" (round_words),
        );
        efgh = asm (
            \\.arch_extension sha2
            \\sha256h2 %[result:q], %[previous:q], %[words].4s
            : [result] "=w" (-> Lanes),
            : [efgh] "0" (efgh),
              [previous] "w" (previous),
              [words] "w" (round_words),
        );
    }
    state[0] +%= abcd;
    state[1] +%= efgh;
}

test "hardware SHA-256 matches the standard library at block and page boundaries" {
    if (!available()) return error.SkipZigTest;
    var input: [16 * 1024 + 1]u8 = undefined;
    var random = std.Random.DefaultPrng.init(42);
    random.random().bytes(&input);
    for ([_]usize{ 0, 1, 55, 56, 63, 64, 65, 119, 120, 4096, 16383, 16384 }) |length| {
        const bytes = input[1..][0..length];
        var expected: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(bytes, &expected, .{});
        try std.testing.expectEqual(expected, hash(bytes));
    }
}
