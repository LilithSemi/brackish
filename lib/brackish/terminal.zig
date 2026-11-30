const std = @import("std");
const linux = std.os.linux;

pub const DarwinTermios = extern struct {
    input: u64 = 0,
    output: u64 = 0,
    control: u64 = 0,
    local: u64 = 0,
    chars: [20]u8 = @splat(0xff),
    padding: u32 = 0,
    input_speed: u64 = 0,
    output_speed: u64 = 0,
};

// Linux TCGETS uses the kernel ABI, which omits libc's speed fields.
pub const KernelTermios = extern struct {
    input: u32,
    output: u32,
    control: u32,
    local: u32,
    line: u8,
    chars: [19]u8,

    pub fn toDarwin(host: KernelTermios) DarwinTermios {
        var guest: DarwinTermios = .{
            .input = mapped(host.input, &input_bits, false),
            .output = mapped(host.output, &output_bits, false),
            .control = @as(u64, host.control & 0xff0) << 4,
            .local = mapped(host.local, &local_bits, false),
        };
        const speeds = [_]u32{ 0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400 };
        const baud = host.control & 0x100f;
        guest.output_speed = if (baud < speeds.len) speeds[baud] else switch (baud) {
            0x1001 => 57600,
            0x1002 => 115200,
            0x1003 => 230400,
            else => 0,
        };
        guest.input_speed = guest.output_speed;
        for (characters, 0..) |index, i| {
            if (index) |j| guest.chars[i] = if (host.chars[j] == 0 and i != 16 and i != 17) 0xff else host.chars[j];
        }
        return guest;
    }

    pub fn applyDarwin(host: *KernelTermios, guest: DarwinTermios) void {
        applyBits(&host.input, guest.input, &input_bits);
        applyBits(&host.output, guest.output, &output_bits);
        applyBits(&host.local, guest.local, &local_bits);
        if (guest.control & 1 == 0)
            host.control = (host.control & ~@as(u32, 0xff0)) | @as(u32, @truncate((guest.control & 0xff00) >> 4));
        for (characters, 0..) |index, i| {
            if (index) |j| host.chars[j] = if (guest.chars[i] == 0xff and i != 16 and i != 17) 0 else guest.chars[i];
        }
    }
};

const BitPair = struct { darwin: u32, linux: u32 };
const input_bits = [_]BitPair{
    .{ .darwin = 0x1ff, .linux = 0x1ff },
    .{ .darwin = 0x200, .linux = 0x400 },
    .{ .darwin = 0x400, .linux = 0x1000 },
    .{ .darwin = 0x800, .linux = 0x800 },
    .{ .darwin = 0x2000, .linux = 0x2000 },
    .{ .darwin = 0x4000, .linux = 0x4000 },
};
const output_bits = [_]BitPair{
    .{ .darwin = 1, .linux = 1 }, .{ .darwin = 2, .linux = 4 },
};

fn localBit(darwin: u32, comptime field: []const u8) BitPair {
    return .{ .darwin = darwin, .linux = @as(u32, 1) << @bitOffsetOf(linux.tc_lflag_t, field) };
}

const local_bits = [_]BitPair{
    localBit(0x00000001, "ECHOKE"),
    localBit(0x00000002, "ECHOE"),
    localBit(0x00000004, "ECHOK"),
    localBit(0x00000008, "ECHO"),
    localBit(0x00000010, "ECHONL"),
    localBit(0x00000020, "ECHOPRT"),
    localBit(0x00000040, "ECHOCTL"),
    localBit(0x00000080, "ISIG"),
    localBit(0x00000100, "ICANON"),
    localBit(0x00000400, "IEXTEN"),
    localBit(0x00000800, "EXTPROC"),
    localBit(0x00400000, "TOSTOP"),
    localBit(0x00800000, "FLUSHO"),
    localBit(0x20000000, "PENDIN"),
    localBit(0x80000000, "NOFLSH"),
};
const characters = [20]?u5{ 4, 11, 16, 2, 14, 3, 12, null, 0, 1, 10, null, 8, 9, 15, 13, 6, 5, null, null };

fn mapped(value: u64, bits: []const BitPair, to_linux: bool) u32 {
    var result: u32 = 0;
    for (bits) |pair| {
        const from = if (to_linux) pair.darwin else pair.linux;
        const to = if (to_linux) pair.linux else pair.darwin;
        result |= if (from == to) @as(u32, @truncate(value)) & from else if (value & from != 0) to else 0;
    }
    return result;
}

fn applyBits(host: *u32, value: u64, bits: []const BitPair) void {
    var mask: u32 = 0;
    for (bits) |pair| mask |= pair.linux;
    host.* = (host.* & ~mask) | mapped(value, bits, true);
}

comptime {
    if (@sizeOf(DarwinTermios) != 72 or @sizeOf(KernelTermios) != 36)
        @compileError("terminal ABI layout mismatch");
}

test "raw terminal can clear ICANON while preserving ECHOE" {
    const cooked: linux.tc_lflag_t = .{ .ICANON = true, .ECHOE = true };
    var host: KernelTermios = .{
        .input = 0,
        .output = 0,
        .control = 0,
        .local = @bitCast(cooked),
        .line = 0,
        .chars = @splat(0),
    };
    var guest = host.toDarwin();
    try std.testing.expectEqual(@as(u64, 0x102), guest.local);

    guest.local &= ~@as(u64, 0x100);
    host.applyDarwin(guest);
    const raw: linux.tc_lflag_t = @bitCast(host.local);
    try std.testing.expect(!raw.ICANON);
    try std.testing.expect(raw.ECHOE);
}
