//! Slot bodies for SHA3 and SHA512 instructions. Each body uses base AdvSIMD only and
//! gives the result of the emulation in ArmEmulation.zig.

const std = @import("std");
const builtin = @import("builtin");
const ArmEmulation = @import("ArmEmulation.zig");

pub const max_words = 40;

const Reg = u5;
const linux = std.os.linux;

/// Darwin code can keep data in the 128 bytes below SP. The spill sits below them.
const red_zone = 128;

const Emitter = struct {
    out: *[max_words]u32,
    len: usize = 0,

    fn push(self: *Emitter, word: u32) void {
        std.debug.assert(self.len < max_words);
        self.out[self.len] = word;
        self.len += 1;
    }

    fn eor(self: *Emitter, d: Reg, n: Reg, m: Reg) void {
        self.push(0x6E201C00 | reg3(d, n, m));
    }

    fn bic(self: *Emitter, d: Reg, n: Reg, m: Reg) void {
        self.push(0x4E601C00 | reg3(d, n, m));
    }

    fn bsl(self: *Emitter, d: Reg, n: Reg, m: Reg) void {
        self.push(0x6E601C00 | reg3(d, n, m));
    }

    fn add(self: *Emitter, d: Reg, n: Reg, m: Reg) void {
        self.push(0x4EE08400 | reg3(d, n, m));
    }

    fn mov(self: *Emitter, d: Reg, n: Reg) void {
        self.push(0x4EA01C00 | reg3(d, n, n));
    }

    /// The low half of d is the high half of n, the high half of d is the low half of m.
    fn ext8(self: *Emitter, d: Reg, n: Reg, m: Reg) void {
        self.push(0x6E004000 | reg3(d, n, m));
    }

    fn ushr(self: *Emitter, d: Reg, n: Reg, shift: u32) void {
        self.push(0x6F000400 | (128 - shift) << 16 | reg3(d, n, 0));
    }

    fn shl(self: *Emitter, d: Reg, n: Reg, shift: u32) void {
        self.push(0x4F005400 | (64 + shift) << 16 | reg3(d, n, 0));
    }

    fn sli(self: *Emitter, d: Reg, n: Reg, shift: u32) void {
        self.push(0x6F005400 | (64 + shift) << 16 | reg3(d, n, 0));
    }

    fn usra(self: *Emitter, d: Reg, n: Reg, shift: u32) void {
        self.push(0x6F001400 | (128 - shift) << 16 | reg3(d, n, 0));
    }

    fn insertLane(self: *Emitter, d: Reg, to: u1, n: Reg, from: u1) void {
        const imm5: u32 = @as(u32, to) << 4 | 8;
        self.push(0x6E000400 | imm5 << 16 | @as(u32, from) << 3 << 11 | reg3(d, n, 0));
    }

    /// d = n rotated right by `amount` in each 64-bit lane. d must differ from n.
    fn rotr(self: *Emitter, d: Reg, n: Reg, amount: u32) void {
        self.ushr(d, n, amount);
        self.sli(d, n, 64 - amount);
    }

    /// d = rotr(n, a) ^ rotr(n, b) ^ rotr(n, c). `scratch` and d must differ from n.
    fn sigma(self: *Emitter, d: Reg, scratch: Reg, n: Reg, a: u32, b: u32, c: u32) void {
        self.rotr(d, n, a);
        self.rotr(scratch, n, b);
        self.eor(d, d, scratch);
        self.rotr(scratch, n, c);
        self.eor(d, d, scratch);
    }

    /// Move SP below the red zone and keep the registers there. The size is a multiple of 16.
    fn spill(self: *Emitter, saved: []const Reg) void {
        self.push(0xD10003FF | @as(u32, @intCast(red_zone + saved.len * 16)) << 10);
        var index: usize = 0;
        while (index < saved.len) : (index += 2) {
            const offset: u32 = @intCast(index * 16);
            if (index + 1 < saved.len) {
                self.push(0xAD0003E0 | offset / 16 << 15 | @as(u32, saved[index + 1]) << 10 | saved[index]);
            } else {
                self.push(0x3D8003E0 | offset / 16 << 10 | saved[index]);
            }
        }
    }

    fn unspill(self: *Emitter, saved: []const Reg) void {
        var index: usize = 0;
        while (index < saved.len) : (index += 2) {
            const offset: u32 = @intCast(index * 16);
            if (index + 1 < saved.len) {
                self.push(0xAD4003E0 | offset / 16 << 15 | @as(u32, saved[index + 1]) << 10 | saved[index]);
            } else {
                self.push(0x3DC003E0 | offset / 16 << 10 | saved[index]);
            }
        }
        self.push(0x910003FF | @as(u32, @intCast(red_zone + saved.len * 16)) << 10);
    }
};

fn reg3(d: Reg, n: Reg, m: Reg) u32 {
    return @as(u32, m) << 16 | @as(u32, n) << 5 | d;
}

/// Vector registers from v16 up that the instruction does not use.
fn freeRegisters(comptime count: usize, used: [4]Reg) [count]Reg {
    var found: [count]Reg = undefined;
    var filled: usize = 0;
    var candidate: Reg = 16;
    while (filled < count) : (candidate +%= 1) {
        if (std.mem.indexOfScalar(Reg, &used, candidate) != null) continue;
        found[filled] = candidate;
        filled += 1;
    }
    return found;
}

/// The words that do the work of `word` and leave every register but rd as it was.
/// The caller adds the return branch. Null when `word` is not a SHA3 or SHA512 instruction.
pub fn body(word: u32, out: *[max_words]u32) ?[]const u32 {
    var emit: Emitter = .{ .out = out };
    const rd: Reg = @truncate(word);
    const rn: Reg = @truncate(word >> 5);
    const ra: Reg = @truncate(word >> 10);
    const rm: Reg = @truncate(word >> 16);
    const used: [4]Reg = .{ rd, rn, ra, rm };
    if (ArmEmulation.isSha3(word)) {
        if (word & 0xFFE08000 == 0xCE000000) {
            eor3(&emit, rd, rn, rm, ra);
        } else if (word & 0xFFE08000 == 0xCE200000) {
            bcax(&emit, rd, rn, rm, ra, freeRegisters(1, used)[0]);
        } else if (word & 0xFFE0FC00 == 0xCE608C00) {
            rax1(&emit, rd, rn, rm, freeRegisters(1, used)[0]);
        } else {
            xar(&emit, rd, rn, rm, @truncate(word >> 10), freeRegisters(1, used)[0]);
        }
    } else if (ArmEmulation.isSha512(word)) {
        switch (word & 0xFFE0FC00) {
            0xCE608000 => sha512h(&emit, rd, rn, rm, freeRegisters(4, used)),
            0xCE608400 => sha512h2(&emit, rd, rn, rm, freeRegisters(4, used)),
            0xCE608800 => sha512su1(&emit, rd, rn, rm, freeRegisters(2, used)),
            else => sha512su0(&emit, rd, rn, freeRegisters(3, used)),
        }
    } else {
        return null;
    }
    return out[0..emit.len];
}

fn eor3(emit: *Emitter, rd: Reg, rn: Reg, rm: Reg, ra: Reg) void {
    if (rd != rm and rd != ra) {
        emit.eor(rd, rn, rm);
        emit.eor(rd, rd, ra);
    } else if (rd != ra) {
        emit.eor(rd, rd, rn);
        emit.eor(rd, rd, ra);
    } else if (rd != rm) {
        emit.eor(rd, rd, rn);
        emit.eor(rd, rd, rm);
    } else if (rn != rd) {
        emit.mov(rd, rn);
    }
}

fn bcax(emit: *Emitter, rd: Reg, rn: Reg, rm: Reg, ra: Reg, temp: Reg) void {
    if (rd != rn) {
        emit.bic(rd, rm, ra);
        emit.eor(rd, rd, rn);
        return;
    }
    emit.spill(&.{temp});
    emit.bic(temp, rm, ra);
    emit.eor(rd, rd, temp);
    emit.unspill(&.{temp});
}

fn rax1(emit: *Emitter, rd: Reg, rn: Reg, rm: Reg, temp: Reg) void {
    if (rd != rn and rd != rm) {
        emit.shl(rd, rm, 1);
        emit.usra(rd, rm, 63);
        emit.eor(rd, rd, rn);
        return;
    }
    emit.spill(&.{temp});
    emit.shl(temp, rm, 1);
    emit.usra(temp, rm, 63);
    emit.eor(rd, rn, temp);
    emit.unspill(&.{temp});
}

fn xar(emit: *Emitter, rd: Reg, rn: Reg, rm: Reg, amount: u6, temp: Reg) void {
    if (amount == 0) {
        emit.eor(rd, rn, rm);
        return;
    }
    emit.spill(&.{temp});
    emit.eor(temp, rn, rm);
    emit.rotr(rd, temp, amount);
    emit.unspill(&.{temp});
}

fn sha512su0(emit: *Emitter, rd: Reg, rn: Reg, temps: [3]Reg) void {
    const t, const u, const v = temps;
    emit.spill(&temps);
    emit.ext8(t, rd, rn);
    emit.rotr(u, t, 1);
    emit.rotr(v, t, 8);
    emit.ushr(t, t, 7);
    emit.eor(u, u, v);
    emit.eor(u, u, t);
    emit.add(rd, rd, u);
    emit.unspill(&temps);
}

fn sha512su1(emit: *Emitter, rd: Reg, rn: Reg, rm: Reg, temps: [2]Reg) void {
    const u, const v = temps;
    emit.spill(&temps);
    emit.rotr(u, rn, 19);
    emit.rotr(v, rn, 61);
    emit.eor(u, u, v);
    emit.ushr(v, rn, 6);
    emit.eor(u, u, v);
    emit.add(u, u, rm);
    emit.add(rd, rd, u);
    emit.unspill(&temps);
}

fn sha512h(emit: *Emitter, rd: Reg, rn: Reg, rm: Reg, temps: [4]Reg) void {
    const a, const b, const c, const d = temps;
    emit.spill(&temps);
    // High lane: d1 + S1(m1) + choose(m1, n0, n1).
    emit.ext8(a, rn, rn);
    emit.mov(b, rm);
    emit.bsl(b, a, rn);
    emit.sigma(a, c, rm, 14, 18, 41);
    emit.add(b, b, a);
    emit.add(b, b, rd);
    // Low lane: d0 + S1(e) + choose(e, m1, n0) with e = m0 + the new high lane.
    emit.ext8(a, b, b);
    emit.add(a, a, rm);
    emit.sigma(c, d, a, 14, 18, 41);
    emit.ext8(d, rm, rm);
    emit.bsl(a, d, rn);
    emit.add(c, c, a);
    emit.add(c, c, rd);
    emit.insertLane(rd, 0, c, 0);
    emit.insertLane(rd, 1, b, 1);
    emit.unspill(&temps);
}

fn sha512h2(emit: *Emitter, rd: Reg, rn: Reg, rm: Reg, temps: [4]Reg) void {
    const a, const b, const c, const d = temps;
    emit.spill(&temps);
    // High lane: d1 + S0(m0) + majority(n0, m1, m0). The lanes of b and d are swapped copies of n and m.
    emit.ext8(b, rn, rn);
    emit.ext8(d, rm, rm);
    emit.eor(a, b, rm);
    emit.bsl(a, d, b);
    emit.sigma(b, c, d, 28, 34, 39);
    emit.add(a, a, b);
    emit.add(a, a, rd);
    // The low lane of rd is still the old d0.
    emit.insertLane(rd, 1, a, 1);
    // Low lane: d0 + S0(new high lane) + majority(new high lane, m0, m1).
    emit.ext8(b, a, a);
    emit.eor(c, b, rm);
    emit.bsl(c, d, b);
    emit.add(c, c, rd);
    emit.sigma(a, d, b, 28, 34, 39);
    emit.add(c, c, a);
    emit.insertLane(rd, 0, c, 0);
    emit.unspill(&temps);
}

/// State around one slot call. The harness itself uses x19, x20 and x21, so the
/// checks cover x0 to x18, NZCV, the vector registers and the red zone.
const Frame = extern struct {
    v: [32]u128 align(16),
    sp_before: u64 = 0,
    sp_after: u64 = 0,
    x_before: [19]u64 = undefined,
    x_after: [19]u64 = undefined,
    nzcv_before: u64 = 0,
    nzcv_after: u64 = 0,
    below_sp: [16]u128 align(16) = undefined,
    red_after: [8]u128 align(16) = undefined,
};

const vector_clobbers = blk: {
    @setEvalBranchQuota(100000);
    var clobbers: std.builtin.assembly.Clobbers = .{ .memory = true, .nzcv = true, .x30 = true };
    for (0..22) |index| @field(clobbers, std.fmt.comptimePrint("x{d}", .{index})) = true;
    for (0..32) |index| @field(clobbers, std.fmt.comptimePrint("v{d}", .{index})) = true;
    break :blk clobbers;
};

/// Fill the 256 bytes below SP with a pattern, load the state, call the slot and store the state.
const call_text = blk: {
    @setEvalBranchQuota(100000);
    const fmt = std.fmt.comptimePrint;
    var text: []const u8 = "mov x19, %[frame]\nmov x20, %[slot]\nsub sp, sp, #256\nmov x21, sp\nstr x21, [x19, #" ++ fmt("{d}", .{@offsetOf(Frame, "sp_before")}) ++ "]\n";
    text = text ++ fmt("add x21, x19, #{d}\n", .{@offsetOf(Frame, "below_sp")});
    for (0..8) |pair| text = text ++ fmt("ldp q0, q1, [x21, #{d}]\nstp q0, q1, [sp, #{d}]\n", .{ pair * 32, @as(i32, @intCast(pair * 32)) - 256 });
    for (0..16) |pair| text = text ++ fmt("ldp q{d}, q{d}, [x19, #{d}]\n", .{ pair * 2, pair * 2 + 1, pair * 32 });
    text = text ++ fmt("add x21, x19, #{d}\n", .{@offsetOf(Frame, "x_before")});
    for (0..9) |pair| text = text ++ fmt("ldp x{d}, x{d}, [x21, #{d}]\n", .{ pair * 2, pair * 2 + 1, pair * 16 });
    text = text ++ fmt("ldr x18, [x21, #144]\nldr x21, [x19, #{d}]\nmsr nzcv, x21\nblr x20\n", .{@offsetOf(Frame, "nzcv_before")});
    text = text ++ fmt("mrs x21, nzcv\nstr x21, [x19, #{d}]\nadd x21, x19, #{d}\n", .{ @offsetOf(Frame, "nzcv_after"), @offsetOf(Frame, "x_after") });
    for (0..9) |pair| text = text ++ fmt("stp x{d}, x{d}, [x21, #{d}]\n", .{ pair * 2, pair * 2 + 1, pair * 16 });
    text = text ++ "str x18, [x21, #144]\nmov x21, sp\n" ++ fmt("str x21, [x19, #{d}]\n", .{@offsetOf(Frame, "sp_after")});
    for (0..16) |pair| text = text ++ fmt("stp q{d}, q{d}, [x19, #{d}]\n", .{ pair * 2, pair * 2 + 1, pair * 32 });
    text = text ++ fmt("add x21, x19, #{d}\n", .{@offsetOf(Frame, "red_after")});
    for (0..4) |pair| text = text ++ fmt("ldp q0, q1, [sp, #{d}]\nstp q0, q1, [x21, #{d}]\n", .{ @as(i32, @intCast(pair * 32)) - red_zone, pair * 32 });
    break :blk text ++ "add sp, sp, #256\n";
};

fn callSlot(slot: usize, frame: *Frame) void {
    asm volatile (call_text
        :
        : [frame] "r" (frame),
          [slot] "r" (slot),
        : vector_clobbers);
}

fn flushCode(start: usize, len: usize) void {
    var address = start & ~@as(usize, 15);
    while (address < start + len) : (address += 16) asm volatile ("dc cvau, %[address]"
        :
        : [address] "r" (address),
        : .{ .memory = true });
    asm volatile ("dsb ish" ::: .{ .memory = true });
    address = start & ~@as(usize, 15);
    while (address < start + len) : (address += 16) asm volatile ("ic ivau, %[address]"
        :
        : [address] "r" (address),
        : .{ .memory = true });
    asm volatile ("dsb ish\nisb" ::: .{ .memory = true });
}

fn noRead(_: *anyopaque, _: u64, _: []u8) bool {
    return false;
}

fn noWrite(_: *anyopaque, _: u64, _: []const u8) bool {
    return false;
}

fn expectSlot(page: []align(4096) u8, word: u32, random: std.Random) !void {
    var storage: [max_words]u32 = undefined;
    const words = body(word, &storage).?;
    try std.testing.expect(words.len < max_words);
    const code = std.mem.bytesAsSlice(u32, page);
    try std.testing.expect(linuxOk(linux.mprotect(page.ptr, page.len, .{ .READ = true, .WRITE = true })));
    @memcpy(code[0..words.len], words);
    code[words.len] = 0xD65F03C0;
    try std.testing.expect(linuxOk(linux.mprotect(page.ptr, page.len, .{ .READ = true, .EXEC = true })));
    flushCode(@intFromPtr(page.ptr), (words.len + 1) * 4);
    for (0..6) |_| {
        var frame: Frame = .{ .v = undefined };
        for (&frame.v) |*lane| lane.* = random.int(u128);
        for (&frame.x_before) |*value| value.* = random.int(u64);
        frame.nzcv_before = @as(u64, random.int(u4)) << 28;
        for (&frame.below_sp) |*value| value.* = random.int(u128);
        var state = std.mem.zeroes(ArmEmulation.State);
        state.v = frame.v;
        var context: u8 = 0;
        const memory: ArmEmulation.Memory = .{ .context = &context, .read = noRead, .write = noWrite };
        try std.testing.expectEqual(ArmEmulation.Outcome.done, ArmEmulation.emulate(&state, word, memory, .all));
        callSlot(@intFromPtr(page.ptr), &frame);
        try std.testing.expectEqual(frame.sp_before, frame.sp_after);
        try std.testing.expectEqual(frame.x_before, frame.x_after);
        try std.testing.expectEqual(frame.nzcv_before, frame.nzcv_after);
        try std.testing.expectEqual(frame.below_sp[8..16].*, frame.red_after);
        for (state.v, frame.v, 0..) |want, got, index| {
            if (want != got) {
                std.debug.print("word {x:0>8} register v{d}: want {x:0>32} got {x:0>32}\n", .{ word, index, want, got });
                return error.TestUnexpectedResult;
            }
        }
    }
}

fn linuxOk(result: usize) bool {
    return linux.errno(result) == .SUCCESS;
}

test "every overlap of every sha3 and sha512 slot gives the emulated result" {
    if (builtin.cpu.arch != .aarch64 or builtin.os.tag != .linux) return error.SkipZigTest;
    const mapped = linux.mmap(null, 4096, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    try std.testing.expect(linuxOk(mapped));
    const page: []align(4096) u8 = @as([*]align(4096) u8, @ptrFromInt(mapped))[0..4096];
    defer _ = linux.munmap(page.ptr, page.len);
    var prng = std.Random.DefaultPrng.init(0x5A3);
    const random = prng.random();
    const palettes = [_][4]u32{ .{ 1, 2, 3, 4 }, .{ 16, 17, 18, 19 }, .{ 0, 31, 20, 8 } };
    const bases = [_]u32{
        0xCE000000, // EOR3
        0xCE200000, // BCAX
        0xCE608C00, // RAX1
        0xCE800000 | 0 << 10, // XAR 0
        0xCE800000 | 1 << 10,
        0xCE800000 | 63 << 10,
        0xCE800000, // XAR random, set below
        0xCE608000, // SHA512H
        0xCE608400, // SHA512H2
        0xCE608800, // SHA512SU1
        0xCEC08000, // SHA512SU0
    };
    for (palettes) |palette| {
        for (0..256) |choice| {
            const rd = palette[choice & 3];
            const rn = palette[choice >> 2 & 3];
            const rm = palette[choice >> 4 & 3];
            const ra = palette[choice >> 6 & 3];
            for (bases, 0..) |base, kind| {
                var word = base | rd | rn << 5 | (if (kind == 10) 0 else rm << 16);
                switch (kind) {
                    0, 1 => word |= ra << 10,
                    6 => word |= random.intRangeAtMost(u32, 2, 62) << 10,
                    else => {},
                }
                try expectSlot(page, word, random);
            }
        }
    }
}
