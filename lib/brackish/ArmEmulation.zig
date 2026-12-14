//! Emulation of arm64 instructions that the host CPU may lack: SHA3, SHA512, FJCVTZS, FEAT_LSE
//! atomics, FEAT_LRCPC LDAPR, FEAT_LRCPC2 LDAPUR and STLUR, FEAT_DotProd and half-precision FCMP and FMOV.
//! The decoder works on a register snapshot and a memory interface, so it
//! does not depend on the tracer.
const std = @import("std");
const builtin = @import("builtin");
const ArmEmulation = @This();

comptime {
    std.debug.assert(builtin.cpu.arch.endian() == .little);
}

pub const Family = enum { sha3, sha512, jscvt, lse, lrcpc, lrcpc2, dotprod, fp16 };

/// Families that the caller wants emulated.
pub const Features = struct {
    sha3: bool = false,
    sha512: bool = false,
    jscvt: bool = false,
    lse: bool = false,
    lrcpc: bool = false,
    lrcpc2: bool = false,
    dotprod: bool = false,
    fp16: bool = false,

    pub const all: Features = .{ .sha3 = true, .sha512 = true, .jscvt = true, .lse = true, .lrcpc = true, .lrcpc2 = true, .dotprod = true, .fp16 = true };

    pub fn has(self: Features, kind: Family) bool {
        return switch (kind) {
            .sha3 => self.sha3,
            .sha512 => self.sha512,
            .jscvt => self.jscvt,
            .lse => self.lse,
            .lrcpc => self.lrcpc,
            .lrcpc2 => self.lrcpc2,
            .dotprod => self.dotprod,
            .fp16 => self.fp16,
        };
    }

    /// Families whose HWCAP bit the host kernel does not report.
    pub fn missingOnHost() Features {
        if (builtin.cpu.arch != .aarch64) return .{};
        return missing(std.os.linux.getauxval(std.elf.AT.HWCAP));
    }

    pub fn missing(hwcap: usize) Features {
        const atomics = 1 << 8;
        const fphp = 1 << 9;
        const lrcpc = 1 << 15;
        const ilrcpc = 1 << 26;
        const sha3 = 1 << 17;
        const sha512 = 1 << 21;
        const jscvt = 1 << 13;
        const asimddp = 1 << 20;
        return .{
            .sha3 = hwcap & sha3 == 0,
            .sha512 = hwcap & sha512 == 0,
            .jscvt = hwcap & jscvt == 0,
            .lse = hwcap & atomics == 0,
            .lrcpc = hwcap & lrcpc == 0,
            .lrcpc2 = hwcap & ilrcpc == 0,
            .dotprod = hwcap & asimddp == 0,
            .fp16 = hwcap & fphp == 0,
        };
    }

    pub fn any(self: Features) bool {
        return self.sha3 or self.sha512 or self.jscvt or self.lse or self.lrcpc or self.lrcpc2 or self.dotprod or self.fp16;
    }
};

/// Layout of NT_PRFPREG on aarch64 Linux.
pub const FpState = extern struct {
    v: [32]u128,
    fpsr: u32,
    fpcr: u32,
};

pub const State = struct {
    x: [31]u64,
    sp: u64,
    pc: u64,
    pstate: u64,
    v: [32]u128,
    fpsr: u32,
    /// The Apple JIT write-protect register, S3_6_C15_C1_5.
    jit_write_protect: u64 = 0,
};

pub const Memory = struct {
    context: *anyopaque,
    read: *const fn (context: *anyopaque, address: u64, bytes: []u8) bool,
    write: *const fn (context: *anyopaque, address: u64, bytes: []const u8) bool,
};

pub const Outcome = enum { unhandled, done, fault };

/// The family an instruction belongs to, or null when no family matches.
pub fn family(instruction: u32) ?Family {
    if (isSha3(instruction)) return .sha3;
    if (isSha512(instruction)) return .sha512;
    if (isJscvt(instruction)) return .jscvt;
    if (isFp16(instruction)) return .fp16;
    if (isDotProduct(instruction)) return .dotprod;
    if (isLoadAcquirePc(instruction)) return .lrcpc;
    if (isLoadAcquireUnscaled(instruction)) return .lrcpc2;
    if (isAtomic(instruction)) return .lse;
    return null;
}

/// True when the instruction reads or writes the vector registers. The tracer reads them only then.
pub fn usesVectors(instruction: u32) bool {
    const found = family(instruction) orelse return false;
    return switch (found) {
        .lrcpc, .lrcpc2, .lse => false,
        else => true,
    };
}

pub fn recognizes(instruction: u32, enabled: Features) bool {
    if (isJitWriteProtect(instruction)) return true;
    const found = family(instruction) orelse return false;
    return enabled.has(found);
}

/// Run one instruction. A fault leaves the state unchanged. The state is
/// only changed after all memory accesses have succeeded.
///
/// Atomics read and write guest memory through `memory`. They are atomic
/// among guest threads only when the memory implementation makes them so.
pub fn emulate(state: *State, instruction: u32, memory: Memory, enabled: Features) Outcome {
    if (isJitWriteProtect(instruction)) {
        const register: u5 = @truncate(instruction);
        if (instruction & (1 << 21) != 0) {
            if (register != 31) state.x[register] = state.jit_write_protect;
        } else {
            state.jit_write_protect = if (register == 31) 0 else state.x[register];
        }
        state.pc +%= 4;
        return .done;
    }
    const found = family(instruction) orelse return .unhandled;
    if (!enabled.has(found)) return .unhandled;
    const outcome: Outcome = switch (found) {
        .sha3 => emulateSha3(state, instruction),
        .sha512 => emulateSha512(state, instruction),
        .jscvt => emulateJscvt(state, instruction),
        .fp16 => emulateFp16(state, instruction),
        .dotprod => emulateDotProduct(state, instruction),
        .lrcpc => emulateLoadAcquirePc(state, instruction, memory),
        .lrcpc2 => emulateLoadAcquireUnscaled(state, instruction, memory),
        .lse => emulateAtomic(state, instruction, memory),
    };
    if (outcome == .done) state.pc +%= 4;
    return outcome;
}

/// MSR or MRS of S3_6_C15_C1_5.
fn isJitWriteProtect(instruction: u32) bool {
    return instruction & 0xFFDFFFE0 == 0xD51EF1A0;
}

pub fn isSha3(instruction: u32) bool {
    return instruction & 0xFFE08000 == 0xCE000000 or // EOR3
        instruction & 0xFFE08000 == 0xCE200000 or // BCAX
        instruction & 0xFFE0FC00 == 0xCE608C00 or // RAX1
        instruction & 0xFFE00000 == 0xCE800000; // XAR
}

pub fn isSha512(instruction: u32) bool {
    return instruction & 0xFFE0FC00 == 0xCE608000 or // SHA512H
        instruction & 0xFFE0FC00 == 0xCE608400 or // SHA512H2
        instruction & 0xFFE0FC00 == 0xCE608800 or // SHA512SU1
        instruction & 0xFFFFFC00 == 0xCEC08000; // SHA512SU0
}

fn isJscvt(instruction: u32) bool {
    return instruction & 0xFFFFFC00 == 0x1E7E0000;
}

fn isFp16(instruction: u32) bool {
    return instruction & 0xFFE0FC07 == 0x1EE02000 or // FCMP, FCMPE
        instruction & 0xFFE01FE0 == 0x1EE01000; // FMOV immediate
}

fn isDotProduct(instruction: u32) bool {
    return instruction & 0x9FE0FC00 == 0x0E809400 or instruction & 0x9FC0F400 == 0x0F80E000;
}

fn isLoadAcquirePc(instruction: u32) bool {
    return instruction & 0x3F200C00 == 0x38200000 and instruction >> 15 & 1 == 1 and
        instruction >> 12 & 7 == 4 and instruction >> 16 & 0x1F == 31;
}

/// LDAPUR, LDAPURS and STLUR with a 9-bit signed offset.
pub fn isLoadAcquireUnscaled(instruction: u32) bool {
    if (instruction & 0x3F200C00 != 0x19000000) return false;
    const size = instruction >> 30;
    const opc = instruction >> 22 & 3;
    return opc < 2 or (opc == 2 and size < 3) or (opc == 3 and size < 2);
}

fn isAtomic(instruction: u32) bool {
    if (instruction & 0x3F200C00 == 0x38200000) {
        const o3 = instruction >> 15 & 1;
        const opc = instruction >> 12 & 7;
        return o3 == 0 or opc == 0; // o3 set is only SWP here, LDAPR is its own family.
    }
    if (instruction & 0x3FA07C00 == 0x08A07C00) return true; // CAS
    return instruction & 0xBFA07C00 == 0x08207C00; // CASP
}

fn emulateSha3(state: *State, instruction: u32) Outcome {
    const rd = instruction & 0x1F;
    const rn = instruction >> 5 & 0x1F;
    const ra = instruction >> 10 & 0x1F;
    const rm = instruction >> 16 & 0x1F;
    const n = state.v[rn];
    const m = state.v[rm];
    const a = state.v[ra];
    if (instruction & 0xFFE08000 == 0xCE000000) {
        state.v[rd] = n ^ m ^ a;
    } else if (instruction & 0xFFE08000 == 0xCE200000) {
        state.v[rd] = n ^ (m & ~a);
    } else if (instruction & 0xFFE0FC00 == 0xCE608C00) {
        const lanes: [2]u64 = @bitCast(m);
        const rotated: [2]u64 = .{ std.math.rotl(u64, lanes[0], 1), std.math.rotl(u64, lanes[1], 1) };
        state.v[rd] = n ^ @as(u128, @bitCast(rotated));
    } else {
        const amount: u6 = @intCast(instruction >> 10 & 0x3F);
        const lanes: [2]u64 = @bitCast(n ^ m);
        const rotated: [2]u64 = .{ std.math.rotr(u64, lanes[0], amount), std.math.rotr(u64, lanes[1], amount) };
        state.v[rd] = @bitCast(rotated);
    }
    return .done;
}

fn bigSigma0(x: u64) u64 {
    return std.math.rotr(u64, x, 28) ^ std.math.rotr(u64, x, 34) ^ std.math.rotr(u64, x, 39);
}

fn bigSigma1(x: u64) u64 {
    return std.math.rotr(u64, x, 14) ^ std.math.rotr(u64, x, 18) ^ std.math.rotr(u64, x, 41);
}

fn smallSigma0(x: u64) u64 {
    return std.math.rotr(u64, x, 1) ^ std.math.rotr(u64, x, 8) ^ (x >> 7);
}

fn smallSigma1(x: u64) u64 {
    return std.math.rotr(u64, x, 19) ^ std.math.rotr(u64, x, 61) ^ (x >> 6);
}

fn choose(x: u64, y: u64, z: u64) u64 {
    return (x & y) ^ (~x & z);
}

fn majority(x: u64, y: u64, z: u64) u64 {
    return (x & y) ^ (x & z) ^ (y & z);
}

fn emulateSha512(state: *State, instruction: u32) Outcome {
    const rd = instruction & 0x1F;
    const rn = instruction >> 5 & 0x1F;
    const rm = instruction >> 16 & 0x1F;
    var d: [2]u64 = @bitCast(state.v[rd]);
    const n: [2]u64 = @bitCast(state.v[rn]);
    const m: [2]u64 = @bitCast(state.v[rm]);
    switch (instruction & 0xFFE0FC00) {
        0xCE608000 => { // SHA512H
            d[1] +%= bigSigma1(m[1]) +% choose(m[1], n[0], n[1]);
            const e = m[0] +% d[1];
            d[0] +%= bigSigma1(e) +% choose(e, m[1], n[0]);
        },
        0xCE608400 => { // SHA512H2
            d[1] +%= bigSigma0(m[0]) +% majority(n[0], m[1], m[0]);
            d[0] +%= bigSigma0(d[1]) +% majority(d[1], m[0], m[1]);
        },
        0xCE608800 => { // SHA512SU1
            d[0] +%= smallSigma1(n[0]) +% m[0];
            d[1] +%= smallSigma1(n[1]) +% m[1];
        },
        else => { // SHA512SU0
            d[0] +%= smallSigma0(d[1]);
            d[1] +%= smallSigma0(n[0]);
        },
    }
    state.v[rd] = @bitCast(d);
    return .done;
}

/// FJCVTZS: JavaScript double to int32 conversion with NZCV set to 0Z00.
fn emulateJscvt(state: *State, instruction: u32) Outcome {
    const rd = instruction & 0x1F;
    const rn = instruction >> 5 & 0x1F;
    const bits: u64 = @truncate(state.v[rn]);
    const exponent: i32 = @as(i32, @intCast(bits >> 52 & 0x7FF)) - 1023;
    const negative = bits >> 63 == 1;
    const value: f64 = @bitCast(bits);
    var result: u32 = 0;
    var exact = true;
    if (exponent == 1024) {
        exact = false;
        state.fpsr |= 1;
    } else if (exponent >= 0) {
        const mantissa: u64 = bits & ((1 << 52) - 1) | (1 << 52);
        const wide: u64 = if (exponent >= 52)
            (if (exponent - 52 < 64) mantissa << @intCast(exponent - 52) else 0)
        else
            mantissa >> @intCast(52 - exponent);
        result = @truncate(wide);
        if (negative) result = 0 -% result;
        const in_range = @as(f64, @floatFromInt(@as(i32, @bitCast(result)))) == @trunc(value);
        exact = in_range and @trunc(value) == value;
        if (!in_range) state.fpsr |= 1 else if (@trunc(value) != value) state.fpsr |= 0x10;
    } else if (value != 0) {
        exact = false;
        state.fpsr |= 0x10;
    } else if (negative) {
        exact = false;
    }
    if (rd != 31) state.x[rd] = result;
    state.pstate = state.pstate & ~(@as(u64, 0xF) << 28) | @as(u64, @intFromBool(exact)) << 30;
    return .done;
}

fn emulateDotProduct(state: *State, instruction: u32) Outcome {
    const rd = instruction & 0x1F;
    const rn = instruction >> 5 & 0x1F;
    const rm = instruction >> 16 & 0x1F;
    const wide = instruction >> 30 & 1 == 1;
    const unsigned = instruction >> 29 & 1 == 1;
    const by_element = instruction & 0x9FC0F400 == 0x0F80E000;
    const index: usize = (instruction >> 11 & 1) << 1 | (instruction >> 21 & 1);
    const n: [16]u8 = @bitCast(state.v[rn]);
    const m: [16]u8 = @bitCast(state.v[rm]);
    var d: [4]u32 = @bitCast(state.v[rd]);
    const lanes: usize = if (wide) 4 else 2;
    for (0..lanes) |lane| {
        const group = if (by_element) index else lane;
        var sum: i32 = 0;
        for (0..4) |k| {
            const a = n[lane * 4 + k];
            const b = m[group * 4 + k];
            sum +%= if (unsigned)
                @as(i32, a) * @as(i32, b)
            else
                @as(i32, @as(i8, @bitCast(a))) * @as(i32, @as(i8, @bitCast(b)));
        }
        d[lane] +%= @bitCast(sum);
    }
    if (!wide) d[2] = 0;
    if (!wide) d[3] = 0;
    state.v[rd] = @bitCast(d);
    return .done;
}

fn emulateFp16(state: *State, instruction: u32) Outcome {
    if (instruction & 0xFFE01FE0 == 0x1EE01000) {
        const rd = instruction & 0x1F;
        const imm8: u16 = @intCast(instruction >> 13 & 0xFF);
        const b6 = imm8 >> 6 & 1;
        const half = imm8 >> 7 << 15 | (b6 ^ 1) << 14 | b6 << 13 | b6 << 12 | (imm8 >> 4 & 3) << 10 | (imm8 & 0xF) << 6;
        state.v[rd] = half;
        return .done;
    }
    const rn = instruction >> 5 & 0x1F;
    const rm = instruction >> 16 & 0x1F;
    const compare_zero = instruction >> 3 & 1 == 1;
    const signalling = instruction >> 4 & 1 == 1;
    const a_bits: u16 = @truncate(state.v[rn]);
    const b_bits: u16 = if (compare_zero) 0 else @truncate(state.v[rm]);
    const a: f16 = @bitCast(a_bits);
    const b: f16 = @bitCast(b_bits);
    const nzcv: u64 = if (std.math.isNan(a) or std.math.isNan(b))
        0x3
    else if (a == b)
        0x6
    else if (a < b)
        0x8
    else
        0x2;
    if (std.math.isNan(a) or std.math.isNan(b)) {
        if (signalling or isSignallingNan(a_bits) or isSignallingNan(b_bits)) state.fpsr |= 1;
    }
    state.pstate = state.pstate & ~(@as(u64, 0xF) << 28) | nzcv << 28;
    return .done;
}

fn isSignallingNan(bits: u16) bool {
    return bits & 0x7C00 == 0x7C00 and bits & 0x03FF != 0 and bits & 0x0200 == 0;
}

fn registerValue(state: *const State, register: u32) u64 {
    return if (register == 31) 0 else state.x[register];
}

fn setRegister(state: *State, register: u32, value: u64) void {
    if (register != 31) state.x[register] = value;
}

fn baseAddress(state: *const State, register: u32) u64 {
    return if (register == 31) state.sp else state.x[register];
}

fn sizeMask(bytes: usize) u64 {
    return if (bytes == 8) std.math.maxInt(u64) else (@as(u64, 1) << @intCast(8 * bytes)) - 1;
}

fn signExtend(value: u64, bytes: usize) i64 {
    const shift: u6 = @intCast(64 - 8 * bytes);
    return @as(i64, @bitCast(value << shift)) >> shift;
}

fn emulateLoadAcquirePc(state: *State, instruction: u32, memory: Memory) Outcome {
    const bytes = @as(usize, 1) << @intCast(instruction >> 30);
    const rn = instruction >> 5 & 0x1F;
    const rt = instruction & 0x1F;
    var buffer: [8]u8 = @splat(0);
    if (!memory.read(memory.context, baseAddress(state, rn), buffer[0..bytes])) return .fault;
    setRegister(state, rt, std.mem.readInt(u64, &buffer, .little));
    return .done;
}

fn emulateLoadAcquireUnscaled(state: *State, instruction: u32, memory: Memory) Outcome {
    const size = instruction >> 30;
    const opc = instruction >> 22 & 3;
    const bytes = @as(usize, 1) << @intCast(size);
    const rn = instruction >> 5 & 0x1F;
    const rt = instruction & 0x1F;
    const offset: i9 = @bitCast(@as(u9, @truncate(instruction >> 12)));
    const address = baseAddress(state, rn) +% @as(u64, @bitCast(@as(i64, offset)));
    var buffer: [8]u8 = @splat(0);
    if (opc == 0) {
        std.mem.writeInt(u64, &buffer, registerValue(state, rt), .little);
        if (!memory.write(memory.context, address, buffer[0..bytes])) return .fault;
        return .done;
    }
    if (!memory.read(memory.context, address, buffer[0..bytes])) return .fault;
    var value = std.mem.readInt(u64, &buffer, .little);
    if (opc >= 2) {
        value = @bitCast(signExtend(value, bytes));
        if (opc == 3) value &= 0xFFFFFFFF;
    }
    setRegister(state, rt, value);
    return .done;
}

fn emulateAtomic(state: *State, instruction: u32, memory: Memory) Outcome {
    if (instruction & 0xBFA07C00 == 0x08207C00) return emulateCompareSwapPair(state, instruction, memory);
    const bytes = @as(usize, 1) << @intCast(instruction >> 30);
    const mask = sizeMask(bytes);
    const rs = instruction >> 16 & 0x1F;
    const rn = instruction >> 5 & 0x1F;
    const rt = instruction & 0x1F;
    const address = baseAddress(state, rn);
    var buffer: [8]u8 = @splat(0);
    if (!memory.read(memory.context, address, buffer[0..bytes])) return .fault;
    const old = std.mem.readInt(u64, &buffer, .little);
    const operand = registerValue(state, rs) & mask;
    var replacement: u64 = undefined;
    if (instruction & 0x3FA07C00 == 0x08A07C00) {
        replacement = if (old == operand) registerValue(state, rt) & mask else old;
    } else {
        const o3 = instruction >> 15 & 1;
        replacement = if (o3 == 1) operand else switch (instruction >> 12 & 7) {
            0 => old +% operand,
            1 => old & ~operand,
            2 => old ^ operand,
            3 => old | operand,
            4 => if (signExtend(old, bytes) > signExtend(operand, bytes)) old else operand,
            5 => if (signExtend(old, bytes) < signExtend(operand, bytes)) old else operand,
            6 => @max(old, operand),
            else => @min(old, operand),
        };
        replacement &= mask;
    }
    if (replacement != old) {
        std.mem.writeInt(u64, &buffer, replacement, .little);
        if (!memory.write(memory.context, address, buffer[0..bytes])) return .fault;
    }
    // CAS returns the old value in Rs, the other operations in Rt.
    const result = if (instruction & 0x3FA07C00 == 0x08A07C00) rs else rt;
    setRegister(state, result, old);
    return .done;
}

fn emulateCompareSwapPair(state: *State, instruction: u32, memory: Memory) Outcome {
    const rs = instruction >> 16 & 0x1F;
    const rn = instruction >> 5 & 0x1F;
    const rt = instruction & 0x1F;
    if (rs & 1 == 1 or rt & 1 == 1) return .unhandled;
    const element: usize = if (instruction >> 30 & 1 == 1) 8 else 4;
    const mask = sizeMask(element);
    const address = baseAddress(state, rn);
    var buffer: [16]u8 = @splat(0);
    if (!memory.read(memory.context, address, buffer[0 .. 2 * element])) return .fault;
    const old_low = std.mem.readInt(u64, buffer[0..8], .little) & mask;
    const old_high = (if (element == 8) std.mem.readInt(u64, buffer[8..16], .little) else std.mem.readInt(u64, buffer[0..8], .little) >> 32) & mask;
    const matches = old_low == registerValue(state, rs) & mask and old_high == registerValue(state, rs + 1) & mask;
    if (matches) {
        const new_low = registerValue(state, rt) & mask;
        const new_high = registerValue(state, rt + 1) & mask;
        if (element == 8) {
            std.mem.writeInt(u64, buffer[0..8], new_low, .little);
            std.mem.writeInt(u64, buffer[8..16], new_high, .little);
        } else {
            std.mem.writeInt(u64, buffer[0..8], new_low | new_high << 32, .little);
        }
        if (!memory.write(memory.context, address, buffer[0 .. 2 * element])) return .fault;
    }
    setRegister(state, rs, old_low);
    setRegister(state, rs + 1, old_high);
    return .done;
}

const TestMemory = struct {
    bytes: [32]u8 = @splat(0),
    fail: bool = false,

    const base: u64 = 0x1000;

    fn memory(self: *TestMemory) Memory {
        return .{ .context = self, .read = read, .write = write };
    }

    fn read(context: *anyopaque, address: u64, bytes: []u8) bool {
        const self: *TestMemory = @ptrCast(@alignCast(context));
        if (self.fail or address < base or address - base + bytes.len > self.bytes.len) return false;
        @memcpy(bytes, self.bytes[address - base ..][0..bytes.len]);
        return true;
    }

    fn write(context: *anyopaque, address: u64, bytes: []const u8) bool {
        const self: *TestMemory = @ptrCast(@alignCast(context));
        if (self.fail or address < base or address - base + bytes.len > self.bytes.len) return false;
        @memcpy(self.bytes[address - base ..][0..bytes.len], bytes);
        return true;
    }

    fn set(self: *TestMemory, comptime T: type, offset: usize, value: T) void {
        std.mem.writeInt(T, self.bytes[offset..][0..@sizeOf(T)], value, .little);
    }

    fn get(self: *TestMemory, comptime T: type, offset: usize) T {
        return std.mem.readInt(T, self.bytes[offset..][0..@sizeOf(T)], .little);
    }
};

fn pair(high: u64, low: u64) u128 {
    return @as(u128, high) << 64 | low;
}

fn testState() State {
    var state: State = std.mem.zeroes(State);
    state.pc = 0x4000;
    state.x[3] = TestMemory.base;
    state.x[6] = TestMemory.base;
    return state;
}

fn run(state: *State, instruction: u32, memory: *TestMemory) Outcome {
    return emulate(state, instruction, memory.memory(), .all);
}

test "unrelated instructions and disabled families are left alone" {
    var memory: TestMemory = .{};
    var state = testState();
    try std.testing.expectEqual(Outcome.unhandled, run(&state, 0xd503201f, &memory)); // nop
    try std.testing.expectEqual(@as(u64, 0x4000), state.pc);
    try std.testing.expectEqual(Outcome.unhandled, emulate(&state, 0xce031041, memory.memory(), .{ .lse = true }));
    try std.testing.expectEqual(@as(u64, 0x4000), state.pc);
    try std.testing.expect(!recognizes(0xce031041, .{}));
    try std.testing.expect(recognizes(0xce031041, .{ .sha3 = true }));
}

test "host capability bits select the missing families" {
    const none = Features.missing(0);
    try std.testing.expect(none.sha3 and none.sha512 and none.jscvt and none.lse and none.lrcpc and none.lrcpc2 and none.dotprod and none.fp16);
    const full = Features.missing((1 << 8) | (1 << 9) | (1 << 13) | (1 << 15) | (1 << 17) | (1 << 20) | (1 << 21) | (1 << 26));
    try std.testing.expect(!full.any());
    try std.testing.expect(Features.missing(1 << 8).sha3);
    try std.testing.expect(!Features.missing(1 << 8).lse);
}

test "eor3 bcax rax1 and xar" {
    var memory: TestMemory = .{};
    var state = testState();
    state.v[2] = 0xFF00FF00FF00FF00_0F0F0F0F0F0F0F0F;
    state.v[3] = 0x00FFFF0000FFFF00_3333333333333333;
    state.v[4] = 0xF0F0F0F0F0F0F0F0_5555555555555555;
    try std.testing.expectEqual(Outcome.done, run(&state, 0xce031041, &memory)); // eor3 v1, v2, v3, v4
    try std.testing.expectEqual(pair(0xFF00FF00FF00FF00 ^ 0x00FFFF0000FFFF00 ^ 0xF0F0F0F0F0F0F0F0, 0x0F0F0F0F0F0F0F0F ^ 0x3333333333333333 ^ 0x5555555555555555), state.v[1]);
    try std.testing.expectEqual(@as(u64, 0x4004), state.pc);

    try std.testing.expectEqual(Outcome.done, run(&state, 0xce231041, &memory)); // bcax
    try std.testing.expectEqual(pair(0xFF00FF00FF00FF00 ^ (0x00FFFF0000FFFF00 & ~@as(u64, 0xF0F0F0F0F0F0F0F0)), 0x0F0F0F0F0F0F0F0F ^ (0x3333333333333333 & ~@as(u64, 0x5555555555555555))), state.v[1]);

    state.v[2] = 0x1;
    state.v[3] = 0x8000000000000001_8000000000000000;
    try std.testing.expectEqual(Outcome.done, run(&state, 0xce638c41, &memory)); // rax1
    try std.testing.expectEqual(pair(3, 0), state.v[1]);

    state.v[2] = 0x00000000000000F0_0000000000000001;
    state.v[3] = 0x0000000000000000_0000000000000000;
    try std.testing.expectEqual(Outcome.done, run(&state, 0xce831c41, &memory)); // xar #7
    const low = std.math.rotr(u64, 1, 7);
    const high = std.math.rotr(u64, 0xF0, 7);
    try std.testing.expectEqual(pair(high, low), state.v[1]);
}

test "sdot and udot by vector and by element" {
    var memory: TestMemory = .{};
    var state = testState();
    const group = [4]u8{ 1, 2, 3, 0xFC };
    const other = [4]u8{ 5, 6, 7, 8 };
    state.v[2] = @bitCast(group ++ group ++ group ++ group);
    state.v[3] = @bitCast(other ++ other ++ other ++ other);
    state.v[1] = @bitCast([4]u32{ 100, 100, 100, 100 });
    try std.testing.expectEqual(Outcome.done, run(&state, 0x4e839441, &memory)); // sdot v1.4s
    try std.testing.expectEqual([4]u32{ 106, 106, 106, 106 }, @as([4]u32, @bitCast(state.v[1])));

    state.v[1] = @bitCast([4]u32{ 100, 100, 7, 7 });
    try std.testing.expectEqual(Outcome.done, run(&state, 0x2e839441, &memory)); // udot v1.2s
    try std.testing.expectEqual([4]u32{ 2154, 2154, 0, 0 }, @as([4]u32, @bitCast(state.v[1])));

    state.v[3] = @bitCast([4]u32{ 0, 0, 0x01010101, 0 });
    state.v[1] = @bitCast([4]u32{ 10, 20, 30, 40 });
    try std.testing.expectEqual(Outcome.done, run(&state, 0x4f83e841, &memory)); // sdot v1.4s, v2.16b, v3.4b[2]
    try std.testing.expectEqual([4]u32{ 12, 22, 32, 42 }, @as([4]u32, @bitCast(state.v[1])));

    state.v[3] = @bitCast([4]u32{ 0, 0x01010101, 0, 0 });
    state.v[1] = 0;
    try std.testing.expectEqual(Outcome.done, run(&state, 0x6fa3e041, &memory)); // udot v1.4s, v2.16b, v3.4b[1]
    try std.testing.expectEqual([4]u32{ 258, 258, 258, 258 }, @as([4]u32, @bitCast(state.v[1])));
}

test "half precision fcmp sets flags" {
    var memory: TestMemory = .{};
    var state = testState();
    state.pstate = 0x0000_0000_0000_03C5;
    state.v[1] = 0x3C00; // 1.0
    state.v[2] = 0x4000; // 2.0
    try std.testing.expectEqual(Outcome.done, run(&state, 0x1ee22020, &memory)); // fcmp h1, h2
    try std.testing.expectEqual(@as(u64, 0x8000_03C5), state.pstate);
    state.v[1] = 0x4000;
    state.v[2] = 0x3C00;
    _ = run(&state, 0x1ee22020, &memory);
    try std.testing.expectEqual(@as(u64, 0x2000_03C5), state.pstate);
    state.v[2] = 0x4000;
    _ = run(&state, 0x1ee22020, &memory);
    try std.testing.expectEqual(@as(u64, 0x6000_03C5), state.pstate);
    state.v[2] = 0xBC00; // -1.0
    _ = run(&state, 0x1ee22020, &memory);
    try std.testing.expectEqual(@as(u64, 0x2000_03C5), state.pstate);
    state.v[1] = 0x7E00; // quiet NaN
    _ = run(&state, 0x1ee22020, &memory);
    try std.testing.expectEqual(@as(u64, 0x3000_03C5), state.pstate);
    try std.testing.expectEqual(@as(u32, 0), state.fpsr);
    state.v[1] = 0x7C01; // signalling NaN
    _ = run(&state, 0x1ee22020, &memory);
    try std.testing.expectEqual(@as(u32, 1), state.fpsr);

    state.fpsr = 0;
    state.v[1] = 0x8000; // -0.0
    _ = run(&state, 0x1ee02038, &memory); // fcmpe h1, #0.0
    try std.testing.expectEqual(@as(u64, 0x6000_03C5), state.pstate);
    state.v[1] = 0x7E00;
    _ = run(&state, 0x1ee02038, &memory);
    try std.testing.expectEqual(@as(u32, 1), state.fpsr);
}

test "half precision fmov immediate" {
    var memory: TestMemory = .{};
    var state = testState();
    state.v[5] = std.math.maxInt(u128);
    try std.testing.expectEqual(Outcome.done, run(&state, 0x1eee1005, &memory)); // fmov h5, #1.0
    try std.testing.expectEqual(@as(u128, 0x3C00), state.v[5]);
    try std.testing.expectEqual(Outcome.done, run(&state, 0x1ef09005, &memory)); // fmov h5, #-2.5
    try std.testing.expectEqual(@as(u128, 0xC100), state.v[5]);
}

test "atomic read modify write operations" {
    var memory: TestMemory = .{};
    var state = testState();
    memory.set(u64, 0, 10);
    state.x[1] = 5;
    try std.testing.expectEqual(Outcome.done, run(&state, 0xf8210062, &memory)); // ldadd x1, x2, [x3]
    try std.testing.expectEqual(@as(u64, 10), state.x[2]);
    try std.testing.expectEqual(@as(u64, 15), memory.get(u64, 0));
    try std.testing.expectEqual(@as(u64, 0x4004), state.pc);

    memory.set(u32, 8, 0xFFFFFFFF);
    memory.set(u32, 12, 0xAAAAAAAA);
    state.x[1] = 1;
    state.x[3] = TestMemory.base + 8;
    _ = run(&state, 0xb8e10062, &memory); // ldaddal w1, w2, [x3]
    try std.testing.expectEqual(@as(u64, 0xFFFFFFFF), state.x[2]);
    try std.testing.expectEqual(@as(u32, 0), memory.get(u32, 8));
    try std.testing.expectEqual(@as(u32, 0xAAAAAAAA), memory.get(u32, 12));

    memory.set(u16, 16, 0xFFFF);
    state.x[3] = TestMemory.base + 16;
    state.x[1] = 0x0F0F;
    _ = run(&state, 0x78211062, &memory); // ldclrh w1, w2, [x3]
    try std.testing.expectEqual(@as(u16, 0xF0F0), memory.get(u16, 16));
    try std.testing.expectEqual(@as(u64, 0xFFFF), state.x[2]);

    memory.set(u8, 20, 0xF0);
    state.x[3] = TestMemory.base + 20;
    state.x[1] = 0xFF;
    _ = run(&state, 0x38212062, &memory); // ldeorb
    try std.testing.expectEqual(@as(u8, 0x0F), memory.get(u8, 20));
    try std.testing.expectEqual(@as(u64, 0xF0), state.x[2]);

    memory.set(u64, 24, 0xF0);
    state.x[3] = TestMemory.base + 24;
    state.x[1] = 0x0F;
    _ = run(&state, 0xf8213062, &memory); // ldset x1, x2, [x3]
    try std.testing.expectEqual(@as(u64, 0xFF), memory.get(u64, 24));

    memory.set(u32, 0, 0xFFFFFFFE); // -2
    state.x[3] = TestMemory.base;
    state.x[1] = 1;
    _ = run(&state, 0xb8214062, &memory); // ldsmax w1, w2, [x3]
    try std.testing.expectEqual(@as(u32, 1), memory.get(u32, 0));
    memory.set(u8, 0, 0x7F);
    state.x[1] = 0x80; // -128
    _ = run(&state, 0x38215062, &memory); // ldsminb
    try std.testing.expectEqual(@as(u8, 0x80), memory.get(u8, 0));
    memory.set(u64, 0, 3);
    state.x[1] = 9;
    _ = run(&state, 0xf8216062, &memory); // ldumax x1, x2, [x3]
    try std.testing.expectEqual(@as(u64, 9), memory.get(u64, 0));
    memory.set(u16, 0, 0xFFFF);
    state.x[1] = 4;
    _ = run(&state, 0x78217062, &memory); // lduminh
    try std.testing.expectEqual(@as(u16, 4), memory.get(u16, 0));

    memory.set(u64, 0, 0x1111);
    state.x[1] = 0x2222;
    _ = run(&state, 0xf8218062, &memory); // swp x1, x2, [x3]
    try std.testing.expectEqual(@as(u64, 0x2222), memory.get(u64, 0));
    try std.testing.expectEqual(@as(u64, 0x1111), state.x[2]);
}

test "store form of an atomic discards the old value" {
    var memory: TestMemory = .{};
    var state = testState();
    memory.set(u32, 0, 7);
    state.x[1] = 3;
    state.x[2] = 0x99;
    try std.testing.expectEqual(Outcome.done, run(&state, 0xb821007f, &memory)); // stadd w1, [x3]
    try std.testing.expectEqual(@as(u32, 10), memory.get(u32, 0));
    try std.testing.expectEqual(@as(u64, 0x99), state.x[2]);
}

test "compare and swap" {
    var memory: TestMemory = .{};
    var state = testState();
    memory.set(u64, 0, 0x1234);
    state.x[1] = 0x1234;
    state.x[2] = 0x5678;
    try std.testing.expectEqual(Outcome.done, run(&state, 0xc8a17c62, &memory)); // cas x1, x2, [x3]
    try std.testing.expectEqual(@as(u64, 0x5678), memory.get(u64, 0));
    try std.testing.expectEqual(@as(u64, 0x1234), state.x[1]);

    state.x[1] = 0x1;
    _ = run(&state, 0xc8a17c62, &memory); // mismatch keeps memory
    try std.testing.expectEqual(@as(u64, 0x5678), memory.get(u64, 0));
    try std.testing.expectEqual(@as(u64, 0x5678), state.x[1]);

    memory.set(u8, 0, 0x42);
    state.x[1] = 0xFF42;
    state.x[2] = 0x17;
    _ = run(&state, 0x08a17c62, &memory); // casb w1, w2, [x3]
    try std.testing.expectEqual(@as(u8, 0), memory.get(u8, 0) - 0x17);
    try std.testing.expectEqual(@as(u64, 0x42), state.x[1]);
}

test "compare and swap pair" {
    var memory: TestMemory = .{};
    var state = testState();
    memory.set(u64, 0, 11);
    memory.set(u64, 8, 22);
    state.x[2] = 11;
    state.x[3] = 22;
    state.x[4] = 33;
    state.x[5] = 44;
    try std.testing.expectEqual(Outcome.done, run(&state, 0x48227cc4, &memory)); // casp x2, x3, x4, x5, [x6]
    try std.testing.expectEqual(@as(u64, 33), memory.get(u64, 0));
    try std.testing.expectEqual(@as(u64, 44), memory.get(u64, 8));

    state.x[2] = 1;
    state.x[3] = 2;
    _ = run(&state, 0x48227cc4, &memory);
    try std.testing.expectEqual(@as(u64, 33), memory.get(u64, 0));
    try std.testing.expectEqual(@as(u64, 33), state.x[2]);
    try std.testing.expectEqual(@as(u64, 44), state.x[3]);

    memory.set(u32, 0, 5);
    memory.set(u32, 4, 6);
    state.x[2] = 5;
    state.x[3] = 6;
    state.x[4] = 0xAAAAAAAA;
    state.x[5] = 0xBBBBBBBB;
    _ = run(&state, 0x08227cc4, &memory); // casp w2, w3, w4, w5, [x6]
    try std.testing.expectEqual(@as(u32, 0xAAAAAAAA), memory.get(u32, 0));
    try std.testing.expectEqual(@as(u32, 0xBBBBBBBB), memory.get(u32, 4));
    try std.testing.expectEqual(@as(u64, 5), state.x[2]);
    try std.testing.expectEqual(@as(u64, 6), state.x[3]);

    try std.testing.expectEqual(Outcome.unhandled, run(&state, 0x48237cc4, &memory)); // odd Rs
}

test "ldapr loads with zero extension" {
    var memory: TestMemory = .{};
    var state = testState();
    memory.set(u64, 0, 0x1122334455667788);
    state.x[1] = ~@as(u64, 0);
    try std.testing.expectEqual(Outcome.done, run(&state, 0xf8bfc061, &memory)); // ldapr x1, [x3]
    try std.testing.expectEqual(@as(u64, 0x1122334455667788), state.x[1]);
    _ = run(&state, 0x38bfc061, &memory); // ldaprb w1, [x3]
    try std.testing.expectEqual(@as(u64, 0x88), state.x[1]);
}

test "lrcpc2 stlur and ldapur use a signed offset" {
    var memory: TestMemory = .{};
    var state = testState();
    state.x[3] += 24;
    state.x[1] = 0x1122334455667788;
    try std.testing.expectEqual(Outcome.done, run(&state, 0xd91f8061, &memory)); // stlur x1, [x3, #-8]
    try std.testing.expectEqual(@as(u64, 0x1122334455667788), memory.get(u64, 16));
    state.x[1] = 0;
    try std.testing.expectEqual(Outcome.done, run(&state, 0xd95f8061, &memory)); // ldapur x1, [x3, #-8]
    try std.testing.expectEqual(@as(u64, 0x1122334455667788), state.x[1]);
    memory.set(u8, 16, 0x80);
    try std.testing.expectEqual(Outcome.done, run(&state, 0x199f8061, &memory)); // ldapursb x1, [x3, #-8]
    try std.testing.expectEqual(@as(u64, 0xFFFFFFFFFFFFFF80), state.x[1]);
    try std.testing.expectEqual(Outcome.done, run(&state, 0x19df8061, &memory)); // ldapursb w1, [x3, #-8]
    try std.testing.expectEqual(@as(u64, 0xFFFFFF80), state.x[1]);
}

test "memory faults leave the state unchanged" {
    var memory: TestMemory = .{ .fail = true };
    var state = testState();
    state.x[1] = 5;
    try std.testing.expectEqual(Outcome.fault, run(&state, 0xf8210062, &memory));
    try std.testing.expectEqual(@as(u64, 0x4000), state.pc);
    try std.testing.expectEqual(@as(u64, 0), state.x[2]);
}

test "jit write protect register keeps the written value" {
    var state: State = std.mem.zeroes(State);
    const memory: Memory = undefined;
    state.x[0] = 1;
    try std.testing.expectEqual(Outcome.done, emulate(&state, 0xd51ef1a0, memory, .{}));
    try std.testing.expectEqual(@as(u64, 1), state.jit_write_protect);
    try std.testing.expectEqual(@as(u64, 4), state.pc);
    state.x[0] = 0;
    try std.testing.expectEqual(Outcome.done, emulate(&state, 0xd53ef1a0, memory, .{}));
    try std.testing.expectEqual(@as(u64, 1), state.x[0]);
}

test "sha512 instructions match the architecture reference" {
    var memory: TestMemory = .{};
    const cases = [_]struct { instruction: u32, result: u128 }{
        .{ .instruction = 0xce628020, .result = pair(0x445c1c379ba7ff63, 0x2203e83c3f48b86a) }, // sha512h q0, q1, v2.2d
        .{ .instruction = 0xce628420, .result = pair(0xde444754d57d804e, 0x889fdcd937336a70) }, // sha512h2
        .{ .instruction = 0xce628820, .result = pair(0x31644dcd9b080cd9, 0x065852c1c7250b2a) }, // sha512su1
        .{ .instruction = 0xcec08020, .result = pair(0x3c97a3b1c81ed3ef, 0x6f907deb1d5cb34d) }, // sha512su0
    };
    for (cases) |case| {
        var state = testState();
        state.v[0] = pair(0xfedcba9876543210, 0x0123456789abcdef);
        state.v[1] = pair(0xbb67ae8584caa73b, 0x6a09e667f3bcc908);
        state.v[2] = pair(0xa54ff53a5f1d36f1, 0x3c6ef372fe94f82b);
        try std.testing.expectEqual(Outcome.done, run(&state, case.instruction, &memory));
        try std.testing.expectEqual(case.result, state.v[0]);
        try std.testing.expectEqual(@as(u64, 0x4004), state.pc);
    }
}

test "fjcvtzs converts like JavaScript and sets Z for exact results" {
    var memory: TestMemory = .{};
    const cases = [_]struct { input: f64, result: u32, nzcv: u64, fpsr: u32 }{
        .{ .input = 3.0, .result = 3, .nzcv = 0x4, .fpsr = 0 },
        .{ .input = -2.0, .result = 0xFFFFFFFE, .nzcv = 0x4, .fpsr = 0 },
        .{ .input = 3.75, .result = 3, .nzcv = 0, .fpsr = 0x10 },
        .{ .input = 0.5, .result = 0, .nzcv = 0, .fpsr = 0x10 },
        .{ .input = -0.0, .result = 0, .nzcv = 0, .fpsr = 0 },
        .{ .input = 2147483648.0, .result = 0x80000000, .nzcv = 0, .fpsr = 1 },
        .{ .input = 4294967296.0, .result = 0, .nzcv = 0, .fpsr = 1 },
        .{ .input = std.math.inf(f64), .result = 0, .nzcv = 0, .fpsr = 1 },
        .{ .input = std.math.nan(f64), .result = 0, .nzcv = 0, .fpsr = 1 },
    };
    for (cases) |case| {
        var state = testState();
        state.v[1] = @as(u64, @bitCast(case.input));
        state.pstate = 0xF << 28;
        try std.testing.expectEqual(Outcome.done, run(&state, 0x1e7e0020, &memory)); // fjcvtzs w0, d1
        try std.testing.expectEqual(case.result, @as(u32, @truncate(state.x[0])));
        try std.testing.expectEqual(case.nzcv, state.pstate >> 28 & 0xF);
        try std.testing.expectEqual(case.fpsr, state.fpsr);
    }
}

test "only the vector families use the vector registers" {
    try std.testing.expect(!usesVectors(0xd94282a3)); // ldapur x3, [x21, #40]
    try std.testing.expect(!usesVectors(0xf8e0010a)); // ldadd-class atomic is integer only
    try std.testing.expect(usesVectors(0xce000821)); // eor3 v1.16b, v1.16b, v0.16b, v2.16b
    try std.testing.expect(usesVectors(0x1e7e0000)); // fjcvtzs w0, d0
    try std.testing.expect(!usesVectors(0xd503201f)); // nop
}
