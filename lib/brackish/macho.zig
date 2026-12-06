const std = @import("std");
const linux = std.os.linux;
const macho = std.macho;
const builtin = @import("builtin");
const guest_cpu = switch (builtin.cpu.arch) {
    .aarch64 => macho.CPU_TYPE_ARM64,
    .x86_64 => macho.CPU_TYPE_X86_64,
    else => @compileError("Brackish requires AArch64 or x86_64"),
};
const guest_page = @import("GuestPages.zig").darwin_page;
const guest_subtype: i32 = if (builtin.cpu.arch == .aarch64) 0 else macho.CPU_SUBTYPE_X86_64_ALL;
// arm64e runs on any host: authentication instructions are lowered or emulated.
const arm64e_subtype: i32 = 2;

fn isArm64e(subtype: i32) bool {
    return builtin.cpu.arch == .aarch64 and subtype & 0x00ffffff == arm64e_subtype;
}

fn acceptedSubtype(subtype: i32) bool {
    return subtype & 0x00ffffff == guest_subtype or isArm64e(subtype);
}

pub const Image = struct {
    memory: []u8,
    header_address: usize,
    dylinker_path: ?[:0]const u8,
    entry: ?usize,
    /// True when the file is not position independent and sits at its own addresses.
    fixed: bool = false,

    pub fn deinit(self: Image) void {
        _ = linux.munmap(self.memory.ptr, self.memory.len);
    }
};

const Segment = struct {
    address: usize,
    end: usize,
    file_offset: usize,
    file_size: usize,
    protection: linux.PROT,
    is_text: bool,
    sections: []const u8,
};

fn read(comptime T: type, bytes: []const u8) !T {
    if (bytes.len < @sizeOf(T)) return error.TruncatedMachO;
    return std.mem.bytesToValue(T, bytes[0..@sizeOf(T)]);
}

fn nativeSlice(bytes: []const u8) ![]const u8 {
    if (bytes.len < 4) return error.TruncatedMachO;
    const magic = std.mem.readInt(u32, bytes[0..4], .big);
    const endian: std.builtin.Endian = switch (magic) {
        macho.FAT_MAGIC, macho.FAT_MAGIC_64 => .big,
        macho.FAT_CIGAM, macho.FAT_CIGAM_64 => .little,
        else => return bytes,
    };
    const wide = magic == macho.FAT_MAGIC_64 or magic == macho.FAT_CIGAM_64;
    const entry_size: usize = if (wide) 32 else 20;
    if (bytes.len < 8) return error.TruncatedMachO;
    const count = std.mem.readInt(u32, bytes[4..8], endian);
    if (count == 0 or count > (bytes.len - 8) / entry_size) return error.InvalidUniversalMachO;
    const table_end = 8 + @as(usize, count) * entry_size;
    var matching_cpu = false;
    var fallback: ?[]const u8 = null;
    var cursor: usize = 8;
    while (cursor < table_end) : (cursor += entry_size) {
        const entry = bytes[cursor..][0..entry_size];
        if (std.mem.readInt(i32, entry[0..4], endian) != guest_cpu) continue;
        matching_cpu = true;
        const subtype = std.mem.readInt(i32, entry[4..8], endian);
        if (!acceptedSubtype(subtype)) continue;
        const offset: u64 = if (wide) std.mem.readInt(u64, entry[8..16], endian) else std.mem.readInt(u32, entry[8..12], endian);
        const size: u64 = if (wide) std.mem.readInt(u64, entry[16..24], endian) else std.mem.readInt(u32, entry[12..16], endian);
        const align_offset: usize = if (wide) 24 else 16;
        const shift = std.mem.readInt(u32, entry[align_offset..][0..4], endian);
        if (offset < table_end or offset > bytes.len or size < @sizeOf(macho.mach_header_64) or size > bytes.len - offset or
            shift >= 63 or offset & ((@as(u64, 1) << @intCast(shift)) - 1) != 0) return error.InvalidUniversalMachO;
        if (subtype & 0x00ffffff == guest_subtype) return bytes[offset..][0..size];
        if (fallback == null) fallback = bytes[offset..][0..size];
    }
    if (fallback) |slice| return slice;
    return if (matching_cpu) error.UnsupportedCpuSubtype else error.GuestArchitectureMismatch;
}

pub fn load(allocator: std.mem.Allocator, file: []const u8, filetype: u32) !Image {
    const bytes = try nativeSlice(file);
    const header = try read(macho.mach_header_64, bytes);
    if (header.magic != macho.MH_MAGIC_64 or header.filetype != filetype) return error.UnsupportedMachO;
    if (header.cputype != guest_cpu) return error.GuestArchitectureMismatch;
    if (!acceptedSubtype(header.cpusubtype)) return error.UnsupportedCpuSubtype;
    const fixed = filetype == macho.MH_EXECUTE and header.flags & macho.MH_PIE == 0;

    const payload = bytes[@sizeOf(macho.mach_header_64)..];
    if (header.sizeofcmds > payload.len) return error.TruncatedMachO;
    var commands = payload[0..header.sizeofcmds];
    const page_size = guest_page;
    var segments: std.ArrayList(Segment) = .empty;
    defer segments.deinit(allocator);
    var thread_pc: ?usize = null;
    var dylinker_path: ?[:0]const u8 = null;
    var low: usize = std.math.maxInt(usize);
    var high: usize = 0;

    for (0..header.ncmds) |_| {
        const header_cmd = try read(macho.load_command, commands);
        if (header_cmd.cmdsize < @sizeOf(macho.load_command) or header_cmd.cmdsize % 8 != 0 or header_cmd.cmdsize > commands.len)
            return error.InvalidLoadCommand;
        const command = commands[0..header_cmd.cmdsize];
        commands = commands[header_cmd.cmdsize..];
        switch (header_cmd.cmd) {
            .SEGMENT_64 => {
                const seg = try read(macho.segment_command_64, command);
                const name = std.mem.sliceTo(&seg.segname, 0);
                const protection: u32 = @bitCast(seg.initprot);
                if (std.mem.eql(u8, name, "__PAGEZERO")) {
                    if (seg.vmaddr != 0 or seg.filesize != 0 or protection != 0) return error.InvalidSegment;
                    continue;
                }
                if (seg.vmsize == 0 and seg.filesize == 0) continue;
                if (seg.vmaddr % page_size != 0 or seg.filesize > seg.vmsize or seg.fileoff > bytes.len or seg.filesize > bytes.len - seg.fileoff)
                    return error.InvalidSegment;
                if (protection > 7 or protection & 6 == 6) return error.InvalidSegment;
                const section_bytes = @as(usize, seg.nsects) * @sizeOf(macho.section_64);
                const section_table = command[@sizeOf(macho.segment_command_64)..];
                if (section_bytes > section_table.len) return error.TruncatedMachO;
                const end = try std.math.add(usize, seg.vmaddr, seg.vmsize);
                const page_end = (try std.math.add(usize, end, page_size - 1)) & ~(page_size - 1);
                for (segments.items) |previous| {
                    if (seg.vmaddr < previous.end and previous.address < page_end) return error.OverlappingSegments;
                }
                try segments.append(allocator, .{
                    .address = seg.vmaddr,
                    .end = page_end,
                    .file_offset = seg.fileoff,
                    .file_size = seg.filesize,
                    .protection = @bitCast(protection),
                    .is_text = std.mem.eql(u8, name, "__TEXT"),
                    .sections = section_table[0..section_bytes],
                });
                low = @min(low, seg.vmaddr);
                high = @max(high, page_end);
            },
            .LOAD_DYLINKER => {
                if (filetype != macho.MH_EXECUTE or dylinker_path != null) return error.InvalidDylinkerCommand;
                const dylinker = try read(macho.dylinker_command, command);
                if (dylinker.name < @sizeOf(macho.dylinker_command) or dylinker.name >= command.len)
                    return error.InvalidDylinkerCommand;
                const name = command[dylinker.name..];
                const end = std.mem.indexOfScalar(u8, name, 0) orelse return error.InvalidDylinkerCommand;
                if (end == 0 or name[0] != '/') return error.InvalidDylinkerCommand;
                dylinker_path = name[0..end :0];
            },
            .UNIXTHREAD => if (filetype != macho.MH_DYLIB) {
                if (thread_pc != null) return error.DuplicateEntryPoint;
                thread_pc = try threadEntry(command);
            },
            else => {},
        }
    }
    if (commands.len != 0 or high <= low) return error.InvalidImageLayout;
    if (high - low > 1024 * 1024 * 1024) return error.GuestImageTooLarge;
    const header_bytes = @sizeOf(macho.mach_header_64) + @as(usize, header.sizeofcmds);
    const host_page = std.heap.pageSize();
    const origin = std.mem.alignBackward(usize, low, host_page);
    const header_offset = for (segments.items) |seg| {
        if (seg.is_text and seg.protection.READ and seg.file_offset == 0 and seg.file_size >= header_bytes)
            break seg.address - origin;
    } else return error.MissingMachHeaderSegment;
    const entry_offset = if (thread_pc) |pc| for (segments.items) |seg| {
        if (seg.protection.EXEC and pc >= seg.address and pc - seg.address < seg.file_size)
            break pc - origin;
    } else return error.InvalidEntryPoint else null;

    const length = std.mem.alignForward(usize, high - origin, host_page);
    const result = if (fixed) mapFixed(origin, length) else mapImage(length);
    switch (linux.errno(result)) {
        .SUCCESS => {},
        .EXIST => return error.GuestAddressRangeInUse,
        else => return error.MapFailed,
    }
    const memory = @as([*]u8, @ptrFromInt(result))[0..length];
    errdefer _ = linux.munmap(memory.ptr, memory.len);
    if (linux.errno(linux.mprotect(memory.ptr, memory.len, .{ .READ = true, .WRITE = true })) != .SUCCESS)
        return error.ProtectFailed;
    for (segments.items) |seg| {
        const mapped = memory[seg.address - origin .. seg.end - origin];
        @memcpy(mapped[0..seg.file_size], bytes[seg.file_offset..][0..seg.file_size]);
        if (builtin.cpu.arch == .aarch64 and seg.protection.EXEC)
            try translateArmTsdReads(seg, mapped[0..seg.file_size]);
    }
    // A host page larger than a guest page can hold several segments, so it gets their union.
    var page: usize = 0;
    while (page < length) : (page += host_page) {
        var protection: u32 = 0;
        for (segments.items) |seg| {
            if (seg.address - origin < page + host_page and seg.end - origin > page) protection |= @bitCast(seg.protection);
        }
        if (linux.errno(linux.mprotect(memory[page..].ptr, host_page, @bitCast(protection))) != .SUCCESS)
            return error.ProtectFailed;
    }
    return .{
        .memory = memory,
        .header_address = result + header_offset,
        .dylinker_path = if (dylinker_path) |path| blk: {
            const offset = header_offset + (@intFromPtr(path.ptr) - @intFromPtr(bytes.ptr));
            break :blk memory[offset..][0..path.len :0];
        } else null,
        .entry = if (entry_offset) |offset| result + offset else null,
        .fixed = fixed,
    };
}

fn mapFixed(address: usize, length: usize) usize {
    const flags: linux.MAP = .{ .TYPE = .PRIVATE, .ANONYMOUS = true, .FIXED_NOREPLACE = true };
    const result = linux.mmap(@ptrFromInt(address), length, .{}, flags, -1, 0);
    // A kernel without FIXED_NOREPLACE treats the address as a hint.
    if (linux.errno(result) == .SUCCESS and result != address) {
        _ = linux.munmap(@ptrFromInt(result), length);
        return @bitCast(-@as(isize, @backingInt(linux.E.EXIST)));
    }
    return result;
}

fn mapImage(length: usize) usize {
    const arm = builtin.cpu.arch == .aarch64;
    const flags: linux.MAP = .{ .TYPE = .PRIVATE, .ANONYMOUS = true, .FIXED_NOREPLACE = arm };
    if (!arm) return linux.mmap(null, length, .{}, flags, -1, 0);

    // ARM64 Darwin's Objective-C ISA encoding stores pointers in 36 bits.
    var address: usize = 0x100000000;
    while (address < 0x400000000) : (address += length) {
        const result = linux.mmap(@ptrFromInt(address), length, .{}, flags, -1, 0);
        if (linux.errno(result) != .EXIST) return result;
    }
    return @bitCast(-@as(isize, @backingInt(linux.E.NOMEM)));
}

fn translateArmTsdReads(seg: Segment, contents: []u8) !void {
    var sections = seg.sections;
    while (sections.len != 0) : (sections = sections[@sizeOf(macho.section_64)..]) {
        const section = try read(macho.section_64, sections);
        if (section.attrs() & macho.S_ATTR_PURE_INSTRUCTIONS == 0 or section.isZerofill()) continue;
        if (section.addr < seg.address) return error.InvalidSection;
        const offset = section.addr - seg.address;
        if (offset > contents.len or section.size > contents.len - offset or
            section.offset != seg.file_offset + offset or offset % 4 != 0 or section.size % 4 != 0)
            return error.InvalidSection;

        // Keep the destination register and use Linux's writable user TLS register.
        const code = contents[offset..][0..section.size];
        var i: usize = 0;
        while (i < code.len) : (i += 4) {
            const instruction = std.mem.readInt(u32, code[i..][0..4], .little);
            if (translatedArmInstruction(instruction)) |translated|
                std.mem.writeInt(u32, code[i..][0..4], translated, .little);
        }
    }
}

fn threadEntry(command: []const u8) !usize {
    const arm = builtin.cpu.arch == .aarch64;
    const state = command[@sizeOf(macho.load_command)..];
    const flavor = try read(u32, state);
    const count = try read(u32, state[4..]);
    if (flavor != (if (arm) @as(u32, 6) else 4) or count != (if (arm) @as(u32, 68) else 42) or state.len != 8 + count * 4)
        return error.InvalidThreadState;
    // ARM_THREAD_STATE64 stores PC after x0…x30 and SP.
    // x86_THREAD_STATE64 stores RIP after the 16 general-purpose registers.
    const offset = 8 + 8 * (if (arm) @as(usize, 32) else 16);
    const pc = try read(u64, state[offset..]);
    if (arm and pc % 4 != 0) return error.InvalidEntryPoint;
    return pc;
}

pub fn translatedArmTsdRead(instruction: u32) ?u32 {
    if (instruction & 0xffffffe0 != 0xd53bd060) return null;
    return 0xd53bd040 | (instruction & 31);
}

/// Return the replacement for a guest instruction the host cannot run as is, or null to keep it.
pub fn translatedArmInstruction(instruction: u32) ?u32 {
    if (translatedArmTsdRead(instruction)) |translated| return translated;
    if (hostHasPointerAuthentication()) return null;
    return loweredPointerAuthentication(instruction);
}

/// 0 when not known yet, 1 without pointer authentication, 2 with it.
var pointer_authentication = std.atomic.Value(u8).init(0);

/// The tracer asks this for each guest instruction it translates. The
/// auxiliary vector does not change, thus read it one time.
pub fn hostHasPointerAuthentication() bool {
    switch (pointer_authentication.load(.monotonic)) {
        1 => return false,
        2 => return true,
        else => {},
    }
    const paca = 1 << 30; // HWCAP_PACA
    const present = linux.getauxval(std.elf.AT.HWCAP) & paca != 0;
    pointer_authentication.store(if (present) 2 else 1, .monotonic);
    return present;
}

/// Lower pointer authentication on a CPU without it. Nothing signs, so every
/// authentication succeeds and every authenticated branch is a plain branch.
pub fn loweredPointerAuthentication(instruction: u32) ?u32 {
    const nop = 0xd503201f;
    // PACxx, AUTxx and XPACx with a register operand. Nothing signs, so authentication and XPAC only clear the top 16 bits.
    if (instruction & 0xffff0000 == 0xdac10000 and (instruction >> 10) & 0x3f <= 0x11) {
        const op = (instruction >> 10) & 0x3f;
        const strips = op >= 0x10 or op & 4 != 0;
        const target = instruction & 31;
        return if (strips and target != 31) 0xb3503fe0 | target else nop;
    }
    // RETAA and RETAB.
    if (instruction == 0xd65f0bff or instruction == 0xd65f0fff) return 0xd65f03c0;
    // BRAA, BRAB, BRAAZ and BRABZ become BR with the same target register.
    if (instruction & 0xfffff800 == 0xd71f0800 or instruction & 0xfffff81f == 0xd61f081f)
        return 0xd61f0000 | (instruction & 0x3e0);
    // BLRAA, BLRAB, BLRAAZ and BLRABZ become BLR.
    if (instruction & 0xfffff800 == 0xd73f0800 or instruction & 0xfffff81f == 0xd63f081f)
        return 0xd63f0000 | (instruction & 0x3e0);
    // PACGA Xd becomes mov Xd, xzr.
    if (instruction & 0xffe0fc00 == 0x9ac03000) return 0xaa1f03e0 | (instruction & 31);
    return switch (instruction) {
        // PACIA1716, PACIB1716, AUTIA1716, AUTIB1716, XPACLRI, and the SP and Z forms.
        0xd503211f,
        0xd503215f,
        0xd503219f,
        0xd50321df,
        0xd50320ff,
        0xd503231f,
        0xd503233f,
        0xd503235f,
        0xd503237f,
        0xd503239f,
        0xd50323bf,
        0xd50323df,
        0xd50323ff,
        => nop,
        else => null,
    };
}

pub const ArmEmulation = union(enum) {
    next,
    zero: u5,
    /// AUTxx or XPACx. Clears bits 48 to 63.
    strip: u5,
    /// BR, BLR or RET. Register 31 reads as zero.
    branch: struct { target: u5, link: bool },
    /// LDRAA or LDRAB. Base register 31 is SP and target register 31 is XZR.
    load: struct { target: u5, base: u5, offset: i64, writeback: bool },
};

/// Describe how the tracer runs a pointer authentication instruction that trapped on a CPU without it.
pub fn emulatedPointerAuthentication(instruction: u32) ?ArmEmulation {
    if (instruction & 0xff200400 == 0xf8200400) {
        const scaled: u10 = @truncate((instruction >> 13 & 0x200) | (instruction >> 12 & 0x1ff));
        return .{ .load = .{
            .target = @truncate(instruction),
            .base = @truncate(instruction >> 5),
            .offset = @as(i64, @as(i10, @bitCast(scaled))) * 8,
            .writeback = instruction & 0x800 != 0,
        } };
    }
    const plain = loweredPointerAuthentication(instruction) orelse return null;
    if (plain == 0xd503201f) return .next;
    if (plain & 0xffffffe0 == 0xaa1f03e0) return .{ .zero = @truncate(plain) };
    if (plain & 0xffffffe0 == 0xb3503fe0) return .{ .strip = @truncate(plain) };
    return .{ .branch = .{ .target = @truncate(plain >> 5), .link = plain >> 21 & 3 == 1 } };
}

test "trapped pointer authentication becomes an emulation" {
    try std.testing.expectEqual(ArmEmulation.next, emulatedPointerAuthentication(0xdac1016a).?); // pacia x10, x11
    try std.testing.expectEqual(ArmEmulation{ .zero = 3 }, emulatedPointerAuthentication(0x9ac23023).?); // pacga x3, x1, x2
    try std.testing.expectEqual(ArmEmulation{ .branch = .{ .target = 30, .link = false } }, emulatedPointerAuthentication(0xd65f0bff).?); // retaa
    try std.testing.expectEqual(ArmEmulation{ .branch = .{ .target = 8, .link = true } }, emulatedPointerAuthentication(0xd73f0909).?); // blraa x8, x9
    try std.testing.expectEqual(ArmEmulation{ .load = .{ .target = 0, .base = 1, .offset = 16, .writeback = false } }, emulatedPointerAuthentication(0xf8202420).?); // ldraa x0, [x1, #16]
    try std.testing.expectEqual(ArmEmulation{ .load = .{ .target = 2, .base = 3, .offset = -8, .writeback = true } }, emulatedPointerAuthentication(0xf8fffc62).?); // ldrab x2, [x3, #-8]!
    try std.testing.expectEqual(@as(?ArmEmulation, null), emulatedPointerAuthentication(0xd65f03c0)); // ret
}

test "pointer authentication lowers to plain instructions" {
    try std.testing.expectEqual(@as(?u32, 0xd503201f), loweredPointerAuthentication(0xdac1016a)); // pacia x10, x11
    try std.testing.expectEqual(@as(?u32, 0xb3503fe1), loweredPointerAuthentication(0xdac143e1)); // xpaci x1 clears the top 16 bits
    try std.testing.expectEqual(@as(?u32, 0xb3503fe0), loweredPointerAuthentication(0xdac11020)); // autia x0, x1
    try std.testing.expectEqual(ArmEmulation{ .strip = 0 }, emulatedPointerAuthentication(0xdac133e0).?); // autiza x0
    try std.testing.expectEqual(@as(?u32, 0xd65f03c0), loweredPointerAuthentication(0xd65f0bff)); // retaa
    try std.testing.expectEqual(@as(?u32, 0xd61f0100), loweredPointerAuthentication(0xd71f0909)); // braa x8, x9
    try std.testing.expectEqual(@as(?u32, 0xd63f0100), loweredPointerAuthentication(0xd63f091f)); // blraaz x8
    try std.testing.expectEqual(@as(?u32, 0xaa1f03e3), loweredPointerAuthentication(0x9ac23023)); // pacga x3, x1, x2
    try std.testing.expectEqual(@as(?u32, 0xd503201f), loweredPointerAuthentication(0xd503233f)); // paciasp
    try std.testing.expectEqual(@as(?u32, null), loweredPointerAuthentication(0xd65f03c0)); // ret
    try std.testing.expectEqual(@as(?u32, null), loweredPointerAuthentication(0xd61f0100)); // br x8
    try std.testing.expectEqual(@as(?u32, null), loweredPointerAuthentication(0xaa0103e0)); // mov x0, x1
}
