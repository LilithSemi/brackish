const builtin = @import("builtin");
const std = @import("std");
const linux = std.os.linux;
const process = @import("process.zig");
const cpu = @import("cpu.zig");
const Cgroup = @import("Cgroup.zig");
const filesystem = @import("filesystem.zig");
const sandbox_profile = @import("sandbox_profile.zig");

const machine = if (builtin.cpu.arch == .aarch64) "arm64" else "x86_64";
pub const cpu_type = if (builtin.cpu.arch == .aarch64) std.macho.CPU_TYPE_ARM64 else std.macho.CPU_TYPE_X86_64;
pub const hostname_oid: [2]u32 = .{ 1, 10 };
pub const product_version_oid: [2]u32 = .{ 1, 101 };
pub const release_type_oid: [2]u32 = .{ 1, 103 };
pub const proc_cputype_oid: [2]u32 = .{ 0, 0x7000 };
const cpu_subtype_arm64_all: i32 = 0;
pub const cpu_subtype = if (builtin.cpu.arch == .aarch64) cpu_subtype_arm64_all else std.macho.CPU_SUBTYPE_X86_64_ALL;
const cpu_type_bytes = std.mem.toBytes(cpu_type);
const cpu_subtype_bytes = std.mem.toBytes(cpu_subtype);
const argument_limit = std.mem.toBytes(@as(u32, process.argument_limit));
pub const hostname = "puredarwin";
const release = "25.5.0";
const build_version = "25F74";
pub const product_version = "26.5";
const hv_vmm_present = [4]u8{ 0, 0, 0, 0 };
pub const kernel_version = "Brackish Darwin " ++ release;
pub const KernelMessages = struct {
    const banner = kernel_version ++ "\n";
    const capacity = 32 * 1024;
    bytes: [capacity]u8 = undefined,
    len: usize = 0,

    pub fn init() KernelMessages {
        var log: KernelMessages = .{};
        log.append(banner);
        return log;
    }

    pub fn append(self: *KernelMessages, input: []const u8) void {
        const tail = input[input.len -| (capacity - 1)..];
        const dropped = (self.len + tail.len) -| (capacity - 1);
        if (dropped != 0) {
            std.mem.copyForwards(u8, self.bytes[0 .. self.len - dropped], self.bytes[dropped..self.len]);
            self.len -= dropped;
        }
        for (tail, self.bytes[self.len..][0..tail.len]) |byte, *output| output.* = if (byte == 0) '?' else byte;
        self.len += tail.len;
        self.bytes[self.len] = 0;
    }

    pub fn snapshot(self: *const KernelMessages, limit: usize) []const u8 {
        const end = self.len + 1;
        return self.bytes[end -| limit..end];
    }

    pub fn print(self: *KernelMessages, comptime format: []const u8, args: anytype) void {
        var buffer: [512]u8 = undefined;
        self.append(std.fmt.bufPrint(&buffer, format, args) catch return);
    }
};
const kernel_message_size = std.mem.toBytes(@as(u32, KernelMessages.capacity));

test "kernel log retains its newest bytes and terminates each snapshot" {
    var log = KernelMessages.init();
    log.append("sound\x00device\n");
    try std.testing.expectEqualStrings("device\n\x00", log.snapshot(8));
    try std.testing.expect(std.mem.endsWith(u8, log.snapshot(KernelMessages.capacity), "sound?device\n\x00"));
    const full: [KernelMessages.capacity]u8 = @splat('a');
    log.append(&full);
    log.append("end\n");
    const snapshot = log.snapshot(KernelMessages.capacity);
    try std.testing.expectEqual(KernelMessages.capacity, snapshot.len);
    try std.testing.expectEqualStrings("aend\n\x00", snapshot[snapshot.len - 6 ..]);
}

pub const Storage = [64]u8;
const dri_major_oid = [2]u32{ 1, 1000 };
const dri_devices_oid = [2]u32{ 1, 1001 };
const sandbox_profile_version = std.mem.toBytes(@as(u32, sandbox_profile.iokit_open_version));

pub const DriStorage = [128 * "255 pci:0000:00:00.0 ffff ffff ffff ffff ffff\n".len + 1]u8;

pub fn dri(mib: [2]u32, devices: []const filesystem.RenderDevice, storage: *DriStorage) ?[]const u8 {
    if (devices.len == 0) return null;
    if (std.mem.eql(u32, &mib, &dri_major_oid)) {
        std.mem.writeInt(u32, storage[0..4], 226, .little);
        return storage[0..4];
    }
    if (!std.mem.eql(u32, &mib, &dri_devices_oid)) return null;
    var length: usize = 0;
    for (devices) |device| {
        const line = if (device.pci) |pci|
            std.fmt.bufPrint(storage[length..], "{d} pci:{s} {x} {x} {x} {x} {x}\n", .{
                device.minor, &pci.address, device.vendor orelse continue, pci.device, pci.subsystem_vendor, pci.subsystem_device, pci.revision,
            }) catch unreachable
        else if (device.asahi)
            std.fmt.bufPrint(storage[length..], "{d} platform:asahi apple,agx\n", .{device.minor}) catch unreachable
        else
            continue;
        length += line.len;
    }
    storage[length] = 0;
    return storage[0 .. length + 1];
}
const load_scale = 1000;

pub fn loadAverages() ?[3]u32 {
    var info: linux.Sysinfo = undefined;
    if (linux.errno(linux.sysinfo(&info)) != .SUCCESS) return null;
    var loads: [3]u32 = undefined;
    for (&loads, info.loads) |*out, raw|
        out.* = @intCast(@min((raw *| load_scale) >> 16, std.math.maxInt(i32)));
    return loads;
}

pub fn numeric(mib: [2]u32, topology: cpu.Topology, storage: *Storage) ?[]const u8 {
    return switch (mib[0]) {
        0 => if (mib[1] == proc_cputype_oid[1]) &cpu_type_bytes else null,
        1 => switch (mib[1]) { // CTL_KERN
            1 => "Darwin\x00",
            2 => release ++ "\x00",
            4 => kernel_version ++ "\x00",
            8 => &argument_limit,
            10 => hostname ++ "\x00",
            21 => blk: {
                const boot_us = process.bootTimeMicros() orelse break :blk null;
                std.mem.writeInt(i64, storage[0..8], @divFloor(boot_us, std.time.us_per_s), .little);
                std.mem.writeInt(i32, storage[8..12], @intCast(@mod(boot_us, std.time.us_per_s)), .little);
                @memset(storage[12..16], 0);
                break :blk storage[0..16];
            },
            65 => build_version ++ "\x00",
            100 => &kernel_message_size,
            101 => product_version ++ "\x00",
            102 => &hv_vmm_present,
            1002 => &sandbox_profile_version,
            else => null,
        },
        2 => switch (mib[1]) { // CTL_VM
            2 => blk: {
                const loads = loadAverages() orelse break :blk null;
                @memcpy(storage[0..12], std.mem.asBytes(&loads));
                @memset(storage[12..16], 0);
                std.mem.writeInt(i64, storage[16..24], load_scale, .little);
                break :blk storage;
            },
            else => null,
        },
        6 => switch (mib[1]) { // CTL_HW
            1, 12 => machine ++ "\x00",
            23 => blk: { // HW_TB_FREQ uses a 32-bit value.
                std.mem.writeInt(u32, storage[0..4], @intCast(@min(std.math.maxInt(u32), @import("commpage.zig").counterFrequency())), .little);
                break :blk storage[0..4];
            },
            106 => blk: { // Mach time ticks, the generic timer on arm64 and nanoseconds on x86_64.
                std.mem.writeInt(u64, storage[0..8], @import("commpage.zig").counterFrequency(), .little);
                break :blk storage[0..8];
            },
            3, 25, 100...103 => blk: {
                const count = if (mib[1] == 100 or mib[1] == 101) topology.physical else topology.logical;
                std.mem.writeInt(u32, storage[0..4], count, .little);
                break :blk storage[0..4];
            },
            104 => &cpu_type_bytes,
            105 => &cpu_subtype_bytes,
            7 => blk: {
                std.mem.writeInt(u32, storage[0..4], @intCast(@import("GuestPages.zig").darwin_page), .little);
                break :blk storage[0..4];
            },
            24 => blk: {
                var info: linux.Sysinfo = undefined;
                if (linux.errno(linux.sysinfo(&info)) != .SUCCESS) break :blk null;
                const host = @as(u64, info.totalram) * info.mem_unit;
                std.mem.writeInt(u64, storage[0..8], @min(host, Cgroup.ownMemoryLimit() orelse host), .little);
                break :blk storage[0..8];
            },
            else => null,
        },
        else => null,
    };
}

const Oid = struct {
    name: [:0]const u8,
    mib: [2]u32,
    kind: u32,
    format: [:0]const u8,
    writable: bool = false,
};

const oids = [_]Oid{
    .{ .name = "sysctl.proc_cputype", .mib = proc_cputype_oid, .kind = 1, .format = "I" },
    .{ .name = "kern.ostype", .mib = .{ 1, 1 }, .kind = 3, .format = "A" },
    .{ .name = "kern.osrelease", .mib = .{ 1, 2 }, .kind = 3, .format = "A" },
    .{ .name = "kern.version", .mib = .{ 1, 4 }, .kind = 3, .format = "A" },
    .{ .name = "kern.argmax", .mib = .{ 1, 8 }, .kind = 2, .format = "I" },
    .{ .name = "kern.hostname", .mib = hostname_oid, .kind = 3, .format = "A", .writable = true },
    .{ .name = "kern.boottime", .mib = .{ 1, 21 }, .kind = 5, .format = "S,timeval" },
    .{ .name = "kern.osversion", .mib = .{ 1, 65 }, .kind = 3, .format = "A" },
    .{ .name = "kern.msgbuf", .mib = .{ 1, 100 }, .kind = 2, .format = "I" },
    .{ .name = "kern.osproductversion", .mib = product_version_oid, .kind = 3, .format = "A", .writable = true },
    .{ .name = "kern.hv_vmm_present", .mib = .{ 1, 102 }, .kind = 2, .format = "I" },
    .{ .name = "kern.osreleasetype", .mib = release_type_oid, .kind = 3, .format = "A", .writable = true },
    .{ .name = "kern.pd_dri.major", .mib = dri_major_oid, .kind = 2, .format = "I" },
    .{ .name = "kern.pd_dri.devices", .mib = dri_devices_oid, .kind = 3, .format = "A" },
    .{ .name = "kern.brackish.sandbox_profile_version", .mib = .{ 1, 1002 }, .kind = 2, .format = "I" },
    .{ .name = "vm.loadavg", .mib = .{ 2, 2 }, .kind = 5, .format = "S,loadavg" },
    .{ .name = "hw.machine", .mib = .{ 6, 1 }, .kind = 3, .format = "A" },
    .{ .name = "hw.ncpu", .mib = .{ 6, 3 }, .kind = 2, .format = "I" },
    .{ .name = "hw.pagesize", .mib = .{ 6, 7 }, .kind = 2, .format = "I" },
    .{ .name = "hw.machinearch", .mib = .{ 6, 12 }, .kind = 3, .format = "A" },
    .{ .name = "hw.memsize", .mib = .{ 6, 24 }, .kind = 4, .format = "QU" },
    .{ .name = "hw.activecpu", .mib = .{ 6, 25 }, .kind = 2, .format = "I" },
    .{ .name = "hw.physicalcpu", .mib = .{ 6, 100 }, .kind = 2, .format = "I" },
    .{ .name = "hw.physicalcpu_max", .mib = .{ 6, 101 }, .kind = 2, .format = "I" },
    .{ .name = "hw.logicalcpu", .mib = .{ 6, 102 }, .kind = 2, .format = "I" },
    .{ .name = "hw.logicalcpu_max", .mib = .{ 6, 103 }, .kind = 2, .format = "I" },
    .{ .name = "hw.cputype", .mib = .{ 6, 104 }, .kind = 2, .format = "I" },
    .{ .name = "hw.cpusubtype", .mib = .{ 6, 105 }, .kind = 2, .format = "I" },
    .{ .name = "hw.tbfrequency", .mib = .{ 6, 106 }, .kind = 4, .format = "Q" },
};

fn visible(oid: Oid, has_dri: bool) bool {
    return has_dri or (!std.mem.eql(u32, &oid.mib, &dri_major_oid) and !std.mem.eql(u32, &oid.mib, &dri_devices_oid));
}

pub fn nameToMib(name: []const u8, has_dri: bool) ?[2]u32 {
    for (oids) |oid| {
        if (visible(oid, has_dri) and std.mem.eql(u8, oid.name, name)) return oid.mib;
    }
    return null;
}

pub fn metadata(operation: u32, mib: []const u32, storage: *Storage, has_dri: bool) ?[]const u8 {
    for (&oids) |*oid| {
        if (!visible(oid.*, has_dri)) continue;
        if (operation == 2) {
            if (std.mem.order(u32, &oid.mib, mib) == .gt) return std.mem.asBytes(&oid.mib);
            continue;
        }
        if (!std.mem.eql(u32, &oid.mib, mib)) continue;
        return switch (operation) {
            1 => oid.name[0 .. oid.name.len + 1],
            4 => blk: {
                const flags: u32 = if (oid.writable) 0xc0000000 else 0x80000000;
                std.mem.writeInt(u32, storage[0..4], flags | oid.kind, .little);
                @memcpy(storage[4..][0 .. oid.format.len + 1], oid.format[0 .. oid.format.len + 1]);
                break :blk storage[0 .. 5 + oid.format.len];
            },
            else => null,
        };
    }
    return null;
}

test "DRI devices report platform and PCI render nodes" {
    const devices = [_]filesystem.RenderDevice{
        .{ .minor = 128, .vendor = 0x106b, .asahi = true },
        .{ .minor = 130 },
        .{ .minor = 129, .vendor = 0x1002, .pci = .{
            .address = "0000:03:00.0".*,
            .device = 0x73bf,
            .subsystem_vendor = 0x1043,
            .subsystem_device = 0x875e,
            .revision = 0xc1,
        } },
    };
    var storage: DriStorage = undefined;
    try std.testing.expectEqualStrings(
        "128 platform:asahi apple,agx\n129 pci:0000:03:00.0 1002 73bf 1043 875e c1\n\x00",
        dri(dri_devices_oid, &devices, &storage).?,
    );
}
