//! Registry names and reply forms for the IOKit entries that Brackish shows to the guest.

const std = @import("std");
const filesystem = @import("filesystem.zig");
const mach = @import("mach.zig");

pub const root_name = "Root";
pub const framebuffer_name = "IOFramebuffer";

pub const get_name_id = 2810;
pub const get_root_entry_id = 2827;
pub const entry_from_path_id = 2809;
pub const child_iterator_id = 2813;
pub const retain_count_id = 2830;
pub const get_name_in_plane_id = 2843;

pub const name_max = 47;

/// The registry name of an accelerator entry.
pub fn acceleratorName(device: ?filesystem.RenderDevice) []const u8 {
    const found = device orelse return "IOAccelerator";
    if (found.asahi) return "AGXAccelerator";
    if (found.pci == null) return "IOAccelerator";
    return switch (found.vendor orelse 0) {
        0x1002 => "AMDAccelerator",
        0x10de => "NVAccelerator",
        0x8086 => "IntelAccelerator",
        else => "GPUAccelerator",
    };
}

/// The registry name of the device entry under a render node.
pub fn deviceName(buffer: *[16]u8, minor: u8) []const u8 {
    return std.fmt.bufPrint(buffer, "GFX{d}", .{minor -| 128}) catch unreachable;
}

/// A path that names the registry root.
pub fn isRootPath(path: []const u8) bool {
    return std.mem.eql(u8, path, "IOService:/") or std.mem.eql(u8, path, "/");
}

/// True when the matching dictionary names the class as IOProviderClass or IOClass.
pub fn matchesClass(matching: []const u8, class: []const u8) bool {
    inline for (.{ "<key>IOProviderClass</key><string>", "<key>IOClass</key><string>" }) |key| {
        var from: usize = 0;
        while (std.mem.indexOfPos(u8, matching, from, key)) |at| {
            const start = at + key.len;
            if (std.mem.startsWith(u8, matching[start..], class) and
                std.mem.startsWith(u8, matching[start + class.len ..], "</string>")) return true;
            from = start;
        }
    }
    return false;
}

/// An io_name_t reply, the form of registry_entry_get_name.
pub fn nameReply(id: u32, name: []const u8, reply: *[96]u8) []const u8 {
    std.debug.assert(name.len <= name_max);
    const count = name.len + 1;
    const bytes = mach.migReply(id, 44 + std.mem.alignForward(usize, count, 4), false, reply);
    reply[28] = 1;
    std.mem.writeInt(u32, reply[40..44], @intCast(count), .little);
    @memcpy(reply[44..][0..name.len], name);
    return bytes;
}

/// A reply that holds one 32 bit out value.
pub fn wordReply(id: u32, value: u32, reply: *[96]u8) []const u8 {
    const bytes = mach.migReply(id, 40, false, reply);
    reply[28] = 1;
    std.mem.writeInt(u32, reply[36..40], value, .little);
    return bytes;
}

test "class matching reads provider and class keys" {
    const dictionary = "<dict><key>IOProviderClass</key><string>IOPCIDevice</string></dict>";
    try std.testing.expect(matchesClass(dictionary, "IOPCIDevice"));
    try std.testing.expect(!matchesClass(dictionary, "IOPCI"));
    try std.testing.expect(!matchesClass(dictionary, "IOAccelerator"));
    try std.testing.expect(matchesClass("<key>IOClass</key><string>AGXAccelerator</string>", "AGXAccelerator"));
}

test "accelerator names follow the vendor" {
    const nvidia: filesystem.RenderDevice = .{ .minor = 128, .vendor = 0x10de, .pci = .{
        .address = "0000:01:00.0".*,
        .device = 0x2f04,
        .subsystem_vendor = 0,
        .subsystem_device = 0,
        .revision = 0,
    } };
    try std.testing.expectEqualStrings("NVAccelerator", acceleratorName(nvidia));
    try std.testing.expectEqualStrings("AGXAccelerator", acceleratorName(.{ .minor = 129, .asahi = true }));
    try std.testing.expectEqualStrings("IOAccelerator", acceleratorName(null));
    var buffer: [16]u8 = undefined;
    try std.testing.expectEqualStrings("GFX2", deviceName(&buffer, 130));
}

test "name reply carries the count and the padded text" {
    var reply: [96]u8 = undefined;
    const bytes = nameReply(get_name_id, "Root", &reply);
    try std.testing.expectEqual(@as(usize, 52 + 8), bytes.len);
    try std.testing.expectEqual(@as(u32, 5), std.mem.readInt(u32, bytes[40..44], .little));
    try std.testing.expectEqualStrings("Root\x00", bytes[44..49]);
    try std.testing.expectEqual(@as(u32, get_name_id + 100), std.mem.readInt(u32, bytes[20..24], .little));
}

test "word reply holds the value after the return code" {
    var reply: [96]u8 = undefined;
    const bytes = wordReply(retain_count_id, 1, &reply);
    try std.testing.expectEqual(@as(u32, 1), std.mem.readInt(u32, bytes[36..40], .little));
}
