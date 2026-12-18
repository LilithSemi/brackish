//! The request area of one guest thread for calls to the Mach server.
//! Each task has its own copy of all areas. Only the thread that owns an id uses that area.
const std = @import("std");

pub const base: usize = 0x0000000fffd00000;
pub const size: usize = 4096;
pub const count: usize = 512;
/// The Mach trap that gives a thread its id plus 1, or 0 when it has none.
pub const register_trap: u32 = 120;
/// The TSD slot that keeps the id plus 1. Darwin reserves it for Win64 and does not use it on arm64.
pub const tsd_slot: usize = 6;
pub const no_area: u64 = std.math.maxInt(u64);

pub const Call = enum(u32) { none = 0, port_trap = 1, mach_msg = 2, _ };
pub const Status = enum(u32) { answered = 0, use_trap = 1, _ };

pub const Area = extern struct {
    // The shim writes these.
    request: u32 = 0,
    busy: u32 = 0,
    call: Call = .none,
    number: u32 = 0,
    args: [6]u64 = @splat(0),
    // The server writes these.
    reply: u32 = 0,
    status: Status = .use_trap,
    result: i64 = 0,
    // The tracer writes these at registration.
    owner: u64 = 0,
    id: u64 = 0,
    reply_word: u64 = 0,
    doorbell: u64 = 0,
    pending: u64 = 0,
    data: [size - 120]u8 = @splat(0),
};

pub const server_offset = @offsetOf(Area, "status");
pub const reply_offset = @offsetOf(Area, "reply");
pub const header_offset = @offsetOf(Area, "owner");
pub const header_size = @offsetOf(Area, "data") - header_offset;
/// A mach_msg call keeps arguments 6 and 7 at the start of `data`.
pub const data_offset = @offsetOf(Area, "data");

pub fn address(id: usize) usize {
    return base + id * size;
}

comptime {
    std.debug.assert(@sizeOf(Area) == size);
    std.debug.assert(reply_offset + 4 == server_offset);
}

test "the areas end where the gate starts" {
    try std.testing.expectEqual(@import("../syscall_gate.zig").gate_base, address(count));
    try std.testing.expectEqual(@as(usize, 64), reply_offset);
    try std.testing.expectEqual(@as(usize, 80), header_offset);
}
