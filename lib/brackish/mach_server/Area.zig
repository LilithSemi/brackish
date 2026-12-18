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

pub const Call = enum(u32) { none = 0, port_trap = 1, mach_msg = 2, cancel_wait = 3, _ };
/// For `wait`, `result` is the CLOCK_MONOTONIC deadline in ns of the shim wait, `maxInt(i64)` for none.
pub const Status = enum(u32) { answered = 0, use_trap = 1, wait = 2, _ };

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
    /// The tracer sets it when thread_abort ends a shim wait. The shim clears it.
    abort: u32 = 0,
    pad: u32 = 0,
    data: [size - 128]u8 = @splat(0),
};

pub const server_offset = @offsetOf(Area, "status");
pub const reply_offset = @offsetOf(Area, "reply");
pub const header_offset = @offsetOf(Area, "owner");
pub const header_size = @offsetOf(Area, "data") - header_offset;
pub const abort_offset = @offsetOf(Area, "abort");
/// A mach_msg call keeps arguments 6 and 7 and the receive deadline at the start of `data`.
/// A wait answer puts the receive deadline after them.
pub const data_offset = @offsetOf(Area, "data");
pub const deadline_offset = data_offset + 24;

/// The parts of an area that a signal handler can change, kept while the handler runs.
pub const Saved = struct {
    id: u16,
    head: [header_offset]u8,
    /// `abort`, `pad` and the first 32 bytes of `data`.
    tail: [40]u8,
};

pub fn address(id: usize) usize {
    return base + id * size;
}

comptime {
    std.debug.assert(@sizeOf(Area) == size);
    std.debug.assert(reply_offset + 4 == server_offset);
    std.debug.assert(abort_offset + 8 == data_offset);
}

test "the areas end where the gate starts" {
    try std.testing.expectEqual(@import("../syscall_gate.zig").gate_base, address(count));
    try std.testing.expectEqual(@as(usize, 64), reply_offset);
    try std.testing.expectEqual(@as(usize, 80), header_offset);
    try std.testing.expectEqual(@as(usize, 120), abort_offset);
    try std.testing.expectEqual(@as(usize, 128), data_offset);
    try std.testing.expectEqual(@as(usize, 152), deadline_offset);
}
