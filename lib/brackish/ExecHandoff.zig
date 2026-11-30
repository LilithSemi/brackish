const std = @import("std");
const linux = std.os.linux;
const TraceMemory = @import("TraceMemory.zig");
const backing = @import("MachMemoryBacking.zig");

pub const prepare = 0x42520101;
pub const connected = 0x42520102;
pub const enter = 0x42520103;

pub const Wire = extern struct {
    layout: TraceMemory.Layout = .{},
    slots: usize = 0,
    address: linux.sockaddr.un = .{ .path = @splat(0) },
    acknowledged: u32 = 0,
};

pub fn configureGuestPointerAuthentication() bool {
    if (@import("builtin").cpu.arch != .aarch64) return true;
    // PureDarwin dyld mixes authenticated branches with unsigned pointers.
    return switch (linux.errno(linux.prctl(60, 0xf, 0, 0, 0))) { // PR_PAC_SET_ENABLED_KEYS
        .SUCCESS, .INVAL => true,
        else => false,
    };
}

pub fn restore() !bool {
    var wire: Wire = .{};
    _ = linux.prctl(prepare, @intFromPtr(&wire), @sizeOf(Wire), 0, 0);
    if (wire.acknowledged == 0) return false;
    if (wire.slots == 0) return error.GuestScratchUnavailable;
    const opened = linux.socket(linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(opened) != .SUCCESS) return error.GuestScratchUnavailable;
    const socket: linux.fd_t = @intCast(opened);
    defer _ = linux.close(socket);
    if (linux.errno(linux.connect(socket, @ptrCast(&wire.address), backing.Rendezvous.length)) != .SUCCESS)
        return error.GuestScratchUnavailable;
    _ = linux.prctl(connected, 0, 0, 0, 0);
    const fd = try backing.receive(socket);
    defer _ = linux.close(fd);
    _ = try TraceMemory.map(wire.slots, wire.layout, fd);
    return true;
}
