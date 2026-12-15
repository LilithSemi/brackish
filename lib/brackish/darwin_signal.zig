//! Darwin signal numbers, their Linux transport numbers and the signal masks.

const std = @import("std");
const linux = std.os.linux;

pub const GuestSignal = enum(u8) {
    hangup = 1,
    interrupt = 2,
    quit = 3,
    illegal_instruction = 4,
    trap = 5,
    abort = 6,
    emulator_trap = 7,
    arithmetic = 8,
    bus = 10,
    segmentation = 11,
    bad_syscall = 12,
    pipe = 13,
    alarm = 14,
    terminate = 15,
    urgent = 16,
    terminal_stop = 18,
    resume_process = 19,
    child = 20,
    terminal_input = 21,
    terminal_output = 22,
    io = 23,
    cpu_limit = 24,
    file_limit = 25,
    virtual_alarm = 26,
    profile = 27,
    resize = 28,
    information = 29,
    user1 = 30,
    user2 = 31,

    pub fn toLinux(kind: GuestSignal) linux.SIG {
        return switch (kind) {
            .hangup => .HUP,
            .interrupt => .INT,
            .quit => .QUIT,
            .illegal_instruction => .ILL,
            .trap => .TRAP,
            .abort => .ABRT,
            .emulator_trap => @fromBackingInt(64), // Host transport for Darwin SIGEMT.
            .arithmetic => .FPE,
            .bus => .BUS,
            .segmentation => .SEGV,
            .bad_syscall => .SYS,
            .pipe => .PIPE,
            .alarm => .ALRM,
            .terminate => .TERM,
            .urgent => .URG,
            .terminal_stop => .TSTP,
            .resume_process => .CONT,
            .child => .CHLD,
            .terminal_input => .TTIN,
            .terminal_output => .TTOU,
            .io => .IO,
            .cpu_limit => .XCPU,
            .file_limit => .XFSZ,
            .virtual_alarm => .VTALRM,
            .profile => .PROF,
            .resize => .WINCH,
            .information => .PWR, // Host transport for Darwin SIGINFO.
            .user1 => .USR1,
            .user2 => .USR2,
        };
    }

    pub fn fromLinux(signal: u8) ?GuestSignal {
        for (std.enums.values(GuestSignal)) |kind| {
            if (@backingInt(kind.toLinux()) == signal) return kind;
        }
        return null;
    }

    pub fn fromDarwin(signal: u32) ?GuestSignal {
        for (std.enums.values(GuestSignal)) |kind| {
            if (@backingInt(kind) == signal) return kind;
        }
        return null;
    }

    pub fn dumpsCore(kind: GuestSignal) bool {
        return switch (kind) {
            .quit,
            .illegal_instruction,
            .trap,
            .abort,
            .emulator_trap,
            .arithmetic,
            .bus,
            .segmentation,
            .bad_syscall,
            .cpu_limit,
            .file_limit,
            => true,
            else => false,
        };
    }
};

pub fn hostSignal(darwin: u32) ?linux.SIG {
    return switch (darwin) {
        0 => @fromBackingInt(0),
        9 => .KILL,
        17 => .STOP,
        else => if (GuestSignal.fromDarwin(darwin)) |kind| kind.toLinux() else null,
    };
}

/// Linux mask bits for the Darwin signals in `darwin`. Bit n is Linux signal n + 1.
pub fn hostMask(darwin: u32) u64 {
    var mask: u64 = 0;
    for (1..32) |number| {
        const signal = hostSignal(@intCast(number)) orelse continue;
        if (darwin & (@as(u32, 1) << @as(u5, @intCast(number - 1))) != 0)
            mask |= @as(u64, 1) << @as(u6, @intCast(@backingInt(signal) - 1));
    }
    return mask;
}

/// The Darwin signals that are set in the Linux mask bits `host`.
pub fn darwinMask(host: u64) u32 {
    var darwin: u32 = 0;
    for (1..32) |number| {
        const signal = hostSignal(@intCast(number)) orelse continue;
        if (host & (@as(u64, 1) << @as(u6, @intCast(@backingInt(signal) - 1))) != 0)
            darwin |= @as(u32, 1) << @as(u5, @intCast(number - 1));
    }
    return darwin;
}

test "Darwin masks convert to Linux numbering" {
    try std.testing.expectEqual(@as(u64, 1 << (@backingInt(linux.SIG.HUP) - 1)), hostMask(1));
    try std.testing.expectEqual(@as(u64, 1 << (@backingInt(linux.SIG.USR1) - 1)), hostMask(1 << 29));
    try std.testing.expectEqual(@as(u64, 1 << 63), hostMask(1 << 6)); // SIGEMT
    try std.testing.expectEqual(@as(u64, 1 << (@backingInt(linux.SIG.KILL) - 1)), hostMask(1 << 8));
    try std.testing.expectEqual(@as(u64, 0), hostMask(0));
}

test "Darwin masks round trip and keep other host bits out" {
    for (0..31) |index| {
        const darwin: u32 = @as(u32, 1) << @intCast(index);
        const host = hostMask(darwin);
        try std.testing.expectEqual(@as(usize, 1), @popCount(host));
        try std.testing.expectEqual(darwin, darwinMask(host));
    }
    try std.testing.expectEqual(@as(u32, 0x7fffffff), darwinMask(hostMask(0xffffffff)));
    // Linux signals without a Darwin number, such as SIGSTKFLT and SIGRTMIN, do not appear.
    const other = (@as(u64, 1) << (@backingInt(linux.SIG.STKFLT) - 1)) | (@as(u64, 1) << 33);
    try std.testing.expectEqual(@as(u32, 0), darwinMask(other));
    try std.testing.expectEqual(@as(u32, 0x5), darwinMask(other | hostMask(0x5)));
}
