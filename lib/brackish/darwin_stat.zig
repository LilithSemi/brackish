//! Darwin stat layouts and the conversion from Linux fields. The tracer and
//! the guest library share this code.

const std = @import("std");
const linux = std.os.linux;

/// The ID that Linux shows for an ID that the user namespace does not map.
const overflow_id = 65534;

/// The statx fields that the conversion reads.
pub const statx_mask: u32 = 0xfff;

// Darwin's LP64 stat64 layout has 32-bit device numbers and 16-bit mode/link count.
pub const Stat64 = extern struct {
    const Time = extern struct {
        seconds: i64,
        nanoseconds: i64,

        fn fromLinux(time: linux.statx_timestamp) Time {
            return .{ .seconds = time.sec, .nanoseconds = time.nsec };
        }
    };

    dev: u32,
    mode: u16,
    nlink: u16,
    ino: u64,
    uid: u32,
    gid: u32,
    rdev: u32,
    padding: u32 = 0,
    atime: Time,
    mtime: Time,
    ctime: Time,
    btime: Time,
    size: i64,
    blocks: i64,
    block_size: i32,
    flags: u32 = 0,
    gen: u32 = 0,
    spare: i32 = 0,
    qspare: [2]i64 = .{ 0, 0 },

    pub fn read(out: *Stat64, fd: linux.fd_t, path: [*:0]const u8, flags: u32) usize {
        var stat: linux.Statx = undefined;
        const result = linux.statx(fd, path, flags, @bitCast(statx_mask), &stat);
        if (linux.errno(result) != .SUCCESS) return result;
        out.* = fromStatx(&stat);
        return 0;
    }

    pub fn fromStatx(stat: *const linux.Statx) Stat64 {
        return .{
            .dev = device(stat.dev_major, stat.dev_minor),
            .mode = stat.mode,
            .nlink = @intCast(@min(stat.nlink, std.math.maxInt(u16))),
            .ino = stat.ino,
            .uid = guestId(stat.uid),
            .gid = guestId(stat.gid),
            .rdev = device(stat.rdev_major, stat.rdev_minor),
            .atime = .fromLinux(stat.atime),
            .mtime = .fromLinux(stat.mtime),
            .ctime = .fromLinux(stat.ctime),
            .btime = if (stat.mask.BTIME) .fromLinux(stat.btime) else .{ .seconds = 0, .nanoseconds = 0 },
            .size = @intCast(@min(stat.size, std.math.maxInt(i64))),
            .blocks = @intCast(@min(stat.blocks, std.math.maxInt(i64))),
            .block_size = @intCast(@min(stat.blksize, std.math.maxInt(i32))),
        };
    }

    fn device(major: u32, minor: u32) u32 {
        return (major << 24) | (minor & 0xffffff);
    }

    /// An ID that the user namespace does not map is the overflow ID. Those
    /// files belong to the host system image, so the guest sees root as owner.
    pub fn guestId(id: u32) u32 {
        return if (id == overflow_id) 0 else id;
    }
};

pub const LegacyStat = extern struct {
    dev: u32,
    ino: u32,
    mode: u16,
    nlink: u16,
    uid: u32,
    gid: u32,
    rdev: u32,
    atime: Stat64.Time,
    mtime: Stat64.Time,
    ctime: Stat64.Time,
    size: i64,
    blocks: i64,
    block_size: i32,
    flags: u32,
    gen: u32,
    spare: i32 = 0,
    qspare: [2]i64 = .{ 0, 0 },

    pub fn fromStat64(stat: Stat64) LegacyStat {
        return .{
            .dev = stat.dev,
            .ino = @truncate(stat.ino),
            .mode = stat.mode,
            .nlink = stat.nlink,
            .uid = stat.uid,
            .gid = stat.gid,
            .rdev = stat.rdev,
            .atime = stat.atime,
            .mtime = stat.mtime,
            .ctime = stat.ctime,
            .size = stat.size,
            .blocks = stat.blocks,
            .block_size = stat.block_size,
            .flags = stat.flags,
            .gen = stat.gen,
        };
    }
};

comptime {
    if (@sizeOf(Stat64) != 144 or @offsetOf(Stat64, "size") != 96)
        @compileError("incorrect Darwin stat64 layout");
    if (@sizeOf(LegacyStat) != 120 or @offsetOf(LegacyStat, "size") != 72)
        @compileError("incorrect Darwin legacy stat layout");
}

/// Darwin open flags for an `F_GETFL` result.
pub fn fileFlags(flags: linux.O) isize {
    return @as(isize, @backingInt(flags.ACCMODE)) |
        (if (flags.NONBLOCK) @as(isize, 0x4) else 0) |
        (if (flags.APPEND) @as(isize, 0x8) else 0) |
        (if (flags.ASYNC) @as(isize, 0x40) else 0) |
        (if (flags.SYNC) @as(isize, 0x80) else if (flags.DSYNC) @as(isize, 0x400000) else 0) |
        (if (flags.NOFOLLOW) @as(isize, 0x100) else 0) |
        (if (flags.DIRECTORY) @as(isize, 0x100000) else 0);
}
