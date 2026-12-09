//! Linux errno values in Darwin numbering.

const std = @import("std");
const linux = std.os.linux;

const linux_count = 134;
const darwin_eio = 5;

const table: [linux_count]u16 = table: {
    var values: [linux_count]u16 = @splat(darwin_eio);
    values[@backingInt(linux.E.SUCCESS)] = 0;
    values[@backingInt(linux.E.PERM)] = 1;
    values[@backingInt(linux.E.NOENT)] = 2;
    values[@backingInt(linux.E.SRCH)] = 3;
    values[@backingInt(linux.E.INTR)] = 4;
    values[@backingInt(linux.E.IO)] = 5;
    values[@backingInt(linux.E.NXIO)] = 6;
    values[@backingInt(linux.E.@"2BIG")] = 7;
    values[@backingInt(linux.E.BADF)] = 9;
    values[@backingInt(linux.E.CHILD)] = 10;
    values[@backingInt(linux.E.AGAIN)] = 35;
    values[@backingInt(linux.E.NOMEM)] = 12;
    values[@backingInt(linux.E.ACCES)] = 13;
    values[@backingInt(linux.E.FAULT)] = 14;
    values[@backingInt(linux.E.BUSY)] = 16;
    values[@backingInt(linux.E.EXIST)] = 17;
    values[@backingInt(linux.E.XDEV)] = 18;
    values[@backingInt(linux.E.NOTDIR)] = 20;
    values[@backingInt(linux.E.ISDIR)] = 21;
    values[@backingInt(linux.E.INVAL)] = 22;
    values[@backingInt(linux.E.NFILE)] = 23;
    values[@backingInt(linux.E.MFILE)] = 24;
    values[@backingInt(linux.E.NOTTY)] = 25;
    values[@backingInt(linux.E.FBIG)] = 27;
    values[@backingInt(linux.E.NOSPC)] = 28;
    values[@backingInt(linux.E.SPIPE)] = 29;
    values[@backingInt(linux.E.ROFS)] = 30;
    values[@backingInt(linux.E.PIPE)] = 32;
    values[@backingInt(linux.E.DOM)] = 33;
    values[@backingInt(linux.E.RANGE)] = 34;
    values[@backingInt(linux.E.NAMETOOLONG)] = 63;
    values[@backingInt(linux.E.NOSYS)] = 78;
    values[@backingInt(linux.E.NOTEMPTY)] = 66;
    values[@backingInt(linux.E.LOOP)] = 62;
    values[@backingInt(linux.E.IDRM)] = 90;
    values[@backingInt(linux.E.NODATA)] = 93;
    values[@backingInt(linux.E.OVERFLOW)] = 84;
    values[@backingInt(linux.E.NOTSOCK)] = 38;
    values[@backingInt(linux.E.DESTADDRREQ)] = 39;
    values[@backingInt(linux.E.MSGSIZE)] = 40;
    values[@backingInt(linux.E.PROTOTYPE)] = 41;
    values[@backingInt(linux.E.NOPROTOOPT)] = 42;
    values[@backingInt(linux.E.PROTONOSUPPORT)] = 43;
    values[@backingInt(linux.E.OPNOTSUPP)] = 102;
    values[@backingInt(linux.E.AFNOSUPPORT)] = 47;
    values[@backingInt(linux.E.ADDRINUSE)] = 48;
    values[@backingInt(linux.E.ADDRNOTAVAIL)] = 49;
    values[@backingInt(linux.E.NETDOWN)] = 50;
    values[@backingInt(linux.E.NETUNREACH)] = 51;
    values[@backingInt(linux.E.CONNRESET)] = 54;
    values[@backingInt(linux.E.ISCONN)] = 56;
    values[@backingInt(linux.E.NOTCONN)] = 57;
    values[@backingInt(linux.E.TIMEDOUT)] = 60;
    values[@backingInt(linux.E.CONNREFUSED)] = 61;
    values[@backingInt(linux.E.HOSTDOWN)] = 64;
    values[@backingInt(linux.E.HOSTUNREACH)] = 65;
    values[@backingInt(linux.E.ALREADY)] = 37;
    values[@backingInt(linux.E.INPROGRESS)] = 36;
    values[@backingInt(linux.E.STALE)] = 70;
    break :table values;
};

/// Codes with no Darwin counterpart map to Darwin EIO.
pub fn fromLinux(code: u16) u16 {
    return if (code < linux_count) table[code] else darwin_eio;
}

test "every Linux errno maps to its Darwin number" {
    for (0..linux_count + 8) |code| {
        const err: linux.E = @fromBackingInt(@as(u16, @intCast(code)));
        const expected: usize = switch (err) {
            .SUCCESS => 0,
            .NOSYS => 78,
            .AGAIN => 35,
            .DOM => 33,
            .RANGE => 34,
            .IDRM => 90,
            .EXIST => 17,
            .TIMEDOUT => 60,
            .LOOP => 62,
            .NAMETOOLONG => 63,
            .STALE => 70,
            .NOTEMPTY => 66,
            .OVERFLOW => 84,
            .NOTSOCK => 38,
            .DESTADDRREQ => 39,
            .MSGSIZE => 40,
            .PROTOTYPE => 41,
            .NOPROTOOPT => 42,
            .PROTONOSUPPORT => 43,
            .AFNOSUPPORT => 47,
            .ADDRINUSE => 48,
            .ADDRNOTAVAIL => 49,
            .NETDOWN => 50,
            .NETUNREACH => 51,
            .CONNRESET => 54,
            .ISCONN => 56,
            .NOTCONN => 57,
            .CONNREFUSED => 61,
            .HOSTDOWN => 64,
            .HOSTUNREACH => 65,
            .ALREADY => 37,
            .INPROGRESS => 36,
            .OPNOTSUPP => 102,
            .NODATA => 93,
            .INTR, .BADF, .FAULT, .INVAL, .PIPE, .IO, .NOMEM, .ACCES, .NOENT, .NOTDIR, .ISDIR, .PERM, .MFILE, .NFILE, .NOTTY, .CHILD, .SRCH, .BUSY, .ROFS, .NOSPC, .XDEV, .SPIPE, .FBIG, .NXIO, .@"2BIG" => @backingInt(err),
            else => 5,
        };
        try std.testing.expectEqual(expected, @as(usize, fromLinux(@intCast(code))));
    }
}
