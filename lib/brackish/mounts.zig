//! Guest volumes: the root, the host home and later mounted volumes.

const std = @import("std");

const volume_parents = [_][]const u8{ "/Users/", "/Volumes/" };

pub fn volumePrefix(guest_path: []const u8) ?[]const u8 {
    for (volume_parents) |parent| {
        if (!std.mem.startsWith(u8, guest_path, parent)) continue;
        const rest = guest_path[parent.len..];
        const end = std.mem.indexOfScalar(u8, rest, '/') orelse rest.len;
        if (end == 0) return null;
        return guest_path[0 .. parent.len + end];
    }
    return null;
}

pub const Entry = struct {
    mount_point: []const u8,
};

/// Read the mount points of a mountinfo text that the guest sees as volumes.
pub fn guestVolumes(mountinfo: []const u8, root_host_path: []const u8, out: []Entry) []Entry {
    var count: usize = 0;
    if (count < out.len) {
        out[count] = .{ .mount_point = "/" };
        count += 1;
    }
    var lines = std.mem.splitScalar(u8, mountinfo, '\n');
    while (lines.next()) |line| {
        if (count == out.len) break;
        var fields = std.mem.tokenizeScalar(u8, line, ' ');
        for (0..4) |_| _ = fields.next() orelse break;
        const host = fields.next() orelse continue;
        if (std.mem.indexOfScalar(u8, host, '\\') != null) continue;
        if (!std.mem.startsWith(u8, host, root_host_path)) continue;
        const guest = host[root_host_path.len..];
        const prefix = volumePrefix(guest) orelse continue;
        if (prefix.len != guest.len) continue;
        out[count] = .{ .mount_point = guest };
        count += 1;
    }
    return out[0..count];
}

test "volume prefix names the directory below /Users or /Volumes" {
    try std.testing.expectEqualStrings("/Users/ross", volumePrefix("/Users/ross/Documents/a.txt").?);
    try std.testing.expectEqualStrings("/Users/ross", volumePrefix("/Users/ross").?);
    try std.testing.expectEqualStrings("/Volumes/Disk", volumePrefix("/Volumes/Disk/x").?);
    try std.testing.expect(volumePrefix("/Users") == null);
    try std.testing.expect(volumePrefix("/Users/") == null);
    try std.testing.expect(volumePrefix("/usr/bin") == null);
    try std.testing.expect(volumePrefix("/UsersX/a") == null);
}

test "guest volumes keep the root, homes and volumes only, not the shader cache" {
    const text =
        "1 0 0:1 / / rw - zfs zpool/root rw\n" ++
        "2933 1 0:2 / /i/root rw - overlay overlay rw\n" ++
        "2934 2933 0:3 / /i/root/dev/pts rw - devpts devpts rw\n" ++
        "2937 2933 0:4 / /i/root/nix/store rw - zfs zpool/nix rw\n" ++
        "2945 2933 0:5 / /i/root/Users/ross rw - zfs zpool/home rw\n" ++
        "2946 2945 0:6 / /i/root/Users/ross/.gvfs rw - fuse gvfsd-fuse rw\n" ++
        "2950 2933 0:7 / /i/root/Volumes/My\\040Disk rw - ext4 /dev/loop0 rw\n" ++
        "2951 2933 0:8 / /i/root/Volumes/Data rw - ext4 /dev/loop1 rw\n" ++
        "2952 2933 0:9 /cache/mtlcompilerd/0a1b /i/root/private/var/db/mtlcompilerd/e6d0 rw - zfs zpool/home rw\n";
    var out: [8]Entry = undefined;
    const volumes = guestVolumes(text, "/i/root", &out);
    try std.testing.expectEqual(@as(usize, 3), volumes.len);
    try std.testing.expectEqualStrings("/", volumes[0].mount_point);
    try std.testing.expectEqualStrings("/Users/ross", volumes[1].mount_point);
    try std.testing.expectEqualStrings("/Volumes/Data", volumes[2].mount_point);
}

test "guest volumes stop at the output capacity" {
    const text = "2 1 0:2 / /r rw - overlay o rw\n3 2 0:5 / /r/Users/a rw - zfs h rw\n";
    var out: [1]Entry = undefined;
    try std.testing.expectEqual(@as(usize, 1), guestVolumes(text, "/r", &out).len);
}
