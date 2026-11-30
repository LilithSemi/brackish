const std = @import("std");
const linux = std.os.linux;
const bridge = @import("prism-bridge");

pub fn main(init: std.process.Init) !void {
    var args = init.minimal.args.iterate();
    _ = args.next();
    const path = args.next() orelse return error.SocketPathRequired;
    if (args.next() != null) return error.UnexpectedArgument;
    var address: linux.sockaddr.un = .{ .path = @splat(0) };
    if (path.len == 0 or path[0] != '/' or path.len >= address.path.len) return error.InvalidSocketPath;
    @memcpy(address.path[0..path.len], path);

    const listener = try descriptor(linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0));
    defer _ = linux.close(listener);
    const mask = linux.syscall1(.umask, 0o177);
    const bound = linux.bind(listener, @ptrCast(&address), @intCast(@offsetOf(linux.sockaddr.un, "path") + path.len + 1));
    _ = linux.syscall1(.umask, mask);
    if (linux.errno(bound) != .SUCCESS) return error.SocketBindFailed;
    defer _ = linux.unlinkat(linux.AT.FDCWD, path, 0);
    if (linux.errno(linux.listen(listener, 1)) != .SUCCESS) return error.SocketListenFailed;

    const client = try descriptor(linux.accept4(listener, null, null, linux.SOCK.CLOEXEC));
    defer _ = linux.close(client);
    const Peer = extern struct { pid: linux.pid_t, uid: linux.uid_t, gid: linux.gid_t };
    var peer: Peer = undefined;
    var size: linux.socklen_t = @sizeOf(Peer);
    const checked = linux.getsockopt(client, linux.SOL.SOCKET, linux.SO.PEERCRED, std.mem.asBytes(&peer), &size);
    if (linux.errno(checked) != .SUCCESS or size != @sizeOf(Peer) or peer.uid != linux.geteuid())
        return error.InvalidSocketPeer;
    try bridge.serve(client, init.gpa, init.io);
}

fn descriptor(result: usize) !linux.fd_t {
    if (linux.errno(result) != .SUCCESS) return error.SocketFailed;
    return @intCast(result);
}
