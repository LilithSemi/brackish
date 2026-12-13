//! Translate Darwin socket addresses, messages and options for Linux sockets.

const std = @import("std");
const linux = std.os.linux;
const filesystem = @import("../filesystem.zig");
const overlay = @import("../overlay.zig");
const guest_process = @import("../process.zig");
const sandbox_profile = @import("../sandbox_profile.zig");
const socket_control = @import("socket_control.zig");
const trace = @import("../trace.zig");
const trace_guest_memory = @import("guest_memory.zig");
const trace_paths = @import("paths.zig");
const X11 = @import("../X11.zig");

const readGuest = trace_guest_memory.readGuest;
const writeGuest = trace_guest_memory.writeGuest;
const anchorGuestPath = trace_paths.anchorGuestPath;
const duplicateThreadDescriptor = trace_paths.duplicateThreadDescriptor;
const openGuestDescriptor = trace_paths.openGuestDescriptor;
const openParent = trace_paths.openParent;
const TraceState = trace.TraceState;
const syscallError = trace.syscallError;
const wait = trace.wait;

pub const SocketSignalOptions = std.AutoHashMapUnmanaged(u64, void);

pub fn socketInode(pid: linux.pid_t, root: linux.fd_t, fd: linux.fd_t, inode: *u64) isize {
    const opened = openGuestDescriptor(pid, root, fd);
    if (linux.errno(opened) != .SUCCESS) return syscallError(.BADF);
    const descriptor: linux.fd_t = @intCast(opened);
    defer _ = linux.close(descriptor);
    var info: linux.Statx = undefined;
    const result = linux.statx(descriptor, "", linux.AT.EMPTY_PATH, .{ .TYPE = true, .INO = true }, &info);
    if (linux.errno(result) != .SUCCESS) return @bitCast(result);
    if (info.mode & linux.S.IFMT != linux.S.IFSOCK) return syscallError(.NOTSOCK);
    inode.* = info.ino;
    return 0;
}

pub fn socketNoSigpipe(pid: linux.pid_t, root: linux.fd_t, fd: usize, options: *const SocketSignalOptions) bool {
    if (options.count() == 0) return false;
    var inode: u64 = undefined;
    return socketInode(pid, root, @bitCast(@as(u32, @truncate(fd))), &inode) == 0 and options.contains(inode);
}

pub fn socketSigpipeOption(pid: linux.pid_t, root: linux.fd_t, fd: linux.fd_t, get: bool, args: [6]usize, options: *SocketSignalOptions, allocator: std.mem.Allocator) isize {
    var inode: u64 = undefined;
    const status = socketInode(pid, root, fd, &inode);
    if (status != 0) return status;
    if (get) {
        var size: u32 = undefined;
        if (!readGuest(pid, args[4], std.mem.asBytes(&size))) return syscallError(.FAULT);
        const value: u32 = @intFromBool(options.contains(inode));
        size = @min(size, @sizeOf(u32));
        if (size != 0 and !writeGuest(pid, args[3], std.mem.asBytes(&value)[0..size])) return syscallError(.FAULT);
        return if (writeGuest(pid, args[4], std.mem.asBytes(&size))) 0 else syscallError(.FAULT);
    }
    if (args[4] < @sizeOf(u32)) return syscallError(.INVAL);
    var value: u32 = undefined;
    if (!readGuest(pid, args[3], std.mem.asBytes(&value))) return syscallError(.FAULT);
    if (value != 0) {
        options.put(allocator, inode, {}) catch return syscallError(.NOMEM);
    } else {
        _ = options.remove(inode);
    }
    return 0;
}

pub const SocketLinger = extern struct {
    enabled: i32,
    duration: i32,
};

pub const LinuxPeerCredentials = extern struct {
    pid: linux.pid_t,
    uid: u32,
    gid: u32,
};

const DarwinPeerCredentials = extern struct {
    version: u32 = 0,
    uid: u32,
    group_count: u16 = 1,
    padding: u16 = 0,
    groups: [16]u32 = @splat(0),
};

pub fn finishPeerCredentials(pid: linux.pid_t, scratch: usize, args: [6]usize) isize {
    var peer: LinuxPeerCredentials = undefined;
    if (!readGuest(pid, scratch, std.mem.asBytes(&peer))) return syscallError(.FAULT);
    if (peer.uid == std.math.maxInt(u32)) return syscallError(.NOTCONN);
    var credentials: DarwinPeerCredentials = .{ .uid = peer.uid };
    credentials.groups[0] = peer.gid;
    const bytes = if (args[2] == 1) std.mem.asBytes(&credentials) else std.mem.asBytes(&peer.pid);
    var capacity: u32 = undefined;
    if (!readGuest(pid, args[4], std.mem.asBytes(&capacity))) return syscallError(.FAULT);
    const size: u32 = @intCast(@min(bytes.len, capacity));
    if (size != 0 and !writeGuest(pid, args[3], bytes[0..size])) return syscallError(.FAULT);
    return if (writeGuest(pid, args[4], std.mem.asBytes(&size))) 0 else syscallError(.FAULT);
}

pub const UnixBinding = struct {
    directory: linux.fd_t,
    alias: @FieldType(linux.sockaddr.un, "path"),
    address: [106]u8,
};

pub const darwin_af_inet6 = 30;

const socket_address_maximum = 255;

pub fn prepareSocketAddress(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, args: [6]usize, binding: bool, scratch: usize, state: *TraceState, x11_sockets: *const X11.Sockets) isize {
    var input: [106]u8 = undefined; // Darwin sockaddr_un has two header bytes and a 104-byte path.
    const size: u32 = @truncate(args[2]);
    if (size <= 2) return syscallError(.INVAL);
    if (size > socket_address_maximum) return syscallError(.NAMETOOLONG);
    // The kernel reads the whole name. Only the first bytes can hold a Unix path.
    const read_size = @min(size, input.len);
    if (!readGuest(pid, args[1], input[0..read_size])) return syscallError(.FAULT);
    if (input[1] == linux.AF.INET or input[1] == darwin_af_inet6) {
        const ipv4 = input[1] == linux.AF.INET;
        const length: u32 = if (ipv4) @sizeOf(linux.sockaddr.in) else @sizeOf(linux.sockaddr.in6);
        if (size != length) return syscallError(.INVAL);
        // The port, address, flow label and scope ID already share layouts.
        std.mem.writeInt(u16, input[0..2], if (ipv4) linux.AF.INET else linux.AF.INET6, .little);
        return if (writeGuest(pid, scratch, input[0..length])) length else syscallError(.FAULT);
    }
    if (input[1] != linux.AF.UNIX) return syscallError(.AFNOSUPPORT);
    const tail = input[2..read_size];
    const name = tail[0 .. std.mem.indexOfScalar(u8, tail, 0) orelse tail.len];
    if (name.len == 0) return syscallError(.INVAL);
    var buffer: [linux.PATH_MAX]u8 = undefined;
    @memcpy(buffer[0..name.len], name);
    buffer[name.len] = 0;
    const path = anchorGuestPath(buffer[0..name.len :0], cwd, &buffer) catch return syscallError(.NAMETOOLONG);
    const leaf = if (binding) std.Io.Dir.path.basename(path) else "";
    if (binding and (leaf.len == 0 or path[path.len - 1] == '/' or
        std.mem.eql(u8, leaf, ".") or std.mem.eql(u8, leaf, "..")))
        return syscallError(.INVAL);
    const how: filesystem.OpenHow = .init(.{ .PATH = true, .CLOEXEC = true });
    const x11_socket = if (binding) null else x11_sockets.find(path);
    const opened = if (x11_socket) |host| linux.fcntl(host, linux.F.DUPFD_CLOEXEC, 3) else if (binding) openParent(root, path) else how.open(root, path.ptr);
    if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
    const fd: linux.fd_t = @intCast(opened);
    var success = false;
    defer if (!success) {
        _ = linux.close(fd);
    };
    var address: linux.sockaddr.un = .{ .path = @splat(0) };
    const translated = std.fmt.bufPrintSentinel(&address.path, "/proc/{d}/fd/{d}{s}{s}", .{
        linux.getpid(), fd, if (binding) "/" else "", leaf,
    }, 0) catch return syscallError(.NAMETOOLONG);
    const length = @offsetOf(linux.sockaddr.un, "path") + translated.len + 1;
    if (!writeGuest(pid, scratch, std.mem.asBytes(&address)[0..length])) return syscallError(.FAULT);
    state.socket_path_fd = fd;
    if (!binding) {
        var runtime_path: [96]u8 = undefined;
        const runtime = std.fmt.bufPrint(&runtime_path, "{s}/{d}/", .{ overlay.guest_runtime_parent, linux.geteuid() }) catch unreachable;
        const relative_path = if (path.len != 0 and path[0] == '/') path[1..] else path;
        const socket_name = if (std.mem.startsWith(u8, relative_path, runtime[1..])) relative_path[runtime.len - 1 ..] else "";
        const wayland_number = if (std.mem.startsWith(u8, socket_name, "wayland-"))
            std.fmt.parseInt(u8, socket_name["wayland-".len..], 10) catch null
        else
            null;
        state.connecting_session_socket = x11_socket != null or
            std.mem.eql(u8, socket_name, overlay.guest_wayland_name) or
            (if (wayland_number) |index| index < 32 else false) or
            std.mem.eql(u8, relative_path, "var/run/mDNSResponder") or
            std.mem.eql(u8, relative_path, "private/var/run/mDNSResponder") or
            std.mem.eql(u8, relative_path, "var/tmp/launchd/sock");
    }
    if (binding) {
        input[0] = @intCast(read_size);
        state.pending_socket_bind = .{ .directory = fd, .alias = address.path, .address = @splat(0) };
        @memcpy(state.pending_socket_bind.?.address[0..read_size], input[0..read_size]);
    }
    success = true;
    return @intCast(length);
}

pub const socket_address_length_offset = @sizeOf(linux.sockaddr.un);

pub const InetDatagram = struct { address: usize, size: usize, flags: u32 };

pub fn filteredInetSocket(pid: linux.pid_t, group: linux.pid_t, guest_fd: linux.fd_t, address: usize, size: u32, binding: bool, datagram: ?InetDatagram, policy: sandbox_profile.Profile) ?isize {
    var bytes: [106]u8 align(@alignOf(linux.sockaddr.in6)) = undefined;
    if (size <= 2 or size > bytes.len) return syscallError(.INVAL);
    if (!readGuest(pid, address, bytes[0..size])) return syscallError(.FAULT);
    if (bytes[1] == linux.AF.UNIX) return null;
    const ipv4 = bytes[1] == linux.AF.INET;
    if (!ipv4 and bytes[1] != darwin_af_inet6) return syscallError(.AFNOSUPPORT);
    const expected_size: u32 = if (ipv4) @sizeOf(linux.sockaddr.in) else @sizeOf(linux.sockaddr.in6);
    if (size != expected_size) return syscallError(.INVAL);
    const loopback = if (ipv4) bytes[4] == 127 else blk: {
        const ip = bytes[8..24];
        const local = std.mem.eql(u8, ip, &.{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 });
        const mapped = std.mem.eql(u8, ip[0..12], &.{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255 });
        break :blk local or (mapped and ip[12] == 127);
    };
    const duplicated = duplicateThreadDescriptor(group, pid, guest_fd);
    if (linux.errno(duplicated) != .SUCCESS) return @bitCast(duplicated);
    const fd: linux.fd_t = @intCast(duplicated);
    defer _ = linux.close(fd);
    var protocol: u32 = undefined;
    var protocol_size: linux.socklen_t = @sizeOf(u32);
    const queried = linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.PROTOCOL, std.mem.asBytes(&protocol), &protocol_size);
    if (linux.errno(queried) != .SUCCESS) return @bitCast(queried);
    if (protocol_size != @sizeOf(u32) or (protocol != 6 and protocol != 17)) return syscallError(.OPNOTSUPP);
    const operation = if (binding) sandbox_profile.network_inbound else sandbox_profile.network_outbound;
    if (!(policy.permits(operation, .{ .ip = .{ .protocol = @intCast(protocol), .loopback = loopback } }) catch false))
        return syscallError(.PERM);
    std.mem.writeInt(u16, bytes[0..2], if (ipv4) linux.AF.INET else linux.AF.INET6, .little);
    if (datagram) |send| {
        if (protocol != 17) return syscallError(.OPNOTSUPP);
        if (send.size > std.math.maxInt(u16)) return syscallError(.MSGSIZE);
        const flags = send.flags | linux.MSG.DONTWAIT;
        const destination: *const linux.sockaddr = @ptrCast(&bytes);
        if (send.size == 0) return @bitCast(linux.sendto(fd, &bytes, 0, flags, destination, size));
        const allocator = std.heap.page_allocator;
        const payload = allocator.alloc(u8, send.size) catch return syscallError(.NOMEM);
        defer allocator.free(payload);
        if (!readGuest(pid, send.address, payload)) return syscallError(.FAULT);
        return @bitCast(linux.sendto(fd, payload.ptr, payload.len, flags, destination, size));
    }
    if (binding) {
        const caller = guest_process.bindCredentials(pid) orelse return syscallError(.PERM);
        const tracer = guest_process.bindCredentials(linux.getpid()) orelse return syscallError(.PERM);
        if (caller.effective_capabilities != tracer.effective_capabilities) return syscallError(.PERM);
        return @bitCast(linux.bind(fd, @ptrCast(&bytes), size));
    }
    const flags = linux.fcntl(fd, linux.F.GETFL, 0);
    if (linux.errno(flags) != .SUCCESS) return @bitCast(flags);
    const nonblocking: u32 = @bitCast(linux.O{ .NONBLOCK = true });
    if (protocol == 6 and flags & nonblocking == 0) return syscallError(.OPNOTSUPP);
    return @bitCast(linux.connect(fd, @ptrCast(&bytes), size));
}

pub fn bindPinnedUnixSocket(pid: linux.pid_t, group: linux.pid_t, guest_fd: linux.fd_t, binding: *UnixBinding) ?isize {
    const credentials = guest_process.bindCredentials(pid) orelse return null;
    const duplicated = duplicateThreadDescriptor(group, pid, guest_fd);
    if (linux.errno(duplicated) != .SUCCESS) return null;
    const fd: linux.fd_t = @intCast(duplicated);
    defer _ = linux.close(fd);

    // Bind through the pinned parent in a child with the guest's creation
    // mask and effective capabilities. Its descriptor path is locally valid.
    var address: linux.sockaddr.un = .{ .path = @splat(0) };
    const leaf = std.Io.Dir.path.basename(std.mem.sliceTo(&binding.alias, 0));
    const path = std.fmt.bufPrintSentinel(&address.path, "/proc/self/fd/{d}/{s}", .{ binding.directory, leaf }, 0) catch return null;
    const length: linux.socklen_t = @intCast(@offsetOf(linux.sockaddr.un, "path") + path.len + 1);
    var pipe: [2]linux.fd_t = undefined;
    if (linux.errno(linux.pipe2(&pipe, .{ .CLOEXEC = true })) != .SUCCESS) return null;
    const child = linux.fork();
    if (child == 0) {
        _ = linux.close(pipe[0]);
        const header: extern struct { version: u32, pid: i32 } = .{ .version = 0x20080522, .pid = 0 };
        var capabilities: [2]linux.cap_user_data_t = undefined;
        if (linux.errno(linux.syscall2(.capget, @intFromPtr(&header), @intFromPtr(&capabilities))) != .SUCCESS) linux.exit(1);
        capabilities[0].effective = @truncate(credentials.effective_capabilities);
        capabilities[1].effective = @truncate(credentials.effective_capabilities >> 32);
        if (linux.errno(linux.syscall2(.capset, @intFromPtr(&header), @intFromPtr(&capabilities))) != .SUCCESS) linux.exit(1);
        _ = linux.syscall1(.umask, credentials.umask);
        const result = linux.bind(fd, @ptrCast(&address), length);
        const bytes = std.mem.asBytes(&result);
        while (true) {
            const count = linux.write(pipe[1], bytes.ptr, bytes.len);
            if (linux.errno(count) != .INTR) linux.exit(@intFromBool(count != bytes.len));
        }
    }
    _ = linux.close(pipe[1]);
    defer _ = linux.close(pipe[0]);
    if (linux.errno(child) != .SUCCESS) return null;
    var result: usize = undefined;
    const bytes = std.mem.asBytes(&result);
    var count: usize = undefined;
    while (true) {
        count = linux.read(pipe[0], bytes.ptr, bytes.len);
        if (linux.errno(count) != .INTR) break;
    }
    const status = wait(@intCast(child)) catch return syscallError(.IO);
    if (status != 0 or count != bytes.len) return syscallError(.IO);
    if (result == 0) binding.alias = address.path;
    return @bitCast(result);
}

fn socketCookie(fd: linux.fd_t) ?u64 {
    var cookie: u64 = undefined;
    var size: linux.socklen_t = @sizeOf(u64);
    const result = linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.COOKIE, std.mem.asBytes(&cookie), &size);
    return if (linux.errno(result) == .SUCCESS and size == @sizeOf(u64)) cookie else null;
}

pub fn connectPinnedUnixSocket(pid: linux.pid_t, group: linux.pid_t, guest_fd: linux.fd_t, target: linux.fd_t, session_socket: bool, authorized: ?*?u64) ?isize {
    const duplicated = duplicateThreadDescriptor(group, pid, guest_fd);
    if (linux.errno(duplicated) != .SUCCESS) return null;
    const fd: linux.fd_t = @intCast(duplicated);
    defer _ = linux.close(fd);
    var kind: u32 = undefined;
    var size: linux.socklen_t = @sizeOf(@TypeOf(kind));
    if (linux.errno(linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.TYPE, std.mem.asBytes(&kind), &size)) != .SUCCESS or
        size != @sizeOf(@TypeOf(kind)) or (kind != linux.SOCK.DGRAM and !(session_socket and kind == linux.SOCK.STREAM)))
        return null;
    const flags = linux.fcntl(fd, linux.F.GETFL, 0);
    if (linux.errno(flags) != .SUCCESS) return null;
    const nonblocking: u32 = @bitCast(linux.O{ .NONBLOCK = true });
    const restore_flags = kind == linux.SOCK.STREAM and flags & nonblocking == 0;
    if (restore_flags and linux.errno(linux.fcntl(fd, linux.F.SETFL, flags | nonblocking)) != .SUCCESS) return null;
    defer if (restore_flags) {
        _ = linux.fcntl(fd, linux.F.SETFL, flags);
    };
    var address: linux.sockaddr.un = .{ .path = @splat(0) };
    const path = std.fmt.bufPrintSentinel(&address.path, "/proc/self/fd/{d}", .{target}, 0) catch unreachable;
    const length: linux.socklen_t = @intCast(@offsetOf(linux.sockaddr.un, "path") + path.len + 1);
    const result = linux.connect(fd, @ptrCast(&address), length);
    if (result == 0 and kind == linux.SOCK.STREAM) {
        if (authorized) |cookie| cookie.* = socketCookie(fd);
    }
    return @bitCast(result);
}

pub fn prepareSocketAddressOutput(pid: linux.pid_t, scratch: usize, address: usize, length: usize) bool {
    var capacity: u32 = undefined;
    if (!readGuest(pid, length, std.mem.asBytes(&capacity)) or
        !writeGuest(pid, length, std.mem.asBytes(&capacity))) return false;
    if (!socketAddressWritable(pid, address, capacity)) return false;
    const host_capacity: u32 = socket_address_length_offset;
    return writeGuest(pid, scratch + socket_address_length_offset, std.mem.asBytes(&host_capacity));
}

pub fn socketAddressWritable(pid: linux.pid_t, address: usize, capacity: u32) bool {
    var bytes: [106]u8 = undefined;
    const count = @min(capacity, bytes.len);
    return count == 0 or (readGuest(pid, address, bytes[0..count]) and writeGuest(pid, address, bytes[0..count]));
}

pub fn finishSocketAddress(pid: linux.pid_t, scratch: usize, output: usize, output_length: usize, bindings: []const UnixBinding) bool {
    var host_len: u32 = undefined;
    var capacity: u32 = undefined;
    const length_address = scratch + socket_address_length_offset;
    if (!readGuest(pid, length_address, std.mem.asBytes(&host_len)) or
        !readGuest(pid, output_length, std.mem.asBytes(&capacity))) return false;
    const length = copySocketAddress(pid, scratch, host_len, output, capacity, bindings) orelse return false;
    return writeGuest(pid, output_length, std.mem.asBytes(&length));
}

fn copySocketAddress(pid: linux.pid_t, scratch: usize, host_len: u32, output: usize, capacity: u32, bindings: []const UnixBinding) ?u32 {
    if (host_len == 0) return 0;
    var host: linux.sockaddr.un = std.mem.zeroes(linux.sockaddr.un);
    if (!readGuest(pid, scratch, std.mem.asBytes(&host)[0..@min(host_len, @sizeOf(linux.sockaddr.un))])) return null;
    // An unnamed address is a sockaddr in Darwin, including for socketpairs.
    var unnamed: [16]u8 = @splat(0);
    unnamed[0] = unnamed.len;
    unnamed[1] = @truncate(host.family);
    const host_path = std.mem.sliceTo(&host.path, 0);
    const address: []const u8 = switch (host.family) {
        linux.AF.INET, linux.AF.INET6 => blk: {
            const ipv4 = host.family == linux.AF.INET;
            const length: u32 = if (ipv4) @sizeOf(linux.sockaddr.in) else @sizeOf(linux.sockaddr.in6);
            if (host_len != length) return null;
            const bytes = std.mem.asBytes(&host)[0..length];
            bytes[0] = @intCast(length);
            bytes[1] = if (ipv4) linux.AF.INET else darwin_af_inet6;
            break :blk bytes;
        },
        else => for (bindings) |binding| {
            if (std.mem.eql(u8, host_path, std.mem.sliceTo(&binding.alias, 0)))
                break binding.address[0..binding.address[0]];
        } else &unnamed,
    };
    const length: u32 = @intCast(address.len);
    const count = @min(capacity, length);
    return if (count == 0 or writeGuest(pid, output, address[0..count])) length else null;
}

pub const DarwinSocketMessage = extern struct {
    name: usize,
    name_len: u32,
    vectors: usize,
    vector_count: i32,
    control: usize,
    control_len: u32,
    flags: u32,
};

const darwin_control_header = 12;
const linux_control_header = 16;
const max_socket_rights = 253;
const max_guest_control = darwin_control_header + max_socket_rights * 4;
pub const socket_control_offset = @sizeOf(linux.msghdr);
pub const socket_message_address_offset = socket_control_offset + socket_control.capacity;

fn readSocketRights(pid: linux.pid_t, message: DarwinSocketMessage, descriptors: *[max_socket_rights]linux.fd_t) error{ Fault, Invalid, Unsupported }![]linux.fd_t {
    const length = message.control_len;
    if (length == 0) return descriptors[0..0];
    if (length < darwin_control_header + 4 or length > darwin_control_header + max_socket_rights * 4 or length % 4 != 0) return error.Invalid;
    var header: [darwin_control_header]u8 = undefined;
    if (!readGuest(pid, message.control, &header)) return error.Fault;
    if (std.mem.readInt(u32, header[0..4], .little) != length) return error.Invalid;
    if (std.mem.readInt(u32, header[4..8], .little) != 0xffff or std.mem.readInt(u32, header[8..12], .little) != 1) return error.Unsupported;
    const data = std.math.add(usize, message.control, darwin_control_header) catch return error.Fault;
    const rights = descriptors[0 .. (length - darwin_control_header) / 4];
    if (!readGuest(pid, data, std.mem.sliceAsBytes(rights))) return error.Fault;
    return rights;
}

pub fn sendAuthorizedUnixMessage(pid: linux.pid_t, group: linux.pid_t, root: linux.fd_t, guest_fd: linux.fd_t, flags: u32, message: DarwinSocketMessage, task: *const TraceState) isize {
    // Keep the header and ancillary data in the tracer. A guest thread
    // cannot substitute a destination or descriptor after validation.
    if (message.name != 0 or message.name_len != 0) return syscallError(.PERM);
    const opened = duplicateThreadDescriptor(group, pid, guest_fd);
    if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    const cookie = socketCookie(fd) orelse return syscallError(.PERM);
    if (!task.authorized_unix_streams.contains(cookie)) return syscallError(.PERM);

    var vectors: [64]std.posix.iovec = undefined;
    if (message.vector_count < 0 or message.vector_count > vectors.len) return syscallError(.MSGSIZE);
    const input = vectors[0..@intCast(message.vector_count)];
    if (input.len != 0 and !readGuest(pid, message.vectors, std.mem.sliceAsBytes(input))) return syscallError(.FAULT);
    var length: usize = 0;
    for (input) |vector| {
        if (vector.len > 65536 - length) return syscallError(.MSGSIZE);
        length += vector.len;
    }
    const allocator = std.heap.page_allocator;
    const payload = allocator.alloc(u8, length) catch return syscallError(.NOMEM);
    defer allocator.free(payload);
    var end: usize = 0;
    for (input) |vector| {
        if (vector.len != 0 and !readGuest(pid, @intFromPtr(vector.base), payload[end..][0..vector.len])) return syscallError(.FAULT);
        end += vector.len;
    }
    var guest_rights: [max_socket_rights]linux.fd_t = undefined;
    const rights = readSocketRights(pid, message, &guest_rights) catch |err| return syscallError(switch (err) {
        error.Fault => .FAULT,
        error.Invalid => .INVAL,
        error.Unsupported => .OPNOTSUPP,
    });
    var control: [linux_control_header + max_socket_rights * 4]u8 align(8) = @splat(0);
    var host_rights: [max_socket_rights]linux.fd_t = undefined;
    var count: usize = 0;
    defer for (host_rights[0..count]) |right| {
        _ = linux.close(right);
    };
    for (rights) |right| {
        if (right < 0 or right == root) return syscallError(.BADF);
        const duplicate = duplicateThreadDescriptor(group, pid, right);
        if (linux.errno(duplicate) != .SUCCESS) return @bitCast(duplicate);
        host_rights[count] = @intCast(duplicate);
        count += 1;
    }
    const control_len = if (count == 0) 0 else linux_control_header + count * 4;
    if (control_len != 0) {
        std.mem.writeInt(u64, control[0..8], control_len, .little);
        std.mem.writeInt(u32, control[8..12], linux.SOL.SOCKET, .little);
        std.mem.writeInt(u32, control[12..16], 1, .little); // SCM_RIGHTS
        @memcpy(control[linux_control_header..control_len], std.mem.sliceAsBytes(host_rights[0..count]));
    }
    const vector: std.posix.iovec_const = .{ .base = payload.ptr, .len = payload.len };
    var header = std.mem.zeroes(linux.msghdr_const);
    header.iov = @ptrCast(&vector);
    header.iovlen = 1;
    header.control = &control;
    header.controllen = control_len;
    return @bitCast(linux.sendmsg(fd, &header, flags | linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL));
}

// A unix socket can carry descriptors, so the kernel gets room for exactly the
// descriptors that the guest buffer can hold. Other families get room for IP messages.
// getsockopt refuses an O_PATH descriptor, so take a real copy of the thread's descriptor.
fn socketIsInet(pid: linux.pid_t, root: linux.fd_t, fd: linux.fd_t) bool {
    if (fd < 0 or fd == root) return false;
    // PIDFD_THREAD is the Linux pidfd_open O_EXCL flag.
    const owner = linux.pidfd_open(pid, @as(u32, @bitCast(linux.O{ .EXCL = true })));
    if (linux.errno(owner) != .SUCCESS) return false;
    defer _ = linux.close(@intCast(owner));
    const copied = linux.pidfd_getfd(@intCast(owner), fd, 0);
    if (linux.errno(copied) != .SUCCESS) return false;
    const descriptor: linux.fd_t = @intCast(copied);
    defer _ = linux.close(descriptor);
    var domain: u32 = 0;
    var length: u32 = @sizeOf(u32);
    const result = linux.getsockopt(descriptor, linux.SOL.SOCKET, linux.SO.DOMAIN, std.mem.asBytes(&domain), &length);
    return linux.errno(result) == .SUCCESS and domain != linux.AF.UNIX;
}

pub fn prepareSocketControl(pid: linux.pid_t, root: linux.fd_t, fd: linux.fd_t, scratch: usize, message: DarwinSocketMessage, sending: bool) error{ Fault, Invalid, Unsupported, BadDescriptor }!usize {
    if (message.control_len == 0) return 0;
    if (!sending) {
        if (message.control_len < darwin_control_header + 4) return 0;
        var probe: [max_guest_control]u8 = undefined;
        const length: usize = @min(message.control_len, probe.len);
        if (!readGuest(pid, message.control, probe[0..length]) or !writeGuest(pid, message.control, probe[0..length])) return error.Fault;
        if (!socketIsInet(pid, root, fd)) return linux_control_header + (length - darwin_control_header) / 4 * 4;
        return @min(socket_control.capacity, std.mem.alignBackward(usize, length * 2, 8));
    }
    if (message.control_len > max_guest_control) return error.Invalid;
    var guest: [max_guest_control]u8 = undefined;
    if (!readGuest(pid, message.control, guest[0..message.control_len])) return error.Fault;
    var control: [socket_control.capacity]u8 align(8) = undefined;
    const length = try socket_control.toLinuxLayout(guest[0..message.control_len], &control, root);
    if (!writeGuest(pid, scratch + socket_control_offset, control[0..length])) return error.Fault;
    return length;
}

pub fn socketFlags(flags: u32, sending: bool) ?u32 {
    // MSG_NBIO (0x20000) makes one call nonblocking. Bun sends with it.
    const supported: u32 = if (sending) 0xa008d else 0x200c3;
    if (flags & ~supported != 0) return null;
    return flags & 7 |
        (if (flags & 0x8 != 0) @as(u32, linux.MSG.EOR) else 0) |
        (if (flags & 0x40 != 0) @as(u32, linux.MSG.WAITALL) else 0) |
        (if (flags & (0x80 | 0x20000) != 0) @as(u32, linux.MSG.DONTWAIT) else 0) |
        (if (flags & 0x80000 != 0) @as(u32, linux.MSG.NOSIGNAL) else 0);
}

test "socket flags map MSG_NBIO to MSG_DONTWAIT" {
    // Bun: MSG_DONTWAIT, MSG_NBIO and MSG_NOSIGNAL.
    try std.testing.expectEqual(@as(?u32, linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL), socketFlags(0xa0080, true));
    try std.testing.expectEqual(@as(?u32, linux.MSG.DONTWAIT), socketFlags(0x20000, false));
    try std.testing.expectEqual(@as(?u32, null), socketFlags(0x100, true));
}

pub fn finishSocketMessage(pid: linux.pid_t, scratch: usize, output: usize, message: DarwinSocketMessage, bindings: []const UnixBinding) bool {
    var flags: u32 = undefined;
    if (!readGuest(pid, scratch + @offsetOf(linux.msghdr, "flags"), std.mem.asBytes(&flags))) return false;
    const translated = flags & linux.MSG.OOB |
        (if (flags & linux.MSG.EOR != 0) @as(u32, 0x8) else 0) |
        (if (flags & linux.MSG.TRUNC != 0) @as(u32, 0x10) else 0) |
        (if (flags & linux.MSG.CTRUNC != 0) @as(u32, 0x20) else 0);
    var length: usize = 0;
    if (!readGuest(pid, scratch + @offsetOf(linux.msghdr, "controllen"), std.mem.asBytes(&length))) return false;
    var output_fields = [2]u32{ 0, translated };
    if (length >= linux_control_header) {
        var control: [socket_control.capacity]u8 = undefined;
        if (length > control.len or !readGuest(pid, scratch + socket_control_offset, control[0..length])) return false;
        var darwin: [max_guest_control]u8 = undefined;
        const converted = socket_control.toDarwinLayout(control[0..length], darwin[0..@min(message.control_len, darwin.len)]);
        if (converted.length != 0 and !writeGuest(pid, message.control, darwin[0..converted.length])) return false;
        output_fields[0] = @intCast(converted.length);
        if (converted.truncated) output_fields[1] |= 0x20; // Darwin MSG_CTRUNC
    }
    const address = std.math.add(usize, output, @offsetOf(DarwinSocketMessage, "control_len")) catch return false;
    if (!writeGuest(pid, address, std.mem.asBytes(&output_fields))) return false;
    if (message.name != 0) {
        var host_len: u32 = undefined;
        if (!readGuest(pid, scratch + @offsetOf(linux.msghdr, "namelen"), std.mem.asBytes(&host_len))) return false;
        const name_len = if (message.name_len != 0)
            copySocketAddress(pid, scratch + socket_message_address_offset, host_len, message.name, message.name_len, bindings) orelse return false
        else
            0;
        const name_length_address = std.math.add(usize, output, @offsetOf(DarwinSocketMessage, "name_len")) catch return false;
        if (!writeGuest(pid, name_length_address, std.mem.asBytes(&name_len))) return false;
    }
    return true;
}
