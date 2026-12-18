const std = @import("std");
const brackish = @import("brackish");
const linux = std.os.linux;
const palisade = @import("palisade");

/// Open audio after forking and before releasing the display socket gate.
pub fn startAudio(init: std.process.Init, workspace: []const u8, audio: *brackish.AudioOutput) ?linux.fd_t {
    const path = std.fs.path.join(init.arena.allocator(), &.{ workspace, brackish.AudioOutput.socket_name }) catch return null;
    const fd = brackish.AudioOutput.bind(path) catch return null;
    audio.init(init.io, init.environ_map, fd) catch {
        _ = linux.close(fd);
        std.Io.Dir.cwd().deleteFile(init.io, path) catch {};
        return null;
    };
    return fd;
}

pub fn stopAudio(audio: *brackish.AudioOutput, fd: linux.fd_t) void {
    audio.deinit();
    _ = linux.close(fd);
}

const workspace_marker = ".brackish-workspace";
const lock_exclusive_nonblocking = 2 | 4; // LOCK_EX | LOCK_NB

pub const Workspace = struct {
    path: [:0]const u8,
    lock: linux.fd_t,

    pub fn deinit(self: Workspace, init: std.process.Init) void {
        defer self.release();
        if (!removeWorkspace(init, self.path)) markWorkspace(self.lock) catch {};
    }

    pub fn release(self: Workspace) void {
        _ = linux.close(self.lock);
    }

    pub fn open(path: [:0]const u8) !Workspace {
        return .{ .path = path, .lock = try lockWorkspace(path) };
    }

    pub fn remove(self: Workspace, init: std.process.Init) !void {
        if (!removeWorkspace(init, self.path)) return error.WorkspaceRemovalFailed;
    }
};

pub fn createUserWorkspace(init: std.process.Init) !Workspace {
    const root = try @import("storage.zig").userOverlays(init);
    _ = try std.Io.Dir.cwd().createDirPathStatus(init.io, root, .fromMode(0o700));
    return createWorkspace(init, root);
}

pub fn createWorkspace(init: std.process.Init, runtime: []const u8) !Workspace {
    reapWorkspaces(init, runtime);
    var random: u64 = undefined;
    init.io.random(std.mem.asBytes(&random));
    const path = try std.fmt.allocPrintSentinel(init.arena.allocator(), "{s}/brackish-{x}", .{ runtime, random }, 0);
    try std.Io.Dir.createDirAbsolute(init.io, path, .fromMode(0o700));
    errdefer _ = removeWorkspace(init, path);
    const lock = try lockWorkspace(path);
    errdefer _ = linux.close(lock);
    try markWorkspace(lock);
    return .{ .path = path, .lock = lock };
}

fn markWorkspace(lock: linux.fd_t) !void {
    // Publish the marker only after acquiring the lease.
    const marker = linux.openat(lock, workspace_marker, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600);
    switch (linux.errno(marker)) {
        .SUCCESS => _ = linux.close(@intCast(marker)),
        .EXIST => {},
        else => return error.WorkspaceMarkerFailed,
    }
}

fn lockWorkspace(path: [:0]const u8) !linux.fd_t {
    const opened = linux.openat(linux.AT.FDCWD, path, .{ .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return error.WorkspaceOpenFailed;
    const fd: linux.fd_t = @intCast(opened);
    errdefer _ = linux.close(fd);
    if (linux.errno(linux.flock(fd, lock_exclusive_nonblocking)) != .SUCCESS)
        return error.WorkspaceLocked;
    return fd;
}

pub fn reapWorkspaces(init: std.process.Init, runtime: []const u8) void {
    const io = init.io;
    const root = std.Io.Dir.openDirAbsolute(io, runtime, .{ .iterate = true }) catch return;
    defer root.close(io);
    var entries = root.iterate();
    var path_buffer: [linux.PATH_MAX]u8 = undefined;
    while (entries.next(io) catch null) |entry| {
        const prefix = "brackish-";
        if (entry.kind != .directory or !std.mem.startsWith(u8, entry.name, prefix)) continue;
        const suffix = entry.name[prefix.len..];
        if (suffix.len == 0 or suffix.len > 16) continue;
        _ = std.fmt.parseInt(u64, suffix, 16) catch continue;
        const path = std.fmt.bufPrintSentinel(&path_buffer, "{s}/{s}", .{ runtime, entry.name }, 0) catch continue;
        const lock = lockWorkspace(path) catch continue;
        defer _ = linux.close(lock);
        var info: linux.Statx = undefined;
        if (linux.errno(linux.statx(lock, "", linux.AT.EMPTY_PATH, .{ .UID = true }, &info)) != .SUCCESS or
            !info.mask.UID or info.uid != linux.geteuid())
            continue;
        if (linux.errno(linux.statx(lock, workspace_marker, linux.AT.SYMLINK_NOFOLLOW, .{ .TYPE = true, .UID = true }, &info)) != .SUCCESS or
            !info.mask.TYPE or !info.mask.UID or info.uid != linux.geteuid() or info.mode & linux.S.IFMT != linux.S.IFREG)
            continue;
        if (!removeWorkspace(init, path)) markWorkspace(lock) catch {};
    }
}

fn removeWorkspace(init: std.process.Init, path: []const u8) bool {
    // OverlayFS leaves an empty mode-000 work directory behind.
    if (std.fs.path.join(init.arena.allocator(), &.{ path, "work", "work" })) |work| {
        std.Io.Dir.cwd().deleteDir(init.io, work) catch {};
    } else |_| {}
    const cwd = std.Io.Dir.cwd();
    cwd.deleteTree(init.io, path) catch |err| {
        makeWorkspaceDirectoriesWritable(init, path) catch {
            writeDiagnostic(init.io, "brackish: could not remove workspace {s}: {s}\n", .{ path, @errorName(err) });
            return false;
        };
        cwd.deleteTree(init.io, path) catch |retry_err| {
            writeDiagnostic(init.io, "brackish: could not remove workspace {s}: {s}\n", .{ path, @errorName(retry_err) });
            return false;
        };
    };
    return true;
}

pub fn makeWorkspaceDirectoriesWritable(init: std.process.Init, path: []const u8) !void {
    const io = init.io;
    const dir = try std.Io.Dir.openDirAbsolute(io, path, .{ .iterate = true, .follow_symlinks = false });
    defer dir.close(io);
    var walker = try dir.walkSelectively(std.heap.page_allocator);
    defer walker.deinit();
    while (try walker.next(io)) |entry| {
        if (entry.kind != .directory) continue;
        entry.dir.setFilePermissions(io, entry.basename, .fromMode(0o700), .{ .follow_symlinks = false }) catch continue;
        walker.enter(io, entry) catch continue;
    }
}

/// Where the forked instance runs: a cgroup directory to start in, the CPUs it may use and the shader cache to mount.
pub const Placement = struct {
    cgroup_dir: ?linux.fd_t = null,
    cpus: ?linux.cpu_set_t = null,
    shader_cache: ?brackish.shader_cache.Host = null,
};

pub const Child = struct {
    pid: linux.pid_t,
    startup_socket: ?linux.fd_t,

    /// Fork before initializing the desktop backend. The child waits for
    /// the socket path before mounting the guest root in its own namespace.
    pub fn start(init: std.process.Init, workspace: Workspace, args: []const [:0]const u8, with_wayland: bool, framebuffer_fd: ?linux.fd_t, present_fd: ?linux.fd_t, flip_queue: ?*brackish.Framebuffer.FlipQueue) !Child {
        return startClosing(init, workspace, args, with_wayland, framebuffer_fd, present_fd, flip_queue, &.{}, null, null, null, .{});
    }

    pub fn startClosing(init: std.process.Init, workspace: Workspace, args: []const [:0]const u8, with_wayland: bool, framebuffer_fd: ?linux.fd_t, present_fd: ?linux.fd_t, flip_queue: ?*brackish.Framebuffer.FlipQueue, close_in_child: []const linux.fd_t, child_signal_mask: ?*const linux.sigset_t, job_channel: ?linux.fd_t, console: ?linux.fd_t, placement: Placement) !Child {
        if (framebuffer_fd != null and !with_wayland) return error.GuestStartupChannelFailed;
        var sockets: [2]linux.fd_t = undefined;
        // A sequenced packet keeps the display path and geometry together and
        // allows the parent to attach GPU buffer descriptors after the fork.
        if (with_wayland and linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC, 0, &sockets)) != .SUCCESS)
            return error.GuestStartupChannelFailed;
        errdefer if (with_wayland) for (sockets) |fd| {
            _ = linux.close(fd);
        };
        const parent = linux.getpid();
        const result = if (placement.cgroup_dir) |dir| palisade.linux.cgroup.forkInto(dir) else linux.fork();
        if (linux.errno(result) != .SUCCESS) return error.GuestForkFailed;
        if (result == 0) {
            if (placement.cpus) |set| {
                linux.sched_setaffinity(0, &set) catch linux.exit(125);
            }
            for (close_in_child) |fd| _ = linux.close(fd);
            if (child_signal_mask) |mask| {
                if (linux.errno(linux.sigprocmask(linux.SIG.SETMASK, mask, null)) != .SUCCESS)
                    linux.exit(125);
            }
            if (console) |log| {
                if (linux.errno(linux.setsid()) != .SUCCESS or
                    linux.errno(linux.dup2(log, 1)) != .SUCCESS or
                    linux.errno(linux.dup2(log, 2)) != .SUCCESS)
                    linux.exit(125);
                if (log > 2) _ = linux.close(log);
                const opened = linux.openat(linux.AT.FDCWD, "/dev/null", .{ .CLOEXEC = true }, 0);
                if (linux.errno(opened) != .SUCCESS) linux.exit(125);
                const input: linux.fd_t = @intCast(opened);
                if (input != 0) {
                    if (linux.errno(linux.dup2(input, 0)) != .SUCCESS) linux.exit(125);
                    _ = linux.close(input);
                } else if (linux.errno(linux.fcntl(input, linux.F.SETFD, 0)) != .SUCCESS) linux.exit(125);
            }
            _ = linux.close(workspace.lock);
            if (with_wayland) _ = linux.close(sockets[1]);
            const parent_death_signal = linux.prctl(1, @backingInt(linux.SIG.KILL), 0, 0, 0); // PR_SET_PDEATHSIG
            if (linux.errno(parent_death_signal) != .SUCCESS or linux.getppid() != parent)
                linux.exit(125);
            childMain(init, workspace.path, args, if (with_wayland) sockets[0] else null, framebuffer_fd, present_fd, flip_queue, job_channel, placement.shader_cache);
        }
        if (with_wayland) _ = linux.close(sockets[0]);
        return .{ .pid = @intCast(result), .startup_socket = if (with_wayland) sockets[1] else null };
    }

    pub fn sendSocket(self: *Child, socket: []const u8, geometry: ?brackish.Framebuffer.Geometry, flip_buffers: ?brackish.Framebuffer.FlipBuffers) !void {
        const fd = self.startup_socket orelse return error.GuestStartupChannelFailed;
        if (socket.len == 0 or socket.len >= linux.PATH_MAX) return error.InvalidWaylandDisplayPath;
        if (flip_buffers) |pair| {
            const size = geometry orelse return error.InvalidFramebufferGeometry;
            if (size.width != pair.geometry.width or size.height != pair.geometry.height or pair.pitch == 0)
                return error.InvalidFramebufferGeometry;
        }
        defer _ = linux.close(fd);
        self.startup_socket = null;
        var packet: [startup_packet_size]u8 = undefined;
        var offset: usize = 0;
        if (geometry) |size| {
            std.mem.writeInt(u32, packet[0..4], size.width, .little);
            std.mem.writeInt(u32, packet[4..8], size.height, .little);
            std.mem.writeInt(u32, packet[8..12], if (flip_buffers) |pair| pair.pitch else 0, .little);
            offset = startup_geometry_size;
        }
        @memcpy(packet[offset..][0..socket.len], socket);
        const length = offset + socket.len;
        var message = std.mem.zeroes(linux.msghdr_const);
        const vector: std.posix.iovec_const = .{ .base = &packet, .len = length };
        message.iov = @ptrCast(&vector);
        message.iovlen = 1;
        var control: StartupDescriptors = undefined;
        if (flip_buffers) |pair| {
            control = .{ .fds = pair.descriptors };
            message.control = &control;
            message.controllen = @sizeOf(StartupDescriptors);
        }
        while (true) {
            const written = linux.sendmsg(fd, &message, linux.MSG.NOSIGNAL);
            switch (linux.errno(written)) {
                .SUCCESS => if (written == length) return,
                .INTR => continue,
                else => {},
            }
            return error.GuestStartupChannelFailed;
        }
    }

    pub fn wait(self: *Child, nonblocking: bool) !?u8 {
        var status: i32 = undefined;
        while (true) {
            const result = linux.waitpid(self.pid, &status, if (nonblocking) linux.W.NOHANG else 0);
            switch (linux.errno(result)) {
                .SUCCESS => if (result == 0) return null else break,
                .INTR => continue,
                else => return error.GuestWaitFailed,
            }
        }
        self.pid = 0;
        const raw: u32 = @bitCast(status);
        return if (linux.W.IFEXITED(raw)) linux.W.EXITSTATUS(raw) else 128 + @as(u8, @truncate(@backingInt(linux.W.TERMSIG(raw))));
    }

    pub fn deinit(self: *Child) void {
        if (self.startup_socket) |fd| _ = linux.close(fd);
        if (self.pid == 0) return;
        _ = linux.kill(self.pid, .KILL);
        _ = self.wait(false) catch null;
    }
};

const startup_geometry_size = 12;
const startup_packet_size = linux.PATH_MAX + startup_geometry_size;
const StartupDescriptors = extern struct {
    header: linux.cmsghdr = .{ .len = @sizeOf(StartupDescriptors), .level = linux.SOL.SOCKET, .type = 1 }, // SCM_RIGHTS
    fds: [2]linux.fd_t,
};

fn childMain(init: std.process.Init, workspace: [:0]const u8, args: []const [:0]const u8, startup_socket: ?linux.fd_t, framebuffer_fd: ?linux.fd_t, present_fd: ?linux.fd_t, flip_queue: ?*brackish.Framebuffer.FlipQueue, job_channel: ?linux.fd_t, shader_cache: ?brackish.shader_cache.Host) noreturn {
    var packet: [startup_packet_size]u8 = undefined;
    const offset: usize = if (framebuffer_fd != null) startup_geometry_size else 0;
    var flip_buffers: ?brackish.Framebuffer.FlipBuffers = null;
    const socket: ?[:0]const u8 = if (startup_socket) |fd|
        readStartupSocket(fd, &packet, offset, &flip_buffers) orelse linux.exit(125)
    else
        null;
    const framebuffer_session: ?brackish.Framebuffer.Session = if (framebuffer_fd) |fd| .{
        .fd = fd,
        .present_fd = present_fd,
        .flip_buffers = flip_buffers,
        .flip_queue = flip_queue,
        .geometry = .{
            .width = std.mem.readInt(u32, packet[0..4], .little),
            .height = std.mem.readInt(u32, packet[4..8], .little),
        },
    } else null;
    const path = if (args.len > 1) args[1] else "/bin/sh";
    var arena: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
    var threaded = std.Io.Threaded.init(std.heap.page_allocator, .{});
    const code = runOverlay(threaded.io(), arena.allocator(), workspace, args[0], path, args[@min(2, args.len)..], socket, init.environ_map, framebuffer_session, job_channel, shader_cache) catch |err| blk: {
        writeDiagnostic(threaded.io(), "brackish: {s}: {s}\n", .{ path, @errorName(err) });
        break :blk 1;
    };
    threaded.deinit();
    linux.exit(code);
}

pub fn writeDiagnostic(io: std.Io, comptime format: []const u8, args: anytype) void {
    var buffer: [linux.PATH_MAX + 256]u8 = undefined;
    const message = std.fmt.bufPrint(&buffer, format, args) catch return;
    std.Io.File.stderr().writeStreamingAll(io, message) catch {};
}

fn readStartupSocket(fd: linux.fd_t, packet: *[startup_packet_size]u8, offset: usize, flip_buffers: *?brackish.Framebuffer.FlipBuffers) ?[:0]const u8 {
    defer _ = linux.close(fd);
    var vector: std.posix.iovec = .{ .base = packet, .len = packet.len };
    var control: StartupDescriptors = undefined;
    var message = std.mem.zeroes(linux.msghdr);
    message.iov = @ptrCast(&vector);
    message.iovlen = 1;
    message.control = &control;
    message.controllen = @sizeOf(StartupDescriptors);
    while (true) {
        const count = linux.recvmsg(fd, &message, linux.MSG.CMSG_CLOEXEC);
        switch (linux.errno(count)) {
            .INTR => continue,
            .SUCCESS => {
                if (count <= offset or count - offset >= linux.PATH_MAX) return null;
                if (message.flags & (linux.MSG.TRUNC | linux.MSG.CTRUNC) != 0) return null;
                const pitch = if (offset != 0) std.mem.readInt(u32, packet[8..12], .little) else 0;
                if (pitch != 0) {
                    if (message.controllen != @sizeOf(StartupDescriptors) or
                        control.header.len != @sizeOf(StartupDescriptors) or
                        control.header.level != linux.SOL.SOCKET or control.header.type != 1)
                        return null;
                    flip_buffers.* = .{
                        .geometry = .{
                            .width = std.mem.readInt(u32, packet[0..4], .little),
                            .height = std.mem.readInt(u32, packet[4..8], .little),
                        },
                        .pitch = pitch,
                        .descriptors = control.fds,
                    };
                } else if (message.controllen != 0) return null;
                packet[count] = 0;
                return packet[offset..count :0];
            },
            else => return null,
        }
    }
}

pub fn sessionBusSocket(io: std.Io, env: *const std.process.Environ.Map, buffer: *[linux.PATH_MAX]u8) ?[:0]const u8 {
    if (env.get("DBUS_SESSION_BUS_ADDRESS")) |value| {
        var addresses = std.mem.splitScalar(u8, value, ';');
        while (addresses.next()) |address| {
            if (!std.mem.startsWith(u8, address, "unix:")) continue;
            var properties = std.mem.splitScalar(u8, address["unix:".len..], ',');
            while (properties.next()) |property| {
                if (!std.mem.startsWith(u8, property, "path=")) continue;
                const encoded = property["path=".len..];
                if (encoded.len >= buffer.len) continue;
                const decoded = std.Uri.percentDecodeBackwards(buffer[0..encoded.len], encoded);
                buffer[encoded.len] = 0;
                const socket = buffer[encoded.len - decoded.len .. encoded.len :0];
                if (isSocket(io, socket)) return socket;
            }
        }
        return null;
    }

    const runtime = env.get("XDG_RUNTIME_DIR") orelse return null;
    const socket = std.fmt.bufPrintSentinel(buffer, "{s}/bus", .{runtime}, 0) catch return null;
    return if (isSocket(io, socket)) socket else null;
}

fn isSocket(io: std.Io, path: []const u8) bool {
    if (!std.fs.path.isAbsolute(path) or std.mem.indexOfScalar(u8, path, 0) != null) return false;
    const stat = std.Io.Dir.cwd().statFile(io, path, .{}) catch return false;
    return stat.kind == .unix_domain_socket;
}

fn runOverlay(io: std.Io, allocator: std.mem.Allocator, workspace: [:0]const u8, root: [:0]const u8, path: [:0]const u8, args: []const [:0]const u8, socket: ?[:0]const u8, env: *const std.process.Environ.Map, framebuffer_session: ?brackish.Framebuffer.Session, job_channel: ?linux.fd_t, shader_cache: ?brackish.shader_cache.Host) !u8 {
    const account = try brackish.Account.fromEnvironment(allocator, env);
    if (account) |user| try user.stage(io, allocator, root, workspace);
    var environment = if (socket) |name|
        try brackish.Environment.openOverlayWithWayland(io, allocator, root, workspace, name)
    else
        try brackish.Environment.openOverlay(io, allocator, root, workspace);
    defer environment.deinit();
    if (job_channel != null) {
        const input = try brackish.DesktopInput.init(io, workspace, allocator);
        defer input.deinit();
        try brackish.DesktopInput.mountDevices(environment.root.handle, workspace);
    } else if (framebuffer_session != null) {
        try brackish.DesktopInput.mountDevices(environment.root.handle, workspace);
    }
    var bus_path: [linux.PATH_MAX]u8 = undefined;
    const host_bus = sessionBusSocket(io, env, &bus_path);
    if (host_bus) |bus| try environment.mountSessionBus(bus);
    const audio = try std.fmt.allocPrintSentinel(allocator, "{s}/{s}", .{ workspace, brackish.AudioOutput.socket_name }, 0);
    if (isSocket(io, audio)) try environment.mountAudio(audio);
    if (account) |user| try user.mountHome(environment.root.handle);
    if (shader_cache) |cache| {
        const outcome = brackish.shader_cache.mount(environment.root.handle, cache) catch |err| outcome: {
            writeDiagnostic(io, "brackish: no shared shader cache: {s}\n", .{@errorName(err)});
            break :outcome .no_compiler;
        };
        if (outcome == .mounted_read_only)
            writeDiagnostic(io, "brackish: the shared shader cache is read-only, another instance writes it\n", .{});
        _ = linux.close(cache.fd);
    }
    // A launchd session starts its own resolver from its job configuration.
    const resolver = if (std.mem.eql(u8, path, resolver_path) or std.mem.eql(u8, path, "/sbin/launchd"))
        null
    else
        Resolver.start(&environment);
    defer if (resolver) |daemon| daemon.deinit();
    var executable = try brackish.Executable.open(&environment, path);
    defer executable.deinit();
    executable.dedicated_tracer = true;
    executable.job_channel = job_channel;
    if (host_bus) |bus| executable.configureHostKeychain(io, bus, root) catch {};
    executable.framebuffer_session = framebuffer_session;
    if (account) |user| {
        executable.account_environment = .{
            try std.fmt.allocPrintSentinel(allocator, "HOME={s}", .{user.guest_home}, 0),
            try std.fmt.allocPrintSentinel(allocator, "USER={s}", .{user.login}, 0),
            try std.fmt.allocPrintSentinel(allocator, "LOGNAME={s}", .{user.login}, 0),
        };
    }
    if (socket != null) return executable.runWithMountedWayland(args);
    return runDirect(&executable, args, env);
}

const resolver_path = "/usr/sbin/mdnsd";
const resolver_socket = "/var/run/mDNSResponder";

const Resolver = struct {
    process: linux.pid_t,
    handle: linux.fd_t,
    guest: ?linux.fd_t = null,

    fn start(environment: *const brackish.Environment) ?Resolver {
        if (environment.pathType(resolver_path) != linux.S.IFREG or
            environment.pathType(resolver_socket) == linux.S.IFSOCK) return null;
        var ready_pipe: [2]linux.fd_t = undefined;
        if (linux.errno(linux.pipe2(&ready_pipe, .{ .CLOEXEC = true, .NONBLOCK = true })) != .SUCCESS) return null;
        const parent = linux.getpid();
        const forked = linux.fork();
        if (linux.errno(forked) != .SUCCESS) {
            _ = linux.close(ready_pipe[0]);
            _ = linux.close(ready_pipe[1]);
            return null;
        }
        if (forked == 0) {
            _ = linux.close(ready_pipe[0]);
            const death_signal = linux.prctl(1, @backingInt(linux.SIG.KILL), 0, 0, 0); // PR_SET_PDEATHSIG
            if (linux.errno(death_signal) != .SUCCESS or linux.getppid() != parent) linux.exit(125);
            if (linux.errno(linux.setsid()) != .SUCCESS) linux.exit(125);
            const null_fd = linux.openat(linux.AT.FDCWD, "/dev/null", .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
            if (linux.errno(null_fd) != .SUCCESS) linux.exit(125);
            for (0..3) |index| {
                if (null_fd == index) continue;
                if (linux.errno(linux.dup3(@intCast(null_fd), @intCast(index), 0)) != .SUCCESS) linux.exit(125);
            }
            if (null_fd >= 3) _ = linux.close(@intCast(null_fd));
            var executable = brackish.Executable.open(environment, resolver_path) catch linux.exit(125);
            // Session services belong to the application's Mach namespace.
            executable.start_services = false;
            executable.startup_pid_pipe = ready_pipe[1];
            linux.exit(executable.run(&.{"-debug"}) catch 125);
        }
        _ = linux.close(ready_pipe[1]);
        defer _ = linux.close(ready_pipe[0]);
        const pid: linux.pid_t = @intCast(forked);
        const opened = linux.pidfd_open(pid, 0);
        if (linux.errno(opened) != .SUCCESS) {
            _ = linux.kill(pid, .KILL);
            reapResolver(pid);
            return null;
        }
        var resolver: Resolver = .{ .process = pid, .handle = @intCast(opened) };
        var ready: linux.pollfd = .{ .fd = resolver.handle, .events = linux.POLL.IN, .revents = 0 };
        for (0..40) |_| {
            if (resolver.guest == null) {
                var guest_pid: linux.pid_t = undefined;
                if (linux.read(ready_pipe[0], @ptrCast(&guest_pid), @sizeOf(linux.pid_t)) == @sizeOf(linux.pid_t)) {
                    const guest_handle = linux.pidfd_open(guest_pid, 0);
                    if (linux.errno(guest_handle) != .SUCCESS) break;
                    resolver.guest = @intCast(guest_handle);
                }
            }
            if (resolver.guest != null and environment.pathType(resolver_socket) == linux.S.IFSOCK) return resolver;
            if (linux.poll(@ptrCast(&ready), 1, 10) != 0) break;
        }
        resolver.deinit();
        return null;
    }

    fn deinit(self: Resolver) void {
        if (self.guest) |guest| {
            _ = linux.pidfd_send_signal(guest, .KILL, null, 0);
            _ = linux.close(guest);
            var done = [_]linux.pollfd{.{ .fd = self.handle, .events = linux.POLL.IN, .revents = 0 }};
            if (linux.poll(&done, 1, 500) != 1) _ = linux.pidfd_send_signal(self.handle, .KILL, null, 0);
        } else {
            _ = linux.pidfd_send_signal(self.handle, .KILL, null, 0);
        }
        reapResolver(self.process);
        _ = linux.close(self.handle);
    }
};

fn reapResolver(pid: linux.pid_t) void {
    var status: i32 = undefined;
    while (linux.errno(linux.waitpid(pid, &status, 0)) == .INTR) {}
}

pub fn runDirect(executable: *brackish.Executable, args: []const [:0]const u8, env: *const std.process.Environ.Map) !u8 {
    const inherited = env.get("BRACKISH_WAYLAND_FD");
    const display = env.get("BRACKISH_WAYLAND_DISPLAY");
    if (inherited != null and display != null) return error.ConflictingWaylandOptions;
    if (display) |socket| return executable.runWithWaylandDisplay(args, socket);
    if (inherited) |value| {
        const fd = std.fmt.parseInt(linux.fd_t, value, 10) catch return error.InvalidWaylandSocket;
        return executable.runWithWaylandSocket(args, fd);
    }
    return executable.run(args);
}
