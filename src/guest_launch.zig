const std = @import("std");
const brackish = @import("brackish");
const linux = std.os.linux;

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

pub fn createWorkspace(init: std.process.Init, runtime: []const u8) ![:0]const u8 {
    var random: u64 = undefined;
    init.io.random(std.mem.asBytes(&random));
    const path = try std.fmt.allocPrintSentinel(init.arena.allocator(), "{s}/brackish-{x}", .{ runtime, random }, 0);
    try std.Io.Dir.createDirAbsolute(init.io, path, .fromMode(0o700));
    return path;
}

pub fn removeWorkspace(init: std.process.Init, path: []const u8) void {
    // OverlayFS leaves an empty mode-000 work directory behind.
    if (std.fs.path.join(init.arena.allocator(), &.{ path, "work", "work" })) |work| {
        std.Io.Dir.cwd().deleteDir(init.io, work) catch {};
    } else |_| {}
    std.Io.Dir.cwd().deleteTree(init.io, path) catch {};
}

pub const Child = struct {
    pid: linux.pid_t,
    socket_pipe: ?linux.fd_t,

    /// Fork before initializing the desktop backend. The child waits for
    /// the socket path before mounting the guest root in its own namespace.
    pub fn start(init: std.process.Init, workspace: [:0]const u8, args: []const [:0]const u8, with_wayland: bool, framebuffer_fd: ?linux.fd_t, present_fd: ?linux.fd_t) !Child {
        var pipe: [2]linux.fd_t = undefined;
        if (with_wayland and linux.errno(linux.pipe2(&pipe, .{ .CLOEXEC = true })) != .SUCCESS)
            return error.GuestPipeFailed;
        errdefer if (with_wayland) for (pipe) |fd| {
            _ = linux.close(fd);
        };
        const parent = linux.getpid();
        const result = linux.fork();
        if (linux.errno(result) != .SUCCESS) return error.GuestForkFailed;
        if (result == 0) {
            if (with_wayland) _ = linux.close(pipe[1]);
            const parent_death_signal = linux.prctl(1, @backingInt(linux.SIG.KILL), 0, 0, 0); // PR_SET_PDEATHSIG
            if (linux.errno(parent_death_signal) != .SUCCESS or linux.getppid() != parent)
                linux.exit(125);
            childMain(init, workspace, args, if (with_wayland) pipe[0] else null, framebuffer_fd, present_fd);
        }
        if (with_wayland) _ = linux.close(pipe[0]);
        return .{ .pid = @intCast(result), .socket_pipe = if (with_wayland) pipe[1] else null };
    }

    pub fn sendSocket(self: *Child, socket: []const u8, geometry: ?brackish.Framebuffer.Geometry) !void {
        const fd = self.socket_pipe orelse return error.GuestPipeFailed;
        if (socket.len == 0 or socket.len >= linux.PATH_MAX) return error.InvalidWaylandDisplayPath;
        defer _ = linux.close(fd);
        self.socket_pipe = null;
        if (geometry) |size| {
            const dimensions = [2]u32{ size.width, size.height };
            try writePipe(fd, std.mem.asBytes(&dimensions));
        }
        try writePipe(fd, socket);
    }

    fn writePipe(fd: linux.fd_t, data: []const u8) !void {
        var remaining = data;
        while (remaining.len != 0) {
            const written = linux.write(fd, remaining.ptr, remaining.len);
            switch (linux.errno(written)) {
                .SUCCESS => remaining = remaining[written..],
                .INTR => continue,
                else => return error.GuestPipeFailed,
            }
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
        if (self.socket_pipe) |fd| _ = linux.close(fd);
        if (self.pid == 0) return;
        _ = linux.kill(self.pid, .KILL);
        _ = self.wait(false) catch null;
    }
};

fn childMain(init: std.process.Init, workspace: [:0]const u8, args: []const [:0]const u8, socket_pipe: ?linux.fd_t, framebuffer_fd: ?linux.fd_t, present_fd: ?linux.fd_t) noreturn {
    const framebuffer_session: ?brackish.Framebuffer.Session = if (framebuffer_fd) |fd| .{
        .fd = fd,
        .present_fd = present_fd,
        .geometry = readGeometry(socket_pipe orelse linux.exit(125)) orelse linux.exit(125),
    } else null;
    var socket_buf: [linux.PATH_MAX]u8 = undefined;
    const socket = if (socket_pipe) |fd| readSocket(fd, &socket_buf) else null;
    if (socket_pipe != null and socket == null) linux.exit(125);
    const path = if (args.len > 1) args[1] else "/bin/sh";
    var arena: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
    var threaded = std.Io.Threaded.init(std.heap.page_allocator, .{});
    const code = runOverlay(threaded.io(), arena.allocator(), workspace, args[0], path, args[@min(2, args.len)..], socket, init.environ_map, framebuffer_session) catch |err| blk: {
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

fn readGeometry(fd: linux.fd_t) ?brackish.Framebuffer.Geometry {
    var dimensions: [2]u32 = undefined;
    var remaining: []u8 = std.mem.asBytes(&dimensions);
    while (remaining.len != 0) {
        const count = linux.read(fd, remaining.ptr, remaining.len);
        switch (linux.errno(count)) {
            .INTR => continue,
            .SUCCESS => if (count == 0) return null,
            else => return null,
        }
        remaining = remaining[count..];
    }
    return .{ .width = dimensions[0], .height = dimensions[1] };
}

fn readSocket(fd: linux.fd_t, buf: *[linux.PATH_MAX]u8) ?[:0]const u8 {
    defer _ = linux.close(fd);
    var used: usize = 0;
    while (used < buf.len - 1) {
        const count = linux.read(fd, buf[used..].ptr, buf.len - 1 - used);
        switch (linux.errno(count)) {
            .INTR => continue,
            .SUCCESS => if (count == 0) break,
            else => return null,
        }
        used += count;
    }
    if (used == 0) return null;
    buf[used] = 0;
    return buf[0..used :0];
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

fn runOverlay(io: std.Io, allocator: std.mem.Allocator, workspace: [:0]const u8, root: [:0]const u8, path: [:0]const u8, args: []const [:0]const u8, socket: ?[:0]const u8, env: *const std.process.Environ.Map, framebuffer_session: ?brackish.Framebuffer.Session) !u8 {
    const account = try brackish.Account.fromEnvironment(allocator, env);
    if (account) |user| try user.stage(io, allocator, root, workspace);
    var environment = if (socket) |name|
        try brackish.Environment.openOverlayWithWayland(io, allocator, root, workspace, name)
    else
        try brackish.Environment.openOverlay(io, allocator, root, workspace);
    defer environment.deinit();
    if (framebuffer_session != null) try brackish.DesktopInput.mountDevices(environment.root.handle, workspace);
    var bus_path: [linux.PATH_MAX]u8 = undefined;
    const host_bus = sessionBusSocket(io, env, &bus_path);
    if (host_bus) |bus| try environment.mountSessionBus(bus);
    const audio = try std.fmt.allocPrintSentinel(allocator, "{s}/{s}", .{ workspace, brackish.AudioOutput.socket_name }, 0);
    if (isSocket(io, audio)) try environment.mountAudio(audio);
    if (account) |user| try user.mountHome(environment.root.handle);
    // A launchd session starts its own resolver from its job configuration.
    const resolver = if (std.mem.eql(u8, path, resolver_path) or std.mem.eql(u8, path, "/sbin/launchd"))
        null
    else
        Resolver.start(&environment);
    defer if (resolver) |daemon| daemon.deinit();
    var executable = try brackish.Executable.open(&environment, path);
    defer executable.deinit();
    executable.dedicated_tracer = true;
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
