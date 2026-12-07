//! A mapped Darwin executable and its dynamic linker.

const std = @import("std");
const linux = std.os.linux;
const macho = std.macho;
const loader = @import("macho.zig");
const startup = @import("startup.zig");
const overlay = @import("overlay.zig");
const trace = @import("trace.zig");
const Environment = @import("Environment.zig");
const sandbox_profile = @import("sandbox_profile.zig");
const Executable = @This();
const pixbuf_cache = "lib/gdk-pixbuf-2.0/2.10.0/loaders.cache";
const LaunchEnvironment = struct {
    entries: [startup.default_environment.len + 9][:0]const u8 = undefined,
    runtime: [64]u8 = undefined,
    zdotdir: [64]u8 = undefined,
    session_bus: [96]u8 = undefined,
};
pub const Exit = trace.Exit;

allocator: std.mem.Allocator,
path: [:0]const u8,
identity: [32]u8,
image: loader.Image,
dylinker: ?loader.Image,
entry: usize,
root_fd: linux.fd_t,
has_runtime_dir: bool,
private_ipc: bool = false,
has_session_bus: bool = false,
keychain_host: ?@import("SecretService.zig").Host = null,
has_audio: bool = false,
start_services: bool = true,
/// Start mdnsd with the other services. Darwin resolves host names only
/// through mdnsd, thus a session without launchd needs it for DNS.
start_resolver: bool = false,
framebuffer_session: ?@import("Framebuffer.zig").Session = null,
/// Enable SIGCHLD wakeups in a process dedicated to tracing the guest.
dedicated_tracer: bool = false,
startup_pid_pipe: ?linux.fd_t = null,
job_channel: ?linux.fd_t = null,
exec_policy_mask: u8 = 0,
exec_mach_wire: []const u8 = "",
exec_profile_wire: []const u8 = "",
account_environment: ?[3][:0]const u8 = null,
script_arguments: std.ArrayList([:0]const u8) = .empty,

/// Load a program and its dylinker from the same guest root. The returned
/// executable owns both mappings and its guest path.
pub fn open(environment: *const Environment, path: [:0]const u8) !Executable {
    return openDepth(environment, path, 0, null);
}

pub fn openForExec(environment: *const Environment, path: [:0]const u8, profile_wire: []const u8) !Executable {
    if (profile_wire.len == 0) return open(environment, path);
    var storage: [sandbox_profile.ExecProfile.max_bytes]u8 = undefined;
    const profile = try sandbox_profile.Profile.parse(try sandbox_profile.ExecProfile.decode(profile_wire, &storage));
    return openDepth(environment, path, 0, if (profile.hasFilteredRules(sandbox_profile.process_exec)) profile else null);
}

fn openDepth(environment: *const Environment, path: [:0]const u8, depth: usize, policy: ?sandbox_profile.Profile) !Executable {
    const allocator = environment.allocator;
    const bytes = try environment.readExecutableWithPolicy(path, policy);
    defer allocator.free(bytes);
    const Sha256 = std.crypto.hash.sha2.Sha256;
    const identity: [Sha256.digest_length]u8 = @import("ArmSha256.zig").hashAny(bytes);
    if (std.mem.startsWith(u8, bytes, "#!")) {
        if (depth == 4) return error.GuestInterpreterLoop;
        const end = std.mem.indexOfScalar(u8, bytes, '\n') orelse bytes.len;
        if (end >= linux.PATH_MAX) return error.InvalidGuestInterpreter;
        const directive = std.mem.trim(u8, bytes[2..end], " \t");
        if (directive.len == 0 or directive[0] != '/' or std.mem.indexOfScalar(u8, directive, 0) != null)
            return error.InvalidGuestInterpreter;
        const split = std.mem.indexOfAny(u8, directive, " \t") orelse directive.len;
        const interpreter = try allocator.dupeSentinel(u8, directive[0..split], 0);
        defer allocator.free(interpreter);
        const option = std.mem.trim(u8, directive[split..], " \t");

        var executable = try openDepth(environment, interpreter, depth + 1, policy);
        errdefer executable.deinit();
        var script_identity = Sha256.init(.{});
        script_identity.update(&identity);
        script_identity.update(&executable.identity);
        script_identity.final(&executable.identity);
        try executable.script_arguments.ensureUnusedCapacity(allocator, 2);
        if (option.len != 0)
            executable.script_arguments.appendAssumeCapacity(try allocator.dupeSentinel(u8, option, 0));
        executable.script_arguments.appendAssumeCapacity(try allocator.dupeSentinel(u8, path, 0));
        return executable;
    }
    const image = try loader.load(allocator, bytes, macho.MH_EXECUTE);
    errdefer image.deinit();

    // A static program has its own entry point and no dylinker.
    const dylinker = if (image.dylinker_path) |dylinker_path| try openDylinker(environment, dylinker_path) else null;
    errdefer if (dylinker) |loaded| loaded.deinit();
    const entry = if (dylinker) |loaded|
        loaded.entry orelse return error.MissingDylinkerEntryPoint
    else
        image.entry orelse return error.MissingDylinker;
    // Keep the retained root outside the range shells typically use for
    // redirections and process substitution.
    const high_fd = linux.fcntl(environment.root.handle, linux.F.DUPFD_CLOEXEC, 256);
    const fd = switch (linux.errno(high_fd)) {
        .INVAL, .MFILE => linux.fcntl(environment.root.handle, linux.F.DUPFD_CLOEXEC, 3),
        else => high_fd,
    };
    if (linux.errno(fd) != .SUCCESS) return error.GuestRootDuplicateFailed;
    errdefer _ = linux.close(@intCast(fd));
    return .{
        .root_fd = @intCast(fd),
        .allocator = allocator,
        .path = try allocator.dupeSentinel(u8, path, 0),
        .identity = identity,
        .image = image,
        .dylinker = dylinker,
        .entry = entry,
        .has_runtime_dir = environment.has_runtime_dir,
        .private_ipc = environment.private_ipc,
        .has_session_bus = environment.has_session_bus,
        .has_audio = environment.has_audio,
    };
}

fn openDylinker(environment: *const Environment, path: [:0]const u8) !loader.Image {
    const bytes = environment.readExecutable(path) catch |err| switch (err) {
        error.GuestExecutableNotFound => return error.GuestDylinkerNotFound,
        else => return err,
    };
    defer environment.allocator.free(bytes);
    return loader.load(environment.allocator, bytes, macho.MH_DYLINKER);
}

pub fn deinit(self: Executable) void {
    var script_arguments = self.script_arguments;
    for (script_arguments.items) |argument| self.allocator.free(argument);
    script_arguments.deinit(self.allocator);
    if (self.root_fd >= 0) _ = linux.close(self.root_fd);
    if (self.dylinker) |dylinker| dylinker.deinit();
    self.image.deinit();
    self.allocator.free(self.path);
}

pub fn configureHostKeychain(self: *Executable, io: std.Io, socket: []const u8, guest_root: []const u8) !void {
    self.keychain_host = try .init(io, socket, guest_root);
}

/// Create a fresh guest stack and run the mapped images in a traced child.
pub fn run(self: *const Executable, arguments: []const [:0]const u8) !u8 {
    return self.runInSession(arguments, linux.getpid(), "/");
}

pub fn runInSession(self: *const Executable, arguments: []const [:0]const u8, session: linux.pid_t, cwd: []const u8) !u8 {
    return (try self.runConfigured(null, arguments, session, cwd, null, null, false)).code();
}

/// Recreate a Darwin environment supplied by a guest execve call.
pub fn runInSessionWithEnvironment(self: *const Executable, arguments: []const [:0]const u8, session: linux.pid_t, cwd: []const u8, environment: []const [:0]const u8) !u8 {
    return (try self.runConfigured(null, arguments, session, cwd, environment, null, false)).code();
}

/// Restore the argument and environment vectors supplied by the guest.
pub fn runInSessionWithArgv(self: *const Executable, argv: []const [:0]const u8, session: linux.pid_t, cwd: []const u8, environment: []const [:0]const u8) !u8 {
    return (try self.runInSessionWithArgvStatus(argv, session, cwd, environment)).code();
}

pub fn runInSessionWithArgvStatus(self: *const Executable, argv: []const [:0]const u8, session: linux.pid_t, cwd: []const u8, environment: []const [:0]const u8) !Exit {
    if (argv.len == 0) return self.runConfigured(null, argv, session, cwd, environment, null, false);
    return self.runConfigured(argv[0], argv[1..], session, cwd, environment, null, false);
}

/// Complete the native loader handoff while its parent still traces this task.
pub fn enterExistingTrace(self: *Executable, argv: []const [:0]const u8, cwd: [:0]const u8, environment: []const [:0]const u8) !u8 {
    const stack = try self.prepareStack(if (argv.len != 0) argv[0] else null, argv[@min(argv.len, 1)..], environment, null);
    defer stack.deinit();
    try @import("commpage.zig").install(@import("cpu.zig").Topology.detect(), null);
    if (!trace.resetCaughtHostSignals() or !@import("ExecHandoff.zig").configureGuestPointerAuthentication())
        return error.GuestStartupFailed;
    _ = linux.close(self.root_fd);
    self.root_fd = -1;
    @import("process.zig").markGuest(self.path);
    _ = linux.prctl(@import("ExecHandoff.zig").enter, self.entry, stack.pointer, @intFromPtr(cwd.ptr), @intFromPtr(&self.identity));
    return error.GuestExecHandoffFailed;
}

/// Give the initial guest a connected Wayland stream inherited from the caller.
pub fn runWithWaylandSocket(self: *const Executable, arguments: []const [:0]const u8, fd: linux.fd_t) !u8 {
    if (fd < 3) return error.InvalidWaylandSocket;
    var socket_type: u32 = 0;
    var type_len: linux.socklen_t = @sizeOf(u32);
    if (linux.errno(linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.TYPE, std.mem.asBytes(&socket_type), &type_len)) != .SUCCESS or
        socket_type != linux.SOCK.STREAM) return error.InvalidWaylandSocket;
    var peer: linux.sockaddr.storage = undefined;
    var peer_len: linux.socklen_t = @sizeOf(linux.sockaddr.storage);
    if (linux.errno(linux.getpeername(fd, @ptrCast(&peer), &peer_len)) != .SUCCESS or
        peer_len < @sizeOf(linux.sa_family_t) or peer.family != linux.AF.UNIX) return error.InvalidWaylandSocket;
    return (try self.runConfigured(null, arguments, linux.getpid(), "/", null, fd, false)).code();
}

/// Set WAYLAND_DISPLAY for a socket mounted through openOverlayWithWayland.
pub fn runWithMountedWayland(self: *const Executable, arguments: []const [:0]const u8) !u8 {
    var buffer: LaunchEnvironment = .{};
    return self.runInSessionWithEnvironment(arguments, linux.getpid(), "/", try self.defaultEnvironment(&buffer, true));
}

fn defaultEnvironment(self: *const Executable, buffer: *LaunchEnvironment, mounted: bool) ![]const [:0]const u8 {
    var count: usize = 0;
    for (startup.default_environment) |entry| {
        if (self.account_environment != null and std.mem.startsWith(u8, entry, "HOME=")) continue;
        buffer.entries[count] = entry;
        count += 1;
    }
    if (self.account_environment) |account| {
        buffer.entries[count..][0..account.len].* = account;
        count += account.len;
    }
    if (self.has_runtime_dir) {
        const uid = linux.geteuid();
        buffer.entries[count] = try std.fmt.bufPrintSentinel(&buffer.runtime, "XDG_RUNTIME_DIR=" ++ overlay.guest_runtime_parent ++ "/{d}", .{uid}, 0);
        buffer.entries[count + 1] = try std.fmt.bufPrintSentinel(&buffer.zdotdir, "ZDOTDIR=" ++ overlay.guest_runtime_parent ++ "/{d}/zsh", .{uid}, 0);
        count += 2;
    }
    if (self.has_session_bus) {
        buffer.entries[count] = try std.fmt.bufPrintSentinel(
            &buffer.session_bus,
            "DBUS_SESSION_BUS_ADDRESS=unix:path=" ++ overlay.guest_runtime_parent ++ "/{d}/" ++ overlay.guest_dbus_name,
            .{linux.geteuid()},
            0,
        );
        count += 1;
    }
    if (mounted) {
        buffer.entries[count] = "WAYLAND_DISPLAY=" ++ overlay.guest_wayland_name;
        count += 1;
    }
    if (linux.errno(linux.faccessat(self.root_fd, "usr/share/locale/UTF-8/LC_CTYPE", 4, 0)) == .SUCCESS) {
        buffer.entries[count] = "LC_CTYPE=UTF-8";
        count += 1;
    }
    // The installed cache lists guest paths, while GdkPixbuf's compiled
    // default cache path can point into the package's build prefix.
    if (linux.errno(linux.faccessat(self.root_fd, pixbuf_cache, 4, 0)) == .SUCCESS) {
        buffer.entries[count] = "GDK_PIXBUF_MODULE_FILE=/" ++ pixbuf_cache;
        count += 1;
    }
    return buffer.entries[0..count];
}

/// Connect the initial guest to an explicitly selected host compositor.
pub fn runWithWaylandDisplay(self: *const Executable, arguments: []const [:0]const u8, path: []const u8) !u8 {
    var address: linux.sockaddr.un = .{ .path = @splat(0) };
    if (path.len == 0 or path[0] != '/' or path.len >= address.path.len or std.mem.indexOfScalar(u8, path, 0) != null)
        return error.InvalidWaylandDisplayPath;
    @memcpy(address.path[0..path.len], path);
    const opened = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(opened) != .SUCCESS) return error.WaylandSocketOpenFailed;
    const fd: linux.fd_t = @intCast(opened);
    const len: linux.socklen_t = @intCast(@offsetOf(linux.sockaddr.un, "path") + path.len + 1);
    switch (linux.errno(linux.connect(fd, &address, len))) {
        .SUCCESS => {},
        else => |err| {
            _ = linux.close(fd);
            return switch (err) {
                .NOENT => error.WaylandDisplayNotFound,
                .ACCES, .PERM => error.WaylandDisplayAccessDenied,
                .CONNREFUSED => error.WaylandDisplayConnectionRefused,
                else => error.WaylandDisplayConnectFailed,
            };
        },
    }
    if (fd >= 3) return (try self.runConfigured(null, arguments, linux.getpid(), "/", null, fd, true)).code();
    const duplicate = linux.fcntl(fd, linux.F.DUPFD_CLOEXEC, 3);
    _ = linux.close(fd);
    if (linux.errno(duplicate) != .SUCCESS) return error.WaylandSocketOpenFailed;
    return (try self.runConfigured(null, arguments, linux.getpid(), "/", null, @intCast(duplicate), true)).code();
}

fn runConfigured(self: *const Executable, argv0: ?[:0]const u8, arguments: []const [:0]const u8, session: linux.pid_t, cwd: []const u8, environment: ?[]const [:0]const u8, wayland_socket: ?linux.fd_t, owned: bool) !Exit {
    var owned_socket = if (owned) wayland_socket else null;
    defer if (owned_socket) |fd| {
        _ = linux.close(fd);
    };
    const stack = try self.prepareStack(argv0, arguments, environment, wayland_socket);
    defer stack.deinit();
    return trace.run(self.entry, stack.pointer, self.root_fd, session, self.path, self.identity, cwd, wayland_socket, &owned_socket, self.startup_pid_pipe, self.exec_policy_mask, self.exec_mach_wire, self.exec_profile_wire, self.has_audio, self.start_services, self.start_resolver, self.dedicated_tracer, self.framebuffer_session, self.private_ipc, self.keychain_host, self.job_channel);
}

fn prepareStack(self: *const Executable, argv0: ?[:0]const u8, arguments: []const [:0]const u8, environment: ?[]const [:0]const u8, wayland_socket: ?linux.fd_t) !startup.Stack {
    var buffer: LaunchEnvironment = .{};
    const script_args = self.script_arguments.items;
    const combined = if (script_args.len != 0) try std.mem.concat(self.allocator, [:0]const u8, &.{ script_args, arguments }) else null;
    defer if (combined) |items| self.allocator.free(items);
    return startup.Stack.init(if (self.dylinker != null) self.image.header_address else null, self.path, if (combined != null) self.path else argv0 orelse self.path, combined orelse arguments, environment orelse try self.defaultEnvironment(&buffer, false), wayland_socket);
}
