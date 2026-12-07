//! An open Darwin guest root and the I/O context used to load its executables.

const std = @import("std");
const linux = std.os.linux;
const filesystem = @import("filesystem.zig");
const sandbox_profile = @import("sandbox_profile.zig");
const overlay = @import("overlay.zig");
const Executable = @import("Executable.zig");
const Environment = @This();

io: std.Io,
allocator: std.mem.Allocator,
root: std.Io.Dir,
has_runtime_dir: bool = false,
private_ipc: bool = false,
has_session_bus: bool = false,
has_audio: bool = false,

/// Open a guest root for reuse across executable loads.
pub fn open(io: std.Io, allocator: std.mem.Allocator, root_path: []const u8) !Environment {
    return .{ .io = io, .allocator = allocator, .root = try std.Io.Dir.cwd().openDir(io, root_path, .{}) };
}

/// Open a writable root in a private Linux namespace before starting host threads.
pub fn openOverlay(io: std.Io, allocator: std.mem.Allocator, root_path: [:0]const u8, workspace: [:0]const u8) !Environment {
    try stageResolver(io, allocator, root_path, workspace);
    try stageShellFunctions(io, allocator, root_path, workspace);
    var buffer: [linux.PATH_MAX]u8 = undefined;
    var environment = try open(io, allocator, try overlay.mount(root_path, workspace, true, &buffer));
    environment.has_runtime_dir = true;
    environment.private_ipc = true;
    overlay.mountAvailableRenderNodes(environment.root.handle);
    overlay.mountAvailableNvidiaNodes(environment.root.handle);
    return environment;
}

/// Use the private root without the desktop's shared store and devices.
pub fn openBuildOverlay(io: std.Io, allocator: std.mem.Allocator, root_path: [:0]const u8, workspace: [:0]const u8) !Environment {
    // Fixed-output derivations download their sources, thus they need the
    // host DNS servers.
    try stageResolver(io, allocator, root_path, workspace);
    var buffer: [linux.PATH_MAX]u8 = undefined;
    var environment = try open(io, allocator, try overlay.mount(root_path, workspace, false, &buffer));
    environment.private_ipc = true;
    return environment;
}

pub fn bindBuildDirectory(self: *const Environment, source: [:0]const u8, path: [:0]const u8, recursive: bool) !void {
    const how: filesystem.OpenHow = .init(.{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true });
    const target = how.open(self.root.handle, path);
    if (linux.errno(target) != .SUCCESS) return error.BuildMountTargetUnavailable;
    defer _ = linux.close(@intCast(target));
    var buffer: [64]u8 = undefined;
    const destination = try std.fmt.bufPrintSentinel(&buffer, "/proc/self/fd/{d}", .{target}, 0);
    const flags = linux.MS.BIND | (if (recursive) @as(u32, linux.MS.REC) else 0);
    if (linux.errno(linux.mount(source, destination, null, flags, 0)) != .SUCCESS)
        return error.BuildMountFailed;
}

fn stageShellFunctions(io: std.Io, allocator: std.mem.Allocator, root_path: []const u8, workspace: []const u8) !void {
    const cwd = std.Io.Dir.cwd();
    const root = try cwd.openDir(io, root_path, .{});
    defer root.close(io);
    var canonical: [linux.PATH_MAX]u8 = undefined;
    const length = try root.realPath(io, &canonical);
    if (!std.mem.startsWith(u8, canonical[0..length], "/nix/store/")) return;

    // Nix's root-owned files appear as nobody in the private user namespace.
    // Give zsh's packaged completions the guest user's ownership so compaudit
    // can verify them with its normal checks.
    const path = "usr/share/zsh";
    const source = root.openDir(io, path, .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => return,
        else => return err,
    };
    defer source.close(io);
    const source_length = try source.realPath(io, &canonical);
    if (!std.mem.startsWith(u8, canonical[0..source_length], "/nix/store/")) return;
    const destination_path = try std.fs.path.join(allocator, &.{ workspace, "upper", path });
    defer allocator.free(destination_path);
    const permissions: std.Io.File.Permissions = .fromMode(0o755);
    const destination = try cwd.createDirPathOpen(io, destination_path, .{ .permissions = permissions });
    defer destination.close(io);
    var walker = try source.walk(allocator);
    defer walker.deinit();
    while (try walker.next(io)) |entry| switch (entry.kind) {
        .directory => destination.createDir(io, entry.path, permissions) catch |err| switch (err) {
            error.PathAlreadyExists => {},
            else => return err,
        },
        .file => try entry.dir.copyFile(entry.basename, destination, entry.path, io, .{}),
        else => {},
    };
}

fn stageResolver(io: std.Io, allocator: std.mem.Allocator, root_path: []const u8, workspace: []const u8) !void {
    const cwd = std.Io.Dir.cwd();
    const resolver = cwd.readFileAlloc(io, "/etc/resolv.conf", allocator, .limited(64 * 1024)) catch return;
    defer allocator.free(resolver);
    if (resolver.len == 0) return;
    // Darwin's DNS configuration parser expects the directive at column one.
    // Skip blank lines and strip indentation from the host configuration.
    var lines = std.mem.splitScalar(u8, resolver, '\n');
    var length: usize = 0;
    while (lines.next()) |line| {
        const directive = std.mem.trimStart(u8, line, " \t");
        if (directive.len == 0) continue;
        std.mem.copyForwards(u8, resolver[length..][0..directive.len], directive);
        length += directive.len;
        if (lines.index != null) {
            resolver[length] = '\n';
            length += 1;
        }
    }
    const root = try cwd.openDir(io, root_path, .{});
    defer root.close(io);
    const etc = filesystem.configurationDirectory(root.handle) catch return;
    const upper_etc = try std.fs.path.join(allocator, &.{ workspace, "upper", etc });
    defer allocator.free(upper_etc);
    const directory = try cwd.createDirPathOpen(io, upper_etc, .{});
    defer directory.close(io);
    try directory.writeFile(io, .{ .sub_path = "resolv.conf", .data = resolver[0..length] });
}

/// Make a host Wayland socket available by pathname inside a private overlay.
pub fn openOverlayWithWayland(io: std.Io, allocator: std.mem.Allocator, root_path: [:0]const u8, workspace: [:0]const u8, socket: [:0]const u8) !Environment {
    const environment = try openOverlay(io, allocator, root_path, workspace);
    errdefer environment.deinit();
    try overlay.mountWaylandSocket(environment.root.handle, socket);
    return environment;
}

/// Share a host session bus explicitly within this private overlay.
pub fn mountSessionBus(self: *Environment, socket: [:0]const u8) !void {
    if (!self.has_runtime_dir) return error.MissingRuntimeDirectory;
    try overlay.mountRuntimeSocket(self.root.handle, socket, overlay.guest_dbus_name);
    self.has_session_bus = true;
}

pub fn mountAudio(self: *Environment, socket: [:0]const u8) !void {
    try overlay.mountRuntimeSocket(self.root.handle, socket, @import("AudioOutput.zig").socket_name);
    self.has_audio = true;
}

pub fn deinit(self: Environment) void {
    self.root.close(self.io);
}

pub fn pathType(self: *const Environment, path: [:0]const u8) ?u16 {
    const how: filesystem.OpenHow = .init(.{ .PATH = true, .CLOEXEC = true });
    const opened = how.open(self.root.handle, path);
    if (linux.errno(opened) != .SUCCESS) return null;
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    var stat: linux.Statx = undefined;
    if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true }, &stat)) != .SUCCESS or !stat.mask.TYPE)
        return null;
    return stat.mode & linux.S.IFMT;
}

/// Read a guest file into memory owned by the environment allocator.
pub fn readExecutable(self: *const Environment, path: [:0]const u8) ![]u8 {
    return self.readExecutableWithPolicy(path, null);
}

pub fn readExecutableWithPolicy(self: *const Environment, path: [:0]const u8, policy: ?sandbox_profile.Profile) ![]u8 {
    if (path.len == 0 or path[0] != '/' or std.mem.indexOfScalar(u8, path, 0) != null)
        return error.AbsoluteGuestPathRequired;

    // Resolve absolute symlinks and '..' relative to the guest root in the kernel.
    const how: filesystem.OpenHow = .init(.{ .CLOEXEC = true, .NONBLOCK = true });
    const result = how.open(self.root.handle, path.ptr);
    switch (linux.errno(result)) {
        .SUCCESS => {},
        .NOENT, .NOTDIR => return error.GuestExecutableNotFound,
        .ACCES, .PERM => return error.GuestExecutableAccessDenied,
        .LOOP => return error.GuestSymlinkLoop,
        .NOSYS => return error.Openat2Unavailable,
        else => return error.OpenGuestExecutableFailed,
    }

    const file: std.Io.File = .{ .handle = @intCast(result), .flags = .{ .nonblocking = true } };
    defer file.close(self.io);
    const opened: filesystem.PinnedPath = .{ .fd = file.handle };
    if (!opened.permits(self.root.handle, sandbox_profile.process_exec, policy)) return error.GuestExecutableAccessDenied;
    const stat = try file.stat(self.io);
    if (stat.kind != .file) return error.GuestExecutableMustBeRegularFile;
    // Bound the host allocation while allowing large Mach-O executables and
    // universal files whose unused slices still contribute to the file size.
    if (stat.size > 2 * 1024 * 1024 * 1024) return error.GuestExecutableTooLarge;
    const bytes = try self.allocator.alloc(u8, @intCast(stat.size));
    errdefer self.allocator.free(bytes);
    if (try file.readPositionalAll(self.io, bytes, 0) != bytes.len)
        return error.TruncatedGuestExecutable;
    return bytes;
}

pub fn run(self: *const Environment, path: [:0]const u8, arguments: []const [:0]const u8) !u8 {
    const executable = try Executable.open(self, path);
    defer executable.deinit();
    return executable.run(arguments);
}
