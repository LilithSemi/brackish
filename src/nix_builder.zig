const std = @import("std");
const builtin = @import("builtin");
const brackish = @import("brackish");
const guest_launch = @import("guest_launch.zig");
const linux = std.os.linux;
const Dir = std.Io.Dir;
const darwin_system = switch (builtin.cpu.arch) {
    .aarch64 => "aarch64-darwin",
    .x86_64 => "x86_64-darwin",
    else => @compileError("Brackish requires AArch64 or x86_64"),
};

const Request = struct {
    version: u32,
    system: []const u8,
    builder: [:0]const u8,
    args: []const [:0]const u8,
    env: std.json.ArrayHashMap([]const u8),
    inputPaths: []const []const u8,
    outputs: std.json.ArrayHashMap([]const u8),
    storeDir: [:0]const u8,
    realStoreDir: [:0]const u8,
    tmpDir: [:0]const u8,
    tmpDirInSandbox: [:0]const u8,
    topTmpDir: [:0]const u8,
};

pub fn run(init: std.process.Init, root: [:0]const u8, json_path: [:0]const u8) !u8 {
    const allocator = init.arena.allocator();
    const io = init.io;
    const json = try Dir.cwd().readFileAlloc(io, json_path, allocator, .limited(64 * 1024 * 1024));
    const request = try std.json.parseFromSliceLeaky(Request, allocator, json, .{ .ignore_unknown_fields = true });
    if (request.version != 1) return error.UnsupportedNixBuilderProtocol;
    if (!std.mem.eql(u8, request.system, darwin_system))
        return error.UnsupportedNixBuilderSystem;

    for ([_][]const u8{ request.storeDir, request.realStoreDir, request.tmpDir, request.topTmpDir, request.tmpDirInSandbox, request.builder }) |path| {
        if (!absolutePath(path)) return error.InvalidNixBuilderPath;
    }
    if (!within(request.topTmpDir, request.tmpDir) or
        within(request.storeDir, request.tmpDirInSandbox) or within(request.tmpDirInSandbox, request.storeDir) or
        std.mem.eql(u8, request.storeDir, request.tmpDirInSandbox))
        return error.InvalidNixBuildDirectory;
    for (request.inputPaths) |path| _ = try storeName(request.storeDir, path);
    for (request.outputs.map.values()) |path| _ = try storeName(request.storeDir, path);
    for (request.args) |arg| {
        if (std.mem.indexOfScalar(u8, arg, 0) != null) return error.InvalidNixBuilderArgument;
    }
    const env = try allocator.alloc([:0]const u8, request.env.map.count());
    for (request.env.map.keys(), request.env.map.values(), env) |key, value, *entry| {
        if (key.len == 0 or std.mem.indexOfAny(u8, key, "=\x00") != null or
            std.mem.indexOfScalar(u8, value, 0) != null) return error.InvalidNixBuilderEnvironment;
        entry.* = try std.fmt.allocPrintSentinel(allocator, "{s}={s}", .{ key, value }, 0);
    }

    const fixed_output = try isFixedOutput(io, allocator, request);

    const rootfs = if (std.fs.path.isAbsolute(root))
        root
    else
        try @import("daemon.zig").resolveBuildRoot(init, root);
    const workspace = try guest_launch.createWorkspace(init, request.topTmpDir);
    defer workspace.deinit(init);
    const staged_store = try std.fmt.allocPrintSentinel(allocator, "{s}/store", .{workspace.path}, 0);
    try Dir.createDirAbsolute(io, staged_store, .fromMode(0o755));

    const parent = linux.getpid();
    const forked = linux.fork();
    if (linux.errno(forked) != .SUCCESS) return error.GuestForkFailed;
    if (forked == 0) {
        _ = linux.close(workspace.lock);
        if (linux.errno(linux.prctl(1, @backingInt(linux.SIG.KILL), 0, 0, 0)) != .SUCCESS or
            linux.getppid() != parent) linux.exit(125); // PR_SET_PDEATHSIG
        limitCpus(request.env.map.get("NIX_BUILD_CORES"));
        const code = build(rootfs, workspace.path, staged_store, request, env, fixed_output) catch |err| blk: {
            var threaded: std.Io.Threaded = .init_single_threaded;
            guest_launch.writeDiagnostic(threaded.io(), "brackish: nix-builder: {s}\n", .{@errorName(err)});
            break :blk 1;
        };
        linux.exit(code);
    }
    var child: guest_launch.Child = .{ .pid = @intCast(forked), .startup_socket = null };
    defer child.deinit();
    const code = (try child.wait(false)).?;
    if (code != 0) return code;
    try publish(init, staged_store, request);
    return 0;
}

/// Guest programs size their thread pools from the CPU count, and a Go
/// program starts a thread for each CPU. Keep the CPUs to the number that
/// Nix grants to the build.
fn limitCpus(cores: ?[]const u8) void {
    const count = std.fmt.parseInt(usize, cores orelse return, 10) catch return;
    if (count == 0) return;
    var set: linux.cpu_set_t = undefined;
    if (linux.errno(linux.sched_getaffinity(0, @sizeOf(linux.cpu_set_t), &set)) != .SUCCESS) return;
    var kept: usize = 0;
    for (std.mem.asBytes(&set)) |*byte| {
        var bit: u8 = 1;
        while (bit != 0) : (bit <<= 1) {
            if (byte.* & bit == 0) continue;
            if (kept == count) byte.* &= ~bit else kept += 1;
        }
    }
    linux.sched_setaffinity(0, &set) catch {};
}

/// Nix gives network access only to fixed-output derivations, which have an
/// `outputHash` attribute. A derivation with structured attributes keeps it in
/// `.attrs.json` in the build directory, not in the environment.
fn isFixedOutput(io: std.Io, allocator: std.mem.Allocator, request: Request) !bool {
    if (request.env.map.contains("outputHash")) return true;
    const attrs_path = request.env.map.get("NIX_ATTRS_JSON_FILE") orelse return false;
    if (!within(request.tmpDirInSandbox, attrs_path)) return error.InvalidNixAttributesPath;
    const relative = attrs_path[request.tmpDirInSandbox.len + 1 ..];
    if (!absolutePath(attrs_path)) return error.InvalidNixAttributesPath;
    const directory = try Dir.openDirAbsolute(io, request.tmpDir, .{});
    defer directory.close(io);
    const json = try directory.readFileAlloc(io, relative, allocator, .limited(64 * 1024 * 1024));
    const attributes = try std.json.parseFromSliceLeaky(std.json.Value, allocator, json, .{});
    return switch (attributes) {
        .object => |object| object.contains("outputHash"),
        else => error.InvalidNixAttributes,
    };
}

fn absolutePath(path: []const u8) bool {
    if (path.len < 2 or path[0] != '/' or std.mem.indexOfScalar(u8, path, 0) != null) return false;
    var parts = std.mem.splitScalar(u8, path[1..], '/');
    while (parts.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) return false;
    }
    return true;
}

fn within(parent: []const u8, path: []const u8) bool {
    return path.len > parent.len and std.mem.startsWith(u8, path, parent) and path[parent.len] == '/';
}

fn storeName(store: []const u8, path: []const u8) ![]const u8 {
    if (!absolutePath(path) or !within(store, path)) return error.InvalidNixStorePath;
    const name = path[store.len + 1 ..];
    if (std.mem.indexOfScalar(u8, name, '/') != null) return error.InvalidNixStorePath;
    return name;
}

fn build(rootfs: [:0]const u8, workspace: [:0]const u8, staged_store: [:0]const u8, request: Request, env: []const [:0]const u8, fixed_output: bool) !u8 {
    var threaded: std.Io.Threaded = .init_single_threaded;
    const io = threaded.io();
    var arena: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    for ([_][]const u8{ request.storeDir, request.tmpDirInSandbox }) |path| {
        const target = try std.fmt.allocPrint(allocator, "{s}/upper{s}", .{ workspace, path });
        try Dir.cwd().createDirPath(io, target);
    }
    const environment = try brackish.Environment.openBuildOverlay(io, allocator, rootfs, workspace);
    defer environment.deinit();
    for (request.inputPaths) |path| {
        const name = try storeName(request.storeDir, path);
        const source = try std.fmt.allocPrintSentinel(allocator, "{s}/{s}", .{ request.realStoreDir, name }, 0);
        const target = try std.fmt.allocPrintSentinel(allocator, "{s}/{s}", .{ staged_store, name }, 0);
        try mountInput(io, source, target);
    }
    try environment.bindBuildDirectory(staged_store, request.storeDir, true);
    try environment.bindBuildDirectory(request.tmpDir, request.tmpDirInSandbox, false);
    var executable = try brackish.Executable.open(&environment, request.builder);
    defer executable.deinit();
    executable.dedicated_tracer = true;
    // Nix gives network access only to fixed-output derivations. They
    // download their sources, thus they need a resolver.
    executable.start_resolver = fixed_output;

    // Nix waits for this line before treating output as the build log.
    const ready = "\x02\n";
    if (linux.write(linux.STDERR_FILENO, ready, ready.len) != ready.len) return error.NixBuilderHandshakeFailed;
    return executable.runInSessionWithEnvironment(request.args, linux.getpid(), request.tmpDirInSandbox, env);
}

fn mountInput(io: std.Io, source: [:0]const u8, target: [:0]const u8) !void {
    const cwd = Dir.cwd();
    const stat = try cwd.statFile(io, source, .{ .follow_symlinks = false });
    switch (stat.kind) {
        .sym_link => {
            var buffer: [linux.PATH_MAX]u8 = undefined;
            const size = try cwd.readLink(io, source, &buffer);
            return cwd.symLink(io, buffer[0..size], target, .{});
        },
        .directory => try Dir.createDirAbsolute(io, target, .fromMode(0o755)),
        .file => {
            const file = try cwd.createFile(io, target, .{ .exclusive = true });
            file.close(io);
        },
        else => return error.InvalidNixInputType,
    }
    if (linux.errno(linux.mount(source, target, null, linux.MS.BIND, 0)) != .SUCCESS)
        return error.NixInputMountFailed;
    const flags = linux.MS.BIND | linux.MS.REMOUNT | linux.MS.RDONLY | linux.MS.NOSUID | linux.MS.NODEV;
    if (linux.errno(linux.mount(null, target, null, flags, 0)) != .SUCCESS)
        return error.NixInputReadOnlyMountFailed;
}

fn publish(init: std.process.Init, staged_path: [:0]const u8, request: Request) !void {
    const io = init.io;
    // The daemon normally already has a writable store mount. If it inherited
    // a read-only bind, lift it in a private mount namespace after the guest exits.
    if (linux.errno(linux.faccessat(linux.AT.FDCWD, request.realStoreDir, linux.W_OK, 0)) == .ROFS) {
        if (linux.errno(linux.unshare(linux.CLONE.NEWNS)) != .SUCCESS or
            linux.errno(linux.mount(null, "/", null, linux.MS.PRIVATE | linux.MS.REC, 0)) != .SUCCESS)
            return error.NixPublishNamespaceUnavailable;
        const flags = linux.MS.BIND | linux.MS.REMOUNT | linux.MS.NOSUID | linux.MS.NODEV;
        if (linux.errno(linux.mount(request.realStoreDir, request.realStoreDir, null, linux.MS.BIND, 0)) != .SUCCESS or
            linux.errno(linux.mount(null, request.realStoreDir, null, flags, 0)) != .SUCCESS)
            return error.NixStoreWritableMountFailed;
    }
    const staged = try Dir.openDirAbsolute(io, staged_path, .{});
    defer staged.close(io);
    const store = try Dir.openDirAbsolute(io, request.realStoreDir, .{});
    defer store.close(io);
    const transaction = try guest_launch.createWorkspace(init, request.realStoreDir);
    defer transaction.deinit(init);
    const destination = try Dir.openDirAbsolute(io, transaction.path, .{});
    defer destination.close(io);
    const paths = request.outputs.map.values();
    for (paths) |path| {
        const name = try storeName(request.storeDir, path);
        try copyOutput(io, staged, destination, name);
    }
    var published: usize = 0;
    errdefer for (paths[0..published]) |path| {
        const name = std.fs.path.basename(path);
        store.renamePreserve(name, destination, name, io) catch {};
    };
    for (paths) |path| {
        const name = std.fs.path.basename(path);
        try destination.renamePreserve(name, store, name, io);
        published += 1;
    }
}

fn copyOutput(io: std.Io, source: Dir, destination: Dir, name: []const u8) !void {
    const stat = try source.statFile(io, name, .{ .follow_symlinks = false });
    switch (stat.kind) {
        .file => try source.copyFile(name, destination, name, io, .{
            .replace = false,
            .permissions = .fromMode(stat.permissions.toMode() & 0o777),
        }),
        .sym_link => {
            var buffer: [linux.PATH_MAX]u8 = undefined;
            const size = try source.readLink(io, name, &buffer);
            try destination.symLink(io, buffer[0..size], name, .{});
        },
        .directory => {
            const from = try source.openDir(io, name, .{ .iterate = true, .follow_symlinks = false });
            defer from.close(io);
            try destination.createDir(io, name, .fromMode(0o755));
            const to = try destination.openDir(io, name, .{});
            defer to.close(io);
            var iterator = from.iterate();
            while (try iterator.next(io)) |entry| try copyOutput(io, from, to, entry.name);
        },
        else => return error.InvalidNixOutputType,
    }
}
