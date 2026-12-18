const std = @import("std");
const linux = std.os.linux;
const guest = @import("guest_launch.zig");
const storage = @import("storage.zig");
const brackish = @import("brackish");
const JobChannel = @import("brackish").JobChannel;
const cgroup_module = @import("palisade").linux.cgroup;

const Command = enum { start, update, list, ps, stop, rm, exec, images, rmi, import, dmesg, desktop_input, build_root, usb, mount, volume, volumes };
const packet_capacity = linux.PATH_MAX + 128;

const Instance = struct {
    arena: std.heap.ArenaAllocator,
    workspace: guest.Workspace,
    child: guest.Child,
    root: []const u8,
    jobs: linux.fd_t,
    audio: ?linux.fd_t,
    limits: brackish.Limits,
    cgroup: cgroup_module.Cgroup,
    shader_cache: ?linux.fd_t,

    fn deinit(self: *Instance) void {
        releaseUsb(self.jobs);
        self.child.deinit();
        // Guest processes can need longer than one destroy call waits to exit.
        for (0..10) |_| {
            self.cgroup.destroy();
            if (self.cgroup.failure() == null) break;
        }
        _ = linux.close(self.jobs);
        if (self.shader_cache) |fd| _ = linux.close(fd);
        if (self.audio) |fd| {
            _ = linux.close(fd);
            _ = linux.unlinkat(self.workspace.lock, brackish.AudioOutput.socket_name, 0);
        }
        self.workspace.release();
        self.arena.deinit();
    }
};

/// Asks the tracer to give every USB device back to its host driver. Gives up after a few seconds.
fn releaseUsb(jobs: linux.fd_t) void {
    var pair: [2]linux.fd_t = undefined;
    if (linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC, 0, &pair)) != .SUCCESS) return;
    defer for (pair) |fd| {
        _ = linux.close(fd);
    };
    JobChannel.send(jobs, "usb\x00release\x00", &.{ pair[1], pair[1], pair[1], pair[1] }) catch return;
    var ready = [_]std.posix.pollfd{.{ .fd = pair[0], .events = std.posix.POLL.IN, .revents = 0 }};
    _ = std.posix.poll(&ready, 3000) catch return;
}

const Server = struct {
    init: std.process.Init,
    named: []const u8,
    base: []const u8,
    listener: linux.fd_t,
    folder: linux.fd_t,
    lease: linux.fd_t,
    shutdown_fd: linux.fd_t,
    child_signal_mask: *const linux.sigset_t,
    instances: std.StringHashMapUnmanaged(Instance) = .empty,
    cgroup_seed: u64 = 0,
    detail: [128]u8 = undefined,
    detail_len: usize = 0,

    fn reap(self: *Server) void {
        var entries = self.instances.iterator();
        while (entries.next()) |entry| {
            if ((entry.value_ptr.child.wait(true) catch continue) == null) continue;
            const instance = self.instances.fetchRemove(entry.key_ptr.*).?;
            var stopped = instance.value;
            stopped.deinit();
        }
    }

    fn nextCgroupSeed(self: *Server) u64 {
        self.cgroup_seed += 1;
        return self.cgroup_seed;
    }

    fn cgroupFailure(self: *Server, group: cgroup_module.Cgroup) error{CgroupUnavailable} {
        var writer: std.Io.Writer = .fixed(&self.detail);
        writer.print("{f}", .{group.support}) catch {};
        if (group.failure()) |diagnostic| writer.print(" ({f})", .{diagnostic}) catch {};
        self.detail_len = writer.buffered().len;
        return error.CgroupUnavailable;
    }

    fn instancePath(self: *const Server, allocator: std.mem.Allocator, name: []const u8) ![:0]const u8 {
        if (!storage.validName(name)) return error.InvalidInstance;
        return std.fmt.allocPrintSentinel(allocator, "{s}/{s}", .{ self.named, name }, 0);
    }

    fn start(self: *Server, name: []const u8, requested_root: ?[]const u8, requested_limits: brackish.Limits, client: linux.fd_t) !void {
        if (!storage.validName(name)) return error.InvalidInstance;
        if (self.instances.contains(name)) return error.InstanceAlreadyRunning;
        var arena = std.heap.ArenaAllocator.init(self.init.gpa);
        errdefer arena.deinit();
        const allocator = arena.allocator();
        const init = withArena(self.init, &arena);
        const image_lock = try storage.lockImages(init);
        defer _ = linux.close(image_lock);
        const owned_name = try allocator.dupe(u8, name);
        const path = try self.instancePath(allocator, name);
        const cwd = std.Io.Dir.cwd();
        const created = blk: {
            cwd.createDir(init.io, path, .fromMode(0o700)) catch |err| switch (err) {
                error.PathAlreadyExists => break :blk false,
                else => return err,
            };
            break :blk true;
        };
        errdefer if (created) cwd.deleteDir(init.io, path) catch {};
        const workspace = try guest.Workspace.open(path);
        errdefer {
            if (created) workspace.remove(init) catch {};
            workspace.release();
        }
        const directory: std.Io.Dir = .{ .handle = workspace.lock };
        const root_option = if (requested_root) |value|
            (if (std.fs.path.isAbsolute(value)) value else try storage.imagePath(init, value))
        else
            null;
        const owned_root = if (created) blk: {
            const root = root_option orelse self.base;
            if (!std.fs.path.isAbsolute(root) or root.len >= linux.PATH_MAX) return error.InvalidInstance;
            const saved = try directory.createFile(init.io, "base-path", .{ .exclusive = true, .permissions = .fromMode(0o600) });
            defer saved.close(init.io);
            try saved.writeStreamingAll(init.io, root);
            break :blk try allocator.dupeSentinel(u8, root, 0);
        } else blk: {
            const saved = try storage.readInstanceRoot(init, directory);
            if (root_option) |root| {
                if (!std.mem.eql(u8, root, saved)) return error.InstanceBaseMismatch;
            }
            break :blk try allocator.dupeSentinel(u8, saved, 0);
        };
        const folder = try std.Io.Dir.openDirAbsolute(init.io, owned_root, .{});
        folder.close(init.io);
        try self.instances.ensureUnusedCapacity(init.gpa, 1);
        var channel: [2]linux.fd_t = undefined;
        if (linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC, 0, &channel)) != .SUCCESS)
            return error.JobChannelUnavailable;
        var child_channel_open = true;
        defer if (child_channel_open) {
            _ = linux.close(channel[1]);
        };
        errdefer _ = linux.close(channel[0]);
        var inherited: std.ArrayList(linux.fd_t) = .empty;
        try inherited.appendSlice(allocator, &.{ self.listener, self.folder, self.lease, self.shutdown_fd, client, channel[0], image_lock });
        var instances = self.instances.valueIterator();
        while (instances.next()) |instance| {
            try inherited.appendSlice(allocator, &.{ instance.workspace.lock, instance.jobs });
            if (instance.audio) |fd| try inherited.append(allocator, fd);
            if (instance.shader_cache) |fd| try inherited.append(allocator, fd);
            if (instance.cgroup.dirFd() >= 0) try inherited.append(allocator, instance.cgroup.dirFd());
        }
        const console = try checkedFd(linux.openat(workspace.lock, "console.log", .{
            .ACCMODE = .WRONLY,
            .APPEND = true,
            .CREAT = true,
            .CLOEXEC = true,
            .NOFOLLOW = true,
            .NONBLOCK = true,
        }, 0o600));
        defer _ = linux.close(console);
        var console_stat: linux.Statx = undefined;
        if (linux.errno(linux.statx(console, "", linux.AT.EMPTY_PATH, .{ .TYPE = true }, &console_stat)) != .SUCCESS or
            console_stat.mode & linux.S.IFMT != linux.S.IFREG)
            return error.ConsoleLogUnavailable;
        const audio_path = try std.fs.path.join(allocator, &.{ path, brackish.AudioOutput.socket_name });
        _ = linux.unlinkat(workspace.lock, brackish.AudioOutput.socket_name, 0);
        const audio = brackish.AudioOutput.bind(audio_path) catch null;
        errdefer if (audio) |fd| {
            _ = linux.close(fd);
            _ = linux.unlinkat(workspace.lock, brackish.AudioOutput.socket_name, 0);
        };
        if (audio) |fd| try inherited.append(allocator, fd);
        var limits = requested_limits;
        var allowed: linux.cpu_set_t = undefined;
        if (linux.errno(linux.sched_getaffinity(0, @sizeOf(linux.cpu_set_t), &allowed)) != .SUCCESS) return error.InvalidLimit;
        try limits.resolve(allowed);
        var cgroup = cgroup_module.Cgroup.create("brackish.", limits.memory_bytes, null, limits.quota_millis, self.nextCgroupSeed());
        errdefer cgroup.destroy();
        cgroup.closeProcsFd();
        if (cgroup.support != .ok and (limits.quota_millis != null or limits.memory_bytes != null)) {
            return self.cgroupFailure(cgroup);
        }
        if (cgroup.support == .ok) try inherited.append(allocator, cgroup.dirFd());
        const shader_cache = openShaderCache(self.folder, owned_root, client, console);
        errdefer if (shader_cache) |cache| {
            _ = linux.close(cache.fd);
        };
        const placement: guest.Placement = .{
            .cgroup_dir = if (cgroup.support == .ok) cgroup.dirFd() else null,
            .cpus = limits.cpus,
            .shader_cache = shader_cache,
        };
        var child = try guest.Child.startClosing(init, workspace, &.{ owned_root, "/sbin/launchd" }, false, null, null, null, inherited.items, self.child_signal_mask, channel[1], console, placement);
        errdefer child.deinit();
        _ = linux.close(channel[1]);
        child_channel_open = false;
        var ready = [_]std.posix.pollfd{
            .{ .fd = channel[0], .events = std.posix.POLL.IN, .revents = 0 },
            .{ .fd = self.shutdown_fd, .events = std.posix.POLL.IN, .revents = 0 },
        };
        if (try std.posix.poll(&ready, 10_000) == 0) return error.InstanceStartupTimedOut;
        if (ready[1].revents != 0) return error.DaemonStopping;
        var response: [1]u8 = undefined;
        const started = receive(channel[0], &response) catch "";
        if (!std.mem.eql(u8, started, "R")) {
            reportConsole(workspace.lock);
            return error.InstanceStartupFailed;
        }
        self.instances.putAssumeCapacity(owned_name, .{ .arena = arena, .workspace = workspace, .child = child, .root = owned_root, .jobs = channel[0], .audio = audio, .limits = limits, .cgroup = cgroup, .shader_cache = if (shader_cache) |cache| cache.fd else null });
    }

    fn generatedName(self: *Server, buffer: *[64]u8) ![]const u8 {
        const adjectives = [_][]const u8{ "brisk", "quiet", "bright", "calm", "nimble", "steady", "bold", "patient" };
        const nouns = [_][]const u8{ "otter", "tern", "marten", "fox", "wren", "heron", "badger", "lynx" };
        for (0..64) |_| {
            var random: [3]u16 = undefined;
            self.init.io.random(std.mem.asBytes(&random));
            const name = try std.fmt.bufPrint(buffer, "{s}-{s}-{d:0>4}", .{
                adjectives[random[0] % adjectives.len], nouns[random[1] % nouns.len], random[2] % 10000,
            });
            var path: [linux.PATH_MAX]u8 = undefined;
            const instance = try std.fmt.bufPrint(&path, "{s}/{s}", .{ self.named, name });
            std.Io.Dir.cwd().access(self.init.io, instance, .{}) catch |err| switch (err) {
                error.FileNotFound => return name,
                else => return err,
            };
        }
        return error.InstanceNameUnavailable;
    }

    fn exec(self: *Server, client: linux.fd_t) !void {
        var packet: [JobChannel.max_payload]u8 = undefined;
        const job = (try JobChannel.receive(client, &packet)) orelse return error.InvalidRequest;
        defer job.deinit();
        const header = "exec\x00";
        if (!std.mem.startsWith(u8, job.payload, header)) return error.InvalidRequest;
        const rest = job.payload[header.len..];
        const end = std.mem.indexOfScalar(u8, rest, 0) orelse return error.InvalidRequest;
        if (!storage.validName(rest[0..end])) return error.InvalidInstance;
        const instance = self.instances.getPtr(rest[0..end]) orelse return error.InstanceNotFound;
        if (job.files().len != 4 and job.files().len != 5 and job.files().len != 7 and job.files().len != 11) return error.InvalidRequest;
        var descriptors = job.descriptors;
        descriptors[3] = client;
        // The job runs as the client. The daemon puts the client's account
        // first, so the client cannot give another identity.
        const peer = peerCredentials(client) orelse return error.DaemonAccessDenied;
        var arena = std.heap.ArenaAllocator.init(self.init.gpa);
        defer arena.deinit();
        const caller = brackish.Account.Caller.fromHost(self.init.io, arena.allocator(), peer.uid, peer.gid);
        var forwarded: [JobChannel.max_payload]u8 = undefined;
        const field = caller.encode(&forwarded) catch return error.RequestTooLarge;
        const arguments = rest[end + 1 ..];
        if (field.len + 1 + arguments.len > forwarded.len) return error.RequestTooLarge;
        forwarded[field.len] = 0;
        @memcpy(forwarded[field.len + 1 ..][0..arguments.len], arguments);
        try JobChannel.send(instance.jobs, forwarded[0 .. field.len + 1 + arguments.len], descriptors[0..job.files().len]);
    }

    /// Forwards a usb command to the instance. The tracer answers on the client descriptor.
    fn usbRequest(self: *Server, client: linux.fd_t, subcommand: []const u8, instance_name: []const u8, spec: ?[]const u8) !void {
        const list = std.mem.eql(u8, subcommand, "list");
        if (!list and !std.mem.eql(u8, subcommand, "attach") and !std.mem.eql(u8, subcommand, "detach")) return error.InvalidRequest;
        if (list != (spec == null)) return error.InvalidRequest;
        if (!storage.validName(instance_name)) return error.InvalidInstance;
        const instance = self.instances.getPtr(instance_name) orelse return error.InstanceNotFound;
        var payload: [JobChannel.max_payload]u8 = undefined;
        const text = std.fmt.bufPrint(&payload, "usb\x00{s}\x00{s}", .{ subcommand, spec orelse "" }) catch return error.InvalidRequest;
        try JobChannel.send(instance.jobs, text, &.{ client, client, client, client });
    }

    /// Creates the volume folder when it is missing. A root daemon gives it to the caller.
    fn ensureVolume(self: *const Server, name: []const u8, owner: Peer) !void {
        const store = linux.mkdirat(self.folder, "volumes", 0o700);
        if (linux.errno(store) != .SUCCESS and linux.errno(store) != .EXIST) return error.VolumeStoreUnavailable;
        var path: [96]u8 = undefined;
        const volume = std.fmt.bufPrintSentinel(&path, "volumes/{s}", .{name}, 0) catch return error.InvalidVolume;
        const made = linux.mkdirat(self.folder, volume, 0o700);
        if (linux.errno(made) == .EXIST) return;
        if (linux.errno(made) != .SUCCESS) return error.VolumeStoreUnavailable;
        if (linux.geteuid() == 0 and linux.errno(linux.fchownat(self.folder, volume, owner.uid, owner.gid, linux.AT.SYMLINK_NOFOLLOW)) != .SUCCESS) {
            _ = linux.unlinkat(self.folder, volume, linux.AT.REMOVEDIR);
            return error.VolumeStoreUnavailable;
        }
    }

    fn openVolume(self: *const Server, name: []const u8, owner: Peer) !linux.fd_t {
        if (!storage.validName(name)) return error.InvalidVolume;
        try self.ensureVolume(name, owner);
        var path: [96]u8 = undefined;
        const volume = std.fmt.bufPrintSentinel(&path, "volumes/{s}", .{name}, 0) catch return error.InvalidVolume;
        return checkedFd(linux.openat(self.folder, volume, .{ .PATH = true, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0));
    }

    /// Handles a mount request. The tracer of the instance answers on the client descriptor.
    fn mountRequest(self: *Server, client: linux.fd_t) !void {
        var packet: [JobChannel.max_payload]u8 = undefined;
        const job = (try JobChannel.receive(client, &packet)) orelse return error.InvalidRequest;
        defer job.deinit();
        var fields = std.mem.splitScalar(u8, job.payload, 0);
        if (!std.mem.eql(u8, fields.first(), "mount")) return error.InvalidRequest;
        const instance_name = fields.next() orelse return error.InvalidRequest;
        const destination = fields.next() orelse return error.InvalidRequest;
        const mode = fields.next() orelse return error.InvalidRequest;
        const source = fields.next() orelse return error.InvalidRequest;
        // A transient mount is not mounted again when the instance restarts.
        const transient = if (fields.next()) |field| std.mem.eql(u8, field, "transient") else false;
        if (fields.next() != null) return error.InvalidRequest;
        if (!storage.validName(instance_name)) return error.InvalidInstance;
        const instance = self.instances.getPtr(instance_name) orelse return error.InstanceNotFound;
        var text: [packet_capacity * 2]u8 = undefined;
        const joined = std.fmt.bufPrint(&text, "{s}:{s}:{s}", .{ source, destination, mode }) catch return error.InvalidVolume;
        const spec = brackish.VolumeSpec.parse(joined) catch return error.InvalidVolume;
        var named: ?linux.fd_t = null;
        defer if (named) |fd| {
            _ = linux.close(fd);
        };
        const source_fd = if (spec.isPath()) job.descriptors[0] else blk: {
            const peer = peerCredentials(client) orelse return error.DaemonAccessDenied;
            named = try self.openVolume(spec.source, peer);
            break :blk named.?;
        };
        try requireCallerAccess(client, source_fd, std.mem.eql(u8, mode, "ro"));
        var line: [packet_capacity * 2]u8 = undefined;
        if (!transient) try saveVolume(instance.workspace.lock, spec.format(&line) catch return error.InvalidVolume);
        var forwarded: [packet_capacity]u8 = undefined;
        const message = std.fmt.bufPrint(&forwarded, "mount\x00{s}\x00{s}", .{ spec.destination, mode }) catch return error.InvalidVolume;
        try JobChannel.send(instance.jobs, message, &.{ source_fd, client, client, client });
    }

    fn volumeRequest(self: *Server, client: linux.fd_t, subcommand: []const u8, name: ?[]const u8) !void {
        if (std.mem.eql(u8, subcommand, "ls")) {
            if (name != null) return error.InvalidRequest;
            return self.listVolumes(client);
        }
        const volume = name orelse return error.InvalidRequest;
        if (!storage.validName(volume)) return error.InvalidVolume;
        if (std.mem.eql(u8, subcommand, "create")) {
            const peer = peerCredentials(client) orelse return error.DaemonAccessDenied;
            try self.ensureVolume(volume, peer);
        } else if (std.mem.eql(u8, subcommand, "rm")) {
            try self.removeVolume(volume, peerCredentials(client) orelse return error.DaemonAccessDenied);
        } else return error.InvalidRequest;
    }

    fn listVolumes(self: *const Server, client: linux.fd_t) !void {
        const io = self.init.io;
        const store = std.Io.Dir.openDir(.{ .handle = self.folder }, io, "volumes", .{ .iterate = true, .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => return,
            else => return err,
        };
        defer store.close(io);
        var entries = store.iterate();
        while (try entries.next(io)) |entry| {
            if (entry.kind != .directory or !storage.validName(entry.name)) continue;
            var line: [96]u8 = undefined;
            try send(client, try std.fmt.bufPrint(&line, "L{s}\n", .{entry.name}));
        }
    }

    fn removeVolume(self: *const Server, name: []const u8, caller: Peer) !void {
        var instances = self.instances.valueIterator();
        while (instances.next()) |instance| {
            var saved: [saved_volumes_capacity]u8 = undefined;
            var lines = std.mem.splitScalar(u8, try readSavedVolumes(instance.workspace.lock, &saved), '\n');
            while (lines.next()) |line| {
                const spec = brackish.VolumeSpec.parse(line) catch continue;
                if (!spec.isPath() and std.mem.eql(u8, spec.source, name)) return error.VolumeInUse;
            }
        }
        const io = self.init.io;
        const store = std.Io.Dir.openDir(.{ .handle = self.folder }, io, "volumes", .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => return error.VolumeNotFound,
            else => return err,
        };
        defer store.close(io);
        var path: [96]u8 = undefined;
        const volume = std.fmt.bufPrintSentinel(&path, "{s}", .{name}, 0) catch return error.InvalidVolume;
        var info: linux.Statx = undefined;
        switch (linux.errno(linux.statx(store.handle, volume, linux.AT.SYMLINK_NOFOLLOW, .{ .UID = true }, &info))) {
            .SUCCESS => {},
            .NOENT => return error.VolumeNotFound,
            else => return error.VolumeStoreUnavailable,
        }
        // On a shared root daemon only the owner of a volume can remove it.
        if (linux.geteuid() == 0 and caller.uid != 0 and info.uid != caller.uid) return error.VolumeAccessDenied;
        try store.deleteTree(io, name);
    }

    /// Sends the volumes saved for an instance, one `L` line each.
    fn sendSavedVolumes(self: *const Server, client: linux.fd_t, name: []const u8) !void {
        if (!storage.validName(name)) return error.InvalidInstance;
        var path: [linux.PATH_MAX]u8 = undefined;
        const folder = try std.fmt.bufPrintSentinel(&path, "{s}/{s}", .{ self.named, name }, 0);
        const opened = linux.openat(linux.AT.FDCWD, folder, .{ .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
        if (linux.errno(opened) == .NOENT) return;
        const directory = try checkedFd(opened);
        defer _ = linux.close(directory);
        var saved: [saved_volumes_capacity]u8 = undefined;
        var lines = std.mem.splitScalar(u8, try readSavedVolumes(directory, &saved), '\n');
        while (lines.next()) |line| {
            if (line.len == 0) continue;
            var reply: [packet_capacity * 2]u8 = undefined;
            try send(client, try std.fmt.bufPrint(&reply, "L{s}\n", .{line}));
        }
    }

    fn printStopped(self: *const Server, client: linux.fd_t) !void {
        const io = self.init.io;
        const folder = try std.Io.Dir.openDirAbsolute(io, self.named, .{ .iterate = true, .follow_symlinks = false });
        defer folder.close(io);
        var entries = folder.iterate();
        while (try entries.next(io)) |entry| {
            if (entry.kind != .directory or !storage.validName(entry.name) or self.instances.contains(entry.name)) continue;
            const instance = folder.openDir(io, entry.name, .{ .follow_symlinks = false }) catch continue;
            defer instance.close(io);
            var arena = std.heap.ArenaAllocator.init(self.init.gpa);
            defer arena.deinit();
            const root = storage.readInstanceRoot(withArena(self.init, &arena), instance) catch |err| switch (err) {
                error.FileNotFound, error.InvalidInstance => continue,
                else => return err,
            };
            var line: [packet_capacity]u8 = undefined;
            try send(client, try std.fmt.bufPrint(&line, "L{s}\t{s}\tstopped\t-\n", .{ entry.name, root }));
        }
    }

    fn reportOom(self: *const Server, client: linux.fd_t, name: []const u8) !void {
        const instance = self.instances.getPtr(name) orelse return;
        const kills = instance.cgroup.readEvents().oom_kills;
        if (kills == 0) return;
        var line: [160]u8 = undefined;
        try sendOutput(client, try std.fmt.bufPrint(&line, "{s}: memory limit reached, the kernel stopped {d} guest processes\n", .{ name, kills }));
    }

    fn showLogs(self: *const Server, client: linux.fd_t, name: ?[]const u8) !void {
        const io = self.init.io;
        const folder = try std.Io.Dir.openDirAbsolute(io, self.named, .{ .iterate = true, .follow_symlinks = false });
        defer folder.close(io);
        if (name) |instance| {
            if (!storage.validName(instance)) return error.InvalidInstance;
            try sendConsole(io, folder, client, instance, false);
            try self.reportOom(client, instance);
            return;
        }
        var entries = folder.iterate();
        while (try entries.next(io)) |entry| {
            if (entry.kind != .directory or !storage.validName(entry.name)) continue;
            sendConsole(io, folder, client, entry.name, true) catch |err| switch (err) {
                error.FileNotFound => continue,
                else => return err,
            };
            try self.reportOom(client, entry.name);
        }
    }

    fn request(self: *Server, client: linux.fd_t, packet: []const u8) !void {
        var fields = std.mem.splitScalar(u8, packet, 0);
        const command = std.meta.stringToEnum(Command, fields.next() orelse return error.InvalidRequest) orelse return error.InvalidRequest;
        const name = fields.next();
        const root = fields.next();
        const extra = fields.next();
        if (fields.next() != null or (extra != null and command != .usb and command != .start)) return error.InvalidRequest;
        switch (command) {
            .exec, .mount => return error.InvalidRequest,
            .volume => try self.volumeRequest(client, name orelse return error.InvalidRequest, root),
            .volumes => {
                if (root != null) return error.InvalidRequest;
                try self.sendSavedVolumes(client, name orelse return error.InvalidRequest);
            },
            .usb => return self.usbRequest(client, name orelse return error.InvalidRequest, root orelse return error.InvalidRequest, extra),
            .build_root => {
                if (!sameOwner(client)) return error.NixBuilderAccessDenied;
                const id = name orelse return error.InvalidRequest;
                if (root != null or !storage.validName(id)) return error.InvalidRequest;
                var arena = std.heap.ArenaAllocator.init(self.init.gpa);
                defer arena.deinit();
                const init = withArena(self.init, &arena);
                const path = if (self.instances.getPtr(id)) |instance| instance.root else try storage.imagePath(init, id);
                const directory = try std.Io.Dir.openDirAbsolute(init.io, path, .{});
                directory.close(init.io);
                var response: [packet_capacity]u8 = undefined;
                return send(client, try std.fmt.bufPrint(&response, "L{s}", .{path}));
            },
            .desktop_input => {
                const id = name orelse return error.InvalidRequest;
                if (root != null or !storage.validName(id)) return error.InvalidRequest;
                const instance = self.instances.getPtr(id) orelse return error.InstanceNotFound;
                const input = try brackish.DesktopInput.open(self.init.io, instance.workspace.path, self.init.gpa);
                defer input.deinit();
                if (instance.audio) |fd| return JobChannel.send(client, "K", &.{ input.keyboard, input.mouse, fd });
                return JobChannel.send(client, "K", &.{ input.keyboard, input.mouse });
            },
            .images, .rmi, .import => {
                var arena = std.heap.ArenaAllocator.init(self.init.gpa);
                defer arena.deinit();
                const init = withArena(self.init, &arena);
                const images = @import("image_commands.zig");
                switch (command) {
                    .images => {
                        if (name != null) return error.InvalidRequest;
                        try storage.listImages(init, client, sendOutput);
                    },
                    .rmi => {
                        if (root != null) return error.InvalidRequest;
                        try images.removeImage(init, name orelse return error.InvalidRequest);
                    },
                    .import => {
                        const path = name orelse return error.InvalidRequest;
                        if (!std.fs.path.isAbsolute(path)) return error.InvalidRequest;
                        try images.importImage(init, path, root orelse "default");
                    },
                    else => unreachable,
                }
            },
            .start => if (name != null and name.?.len != 0) {
                const image = if (root != null and root.?.len != 0) root else null;
                try self.start(name.?, image, brackish.Limits.decode(extra orelse "") catch return error.InvalidLimit, client);
            } else {
                var generated: [64]u8 = undefined;
                const instance_name = try self.generatedName(&generated);
                try self.start(instance_name, null, brackish.Limits.decode(extra orelse "") catch return error.InvalidLimit, client);
                var response: [68]u8 = undefined;
                try send(client, try std.fmt.bufPrint(&response, "L{s}\n", .{instance_name}));
            },
            .stop => {
                if (root != null) return error.InvalidRequest;
                var stopped = (self.instances.fetchRemove(name orelse return error.InvalidRequest) orelse return error.InstanceNotFound).value;
                stopped.deinit();
            },
            .update => {
                const instance_name = name orelse return error.InvalidRequest;
                const instance = self.instances.getPtr(instance_name) orelse return error.InstanceNotFound;
                var change = brackish.Limits.decode(root orelse return error.InvalidRequest) catch return error.InvalidLimit;
                if (change.isEmpty()) return error.InvalidRequest;
                var allowed: linux.cpu_set_t = undefined;
                if (linux.errno(linux.sched_getaffinity(0, @sizeOf(linux.cpu_set_t), &allowed)) != .SUCCESS) return error.InvalidLimit;
                try change.resolve(allowed);
                if (instance.cgroup.support != .ok) return self.cgroupFailure(instance.cgroup);
                var next = instance.limits;
                next.merge(change);
                if (instance.cgroup.update(next.memory_bytes, null, next.quota_millis)) |diagnostic| {
                    var writer: std.Io.Writer = .fixed(&self.detail);
                    writer.print("{f}", .{diagnostic}) catch {};
                    self.detail_len = writer.buffered().len;
                    return error.CgroupUnavailable;
                }
                if (change.cpus) |set| try brackish.Cgroup.applyCpus(instance.cgroup.path(), set);
                instance.limits = next;
            },
            .rm => {
                if (root != null) return error.InvalidRequest;
                const instance_name = name orelse return error.InvalidRequest;
                if (self.instances.contains(instance_name)) return error.InstanceAlreadyRunning;
                var arena = std.heap.ArenaAllocator.init(self.init.gpa);
                defer arena.deinit();
                const init = withArena(self.init, &arena);
                const workspace = try guest.Workspace.open(try self.instancePath(arena.allocator(), instance_name));
                defer workspace.release();
                _ = try storage.readInstanceRoot(init, .{ .handle = workspace.lock });
                try workspace.remove(init);
            },
            .dmesg => {
                if (root != null) return error.InvalidRequest;
                try self.showLogs(client, name);
            },
            .list, .ps => {
                const all = if (name) |option|
                    command == .ps and std.mem.eql(u8, option, "--all")
                else
                    false;
                if (root != null or (name != null and !all)) return error.InvalidRequest;
                var entries = self.instances.iterator();
                var line: [packet_capacity]u8 = undefined;
                while (entries.next()) |entry| {
                    var limits_text: [160]u8 = undefined;
                    const record = try std.fmt.bufPrint(&line, "L{s}\t{s}{s}\t{s}\n", .{
                        entry.key_ptr.*, entry.value_ptr.root, if (all) "\trunning" else "", entry.value_ptr.limits.format(&limits_text),
                    });
                    try send(client, record);
                    if (command == .ps) try printProcesses(self.init, client, entry.value_ptr.child.pid, 1);
                }
                if (all) try self.printStopped(client);
            },
        }
        try send(client, "K");
    }
};

const saved_volumes_capacity = 16 * 1024;

/// Reads the `volumes` file of an instance folder. A missing file is an empty list.
fn readSavedVolumes(directory: linux.fd_t, buffer: *[saved_volumes_capacity]u8) ![]const u8 {
    const opened = linux.openat(directory, "volumes", .{ .CLOEXEC = true, .NOFOLLOW = true }, 0);
    if (linux.errno(opened) == .NOENT) return buffer[0..0];
    const fd = try checkedFd(opened);
    defer _ = linux.close(fd);
    var length: usize = 0;
    while (length < buffer.len) {
        const count = linux.read(fd, buffer[length..].ptr, buffer.len - length);
        if (linux.errno(count) == .INTR) continue;
        if (linux.errno(count) != .SUCCESS) return error.VolumeListUnavailable;
        if (count == 0) return buffer[0..length];
        length += count;
    }
    return error.VolumeListFull;
}

/// Appends a volume line to the `volumes` file of an instance folder unless it is there.
fn saveVolume(directory: linux.fd_t, line: []const u8) !void {
    var saved: [saved_volumes_capacity]u8 = undefined;
    const current = try readSavedVolumes(directory, &saved);
    var lines = std.mem.splitScalar(u8, current, '\n');
    while (lines.next()) |existing| {
        if (std.mem.eql(u8, existing, line)) return;
    }
    if (current.len + line.len + 1 > saved.len) return error.VolumeListFull;
    const fd = try checkedFd(linux.openat(directory, "volumes", .{ .ACCMODE = .WRONLY, .CREAT = true, .APPEND = true, .CLOEXEC = true, .NOFOLLOW = true }, 0o600));
    defer _ = linux.close(fd);
    var entry: [saved_volumes_capacity]u8 = undefined;
    const text = std.fmt.bufPrint(&entry, "{s}\n", .{line}) catch return error.VolumeListFull;
    if (linux.write(fd, text.ptr, text.len) != text.len) return error.VolumeListUnavailable;
}

/// Opens the shared shader cache of the caller and the image. On a failure the console gets one line and the instance
/// starts without it.
fn openShaderCache(folder: linux.fd_t, root: [:0]const u8, client: linux.fd_t, console: linux.fd_t) ?brackish.shader_cache.Host {
    var line: [128]u8 = undefined;
    const root_daemon = linux.geteuid() == 0;
    // A root daemon keeps a cache for each caller. A user daemon uses its own IDs.
    const ids: [2]u32 = if (root_daemon) ids: {
        const peer = peerCredentials(client) orelse {
            writeConsole(console, "brackish: no shared shader cache: DaemonAccessDenied\n");
            return null;
        };
        break :ids .{ peer.uid, peer.gid };
    } else .{ linux.geteuid(), linux.getegid() };
    return brackish.shader_cache.open(folder, root, ids[0], ids[1], root_daemon) catch |err| {
        writeConsole(console, std.fmt.bufPrint(&line, "brackish: no shared shader cache: {s}\n", .{@errorName(err)}) catch return null);
        return null;
    };
}

fn writeConsole(console: linux.fd_t, text: []const u8) void {
    _ = linux.write(console, text.ptr, text.len);
}

fn sendConsole(io: std.Io, folder: std.Io.Dir, client: linux.fd_t, name: []const u8, header: bool) !void {
    const instance = try folder.openDir(io, name, .{ .follow_symlinks = false });
    defer instance.close(io);
    const log = try instance.openFile(io, "console.log", .{ .follow_symlinks = false, .allow_directory = false });
    defer log.close(io);
    const info = try log.stat(io);
    if (info.kind != .file) return error.ConsoleLogUnavailable;
    if (header) {
        var label: [80]u8 = undefined;
        try sendOutput(client, try std.fmt.bufPrint(&label, "\n[{s}]\n", .{name}));
    }
    var buffer: [4096]u8 = undefined;
    var offset = info.size -| (64 * 1024);
    while (offset < info.size) {
        const limit: usize = @intCast(@min(info.size - offset, buffer.len));
        const count = try log.readPositionalAll(io, buffer[0..limit], offset);
        if (count == 0) break;
        try sendOutput(client, buffer[0..count]);
        offset += count;
    }
}

fn sendOutput(client: linux.fd_t, line: []const u8) !void {
    var packet: [packet_capacity]u8 = undefined;
    if (line.len >= packet.len) return error.DaemonResponseTooLong;
    packet[0] = 'L';
    @memcpy(packet[1..][0..line.len], line);
    try send(client, packet[0 .. line.len + 1]);
}

fn printProcesses(init: std.process.Init, client: linux.fd_t, pid: linux.pid_t, depth: usize) !void {
    if (depth > 32) return;
    const io = init.io;
    const cwd = std.Io.Dir.cwd();
    var path_buffer: [64]u8 = undefined;
    const comm_path = try std.fmt.bufPrint(&path_buffer, "/proc/{d}/comm", .{pid});
    var name_buffer: [64]u8 = undefined;
    const name_file = cwd.openFile(io, comm_path, .{}) catch return;
    const name_size = name_file.readPositionalAll(io, &name_buffer, 0) catch 0;
    name_file.close(io);
    const comm = std.mem.trimEnd(u8, name_buffer[0..name_size], "\n");
    for (name_buffer[0..comm.len]) |*byte| {
        if (std.ascii.isControl(byte.*)) byte.* = '?';
    }
    const name = if (std.mem.startsWith(u8, comm, "bk:")) comm["bk:".len..] else comm;
    var line: [160]u8 = undefined;
    const indent: [64]u8 = @splat(' ');
    try send(client, try std.fmt.bufPrint(&line, "L{s}{d} {s}\n", .{ indent[0 .. depth * 2], pid, name }));
    const child_path = try std.fmt.bufPrint(&path_buffer, "/proc/{d}/task/{d}/children", .{ pid, pid });
    const children_file = cwd.openFile(io, child_path, .{}) catch return;
    defer children_file.close(io);
    const children = try init.gpa.alloc(u8, 64 * 1024);
    defer init.gpa.free(children);
    const length = children_file.readStreaming(io, &.{children}) catch return;
    var ids = std.mem.tokenizeAny(u8, children[0..length], " \n");
    while (ids.next()) |id| {
        const child = std.fmt.parseInt(linux.pid_t, id, 10) catch continue;
        if (child > 0) try printProcesses(init, client, child, depth + 1);
    }
}

fn withArena(init: std.process.Init, arena: *std.heap.ArenaAllocator) std.process.Init {
    var result = init;
    result.arena = arena;
    return result;
}

pub fn serve(init: std.process.Init) !void {
    var signals = linux.sigemptyset();
    linux.sigaddset(&signals, .TERM);
    linux.sigaddset(&signals, .INT);
    var previous: linux.sigset_t = undefined;
    if (linux.errno(linux.sigprocmask(linux.SIG.BLOCK, &signals, &previous)) != .SUCCESS)
        return error.DaemonSignalSetupFailed;
    defer _ = linux.sigprocmask(linux.SIG.SETMASK, &previous, null);
    const shutdown_fd = try checkedFd(linux.signalfd(-1, &signals, linux.SFD.CLOEXEC | linux.SFD.NONBLOCK));
    defer _ = linux.close(shutdown_fd);
    const directory = try storage.state(init);
    _ = try std.Io.Dir.cwd().createDirPathStatus(init.io, directory, .fromMode(0o700));
    const folder = try std.Io.Dir.openDirAbsolute(init.io, directory, .{ .follow_symlinks = false });
    defer folder.close(init.io);
    var info: linux.Statx = undefined;
    if (linux.errno(linux.statx(folder.handle, "", linux.AT.EMPTY_PATH, .{ .UID = true, .MODE = true }, &info)) != .SUCCESS or
        !info.mask.UID or !info.mask.MODE or info.uid != linux.geteuid() or info.mode & 0o022 != 0)
        return error.UnsafeDaemonDirectory;
    const lease = try checkedFd(linux.openat(folder.handle, "daemon.lock", .{ .ACCMODE = .RDWR, .CREAT = true, .CLOEXEC = true, .NOFOLLOW = true }, 0o600));
    defer _ = linux.close(lease);
    if (linux.errno(linux.flock(lease, 2 | 4)) != .SUCCESS) return error.DaemonAlreadyRunning;
    const path = try storage.socket(init);
    // A root daemon on the system socket works like the Docker socket. The
    // socket permissions authorize clients, so members of the socket group
    // can connect. A user daemon accepts only its own user.
    const shared = linux.geteuid() == 0 and std.mem.eql(u8, path, storage.system_socket);
    const activated = try systemListener(init, path);
    const listener = activated orelse try bindListener(path);
    if (activated == null and shared) try shareSystemSocket(init, path);
    defer _ = linux.close(listener);
    defer if (activated == null) {
        _ = linux.unlinkat(linux.AT.FDCWD, path, 0);
    };
    const overlays = try std.fs.path.join(init.arena.allocator(), &.{ directory, "overlays" });
    _ = try std.Io.Dir.cwd().createDirPathStatus(init.io, overlays, .fromMode(0o700));
    guest.reapWorkspaces(init, overlays);
    const named = try std.fs.path.join(init.arena.allocator(), &.{ overlays, "instances" });
    _ = try std.Io.Dir.cwd().createDirPathStatus(init.io, named, .fromMode(0o700));
    var server: Server = .{
        .init = init,
        .named = named,
        .base = try storage.imagePath(init, "default"),
        .listener = listener,
        .folder = folder.handle,
        .lease = lease,
        .shutdown_fd = shutdown_fd,
        .child_signal_mask = &previous,
    };
    defer {
        var instances = server.instances.iterator();
        while (instances.next()) |entry| {
            entry.value_ptr.deinit();
        }
        server.instances.deinit(init.gpa);
    }

    while (true) {
        server.reap();
        var poll = [_]std.posix.pollfd{
            .{ .fd = listener, .events = std.posix.POLL.IN, .revents = 0 },
            .{ .fd = shutdown_fd, .events = std.posix.POLL.IN, .revents = 0 },
        };
        if (try std.posix.poll(&poll, 250) == 0) continue;
        if (shutdownRequested(poll[1])) return;
        const client = checkedFd(linux.accept4(listener, null, null, linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK)) catch continue;
        defer _ = linux.close(client);
        // For the system socket, filesystem permissions authorize members
        // of the socket group, including supplementary group membership.
        if (!shared and !sameOwner(client)) {
            send(client, "EDaemonAccessDenied") catch {};
            continue;
        }
        poll[0] = .{ .fd = client, .events = std.posix.POLL.IN, .revents = 0 };
        if (try std.posix.poll(&poll, 250) == 0) continue;
        if (shutdownRequested(poll[1])) return;
        var packet: [packet_capacity]u8 = undefined;
        var first: [1]u8 = undefined;
        if (linux.recvfrom(client, &first, 1, linux.MSG.PEEK, null, null) != 1) continue;
        const result = if (first[0] == 'e')
            server.exec(client)
        else if (first[0] == 'm')
            server.mountRequest(client)
        else blk: {
            const received = receive(client, &packet) catch continue;
            break :blk server.request(client, received);
        };
        result catch |err| {
            var response: [160]u8 = undefined;
            const message = if (err == error.CgroupUnavailable and server.detail_len != 0)
                std.fmt.bufPrint(&response, "ECgroupUnavailable: {s}", .{server.detail[0..server.detail_len]}) catch continue
            else
                std.fmt.bufPrint(&response, "E{s}", .{@errorName(err)}) catch continue;
            server.detail_len = 0;
            send(client, message) catch {};
        };
    }
}

fn shutdownRequested(poll: std.posix.pollfd) bool {
    if (poll.revents & std.posix.POLL.IN == 0) return false;
    var event: linux.signalfd_siginfo = undefined;
    _ = linux.read(poll.fd, @ptrCast(&event), @sizeOf(linux.signalfd_siginfo));
    return true;
}

pub fn runClient(init: std.process.Init, args: []const [:0]const u8) !u8 {
    return runClientWithDisplay(init, args, null);
}

/// A host display connection for an exec job. An X11 display also names its job field.
pub const Display = struct { fd: linux.fd_t, field: ?[:0]const u8 = null };

pub fn runClientWithDisplay(init: std.process.Init, given: []const [:0]const u8, display: ?Display) !u8 {
    // `exec --host-dotfiles <name> ...` keeps the dotfiles of the home in the guest.
    const host_dotfiles = given.len >= 2 and std.mem.eql(u8, given[0], "exec") and std.mem.eql(u8, given[1], "--host-dotfiles");
    const command_args = if (host_dotfiles) args: {
        const without = try init.arena.allocator().alloc([:0]const u8, given.len - 1);
        without[0] = given[0];
        @memcpy(without[1..], given[2..]);
        break :args without;
    } else given;
    const command = std.meta.stringToEnum(Command, command_args[0]) orelse return error.InvalidRequest;
    var usb_specs: std.ArrayList([:0]const u8) = .empty;
    var volume_texts: std.ArrayList([:0]const u8) = .empty;
    var limits: brackish.Limits = .{};
    const usb_stripped = if (command == .start) try splitUsbOptions(init.arena.allocator(), command_args, &usb_specs) else command_args;
    const volume_stripped = if (command == .start) try splitVolumeOptions(init.arena.allocator(), usb_stripped, &volume_texts) else usb_stripped;
    const args = if (command == .start or command == .update)
        try brackish.Limits.split(init.arena.allocator(), volume_stripped, &limits)
    else
        volume_stripped;
    var started_name: [64]u8 = undefined;
    var started_len: usize = 0;
    const expected: usize = switch (command) {
        .start => 3,
        .list, .images => 1,
        .dmesg => if (args.len == 2) 2 else 1,
        .ps => if (args.len == 2 and std.mem.eql(u8, args[1], "--all")) 2 else 1,
        .stop, .rm, .rmi => 2,
        .update => 2,
        .import => if (args.len == 3) 3 else 2,
        .exec => 0,
        .desktop_input, .build_root, .mount, .volumes => return error.InvalidRequest,
        .volume => if (args.len == 2 and std.mem.eql(u8, args[1], "ls")) 2 else 3,
        .usb => if (args.len == 3 and std.mem.eql(u8, args[1], "list")) 3 else 4,
    };
    if (command == .exec) {
        if (args.len < 2 or !storage.validName(args[1]) or (args.len >= 3 and !std.fs.path.isAbsolute(args[2]))) return error.InvalidRequest;
    } else if (args.len != expected and !(command == .start and args.len < 3)) return error.InvalidRequest;
    if (command == .update and limits.isEmpty()) return error.InvalidRequest;
    const volume_lines = if (command == .start) try planVolumes(init, args, volume_texts.items) else &.{};
    const fd = try connectClient(init);
    defer _ = linux.close(fd);
    var terminal = if (command == .exec) try @import("exec_terminal.zig").open() else null;
    defer if (terminal) |*tty| tty.close();
    const display_field = if (display) |value| value.field else null;
    const fields = if (command == .start or command == .update) blk: {
        const allocator = init.arena.allocator();
        var limits_buffer: [256]u8 = undefined;
        const text = try allocator.dupeSentinel(u8, limits.encode(&limits_buffer) catch return error.RequestTooLarge, 0);
        const named = if (args.len > 1) args[1] else "";
        if (command == .update) break :blk try allocator.dupe([:0]const u8, &.{ args[0], named, text });
        break :blk try allocator.dupe([:0]const u8, &.{ args[0], named, if (args.len > 2) args[2] else "", text });
    } else if (command == .exec and (terminal != null or args.len == 2 or display_field != null or host_dotfiles)) blk: {
        const allocator = init.arena.allocator();
        var formatted: std.ArrayList([:0]const u8) = .empty;
        try formatted.appendSlice(allocator, args[0..2]);
        if (host_dotfiles) try formatted.append(allocator, JobChannel.host_dotfiles_field);
        if (terminal != null) {
            const term = init.environ_map.get("TERM") orelse "dumb";
            const guest_term = if (std.mem.eql(u8, term, "xterm-ghostty")) "xterm" else term;
            try formatted.append(allocator, try std.fmt.allocPrintSentinel(allocator, "TERM={s}", .{guest_term}, 0));
        }
        if (display_field) |field| try formatted.append(allocator, field);
        try formatted.appendSlice(allocator, if (args.len == 2) &.{"/bin/sh"} else args[2..]);
        break :blk formatted.items;
    } else args;
    var packet: [JobChannel.max_payload]u8 = undefined;
    var length: usize = 0;
    for (fields, 0..) |arg, index| {
        const field = if (command == .import and index == 1 and !std.fs.path.isAbsolute(arg))
            try std.Io.Dir.cwd().realPathFileAlloc(init.io, arg, init.arena.allocator())
        else
            arg;
        if (field.len >= packet.len - length) return error.RequestTooLarge;
        if (index != 0) {
            packet[length] = 0;
            length += 1;
        }
        @memcpy(packet[length..][0..field.len], field);
        length += field.len;
    }
    if (command == .exec) {
        packet[length] = 0;
        const stdio: JobChannel.Descriptors = if (terminal) |tty| .{ tty.slave, tty.slave, tty.slave, fd } else .{ 0, 1, 2, fd };
        if (display) |value| {
            try JobChannel.send(fd, packet[0 .. length + 1], &(stdio ++ .{value.fd}));
        } else {
            try JobChannel.send(fd, packet[0 .. length + 1], &stdio);
        }
        if (terminal) |*tty| try tty.relay(init.io, fd);
    } else {
        try send(fd, packet[0..length]);
    }
    while (true) {
        const response = try receive(fd, &packet);
        switch (response[0]) {
            'L' => {
                if (command == .start and args.len < 2) {
                    const name = std.mem.trimEnd(u8, response[1..], "\n");
                    started_len = @min(name.len, started_name.len);
                    @memcpy(started_name[0..started_len], name[0..started_len]);
                }
                try std.Io.File.stdout().writeStreamingAll(init.io, response[1..]);
            },
            'K' => break,
            'X' => if (response.len == 2 and command == .exec) return response[1] else return error.InvalidDaemonResponse,
            'E' => {
                guest.writeDiagnostic(init.io, "brackish: {s}\n", .{response[1..]});
                return 1;
            },
            else => return error.InvalidDaemonResponse,
        }
    }
    const name = if (args.len >= 2) args[1] else started_name[0..started_len];
    for (volume_lines) |line| {
        const code = try runMountRequest(init, name, brackish.VolumeSpec.parse(line) catch return error.InvalidVolume, false);
        if (code != 0) return code;
    }
    if (usb_specs.items.len != 0) {
        for (usb_specs.items) |spec| {
            const code = try runUsbRequest(init, &.{ "usb", "attach", name, spec });
            if (code != 0) return code;
        }
    }
    return 0;
}

/// Takes the `--usb <spec>` pairs out of a start command.
fn splitUsbOptions(allocator: std.mem.Allocator, args: []const [:0]const u8, specs: *std.ArrayList([:0]const u8)) ![]const [:0]const u8 {
    var kept: std.ArrayList([:0]const u8) = .empty;
    var index: usize = 0;
    while (index < args.len) : (index += 1) {
        if (std.mem.eql(u8, args[index], "--usb")) {
            index += 1;
            if (index == args.len) return error.InvalidRequest;
            try specs.append(allocator, args[index]);
        } else try kept.append(allocator, args[index]);
    }
    return kept.items;
}

/// Takes the `-v <spec>` and `--volume <spec>` pairs out of a start command.
fn splitVolumeOptions(allocator: std.mem.Allocator, args: []const [:0]const u8, specs: *std.ArrayList([:0]const u8)) ![]const [:0]const u8 {
    var kept: std.ArrayList([:0]const u8) = .empty;
    var index: usize = 0;
    while (index < args.len) : (index += 1) {
        if (std.mem.eql(u8, args[index], "-v") or std.mem.eql(u8, args[index], "--volume")) {
            index += 1;
            if (index == args.len) return error.InvalidRequest;
            try specs.append(allocator, args[index]);
        } else try kept.append(allocator, args[index]);
    }
    return kept.items;
}

/// The volume lines to mount after a start. Without `-v` an instance that was started before gets its saved volumes.
fn planVolumes(init: std.process.Init, args: []const [:0]const u8, texts: []const [:0]const u8) ![]const []const u8 {
    const allocator = init.arena.allocator();
    var lines: std.ArrayList([]const u8) = .empty;
    for (texts) |text| {
        const spec = brackish.VolumeSpec.parse(text) catch return error.InvalidVolume;
        var buffer: [JobChannel.max_payload]u8 = undefined;
        try lines.append(allocator, try allocator.dupe(u8, spec.format(&buffer) catch return error.InvalidVolume));
    }
    if (args.len < 2) return lines.items;
    const saved = try savedVolumes(init, args[1]);
    var previous: std.ArrayList([]const u8) = .empty;
    var parts = std.mem.splitScalar(u8, saved, '\n');
    while (parts.next()) |line| {
        if (line.len != 0) try previous.append(allocator, line);
    }
    if (lines.items.len == 0) return previous.items;
    if (previous.items.len == 0) return lines.items;
    if (previous.items.len != lines.items.len) return error.InstanceVolumesMismatch;
    for (previous.items, lines.items) |old, new| {
        if (!std.mem.eql(u8, old, new)) return error.InstanceVolumesMismatch;
    }
    return lines.items;
}

/// Asks the daemon for the volume lines saved for an instance.
fn savedVolumes(init: std.process.Init, name: []const u8) ![]const u8 {
    const fd = try connectClient(init);
    defer _ = linux.close(fd);
    var packet: [JobChannel.max_payload]u8 = undefined;
    try send(fd, std.fmt.bufPrint(&packet, "volumes\x00{s}", .{name}) catch return error.RequestTooLarge);
    var text: std.ArrayList(u8) = .empty;
    while (true) {
        const response = try receive(fd, &packet);
        switch (response[0]) {
            'L' => try text.appendSlice(init.arena.allocator(), response[1..]),
            'K' => return text.items,
            'E' => {
                guest.writeDiagnostic(init.io, "brackish: {s}\n", .{response[1..]});
                return error.VolumeListUnavailable;
            },
            else => return error.InvalidDaemonResponse,
        }
    }
}

/// Asks the daemon to mount one volume in a running instance. A host path goes over as a descriptor.
pub fn runMountRequest(init: std.process.Init, instance: []const u8, spec: brackish.VolumeSpec, transient: bool) !u8 {
    const fd = try connectClient(init);
    defer _ = linux.close(fd);
    var source = fd;
    if (spec.isPath()) {
        var path: [linux.PATH_MAX:0]u8 = undefined;
        if (spec.source.len >= path.len) return error.InvalidVolume;
        @memcpy(path[0..spec.source.len], spec.source);
        path[spec.source.len] = 0;
        source = try checkedFd(linux.openat(linux.AT.FDCWD, &path, .{ .PATH = true, .CLOEXEC = true }, 0));
    }
    defer if (source != fd) {
        _ = linux.close(source);
    };
    var packet: [JobChannel.max_payload]u8 = undefined;
    const text = std.fmt.bufPrint(&packet, "mount\x00{s}\x00{s}\x00{s}\x00{s}{s}", .{
        instance, spec.destination, if (spec.read_only) "ro" else "rw", spec.source, if (transient) "\x00transient" else "",
    }) catch return error.RequestTooLarge;
    try JobChannel.send(fd, text, &.{source});
    return awaitStatus(init, fd);
}

fn runUsbRequest(init: std.process.Init, fields: []const []const u8) !u8 {
    const fd = try connectClient(init);
    defer _ = linux.close(fd);
    var packet: [JobChannel.max_payload]u8 = undefined;
    var length: usize = 0;
    for (fields, 0..) |field, index| {
        if (field.len >= packet.len - length - 1) return error.RequestTooLarge;
        if (index != 0) {
            packet[length] = 0;
            length += 1;
        }
        @memcpy(packet[length..][0..field.len], field);
        length += field.len;
    }
    try send(fd, packet[0..length]);
    return awaitStatus(init, fd);
}

/// Prints the lines of a reply and returns the exit code that its last packet gives.
fn awaitStatus(init: std.process.Init, fd: linux.fd_t) !u8 {
    var packet: [JobChannel.max_payload]u8 = undefined;
    while (true) {
        const response = try receive(fd, &packet);
        switch (response[0]) {
            'L' => try std.Io.File.stdout().writeStreamingAll(init.io, response[1..]),
            'K' => return 0,
            'E' => {
                guest.writeDiagnostic(init.io, "brackish: {s}\n", .{response[1..]});
                return 1;
            },
            else => return error.InvalidDaemonResponse,
        }
    }
}

fn bindListener(path: [:0]const u8) !linux.fd_t {
    var info: linux.Statx = undefined;
    switch (linux.errno(linux.statx(linux.AT.FDCWD, path, linux.AT.SYMLINK_NOFOLLOW, .{ .TYPE = true, .UID = true }, &info))) {
        .SUCCESS => {
            if (!info.mask.TYPE or !info.mask.UID or info.uid != linux.geteuid() or info.mode & linux.S.IFMT != linux.S.IFSOCK)
                return error.ControlSocketUnavailable;
            if (linux.errno(linux.unlinkat(linux.AT.FDCWD, path, 0)) != .SUCCESS) return error.ControlSocketUnavailable;
        },
        .NOENT => {},
        else => return error.ControlSocketUnavailable,
    }
    const listener = try newSocket();
    errdefer _ = linux.close(listener);
    const addr = try address(path);
    const previous_mask = linux.syscall1(.umask, 0o177);
    const bound = linux.bind(listener, @ptrCast(&addr), addressSize(path));
    _ = linux.syscall1(.umask, previous_mask);
    if (linux.errno(bound) != .SUCCESS) return error.ControlSocketUnavailable;
    errdefer _ = linux.unlinkat(linux.AT.FDCWD, path, 0);
    if (linux.errno(linux.listen(listener, 16)) != .SUCCESS) return error.ControlSocketUnavailable;
    return listener;
}

/// The group that the systemd socket unit gives the system socket.
const socket_group = "brackish";

/// Give the system socket to the socket group with mode 0660, as the
/// systemd socket unit does. Without the group, only root can connect.
fn shareSystemSocket(init: std.process.Init, path: [:0]const u8) !void {
    const gid = groupId(init, socket_group) orelse return;
    // Change the owner first. The mode opens the socket only to that group.
    if (linux.errno(linux.fchownat(linux.AT.FDCWD, path, 0, gid, linux.AT.SYMLINK_NOFOLLOW)) != .SUCCESS or
        linux.errno(linux.fchmodat(linux.AT.FDCWD, path, 0o660)) != .SUCCESS)
        return error.ControlSocketUnavailable;
}

/// Find a group ID in /etc/group.
fn groupId(init: std.process.Init, name: []const u8) ?linux.gid_t {
    const groups = std.Io.Dir.cwd().readFileAlloc(init.io, "/etc/group", init.arena.allocator(), .limited(4 * 1024 * 1024)) catch return null;
    var lines = std.mem.splitScalar(u8, groups, '\n');
    while (lines.next()) |line| {
        var fields = std.mem.splitScalar(u8, line, ':');
        if (!std.mem.eql(u8, fields.next() orelse continue, name)) continue;
        _ = fields.next() orelse continue; // password
        return std.fmt.parseInt(linux.gid_t, fields.next() orelse continue, 10) catch null;
    }
    return null;
}

fn systemListener(init: std.process.Init, path: [:0]const u8) !?linux.fd_t {
    const pid = init.environ_map.get("LISTEN_PID") orelse return null;
    if ((std.fmt.parseInt(usize, pid, 10) catch return error.InvalidControlSocket) != linux.getpid()) return null;
    if (linux.geteuid() != 0 or !std.mem.eql(u8, path, storage.system_socket) or
        !std.mem.eql(u8, init.environ_map.get("LISTEN_FDS") orelse "", "1"))
        return error.InvalidControlSocket;
    const fd = 3;
    var local: linux.sockaddr.un = .{ .path = @splat(0) };
    var len: linux.socklen_t = @sizeOf(linux.sockaddr.un);
    if (linux.errno(linux.getsockname(fd, @ptrCast(&local), &len)) != .SUCCESS or
        local.family != linux.AF.UNIX or len != addressSize(path) or
        !std.mem.eql(u8, local.path[0..path.len], path))
        return error.InvalidControlSocket;
    var value: c_int = 0;
    for ([_]u32{ linux.SO.TYPE, linux.SO.ACCEPTCONN }, [_]c_int{ linux.SOCK.SEQPACKET, 1 }) |option, expected| {
        len = @sizeOf(c_int);
        if (linux.errno(linux.getsockopt(fd, linux.SOL.SOCKET, option, std.mem.asBytes(&value), &len)) != .SUCCESS or
            len != @sizeOf(c_int) or value != expected)
            return error.InvalidControlSocket;
    }
    if (linux.errno(linux.fcntl(fd, linux.F.SETFD, linux.FD_CLOEXEC)) != .SUCCESS)
        return error.InvalidControlSocket;
    return fd;
}

fn connectClient(init: std.process.Init) !linux.fd_t {
    const path = try storage.socket(init);
    return connectControl(path, false) catch |err| switch (err) {
        error.DaemonUnavailable => if (linux.geteuid() != 0 and init.environ_map.get("BRACKISH_DAEMON_DIR") == null)
            connectControl(storage.system_socket, true)
        else
            err,
        else => err,
    };
}

fn connectControl(path: [:0]const u8, system: bool) !linux.fd_t {
    const addr = try address(path);
    const fd = try newSocket();
    errdefer _ = linux.close(fd);
    switch (linux.errno(linux.connect(fd, &addr, addressSize(path)))) {
        .SUCCESS => {},
        .NOENT, .CONNREFUSED => return error.DaemonUnavailable,
        .ACCES => return if (system) error.DaemonUnavailable else error.DaemonConnectFailed,
        else => return error.DaemonConnectFailed,
    }
    if (!peerIsUid(fd, if (system) 0 else linux.geteuid())) return error.InvalidDaemonPeer;
    return fd;
}

pub const DesktopClient = struct {
    fd: linux.fd_t,

    pub const Devices = struct {
        input: brackish.DesktopInput,
        audio: ?linux.fd_t,

        pub fn deinit(self: Devices) void {
            self.input.deinit();
            if (self.audio) |fd| _ = linux.close(fd);
        }
    };

    pub fn openDevices(init: std.process.Init, id: []const u8) !Devices {
        const fd = try connectClient(init);
        defer _ = linux.close(fd);
        var command: [96]u8 = undefined;
        try send(fd, try std.fmt.bufPrint(&command, "desktop_input\x00{s}", .{id}));
        var ready = [_]std.posix.pollfd{.{ .fd = fd, .events = std.posix.POLL.IN, .revents = 0 }};
        if (try std.posix.poll(&ready, 10_000) == 0) return error.DesktopInputUnavailable;
        var packet: [JobChannel.max_payload]u8 = undefined;
        const reply = (JobChannel.receive(fd, &packet) catch return error.DesktopInputUnavailable) orelse
            return error.DesktopInputUnavailable;
        errdefer reply.deinit();
        if (!std.mem.eql(u8, reply.payload, "K") or (reply.files().len != 2 and reply.files().len != 3))
            return error.InvalidDaemonResponse;
        return .{
            .input = .{ .keyboard = reply.descriptors[0], .mouse = reply.descriptors[1] },
            .audio = if (reply.files().len == 3) reply.descriptors[2] else null,
        };
    }

    pub const Scanout = struct {
        queue_fd: linux.fd_t,
        event_fd: linux.fd_t,
        buffers: brackish.Framebuffer.FlipBuffers,
    };

    pub fn start(init: std.process.Init, args: []const [:0]const u8, wayland_path: []const u8, display: brackish.Framebuffer.Session, present_fd: linux.fd_t, scanout: ?Scanout) !DesktopClient {
        const fd = try connectClient(init);
        errdefer _ = linux.close(fd);
        const wayland = try connectWayland(wayland_path);
        defer _ = linux.close(wayland);
        var packet: [JobChannel.max_payload]u8 = undefined;
        const header = std.fmt.bufPrint(&packet, "exec\x00{s}\x00DESKTOP={d},{d},{d}\x00", .{
            args[0], display.geometry.width, display.geometry.height, if (scanout) |direct| direct.buffers.pitch else 0,
        }) catch return error.RequestTooLarge;
        var used = header.len;
        for (args[1..]) |arg| {
            if (arg.len >= packet.len - used) return error.RequestTooLarge;
            @memcpy(packet[used..][0..arg.len], arg);
            used += arg.len;
            packet[used] = 0;
            used += 1;
        }
        const base = [_]linux.fd_t{ 0, 1, 2, fd, wayland, display.fd, present_fd };
        if (scanout) |direct| {
            try JobChannel.send(fd, packet[0..used], &(base ++ .{ direct.queue_fd, direct.event_fd } ++ direct.buffers.descriptors));
        } else {
            try JobChannel.send(fd, packet[0..used], &base);
        }
        var ready = [_]std.posix.pollfd{.{ .fd = fd, .events = std.posix.POLL.IN, .revents = 0 }};
        if (try std.posix.poll(&ready, 10_000) == 0) return error.DesktopStartupTimedOut;
        const response = try receive(fd, &packet);
        if (!std.mem.eql(u8, response, "R")) {
            if (response[0] == 'E') guest.writeDiagnostic(init.io, "brackish: {s}\n", .{response[1..]});
            return error.DesktopStartupFailed;
        }
        return .{ .fd = fd };
    }

    pub fn wait(self: DesktopClient, io: std.Io) !?u8 {
        var packet: [256]u8 = undefined;
        const result = linux.recvfrom(self.fd, &packet, packet.len, linux.MSG.DONTWAIT | linux.MSG.TRUNC, null, null);
        switch (linux.errno(result)) {
            .INTR, .AGAIN => return null,
            .SUCCESS => {},
            else => return error.DaemonReceiveFailed,
        }
        if (result == 2 and packet[0] == 'X') return packet[1];
        if (result > 1 and result <= packet.len and packet[0] == 'E') {
            guest.writeDiagnostic(io, "brackish: {s}\n", .{packet[1..result]});
            return 1;
        }
        return error.InvalidDaemonResponse;
    }

    pub fn deinit(self: DesktopClient) void {
        _ = linux.shutdown(self.fd, linux.SHUT.RDWR);
        _ = linux.close(self.fd);
    }
};

pub fn resolveBuildRoot(init: std.process.Init, id: []const u8) ![:0]const u8 {
    if (!storage.validName(id)) return error.InvalidImageName;
    const fd = try connectClient(init);
    defer _ = linux.close(fd);
    var command: [96]u8 = undefined;
    try send(fd, try std.fmt.bufPrint(&command, "build_root\x00{s}", .{id}));
    var response: [packet_capacity]u8 = undefined;
    const packet = try receive(fd, &response);
    if (packet[0] == 'E') {
        guest.writeDiagnostic(init.io, "brackish: {s}\n", .{packet[1..]});
        return error.NixBuilderRootUnavailable;
    }
    if (packet[0] != 'L' or !std.fs.path.isAbsolute(packet[1..])) return error.InvalidDaemonResponse;
    return init.arena.allocator().dupeSentinel(u8, packet[1..], 0);
}

pub fn connectWayland(path: []const u8) !linux.fd_t {
    var addr: linux.sockaddr.un = .{ .path = @splat(0) };
    if (!std.fs.path.isAbsolute(path) or path.len >= addr.path.len) return error.InvalidWaylandDisplayPath;
    @memcpy(addr.path[0..path.len], path);
    const opened = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(opened) != .SUCCESS) return error.WaylandSocketOpenFailed;
    const fd: linux.fd_t = @intCast(opened);
    errdefer _ = linux.close(fd);
    if (linux.errno(linux.connect(fd, @ptrCast(&addr), addressSize(path))) != .SUCCESS)
        return error.WaylandDisplayConnectFailed;
    return fd;
}

fn address(path: []const u8) !linux.sockaddr.un {
    var addr: linux.sockaddr.un = .{ .path = @splat(0) };
    if (!std.fs.path.isAbsolute(path) or path.len >= addr.path.len) return error.InvalidControlSocketPath;
    @memcpy(addr.path[0..path.len], path);
    return addr;
}

fn addressSize(path: []const u8) linux.socklen_t {
    return @intCast(@offsetOf(linux.sockaddr.un, "path") + path.len + 1);
}

fn checkedFd(result: usize) !linux.fd_t {
    if (linux.errno(result) != .SUCCESS) return error.ControlSocketUnavailable;
    return @intCast(result);
}

fn newSocket() !linux.fd_t {
    return checkedFd(linux.socket(linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC, 0));
}

fn sameOwner(fd: linux.fd_t) bool {
    return peerIsUid(fd, linux.geteuid());
}

const Peer = extern struct { pid: linux.pid_t, uid: linux.uid_t, gid: linux.gid_t };

fn peerCredentials(fd: linux.fd_t) ?Peer {
    var peer: Peer = undefined;
    var size: linux.socklen_t = @sizeOf(Peer);
    if (linux.errno(linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.PEERCRED, std.mem.asBytes(&peer), &size)) != .SUCCESS or
        size != @sizeOf(Peer)) return null;
    return peer;
}

/// A root daemon mounts as root, so it checks the volume source with the caller's
/// IDs and groups first. The checked IDs apply to this thread only.
fn requireCallerAccess(client: linux.fd_t, source: linux.fd_t, read_only: bool) !void {
    if (linux.geteuid() != 0) return;
    const peer = peerCredentials(client) orelse return error.DaemonAccessDenied;
    if (peer.uid == 0) return;
    var groups: [256]linux.gid_t = undefined;
    var size: linux.socklen_t = @sizeOf(@TypeOf(groups));
    if (linux.errno(linux.getsockopt(client, linux.SOL.SOCKET, linux.SO.PEERGROUPS, std.mem.sliceAsBytes(&groups).ptr, &size)) != .SUCCESS)
        return error.DaemonAccessDenied;
    var saved: [256]linux.gid_t = undefined;
    const saved_count = linux.getgroups(saved.len, &saved);
    if (linux.errno(saved_count) != .SUCCESS) return error.DaemonAccessDenied;
    var info: linux.Statx = undefined;
    if (linux.errno(linux.statx(source, "", linux.AT.EMPTY_PATH, .{ .TYPE = true }, &info)) != .SUCCESS)
        return error.VolumeSourceUnavailable;
    const directory = info.mode & linux.S.IFMT == linux.S.IFDIR;
    const mode: linux.mode_t = linux.R_OK | @as(linux.mode_t, if (directory) linux.X_OK else 0) |
        @as(linux.mode_t, if (read_only) 0 else linux.W_OK);

    if (linux.errno(linux.setgroups(size / @sizeOf(linux.gid_t), &groups)) != .SUCCESS) return error.DaemonAccessDenied;
    defer _ = linux.setgroups(saved_count, &saved);
    _ = linux.syscall1(.setfsgid, peer.gid);
    defer _ = linux.syscall1(.setfsgid, 0);
    _ = linux.syscall1(.setfsuid, peer.uid);
    defer _ = linux.syscall1(.setfsuid, 0);
    const access_flags = 0x200 | linux.AT.EMPTY_PATH; // AT_EACCESS uses the fs IDs set above.
    if (linux.errno(linux.faccessat(source, "", mode, access_flags)) != .SUCCESS) return error.VolumeAccessDenied;
}

fn peerIsUid(fd: linux.fd_t, uid: linux.uid_t) bool {
    const peer = peerCredentials(fd) orelse return false;
    return peer.uid == uid;
}

fn send(fd: linux.fd_t, packet: []const u8) !void {
    while (true) {
        const result = linux.sendto(fd, packet.ptr, packet.len, linux.MSG.NOSIGNAL, null, 0);
        if (linux.errno(result) == .INTR) continue;
        if (result != packet.len) return error.DaemonSendFailed;
        return;
    }
}

fn receive(fd: linux.fd_t, packet: []u8) ![]const u8 {
    while (true) {
        const result = linux.recvfrom(fd, packet.ptr, packet.len, linux.MSG.TRUNC, null, null);
        if (linux.errno(result) == .INTR) continue;
        if (linux.errno(result) != .SUCCESS or result == 0 or result > packet.len) return error.DaemonReceiveFailed;
        return packet[0..result];
    }
}

/// Copy the end of a failed instance's console log to stderr before the workspace is removed.
fn reportConsole(workspace: linux.fd_t) void {
    const opened = linux.openat(workspace, "console.log", .{ .CLOEXEC = true, .NOFOLLOW = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return;
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    var stat: linux.Statx = undefined;
    if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .SIZE = true }, &stat)) != .SUCCESS) return;
    var buffer: [4096]u8 = undefined;
    const offset = stat.size -| buffer.len;
    const length = linux.pread(fd, &buffer, buffer.len, @intCast(offset));
    if (linux.errno(length) != .SUCCESS or length == 0) return;
    _ = linux.write(2, &buffer, length);
}
