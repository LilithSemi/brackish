const std = @import("std");
const brackish = @import("brackish");
const linux = std.os.linux;
const guest_launch = @import("guest_launch.zig");

pub fn main(init: std.process.Init) !u8 {
    const allocator = init.arena.allocator();
    const args = try init.minimal.args.toSlice(allocator);
    if (args.len != 0 and std.mem.eql(u8, args[0], brackish.exec_argv0))
        return resumeGuestExec(init, args) catch |err| {
            guest_launch.writeDiagnostic(init.io, "brackish: guest exec: {s}\n", .{@errorName(err)});
            return 127;
        };
    if (args.len >= 2 and std.mem.eql(u8, args[1], "nix-builder")) {
        if (args.len != 4) {
            guest_launch.writeDiagnostic(init.io, "usage: brackish nix-builder <rootfs> <build.json>\n", .{});
            return 2;
        }
        return @import("nix_builder.zig").run(init, args[2], args[3]) catch |err| {
            guest_launch.writeDiagnostic(init.io, "brackish: nix-builder: {s}\n", .{@errorName(err)});
            return 1;
        };
    }
    if (args.len >= 3 and std.mem.eql(u8, args[1], "desktop"))
        return @import("desktop.zig").run(init, args[2..]);
    if (args.len >= 3 and std.mem.eql(u8, args[1], "window"))
        return runWindow(init, args[2..]) catch |err| {
            guest_launch.writeDiagnostic(init.io, "brackish: window: {s}\n", .{@errorName(err)});
            return 1;
        };
    if (args.len < 3 or !std.mem.eql(u8, args[1], "run")) {
        guest_launch.writeDiagnostic(init.io, "usage: brackish <run|desktop|window> <rootfs> [<absolute guest executable> [args...]]\n       brackish nix-builder <rootfs> <build.json>\n", .{});
        return 2;
    }
    const guest_path = if (args.len >= 4) args[3] else "/bin/sh";
    const read_only = switch (linux.errno(linux.faccessat(linux.AT.FDCWD, args[2], linux.W_OK, 0))) {
        .ACCES, .ROFS => true,
        else => false,
    };
    var bus_path: [linux.PATH_MAX]u8 = undefined;
    if (read_only or std.mem.eql(u8, guest_path, "/sbin/launchd") or
        guest_launch.sessionBusSocket(init.io, init.environ_map, &bus_path) != null or
        try brackish.Account.fromEnvironment(allocator, init.environ_map) != null)
        return runTemporaryGuest(init, args[2..], null) catch |err| {
            guest_launch.writeDiagnostic(init.io, "brackish: {s}: {s}\n", .{ args[2], @errorName(err) });
            return 1;
        };
    const environment = brackish.Environment.open(init.io, allocator, args[2]) catch |err| {
        guest_launch.writeDiagnostic(init.io, "brackish: {s}: {s}\n", .{ args[2], @errorName(err) });
        return 1;
    };
    defer environment.deinit();
    return launch(&environment, guest_path, args[@min(4, args.len)..], init.environ_map) catch |err| {
        guest_launch.writeDiagnostic(init.io, "brackish: {s}: {s}\n", .{ guest_path, @errorName(err) });
        return 1;
    };
}

fn runWindow(init: std.process.Init, guest_args: []const [:0]const u8) !u8 {
    const allocator = init.arena.allocator();
    const host_env = init.environ_map;
    const display = host_env.get("WAYLAND_DISPLAY") orelse "wayland-0";
    if (display.len == 0) return error.InvalidWaylandDisplayPath;
    const runtime = host_env.get("XDG_RUNTIME_DIR");
    const socket = if (std.fs.path.isAbsolute(display)) display else try std.fs.path.join(allocator, &.{ runtime orelse return error.MissingRuntimeDirectory, display });
    return runTemporaryGuest(init, guest_args, socket);
}

fn runTemporaryGuest(init: std.process.Init, guest_args: []const [:0]const u8, socket: ?[]const u8) !u8 {
    const workspace = try guest_launch.createWorkspace(init, init.environ_map.get("XDG_RUNTIME_DIR") orelse "/tmp");
    defer guest_launch.removeWorkspace(init, workspace);
    var child = try guest_launch.Child.start(init, workspace, guest_args, socket != null, null, null);
    defer child.deinit();
    var audio: brackish.AudioOutput = undefined;
    const audio_fd = if (socket != null) guest_launch.startAudio(init, workspace, &audio) else null;
    defer if (audio_fd) |fd| guest_launch.stopAudio(&audio, fd);
    if (socket) |name| try child.sendSocket(name, null);
    if (audio_fd != null) {
        while (true) {
            if (try child.wait(true)) |code| return code;
            audio.dispatch() catch break;
            const interval: linux.timespec = .{ .sec = 0, .nsec = 5 * std.time.ns_per_ms };
            _ = linux.nanosleep(&interval, null);
        }
    }
    return (try child.wait(false)).?;
}

fn launch(environment: *const brackish.Environment, path: [:0]const u8, args: []const [:0]const u8, env: *const std.process.Environ.Map) !u8 {
    var executable = try brackish.Executable.open(environment, path);
    defer executable.deinit();
    return guest_launch.runDirect(&executable, args, env);
}

fn resumeGuestExec(init: std.process.Init, args: []const [:0]const u8) !u8 {
    if (args.len < 9) return error.InvalidGuestArguments;
    const root_fd = try std.fmt.parseInt(linux.fd_t, args[1], 10);
    if (root_fd < 3) return error.InvalidGuestRoot;
    const session = try std.fmt.parseInt(linux.pid_t, args[3], 10);
    if (session <= 0) return error.InvalidGuestSession;
    const argc = try std.fmt.parseInt(usize, args[5], 10);
    const exec_policy_mask = try std.fmt.parseInt(u8, args[6], 10);
    if (exec_policy_mask != 0 and exec_policy_mask & 4 == 0) return error.InvalidGuestArguments;
    if (argc > args.len - 9) return error.InvalidGuestArguments;
    const handoff = try brackish.restoreExecTrace();
    var buffer: [64]u8 = undefined;
    const root = try std.fmt.bufPrint(&buffer, "/proc/self/fd/{d}", .{root_fd});
    var executable = blk: {
        const environment = try brackish.Environment.open(init.io, init.arena.allocator(), root);
        defer environment.deinit();
        if (!handoff) _ = linux.close(root_fd);
        break :blk try brackish.Executable.openForExec(&environment, args[2], args[8]);
    };
    defer executable.deinit();
    if (handoff)
        return executable.enterExistingTrace(args[9..][0..argc], args[4], args[9 + argc ..]);
    executable.exec_policy_mask = exec_policy_mask;
    executable.exec_mach_wire = args[7];
    executable.exec_profile_wire = args[8];
    const outcome = try executable.runInSessionWithArgvStatus(args[9..][0..argc], session, args[4], args[9 + argc ..]);
    return outcome.mirrorSignal();
}
