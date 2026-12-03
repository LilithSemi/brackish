const std = @import("std");
const brackish = @import("brackish");
const linux = std.os.linux;
const guest_launch = @import("guest_launch.zig");

pub fn main(init: std.process.Init) !u8 {
    // A guest exec into this binary keeps the guest rdtsc trap.
    brackish.enableTimestampCounter();
    const allocator = init.arena.allocator();
    const args = try init.minimal.args.toSlice(allocator);
    if (args.len != 0 and std.mem.eql(u8, args[0], brackish.exec_argv0))
        return resumeGuestExec(init, args) catch |err| {
            guest_launch.writeDiagnostic(init.io, "brackish: guest exec: {s}\n", .{@errorName(err)});
            return 127;
        };
    if (args.len >= 2) {
        const daemon = @import("daemon.zig");
        if (std.mem.eql(u8, args[1], "daemon") and args.len == 2) {
            try daemon.serve(init);
            return 0;
        }
        for ([_][]const u8{ "start", "list", "ps", "stop", "rm", "exec", "dmesg" }) |command| {
            if (!std.mem.eql(u8, args[1], command)) continue;
            return daemon.runClient(init, args[1..]) catch |err| {
                guest_launch.writeDiagnostic(init.io, "brackish: {s}: {s}\n", .{ command, @errorName(err) });
                return 1;
            };
        }
    }
    if (args.len >= 2) {
        const command = args[1];
        const images = std.mem.eql(u8, command, "images");
        const remove = std.mem.eql(u8, command, "rmi");
        const import = std.mem.eql(u8, command, "import");
        if (images or remove or import) {
            if ((images and args.len != 2) or (remove and args.len != 3) or
                (import and (args.len < 3 or args.len > 4)))
            {
                guest_launch.writeDiagnostic(init.io, "usage: brackish images | rmi <image> | import <disk image> [name]\n", .{});
                return 2;
            }
            return runImageCommand(init, args[1..]) catch |err| {
                guest_launch.writeDiagnostic(init.io, "brackish: {s}: {s}\n", .{ command, @errorName(err) });
                return 1;
            };
        }
    }
    if (args.len >= 2 and std.mem.eql(u8, args[1], "nix-builder")) {
        if (args.len != 4) {
            guest_launch.writeDiagnostic(init.io, "usage: brackish nix-builder <image, container-id, or absolute rootfs> <build.json>\n", .{});
            return 2;
        }
        return @import("nix_builder.zig").run(init, args[2], args[3]) catch |err| {
            guest_launch.writeDiagnostic(init.io, "brackish: nix-builder: {s}\n", .{@errorName(err)});
            return 1;
        };
    }
    if (args.len >= 3 and std.mem.eql(u8, args[1], "desktop"))
        return @import("desktop.zig").run(init, args[2..]) catch |err| {
            guest_launch.writeDiagnostic(init.io, "brackish: desktop: {s}\n", .{@errorName(err)});
            return 1;
        };
    if (args.len >= 3 and std.mem.eql(u8, args[1], "window"))
        return runWindow(init, args[2..]) catch |err| {
            guest_launch.writeDiagnostic(init.io, "brackish: window: {s}\n", .{@errorName(err)});
            return 1;
        };
    guest_launch.writeDiagnostic(init.io, "usage: brackish desktop <container-id> [<absolute guest executable> [args...]]\n       brackish window <container-id> <absolute guest executable> [args...]\n       brackish daemon\n       brackish start [name [image or rootfs]]\n       brackish list\n       brackish ps [--all]\n       brackish dmesg [name]\n       brackish stop <name>\n       brackish rm <name>\n       brackish exec <name> [<absolute guest executable> [args...]]\n       brackish images\n       brackish rmi <image>\n       brackish import <disk image> [name]\n       brackish nix-builder <image, container-id, or absolute rootfs> <build.json>\n", .{});
    return 2;
}

fn runWindow(init: std.process.Init, guest_args: []const [:0]const u8) !u8 {
    const allocator = init.arena.allocator();
    const host_env = init.environ_map;
    const display = host_env.get("WAYLAND_DISPLAY") orelse "wayland-0";
    if (display.len == 0) return error.InvalidWaylandDisplayPath;
    const runtime = host_env.get("XDG_RUNTIME_DIR");
    const socket = if (std.fs.path.isAbsolute(display)) display else try std.fs.path.join(allocator, &.{ runtime orelse return error.MissingRuntimeDirectory, display });
    if (guest_args.len < 2 or !@import("storage.zig").validName(guest_args[0]) or !std.fs.path.isAbsolute(guest_args[1]))
        return error.InvalidRequest;
    const fd = try @import("daemon.zig").connectWayland(socket);
    defer _ = linux.close(fd);
    const args = try allocator.alloc([:0]const u8, guest_args.len + 1);
    args[0] = "exec";
    @memcpy(args[1..], guest_args);
    return @import("daemon.zig").runClientWithDisplay(init, args, fd);
}

fn runImageCommand(init: std.process.Init, args: []const [:0]const u8) !u8 {
    const storage = @import("storage.zig");
    const images = @import("image_commands.zig");
    const code = @import("daemon.zig").runClient(init, args) catch |err| switch (err) {
        error.DaemonUnavailable => {
            if (std.mem.eql(u8, args[0], "images")) {
                try storage.listImages(init, init.io, images.writeImageLine);
            } else if (std.mem.eql(u8, args[0], "rmi")) {
                try images.removeImage(init, args[1]);
            } else {
                try images.importImage(init, args[1], if (args.len == 3) args[2] else "default");
            }
            return 0;
        },
        else => return err,
    };
    return code;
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
