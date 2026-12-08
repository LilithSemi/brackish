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
        for ([_][]const u8{ "start", "update", "list", "ps", "stop", "rm", "exec", "dmesg", "usb", "volume" }) |command| {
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
    if (args.len >= 2 and std.mem.eql(u8, args[1], "dmg")) {
        return @import("dmg.zig").run(init, args[2..]) catch |err| switch (err) {
            error.InvalidRequest => {
                guest_launch.writeDiagnostic(init.io, "usage: brackish dmg attach <name> <disk image>\n       brackish dmg detach <name> <mount point>\n", .{});
                return 2;
            },
            else => {
                guest_launch.writeDiagnostic(init.io, "brackish: dmg: {s}\n", .{@errorName(err)});
                return 1;
            },
        };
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
    guest_launch.writeDiagnostic(init.io, "usage: brackish desktop <container-id> [<absolute guest executable> [args...]]\n       brackish window <container-id> <absolute guest executable> [args...]\n       brackish daemon\n       brackish start [--usb <device>]... [-v|--volume <source>:<path>[:ro|:rw]]... [--cpus N|--cpuset LIST] [--cpu-quota F] [--memory SIZE] [name [image or rootfs]]\n       brackish update <name> [--cpus N|--cpuset LIST] [--cpu-quota F] [--memory SIZE]\n       brackish usb attach|detach <name> <device>\n       brackish usb list <name>\n       brackish dmg attach <name> <disk image>\n       brackish dmg detach <name> <mount point>\n       brackish volume create <name>\n       brackish volume ls\n       brackish volume rm <name>\n       brackish list\n       brackish ps [--all]\n       brackish dmesg [name]\n       brackish stop <name>\n       brackish rm <name>\n       brackish exec [--host-dotfiles] <name> [<absolute guest executable> [args...]]\n       brackish images\n       brackish rmi <image>\n       brackish import <disk image> [name]\n       brackish nix-builder <image, container-id, or absolute rootfs> <build.json>\n", .{});
    return 2;
}

fn runWindow(init: std.process.Init, guest_args: []const [:0]const u8) !u8 {
    const allocator = init.arena.allocator();
    const host_env = init.environ_map;
    if (guest_args.len < 2 or !@import("storage.zig").validName(guest_args[0]) or !std.fs.path.isAbsolute(guest_args[1]))
        return error.InvalidRequest;
    const args = try allocator.alloc([:0]const u8, guest_args.len + 1);
    args[0] = "exec";
    @memcpy(args[1..], guest_args);
    // Use the same order as Lattice: a Wayland session first, then X11.
    const wayland_session = host_env.get("WAYLAND_DISPLAY") != null or
        std.mem.eql(u8, host_env.get("XDG_SESSION_TYPE") orelse "", "wayland");
    if (!wayland_session) if (host_env.get("DISPLAY")) |display| return runX11Window(init, args, display);
    const display = host_env.get("WAYLAND_DISPLAY") orelse "wayland-0";
    if (display.len == 0) return error.InvalidWaylandDisplayPath;
    const runtime = host_env.get("XDG_RUNTIME_DIR");
    const socket = if (std.fs.path.isAbsolute(display)) display else try std.fs.path.join(allocator, &.{ runtime orelse return error.MissingRuntimeDirectory, display });
    const fd = try @import("daemon.zig").connectWayland(socket);
    defer _ = linux.close(fd);
    return @import("daemon.zig").runClientWithDisplay(init, args, .{ .fd = fd });
}

fn runX11Window(init: std.process.Init, args: []const [:0]const u8, display: []const u8) !u8 {
    const X11 = brackish.X11;
    var field: X11.JobField = .{ .number = try X11.displayNumber(display) };
    var path_buffer: [32]u8 = undefined;
    const opened = linux.openat(linux.AT.FDCWD, X11.socketPath(&path_buffer, field.number), .{ .PATH = true, .CLOEXEC = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return error.X11DisplayNotFound;
    const socket: linux.fd_t = @intCast(opened);
    defer _ = linux.close(socket);
    if (hostX11Cookie(init, field.number)) |cookie| field.cookie = cookie;
    var field_buffer: [X11.field_capacity]u8 = undefined;
    return @import("daemon.zig").runClientWithDisplay(init, args, .{ .fd = socket, .field = field.encode(&field_buffer) });
}

/// The host cookie for a display. A server without a cookie can still accept the guest.
fn hostX11Cookie(init: std.process.Init, number: u8) ?brackish.X11.Cookie {
    var path_buffer: [linux.PATH_MAX]u8 = undefined;
    const path = if (init.environ_map.get("XAUTHORITY")) |value|
        std.fmt.bufPrintSentinel(&path_buffer, "{s}", .{value}, 0) catch return null
    else
        std.fmt.bufPrintSentinel(&path_buffer, "{s}/.Xauthority", .{init.environ_map.get("HOME") orelse return null}, 0) catch return null;
    const opened = linux.openat(linux.AT.FDCWD, path, .{ .CLOEXEC = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return null;
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    var contents: [64 * 1024]u8 = undefined;
    var length: usize = 0;
    while (length < contents.len) {
        const count = linux.read(fd, contents[length..].ptr, contents.len - length);
        if (linux.errno(count) == .INTR) continue;
        if (linux.errno(count) != .SUCCESS) return null;
        if (count == 0) break;
        length += count;
    }
    var names: linux.utsname = undefined;
    if (linux.errno(linux.uname(&names)) != .SUCCESS) return null;
    const hostname = std.mem.sliceTo(&names.nodename, 0);
    return brackish.X11.findCookie(contents[0..length], hostname, number);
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
