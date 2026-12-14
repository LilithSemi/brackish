//! Spawn, sandbox, signal and inspect guest processes and jobs.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const JobChannel = @import("../JobChannel.zig");
const ptrace = linux.PTRACE;
const arm = builtin.cpu.arch == .aarch64;
const descriptor_notification = @import("../descriptor_notification.zig");
const filesystem = @import("../filesystem.zig");
const overlay = @import("../overlay.zig");
const Framebuffer = @import("../Framebuffer.zig");
const guest_process = @import("../process.zig");
const sysctl = @import("../sysctl.zig");
const sandbox_profile = @import("../sandbox_profile.zig");
const trace = @import("../trace.zig");
const trace_events = @import("events.zig");
const trace_guest_memory = @import("guest_memory.zig");
const trace_paths = @import("paths.zig");
const trace_sockets = @import("sockets.zig");
const trace_usb = @import("usb.zig");
const volume_mount = @import("volume_mount.zig");
const X11 = @import("../X11.zig");
const Account = @import("../Account.zig");

const EventBatch = trace_events.EventBatch;
const jobSnapshotRoots = trace_events.jobSnapshotRoots;
const resolveGuestPid = trace_events.resolveGuestPid;
const readGuest = trace_guest_memory.readGuest;
const writeGuest = trace_guest_memory.writeGuest;
const WorkingDirectory = trace_paths.WorkingDirectory;
const anchorGuestPath = trace_paths.anchorGuestPath;
const changeGuestDirectory = trace_paths.changeGuestDirectory;
const darwinFileFlags = trace_paths.darwinFileFlags;
const directoryError = trace_paths.directoryError;
const duplicateGuestDescriptor = trace_paths.duplicateGuestDescriptor;
const guestDirectoryPath = trace_paths.guestDirectoryPath;
const guestOpenFlags = trace_paths.guestOpenFlags;
const readGuestDescriptorStat = trace_paths.readGuestDescriptorStat;
const readGuestPath = trace_paths.readGuestPath;
const darwin_af_inet6 = trace_sockets.darwin_af_inet6;
const Registers = trace.Registers;
const TraceProcesses = trace.TraceProcesses;
const TraceState = trace.TraceState;
const darwinErrno = trace.darwinErrno;
const installArmTraceFilter = trace.installArmTraceFilter;
const killAndReap = trace.killAndReap;
const readRegisters = trace.readRegisters;
const request = trace.request;
const resumeTracee = trace.resumeTracee;
const syscallError = trace.syscallError;
const trace_options = trace.trace_options;
const writeRegisters = trace.writeRegisters;

pub const GuestSandbox = struct {
    id: u64,
    allowed: [4]bool,
    exec_allowed: bool,
    network_denials: u8,
    mach_lookup_denied: bool,
    named_mach: sandbox_profile.NamedMach = .{},
    profile_wire: []const u8 = "",
    filesystem_policy: ?sandbox_profile.Profile = null,
    exec_path_policy: ?sandbox_profile.Profile = null,
    socket_policy: ?sandbox_profile.Profile = null,
    iokit_policy: ?sandbox_profile.Profile = null,
    mach_policy: ?sandbox_profile.Profile = null,

    pub fn execMask(self: GuestSandbox) u8 {
        return 4 | self.network_denials | (@as(u8, @intFromBool(self.mach_lookup_denied)) << 5) | @as(u8, @intFromBool(self.allowed[0])) |
            (@as(u8, @intFromBool(self.allowed[1])) << 1) |
            (@as(u8, @intFromBool(self.allowed[2])) << 6) |
            (@as(u8, @intFromBool(self.allowed[3])) << 7);
    }

    pub fn restore(mask: u8, mach_wire: []const u8, profile_wire: []const u8, storage: std.mem.Allocator) !?GuestSandbox {
        if (mask == 0) return if (mach_wire.len == 0 and profile_wire.len == 0) null else error.InvalidProfile;
        const retained: ?sandbox_profile.Profile = if (profile_wire.len == 0) null else blk: {
            var buffer: [sandbox_profile.ExecProfile.max_bytes]u8 = undefined;
            const bytes = try sandbox_profile.ExecProfile.decode(profile_wire, &buffer);
            const profile = try sandbox_profile.Profile.parse(bytes);
            if (profile.hasFilteredRules(sandbox_profile.network_outbound) and mask & 8 == 0) return error.InvalidProfile;
            if (profile.hasFilteredRules(sandbox_profile.network_inbound) and mask & 16 == 0) return error.InvalidProfile;
            break :blk try sandbox_profile.Profile.parse(try storage.dupe(u8, bytes));
        };
        return .{
            .id = 0,
            .allowed = .{ mask & 1 != 0, mask & 2 != 0, mask & 64 != 0, mask & 128 != 0 },
            .exec_allowed = true,
            .network_denials = mask & 24,
            .mach_lookup_denied = mask & 32 != 0,
            .named_mach = try sandbox_profile.NamedMach.decode(mach_wire),
            .profile_wire = profile_wire,
            .filesystem_policy = if (retained) |profile| if (profile.allowsUnconditionally(sandbox_profile.file_operations)) null else profile else null,
            .exec_path_policy = if (retained) |profile| if (profile.hasFilteredRules(sandbox_profile.process_exec)) profile else null else null,
            .iokit_policy = retained,
            .mach_policy = if (retained) |profile| if (profile.hasXpcRules()) profile else null else null,
            .socket_policy = if (retained) |profile| if (profile.hasFilteredRules(sandbox_profile.network_outbound | sandbox_profile.network_inbound)) profile else null else null,
        };
    }

    pub fn blocksNetwork(self: ?GuestSandbox, inbound: bool) bool {
        const policy = self orelse return false;
        const flag: u8 = if (inbound) 16 else 8;
        return policy.network_denials & flag != 0;
    }

    fn index(self_target: bool, same_sandbox: bool) usize {
        return @as(usize, @intFromBool(self_target)) |
            (@as(usize, @intFromBool(same_sandbox)) << 1);
    }
};

pub fn needsOnlyMetadataChecks(profile: sandbox_profile.Profile) bool {
    const unimplemented = sandbox_profile.file_operations & ~@as(u32, sandbox_profile.file_read_metadata);
    return profile.allowsUnconditionally(unimplemented);
}

fn rejectGuestSandbox(log: *sysctl.KernelMessages, err: linux.E, comptime reason: []const u8) isize {
    log.append("Seatbelt: profile rejected: " ++ reason ++ "\n");
    return syscallError(err);
}

pub fn installGuestSandbox(pid: linux.pid_t, process_pid: linux.pid_t, args_address: usize, next_id: *u64, existing: *?GuestSandbox, profile_storage: std.mem.Allocator, log: *sysctl.KernelMessages) isize {
    if (existing.* != null) return rejectGuestSandbox(log, .PERM, "a profile is already installed");
    const SetProfile = extern struct { address: usize, size: usize };
    var args: SetProfile = undefined;
    if (!readGuest(pid, args_address, std.mem.asBytes(&args)))
        return rejectGuestSandbox(log, .FAULT, "cannot read profile arguments");
    if (args.size > sandbox_profile.max_size or args.address > std.math.maxInt(usize) - args.size)
        return rejectGuestSandbox(log, .INVAL, "invalid profile address or size");
    const allocator = std.heap.page_allocator;
    const bytes = allocator.alloc(u8, args.size) catch
        return rejectGuestSandbox(log, .NOMEM, "cannot allocate profile buffer");
    defer allocator.free(bytes);
    if (!readGuest(pid, args.address, bytes)) return rejectGuestSandbox(log, .FAULT, "cannot read profile data");
    const profile = sandbox_profile.Profile.parse(bytes) catch
        return rejectGuestSandbox(log, .INVAL, "malformed or unsupported compiled profile");

    const exec_operation = sandbox_profile.process_exec;
    const outbound_operation = sandbox_profile.network_outbound;
    const inbound_operation = sandbox_profile.network_inbound;
    const network_operations = outbound_operation | inbound_operation;
    const mach_operation = sandbox_profile.mach_lookup_operation;
    const restricted_files = !profile.allowsUnconditionally(sandbox_profile.file_operations);
    const filtered_exec = profile.hasFilteredRules(exec_operation);
    const filtered_outbound = profile.hasFilteredRules(outbound_operation);
    const filtered_inbound = profile.hasFilteredRules(inbound_operation);
    const default_allow = profile.default_action == .allow;
    var exec_allowed = default_allow;
    var network_denials: u8 = if (default_allow) 0 else 24;
    var mach_lookup_denied = !default_allow and profile.version >= sandbox_profile.mach_lookup_version;
    var named_mach: sandbox_profile.NamedMach = .{};
    for (0..profile.ruleCount()) |i| {
        const entry = profile.rule(i);
        if (entry.operations & mach_operation != 0) {
            switch (entry.filter) {
                .any => {
                    mach_lookup_denied = entry.action == .deny;
                    named_mach.count = 0;
                },
                .mach_global_name, .mach_local_name => named_mach.append(
                    entry.pattern,
                    entry.filter == .mach_local_name,
                    entry.action == .deny,
                ) catch return rejectGuestSandbox(log, .NOSYS, "too many named Mach rules or a service name exceeds the limit"),
                // XPC-domain names cannot match the global bootstrap registry.
                .xpc_service_name, .xpc_service_regex, .iokit_connection => {},
                else => return rejectGuestSandbox(log, .NOSYS, "unsupported Mach lookup filter"),
            }
        }
        if (entry.operations & network_operations != 0) {
            const exact_outbound = entry.operations & network_operations == outbound_operation and
                (entry.filter == .unix_literal or entry.filter == .literal);
            const filtered_ip = switch (entry.filter) {
                .tcp, .tcp_localhost, .udp, .udp_localhost => true,
                .ip, .ip_localhost => true,
                else => false,
            };
            if (entry.filter != .any and !exact_outbound and !filtered_ip) {
                var message: [160]u8 = undefined;
                const direction = if (entry.operations & network_operations == network_operations)
                    "inbound and outbound"
                else if (entry.operations & inbound_operation != 0)
                    "inbound"
                else
                    "outbound";
                const detail = std.fmt.bufPrint(&message, "Seatbelt: profile rejected: unsupported {s} network {s} rule ({s} address filter)\n", .{
                    direction, @tagName(entry.action), @tagName(entry.filter),
                }) catch unreachable;
                log.append(detail);
                return syscallError(.NOSYS);
            }
            if (entry.filter == .any) {
                const affected: u8 = @as(u8, @intFromBool(entry.operations & outbound_operation != 0)) << 3 |
                    @as(u8, @intFromBool(entry.operations & inbound_operation != 0)) << 4;
                network_denials = if (entry.action == .deny) network_denials | affected else network_denials & ~affected;
            }
        }
        if (entry.operations & exec_operation != 0) {
            if (!filtered_exec) exec_allowed = entry.action == .allow;
        }
    }
    // Address rules are evaluated only for sockets that the denial flags cover.
    if (filtered_outbound) network_denials |= 8;
    if (filtered_inbound) network_denials |= 16;
    if (filtered_exec) exec_allowed = true;
    var policy: GuestSandbox = .{ .id = next_id.*, .allowed = undefined, .exec_allowed = exec_allowed, .network_denials = network_denials, .mach_lookup_denied = mach_lookup_denied, .named_mach = named_mach };
    for ([_]bool{ false, true }) |self_target| {
        for ([_]bool{ false, true }) |same_sandbox| {
            policy.allowed[GuestSandbox.index(self_target, same_sandbox)] =
                profile.permitsSignal(self_target, same_sandbox);
        }
    }
    // Unknown members in a different tracer are treated as outsiders.
    // Allow this only when it cannot turn a denial into permission.
    if (exec_allowed and policy.allowed[0] and !policy.allowed[2])
        return rejectGuestSandbox(log, .NOSYS, "signal rules cannot be preserved across guest exec");
    const xpc_rules = profile.hasXpcRules();
    if (restricted_files or filtered_exec or filtered_outbound or filtered_inbound or xpc_rules or profile.version >= sandbox_profile.iokit_open_version) {
        if (exec_allowed and bytes.len > sandbox_profile.ExecProfile.max_bytes)
            return rejectGuestSandbox(log, .NOSYS, "profile exceeds the guest exec handoff limit");
        const retained = profile_storage.dupe(u8, bytes) catch
            return rejectGuestSandbox(log, .NOMEM, "cannot retain profile");
        const stored_profile = sandbox_profile.Profile.parse(retained) catch unreachable;
        if (stored_profile.version >= sandbox_profile.iokit_open_version) policy.iokit_policy = stored_profile;
        if (restricted_files) policy.filesystem_policy = stored_profile;
        if (filtered_exec) policy.exec_path_policy = stored_profile;
        if (filtered_outbound or filtered_inbound) policy.socket_policy = stored_profile;
        if (xpc_rules) policy.mach_policy = stored_profile;
    }
    const following_id = std.math.add(u64, next_id.*, 1) catch
        return rejectGuestSandbox(log, .NOSPC, "sandbox IDs exhausted");
    if (exec_allowed and bytes.len <= sandbox_profile.ExecProfile.max_bytes) {
        var wire: [sandbox_profile.ExecProfile.max_wire]u8 = undefined;
        const encoded = sandbox_profile.ExecProfile.encode(bytes, &wire) catch
            return rejectGuestSandbox(log, .INVAL, "cannot encode profile for guest exec");
        policy.profile_wire = profile_storage.dupe(u8, encoded) catch
            return rejectGuestSandbox(log, .NOMEM, "cannot retain profile for guest exec");
    }
    next_id.* = following_id;
    existing.* = policy;
    log.print("Seatbelt: pid {d} installed profile {d} (file rules: {s})\n", .{
        process_pid, policy.id, if (restricted_files) "restricted" else "unrestricted",
    });
    return 0;
}

pub fn checkGuestSandbox(processes: *const TraceProcesses, tid: linux.pid_t, caller: linux.pid_t, asker: *const TraceState, address: usize) isize {
    var args: [6]usize = undefined;
    if (!readGuest(tid, address, std.mem.asBytes(&args))) return syscallError(.FAULT);
    const pid = std.math.cast(linux.pid_t, args[1]) orelse return syscallError(.INVAL);
    const host_pid = if (pid == 0) caller else resolveGuestPid(processes, asker, args[1]);
    const target = if (host_pid) |host| processes.getPtr(host) else null;
    const policy = if (target) |task| task.guest_sandbox else null;
    var answer: u64 = 0;
    if (args[5] & 0x80000000 == 0) {
        if (args[2] == 0) {
            answer = @intFromBool(policy != null);
        } else {
            var operation_buffer: [64]u8 = undefined;
            const operation = readGuestPath(tid, args[2], &operation_buffer) catch return syscallError(.INVAL);
            const xpc_lookup = args[3] == xpc_check_type;
            if (std.mem.eql(u8, operation, "mach-lookup") and (args[3] == 2 or args[3] == 3 or xpc_lookup)) {
                var name_buffer: [128]u8 = undefined;
                const name = readGuestPath(tid, args[4], &name_buffer) catch return syscallError(.INVAL);
                if (policy) |*sandbox| answer = @intFromBool(machLookupDenied(sandbox, name, args[3] == 3, xpc_lookup, asker.namespace_pid orelse caller));
            }
        }
    }
    return if (writeGuest(tid, args[0], std.mem.asBytes(&answer))) 0 else syscallError(.FAULT);
}

const xpc_check_type = 12;

pub fn machLookupDenied(sandbox: *const GuestSandbox, name: []const u8, local: bool, xpc_lookup: bool, asker_pid: linux.pid_t) bool {
    const profile = sandbox.mach_policy orelse return sandbox.named_mach.denies(name, local, sandbox.mach_lookup_denied);
    const subject: sandbox_profile.Subject = if (xpc_lookup)
        .{ .xpc_lookup = .{ .name = name, .service = sandbox_profile.xpcServiceOf(name, asker_pid) } }
    else
        .{ .mach_service = .{ .name = name, .local = local } };
    return !(profile.permits(sandbox_profile.mach_lookup_operation, subject) catch false);
}

pub fn sandboxAllowsSignal(processes: *const TraceProcesses, policy: ?GuestSandbox, caller: linux.pid_t, target: linux.pid_t) bool {
    const installed = policy orelse return true;
    const other = if (processes.getPtr(target)) |state| state.guest_sandbox else null;
    const same_sandbox = caller == target or if (other) |value| value.id == installed.id else false;
    return installed.allowed[GuestSandbox.index(caller == target, same_sandbox)];
}

pub fn darwinWaitSignal(signal: u8) u8 {
    return switch (signal) {
        @backingInt(linux.SIG.STOP) => 17,
        @backingInt(linux.SIG.TSTP) => 18,
        @backingInt(linux.SIG.CONT) => 19,
        @backingInt(linux.SIG.CHLD) => 20,
        @backingInt(linux.SIG.TTIN) => 21,
        @backingInt(linux.SIG.TTOU) => 22,
        else => if (GuestSignal.fromLinux(signal)) |kind| @backingInt(kind) else signal,
    };
}

pub fn darwinWaitStatus(status: u32) u32 {
    if (status == 0xffff) return (19 << 8) | 0x7f; // Darwin encodes continuation as SIGCONT.
    if (status & 0xff == 0x7f) {
        const signal = darwinWaitSignal(@truncate(status >> 8));
        return (status & ~@as(u32, 0xff00)) | (@as(u32, signal) << 8);
    }
    return (status & ~@as(u32, 0x7f)) | darwinWaitSignal(@truncate(status & 0x7f));
}

test "wait status preserves exits and translates Linux signal encodings" {
    const bus: u32 = @backingInt(linux.SIG.BUS);
    const stop: u32 = @backingInt(linux.SIG.STOP);
    try std.testing.expectEqual(@as(u32, 37 << 8), darwinWaitStatus(37 << 8));
    try std.testing.expectEqual(@as(u32, 10 | 0x80), darwinWaitStatus(bus | 0x80));
    try std.testing.expectEqual(@as(u32, (17 << 8) | 0x7f), darwinWaitStatus((stop << 8) | 0x7f));
    try std.testing.expectEqual(@as(u32, (19 << 8) | 0x7f), darwinWaitStatus(0xffff));
}

pub fn finishWaitStatus(pid: linux.pid_t, address: usize, fatal_signal: ?u8) bool {
    var bytes: [4]u8 = undefined;
    if (!readGuest(pid, address, &bytes)) return false;
    const status = std.mem.readInt(u32, &bytes, .little);
    const translated = if (fatal_signal) |signal|
        @as(u32, darwinWaitSignal(signal))
    else
        darwinWaitStatus(status);
    if (status == translated) return true;
    std.mem.writeInt(u32, &bytes, translated, .little);
    return writeGuest(pid, address, &bytes);
}

pub fn finishResourceUsage(pid: linux.pid_t, address: usize) bool {
    // The two LP64 layouts share this offset. Linux writes KiB and Darwin
    // reports bytes. Linux also writes a zero high half for each tv_usec,
    // which occupies struct padding in the Darwin layout.
    const maxrss = std.math.add(usize, address, @offsetOf(linux.rusage, "maxrss")) catch return false;
    var bytes: [8]u8 = undefined;
    if (!readGuest(pid, maxrss, &bytes)) return false;
    const kib = std.mem.readInt(i64, &bytes, .little);
    std.mem.writeInt(i64, &bytes, kib *| 1024, .little);
    return writeGuest(pid, maxrss, &bytes);
}

pub fn hostSignal(darwin: u32) ?linux.SIG {
    return switch (darwin) {
        0 => @fromBackingInt(0),
        9 => .KILL,
        17 => .STOP,
        else => if (GuestSignal.fromDarwin(darwin)) |kind| kind.toLinux() else null,
    };
}

fn guestKill(session: linux.pid_t, tracked: bool, target: linux.pid_t, signal: u32, group: ?usize) isize {
    if (target <= 0) return syscallError(.SRCH);
    const host_signal = hostSignal(signal) orelse return syscallError(if (signal > 31) .INVAL else .NOSYS);
    const opened = linux.pidfd_open(target, 0);
    if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
    const descriptor: linux.fd_t = @intCast(opened);
    defer _ = linux.close(descriptor);
    if (!tracked and !guest_process.contains(session, target)) return syscallError(.SRCH);
    if (group) |pgid| {
        if (linux.getpgid(target) != pgid) return syscallError(.SRCH);
    }
    return @bitCast(linux.pidfd_send_signal(descriptor, host_signal, null, 0));
}

pub fn guestKillProcess(processes: *const TraceProcesses, session: linux.pid_t, caller: linux.pid_t, target: linux.pid_t, signal: u32, policy: ?GuestSandbox) isize {
    if (!sandboxAllowsSignal(processes, policy, caller, target)) return syscallError(.PERM);
    const result = guestKill(session, processes.contains(target), target, signal, null);
    if (result != syscallError(.SRCH)) return result;
    // The PID returned by fork still names the reentry launcher after exec.
    // Another tracer can reach the executable through the session's guest tree.
    const child = guest_process.reenteredChild(session, target) orelse return result;
    if (!sandboxAllowsSignal(processes, policy, caller, child)) return syscallError(.PERM);
    return guestKill(session, false, child, signal, null);
}

pub fn guestThreadId(processes: *const TraceProcesses, group: linux.pid_t, port: u32) ?linux.pid_t {
    var threads = processes.iterator();
    while (threads.next()) |entry| {
        const tid = entry.key_ptr.*;
        const thread = entry.value_ptr;
        if ((thread.thread_group orelse tid) == group and
            thread.thread_port_name == port and thread.exit_status == null)
        {
            return tid;
        }
    }
    return null;
}

pub fn hostSignalMask(darwin: u32) linux.sigset_t {
    var mask = linux.sigemptyset();
    for (1..32) |number| {
        const signal = hostSignal(@intCast(number)) orelse continue;
        if (darwin & (@as(u32, 1) << @as(u5, @intCast(number - 1))) != 0) linux.sigaddset(&mask, signal);
    }
    return mask;
}

pub fn darwinSignalMask(mask: *const linux.sigset_t) u32 {
    var darwin: u32 = 0;
    for (1..32) |number| {
        const signal = hostSignal(@intCast(number)) orelse continue;
        if (linux.sigismember(mask, signal)) darwin |= @as(u32, 1) << @as(u5, @intCast(number - 1));
    }
    return darwin;
}

pub fn waitSignalMask(mask: linux.sigset_t, actions: *const [32]GuestSignalAction) linux.sigset_t {
    var effective = mask;
    // Linux exposes ignored signals to ptrace. Filter them out of waits
    // that should only be interrupted by a handled or terminating signal.
    for (std.enums.values(GuestSignal)) |kind| {
        const handler = actions[@backingInt(kind)].handler;
        if (handler == 1 or (handler == 0 and
            (kind == .child or kind == .resize or kind == .information or kind == .urgent)))
            linux.sigaddset(&effective, kind.toLinux());
    }
    linux.sigaddset(&effective, .CONT);
    return effective;
}

pub fn guestSignalMask(pid: linux.pid_t, args: [6]usize) isize {
    var current: linux.sigset_t = undefined;
    request(ptrace.GETSIGMASK, pid, @sizeOf(linux.sigset_t), @intFromPtr(&current)) catch return syscallError(.IO);
    if (args[1] != 0) {
        if (args[0] < 1 or args[0] > 3) return syscallError(.INVAL);
        var darwin: u32 = undefined;
        if (!readGuest(pid, args[1], std.mem.asBytes(&darwin))) return syscallError(.FAULT);
        const requested = hostSignalMask(darwin);
        var next = current;
        for (&next, requested) |*word, bits| {
            word.* = switch (args[0]) {
                1 => word.* | bits,
                2 => word.* & ~bits,
                3 => bits,
                else => unreachable,
            };
        }
        request(ptrace.SETSIGMASK, pid, @sizeOf(linux.sigset_t), @intFromPtr(&next)) catch return syscallError(.IO);
    }
    const old = darwinSignalMask(&current);
    return if (args[2] == 0 or writeGuest(pid, args[2], std.mem.asBytes(&old))) 0 else syscallError(.FAULT);
}

pub fn guestKillGroup(processes: *TraceProcesses, session: linux.pid_t, caller: linux.pid_t, target: linux.pid_t, signal: u32, policy: ?GuestSandbox) isize {
    if (target == -1 or target == std.math.minInt(linux.pid_t)) return syscallError(.SRCH);
    if (signal > 31) return syscallError(.INVAL);
    const group = if (target == 0) linux.getpgid(caller) else @as(usize, @intCast(-target));
    if (linux.errno(group) != .SUCCESS) return @bitCast(group);
    var result = syscallError(.SRCH);
    var entries = processes.iterator();
    while (entries.next()) |entry| {
        const pid = entry.key_ptr.*;
        if (entry.value_ptr.host_exec or entry.value_ptr.thread_group != null or linux.getpgid(pid) != group) continue;
        const sent = if (sandboxAllowsSignal(processes, policy, caller, pid)) guestKill(session, true, pid, signal, group) else syscallError(.PERM);
        if (sent == 0 or (result != 0 and sent != syscallError(.SRCH))) result = sent;
    }
    var descendants: [256]guest_process.Entry = undefined;
    const count = guest_process.snapshot(session, 2, @intCast(group), &descendants);
    for (descendants[0..count]) |entry| {
        const pid: linux.pid_t = @intCast(entry.pid);
        if (processes.contains(pid)) continue;
        const sent = if (sandboxAllowsSignal(processes, policy, caller, pid)) guestKill(session, false, pid, signal, group) else syscallError(.PERM);
        if (sent == 0 or (result != 0 and sent != syscallError(.SRCH))) result = sent;
    }
    return result;
}

pub fn isJobStop(signal: linux.SIG) bool {
    return switch (signal) {
        .STOP, .TSTP, .TTIN, .TTOU => true,
        else => false,
    };
}

pub const SpawnPlan = struct {
    const Action = struct { descriptor: u32, destination: ?u32, open: ?HostCall = null };
    pub const HostCall = struct { number: linux.SYS, args: [6]usize };

    exec_args: [6]usize = undefined,
    signal_defaults: u32 = 0,
    signal_mask: ?linux.sigset_t = null,
    cloexec_root: ?linux.fd_t = null,
    process_group: ?u32 = null,
    /// POSIX_SPAWN_SETSID: the child starts a new session before its process group.
    new_session: bool = false,
    actions: [32]Action = undefined,
    count: usize = 0,

    pub fn execStep(plan: *const SpawnPlan) usize {
        return plan.count + (if (plan.cloexec_root != null) @as(usize, 2) else 0) +
            @intFromBool(plan.new_session) + @intFromBool(plan.process_group != null);
    }

    pub fn callAt(plan: *const SpawnPlan, step: usize) HostCall {
        const prelude = plan.execStep() - plan.count;
        if (step >= prelude) {
            const index = step - prelude;
            if (index == plan.count) return .{ .number = .execve, .args = plan.exec_args };
            const action = plan.actions[index];
            if (action.open) |call| return call;
            const from = action.descriptor;
            const to = action.destination orelse return .{ .number = .close, .args = .{ from, 0, 0, 0, 0, 0 } };
            if (from == to) return .{ .number = .fcntl, .args = .{ from, linux.F.SETFD, 0, 0, 0, 0 } };
            return .{ .number = .dup3, .args = .{ from, to, 0, 0, 0, 0 } };
        }
        var prelude_step = step;
        if (plan.cloexec_root) |root| {
            if (prelude_step == 0)
                return .{ .number = .close_range, .args = .{ 0, std.math.maxInt(u32), 4, 0, 0, 0 } }; // CLOSE_RANGE_CLOEXEC
            if (prelude_step == 1)
                return .{ .number = .fcntl, .args = .{ @intCast(root), linux.F.SETFD, 0, 0, 0, 0 } };
            prelude_step -= 2;
        }
        if (plan.new_session) {
            if (prelude_step == 0) return .{ .number = .setsid, .args = @splat(0) };
        }
        return .{ .number = .setpgid, .args = .{ 0, plan.process_group.?, 0, 0, 0, 0 } };
    }

    pub fn runningCall(plan: *const SpawnPlan, state: *const TraceState) HostCall {
        if (state.spawned_open) |opened| {
            if (opened.closing) return .{ .number = .close, .args = .{ opened.fd, 0, 0, 0, 0, 0 } };
            return .{ .number = .dup3, .args = .{ opened.fd, opened.target, 0, 0, 0, 0 } };
        }
        return plan.callAt(state.spawned_exec_step);
    }
};

pub const GuestSignal = enum(u8) {
    hangup = 1,
    interrupt = 2,
    quit = 3,
    illegal_instruction = 4,
    trap = 5,
    abort = 6,
    emulator_trap = 7,
    arithmetic = 8,
    bus = 10,
    segmentation = 11,
    bad_syscall = 12,
    pipe = 13,
    alarm = 14,
    terminate = 15,
    urgent = 16,
    terminal_stop = 18,
    resume_process = 19,
    child = 20,
    terminal_input = 21,
    terminal_output = 22,
    io = 23,
    cpu_limit = 24,
    file_limit = 25,
    virtual_alarm = 26,
    profile = 27,
    resize = 28,
    information = 29,
    user1 = 30,
    user2 = 31,

    pub fn toLinux(kind: GuestSignal) linux.SIG {
        return switch (kind) {
            .hangup => .HUP,
            .interrupt => .INT,
            .quit => .QUIT,
            .illegal_instruction => .ILL,
            .trap => .TRAP,
            .abort => .ABRT,
            .emulator_trap => @fromBackingInt(64), // Host transport for Darwin SIGEMT.
            .arithmetic => .FPE,
            .bus => .BUS,
            .segmentation => .SEGV,
            .bad_syscall => .SYS,
            .pipe => .PIPE,
            .alarm => .ALRM,
            .terminate => .TERM,
            .urgent => .URG,
            .terminal_stop => .TSTP,
            .resume_process => .CONT,
            .child => .CHLD,
            .terminal_input => .TTIN,
            .terminal_output => .TTOU,
            .io => .IO,
            .cpu_limit => .XCPU,
            .file_limit => .XFSZ,
            .virtual_alarm => .VTALRM,
            .profile => .PROF,
            .resize => .WINCH,
            .information => .PWR, // Host transport for Darwin SIGINFO.
            .user1 => .USR1,
            .user2 => .USR2,
        };
    }

    pub fn fromLinux(signal: u8) ?GuestSignal {
        for (std.enums.values(GuestSignal)) |kind| {
            if (@backingInt(kind.toLinux()) == signal) return kind;
        }
        return null;
    }

    pub fn fromDarwin(signal: u32) ?GuestSignal {
        for (std.enums.values(GuestSignal)) |kind| {
            if (@backingInt(kind) == signal) return kind;
        }
        return null;
    }

    pub fn dumpsCore(kind: GuestSignal) bool {
        return switch (kind) {
            .quit,
            .illegal_instruction,
            .trap,
            .abort,
            .emulator_trap,
            .arithmetic,
            .bus,
            .segmentation,
            .bad_syscall,
            .cpu_limit,
            .file_limit,
            => true,
            else => false,
        };
    }
};

pub const GuestSignalStack = extern struct {
    const on_stack = 1;
    pub const disabled = 4;

    base: usize = 0,
    size: usize = 0,
    flags: u32 = disabled,
    padding: u32 = 0,

    pub fn contains(self: GuestSignalStack, sp: usize) bool {
        return self.flags != disabled and sp >= self.base and sp - self.base < self.size;
    }

    pub fn configure(self: *GuestSignalStack, pid: linux.pid_t, sp: usize, input: usize, output: usize) isize {
        var previous = self.*;
        if (previous.contains(sp)) previous.flags = on_stack;
        var next = self.*;
        if (input != 0) {
            if (!readGuest(pid, input, std.mem.asBytes(&next))) return syscallError(.FAULT);
            if (previous.flags == on_stack) return syscallError(.PERM);
            switch (next.flags) {
                disabled => next = .{},
                0 => {
                    if (next.size < 32768) return syscallError(.NOMEM);
                    if (next.base == 0 or @addWithOverflow(next.base, next.size)[1] != 0) return syscallError(.INVAL);
                    next.padding = 0;
                },
                else => return syscallError(.INVAL),
            }
        }
        if (output != 0 and !writeGuest(pid, output, std.mem.asBytes(&previous))) return syscallError(.FAULT);
        self.* = next;
        return 0;
    }
};

pub const GuestSignalAction = extern struct {
    pub const siginfo = 0x40;

    handler: usize = 0,
    mask: u32 = 0,
    flags: u32 = 0,
};

pub fn guestSignalAction(pid: linux.pid_t, kind: GuestSignal, action: *GuestSignalAction, input: usize, output: usize) isize {
    var next = action.*;
    if (input != 0) {
        const Incoming = extern struct { handler: usize, trampoline: usize, mask: u32, flags: u32 };
        var incoming: Incoming = undefined;
        if (!readGuest(pid, input, std.mem.asBytes(&incoming))) return syscallError(.FAULT);
        if (incoming.handler > 1 and incoming.flags & GuestSignalAction.siginfo != 0 and !supportsSiginfo(kind))
            return syscallError(.NOSYS);
        if (kind == .child and incoming.flags & 0x20 != 0) return syscallError(.NOSYS); // SA_NOCLDWAIT.
        next = .{ .handler = incoming.handler, .mask = incoming.mask, .flags = incoming.flags };
    }
    if (output != 0 and !writeGuest(pid, output, std.mem.asBytes(action)))
        return syscallError(.FAULT);
    action.* = next;
    return 0;
}

// AArch64 saves NT_FPREGSET. x86_64 saves NT_X86_XSTATE, which starts with
// the FXSAVE area and also holds the AVX state.
const floating_point_regset = if (arm) 2 else 0x202;
const floating_point_capacity = if (arm) 528 else 16 * 1024;
const fxsave_size = 512;

pub const GuestSignalFrame = struct {
    regs: Registers,
    floating_point: [floating_point_capacity]u8 align(64),
    floating_point_len: usize,
    mask: linux.sigset_t,
    event_batch: ?EventBatch = null,
    /// Guest address of the machine context a SA_SIGINFO handler may change.
    machine_address: usize = 0,

    pub fn capture(pid: linux.pid_t, signal: GuestSignal, action: GuestSignalAction, suspend_mask: ?linux.sigset_t) !GuestSignalFrame {
        var frame: GuestSignalFrame = undefined;
        frame.event_batch = null;
        frame.machine_address = 0;
        try readRegisters(pid, &frame.regs);
        var iov: std.posix.iovec = .{ .base = &frame.floating_point, .len = frame.floating_point.len };
        try request(ptrace.GETREGSET, pid, floating_point_regset, @intFromPtr(&iov));
        const complete = if (arm) iov.len == frame.floating_point.len else iov.len >= fxsave_size and iov.len < frame.floating_point.len;
        if (!complete) return error.UnexpectedRegisters;
        frame.floating_point_len = iov.len;
        try request(ptrace.GETSIGMASK, pid, @sizeOf(linux.sigset_t), @intFromPtr(&frame.mask));
        var mask = hostSignalMask(action.mask);
        if (action.flags & 0x10 == 0) linux.sigaddset(&mask, signal.toLinux()); // SA_NODEFER.
        for (&mask, suspend_mask orelse frame.mask) |*word, old| word.* |= old;
        try request(ptrace.SETSIGMASK, pid, @sizeOf(linux.sigset_t), @intFromPtr(&mask));
        return frame;
    }

    /// Copy the registers a handler changed in its ucontext back into the
    /// frame, so the return resumes where the handler said.
    pub fn applyMachineContext(frame: *GuestSignalFrame, pid: linux.pid_t) void {
        if (frame.machine_address == 0) return;
        var machine: DarwinFaultMachineContext = undefined;
        if (!readGuest(pid, frame.machine_address, std.mem.asBytes(&machine))) return;
        const regs = &frame.regs;
        if (arm) {
            regs.x = machine.x;
            regs.sp = machine.sp;
            regs.pc = machine.pc;
            const user_flags: usize = 0xf0000000;
            regs.pstate = (regs.pstate & ~user_flags) | (machine.cpsr & user_flags);
            frame.floating_point = machine.neon;
        } else {
            regs.rax, regs.rbx, regs.rcx, regs.rdx = .{ machine.rax, machine.rbx, machine.rcx, machine.rdx };
            regs.rdi, regs.rsi, regs.rbp, regs.rsp = .{ machine.rdi, machine.rsi, machine.rbp, machine.rsp };
            regs.r8, regs.r9, regs.r10, regs.r11 = .{ machine.r8, machine.r9, machine.r10, machine.r11 };
            regs.r12, regs.r13, regs.r14, regs.r15 = .{ machine.r12, machine.r13, machine.r14, machine.r15 };
            regs.rip = machine.rip;
            const user_flags: usize = 0xcd5;
            regs.eflags = (regs.eflags & ~user_flags) | (machine.rflags & user_flags);
            frame.floating_point[0..fxsave_size].* = machine.fxsave;
        }
    }

    pub fn restore(frame: *GuestSignalFrame, pid: linux.pid_t) !void {
        var iov: std.posix.iovec = .{ .base = &frame.floating_point, .len = frame.floating_point_len };
        try request(ptrace.SETREGSET, pid, floating_point_regset, @intFromPtr(&iov));
        try request(ptrace.SETSIGMASK, pid, @sizeOf(linux.sigset_t), @intFromPtr(&frame.mask));
        try writeRegisters(pid, &frame.regs);
    }
};

fn supportsFaultSiginfo(kind: GuestSignal) bool {
    return switch (kind) {
        .illegal_instruction, .arithmetic, .bus, .segmentation => true,
        else => false,
    };
}

fn supportsSiginfo(kind: GuestSignal) bool {
    return switch (kind) {
        .abort,
        .alarm,
        .bad_syscall,
        .child,
        .cpu_limit,
        .emulator_trap,
        .file_limit,
        .hangup,
        .interrupt,
        .pipe,
        .profile,
        .quit,
        .resize,
        .terminate,
        .trap,
        .urgent,
        .io,
        .terminal_stop,
        .resume_process,
        .terminal_input,
        .terminal_output,
        .information,
        .user1,
        .user2,
        .virtual_alarm,
        => true,
        else => supportsFaultSiginfo(kind),
    };
}

pub const DarwinFaultInfo = extern struct {
    signo: i32 = 0,
    errno: i32 = 0,
    code: i32 = 0,
    pid: i32 = 0,
    uid: u32 = 0,
    status: i32 = 0,
    address: usize = 0,
    value: usize = 0,
    band: isize = 0,
    reserved: [7]usize = @splat(0),

    fn read(pid: linux.pid_t, kind: GuestSignal) !DarwinFaultInfo {
        var host: linux.siginfo_t = undefined;
        try request(ptrace.GETSIGINFO, pid, 0, @intFromPtr(&host));
        var info: DarwinFaultInfo = .{ .signo = @backingInt(kind) };
        if (host.code > 0 and supportsFaultSiginfo(kind)) {
            info.address = @intFromPtr(host.fields.sigfault.addr);
            info.code = switch (kind) {
                .illegal_instruction => switch (host.code) {
                    1 => 1, // ILL_ILLOPC
                    2 => 4, // ILL_ILLOPN
                    3 => 5, // ILL_ILLADR
                    4 => 2, // ILL_ILLTRP
                    5 => 3, // ILL_PRVOPC
                    6...8 => host.code,
                    else => 0,
                },
                .arithmetic => if (host.code <= 2) host.code + 6 else if (host.code <= 8) host.code - 2 else 0,
                .bus => @min(host.code, 3),
                .segmentation => if (host.code <= 2) host.code else 0,
                else => unreachable,
            };
        } else if (kind == .trap and (host.code == 1 or host.code == 2)) {
            // TRAP_BRKPT and TRAP_TRACE have the same codes on both systems.
            info.code = host.code;
            info.address = @intFromPtr(host.fields.sigfault.addr);
        } else if (kind == .child and host.code >= 1 and host.code <= 6) {
            info.code = host.code;
            info.pid = host.fields.common.first.piduid.pid;
            info.uid = host.fields.common.first.piduid.uid;
            const status = host.fields.common.second.sigchld.status;
            info.status = if (host.code == @backingInt(linux.CLD.EXITED)) status else darwinWaitSignal(@truncate(@as(u32, @bitCast(status))));
        } else if (host.code <= 0) {
            info.code = 0x10001; // Darwin SI_USER.
            info.pid = host.fields.common.first.piduid.pid;
            info.uid = host.fields.common.first.piduid.uid;
        }
        return info;
    }
};

// Darwin arm64 mcontext64 has a 16-byte exception state, a 272-byte thread
// state, and a 16-byte-aligned NEON state. Linux NT_FPREGSET stores the same
// vector registers, FPSR, and FPCR in the first 520 bytes.
const DarwinArmMachineContext = extern struct {
    fault_address: u64,
    syndrome: u32 = 0,
    exception: u32 = 0,
    x: [31]usize,
    sp: usize,
    pc: usize,
    cpsr: u32,
    thread_padding: u32 = 0,
    neon: [528]u8 align(16),

    fn init(frame: *const GuestSignalFrame, fault_address: u64) DarwinArmMachineContext {
        return .{
            .fault_address = fault_address,
            .x = frame.regs.x,
            .sp = frame.regs.sp,
            .pc = frame.regs.pc,
            .cpsr = @truncate(frame.regs.pstate),
            .neon = frame.floating_point,
        };
    }
};

// Darwin x86_64 mcontext64 has a 16-byte exception state, a 168-byte thread
// state, and a 524-byte float state. Two reserved words come before the
// float state, which otherwise has the FXSAVE layout of Linux NT_FPREGSET.
const DarwinX86MachineContext = extern struct {
    trap: u16 = 0,
    cpu: u16 = 0,
    error_code: u32 = 0,
    fault_address: u64,
    rax: u64,
    rbx: u64,
    rcx: u64,
    rdx: u64,
    rdi: u64,
    rsi: u64,
    rbp: u64,
    rsp: u64,
    r8: u64,
    r9: u64,
    r10: u64,
    r11: u64,
    r12: u64,
    r13: u64,
    r14: u64,
    r15: u64,
    rip: u64,
    rflags: u64,
    cs: u64,
    fs: u64,
    gs: u64,
    float_reserved: [2]u32 = @splat(0),
    fxsave: [512]u8,
    float_padding: u32 = 0,

    comptime {
        if (@sizeOf(DarwinX86MachineContext) != 712) @compileError("incorrect Darwin x86_64 mcontext64 layout");
    }

    fn init(frame: *const GuestSignalFrame, fault_address: u64) DarwinX86MachineContext {
        const regs = frame.regs;
        return .{
            .fault_address = fault_address,
            .rax = regs.rax,
            .rbx = regs.rbx,
            .rcx = regs.rcx,
            .rdx = regs.rdx,
            .rdi = regs.rdi,
            .rsi = regs.rsi,
            .rbp = regs.rbp,
            .rsp = regs.rsp,
            .r8 = regs.r8,
            .r9 = regs.r9,
            .r10 = regs.r10,
            .r11 = regs.r11,
            .r12 = regs.r12,
            .r13 = regs.r13,
            .r14 = regs.r14,
            .r15 = regs.r15,
            .rip = regs.rip,
            .rflags = regs.eflags,
            .cs = regs.cs,
            .fs = regs.fs,
            .gs = regs.gs,
            .fxsave = frame.floating_point[0..fxsave_size].*,
        };
    }
};

const DarwinFaultMachineContext = if (arm) DarwinArmMachineContext else DarwinX86MachineContext;

const DarwinFaultContext = extern struct {
    on_stack: i32,
    signal_mask: u32,
    stack: GuestSignalStack,
    link: usize = 0,
    machine_size: usize = @sizeOf(DarwinFaultMachineContext),
    machine_address: usize,

    /// Write the siginfo and ucontext arguments of a SA_SIGINFO handler.
    fn place(pid: linux.pid_t, kind: GuestSignal, stack: GuestSignalStack, frame: *GuestSignalFrame, handler: *Registers) !void {
        const info = try DarwinFaultInfo.read(pid, kind);
        const machine = DarwinFaultMachineContext.init(frame, info.address);
        const machine_address = try push(pid, handler, std.mem.asBytes(&machine));
        frame.machine_address = machine_address;
        var saved_stack = stack;
        const on_stack = stack.contains(stackPointer(frame.regs));
        if (on_stack) saved_stack.flags = GuestSignalStack.on_stack;
        const context: DarwinFaultContext = .{
            .on_stack = @intFromBool(on_stack),
            .signal_mask = darwinSignalMask(&frame.mask),
            .stack = saved_stack,
            .machine_address = machine_address,
        };
        const context_address = try push(pid, handler, std.mem.asBytes(&context));
        const info_address = try push(pid, handler, std.mem.asBytes(&info));
        if (arm) {
            handler.x[1], handler.x[2] = .{ info_address, context_address };
        } else {
            handler.rsi, handler.rdx = .{ info_address, context_address };
        }
    }

    fn push(pid: linux.pid_t, handler: *Registers, bytes: []const u8) !usize {
        const top = std.math.sub(usize, stackPointer(handler.*), bytes.len) catch return error.GuestSignalStackUnavailable;
        const address = std.mem.alignBackward(usize, top, 16);
        if (!writeGuest(pid, address, bytes)) return error.GuestSignalStackUnavailable;
        setStackPointer(handler, address);
        return address;
    }
};

/// Write the handler arguments and its return to the restorer. AArch64
/// returns through x30. x86_64 returns through a stack word, and the
/// handler starts with the stack 8 bytes below a 16-byte boundary.
pub fn prepareSignalHandler(pid: linux.pid_t, kind: GuestSignal, stack: GuestSignalStack, frame: *GuestSignalFrame, handler: *Registers, siginfo: bool, restorer: usize) !void {
    if (siginfo) try DarwinFaultContext.place(pid, kind, stack, frame, handler);
    if (arm) return;
    const return_address = std.math.sub(usize, handler.rsp, @sizeOf(usize)) catch return error.GuestSignalStackUnavailable;
    if (!writeGuest(pid, return_address, std.mem.asBytes(&restorer))) return error.GuestSignalStackUnavailable;
    handler.rsp = return_address;
}

/// The restorer traps after the x86_64 int3, but at the AArch64 brk.
pub fn returnsFromSignalHandler(regs: Registers, restorer: usize) bool {
    return if (arm) regs.pc == restorer else regs.rip == restorer + 1;
}

pub fn instructionPointer(regs: Registers) usize {
    return if (arm) regs.pc else regs.rip;
}

pub fn stackPointer(regs: Registers) usize {
    return if (arm) regs.sp else regs.rsp;
}

pub fn setStackPointer(regs: *Registers, value: usize) void {
    if (arm) regs.sp = value else regs.rsp = value;
}

pub const GuestService = struct {
    pid: linux.pid_t,
    log: linux.fd_t,
    name: []const u8,
    /// A guest path, relative to the root, that the service binds as its
    /// socket. When set, the service is ready when the path exists, and not
    /// when `name` is in the bootstrap registry.
    socket: ?[:0]const u8 = null,
};

pub fn serviceForTask(services: []const ?GuestService, task: linux.pid_t) ?GuestService {
    for (services) |item| {
        const service = item orelse continue;
        if (service.pid == task) return service;
    }
    return null;
}

pub fn startGuestService(root: linux.fd_t, session: linux.pid_t, wake_fd: linux.fd_t, path: [:0]const u8, name: []const u8, arguments: []const [*:0]const u8) ?GuestService {
    if (linux.errno(linux.faccessat(root, path[1..], linux.X_OK, 0)) != .SUCCESS or arguments.len > 2) return null;
    var argv: [3][*:0]const u8 = undefined;
    argv[0] = path.ptr;
    @memcpy(argv[1..][0..arguments.len], arguments);
    var log: [2]linux.fd_t = undefined;
    if (linux.errno(linux.pipe2(&log, .{ .CLOEXEC = true, .NONBLOCK = true })) != .SUCCESS) return null;
    defer _ = linux.close(log[1]);
    const loader = startTracedLoader(root, session, wake_fd, argv[0 .. 1 + arguments.len], .{ null, log[1], log[1] }, null, null, &.{}, null, false, root_identity) catch {
        _ = linux.close(log[0]);
        return null;
    };
    if (loader.listener) |fd| _ = linux.close(fd);
    return .{ .pid = loader.pid, .log = log[0], .name = name };
}

/// The account of a guest process: HOME, USER and LOGNAME, for a job also
/// XDG_RUNTIME_DIR and ZDOTDIR, and the credentials when the process runs as
/// another user than the tracer.
const LoaderIdentity = struct {
    env: [5]?[*:0]const u8,
    credentials: ?Account.Caller = null,
};

const root_identity: LoaderIdentity = .{ .env = .{ "HOME=/var/root", "USER=root", "LOGNAME=root", null, null } };

const IdentityBuffers = struct {
    home: [linux.PATH_MAX]u8 = undefined,
    user: [80]u8 = undefined,
    logname: [80]u8 = undefined,
    runtime: [64]u8 = undefined,
    zdotdir: [64]u8 = undefined,
};

/// Make the runtime directory of a job user, with the empty zsh directory
/// that ZDOTDIR names. An existing directory stays.
fn ensureRuntimeDirectory(root: linux.fd_t, uid: linux.uid_t, gid: linux.gid_t) !void {
    const how: filesystem.OpenHow = .init(.{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true });
    const opened_parent = how.open(root, overlay.guest_runtime_parent);
    if (linux.errno(opened_parent) != .SUCCESS) return error.RuntimeDirectoryUnavailable;
    const parent: linux.fd_t = @intCast(opened_parent);
    defer _ = linux.close(parent);
    var name_buffer: [16]u8 = undefined;
    const name = std.fmt.bufPrintSentinel(&name_buffer, "{d}", .{uid}, 0) catch unreachable;
    switch (linux.errno(linux.mkdirat(parent, name, 0o700))) {
        .SUCCESS, .EXIST => {},
        else => return error.RuntimeDirectoryUnavailable,
    }
    const opened = linux.openat(parent, name, .{ .PATH = true, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return error.RuntimeDirectoryUnavailable;
    const directory: linux.fd_t = @intCast(opened);
    defer _ = linux.close(directory);
    switch (linux.errno(linux.mkdirat(directory, "zsh", 0o700))) {
        .SUCCESS, .EXIST => {},
        else => return error.RuntimeDirectoryUnavailable,
    }
    if (linux.errno(linux.fchownat(directory, "", uid, gid, linux.AT.EMPTY_PATH)) != .SUCCESS or
        linux.errno(linux.fchownat(directory, "zsh", uid, gid, linux.AT.SYMLINK_NOFOLLOW)) != .SUCCESS)
        return error.RuntimeDirectoryUnavailable;
}

/// The identity of an exec job. A job of another user than the tracer adds
/// the account to the guest, mounts the user's home and drops to the user's
/// credentials, as `docker exec` does with a user.
fn jobIdentity(root: linux.fd_t, caller: *const Account.Caller, host_dotfiles: bool, buffers: *IdentityBuffers) !LoaderIdentity {
    const other = caller.uid != linux.geteuid();
    // ZDOTDIR names an empty directory, so a guest zsh does not read the
    // Linux dotfiles in a mounted host home.
    try ensureRuntimeDirectory(root, caller.uid, caller.gid);
    const runtime = try std.fmt.bufPrintSentinel(&buffers.runtime, "XDG_RUNTIME_DIR=" ++ overlay.guest_runtime_parent ++ "/{d}", .{caller.uid}, 0);
    // `brackish exec --host-dotfiles` keeps the dotfiles of the home.
    const zdotdir: ?[*:0]const u8 = if (host_dotfiles)
        null
    else
        (try std.fmt.bufPrintSentinel(&buffers.zdotdir, "ZDOTDIR=" ++ overlay.guest_runtime_parent ++ "/{d}/zsh", .{caller.uid}, 0)).ptr;
    if (caller.uid == 0) {
        var identity = root_identity;
        identity.env[3] = runtime.ptr;
        identity.env[4] = zdotdir;
        return identity;
    }
    var name_buffer: [16]u8 = undefined;
    const login = if (caller.login.len != 0)
        caller.login
    else
        std.fmt.bufPrint(&name_buffer, "{d}", .{caller.uid}) catch unreachable;
    const home = if (caller.login.len != 0) home: {
        if (other) {
            var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
            defer arena.deinit();
            const account = (try caller.account(arena.allocator())).?;
            var threaded: std.Io.Threaded = .init_single_threaded;
            try account.stageInRoot(threaded.io(), arena.allocator(), .{ .handle = root });
            try account.ensureHome(root);
        }
        break :home try std.fmt.bufPrintSentinel(&buffers.home, "HOME=/Users/{s}", .{login}, 0);
    } else try std.fmt.bufPrintSentinel(&buffers.home, "HOME=/var/empty", .{}, 0);
    return .{
        .env = .{
            home.ptr,
            (try std.fmt.bufPrintSentinel(&buffers.user, "USER={s}", .{login}, 0)).ptr,
            (try std.fmt.bufPrintSentinel(&buffers.logname, "LOGNAME={s}", .{login}, 0)).ptr,
            runtime.ptr,
            zdotdir,
        },
        .credentials = if (other) caller.* else null,
    };
}

/// Start a native loader stopped under this tracer. The caller registers the
/// task before continuing the trace loop, so it shares the Mach registry.
const TracedLoader = struct { pid: linux.pid_t, listener: ?linux.fd_t };

fn startTracedLoader(root: linux.fd_t, session: linux.pid_t, wake_fd: linux.fd_t, arguments: []const [*:0]const u8, stdio: [3]?linux.fd_t, close_in_child: ?linux.fd_t, term_env: ?[*:0]const u8, display_env: []const [*:0]const u8, wayland: ?linux.fd_t, desktop: bool, identity: LoaderIdentity) !TracedLoader {
    var root_buffer: [16]u8 = undefined;
    var session_buffer: [16]u8 = undefined;
    const root_arg = try std.fmt.bufPrintSentinel(&root_buffer, "{d}", .{root}, 0);
    const session_arg = try std.fmt.bufPrintSentinel(&session_buffer, "{d}", .{session}, 0);
    var argc_buffer: [16]u8 = undefined;
    const argc = try std.fmt.bufPrintSentinel(&argc_buffer, "{d}", .{arguments.len}, 0);
    const max_arguments = 1024;
    if (arguments.len == 0 or arguments.len > max_arguments) return error.InvalidGuestArguments;
    std.debug.assert(display_env.len <= 2);
    var argv: [9 + max_arguments + 11 + 1]?[*:0]const u8 = undefined;
    argv[0..9].* = .{
        @import("../startup.zig").exec_argv0, root_arg.ptr, arguments[0], session_arg.ptr, "/",
        argc.ptr,                             "0",          "",           "",
    };
    @memcpy(argv[9..][0..arguments.len], arguments);
    argv[9 + arguments.len ..][0..2].* = .{ "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "TMPDIR=/tmp" };
    var environment_end = 9 + arguments.len + 2;
    for (identity.env) |item| {
        argv[environment_end] = item orelse continue;
        environment_end += 1;
    }
    argv[environment_end] = null;
    if (term_env) |term| {
        argv[environment_end] = term;
        environment_end += 1;
        argv[environment_end] = null;
    }
    for (display_env) |entry| {
        argv[environment_end] = entry;
        environment_end += 1;
        argv[environment_end] = null;
    }
    var gate: [2]linux.fd_t = undefined;
    if (linux.errno(linux.pipe2(&gate, .{ .CLOEXEC = true })) != .SUCCESS) return error.GuestStartupFailed;
    var listener_channel: [2]linux.fd_t = undefined;
    if (linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC, 0, &listener_channel)) != .SUCCESS) return error.GuestStartupFailed;
    defer _ = linux.close(listener_channel[0]);
    defer _ = linux.close(listener_channel[1]);
    const child = linux.fork();
    if (child == 0) {
        _ = linux.close(gate[1]);
        _ = linux.close(wake_fd);
        if (close_in_child) |fd| {
            _ = linux.close(fd);
            var signals = linux.sigemptyset();
            linux.sigaddset(&signals, .CHLD);
            if (linux.errno(linux.sigprocmask(linux.SIG.UNBLOCK, &signals, null)) != .SUCCESS)
                linux.exit(125);
        }
        // Stage descriptors above stderr before changing any standard slot.
        var copies: [3]?linux.fd_t = @splat(null);
        for (stdio, 0..) |item, index| {
            const fd = item orelse continue;
            const copy = linux.fcntl(fd, linux.F.DUPFD_CLOEXEC, 3);
            if (linux.errno(copy) != .SUCCESS) linux.exit(125);
            copies[index] = @intCast(copy);
        }
        for (copies, 0..) |item, index| {
            const fd = item orelse continue;
            if (linux.errno(linux.dup2(fd, @intCast(index))) != .SUCCESS) linux.exit(125);
            _ = linux.close(fd);
        }
        if ((desktop or term_env != null) and linux.errno(linux.setsid()) != .SUCCESS)
            linux.exit(125);
        if (term_env != null and linux.errno(linux.ioctl(0, linux.T.IOCSCTTY, 0)) != .SUCCESS)
            linux.exit(125);
        var wayland_buffer: [32]u8 = undefined;
        if (wayland) |fd| {
            const inherited = linux.fcntl(fd, linux.F.DUPFD, 3);
            if (linux.errno(inherited) != .SUCCESS) linux.exit(125);
            const entry = std.fmt.bufPrintSentinel(&wayland_buffer, "WAYLAND_SOCKET={d}", .{inherited}, 0) catch unreachable;
            argv[environment_end] = entry.ptr;
            argv[environment_end + 1] = null;
        }
        var byte: u8 = undefined;
        var ready: usize = undefined;
        while (true) {
            ready = linux.read(gate[0], @ptrCast(&byte), 1);
            if (linux.errno(ready) != .INTR) break;
        }
        _ = linux.close(gate[0]);
        if (ready != 0 or linux.errno(linux.fcntl(root, linux.F.SETFD, 0)) != .SUCCESS) linux.exit(125);
        _ = linux.close(listener_channel[0]);
        if (!descriptor_notification.announceListener(listener_channel[1])) linux.exit(125);
        // The guest gets the descriptor limit that it had before the tracer raised its own.
        if (trace.guest_file_limit) |limit| _ = linux.prlimit(0, .NOFILE, &limit, null);
        // Run as the caller after the steps that need the tracer's privileges.
        if (identity.credentials) |caller| {
            const groups = caller.supplementary();
            if (linux.errno(linux.setgroups(groups.len, groups.ptr)) != .SUCCESS or
                linux.errno(linux.setresgid(caller.gid, caller.gid, caller.gid)) != .SUCCESS or
                linux.errno(linux.setresuid(caller.uid, caller.uid, caller.uid)) != .SUCCESS)
                linux.exit(125);
        }
        // The filter comes last so that the setup calls above run untraced.
        if (arm and !installArmTraceFilter()) linux.exit(125);
        _ = linux.execve("/proc/self/exe", @ptrCast(&argv), &.{null});
        linux.exit(125);
    }
    _ = linux.close(gate[0]);
    if (linux.errno(child) != .SUCCESS) {
        _ = linux.close(gate[1]);
        return error.GuestForkFailed;
    }
    const pid: linux.pid_t = @intCast(child);
    const attached = request(ptrace.SEIZE, pid, 0, trace_options);
    _ = linux.close(gate[1]);
    attached catch |err| {
        killAndReap(pid);
        return err;
    };
    _ = linux.close(listener_channel[1]);
    listener_channel[1] = -1;
    const listener = descriptor_notification.takeListener(listener_channel[0]) catch |err| {
        killAndReap(pid);
        return err;
    };
    return .{ .pid = pid, .listener = listener };
}

pub const DesktopJob = struct {
    pid: linux.pid_t,
    display: Framebuffer.Session,

    pub fn deinit(self: DesktopJob) void {
        _ = linux.close(self.display.fd);
        _ = linux.close(self.display.present_fd.?);
        if (self.display.flip_queue) |queue| _ = linux.munmap(@ptrCast(queue), @sizeOf(Framebuffer.FlipQueue));
        if (self.display.flip_event_fd) |event| _ = linux.close(event);
        if (self.display.flip_buffers) |pair| pair.deinit();
    }
};

pub fn dispatchJob(channel: linux.fd_t, root: linux.fd_t, session: linux.pid_t, wake: linux.fd_t, main: linux.pid_t, joined: *bool, processes: *TraceProcesses, generation: *u32, desktop: *?DesktopJob, x11_sockets: *X11.Sockets, usb: *trace_usb.Host) bool {
    var buffer: [JobChannel.max_payload]u8 = undefined;
    const received = JobChannel.receive(channel, &buffer) catch |err| return err == error.InvalidJobRequest;
    const job = received orelse return true;
    if (std.mem.startsWith(u8, job.payload, "usb\x00") and job.files().len >= 4) {
        defer job.deinit();
        usbJob(job, usb);
        return true;
    }
    if (std.mem.startsWith(u8, job.payload, volume_mount.prefix) and job.files().len >= 4) {
        defer job.deinit();
        volume_mount.handle(job, root);
        return true;
    }
    if (job.files().len != 4 and job.files().len != 5 and job.files().len != 7 and job.files().len != 11) {
        if (job.files().len >= 4) JobChannel.reply(job.descriptors[3], "EInvalidJobRequest");
        job.deinit();
        return true;
    }
    defer for (job.files(), 0..) |fd, index| {
        if (index != 3) _ = linux.close(fd);
    };
    const client = job.descriptors[3];
    startJob(job, root, session, wake, main, joined, processes, generation, desktop, x11_sockets) catch |err| {
        defer _ = linux.close(client);
        var failure: [128]u8 = undefined;
        const message = std.fmt.bufPrint(&failure, "E{s}", .{@errorName(err)}) catch "EGuestJobFailed";
        JobChannel.reply(client, message);
        return true;
    };
    if (job.files().len >= 7) JobChannel.reply(client, "R");
    return true;
}

fn startJob(job: JobChannel.Request, root: linux.fd_t, session: linux.pid_t, wake: linux.fd_t, main: linux.pid_t, joined: *bool, processes: *TraceProcesses, generation: *u32, desktop: *?DesktopJob, x11_sockets: *X11.Sockets) !void {
    var argv: [JobChannel.max_arguments][*:0]const u8 = undefined;
    var payload = job.payload;
    // The daemon puts the caller's account first.
    const account_end = std.mem.indexOfScalar(u8, payload, 0) orelse return error.InvalidJobRequest;
    const caller = try Account.Caller.parse(payload[0..account_end]);
    payload = payload[account_end + 1 ..];
    const host_dotfiles_field = JobChannel.host_dotfiles_field ++ "\x00";
    const host_dotfiles = std.mem.startsWith(u8, payload, host_dotfiles_field);
    if (host_dotfiles) payload = payload[host_dotfiles_field.len..];
    const term_env: ?[*:0]const u8 = if (std.mem.startsWith(u8, payload, "TERM=")) blk: {
        const end = std.mem.indexOfScalar(u8, payload, 0) orelse return error.InvalidJobRequest;
        if (end > 256) return error.InvalidJobRequest;
        const term = payload[0..end :0].ptr;
        payload = payload[end + 1 ..];
        break :blk term;
    } else null;
    const x11_end = std.mem.indexOfScalar(u8, payload, 0) orelse return error.InvalidJobRequest;
    const x11 = try X11.JobField.parse(payload[0..x11_end]);
    if (x11 != null) {
        if (job.files().len != 5) return error.InvalidJobRequest;
        payload = payload[x11_end + 1 ..];
    }
    var display: ?Framebuffer.Session = null;
    errdefer if (display) |value| (DesktopJob{ .pid = 0, .display = value }).deinit();
    if (job.files().len >= 7) {
        if (desktop.* != null) return error.DesktopAlreadyAttached;
        const end = std.mem.indexOfScalar(u8, payload, 0) orelse return error.InvalidJobRequest;
        const prefix = "DESKTOP=";
        if (!std.mem.startsWith(u8, payload[0..end], prefix)) return error.InvalidJobRequest;
        const dimensions = payload[prefix.len..end];
        const comma = std.mem.indexOfScalar(u8, dimensions, ',') orelse return error.InvalidJobRequest;
        const width = try std.fmt.parseInt(u32, dimensions[0..comma], 10);
        const height_pitch = dimensions[comma + 1 ..];
        const second_comma = std.mem.indexOfScalar(u8, height_pitch, ',') orelse height_pitch.len;
        const height = try std.fmt.parseInt(u32, height_pitch[0..second_comma], 10);
        const pitch = if (second_comma < height_pitch.len)
            try std.fmt.parseInt(u32, height_pitch[second_comma + 1 ..], 10)
        else
            0;
        if (width == 0 or height == 0 or @as(u128, width) * 4 * height > std.math.maxInt(u32))
            return error.InvalidFramebufferGeometry;
        if (job.files().len == 11 and pitch < @as(u64, width) * 4) return error.InvalidFramebufferGeometry;
        var direct_fds: [3]linux.fd_t = @splat(-1);
        errdefer for (direct_fds) |fd| {
            if (fd >= 0) _ = linux.close(fd);
        };
        var flip_queue: ?*Framebuffer.FlipQueue = null;
        if (job.files().len == 11) {
            for (&direct_fds, job.descriptors[8..11]) |*output, source| {
                const fd = linux.fcntl(source, linux.F.DUPFD_CLOEXEC, 3);
                if (linux.errno(fd) != .SUCCESS) return error.InvalidJobRequest;
                output.* = @intCast(fd);
            }
            var stat: linux.Statx = undefined;
            if (linux.errno(linux.statx(job.descriptors[7], "", linux.AT.EMPTY_PATH, .{ .SIZE = true }, &stat)) != .SUCCESS or
                stat.size < @sizeOf(Framebuffer.FlipQueue)) return error.InvalidJobRequest;
            const addr = linux.mmap(null, @sizeOf(Framebuffer.FlipQueue), .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED }, job.descriptors[7], 0);
            if (linux.errno(addr) != .SUCCESS) return error.InvalidJobRequest;
            flip_queue = @ptrFromInt(addr);
        }
        errdefer if (flip_queue) |queue| {
            _ = linux.munmap(@ptrCast(queue), @sizeOf(Framebuffer.FlipQueue));
        };
        const buffer_fd = linux.fcntl(job.descriptors[5], linux.F.DUPFD_CLOEXEC, 3);
        if (linux.errno(buffer_fd) != .SUCCESS) return error.InvalidJobRequest;
        errdefer _ = linux.close(@intCast(buffer_fd));
        const present_fd = linux.fcntl(job.descriptors[6], linux.F.DUPFD_CLOEXEC, 3);
        if (linux.errno(present_fd) != .SUCCESS) return error.InvalidJobRequest;
        display = .{
            .fd = @intCast(buffer_fd),
            .geometry = .{ .width = width, .height = height },
            .present_fd = @intCast(present_fd),
            .flip_queue = flip_queue,
            .flip_event_fd = if (flip_queue != null) direct_fds[0] else null,
            .flip_buffers = if (flip_queue != null) .{
                .geometry = .{ .width = width, .height = height },
                .pitch = pitch,
                .descriptors = direct_fds[1..3].*,
            } else null,
        };
        payload = payload[end + 1 ..];
    }
    const arguments = try JobChannel.decodeArguments(payload, &argv);
    const working_directory = try WorkingDirectory.init("/");
    const next_generation = try std.math.add(u32, generation.*, 1);
    const launchd = processes.get(main) orelse return error.InstanceNotRunning;
    try processes.ensureUnusedCapacity(std.heap.page_allocator, 1);
    if (!joined.*) {
        var path_buffer: [64]u8 = undefined;
        const path = try std.fmt.bufPrintSentinel(&path_buffer, "/proc/{d}/ns/pid", .{main}, 0);
        const opened = linux.openat(linux.AT.FDCWD, path, .{ .CLOEXEC = true }, 0);
        if (linux.errno(opened) != .SUCCESS) return error.GuestPidNamespaceUnavailable;
        const namespace: linux.fd_t = @intCast(opened);
        defer _ = linux.close(namespace);
        if (linux.errno(linux.setns(namespace, linux.CLONE.NEWPID)) != .SUCCESS)
            return error.GuestPidNamespaceUnavailable;
        joined.* = true;
    }
    const fds = job.descriptors;
    var display_buffer: [16]u8 = undefined;
    var authority_buffer: [48]u8 = undefined;
    var authority_entry: [64]u8 = undefined;
    var display_entries: [2][*:0]const u8 = undefined;
    var display_count: usize = 0;
    if (x11) |field| {
        try x11_sockets.attach(field.number, fds[4]);
        display_entries[0] = (try std.fmt.bufPrintSentinel(&display_buffer, "DISPLAY=:{d}", .{field.number}, 0)).ptr;
        display_count = 1;
        if (field.cookie.len != 0) {
            const path = try X11.writeAuthority(root, field.number, field.cookie.slice(), &authority_buffer);
            display_entries[1] = (try std.fmt.bufPrintSentinel(&authority_entry, "XAUTHORITY={s}", .{path}, 0)).ptr;
            display_count = 2;
        }
    }
    var identity_buffers: IdentityBuffers = .{};
    const identity = try jobIdentity(root, &caller, host_dotfiles, &identity_buffers);
    const wayland = if (x11 == null and job.files().len >= 5) fds[4] else null;
    const loader = try startTracedLoader(root, session, wake, arguments, .{ fds[0], fds[1], fds[2] }, fds[3], term_env, display_entries[0..display_count], wayland, display != null, identity);
    const pid = loader.pid;
    if (display) |value| desktop.* = .{ .pid = pid, .display = value };
    generation.* = next_generation;
    processes.putAssumeCapacity(pid, .{
        .launching = true,
        .working_directory = working_directory,
        // launchd clears its own bootstrap port, so the job gets the root bootstrap that launchd serves.
        .bootstrap_port = if (launchd.launchd_root_bootstrap) |bootstrap| .{ .endpoint = bootstrap } else if (launchd.bootstrap_port == .none) .builtin else launchd.bootstrap_port,
        .task_generation = next_generation,
        .namespace_pid = guest_process.nestedPid(pid),
        .job_client = fds[3],
        .descriptor_listener = loader.listener,
        .guest_credentials = if (identity.credentials) |ids| guestCredentials(&ids) else null,
    });
}

pub fn spawnResult(parent: linux.pid_t, child: linux.pid_t, pid_address: usize, outcome: isize) isize {
    if (outcome != 0 or pid_address == 0) return outcome;
    return if (writeGuest(parent, pid_address, std.mem.asBytes(&child))) 0 else syscallError(.FAULT);
}

pub fn completeSpawn(processes: *TraceProcesses, child: linux.pid_t, outcome: isize) !void {
    const child_state = processes.getPtr(child) orelse return;
    const parent = child_state.spawn_parent orelse return;
    child_state.spawn_parent = null;
    const parent_state = processes.getPtr(parent) orelse return;
    const spawn = if (parent_state.spawn) |*pending| pending else return;
    // The parent's clone result is the child PID in the guest PID namespace.
    // The tracer's PID for the child can be different.
    const guest_child = spawn.child orelse {
        // The child can exec before the parent's clone syscall exit stop.
        spawn.outcome = outcome;
        return;
    };
    const result = spawnResult(parent, guest_child, spawn.pid_address, outcome);
    parent_state.spawn = null;
    var regs: Registers = undefined;
    readRegisters(parent, &regs) catch |err| return if (err == error.TraceeUnavailable) {} else err;
    const value = darwinErrno(linux.errno(@as(usize, @bitCast(result))));
    if (arm) {
        regs.x[0] = value;
        regs.pstate = (regs.pstate & ~@as(usize, 1 << 29)) | (@as(usize, @intFromBool(result < 0)) << 29);
    } else {
        regs.rax = value;
        regs.eflags = (regs.eflags & ~@as(usize, 1)) | @intFromBool(result < 0);
    }
    writeRegisters(parent, &regs) catch |err| return if (err == error.TraceeUnavailable) {} else err;
    resumeTracee(parent, parent_state) catch |err| if (err != error.TraceeUnavailable) return err;
}

pub fn setDarwinEntry(regs: *Registers, entry: usize, stack: usize) void {
    if (arm) {
        regs.x = @splat(0);
        regs.pc = entry;
        regs.sp = stack;
    } else {
        regs.rip = entry;
        regs.rsp = stack;
        regs.rbp = 0;
        regs.orig_rax = std.math.maxInt(usize);
    }
}

pub fn validateSpawn(pid: linux.pid_t, root: linux.fd_t, address: usize, replace: *bool, plan: *SpawnPlan, cwd: *WorkingDirectory, scratch: usize, capacity: *usize, restricted: bool) isize {
    replace.* = false;
    if (address == 0) return 0;
    // The LP64 descriptor has nine size/pointer pairs.
    var descriptor: [18]usize = undefined;
    if (!readGuest(pid, address, std.mem.asBytes(&descriptor))) return syscallError(.FAULT);
    for (descriptor[4..]) |field| {
        if (field != 0) return syscallError(.NOSYS);
    }
    if (descriptor[0] != 0 or descriptor[1] != 0) {
        if (descriptor[0] < @sizeOf(u16) or descriptor[1] == 0) return syscallError(.INVAL);
        var flags: u16 = undefined;
        if (!readGuest(pid, descriptor[1], std.mem.asBytes(&flags))) return syscallError(.FAULT);
        if (flags & ~@as(u16, 0x444e) != 0) return syscallError(.NOSYS);
        replace.* = flags & 0x40 != 0; // POSIX_SPAWN_SETEXEC
        if (replace.* and flags & 0x440e != 0) return syscallError(.NOSYS);
        if (flags & 0x400 != 0) plan.new_session = true; // POSIX_SPAWN_SETSID
        if (flags & 4 != 0) { // POSIX_SPAWN_SETSIGDEF
            if (descriptor[0] < 8) return syscallError(.INVAL);
            const defaults_address = std.math.add(usize, descriptor[1], 4) catch return syscallError(.FAULT);
            if (!readGuest(pid, defaults_address, std.mem.asBytes(&plan.signal_defaults))) return syscallError(.FAULT);
        }
        if (flags & 0x4000 != 0) plan.cloexec_root = root; // POSIX_SPAWN_CLOEXEC_DEFAULT
        if (flags & 2 != 0) { // POSIX_SPAWN_SETPGROUP
            if (descriptor[0] < 16) return syscallError(.INVAL);
            const group_address = std.math.add(usize, descriptor[1], 12) catch return syscallError(.FAULT);
            var group: i32 = undefined;
            if (!readGuest(pid, group_address, std.mem.asBytes(&group))) return syscallError(.FAULT);
            if (group < 0) return syscallError(.INVAL);
            plan.process_group = @intCast(group);
        }
        if (flags & 8 != 0) { // POSIX_SPAWN_SETSIGMASK
            if (descriptor[0] < 12) return syscallError(.INVAL);
            const mask_address = std.math.add(usize, descriptor[1], 8) catch return syscallError(.FAULT);
            var mask: u32 = undefined;
            if (!readGuest(pid, mask_address, std.mem.asBytes(&mask))) return syscallError(.FAULT);
            plan.signal_mask = hostSignalMask(mask);
        }
    }
    if (descriptor[2] == 0 and descriptor[3] == 0) return 0;
    if (replace.*) return syscallError(.NOSYS);
    const record_size = 1040; // Darwin _psfa_action_t includes an inline PATH_MAX buffer.
    var header: [2]i32 = undefined;
    if (descriptor[2] < @sizeOf(@TypeOf(header))) return syscallError(.INVAL);
    if (!readGuest(pid, descriptor[3], std.mem.asBytes(&header))) return syscallError(.FAULT);
    if (header[1] < 0 or header[1] > header[0]) return syscallError(.INVAL);
    const count: usize = @intCast(header[1]);
    if (count > plan.actions.len) return syscallError(.@"2BIG");
    if (descriptor[2] < @sizeOf(@TypeOf(header)) + count * record_size) return syscallError(.INVAL);
    for (0..count) |index| {
        var record: [3]i32 = undefined; // Type, source descriptor, dup2 destination.
        const record_address = std.math.add(usize, descriptor[3], @sizeOf(@TypeOf(header)) + index * record_size) catch return syscallError(.FAULT);
        if (!readGuest(pid, record_address, std.mem.asBytes(&record))) return syscallError(.FAULT);
        if (record[0] == 5) { // PSFA_CHDIR
            const path_address = std.math.add(usize, record_address, 8) catch return syscallError(.FAULT);
            var path: [1024]u8 = undefined;
            if (!readGuest(pid, path_address, &path)) return syscallError(.FAULT);
            if (std.mem.indexOfScalar(u8, &path, 0) == null) return syscallError(.NAMETOOLONG);
            const result = changeGuestDirectory(pid, root, cwd, path_address);
            if (result != 0) return result;
            continue;
        }
        if (record[1] < 0 or record[1] == root) return syscallError(.BADF);
        if (record[0] == 0) { // PSFA_OPEN
            if (restricted) return syscallError(.OPNOTSUPP);
            var flags = guestOpenFlags(@bitCast(record[2])) orelse return syscallError(.INVAL);
            var data: [1028]u8 = undefined;
            const data_address = std.math.add(usize, record_address, 12) catch return syscallError(.FAULT);
            if (!readGuest(pid, data_address, &data)) return syscallError(.FAULT);
            const mode = std.mem.readInt(u16, data[0..2], .little);
            const name = std.mem.sliceTo(data[2 .. 2 + 1024], 0);
            if (name.len == 1024) return syscallError(.NAMETOOLONG);
            var path_buffer: [linux.PATH_MAX]u8 = undefined;
            @memcpy(path_buffer[0 .. name.len + 1], data[2 .. 3 + name.len]);
            const path = anchorGuestPath(path_buffer[0..name.len :0], cwd.path(), &path_buffer) catch return syscallError(.NAMETOOLONG);
            const use_null = std.mem.eql(u8, std.mem.trimStart(u8, path, "/"), "dev/null");
            if (use_null) {
                if (flags.EXCL and flags.CREAT) return syscallError(.EXIST);
                flags.CREAT = false;
                flags.TRUNC = false;
            }
            const open_path = if (use_null) "/dev/null" else path;
            const reserved = @sizeOf(filesystem.OpenHow) + open_path.len + 1;
            if (reserved > capacity.*) return syscallError(.@"2BIG");
            capacity.* = std.mem.alignBackward(usize, capacity.* - reserved, @alignOf(filesystem.OpenHow));
            const stored_how = scratch + capacity.*;
            const stored_path = stored_how + @sizeOf(filesystem.OpenHow);
            if (!writeGuest(pid, stored_path, open_path[0 .. open_path.len + 1])) return syscallError(.FAULT);
            const call: SpawnPlan.HostCall = if (use_null)
                .{ .number = .openat, .args = .{ @bitCast(@as(isize, linux.AT.FDCWD)), stored_path, @as(u32, @bitCast(flags)), 0, 0, 0 } }
            else blk: {
                var how: filesystem.OpenHow = .init(flags);
                if (flags.CREAT) how.mode = mode & 0o777;
                if (!writeGuest(pid, stored_how, std.mem.asBytes(&how))) return syscallError(.FAULT);
                break :blk .{ .number = .openat2, .args = .{ @intCast(root), stored_path, stored_how, @sizeOf(filesystem.OpenHow), 0, 0 } };
            };
            plan.actions[plan.count] = .{ .descriptor = @intCast(record[1]), .destination = null, .open = call };
            plan.count += 1;
            continue;
        }
        if (record[0] == 6) { // PSFA_FCHDIR
            var fd: u32 = @intCast(record[1]);
            // Resolve the descriptor as it will exist after earlier actions.
            var previous = plan.count;
            while (previous != 0) {
                previous -= 1;
                const action = plan.actions[previous];
                if (action.open != null and action.descriptor == fd) return syscallError(.NOSYS);
                if (action.destination) |destination| {
                    if (destination == fd) fd = action.descriptor;
                } else if (action.descriptor == fd) return syscallError(.BADF);
            }
            var path: [linux.PATH_MAX]u8 = undefined;
            const directory = guestDirectoryPath(pid, @intCast(fd), root, &path) catch |err| return directoryError(err);
            cwd.* = WorkingDirectory.init(directory) catch return syscallError(.NAMETOOLONG);
            continue;
        }
        const destination: ?u32 = switch (record[0]) {
            1 => null, // PSFA_CLOSE
            2 => if (record[2] >= 0 and record[2] != root) @intCast(record[2]) else return syscallError(.BADF),
            3 => @intCast(record[1]), // PSFA_INHERIT
            else => return syscallError(.NOSYS),
        };
        plan.actions[plan.count] = .{ .descriptor = @intCast(record[1]), .destination = destination };
        plan.count += 1;
    }
    return 0;
}

// Re-enter the launcher through the Linux image already running this guest.
// The guest program still enters through the Mach-O loader in the new process.
pub fn writeExecArguments(pid: linux.pid_t, root: linux.fd_t, session: linux.pid_t, scratch: usize, capacity: usize, executable: [:0]const u8, cwd: []const u8, argv: usize, envp: usize, exec_policy_mask: u8, named_mach: []const u8, profile_wire: []const u8) ?[6]usize {
    const loader_path = "/proc/self/exe";
    const marker = @import("../startup.zig").exec_argv0;
    var prefix: [80]u8 = @splat(0);
    @memcpy(prefix[0..loader_path.len], loader_path);
    const marker_offset = loader_path.len + 1;
    @memcpy(prefix[marker_offset..][0..marker.len], marker);
    const root_offset = marker_offset + marker.len + 1;
    const encoded_root = std.fmt.bufPrintSentinel(prefix[root_offset..], "{d}", .{root}, 0) catch return null;
    const session_offset = root_offset + encoded_root.len + 1;
    const encoded_session = std.fmt.bufPrintSentinel(prefix[session_offset..], "{d}", .{session}, 0) catch return null;
    const policy_offset = session_offset + encoded_session.len + 1;
    const encoded_policy = std.fmt.bufPrintSentinel(prefix[policy_offset..], "{d}", .{exec_policy_mask}, 0) catch return null;
    const argc_offset = policy_offset + encoded_policy.len + 1;

    // Keep strings at the top so the argument vector can use the rest.
    const strings_len = executable.len + cwd.len + named_mach.len + profile_wire.len + 4;
    if (capacity < prefix.len + strings_len) return null;
    const executable_at = scratch + capacity - strings_len;
    const cwd_at = executable_at + executable.len + 1;
    const named_mach_at = cwd_at + cwd.len + 1;
    const profile_at = named_mach_at + named_mach.len + 1;
    if (!writeGuest(pid, executable_at, executable[0 .. executable.len + 1]) or
        !writeGuest(pid, cwd_at, cwd) or !writeGuest(pid, cwd_at + cwd.len, &.{0}) or
        !writeGuest(pid, named_mach_at, named_mach) or !writeGuest(pid, named_mach_at + named_mach.len, &.{0}) or
        !writeGuest(pid, profile_at, profile_wire) or !writeGuest(pid, profile_at + profile_wire.len, &.{0})) return null;
    const header: [9]usize = .{ scratch + marker_offset, scratch + root_offset, executable_at, scratch + session_offset, cwd_at, scratch + argc_offset, scratch + policy_offset, named_mach_at, profile_at };
    const vector = scratch + prefix.len;
    if (!writeGuest(pid, vector, std.mem.sliceAsBytes(&header))) return null;
    const slots = (capacity - strings_len - prefix.len) / @sizeOf(usize);
    if (slots < header.len + 2) return null;
    var count: usize = header.len;
    const argc = copyExecVector(pid, argv, vector, &count, slots - 2) orelse return null;
    _ = std.fmt.bufPrintSentinel(prefix[argc_offset..], "{d}", .{argc}, 0) catch return null;
    if (!writeGuest(pid, scratch, &prefix)) return null;
    // Pass guest environment strings as arguments to the loader. The Linux
    // execve environment stays empty, including during ELF initialization.
    _ = copyExecVector(pid, envp, vector, &count, slots - 2) orelse return null;
    const terminators: [2]usize = .{ 0, 0 };
    if (!writeGuest(pid, vector + count * @sizeOf(usize), std.mem.sliceAsBytes(&terminators))) return null;
    return .{ scratch, vector, vector + (count + 1) * @sizeOf(usize), 0, 0, 0 };
}

/// Appends a null-terminated guest pointer vector at `destination[used..]` and returns its length.
fn copyExecVector(pid: linux.pid_t, source: usize, destination: usize, used: *usize, limit: usize) ?usize {
    if (source == 0) return 0;
    var chunk: [512]usize = undefined;
    var copied: usize = 0;
    while (true) {
        const address = std.math.add(usize, source, copied * @sizeOf(usize)) catch return null;
        // Do not read past a page end. The vector can stop at the end of a mapping.
        const page_left = (std.heap.pageSize() - address % std.heap.pageSize()) / @sizeOf(usize);
        const length = @max(1, @min(chunk.len, page_left));
        if (!readGuest(pid, address, std.mem.sliceAsBytes(chunk[0..length]))) return null;
        const end = std.mem.indexOfScalar(usize, chunk[0..length], 0) orelse length;
        if (used.* + end > limit) return null;
        if (end != 0 and !writeGuest(pid, destination + used.* * @sizeOf(usize), std.mem.sliceAsBytes(chunk[0..end]))) return null;
        used.* += end;
        copied += end;
        if (end < length) return copied;
    }
}

pub fn guestResourceLimit(pid: linux.pid_t, selector: usize, address: usize, set: bool) isize {
    const resource: linux.rlimit_resource = switch (selector & ~@as(usize, 0x1000)) {
        0 => .CPU,
        1 => .FSIZE,
        2 => .DATA,
        3 => .STACK,
        4 => .CORE,
        5 => .AS,
        6 => .MEMLOCK,
        7 => .NPROC,
        8 => .NOFILE,
        else => return syscallError(.INVAL),
    };
    const infinity = std.math.maxInt(i64);
    var limit: linux.rlimit = undefined;
    if (set) {
        if (!readGuest(pid, address, std.mem.asBytes(&limit))) return syscallError(.FAULT);
        if (limit.cur > infinity or limit.max > infinity) return syscallError(.INVAL);
        if (limit.cur == infinity) limit.cur = std.math.maxInt(linux.rlim_t);
        if (limit.max == infinity) limit.max = std.math.maxInt(linux.rlim_t);
        return @bitCast(linux.prlimit(pid, resource, &limit, null));
    }
    const result = linux.prlimit(pid, resource, null, &limit);
    if (linux.errno(result) != .SUCCESS) return @bitCast(result);
    limit.cur = @min(limit.cur, infinity);
    limit.max = @min(limit.max, infinity);
    return if (writeGuest(pid, address, std.mem.asBytes(&limit))) 0 else syscallError(.FAULT);
}

pub fn guestGetLogin(pid: linux.pid_t, root: linux.fd_t, uid: linux.uid_t, address: usize, capacity: u32) isize {
    // XNU copies no more than MAXLOGNAME bytes from the session's login slot.
    var login: [255]u8 = @splat(0);
    const length = @min(capacity, login.len);
    if (length == 0) return 0;
    filesystem.readLoginName(root, uid, &login);
    return if (writeGuest(pid, address, login[0..length])) 0 else syscallError(.FAULT);
}

fn checkProcDescriptorAccess(pid: linux.pid_t, target: linux.pid_t, session: linux.pid_t) isize {
    if (!guest_process.contains(session, target)) return syscallError(.SRCH);
    const caller = guest_process.auditToken(pid, 0) orelse return syscallError(.PERM);
    const owner = guest_process.auditToken(target, 0) orelse return syscallError(.SRCH);
    if (caller[1] != owner[1]) return syscallError(.PERM);
    return 0;
}

fn guestProcListFds(pid: linux.pid_t, target: linux.pid_t, root: linux.fd_t, session: linux.pid_t, output: usize, capacity: usize) isize {
    const FdInfo = extern struct { fd: i32, kind: u32 };
    const access = checkProcDescriptorAccess(pid, target, session);
    if (access != 0) return access;
    if (output != 0 and capacity < @sizeOf(FdInfo)) return syscallError(.NOMEM);

    var path: [64]u8 = undefined;
    const name = std.fmt.bufPrintSentinel(&path, "/proc/{d}/fd", .{target}, 0) catch unreachable;
    const opened = linux.openat(linux.AT.FDCWD, name, .{ .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
    const directory: linux.fd_t = @intCast(opened);
    defer _ = linux.close(directory);
    var bytes: [4096]u8 = undefined;
    var count: usize = 0;
    while (output == 0 or count < capacity / @sizeOf(FdInfo)) {
        const size = linux.getdents64(directory, &bytes, bytes.len);
        if (linux.errno(size) == .INTR) continue;
        if (linux.errno(size) != .SUCCESS) return @bitCast(size);
        if (size == 0) break;
        var offset: usize = 0;
        while (offset + 19 < size) {
            if (output != 0 and count == capacity / @sizeOf(FdInfo)) break;
            const length = std.mem.readInt(u16, bytes[offset + 16 ..][0..2], .little);
            if (length < 20 or length > size - offset) return syscallError(.IO);
            const entry = bytes[offset + 19 .. offset + length];
            offset += length;
            const end = std.mem.indexOfScalar(u8, entry, 0) orelse continue;
            const descriptor = std.fmt.parseInt(linux.fd_t, entry[0..end], 10) catch continue;
            if (descriptor == root) continue;
            if (output != 0) {
                var info: filesystem.Stat64 = undefined;
                if (linux.errno(readGuestDescriptorStat(target, root, descriptor, &info)) != .SUCCESS) continue;
                const record: FdInfo = .{ .fd = descriptor, .kind = switch (info.mode & linux.S.IFMT) {
                    linux.S.IFSOCK => 2,
                    linux.S.IFIFO => 6,
                    else => 1,
                } };
                const address = std.math.add(usize, output, count * @sizeOf(FdInfo)) catch return syscallError(.FAULT);
                if (!writeGuest(pid, address, std.mem.asBytes(&record))) return syscallError(.FAULT);
            }
            count += 1;
        }
    }
    return @intCast((count + if (output == 0) @as(usize, 20) else 0) * @sizeOf(FdInfo));
}

fn guestProcSocketInfo(pid: linux.pid_t, target: linux.pid_t, root: linux.fd_t, session: linux.pid_t, args: [6]usize) isize {
    const access = checkProcDescriptorAccess(pid, target, session);
    if (access != 0) return access;
    const descriptor = std.math.cast(linux.fd_t, args[3]) orelse return syscallError(.BADF);
    if (descriptor == root) return syscallError(.BADF);
    // struct socket_fdinfo from Darwin's sys/proc_info.h.
    var info: [792]u8 = @splat(0);
    if (args[5] < info.len) return syscallError(.NOMEM);
    const opened = duplicateGuestDescriptor(target, descriptor);
    if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    var protocol: u32 = 0;
    var protocol_size: u32 = @sizeOf(u32);
    const queried = linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.PROTOCOL, std.mem.asBytes(&protocol), &protocol_size);
    if (linux.errno(queried) != .SUCCESS) return @bitCast(queried);
    if (protocol != linux.IPPROTO.TCP) return syscallError(.OPNOTSUPP);
    var local: linux.sockaddr.in6 = undefined;
    var remote: linux.sockaddr.in6 = undefined;
    var local_size: u32 = @sizeOf(linux.sockaddr.in6);
    var remote_size: u32 = @sizeOf(linux.sockaddr.in6);
    const local_result = linux.getsockname(fd, @ptrCast(&local), &local_size);
    if (linux.errno(local_result) != .SUCCESS) return @bitCast(local_result);
    const remote_result = linux.getpeername(fd, @ptrCast(&remote), &remote_size);
    const connected = linux.errno(remote_result) == .SUCCESS;
    if (!connected and linux.errno(remote_result) != .NOTCONN) return @bitCast(remote_result);
    const ipv4 = local.family == linux.AF.INET;
    if (!ipv4 and local.family != linux.AF.INET6) return syscallError(.AFNOSUPPORT);
    var stat: filesystem.Stat64 = undefined;
    const stated = stat.read(fd, "", linux.AT.EMPTY_PATH);
    if (linux.errno(stated) != .SUCCESS) return @bitCast(stated);
    var tcp: [256]u8 = undefined;
    var tcp_size: u32 = tcp.len;
    const tcp_result = linux.getsockopt(fd, linux.IPPROTO.TCP, linux.TCP.INFO, &tcp, &tcp_size);
    if (linux.errno(tcp_result) != .SUCCESS) return @bitCast(tcp_result);
    if (tcp_size == 0) return syscallError(.IO);
    const state: u32 = switch (tcp[0]) {
        1 => 4, // ESTABLISHED
        2 => 2, // SYN_SENT
        3, 12 => 3, // SYN_RECEIVED
        4 => 6, // FIN_WAIT_1
        5 => 9, // FIN_WAIT_2
        6 => 10, // TIME_WAIT
        8 => 5, // CLOSE_WAIT
        9 => 8, // LAST_ACK
        10 => 1, // LISTEN
        11 => 7, // CLOSING
        else => 0, // CLOSED
    };
    const open_flags = linux.fcntl(fd, linux.F.GETFL, 0);
    if (linux.errno(open_flags) != .SUCCESS) return @bitCast(open_flags);
    // proc_fileinfo uses FREAD/FWRITE, one above the O_ACCMODE values.
    std.mem.writeInt(u32, info[0..4], @intCast(darwinFileFlags(@bitCast(open_flags)) + 1), .little);
    std.mem.writeInt(u32, info[16..20], 2, .little); // PROX_FDTYPE_SOCKET
    std.mem.writeInt(u64, info[32..40], stat.ino, .little);
    std.mem.writeInt(u32, info[176..180], linux.SOCK.STREAM, .little);
    std.mem.writeInt(u32, info[180..184], protocol, .little);
    std.mem.writeInt(u32, info[184..188], if (ipv4) linux.AF.INET else darwin_af_inet6, .little);
    std.mem.writeInt(u32, info[256..260], 2, .little); // SOCKINFO_TCP
    info[288] = if (ipv4) 1 else 2;
    for ([_]*const linux.sockaddr.in6{ &local, &remote }, [_]usize{ 268, 264 }, [_]usize{ 312, 296 }, 0..) |address, port_offset, address_offset, index| {
        if (index == 1 and !connected) break;
        std.mem.writeInt(u32, info[port_offset..][0..4], address.port, .little);
        const source = std.mem.asBytes(address);
        if (ipv4) @memcpy(info[address_offset + 12 ..][0..4], source[4..8]) else @memcpy(info[address_offset..][0..16], source[8..24]);
    }
    std.mem.writeInt(u32, info[344..348], state, .little);
    return if (writeGuest(pid, args[4], &info)) info.len else syscallError(.FAULT);
}

pub fn guestProcInfo(pid: linux.pid_t, root: linux.fd_t, session: linux.pid_t, tracer_session: linux.pid_t, processes: *const TraceProcesses, task: *const TraceState, args: [6]usize, kernel_log: *const sysctl.KernelMessages) isize {
    const target: u32 = @truncate(args[1]);
    const flavor: u32 = @truncate(args[2]);
    const output = args[4];
    const capacity: u32 = @truncate(args[5]);
    var job_pids: [255]linux.pid_t = undefined;
    switch (@as(u32, @truncate(args[0]))) {
        1 => { // PROC_INFO_CALL_LISTPIDS
            if (target < 1 or target > 6) return syscallError(.INVAL);
            var entries: [256]guest_process.Entry = undefined;
            const selector: u32 = switch (target) {
                4 => 5, // PROC_UID_ONLY -> KERN_PROC_UID
                5 => 6, // PROC_RUID_ONLY -> KERN_PROC_RUID
                else => 0,
            };
            const count = guest_process.snapshotViewWithRoots(session, jobSnapshotRoots(processes, task, &job_pids), task.namespace_pid != null, selector, flavor, &entries);
            if (output == 0) return @intCast((count + 20) * @sizeOf(u32));
            if (capacity < @sizeOf(u32)) return syscallError(.NOMEM);
            var pids: [entries.len]u32 = undefined;
            var copied: usize = 0;
            for (entries[0..count]) |entry| {
                const matches = switch (target) {
                    1, 4, 5 => true,
                    2 => entry.group == flavor,
                    3 => entry.tty != 0 and entry.tty == flavor,
                    6 => entry.parent == flavor,
                    else => unreachable,
                };
                if (!matches) continue;
                pids[copied] = entry.pid;
                copied += 1;
                if (copied == capacity / @sizeOf(u32)) break;
            }
            const bytes = std.mem.sliceAsBytes(pids[0..copied]);
            return if (bytes.len == 0 or writeGuest(pid, output, bytes)) @intCast(bytes.len) else syscallError(.FAULT);
        },
        2 => { // PROC_INFO_CALL_PIDINFO
            const host_pid = resolveGuestPid(processes, task, target) orelse return syscallError(.SRCH);
            if (flavor == 1) return guestProcListFds(pid, host_pid, root, session, output, capacity); // PROC_PIDLISTFDS
            if (flavor == 31) { // PROC_PIDREGIONPATH
                const RegionPath = extern struct { address: u64, length: u64, path: [1024]u8 };
                if (capacity < @sizeOf(RegionPath)) return syscallError(.NOMEM);
                const target_pid = host_pid;
                if (!guest_process.contains(session, target_pid)) return syscallError(.SRCH);
                var maps: [64 * 1024]u8 = undefined;
                const region = guest_process.fileRegion(target_pid, args[3], &maps) orelse return syscallError(.INVAL);
                const path = filesystem.guestPathFromHost(root, region.path) catch return syscallError(.INVAL);
                var result: RegionPath = .{ .address = region.start, .length = region.end - region.start, .path = @splat(0) };
                if (path.len >= result.path.len) return syscallError(.NAMETOOLONG);
                @memcpy(result.path[0..path.len], path);
                return if (writeGuest(pid, output, std.mem.asBytes(&result))) @sizeOf(RegionPath) else syscallError(.FAULT);
            }
            if (flavor == 11) { // PROC_PIDPATHINFO
                if (capacity < 1024) return syscallError(.NOMEM);
                if (capacity > 4096) return syscallError(.OVERFLOW);
                var buffer: [guest_process.argument_limit]u8 = undefined;
                const record = guest_process.arguments(session, tracer_session, jobSnapshotRoots(processes, task, &job_pids), @intCast(host_pid), &buffer) orelse return syscallError(.SRCH);
                const path = record[@sizeOf(u32)..];
                const end = std.mem.indexOfScalar(u8, path, 0) orelse unreachable;
                const bytes = path[0 .. end + 1];
                if (capacity < bytes.len) return syscallError(.NOMEM);
                return if (writeGuest(pid, output, bytes)) @intCast(bytes.len) else syscallError(.FAULT);
            }
            const size: usize = switch (flavor) {
                2 => 232, // PROC_PIDTASKALLINFO
                3 => 136, // PROC_PIDTBSDINFO
                4 => 96, // PROC_PIDTASKINFO
                5 => 112, // PROC_PIDTHREADINFO
                6 => 8, // PROC_PIDLISTTHREADS
                13 => @sizeOf(guest_process.BsdShortInfo), // PROC_PIDT_SHORTBSDINFO
                else => return syscallError(.NOSYS),
            };
            if (capacity < size) return syscallError(.NOMEM);
            const found = guest_process.lookupView(session, jobSnapshotRoots(processes, task, &job_pids), task.namespace_pid != null, host_pid) orelse return syscallError(.SRCH);
            if (found.pid != target) return syscallError(.SRCH);
            const entry = [1]guest_process.Entry{found};
            if (flavor == 13) {
                const did_exec = if (processes.getPtr(host_pid)) |state| state.audit_pid_version != 0 else false;
                const info = entry[0].bsdShortInfo(host_pid, did_exec or host_pid == session) orelse return syscallError(.SRCH);
                return if (writeGuest(pid, output, std.mem.asBytes(&info))) @intCast(size) else syscallError(.FAULT);
            }
            if (flavor == 6) {
                // A guest task currently has one thread with the same ID as
                // thread_selfid, which maps to the Linux task ID.
                const id: u64 = target;
                return if (writeGuest(pid, output, std.mem.asBytes(&id))) @sizeOf(u64) else syscallError(.FAULT);
            }
            if (flavor == 5) {
                if (args[3] != target) return syscallError(.SRCH);
                const usage = guest_process.taskUsage(host_pid) orelse return syscallError(.SRCH);
                const bytes = usage.threadInfo(entry[0]);
                return if (writeGuest(pid, output, &bytes)) bytes.len else syscallError(.FAULT);
            }
            var bytes: [232]u8 = undefined;
            const bsd_size: usize = if (flavor == 4) 0 else 136;
            if (bsd_size != 0) bytes[0..136].* = entry[0].bsdInfo(host_pid) orelse return syscallError(.SRCH);
            if (flavor != 3) {
                const usage = guest_process.taskUsage(host_pid) orelse return syscallError(.SRCH);
                bytes[bsd_size..][0..96].* = usage.taskInfo(entry[0]);
            }
            return if (writeGuest(pid, output, bytes[0..size])) @intCast(size) else syscallError(.FAULT);
        },
        3 => { // PROC_INFO_CALL_PIDFDINFO
            if (flavor != 3) return syscallError(.NOSYS); // PROC_PIDFDSOCKETINFO
            const host_pid = resolveGuestPid(processes, task, target) orelse return syscallError(.SRCH);
            return guestProcSocketInfo(pid, host_pid, root, session, args);
        },
        4 => { // PROC_INFO_CALL_KERNMSGBUF
            const messages = kernel_log.snapshot(capacity);
            return if (messages.len == 0 or writeGuest(pid, output, messages)) @intCast(messages.len) else syscallError(.FAULT);
        },
        else => return syscallError(.NOSYS),
    }
}

pub fn guestProcessList(pid: linux.pid_t, session: linux.pid_t, roots: []const linux.pid_t, isolated: bool, selector: u32, flag: u32, output: usize, length: usize) isize {
    if (selector != 0 and selector != 1 and selector != 2 and selector != 4 and selector != 5 and selector != 6)
        return syscallError(.INVAL);
    var entries: [256]guest_process.Entry = undefined;
    const count = guest_process.snapshotViewWithRoots(session, roots, isolated, selector, flag, &entries);
    var size = count * guest_process.record_size;
    if (output != 0) {
        var capacity: usize = undefined;
        if (!readGuest(pid, length, std.mem.asBytes(&capacity))) return syscallError(.FAULT);
        const copied = @min(count, capacity / guest_process.record_size);
        for (entries[0..copied], 0..) |entry, i| {
            const bytes = entry.encode();
            const address = std.math.add(usize, output, i * guest_process.record_size) catch return syscallError(.FAULT);
            if (!writeGuest(pid, address, &bytes)) return syscallError(.FAULT);
        }
        size = copied * guest_process.record_size;
        if (copied < count) {
            if (!writeGuest(pid, length, std.mem.asBytes(&size))) return syscallError(.FAULT);
            return syscallError(.NOMEM);
        }
    }
    return if (writeGuest(pid, length, std.mem.asBytes(&size))) 0 else syscallError(.FAULT);
}

fn guestCredentials(caller: *const Account.Caller) trace.GuestCredentials {
    var ids: trace.GuestCredentials = .{ .uid = caller.uid, .gid = caller.gid };
    const groups = caller.supplementary();
    ids.group_count = @min(groups.len, ids.groups.len);
    @memcpy(ids.groups[0..ids.group_count], groups[0..ids.group_count]);
    return ids;
}

fn usbJob(job: JobChannel.Request, usb: *trace_usb.Host) void {
    const client = job.descriptors[3];
    const rest = job.payload["usb\x00".len..];
    const split = std.mem.indexOfScalar(u8, rest, 0) orelse rest.len;
    const argument = if (split < rest.len) rest[split + 1 ..] else "";
    var out: [4096]u8 = undefined;
    const text = trace_usb.handleJob(usb, rest[0..split], argument, &out);
    if (text.len != 0 and text[0] == 'E') return JobChannel.reply(client, text);
    if (text.len > 1) {
        var packet: [4100]u8 = undefined;
        packet[0] = 'L';
        @memcpy(packet[1..][0..text.len], text);
        JobChannel.reply(client, packet[0 .. text.len + 1]);
    }
    JobChannel.reply(client, "K");
}
