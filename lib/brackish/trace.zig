const JobChannel = @import("JobChannel.zig");
const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const ptrace = linux.PTRACE;
const arm = builtin.cpu.arch == .aarch64;
const trace_options = ptrace.O.TRACESYSGOOD | ptrace.O.EXITKILL | ptrace.O.TRACEFORK | ptrace.O.TRACECLONE |
    ptrace.O.TRACEEXEC | ptrace.O.TRACEEXIT | (if (arm) @as(u32, ptrace.O.TRACESECCOMP) else 0);
const coreaudiod_path = "/usr/sbin/coreaudiod";
const coreaudio_service = "org.puredarwin.audio.coreaudiod";
const configd_path = "/usr/libexec/configd";
const configd_service = "com.apple.SystemConfiguration.configd";
const trustd_path = "/usr/libexec/trustd";
const secd_path = "/usr/libexec/secd";
const secd_service = "com.apple.securityd.xpc";
const notifyd_path = "/usr/sbin/notifyd";
const notifyd_service = "com.apple.system.notification_center";
const SecretService = @import("SecretService.zig");
const KeychainCall = @import("keychain_message.zig").Call;
const host_keychain_endpoint: mach.Endpoint = .{ .task = 0, .name = 1 };
// Outside the Linux syscall table. Only the tracer selects this number.
const arm_argument_stop = 8192;
// x86_64 machine-dependent call 3, thread_fast_set_cthread_self64.
const x86_set_tsd_base = 0x03000003;
const pthread_clone_flags = linux.CLONE.VM | linux.CLONE.FS | linux.CLONE.FILES | linux.CLONE.SIGHAND | linux.CLONE.THREAD | linux.CLONE.SYSVSEM;
const workqueue_stack_size = 512 * 1024;
const workqueue_event_capacity = 16; // WQ_KEVENT_LIST_LEN
const loader = @import("macho.zig");
const filesystem = @import("filesystem.zig");
const mach = @import("mach.zig");
const Framebuffer = @import("Framebuffer.zig");
const memory_backing = @import("MachMemoryBacking.zig");
const TraceMemory = @import("TraceMemory.zig");
const exec_handoff = @import("ExecHandoff.zig");
const overlay = @import("overlay.zig");
const guest_process = @import("process.zig");
const terminal = @import("terminal.zig");
const cpu = @import("cpu.zig");
const sysctl = @import("sysctl.zig");
const routes = @import("routes.zig");
const commpage = @import("commpage.zig");

const descriptor_notification = @import("descriptor_notification.zig");
const sandbox_profile = @import("sandbox_profile.zig");
const code_signature = @import("CodeSignature.zig");

const GuestSandbox = struct {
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

    fn execMask(self: GuestSandbox) u8 {
        return 4 | self.network_denials | (@as(u8, @intFromBool(self.mach_lookup_denied)) << 5) | @as(u8, @intFromBool(self.allowed[0])) |
            (@as(u8, @intFromBool(self.allowed[1])) << 1) |
            (@as(u8, @intFromBool(self.allowed[2])) << 6) |
            (@as(u8, @intFromBool(self.allowed[3])) << 7);
    }

    fn restore(mask: u8, mach_wire: []const u8, profile_wire: []const u8, storage: std.mem.Allocator) !?GuestSandbox {
        if (mask == 0) return if (mach_wire.len == 0 and profile_wire.len == 0) null else error.InvalidProfile;
        const retained: ?sandbox_profile.Profile = if (profile_wire.len == 0) null else blk: {
            var buffer: [sandbox_profile.ExecProfile.max_bytes]u8 = undefined;
            const bytes = try sandbox_profile.ExecProfile.decode(profile_wire, &buffer);
            const profile = try sandbox_profile.Profile.parse(bytes);
            if (!needsOnlyMetadataChecks(profile) and mask & 24 != 24) return error.InvalidProfile;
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
            .socket_policy = if (retained) |profile| if (profile.hasFilteredRules(sandbox_profile.network_outbound | sandbox_profile.network_inbound)) profile else null else null,
        };
    }

    fn blocksNetwork(self: ?GuestSandbox, inbound: bool) bool {
        const policy = self orelse return false;
        const flag: u8 = if (inbound) 16 else 8;
        return policy.network_denials & flag != 0;
    }

    fn index(self_target: bool, same_sandbox: bool) usize {
        return @as(usize, @intFromBool(self_target)) |
            (@as(usize, @intFromBool(same_sandbox)) << 1);
    }
};

fn needsOnlyMetadataChecks(profile: sandbox_profile.Profile) bool {
    const unimplemented = sandbox_profile.file_operations & ~@as(u32, sandbox_profile.file_read_metadata);
    return profile.allowsUnconditionally(unimplemented);
}

fn rejectGuestSandbox(log: *sysctl.KernelMessages, err: linux.E, comptime reason: []const u8) isize {
    log.append("Seatbelt: profile rejected: " ++ reason ++ "\n");
    return syscallError(err);
}

fn installGuestSandbox(pid: linux.pid_t, process_pid: linux.pid_t, args_address: usize, next_id: *u64, existing: *?GuestSandbox, profile_storage: std.mem.Allocator, log: *sysctl.KernelMessages) isize {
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
                .ip, .ip_localhost => profile.version >= sandbox_profile.transport_version,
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
    if (filtered_outbound and network_denials & 8 == 0)
        return rejectGuestSandbox(log, .NOSYS, "filtered outbound rules require a default outbound denial");
    if (filtered_inbound and network_denials & 16 == 0)
        return rejectGuestSandbox(log, .NOSYS, "filtered inbound rules require a default inbound denial");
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
    // A content profile uses the descriptor listener in the next launcher.
    // Require network denial while Unix socket paths lack filesystem checks.
    if (!needsOnlyMetadataChecks(profile) and (!exec_allowed or network_denials != 24))
        return rejectGuestSandbox(log, .NOSYS, "filesystem rules require exec support and full network denial");
    if (restricted_files or filtered_exec or filtered_outbound or filtered_inbound or profile.version >= sandbox_profile.iokit_open_version) {
        if (exec_allowed and bytes.len > sandbox_profile.ExecProfile.max_bytes)
            return rejectGuestSandbox(log, .NOSYS, "profile exceeds the guest exec handoff limit");
        const retained = profile_storage.dupe(u8, bytes) catch
            return rejectGuestSandbox(log, .NOMEM, "cannot retain profile");
        const stored_profile = sandbox_profile.Profile.parse(retained) catch unreachable;
        if (stored_profile.version >= sandbox_profile.iokit_open_version) policy.iokit_policy = stored_profile;
        if (restricted_files) policy.filesystem_policy = stored_profile;
        if (filtered_exec) policy.exec_path_policy = stored_profile;
        if (filtered_outbound or filtered_inbound) policy.socket_policy = stored_profile;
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

fn checkGuestSandbox(processes: *const TraceProcesses, tid: linux.pid_t, caller: linux.pid_t, address: usize) isize {
    var args: [6]usize = undefined;
    if (!readGuest(tid, address, std.mem.asBytes(&args))) return syscallError(.FAULT);
    const pid = std.math.cast(linux.pid_t, args[1]) orelse return syscallError(.INVAL);
    const target = processes.getPtr(if (pid == 0) caller else pid);
    const policy = if (target) |task| task.guest_sandbox else null;
    var answer: u64 = 0;
    if (args[5] & 0x80000000 == 0) {
        if (args[2] == 0) {
            answer = @intFromBool(policy != null);
        } else {
            var operation_buffer: [64]u8 = undefined;
            const operation = readGuestPath(tid, args[2], &operation_buffer) catch return syscallError(.INVAL);
            if (std.mem.eql(u8, operation, "mach-lookup") and (args[3] == 2 or args[3] == 3)) {
                var name_buffer: [128]u8 = undefined;
                const name = readGuestPath(tid, args[4], &name_buffer) catch return syscallError(.INVAL);
                if (policy) |*sandbox| {
                    answer = @intFromBool(sandbox.named_mach.denies(name, args[3] == 3, sandbox.mach_lookup_denied));
                }
            }
        }
    }
    return if (writeGuest(tid, args[0], std.mem.asBytes(&answer))) 0 else syscallError(.FAULT);
}

fn sandboxAllowsSignal(processes: *const TraceProcesses, policy: ?GuestSandbox, caller: linux.pid_t, target: linux.pid_t) bool {
    const installed = policy orelse return true;
    const other = if (processes.getPtr(target)) |state| state.guest_sandbox else null;
    const same_sandbox = caller == target or if (other) |value| value.id == installed.id else false;
    return installed.allowed[GuestSandbox.index(caller == target, same_sandbox)];
}

const ArmRegisters = extern struct {
    x: [31]usize,
    sp: usize,
    pc: usize,
    pstate: usize,
};

const X86Registers = extern struct {
    r15: usize,
    r14: usize,
    r13: usize,
    r12: usize,
    rbp: usize,
    rbx: usize,
    r11: usize,
    r10: usize,
    r9: usize,
    r8: usize,
    rax: usize,
    rcx: usize,
    rdx: usize,
    rsi: usize,
    rdi: usize,
    orig_rax: usize,
    rip: usize,
    cs: usize,
    eflags: usize,
    rsp: usize,
    ss: usize,
    fs_base: usize,
    gs_base: usize,
    ds: usize,
    es: usize,
    fs: usize,
    gs: usize,
};

const Registers = if (arm) ArmRegisters else X86Registers;
const SyscallInfo = extern struct {
    op: u8,
    arch: u32,
    instruction_pointer: u64,
    stack_pointer: u64,
    data: [8]u64,
};

fn request(op: u32, pid: linux.pid_t, address: usize, data: usize) !void {
    switch (linux.errno(linux.ptrace(op, pid, address, data, 0))) {
        .SUCCESS => {},
        .SRCH => return error.TraceeUnavailable,
        else => return error.TraceFailed,
    }
}

fn installArmArgumentFilter() bool {
    const Instruction = extern struct { code: u16, yes: u8 = 0, no: u8 = 0, value: u32 };
    const Program = extern struct { length: u16, instructions: [*]const Instruction };
    const instructions = [_]Instruction{
        .{ .code = 0x20, .value = @offsetOf(linux.SECCOMP.data, "nr") }, // LD W ABS
        .{ .code = 0x15, .no = 1, .value = arm_argument_stop }, // JMP JEQ K
        .{ .code = 0x06, .value = linux.SECCOMP.RET.TRACE },
        .{ .code = 0x06, .value = linux.SECCOMP.RET.ALLOW },
    };
    const program: Program = .{ .length = instructions.len, .instructions = &instructions };
    if (linux.errno(linux.prctl(38, 1, 0, 0, 0)) != .SUCCESS) return false; // PR_SET_NO_NEW_PRIVS
    return linux.errno(linux.seccomp(linux.SECCOMP.SET_MODE_FILTER, 0, &program)) == .SUCCESS;
}

fn readRegisters(pid: linux.pid_t, regs: *Registers) !void {
    var iov: std.posix.iovec = .{ .base = @ptrCast(regs), .len = @sizeOf(Registers) };
    try request(ptrace.GETREGSET, pid, 1, @intFromPtr(&iov)); // NT_PRSTATUS
    if (iov.len != @sizeOf(Registers)) return error.UnexpectedRegisters;
}

fn writeRegisters(pid: linux.pid_t, regs: *Registers) !void {
    var iov: std.posix.iovec = .{ .base = @ptrCast(regs), .len = @sizeOf(Registers) };
    try request(ptrace.SETREGSET, pid, 1, @intFromPtr(&iov));
}

fn wait(pid: linux.pid_t) !u32 {
    var status: i32 = undefined;
    while (true) {
        switch (linux.errno(linux.waitpid(pid, &status, 0))) {
            .SUCCESS => return @bitCast(status),
            .INTR => continue,
            else => return error.WaitFailed,
        }
    }
}

fn killAndReap(pid: linux.pid_t) void {
    _ = linux.kill(pid, .KILL);
    // SIGKILL does not wake a tracee from an exit stop that was already reported.
    request(ptrace.CONT, pid, 0, 0) catch {};
    while (true) {
        var raw_status: i32 = undefined;
        switch (linux.errno(linux.waitpid(pid, &raw_status, 0x60000000))) {
            .SUCCESS => {},
            .INTR => continue,
            else => return,
        }
        const status: u32 = @bitCast(raw_status);
        if (status & 0xff != 0x7f) return;
        request(ptrace.CONT, pid, 0, 0) catch |err| if (err != error.TraceeUnavailable) return;
    }
}

fn guestGetentropy(pid: linux.pid_t, address: usize, length: usize) isize {
    var buffer: [256]u8 = undefined;
    if (length > buffer.len) return -@as(isize, @backingInt(linux.E.INVAL));
    if (length == 0) return 0;
    if (address == 0) return -@as(isize, @backingInt(linux.E.FAULT));
    var filled: usize = 0;
    while (filled < length) {
        const result = linux.getrandom(buffer[filled..].ptr, length - filled, 0);
        switch (linux.errno(result)) {
            .SUCCESS => {
                if (result == 0) return -@as(isize, @backingInt(linux.E.IO));
                filled += result;
            },
            .INTR => continue,
            else => return -@as(isize, @backingInt(linux.E.IO)),
        }
    }
    if (!writeGuest(pid, address, buffer[0..length]))
        return -@as(isize, @backingInt(linux.E.FAULT));
    return 0;
}

fn writeGuest(pid: linux.pid_t, address: usize, bytes: []const u8) bool {
    if (address == 0) return false;
    const local: std.posix.iovec_const = .{ .base = bytes.ptr, .len = bytes.len };
    const remote: std.posix.iovec_const = .{ .base = @ptrFromInt(address), .len = bytes.len };
    return linux.process_vm_writev(pid, &.{local}, &.{remote}, 0) == bytes.len;
}

fn readGuest(pid: linux.pid_t, address: usize, bytes: []u8) bool {
    if (address == 0) return false;
    const local: std.posix.iovec = .{ .base = bytes.ptr, .len = bytes.len };
    const remote: std.posix.iovec_const = .{ .base = @ptrFromInt(address), .len = bytes.len };
    return linux.process_vm_readv(pid, &.{local}, &.{remote}, 0) == bytes.len;
}

fn copyGuestMemory(pid: linux.pid_t, source: usize, destination: usize, size: usize) bool {
    if (size == 0) return true;
    const source_end = std.math.add(usize, source, size) catch return false;
    _ = std.math.add(usize, destination, size) catch return false;
    const backward = destination > source and destination < source_end;
    var buffer: [16 * 1024]u8 = undefined;
    var copied: usize = 0;
    while (copied < size) {
        const length = @min(buffer.len, size - copied);
        const offset = if (backward) size - copied - length else copied;
        const bytes = buffer[0..length];
        if (!readGuest(pid, source + offset, bytes) or !writeGuest(pid, destination + offset, bytes)) return false;
        copied += length;
    }
    return true;
}

fn setArguments(regs: *Registers, args: [6]usize) void {
    if (arm) {
        regs.x[0..6].* = args;
    } else {
        regs.rdi, regs.rsi, regs.rdx, regs.r10, regs.r8, regs.r9 = args;
    }
}

fn syscallArguments(regs: Registers) [6]usize {
    return if (arm) regs.x[0..6].* else .{ regs.rdi, regs.rsi, regs.rdx, regs.r10, regs.r8, regs.r9 };
}

fn machNumber(comptime ordinal: usize) usize {
    return if (arm) 0 -% ordinal else 0x01000000 | ordinal;
}

fn bsdNumber(comptime ordinal: usize) usize {
    return if (arm) ordinal else 0x02000000 | ordinal;
}

fn outOfRangeBsdCall(number: usize) bool {
    // The PureDarwin XNU syscall table ends at ordinal 557.
    const last_bsd_syscall = bsdNumber(557);
    const last_bsd_number = if (arm) std.math.maxInt(i32) else 0x02ffffff;
    return number > last_bsd_syscall and number <= last_bsd_number;
}

fn syscallError(err: linux.E) isize {
    return -@as(isize, @backingInt(err));
}

fn darwinErrno(err: linux.E) usize {
    return switch (err) {
        .SUCCESS => 0,
        .NOSYS => 78,
        .AGAIN => 35,
        .DOM => 33,
        .RANGE => 34,
        .IDRM => 90,
        .EXIST => 17,
        .TIMEDOUT => 60,
        .LOOP => 62,
        .NAMETOOLONG => 63,
        .STALE => 70,
        .NOTEMPTY => 66,
        .OVERFLOW => 84,
        .NOTSOCK => 38,
        .DESTADDRREQ => 39,
        .MSGSIZE => 40,
        .PROTOTYPE => 41,
        .NOPROTOOPT => 42,
        .PROTONOSUPPORT => 43,
        .AFNOSUPPORT => 47,
        .ADDRINUSE => 48,
        .ADDRNOTAVAIL => 49,
        .NETDOWN => 50,
        .NETUNREACH => 51,
        .CONNRESET => 54,
        .ISCONN => 56,
        .NOTCONN => 57,
        .CONNREFUSED => 61,
        .HOSTDOWN => 64,
        .HOSTUNREACH => 65,
        .ALREADY => 37,
        .INPROGRESS => 36,
        .OPNOTSUPP => 102,
        .NODATA => 93, // ENOATTR
        .INTR, .BADF, .FAULT, .INVAL, .PIPE, .IO, .NOMEM, .ACCES, .NOENT, .NOTDIR, .ISDIR, .PERM, .MFILE, .NFILE, .NOTTY, .CHILD, .SRCH, .BUSY, .ROFS, .NOSPC, .XDEV, .SPIPE, .FBIG, .NXIO, .@"2BIG" => @backingInt(err),
        else => 5, // Darwin EIO for errors outside the bootstrap ABI.
    };
}

test "Darwin socket errors preserve network reachability failures" {
    try std.testing.expectEqual(@as(usize, 50), darwinErrno(.NETDOWN));
    try std.testing.expectEqual(@as(usize, 51), darwinErrno(.NETUNREACH));
    try std.testing.expectEqual(@as(usize, 64), darwinErrno(.HOSTDOWN));
    try std.testing.expectEqual(@as(usize, 65), darwinErrno(.HOSTUNREACH));
}

fn darwinWaitSignal(signal: u8) u8 {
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

fn darwinWaitStatus(status: u32) u32 {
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

fn finishWaitStatus(pid: linux.pid_t, address: usize, fatal_signal: ?u8) bool {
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

fn finishResourceUsage(pid: linux.pid_t, address: usize) bool {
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

fn hostSignal(darwin: u32) ?linux.SIG {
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

fn guestKillProcess(processes: *const TraceProcesses, session: linux.pid_t, caller: linux.pid_t, target: linux.pid_t, signal: u32, policy: ?GuestSandbox) isize {
    if (!sandboxAllowsSignal(processes, policy, caller, target)) return syscallError(.PERM);
    const result = guestKill(session, processes.contains(target), target, signal, null);
    if (result != syscallError(.SRCH)) return result;
    // The PID returned by fork still names the reentry launcher after exec.
    // Another tracer can reach the executable through the session's guest tree.
    const child = guest_process.reenteredChild(session, target) orelse return result;
    if (!sandboxAllowsSignal(processes, policy, caller, child)) return syscallError(.PERM);
    return guestKill(session, false, child, signal, null);
}

fn guestThreadId(processes: *const TraceProcesses, group: linux.pid_t, port: u32) ?linux.pid_t {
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

fn hostSignalMask(darwin: u32) linux.sigset_t {
    var mask = linux.sigemptyset();
    for (1..32) |number| {
        const signal = hostSignal(@intCast(number)) orelse continue;
        if (darwin & (@as(u32, 1) << @as(u5, @intCast(number - 1))) != 0) linux.sigaddset(&mask, signal);
    }
    return mask;
}

fn darwinSignalMask(mask: *const linux.sigset_t) u32 {
    var darwin: u32 = 0;
    for (1..32) |number| {
        const signal = hostSignal(@intCast(number)) orelse continue;
        if (linux.sigismember(mask, signal)) darwin |= @as(u32, 1) << @as(u5, @intCast(number - 1));
    }
    return darwin;
}

fn waitSignalMask(mask: linux.sigset_t, actions: *const [32]GuestSignalAction) linux.sigset_t {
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

fn guestSignalMask(pid: linux.pid_t, args: [6]usize) isize {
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

fn guestKillGroup(processes: *TraceProcesses, session: linux.pid_t, caller: linux.pid_t, target: linux.pid_t, signal: u32, policy: ?GuestSandbox) isize {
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

fn isJobStop(signal: linux.SIG) bool {
    return switch (signal) {
        .STOP, .TSTP, .TTIN, .TTOU => true,
        else => false,
    };
}

fn readGuestPath(pid: linux.pid_t, input: usize, path: []u8) error{ Fault, NameTooLong }![:0]u8 {
    var offset: usize = 0;
    var address = input;
    while (offset < path.len) {
        const page_size = std.heap.pageSize();
        const chunk = path[offset..][0..@min(path.len - offset, page_size - address % page_size)];
        if (!readGuest(pid, address, chunk)) return error.Fault;
        if (std.mem.indexOfScalar(u8, chunk, 0)) |end| return path[0 .. offset + end :0];
        offset += chunk.len;
        address = std.math.add(usize, address, chunk.len) catch return error.Fault;
    }
    return error.NameTooLong;
}

const WorkingDirectory = struct {
    storage: [linux.PATH_MAX]u8 = @splat(0),
    len: usize = 1,

    fn path(self: *const WorkingDirectory) []const u8 {
        return self.storage[0..self.len];
    }

    fn init(initial: []const u8) !WorkingDirectory {
        if (initial.len == 0 or initial[0] != '/' or initial.len >= linux.PATH_MAX)
            return error.InvalidGuestWorkingDirectory;
        var cwd: WorkingDirectory = .{ .len = initial.len };
        @memcpy(cwd.storage[0..initial.len], initial);
        return cwd;
    }
};

fn resolveGuestPath(pid: linux.pid_t, input: usize, cwd: []const u8, path: *[linux.PATH_MAX]u8) error{ Fault, NameTooLong }![:0]u8 {
    const name = try readGuestPath(pid, input, path);
    return anchorGuestPath(name, cwd, path);
}

fn anchorGuestPath(name: [:0]u8, cwd: []const u8, path: *[linux.PATH_MAX]u8) error{NameTooLong}![:0]u8 {
    if (name.len == 0 or name[0] == '/' or std.mem.eql(u8, cwd, "/")) return name;
    const prefix = cwd.len + 1;
    if (name.len >= path.len - prefix) return error.NameTooLong;
    std.mem.copyBackwards(u8, path[prefix .. prefix + name.len + 1], name[0 .. name.len + 1]);
    @memcpy(path[0..cwd.len], cwd);
    path[cwd.len] = '/';
    return path[0 .. prefix + name.len :0];
}

fn guestDirectoryPath(pid: linux.pid_t, fd: linux.fd_t, root: linux.fd_t, output: *[linux.PATH_MAX]u8) error{ BadDescriptor, NotDirectory }![:0]const u8 {
    if (fd < 0 or fd == root) return error.BadDescriptor;
    var buffer: [64]u8 = undefined;
    const link = std.fmt.bufPrintSentinel(&buffer, "/proc/{d}/fd/{d}", .{ pid, fd }, 0) catch unreachable;
    var stat: filesystem.Stat64 = undefined;
    if (linux.errno(stat.read(linux.AT.FDCWD, link, 0)) != .SUCCESS) return error.BadDescriptor;
    if (stat.mode & 0o170000 != 0o040000) return error.NotDirectory;
    return filesystem.descriptorPath(pid, fd, root, output) catch return error.BadDescriptor;
}

fn directoryError(err: error{ BadDescriptor, NotDirectory }) isize {
    return syscallError(if (err == error.NotDirectory) .NOTDIR else .BADF);
}

fn guestPathBase(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, dirfd: linux.fd_t, first: u8, buffer: *[linux.PATH_MAX]u8) error{ BadDescriptor, NotDirectory }![]const u8 {
    if (dirfd == -2 or first == '/' or first == 0) return cwd;
    return guestDirectoryPath(pid, dirfd, root, buffer);
}

fn guestExtendedAttributes(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, number: usize, args: [6]usize, policy: ?sandbox_profile.Profile) isize {
    const prefix = "user.brackish.";
    const operation = (number - bsdNumber(234)) / 2;
    const by_descriptor = (number - bsdNumber(234)) % 2 != 0;
    const flags = args[
        switch (operation) {
            0, 1 => 5,
            2 => 2,
            3 => 3,
            else => unreachable,
        }
    ];
    const nofollow: usize = if (by_descriptor) 0 else 1;
    const creation: usize = if (operation == 1) 6 else 0;
    if (flags & ~(nofollow | creation) != 0 or flags & 6 == 6)
        return syscallError(.INVAL);
    if (operation < 2 and args[4] != 0) return syscallError(.OPNOTSUPP);

    const opened = if (by_descriptor)
        filesystem.PinnedPath.openDescriptor(pid, root, @bitCast(@as(u32, @truncate(args[0]))))
    else path: {
        var buffer: [linux.PATH_MAX]u8 = undefined;
        const path = resolveGuestPath(pid, args[0], cwd, &buffer) catch |err|
            return syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG);
        break :path filesystem.PinnedPath.open(root, path, .{ .NOFOLLOW = flags & 1 != 0 });
    };
    if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
    const object: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
    defer object.close();
    var path_buffer: [linux.PATH_MAX]u8 = undefined;
    const path = object.guestPath(root, &path_buffer) catch return syscallError(.PERM);
    const permission: u32 = if (operation == 1 or operation == 2) sandbox_profile.file_write_data else sandbox_profile.file_read_data;
    if (policy) |profile| {
        if (!(profile.permits(permission, .{ .path = path }) catch false)) return syscallError(.PERM);
    }
    var stat: filesystem.Stat64 = undefined;
    const queried = stat.read(object.fd, "", linux.AT.EMPTY_PATH);
    if (linux.errno(queried) != .SUCCESS) return @bitCast(queried);
    const kind = stat.mode & linux.S.IFMT;
    if (kind != linux.S.IFREG and kind != linux.S.IFDIR) return syscallError(.OPNOTSUPP);
    var alias_buffer: [64]u8 = undefined;
    const alias = object.hostPath(&alias_buffer) catch return syscallError(.NAMETOOLONG);

    const allocator = std.heap.page_allocator;
    const limit = 64 * 1024; // Linux xattr value and list limit.
    if (operation == 3) {
        const list = allocator.alloc(u8, limit) catch return syscallError(.NOMEM);
        defer allocator.free(list);
        const count = linux.listxattr(alias, list.ptr, list.len);
        if (linux.errno(count) != .SUCCESS) return @bitCast(count);
        var offset: usize = 0;
        var length: usize = 0;
        while (offset < count) {
            const name_length = std.mem.indexOfScalar(u8, list[offset..count], 0) orelse return syscallError(.IO);
            const end = offset + name_length + 1;
            if (std.mem.startsWith(u8, list[offset..end], prefix)) {
                const name = list[offset + prefix.len .. end];
                std.mem.copyForwards(u8, list[length..][0..name.len], name);
                length += name.len;
            }
            offset = end;
        }
        if (args[2] == 0) return @intCast(length);
        if (args[2] < length) return syscallError(.RANGE);
        return if (length == 0 or writeGuest(pid, args[1], list[0..length])) @intCast(length) else syscallError(.FAULT);
    }

    var name_buffer: [prefix.len + 128]u8 = undefined;
    @memcpy(name_buffer[0..prefix.len], prefix);
    const name = readGuestPath(pid, args[1], name_buffer[prefix.len..]) catch |err|
        return syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG);
    if (name.len == 0) return syscallError(.INVAL);
    const host_name = name_buffer[0 .. prefix.len + name.len :0];
    if (operation == 2) return @bitCast(linux.removexattr(alias, host_name));
    if (operation == 1 and args[3] > limit) return syscallError(.@"2BIG");
    const value = allocator.alloc(u8, @min(args[3], limit)) catch return syscallError(.NOMEM);
    defer allocator.free(value);
    if (operation == 1) {
        if (value.len != 0 and !readGuest(pid, args[2], value)) return syscallError(.FAULT);
        return @bitCast(linux.setxattr(alias, host_name, value.ptr, value.len, (flags & 6) >> 1));
    }
    const count = linux.getxattr(alias, host_name, value.ptr, value.len);
    if (linux.errno(count) != .SUCCESS or value.len == 0) return @bitCast(count);
    return if (count == 0 or writeGuest(pid, args[2], value[0..count])) @intCast(count) else syscallError(.FAULT);
}

fn changeGuestDirectory(pid: linux.pid_t, root: linux.fd_t, cwd: *WorkingDirectory, address: usize) isize {
    var buffer: [linux.PATH_MAX]u8 = undefined;
    const path = resolveGuestPath(pid, address, cwd.path(), &buffer) catch |err|
        return syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG);
    const opened = filesystem.PinnedPath.open(root, path, .{ .DIRECTORY = true });
    if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
    const object: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
    defer object.close();
    const canonical = object.guestPath(root, &buffer) catch return syscallError(.NOENT);
    cwd.* = WorkingDirectory.init(canonical) catch return syscallError(.NAMETOOLONG);
    return 0;
}

fn openGuestPath(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, input: usize, nofollow: bool) usize {
    var buffer: [linux.PATH_MAX]u8 = undefined;
    const path = resolveGuestPath(pid, input, cwd, &buffer) catch |err|
        return @bitCast(syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG));
    const how: filesystem.OpenHow = .init(.{ .PATH = true, .CLOEXEC = true, .NOFOLLOW = nofollow });
    return how.open(root, path.ptr);
}

fn guestTruncate(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, input: usize, length: usize, policy: ?sandbox_profile.Profile) isize {
    if (@as(isize, @bitCast(length)) < 0) return syscallError(.INVAL);
    var guest_path: [linux.PATH_MAX]u8 = undefined;
    const path = resolveGuestPath(pid, input, cwd, &guest_path) catch |err|
        return syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG);
    const opened = filesystem.PinnedPath.open(root, path, .{});
    if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
    const object: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
    defer object.close();
    return @bitCast(object.truncate(root, length, policy));
}

fn duplicateGuestDescriptor(process: linux.pid_t, descriptor: linux.fd_t) usize {
    const owner = linux.pidfd_open(process, 0);
    if (linux.errno(owner) != .SUCCESS) return owner;
    defer _ = linux.close(@intCast(owner));
    return linux.pidfd_getfd(@intCast(owner), descriptor, 0);
}

fn duplicateThreadDescriptor(process: linux.pid_t, thread: linux.pid_t, descriptor: linux.fd_t) usize {
    const result = duplicateGuestDescriptor(process, descriptor);
    if (linux.errno(result) != .SRCH or process == thread) return result;

    // The thread group leader can retire while its siblings still share the
    // descriptor table. PIDFD_THREAD is the Linux pidfd_open O_EXCL flag.
    const owner = linux.pidfd_open(thread, @as(u32, @bitCast(linux.O{ .EXCL = true })));
    if (linux.errno(owner) != .SUCCESS) return owner;
    defer _ = linux.close(@intCast(owner));
    return linux.pidfd_getfd(@intCast(owner), descriptor, 0);
}

fn guestFtruncate(process: linux.pid_t, thread: linux.pid_t, root: linux.fd_t, descriptor: linux.fd_t, length: isize, profile: sandbox_profile.Profile) isize {
    if (length < 0) return syscallError(.INVAL);
    const duplicated = duplicateThreadDescriptor(process, thread, descriptor);
    if (linux.errno(duplicated) != .SUCCESS) return @bitCast(duplicated);
    const object: filesystem.PinnedPath = .{ .fd = @intCast(duplicated) };
    defer object.close();
    if (!object.permits(root, sandbox_profile.file_write_data, profile))
        return syscallError(.PERM);
    return @bitCast(linux.ftruncate(object.fd, length));
}

fn prepareSharedMemory(pid: linux.pid_t, root: linux.fd_t, unlink: bool, scratch: usize, args: [6]usize, opened_args: *[6]usize) isize {
    const directory = filesystem.shared_memory_directory;
    var buffer: [linux.PATH_MAX]u8 = undefined;
    const raw = readGuestPath(pid, args[0], &buffer) catch |err|
        return syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG);
    if (raw.len > 31) return syscallError(.NAMETOOLONG); // Darwin PSHMNAMLEN.
    if (raw.len == 0) return syscallError(.INVAL);
    // XNU treats shared-memory names as opaque strings. Encode every byte
    // so slashes and dot components cannot address paths on the host.
    var encoded: [2 * 31 + 1]u8 = undefined;
    const digits = "0123456789abcdef";
    for (raw, 0..) |byte, index| {
        encoded[2 * index] = digits[byte >> 4];
        encoded[2 * index + 1] = digits[byte & 0xf];
    }
    encoded[2 * raw.len] = 0;
    const name = encoded[0 .. 2 * raw.len :0];

    if (unlink) {
        const how: filesystem.OpenHow = .init(.{ .PATH = true, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true });
        const opened = how.open(root, directory);
        if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
        const fd: linux.fd_t = @intCast(opened);
        defer _ = linux.close(fd);
        return @bitCast(linux.unlinkat(fd, name.ptr, 0));
    }

    const flags: u32 = @truncate(args[1]);
    const access: std.posix.ACCMODE = switch (flags & 3) {
        0 => .RDONLY,
        2 => .RDWR,
        else => return syscallError(.INVAL),
    };
    if (flags & ~@as(u32, 0x01000e03) != 0 or (access == .RDONLY and flags & 0x400 != 0))
        return syscallError(.INVAL);
    const open_flags: linux.O = .{
        .ACCMODE = access,
        .CREAT = flags & 0x200 != 0,
        .TRUNC = flags & 0x400 != 0,
        .EXCL = flags & 0x800 != 0,
        .CLOEXEC = true,
        .NOFOLLOW = true,
    };
    var how: filesystem.OpenHow = .init(open_flags);
    how.resolve |= filesystem.OpenHow.no_symlinks;
    if (open_flags.CREAT) {
        const created = linux.mkdirat(root, directory, 0o700);
        switch (linux.errno(created)) {
            .SUCCESS, .EXIST => {},
            else => return @bitCast(created),
        }
        how.mode = args[2] & 0o777;
    }
    var path_buffer: [filesystem.shared_memory_directory.len + 1 + 2 * 31 + 1]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&path_buffer, "{s}/{s}", .{ directory, name }, 0) catch unreachable;
    const stored_path = scratch + @sizeOf(filesystem.OpenHow);
    if (!writeGuest(pid, scratch, std.mem.asBytes(&how)) or
        !writeGuest(pid, stored_path, path[0 .. path.len + 1])) return syscallError(.FAULT);
    opened_args.* = .{ @intCast(root), stored_path, scratch, @sizeOf(filesystem.OpenHow), 0, 0 };
    return 0;
}

fn guestChmod(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, dirfd: linux.fd_t, input: usize, mode: usize, flags: usize, policy: ?sandbox_profile.Profile) isize {
    if (flags & ~@as(usize, 0x20) != 0) return syscallError(.INVAL);
    var first: [1]u8 = undefined;
    if (!readGuest(pid, input, &first)) return syscallError(.FAULT);
    var directory: [linux.PATH_MAX]u8 = undefined;
    const base = guestPathBase(pid, root, cwd, dirfd, first[0], &directory) catch |err| return directoryError(err);
    const nofollow = flags & 0x20 != 0;
    const opened = openGuestPath(pid, root, base, input, nofollow);
    if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
    const object: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
    defer object.close();
    if (!object.permits(root, chmodOperations(mode), policy)) return syscallError(.PERM);
    if (nofollow) {
        var stat: filesystem.Stat64 = undefined;
        const status = stat.read(object.fd, "", linux.AT.EMPTY_PATH);
        if (linux.errno(status) != .SUCCESS) return @bitCast(status);
        if (stat.mode & 0o170000 == 0o120000) return syscallError(.OPNOTSUPP);
    }
    // The O_PATH descriptor pins the verified inode even if the guest path is renamed.
    var buffer: [64]u8 = undefined;
    const path = object.hostPath(&buffer) catch unreachable;
    return @bitCast(linux.fchmodat(linux.AT.FDCWD, path, @intCast(mode & 0o7777)));
}

fn chmodOperations(mode: usize) u32 {
    return sandbox_profile.file_write_attr |
        (if (mode & 0o6000 != 0) sandbox_profile.file_write_setugid else 0);
}

fn guestFchmod(process: linux.pid_t, thread: linux.pid_t, root: linux.fd_t, descriptor: linux.fd_t, mode: usize, profile: sandbox_profile.Profile) isize {
    const copied = duplicateThreadDescriptor(process, thread, descriptor);
    if (linux.errno(copied) != .SUCCESS) return @bitCast(copied);
    const object: filesystem.PinnedPath = .{ .fd = @intCast(copied) };
    defer object.close();
    if (!object.permits(root, chmodOperations(mode), profile)) return syscallError(.PERM);
    return @bitCast(linux.fchmod(object.fd, @intCast(mode & 0o7777)));
}

fn changeGuestOwner(pid: linux.pid_t, root: linux.fd_t, object: filesystem.PinnedPath, uid: u32, gid: u32, policy: ?sandbox_profile.Profile) isize {
    if (!object.permits(root, sandbox_profile.file_write_attr, policy)) return syscallError(.PERM);
    const caller = guest_process.bindCredentials(pid) orelse return syscallError(.PERM);
    const tracer = guest_process.bindCredentials(linux.getpid()) orelse return syscallError(.PERM);
    if (caller.effective_capabilities != tracer.effective_capabilities) return syscallError(.PERM);
    return @bitCast(linux.fchownat(object.fd, "", uid, gid, linux.AT.EMPTY_PATH | linux.AT.SYMLINK_NOFOLLOW));
}

fn guestChown(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, dirfd: linux.fd_t, input: usize, uid: u32, gid: u32, flags: usize, policy: ?sandbox_profile.Profile) isize {
    if (flags & ~@as(usize, 0x20) != 0) return syscallError(.INVAL);
    var first: [1]u8 = undefined;
    if (!readGuest(pid, input, &first)) return syscallError(.FAULT);
    var directory: [linux.PATH_MAX]u8 = undefined;
    const base = guestPathBase(pid, root, cwd, dirfd, first[0], &directory) catch |err| return directoryError(err);
    const opened = openGuestPath(pid, root, base, input, flags & 0x20 != 0);
    if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
    const object: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
    defer object.close();
    return changeGuestOwner(pid, root, object, uid, gid, policy);
}

const PathMutation = union(enum) {
    unlink,
    rmdir,
    mkdir: linux.mode_t,
    mkfifo: linux.mode_t,
    rename: struct {
        path: usize,
        cwd: []const u8,
        directory: linux.fd_t = -2,
        flags: linux.RENAME = .{},
    },
    symlink: usize,
};

fn mutateGuestPathAt(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, dirfd_arg: usize, path: usize, mutation: PathMutation, profile: ?sandbox_profile.Profile) isize {
    const dirfd: linux.fd_t = @bitCast(@as(u32, @truncate(dirfd_arg)));
    var first: [1]u8 = undefined;
    if (!readGuest(pid, path, &first)) return syscallError(.FAULT);
    if (first[0] == 0) return syscallError(.NOENT);
    var buffer: [linux.PATH_MAX]u8 = undefined;
    const directory = guestPathBase(pid, root, cwd, dirfd, first[0], &buffer) catch |err| return directoryError(err);
    return mutateGuestPath(pid, root, directory, path, mutation, profile);
}

fn mutateGuestPath(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, source: usize, mutation: PathMutation, profile: ?sandbox_profile.Profile) isize {
    // Moving an ancestor can change the names of protected descendants.
    if (profile != null and mutation == .rename) return syscallError(.OPNOTSUPP);
    var from_buffer: [linux.PATH_MAX]u8 = undefined;
    const from = resolveGuestPath(pid, source, cwd, &from_buffer) catch |err|
        return syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG);
    if (from.len == 0) return syscallError(.NOENT);
    if (std.mem.trimEnd(u8, from, "/").len == 0)
        return syscallError(switch (mutation) {
            .mkdir, .mkfifo, .symlink => .EXIST,
            .rmdir, .rename => .BUSY,
            .unlink => .PERM,
        });
    const from_file = std.Io.Dir.path.basename(from);
    if (from_file.len == 0 or std.mem.eql(u8, from_file, "..") or std.mem.eql(u8, from_file, "."))
        return syscallError(.INVAL);
    const from_parent = openParent(root, from);
    if (linux.errno(from_parent) != .SUCCESS) return @bitCast(from_parent);
    const from_fd: linux.fd_t = @intCast(from_parent);
    defer _ = linux.close(from_fd);
    const from_dir: filesystem.PinnedPath = .{ .fd = from_fd };
    const from_operations: u32 = switch (mutation) {
        .mkdir, .mkfifo, .symlink => sandbox_profile.file_write_create,
        .unlink, .rmdir => sandbox_profile.file_write_unlink,
        .rename => |destination| sandbox_profile.file_write_unlink |
            (if (destination.flags.EXCHANGE) sandbox_profile.file_write_create else 0),
    };
    if (profile != null and from[from.len - 1] == '/' and mutation != .mkdir)
        return syscallError(.OPNOTSUPP);
    if (!from_dir.permitsChild(root, from_file, from_operations, profile))
        return syscallError(.PERM);
    const from_name: [*:0]const u8 = from.ptr + (@intFromPtr(from_file.ptr) - @intFromPtr(from.ptr));
    switch (mutation) {
        .mkdir => |mode| return @bitCast(linux.mkdirat(from_fd, from_name, mode)),
        .mkfifo => |mode| return @bitCast(linux.mknodat(from_fd, from_name, linux.S.IFIFO | mode, 0)),
        .rmdir => return @bitCast(linux.unlinkat(from_fd, from_name, linux.AT.REMOVEDIR)),
        .unlink => return @bitCast(linux.unlinkat(from_fd, from_name, 0)),
        .symlink => |target_address| {
            var target_buffer: [linux.PATH_MAX]u8 = undefined;
            const target = readGuestPath(pid, target_address, &target_buffer) catch |err|
                return syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG);
            return @bitCast(linux.symlinkat(target.ptr, from_fd, from_name));
        },
        .rename => |destination| {
            var to_buffer: [linux.PATH_MAX]u8 = undefined;
            const raw = readGuestPath(pid, destination.path, &to_buffer) catch |err|
                return syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG);
            var base_buffer: [linux.PATH_MAX]u8 = undefined;
            const base = guestPathBase(pid, root, destination.cwd, destination.directory, raw[0], &base_buffer) catch |err|
                return directoryError(err);
            const to = anchorGuestPath(raw, base, &to_buffer) catch return syscallError(.NAMETOOLONG);
            if (to.len == 0) return syscallError(.NOENT);
            if (std.mem.trimEnd(u8, to, "/").len == 0) return syscallError(.BUSY);
            const to_file = std.Io.Dir.path.basename(to);
            if (to_file.len == 0 or std.mem.eql(u8, to_file, "..") or std.mem.eql(u8, to_file, "."))
                return syscallError(.INVAL);
            const to_parent = openParent(root, to);
            if (linux.errno(to_parent) != .SUCCESS) return @bitCast(to_parent);
            const to_fd: linux.fd_t = @intCast(to_parent);
            defer _ = linux.close(to_fd);
            const to_dir: filesystem.PinnedPath = .{ .fd = to_fd };
            if (profile != null and to[to.len - 1] == '/') return syscallError(.OPNOTSUPP);
            // Without NOREPLACE, the kernel can remove a destination entry.
            const to_operations = sandbox_profile.file_write_create |
                (if (destination.flags.NOREPLACE) 0 else sandbox_profile.file_write_unlink);
            if (!to_dir.permitsChild(root, to_file, to_operations, profile))
                return syscallError(.PERM);
            const to_name = to.ptr + (@intFromPtr(to_file.ptr) - @intFromPtr(to.ptr));
            const result = if (destination.flags.EXCHANGE or destination.flags.NOREPLACE)
                linux.renameat2(from_fd, from_name, to_fd, to_name, destination.flags)
            else
                linux.renameat(from_fd, from_name, to_fd, to_name);
            return @bitCast(result);
        },
    }
}

fn guestReadlink(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, dirfd: linux.fd_t, input: usize, output: usize, capacity: usize, policy: ?sandbox_profile.Profile) isize {
    var first: [1]u8 = undefined;
    if (!readGuest(pid, input, &first)) return syscallError(.FAULT);
    var directory: [linux.PATH_MAX]u8 = undefined;
    const base = guestPathBase(pid, root, cwd, dirfd, first[0], &directory) catch |err| return directoryError(err);
    const opened = openGuestPath(pid, root, base, input, true);
    if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
    const object: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
    defer object.close();
    var target: [linux.PATH_MAX]u8 = undefined;
    const count = object.readLink(root, target[0..@min(capacity, target.len)], policy);
    if (linux.errno(count) != .SUCCESS) {
        if (linux.errno(count) == .NOENT) return syscallError(.INVAL);
        return @bitCast(count);
    }
    if (!writeGuest(pid, output, target[0..count])) return syscallError(.FAULT);
    return @intCast(count);
}

fn openParent(root: linux.fd_t, path: [:0]const u8) usize {
    var buffer: [linux.PATH_MAX]u8 = undefined;
    const parent = std.Io.Dir.path.dirname(path) orelse ".";
    @memcpy(buffer[0..parent.len], parent);
    buffer[parent.len] = 0;
    const how: filesystem.OpenHow = .init(.{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true });
    return how.open(root, buffer[0..parent.len :0].ptr);
}

fn linkPath(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, descriptor: usize, input: usize, path: *[linux.PATH_MAX]u8) error{ Fault, NameTooLong, BadDescriptor, NotDirectory }![:0]u8 {
    const raw = try readGuestPath(pid, input, path);
    var directory: [linux.PATH_MAX]u8 = undefined;
    const dirfd: linux.fd_t = @bitCast(@as(u32, @truncate(descriptor)));
    const base = try guestPathBase(pid, root, cwd, dirfd, raw[0], &directory);
    return anchorGuestPath(raw, base, path);
}

fn linkPathError(err: error{ Fault, NameTooLong, BadDescriptor, NotDirectory }) isize {
    return syscallError(switch (err) {
        error.Fault => .FAULT,
        error.NameTooLong => .NAMETOOLONG,
        error.BadDescriptor => .BADF,
        error.NotDirectory => .NOTDIR,
    });
}

fn guestLink(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, args: [6]usize, profile: ?sandbox_profile.Profile) isize {
    if (args[4] & ~@as(usize, 0x40) != 0) return syscallError(.INVAL);
    var source_buffer: [linux.PATH_MAX]u8 = undefined;
    const source = linkPath(pid, root, cwd, args[0], args[1], &source_buffer) catch |err| return linkPathError(err);
    var target_buffer: [linux.PATH_MAX]u8 = undefined;
    const target = linkPath(pid, root, cwd, args[2], args[3], &target_buffer) catch |err| return linkPathError(err);
    if (source.len == 0 or target.len == 0) return syscallError(.NOENT);
    const from = std.Io.Dir.path.basename(source);
    const to = std.Io.Dir.path.basename(target);
    if (to.len == 0 or std.mem.eql(u8, to, ".") or std.mem.eql(u8, to, "..")) return syscallError(.EXIST);
    if (from.len == 0 or std.mem.eql(u8, from, ".") or std.mem.eql(u8, from, "..")) return syscallError(.PERM);
    const parent = openParent(root, target);
    if (linux.errno(parent) != .SUCCESS) return @bitCast(parent);
    const target_fd: linux.fd_t = @intCast(parent);
    defer _ = linux.close(target_fd);
    const follow = args[4] & 0x40 != 0; // Darwin AT_SYMLINK_FOLLOW.
    if (profile != null) {
        // Use the pinned source branch for a policy-checked hard link.
        if (!follow or target[target.len - 1] == '/') return syscallError(.OPNOTSUPP);
        const directory: filesystem.PinnedPath = .{ .fd = target_fd };
        if (!directory.permitsChild(root, to, sandbox_profile.file_write_create, profile))
            return syscallError(.PERM);
    }
    const target_name = target.ptr + (@intFromPtr(to.ptr) - @intFromPtr(target.ptr));

    if (follow) {
        const how: filesystem.OpenHow = .init(.{ .PATH = true, .CLOEXEC = true });
        const opened = how.open(root, source.ptr);
        if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
        const file: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
        defer file.close();
        if (!file.permits(root, sandbox_profile.file_read_data, profile))
            return syscallError(.PERM);
        var buffer: [64]u8 = undefined;
        const alias = file.hostPath(&buffer) catch unreachable;
        return @bitCast(linux.linkat(linux.AT.FDCWD, alias, target_fd, target_name, linux.AT.SYMLINK_FOLLOW));
    }

    const opened = openParent(root, source);
    if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
    const source_fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(source_fd);
    const source_name = source.ptr + (@intFromPtr(from.ptr) - @intFromPtr(source.ptr));
    return @bitCast(linux.linkat(source_fd, source_name, target_fd, target_name, 0));
}

fn guestAccess(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, dirfd: linux.fd_t, path: usize, mode: usize, flags: usize, policy: ?sandbox_profile.Profile) isize {
    if (mode & ~@as(usize, 7) != 0 or flags & ~@as(usize, 0x30) != 0) return syscallError(.INVAL);
    var first: [1]u8 = undefined;
    if (!readGuest(pid, path, &first)) return syscallError(.FAULT);
    var buffer: [linux.PATH_MAX]u8 = undefined;
    const base = guestPathBase(pid, root, cwd, dirfd, first[0], &buffer) catch |err| return directoryError(err);
    const nofollow = flags & 0x20 != 0;
    var path_buffer: [linux.PATH_MAX]u8 = undefined;
    const resolved = resolveGuestPath(pid, path, base, &path_buffer) catch |err|
        return syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG);
    var device_buffer: [64]u8 = undefined;
    if (guestDevicePath(pid, root, resolved, &device_buffer)) |device| {
        if (policy != null) return syscallError(.OPNOTSUPP);
        if (device.descriptor) |fd| {
            const descriptor_flags = guestDescriptorFlags(pid, fd) orelse return syscallError(.BADF);
            if (mode & 1 != 0 or !descriptorAllows(descriptor_flags, mode & 4 != 0, mode & 2 != 0)) return syscallError(.ACCES);
            return 0;
        }
        if (device.read_only and mode & 2 != 0) return syscallError(.ACCES);
        const effective: u32 = if (flags & 0x10 != 0) 0x200 else 0; // Linux AT_EACCESS
        return @bitCast(linux.faccessat(linux.AT.FDCWD, device.path, @intCast(mode), effective));
    }
    const opened = filesystem.PinnedPath.open(root, resolved, .{ .NOFOLLOW = nofollow });
    if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
    const object: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
    defer object.close();
    const effective: u32 = if (flags & 0x10 != 0) 0x200 else 0; // Linux AT_EACCESS
    const symlink: u32 = if (nofollow) linux.AT.SYMLINK_NOFOLLOW else 0;
    return @bitCast(object.access(root, @intCast(mode), effective | symlink, policy));
}

const TerminalAlias = struct {
    name: [24]u8,
    length: usize,
    stat: filesystem.Stat64,
    fd: linux.fd_t,

    fn forProcess(pid: linux.pid_t, root: linux.fd_t) ?TerminalAlias {
        for (0..3) |fd| {
            var proc_path: [64]u8 = undefined;
            const name = std.fmt.bufPrintSentinel(&proc_path, "/proc/{d}/fd/{d}", .{ pid, fd }, 0) catch unreachable;
            var link: [64]u8 = undefined;
            const length = linux.readlinkat(linux.AT.FDCWD, name, &link, link.len);
            if (linux.errno(length) != .SUCCESS) continue;
            const prefix = "/dev/pts/";
            var guest_path: [linux.PATH_MAX]u8 = undefined;
            const actual = filesystem.descriptorPath(pid, @intCast(fd), root, &guest_path) catch link[0..length];
            if (!std.mem.startsWith(u8, actual, prefix)) continue;
            const index = std.fmt.parseInt(u32, actual[prefix.len..], 10) catch continue;
            var alias: TerminalAlias = .{ .name = @splat(0), .length = 0, .stat = undefined, .fd = @intCast(fd) };
            if (linux.errno(alias.stat.read(linux.AT.FDCWD, name, 0)) != .SUCCESS) continue;
            if (alias.stat.mode & linux.S.IFMT != linux.S.IFCHR) continue;
            const rendered = std.fmt.bufPrint(&alias.name, "ttys{d:0>3}", .{index}) catch unreachable;
            alias.length = rendered.len;
            return alias;
        }
        return null;
    }
};

fn isGuestDevDirectory(pid: linux.pid_t, root: linux.fd_t, guest_fd: usize) bool {
    const how: filesystem.OpenHow = .init(.{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true });
    const opened = how.open(root, "/dev");
    if (linux.errno(opened) != .SUCCESS) return false;
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    var actual: filesystem.Stat64 = undefined;
    if (linux.errno(actual.read(fd, "", linux.AT.EMPTY_PATH)) != .SUCCESS) return false;
    var buffer: [64]u8 = undefined;
    const name = std.fmt.bufPrintSentinel(&buffer, "/proc/{d}/fd/{d}", .{ pid, @as(u32, @truncate(guest_fd)) }, 0) catch unreachable;
    var opened_stat: filesystem.Stat64 = undefined;
    if (linux.errno(opened_stat.read(linux.AT.FDCWD, name, 0)) != .SUCCESS) return false;
    return actual.ino == opened_stat.ino and actual.dev == opened_stat.dev;
}

fn readGuestPathStat(pid: linux.pid_t, root: linux.fd_t, path: [:0]const u8, nofollow: bool, stat: *filesystem.Stat64, policy: ?sandbox_profile.Profile) usize {
    var device_buffer: [64]u8 = undefined;
    if (guestDevicePath(pid, root, path, &device_buffer)) |device| {
        if (policy != null) return @bitCast(syscallError(.OPNOTSUPP));
        const result = stat.read(linux.AT.FDCWD, device.path, 0);
        if (linux.errno(result) == .SUCCESS and device.read_only) stat.mode &= ~@as(u16, 0o222);
        return result;
    }
    const opened = filesystem.PinnedPath.open(root, path, .{ .NOFOLLOW = nofollow });
    if (linux.errno(opened) != .SUCCESS) return opened;
    const object: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
    defer object.close();
    return object.readStat(root, stat, policy);
}

fn guestStat(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, kind: usize, input: usize, out: usize, policy: ?sandbox_profile.Profile, log: *sysctl.KernelMessages) isize {
    var result: usize = undefined;
    var stat: filesystem.Stat64 = undefined;
    if (kind == bsdNumber(339) or kind == bsdNumber(189)) {
        const fd: i32 = @bitCast(@as(u32, @truncate(input)));
        const opened = filesystem.PinnedPath.openDescriptor(pid, root, fd);
        if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
        const object: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
        defer object.close();
        result = object.readStat(root, &stat, policy);
        if (linux.errno(result) == .PERM) {
            var path_buffer: [linux.PATH_MAX]u8 = undefined;
            if (object.guestPath(root, &path_buffer)) |path| {
                logRenderMetadataDenial(log, pid, path);
            } else |_| {}
        }
    } else {
        var path_buffer: [linux.PATH_MAX]u8 = undefined;
        const path = resolveGuestPath(pid, input, cwd, &path_buffer) catch |err|
            return syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG);
        result = readGuestPathStat(pid, root, path, kind == bsdNumber(340) or kind == bsdNumber(190), &stat, policy);
        if (linux.errno(result) == .PERM) logRenderMetadataDenial(log, pid, path);
    }
    if (linux.errno(result) != .SUCCESS) return @bitCast(result);
    if (kind == bsdNumber(188) or kind == bsdNumber(189) or kind == bsdNumber(190)) {
        const legacy = filesystem.LegacyStat.fromStat64(stat);
        return if (writeGuest(pid, out, std.mem.asBytes(&legacy))) 0 else syscallError(.FAULT);
    }
    return if (writeGuest(pid, out, std.mem.asBytes(&stat))) 0 else syscallError(.FAULT);
}

fn logRenderMetadataDenial(log: *sysctl.KernelMessages, pid: linux.pid_t, path: []const u8) void {
    const prefix = "/dev/dri/renderD";
    if (!std.mem.startsWith(u8, path, prefix)) return;
    const minor = std.fmt.parseInt(u8, path[prefix.len..], 10) catch return;
    if (minor < 128) return;
    log.print("Seatbelt: thread {d} renderD{d} metadata denied\n", .{ pid, minor });
}

fn readGuestDescriptorStat(pid: linux.pid_t, root: linux.fd_t, fd: linux.fd_t, stat: *filesystem.Stat64) usize {
    if (fd < 0 or fd == root) return @bitCast(syscallError(.BADF));
    var path: [64]u8 = undefined;
    const name = std.fmt.bufPrintSentinel(&path, "/proc/{d}/fd/{d}", .{ pid, fd }, 0) catch unreachable;
    const result = stat.read(linux.AT.FDCWD, name, 0);
    return if (linux.errno(result) == .NOENT) @bitCast(syscallError(.BADF)) else result;
}

fn renderDescriptor(pid: linux.pid_t, root: linux.fd_t, fd: linux.fd_t, devices: []const filesystem.RenderDevice) ?filesystem.RenderDevice {
    var stat: filesystem.Stat64 = undefined;
    if (linux.errno(readGuestDescriptorStat(pid, root, fd, &stat)) != .SUCCESS) return null;
    if (stat.mode & linux.S.IFMT != linux.S.IFCHR or stat.rdev >> 24 != 226) return null;
    const minor = stat.rdev & 0xffffff;
    for (devices) |device| {
        if (device.minor == minor) return device;
    }
    return null;
}

fn nvidiaDescriptor(pid: linux.pid_t, root: linux.fd_t, fd: linux.fd_t) bool {
    var stat: filesystem.Stat64 = undefined;
    if (linux.errno(readGuestDescriptorStat(pid, root, fd, &stat)) != .SUCCESS) return false;
    var buffer: [24]u8 = undefined;
    return filesystem.nvidiaNodePath(stat, &buffer) != null;
}

/// NVIDIA RM escapes are all _IOWR('F', nr, T), which Darwin and Linux encode the same way.
fn nvidiaIoctl(command: usize) bool {
    return command >> 30 == 3 and (command >> 8) & 0xff == 'F';
}

test "nvidia ioctls match only read-write 'F' commands" {
    try std.testing.expect(nvidiaIoctl(0xc04846d2)); // NV_ESC_CHECK_VERSION_STR
    try std.testing.expect(nvidiaIoctl(0xc020462b)); // NV_ESC_RM_ALLOC
    try std.testing.expect(!nvidiaIoctl(0x4004667a)); // FIODTYPE
    try std.testing.expect(!nvidiaIoctl(0x804846d2));
    try std.testing.expect(!nvidiaIoctl(0xc0406400)); // DRM_IOCTL_VERSION
    try std.testing.expect(!nvidiaIoctl(0x1c04846d2));
}

fn guestDescriptorInfo(pid: linux.pid_t, fd: linux.fd_t, buffer: []u8) ?[]const u8 {
    var path: [64]u8 = undefined;
    const name = std.fmt.bufPrintSentinel(&path, "/proc/{d}/fdinfo/{d}", .{ pid, fd }, 0) catch unreachable;
    const opened = linux.openat(linux.AT.FDCWD, name, .{ .CLOEXEC = true }, 0);
    if (linux.errno(opened) != .SUCCESS) return null;
    const descriptor: linux.fd_t = @intCast(opened);
    defer _ = linux.close(descriptor);
    const length = linux.read(descriptor, buffer.ptr, buffer.len);
    if (linux.errno(length) != .SUCCESS) return null;
    return buffer[0..length];
}

fn guestDescriptorFlags(pid: linux.pid_t, fd: linux.fd_t) ?linux.O {
    var buffer: [256]u8 = undefined;
    const bytes = guestDescriptorInfo(pid, fd, &buffer) orelse return null;
    const start = (std.mem.indexOf(u8, bytes, "\nflags:\t") orelse return null) + "\nflags:\t".len;
    const end = std.mem.indexOfScalarPos(u8, bytes, start, '\n') orelse return null;
    return @bitCast(std.fmt.parseInt(u32, bytes[start..end], 8) catch return null);
}

fn descriptorAllows(flags: linux.O, read: bool, write: bool) bool {
    return !flags.PATH and (!read or flags.ACCMODE != .WRONLY) and (!write or flags.ACCMODE != .RDONLY);
}

fn guestGetattrlist(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, number: usize, args: [6]usize, policy: ?sandbox_profile.Profile) isize {
    const name_bit = 0x1;
    const device_bit = 0x2;
    const type_bit = 0x8;
    const object_id_bit = 0x20;
    const file_id_bit = 0x02000000;
    const returned_bit = 0x80000000;
    const common_metadata = 0x00001e00 | 0x00078000;
    const supported = name_bit | device_bit | type_bit | object_id_bit | common_metadata | file_id_bit | returned_bit;
    const supported_file: u32 = 0x62f;
    const at = number == bsdNumber(476);
    const arguments = args[@intFromBool(at)..];
    const options = arguments[4];
    if (arguments[3] < 4 or options & ~@as(usize, 5) != 0) return syscallError(.INVAL);
    var request_attrs: [6]u32 = undefined;
    if (!readGuest(pid, arguments[1], std.mem.asBytes(&request_attrs))) return syscallError(.FAULT);
    const common = request_attrs[1];
    const file = request_attrs[4];
    if (@as(u16, @truncate(request_attrs[0])) != 5 or common & ~@as(u32, supported) != 0 or
        file & ~supported_file != 0 or request_attrs[2] != 0 or request_attrs[3] != 0 or
        request_attrs[5] != 0) return syscallError(.INVAL);

    var path_buffer: [linux.PATH_MAX]u8 = undefined;
    var stat: filesystem.Stat64 = undefined;
    const path = if (number == bsdNumber(228)) blk: {
        const fd: linux.fd_t = @bitCast(@as(u32, @truncate(arguments[0])));
        const opened = filesystem.PinnedPath.openDescriptor(pid, root, fd);
        if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
        const object: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
        defer object.close();
        const result = object.readStat(root, &stat, policy);
        if (linux.errno(result) != .SUCCESS) return @bitCast(result);
        if (stat.mode & linux.S.IFMT == linux.S.IFSOCK) return syscallError(.INVAL);
        break :blk if (common & name_bit == 0)
            ""
        else
            object.guestPath(root, &path_buffer) catch return syscallError(.NOENT);
    } else blk: {
        var base_buffer: [linux.PATH_MAX]u8 = undefined;
        const name = readGuestPath(pid, arguments[0], &path_buffer) catch |err|
            return syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG);
        const base = if (at) base: {
            const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
            break :base guestPathBase(pid, root, cwd, fd, if (name.len == 0) 0 else name[0], &base_buffer) catch |err|
                return directoryError(err);
        } else cwd;
        const resolved = anchorGuestPath(name, base, &path_buffer) catch return syscallError(.NAMETOOLONG);
        const result = readGuestPathStat(pid, root, resolved, options & 1 != 0, &stat, policy);
        if (linux.errno(result) != .SUCCESS) return @bitCast(result);
        break :blk resolved;
    };

    const file_attrs = if (stat.mode & linux.S.IFMT == linux.S.IFDIR) 0 else file;
    var record: [linux.PATH_MAX + 192]u8 = @splat(0);
    var fixed: usize = 4;
    if (common & returned_bit != 0) {
        std.mem.writeInt(u32, record[fixed..][0..4], common, .little);
        std.mem.writeInt(u32, record[fixed + 12 ..][0..4], file_attrs, .little);
        fixed += 20;
    }
    const name_ref = fixed;
    if (common & name_bit != 0) fixed += 8;
    if (common & device_bit != 0) {
        std.mem.writeInt(u32, record[fixed..][0..4], stat.dev, .little);
        fixed += 4;
    }
    if (common & type_bit != 0) {
        const kind: u32 = switch (stat.mode & linux.S.IFMT) {
            linux.S.IFREG => 1,
            linux.S.IFDIR => 2,
            linux.S.IFBLK => 3,
            linux.S.IFCHR => 4,
            linux.S.IFLNK => 5,
            linux.S.IFSOCK => 6,
            linux.S.IFIFO => 7,
            else => 0,
        };
        std.mem.writeInt(u32, record[fixed..][0..4], kind, .little);
        fixed += 4;
    }
    if (common & object_id_bit != 0) {
        // Legacy fsobj_id_t contains a 32-bit object number and generation.
        std.mem.writeInt(u32, record[fixed..][0..4], @truncate(stat.ino), .little);
        fixed += 8;
    }
    for ([_]u32{ 0x200, 0x400, 0x800, 0x1000 }, [_]@TypeOf(stat.atime){ stat.btime, stat.mtime, stat.ctime, stat.atime }) |bit, timestamp| {
        if (common & bit == 0) continue;
        std.mem.writeInt(i64, record[fixed..][0..8], timestamp.seconds, .little);
        std.mem.writeInt(i64, record[fixed + 8 ..][0..8], timestamp.nanoseconds, .little);
        fixed += 16;
    }
    for ([_]u32{ 0x8000, 0x10000, 0x20000, 0x40000 }, [_]u32{ stat.uid, stat.gid, stat.mode, stat.flags }) |bit, value| {
        if (common & bit == 0) continue;
        std.mem.writeInt(u32, record[fixed..][0..4], value, .little);
        fixed += 4;
    }
    if (common & file_id_bit != 0) {
        std.mem.writeInt(u64, record[fixed..][0..8], stat.ino, .little);
        fixed += 8;
    }
    const allocation = stat.blocks *| 512;
    inline for (.{
        .{ 0x1, @as(u32, stat.nlink) },
        .{ 0x2, stat.size },
        .{ 0x4, allocation },
        .{ 0x8, stat.block_size },
        .{ 0x20, stat.rdev },
        .{ 0x200, stat.size },
        .{ 0x400, allocation },
    }) |item| {
        if (file_attrs & item[0] != 0) {
            const value = item[1];
            std.mem.writeInt(@TypeOf(value), record[fixed..][0..@sizeOf(@TypeOf(value))], value, .little);
            fixed += @sizeOf(@TypeOf(value));
        }
    }
    var length = fixed;
    if (common & name_bit != 0) {
        const leaf = std.Io.Dir.path.basename(path);
        const name = if (leaf.len == 0) "/" else leaf;
        std.mem.writeInt(u32, record[name_ref..][0..4], @intCast(fixed - name_ref), .little);
        std.mem.writeInt(u32, record[name_ref + 4 ..][0..4], @intCast(name.len + 1), .little);
        @memcpy(record[fixed..][0..name.len], name);
        length = std.mem.alignForward(usize, fixed + name.len + 1, 4);
    }
    const copied = @min(arguments[3], length);
    std.mem.writeInt(u32, record[0..4], @intCast(if (options & 4 != 0) length else copied), .little);
    return if (writeGuest(pid, arguments[2], record[0..copied])) 0 else syscallError(.FAULT);
}

fn openGuestDescriptor(pid: linux.pid_t, root: linux.fd_t, fd: linux.fd_t) usize {
    if (fd < 0 or fd == root) return @bitCast(syscallError(.BADF));
    var path: [64]u8 = undefined;
    const name = std.fmt.bufPrintSentinel(&path, "/proc/{d}/fd/{d}", .{ pid, fd }, 0) catch unreachable;
    return linux.openat(linux.AT.FDCWD, name, .{ .PATH = true, .CLOEXEC = true }, 0);
}

const SocketSignalOptions = std.AutoHashMapUnmanaged(u64, void);

fn socketInode(pid: linux.pid_t, root: linux.fd_t, fd: linux.fd_t, inode: *u64) isize {
    const opened = openGuestDescriptor(pid, root, fd);
    if (linux.errno(opened) != .SUCCESS) return syscallError(.BADF);
    const descriptor: linux.fd_t = @intCast(opened);
    defer _ = linux.close(descriptor);
    var info: linux.Statx = undefined;
    const result = linux.statx(descriptor, "", linux.AT.EMPTY_PATH, .{ .TYPE = true, .INO = true }, &info);
    if (linux.errno(result) != .SUCCESS) return @bitCast(result);
    if (info.mode & linux.S.IFMT != linux.S.IFSOCK) return syscallError(.NOTSOCK);
    inode.* = info.ino;
    return 0;
}

fn socketNoSigpipe(pid: linux.pid_t, root: linux.fd_t, fd: usize, options: *const SocketSignalOptions) bool {
    if (options.count() == 0) return false;
    var inode: u64 = undefined;
    return socketInode(pid, root, @bitCast(@as(u32, @truncate(fd))), &inode) == 0 and options.contains(inode);
}

fn socketSigpipeOption(pid: linux.pid_t, root: linux.fd_t, fd: linux.fd_t, get: bool, args: [6]usize, options: *SocketSignalOptions, allocator: std.mem.Allocator) isize {
    var inode: u64 = undefined;
    const status = socketInode(pid, root, fd, &inode);
    if (status != 0) return status;
    if (get) {
        var size: u32 = undefined;
        if (!readGuest(pid, args[4], std.mem.asBytes(&size))) return syscallError(.FAULT);
        const value: u32 = @intFromBool(options.contains(inode));
        size = @min(size, @sizeOf(u32));
        if (size != 0 and !writeGuest(pid, args[3], std.mem.asBytes(&value)[0..size])) return syscallError(.FAULT);
        return if (writeGuest(pid, args[4], std.mem.asBytes(&size))) 0 else syscallError(.FAULT);
    }
    if (args[4] < @sizeOf(u32)) return syscallError(.INVAL);
    var value: u32 = undefined;
    if (!readGuest(pid, args[3], std.mem.asBytes(&value))) return syscallError(.FAULT);
    if (value != 0) {
        options.put(allocator, inode, {}) catch return syscallError(.NOMEM);
    } else {
        _ = options.remove(inode);
    }
    return 0;
}

const SocketLinger = extern struct {
    enabled: i32,
    duration: i32,
};

const DarwinTimeval = extern struct {
    sec: i64,
    usec: i32,
    padding: u32 = 0,
};

fn guestGettimeofday(pid: linux.pid_t, args: [6]usize) isize {
    var wall: linux.timeval = undefined;
    var zone: linux.timezone = undefined;
    var monotonic: linux.timespec = undefined;
    if (args[2] != 0) {
        const clock = linux.clock_gettime(.MONOTONIC, &monotonic);
        if (linux.errno(clock) != .SUCCESS) return @bitCast(clock);
    }
    if (args[0] != 0 or args[1] != 0) {
        const result = linux.gettimeofday(if (args[0] != 0) &wall else null, if (args[1] != 0) &zone else null);
        if (linux.errno(result) != .SUCCESS) return @bitCast(result);
    }
    if (args[0] != 0) {
        const value: DarwinTimeval = .{ .sec = @as(u32, @truncate(@as(u64, @bitCast(wall.sec)))), .usec = @intCast(wall.usec) };
        if (!writeGuest(pid, args[0], std.mem.asBytes(&value))) return syscallError(.FAULT);
    }
    if (args[1] != 0 and !writeGuest(pid, args[1], std.mem.asBytes(&zone))) return syscallError(.FAULT);
    if (args[2] != 0) {
        const timestamp: i64 = monotonic.sec * std.time.ns_per_s + monotonic.nsec;
        if (!writeGuest(pid, args[2], std.mem.asBytes(&timestamp))) return syscallError(.FAULT);
    }
    return 0;
}

const DarwinFlock = extern struct {
    start: i64,
    length: i64,
    pid: linux.pid_t,
    kind: i16,
    whence: i16,

    fn toLinux(lock: DarwinFlock) ?linux.Flock {
        if (lock.whence < 0 or lock.whence > 2) return null;
        return .{
            .type = switch (lock.kind) {
                1 => linux.F.RDLCK,
                2 => linux.F.UNLCK,
                3 => linux.F.WRLCK,
                else => return null,
            },
            .whence = lock.whence,
            .start = lock.start,
            .len = lock.length,
            .pid = 0,
            ._unused = {},
        };
    }
};

fn finishFileLock(pid: linux.pid_t, session: linux.pid_t, scratch: usize, output: usize) bool {
    var host: linux.Flock = undefined;
    if (!readGuest(pid, scratch, std.mem.asBytes(&host))) return false;
    if (host.type == linux.F.UNLCK) {
        const unlocked: i16 = 2;
        return writeGuest(pid, output + @offsetOf(DarwinFlock, "kind"), std.mem.asBytes(&unlocked));
    }
    const guest: DarwinFlock = .{
        .start = host.start,
        .length = host.len,
        .pid = if (guest_process.contains(session, host.pid)) host.pid else -1,
        .kind = if (host.type == linux.F.RDLCK) 1 else 3,
        .whence = host.whence,
    };
    return writeGuest(pid, output, std.mem.asBytes(&guest));
}

fn guestUtimes(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, by_fd: bool, target: usize, input: usize, policy: ?sandbox_profile.Profile) isize {
    var times: [2]linux.timespec = undefined;
    if (input != 0) {
        var values: [2]DarwinTimeval = undefined;
        if (!readGuest(pid, input, std.mem.asBytes(&values))) return syscallError(.FAULT);
        for (&times, values) |*time, value| {
            if (value.usec < 0 or value.usec >= std.time.us_per_s) return syscallError(.INVAL);
            time.* = .{ .sec = value.sec, .nsec = @as(i64, value.usec) * std.time.ns_per_us };
        }
    }

    const opened = if (by_fd)
        openGuestDescriptor(pid, root, @bitCast(@as(u32, @truncate(target))))
    else
        openGuestPath(pid, root, cwd, target, false);
    return applyGuestTimes(root, opened, by_fd, if (input == 0) null else &times, policy);
}

fn guestSetTimes(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, number: usize, args: [6]usize, policy: ?sandbox_profile.Profile) isize {
    const at = number == bsdNumber(524);
    const by_fd = number == bsdNumber(229);
    const call = if (at) args[1..] else args[0..5];
    const options = call[4];
    if (options & ~@as(usize, 1) != 0) return syscallError(.NOSYS);
    const nofollow = options & 1 != 0; // FSOPT_NOFOLLOW.
    const Attributes = extern struct {
        count: u16,
        reserved: u16,
        common: u32,
        rest: [4]u32,
    };
    var attributes: Attributes = undefined;
    if (!readGuest(pid, call[1], std.mem.asBytes(&attributes))) return syscallError(.FAULT);
    if (attributes.count != 5) return syscallError(.INVAL);
    const modtime: u32 = 0x400;
    const acctime: u32 = 0x1000;
    if (!std.mem.allEqual(u32, &attributes.rest, 0) or attributes.common == 0 or
        attributes.common & ~(modtime | acctime) != 0) return syscallError(.NOSYS);
    const wanted = @as(usize, @popCount(attributes.common));
    var input: [2]linux.timespec = undefined;
    const bytes = std.mem.sliceAsBytes(input[0..wanted]);
    if (call[3] < bytes.len) return syscallError(.INVAL);
    if (!readGuest(pid, call[2], bytes)) return syscallError(.FAULT);
    for (input[0..wanted]) |time| {
        if (time.nsec < 0 or time.nsec >= std.time.ns_per_s) return syscallError(.INVAL);
    }
    const omit = linux.UTIME.OMIT;
    // Darwin packs modification before access time. Linux takes access first.
    const times = [2]linux.timespec{
        if (attributes.common & acctime != 0) input[wanted - 1] else omit,
        if (attributes.common & modtime != 0) input[0] else omit,
    };
    const opened = if (by_fd) blk: {
        const fd: linux.fd_t = @bitCast(@as(u32, @truncate(call[0])));
        break :blk openGuestDescriptor(pid, root, fd);
    } else blk: {
        var first: [1]u8 = undefined;
        if (!readGuest(pid, call[0], &first)) return syscallError(.FAULT);
        var directory: [linux.PATH_MAX]u8 = undefined;
        const dirfd: linux.fd_t = if (at) @bitCast(@as(u32, @truncate(args[0]))) else -2;
        const base = guestPathBase(pid, root, cwd, dirfd, first[0], &directory) catch |err| return directoryError(err);
        break :blk openGuestPath(pid, root, base, call[0], nofollow);
    };
    return applyGuestTimes(root, opened, by_fd, &times, policy);
}

fn applyGuestTimes(root: linux.fd_t, opened: usize, by_fd: bool, times: ?*const [2]linux.timespec, policy: ?sandbox_profile.Profile) isize {
    if (linux.errno(opened) != .SUCCESS) return if (by_fd) syscallError(.BADF) else @bitCast(opened);
    const object: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
    defer object.close();
    if (!object.permits(root, sandbox_profile.file_write_attr, policy)) return syscallError(.PERM);
    return @bitCast(linux.utimensat(object.fd, "", times, linux.AT.EMPTY_PATH));
}

fn guestPathconf(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, by_fd: bool, input: usize, name: usize, policy: ?sandbox_profile.Profile) isize {
    const query = std.enums.fromInt(enum(u32) { name_max = 4, path_max = 5, pipe_buf = 6 }, @as(u32, @truncate(name))) orelse return syscallError(.INVAL);
    const opened = if (by_fd)
        openGuestDescriptor(pid, root, @bitCast(@as(u32, @truncate(input))))
    else
        openGuestPath(pid, root, cwd, input, false);
    if (linux.errno(opened) != .SUCCESS) return if (by_fd) syscallError(.BADF) else @bitCast(opened);
    const object: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
    defer object.close();
    if (by_fd) {
        var descriptor_stat: filesystem.Stat64 = undefined;
        const result = descriptor_stat.read(object.fd, "", linux.AT.EMPTY_PATH);
        if (linux.errno(result) != .SUCCESS) return @bitCast(result);
        switch (descriptor_stat.mode & linux.S.IFMT) {
            linux.S.IFIFO, linux.S.IFSOCK => return if (query == .pipe_buf) 512 else syscallError(.INVAL),
            else => {},
        }
    }
    if (!object.permits(root, sandbox_profile.file_read_metadata, policy)) return syscallError(.PERM);
    return switch (query) {
        .name_max => blk: {
            var stat: filesystem.LinuxStatfs = undefined;
            const result = stat.read(object.fd);
            break :blk if (linux.errno(result) == .SUCCESS) @intCast(stat.name_length) else @bitCast(result);
        },
        .path_max => 1024, // Darwin PATH_MAX.
        .pipe_buf => 512, // Darwin PIPE_BUF.
    };
}

fn guestFstatfs(pid: linux.pid_t, root: linux.fd_t, input: usize, out: usize) isize {
    const fd: linux.fd_t = @bitCast(@as(u32, @truncate(input)));
    const opened = openGuestDescriptor(pid, root, fd);
    if (linux.errno(opened) != .SUCCESS) return syscallError(.BADF);
    defer _ = linux.close(@intCast(opened));
    var stat: filesystem.Statfs64 = undefined;
    const result = stat.read(@intCast(opened));
    if (linux.errno(result) != .SUCCESS) return @bitCast(result);
    var guest_path: [linux.PATH_MAX]u8 = undefined;
    if (filesystem.descriptorPath(pid, fd, root, &guest_path)) |_| {
        stat.setGuestRoot();
    } else |_| {}
    return if (writeGuest(pid, out, std.mem.asBytes(&stat))) 0 else syscallError(.FAULT);
}

fn guestStatfs(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, input: usize, out: usize) isize {
    const opened = openGuestPath(pid, root, cwd, input, false);
    if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    var stat: filesystem.Statfs64 = undefined;
    const result = stat.read(fd);
    if (linux.errno(result) != .SUCCESS) return @bitCast(result);
    stat.setGuestRoot();
    return if (writeGuest(pid, out, std.mem.asBytes(&stat))) 0 else syscallError(.FAULT);
}

fn guestRenderDevices(root: linux.fd_t, devices: *[128]filesystem.RenderDevice) []const filesystem.RenderDevice {
    var count: usize = 0;
    var render_path: [40]u8 = undefined;
    const directory: filesystem.OpenHow = .init(.{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true });
    const dri = directory.open(root, "/dev/dri");
    if (linux.errno(dri) != .SUCCESS) return &.{};
    defer _ = linux.close(@intCast(dri));
    for (128..256) |candidate| {
        const path = std.fmt.bufPrintSentinel(&render_path, "renderD{d}", .{candidate}, 0) catch unreachable;
        const opened = linux.openat(@intCast(dri), path.ptr, .{ .PATH = true, .CLOEXEC = true, .NOFOLLOW = true }, 0);
        if (linux.errno(opened) != .SUCCESS) continue;
        const fd: linux.fd_t = @intCast(opened);
        defer _ = linux.close(fd);
        var stat: filesystem.Stat64 = undefined;
        if (linux.errno(stat.read(fd, "", linux.AT.EMPTY_PATH)) != .SUCCESS) continue;
        const device = filesystem.RenderDevice.fromStat(stat) orelse continue;
        if (device.minor != candidate) continue;
        devices[count] = device;
        count += 1;
    }
    return devices[0..count];
}

const GuestKernelIdentity = struct {
    hostname: [256]u8 = defaultString(256, sysctl.hostname),
    product_version: [48]u8 = defaultString(48, sysctl.product_version),
    release_type: [48]u8 = @splat(0),
    product_version_written: bool = false,
    release_type_written: bool = false,

    fn defaultString(comptime size: usize, comptime initial: []const u8) [size]u8 {
        var bytes: [size]u8 = @splat(0);
        @memcpy(bytes[0..initial.len], initial);
        return bytes;
    }

    fn access(self: *GuestKernelIdentity, pid: linux.pid_t, guest_init: bool, mib: [2]u32, args: [6]usize) ?isize {
        const field = if (std.mem.eql(u32, &mib, &sysctl.hostname_oid))
            self.hostname[0..]
        else if (std.mem.eql(u32, &mib, &sysctl.product_version_oid))
            self.product_version[0..]
        else if (std.mem.eql(u32, &mib, &sysctl.release_type_oid))
            self.release_type[0..]
        else
            return null;
        const once = if (field.ptr == &self.product_version)
            &self.product_version_written
        else if (field.ptr == &self.release_type)
            &self.release_type_written
        else
            null;
        const old = std.mem.sliceTo(field, 0);
        if (args[4] == 0 and args[5] == 0)
            return copySysctlValue(pid, args[2], args[3], field[0 .. old.len + 1]);
        if (once) |written| {
            if (!guest_init or written.*) return syscallError(.PERM);
        } else if (!guest_init and linux.geteuid() != 0) return syscallError(.PERM);

        if (args[4] == 0) return syscallError(.FAULT);
        if (args[5] > field.len) return syscallError(.INVAL);
        var new: [256]u8 = undefined;
        const input = new[0..args[5]];
        if (input.len > 0 and !readGuest(pid, args[4], input)) return syscallError(.FAULT);
        const value = if (input.len != 0 and input[input.len - 1] == 0) input[0 .. input.len - 1] else input;
        if (value.len >= field.len or (once != null and value.len == 0) or std.mem.indexOfScalar(u8, value, 0) != null)
            return syscallError(.INVAL);
        if (args[2] != 0 or args[3] != 0) {
            const result = copySysctlValue(pid, args[2], args[3], field[0 .. old.len + 1]);
            if (result != 0) return result;
        }
        @memcpy(field[0..value.len], value);
        field[value.len] = 0;
        if (once) |written| written.* = true;
        return 0;
    }
};

fn guestSysctl(pid: linux.pid_t, session: linux.pid_t, tracer_session: linux.pid_t, processes: *const TraceProcesses, task: *const TraceState, number: usize, args: [6]usize, topology: cpu.Topology, gpu_devices: []const filesystem.RenderDevice, identity: *GuestKernelIdentity) isize {
    if (number == bsdNumber(202) and args[1] == 2 and args[5] != 0) {
        var mib: [2]u32 = undefined;
        if (!readGuest(pid, args[0], std.mem.asBytes(&mib))) return syscallError(.FAULT);
        if (mib[0] == 0 and mib[1] == 3) {
            var name: [128]u8 = undefined;
            if (args[5] > name.len) return syscallError(.NOENT);
            const bytes = name[0..args[5]];
            if (!readGuest(pid, args[4], bytes)) return syscallError(.FAULT);
            const resolved = sysctl.nameToMib(std.mem.trimEnd(u8, bytes, "\x00"), gpu_devices.len != 0) orelse return syscallError(.NOENT);
            return copySysctlValue(pid, args[2], args[3], std.mem.asBytes(&resolved));
        }
    }
    const writing = args[4] != 0 or args[5] != 0;
    if (writing and number == bsdNumber(202) and args[1] != 2) return syscallError(.PERM);
    if (number == bsdNumber(202) and args[1] == 6) {
        var mib: [6]u32 = undefined;
        if (!readGuest(pid, args[0], std.mem.asBytes(&mib))) return syscallError(.FAULT);
        if (mib[0] == 4 and mib[1] == 17 and mib[2] == 0 and mib[4] == 3) {
            var buffer: [routes.capacity]u8 = undefined;
            const data = routes.interfaces(&buffer, mib[3], mib[5]) orelse return syscallError(.IO);
            return copySysctlValue(pid, args[2], args[3], data);
        }
        if (std.mem.eql(u32, &mib, &.{ 4, 17, 0, 2, 1, 0 })) { // CTL_NET, PF_ROUTE, AF_INET, NET_RT_DUMP
            var buffer: [routes.capacity]u8 = undefined;
            const data = routes.ipv4Routes(&buffer) orelse return syscallError(.IO);
            return copySysctlValue(pid, args[2], args[3], data);
        }
    }
    var storage: sysctl.Storage = undefined;
    if (number == bsdNumber(202) and (args[1] == 3 or args[1] == 4)) {
        var mib: [4]u32 = undefined;
        const components = mib[0..args[1]];
        if (!readGuest(pid, args[0], std.mem.sliceAsBytes(components))) return syscallError(.FAULT);
        if (std.mem.eql(u32, components[0..2], &sysctl.proc_cputype_oid)) {
            if (components.len != 3 or !guest_process.contains(session, resolveGuestPid(processes, task, mib[2]) orelse return syscallError(.INVAL))) return syscallError(.INVAL);
            const value = sysctl.numeric(sysctl.proc_cputype_oid, topology, &storage).?;
            return copySysctlValue(pid, args[2], args[3], value);
        }
        var job_pids: [255]linux.pid_t = undefined;
        if (components.len == 4 and mib[0] == 1 and mib[1] == 14)
            return guestProcessList(pid, session, jobSnapshotRoots(processes, task, &job_pids), task.namespace_pid != null, mib[2], mib[3], args[2], args[3]);
        if (components.len == 3 and mib[0] == 1 and mib[1] == 49) { // KERN_PROCARGS2
            var buffer: [guest_process.argument_limit]u8 = undefined;
            const target = resolveGuestPid(processes, task, mib[2]) orelse return syscallError(.SRCH);
            const value = guest_process.arguments(session, tracer_session, jobSnapshotRoots(processes, task, &job_pids), @intCast(target), &buffer) orelse return syscallError(.SRCH);
            return copySysctlValue(pid, args[2], args[3], value);
        }
        if (mib[0] == 0) {
            const value = sysctl.metadata(mib[1], components[2..], &storage, gpu_devices.len != 0) orelse return syscallError(.NOENT);
            return copySysctlValue(pid, args[2], args[3], value);
        }
    }
    const mib = if (number == bsdNumber(202)) blk: {
        var mib: [2]u32 = undefined;
        if (args[1] != mib.len) return syscallError(.NOENT);
        if (!readGuest(pid, args[0], std.mem.asBytes(&mib))) return syscallError(.FAULT);
        break :blk mib;
    } else blk: {
        var name: [128]u8 = undefined;
        if (args[1] == 0 or args[1] > name.len) return syscallError(.NOENT);
        const bytes = name[0..args[1]];
        if (!readGuest(pid, args[0], bytes)) return syscallError(.FAULT);
        break :blk sysctl.nameToMib(std.mem.trimEnd(u8, bytes, "\x00"), gpu_devices.len != 0) orelse return syscallError(.NOENT);
    };
    if (identity.access(pid, task.guest_init, mib, args)) |result| return result;
    if (writing) return syscallError(.PERM);
    var dri_storage: sysctl.DriStorage = undefined;
    const value = sysctl.dri(mib, gpu_devices, &dri_storage) orelse sysctl.numeric(mib, topology, &storage) orelse return syscallError(.NOENT);
    return copySysctlValue(pid, args[2], args[3], value);
}

fn copySysctlValue(pid: linux.pid_t, output: usize, length: usize, value: []const u8) isize {
    const required: usize = value.len;
    if (length == 0) return syscallError(.FAULT);
    if (output != 0) {
        var capacity: usize = undefined;
        if (!readGuest(pid, length, std.mem.asBytes(&capacity))) return syscallError(.FAULT);
        const actual = @min(capacity, required);
        if (actual != 0 and !writeGuest(pid, output, value[0..actual])) return syscallError(.FAULT);
        if (!writeGuest(pid, length, std.mem.asBytes(&actual))) return syscallError(.FAULT);
        if (actual < required) return syscallError(.NOMEM);
    } else if (!writeGuest(pid, length, std.mem.asBytes(&required))) {
        return syscallError(.FAULT);
    }
    return 0;
}

const MachMemoryEntry = struct {
    port: u32,
    object: mach.MemoryRight,
    send_refs: u16 = 1,
};

const MachBackingMap = struct {
    rendezvous: memory_backing.Rendezvous,
    backing: linux.fd_t,
    socket: linux.fd_t = -1,
    descriptor: linux.fd_t = -1,
    offset: usize,
    overwrite_address: ?usize = null,
    return_descriptor: bool = false,
    descriptor_cloexec: bool = true,
    mapping: isize = -1,
    stage: enum { socket, connect, receive, map, close_descriptor, close_socket } = .socket,

    const Receive = extern struct {
        message: linux.msghdr,
        buffer: std.posix.iovec,
        control: memory_backing.Control,
        byte: u8,
    };

    fn deinit(self: MachBackingMap) void {
        self.rendezvous.deinit();
        if (self.backing >= 0) _ = linux.close(self.backing);
    }

    fn advance(self: *MachBackingMap, pid: linux.pid_t, group: linux.pid_t, scratch: usize, size: usize, protection: u32, result: isize, regs: *Registers) bool {
        switch (self.stage) {
            .socket => {
                if (result < 0) return false;
                self.socket = @intCast(result);
                if (writeGuest(pid, scratch, std.mem.asBytes(&self.rendezvous.address))) {
                    self.stage = .connect;
                    rewindForHostCall(regs, .connect, .{ @intCast(self.socket), scratch, memory_backing.Rendezvous.length, 0, 0, 0 });
                    return true;
                }
            },
            .connect => receive: {
                if (result != 0) break :receive;
                self.rendezvous.send(group, self.backing) catch break :receive;
                var request_data = std.mem.zeroes(Receive);
                request_data.message.iov = @ptrFromInt(scratch + @offsetOf(Receive, "buffer"));
                request_data.message.iovlen = 1;
                request_data.message.control = @ptrFromInt(scratch + @offsetOf(Receive, "control"));
                request_data.message.controllen = @sizeOf(memory_backing.Control);
                request_data.buffer = .{ .base = @ptrFromInt(scratch + @offsetOf(Receive, "byte")), .len = 1 };
                if (!writeGuest(pid, scratch, std.mem.asBytes(&request_data))) break :receive;
                self.stage = .receive;
                const flags = linux.MSG.DONTWAIT | (if (self.descriptor_cloexec) @as(u32, linux.MSG.CMSG_CLOEXEC) else 0);
                rewindForHostCall(regs, .recvmsg, .{ @intCast(self.socket), scratch, flags, 0, 0, 0 });
                return true;
            },
            .receive => {
                var request_data: Receive = undefined;
                if (result == 1 and readGuest(pid, scratch, std.mem.asBytes(&request_data)) and
                    request_data.message.controllen >= memory_backing.Control.length and request_data.control.header.len == memory_backing.Control.length and
                    request_data.control.header.level == linux.SOL.SOCKET and request_data.control.header.type == 1 and request_data.control.fd >= 0)
                {
                    self.descriptor = request_data.control.fd;
                    if (self.return_descriptor) {
                        self.mapping = self.descriptor;
                        self.stage = .close_socket;
                        rewindForHostCall(regs, .close, .{ @intCast(self.socket), 0, 0, 0, 0, 0 });
                        return true;
                    }
                    self.stage = .map;
                    const flags: linux.MAP = .{
                        .TYPE = if (self.overwrite_address != null) .PRIVATE else .SHARED,
                        .FIXED = self.overwrite_address != null,
                    };
                    rewindForHostCall(regs, .mmap, .{ self.overwrite_address orelse 0, size, protection, @as(u32, @bitCast(flags)), @intCast(self.descriptor), self.offset });
                    return true;
                }
            },
            .map => {
                self.mapping = result;
                self.stage = .close_descriptor;
                rewindForHostCall(regs, .close, .{ @intCast(self.descriptor), 0, 0, 0, 0, 0 });
                return true;
            },
            .close_descriptor => {},
            .close_socket => return false,
        }
        self.stage = .close_socket;
        rewindForHostCall(regs, .close, .{ @intCast(self.socket), 0, 0, 0, 0, 0 });
        return true;
    }
};

const RegisteredPort = union(enum) {
    none,
    endpoint: mach.Endpoint,
    memory: struct { object: mach.MemoryRight, name: u32 },

    fn duplicate(self: RegisteredPort) !RegisteredPort {
        if (self != .memory) return self;
        var memory = self.memory;
        const fd = linux.fcntl(memory.object.fd, linux.F.DUPFD_CLOEXEC, 0);
        if (linux.errno(fd) != .SUCCESS) return error.RegisteredPortDuplicateFailed;
        memory.object.fd = @intCast(fd);
        return .{ .memory = memory };
    }

    fn release(ports: [3]RegisteredPort) void {
        for (ports) |port| if (port == .memory) {
            _ = linux.close(port.memory.object.fd);
        };
    }
};

fn deinitMachMemory(state: *TraceState, allocator: std.mem.Allocator) void {
    for (state.memory_entries.items) |entry| _ = linux.close(entry.object.fd);
    state.memory_entries.deinit(allocator);
    if (state.backing_map) |mapping| mapping.deinit();
    if (state.memory_call) |call| if (call.backing) |backing| backing.release();
}

fn dropMachMemoryRight(task: *TraceState, name: u32) void {
    for (task.memory_entries.items, 0..) |*entry, index| {
        if (entry.port != name) continue;
        entry.send_refs -= 1;
        if (entry.send_refs == 0) {
            _ = linux.close(entry.object.fd);
            _ = task.memory_entries.swapRemove(index);
        }
        return;
    }
}

fn copyMachMemoryRight(task: *TraceState, object: mach.MemoryRight) ?u32 {
    const name = task.next_memory_port;
    if (name >= mach.memory_port_limit) return null;
    task.memory_entries.ensureUnusedCapacity(std.heap.page_allocator, 1) catch return null;
    const duplicate = linux.fcntl(object.fd, linux.F.DUPFD_CLOEXEC, 0);
    if (linux.errno(duplicate) != .SUCCESS) return null;
    var owned = object;
    owned.fd = @intCast(duplicate);
    task.memory_entries.appendAssumeCapacity(.{ .port = name, .object = owned });
    task.next_memory_port += 1;
    return name;
}

fn taskHasMachMapping(processes: *TraceProcesses, group: linux.pid_t) bool {
    var tasks = processes.iterator();
    while (tasks.next()) |entry| {
        const state = entry.value_ptr;
        if ((state.thread_group orelse entry.key_ptr.*) == group and state.memory_call != null) return true;
    }
    return false;
}

fn taskIsForking(processes: *TraceProcesses, group: linux.pid_t) bool {
    var tasks = processes.iterator();
    while (tasks.next()) |entry| {
        const state = entry.value_ptr;
        if ((state.thread_group orelse entry.key_ptr.*) == group and (state.forking or state.spawn != null))
            return true;
    }
    return false;
}

const defer_mach_mapping = std.math.minInt(isize);

const ParkedMemoryStop = struct {
    status: i32,
    kind: enum { mapping, fork },
};

fn readyMemoryStop(processes: *TraceProcesses, status: *i32) ?linux.pid_t {
    var tasks = processes.iterator();
    while (tasks.next()) |entry| {
        const state = entry.value_ptr;
        const parked = state.parked_memory_stop orelse continue;
        const group = state.thread_group orelse entry.key_ptr.*;
        const busy = switch (parked.kind) {
            .mapping => taskIsForking(processes, group),
            .fork => taskHasMachMapping(processes, group),
        };
        if (busy) continue;
        status.* = parked.status;
        return entry.key_ptr.*;
    }
    return null;
}
const DrmPrimeHandle = extern struct { handle: u32, flags: u32, fd: linux.fd_t };

const Workqueue = struct {
    const WorkloopSource = struct {
        id: ?u64,
        event: DarwinEventQos,
        enabled: bool,
        process_fd: ?linux.fd_t = null,
        exit_status: ?u32 = null,

        fn takeExit(self: *const WorkloopSource) ?DarwinEventQos {
            const fd = self.process_fd orelse return null;
            var poll = [_]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
            if (linux.poll(&poll, 1, 0) != 1 or poll[0].revents & linux.POLL.IN == 0) return null;
            var event = self.event;
            event.flags = (event.flags & 0x100) | 0x8010; // EV_EOF | EV_ONESHOT
            event.fflags = EventSource.note_exit;
            event.data = 0;
            if (self.event.fflags & EventSource.note_exit_status != 0) {
                event.data = self.exit_status orelse return null;
                event.fflags |= EventSource.note_exit_status;
            }
            return event;
        }

        fn finishExit(slot: *?WorkloopSource) void {
            const source = &slot.*.?;
            _ = linux.close(source.process_fd.?);
            if (source.event.flags & 0x180 == 0x180) {
                // libdispatch acknowledges a dispatch-once registration
                // with a later EV_DELETE for the same user data.
                source.process_fd = null;
                source.enabled = false;
            } else slot.* = null;
        }
    };
    const DescriptorSource = struct {
        event: DarwinEventQos,
        poller: ?linux.fd_t,
        workloop: ?u64,
        vanished: bool = false,
        vanished_pending: bool = false,

        fn take(self: *DescriptorSource, process: linux.pid_t, thread: linux.pid_t) ?DarwinEventQos {
            if (self.vanished_pending) {
                self.vanished_pending = false;
                var event = self.event;
                event.flags = 0x390; // EV_DISPATCH2 | EV_ONESHOT | EV_VANISHED
                event.fflags = 0;
                event.data = 0;
                return event;
            }
            const fd = self.poller orelse return null;
            var events: [1]linux.epoll_event = undefined;
            if (linux.epoll_wait(fd, &events, 1, 0) != 1) return null;
            var event = self.event;
            event.flags &= 0x1a0;
            const eof = events[0].events & (linux.EPOLL.HUP | linux.EPOLL.RDHUP | linux.EPOLL.ERR) != 0;
            event.data = if (event.filter == -1)
                readableBytes(process, thread, @intCast(event.ident))
            else if (!eof)
                writableSocketBytes(process, thread, @intCast(event.ident))
            else
                0;
            if (eof)
                event.flags |= 0x8000; // EV_EOF
            if (event.flags & 0x80 != 0) {
                _ = linux.close(fd);
                self.poller = null;
            }
            return event;
        }
    };
    // Legacy dispatch workers and the QoS operations required by libpthread.
    const feature_kevent = 0x40;
    const feature_workloop = 0x80;
    const registration_features = 0x4000001f | feature_kevent | feature_workloop;
    open: bool = false,
    serial_offset: u64 = 0,
    label_offset: u64 = 0,
    user_events: [16]?DarwinEventQos = @splat(null),
    pending_manager_events: [16]?DarwinEventQos = @splat(null),
    timers: std.ArrayList(?TimerSource) = .empty,
    descriptor_sources: std.ArrayList(?DescriptorSource) = .empty,
    next_descriptor_source: usize = 0,
    mach_events: std.ArrayList(?MachSource) = .empty,
    workloops: std.ArrayList(?WorkloopSource) = .empty,

    const TimerSource = struct { event: DarwinEventQos, fd: linux.fd_t };
    const MachSource = struct { event: DarwinEventQos, enabled: bool };

    fn closeSources(self: *Workqueue, allocator: std.mem.Allocator) void {
        for (self.workloops.items) |slot| {
            if (slot) |entry| if (entry.process_fd) |fd| {
                _ = linux.close(fd);
            };
        }
        self.workloops.deinit(allocator);
        self.workloops = .empty;
        for (self.timers.items) |timer| if (timer) |entry| {
            _ = linux.close(entry.fd);
        };
        self.timers.deinit(allocator);
        self.timers = .empty;
        self.mach_events.deinit(allocator);
        self.mach_events = .empty;
        for (self.descriptor_sources.items) |slot| if (slot) |entry| {
            if (entry.poller) |fd| _ = linux.close(fd);
        };
        self.descriptor_sources.deinit(allocator);
        self.descriptor_sources = .empty;
        self.next_descriptor_source = 0;
    }

    fn hasSources(self: *const Workqueue) bool {
        for (&self.pending_manager_events) |event| if (event != null) return true;
        for (self.timers.items) |timer| if (timer != null) return true;
        for (self.descriptor_sources.items) |slot| if (slot) |entry| {
            if (entry.poller != null or entry.vanished_pending) return true;
        };
        for (self.mach_events.items) |slot| if (slot) |entry| {
            if (entry.enabled) return true;
        };
        for (self.workloops.items) |slot| if (slot) |entry| {
            if (entry.enabled) return true;
        };
        return false;
    }

    fn deferManagerTrigger(self: *Workqueue, change: DarwinEventQos) isize {
        if (change.flags != 0 or change.fflags != 0x01000000 or change.xflags != 0 or
            !std.mem.allEqual(u64, &change.ext, 0)) return syscallError(.NOSYS);
        for (&self.user_events, 0..) |slot, index| {
            const event = slot orelse continue;
            if (event.ident != change.ident) continue;
            if (@as(u32, @bitCast(event.qos)) & 0x02000000 == 0) return syscallError(.NOSYS);
            self.pending_manager_events[index] = event;
            return 0;
        }
        return syscallError(.NOENT);
    }

    fn changeWorkloop(self: *Workqueue, allocator: std.mem.Allocator, pid: linux.pid_t, session: linux.pid_t, id: ?u64, flags: u32, change: DarwinEventQos, port: ?*const mach.LocalPort, target: ?*const TraceState) isize {
        if (id == 0 or id == std.math.maxInt(u64)) return syscallError(.INVAL);
        if (id == null and change.filter != -5) return syscallError(.NOSYS);
        const sync_wake = change.filter == -17 and change.fflags & 0x8000000f == 8;
        const sync_wait = change.filter == -17 and change.fflags == 4;
        const supported_flags: u16 = if (sync_wake or sync_wait) 0x3af else 0x3a7;
        if (change.xflags != 0 or change.flags & ~supported_flags != 0 or change.flags & 7 == 0)
            return syscallError(.NOSYS);
        switch (change.filter) {
            -5 => if (!std.mem.allEqual(u64, &change.ext, 0)) return syscallError(.NOSYS),
            -8 => if (!std.mem.allEqual(u64, &change.ext, 0) or
                (change.fflags != 0 and !supportsMachReceiveEvent(change.fflags))) return syscallError(.NOSYS),
            -17 => {
                if (sync_wake) {
                    // A wake can record an owner before a waiter registers.
                    // A synchronous wait itself still requires a blocking path.
                    if (change.ident == id or
                        (change.flags != 9 and change.flags != 6) or
                        (change.flags == 9 and change.fflags & ~@as(u32, 0x188) != 0) or
                        (change.flags == 6 and change.fflags != 0x28))
                        return syscallError(.NOSYS);
                } else if (sync_wait) {
                    if (change.ident == id or change.flags != 9) return syscallError(.INVAL);
                } else if (change.ident != id or change.fflags & 1 == 0 or change.fflags & ~@as(u32, 0x191) != 0) {
                    return syscallError(.NOSYS);
                }
                if (change.ext[0] != 0 or
                    (change.fflags & 0x80 != 0 and change.ext[1] == 0))
                    return syscallError(.NOSYS);
                if (change.ext[1] != 0 and (change.ext[2] != 0 or change.fflags & 0x80 != 0)) {
                    var observed: u64 = undefined;
                    if (!readGuest(pid, change.ext[1], std.mem.asBytes(&observed))) return syscallError(.FAULT);
                    if ((observed ^ change.ext[3]) & change.ext[2] != 0)
                        return if (change.fflags & 0x100 != 0) 0 else syscallError(.STALE);
                }
            },
            else => return syscallError(.NOSYS),
        }
        var exists = false;
        var existing: ?usize = null;
        var unused: ?usize = null;
        for (self.workloops.items, 0..) |slot, i| {
            if (slot) |entry| {
                if (entry.id != id) continue;
                exists = true;
                if (entry.event.filter == change.filter and entry.event.ident == change.ident and entry.event.user_data == change.user_data) existing = i;
            } else if (unused == null) unused = i;
        }
        if (flags & 0x20000 != 0 and !exists) return syscallError(.NOENT);
        if (flags & 0x40000 != 0 and exists) return syscallError(.EXIST);
        if (change.flags & 2 != 0) {
            if (existing) |index| {
                if (self.workloops.items[index].?.process_fd) |fd| _ = linux.close(fd);
                self.workloops.items[index] = null;
            } else if (change.flags & 1 == 0) {
                return syscallError(.NOENT);
            }
            // XNU treats EV_ADD | EV_DELETE on a workloop as a soft delete.
            return 0;
        }
        const adding = change.flags & 1 != 0;
        const index = existing orelse if (adding) unused orelse self.workloops.items.len else return syscallError(.NOENT);
        if (change.filter == -8) {
            const entry = port orelse return syscallError(.NOENT);
            if (entry.kind != .receive and entry.kind != .set) return syscallError(.INVAL);
        }
        if (index == self.workloops.items.len)
            self.workloops.append(allocator, null) catch return syscallError(.NOMEM);
        if (sync_wait and existing != null and self.workloops.items[index].?.event.fflags & 8 != 0) return 1;
        if (adding) {
            var source: WorkloopSource = .{ .id = id, .event = change, .enabled = !(sync_wake or sync_wait) };
            if (change.filter == -5) {
                if (change.fflags & EventSource.note_exit_status != 0 and target == null) return syscallError(.SRCH);
                const opened = openProcessEvent(session, change.event(), target);
                if (opened < 0) return opened;
                source.process_fd = @intCast(opened);
                source.exit_status = if (target) |entry| entry.exit_status else null;
                if (self.workloops.items[index]) |old| if (old.process_fd) |fd| {
                    _ = linux.close(fd);
                };
            }
            self.workloops.items[index] = source;
        } else self.workloops.items[index].?.enabled = true;
        return 0;
    }

    fn hasSynchronousOwner(self: *const Workqueue, pid: linux.pid_t, id: u64, servicing_port: u32) bool {
        for (self.workloops.items) |slot| {
            const source = slot orelse continue;
            if (source.id != id or source.event.filter != -17 or source.event.fflags & 0x80 == 0) continue;
            // NOTE_WL_DISCOVER_OWNER points to libdispatch's queue state.
            // Its low word contains the owner port and two lock flags.
            var queue_state: u64 = undefined;
            if (!readGuest(pid, source.event.ext[1], std.mem.asBytes(&queue_state))) continue;
            const owner = @as(u32, @truncate(queue_state)) & 0xfffffffc;
            if (owner != 0 and owner != servicing_port & 0xfffffffc) return true;
        }
        return false;
    }

    fn changeMach(self: *Workqueue, allocator: std.mem.Allocator, change: DarwinEventQos, port: ?*const mach.LocalPort) isize {
        if (change.xflags != 0 or !std.mem.allEqual(u64, &change.ext, 0) or
            change.flags & ~@as(u16, 0x3a7) != 0 or change.flags & 7 == 0)
            return syscallError(.NOSYS);
        var existing: ?usize = null;
        var unused: ?usize = null;
        for (self.mach_events.items, 0..) |slot, i| {
            if (slot) |entry| {
                if (entry.event.ident == change.ident and entry.event.user_data == change.user_data) existing = i;
            } else if (unused == null) unused = i;
        }
        if (change.flags & 2 != 0) {
            self.mach_events.items[existing orelse return syscallError(.NOENT)] = null;
            return 0;
        }
        const adding = change.flags & 1 != 0;
        const index = existing orelse if (adding) unused orelse self.mach_events.items.len else return syscallError(.NOENT);
        const entry = port orelse return syscallError(.NOENT);
        if (entry.kind != .receive and entry.kind != .set) return syscallError(.INVAL);
        if (adding) {
            if (!supportsMachReceiveEvent(change.fflags)) return syscallError(.NOSYS);
            const source: MachSource = .{ .event = change, .enabled = true };
            if (index == self.mach_events.items.len)
                self.mach_events.append(allocator, source) catch return syscallError(.NOMEM)
            else
                self.mach_events.items[index] = source;
        } else {
            self.mach_events.items[index].?.enabled = true;
        }
        return 0;
    }

    fn closeDescriptorSources(self: *Workqueue, fd: linux.fd_t) void {
        if (fd < 0) return;
        for (self.descriptor_sources.items) |*slot| {
            const entry = if (slot.*) |*source| source else continue;
            if (entry.event.ident != @as(usize, @intCast(fd))) continue;
            if (entry.vanished) continue;
            if (entry.poller) |poller| _ = linux.close(poller);
            if (entry.event.flags & 0x380 == 0x380) {
                entry.vanished = true;
                entry.vanished_pending = entry.poller != null;
                entry.poller = null;
            } else slot.* = null;
        }
    }

    fn changeDescriptor(self: *Workqueue, allocator: std.mem.Allocator, process: linux.pid_t, thread: linux.pid_t, root_fd: linux.fd_t, workloop: ?u64, change: DarwinEventQos) isize {
        if (workloop == 0 or workloop == std.math.maxInt(u64)) return syscallError(.INVAL);
        const fd = std.math.cast(linux.fd_t, change.ident) orelse return syscallError(.BADF);
        if (fd == root_fd) return syscallError(.BADF);
        if (change.xflags != 0 or !std.mem.allEqual(u64, &change.ext, 0) or
            (change.fflags != 0 and (change.fflags != 1 or change.data != 1)) or
            change.flags & ~@as(u16, 0x3af) != 0 or change.flags & 0xf == 0)
            return syscallError(.NOSYS);
        var existing: ?usize = null;
        var unused: ?usize = null;
        for (self.descriptor_sources.items, 0..) |slot, i| {
            if (slot) |entry| {
                if (entry.workloop == workloop and entry.event.filter == change.filter and
                    entry.event.ident == change.ident and entry.event.user_data == change.user_data) existing = i;
            } else if (unused == null) unused = i;
        }
        if (change.flags & 2 != 0) {
            const index = existing orelse return syscallError(.NOENT);
            if (self.descriptor_sources.items[index].?.poller) |poller| _ = linux.close(poller);
            self.descriptor_sources.items[index] = null;
            return 0;
        }
        const adding = change.flags & 1 != 0;
        const index = existing orelse if (adding) unused orelse self.descriptor_sources.items.len else return syscallError(.NOENT);
        if (index == self.descriptor_sources.items.len)
            self.descriptor_sources.append(allocator, null) catch return syscallError(.NOMEM);
        const event = if (adding) change else self.descriptor_sources.items[index].?.event;
        if (change.flags & 8 != 0) { // EV_DISABLE
            if (self.descriptor_sources.items[index]) |*entry| {
                if (entry.poller) |poller| _ = linux.close(poller);
                entry.poller = null;
                entry.vanished_pending = false;
                if (adding and !entry.vanished) entry.event = event;
            } else {
                const duplicate = duplicateThreadDescriptor(process, thread, fd);
                if (linux.errno(duplicate) != .SUCCESS) return @bitCast(duplicate);
                _ = linux.close(@intCast(duplicate));
                self.descriptor_sources.items[index] = .{ .event = event, .poller = null, .workloop = workloop };
            }
            return 0;
        }
        if (self.descriptor_sources.items[index]) |*entry| {
            if (entry.vanished) {
                entry.vanished_pending = true;
                return 0;
            }
        }
        const duplicate = duplicateThreadDescriptor(process, thread, fd);
        if (linux.errno(duplicate) != .SUCCESS) return @bitCast(duplicate);
        defer _ = linux.close(@intCast(duplicate));
        const opened = linux.epoll_create1(linux.EPOLL.CLOEXEC);
        if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
        const poller: linux.fd_t = @intCast(opened);
        const readiness: u32 = if (event.filter == -1) linux.EPOLL.IN | linux.EPOLL.RDHUP else linux.EPOLL.OUT;
        var interest: linux.epoll_event = .{
            .events = readiness | (if (event.flags & 0x20 != 0) linux.EPOLL.ET else 0),
            .data = .{ .u64 = 0 },
        };
        const registered = linux.epoll_ctl(poller, linux.EPOLL.CTL_ADD, @intCast(duplicate), &interest);
        if (linux.errno(registered) != .SUCCESS) {
            _ = linux.close(poller);
            return @bitCast(registered);
        }
        if (self.descriptor_sources.items[index]) |old| if (old.poller) |previous| {
            _ = linux.close(previous);
        };
        self.descriptor_sources.items[index] = .{ .event = event, .poller = poller, .workloop = workloop };
        return 0;
    }

    fn changeTimer(self: *Workqueue, allocator: std.mem.Allocator, change: DarwinEventQos) isize {
        if (change.xflags != 0 or change.ext[0] != 0 or change.ext[2] != 0 or change.ext[3] != 0 or
            (change.ext[1] != 0 and change.fflags & 0x10 == 0) or
            (change.flags != 2 and change.flags != 0x12 and
                (change.flags & 1 == 0 or change.flags & ~@as(u16, 0x35) != 0)))
            return syscallError(.NOSYS);
        var available: ?usize = null;
        var existing: ?usize = null;
        for (self.timers.items, 0..) |timer, index| {
            if (timer) |entry| {
                if (entry.event.ident == change.ident) existing = index;
            } else if (available == null) available = index;
        }
        if (change.flags & 2 != 0) {
            if (existing) |index| {
                _ = linux.close(self.timers.items[index].?.fd);
                self.timers.items[index] = null;
            }
            return 0;
        }
        const opened = openTimerEvent(change.event());
        if (opened < 0) return opened;
        const timer: TimerSource = .{ .event = change, .fd = @intCast(opened) };
        if (existing orelse available) |index| {
            if (self.timers.items[index]) |entry| _ = linux.close(entry.fd);
            self.timers.items[index] = timer;
        } else {
            self.timers.append(allocator, timer) catch {
                _ = linux.close(timer.fd);
                return syscallError(.NOMEM);
            };
        }
        return 0;
    }

    fn configure(self: *Workqueue, pid: linux.pid_t, args: [6]usize) isize {
        switch (@as(u32, @truncate(args[0]))) {
            0x010 => { // WQOPS_QUEUE_NEWSPISUPP
                const offset: i32 = @bitCast(@as(u32, @truncate(args[2])));
                self.serial_offset = @bitCast(@as(i64, offset));
            },
            0x400 => { // WQOPS_SETUP_DISPATCH
                var bytes: [24]u8 = @splat(0);
                const length = @min(bytes.len, @as(u32, @truncate(args[2])));
                if (length != 0 and !readGuest(pid, args[1], bytes[0..length])) return syscallError(.FAULT);
                const version = std.mem.readInt(u32, bytes[0..4], .little);
                const flags = std.mem.readInt(u32, bytes[4..8], .little);
                if (version == 0 or flags != 0) return syscallError(.OPNOTSUPP);
                self.serial_offset = std.mem.readInt(u64, bytes[8..16], .little);
                if (version >= 2) self.label_offset = std.mem.readInt(u64, bytes[16..24], .little);
            },
            else => return syscallError(.NOSYS),
        }
        return 0;
    }
};

test "workqueue retains more than sixteen Mach receive sources" {
    var queue: Workqueue = .{};
    const allocator = std.testing.allocator;
    defer queue.closeSources(allocator);
    const port: mach.LocalPort = .{};
    var change: DarwinEventQos = .{ .ident = 0, .filter = -8, .flags = 1, .user_data = 0, .fflags = 0xe, .data = 0 };
    for (1..25) |ident| {
        change.ident = ident;
        try std.testing.expectEqual(@as(isize, 0), queue.changeMach(allocator, change, &port));
    }
    try std.testing.expectEqual(@as(usize, 24), queue.mach_events.items.len);
    change.flags = 2;
    for (1..25) |ident| {
        change.ident = ident;
        try std.testing.expectEqual(@as(isize, 0), queue.changeMach(allocator, change, null));
    }
    try std.testing.expect(!queue.hasSources());
}

test "workqueue retains more than sixteen named workloops" {
    var queue: Workqueue = .{};
    const allocator = std.testing.allocator;
    defer queue.closeSources(allocator);
    var change: DarwinEventQos = .{ .ident = 0, .filter = -17, .flags = 1, .user_data = 0, .fflags = 1, .data = 0 };
    for (1..25) |id| {
        change.ident = id;
        try std.testing.expectEqual(@as(isize, 0), queue.changeWorkloop(allocator, 0, 0, id, 0, change, null, null));
    }
    try std.testing.expectEqual(@as(usize, 24), queue.workloops.items.len);
    change.flags = 2;
    for (1..25) |id| {
        change.ident = id;
        try std.testing.expectEqual(@as(isize, 0), queue.changeWorkloop(allocator, 0, 0, id, 0, change, null, null));
    }
    try std.testing.expect(!queue.hasSources());
}

test "workqueue supports concurrent timers beyond the original slot limit" {
    var queue: Workqueue = .{};
    const allocator = std.testing.allocator;
    defer queue.closeSources(allocator);
    var change: DarwinEventQos = .{ .ident = 0, .filter = -7, .flags = 1, .user_data = 0, .fflags = 0, .data = 1000 };
    for (1..25) |ident| {
        change.ident = ident;
        try std.testing.expectEqual(@as(isize, 0), queue.changeTimer(allocator, change));
    }
    try std.testing.expectEqual(@as(usize, 24), queue.timers.items.len);
    change.flags = 2;
    for (1..25) |ident| {
        change.ident = ident;
        try std.testing.expectEqual(@as(isize, 0), queue.changeTimer(allocator, change));
    }
    try std.testing.expect(!queue.hasSources());
}

test "disabling a workqueue descriptor preserves its registration" {
    var queue: Workqueue = .{};
    const allocator = std.testing.allocator;
    defer queue.closeSources(allocator);
    const opened = linux.epoll_create1(linux.EPOLL.CLOEXEC);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(opened));
    const poller: linux.fd_t = @intCast(opened);
    var event: DarwinEventQos = .{ .ident = 4, .filter = -2, .flags = 0x185, .user_data = 7, .fflags = 0, .data = 0 };
    queue.descriptor_sources.append(allocator, .{ .event = event, .poller = poller, .workloop = 42 }) catch |err| {
        _ = linux.close(poller);
        return err;
    };

    event.flags = 0x188; // EV_DISPATCH2 | EV_DISABLE
    try std.testing.expectEqual(@as(isize, 0), queue.changeDescriptor(allocator, 0, 0, -1, 42, event));
    try std.testing.expect(queue.descriptor_sources.items[0].?.poller == null);
    try std.testing.expect(!queue.hasSources());

    event.flags = 0x182; // EV_DISPATCH2 | EV_DELETE
    try std.testing.expectEqual(@as(isize, 0), queue.changeDescriptor(allocator, 0, 0, -1, 42, event));
    try std.testing.expect(queue.descriptor_sources.items[0] == null);
}

test "closed dispatch read stays registered until its cancellation" {
    var queue: Workqueue = .{};
    var event: DarwinEventQos = .{ .ident = 4, .filter = -1, .flags = 0x385, .user_data = 7, .fflags = 0, .data = 0 };
    defer queue.closeSources(std.testing.allocator);
    try queue.descriptor_sources.append(std.testing.allocator, .{ .event = event, .poller = null, .workloop = 42 });

    queue.closeDescriptorSources(4);
    try std.testing.expect(queue.descriptor_sources.items[0].?.vanished);
    try std.testing.expect(!queue.hasSources());

    event.flags = 0x184; // EV_DISPATCH2 | EV_ENABLE
    try std.testing.expectEqual(@as(isize, 0), queue.changeDescriptor(std.testing.allocator, 0, 0, -1, 42, event));
    try std.testing.expect(queue.hasSources());
    const delivery = queue.descriptor_sources.items[0].?.take(0, 0).?;
    try std.testing.expectEqual(@as(u16, 0x390), delivery.flags);
    try std.testing.expect(!queue.hasSources());

    event.flags = 0x186; // EV_DISPATCH2 | EV_ENABLE | EV_DELETE
    try std.testing.expectEqual(@as(isize, 0), queue.changeDescriptor(std.testing.allocator, 0, 0, -1, 42, event));
    try std.testing.expect(queue.descriptor_sources.items[0] == null);
}

const PsynchMutexTicket = struct {
    address: usize,
    number: u32,
    owner: u32,

    fn isReady(self: PsynchMutexTicket, generation: u32) bool {
        const available = (generation & 0xffffff00) +% self.owner;
        return @as(i32, @bitCast(available -% self.number)) >= 0;
    }
};

fn psynchMutexWakeArguments(address: usize, flags: u32, generation: u32) [6]usize {
    const owner: u32 = if ((flags >> 6) & 7 == 1) 0x100 else 0;
    const ticket = (generation & 0xffffff00) +% owner;
    const mask = @as(u32, 1) << @as(u5, @truncate(ticket >> 8));
    const op: u32 = @bitCast(linux.FUTEX_OP{ .cmd = .WAKE_BITSET, .private = (flags & 0x30) != 0x10 });
    return .{ address, op, std.math.maxInt(i32), 0, 0, mask };
}

const PthreadRegistration = struct {
    entry: usize,
    workqueue_entry: usize,
    object_size: usize,
    tsd_offset: u32 = 0,
    thread_port_offset: u32 = 0,

    fn read(pid: linux.pid_t, args: [6]usize) error{ Invalid, Fault }!PthreadRegistration {
        if (args[0] == 0 or args[1] == 0 or args[2] == 0 or args[2] > 64 * 1024) return error.Invalid;
        var registration: PthreadRegistration = .{ .entry = args[0], .workqueue_entry = args[1], .object_size = args[2] };
        if (args[3] == 0) return registration;

        // The version is the size of the packed structure. Older libpthread
        // releases send shorter payloads, and later ones may append fields.
        var data: [36]u8 = @splat(0);
        const size = args[4];
        if (size < @sizeOf(u64)) return error.Invalid;
        if (!readGuest(pid, args[3], data[0..@min(size, data.len)])) return error.Fault;
        if (std.mem.readInt(u64, data[0..8], .little) != size) return error.Invalid;
        if (size >= 28 and registration.object_size >= @sizeOf(usize)) {
            const tsd = std.mem.readInt(u32, data[24..28], .little);
            const limit = registration.object_size - @sizeOf(usize);
            if (tsd <= limit) {
                registration.tsd_offset = tsd;
                if (size >= data.len) {
                    const port = std.mem.readInt(u32, data[32..36], .little);
                    if (port <= limit - tsd) registration.thread_port_offset = port;
                }
            }
        }
        if (size >= 48) {
            // mutex_default_policy follows the packed stack hint. Prefer
            // libpthread's futex-compatible mutex and condition variable ABI.
            const mutex_policy = std.mem.toBytes(@as(u32, 0x100)); // DEFAULT_USE_ULOCK
            const address = std.math.add(usize, args[3], 44) catch return error.Fault;
            if (!writeGuest(pid, address, &mutex_policy)) return error.Fault;
        }
        return registration;
    }
};

const MappedMemory = struct {
    fd: linux.fd_t,
    refs: usize = 1,

    fn release(self: *MappedMemory) void {
        self.refs -= 1;
        if (self.refs != 0) return;
        _ = linux.close(self.fd);
        std.heap.page_allocator.destroy(self);
    }
};

const MachMapping = struct {
    start: usize,
    end: usize,
    maximum: u32,
    inherited: bool,
    framebuffer_connection: ?u32 = null,
    backing: ?*MappedMemory = null,
    offset: usize = 0,

    fn deinit(mappings: *std.ArrayList(MachMapping), allocator: std.mem.Allocator) void {
        for (mappings.items) |mapping| if (mapping.backing) |backing| backing.release();
        mappings.deinit(allocator);
    }

    fn endOf(start: usize, size: usize) usize {
        const page_mask = std.heap.pageSize() - 1;
        return ((start +| size) +| page_mask) & ~page_mask;
    }

    fn denies(mappings: []const MachMapping, start: usize, end: usize, protection: usize) bool {
        if (start >= end) return false;
        for (mappings) |mapping| {
            if (mapping.start < end and start < mapping.end and protection & ~@as(usize, mapping.maximum) != 0)
                return true;
        }
        return false;
    }

    fn remove(mappings: *std.ArrayList(MachMapping), start: usize, end: usize) !void {
        if (start >= end) return;
        var index: usize = 0;
        while (index < mappings.items.len) {
            const mapping = mappings.items[index];
            if (mapping.start >= end or start >= mapping.end) {
                index += 1;
                continue;
            }
            if (mapping.start < start and mapping.end > end) {
                var tail = mapping;
                tail.start = end;
                tail.offset += end - mapping.start;
                try mappings.append(std.heap.page_allocator, tail);
                if (tail.backing) |backing| backing.refs += 1;
            }
            if (mapping.start < start) {
                mappings.items[index].end = start;
            } else if (mapping.end > end) {
                mappings.items[index].start = end;
                mappings.items[index].offset += end - mapping.start;
            } else {
                _ = mappings.swapRemove(index);
                if (mapping.backing) |backing| backing.release();
                continue;
            }
            index += 1;
        }
    }
};

test "partially replacing a Mach mapping preserves protection on either side" {
    const page = std.heap.pageSize();
    var mappings: std.ArrayList(MachMapping) = .empty;
    defer mappings.deinit(std.heap.page_allocator);
    try mappings.append(std.heap.page_allocator, .{ .start = page, .end = 4 * page, .maximum = 1, .inherited = true });
    try MachMapping.remove(&mappings, 2 * page, 3 * page);
    try std.testing.expectEqual(@as(usize, 2), mappings.items.len);
    try std.testing.expect(MachMapping.denies(mappings.items, page, 2 * page, 3));
    try std.testing.expect(!MachMapping.denies(mappings.items, 2 * page, 3 * page, 3));
    try std.testing.expect(MachMapping.denies(mappings.items, 3 * page, 4 * page, 3));
    try std.testing.expect(!MachMapping.denies(mappings.items, page, 4 * page, 1));
    for (mappings.items) |mapping| try std.testing.expect(mapping.inherited);
}

const DarwinSemaphoreSet = extern struct {
    uid: u32,
    gid: u32,
    creator_uid: u32,
    creator_gid: u32,
    mode: u16,
    sequence: u16,
    key: i32,
    reserved_base: i32 = 0,
    count: u16,
    count_padding: u16 = 0,
    operation_time: i64 align(4),
    reserved1: i32 = 0,
    change_time: i64 align(4),
    reserved2: [5]i32 = @splat(0),
};

const LinuxSemaphoreSet = extern struct {
    key: i32 = 0,
    uid: u32 = 0,
    gid: u32 = 0,
    creator_uid: u32 = 0,
    creator_gid: u32 = 0,
    mode: u32 = 0,
    sequence: u16 = 0,
    reserved_perm: [18]u8 = @splat(0),
    operation_time: i64 = 0,
    operation_padding: [if (arm) 0 else 1]u64 = @splat(0),
    change_time: i64 = 0,
    change_padding: [if (arm) 0 else 1]u64 = @splat(0),
    count: u64 = 0,
    reserved: [2]u64 = @splat(0),

    fn darwin(self: LinuxSemaphoreSet) DarwinSemaphoreSet {
        return .{
            .uid = self.uid,
            .gid = self.gid,
            .creator_uid = self.creator_uid,
            .creator_gid = self.creator_gid,
            .mode = @truncate(self.mode),
            .sequence = self.sequence,
            .key = self.key,
            .count = @truncate(self.count),
            .operation_time = self.operation_time,
            .change_time = self.change_time,
        };
    }
};

comptime {
    std.debug.assert(@sizeOf(DarwinSemaphoreSet) == 72);
    std.debug.assert(@sizeOf(LinuxSemaphoreSet) == if (arm) 88 else 104);
}

const TraceState = struct {
    named_semaphore_handles: std.ArrayList(?u32) = .empty,
    executable_identity: ?[32]u8 = null,
    parked_memory_stop: ?ParkedMemoryStop = null,
    return_semaphore_set: ?usize = null,
    guest_sandbox: ?GuestSandbox = null,
    thread_group: ?linux.pid_t = null,
    scratch_slot: usize = 0,
    new_thread: ?PthreadStart = null,
    workqueue_worker: ?PthreadStart = null,
    workqueue_start: ?struct {
        stage: enum { mapping, guard, cloning, cleanup } = .mapping,
        launch: PthreadStart,
        base: usize = 0,
        length: usize,
        remaining_slots: SlotMask,
        failure: isize = 0,
        child_registered: bool = false,
    } = null,
    workqueue_return: bool = false,
    workqueue_return_event: ?DarwinEventQos = null,
    workqueue_parked: bool = false,
    workqueue_retiring: bool = false,
    bound_workloop: ?u64 = null,
    terminating_thread: bool = false,
    pending: bool = false,
    emulated_result: ?isize = null,
    darwin_errno_override: ?u16 = null,
    translate_mapping: bool = false,
    positioned_write: ?struct {
        stage: enum { opening, writing, closing } = .opening,
        args: [6]usize,
        mask: linux.sigset_t,
        syscall_register: usize,
        descriptor: usize = 0,
        result: isize = 0,
    } = null,
    pthread_registration: ?PthreadRegistration = null,
    workqueue: Workqueue = .{},
    semaphore_wait: ?SemaphoreWait = null,
    destroyed_semaphore: ?u32 = null,
    restore_args: ?[6]usize = null,
    vm_allocate: ?[6]usize = null,
    mmap_retry: ?struct { args: [6]usize, alignment: usize, remaining: u8 = 32, allow_kernel_choice: bool = false } = null,
    iokit_property_data: mach.IOKitProperty = undefined,
    mach_out_of_line: ?enum { processor_info, processor_ports, task_threads, iokit_property, port_set_members } = null,
    mach_port_set_members: ?[]u32 = null,
    memory_entries: std.ArrayList(MachMemoryEntry) = .empty,
    local_ports: std.AutoHashMapUnmanaged(u32, mach.LocalPort) = .empty,
    exception_port_metadata: [mach.exception_type_count]mach.ExceptionPortMetadata = @splat(.{}),
    clock_port: ?u32 = null,
    host_port_refs: u16 = 0,
    task_port_refs: u16 = 1,
    task_generation: u32 = 0,
    namespace_pid: ?linux.pid_t = null,
    guest_init: bool = false,
    audit_pid_version: u32 = 0,
    task_category: u32 = 0,
    thread_port_refs: u16 = 0,
    thread_port_name: u32 = mach.thread_port,
    bootstrap_port: union(enum) { builtin, none, endpoint: mach.Endpoint } = .builtin,
    registered_ports: [3]RegisteredPort = @splat(.none),
    port_memberships: std.ArrayList(struct { port: u32, set: u32 }) = .empty,
    timer_wait: ?MachReceive = null,
    mach_send_wait: ?MachSendWait = null,
    mach_send_deadline: ?u64 = null,
    mach_receive_mapping: ?struct {
        receive: MachReceive,
        length: usize,
        cleanup_result: ?isize = null,
    } = null,
    has_port_notification_watch: bool = false,
    notification_queue_full: bool = false,
    mach_deadline_wait: bool = false,
    next_local_port: u32 = mach.local_port_base,
    mach_mappings: std.ArrayList(MachMapping) = .empty,
    removed_mapping: ?struct { start: usize, end: usize, mmap: bool = false } = null,
    next_memory_port: u32 = mach.memory_port_base,
    memory_call: ?struct { message: usize, size: usize, protection: u32, maximum: u32, inherit_on_fork: bool, framebuffer_connection: ?u32 = null, backing: ?*MappedMemory = null, offset: usize = 0, remap: bool = false } = null,
    framebuffer_unmap_message: ?usize = null,
    backing_map: ?MachBackingMap = null,
    memory_advice: ?struct {
        address: usize,
        size: usize,
        syscall_register: usize,
        stage: enum { inheritance, protection, cleanup } = .inheritance,
    } = null,
    vm_status: bool = false,
    thread_switch_wait: bool = false,
    return_pipe: bool = false,
    return_drm_prime: bool = false,
    return_interface_info: ?enum { flags, mtu } = null,
    return_wait_status: bool = false,
    return_waitid_info: bool = false,
    return_thread_usage: bool = false,
    return_rusage: ?enum { current, child } = null,
    return_dirents: bool = false,
    return_poll: bool = false,
    return_select: bool = false,
    return_file_flags: bool = false,
    return_pty_name: bool = false,
    return_file_lock: bool = false,
    return_socket_message: ?DarwinSocketMessage = null,
    socket_path_fd: ?linux.fd_t = null,
    unix_connect_retry: ?struct {
        stage: enum { open, connect, close } = .open,
        socket: usize,
        target: usize = 0,
        result: isize = 0,
        syscall_register: usize,
    } = null,
    connecting_session_socket: bool = false,
    pending_socket_bind: ?UnixBinding = null,
    return_peer_credentials: bool = false,
    return_socket_error: bool = false,
    return_socket_timeout: ?u32 = null,
    return_socket_linger_ticks: ?u32 = null,
    socket_interface: ?union(enum) { set, get: u32 } = null,
    return_pending_signals: bool = false,
    return_waited_signal: bool = false,
    return_interval_timer: ?usize = null,
    ulock: ?enum { wait, wake } = null,
    ulock_no_errno: bool = false,
    psynch_mutex_wait: ?PsynchMutexTicket = null,
    psynch_cond: ?union(enum) { signal, wait, unlock: [6]usize } = null,
    private_cond_wait: ?struct { address: usize, slot: usize } = null,
    workloop_wait: ?struct { id: u64, event: DarwinEventQos, receipt: usize } = null,
    suspend_mask: ?linux.sigset_t = null,
    signal_stack: GuestSignalStack = .{},
    return_socket_address: ?struct { address: usize, length: usize } = null,
    tty_signal_mask: ?linux.sigset_t = null,
    // Descriptor aliases share the registrations of their underlying kqueue.
    event_queues: std.AutoHashMapUnmanaged(linux.fd_t, u64) = .empty,
    guarded_descriptors: std.AutoHashMapUnmanaged(linux.fd_t, u64) = .empty,
    authorized_unix_streams: std.AutoHashMapUnmanaged(u64, void) = .empty,
    descriptor_guard_change: ?struct { fd: linux.fd_t, guard: ?u64 } = null,
    fork_descriptor_closes: std.ArrayList(linux.fd_t) = .empty,
    fork_close_registers: ?Registers = null,
    fork_close_started: bool = false,
    next_event_queue: u64 = 0,
    event_registrations: std.ArrayList(EventRegistration) = .empty,
    event_sources: std.ArrayList(EventSource) = .empty,
    exit_status: ?u32 = null,
    event_change: ?EventRegistration = null,
    return_events: ?struct { queue: u64, format: EventFormat } = null,
    event_batch: ?EventBatch = null,
    return_timeout: bool = false,
    return_event_queue: bool = false,
    duplicate_descriptor: ?linux.fd_t = null,
    return_dup_target: ?u32 = null,
    vm_cursor: usize = 0x400000000,
    forking: bool = false,
    spawn: ?struct {
        plan: SpawnPlan,
        pid_address: usize,
        child: ?linux.pid_t = null,
        outcome: ?isize = null,
    } = null,
    spawn_parent: ?linux.pid_t = null,
    spawned_exec: ?SpawnPlan = null,
    spawned_exec_step: usize = 0,
    spawned_open: ?struct { fd: usize, target: usize, closing: bool = false } = null,
    spawned_exec_started: bool = false,
    newborn: bool = false,
    host_exec: bool = false,
    writing_kernel_log: bool = false,
    job_client: ?linux.fd_t = null,
    loader_exec: ?union(enum) {
        starting,
        waiting: memory_backing.Rendezvous,
        mapped,
        entering: struct { entry: usize, stack: usize, cwd: WorkingDirectory, identity: [32]u8 },
    } = null,
    working_directory: WorkingDirectory,
    signal_actions: [32]GuestSignalAction = @splat(.{}),
};

const PthreadStart = struct {
    registration: PthreadRegistration,
    args: [6]usize,
    slot: usize,
    worker_flags: ?usize = null,
    worker_event: ?DarwinEventQos = null,
    worker_idle: bool = false,
};

const SlotMask = @Int(.unsigned, TraceMemory.max_slots);
const scratch_slots = @bitSizeOf(SlotMask);

fn slotBit(slot: usize) SlotMask {
    return @as(SlotMask, 1) << @intCast(slot);
}

const TraceProcesses = std.AutoHashMapUnmanaged(linux.pid_t, TraceState);
// Darwin unfair locks reserve bit zero for the uncontended owner name.
const thread_port_base: u32 = 0x90000003;
const thread_port_limit: u32 = 0xa0000000;

const BootstrapRegistry = std.StringHashMapUnmanaged(mach.Endpoint);
const bootstrap_service_limit = 128;

fn removeBootstrapServices(registry: *BootstrapRegistry, allocator: std.mem.Allocator, task: linux.pid_t) void {
    var names: [bootstrap_service_limit][]const u8 = undefined;
    var count: usize = 0;
    var entries = registry.iterator();
    while (entries.next()) |entry| {
        if (entry.value_ptr.task != task) continue;
        names[count] = entry.key_ptr.*;
        count += 1;
    }
    for (names[0..count]) |name| {
        _ = registry.remove(name);
        allocator.free(name);
    }
}

const MachSendWait = struct {
    registers: Registers,
    destination: mach.Endpoint,
    deadline: u64,
    slot: usize,
    bypass_limit: bool,
};

const MachReceive = struct {
    slot: usize = 0,
    name: u32,
    address: usize,
    size: u32,
    deadline: u64,
    trailer: mach.Trail,
    large: bool,
    large_identity: bool,
    workqueue: bool = false,
    mapping_address: usize = 0,
    mapping_length: usize = 0,
};

const SemaphoreWait = struct {
    endpoint: mach.Endpoint,
    slot: usize,
    sequence: u64,
    result: ?isize = null,
};

const NamedSemaphores = struct {
    const handle_base = 0x100000;
    const value_max = 32767;
    const Item = struct {
        name: ?[31]u8,
        value: u16,
        mode: u16,
        references: usize = 0,
        waiters: usize = 0,
    };

    entries: std.ArrayList(?Item) = .empty,

    fn find(self: *const NamedSemaphores, name: [31]u8) ?u32 {
        for (self.entries.items, 0..) |item, index| {
            if (item) |entry| if (entry.name) |key| {
                if (std.mem.eql(u8, &name, &key)) return @intCast(index);
            };
        }
        return null;
    }

    fn collect(self: *NamedSemaphores, index: u32) void {
        const item = self.entries.items[index].?;
        if (item.name == null and item.references == 0 and item.waiters == 0) self.entries.items[index] = null;
    }

    fn finishWait(self: *NamedSemaphores, name: u32) void {
        const index = name;
        self.entries.items[index].?.waiters -= 1;
        self.collect(index);
    }

    fn duplicate(self: *NamedSemaphores, task: *const TraceState) void {
        for (task.named_semaphore_handles.items) |handle| {
            if (handle) |index| self.entries.items[index].?.references += 1;
        }
    }

    fn closeAll(self: *NamedSemaphores, task: *TraceState, allocator: std.mem.Allocator) void {
        for (task.named_semaphore_handles.items) |handle| {
            if (handle) |index| {
                self.entries.items[index].?.references -= 1;
                self.collect(index);
            }
        }
        task.named_semaphore_handles.deinit(allocator);
        task.named_semaphore_handles = .empty;
    }

    fn lookup(self: *NamedSemaphores, pid: linux.pid_t, address: usize, args: [6]usize, task: *TraceState, unlink: bool, allocator: std.mem.Allocator) isize {
        var buffer: [31]u8 = undefined;
        const path = readGuestPath(pid, address, &buffer) catch |err|
            return syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG);
        if (path.len == 0) return syscallError(.INVAL);
        var name: [31]u8 = @splat(0);
        @memcpy(name[0..path.len], path);
        const existing = self.find(name);
        if (unlink) {
            const index = existing orelse return syscallError(.NOENT);
            self.entries.items[index].?.name = null;
            self.collect(index);
            return 0;
        }
        const create = args[1] & 0x200 != 0;
        if (create and args[3] > value_max) return syscallError(.INVAL);
        if (existing != null and create and args[1] & 0x800 != 0) return syscallError(.EXIST);
        if (existing == null and !create) return syscallError(.NOENT);
        if (existing) |index| {
            // BSD FFLAGS maps O_RDONLY, O_WRONLY and O_RDWR to the read/write bits.
            const access = (args[1] +% 1) & 3;
            const requested: u16 = (if (access & 1 != 0) @as(u16, 0o400) else 0) |
                (if (access & 2 != 0) @as(u16, 0o200) else 0);
            if (linux.geteuid() != 0 and self.entries.items[index].?.mode & requested != requested)
                return syscallError(.ACCES);
        }
        const handles = &task.named_semaphore_handles;
        const handle = for (handles.items, 0..) |entry, index| {
            if (entry == null) break index;
        } else handles.items.len;
        if (handle == handles.items.len)
            handles.ensureUnusedCapacity(allocator, 1) catch return syscallError(.NOMEM);
        const index = existing orelse new: {
            const slot = for (self.entries.items, 0..) |entry, slot| {
                if (entry == null) break slot;
            } else self.entries.items.len;
            if (slot > std.math.maxInt(u32)) return syscallError(.NOSPC);
            if (slot == self.entries.items.len)
                self.entries.append(allocator, null) catch return syscallError(.NOMEM);
            self.entries.items[slot] = .{ .name = name, .value = @intCast(args[3]), .mode = @truncate(args[2]) };
            break :new @as(u32, @intCast(slot));
        };
        const item = &self.entries.items[index].?;
        item.references += 1;
        if (handle == handles.items.len) handles.appendAssumeCapacity(null);
        handles.items[handle] = index;
        return @intCast(handle_base + handle);
    }
};

const SpawnPlan = struct {
    const Action = struct { descriptor: u32, destination: ?u32, open: ?HostCall = null };
    const HostCall = struct { number: linux.SYS, args: [6]usize };

    exec_args: [6]usize = undefined,
    signal_defaults: u32 = 0,
    signal_mask: ?linux.sigset_t = null,
    cloexec_root: ?linux.fd_t = null,
    process_group: ?u32 = null,
    actions: [32]Action = undefined,
    count: usize = 0,

    fn execStep(plan: *const SpawnPlan) usize {
        return plan.count + (if (plan.cloexec_root != null) @as(usize, 2) else 0) +
            @intFromBool(plan.process_group != null);
    }

    fn callAt(plan: *const SpawnPlan, step: usize) HostCall {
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
        if (plan.cloexec_root) |root| {
            if (step == 0)
                return .{ .number = .close_range, .args = .{ 0, std.math.maxInt(u32), 4, 0, 0, 0 } }; // CLOSE_RANGE_CLOEXEC
            if (step == 1)
                return .{ .number = .fcntl, .args = .{ @intCast(root), linux.F.SETFD, 0, 0, 0, 0 } };
        }
        return .{ .number = .setpgid, .args = .{ 0, plan.process_group.?, 0, 0, 0, 0 } };
    }

    fn runningCall(plan: *const SpawnPlan, state: *const TraceState) HostCall {
        if (state.spawned_open) |opened| {
            if (opened.closing) return .{ .number = .close, .args = .{ opened.fd, 0, 0, 0, 0, 0 } };
            return .{ .number = .dup3, .args = .{ opened.fd, opened.target, 0, 0, 0, 0 } };
        }
        return plan.callAt(state.spawned_exec_step);
    }
};

const GuestSignal = enum(u8) {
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

    fn toLinux(kind: GuestSignal) linux.SIG {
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

    fn fromLinux(signal: u8) ?GuestSignal {
        for (std.enums.values(GuestSignal)) |kind| {
            if (@backingInt(kind.toLinux()) == signal) return kind;
        }
        return null;
    }

    fn fromDarwin(signal: u32) ?GuestSignal {
        for (std.enums.values(GuestSignal)) |kind| {
            if (@backingInt(kind) == signal) return kind;
        }
        return null;
    }

    fn dumpsCore(kind: GuestSignal) bool {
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

const DarwinEvent = extern struct {
    ident: usize,
    filter: i16,
    flags: u16 = 0,
    fflags: u32 = 0,
    data: isize = 0,
    user_data: usize,
};

const DarwinEvent64 = extern struct {
    event: DarwinEvent,
    ext: [2]u64 = .{ 0, 0 },
};

const DarwinEventQos = extern struct {
    ident: u64,
    filter: i16,
    flags: u16,
    qos: i32 = 0,
    user_data: u64,
    fflags: u32,
    xflags: u32 = 0,
    data: i64,
    ext: [4]u64 = @splat(0),

    fn event(self: DarwinEventQos) DarwinEvent {
        return .{ .ident = self.ident, .filter = self.filter, .flags = self.flags, .fflags = self.fflags, .data = self.data, .user_data = self.user_data };
    }
};

const EventFormat = enum {
    standard,
    extended,
    qos,

    fn fromSyscall(number: usize) EventFormat {
        return switch (number) {
            bsdNumber(369) => .extended,
            bsdNumber(374) => .qos,
            else => .standard,
        };
    }
};

const EventBatch = struct {
    args: [6]usize,
    number: usize,
    flags: u32,
    next: usize = 0,
    output_count: usize = 0,
    change: ?DarwinEvent = null,

    fn format(self: EventBatch) EventFormat {
        return .fromSyscall(self.number);
    }

    fn errorsOnly(self: EventBatch) bool {
        return self.flags & 2 != 0;
    }
};

const EventRegistration = struct {
    queue: u64,
    descriptor: linux.fd_t,
    read: ?Direction = null,
    write: ?Direction = null,

    const Direction = struct { user_data: usize, flags: u16 };

    fn find(entries: []const EventRegistration, queue: u64, descriptor: linux.fd_t) ?usize {
        for (entries, 0..) |entry, index| {
            if (entry.queue == queue and entry.descriptor == descriptor) return index;
        }
        return null;
    }
};

const EventSource = struct {
    const tag = @as(u64, 1) << 63;
    const note_exit: u32 = 0x80000000;
    const note_exit_status: u32 = 0x04000000;
    const note_exit_detail: u32 = 0x02000000;
    const note_fork: u32 = 0x40000000;
    const note_exec: u32 = 0x20000000;
    const lifecycle_notes = note_exit_detail | note_fork | note_exec;
    const user_filter: i16 = -10;
    const signal_filter: i16 = -6;
    const mach_filter: i16 = -8;
    const vnode_filter: i16 = -4;
    const note_trigger: u32 = 0x01000000;
    const user_flag_mask: u32 = 0x00ffffff;

    queue: u64,
    ident: usize,
    descriptor: linux.fd_t,
    user_data: usize,
    oneshot: bool,
    filter: i16,
    report_exit_status: bool,
    exit_status: ?u32,
    process_generation: ?u32 = null,
    process_target: ?linux.pid_t = null,
    process_notes: u32 = 0,
    pending_process_notes: u32 = 0,
    user_flags: u32 = 0,
    user_value: isize = 0,
    clear: bool = false,
    vnode: ?VnodeWatch = null,
    mach_options: u32 = 0,
    mach_buffer: [2]u64 = @splat(0),

    fn remove(sources: *std.ArrayList(EventSource), index: usize) void {
        sources.swapRemove(index).deinit();
    }

    fn deinit(self: EventSource) void {
        _ = linux.close(self.descriptor);
        if (self.vnode) |watch| _ = linux.close(watch.file);
    }
};

fn publishProcessEvent(processes: *TraceProcesses, pid: linux.pid_t, generation: u32, note: u32, exit_status: ?u32) void {
    var watchers = processes.valueIterator();
    while (watchers.next()) |watcher| {
        for (watcher.event_sources.items) |*source| {
            if (source.process_target != pid) continue;
            if (source.process_generation != generation) continue;
            if (exit_status) |status| source.exit_status = status;
            const requested = if (exit_status != null)
                note | EventSource.note_exit_status | EventSource.note_exit_detail
            else
                note;
            source.pending_process_notes |= requested & source.process_notes;
            if (source.pending_process_notes != 0 or exit_status != null)
                _ = triggerEventSource(source.descriptor);
        }
    }
}

const VnodeWatch = struct {
    const delete: u32 = 0x01;
    const write: u32 = 0x02;
    const extend: u32 = 0x04;
    const attrib: u32 = 0x08;
    const link: u32 = 0x10;
    const rename: u32 = 0x20;
    const revoke: u32 = 0x40;

    file: linux.fd_t,
    notes: u32,
    size: u64,
    links: u32,

    fn open(pid: linux.pid_t, root: linux.fd_t, change: DarwinEvent, out: *?VnodeWatch) isize {
        const notes = change.fflags;
        if (notes == 0 or notes & ~@as(u32, 0x7f) != 0) return syscallError(.NOSYS);
        if (change.flags & 0x30 == 0) return syscallError(.NOSYS); // EV_CLEAR or EV_ONESHOT.
        const fd = std.math.cast(linux.fd_t, change.ident) orelse return syscallError(.BADF);
        const opened = openGuestDescriptor(pid, root, fd);
        if (linux.errno(opened) != .SUCCESS) return syscallError(.BADF);
        const file: linux.fd_t = @intCast(opened);
        defer if (out.* == null) {
            _ = linux.close(file);
        };
        var stat: linux.Statx = undefined;
        const queried = linux.statx(file, "", linux.AT.EMPTY_PATH, .{ .TYPE = true, .SIZE = true, .NLINK = true }, &stat);
        if (linux.errno(queried) != .SUCCESS) return @bitCast(queried);
        const kind = stat.mode & linux.S.IFMT;
        if (kind != linux.S.IFREG and kind != linux.S.IFDIR) return syscallError(.OPNOTSUPP);
        var mask: u32 = 0;
        if (notes & (write | extend) != 0) mask |= linux.IN.MODIFY;
        if (notes & write != 0 and kind == linux.S.IFDIR) mask |= linux.IN.CREATE | linux.IN.DELETE | linux.IN.MOVE;
        if (notes & (delete | attrib | link) != 0) mask |= linux.IN.ATTRIB | linux.IN.DELETE_SELF;
        if (notes & rename != 0) mask |= linux.IN.MOVE_SELF;
        // inotify reports unmounts to every watch. A revoke-only request
        // still needs an ordinary event in the registration mask.
        if (mask == 0) mask = linux.IN.ATTRIB;
        const created = linux.inotify_init1(linux.IN.CLOEXEC | linux.IN.NONBLOCK);
        if (linux.errno(created) != .SUCCESS) return @bitCast(created);
        const descriptor: linux.fd_t = @intCast(created);
        var buffer: [64]u8 = undefined;
        const path = std.fmt.bufPrintSentinel(&buffer, "/proc/self/fd/{d}", .{file}, 0) catch unreachable;
        const installed = linux.inotify_add_watch(descriptor, path, mask);
        if (linux.errno(installed) != .SUCCESS) {
            _ = linux.close(descriptor);
            return @bitCast(installed);
        }
        out.* = .{ .file = file, .notes = notes, .size = stat.size, .links = stat.nlink };
        return descriptor;
    }

    fn read(self: *VnodeWatch, descriptor: linux.fd_t) u32 {
        var bytes: [4096]u8 = undefined;
        const count = linux.read(descriptor, &bytes, bytes.len);
        if (linux.errno(count) != .SUCCESS) return 0;
        var mask: u32 = 0;
        var offset: usize = 0;
        while (offset + @sizeOf(linux.inotify_event) <= count) {
            const record = bytes[offset..];
            mask |= std.mem.readInt(u32, record[4..8], .little);
            offset += @sizeOf(linux.inotify_event) + std.mem.readInt(u32, record[12..16], .little);
        }
        var notes: u32 = 0;
        if (mask & (linux.IN.MODIFY | linux.IN.CREATE | linux.IN.DELETE | linux.IN.MOVE) != 0) notes |= write;
        if (mask & linux.IN.ATTRIB != 0) notes |= attrib;
        if (mask & linux.IN.MOVE_SELF != 0) notes |= rename;
        if (mask & linux.IN.DELETE_SELF != 0) notes |= delete;
        if (mask & linux.IN.UNMOUNT != 0) notes |= revoke;
        var stat: linux.Statx = undefined;
        const queried = linux.statx(self.file, "", linux.AT.EMPTY_PATH, .{ .SIZE = true, .NLINK = true }, &stat);
        if (linux.errno(queried) == .SUCCESS) {
            if (stat.size > self.size) notes |= extend;
            if (stat.nlink != self.links) {
                notes |= link;
                if (stat.nlink == 0) notes |= delete;
            }
            self.size = stat.size;
            self.links = stat.nlink;
        }
        return notes & self.notes;
    }
};

fn triggerEventSource(descriptor: linux.fd_t) isize {
    const increment: u64 = 1;
    const written = linux.write(descriptor, std.mem.asBytes(&increment), @sizeOf(u64));
    return if (linux.errno(written) == .AGAIN or linux.errno(written) == .SUCCESS) 0 else @bitCast(written);
}

fn updateUserEvent(source: *EventSource, change: DarwinEvent) isize {
    if (change.fflags & 0x3e000000 != 0) return syscallError(.INVAL);
    if (change.fflags & EventSource.note_trigger != 0) {
        const result = triggerEventSource(source.descriptor);
        if (result != 0) return result;
    }
    const bits = change.fflags & EventSource.user_flag_mask;
    source.user_flags = switch (change.fflags >> 30) {
        0 => source.user_flags,
        1 => source.user_flags & bits,
        2 => source.user_flags | bits,
        else => bits,
    };
    source.user_value = change.data;
    if (change.flags & 1 != 0) {
        source.user_data = change.user_data;
        source.clear = change.flags & 0x20 != 0;
        source.oneshot = change.flags & 0x10 != 0;
    }
    return 0;
}

// Daemon exec processes are siblings of launchd in the host process tree.
fn jobSnapshotRoots(processes: *const TraceProcesses, caller: *const TraceState, storage: []linux.pid_t) []const linux.pid_t {
    if (caller.namespace_pid == null) return storage[0..0];
    var count: usize = 0;
    var tasks = processes.iterator();
    while (count < storage.len) {
        const entry = tasks.next() orelse break;
        if (entry.value_ptr.job_client == null or entry.value_ptr.namespace_pid == null) continue;
        storage[count] = entry.key_ptr.*;
        count += 1;
    }
    return storage[0..count];
}

fn resolveGuestPid(processes: *const TraceProcesses, caller: *const TraceState, ident: usize) ?linux.pid_t {
    const requested = std.math.cast(linux.pid_t, ident) orelse return null;
    if (requested <= 0) return null;
    if (caller.namespace_pid == null) return requested;
    // The initial guest and its descendants share one child PID namespace.
    var tasks = processes.iterator();
    while (tasks.next()) |entry| {
        if (entry.value_ptr.namespace_pid == requested) return entry.key_ptr.*;
    }
    return null;
}

fn changeEventSource(pid: linux.pid_t, process: linux.pid_t, root: linux.fd_t, session: linux.pid_t, queue_fd: linux.fd_t, queue: u64, change: DarwinEvent, mach_buffer: [2]u64, task: *TraceState, target: ?linux.pid_t, target_state: ?*const TraceState, allocator: std.mem.Allocator) isize {
    const sources = &task.event_sources;
    var existing: ?usize = null;
    for (sources.items, 0..) |source, index| {
        if (source.queue == queue and source.ident == change.ident and source.filter == change.filter) {
            existing = index;
            break;
        }
    }
    if (change.flags & ~@as(u16, 0x20) == 2) { // EV_DELETE may also carry EV_CLEAR.
        EventSource.remove(sources, existing orelse return syscallError(.NOENT));
        return 0;
    }
    const process_exit = change.filter == -5;
    if (process_exit and target == null) return syscallError(.SRCH);
    const user = change.filter == EventSource.user_filter;
    const signal_event = change.filter == EventSource.signal_filter;
    const vnode = change.filter == EventSource.vnode_filter;
    const mach_event = change.filter == EventSource.mach_filter;
    // Timer readiness is cleared by reading the timerfd.
    const allowed_flags: u16 = 0x35;
    if (change.flags & ~allowed_flags != 0) return syscallError(.NOSYS);
    if (user and existing != null) return updateUserEvent(&sources.items[existing.?], change);
    if (change.flags & 1 == 0) return syscallError(if (user) .NOENT else .NOSYS);
    if (signal_event and (change.fflags != 0 or change.ident == 0 or change.ident > 31 or hostSignal(@intCast(change.ident)) == null))
        return syscallError(.INVAL);
    if (mach_event) {
        const name = std.math.cast(u32, change.ident) orelse return syscallError(.INVAL);
        const port = task.local_ports.getPtr(name) orelse return syscallError(.NOENT);
        if ((port.kind != .receive and port.kind != .set) or change.fflags & ~@as(u32, 0x0f00000e) != 0 or
            (change.fflags & 2 != 0 and (mach.Trail.requested(change.fflags) == null or mach_buffer[0] == 0 or
                mach_buffer[1] == 0 or mach_buffer[1] > std.math.maxInt(u32))))
            return syscallError(.INVAL);
    }
    const report_exit_status = process_exit and change.fflags & EventSource.note_exit_status != 0;
    const lifecycle = process_exit and change.fflags & EventSource.lifecycle_notes != 0;
    if (lifecycle and change.fflags & ~(EventSource.note_exit | EventSource.note_exit_status | EventSource.lifecycle_notes) != 0)
        return syscallError(.NOSYS);
    if (lifecycle and (target_state == null or target_state.?.thread_group != null)) return syscallError(.SRCH);
    if (report_exit_status and target_state == null) return syscallError(.SRCH);
    sources.ensureUnusedCapacity(allocator, 1) catch return syscallError(.NOMEM);
    const opened_queue = duplicateThreadDescriptor(process, pid, queue_fd);
    if (linux.errno(opened_queue) != .SUCCESS) return @bitCast(opened_queue);
    const host_queue: linux.fd_t = @intCast(opened_queue);
    defer _ = linux.close(host_queue);
    var watch: ?VnodeWatch = null;
    const opened: isize = if (process_exit and !lifecycle) blk: {
        var host_change = change;
        host_change.ident = @intCast(target.?);
        break :blk openProcessEvent(session, host_change, target_state);
    } else if (user or signal_event or mach_event or lifecycle)
        @bitCast(linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK))
    else if (vnode)
        VnodeWatch.open(pid, root, change, &watch)
    else
        openTimerEvent(change);
    if (opened < 0) return opened;
    const descriptor: linux.fd_t = @intCast(opened);
    var installed = false;
    defer if (!installed) {
        _ = linux.close(descriptor);
        if (watch) |file_watch| _ = linux.close(file_watch.file);
    };
    var source: EventSource = .{
        .queue = queue,
        .ident = change.ident,
        .descriptor = descriptor,
        .user_data = change.user_data,
        .oneshot = (process_exit and !lifecycle) or change.flags & 0x10 != 0 or (change.filter == -7 and change.fflags & 8 != 0),
        .filter = change.filter,
        .report_exit_status = report_exit_status,
        .exit_status = if (target_state) |watched| watched.exit_status else null,
        .process_generation = if (lifecycle) target_state.?.task_generation else null,
        .process_target = target,
        .process_notes = if (lifecycle) change.fflags else 0,
        .pending_process_notes = if (lifecycle and target_state.?.exit_status != null)
            change.fflags & (EventSource.note_exit | EventSource.note_exit_status | EventSource.note_exit_detail)
        else
            0,
        .user_flags = if (user) change.fflags & EventSource.user_flag_mask else 0,
        .vnode = watch,
        .clear = (vnode or mach_event) and change.flags & 0x20 != 0,
        .mach_options = change.fflags,
        .mach_buffer = mach_buffer,
    };
    if (user) {
        const updated = updateUserEvent(&source, change);
        if (updated != 0) return updated;
    }
    if (mach_event and pendingMachMember(task, @intCast(change.ident), false) != null)
        _ = triggerEventSource(descriptor);
    if (lifecycle and source.exit_status != null)
        _ = triggerEventSource(descriptor);
    var event: linux.epoll_event = .{ .events = linux.EPOLL.IN, .data = .{ .u64 = EventSource.tag | @as(u64, @intCast(descriptor)) } };
    const registered = linux.epoll_ctl(host_queue, linux.EPOLL.CTL_ADD, descriptor, &event);
    if (linux.errno(registered) != .SUCCESS) return @bitCast(registered);
    if (existing) |index| EventSource.remove(sources, index);
    sources.appendAssumeCapacity(source);
    installed = true;
    return 0;
}

fn openProcessEvent(session: linux.pid_t, change: DarwinEvent, tracked: ?*const TraceState) isize {
    if (change.fflags & EventSource.note_exit == 0 or
        change.fflags & ~(EventSource.note_exit | EventSource.note_exit_status) != 0)
        return syscallError(.NOSYS);
    const target = std.math.cast(linux.pid_t, change.ident) orelse return syscallError(.SRCH);
    if (target <= 0) return syscallError(.SRCH);
    const opened = linux.pidfd_open(target, 0);
    if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
    // A spawned process is already in the trace table before its loader
    // sets the guest name that the /proc snapshot uses to identify it.
    const belongs_to_session = if (tracked) |state|
        state.thread_group == null
    else
        guest_process.contains(session, target);
    if (!belongs_to_session) {
        _ = linux.close(@intCast(opened));
        return syscallError(.SRCH);
    }
    return @intCast(opened);
}

fn openTimerEvent(change: DarwinEvent) isize {
    const absolute = change.fflags & 0x008 != 0;
    const continuous = change.fflags & 0x080 != 0;
    const mach_time = change.fflags & 0x100 != 0;
    if (change.fflags & ~@as(u32, 0x1ff) != 0) return syscallError(.NOSYS);
    const unit: u64 = switch (change.fflags & 0x107) {
        0 => std.time.ns_per_ms,
        1 => std.time.ns_per_s,
        2 => std.time.ns_per_us,
        4, 0x100 => 1, // Mach ticks are nanoseconds in Brackish.
        else => return syscallError(.INVAL),
    };
    if (absolute and change.data < 0) return syscallError(.INVAL);
    // XNU delivers nonpositive interval timers immediately, without repeating.
    const duration = @max(1, std.math.mul(u64, @intCast(@max(change.data, 0)), unit) catch return syscallError(.RANGE));
    const interval: linux.timespec = .{ .sec = @intCast(duration / std.time.ns_per_s), .nsec = @intCast(duration % std.time.ns_per_s) };
    const oneshot = absolute or change.data <= 0 or change.flags & 0x10 != 0;
    const spec: linux.itimerspec = .{ .it_value = interval, .it_interval = if (oneshot) .{ .sec = 0, .nsec = 0 } else interval };
    const clock: linux.timerfd_clockid_t = if (absolute and !mach_time) .REALTIME else if (continuous) .BOOTTIME else .MONOTONIC;
    const opened_timer = linux.timerfd_create(clock, .{ .CLOEXEC = true, .NONBLOCK = true });
    if (linux.errno(opened_timer) != .SUCCESS) return @bitCast(opened_timer);
    const descriptor: linux.fd_t = @intCast(opened_timer);
    const armed = linux.timerfd_settime(descriptor, .{ .ABSTIME = absolute }, &spec, null);
    if (linux.errno(armed) != .SUCCESS) {
        _ = linux.close(descriptor);
        return @bitCast(armed);
    }
    return descriptor;
}

fn writeEvent(pid: linux.pid_t, output: usize, index: usize, event: *const DarwinEvent, format: EventFormat) bool {
    return writeEventWithExt(pid, output, index, event, format, .{ 0, 0 });
}

fn writeEventWithExt(pid: linux.pid_t, output: usize, index: usize, event: *const DarwinEvent, format: EventFormat, ext: [2]u64) bool {
    const extended: DarwinEvent64 = .{ .event = event.*, .ext = ext };
    const qos: DarwinEventQos = .{
        .ident = event.ident,
        .filter = event.filter,
        .flags = event.flags,
        .user_data = event.user_data,
        .fflags = event.fflags,
        .data = event.data,
        .ext = .{ ext[0], ext[1], 0, 0 },
    };
    const bytes = switch (format) {
        .standard => std.mem.asBytes(event)[0..],
        .extended => std.mem.asBytes(&extended)[0..],
        .qos => std.mem.asBytes(&qos)[0..],
    };
    const address = std.math.add(usize, output, index * bytes.len) catch return false;
    return writeGuest(pid, address, bytes);
}

fn finishWorkqueueChange(pid: linux.pid_t, args: [6]usize, flags: u32, event: DarwinEventQos, result: isize) isize {
    if (args[4] == 0 or (event.flags & 0x40 == 0 and (flags & 2 == 0 or result >= 0))) return result;
    var receipt = event;
    receipt.flags |= 0x4000; // EV_ERROR
    receipt.data = if (result < 0) @intCast(darwinErrno(linux.errno(@as(usize, @bitCast(result))))) else 0;
    return if (writeGuest(pid, args[3], std.mem.asBytes(&receipt))) 1 else syscallError(.FAULT);
}

fn readableBytes(process: linux.pid_t, thread: linux.pid_t, descriptor: linux.fd_t) isize {
    const opened = duplicateThreadDescriptor(process, thread, descriptor);
    if (linux.errno(opened) != .SUCCESS) return 0;
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    var bytes: i32 = 0;
    const result = linux.ioctl(fd, 0x541b, @intFromPtr(&bytes)); // FIONREAD
    return if (linux.errno(result) == .SUCCESS) @max(0, bytes) else 1;
}

fn writableSocketBytes(process: linux.pid_t, thread: linux.pid_t, descriptor: linux.fd_t) isize {
    const opened = duplicateThreadDescriptor(process, thread, descriptor);
    if (linux.errno(opened) != .SUCCESS) return 0;
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);

    var capacity: i32 = 0;
    var size: u32 = @sizeOf(i32);
    const queried = linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.SNDBUF, std.mem.asBytes(&capacity), &size);
    if (linux.errno(queried) != .SUCCESS or size != @sizeOf(i32) or capacity <= 0) return 0;
    var queued: i32 = 0;
    if (linux.errno(linux.ioctl(fd, linux.SIOCOUTQ, @intFromPtr(&queued))) != .SUCCESS) return 0;

    // Linux and Darwin account for send buffers differently. Use the Linux
    // buffer size and queued bytes to estimate the space reported by EVFILT_WRITE.
    return @max(0, @as(isize, capacity) - @max(0, queued));
}

fn closeEventDescriptor(task: *TraceState, fd: linux.fd_t) void {
    var closed_queue: ?u64 = null;
    if (task.event_queues.fetchRemove(fd)) |removed| {
        closed_queue = removed.value;
        var queues = task.event_queues.valueIterator();
        while (queues.next()) |queue| {
            if (queue.* == removed.value) {
                closed_queue = null;
                break;
            }
        }
    }
    const entries = &task.event_registrations;
    var index = entries.items.len;
    while (index != 0) {
        index -= 1;
        const entry = entries.items[index];
        if (entry.queue == closed_queue or entry.descriptor == fd) _ = entries.swapRemove(index);
    }
    const sources = &task.event_sources;
    index = sources.items.len;
    while (index != 0) {
        index -= 1;
        const source = sources.items[index];
        if (source.queue == closed_queue or (source.vnode != null and fd >= 0 and source.ident == @as(usize, @intCast(fd))))
            EventSource.remove(sources, index);
    }
}

test "closing a kqueue alias preserves registrations until the last close" {
    const allocator = std.testing.allocator;
    var task: TraceState = .{ .working_directory = try WorkingDirectory.init("/") };
    defer task.event_queues.deinit(allocator);
    defer task.event_registrations.deinit(allocator);

    try task.event_queues.put(allocator, 4, 0);
    try task.event_queues.put(allocator, 5, 0);
    try task.event_queues.put(allocator, 6, 1);
    try task.event_registrations.appendSlice(allocator, &.{
        .{ .queue = 0, .descriptor = 10 },
        .{ .queue = 1, .descriptor = 11 },
    });

    closeEventDescriptor(&task, 4);
    try std.testing.expect(EventRegistration.find(task.event_registrations.items, 0, 10) != null);
    closeEventDescriptor(&task, 5);
    try std.testing.expect(EventRegistration.find(task.event_registrations.items, 0, 10) == null);
    try std.testing.expect(EventRegistration.find(task.event_registrations.items, 1, 11) != null);
}

fn finishEvents(pid: linux.pid_t, process: linux.pid_t, scratch: usize, ready: usize, args: [6]usize, task: *TraceState, queue: u64, format: EventFormat) isize {
    const entries = task.event_registrations.items;
    const sources = &task.event_sources;
    var count: usize = 0;
    for (0..ready) |index| {
        var host: linux.epoll_event = undefined;
        if (!readGuest(pid, scratch + index * @sizeOf(linux.epoll_event), std.mem.asBytes(&host)))
            return syscallError(.FAULT);
        if (host.data.u64 & EventSource.tag != 0) {
            const descriptor: linux.fd_t = @bitCast(@as(u32, @truncate(host.data.u64)));
            for (sources.items, 0..) |*source, source_index| {
                if (source.queue != queue or source.descriptor != descriptor) continue;
                var event: DarwinEvent = .{
                    .ident = source.ident,
                    .filter = source.filter,
                    .flags = if (source.oneshot) 0x10 else 0,
                    .user_data = source.user_data,
                };
                var ext: [2]u64 = @splat(0);
                if (source.filter == EventSource.mach_filter) {
                    var count_pending: u64 = undefined;
                    _ = linux.read(descriptor, std.mem.asBytes(&count_pending), @sizeOf(u64));
                    const name: u32 = @intCast(source.ident);
                    const member = pendingMachMember(task, name, false) orelse break;
                    event.data = member;
                    if (source.mach_options & 2 != 0) {
                        const options = source.mach_options;
                        const result = receiveLocalMachMessage(pid, task, .{
                            .name = name,
                            .address = source.mach_buffer[0],
                            .size = @intCast(source.mach_buffer[1]),
                            .deadline = 0,
                            .trailer = mach.Trail.requested(options).?,
                            .large = options & 4 != 0,
                            .large_identity = options & 8 != 0,
                            .workqueue = true,
                        });
                        event.fflags = @intCast(result);
                        ext = source.mach_buffer;
                        if (result == 0) {
                            var size: [4]u8 = undefined;
                            if (!readGuest(pid, ext[0] + 4, &size)) return syscallError(.FAULT);
                            ext[1] = std.mem.readInt(u32, &size, .little);
                        }
                    }
                    if (source.clear) {
                        event.flags |= 0x20; // EV_CLEAR.
                    } else if (pendingMachMember(task, name, false) != null) {
                        _ = triggerEventSource(descriptor);
                    }
                } else if (source.process_generation != null) {
                    var counter: u64 = undefined;
                    if (linux.read(descriptor, std.mem.asBytes(&counter), @sizeOf(u64)) != @sizeOf(u64)) break;
                    event.fflags = source.pending_process_notes;
                    source.pending_process_notes = 0;
                    event.flags |= 0x20; // EV_CLEAR.
                    if (source.exit_status) |status| {
                        event.flags |= 0x8010; // EV_EOF | EV_ONESHOT.
                        source.oneshot = true;
                        if (source.report_exit_status) event.data = status;
                    }
                } else if (source.filter == -5) {
                    event.flags |= 0x8000; // EV_EOF.
                    event.fflags = EventSource.note_exit;
                    if (source.report_exit_status) {
                        event.data = source.exit_status orelse continue;
                        event.fflags |= EventSource.note_exit_status;
                    }
                } else if (source.vnode) |*watch| {
                    event.fflags = watch.read(descriptor);
                    if (event.fflags == 0) break;
                    if (source.clear) event.flags |= 0x20;
                } else if (source.filter == EventSource.user_filter) {
                    event.fflags = source.user_flags;
                    event.data = source.user_value;
                    if (source.clear) {
                        var counter: u64 = undefined;
                        if (linux.read(descriptor, std.mem.asBytes(&counter), @sizeOf(u64)) != @sizeOf(u64)) break;
                        event.flags |= 0x20;
                    }
                } else {
                    var occurrences: u64 = undefined;
                    if (linux.read(descriptor, std.mem.asBytes(&occurrences), @sizeOf(u64)) != @sizeOf(u64)) break;
                    event.data = @intCast(@min(occurrences, std.math.maxInt(isize)));
                    if (source.filter == EventSource.signal_filter) event.flags |= 0x20; // EV_CLEAR.
                }
                if (source.oneshot) EventSource.remove(sources, source_index);
                if (!writeEventWithExt(pid, args[3], count, &event, format, ext)) return syscallError(.FAULT);
                count += 1;
                break;
            }
            if (count == args[4]) return @intCast(count);
            continue;
        }
        const descriptor = host.data.fd;
        const entry = &entries[EventRegistration.find(entries, queue, descriptor) orelse continue];
        const hangup = host.events & linux.EPOLL.HUP != 0;
        const error_ready = host.events & linux.EPOLL.ERR != 0;
        const directions = [_]struct { filter: i16, mask: u32, user: ?EventRegistration.Direction }{
            .{ .filter = -1, .mask = linux.EPOLL.IN | linux.EPOLL.RDHUP, .user = entry.read },
            .{ .filter = -2, .mask = linux.EPOLL.OUT, .user = entry.write },
        };
        for (directions) |direction| {
            const registration = direction.user orelse continue;
            const eof = hangup or (direction.filter == -1 and host.events & linux.EPOLL.RDHUP != 0);
            if (!eof and !error_ready and host.events & direction.mask == 0) continue;
            const event: DarwinEvent = .{
                .ident = @intCast(descriptor),
                .filter = direction.filter,
                .flags = registration.flags | (if (eof or error_ready) @as(u16, 0x8000) else 0),
                .data = if (direction.filter == -1)
                    readableBytes(process, pid, descriptor)
                else if (!eof and !error_ready)
                    writableSocketBytes(process, pid, descriptor)
                else
                    0,
                .user_data = registration.user_data,
            };
            if (!writeEvent(pid, args[3], count, &event, format)) return syscallError(.FAULT);
            if (registration.flags & 0x10 != 0) {
                // EPOLLONESHOT disarms the Linux entry. Keep its descriptor
                // slot so a new EV_ADD can rearm it with EPOLL_CTL_MOD.
                if (direction.filter == -1) entry.read = null else entry.write = null;
            }
            count += 1;
            if (count == args[4]) return @intCast(count);
        }
    }
    return @intCast(count);
}

const LinuxPeerCredentials = extern struct {
    pid: linux.pid_t,
    uid: u32,
    gid: u32,
};

const DarwinPeerCredentials = extern struct {
    version: u32 = 0,
    uid: u32,
    group_count: u16 = 1,
    padding: u16 = 0,
    groups: [16]u32 = @splat(0),
};

fn finishPeerCredentials(pid: linux.pid_t, scratch: usize, args: [6]usize) isize {
    var peer: LinuxPeerCredentials = undefined;
    if (!readGuest(pid, scratch, std.mem.asBytes(&peer))) return syscallError(.FAULT);
    if (peer.uid == std.math.maxInt(u32)) return syscallError(.NOTCONN);
    var credentials: DarwinPeerCredentials = .{ .uid = peer.uid };
    credentials.groups[0] = peer.gid;
    const bytes = if (args[2] == 1) std.mem.asBytes(&credentials) else std.mem.asBytes(&peer.pid);
    var capacity: u32 = undefined;
    if (!readGuest(pid, args[4], std.mem.asBytes(&capacity))) return syscallError(.FAULT);
    const size: u32 = @intCast(@min(bytes.len, capacity));
    if (size != 0 and !writeGuest(pid, args[3], bytes[0..size])) return syscallError(.FAULT);
    return if (writeGuest(pid, args[4], std.mem.asBytes(&size))) 0 else syscallError(.FAULT);
}

const UnixBinding = struct {
    directory: linux.fd_t,
    alias: @FieldType(linux.sockaddr.un, "path"),
    address: [106]u8,
};

const darwin_af_inet6 = 30;

fn prepareSocketAddress(pid: linux.pid_t, root: linux.fd_t, cwd: []const u8, args: [6]usize, binding: bool, scratch: usize, state: *TraceState) isize {
    var input: [106]u8 = undefined; // Darwin sockaddr_un has two header bytes and a 104-byte path.
    const size: u32 = @truncate(args[2]);
    if (size <= 2 or size > input.len) return syscallError(.INVAL);
    if (!readGuest(pid, args[1], input[0..size])) return syscallError(.FAULT);
    if (input[1] == linux.AF.INET or input[1] == darwin_af_inet6) {
        const ipv4 = input[1] == linux.AF.INET;
        const length: u32 = if (ipv4) @sizeOf(linux.sockaddr.in) else @sizeOf(linux.sockaddr.in6);
        if (size != length) return syscallError(.INVAL);
        // The port, address, flow label and scope ID already share layouts.
        std.mem.writeInt(u16, input[0..2], if (ipv4) linux.AF.INET else linux.AF.INET6, .little);
        return if (writeGuest(pid, scratch, input[0..length])) length else syscallError(.FAULT);
    }
    if (input[1] != linux.AF.UNIX) return syscallError(.AFNOSUPPORT);
    const tail = input[2..size];
    const name = tail[0 .. std.mem.indexOfScalar(u8, tail, 0) orelse tail.len];
    if (name.len == 0) return syscallError(.INVAL);
    var buffer: [linux.PATH_MAX]u8 = undefined;
    @memcpy(buffer[0..name.len], name);
    buffer[name.len] = 0;
    const path = anchorGuestPath(buffer[0..name.len :0], cwd, &buffer) catch return syscallError(.NAMETOOLONG);
    const leaf = if (binding) std.Io.Dir.path.basename(path) else "";
    if (binding and (leaf.len == 0 or path[path.len - 1] == '/' or
        std.mem.eql(u8, leaf, ".") or std.mem.eql(u8, leaf, "..")))
        return syscallError(.INVAL);
    const how: filesystem.OpenHow = .init(.{ .PATH = true, .CLOEXEC = true });
    const opened = if (binding) openParent(root, path) else how.open(root, path.ptr);
    if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
    const fd: linux.fd_t = @intCast(opened);
    var success = false;
    defer if (!success) {
        _ = linux.close(fd);
    };
    var address: linux.sockaddr.un = .{ .path = @splat(0) };
    const translated = std.fmt.bufPrintSentinel(&address.path, "/proc/{d}/fd/{d}{s}{s}", .{
        linux.getpid(), fd, if (binding) "/" else "", leaf,
    }, 0) catch return syscallError(.NAMETOOLONG);
    const length = @offsetOf(linux.sockaddr.un, "path") + translated.len + 1;
    if (!writeGuest(pid, scratch, std.mem.asBytes(&address)[0..length])) return syscallError(.FAULT);
    state.socket_path_fd = fd;
    if (!binding) {
        var runtime_path: [96]u8 = undefined;
        const runtime = std.fmt.bufPrint(&runtime_path, "{s}/{d}/", .{ overlay.guest_runtime_parent, linux.geteuid() }) catch unreachable;
        const relative_path = if (path.len != 0 and path[0] == '/') path[1..] else path;
        const socket_name = if (std.mem.startsWith(u8, relative_path, runtime[1..])) relative_path[runtime.len - 1 ..] else "";
        const wayland_number = if (std.mem.startsWith(u8, socket_name, "wayland-"))
            std.fmt.parseInt(u8, socket_name["wayland-".len..], 10) catch null
        else
            null;
        state.connecting_session_socket = std.mem.eql(u8, socket_name, overlay.guest_wayland_name) or
            (if (wayland_number) |index| index < 32 else false) or
            std.mem.eql(u8, relative_path, "var/run/mDNSResponder") or
            std.mem.eql(u8, relative_path, "private/var/run/mDNSResponder") or
            std.mem.eql(u8, relative_path, "var/tmp/launchd/sock");
    }
    if (binding) {
        input[0] = @intCast(size);
        state.pending_socket_bind = .{ .directory = fd, .alias = address.path, .address = @splat(0) };
        @memcpy(state.pending_socket_bind.?.address[0..size], input[0..size]);
    }
    success = true;
    return @intCast(length);
}

const socket_address_length_offset = @sizeOf(linux.sockaddr.un);

const InetDatagram = struct { address: usize, size: usize, flags: u32 };

fn filteredInetSocket(pid: linux.pid_t, group: linux.pid_t, guest_fd: linux.fd_t, address: usize, size: u32, binding: bool, datagram: ?InetDatagram, policy: sandbox_profile.Profile) ?isize {
    var bytes: [106]u8 align(@alignOf(linux.sockaddr.in6)) = undefined;
    if (size <= 2 or size > bytes.len) return syscallError(.INVAL);
    if (!readGuest(pid, address, bytes[0..size])) return syscallError(.FAULT);
    if (bytes[1] == linux.AF.UNIX) return null;
    const ipv4 = bytes[1] == linux.AF.INET;
    if (!ipv4 and bytes[1] != darwin_af_inet6) return syscallError(.AFNOSUPPORT);
    const expected_size: u32 = if (ipv4) @sizeOf(linux.sockaddr.in) else @sizeOf(linux.sockaddr.in6);
    if (size != expected_size) return syscallError(.INVAL);
    const loopback = if (ipv4) bytes[4] == 127 else blk: {
        const ip = bytes[8..24];
        const local = std.mem.eql(u8, ip, &.{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 });
        const mapped = std.mem.eql(u8, ip[0..12], &.{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255 });
        break :blk local or (mapped and ip[12] == 127);
    };
    const duplicated = duplicateThreadDescriptor(group, pid, guest_fd);
    if (linux.errno(duplicated) != .SUCCESS) return @bitCast(duplicated);
    const fd: linux.fd_t = @intCast(duplicated);
    defer _ = linux.close(fd);
    var protocol: u32 = undefined;
    var protocol_size: linux.socklen_t = @sizeOf(u32);
    const queried = linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.PROTOCOL, std.mem.asBytes(&protocol), &protocol_size);
    if (linux.errno(queried) != .SUCCESS) return @bitCast(queried);
    if (protocol_size != @sizeOf(u32) or (protocol != 6 and protocol != 17)) return syscallError(.OPNOTSUPP);
    const operation = if (binding) sandbox_profile.network_inbound else sandbox_profile.network_outbound;
    if (!(policy.permits(operation, .{ .ip = .{ .protocol = @intCast(protocol), .loopback = loopback } }) catch false))
        return syscallError(.PERM);
    std.mem.writeInt(u16, bytes[0..2], if (ipv4) linux.AF.INET else linux.AF.INET6, .little);
    if (datagram) |send| {
        if (protocol != 17) return syscallError(.OPNOTSUPP);
        if (send.size > std.math.maxInt(u16)) return syscallError(.MSGSIZE);
        const flags = send.flags | linux.MSG.DONTWAIT;
        const destination: *const linux.sockaddr = @ptrCast(&bytes);
        if (send.size == 0) return @bitCast(linux.sendto(fd, &bytes, 0, flags, destination, size));
        const allocator = std.heap.page_allocator;
        const payload = allocator.alloc(u8, send.size) catch return syscallError(.NOMEM);
        defer allocator.free(payload);
        if (!readGuest(pid, send.address, payload)) return syscallError(.FAULT);
        return @bitCast(linux.sendto(fd, payload.ptr, payload.len, flags, destination, size));
    }
    if (binding) {
        const caller = guest_process.bindCredentials(pid) orelse return syscallError(.PERM);
        const tracer = guest_process.bindCredentials(linux.getpid()) orelse return syscallError(.PERM);
        if (caller.effective_capabilities != tracer.effective_capabilities) return syscallError(.PERM);
        return @bitCast(linux.bind(fd, @ptrCast(&bytes), size));
    }
    const flags = linux.fcntl(fd, linux.F.GETFL, 0);
    if (linux.errno(flags) != .SUCCESS) return @bitCast(flags);
    const nonblocking: u32 = @bitCast(linux.O{ .NONBLOCK = true });
    if (protocol == 6 and flags & nonblocking == 0) return syscallError(.OPNOTSUPP);
    return @bitCast(linux.connect(fd, @ptrCast(&bytes), size));
}

fn bindPinnedUnixSocket(pid: linux.pid_t, group: linux.pid_t, guest_fd: linux.fd_t, binding: *UnixBinding) ?isize {
    const credentials = guest_process.bindCredentials(pid) orelse return null;
    const duplicated = duplicateThreadDescriptor(group, pid, guest_fd);
    if (linux.errno(duplicated) != .SUCCESS) return null;
    const fd: linux.fd_t = @intCast(duplicated);
    defer _ = linux.close(fd);

    // Bind through the pinned parent in a child with the guest's creation
    // mask and effective capabilities. Its descriptor path is locally valid.
    var address: linux.sockaddr.un = .{ .path = @splat(0) };
    const leaf = std.Io.Dir.path.basename(std.mem.sliceTo(&binding.alias, 0));
    const path = std.fmt.bufPrintSentinel(&address.path, "/proc/self/fd/{d}/{s}", .{ binding.directory, leaf }, 0) catch return null;
    const length: linux.socklen_t = @intCast(@offsetOf(linux.sockaddr.un, "path") + path.len + 1);
    var pipe: [2]linux.fd_t = undefined;
    if (linux.errno(linux.pipe2(&pipe, .{ .CLOEXEC = true })) != .SUCCESS) return null;
    const child = linux.fork();
    if (child == 0) {
        _ = linux.close(pipe[0]);
        const header: extern struct { version: u32, pid: i32 } = .{ .version = 0x20080522, .pid = 0 };
        var capabilities: [2]linux.cap_user_data_t = undefined;
        if (linux.errno(linux.syscall2(.capget, @intFromPtr(&header), @intFromPtr(&capabilities))) != .SUCCESS) linux.exit(1);
        capabilities[0].effective = @truncate(credentials.effective_capabilities);
        capabilities[1].effective = @truncate(credentials.effective_capabilities >> 32);
        if (linux.errno(linux.syscall2(.capset, @intFromPtr(&header), @intFromPtr(&capabilities))) != .SUCCESS) linux.exit(1);
        _ = linux.syscall1(.umask, credentials.umask);
        const result = linux.bind(fd, @ptrCast(&address), length);
        const bytes = std.mem.asBytes(&result);
        while (true) {
            const count = linux.write(pipe[1], bytes.ptr, bytes.len);
            if (linux.errno(count) != .INTR) linux.exit(@intFromBool(count != bytes.len));
        }
    }
    _ = linux.close(pipe[1]);
    defer _ = linux.close(pipe[0]);
    if (linux.errno(child) != .SUCCESS) return null;
    var result: usize = undefined;
    const bytes = std.mem.asBytes(&result);
    var count: usize = undefined;
    while (true) {
        count = linux.read(pipe[0], bytes.ptr, bytes.len);
        if (linux.errno(count) != .INTR) break;
    }
    const status = wait(@intCast(child)) catch return syscallError(.IO);
    if (status != 0 or count != bytes.len) return syscallError(.IO);
    if (result == 0) binding.alias = address.path;
    return @bitCast(result);
}

fn socketCookie(fd: linux.fd_t) ?u64 {
    var cookie: u64 = undefined;
    var size: linux.socklen_t = @sizeOf(u64);
    const result = linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.COOKIE, std.mem.asBytes(&cookie), &size);
    return if (linux.errno(result) == .SUCCESS and size == @sizeOf(u64)) cookie else null;
}

fn connectPinnedUnixSocket(pid: linux.pid_t, group: linux.pid_t, guest_fd: linux.fd_t, target: linux.fd_t, session_socket: bool, authorized: ?*?u64) ?isize {
    const duplicated = duplicateThreadDescriptor(group, pid, guest_fd);
    if (linux.errno(duplicated) != .SUCCESS) return null;
    const fd: linux.fd_t = @intCast(duplicated);
    defer _ = linux.close(fd);
    var kind: u32 = undefined;
    var size: linux.socklen_t = @sizeOf(@TypeOf(kind));
    if (linux.errno(linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.TYPE, std.mem.asBytes(&kind), &size)) != .SUCCESS or
        size != @sizeOf(@TypeOf(kind)) or (kind != linux.SOCK.DGRAM and !(session_socket and kind == linux.SOCK.STREAM)))
        return null;
    const flags = linux.fcntl(fd, linux.F.GETFL, 0);
    if (linux.errno(flags) != .SUCCESS) return null;
    const nonblocking: u32 = @bitCast(linux.O{ .NONBLOCK = true });
    const restore_flags = kind == linux.SOCK.STREAM and flags & nonblocking == 0;
    if (restore_flags and linux.errno(linux.fcntl(fd, linux.F.SETFL, flags | nonblocking)) != .SUCCESS) return null;
    defer if (restore_flags) {
        _ = linux.fcntl(fd, linux.F.SETFL, flags);
    };
    var address: linux.sockaddr.un = .{ .path = @splat(0) };
    const path = std.fmt.bufPrintSentinel(&address.path, "/proc/self/fd/{d}", .{target}, 0) catch unreachable;
    const length: linux.socklen_t = @intCast(@offsetOf(linux.sockaddr.un, "path") + path.len + 1);
    const result = linux.connect(fd, @ptrCast(&address), length);
    if (result == 0 and kind == linux.SOCK.STREAM) {
        if (authorized) |cookie| cookie.* = socketCookie(fd);
    }
    return @bitCast(result);
}

fn prepareSocketAddressOutput(pid: linux.pid_t, scratch: usize, address: usize, length: usize) bool {
    var capacity: u32 = undefined;
    if (!readGuest(pid, length, std.mem.asBytes(&capacity)) or
        !writeGuest(pid, length, std.mem.asBytes(&capacity))) return false;
    if (!socketAddressWritable(pid, address, capacity)) return false;
    const host_capacity: u32 = socket_address_length_offset;
    return writeGuest(pid, scratch + socket_address_length_offset, std.mem.asBytes(&host_capacity));
}

fn socketAddressWritable(pid: linux.pid_t, address: usize, capacity: u32) bool {
    var bytes: [106]u8 = undefined;
    const count = @min(capacity, bytes.len);
    return count == 0 or (readGuest(pid, address, bytes[0..count]) and writeGuest(pid, address, bytes[0..count]));
}

fn finishSocketAddress(pid: linux.pid_t, scratch: usize, output: usize, output_length: usize, bindings: []const UnixBinding) bool {
    var host_len: u32 = undefined;
    var capacity: u32 = undefined;
    const length_address = scratch + socket_address_length_offset;
    if (!readGuest(pid, length_address, std.mem.asBytes(&host_len)) or
        !readGuest(pid, output_length, std.mem.asBytes(&capacity))) return false;
    const length = copySocketAddress(pid, scratch, host_len, output, capacity, bindings) orelse return false;
    return writeGuest(pid, output_length, std.mem.asBytes(&length));
}

fn copySocketAddress(pid: linux.pid_t, scratch: usize, host_len: u32, output: usize, capacity: u32, bindings: []const UnixBinding) ?u32 {
    if (host_len == 0) return 0;
    var host: linux.sockaddr.un = std.mem.zeroes(linux.sockaddr.un);
    if (!readGuest(pid, scratch, std.mem.asBytes(&host)[0..@min(host_len, @sizeOf(linux.sockaddr.un))])) return null;
    // An unnamed address is a sockaddr in Darwin, including for socketpairs.
    var unnamed: [16]u8 = @splat(0);
    unnamed[0] = unnamed.len;
    unnamed[1] = @truncate(host.family);
    const host_path = std.mem.sliceTo(&host.path, 0);
    const address: []const u8 = switch (host.family) {
        linux.AF.INET, linux.AF.INET6 => blk: {
            const ipv4 = host.family == linux.AF.INET;
            const length: u32 = if (ipv4) @sizeOf(linux.sockaddr.in) else @sizeOf(linux.sockaddr.in6);
            if (host_len != length) return null;
            const bytes = std.mem.asBytes(&host)[0..length];
            bytes[0] = @intCast(length);
            bytes[1] = if (ipv4) linux.AF.INET else darwin_af_inet6;
            break :blk bytes;
        },
        else => for (bindings) |binding| {
            if (std.mem.eql(u8, host_path, std.mem.sliceTo(&binding.alias, 0)))
                break binding.address[0..binding.address[0]];
        } else &unnamed,
    };
    const length: u32 = @intCast(address.len);
    const count = @min(capacity, length);
    return if (count == 0 or writeGuest(pid, output, address[0..count])) length else null;
}

const DarwinSocketMessage = extern struct {
    name: usize,
    name_len: u32,
    vectors: usize,
    vector_count: i32,
    control: usize,
    control_len: u32,
    flags: u32,
};

const darwin_control_header = 12;
const linux_control_header = 16;
const max_socket_rights = 253;
const socket_control_offset = @sizeOf(linux.msghdr);
const socket_message_address_offset = socket_control_offset + linux_control_header + max_socket_rights * 4;

fn readSocketRights(pid: linux.pid_t, message: DarwinSocketMessage, descriptors: *[max_socket_rights]linux.fd_t) error{ Fault, Invalid, Unsupported }![]linux.fd_t {
    const length = message.control_len;
    if (length == 0) return descriptors[0..0];
    if (length < darwin_control_header + 4 or length > darwin_control_header + max_socket_rights * 4 or length % 4 != 0) return error.Invalid;
    var header: [darwin_control_header]u8 = undefined;
    if (!readGuest(pid, message.control, &header)) return error.Fault;
    if (std.mem.readInt(u32, header[0..4], .little) != length) return error.Invalid;
    if (std.mem.readInt(u32, header[4..8], .little) != 0xffff or std.mem.readInt(u32, header[8..12], .little) != 1) return error.Unsupported;
    const data = std.math.add(usize, message.control, darwin_control_header) catch return error.Fault;
    const rights = descriptors[0 .. (length - darwin_control_header) / 4];
    if (!readGuest(pid, data, std.mem.sliceAsBytes(rights))) return error.Fault;
    return rights;
}

fn sendAuthorizedUnixMessage(pid: linux.pid_t, group: linux.pid_t, root: linux.fd_t, guest_fd: linux.fd_t, flags: u32, message: DarwinSocketMessage, task: *const TraceState) isize {
    // Keep the header and ancillary data in the tracer. A guest thread
    // cannot substitute a destination or descriptor after validation.
    if (message.name != 0 or message.name_len != 0) return syscallError(.PERM);
    const opened = duplicateThreadDescriptor(group, pid, guest_fd);
    if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    const cookie = socketCookie(fd) orelse return syscallError(.PERM);
    if (!task.authorized_unix_streams.contains(cookie)) return syscallError(.PERM);

    var vectors: [64]std.posix.iovec = undefined;
    if (message.vector_count < 0 or message.vector_count > vectors.len) return syscallError(.MSGSIZE);
    const input = vectors[0..@intCast(message.vector_count)];
    if (input.len != 0 and !readGuest(pid, message.vectors, std.mem.sliceAsBytes(input))) return syscallError(.FAULT);
    var length: usize = 0;
    for (input) |vector| {
        if (vector.len > 65536 - length) return syscallError(.MSGSIZE);
        length += vector.len;
    }
    const allocator = std.heap.page_allocator;
    const payload = allocator.alloc(u8, length) catch return syscallError(.NOMEM);
    defer allocator.free(payload);
    var end: usize = 0;
    for (input) |vector| {
        if (vector.len != 0 and !readGuest(pid, @intFromPtr(vector.base), payload[end..][0..vector.len])) return syscallError(.FAULT);
        end += vector.len;
    }
    var guest_rights: [max_socket_rights]linux.fd_t = undefined;
    const rights = readSocketRights(pid, message, &guest_rights) catch |err| return syscallError(switch (err) {
        error.Fault => .FAULT,
        error.Invalid => .INVAL,
        error.Unsupported => .OPNOTSUPP,
    });
    var control: [linux_control_header + max_socket_rights * 4]u8 align(8) = @splat(0);
    var host_rights: [max_socket_rights]linux.fd_t = undefined;
    var count: usize = 0;
    defer for (host_rights[0..count]) |right| {
        _ = linux.close(right);
    };
    for (rights) |right| {
        if (right < 0 or right == root) return syscallError(.BADF);
        const duplicate = duplicateThreadDescriptor(group, pid, right);
        if (linux.errno(duplicate) != .SUCCESS) return @bitCast(duplicate);
        host_rights[count] = @intCast(duplicate);
        count += 1;
    }
    const control_len = if (count == 0) 0 else linux_control_header + count * 4;
    if (control_len != 0) {
        std.mem.writeInt(u64, control[0..8], control_len, .little);
        std.mem.writeInt(u32, control[8..12], linux.SOL.SOCKET, .little);
        std.mem.writeInt(u32, control[12..16], 1, .little); // SCM_RIGHTS
        @memcpy(control[linux_control_header..control_len], std.mem.sliceAsBytes(host_rights[0..count]));
    }
    const vector: std.posix.iovec_const = .{ .base = payload.ptr, .len = payload.len };
    var header = std.mem.zeroes(linux.msghdr_const);
    header.iov = @ptrCast(&vector);
    header.iovlen = 1;
    header.control = &control;
    header.controllen = control_len;
    return @bitCast(linux.sendmsg(fd, &header, flags | linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL));
}

fn prepareSocketControl(pid: linux.pid_t, root: linux.fd_t, scratch: usize, message: DarwinSocketMessage, sending: bool) error{ Fault, Invalid, Unsupported, BadDescriptor }!usize {
    if (message.control_len == 0) return 0;
    var control: [linux_control_header + max_socket_rights * 4]u8 = @splat(0);
    if (!sending) {
        if (message.control_len < darwin_control_header + 4) return 0;
        const length = @min(message.control_len, darwin_control_header + max_socket_rights * 4);
        if (!readGuest(pid, message.control, control[0..length]) or !writeGuest(pid, message.control, control[0..length])) return error.Fault;
        return linux_control_header + (length - darwin_control_header) / 4 * 4;
    }
    var guest_rights: [max_socket_rights]linux.fd_t = undefined;
    const rights = try readSocketRights(pid, message, &guest_rights);
    for (rights) |right| if (right == root) return error.BadDescriptor;
    const descriptors = std.mem.sliceAsBytes(rights);
    const linux_length = linux_control_header + descriptors.len;
    @memcpy(control[linux_control_header..linux_length], descriptors);
    std.mem.writeInt(u64, control[0..8], linux_length, .little);
    std.mem.writeInt(u32, control[8..12], 1, .little); // Linux SOL_SOCKET
    std.mem.writeInt(u32, control[12..16], 1, .little); // SCM_RIGHTS
    if (!writeGuest(pid, scratch + socket_control_offset, control[0..linux_length])) return error.Fault;
    return linux_length;
}

fn socketFlags(flags: u32, sending: bool) ?u32 {
    const supported: u32 = if (sending) 0x8008d else 0xc3;
    if (flags & ~supported != 0) return null;
    return flags & 7 |
        (if (flags & 0x8 != 0) @as(u32, linux.MSG.EOR) else 0) |
        (if (flags & 0x40 != 0) @as(u32, linux.MSG.WAITALL) else 0) |
        (if (flags & 0x80 != 0) @as(u32, linux.MSG.DONTWAIT) else 0) |
        (if (flags & 0x80000 != 0) @as(u32, linux.MSG.NOSIGNAL) else 0);
}

fn finishSocketMessage(pid: linux.pid_t, scratch: usize, output: usize, message: DarwinSocketMessage, bindings: []const UnixBinding) bool {
    var flags: u32 = undefined;
    if (!readGuest(pid, scratch + @offsetOf(linux.msghdr, "flags"), std.mem.asBytes(&flags))) return false;
    const translated = flags & linux.MSG.OOB |
        (if (flags & linux.MSG.EOR != 0) @as(u32, 0x8) else 0) |
        (if (flags & linux.MSG.TRUNC != 0) @as(u32, 0x10) else 0) |
        (if (flags & linux.MSG.CTRUNC != 0) @as(u32, 0x20) else 0);
    var length: usize = 0;
    if (!readGuest(pid, scratch + @offsetOf(linux.msghdr, "controllen"), std.mem.asBytes(&length))) return false;
    var output_fields = [2]u32{ 0, translated };
    if (length >= linux_control_header) {
        var control: [linux_control_header + max_socket_rights * 4]u8 = undefined;
        if (length > control.len or !readGuest(pid, scratch + socket_control_offset, control[0..length])) return false;
        const used = std.mem.readInt(u64, control[0..8], .little);
        if (used < linux_control_header or used > length) return false;
        if (std.mem.readInt(u32, control[8..12], .little) == 1 and std.mem.readInt(u32, control[12..16], .little) == 1) {
            const darwin_length = used - linux_control_header + darwin_control_header;
            std.mem.copyForwards(u8, control[darwin_control_header..darwin_length], control[linux_control_header..used]);
            std.mem.writeInt(u32, control[0..4], @intCast(darwin_length), .little);
            std.mem.writeInt(u32, control[4..8], 0xffff, .little);
            std.mem.writeInt(u32, control[8..12], 1, .little);
            if (darwin_length > message.control_len or !writeGuest(pid, message.control, control[0..darwin_length])) return false;
            output_fields[0] = @intCast(darwin_length);
        } else {
            output_fields[1] |= 0x20; // Darwin MSG_CTRUNC
        }
    }
    const address = std.math.add(usize, output, @offsetOf(DarwinSocketMessage, "control_len")) catch return false;
    if (!writeGuest(pid, address, std.mem.asBytes(&output_fields))) return false;
    if (message.name != 0) {
        var host_len: u32 = undefined;
        if (!readGuest(pid, scratch + @offsetOf(linux.msghdr, "namelen"), std.mem.asBytes(&host_len))) return false;
        const name_len = if (message.name_len != 0)
            copySocketAddress(pid, scratch + socket_message_address_offset, host_len, message.name, message.name_len, bindings) orelse return false
        else
            0;
        const name_length_address = std.math.add(usize, output, @offsetOf(DarwinSocketMessage, "name_len")) catch return false;
        if (!writeGuest(pid, name_length_address, std.mem.asBytes(&name_len))) return false;
    }
    return true;
}

fn darwinFileFlags(result: isize) isize {
    const flags: linux.O = @bitCast(@as(u32, @intCast(result)));
    return @as(isize, @backingInt(flags.ACCMODE)) |
        (if (flags.NONBLOCK) @as(isize, 0x4) else 0) |
        (if (flags.APPEND) @as(isize, 0x8) else 0) |
        (if (flags.ASYNC) @as(isize, 0x40) else 0) |
        (if (flags.SYNC) @as(isize, 0x80) else if (flags.DSYNC) @as(isize, 0x400000) else 0) |
        (if (flags.NOFOLLOW) @as(isize, 0x100) else 0) |
        (if (flags.DIRECTORY) @as(isize, 0x100000) else 0);
}

const poll_common = 0xff;
const darwin_poll_wrband = 0x100;
const linux_poll_wrband = 0x200;
const select_set_capacity = 1024 / 8;
const select_timeout_offset = 3 * select_set_capacity;

fn selectSetBytes(nfds: usize) usize {
    return std.mem.alignForward(usize, nfds, 32) / 8;
}

fn prepareSelect(pid: linux.pid_t, root: linux.fd_t, scratch: usize, args: [6]usize, precise: bool, host: *[6]usize) isize {
    const nfds: i32 = @bitCast(@as(u32, @truncate(args[0])));
    if (nfds < 0 or nfds > select_set_capacity * 8) return syscallError(.INVAL);
    host.* = .{ @intCast(nfds), 0, 0, 0, 0, 0 };
    const bytes = selectSetBytes(@intCast(nfds));
    for (1..4) |index| {
        if (args[index] == 0 or bytes == 0) continue;
        var bits: [select_set_capacity]u8 = @splat(0);
        if (!readGuest(pid, args[index], bits[0..bytes])) return syscallError(.FAULT);
        if (root >= 0 and root < nfds) {
            const fd: usize = @intCast(root);
            if (bits[fd / 8] & (@as(u8, 1) << @intCast(fd % 8)) != 0) return syscallError(.BADF);
        }
        const address = scratch + (index - 1) * select_set_capacity;
        // Linux rounds its copy to a 64-bit word. The upper bytes start zero.
        if (!writeGuest(pid, address, bits[0..std.mem.alignForward(usize, bytes, 8)])) return syscallError(.FAULT);
        host[index] = address;
    }
    if (args[4] != 0) {
        var duration: linux.kernel_timespec = undefined;
        if (precise) {
            if (!readGuest(pid, args[4], std.mem.asBytes(&duration))) return syscallError(.FAULT);
        } else {
            var incoming: DarwinTimeval = undefined;
            if (!readGuest(pid, args[4], std.mem.asBytes(&incoming))) return syscallError(.FAULT);
            duration = .{ .sec = incoming.sec, .nsec = @as(i64, incoming.usec) * std.time.ns_per_us };
        }
        if (duration.sec < 0 or duration.nsec < 0 or duration.nsec >= std.time.ns_per_s) return syscallError(.INVAL);
        host[4] = scratch + select_timeout_offset;
        if (!writeGuest(pid, host[4], std.mem.asBytes(&duration))) return syscallError(.FAULT);
    }
    return 0;
}

fn finishSelect(pid: linux.pid_t, scratch: usize, args: [6]usize) bool {
    const bytes = selectSetBytes(@as(u32, @truncate(args[0])));
    if (bytes == 0) return true;
    var bits: [select_set_capacity]u8 = undefined;
    for (1..4) |index| {
        if (args[index] == 0) continue;
        const address = scratch + (index - 1) * select_set_capacity;
        if (!readGuest(pid, address, bits[0..bytes]) or !writeGuest(pid, args[index], bits[0..bytes])) return false;
    }
    return true;
}

fn preparePoll(pid: linux.pid_t, root: linux.fd_t, scratch: usize, capacity: usize, args: [6]usize) error{ Fault, Invalid, OutOfMemory }![6]usize {
    const count: u32 = @truncate(args[1]);
    const timeout: i32 = @bitCast(@as(u32, @truncate(args[2])));
    if (timeout < -1 or count > (capacity - @sizeOf(linux.kernel_timespec)) / @sizeOf(linux.pollfd)) return error.Invalid;
    const timeout_address = scratch + capacity - @sizeOf(linux.kernel_timespec);
    if (timeout >= 0) {
        const duration: linux.kernel_timespec = .{
            .sec = @divTrunc(timeout, 1000),
            .nsec = @mod(timeout, 1000) * std.time.ns_per_ms,
        };
        if (!writeGuest(pid, timeout_address, std.mem.asBytes(&duration))) return error.Fault;
    }
    if (count != 0) {
        const entries = try std.heap.page_allocator.alloc(linux.pollfd, count);
        defer std.heap.page_allocator.free(entries);
        const bytes = std.mem.sliceAsBytes(entries);
        if (!readGuest(pid, args[0], bytes)) return error.Fault;
        for (entries) |*entry| {
            if (entry.fd == root) entry.fd = std.math.maxInt(linux.fd_t);
            entry.events = (entry.events & poll_common) |
                (if (entry.events & darwin_poll_wrband != 0) @as(i16, linux_poll_wrband) else 0);
        }
        if (!writeGuest(pid, scratch, bytes)) return error.Fault;
    }
    return .{ scratch, count, if (timeout >= 0) timeout_address else 0, 0, 0, 0 };
}

fn finishPoll(pid: linux.pid_t, scratch: usize, output: usize, count: u32) bool {
    for (0..count) |index| {
        const offset = index * @sizeOf(linux.pollfd) + @offsetOf(linux.pollfd, "revents");
        var events: i16 = undefined;
        if (!readGuest(pid, scratch + offset, std.mem.asBytes(&events))) return false;
        events = (events & poll_common) |
            (if (events & linux_poll_wrband != 0) @as(i16, darwin_poll_wrband) else 0);
        const address = std.math.add(usize, output, offset) catch return false;
        if (!writeGuest(pid, address, std.mem.asBytes(&events))) return false;
    }
    return true;
}

const GuestSignalStack = extern struct {
    const on_stack = 1;
    const disabled = 4;

    base: usize = 0,
    size: usize = 0,
    flags: u32 = disabled,
    padding: u32 = 0,

    fn contains(self: GuestSignalStack, sp: usize) bool {
        return self.flags != disabled and sp >= self.base and sp - self.base < self.size;
    }

    fn configure(self: *GuestSignalStack, pid: linux.pid_t, sp: usize, input: usize, output: usize) isize {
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

const GuestSignalAction = extern struct {
    const siginfo = 0x40;

    handler: usize = 0,
    mask: u32 = 0,
    flags: u32 = 0,
};

fn guestSignalAction(pid: linux.pid_t, kind: GuestSignal, action: *GuestSignalAction, input: usize, output: usize) isize {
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

const GuestSignalFrame = struct {
    regs: Registers,
    floating_point: [floating_point_capacity]u8 align(64),
    floating_point_len: usize,
    mask: linux.sigset_t,
    event_batch: ?EventBatch = null,

    fn capture(pid: linux.pid_t, signal: GuestSignal, action: GuestSignalAction, suspend_mask: ?linux.sigset_t) !GuestSignalFrame {
        var frame: GuestSignalFrame = undefined;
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

    fn restore(frame: *GuestSignalFrame, pid: linux.pid_t) !void {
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
        .user1,
        .user2,
        .virtual_alarm,
        => true,
        else => supportsFaultSiginfo(kind),
    };
}

const DarwinFaultInfo = extern struct {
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
    fn place(pid: linux.pid_t, kind: GuestSignal, stack: GuestSignalStack, frame: *const GuestSignalFrame, handler: *Registers) !void {
        const info = try DarwinFaultInfo.read(pid, kind);
        const machine = DarwinFaultMachineContext.init(frame, info.address);
        const machine_address = try push(pid, handler, std.mem.asBytes(&machine));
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
fn prepareSignalHandler(pid: linux.pid_t, kind: GuestSignal, stack: GuestSignalStack, frame: *const GuestSignalFrame, handler: *Registers, siginfo: bool, restorer: usize) !void {
    if (siginfo) try DarwinFaultContext.place(pid, kind, stack, frame, handler);
    if (arm) return;
    const return_address = std.math.sub(usize, handler.rsp, @sizeOf(usize)) catch return error.GuestSignalStackUnavailable;
    if (!writeGuest(pid, return_address, std.mem.asBytes(&restorer))) return error.GuestSignalStackUnavailable;
    handler.rsp = return_address;
}

/// The restorer traps after the x86_64 int3, but at the AArch64 brk.
fn returnsFromSignalHandler(regs: Registers, restorer: usize) bool {
    return if (arm) regs.pc == restorer else regs.rip == restorer + 1;
}

fn instructionPointer(regs: Registers) usize {
    return if (arm) regs.pc else regs.rip;
}

fn stackPointer(regs: Registers) usize {
    return if (arm) regs.sp else regs.rsp;
}

fn setStackPointer(regs: *Registers, value: usize) void {
    if (arm) regs.sp = value else regs.rsp = value;
}

fn resumeWorkqueueWorker(pid: linux.pid_t, state: *TraceState, event: ?DarwinEventQos, workloop_id: ?u64) !void {
    var regs: Registers = undefined;
    try readRegisters(pid, &regs);
    var launch = state.workqueue_worker.?;
    launch.worker_flags.? |= 0x20000; // WQ_FLAG_THREAD_REUSE
    launch.args[1] = std.math.maxInt(usize); // WORKQ_EXIT_THREAD_NKEVENT
    if (event) |item| {
        if (!writeGuest(pid, launch.args[4], std.mem.asBytes(&item))) return error.GuestThreadStorageUnavailable;
        launch.args[1] = 1;
        if (item.filter == -8 and item.ext[0] != 0) launch.args[2] = @intCast(item.ext[0]);
    }
    if (workloop_id) |id| {
        const id_address = launch.args[4] - @sizeOf(u64);
        if (!writeGuest(pid, id_address, std.mem.asBytes(&id))) return error.GuestThreadStorageUnavailable;
        launch.args[2] = std.mem.alignBackward(usize, id_address, 16);
        const priority: u32 = @bitCast(event.?.qos);
        const qos_bits = (priority & 0x003fff00) >> 8;
        const qos = if (@popCount(qos_bits) == 1 and qos_bits <= 32) @ctz(qos_bits) + 1 else 4;
        launch.worker_flags.? = 0x664000 | @as(usize, qos); // WORKLOOP, REUSE, NEWSPI, TSD_BASE_SET, QoS
    }
    setPthreadEntry(&regs, state.thread_port_name, launch);
    try writeRegisters(pid, &regs);
    state.pending = false;
    state.workqueue_parked = false;
    state.workqueue_retiring = event == null;
    state.bound_workloop = workloop_id;
    try request(ptrace.SYSCALL, pid, 0, 0);
}

fn supportsMachReceiveEvent(flags: u32) bool {
    return flags & 0xe == 0xe and flags & ~@as(u32, 0x0f00081e) == 0 and mach.Trail.requested(flags) != null;
}

fn takeWorkqueueMachEvent(pid: linux.pid_t, task: *TraceState, event_address: usize) ?DarwinEventQos {
    for (task.workqueue.mach_events.items) |*slot| {
        const source = if (slot.*) |*entry| entry else continue;
        if (!source.enabled) continue;
        if (!task.local_ports.contains(@intCast(source.event.ident))) {
            slot.* = null;
            continue;
        }
        const event = receiveWorkqueueMachEvent(pid, task, event_address, source.event) orelse continue;
        if (event.flags & 0x80 != 0) source.enabled = false;
        return event;
    }
    return null;
}

fn receiveWorkqueueMachEvent(pid: linux.pid_t, task: *TraceState, event_address: usize, source: DarwinEventQos) ?DarwinEventQos {
    const capacity = 32 * 1024;
    return receiveWorkqueueMachEventInto(pid, task, event_address - capacity, capacity, source);
}

fn receiveWorkqueueMachEventInto(pid: linux.pid_t, task: *TraceState, message_address: usize, capacity: u32, source: DarwinEventQos) ?DarwinEventQos {
    var event = source;
    const result = receiveLocalMachMessage(pid, task, .{
        .name = @intCast(event.ident),
        .address = message_address,
        .size = capacity,
        .deadline = 0,
        .trailer = mach.Trail.requested(event.fflags).?,
        .large = true,
        .large_identity = true,
        .workqueue = true,
    });
    if (result == mach.receive_timed_out or result == 0x10004002) return null;
    event.fflags = @intCast(result);
    event.flags &= 0x1a0;
    if (result == 0 or result == mach.receive_too_large) {
        var header: [24]u8 = undefined;
        if (!readGuest(pid, message_address, &header)) return null;
        event.data = std.mem.readInt(u32, header[12..16], .little);
        event.ext[0] = message_address;
        event.ext[1] = std.mem.readInt(u32, header[4..8], .little);
    }
    return event;
}

fn drainWorkloop(pid: linux.pid_t, process: linux.pid_t, servicing_port: u32, task: *TraceState, args: [6]usize, available: usize) isize {
    const id = args[0];
    if (task.workqueue.hasSynchronousOwner(pid, id, servicing_port)) return 0;
    var capacity: usize = 0;
    if (args[5] != 0 and available != 0 and !readGuest(pid, available, std.mem.asBytes(&capacity))) return syscallError(.FAULT);
    var count: usize = 0;
    var used: usize = 0;

    const source_count = task.workqueue.descriptor_sources.items.len;
    const first_source = task.workqueue.next_descriptor_source;
    for (0..source_count) |offset| {
        if (count == args[4]) break;
        const index = (first_source + offset) % source_count;
        const slot = &task.workqueue.descriptor_sources.items[index];
        const source = if (slot.*) |*entry| entry else continue;
        if (source.workloop != id) continue;
        const event = source.take(process, pid) orelse continue;
        if (!writeGuest(pid, args[3] +% count * @sizeOf(DarwinEventQos), std.mem.asBytes(&event))) return syscallError(.FAULT);
        task.workqueue.next_descriptor_source = (index + 1) % source_count;
        count += 1;
    }
    for (task.workqueue.workloops.items) |*slot| {
        if (count == args[4]) break;
        const source = if (slot.*) |*entry| entry else continue;
        if (!source.enabled or source.id != id) continue;
        var event = source.event;
        event.flags &= 0x1a0;
        if (event.filter == -5) {
            event = source.takeExit() orelse continue;
            Workqueue.WorkloopSource.finishExit(slot);
        } else if (event.filter == -17) {
            source.enabled = false;
        } else if (event.fflags != 0) {
            if (args[5] == 0 or used >= capacity) continue;
            const address = std.math.add(usize, args[5], used) catch return syscallError(.FAULT);
            event = receiveWorkqueueMachEventInto(pid, task, address, @intCast(@min(capacity - used, 32 * 1024)), event) orelse continue;
            if (event.fflags == 0) {
                const trailer = mach.Trail.requested(source.event.fflags).?;
                used += @min(capacity - used, std.mem.alignForward(usize, event.ext[1], 4) + @backingInt(trailer));
            }
            if (event.flags & 0x80 != 0) source.enabled = false;
        } else {
            const name: u32 = @intCast(event.ident);
            event.data = pendingMachMember(task, name, false) orelse continue;
            if (event.flags & 0x80 != 0) source.enabled = false;
        }
        if (!writeGuest(pid, args[3] +% count * @sizeOf(DarwinEventQos), std.mem.asBytes(&event))) return syscallError(.FAULT);
        count += 1;
    }
    if (used != 0) {
        const remaining = capacity - used;
        if (!writeGuest(pid, available, std.mem.asBytes(&remaining))) return syscallError(.FAULT);
    }
    return @intCast(count);
}

fn serviceWorkqueueSources(processes: *TraceProcesses, mach_words: *[scratch_slots]u32) !bool {
    var parked = false;
    var entries = processes.iterator();
    while (entries.next()) |entry| {
        const worker = entry.value_ptr;
        if (!worker.workqueue_parked) continue;
        const group = processes.getPtr(worker.thread_group.?) orelse continue;
        var ready: ?DarwinEventQos = null;
        if (worker.workqueue_worker.?.worker_flags.? & 0x100000 != 0) {
            for (&group.workqueue.pending_manager_events) |*pending| {
                ready = pending.* orelse continue;
                pending.* = null;
                break;
            }
        }
        if (ready == null) for (group.workqueue.timers.items) |*slot| {
            const timer = slot.* orelse continue;
            var count: u64 = 0;
            if (linux.read(timer.fd, @ptrCast(&count), @sizeOf(u64)) != @sizeOf(u64)) continue;
            var event = timer.event;
            event.data = @intCast(@min(count, std.math.maxInt(i64)));
            event.fflags = 0;
            if (event.flags & 0x10 != 0 or timer.event.fflags & 8 != 0) {
                _ = linux.close(timer.fd);
                slot.* = null;
            }
            ready = event;
            break;
        };
        var workloop_id: ?u64 = null;
        if (ready == null) for (0..group.workqueue.descriptor_sources.items.len) |offset| {
            const index = (group.workqueue.next_descriptor_source + offset) % group.workqueue.descriptor_sources.items.len;
            const slot = &group.workqueue.descriptor_sources.items[index];
            const source = if (slot.*) |*value| value else continue;
            if (source.workloop) |id| {
                if (group.workqueue.hasSynchronousOwner(entry.key_ptr.*, id, 0)) continue;
                var active = processes.valueIterator();
                const busy = while (active.next()) |sibling| {
                    if (!sibling.workqueue_parked and sibling.thread_group == worker.thread_group and sibling.bound_workloop == id) break true;
                } else false;
                if (busy) continue;
            }
            ready = source.take(worker.thread_group.?, entry.key_ptr.*) orelse continue;
            workloop_id = source.workloop;
            // A socket can stay ready after delivery. Give other sources a turn.
            group.workqueue.next_descriptor_source = (index + 1) % group.workqueue.descriptor_sources.items.len;
            break;
        };
        if (ready == null) {
            ready = takeWorkqueueMachEvent(entry.key_ptr.*, group, worker.workqueue_worker.?.args[4]);
            if (ready) |event| {
                if (event.fflags == mach.receive_too_large or group.notification_queue_full)
                    deliverPortNotifications(processes, mach_words);
            }
        }
        if (ready == null) for (group.workqueue.workloops.items) |*slot| {
            const source = if (slot.*) |*value| value else continue;
            if (!source.enabled) continue;
            const id = source.id orelse {
                ready = source.takeExit() orelse continue;
                Workqueue.WorkloopSource.finishExit(slot);
                break;
            };
            if (group.workqueue.hasSynchronousOwner(entry.key_ptr.*, id, 0)) continue;
            var siblings = processes.valueIterator();
            while (siblings.next()) |sibling| {
                if (!sibling.workqueue_parked and sibling.thread_group == worker.thread_group and sibling.bound_workloop == source.id) break;
            } else {
                if (source.event.filter == -5) {
                    ready = source.takeExit() orelse continue;
                    workloop_id = source.id;
                    Workqueue.WorkloopSource.finishExit(slot);
                    break;
                }
                if (source.event.filter == -17) {
                    var event = source.event;
                    event.flags &= 0x1a0;
                    source.enabled = false;
                    workloop_id = source.id;
                    ready = event;
                    break;
                }
                const name: u32 = @intCast(source.event.ident);
                if (!group.local_ports.contains(name)) {
                    slot.* = null;
                    continue;
                }
                if (source.event.fflags != 0) {
                    const event = receiveWorkqueueMachEvent(entry.key_ptr.*, group, worker.workqueue_worker.?.args[4], source.event) orelse continue;
                    if (event.fflags == mach.receive_too_large or group.notification_queue_full)
                        deliverPortNotifications(processes, mach_words);
                    if (event.flags & 0x80 != 0) source.enabled = false;
                    workloop_id = source.id;
                    ready = event;
                    break;
                }
                const member = pendingMachMember(group, name, true) orelse continue;
                var event = source.event;
                event.flags &= 0x1a0;
                event.data = member;
                if (event.flags & 0x80 != 0) source.enabled = false;
                workloop_id = source.id;
                ready = event;
                break;
            }
        };
        if (ready != null or !group.workqueue.hasSources()) {
            resumeWorkqueueWorker(entry.key_ptr.*, worker, ready, workloop_id) catch |err| switch (err) {
                error.TraceeUnavailable => worker.workqueue_parked = false,
                else => return err,
            };
        }
        parked = parked or worker.workqueue_parked;
    }
    return parked;
}

const TraceStopNotification = struct {
    fd: linux.fd_t,
    previous: linux.sigset_t,

    fn init() ?TraceStopNotification {
        var mask = linux.sigemptyset();
        linux.sigaddset(&mask, .CHLD);
        var previous: linux.sigset_t = undefined;
        if (linux.errno(linux.sigprocmask(linux.SIG.BLOCK, &mask, &previous)) != .SUCCESS) return null;
        const fd = linux.signalfd(-1, &mask, linux.SFD.CLOEXEC | linux.SFD.NONBLOCK);
        if (linux.errno(fd) != .SUCCESS) {
            _ = linux.sigprocmask(linux.SIG.SETMASK, &previous, null);
            return null;
        }
        return .{ .fd = @intCast(fd), .previous = previous };
    }

    fn deinit(self: TraceStopNotification) void {
        _ = linux.close(self.fd);
        _ = linux.sigprocmask(linux.SIG.SETMASK, &self.previous, null);
    }

    fn waitForStop(self: TraceStopNotification, interval: *linux.timespec, jobs: ?linux.fd_t) bool {
        var fds = [_]linux.pollfd{
            .{ .fd = self.fd, .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = jobs orelse -1, .events = linux.POLL.IN, .revents = 0 },
        };
        if (linux.errno(linux.ppoll(&fds, fds.len, interval, null)) != .SUCCESS) return false;
        if (fds[0].revents & linux.POLL.IN != 0) {
            var event: linux.signalfd_siginfo = undefined;
            _ = linux.read(self.fd, @ptrCast(&event), @sizeOf(linux.signalfd_siginfo));
        }
        return fds[1].revents != 0;
    }
};

fn nextTraceEvent(status: *i32, processes: *TraceProcesses, mach_words: *[scratch_slots]u32, deadline: ?u64, notification: ?TraceStopNotification, jobs: ?linux.fd_t, stops_since_scan: *u8) !?linux.pid_t {
    // __WALL includes ptrace stops. __WNOTHREAD keeps the wait local to
    // this host thread when the library is used concurrently.
    // While an event worker is parked at syscall exit, check its event sources
    // between ptrace stops so it can run even when the guest is idle.
    const trace_wait_flags = 0x60000000;
    while (true) {
        // Drain a bounded batch of queued stops before scanning all workers.
        // Scan immediately when the queue empties, before blocking.
        if (stops_since_scan.* < 16) {
            const queued = linux.waitpid(-1, status, trace_wait_flags | 1);
            switch (linux.errno(queued)) {
                .SUCCESS => if (queued != 0) {
                    stops_since_scan.* += 1;
                    return @intCast(queued);
                },
                .INTR => continue,
                else => return error.WaitFailed,
            }
        }
        stops_since_scan.* = 0;
        const parked = try serviceWorkqueueSources(processes, mach_words);
        const result = linux.waitpid(-1, status, trace_wait_flags | @as(u32, if (parked or deadline != null or jobs != null) 1 else 0));
        switch (linux.errno(result)) {
            .SUCCESS => {
                if (result != 0) return @intCast(result);
                // Keep a fallback for SIGCHLD delivered to an I/O thread.
                var delay: u64 = if (parked or notification == null) std.time.ns_per_ms else 50 * std.time.ns_per_ms;
                if (deadline) |until| {
                    const now = monotonicTicks();
                    if (now >= until) return null;
                    delay = @min(delay, until - now);
                }
                var interval: linux.timespec = .{ .sec = 0, .nsec = @intCast(delay) };
                if (notification) |stop| {
                    if (stop.waitForStop(&interval, jobs)) return null;
                } else if (jobs) |fd| {
                    var fds = [_]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
                    if (linux.ppoll(&fds, fds.len, &interval, null) == 1) return null;
                } else _ = linux.nanosleep(&interval, null);
            },
            .INTR => continue,
            else => return error.WaitFailed,
        }
    }
}

fn isForkStop(status: u32) bool {
    return status == (ptrace.EVENT.STOP << 16) | (@as(u32, @backingInt(linux.SIG.TRAP)) << 8) | 0x7f;
}

fn defaultHostSignal(signal: linux.SIG) bool {
    const action: linux.Sigaction = .{ .handler = .{ .handler = linux.SIG.DFL }, .mask = linux.sigemptyset(), .flags = 0 };
    return linux.errno(linux.sigaction(signal, &action, null)) == .SUCCESS;
}

pub fn resetCaughtHostSignals() bool {
    // Entering Mach-O does not go through Linux execve, which would discard
    // caught handlers. A host restorer cannot make Linux syscalls in a guest.
    for (1..linux.NSIG) |number| {
        const signal: linux.SIG = @fromBackingInt(@intCast(number));
        if (signal == .KILL or signal == .STOP) continue;
        var action: linux.Sigaction = undefined;
        if (linux.errno(linux.sigaction(signal, null, &action)) != .SUCCESS) return false;
        if (action.handler.handler == linux.SIG.DFL or action.handler.handler == linux.SIG.IGN) continue;
        if (!defaultHostSignal(signal)) return false;
    }
    return true;
}

pub const Exit = union(enum) {
    exited: u8,
    signaled: u8,

    pub fn code(self: Exit) u8 {
        return switch (self) {
            .exited => |status| status,
            .signaled => |signal| 128 + darwinWaitSignal(signal),
        };
    }

    pub fn mirrorSignal(self: Exit) u8 {
        if (self != .signaled) return self.code();
        const signal: linux.SIG = @fromBackingInt(@as(u32, self.signaled));
        if (signal != .KILL and !defaultHostSignal(signal)) return self.code();
        var mask = linux.sigemptyset();
        linux.sigaddset(&mask, signal);
        if (linux.errno(linux.sigprocmask(linux.SIG.UNBLOCK, &mask, null)) != .SUCCESS) return self.code();
        // Report the signal to the waiting guest parent without producing a
        // core file for the Linux launcher.
        _ = linux.prctl(4, 0, 0, 0, 0); // PR_SET_DUMPABLE
        _ = linux.kill(linux.getpid(), signal);
        return self.code();
    }
};

const GuestService = struct {
    pid: linux.pid_t,
    log: linux.fd_t,
    name: []const u8,
};

fn serviceForTask(services: []const ?GuestService, task: linux.pid_t) ?GuestService {
    for (services) |item| {
        const service = item orelse continue;
        if (service.pid == task) return service;
    }
    return null;
}

fn startGuestService(root: linux.fd_t, session: linux.pid_t, wake_fd: linux.fd_t, path: [:0]const u8, name: []const u8, arguments: []const [*:0]const u8) ?GuestService {
    if (linux.errno(linux.faccessat(root, path[1..], linux.X_OK, 0)) != .SUCCESS or arguments.len > 2) return null;
    var argv: [3][*:0]const u8 = undefined;
    argv[0] = path.ptr;
    @memcpy(argv[1..][0..arguments.len], arguments);
    var log: [2]linux.fd_t = undefined;
    if (linux.errno(linux.pipe2(&log, .{ .CLOEXEC = true, .NONBLOCK = true })) != .SUCCESS) return null;
    defer _ = linux.close(log[1]);
    const pid = startTracedLoader(root, session, wake_fd, argv[0 .. 1 + arguments.len], .{ null, log[1], log[1] }, null, null, null, false) catch {
        _ = linux.close(log[0]);
        return null;
    };
    return .{ .pid = pid, .log = log[0], .name = name };
}

/// Start a native loader stopped under this tracer. The caller registers the
/// task before continuing the trace loop, so it shares the Mach registry.
fn startTracedLoader(root: linux.fd_t, session: linux.pid_t, wake_fd: linux.fd_t, arguments: []const [*:0]const u8, stdio: [3]?linux.fd_t, close_in_child: ?linux.fd_t, term_env: ?[*:0]const u8, wayland: ?linux.fd_t, desktop: bool) !linux.pid_t {
    var root_buffer: [16]u8 = undefined;
    var session_buffer: [16]u8 = undefined;
    const root_arg = try std.fmt.bufPrintSentinel(&root_buffer, "{d}", .{root}, 0);
    const session_arg = try std.fmt.bufPrintSentinel(&session_buffer, "{d}", .{session}, 0);
    var argc_buffer: [16]u8 = undefined;
    const argc = try std.fmt.bufPrintSentinel(&argc_buffer, "{d}", .{arguments.len}, 0);
    const max_arguments = 1024;
    if (arguments.len == 0 or arguments.len > max_arguments) return error.InvalidGuestArguments;
    var argv: [9 + max_arguments + 6 + 1]?[*:0]const u8 = undefined;
    argv[0..9].* = .{
        @import("startup.zig").exec_argv0, root_arg.ptr, arguments[0], session_arg.ptr, "/",
        argc.ptr,                          "0",          "",           "",
    };
    @memcpy(argv[9..][0..arguments.len], arguments);
    argv[9 + arguments.len ..][0..5].* = .{
        "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "HOME=/var/root", "TMPDIR=/tmp", "USER=root", null,
    };
    var environment_end = 9 + arguments.len + 4;
    if (term_env) |term| {
        argv[environment_end] = term;
        environment_end += 1;
        argv[environment_end] = null;
    }
    var gate: [2]linux.fd_t = undefined;
    if (linux.errno(linux.pipe2(&gate, .{ .CLOEXEC = true })) != .SUCCESS) return error.GuestStartupFailed;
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
        if (arm and !installArmArgumentFilter()) linux.exit(125);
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
    return pid;
}

const DesktopJob = struct {
    pid: linux.pid_t,
    display: Framebuffer.Session,

    fn deinit(self: DesktopJob) void {
        _ = linux.close(self.display.fd);
        _ = linux.close(self.display.present_fd.?);
        if (self.display.flip_queue) |queue| _ = linux.munmap(@ptrCast(queue), @sizeOf(Framebuffer.FlipQueue));
        if (self.display.flip_event_fd) |event| _ = linux.close(event);
        if (self.display.flip_buffers) |pair| pair.deinit();
    }
};

fn dispatchJob(channel: linux.fd_t, root: linux.fd_t, session: linux.pid_t, wake: linux.fd_t, main: linux.pid_t, joined: *bool, processes: *TraceProcesses, generation: *u32, desktop: *?DesktopJob) bool {
    var buffer: [JobChannel.max_payload]u8 = undefined;
    const received = JobChannel.receive(channel, &buffer) catch |err| return err == error.InvalidJobRequest;
    const job = received orelse return true;
    if (job.files().len != 4 and job.files().len != 5 and job.files().len != 7 and job.files().len != 11) {
        if (job.files().len >= 4) JobChannel.reply(job.descriptors[3], "EInvalidJobRequest");
        job.deinit();
        return true;
    }
    defer for (job.files(), 0..) |fd, index| {
        if (index != 3) _ = linux.close(fd);
    };
    const client = job.descriptors[3];
    startJob(job, root, session, wake, main, joined, processes, generation, desktop) catch |err| {
        defer _ = linux.close(client);
        var failure: [128]u8 = undefined;
        const message = std.fmt.bufPrint(&failure, "E{s}", .{@errorName(err)}) catch "EGuestJobFailed";
        JobChannel.reply(client, message);
        return true;
    };
    if (job.files().len >= 7) JobChannel.reply(client, "R");
    return true;
}

fn startJob(job: JobChannel.Request, root: linux.fd_t, session: linux.pid_t, wake: linux.fd_t, main: linux.pid_t, joined: *bool, processes: *TraceProcesses, generation: *u32, desktop: *?DesktopJob) !void {
    var argv: [JobChannel.max_arguments][*:0]const u8 = undefined;
    var payload = job.payload;
    const term_env: ?[*:0]const u8 = if (std.mem.startsWith(u8, payload, "TERM=")) blk: {
        const end = std.mem.indexOfScalar(u8, payload, 0) orelse return error.InvalidJobRequest;
        if (end > 256) return error.InvalidJobRequest;
        const term = payload[0..end :0].ptr;
        payload = payload[end + 1 ..];
        break :blk term;
    } else null;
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
    const pid = try startTracedLoader(root, session, wake, arguments, .{ fds[0], fds[1], fds[2] }, fds[3], term_env, if (job.files().len >= 5) fds[4] else null, display != null);
    if (display) |value| desktop.* = .{ .pid = pid, .display = value };
    generation.* = next_generation;
    processes.putAssumeCapacity(pid, .{
        .working_directory = working_directory,
        .bootstrap_port = launchd.bootstrap_port,
        .task_generation = next_generation,
        .namespace_pid = guest_process.nestedPid(pid),
        .job_client = fds[3],
    });
}

fn drainKernelLog(fd: ?linux.fd_t, log: *sysctl.KernelMessages) void {
    const source = fd orelse return;
    var buffer: [4096]u8 = undefined;
    for (0..16) |_| {
        const count = linux.read(source, &buffer, buffer.len);
        if (linux.errno(count) == .INTR) continue;
        if (linux.errno(count) != .SUCCESS or count == 0) break;
        log.append(buffer[0..count]);
    }
}

fn configdIdentity(root: linux.fd_t) ?[32]u8 {
    const how: filesystem.OpenHow = .init(.{ .CLOEXEC = true, .NONBLOCK = true });
    const file = how.open(root, configd_path);
    if (linux.errno(file) != .SUCCESS) return null;
    const fd: linux.fd_t = @intCast(file);
    defer _ = linux.close(fd);
    var stat: linux.Statx = undefined;
    if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true, .SIZE = true }, &stat)) != .SUCCESS or
        stat.mode & linux.S.IFMT != linux.S.IFREG or stat.size == 0) return null;
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    var buffer: [8192]u8 = undefined;
    var remaining = stat.size;
    while (remaining != 0) {
        const count = linux.read(fd, &buffer, @min(buffer.len, remaining));
        if (linux.errno(count) == .INTR) continue;
        if (linux.errno(count) != .SUCCESS or count == 0) return null;
        hash.update(buffer[0..count]);
        remaining -= count;
    }
    var identity: [32]u8 = undefined;
    hash.final(&identity);
    return identity;
}

// The guest child starts on this stack. Then the x86_64 commpage can replace
// the host main stack, which can contain the commpage address.
var guest_bootstrap_stack: [256 * 1024]u8 align(16) = undefined;

const GuestBootstrap = struct {
    wake_fd: linux.fd_t,
    framebuffer_session: ?Framebuffer.Session,
    descriptor_channel: [2]linux.fd_t,
    startup_pid_pipe: ?linux.fd_t,
    job_channel: ?linux.fd_t,
    gate: [2]linux.fd_t,
    executable: []const u8,
    root_fd: linux.fd_t,
    wayland_socket: ?linux.fd_t,
    topology: cpu.Topology,

    fn enter(arg: usize) callconv(.c) u8 {
        // The parent stack can be replaced, so copy the arguments first.
        const self = @as(*const GuestBootstrap, @ptrFromInt(arg)).*;
        _ = linux.close(self.wake_fd);
        if (self.framebuffer_session) |display| {
            _ = linux.close(display.fd);
            if (display.present_fd) |fd| _ = linux.close(fd);
            if (display.flip_queue) |queue| _ = linux.close(queue.event_fd);
            if (display.flip_buffers) |pair| pair.deinit();
        }
        _ = linux.close(self.descriptor_channel[0]);
        if (self.startup_pid_pipe) |fd| _ = linux.close(fd);
        if (self.job_channel) |fd| _ = linux.close(fd);
        _ = linux.close(self.gate[1]);
        var byte: u8 = undefined;
        while (true) {
            const result = linux.read(self.gate[0], @ptrCast(&byte), 1);
            if (linux.errno(result) == .INTR) continue;
            if (result != 0) linux.exit(125);
            break;
        }
        _ = linux.close(self.gate[0]);
        if (!resetCaughtHostSignals()) linux.exit(125);
        guest_process.markGuest(self.executable);
        if (linux.errno(linux.fcntl(self.root_fd, linux.F.SETFD, 0)) != .SUCCESS) linux.exit(125);
        if (self.wayland_socket) |fd| {
            if (linux.errno(linux.fcntl(fd, linux.F.SETFD, 0)) != .SUCCESS) linux.exit(125);
        }
        const stack_top = @intFromPtr(&guest_bootstrap_stack) + guest_bootstrap_stack.len;
        commpage.install(self.topology, stack_top) catch linux.exit(125);
        if (arm and !installArmArgumentFilter()) linux.exit(125);
        // A guest can install Seatbelt after loading. Its first restricted open
        // still needs a listener, which fork and exec preserve from this bootstrap.
        if (!descriptor_notification.announceListener(self.descriptor_channel[1])) linux.exit(125);
        _ = linux.close(self.descriptor_channel[1]);
        if (!exec_handoff.configureGuestPointerAuthentication()) linux.exit(125);
        if (linux.errno(linux.kill(linux.getpid(), .STOP)) != .SUCCESS) linux.exit(125);
        linux.exit(125);
    }
};

pub fn run(entry_point: usize, stack_pointer: usize, root_fd: linux.fd_t, session: linux.pid_t, executable: []const u8, initial_identity: [32]u8, cwd: []const u8, wayland_socket: ?linux.fd_t, close_after_fork: *?linux.fd_t, startup_pid_pipe: ?linux.fd_t, exec_policy_mask: u8, exec_mach_wire: []const u8, exec_profile_wire: []const u8, has_audio: bool, start_services: bool, dedicated_tracer: bool, framebuffer_session: ?Framebuffer.Session, private_ipc: bool, keychain_host: ?SecretService.Host, job_channel: ?linux.fd_t) !Exit {
    var profiles = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer profiles.deinit();
    const initial_policy = try GuestSandbox.restore(exec_policy_mask, exec_mach_wire, exec_profile_wire, profiles.allocator());
    const topology = cpu.Topology.detect();
    var gpu_storage: [128]filesystem.RenderDevice = undefined;
    const gpu_devices = guestRenderDevices(root_fd, &gpu_storage);
    const memory = try TraceMemory.init(scratch_slots);
    defer memory.deinit();
    const scratch_size = TraceMemory.scratchSize();
    const scratch_base = memory.layout.scratch;
    const wake_mapping = memory.layout.wake;
    const restorer = memory.layout.restorer;
    const wake_words: *[scratch_slots]u32 = @ptrFromInt(wake_mapping);
    const mach_wake_words: *[scratch_slots]u32 = @ptrFromInt(wake_mapping + @sizeOf([scratch_slots]u32));
    const cond_wake_words: *[scratch_slots]u32 = @ptrFromInt(wake_mapping + 2 * @sizeOf([scratch_slots]u32));
    const workloop_wake_words: *[scratch_slots]u32 = @ptrFromInt(wake_mapping + 3 * @sizeOf([scratch_slots]u32));
    var descriptor_channel: [2]linux.fd_t = .{ -1, -1 };
    if (linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC, 0, &descriptor_channel)) != .SUCCESS)
        return error.DescriptorBootstrapFailed;
    defer for (descriptor_channel) |fd| {
        if (fd >= 0) _ = linux.close(fd);
    };
    var gate: [2]linux.fd_t = undefined;
    if (linux.errno(linux.pipe2(&gate, .{ .CLOEXEC = true })) != .SUCCESS) return error.GuestStartupFailed;
    const starts_launchd = std.mem.eql(u8, executable, "/sbin/launchd");
    const configd_identity = if (starts_launchd) configdIdentity(root_fd) else null;
    const bootstrap_child: GuestBootstrap = .{
        .wake_fd = memory.wake_fd,
        .framebuffer_session = framebuffer_session,
        .descriptor_channel = descriptor_channel,
        .startup_pid_pipe = startup_pid_pipe,
        .job_channel = job_channel,
        .gate = gate,
        .executable = executable,
        .root_fd = root_fd,
        .wayland_socket = wayland_socket,
        .topology = topology,
    };
    // Keep the tracer in the host namespace and let launchd own guest PID 1.
    const fork_result = linux.clone(
        GuestBootstrap.enter,
        @intFromPtr(&guest_bootstrap_stack) + guest_bootstrap_stack.len,
        (if (starts_launchd) @as(u32, linux.CLONE.NEWPID) else 0) | @backingInt(linux.SIG.CHLD),
        @intFromPtr(&bootstrap_child),
        null,
        0,
        null,
    );
    if (linux.errno(fork_result) != .SUCCESS) {
        _ = linux.close(gate[0]);
        _ = linux.close(gate[1]);
        return if (starts_launchd) error.PidNamespaceCreationFailed else error.ForkFailed;
    }
    if (close_after_fork.*) |fd| _ = linux.close(fd);
    close_after_fork.* = null;

    const pid: linux.pid_t = @intCast(fork_result);
    _ = linux.close(descriptor_channel[1]);
    descriptor_channel[1] = -1;
    _ = linux.close(gate[0]);
    var child_alive = true;
    errdefer if (child_alive) killAndReap(pid);
    // The bootstrap cannot install guest mappings or raise its initial stop
    // until the parent has attached and released the pipe.
    const attached = request(ptrace.SEIZE, pid, 0, trace_options);
    _ = linux.close(gate[1]);
    try attached;
    const descriptor_listener: ?linux.fd_t = try descriptor_notification.takeListener(descriptor_channel[0]);
    defer if (descriptor_listener) |fd| {
        _ = linux.close(fd);
    };
    if (descriptor_listener == null) {
        if (initial_policy) |sandbox| {
            if (sandbox.filesystem_policy) |profile| {
                if (!needsOnlyMetadataChecks(profile)) return error.DescriptorBootstrapFailed;
            }
        }
    }
    _ = linux.close(descriptor_channel[0]);
    descriptor_channel[0] = -1;
    const initial_status = try wait(pid);
    child_alive = initial_status & 0xff == 0x7f;
    if (initial_status != ((@as(u32, @backingInt(linux.SIG.STOP)) << 8) | 0x7f))
        return error.GuestStartupFailed;
    var initial_registers: Registers = undefined;
    try readRegisters(pid, &initial_registers);
    setDarwinEntry(&initial_registers, entry_point, stack_pointer);
    try writeRegisters(pid, &initial_registers);
    if (startup_pid_pipe) |fd| {
        defer _ = linux.close(fd);
        const bytes = std.mem.asBytes(&pid);
        if (linux.write(fd, bytes.ptr, bytes.len) != bytes.len) return error.GuestStartupFailed;
    }

    const main_pid = pid;
    var processes: TraceProcesses = .empty;
    var next_sandbox_id: u64 = 1;
    var next_thread_port: u32 = thread_port_base;
    var next_task_generation: u32 = 1;
    var bootstrap: BootstrapRegistry = .empty;
    var semaphore_sequence: u64 = 0;
    var named_semaphores: NamedSemaphores = .{};
    var signal_frames: std.AutoHashMapUnmanaged(linux.pid_t, std.ArrayList(GuestSignalFrame)) = .empty;
    var fatal_child_signals: std.AutoHashMapUnmanaged(linux.pid_t, u8) = .empty;
    var unix_bindings: std.ArrayList(UnixBinding) = .empty;
    var socket_signal_options: SocketSignalOptions = .empty;
    var services: [5]?GuestService = @splat(null);
    var config_initial_exec = true;
    var config_pid: ?linux.pid_t = null;
    var notify_initial_exec = true;
    var notify_pid: ?linux.pid_t = null;
    defer for (services) |item| {
        if (item) |service| _ = linux.close(service.log);
    };
    var kernel_log = sysctl.KernelMessages.init();
    var kernel_identity: GuestKernelIdentity = .{};
    const allocator = std.heap.page_allocator;
    defer named_semaphores.entries.deinit(allocator);
    var keychain_job: KeychainJob = .{};
    defer if (keychain_host) |host| keychain_job.cancel(host.io);
    defer processes.deinit(allocator);
    defer {
        var names = bootstrap.keyIterator();
        while (names.next()) |name| allocator.free(name.*);
        bootstrap.deinit(allocator);
    }
    defer fatal_child_signals.deinit(allocator);
    defer {
        var stacks = signal_frames.valueIterator();
        while (stacks.next()) |stack| stack.deinit(allocator);
        signal_frames.deinit(allocator);
    }
    defer socket_signal_options.deinit(allocator);
    defer {
        for (unix_bindings.items) |binding| _ = linux.close(binding.directory);
        unix_bindings.deinit(allocator);
    }
    defer {
        var states = processes.valueIterator();
        while (states.next()) |state| {
            state.named_semaphore_handles.deinit(allocator);
            if (state.job_client) |fd| _ = linux.close(fd);
            if (state.loader_exec) |phase| if (phase == .waiting) phase.waiting.deinit();
            state.workqueue.closeSources(allocator);
            if (state.socket_path_fd) |fd| _ = linux.close(fd);
            state.event_queues.deinit(allocator);
            state.guarded_descriptors.deinit(allocator);
            state.authorized_unix_streams.deinit(allocator);
            state.fork_descriptor_closes.deinit(allocator);
            state.event_registrations.deinit(allocator);
            for (state.event_sources.items) |source| source.deinit();
            state.event_sources.deinit(allocator);
            deinitMachMemory(state, allocator);
            RegisteredPort.release(state.registered_ports);
            deinitLocalPorts(state, allocator);
            state.port_memberships.deinit(allocator);
            if (state.mach_port_set_members) |members| std.heap.page_allocator.free(members);
            MachMapping.deinit(&state.mach_mappings, allocator);
        }
        var children = processes.keyIterator();
        while (children.next()) |child_pid| {
            if (child_pid.* != main_pid) _ = linux.kill(child_pid.*, .KILL);
        }
        for (services) |item| {
            const daemon = (item orelse continue).pid;
            var threads = processes.iterator();
            while (threads.next()) |entry| {
                if (entry.value_ptr.thread_group == daemon) killAndReap(entry.key_ptr.*);
            }
            if (processes.contains(daemon)) killAndReap(daemon);
        }
        if (child_alive) {
            // Linux cannot reap a group leader until its traced threads exit.
            _ = linux.kill(main_pid, .KILL);
            var threads = processes.iterator();
            while (threads.next()) |entry| {
                if (entry.value_ptr.thread_group != null) killAndReap(entry.key_ptr.*);
            }
        }
    }
    try processes.put(allocator, main_pid, .{
        .executable_identity = initial_identity,
        .working_directory = try WorkingDirectory.init(cwd),
        .guest_sandbox = initial_policy,
        .task_generation = next_task_generation,
        .namespace_pid = guest_process.nestedPid(main_pid),
        .guest_init = starts_launchd,
    });
    const trust_agent = linux.geteuid() != 0;
    const trust_name = if (trust_agent) "com.apple.trustd.agent" else "com.apple.trustd";
    const service_directory = try WorkingDirectory.init("/");
    if (start_services and initial_policy == null and !starts_launchd) {
        try processes.ensureUnusedCapacity(allocator, services.len);
        if (!std.mem.eql(u8, executable, notifyd_path))
            services[4] = startGuestService(root_fd, session, memory.wake_fd, notifyd_path, notifyd_service, &.{});
        if (has_audio and !std.mem.eql(u8, executable, coreaudiod_path))
            services[0] = startGuestService(root_fd, session, memory.wake_fd, coreaudiod_path, coreaudio_service, &.{});
        if (!std.mem.eql(u8, executable, configd_path))
            services[1] = startGuestService(root_fd, session, memory.wake_fd, configd_path, configd_service, &.{ "-b", "-d" });
        if (!std.mem.eql(u8, executable, trustd_path))
            services[2] = startGuestService(root_fd, session, memory.wake_fd, trustd_path, trust_name, if (trust_agent) &.{"--agent"} else &.{});
        if (!std.mem.eql(u8, executable, secd_path))
            services[3] = startGuestService(root_fd, session, memory.wake_fd, secd_path, secd_service, &.{});
    }
    for (services) |item| {
        const daemon = item orelse continue;
        next_task_generation += 1;
        processes.putAssumeCapacity(daemon.pid, .{ .working_directory = service_directory, .task_generation = next_task_generation });
    }
    if (services[1]) |service| config_pid = service.pid;
    if (services[4]) |service| notify_pid = service.pid;
    var service_deadline: ?u64 = monotonicTicks() +| 2 * std.time.ns_per_s;
    // SIGCHLD can be delivered to a sibling host thread in embedded callers.
    const notification = if (dedicated_tracer) TraceStopNotification.init() else null;
    defer if (notification) |stop| stop.deinit();
    var parked_memory_stops: usize = 0;
    var stops_since_workqueue_scan: u8 = 0;
    var active_job_channel = if (starts_launchd) job_channel else null;
    var joined_job_namespace = false;
    var desktop_job: ?DesktopJob = null;
    defer if (desktop_job) |desktop| desktop.deinit();
    var powering_off = false;
    trace_events: while (true) {
        if (active_job_channel) |fd| {
            if (!dispatchJob(fd, root_fd, session, memory.wake_fd, main_pid, &joined_job_namespace, &processes, &next_task_generation, &desktop_job))
                active_job_channel = null;
        }
        if (desktop_job) |desktop| {
            const client = processes.get(desktop.pid).?.job_client.?;
            var byte: u8 = undefined;
            if (linux.recvfrom(client, @ptrCast(&byte), 1, linux.MSG.DONTWAIT | linux.MSG.PEEK, null, null) == 0) {
                if (linux.getpgid(desktop.pid) == desktop.pid) _ = linux.kill(-desktop.pid, .KILL);
                _ = linux.kill(desktop.pid, .KILL);
            }
        }
        if (keychain_host) |host| keychain_job.deliver(host.io, &processes, mach_wake_words, &kernel_log);
        if (service_deadline) |deadline| {
            const ready = for (services) |item| {
                const service = item orelse continue;
                if (processes.contains(service.pid) and !bootstrap.contains(service.name)) break false;
            } else true;
            if (ready or monotonicTicks() >= deadline) {
                try request(ptrace.SYSCALL, main_pid, 0, 0);
                service_deadline = null;
                if (active_job_channel) |fd| JobChannel.reply(fd, "R");
            }
        }
        var raw_status: i32 = undefined;
        const ready = if (parked_memory_stops != 0) readyMemoryStop(&processes, &raw_status) else null;
        const trace_deadline = if (keychain_job.future != null)
            @min(service_deadline orelse std.math.maxInt(u64), monotonicTicks() +| 10 * std.time.ns_per_ms)
        else if (desktop_job != null)
            @min(service_deadline orelse std.math.maxInt(u64), monotonicTicks() +| 100 * std.time.ns_per_ms)
        else
            service_deadline;
        const stopped_pid = ready orelse (try nextTraceEvent(&raw_status, &processes, mach_wake_words, trace_deadline, notification, active_job_channel, &stops_since_workqueue_scan)) orelse continue;
        const status: u32 = @bitCast(raw_status);
        const state = processes.getPtr(stopped_pid) orelse {
            // The automatically attached child can report its initial stop
            // before the parent's PTRACE_EVENT_FORK arrives.
            if (isForkStop(status)) try processes.put(allocator, stopped_pid, .{ .newborn = true, .working_directory = try WorkingDirectory.init("/") });
            continue;
        };
        if (state.parked_memory_stop != null) {
            state.parked_memory_stop = null;
            parked_memory_stops -= 1;
        }
        const task_state = if (state.thread_group) |group| processes.getPtr(group) orelse state else state;
        const service = serviceForTask(&services, state.thread_group orelse stopped_pid);
        const scratch_address = scratch_base + state.scratch_slot * scratch_size;
        const signal: u8 = @truncate(status);
        if (signal != 0x7f) {
            if (desktop_job) |desktop| {
                if (desktop.pid == stopped_pid) {
                    desktop.deinit();
                    desktop_job = null;
                }
            }
            named_semaphores.closeAll(state, allocator);
            if (state.semaphore_wait) |waiter| {
                if (waiter.endpoint.task == 0) named_semaphores.finishWait(waiter.endpoint.name);
            }
            if (config_pid == stopped_pid) config_pid = null;
            if (notify_pid == stopped_pid) notify_pid = null;
            for (&services) |*item| {
                const daemon = item.* orelse continue;
                if (daemon.pid != stopped_pid) continue;
                drainKernelLog(daemon.log, &kernel_log);
                _ = linux.close(daemon.log);
                item.* = null;
                break;
            }
            if (state.loader_exec) |phase| if (phase == .waiting) phase.waiting.deinit();
            var ports = state.local_ports.iterator();
            while (ports.next()) |entry| {
                if (entry.value_ptr.semaphore_count != null)
                    _ = wakeSemaphoreWaiters(&processes, wake_words, .{ .task = stopped_pid, .name = entry.key_ptr.* }, 37, true, false);
            }
            state.workqueue.closeSources(allocator);
            if (state.socket_path_fd) |fd| _ = linux.close(fd);
            state.event_queues.deinit(allocator);
            state.guarded_descriptors.deinit(allocator);
            state.authorized_unix_streams.deinit(allocator);
            state.fork_descriptor_closes.deinit(allocator);
            state.event_registrations.deinit(allocator);
            for (state.event_sources.items) |source| source.deinit();
            state.event_sources.deinit(allocator);
            deinitMachMemory(state, allocator);
            RegisteredPort.release(state.registered_ports);
            deinitLocalPorts(state, allocator);
            state.port_memberships.deinit(allocator);
            if (state.mach_port_set_members) |members| std.heap.page_allocator.free(members);
            MachMapping.deinit(&state.mach_mappings, allocator);
            if (signal_frames.fetchRemove(stopped_pid)) |removed| {
                var stack = removed.value;
                stack.deinit(allocator);
            }
            if (state.thread_group == null) removeBootstrapServices(&bootstrap, allocator, stopped_pid);
            const job_client = state.job_client;
            _ = processes.remove(stopped_pid);
            deliverPortNotifications(&processes, mach_wake_words);
            if (job_client) |fd| {
                defer _ = linux.close(fd);
                const code: u8 = if (signal == 0) @truncate(status >> 8) else 128 + (signal & 0x7f);
                JobChannel.reply(fd, &.{ 'X', code });
            }
            if (stopped_pid == main_pid) {
                child_alive = false;
                if (powering_off) return .{ .exited = 0 };
                if (fatal_child_signals.get(main_pid)) |fatal| return .{ .signaled = fatal };
                return if (signal == 0) .{ .exited = @truncate(status >> 8) } else .{ .signaled = signal & 0x7f };
            }
            continue;
        }
        if (status >> 16 == ptrace.EVENT.EXIT) {
            try completeSpawn(&processes, stopped_pid, syscallError(.NOEXEC));
            // A worker parked at syscall exit can still receive a fatal
            // signal. Its exit stop supersedes any queued timer delivery.
            state.workqueue_parked = false;
            state.workqueue_return = false;
            state.workqueue_retiring = true;
            state.bound_workloop = null;
            if (task_state != state and state.thread_port_refs != 0) {
                try task_state.local_ports.put(allocator, state.thread_port_name, .{
                    .kind = .dead,
                    .refs = state.thread_port_refs,
                });
                state.thread_port_refs = 0;
            }
            // Capture the wait status before the pidfd becomes readable, even
            // when the guest reaps its child before querying the kqueue.
            var exit_message: usize = 0;
            request(ptrace.GETEVENTMSG, stopped_pid, 0, @intFromPtr(&exit_message)) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
            const exit_status = if (fatal_child_signals.get(stopped_pid)) |fatal|
                @as(u32, darwinWaitSignal(fatal))
            else
                darwinWaitStatus(@truncate(exit_message));
            // A main pthread can exit independently of the process. Linux
            // reports its final wait status after the remaining threads exit.
            if (state.thread_group != null or !state.terminating_thread) {
                state.exit_status = exit_status;
                publishProcessEvent(&processes, stopped_pid, state.task_generation, EventSource.note_exit, exit_status);
                var watchers = processes.valueIterator();
                while (watchers.next()) |watcher| {
                    for (watcher.event_sources.items) |*source| {
                        if (source.process_generation == null and source.report_exit_status and source.process_target == stopped_pid and source.exit_status == null)
                            source.exit_status = exit_status;
                    }
                    for (watcher.workqueue.workloops.items) |*slot| {
                        const source = if (slot.*) |*entry| entry else continue;
                        if (source.process_fd != null and source.event.ident == @as(usize, @intCast(stopped_pid)))
                            source.exit_status = exit_status;
                    }
                }
            }
            request(ptrace.CONT, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
            continue;
        }
        if (status >> 16 == ptrace.EVENT.CLONE) {
            const launch = state.new_thread orelse return error.UnexpectedGuestClone;
            var new_pid: usize = 0;
            request(ptrace.GETEVENTMSG, stopped_pid, 0, @intFromPtr(&new_pid)) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
            const child: linux.pid_t = @intCast(new_pid);
            const stopped_early = processes.contains(child);
            const thread_port = next_thread_port;
            if (thread_port >= thread_port_limit) return error.GuestThreadPortExhausted;
            next_thread_port += 4;
            // The parent can join the thread as soon as clone returns.
            // Publish its Mach port in shared memory even if the child has
            // not reached its initial ptrace stop yet.
            if (launch.registration.thread_port_offset != 0) {
                const slot: usize = thread_port;
                const address = launch.args[3] + launch.registration.tsd_offset + launch.registration.thread_port_offset;
                if (!writeGuest(stopped_pid, address, std.mem.asBytes(&slot)))
                    return error.GuestThreadStorageUnavailable;
            }
            const thread_state: TraceState = .{
                .thread_group = state.thread_group orelse stopped_pid,
                .thread_port_refs = 1, // libpthread's startup right
                .thread_port_name = thread_port,
                .scratch_slot = launch.slot,
                .new_thread = if (stopped_early) null else launch,
                .workqueue_worker = if (launch.worker_flags != null) launch else null,
                .working_directory = state.working_directory,
                .signal_actions = state.signal_actions,
                .newborn = !stopped_early,
            };
            if (stopped_early) {
                startPthread(child, thread_port, launch) catch |err| if (err != error.TraceeUnavailable) return err;
            }
            try processes.put(allocator, child, thread_state);
            if (processes.getPtr(stopped_pid).?.workqueue_start) |*pending| {
                pending.child_registered = true;
            }
            request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
            continue;
        }
        if (status >> 16 == ptrace.EVENT.FORK) {
            var new_pid: usize = 0;
            request(ptrace.GETEVENTMSG, stopped_pid, 0, @intFromPtr(&new_pid)) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
            const parent = state.thread_group orelse stopped_pid;
            publishProcessEvent(&processes, parent, task_state.task_generation, EventSource.note_fork, null);
            var child_state = state.*;
            child_state.named_semaphore_handles = try task_state.named_semaphore_handles.clone(allocator);
            errdefer child_state.named_semaphore_handles.deinit(allocator);
            child_state.spawned_exec = if (state.spawn) |spawn| spawn.plan else null;
            child_state.spawn_parent = if (state.spawn != null) stopped_pid else null;
            child_state.spawn = null;
            child_state.job_client = null;
            child_state.socket_path_fd = null;
            child_state.unix_connect_retry = null;
            child_state.pending_socket_bind = null;
            child_state.event_queues = .empty;
            child_state.guarded_descriptors = .empty;
            child_state.authorized_unix_streams = .empty;
            child_state.descriptor_guard_change = null;
            child_state.fork_descriptor_closes = .empty;
            child_state.fork_close_registers = null;
            child_state.fork_close_started = false;
            errdefer child_state.fork_descriptor_closes.deinit(allocator);
            var guarded = task_state.guarded_descriptors.keyIterator();
            while (guarded.next()) |fd| try child_state.fork_descriptor_closes.append(allocator, fd.*);
            child_state.next_event_queue = 0;
            child_state.event_registrations = .empty;
            child_state.event_sources = .empty;
            child_state.exit_status = null;
            child_state.newborn = true;
            child_state.pthread_registration = null;
            child_state.workqueue = .{};
            child_state.thread_group = null;
            child_state.vm_cursor = task_state.vm_cursor;
            child_state.working_directory = task_state.working_directory;
            child_state.signal_actions = task_state.signal_actions;
            if (child_state.spawned_exec) |plan| {
                for (child_state.signal_actions[1..], 0..) |*action, bit| {
                    if (plan.signal_defaults & (@as(u32, 1) << @intCast(bit)) != 0)
                        action.* = .{};
                }
            }
            child_state.guest_sandbox = task_state.guest_sandbox;
            child_state.semaphore_wait = null;
            child_state.memory_entries = .empty;
            child_state.next_memory_port = mach.memory_port_base;
            child_state.backing_map = null;
            child_state.memory_call = null;
            child_state.local_ports = .empty;
            child_state.has_port_notification_watch = false;
            child_state.notification_queue_full = false;
            child_state.clock_port = null;
            child_state.host_port_refs = 0;
            child_state.task_port_refs = 1;
            child_state.task_category = 0;
            next_task_generation = std.math.add(u32, next_task_generation, 1) catch return error.GuestTaskPortExhausted;
            child_state.task_generation = next_task_generation;
            child_state.audit_pid_version = 0;
            child_state.thread_port_refs = 0;
            child_state.thread_port_name = mach.thread_port;
            child_state.bootstrap_port = task_state.bootstrap_port;
            child_state.exception_port_metadata = task_state.exception_port_metadata;
            child_state.registered_ports = @splat(.none);
            errdefer RegisteredPort.release(child_state.registered_ports);
            for (task_state.registered_ports, &child_state.registered_ports) |port, *inherited| {
                inherited.* = try port.duplicate();
                if (inherited.* == .memory) inherited.memory.name = 0;
            }
            child_state.port_memberships = .empty;
            child_state.mach_mappings = .empty;
            errdefer MachMapping.deinit(&child_state.mach_mappings, allocator);
            for (task_state.mach_mappings.items) |mapping| {
                if (!mapping.inherited) continue;
                try child_state.mach_mappings.append(allocator, mapping);
                if (mapping.backing) |backing| backing.refs += 1;
            }
            const child: linux.pid_t = @intCast(new_pid);
            child_state.guest_init = false;
            child_state.namespace_pid = if (task_state.namespace_pid != null) guest_process.nestedPid(child) else null;
            _ = fatal_child_signals.remove(child);
            const stopped_early = processes.contains(child);
            if (stopped_early) {
                try startForkChild(child, &child_state);
                child_state.newborn = false;
            }
            try processes.put(allocator, child, child_state);
            named_semaphores.duplicate(&child_state);
            child_state.named_semaphore_handles = .empty;
            child_state.mach_mappings = .empty;
            child_state.registered_ports = @splat(.none);
            request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
            continue;
        }
        const stop_signal: u8 = @truncate(status >> 8);
        if (status >> 16 == ptrace.EVENT.STOP) {
            if (state.newborn and isForkStop(status)) {
                if (state.new_thread) |launch| {
                    startPthread(stopped_pid, state.thread_port_name, launch) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    state.new_thread = null;
                } else try startForkChild(stopped_pid, state);
                state.newborn = false;
            } else if (isJobStop(@fromBackingInt(@as(u32, stop_signal)))) {
                // Keep the process group stopped, but let the kernel wake
                // the tracer on SIGCONT from any permitted sender.
                request(ptrace.LISTEN, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
            } else {
                try request(if (state.host_exec) ptrace.CONT else ptrace.SYSCALL, stopped_pid, 0, 0);
            }
            continue;
        }
        if (status >> 16 == ptrace.EVENT.EXEC or state.host_exec) {
            const deliver = if (state.host_exec) stop_signal else 0;
            if (!state.host_exec) {
                if (config_pid == stopped_pid) {
                    if (!config_initial_exec) config_pid = null;
                    config_initial_exec = false;
                }
                if (notify_pid == stopped_pid) {
                    if (!notify_initial_exec) notify_pid = null;
                    notify_initial_exec = false;
                }
                // Re-entry runs native launcher code. Verify the kernel's
                // post-exec image and control arguments before releasing it.
                const mask = if (task_state.guest_sandbox) |policy| policy.execMask() else 0;
                const exec_allowed = if (task_state.guest_sandbox) |policy| policy.exec_allowed else true;
                var wire: [sandbox_profile.NamedMach.max_wire]u8 = undefined;
                const named_mach = if (task_state.guest_sandbox) |*policy| policy.named_mach.encode(&wire) else "";
                const profile_wire = if (task_state.guest_sandbox) |*policy| policy.profile_wire else "";
                if (!exec_allowed or !guest_process.verifyExecLauncher(stopped_pid, root_fd, session, mask, named_mach, profile_wire)) {
                    var line: [128]u8 = undefined;
                    const reason = if (exec_allowed) "launcher verification failed" else "Seatbelt denied process-exec";
                    kernel_log.append(std.fmt.bufPrint(&line, "brackish: pid {d} exec rejected ({s})\n", .{ stopped_pid, reason }) catch unreachable);
                    _ = linux.kill(stopped_pid, .KILL);
                    request(ptrace.CONT, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    continue;
                }
                removeBootstrapServices(&bootstrap, allocator, stopped_pid);
                named_semaphores.closeAll(state, allocator);
                var former_tid: usize = 0;
                try request(ptrace.GETEVENTMSG, stopped_pid, 0, @intFromPtr(&former_tid));
                const needs_new_listener = if (task_state.guest_sandbox) |policy|
                    if (policy.filesystem_policy) |profile| !needsOnlyMetadataChecks(profile) else false
                else
                    false;
                if (former_tid == @as(usize, @intCast(stopped_pid)) and (!needs_new_listener or descriptor_listener != null)) {
                    state.loader_exec = .starting;
                    try request(ptrace.SYSCALL, stopped_pid, 0, 0);
                    continue;
                }
                try completeSpawn(&processes, stopped_pid, 0);
                request(ptrace.SETOPTIONS, stopped_pid, 0, ptrace.O.EXITKILL | ptrace.O.TRACEEXIT) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
            }
            state.host_exec = true;
            request(ptrace.CONT, stopped_pid, 0, deliver) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
            continue;
        }
        if (state.loader_exec) |phase| {
            if (stop_signal != (@backingInt(linux.SIG.TRAP) | 0x80)) {
                try request(ptrace.SYSCALL, stopped_pid, 0, stop_signal);
                continue;
            }
            var native: SyscallInfo = undefined;
            try request(ptrace.GET_SYSCALL_INFO, stopped_pid, @sizeOf(SyscallInfo), @intFromPtr(&native));
            if (native.op == 1 and native.data[0] == @backingInt(linux.SYS.prctl)) {
                switch (native.data[1]) {
                    exec_handoff.prepare => if (phase == .starting and native.data[3] == @sizeOf(exec_handoff.Wire)) {
                        if (memory_backing.Rendezvous.init()) |rendezvous| {
                            const wire: exec_handoff.Wire = .{ .layout = memory.layout, .slots = scratch_slots, .address = rendezvous.address, .acknowledged = 1 };
                            if (writeGuest(stopped_pid, native.data[2], std.mem.asBytes(&wire))) {
                                state.loader_exec = .{ .waiting = rendezvous };
                            } else rendezvous.deinit();
                        } else |_| {
                            const wire: exec_handoff.Wire = .{ .acknowledged = 1 };
                            _ = writeGuest(stopped_pid, native.data[2], std.mem.asBytes(&wire));
                        }
                    },
                    exec_handoff.connected => if (phase == .waiting) {
                        phase.waiting.send(stopped_pid, memory.wake_fd) catch {};
                        phase.waiting.deinit();
                        state.loader_exec = .mapped;
                    },
                    exec_handoff.enter => if (phase == .mapped) {
                        var path: [linux.PATH_MAX]u8 = undefined;
                        const working = try readGuestPath(stopped_pid, native.data[4], &path);
                        var executable_identity: [32]u8 = undefined;
                        if (!readGuest(stopped_pid, native.data[5], &executable_identity))
                            return error.GuestExecutableIdentityUnavailable;
                        state.loader_exec = .{ .entering = .{ .entry = native.data[2], .stack = native.data[3], .cwd = try WorkingDirectory.init(working), .identity = executable_identity } };
                    },
                    else => {},
                }
            } else if (native.op == 2 and phase == .entering) {
                const entry = phase.entering;
                var fresh: Registers = undefined;
                try readRegisters(stopped_pid, &fresh);
                setDarwinEntry(&fresh, entry.entry, entry.stack);
                try writeRegisters(stopped_pid, &fresh);
                // The native launcher has published the guest process name and
                // mapped its executable. AppKit can now find it in the guest list.
                try completeSpawn(&processes, stopped_pid, 0);
                publishProcessEvent(&processes, stopped_pid, state.task_generation, EventSource.note_exec, null);
                state.workqueue.closeSources(allocator);
                if (state.socket_path_fd) |fd| _ = linux.close(fd);
                state.event_queues.deinit(allocator);
                state.guarded_descriptors.deinit(allocator);
                state.authorized_unix_streams.deinit(allocator);
                state.fork_descriptor_closes.deinit(allocator);
                state.event_registrations.deinit(allocator);
                for (state.event_sources.items) |source| source.deinit();
                state.event_sources.deinit(allocator);
                deinitMachMemory(state, allocator);
                deinitLocalPorts(state, allocator);
                state.port_memberships.deinit(allocator);
                MachMapping.deinit(&state.mach_mappings, allocator);
                if (signal_frames.fetchRemove(stopped_pid)) |removed| {
                    var stack = removed.value;
                    stack.deinit(allocator);
                }
                next_task_generation = std.math.add(u32, next_task_generation, 1) catch return error.GuestTaskPortExhausted;
                var inherited_actions = state.signal_actions;
                for (&inherited_actions) |*action| {
                    action.* = .{ .handler = @intFromBool(action.handler == 1) };
                }
                state.* = .{
                    .signal_actions = inherited_actions,
                    .working_directory = entry.cwd,
                    .executable_identity = entry.identity,
                    .guest_sandbox = state.guest_sandbox,
                    .scratch_slot = state.scratch_slot,
                    .next_local_port = state.next_local_port,
                    .bootstrap_port = state.bootstrap_port,
                    .exception_port_metadata = state.exception_port_metadata,
                    .registered_ports = state.registered_ports,
                    .next_memory_port = state.next_memory_port,
                    .task_generation = state.task_generation,
                    .namespace_pid = state.namespace_pid,
                    .job_client = state.job_client,
                    .audit_pid_version = next_task_generation,
                    .task_category = state.task_category,
                };
                deliverPortNotifications(&processes, mach_wake_words);
            }
            try request(ptrace.SYSCALL, stopped_pid, 0, 0);
            continue;
        }
        const argument_stop = arm and status >> 16 == ptrace.EVENT.SECCOMP;
        if (!argument_stop and stop_signal != (@backingInt(linux.SIG.TRAP) | 0x80)) {
            if (!arm and stop_signal == @backingInt(linux.SIG.SEGV) and status >> 16 == 0) {
                const emulated = emulateTimestampCounter(stopped_pid) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                if (emulated) {
                    request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    continue;
                }
            }
            if (stop_signal == @backingInt(linux.SIG.TRAP)) {
                if (signal_frames.getPtr(stopped_pid)) |stack| {
                    var current: Registers = undefined;
                    readRegisters(stopped_pid, &current) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    if (returnsFromSignalHandler(current, restorer)) {
                        var frame = stack.pop().?;
                        if (stack.items.len == 0) {
                            var removed = signal_frames.fetchRemove(stopped_pid).?;
                            removed.value.deinit(allocator);
                        }
                        frame.restore(stopped_pid) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                        state.event_batch = frame.event_batch;
                        request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                        continue;
                    }
                }
            }
            const darwin_signal = darwinWaitSignal(stop_signal);
            if (hostSignal(darwin_signal) == @as(linux.SIG, @fromBackingInt(@as(u32, stop_signal)))) {
                for (task_state.event_sources.items) |source| {
                    if (source.filter == EventSource.signal_filter and source.ident == darwin_signal)
                        _ = triggerEventSource(source.descriptor);
                }
            }
            signal_delivery: {
                const signal_kind = GuestSignal.fromLinux(stop_signal) orelse break :signal_delivery;
                const action = &task_state.signal_actions[@backingInt(signal_kind)];
                if (action.handler == 0 and signal_kind.dumpsCore()) break :signal_delivery;
                if (signal_kind == .child and action.handler > 1 and action.flags & 0x8 != 0) {
                    var info: linux.siginfo_t = undefined;
                    request(ptrace.GETSIGINFO, stopped_pid, 0, @intFromPtr(&info)) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    if (info.code == @backingInt(linux.CLD.STOPPED) or info.code == @backingInt(linux.CLD.CONTINUED)) {
                        request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                        continue;
                    }
                }
                if (action.handler > 1) {
                    var frame = try GuestSignalFrame.capture(stopped_pid, signal_kind, action.*, state.suspend_mask);
                    frame.event_batch = state.event_batch;
                    var handler = frame.regs;
                    if (arm) {
                        handler.x[0] = @backingInt(signal_kind);
                        handler.x[30] = restorer;
                        handler.pc = action.handler;
                    } else {
                        handler.rdi = @backingInt(signal_kind);
                        handler.rip = action.handler;
                        handler.eflags &= ~@as(usize, 0x400); // The SysV ABI clears DF at calls.
                    }
                    if (action.flags & 1 != 0 and state.signal_stack.flags != GuestSignalStack.disabled and !state.signal_stack.contains(stackPointer(handler)))
                        setStackPointer(&handler, state.signal_stack.base + state.signal_stack.size);
                    // Preserve the interrupted frame's 128-byte Darwin red zone.
                    setStackPointer(&handler, std.mem.alignBackward(usize, stackPointer(handler) -| 128, 16));
                    prepareSignalHandler(stopped_pid, signal_kind, state.signal_stack, &frame, &handler, action.flags & GuestSignalAction.siginfo != 0, restorer) catch |err| switch (err) {
                        error.TraceeUnavailable => continue :trace_events,
                        error.GuestSignalStackUnavailable => {
                            // Capture applied the handler's mask. Roll it back when delivery fails.
                            request(ptrace.SETSIGMASK, stopped_pid, @sizeOf(linux.sigset_t), @intFromPtr(&frame.mask)) catch |restore_err| {
                                if (restore_err == error.TraceeUnavailable) continue :trace_events;
                                return restore_err;
                            };
                            kernel_log.print("brackish: could not write signal {d} frame for guest thread {d}, interrupted PC 0x{x}, SP 0x{x}, frame SP 0x{x}\n", .{ darwin_signal, stopped_pid, instructionPointer(frame.regs), stackPointer(frame.regs), stackPointer(handler) });
                            break :signal_delivery;
                        },
                        else => return err,
                    };
                    const saved = try signal_frames.getOrPut(allocator, stopped_pid);
                    if (!saved.found_existing) saved.value_ptr.* = .empty;
                    try saved.value_ptr.append(allocator, frame);
                    state.event_batch = null;
                    state.suspend_mask = null;
                    if (action.flags & 4 != 0) action.* = .{}; // SA_RESETHAND
                    writeRegisters(stopped_pid, &handler) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                } else {
                    const deliver = if (signal_kind == .child or signal_kind == .resize or signal_kind == .information or action.handler == 1) 0 else stop_signal;
                    request(ptrace.SYSCALL, stopped_pid, 0, deliver) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                }
                continue;
            }
            if (stop_signal == @backingInt(linux.SIG.CONT) or stop_signal == @backingInt(linux.SIG.STOP)) {
                request(ptrace.SYSCALL, stopped_pid, 0, stop_signal) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                continue;
            }
            var fault_regs: Registers = undefined;
            if (readRegisters(stopped_pid, &fault_regs)) |_| {
                const pc = if (arm) fault_regs.pc else fault_regs.rip;
                const sp = if (arm) fault_regs.sp else fault_regs.rsp;
                const process_pid = state.thread_group orelse stopped_pid;
                const process_name = if (service != null and services[0] != null and service.?.pid == services[0].?.pid) " (coreaudiod)" else "";
                var maps: [64 * 1024]u8 = undefined;
                if (guest_process.mappedImage(stopped_pid, pc, &maps)) |image| {
                    kernel_log.print("brackish: guest signal {d}{s} in pid {d} thread {d} at PC 0x{x} ({s}+0x{x}), SP 0x{x}\n", .{ stop_signal, process_name, process_pid, stopped_pid, pc, image.name, image.offset, sp });
                } else {
                    kernel_log.print("brackish: guest signal {d}{s} in pid {d} thread {d} at PC 0x{x}, SP 0x{x}\n", .{ stop_signal, process_name, process_pid, stopped_pid, pc, sp });
                }
                if (stop_signal == @backingInt(linux.SIG.SEGV) or stop_signal == @backingInt(linux.SIG.BUS)) {
                    var fault: linux.siginfo_t = undefined;
                    if (request(ptrace.GETSIGINFO, stopped_pid, 0, @intFromPtr(&fault))) |_| {
                        if (fault.code > 0)
                            kernel_log.print("brackish: fault address 0x{x} (code {d})\n", .{ @intFromPtr(fault.fields.sigfault.addr), fault.code });
                    } else |_| {}
                }
                if (arm and fault_regs.x[30] >= 4) {
                    const caller = fault_regs.x[30] - 4;
                    if (guest_process.mappedImage(stopped_pid, caller, &maps)) |image| {
                        kernel_log.print("brackish: caller 0x{x} ({s}+0x{x})\n", .{ caller, image.name, image.offset });
                    } else {
                        kernel_log.print("brackish: caller 0x{x}\n", .{caller});
                    }
                    var frame_pointer = fault_regs.x[29];
                    var previous = sp;
                    for (0..16) |_| {
                        if (frame_pointer < previous or frame_pointer % 16 != 0 or frame_pointer - previous > 1024 * 1024) break;
                        var frame: [2]usize = undefined;
                        if (!readGuest(stopped_pid, frame_pointer, std.mem.asBytes(&frame)) or frame[1] < 4) break;
                        const return_site = frame[1] - 4;
                        if (guest_process.mappedImage(stopped_pid, return_site, &maps)) |image| {
                            kernel_log.print("brackish: frame 0x{x} ({s}+0x{x})\n", .{ return_site, image.name, image.offset });
                        } else {
                            kernel_log.print("brackish: frame 0x{x}\n", .{return_site});
                        }
                        if (frame[0] <= frame_pointer) break;
                        previous = frame_pointer;
                        frame_pointer = frame[0];
                    }
                }
            } else |_| {}
            // Preserve the guest signal for wait and kqueue without dumping the Linux process image.
            // Drain exit events for the whole thread group in the main wait
            // loop. Reaping only the leader can block behind stopped siblings.
            const group = state.thread_group orelse stopped_pid;
            const fatal = try fatal_child_signals.getOrPut(allocator, group);
            if (!fatal.found_existing) fatal.value_ptr.* = stop_signal;
            _ = linux.kill(group, .KILL);
            continue;
        }

        var info: SyscallInfo = undefined;
        // exit_group can invalidate a sibling's syscall stop before ptrace
        // reads it. Keep waiting for the thread group's exit events.
        request(ptrace.GET_SYSCALL_INFO, stopped_pid, @sizeOf(SyscallInfo), @intFromPtr(&info)) catch |err| switch (err) {
            error.TraceeUnavailable => continue :trace_events,
            else => return err,
        };
        // Linux may have advanced the thread to a non-syscall exit stop.
        // Read that event separately so its status is still reported.
        if (info.op == 0) continue;
        if (info.arch != (if (arm) @as(u32, 0xc00000b7) else 0xc000003e)) return error.UnexpectedSyscallArchitecture;
        if (argument_stop) {
            if (info.op != 3 or info.data[0] != arm_argument_stop) return error.UnexpectedSyscallStop;
            info.op = 1;
        }
        var regs: Registers = undefined;
        if (state.fork_close_registers) |saved| {
            if (info.op == 1) {
                if (info.data[0] != @backingInt(linux.SYS.close)) return error.UnexpectedSyscallStop;
                state.fork_close_started = true;
            } else if (info.op == 2 and state.fork_close_started) {
                _ = state.fork_descriptor_closes.pop();
                if (state.fork_descriptor_closes.items.len == 0) {
                    state.fork_descriptor_closes.deinit(allocator);
                    state.fork_descriptor_closes = .empty;
                    state.fork_close_registers = null;
                    state.fork_close_started = false;
                    regs = saved;
                    try writeRegisters(stopped_pid, &regs);
                    try startForkChild(stopped_pid, state);
                    continue;
                }
                regs = saved;
                rewindForHostCall(&regs, .close, .{ @intCast(state.fork_descriptor_closes.items[state.fork_descriptor_closes.items.len - 1]), 0, 0, 0, 0, 0 });
                try writeRegisters(stopped_pid, &regs);
            }
            try request(ptrace.SYSCALL, stopped_pid, 0, 0);
            continue;
        }
        if (state.spawned_exec) |*plan| {
            switch (info.op) {
                1 => {
                    const call = plan.runningCall(state);
                    if (info.data[0] != @backingInt(call.number)) return error.UnexpectedSyscallStop;
                    state.spawned_exec_started = true;
                },
                2 => if (state.spawned_exec_started) {
                    readRegisters(stopped_pid, &regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    const result = if (arm) regs.x[0] else regs.rax;
                    if (linux.errno(result) != .SUCCESS or state.spawned_exec_step == plan.execStep()) {
                        const errno = linux.errno(result);
                        try completeSpawn(&processes, stopped_pid, syscallError(if (errno == .SUCCESS) .NOEXEC else errno));
                        rewindForHostCall(&regs, .exit, .{ 127, 0, 0, 0, 0, 0 });
                        writeRegisters(stopped_pid, &regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                        request(ptrace.CONT, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                        continue;
                    }
                    if (state.spawned_open) |*opened| {
                        if (opened.closing) {
                            state.spawned_open = null;
                            state.spawned_exec_step += 1;
                        } else opened.closing = true;
                    } else {
                        const call = plan.callAt(state.spawned_exec_step);
                        if (call.number == .openat or call.number == .openat2) {
                            const action = plan.actions[state.spawned_exec_step - (plan.execStep() - plan.count)];
                            if (result != action.descriptor)
                                state.spawned_open = .{ .fd = result, .target = action.descriptor };
                        }
                        if (state.spawned_open == null) state.spawned_exec_step += 1;
                    }
                    const call = plan.runningCall(state);
                    rewindForHostCall(&regs, call.number, call.args);
                    writeRegisters(stopped_pid, &regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                },
                else => return error.UnexpectedSyscallStop,
            }
            request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
            continue;
        }
        var open_descriptor: ?linux.fd_t = null;
        var open_cloexec = false;
        var open_cookie: usize = undefined;
        defer if (open_descriptor) |fd| {
            _ = linux.close(fd);
        };
        switch (info.op) {
            1 => {
                if (state.pending and state.mach_receive_mapping != null) {
                    const mapping = state.mach_receive_mapping.?;
                    const call: linux.SYS = if (mapping.cleanup_result == null) .mmap else .munmap;
                    if (info.data[0] != @backingInt(call)) return error.UnexpectedSyscallStop;
                    request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    continue;
                }
                if (state.pending and state.psynch_cond != null) {
                    if (info.data[0] != @backingInt(linux.SYS.futex)) return error.UnexpectedSyscallStop;
                    request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    continue;
                }
                if (state.pending and state.mmap_retry != null) {
                    if (info.data[0] != @backingInt(linux.SYS.mmap)) return error.UnexpectedSyscallStop;
                    request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    continue;
                }
                if (state.timer_wait != null or state.mach_send_wait != null or (state.workloop_wait != null and state.workqueue_start == null)) {
                    if (info.data[0] != @backingInt(linux.SYS.futex)) return error.UnexpectedSyscallStop;
                    request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    continue;
                }
                if (state.workqueue_start) |pending| {
                    const call: linux.SYS = switch (pending.stage) {
                        .mapping => .mmap,
                        .guard => .mprotect,
                        .cloning => .clone,
                        .cleanup => .munmap,
                    };
                    if (info.data[0] != @backingInt(call)) return error.UnexpectedSyscallStop;
                    request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    continue;
                }
                if (state.terminating_thread) {
                    if (info.data[0] != @backingInt(linux.SYS.exit)) return error.UnexpectedSyscallStop;
                    request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    continue;
                }
                if (state.memory_advice) |advice| {
                    const expected: linux.SYS = switch (advice.stage) {
                        .inheritance => .madvise,
                        .protection => .mprotect,
                        .cleanup => .munmap,
                    };
                    if (info.data[0] != @backingInt(expected)) return error.UnexpectedSyscallStop;
                    request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    continue;
                }
                if (state.backing_map) |mapping| {
                    const expected: linux.SYS = switch (mapping.stage) {
                        .socket => .socket,
                        .connect => .connect,
                        .receive => .recvmsg,
                        .map => .mmap,
                        .close_descriptor, .close_socket => .close,
                    };
                    if (info.data[0] != @backingInt(expected)) return error.UnexpectedSyscallStop;
                    request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    continue;
                }
                if (state.positioned_write) |write| {
                    const expected: linux.SYS = switch (write.stage) {
                        .opening => return error.UnexpectedSyscallStop,
                        .writing => .pwritev,
                        .closing => .close,
                    };
                    if (info.data[0] != @backingInt(expected)) return error.UnexpectedSyscallStop;
                    request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    continue;
                }
                if (state.unix_connect_retry) |retry| {
                    const expected: linux.SYS = switch (retry.stage) {
                        .open => .openat2,
                        .connect => .connect,
                        .close => .close,
                    };
                    if (info.data[0] != @backingInt(expected)) return error.UnexpectedSyscallStop;
                    try request(ptrace.SYSCALL, stopped_pid, 0, 0);
                    continue;
                }
                if (state.pending and !state.forking) return error.UnexpectedSyscallStop;
                state.forking = false;
                state.spawn = null;
                readRegisters(stopped_pid, &regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                // Linux overwrites x0 with -ENOSYS when the incoming x8 selects
                // NO_SYSCALL. The ptrace entry record retains the original x0.
                const restore_entry_x0 = arm and regs.x[0] != info.data[1];
                if (restore_entry_x0) regs.x[0] = info.data[1];
                const number = if (arm) regs.x[16] else regs.orig_rax;
                if (arm and (number == machNumber(47) or number == bsdNumber(305) or number == bsdNumber(374) or number == bsdNumber(375)) and !argument_stop) {
                    // The normal entry stop hides x7. A seccomp event after
                    // entry exposes the original register before dispatch.
                    if (restore_entry_x0) writeRegisters(stopped_pid, &regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    var marker: i32 = arm_argument_stop;
                    var iov: std.posix.iovec = .{ .base = @ptrCast(&marker), .len = @sizeOf(i32) };
                    request(ptrace.SETREGSET, stopped_pid, 0x404, @intFromPtr(&iov)) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    continue;
                }
                state.emulated_result = null;
                state.vm_allocate = null;
                state.removed_mapping = null;
                state.framebuffer_unmap_message = null;
                state.mach_out_of_line = null;
                state.vm_status = false;
                state.thread_switch_wait = false;
                state.restore_args = null;
                state.return_pipe = false;
                state.return_drm_prime = false;
                state.return_interface_info = null;
                state.return_wait_status = false;
                state.return_waitid_info = false;
                state.return_rusage = null;
                state.return_thread_usage = false;
                state.return_dirents = false;
                state.return_poll = false;
                state.return_select = false;
                state.return_file_flags = false;
                state.return_pty_name = false;
                state.return_file_lock = false;
                state.return_socket_message = null;
                state.return_peer_credentials = false;
                state.return_socket_error = false;
                state.return_socket_timeout = null;
                state.return_socket_linger_ticks = null;
                state.socket_interface = null;
                state.return_pending_signals = false;
                state.return_waited_signal = false;
                state.return_interval_timer = null;
                state.ulock = null;
                state.ulock_no_errno = false;
                state.psynch_mutex_wait = null;
                state.darwin_errno_override = null;
                state.suspend_mask = null;
                state.return_socket_address = null;
                state.return_semaphore_set = null;
                state.event_change = null;
                state.return_events = null;
                state.return_timeout = false;
                state.return_dup_target = null;
                state.return_event_queue = false;
                state.duplicate_descriptor = null;
                state.translate_mapping = false;
                if (arm and number == 0x80000000 and regs.x[3] == 2) {
                    var base = regs.x[0];
                    var iov: std.posix.iovec = .{ .base = @ptrCast(&base), .len = @sizeOf(usize) };
                    request(ptrace.SETREGSET, stopped_pid, 0x401, @intFromPtr(&iov)) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err; // NT_ARM_TLS
                    state.emulated_result = 0;
                }
                if (!arm and number == x86_set_tsd_base) {
                    // The syscall entry stop writes these registers back.
                    regs.gs_base = regs.rdi;
                    state.emulated_result = 0;
                }
                if (number == (if (arm) @as(usize, 500) else 0x020001f4))
                    state.emulated_result = guestGetentropy(stopped_pid, if (arm) regs.x[0] else regs.rdi, if (arm) regs.x[1] else regs.rsi);
                var host_number: i32 = switch (number) {
                    (if (arm) @as(usize, 1) else 0x02000001) => @backingInt(linux.SYS.exit_group),
                    (if (arm) @as(usize, 3) else 0x02000003) => @backingInt(linux.SYS.read),
                    (if (arm) @as(usize, 4) else 0x02000004) => @backingInt(linux.SYS.write),
                    (if (arm) @as(usize, 396) else 0x0200018c) => @backingInt(linux.SYS.read),
                    (if (arm) @as(usize, 397) else 0x0200018d) => @backingInt(linux.SYS.write),
                    (if (arm) @as(usize, 74) else 0x0200004a) => @backingInt(linux.SYS.mprotect),
                    (if (arm) @as(usize, 20) else 0x02000014) => @backingInt(linux.SYS.getpid),
                    (if (arm) @as(usize, 372) else 0x02000174) => @backingInt(linux.SYS.gettid),
                    bsdNumber(153), bsdNumber(414) => @backingInt(linux.SYS.pread64),
                    bsdNumber(73) => @backingInt(linux.SYS.munmap),
                    bsdNumber(78) => @backingInt(linux.SYS.mincore),
                    bsdNumber(120), bsdNumber(411) => @backingInt(linux.SYS.readv),
                    bsdNumber(147) => @backingInt(linux.SYS.setsid),
                    bsdNumber(60) => @backingInt(linux.SYS.umask),
                    else => -1,
                };
                // issetugid. Guests never run set-user-ID or set-group-ID.
                if (number == bsdNumber(327)) state.emulated_result = 0;
                const args = syscallArguments(regs);
                if (number == bsdNumber(74) and
                    MachMapping.denies(task_state.mach_mappings.items, args[0], MachMapping.endOf(args[0], args[1]), args[2]))
                {
                    host_number = -1;
                    state.emulated_result = syscallError(.ACCES);
                }
                if (number == bsdNumber(73))
                    state.removed_mapping = .{ .start = args[0], .end = MachMapping.endOf(args[0], args[1]) };
                const file_profile = if (task_state.guest_sandbox) |*sandbox| sandbox.filesystem_policy else null;
                const metadata_policy = if (file_profile) |rules|
                    if (rules.allowsUnconditionally(sandbox_profile.file_read_metadata)) null else rules
                else
                    null;
                const filesystem_policy = if (file_profile) |rules|
                    if (needsOnlyMetadataChecks(rules)) null else rules
                else
                    null;
                switch (number) {
                    bsdNumber(55) => { // reboot
                        const halt = args[0] & 0x08 != 0; // RB_HALT
                        if (!starts_launchd or !halt) {
                            state.emulated_result = syscallError(.OPNOTSUPP);
                        } else if (!task_state.guest_init or task_state.guest_sandbox != null) {
                            state.emulated_result = syscallError(.PERM);
                        } else {
                            powering_off = true;
                            kernel_log.append("brackish: guest requested power-off\n");
                            state.emulated_result = if (linux.errno(linux.kill(main_pid, .KILL)) == .SUCCESS)
                                0
                            else
                                syscallError(.SRCH);
                        }
                    },
                    bsdNumber(116) => state.emulated_result = guestGettimeofday(stopped_pid, args),
                    bsdNumber(234)...bsdNumber(241) => state.emulated_result = guestExtendedAttributes(stopped_pid, root_fd, task_state.working_directory.path(), number, args, file_profile),
                    bsdNumber(268), bsdNumber(270) => {
                        // The profile format does not yet encode named semaphore rules.
                        state.emulated_result = if (task_state.guest_sandbox != null)
                            syscallError(.PERM)
                        else
                            named_semaphores.lookup(stopped_pid, args[0], args, task_state, number == bsdNumber(270), allocator);
                    },
                    bsdNumber(269), bsdNumber(271)...bsdNumber(273), bsdNumber(420) => named_sem: {
                        const handle = args[0] -| NamedSemaphores.handle_base;
                        state.emulated_result = syscallError(.INVAL);
                        if (args[0] < NamedSemaphores.handle_base or handle >= task_state.named_semaphore_handles.items.len)
                            break :named_sem;
                        const index = task_state.named_semaphore_handles.items[handle] orelse break :named_sem;
                        const item = &named_semaphores.entries.items[index].?;
                        const endpoint: mach.Endpoint = .{ .task = 0, .name = index };
                        state.emulated_result = 0;
                        switch (number) {
                            bsdNumber(269) => {
                                task_state.named_semaphore_handles.items[handle] = null;
                                item.references -= 1;
                                named_semaphores.collect(index);
                            },
                            bsdNumber(273) => {
                                if (!wakeSemaphoreWaiters(&processes, wake_words, endpoint, 0, false, false)) {
                                    if (item.value == NamedSemaphores.value_max) {
                                        state.emulated_result = syscallError(.OVERFLOW);
                                    } else item.value += 1;
                                }
                            },
                            else => {
                                if (item.value != 0) {
                                    item.value -= 1;
                                    break :named_sem;
                                }
                                if (number == bsdNumber(272)) {
                                    state.emulated_result = syscallError(.AGAIN);
                                    break :named_sem;
                                }
                                const slot = nextSemaphoreSlot(&processes) orelse {
                                    state.emulated_result = syscallError(.AGAIN);
                                    break :named_sem;
                                };
                                item.waiters += 1;
                                state.emulated_result = null;
                                prepareSemaphoreWait(&regs, state, wake_words, slot, endpoint, &semaphore_sequence, 0);
                                host_number = @backingInt(linux.SYS.futex);
                            },
                        }
                    },
                    bsdNumber(430) => make_fileport: {
                        const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
                        if (fd < 0 or fd == root_fd) {
                            state.emulated_result = syscallError(.BADF);
                            break :make_fileport;
                        }
                        const duplicate = duplicateThreadDescriptor(state.thread_group orelse stopped_pid, stopped_pid, fd);
                        if (linux.errno(duplicate) != .SUCCESS) {
                            state.emulated_result = @bitCast(duplicate);
                            break :make_fileport;
                        }
                        defer _ = linux.close(@intCast(duplicate));
                        const name = copyMachMemoryRight(task_state, .{ .fd = @intCast(duplicate), .size = 0, .fileport = true }) orelse {
                            state.emulated_result = syscallError(.AGAIN);
                            break :make_fileport;
                        };
                        state.emulated_result = 0;
                        if (!writeGuest(stopped_pid, args[1], std.mem.asBytes(&name))) {
                            dropMachMemoryRight(task_state, name);
                            state.emulated_result = syscallError(.FAULT);
                        }
                    },
                    bsdNumber(431) => make_file_descriptor: {
                        const name: u32 = @truncate(args[0]);
                        const object = for (task_state.memory_entries.items) |entry| {
                            if (entry.port == name and entry.object.fileport) break entry.object;
                        } else {
                            state.emulated_result = syscallError(.INVAL);
                            break :make_file_descriptor;
                        };
                        const duplicate = linux.fcntl(object.fd, linux.F.DUPFD_CLOEXEC, 0);
                        if (linux.errno(duplicate) != .SUCCESS) {
                            state.emulated_result = @bitCast(duplicate);
                            break :make_file_descriptor;
                        }
                        const rendezvous = memory_backing.Rendezvous.init() catch {
                            _ = linux.close(@intCast(duplicate));
                            state.emulated_result = syscallError(.NOMEM);
                            break :make_file_descriptor;
                        };
                        state.backing_map = .{
                            .rendezvous = rendezvous,
                            .backing = @intCast(duplicate),
                            .offset = 0,
                            .return_descriptor = true,
                            .mapping = syscallError(.IO),
                        };
                        state.restore_args = args;
                        setArguments(&regs, .{ linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0, 0, 0, 0 });
                        host_number = @backingInt(linux.SYS.socket);
                    },
                    bsdNumber(294) => {
                        // No shared region is installed. The all-ones sentinel
                        // disables map_with_linking, which is already unavailable.
                        state.emulated_result = if (args[0] == std.math.maxInt(usize)) 0 else syscallError(.INVAL);
                    },
                    bsdNumber(199) => {
                        const origin: u32 = switch (@as(u32, @truncate(args[2]))) {
                            3 => 4, // SEEK_HOLE
                            4 => 3, // SEEK_DATA
                            else => @truncate(args[2]),
                        };
                        if (@as(u32, @truncate(args[0])) == @as(u32, @intCast(root_fd))) {
                            state.emulated_result = syscallError(.BADF);
                        } else {
                            setArguments(&regs, .{ args[0], args[1], origin, 0, 0, 0 });
                            state.restore_args = args;
                            host_number = @backingInt(linux.SYS.lseek);
                        }
                    },
                    bsdNumber(301), bsdNumber(302) => psynch_mutex: {
                        if (args[0] == 0) {
                            state.emulated_result = syscallError(.INVAL);
                            break :psynch_mutex;
                        }
                        // pthread_mutex_t aligns its 64-bit sequence pair
                        // upward from the m_seq field at byte offset 32.
                        const address = std.math.add(usize, args[0], 39) catch {
                            state.emulated_result = syscallError(.FAULT);
                            break :psynch_mutex;
                        };
                        const unlock_generation = (address & ~@as(usize, 7)) + 4;
                        const flags: u32 = @truncate(args[4]);
                        const private = (flags & 0x30) != 0x10;
                        const waking = number == bsdNumber(302);
                        if (waking) {
                            setArguments(&regs, psynchMutexWakeArguments(unlock_generation, flags, @truncate(args[2])));
                            state.restore_args = args;
                            host_number = @backingInt(linux.SYS.futex);
                            break :psynch_mutex;
                        }
                        const op: u32 = @bitCast(linux.FUTEX_OP{ .cmd = .WAIT_BITSET, .private = private });
                        // Fairshare includes the current owner's ticket.
                        const owner: u32 = if ((flags >> 6) & 7 == 1) 0x100 else 0;
                        const ticket: u32 = @as(u32, @truncate(args[1])) & 0xffffff00;
                        const ticket_mask = @as(u32, 1) << @as(u5, @truncate(ticket >> 8));
                        var generation: u32 = undefined;
                        if (!readGuest(stopped_pid, unlock_generation, std.mem.asBytes(&generation))) {
                            state.emulated_result = syscallError(.FAULT);
                            break :psynch_mutex;
                        }
                        const waiting: PsynchMutexTicket = .{ .address = unlock_generation, .number = ticket, .owner = owner };
                        if (waiting.isReady(generation)) {
                            state.emulated_result = 0;
                            break :psynch_mutex;
                        }
                        state.psynch_mutex_wait = waiting;
                        setArguments(&regs, .{ unlock_generation, op, generation, 0, 0, ticket_mask });
                        state.restore_args = args;
                        host_number = @backingInt(linux.SYS.futex);
                    },
                    bsdNumber(303), bsdNumber(304), bsdNumber(305) => psynch_cond: {
                        const waiting = number == bsdNumber(305);
                        const broadcast = number == bsdNumber(303);
                        const sequence = std.math.add(usize, args[0], 24) catch {
                            state.emulated_result = syscallError(.FAULT);
                            break :psynch_cond;
                        };
                        if (args[0] == 0 or sequence & 3 != 0 or sequence > std.math.maxInt(usize) - 8) {
                            state.emulated_result = syscallError(.INVAL);
                            break :psynch_cond;
                        }
                        const unlock_generation = sequence + (if (sequence & 7 == 0) @as(usize, 8) else 0);
                        var options: u32 = undefined;
                        if (!readGuest(stopped_pid, args[0] + 12, std.mem.asBytes(&options))) {
                            state.emulated_result = syscallError(.FAULT);
                            break :psynch_cond;
                        }
                        const private = options >> 30 != 1;
                        const op: u32 = @bitCast(linux.FUTEX_OP{ .cmd = if (waiting) .WAIT else .WAKE, .private = private });
                        if (!waiting) {
                            const target: u32 = if (broadcast) 0 else @truncate(args[3]);
                            if (private) {
                                const group = state.thread_group orelse stopped_pid;
                                var threads = processes.iterator();
                                while (threads.next()) |entry| {
                                    const thread = entry.value_ptr;
                                    const pending = thread.private_cond_wait orelse continue;
                                    if ((thread.thread_group orelse entry.key_ptr.*) != group or pending.address != unlock_generation) continue;
                                    if (target != 0 and thread.thread_port_name != target) continue;
                                    const word = &cond_wake_words[pending.slot];
                                    @atomicStore(u32, word, 1, .release);
                                    _ = linux.futex_3arg(word, .{ .cmd = .WAKE, .private = false }, 1);
                                }
                                state.emulated_result = 0;
                                break :psynch_cond;
                            }
                            if (target != 0) {
                                state.emulated_result = syscallError(.NOSYS);
                                break :psynch_cond;
                            }
                            // The guest publishes U before trapping. Waking
                            // only one futex waiter could pick a later arrival
                            // instead of a waiter already present at signal.
                            setArguments(&regs, .{ unlock_generation, op, std.math.maxInt(i32), 0, 0, 0 });
                            state.psynch_cond = .signal;
                            state.restore_args = args;
                            host_number = @backingInt(linux.SYS.futex);
                            break :psynch_cond;
                        }
                        var timeout: [2]usize = undefined;
                        if (arm) {
                            timeout = .{ regs.x[6], regs.x[7] };
                        } else if (!readGuest(stopped_pid, regs.rsp +% @sizeOf(usize), std.mem.asBytes(&timeout))) {
                            state.emulated_result = syscallError(.FAULT);
                            break :psynch_cond;
                        }
                        const seconds: i64 = @bitCast(timeout[0]);
                        const nanoseconds: u32 = @truncate(timeout[1]);
                        if (seconds < 0 or nanoseconds >= std.time.ns_per_s) {
                            state.emulated_result = syscallError(.INVAL);
                            break :psynch_cond;
                        }
                        const duration: linux.kernel_timespec = .{ .sec = seconds, .nsec = nanoseconds };
                        const timed = seconds != 0 or nanoseconds != 0;
                        if (timed and !writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&duration))) return error.GuestScratchUnavailable;
                        var wait_args: [6]usize = .{ unlock_generation, op, @as(u32, @truncate(args[2])), if (timed) scratch_address else 0, 0, 0 };
                        var mutex_wake: ?[6]usize = null;
                        if (args[3] != 0) {
                            const mutex = std.math.add(usize, args[3], 39) catch {
                                state.emulated_result = syscallError(.FAULT);
                                break :psynch_cond;
                            };
                            mutex_wake = psynchMutexWakeArguments((mutex & ~@as(usize, 7)) + 4, @truncate(args[5]), @truncate(args[4] >> 32));
                        }
                        if (private) {
                            var generation: u32 = undefined;
                            if (!readGuest(stopped_pid, unlock_generation, std.mem.asBytes(&generation))) {
                                state.emulated_result = syscallError(.FAULT);
                                break :psynch_cond;
                            }
                            var used: SlotMask = 0;
                            var threads = processes.valueIterator();
                            while (threads.next()) |thread| {
                                if (thread.private_cond_wait) |pending| used |= slotBit(pending.slot);
                            }
                            const slot = @ctz(~used);
                            if (slot == scratch_slots) {
                                state.emulated_result = syscallError(.AGAIN);
                                break :psynch_cond;
                            }
                            const word = &cond_wake_words[slot];
                            @atomicStore(u32, word, @intFromBool(generation != @as(u32, @truncate(args[2]))), .release);
                            wait_args[0] = @intFromPtr(word);
                            wait_args[1] = @as(u32, @bitCast(linux.FUTEX_OP{ .cmd = .WAIT, .private = false }));
                            wait_args[2] = 0;
                            state.private_cond_wait = .{ .address = unlock_generation, .slot = slot };
                        }
                        if (mutex_wake) |wake_args| {
                            setArguments(&regs, wake_args);
                            state.psynch_cond = .{ .unlock = wait_args };
                        } else {
                            setArguments(&regs, wait_args);
                            state.psynch_cond = .wait;
                        }
                        state.restore_args = args;
                        host_number = @backingInt(linux.SYS.futex);
                    },
                    bsdNumber(312) => state.emulated_result = 0, // No separately queued preposts.
                    bsdNumber(515), bsdNumber(516), bsdNumber(544) => ulock_call: {
                        const waking = number == bsdNumber(516);
                        const operation: u32 = @truncate(args[0]);
                        const opcode: u32 = operation & 0xff;
                        const unfair = opcode == 2;
                        const wide = opcode == 5 or opcode == 6;
                        const private = opcode == 1 or unfair or opcode == 5;
                        const no_errno: u32 = 0x01000000;
                        const wake_all: u32 = 0x100;
                        const wait_hints: u32 = 0x10000 | 0x40000; // Workqueue contention and adaptive spinning.
                        const cancel_point: u32 = 0x20000;
                        const allow_non_owner: u32 = 0x400;
                        const allowed_flags = no_errno | (if (waking)
                            wake_all | (if (unfair) allow_non_owner else 0)
                        else
                            cancel_point | (if (unfair) wait_hints else 0));
                        state.ulock_no_errno = operation & no_errno != 0;
                        const alignment: usize = if (wide) @alignOf(u64) else @alignOf(u32);
                        if ((!wide and !unfair and opcode != 1 and opcode != 3) or operation & ~(0xff | allowed_flags) != 0 or
                            args[1] == 0 or args[1] % alignment != 0)
                        {
                            state.emulated_result = syscallError(.INVAL);
                            break :ulock_call;
                        }
                        const futex_op: linux.FUTEX_OP = .{ .cmd = if (waking) .WAKE else .WAIT, .private = private };
                        const command: u32 = @bitCast(futex_op);
                        if (waking) {
                            // XNU reports remaining waiters to the lock acquirer.
                            // Wake all unfair-lock waiters so losers can set the
                            // contention bit again before re-entering the futex.
                            const count: usize = if (unfair or operation & wake_all != 0) std.math.maxInt(i32) else 1;
                            setArguments(&regs, .{ args[1], command, count, 0, 0, 0 });
                            host_number = @backingInt(linux.SYS.futex);
                        } else {
                            if (!wide and args[2] > std.math.maxInt(u32)) {
                                state.emulated_result = 0; // A 32-bit value cannot match.
                                break :ulock_call;
                            }
                            const ns = if (number == bsdNumber(515)) @as(u64, @as(u32, @truncate(args[3]))) * std.time.ns_per_us else args[3];
                            // Linux supports 32-bit futex words. For a Darwin
                            // 64-bit word, wait on both halves and wake at its
                            // base address. waitv rechecks both after our read.
                            var timeout_address = scratch_address;
                            if (wide) {
                                var current: u64 = undefined;
                                if (!readGuest(stopped_pid, args[1], std.mem.asBytes(&current))) {
                                    state.emulated_result = syscallError(.FAULT);
                                    break :ulock_call;
                                }
                                if (current != args[2]) {
                                    state.emulated_result = 0;
                                    break :ulock_call;
                                }
                                const flags: linux.FUTEX2_FLAGS = .{ .size = .U32, .private = private };
                                const waiters = [2]linux.futex2_waitone{
                                    .{ .val = @as(u32, @truncate(args[2])), .uaddr = args[1], .flags = flags },
                                    .{ .val = args[2] >> 32, .uaddr = args[1] + 4, .flags = flags },
                                };
                                if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&waiters))) return error.GuestScratchUnavailable;
                                timeout_address += @sizeOf(@TypeOf(waiters));
                            }
                            if (ns != 0) {
                                var timeout: linux.kernel_timespec = .{
                                    .sec = @intCast(ns / std.time.ns_per_s),
                                    .nsec = @intCast(ns % std.time.ns_per_s),
                                };
                                if (wide) {
                                    var now: linux.timespec = undefined;
                                    const sampled = linux.clock_gettime(.MONOTONIC, &now);
                                    if (linux.errno(sampled) != .SUCCESS) {
                                        state.emulated_result = @bitCast(sampled);
                                        break :ulock_call;
                                    }
                                    timeout.nsec += now.nsec;
                                    timeout.sec += now.sec + @divTrunc(timeout.nsec, std.time.ns_per_s);
                                    timeout.nsec = @mod(timeout.nsec, std.time.ns_per_s);
                                }
                                if (!writeGuest(stopped_pid, timeout_address, std.mem.asBytes(&timeout))) return error.GuestScratchUnavailable;
                            }
                            const timeout_ptr = if (ns != 0) timeout_address else 0;
                            if (wide) {
                                setArguments(&regs, .{ scratch_address, 2, 0, timeout_ptr, @backingInt(linux.clockid_t.MONOTONIC), 0 });
                                host_number = @backingInt(linux.SYS.futex_waitv);
                            } else {
                                setArguments(&regs, .{ args[1], command, args[2], timeout_ptr, 0, 0 });
                                host_number = @backingInt(linux.SYS.futex);
                            }
                        }
                        state.restore_args = args;
                        state.ulock = if (waking) .wake else .wait;
                    },
                    bsdNumber(83), bsdNumber(86) => interval_timer: {
                        const set = number == bsdNumber(83);
                        const selector: u32 = @truncate(args[0]);
                        if (selector > 2) {
                            state.emulated_result = syscallError(.INVAL);
                            break :interval_timer;
                        }
                        const output = if (set) args[2] else args[1];
                        if (output == 0 and (!set or args[1] == 0)) {
                            state.emulated_result = if (set) 0 else syscallError(.FAULT);
                            break :interval_timer;
                        }
                        if (output != 0) {
                            var original: [2]DarwinTimeval = undefined;
                            if (!readGuest(stopped_pid, output, std.mem.asBytes(&original)) or
                                !writeGuest(stopped_pid, output, std.mem.asBytes(&original)))
                            {
                                state.emulated_result = syscallError(.FAULT);
                                break :interval_timer;
                            }
                            state.return_interval_timer = output;
                        }
                        if (set and args[1] != 0) {
                            var incoming: [2]DarwinTimeval = undefined;
                            if (!readGuest(stopped_pid, args[1], std.mem.asBytes(&incoming))) {
                                state.emulated_result = syscallError(.FAULT);
                                break :interval_timer;
                            }
                            var host: [2]linux.timeval = undefined;
                            for (&host, incoming) |*item, value| {
                                item.* = .{ .sec = value.sec, .usec = value.usec };
                            }
                            const input_address = scratch_address + @sizeOf(@TypeOf(host));
                            if (!writeGuest(stopped_pid, input_address, std.mem.asBytes(&host))) return error.GuestScratchUnavailable;
                            setArguments(&regs, .{ selector, input_address, if (output == 0) 0 else scratch_address, 0, 0, 0 });
                            host_number = @backingInt(linux.SYS.setitimer);
                        } else {
                            setArguments(&regs, .{ selector, scratch_address, 0, 0, 0, 0 });
                            host_number = @backingInt(linux.SYS.getitimer);
                        }
                        state.restore_args = args;
                    },
                    bsdNumber(81) => {
                        setArguments(&regs, .{ 0, 0, 0, 0, 0, 0 });
                        state.restore_args = args;
                        host_number = @backingInt(linux.SYS.getpgid);
                    },
                    bsdNumber(82) => host_number = @backingInt(linux.SYS.setpgid),
                    bsdNumber(151), bsdNumber(310) => {
                        const target: linux.pid_t = @bitCast(@as(u32, @truncate(args[0])));
                        if (target == 0 or (if (task_state.namespace_pid != null)
                            target > 0 and resolveGuestPid(&processes, task_state, @intCast(target)) != null
                        else
                            processes.contains(target) or guest_process.contains(session, target)))
                        {
                            host_number = if (number == bsdNumber(310)) @backingInt(linux.SYS.getsid) else @backingInt(linux.SYS.getpgid);
                        } else {
                            state.emulated_result = syscallError(.SRCH);
                        }
                    },
                    bsdNumber(4), bsdNumber(397) => {
                        state.writing_kernel_log = (args[0] == 1 or args[0] == 2) and service != null;
                        if (socketNoSigpipe(stopped_pid, root_fd, args[0], &socket_signal_options)) {
                            setArguments(&regs, .{ args[0], args[1], args[2], linux.MSG.NOSIGNAL, 0, 0 });
                            state.restore_args = args;
                            host_number = @backingInt(linux.SYS.sendto);
                        }
                    },
                    bsdNumber(121), bsdNumber(412) => {
                        state.writing_kernel_log = (args[0] == 1 or args[0] == 2) and service != null;
                        host_number = @backingInt(linux.SYS.writev);
                        if (socketNoSigpipe(stopped_pid, root_fd, args[0], &socket_signal_options)) {
                            var header: [@sizeOf(linux.msghdr)]u8 = @splat(0);
                            std.mem.writeInt(usize, header[@offsetOf(linux.msghdr, "iov")..][0..@sizeOf(usize)], args[1], .little);
                            std.mem.writeInt(usize, header[@offsetOf(linux.msghdr, "iovlen")..][0..@sizeOf(usize)], args[2], .little);
                            if (!writeGuest(stopped_pid, scratch_address, &header)) return error.GuestScratchUnavailable;
                            setArguments(&regs, .{ args[0], scratch_address, linux.MSG.NOSIGNAL, 0, 0, 0 });
                            state.restore_args = args;
                            host_number = @backingInt(linux.SYS.sendmsg);
                        }
                    },
                    bsdNumber(154), bsdNumber(415), bsdNumber(540), bsdNumber(541), bsdNumber(542), bsdNumber(543) => positioned_io: {
                        const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
                        if (fd < 0 or fd == root_fd) {
                            state.emulated_result = syscallError(.BADF);
                            break :positioned_io;
                        }
                        if (@as(i64, @bitCast(args[3])) < 0) {
                            state.emulated_result = syscallError(.INVAL);
                            break :positioned_io;
                        }
                        var host_args: [6]usize = .{ args[0], args[1], args[2], args[3], 0, 0 };
                        const reading = number == bsdNumber(540) or number == bsdNumber(542);
                        if (!reading) {
                            if (number == bsdNumber(154) or number == bsdNumber(415)) {
                                const iov = [2]usize{ args[1], args[2] };
                                if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&iov))) return error.GuestScratchUnavailable;
                                host_args[1] = scratch_address;
                                host_args[2] = 1;
                            }
                            const status_flags = guestDescriptorFlags(stopped_pid, fd) orelse {
                                state.emulated_result = syscallError(.BADF);
                                break :positioned_io;
                            };
                            var descriptor_stat: filesystem.Stat64 = undefined;
                            const append_file = status_flags.APPEND and status_flags.ACCMODE != .RDONLY and
                                linux.errno(readGuestDescriptorStat(stopped_pid, root_fd, fd, &descriptor_stat)) == .SUCCESS and
                                descriptor_stat.mode & linux.S.IFMT == linux.S.IFREG;
                            if (append_file) {
                                // OverlayFS can honor O_APPEND even with RWF_NOAPPEND.
                                // Reopen the same file without changing the original OFD.
                                var path_buffer: [64]u8 = undefined;
                                const path = std.fmt.bufPrintSentinel(&path_buffer, "/proc/self/fd/{d}", .{fd}, 0) catch unreachable;
                                const path_address = scratch_address + 2 * @sizeOf(usize);
                                if (!writeGuest(stopped_pid, path_address, path[0 .. path.len + 1])) return error.GuestScratchUnavailable;
                                const flags: linux.O = .{
                                    .ACCMODE = .WRONLY,
                                    .CLOEXEC = true,
                                    .NONBLOCK = true,
                                    .SYNC = status_flags.SYNC,
                                    .DSYNC = status_flags.DSYNC,
                                    .DIRECT = status_flags.DIRECT,
                                };
                                // Keep guest handlers out of the internal open/write/close sequence.
                                var mask: linux.sigset_t = undefined;
                                request(ptrace.GETSIGMASK, stopped_pid, @sizeOf(linux.sigset_t), @intFromPtr(&mask)) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                                const blocked: linux.sigset_t = @splat(std.math.maxInt(@typeInfo(linux.sigset_t).array.child));
                                request(ptrace.SETSIGMASK, stopped_pid, @sizeOf(linux.sigset_t), @intFromPtr(&blocked)) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                                state.positioned_write = .{ .args = host_args, .mask = mask, .syscall_register = if (arm) regs.x[8] else 0 };
                                host_args = .{ @as(u32, @bitCast(@as(i32, linux.AT.FDCWD))), path_address, @as(u32, @bitCast(flags)), 0, 0, 0 };
                            }
                        }
                        setArguments(&regs, host_args);
                        state.restore_args = args;
                        host_number = if (reading) @backingInt(linux.SYS.preadv) else if (state.positioned_write != null) @backingInt(linux.SYS.openat) else @backingInt(linux.SYS.pwritev);
                    },
                    bsdNumber(75) => advice_call: {
                        const advice: u32 = switch (@as(u32, @truncate(args[2]))) {
                            0 => linux.MADV.NORMAL,
                            1 => linux.MADV.RANDOM,
                            2 => linux.MADV.SEQUENTIAL,
                            3 => linux.MADV.WILLNEED,
                            // Darwin's hint preserves contents. Linux DONTNEED
                            // can immediately discard private dirty pages.
                            4 => linux.MADV.COLD,
                            5 => linux.MADV.FREE,
                            else => {
                                state.emulated_result = syscallError(.INVAL);
                                break :advice_call;
                            },
                        };
                        var host_args = args;
                        host_args[2] = advice;
                        setArguments(&regs, host_args);
                        state.restore_args = args;
                        host_number = @backingInt(linux.SYS.madvise);
                    },
                    bsdNumber(93), bsdNumber(394), bsdNumber(395), bsdNumber(407) => select_call: {
                        var host_args: [6]usize = undefined;
                        const precise = number == bsdNumber(394) or number == bsdNumber(395);
                        const prepared = prepareSelect(stopped_pid, root_fd, scratch_address, args, precise, &host_args);
                        if (prepared != 0) {
                            state.emulated_result = prepared;
                            break :select_call;
                        }
                        if (precise and args[5] != 0) {
                            var darwin_mask: u32 = undefined;
                            if (!readGuest(stopped_pid, args[5], std.mem.asBytes(&darwin_mask))) {
                                state.emulated_result = syscallError(.FAULT);
                                break :select_call;
                            }
                            const mask = hostSignalMask(darwin_mask);
                            const wait_mask = waitSignalMask(mask, &task_state.signal_actions);
                            const mask_address = scratch_address + select_timeout_offset + @sizeOf(linux.kernel_timespec);
                            const descriptor = [2]usize{ mask_address, @sizeOf(linux.sigset_t) };
                            host_args[5] = mask_address + @sizeOf(linux.sigset_t);
                            if (!writeGuest(stopped_pid, mask_address, std.mem.asBytes(&wait_mask)) or
                                !writeGuest(stopped_pid, host_args[5], std.mem.asBytes(&descriptor)))
                                return error.GuestScratchUnavailable;
                            state.suspend_mask = mask;
                        }
                        setArguments(&regs, host_args);
                        state.restore_args = args;
                        state.return_select = true;
                        host_number = @backingInt(linux.SYS.pselect6);
                    },
                    // XNU without CONFIG_AUDIT rejects the audit syscalls.
                    // Guest credential trailers are independent of audit sessions.
                    bsdNumber(350), bsdNumber(351), bsdNumber(353), bsdNumber(354), bsdNumber(357), bsdNumber(358), bsdNumber(359), bsdNumber(428), bsdNumber(429), bsdNumber(432) => state.emulated_result = syscallError(.NOSYS),
                    bsdNumber(333) => {
                        // Darwin libc queries this after EINTR. A successful
                        // query means cancellation was pending and consumed.
                        state.emulated_result = switch (@as(u32, @truncate(args[0]))) {
                            1, 2 => 0, // Enable or disable cancellation.
                            else => syscallError(.INVAL), // No cancellation pending.
                        };
                    },
                    bsdNumber(15) => state.emulated_result = guestChmod(stopped_pid, root_fd, task_state.working_directory.path(), -2, args[0], args[1], 0, filesystem_policy),
                    bsdNumber(16), bsdNumber(364) => state.emulated_result = guestChown(stopped_pid, root_fd, task_state.working_directory.path(), -2, args[0], @truncate(args[1]), @truncate(args[2]), if (number == bsdNumber(364)) 0x20 else 0, filesystem_policy),
                    bsdNumber(468) => state.emulated_result = guestChown(stopped_pid, root_fd, task_state.working_directory.path(), @bitCast(@as(u32, @truncate(args[0]))), args[1], @truncate(args[2]), @truncate(args[3]), args[4], filesystem_policy),
                    bsdNumber(123) => {
                        const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
                        if (fd < 0 or fd == root_fd) {
                            state.emulated_result = syscallError(.BADF);
                        } else if (filesystem_policy) |profile| {
                            const opened = duplicateThreadDescriptor(state.thread_group orelse stopped_pid, stopped_pid, fd);
                            state.emulated_result = if (linux.errno(opened) == .SUCCESS) result: {
                                const object: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
                                defer object.close();
                                break :result changeGuestOwner(stopped_pid, root_fd, object, @truncate(args[1]), @truncate(args[2]), profile);
                            } else @bitCast(opened);
                        } else {
                            host_number = @backingInt(linux.SYS.fchown);
                        }
                    },
                    bsdNumber(467) => state.emulated_result = guestChmod(stopped_pid, root_fd, task_state.working_directory.path(), @bitCast(@as(u32, @truncate(args[0]))), args[1], args[2], args[3], filesystem_policy),
                    bsdNumber(124) => {
                        const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
                        if (fd < 0 or fd == root_fd) {
                            state.emulated_result = syscallError(.BADF);
                        } else if (filesystem_policy) |profile| {
                            state.emulated_result = guestFchmod(state.thread_group orelse stopped_pid, stopped_pid, root_fd, fd, args[1], profile);
                        } else {
                            host_number = @backingInt(linux.SYS.fchmod);
                        }
                    },
                    bsdNumber(362) => {
                        state.return_event_queue = true;
                        setArguments(&regs, .{ 0, 0, 0, 0, 0, 0 });
                        state.restore_args = args;
                        host_number = @backingInt(linux.SYS.epoll_create1);
                    },
                    bsdNumber(375) => workloop_call: {
                        var flags: u32 = if (arm) @truncate(regs.x[7]) else undefined;
                        if (!arm and !readGuest(stopped_pid, regs.rsp +% (2 * @sizeOf(usize)), std.mem.asBytes(&flags))) {
                            state.emulated_result = syscallError(.FAULT);
                            break :workloop_call;
                        }
                        if (flags & 0x400 == 0 or flags & 0x60000 == 0x60000) {
                            state.emulated_result = syscallError(.INVAL);
                            break :workloop_call;
                        }
                        if (args[4] != 0 and flags & 2 == 0 and state.bound_workloop != args[0]) {
                            state.emulated_result = syscallError(.XDEV);
                            break :workloop_call;
                        }
                        const polling = flags & 2 == 0 and args[4] != 0;
                        var changes: [workqueue_event_capacity]DarwinEventQos = undefined;
                        if (flags & ~@as(u32, 0x60403) != 0 or args[2] > changes.len or
                            (polling and (flags & 1 == 0 or flags & 0x40000 != 0)))
                        {
                            state.emulated_result = syscallError(.NOSYS);
                            break :workloop_call;
                        }
                        const batch = changes[0..args[2]];
                        if (batch.len != 0 and !readGuest(stopped_pid, args[1], std.mem.sliceAsBytes(batch))) {
                            state.emulated_result = syscallError(.FAULT);
                            break :workloop_call;
                        }
                        var receipts: usize = 0;
                        var added: ?DarwinEventQos = null;
                        for (batch, 0..) |submitted, index| {
                            var event = submitted;
                            event.flags &= ~@as(u16, 0x40);
                            const port = task_state.local_ports.getPtr(std.math.cast(u32, event.ident) orelse 0);
                            const waits_for_owner = event.filter == -17 and event.fflags == 4;
                            const result = if (waits_for_owner and (event.ident != state.thread_port_name or index + 1 != batch.len or submitted.flags & 0x40 != 0))
                                syscallError(.INVAL)
                            else if ((event.filter == -1 or event.filter == -2) and (flags & 0x60000 == 0 or polling))
                                task_state.workqueue.changeDescriptor(allocator, state.thread_group orelse stopped_pid, stopped_pid, root_fd, args[0], event)
                            else
                                task_state.workqueue.changeWorkloop(allocator, stopped_pid, session, args[0], flags, event, port, if (event.filter == -5) processes.getPtr(std.math.cast(linux.pid_t, event.ident) orelse 0) else null);
                            var receipt_args = args;
                            receipt_args[3] = std.math.add(usize, args[3], receipts * @sizeOf(DarwinEventQos)) catch {
                                state.emulated_result = syscallError(.FAULT);
                                break :workloop_call;
                            };
                            receipt_args[4] -= receipts;
                            if (result == 0)
                                wakeWorkloopWaiter(&processes, workloop_wake_words, state.thread_group orelse stopped_pid, args[0], event);
                            if (waits_for_owner and result == 0 and receipts == 0) {
                                @atomicStore(u32, &workloop_wake_words[state.scratch_slot], 0, .release);
                                state.workloop_wait = .{ .id = args[0], .event = submitted, .receipt = if (args[4] == 0) 0 else args[3] };
                            }
                            // A drain still reports failed changes through the
                            // event list before processing ready events.
                            const count = finishWorkqueueChange(stopped_pid, receipt_args, flags | 2, submitted, if (waits_for_owner and result == 1) 0 else result);
                            if (count < 0) {
                                state.emulated_result = if (receipts == 0) count else @intCast(receipts);
                                break :workloop_call;
                            }
                            receipts += @intCast(count);
                            if (result == 0 and event.flags & 1 != 0 and event.flags & 0xa == 0) added = event;
                        }
                        state.emulated_result = @intCast(receipts);
                        defer if (state.workloop_wait != null and state.workqueue_start == null) {
                            state.restore_args = args;
                            state.emulated_result = null;
                            setArguments(&regs, workloopWaitArguments(&workloop_wake_words[state.scratch_slot]));
                            host_number = @backingInt(linux.SYS.futex);
                        };
                        if (polling and receipts == 0 and state.workloop_wait == null) {
                            var available: usize = if (arm) regs.x[6] else undefined;
                            if (!arm and !readGuest(stopped_pid, regs.rsp +% @sizeOf(usize), std.mem.asBytes(&available))) {
                                state.emulated_result = syscallError(.FAULT);
                                break :workloop_call;
                            }
                            state.emulated_result = drainWorkloop(stopped_pid, state.thread_group orelse stopped_pid, state.thread_port_name, task_state, args, available);
                            if (task_state.notification_queue_full) deliverPortNotifications(&processes, mach_wake_words);
                            break :workloop_call;
                        }
                        const event = added orelse break :workloop_call;
                        if (receipts != 0) break :workloop_call;
                        const registration = task_state.pthread_registration orelse break :workloop_call;
                        const length = startIdleEventWorker(&processes, stopped_pid, state, registration, event) orelse
                            break :workloop_call;
                        state.emulated_result = null;
                        state.restore_args = args;
                        setArguments(&regs, workqueueStackArguments(length));
                        host_number = @backingInt(linux.SYS.mmap);
                    },
                    bsdNumber(444) => descriptor_guard: {
                        const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
                        const old = task_state.guarded_descriptors.get(fd);
                        const flags = if (fd < 0 or fd == root_fd) null else guestDescriptorFlags(stopped_pid, fd);
                        const current_flags = flags orelse {
                            state.emulated_result = syscallError(.BADF);
                            break :descriptor_guard;
                        };
                        if (args[2] != @as(usize, if (old != null) 3 else 0) or
                            (args[1] == 0) != (old == null) or
                            args[4] != @as(usize, if (args[3] != 0) 3 else 0) or
                            (old == null and args[3] == 0))
                        {
                            state.emulated_result = syscallError(.INVAL);
                            break :descriptor_guard;
                        }
                        var previous: u64 = 0;
                        var replacement: u64 = 0;
                        var requested_flags: u32 = 0;
                        if ((args[1] != 0 and !readGuest(stopped_pid, args[1], std.mem.asBytes(&previous))) or
                            (args[3] != 0 and !readGuest(stopped_pid, args[3], std.mem.asBytes(&replacement))) or
                            (args[5] != 0 and !readGuest(stopped_pid, args[5], std.mem.asBytes(&requested_flags))))
                        {
                            state.emulated_result = syscallError(.FAULT);
                            break :descriptor_guard;
                        }
                        if (old != null and previous != old.?) {
                            state.emulated_result = syscallError(.PERM);
                            break :descriptor_guard;
                        }
                        if ((args[3] != 0 and replacement == 0) or requested_flags & ~@as(u32, 1) != 0) {
                            state.emulated_result = syscallError(.INVAL);
                            break :descriptor_guard;
                        }
                        const saved_flags: u32 = @as(u32, @intFromBool(current_flags.CLOEXEC)) | (if (old != null) @as(u32, 2) else 0);
                        if (args[5] != 0 and !writeGuest(stopped_pid, args[5], std.mem.asBytes(&saved_flags))) {
                            state.emulated_result = syscallError(.FAULT);
                            break :descriptor_guard;
                        }
                        if (old == null) try task_state.guarded_descriptors.ensureUnusedCapacity(allocator, 1);
                        const close_on_exec = if (args[3] != 0) 1 else if (args[5] != 0) requested_flags else @as(u32, @intFromBool(current_flags.CLOEXEC));
                        state.descriptor_guard_change = .{ .fd = fd, .guard = if (args[3] != 0) replacement else null };
                        setArguments(&regs, .{ @intCast(fd), linux.F.SETFD, close_on_exec, 0, 0, 0 });
                        state.restore_args = args;
                        host_number = @backingInt(linux.SYS.fcntl);
                    },
                    bsdNumber(443) => state.emulated_result = syscallError(.NOSYS),
                    bsdNumber(363), bsdNumber(369), bsdNumber(374) => kevent_call: {
                        const format: EventFormat = .fromSyscall(number);
                        const flags: u32 = if (state.event_batch) |batch| batch.flags else switch (format) {
                            .standard => 0,
                            .extended => @truncate(args[5]),
                            .qos => if (arm) @truncate(regs.x[7]) else blk: {
                                var stack_flags: u32 = undefined;
                                if (!readGuest(stopped_pid, regs.rsp +% (2 * @sizeOf(usize)), std.mem.asBytes(&stack_flags))) {
                                    state.emulated_result = syscallError(.FAULT);
                                    break :kevent_call;
                                }
                                break :blk stack_flags;
                            },
                        };
                        if (format == .qos and flags & 0x20 != 0) { // KEVENT_FLAG_WORKQ
                            const registration = task_state.pthread_registration orelse {
                                state.emulated_result = syscallError(.INVAL);
                                break :kevent_call;
                            };
                            if (!task_state.workqueue.open or flags & ~@as(u32, 0x23) != 0 or args[2] != 1) {
                                state.emulated_result = syscallError(.NOSYS);
                                break :kevent_call;
                            }
                            var change: DarwinEventQos = undefined;
                            if (!readGuest(stopped_pid, args[1], std.mem.asBytes(&change))) {
                                state.emulated_result = syscallError(.FAULT);
                                break :kevent_call;
                            }
                            if (change.filter == -1 or change.filter == -2 or change.filter == -5 or change.filter == -8) {
                                const submitted = change;
                                change.flags &= ~@as(u16, 0x40);
                                const ident = std.math.cast(u32, change.ident) orelse 0;
                                const result = switch (change.filter) {
                                    -1, -2 => task_state.workqueue.changeDescriptor(allocator, state.thread_group orelse stopped_pid, stopped_pid, root_fd, null, change),
                                    -5 => task_state.workqueue.changeWorkloop(allocator, stopped_pid, session, null, 0, change, null, processes.getPtr(std.math.cast(linux.pid_t, change.ident) orelse 0)),
                                    -8 => task_state.workqueue.changeMach(allocator, change, task_state.local_ports.getPtr(ident)),
                                    else => unreachable,
                                };
                                state.emulated_result = finishWorkqueueChange(stopped_pid, args, flags, submitted, result);
                                if ((change.filter == -1 or change.filter == -2 or change.filter == -5) and result == 0 and state.emulated_result.? == 0 and
                                    change.flags & 1 != 0 and change.flags & 0xa == 0)
                                {
                                    if (startIdleEventWorker(&processes, stopped_pid, state, registration, change)) |length| {
                                        state.emulated_result = null;
                                        state.restore_args = args;
                                        setArguments(&regs, workqueueStackArguments(length));
                                        host_number = @backingInt(linux.SYS.mmap);
                                    }
                                }
                                break :kevent_call;
                            }
                            if (change.filter != -10 or change.xflags != 0 or change.fflags & ~@as(u32, 0x01000000) != 0) {
                                state.emulated_result = finishWorkqueueChange(stopped_pid, args, flags, change, syscallError(.NOSYS));
                                break :kevent_call;
                            }
                            const submitted = change;
                            change.flags &= ~@as(u16, 0x40); // EV_RECEIPT
                            const events = &task_state.workqueue.user_events;
                            var existing: ?*?DarwinEventQos = null;
                            var existing_index: usize = 0;
                            var unused: ?*?DarwinEventQos = null;
                            for (events, 0..) |*event, index| {
                                if (event.*) |entry| {
                                    if (entry.ident == change.ident) {
                                        existing = event;
                                        existing_index = index;
                                    }
                                } else if (unused == null) unused = event;
                            }
                            if ((change.flags == 0x21 or change.flags == 0x25) and change.fflags == 0) { // EV_ADD | EV_CLEAR, optionally EV_ENABLE
                                const slot = existing orelse unused orelse {
                                    state.emulated_result = finishWorkqueueChange(stopped_pid, args, flags, submitted, syscallError(.NOMEM));
                                    break :kevent_call;
                                };
                                change.flags = 0x20;
                                slot.* = change;
                                state.emulated_result = finishWorkqueueChange(stopped_pid, args, flags, submitted, 0);
                                break :kevent_call;
                            }
                            const slot = existing orelse {
                                state.emulated_result = finishWorkqueueChange(stopped_pid, args, flags, submitted, syscallError(.NOENT));
                                break :kevent_call;
                            };
                            if (change.flags == 2 and change.fflags == 0) { // EV_DELETE
                                slot.* = null;
                                task_state.workqueue.pending_manager_events[existing_index] = null;
                                state.emulated_result = finishWorkqueueChange(stopped_pid, args, flags, submitted, 0);
                                break :kevent_call;
                            }
                            if (submitted.flags != 0 or change.fflags != 0x01000000) { // NOTE_TRIGGER
                                state.emulated_result = finishWorkqueueChange(stopped_pid, args, flags, submitted, syscallError(.NOSYS));
                                break :kevent_call;
                            }
                            const event = slot.*.?;
                            const priority: u32 = @bitCast(event.qos);
                            const manager: usize = if (priority & 0x02000000 != 0) 0x100000 else 0;
                            if (manager != 0) {
                                const group = state.thread_group orelse stopped_pid;
                                var threads = processes.iterator();
                                while (threads.next()) |thread| {
                                    const sibling = thread.value_ptr;
                                    if ((sibling.thread_group orelse thread.key_ptr.*) != group) continue;
                                    const running = if (sibling.workqueue_worker) |worker| worker.worker_flags orelse 0 else 0;
                                    const starting = if (sibling.workqueue_start) |pending|
                                        if (!pending.child_registered and pending.stage != .cleanup) pending.launch.worker_flags orelse 0 else 0
                                    else
                                        0;
                                    if ((starting | if (sibling.workqueue_retiring) @as(usize, 0) else running) & manager == 0) continue;
                                    task_state.workqueue.pending_manager_events[existing_index] = event;
                                    state.emulated_result = 0;
                                    break :kevent_call;
                                }
                            }
                            const slot_index = @ctz(availableThreadSlots(&processes));
                            if (slot_index == scratch_slots) {
                                state.emulated_result = finishWorkqueueChange(stopped_pid, args, flags, submitted, syscallError(.AGAIN));
                                break :kevent_call;
                            }
                            const qos_bits = (priority & 0x003fff00) >> 8;
                            const qos = if (@popCount(qos_bits) == 1 and qos_bits <= 32) @ctz(qos_bits) + 1 else 4;
                            const page = std.heap.pageSize();
                            const length = page + workqueue_stack_size + std.mem.alignForward(usize, registration.object_size, page);
                            state.workqueue_start = .{
                                .launch = .{
                                    .registration = registration,
                                    .args = @splat(0),
                                    .slot = slot_index,
                                    .worker_flags = 0x2c4000 | manager | qos, // KEVENT, NEWSPI, TSD_BASE_SET, QoS
                                    .worker_event = event,
                                },
                                .length = length,
                                .remaining_slots = 0,
                            };
                            state.restore_args = args;
                            setArguments(&regs, workqueueStackArguments(length));
                            host_number = @backingInt(linux.SYS.mmap);
                            break :kevent_call;
                        }
                        if (flags & ~@as(u32, 3) != 0) {
                            state.emulated_result = syscallError(.NOSYS);
                            break :kevent_call;
                        }
                        const queue_fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
                        const queue = task_state.event_queues.get(queue_fd) orelse {
                            state.emulated_result = syscallError(.BADF);
                            break :kevent_call;
                        };
                        if (args[2] > std.math.maxInt(i32) or args[4] > scratch_size / @sizeOf(linux.epoll_event)) {
                            state.emulated_result = syscallError(.INVAL);
                            break :kevent_call;
                        }
                        const change_index = if (state.event_batch) |batch| batch.next else 0;
                        if (change_index < args[2]) {
                            if (state.event_batch == null) state.event_batch = .{ .args = args, .number = number, .flags = flags };
                            var input: DarwinEvent64 = .{ .event = undefined };
                            var qos: DarwinEventQos = undefined;
                            const bytes = switch (format) {
                                .standard => std.mem.asBytes(&input.event)[0..],
                                .extended => std.mem.asBytes(&input)[0..],
                                .qos => std.mem.asBytes(&qos)[0..],
                            };
                            const address = std.math.add(usize, args[1], change_index * bytes.len) catch {
                                state.emulated_result = syscallError(.FAULT);
                                break :kevent_call;
                            };
                            if (args[1] == 0 or !readGuest(stopped_pid, address, bytes)) {
                                state.emulated_result = syscallError(.FAULT);
                                break :kevent_call;
                            }
                            var change = if (format == .qos) qos.event() else input.event;
                            state.event_batch.?.change = change;
                            // Timer leeway is advisory. Linux timerfd uses the
                            // requested deadline without extra coalescing.
                            const timer_leeway = change.filter == -7 and change.fflags & 0x10 != 0;
                            if (timer_leeway) {
                                if (format == .qos) qos.ext[1] = 0 else input.ext[1] = 0;
                            }
                            const has_extensions = if (format == .qos)
                                qos.xflags != 0 or !std.mem.allEqual(u64, &qos.ext, 0)
                            else
                                !std.mem.allEqual(u64, &input.ext, 0);
                            const mach_event = change.filter == EventSource.mach_filter;
                            if (has_extensions and !(mach_event and format == .extended)) {
                                state.emulated_result = syscallError(.NOSYS);
                                break :kevent_call;
                            }
                            change.flags &= ~@as(u16, 0x40); // EV_RECEIPT affects output, not registration.
                            if (change.filter == -7 or change.filter == -5 or change.filter == EventSource.user_filter or
                                change.filter == EventSource.signal_filter or change.filter == EventSource.vnode_filter or mach_event)
                            {
                                const target = if (change.filter == -5) resolveGuestPid(&processes, task_state, change.ident) else null;
                                const target_state = if (target) |target_pid| processes.getPtr(target_pid) else null;
                                state.emulated_result = changeEventSource(stopped_pid, state.thread_group orelse stopped_pid, root_fd, session, queue_fd, queue, change, input.ext, task_state, target, target_state, allocator);
                                break :kevent_call;
                            }
                            const descriptor_flags: u16 = 0x3b7; // ADD, DELETE, ENABLE, ONESHOT, CLEAR, DISPATCH2, VANISHED
                            if ((change.filter != -1 and change.filter != -2) or
                                (change.fflags != 0 and (change.fflags != 1 or change.data != 1)) or
                                change.flags & ~descriptor_flags != 0 or change.flags & 7 == 0)
                            {
                                state.emulated_result = syscallError(.NOSYS);
                                break :kevent_call;
                            }
                            const descriptor = std.math.cast(linux.fd_t, change.ident) orelse {
                                state.emulated_result = syscallError(.BADF);
                                break :kevent_call;
                            };
                            if (descriptor == root_fd) {
                                state.emulated_result = syscallError(.BADF);
                                break :kevent_call;
                            }
                            const entries = &task_state.event_registrations;
                            const existing = EventRegistration.find(entries.items, queue, descriptor);
                            var entry = if (existing) |index| entries.items[index] else EventRegistration{ .queue = queue, .descriptor = descriptor };
                            const direction = if (change.filter == -1) &entry.read else &entry.write;
                            const deleting = change.flags & 2 != 0;
                            const adding = change.flags & 1 != 0;
                            if ((deleting or !adding) and direction.* == null) {
                                state.emulated_result = syscallError(.NOENT);
                                break :kevent_call;
                            }
                            if (deleting) {
                                direction.* = null;
                            } else if (adding) {
                                direction.* = .{ .user_data = change.user_data, .flags = change.flags & 0x1b0 };
                            }
                            if (entry.read != null and entry.write != null and
                                ((entry.read.?.flags | entry.write.?.flags) & 0x90 != 0 or
                                    (entry.read.?.flags ^ entry.write.?.flags) & 0x20 != 0))
                            {
                                // epoll applies edge and one-shot modes to the whole descriptor.
                                state.emulated_result = syscallError(.NOSYS);
                                break :kevent_call;
                            }
                            const event_flags = if (entry.read orelse entry.write) |registration| registration.flags else 0;
                            const mask: u32 = (if (entry.read != null) @as(u32, linux.EPOLL.IN | linux.EPOLL.RDHUP) else 0) |
                                (if (entry.write != null) @as(u32, linux.EPOLL.OUT) else 0) |
                                (if (event_flags & 0x90 != 0) linux.EPOLL.ONESHOT else 0) |
                                (if (event_flags & 0x20 != 0) linux.EPOLL.ET else 0);
                            const op: usize = if (mask == 0) linux.EPOLL.CTL_DEL else if (existing != null) linux.EPOLL.CTL_MOD else linux.EPOLL.CTL_ADD;
                            if (existing == null) try entries.ensureUnusedCapacity(allocator, 1);
                            var event: linux.epoll_event = std.mem.zeroes(linux.epoll_event);
                            event.events = mask;
                            event.data.u64 = @intCast(descriptor);
                            if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&event))) return error.GuestScratchUnavailable;
                            setArguments(&regs, .{ @intCast(queue_fd), op, @intCast(descriptor), scratch_address, 0, 0 });
                            state.event_change = entry;
                            state.restore_args = args;
                            host_number = @backingInt(linux.SYS.epoll_ctl);
                        } else if (args[4] > 0 and flags & 2 == 0) {
                            state.event_batch = null;
                            var milliseconds: usize = @bitCast(@as(isize, -1));
                            const timeout_at = if (flags & 1 != 0) 0 else switch (format) {
                                .standard => args[5],
                                .qos => 0,
                                .extended => if (arm) regs.x[6] else blk: {
                                    var address: usize = undefined;
                                    if (!readGuest(stopped_pid, regs.rsp +% @sizeOf(usize), std.mem.asBytes(&address))) {
                                        state.emulated_result = syscallError(.FAULT);
                                        break :kevent_call;
                                    }
                                    break :blk address;
                                },
                            };
                            if (flags & 1 != 0) milliseconds = 0; // KEVENT_FLAG_IMMEDIATE.
                            if (timeout_at != 0) {
                                var timeout: linux.kernel_timespec = undefined;
                                if (!readGuest(stopped_pid, timeout_at, std.mem.asBytes(&timeout))) {
                                    state.emulated_result = syscallError(.FAULT);
                                    break :kevent_call;
                                }
                                if (timeout.sec < 0 or timeout.nsec < 0 or timeout.nsec >= std.time.ns_per_s) {
                                    state.emulated_result = syscallError(.INVAL);
                                    break :kevent_call;
                                }
                                const seconds: usize = @intCast(timeout.sec);
                                const fraction: usize = @intCast(@divTrunc(timeout.nsec + std.time.ns_per_ms - 1, std.time.ns_per_ms));
                                milliseconds = @min(std.math.maxInt(i32), seconds *| 1000 +| fraction);
                            }
                            setArguments(&regs, .{ @intCast(queue_fd), scratch_address, args[4], milliseconds, 0, 0 });
                            state.restore_args = args;
                            state.return_events = .{ .queue = queue, .format = format };
                            host_number = @backingInt(linux.SYS.epoll_pwait);
                        } else {
                            state.emulated_result = 0;
                        }
                    },
                    bsdNumber(105), bsdNumber(118) => socket_option: {
                        const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
                        if (fd < 0 or fd == root_fd) {
                            state.emulated_result = syscallError(.BADF);
                            break :socket_option;
                        }
                        const get = number == bsdNumber(118);
                        const ipv4_bound = args[1] == linux.IPPROTO.IP and args[2] == 25;
                        const ipv6_bound = args[1] == linux.IPPROTO.IPV6 and args[2] == 125;
                        if (ipv4_bound or ipv6_bound) {
                            const length_address = scratch_address + @sizeOf(u32);
                            const length: u32 = @sizeOf(u32);
                            if (get) {
                                var capacity: u32 = undefined;
                                if (!readGuest(stopped_pid, args[4], std.mem.asBytes(&capacity))) {
                                    state.emulated_result = syscallError(.FAULT);
                                    break :socket_option;
                                }
                                if (!writeGuest(stopped_pid, length_address, std.mem.asBytes(&length))) return error.GuestScratchUnavailable;
                                state.socket_interface = .{ .get = @min(capacity, length) };
                            } else {
                                if (@as(u32, @truncate(args[4])) < length) {
                                    state.emulated_result = syscallError(.INVAL);
                                    break :socket_option;
                                }
                                var index: [4]u8 = undefined;
                                if (!readGuest(stopped_pid, args[3], &index)) {
                                    state.emulated_result = syscallError(.FAULT);
                                    break :socket_option;
                                }
                                std.mem.reverse(u8, &index); // Linux expects the index in network byte order.
                                if (!writeGuest(stopped_pid, scratch_address, &index)) return error.GuestScratchUnavailable;
                                state.socket_interface = .set;
                            }
                            const option: u32 = if (ipv4_bound) 50 else 76; // IP_UNICAST_IF / IPV6_UNICAST_IF
                            setArguments(&regs, .{ args[0], args[1], option, scratch_address, if (get) length_address else length, 0 });
                            state.restore_args = args;
                            host_number = if (get) @backingInt(linux.SYS.getsockopt) else @backingInt(linux.SYS.setsockopt);
                            break :socket_option;
                        }
                        if (args[1] == 0xffff) { // Darwin SOL_SOCKET.
                            if (args[2] == 0x0080) { // Legacy SO_LINGER uses 100 Hz ticks.
                                const linger_size = @sizeOf(SocketLinger);
                                const length_address = scratch_address + linger_size;
                                const length: u32 = linger_size;
                                if (get) {
                                    var capacity: u32 = undefined;
                                    if (!readGuest(stopped_pid, args[4], std.mem.asBytes(&capacity))) {
                                        state.emulated_result = syscallError(.FAULT);
                                        break :socket_option;
                                    }
                                    if (!writeGuest(stopped_pid, length_address, std.mem.asBytes(&length))) return error.GuestScratchUnavailable;
                                    state.return_socket_linger_ticks = @min(capacity, linger_size);
                                } else {
                                    if (@as(u32, @truncate(args[4])) < linger_size) {
                                        state.emulated_result = syscallError(.INVAL);
                                        break :socket_option;
                                    }
                                    var linger: SocketLinger = undefined;
                                    if (!readGuest(stopped_pid, args[3], std.mem.asBytes(&linger))) {
                                        state.emulated_result = syscallError(.FAULT);
                                        break :socket_option;
                                    }
                                    // Linux accepts whole seconds. Round up so close does not
                                    // time out before the guest requested.
                                    const ticks = @max(0, linger.duration);
                                    linger.duration = @divTrunc(ticks, 100) + @intFromBool(@mod(ticks, 100) != 0);
                                    if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&linger))) return error.GuestScratchUnavailable;
                                }
                                setArguments(&regs, .{ args[0], linux.SOL.SOCKET, linux.SO.LINGER, scratch_address, if (get) length_address else linger_size, 0 });
                                state.restore_args = args;
                                host_number = if (get) @backingInt(linux.SYS.getsockopt) else @backingInt(linux.SYS.setsockopt);
                                break :socket_option;
                            }
                            if (args[2] == 0x1022) { // SO_NOSIGPIPE.
                                state.emulated_result = socketSigpipeOption(stopped_pid, root_fd, fd, get, args, &socket_signal_options, allocator);
                                break :socket_option;
                            }
                            if (args[2] == 0x1005 or args[2] == 0x1006) {
                                const option: u32 = if (args[2] == 0x1005) linux.SO.SNDTIMEO else linux.SO.RCVTIMEO;
                                const length_address = scratch_address + @sizeOf(linux.timeval);
                                const length: u32 = @sizeOf(linux.timeval);
                                if (get) {
                                    var capacity: u32 = undefined;
                                    if (!readGuest(stopped_pid, args[4], std.mem.asBytes(&capacity))) {
                                        state.emulated_result = syscallError(.FAULT);
                                        break :socket_option;
                                    }
                                    if (!writeGuest(stopped_pid, length_address, std.mem.asBytes(&length))) return error.GuestScratchUnavailable;
                                    state.return_socket_timeout = @min(capacity, @sizeOf(DarwinTimeval));
                                } else {
                                    if (@as(u32, @truncate(args[4])) < @sizeOf(DarwinTimeval)) {
                                        state.emulated_result = syscallError(.INVAL);
                                        break :socket_option;
                                    }
                                    var guest: DarwinTimeval = undefined;
                                    if (!readGuest(stopped_pid, args[3], std.mem.asBytes(&guest))) {
                                        state.emulated_result = syscallError(.FAULT);
                                        break :socket_option;
                                    }
                                    if (guest.sec < 0 or guest.usec < 0 or guest.usec >= std.time.us_per_s) {
                                        state.emulated_result = syscallError(.DOM);
                                        break :socket_option;
                                    }
                                    const host: linux.timeval = .{ .sec = guest.sec, .usec = guest.usec };
                                    if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&host))) return error.GuestScratchUnavailable;
                                }
                                setArguments(&regs, .{ args[0], linux.SOL.SOCKET, option, scratch_address, if (get) length_address else length, 0 });
                                state.restore_args = args;
                                host_number = if (get) @backingInt(linux.SYS.getsockopt) else @backingInt(linux.SYS.setsockopt);
                                break :socket_option;
                            }
                            const option: u32 = switch (args[2]) {
                                0x0002 => linux.SO.ACCEPTCONN,
                                0x0004 => linux.SO.REUSEADDR,
                                0x0008 => linux.SO.KEEPALIVE,
                                0x0020 => linux.SO.BROADCAST,
                                0x0100 => linux.SO.OOBINLINE,
                                0x0200 => linux.SO.REUSEPORT,
                                0x1001 => linux.SO.SNDBUF,
                                0x1002 => linux.SO.RCVBUF,
                                0x1007 => linux.SO.ERROR,
                                0x1008 => linux.SO.TYPE,
                                0x1080 => linux.SO.LINGER,
                                else => {
                                    state.emulated_result = syscallError(.NOPROTOOPT);
                                    break :socket_option;
                                },
                            };
                            if (get and option == linux.SO.ERROR) {
                                var length: u32 = undefined;
                                if (!readGuest(stopped_pid, args[4], std.mem.asBytes(&length))) {
                                    state.emulated_result = syscallError(.FAULT);
                                    break :socket_option;
                                }
                                if (length < @sizeOf(u32)) {
                                    state.emulated_result = syscallError(.INVAL);
                                    break :socket_option;
                                }
                                state.return_socket_error = true;
                            }
                            setArguments(&regs, .{ args[0], linux.SOL.SOCKET, option, args[3], args[4], 0 });
                            state.restore_args = args;
                            host_number = if (get) @backingInt(linux.SYS.getsockopt) else @backingInt(linux.SYS.setsockopt);
                            break :socket_option;
                        }
                        const ip_option: ?u32 = switch (args[1]) {
                            linux.IPPROTO.IP => switch (args[2]) {
                                3 => linux.IP.TOS,
                                4 => linux.IP.TTL,
                                9 => linux.IP.MULTICAST_IF,
                                10 => linux.IP.MULTICAST_TTL,
                                11 => linux.IP.MULTICAST_LOOP,
                                12 => linux.IP.ADD_MEMBERSHIP,
                                13 => linux.IP.DROP_MEMBERSHIP,
                                24 => linux.IP.RECVTTL,
                                26 => linux.IP.PKTINFO,
                                else => null,
                            },
                            linux.IPPROTO.TCP => switch (args[2]) {
                                1 => linux.TCP.NODELAY,
                                2 => linux.TCP.MAXSEG,
                                0x10 => linux.TCP.KEEPIDLE,
                                0x101 => linux.TCP.KEEPINTVL,
                                0x102 => linux.TCP.KEEPCNT,
                                else => null,
                            },
                            linux.IPPROTO.IPV6 => switch (args[2]) {
                                4 => linux.IPV6.UNICAST_HOPS,
                                9 => linux.IPV6.MULTICAST_IF,
                                10 => linux.IPV6.MULTICAST_HOPS,
                                11 => linux.IPV6.MULTICAST_LOOP,
                                12 => linux.IPV6.ADD_MEMBERSHIP,
                                13 => linux.IPV6.DROP_MEMBERSHIP,
                                27 => linux.IPV6.V6ONLY,
                                37 => linux.IPV6.RECVHOPLIMIT,
                                61 => linux.IPV6.RECVPKTINFO,
                                else => null,
                            },
                            else => null,
                        };
                        if (ip_option) |option| {
                            setArguments(&regs, .{ args[0], args[1], option, args[3], args[4], 0 });
                            state.restore_args = args;
                            host_number = if (get) @backingInt(linux.SYS.getsockopt) else @backingInt(linux.SYS.setsockopt);
                            break :socket_option;
                        }
                        if (!get or args[1] != 0 or (args[2] != 1 and args[2] != 2)) {
                            state.emulated_result = syscallError(.NOPROTOOPT);
                            break :socket_option;
                        }
                        const len: u32 = @sizeOf(LinuxPeerCredentials);
                        const length_address = scratch_address + len;
                        if (!writeGuest(stopped_pid, length_address, std.mem.asBytes(&len))) return error.GuestScratchUnavailable;
                        setArguments(&regs, .{ args[0], linux.SOL.SOCKET, linux.SO.PEERCRED, scratch_address, length_address, 0 });
                        state.restore_args = args;
                        state.return_peer_credentials = true;
                        host_number = @backingInt(linux.SYS.getsockopt);
                    },
                    bsdNumber(97) => {
                        const unix = args[0] == linux.AF.UNIX;
                        const ipv4 = args[0] == linux.AF.INET;
                        const ipv6 = args[0] == darwin_af_inet6;
                        if (!unix and !ipv4 and !ipv6) {
                            state.emulated_result = syscallError(.AFNOSUPPORT);
                        } else if (args[1] != linux.SOCK.STREAM and args[1] != linux.SOCK.DGRAM and !(unix and args[1] == linux.SOCK.SEQPACKET)) {
                            state.emulated_result = syscallError(.PROTOTYPE);
                        } else if (args[2] != 0 and (unix or (args[2] != 6 and args[2] != 17))) {
                            state.emulated_result = syscallError(.PROTONOSUPPORT);
                        } else {
                            if (ipv6) {
                                setArguments(&regs, .{ linux.AF.INET6, args[1], args[2], 0, 0, 0 });
                                state.restore_args = args;
                            }
                            host_number = @backingInt(linux.SYS.socket);
                        }
                    },
                    bsdNumber(98), bsdNumber(104), bsdNumber(409) => address_socket: {
                        const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
                        if (fd < 0 or fd == root_fd) {
                            state.emulated_result = syscallError(.BADF);
                            break :address_socket;
                        }
                        const binding = number == bsdNumber(104);
                        const blocked = GuestSandbox.blocksNetwork(task_state.guest_sandbox, binding);
                        const operation = if (binding) sandbox_profile.network_inbound else sandbox_profile.network_outbound;
                        const network_policy = if (blocked) if (task_state.guest_sandbox.?.socket_policy) |policy|
                            if (policy.hasFilteredRules(operation)) policy else null
                        else
                            null else null;
                        if (blocked and network_policy == null) {
                            state.emulated_result = syscallError(.PERM);
                            kernel_log.print("Seatbelt: pid {d} {s} denied by network policy\n", .{ state.thread_group orelse stopped_pid, if (binding) "bind" else "connect" });
                            break :address_socket;
                        }
                        if (network_policy) |policy| {
                            if (filteredInetSocket(stopped_pid, state.thread_group orelse stopped_pid, fd, args[1], @truncate(args[2]), binding, null, policy)) |result| {
                                state.emulated_result = result;
                                if (result == syscallError(.PERM))
                                    kernel_log.print("Seatbelt: pid {d} {s} denied by address policy\n", .{ state.thread_group orelse stopped_pid, if (binding) "bind" else "connect" });
                                break :address_socket;
                            }
                            if (binding) {
                                state.emulated_result = syscallError(.PERM);
                                break :address_socket;
                            }
                        }
                        if (binding) unix_bindings.ensureUnusedCapacity(allocator, processes.count()) catch {
                            state.emulated_result = syscallError(.NOMEM);
                            break :address_socket;
                        };
                        const result = prepareSocketAddress(stopped_pid, root_fd, task_state.working_directory.path(), args, binding, scratch_address, state);
                        if (result < 0) {
                            state.emulated_result = result;
                            break :address_socket;
                        }
                        if (network_policy) |profile| {
                            state.emulated_result = syscallError(.PERM);
                            const target = state.socket_path_fd orelse break :address_socket;
                            const pinned: filesystem.PinnedPath = .{ .fd = target };
                            var path_buffer: [linux.PATH_MAX]u8 = undefined;
                            const path = pinned.guestPath(root_fd, &path_buffer) catch break :address_socket;
                            if (!pinned.permits(root_fd, sandbox_profile.file_read_metadata, filesystem_policy) or
                                !(profile.permits(sandbox_profile.network_outbound, .{ .unix_socket = path }) catch false))
                            {
                                kernel_log.print("Seatbelt: pid {d} connect {s} denied\n", .{ state.thread_group orelse stopped_pid, path });
                                break :address_socket;
                            }
                            task_state.authorized_unix_streams.ensureUnusedCapacity(allocator, 1) catch {
                                state.emulated_result = syscallError(.NOMEM);
                                break :address_socket;
                            };
                            var authorized: ?u64 = null;
                            state.emulated_result = connectPinnedUnixSocket(stopped_pid, state.thread_group orelse stopped_pid, fd, target, true, &authorized) orelse syscallError(.OPNOTSUPP);
                            if (authorized) |cookie| task_state.authorized_unix_streams.putAssumeCapacity(cookie, {});
                            break :address_socket;
                        }
                        if (filesystem_policy == null) if (state.pending_socket_bind) |*pending| {
                            if (bindPinnedUnixSocket(stopped_pid, state.thread_group orelse stopped_pid, fd, pending)) |bound| {
                                state.emulated_result = bound;
                                break :address_socket;
                            }
                        };
                        if (!binding) if (state.socket_path_fd) |target| {
                            if (connectPinnedUnixSocket(stopped_pid, state.thread_group orelse stopped_pid, fd, target, state.connecting_session_socket, null)) |connected| {
                                state.emulated_result = connected;
                                break :address_socket;
                            }
                        };
                        setArguments(&regs, .{ args[0], scratch_address, @intCast(result), 0, 0, 0 });
                        state.restore_args = args;
                        host_number = if (binding) @backingInt(linux.SYS.bind) else @backingInt(linux.SYS.connect);
                    },
                    bsdNumber(31), bsdNumber(32), bsdNumber(106), bsdNumber(30), bsdNumber(404) => socket_address_output: {
                        if (number != bsdNumber(31) and number != bsdNumber(32) and
                            GuestSandbox.blocksNetwork(task_state.guest_sandbox, true))
                        {
                            state.emulated_result = syscallError(.PERM);
                            break :socket_address_output;
                        }
                        const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
                        if (fd < 0 or fd == root_fd) {
                            state.emulated_result = syscallError(.BADF);
                        } else if (number == bsdNumber(106)) {
                            host_number = @backingInt(linux.SYS.listen);
                        } else {
                            var host_args: [6]usize = .{ args[0], 0, 0, 0, 0, 0 };
                            const accept = number == bsdNumber(30) or number == bsdNumber(404);
                            // Darwin inherits O_NONBLOCK from the listening socket.
                            // Linux accept4 needs an explicit flag for the new fd.
                            if (accept) {
                                if (guestDescriptorFlags(stopped_pid, fd)) |flags| {
                                    if (flags.NONBLOCK) host_args[3] = linux.SOCK.NONBLOCK;
                                }
                            }
                            if (!accept or args[1] != 0) {
                                if (!prepareSocketAddressOutput(stopped_pid, scratch_address, args[1], args[2])) {
                                    state.emulated_result = syscallError(.FAULT);
                                    break :socket_address_output;
                                }
                                host_args[1] = scratch_address;
                                host_args[2] = scratch_address + socket_address_length_offset;
                                state.return_socket_address = .{ .address = args[1], .length = args[2] };
                            }
                            setArguments(&regs, host_args);
                            state.restore_args = args;
                            host_number = switch (number) {
                                bsdNumber(31) => @backingInt(linux.SYS.getpeername),
                                bsdNumber(32) => @backingInt(linux.SYS.getsockname),
                                else => @backingInt(linux.SYS.accept4),
                            };
                        }
                    },
                    bsdNumber(131) => {
                        const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
                        if (fd < 0 or fd == root_fd) {
                            state.emulated_result = syscallError(.BADF);
                        } else {
                            // Darwin and Linux use the same LOCK_SH/EX/NB/UN bits.
                            host_number = @backingInt(linux.SYS.flock);
                        }
                    },
                    bsdNumber(200) => state.emulated_result = guestTruncate(stopped_pid, root_fd, task_state.working_directory.path(), args[0], args[1], filesystem_policy),
                    bsdNumber(266), bsdNumber(267) => shm_call: {
                        // Shared memory currently maps to files under the root.
                        // Avoid opening those files through unchecked guest arguments.
                        if (filesystem_policy != null) {
                            state.emulated_result = syscallError(.OPNOTSUPP);
                            break :shm_call;
                        }
                        const unlink = number == bsdNumber(267);
                        var host_args: [6]usize = undefined;
                        const prepared = prepareSharedMemory(stopped_pid, root_fd, unlink, scratch_address, args, &host_args);
                        if (unlink or prepared != 0) {
                            state.emulated_result = prepared;
                        } else {
                            setArguments(&regs, host_args);
                            state.restore_args = args;
                            host_number = @backingInt(linux.SYS.openat2);
                        }
                    },
                    bsdNumber(36) => {
                        // syncfs needs a readable directory, while the root
                        // descriptor can be O_PATH.
                        const opened = linux.openat(root_fd, ".", .{ .DIRECTORY = true, .CLOEXEC = true }, 0);
                        if (linux.errno(opened) == .SUCCESS) {
                            const fd: linux.fd_t = @intCast(opened);
                            defer _ = linux.close(fd);
                            state.emulated_result = @bitCast(linux.syscall1(.syncfs, opened));
                        } else {
                            state.emulated_result = @bitCast(opened);
                        }
                    },
                    bsdNumber(95), bsdNumber(187), bsdNumber(201), bsdNumber(408) => {
                        const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
                        if (fd < 0 or fd == root_fd) {
                            state.emulated_result = syscallError(.BADF);
                        } else if (number == bsdNumber(201) and filesystem_policy != null) {
                            state.emulated_result = guestFtruncate(state.thread_group orelse stopped_pid, stopped_pid, root_fd, fd, @bitCast(args[1]), filesystem_policy.?);
                        } else {
                            const host_call: linux.SYS = switch (number) {
                                bsdNumber(187) => .fdatasync,
                                bsdNumber(201) => .ftruncate,
                                else => .fsync,
                            };
                            host_number = @intCast(@backingInt(host_call));
                        }
                    },
                    bsdNumber(65), bsdNumber(405) => {
                        const flags: u32 = @truncate(args[2]);
                        if (flags & ~@as(u32, 0x13) != 0 or flags & 0x11 == 0x11) {
                            state.emulated_result = syscallError(.INVAL);
                        } else {
                            var host_args = args;
                            host_args[2] = flags & 3 | (flags & 0x10) >> 2; // Darwin MS_SYNC is 0x10, Linux uses 0x4.
                            setArguments(&regs, host_args);
                            state.restore_args = args;
                            host_number = @backingInt(linux.SYS.msync);
                        }
                    },
                    bsdNumber(27), bsdNumber(28), bsdNumber(401), bsdNumber(402) => socket_message: {
                        const sending = number == bsdNumber(28) or number == bsdNumber(402);
                        const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
                        if (fd < 0 or fd == root_fd) {
                            state.emulated_result = syscallError(.BADF);
                            break :socket_message;
                        }
                        var flags = socketFlags(@truncate(args[2]), sending) orelse {
                            state.emulated_result = syscallError(.OPNOTSUPP);
                            break :socket_message;
                        };
                        if (sending and socketNoSigpipe(stopped_pid, root_fd, args[0], &socket_signal_options)) flags |= linux.MSG.NOSIGNAL;
                        var message: DarwinSocketMessage = undefined;
                        if (!readGuest(stopped_pid, args[1], std.mem.asBytes(&message))) {
                            state.emulated_result = syscallError(.FAULT);
                            break :socket_message;
                        }
                        if (sending and GuestSandbox.blocksNetwork(task_state.guest_sandbox, false)) {
                            state.emulated_result = sendAuthorizedUnixMessage(stopped_pid, state.thread_group orelse stopped_pid, root_fd, fd, flags, message, task_state);
                            break :socket_message;
                        }
                        if (message.vector_count < 0 or message.vector_count > 1024) {
                            state.emulated_result = syscallError(.MSGSIZE);
                            break :socket_message;
                        }
                        if (!sending and !writeGuest(stopped_pid, args[1], std.mem.asBytes(&message))) {
                            state.emulated_result = syscallError(.FAULT);
                            break :socket_message;
                        }
                        const control_len = prepareSocketControl(stopped_pid, root_fd, scratch_address, message, sending) catch |err| {
                            state.emulated_result = syscallError(switch (err) {
                                error.Fault => .FAULT,
                                error.Invalid => .INVAL,
                                error.Unsupported => .OPNOTSUPP,
                                error.BadDescriptor => .BADF,
                            });
                            break :socket_message;
                        };
                        var header: [@sizeOf(linux.msghdr)]u8 = @splat(0);
                        if (message.name != 0) {
                            const scratch_name = scratch_address + socket_message_address_offset;
                            var name_len: u32 = 0;
                            if (sending) {
                                const address_args: [6]usize = .{ args[0], message.name, message.name_len, 0, 0, 0 };
                                const length = prepareSocketAddress(stopped_pid, root_fd, task_state.working_directory.path(), address_args, false, scratch_name, state);
                                if (length < 0) {
                                    state.emulated_result = length;
                                    break :socket_message;
                                }
                                name_len = @intCast(length);
                            } else {
                                if (!socketAddressWritable(stopped_pid, message.name, message.name_len)) {
                                    state.emulated_result = syscallError(.FAULT);
                                    break :socket_message;
                                }
                                name_len = socket_address_length_offset;
                            }
                            std.mem.writeInt(usize, header[@offsetOf(linux.msghdr, "name")..][0..@sizeOf(usize)], scratch_name, .little);
                            std.mem.writeInt(u32, header[@offsetOf(linux.msghdr, "namelen")..][0..4], name_len, .little);
                        }
                        std.mem.writeInt(usize, header[@offsetOf(linux.msghdr, "iov")..][0..@sizeOf(usize)], message.vectors, .little);
                        std.mem.writeInt(usize, header[@offsetOf(linux.msghdr, "iovlen")..][0..@sizeOf(usize)], @intCast(message.vector_count), .little);
                        if (control_len != 0) {
                            std.mem.writeInt(usize, header[@offsetOf(linux.msghdr, "control")..][0..@sizeOf(usize)], scratch_address + socket_control_offset, .little);
                            std.mem.writeInt(usize, header[@offsetOf(linux.msghdr, "controllen")..][0..@sizeOf(usize)], control_len, .little);
                        }
                        if (!writeGuest(stopped_pid, scratch_address, &header)) return error.GuestScratchUnavailable;
                        setArguments(&regs, .{ args[0], scratch_address, flags, 0, 0, 0 });
                        state.restore_args = args;
                        state.return_socket_message = if (sending) null else message;
                        host_number = @intCast(@backingInt(if (sending) linux.SYS.sendmsg else linux.SYS.recvmsg));
                    },
                    bsdNumber(29), bsdNumber(403), bsdNumber(133), bsdNumber(413) => socket_io: {
                        const sending = number == bsdNumber(133) or number == bsdNumber(413);
                        const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
                        if (fd < 0 or fd == root_fd) {
                            state.emulated_result = syscallError(.BADF);
                            break :socket_io;
                        }
                        var flags = socketFlags(@truncate(args[3]), sending) orelse {
                            state.emulated_result = syscallError(.OPNOTSUPP);
                            break :socket_io;
                        };
                        if (sending and socketNoSigpipe(stopped_pid, root_fd, args[0], &socket_signal_options)) flags |= linux.MSG.NOSIGNAL;
                        if (sending and args[4] != 0 and GuestSandbox.blocksNetwork(task_state.guest_sandbox, false)) {
                            state.emulated_result = syscallError(.PERM);
                            if (task_state.guest_sandbox.?.socket_policy) |policy| {
                                if (policy.hasFilteredRules(sandbox_profile.network_outbound)) {
                                    const datagram: InetDatagram = .{ .address = args[1], .size = args[2], .flags = flags };
                                    state.emulated_result = filteredInetSocket(stopped_pid, state.thread_group orelse stopped_pid, fd, args[4], @truncate(args[5]), false, datagram, policy) orelse syscallError(.PERM);
                                }
                            }
                            break :socket_io;
                        }
                        var host_args = args;
                        host_args[3] = flags;
                        host_args[5] = 0;
                        if (args[4] != 0) {
                            if (sending) {
                                const address_args: [6]usize = .{ args[0], args[4], args[5], 0, 0, 0 };
                                const length = prepareSocketAddress(stopped_pid, root_fd, task_state.working_directory.path(), address_args, false, scratch_address, state);
                                if (length < 0) {
                                    state.emulated_result = length;
                                    break :socket_io;
                                }
                                host_args[5] = @intCast(length);
                            } else {
                                if (!prepareSocketAddressOutput(stopped_pid, scratch_address, args[4], args[5])) {
                                    state.emulated_result = syscallError(.FAULT);
                                    break :socket_io;
                                }
                                host_args[5] = scratch_address + socket_address_length_offset;
                                state.return_socket_address = .{ .address = args[4], .length = args[5] };
                            }
                            host_args[4] = scratch_address;
                        }
                        setArguments(&regs, host_args);
                        state.restore_args = args;
                        host_number = @intCast(@backingInt(if (sending) linux.SYS.sendto else linux.SYS.recvfrom));
                    },
                    bsdNumber(134) => {
                        const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
                        if (fd < 0 or fd == root_fd) {
                            state.emulated_result = syscallError(.BADF);
                        } else {
                            host_number = @backingInt(linux.SYS.shutdown);
                        }
                    },
                    bsdNumber(230), bsdNumber(417) => poll_call: {
                        const host_args = preparePoll(stopped_pid, root_fd, scratch_address, scratch_size, args) catch |err| {
                            state.emulated_result = syscallError(switch (err) {
                                error.Fault => .FAULT,
                                error.Invalid => .INVAL,
                                error.OutOfMemory => .NOMEM,
                            });
                            break :poll_call;
                        };
                        setArguments(&regs, host_args);
                        state.restore_args = args;
                        state.return_poll = true;
                        host_number = @backingInt(linux.SYS.ppoll);
                    },
                    bsdNumber(135) => {
                        // Darwin and Linux share the AF_UNIX domain and these socket types.
                        if (args[0] != 1) {
                            state.emulated_result = syscallError(.AFNOSUPPORT);
                        } else if (args[1] != 1 and args[1] != 2 and args[1] != 5) {
                            state.emulated_result = syscallError(.PROTOTYPE);
                        } else if (args[2] != 0) {
                            state.emulated_result = syscallError(.PROTONOSUPPORT);
                        } else {
                            host_number = @backingInt(linux.SYS.socketpair);
                        }
                    },
                    bsdNumber(54) => switch (args[1]) {
                        0xc1206949 => address_flags: { // Darwin SIOCGIFAFLAG_IN6
                            const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
                            var inode: u64 = undefined;
                            const checked = socketInode(stopped_pid, root_fd, fd, &inode);
                            if (checked != 0) {
                                state.emulated_result = checked;
                                break :address_flags;
                            }
                            var data: [288]u8 = undefined;
                            if (!readGuest(stopped_pid, args[2], &data)) {
                                state.emulated_result = syscallError(.FAULT);
                                break :address_flags;
                            }
                            if (data[17] != 30) {
                                state.emulated_result = syscallError(.AFNOSUPPORT);
                                break :address_flags;
                            }
                            const scope = std.mem.readInt(u32, data[40..44], .little);
                            const flags = routes.ipv6AddressFlags(std.mem.sliceTo(data[0..16], 0), data[24..40], scope) catch |err| {
                                state.emulated_result = syscallError(if (err == error.NotFound) .ADDRNOTAVAIL else .IO);
                                break :address_flags;
                            };
                            std.mem.writeInt(u32, data[16..20], flags, .little);
                            state.emulated_result = if (writeGuest(stopped_pid, args[2], data[0..20])) 0 else syscallError(.FAULT);
                        },
                        0xc0206911, 0xc0206933 => interface_info: { // Darwin SIOCGIFFLAGS, SIOCGIFMTU
                            const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
                            if (fd == root_fd) {
                                state.emulated_result = syscallError(.BADF);
                                break :interface_info;
                            }
                            var request_data: [40]u8 = @splat(0); // Linux ifreq, with a 16-byte name.
                            if (!readGuest(stopped_pid, args[2], request_data[0..16])) {
                                state.emulated_result = syscallError(.FAULT);
                                break :interface_info;
                            }
                            if (!writeGuest(stopped_pid, scratch_address, &request_data)) return error.GuestScratchUnavailable;
                            const flags = args[1] == 0xc0206911;
                            setArguments(&regs, .{ args[0], if (flags) 0x8913 else 0x8921, scratch_address, 0, 0, 0 });
                            state.restore_args = args;
                            state.return_interface_info = if (flags) .flags else .mtu;
                            host_number = @backingInt(linux.SYS.ioctl);
                        },
                        0x40086200,
                        0x80086200, // DMA_BUF_IOCTL_SYNC
                        0xc0086202, // DMA_BUF_IOCTL_EXPORT_SYNC_FILE
                        0x40086203,
                        0x80086203, // DMA_BUF_IOCTL_IMPORT_SYNC_FILE
                        => dma_buf: {
                            const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
                            var info_buffer: [256]u8 = undefined;
                            const fdinfo = guestDescriptorInfo(stopped_pid, fd, &info_buffer) orelse {
                                state.emulated_result = syscallError(.BADF);
                                break :dma_buf;
                            };
                            if (std.mem.indexOf(u8, fdinfo, "\nexp_name:\tdrm\n") == null) {
                                state.emulated_result = syscallError(.NOTTY);
                                break :dma_buf;
                            }
                            const command: usize = switch (args[1]) {
                                0x80086200 => 0x40086200,
                                0x80086203 => 0x40086203,
                                else => args[1],
                            };
                            setArguments(&regs, .{ args[0], command, args[2], 0, 0, 0 });
                            state.restore_args = args;
                            host_number = @backingInt(linux.SYS.ioctl);
                        },
                        0xc00c642d, 0xc00c642e => prime: { // DRM PRIME handle export and import.
                            const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
                            if (renderDescriptor(stopped_pid, root_fd, fd, gpu_devices) == null) {
                                state.emulated_result = syscallError(.NOTTY);
                                break :prime;
                            }
                            var request_data: DrmPrimeHandle = undefined;
                            if (!readGuest(stopped_pid, args[2], std.mem.asBytes(&request_data))) {
                                state.emulated_result = syscallError(.FAULT);
                                break :prime;
                            }
                            if (args[1] == 0xc00c642d) {
                                if (request_data.flags & ~@as(u32, 0x01000002) != 0) {
                                    state.emulated_result = syscallError(.INVAL);
                                    break :prime;
                                }
                                request_data.flags = (request_data.flags & 2) |
                                    (if (request_data.flags & 0x01000000 != 0) @as(u32, 0x80000) else 0);
                            } else if (request_data.fd == root_fd) {
                                state.emulated_result = syscallError(.BADF);
                                break :prime;
                            }
                            if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&request_data))) return error.GuestScratchUnavailable;
                            setArguments(&regs, .{ args[0], args[1], scratch_address, 0, 0, 0 });
                            state.restore_args = args;
                            state.return_drm_prime = true;
                            host_number = @backingInt(linux.SYS.ioctl);
                        },
                        0xc0406400, // Linux DRM_IOCTL_VERSION
                        0xc010640c, // Linux DRM_IOCTL_GET_CAP
                        0x40186440,
                        0x80186440, // DRM_IOCTL_ASAHI_GET_PARAMS
                        0xc0106441, // DRM_IOCTL_ASAHI_GET_TIME
                        0xc0186445, // Linux DRM_IOCTL_ASAHI_GEM_CREATE
                        0xc0106446, // Linux DRM_IOCTL_ASAHI_GEM_MMAP_OFFSET
                        0xc0286447, // DRM_IOCTL_ASAHI_GEM_BIND_OBJECT
                        0x40086409,
                        0x80086409, // DRM_IOCTL_GEM_CLOSE
                        0xc0186442, // Linux DRM_IOCTL_ASAHI_VM_CREATE
                        0x40086443,
                        0x80086443, // DRM_IOCTL_ASAHI_VM_DESTROY
                        0x40186444,
                        0x80186444, // DRM_IOCTL_ASAHI_VM_BIND
                        0xc0186448, // Linux DRM_IOCTL_ASAHI_QUEUE_CREATE
                        0x40086449,
                        0x80086449, // DRM_IOCTL_ASAHI_QUEUE_DESTROY
                        0x4028644a,
                        0x8028644a, // DRM_IOCTL_ASAHI_SUBMIT
                        0xc00864bf, // Linux DRM_IOCTL_SYNCOBJ_CREATE
                        0xc00864c0, // Linux DRM_IOCTL_SYNCOBJ_DESTROY
                        0xc01864c1, // Linux DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD
                        0xc01864c2, // Linux DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE
                        0xc02864c3, // Linux DRM_IOCTL_SYNCOBJ_WAIT
                        0xc01064c4, // Linux DRM_IOCTL_SYNCOBJ_RESET
                        0xc01064c5, // Linux DRM_IOCTL_SYNCOBJ_SIGNAL
                        0xc03064ca, // Linux DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT
                        0xc01864cb, // Linux DRM_IOCTL_SYNCOBJ_QUERY
                        0xc02064cc, // Linux DRM_IOCTL_SYNCOBJ_TRANSFER
                        0xc01864cd, // Linux DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL
                        => drm: {
                            const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
                            const device = renderDescriptor(stopped_pid, root_fd, fd, gpu_devices) orelse {
                                state.emulated_result = syscallError(.NOTTY);
                                break :drm;
                            };
                            // The driver-specific opcodes in this list use the Asahi ABI.
                            const opcode = args[1] & 0xff;
                            if (opcode >= 0x40 and opcode <= 0x4a and !device.asahi) {
                                state.emulated_result = syscallError(.NOTTY);
                                break :drm;
                            }
                            // BSD _IOW sets bit 31 while Linux _IOW sets bit 30.
                            if (args[1] >> 30 == 2) {
                                setArguments(&regs, .{ args[0], args[1] ^ 0xc0000000, args[2], 0, 0, 0 });
                                state.restore_args = args;
                            }
                            host_number = @backingInt(linux.SYS.ioctl);
                        },
                        0x4004667a => { // FIODTYPE
                            const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
                            state.emulated_result = guestDeviceType(stopped_pid, state.thread_group orelse stopped_pid, root_fd, fd, args[2]);
                        },
                        0x40487413, 0x80487414, 0x80487415, 0x80487416 => state.emulated_result = guestTermios(stopped_pid, state.thread_group orelse stopped_pid, root_fd, args[0], args[1], args[2]),
                        0x20007454, 0x40807453, 0x20007452, 0x20007461 => {
                            if (args[0] == @as(usize, @intCast(root_fd))) {
                                state.emulated_result = syscallError(.BADF);
                            } else {
                                const unlock = args[1] == 0x20007452;
                                const controlling = args[1] == 0x20007461;
                                const zero: u32 = 0;
                                if (unlock and !writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&zero))) return error.GuestScratchUnavailable;
                                // Linux assigns the PTY slave's ownership at
                                // allocation. Grant verifies the master FD.
                                const command: usize = if (controlling) 0x540e else if (unlock) 0x40045431 else 0x80045430;
                                setArguments(&regs, .{ args[0], command, if (controlling) 0 else scratch_address, 0, 0, 0 });
                                state.return_pty_name = args[1] == 0x40807453;
                                state.restore_args = args;
                                host_number = @backingInt(linux.SYS.ioctl);
                            }
                        },
                        0x40087468, 0x80087467, 0x40047477, 0x80047476, 0x4004667f, 0x8004667e, 0x20006601, 0x20006602 => {
                            if (args[0] == @as(usize, @intCast(root_fd))) {
                                state.emulated_result = syscallError(.BADF);
                            } else {
                                if (args[1] == 0x80047476 and task_state.signal_actions[@backingInt(GuestSignal.terminal_output)].handler == 1) {
                                    // Linux must see SIGTTOU blocked while checking the
                                    // ioctl. The guest's ignored disposition lives in the tracer.
                                    var original: linux.sigset_t = undefined;
                                    request(ptrace.GETSIGMASK, stopped_pid, @sizeOf(linux.sigset_t), @intFromPtr(&original)) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                                    var blocked = original;
                                    linux.sigaddset(&blocked, .TTOU);
                                    request(ptrace.SETSIGMASK, stopped_pid, @sizeOf(linux.sigset_t), @intFromPtr(&blocked)) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                                    state.tty_signal_mask = original;
                                }
                                var host_args = args;
                                host_args[1] = switch (args[1]) {
                                    0x40087468 => 0x5413, // TIOCGWINSZ
                                    0x80087467 => 0x5414, // TIOCSWINSZ
                                    0x40047477 => 0x540f, // TIOCGPGRP
                                    0x80047476 => 0x5410, // TIOCSPGRP
                                    0x4004667f => 0x541b, // FIONREAD
                                    0x8004667e => 0x5421, // FIONBIO
                                    0x20006601 => 0x5451, // FIOCLEX
                                    0x20006602 => 0x5450, // FIONCLEX
                                    else => unreachable,
                                };
                                setArguments(&regs, host_args);
                                state.restore_args = args;
                                host_number = @backingInt(linux.SYS.ioctl);
                            }
                        },
                        else => {
                            const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
                            if (nvidiaIoctl(args[1]) and nvidiaDescriptor(stopped_pid, root_fd, fd))
                                host_number = @backingInt(linux.SYS.ioctl)
                            else
                                state.emulated_result = syscallError(.NOTTY);
                        },
                    },
                    bsdNumber(46) => {
                        state.emulated_result = syscallError(.INVAL);
                        if (GuestSignal.fromDarwin(@truncate(args[0]))) |kind|
                            state.emulated_result = guestSignalAction(stopped_pid, kind, &task_state.signal_actions[@backingInt(kind)], args[1], args[2]);
                    },
                    bsdNumber(328) => pthread_signal: {
                        const group = state.thread_group orelse stopped_pid;
                        if (!sandboxAllowsSignal(&processes, task_state.guest_sandbox, group, group)) {
                            state.emulated_result = syscallError(.PERM);
                            break :pthread_signal;
                        }
                        const requested_signal: u32 = @truncate(args[1]);
                        const host_signal = hostSignal(requested_signal) orelse {
                            state.emulated_result = syscallError(if (requested_signal > 31) .INVAL else .NOSYS);
                            break :pthread_signal;
                        };
                        const target = guestThreadId(&processes, group, @truncate(args[0])) orelse {
                            state.emulated_result = syscallError(.SRCH);
                            break :pthread_signal;
                        };
                        setArguments(&regs, .{ @intCast(group), @intCast(target), @backingInt(host_signal), 0, 0, 0 });
                        state.restore_args = args;
                        host_number = @backingInt(linux.SYS.tgkill);
                    },
                    bsdNumber(48), bsdNumber(329) => state.emulated_result = guestSignalMask(stopped_pid, args),
                    bsdNumber(53) => state.emulated_result = state.signal_stack.configure(stopped_pid, if (arm) regs.sp else regs.rsp, args[0], args[1]),
                    bsdNumber(111), bsdNumber(410) => {
                        const mask = hostSignalMask(@truncate(args[0]));
                        const wait_mask = waitSignalMask(mask, &task_state.signal_actions);
                        if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&wait_mask))) return error.GuestScratchUnavailable;
                        state.suspend_mask = mask;
                        setArguments(&regs, .{ scratch_address, @sizeOf(linux.sigset_t), 0, 0, 0, 0 });
                        state.restore_args = args;
                        host_number = @backingInt(linux.SYS.rt_sigsuspend);
                    },
                    bsdNumber(52) => {
                        if (args[0] == 0) {
                            state.emulated_result = 0;
                        } else {
                            setArguments(&regs, .{ scratch_address, @sizeOf(linux.sigset_t), 0, 0, 0, 0 });
                            state.restore_args = args;
                            state.return_pending_signals = true;
                            host_number = @backingInt(linux.SYS.rt_sigpending);
                        }
                    },
                    bsdNumber(330), bsdNumber(422) => sigwait_call: {
                        var guest_mask: u32 = undefined;
                        if (args[0] == 0) {
                            state.emulated_result = syscallError(.INVAL);
                            break :sigwait_call;
                        }
                        if (!readGuest(stopped_pid, args[0], std.mem.asBytes(&guest_mask))) {
                            state.emulated_result = syscallError(.FAULT);
                            break :sigwait_call;
                        }
                        const unmaskable = (@as(u32, 1) << (9 - 1)) | (@as(u32, 1) << (17 - 1));
                        const mask = hostSignalMask(guest_mask & ~unmaskable);
                        if (std.mem.allEqual(@TypeOf(mask[0]), &mask, 0)) {
                            state.emulated_result = syscallError(.INVAL);
                            break :sigwait_call;
                        }
                        if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&mask))) return error.GuestScratchUnavailable;
                        setArguments(&regs, .{ scratch_address, 0, 0, @sizeOf(linux.sigset_t), 0, 0 });
                        state.restore_args = args;
                        state.return_waited_signal = true;
                        host_number = @backingInt(linux.SYS.rt_sigtimedwait);
                    },
                    // Guest IDs reflect the launching account. Applications may
                    // drop privileges to that account even if none were granted.
                    bsdNumber(23), bsdNumber(183) => {
                        const uid: linux.uid_t = @truncate(args[0]);
                        state.emulated_result = if (uid == linux.getuid() and uid == linux.geteuid()) 0 else syscallError(.PERM);
                    },
                    bsdNumber(181), bsdNumber(182) => {
                        const gid: linux.gid_t = @truncate(args[0]);
                        state.emulated_result = if (gid == linux.getgid() and gid == linux.getegid()) 0 else syscallError(.PERM);
                    },
                    // configd's startup credential check is scoped to this
                    // exact service process. Linux still sees the user's UID.
                    bsdNumber(24) => {
                        const launchd_configd = task_state.namespace_pid != null and
                            configd_identity != null and task_state.executable_identity != null and
                            std.mem.eql(u8, &configd_identity.?, &task_state.executable_identity.?);
                        state.emulated_result = if (config_pid == (state.thread_group orelse stopped_pid) or launchd_configd) 0 else linux.getuid();
                    },
                    bsdNumber(25) => state.emulated_result = linux.geteuid(),
                    bsdNumber(43) => state.emulated_result = linux.getegid(),
                    bsdNumber(47) => state.emulated_result = linux.getgid(),
                    bsdNumber(49) => state.emulated_result = guestGetLogin(stopped_pid, root_fd, args[0], @truncate(args[1])),
                    bsdNumber(79) => {
                        const capacity: i32 = @bitCast(@as(u32, @truncate(args[0])));
                        const group = linux.getegid();
                        state.emulated_result = if (capacity < 0)
                            syscallError(.INVAL)
                        else if (capacity == 0 or writeGuest(stopped_pid, args[1], std.mem.asBytes(&group)))
                            1
                        else
                            syscallError(.FAULT);
                    },
                    bsdNumber(539) => {
                        const target = resolveGuestPid(&processes, task_state, @as(u32, @truncate(args[1]))) orelse 0;
                        const valid = args[0] == mach.task_port and guest_process.contains(session, target);
                        const port = if (valid) mach.task_read_prefix | @as(u32, @intCast(target)) else 0;
                        state.emulated_result = if (!writeGuest(stopped_pid, args[2], std.mem.asBytes(&port)))
                            syscallError(.FAULT)
                        else if (valid) 0 else syscallError(.INVAL);
                    },
                    bsdNumber(39) => {
                        if (task_state.namespace_pid != null) {
                            host_number = @backingInt(linux.SYS.getppid);
                        } else {
                            var entry: [1]guest_process.Entry = undefined;
                            const found = guest_process.snapshot(session, 1, @intCast(state.thread_group orelse stopped_pid), &entry) == 1;
                            state.emulated_result = if (found) entry[0].parent else 0;
                        }
                    },
                    bsdNumber(202), bsdNumber(274) => state.emulated_result = guestSysctl(stopped_pid, if (starts_launchd) main_pid else session, session, &processes, task_state, number, args, topology, gpu_devices, &kernel_identity),
                    bsdNumber(336) => {
                        if (args[0] == 4) for (services) |item| {
                            if (item) |daemon| drainKernelLog(daemon.log, &kernel_log);
                        };
                        state.emulated_result = guestProcInfo(stopped_pid, root_fd, if (starts_launchd) main_pid else session, session, &processes, task_state, args, &kernel_log);
                    },
                    bsdNumber(221), bsdNumber(229), bsdNumber(524) => state.emulated_result = guestSetTimes(stopped_pid, root_fd, task_state.working_directory.path(), number, args, filesystem_policy),
                    bsdNumber(138), bsdNumber(139) => state.emulated_result = guestUtimes(stopped_pid, root_fd, task_state.working_directory.path(), number == bsdNumber(139), args[0], args[1], filesystem_policy),
                    bsdNumber(194), bsdNumber(195) => state.emulated_result = guestResourceLimit(stopped_pid, args[0], args[1], number == bsdNumber(195)),
                    bsdNumber(345) => state.emulated_result = guestStatfs(stopped_pid, root_fd, task_state.working_directory.path(), args[0], args[1]),
                    bsdNumber(346) => state.emulated_result = guestFstatfs(stopped_pid, root_fd, args[0], args[1]),
                    bsdNumber(347) => state.emulated_result = guestMounts(stopped_pid, root_fd, args[0], args[1]),
                    bsdNumber(12) => state.emulated_result = changeGuestDirectory(stopped_pid, root_fd, &task_state.working_directory, args[0]),
                    bsdNumber(13) => fchdir: {
                        var buffer: [linux.PATH_MAX]u8 = undefined;
                        const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
                        const directory = guestDirectoryPath(stopped_pid, fd, root_fd, &buffer) catch |err| {
                            state.emulated_result = directoryError(err);
                            break :fchdir;
                        };
                        task_state.working_directory = WorkingDirectory.init(directory) catch unreachable;
                        state.emulated_result = 0;
                    },
                    bsdNumber(10) => state.emulated_result = mutateGuestPath(stopped_pid, root_fd, task_state.working_directory.path(), args[0], .unlink, filesystem_policy),
                    bsdNumber(9), bsdNumber(471) => {
                        const at_args = if (number == bsdNumber(471)) args else blk: {
                            const cwd_fd = @as(usize, @bitCast(@as(isize, -2)));
                            break :blk [6]usize{ cwd_fd, args[0], cwd_fd, args[1], 0x40, 0 };
                        };
                        state.emulated_result = guestLink(stopped_pid, root_fd, task_state.working_directory.path(), at_args, filesystem_policy);
                    },
                    bsdNumber(128) => state.emulated_result = mutateGuestPath(stopped_pid, root_fd, task_state.working_directory.path(), args[0], .{ .rename = .{ .path = args[1], .cwd = task_state.working_directory.path() } }, filesystem_policy),
                    bsdNumber(482) => { // thread_selfusage, in Mach timebase units.
                        setArguments(&regs, .{ @backingInt(linux.clockid_t.THREAD_CPUTIME_ID), scratch_address, 0, 0, 0, 0 });
                        state.restore_args = args;
                        state.return_thread_usage = true;
                        host_number = @backingInt(linux.SYS.clock_gettime);
                    },
                    bsdNumber(465), bsdNumber(488) => {
                        const flags: u32 = if (number == bsdNumber(488)) @truncate(args[4]) else 0;
                        if (flags & ~@as(u32, 6) != 0 or flags == 6) {
                            state.emulated_result = syscallError(.INVAL);
                        } else {
                            state.emulated_result = mutateGuestPathAt(stopped_pid, root_fd, task_state.working_directory.path(), args[0], args[1], .{ .rename = .{
                                .path = args[3],
                                .cwd = task_state.working_directory.path(),
                                .directory = @bitCast(@as(u32, @truncate(args[2]))),
                                .flags = .{ .EXCHANGE = flags & 2 != 0, .NOREPLACE = flags & 4 != 0 },
                            } }, filesystem_policy);
                        }
                    },
                    bsdNumber(136) => state.emulated_result = mutateGuestPath(stopped_pid, root_fd, task_state.working_directory.path(), args[0], .{ .mkdir = @intCast(args[1] & 0o7777) }, filesystem_policy),
                    bsdNumber(14) => state.emulated_result = if (args[1] & linux.S.IFMT == linux.S.IFIFO)
                        mutateGuestPath(stopped_pid, root_fd, task_state.working_directory.path(), args[0], .{ .mkfifo = @intCast(args[1] & 0o7777) }, filesystem_policy)
                    else
                        syscallError(.NOSYS),
                    bsdNumber(554) => state.emulated_result = if (args[2] & linux.S.IFMT == linux.S.IFIFO)
                        mutateGuestPathAt(stopped_pid, root_fd, task_state.working_directory.path(), args[0], args[1], .{ .mkfifo = @intCast(args[2] & 0o7777) }, filesystem_policy)
                    else
                        syscallError(.NOSYS),
                    bsdNumber(132) => state.emulated_result = mutateGuestPath(stopped_pid, root_fd, task_state.working_directory.path(), args[0], .{ .mkfifo = @intCast(args[1] & 0o777) }, filesystem_policy),
                    bsdNumber(553) => state.emulated_result = mutateGuestPathAt(stopped_pid, root_fd, task_state.working_directory.path(), args[0], args[1], .{ .mkfifo = @intCast(args[2] & 0o777) }, filesystem_policy),
                    bsdNumber(137) => state.emulated_result = mutateGuestPath(stopped_pid, root_fd, task_state.working_directory.path(), args[0], .rmdir, filesystem_policy),
                    bsdNumber(57) => state.emulated_result = mutateGuestPath(stopped_pid, root_fd, task_state.working_directory.path(), args[1], .{ .symlink = args[0] }, filesystem_policy),
                    bsdNumber(474) => state.emulated_result = mutateGuestPathAt(stopped_pid, root_fd, task_state.working_directory.path(), args[1], args[2], .{ .symlink = args[0] }, filesystem_policy),
                    bsdNumber(58) => state.emulated_result = guestReadlink(stopped_pid, root_fd, task_state.working_directory.path(), -2, args[0], args[1], @as(u32, @truncate(args[2])), metadata_policy),
                    bsdNumber(473) => state.emulated_result = guestReadlink(stopped_pid, root_fd, task_state.working_directory.path(), @bitCast(@as(u32, @truncate(args[0]))), args[1], args[2], args[3], metadata_policy),
                    bsdNumber(475) => state.emulated_result = mutateGuestPathAt(stopped_pid, root_fd, task_state.working_directory.path(), args[0], args[1], .{ .mkdir = @intCast(args[2] & 0o7777) }, filesystem_policy),
                    bsdNumber(472) => state.emulated_result = switch (args[2]) {
                        0 => mutateGuestPathAt(stopped_pid, root_fd, task_state.working_directory.path(), args[0], args[1], .unlink, filesystem_policy),
                        0x80 => mutateGuestPathAt(stopped_pid, root_fd, task_state.working_directory.path(), args[0], args[1], .rmdir, filesystem_policy),
                        else => syscallError(.INVAL),
                    },
                    bsdNumber(37) => kill_call: {
                        const target: linux.pid_t = @bitCast(@as(u32, @truncate(args[0])));
                        const requested_signal: u32 = @truncate(args[1]);
                        const caller = state.thread_group orelse stopped_pid;
                        const policy = task_state.guest_sandbox;
                        if (target == (task_state.namespace_pid orelse caller)) {
                            if (!sandboxAllowsSignal(&processes, policy, caller, caller)) {
                                state.emulated_result = syscallError(.PERM);
                                break :kill_call;
                            }
                            const host_signal = hostSignal(requested_signal) orelse {
                                state.emulated_result = syscallError(if (requested_signal > 31) .INVAL else .NOSYS);
                                break :kill_call;
                            };
                            // The stopped task is its own target. Sending from it
                            // preserves the sender identity in the signal frame.
                            setArguments(&regs, .{ @intCast(target), @backingInt(host_signal), 0, 0, 0, 0 });
                            state.restore_args = args;
                            host_number = @backingInt(linux.SYS.kill);
                            break :kill_call;
                        }
                        const process_root = if (starts_launchd) main_pid else session;
                        if (target <= 0) {
                            var host_target = target;
                            if (task_state.namespace_pid != null and target < -1 and target != std.math.minInt(linux.pid_t)) {
                                var tasks = processes.iterator();
                                while (tasks.next()) |entry| {
                                    if (entry.value_ptr.namespace_pid == null or guest_process.nestedGroup(entry.key_ptr.*) != @as(u32, @intCast(-target))) continue;
                                    const group = linux.getpgid(entry.key_ptr.*);
                                    if (linux.errno(group) == .SUCCESS and group != 0) {
                                        host_target = -@as(linux.pid_t, @intCast(group));
                                        break;
                                    }
                                } else {
                                    state.emulated_result = syscallError(.SRCH);
                                    break :kill_call;
                                }
                            }
                            state.emulated_result = guestKillGroup(&processes, process_root, caller, host_target, requested_signal, policy);
                        } else if (resolveGuestPid(&processes, task_state, @intCast(target))) |host_target| {
                            state.emulated_result = guestKillProcess(&processes, process_root, caller, host_target, requested_signal, policy);
                        } else {
                            state.emulated_result = syscallError(.SRCH);
                        }
                    },
                    bsdNumber(381) => mac_syscall: {
                        var policy: [32]u8 = undefined; // XNU MAC_MAX_POLICY_NAME.
                        const name = readGuestPath(stopped_pid, args[0], &policy) catch |err| {
                            state.emulated_result = syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG);
                            break :mac_syscall;
                        };
                        if (std.mem.eql(u8, name, "Sandbox")) {
                            state.emulated_result = switch (args[1]) {
                                0 => installGuestSandbox(stopped_pid, state.thread_group orelse stopped_pid, args[2], &next_sandbox_id, &task_state.guest_sandbox, profiles.allocator(), &kernel_log),
                                2 => checkGuestSandbox(&processes, stopped_pid, state.thread_group orelse stopped_pid, args[2]),
                                else => syscallError(.NOSYS),
                            };
                            break :mac_syscall;
                        }
                        if (std.mem.eql(u8, name, "AMFI") and args[1] == 90) {
                            var policy_args: [2]u64 = undefined;
                            if (!readGuest(stopped_pid, args[2], std.mem.asBytes(&policy_args))) {
                                state.emulated_result = syscallError(.FAULT);
                                break :mac_syscall;
                            }
                            // Ordinary guest bundles may resolve their Mach-O load paths.
                            // Keep restricted and encrypted images, and environment overrides, disabled.
                            const allow_at_path: u64 = 1;
                            const flags: u64 = if (policy_args[0] == 0) allow_at_path else 0;
                            state.emulated_result = if (writeGuest(stopped_pid, policy_args[1], std.mem.asBytes(&flags))) 0 else syscallError(.FAULT);
                            break :mac_syscall;
                        }
                        state.emulated_result = syscallError(.NOSYS);
                        state.darwin_errno_override = 103; // ENOPOLICY
                    },
                    bsdNumber(334), bsdNumber(423) => {
                        const semaphore = task_state.local_ports.get(@truncate(args[0]));
                        if (semaphore != null and semaphore.?.semaphore_count != null and args[1] == 0 and args[2] == 1 and args[3] == 1 and
                            args[4] <= std.math.maxInt(i64) and args[5] < std.time.ns_per_s)
                        {
                            const duration: linux.kernel_timespec = .{ .sec = @intCast(args[4]), .nsec = @intCast(args[5]) };
                            if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&duration))) return error.GuestScratchUnavailable;
                            setArguments(&regs, .{ scratch_address, 0, 0, 0, 0, 0 });
                            state.restore_args = args;
                            state.return_timeout = true;
                            host_number = @backingInt(linux.SYS.nanosleep);
                        }
                    },
                    bsdNumber(470) => stat_at: {
                        if (args[3] & ~@as(usize, 0x20) != 0) {
                            state.emulated_result = syscallError(.INVAL);
                            break :stat_at;
                        }
                        var first: [1]u8 = undefined;
                        if (!readGuest(stopped_pid, args[1], &first)) {
                            state.emulated_result = syscallError(.FAULT);
                            break :stat_at;
                        }
                        var buffer: [linux.PATH_MAX]u8 = undefined;
                        const dirfd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
                        const base = guestPathBase(stopped_pid, root_fd, task_state.working_directory.path(), dirfd, first[0], &buffer) catch |err| {
                            state.emulated_result = directoryError(err);
                            break :stat_at;
                        };
                        state.emulated_result = guestStat(stopped_pid, root_fd, base, if (args[3] & 0x20 != 0) bsdNumber(340) else bsdNumber(338), args[1], args[2], metadata_policy, &kernel_log);
                    },
                    bsdNumber(344) => dirents: {
                        if (filesystem_policy) |profile| {
                            const process = state.thread_group orelse stopped_pid;
                            state.emulated_result = try guestRestrictedDirents(stopped_pid, process, root_fd, args, profile);
                            break :dirents;
                        }
                        const count = @min(args[2] / 2, scratch_size);
                        setArguments(&regs, .{ args[0], scratch_address, count, 0, 0, 0 });
                        state.restore_args = args;
                        state.return_dirents = true;
                        host_number = @backingInt(linux.SYS.getdents64);
                    },
                    bsdNumber(2) => {
                        if (taskHasMachMapping(&processes, state.thread_group orelse stopped_pid)) {
                            state.parked_memory_stop = .{ .status = raw_status, .kind = .fork };
                            parked_memory_stops += 1;
                            continue :trace_events;
                        }
                        state.forking = true;
                        if (arm) {
                            setArguments(&regs, .{ @backingInt(linux.SIG.CHLD), 0, 0, 0, 0, 0 });
                            state.restore_args = args;
                            host_number = @backingInt(linux.SYS.clone);
                        } else host_number = @backingInt(linux.SYS.fork);
                    },
                    bsdNumber(7), bsdNumber(400) => {
                        if (args[2] & ~@as(usize, 0x13) == 0) {
                            var wait_args = args;
                            wait_args[2] = (args[2] & 3) | ((args[2] & 0x10) >> 1);
                            setArguments(&regs, wait_args);
                            state.restore_args = args;
                            state.return_wait_status = true;
                            if (args[3] != 0) state.return_rusage = .child;
                            host_number = @backingInt(linux.SYS.wait4);
                        }
                    },
                    bsdNumber(173), bsdNumber(416) => {
                        const selector: u32 = @truncate(args[0]);
                        const id: i32 = @bitCast(@as(u32, @truncate(args[1])));
                        const options: u32 = @truncate(args[3]);
                        if (selector > 2 or (selector != 0 and id < 0) or options == 0 or options & ~@as(u32, 0x3d) != 0) {
                            state.emulated_result = syscallError(.INVAL);
                        } else if (selector != 0 and id == 0) {
                            // Darwin matches ID zero literally. Linux treats PGID zero as the caller's group.
                            state.emulated_result = syscallError(.CHILD);
                        } else {
                            const host_options = (options & 5) | ((options & 0x18) >> 1) |
                                (if (options & 0x20 != 0 or args[2] == 0) @as(u32, linux.W.NOWAIT) else 0);
                            setArguments(&regs, .{ selector, if (selector == 0) 0 else @intCast(id), scratch_address, host_options, 0, 0 });
                            state.restore_args = args;
                            state.return_waitid_info = true;
                            host_number = @backingInt(linux.SYS.waitid);
                        }
                    },
                    bsdNumber(117) => {
                        const who: i32 = @bitCast(@as(u32, @truncate(args[0])));
                        if (who != linux.rusage.SELF and who != linux.rusage.CHILDREN) {
                            state.emulated_result = syscallError(.INVAL);
                        } else {
                            state.return_rusage = .current;
                            host_number = @backingInt(linux.SYS.getrusage);
                        }
                    },
                    bsdNumber(254) => semctl: {
                        if (!private_ipc) {
                            state.emulated_result = syscallError(.NOSYS);
                            break :semctl;
                        }
                        const command: usize = switch (@as(u32, @truncate(args[2]))) {
                            0 => 0, // IPC_RMID
                            3 => 14, // GETNCNT
                            4 => 11, // GETPID
                            5 => 12, // GETVAL
                            6 => 13, // GETALL
                            7 => 15, // GETZCNT
                            8 => 16, // SETVAL
                            9 => 17, // SETALL
                            1, 2 => {
                                const set = @as(u32, @truncate(args[2])) == 1;
                                if (set) {
                                    var guest: DarwinSemaphoreSet = undefined;
                                    if (!readGuest(stopped_pid, args[3], std.mem.asBytes(&guest))) {
                                        state.emulated_result = syscallError(.FAULT);
                                        break :semctl;
                                    }
                                    const host: LinuxSemaphoreSet = .{ .uid = guest.uid, .gid = guest.gid, .mode = guest.mode };
                                    if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&host))) {
                                        state.emulated_result = syscallError(.FAULT);
                                        break :semctl;
                                    }
                                } else state.return_semaphore_set = args[3];
                                setArguments(&regs, .{ args[0], args[1], if (set) 1 else 2, scratch_address, 0, 0 });
                                state.restore_args = args;
                                host_number = @backingInt(linux.SYS.semctl);
                                break :semctl;
                            },
                            else => {
                                state.emulated_result = syscallError(.INVAL);
                                break :semctl;
                            },
                        };
                        setArguments(&regs, .{ args[0], args[1], command, args[3], 0, 0 });
                        state.restore_args = args;
                        host_number = @backingInt(linux.SYS.semctl);
                    },
                    bsdNumber(255) => {
                        if (private_ipc) {
                            host_number = @backingInt(linux.SYS.semget);
                        } else state.emulated_result = syscallError(.NOSYS);
                    },
                    bsdNumber(256) => {
                        if (private_ipc) {
                            // Run in the guest so blocking and SEM_UNDO follow its lifetime.
                            setArguments(&regs, .{ args[0], args[1], @as(u32, @truncate(args[2])), 0, 0, 0 });
                            state.restore_args = args;
                            host_number = @backingInt(linux.SYS.semtimedop);
                        } else state.emulated_result = syscallError(.NOSYS);
                    },
                    bsdNumber(59), bsdNumber(244) => exec_call: {
                        const mask = if (task_state.guest_sandbox) |policy| blk: {
                            if (!policy.exec_allowed) {
                                state.emulated_result = syscallError(.PERM);
                                break :exec_call;
                            }
                            break :blk policy.execMask();
                        } else 0;
                        const spawn = number == bsdNumber(244);
                        var replace = !spawn;
                        var plan: SpawnPlan = .{};
                        var child_cwd = task_state.working_directory;
                        var exec_capacity = scratch_size;
                        if (spawn) {
                            const validation = validateSpawn(stopped_pid, root_fd, args[2], &replace, &plan, &child_cwd, scratch_address, &exec_capacity, filesystem_policy != null);
                            if (validation != 0) {
                                state.emulated_result = validation;
                                break :exec_call;
                            }
                            if (!replace and taskHasMachMapping(&processes, state.thread_group orelse stopped_pid)) {
                                state.parked_memory_stop = .{ .status = raw_status, .kind = .fork };
                                parked_memory_stops += 1;
                                continue :trace_events;
                            }
                            if (!replace and args[0] != 0) {
                                var original: [@sizeOf(linux.pid_t)]u8 = undefined;
                                if (!readGuest(stopped_pid, args[0], &original) or !writeGuest(stopped_pid, args[0], &original)) {
                                    state.emulated_result = syscallError(.FAULT);
                                    break :exec_call;
                                }
                            }
                        }
                        // A non-leader exec needs a new tracer. A restricted
                        // guest cannot bootstrap a second inherited listener.
                        if (replace and filesystem_policy != null and descriptor_listener != null and
                            state.thread_group != null and state.thread_group.? != stopped_pid)
                        {
                            state.emulated_result = syscallError(.OPNOTSUPP);
                            break :exec_call;
                        }
                        const guest_args = if (spawn) [3]usize{ args[1], args[3], args[4] } else args[0..3].*;
                        const access = guestAccess(stopped_pid, root_fd, child_cwd.path(), -2, guest_args[0], 1, 0, null);
                        if (access != 0) {
                            state.emulated_result = access;
                        } else {
                            var executable_buffer: [linux.PATH_MAX]u8 = undefined;
                            const executable_path = resolveGuestPath(stopped_pid, guest_args[0], child_cwd.path(), &executable_buffer) catch |err| {
                                state.emulated_result = syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG);
                                break :exec_call;
                            };
                            if (executable_path.len == 0) {
                                state.emulated_result = syscallError(.NOENT);
                                break :exec_call;
                            }
                            var absolute_buffer: [linux.PATH_MAX]u8 = undefined;
                            const absolute = if (executable_path[0] == '/') executable_path else std.fmt.bufPrintSentinel(&absolute_buffer, "/{s}", .{executable_path}, 0) catch null;
                            if (absolute) |path| {
                                if (task_state.guest_sandbox) |policy| {
                                    if (policy.exec_path_policy) |profile| {
                                        const opened = filesystem.PinnedPath.open(root_fd, path, .{});
                                        if (linux.errno(opened) != .SUCCESS) {
                                            state.emulated_result = @bitCast(opened);
                                            break :exec_call;
                                        }
                                        const pinned: filesystem.PinnedPath = .{ .fd = @intCast(opened) };
                                        defer pinned.close();
                                        if (!pinned.permits(root_fd, sandbox_profile.process_exec, profile)) {
                                            state.emulated_result = syscallError(.PERM);
                                            break :exec_call;
                                        }
                                    }
                                }
                                var wire: [sandbox_profile.NamedMach.max_wire]u8 = undefined;
                                const named_mach = if (task_state.guest_sandbox) |*policy| policy.named_mach.encode(&wire) else "";
                                const profile_wire = if (task_state.guest_sandbox) |*policy| policy.profile_wire else "";
                                if (writeExecArguments(stopped_pid, root_fd, session, scratch_address, exec_capacity, path, child_cwd.path(), guest_args[1], guest_args[2], mask, named_mach, profile_wire)) |exec_args| {
                                    state.restore_args = args;
                                    if (replace) {
                                        setArguments(&regs, exec_args);
                                        host_number = @backingInt(linux.SYS.execve);
                                    } else {
                                        plan.exec_args = exec_args;
                                        state.spawn = .{ .plan = plan, .pid_address = args[0] };
                                        if (arm) {
                                            setArguments(&regs, .{ @backingInt(linux.SIG.CHLD), 0, 0, 0, 0, 0 });
                                            host_number = @backingInt(linux.SYS.clone);
                                        } else host_number = @backingInt(linux.SYS.fork);
                                    }
                                } else state.emulated_result = syscallError(.@"2BIG");
                            } else state.emulated_result = syscallError(.NAMETOOLONG);
                        }
                    },
                    bsdNumber(92), bsdNumber(406) => fcntl_call: {
                        const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
                        if (fd < 0 or fd == root_fd) {
                            state.emulated_result = syscallError(.BADF);
                            break :fcntl_call;
                        }
                        switch (args[1]) {
                            linux.F.DUPFD => {
                                if (task_state.guarded_descriptors.contains(fd)) {
                                    state.emulated_result = syscallError(.PERM);
                                    break :fcntl_call;
                                }
                                state.duplicate_descriptor = fd;
                                host_number = @backingInt(linux.SYS.fcntl);
                            },
                            linux.F.GETFD, linux.F.SETFD => {
                                if (args[1] == linux.F.SETFD and args[2] & 1 == 0 and task_state.guarded_descriptors.contains(fd))
                                    state.emulated_result = syscallError(.PERM)
                                else
                                    host_number = @backingInt(linux.SYS.fcntl);
                            },
                            linux.F.GETFL => {
                                host_number = @backingInt(linux.SYS.fcntl);
                                state.return_file_flags = true;
                            },
                            linux.F.SETFL => {
                                const flags: linux.O = .{
                                    .NONBLOCK = args[2] & 0x4 != 0,
                                    .APPEND = args[2] & 0x8 != 0,
                                    .ASYNC = args[2] & 0x40 != 0,
                                };
                                setArguments(&regs, .{ args[0], linux.F.SETFL, @as(u32, @bitCast(flags)), 0, 0, 0 });
                                state.restore_args = args;
                                host_number = @backingInt(linux.SYS.fcntl);
                            },
                            7, 8, 9 => file_lock: { // Darwin F_GETLK, F_SETLK, F_SETLKW.
                                var guest: DarwinFlock = undefined;
                                if (!readGuest(stopped_pid, args[2], std.mem.asBytes(&guest))) {
                                    state.emulated_result = syscallError(.FAULT);
                                    break :file_lock;
                                }
                                const host = guest.toLinux() orelse {
                                    state.emulated_result = syscallError(.INVAL);
                                    break :file_lock;
                                };
                                if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&host))) return error.GuestScratchUnavailable;
                                const command: u32 = switch (args[1]) {
                                    7 => linux.F.GETLK,
                                    8 => linux.F.SETLK,
                                    9 => linux.F.SETLKW,
                                    else => unreachable,
                                };
                                setArguments(&regs, .{ args[0], command, scratch_address, 0, 0, 0 });
                                state.restore_args = args;
                                state.return_file_lock = args[1] == 7;
                                host_number = @backingInt(linux.SYS.fcntl);
                            },
                            50, 102 => { // F_GETPATH and F_GETPATH_NOFIRMLINK.
                                var output: [linux.PATH_MAX]u8 = undefined;
                                if (filesystem.descriptorPath(stopped_pid, fd, root_fd, &output)) |path| {
                                    state.emulated_result = if (path.len >= 1024) syscallError(.NAMETOOLONG) else if (writeGuest(stopped_pid, args[2], path[0 .. path.len + 1])) 0 else syscallError(.FAULT);
                                } else |_| {
                                    var stat: filesystem.Stat64 = undefined;
                                    const queried = readGuestDescriptorStat(stopped_pid, root_fd, fd, &stat);
                                    state.emulated_result = if (linux.errno(queried) != .SUCCESS)
                                        @bitCast(queried)
                                    else if (stat.mode & linux.S.IFMT == linux.S.IFSOCK or stat.mode & linux.S.IFMT == linux.S.IFIFO)
                                        syscallError(.BADF)
                                    else
                                        syscallError(.NOENT);
                                }
                            },
                            51, 85 => host_number = @backingInt(linux.SYS.fsync), // F_FULLFSYNC and F_BARRIERFSYNC.
                            // F_CHECK_LV. Brackish does not enforce library validation.
                            98 => state.emulated_result = if (guestDescriptorFlags(stopped_pid, fd) != null) 0 else syscallError(.BADF),
                            97 => signature: { // F_ADDFILESIGS_RETURN
                                var signature_args: [3]u64 = undefined;
                                if (!readGuest(stopped_pid, args[2], std.mem.asBytes(&signature_args))) {
                                    state.emulated_result = syscallError(.FAULT);
                                    break :signature;
                                }
                                const opened = duplicateThreadDescriptor(state.thread_group orelse stopped_pid, stopped_pid, fd);
                                if (linux.errno(opened) != .SUCCESS) {
                                    state.emulated_result = @bitCast(opened);
                                    break :signature;
                                }
                                const host_fd: linux.fd_t = @intCast(opened);
                                defer _ = linux.close(host_fd);
                                const covered = code_signature.coveredLength(host_fd, signature_args[0], signature_args[1], signature_args[2]) orelse {
                                    state.emulated_result = syscallError(.PERM);
                                    break :signature;
                                };
                                state.emulated_result = if (writeGuest(stopped_pid, args[2], std.mem.asBytes(&covered))) 0 else syscallError(.FAULT);
                            },
                            99 => punch_hole: { // F_PUNCHHOLE
                                const flags = guestDescriptorFlags(stopped_pid, fd) orelse {
                                    state.emulated_result = syscallError(.BADF);
                                    break :punch_hole;
                                };
                                if (flags.PATH or flags.ACCMODE == .RDONLY) {
                                    state.emulated_result = syscallError(if (flags.PATH) .BADF else .PERM);
                                    break :punch_hole;
                                }
                                const PunchHole = extern struct { flags: u32, reserved: u32, offset: i64, length: i64 };
                                var range: PunchHole = undefined;
                                if (!readGuest(stopped_pid, args[2], std.mem.asBytes(&range))) {
                                    state.emulated_result = syscallError(.FAULT);
                                    break :punch_hole;
                                }
                                if (range.offset < 0 or range.length <= 0 or @addWithOverflow(range.offset, range.length)[1] != 0) {
                                    state.emulated_result = syscallError(.INVAL);
                                    break :punch_hole;
                                }
                                const mode = linux.FALLOC.FL_KEEP_SIZE | linux.FALLOC.FL_PUNCH_HOLE;
                                setArguments(&regs, .{ args[0], mode, @intCast(range.offset), @intCast(range.length), 0, 0 });
                                state.restore_args = args;
                                host_number = @backingInt(linux.SYS.fallocate);
                            },
                            67 => { // F_DUPFD_CLOEXEC
                                if (task_state.guarded_descriptors.contains(fd)) {
                                    state.emulated_result = syscallError(.PERM);
                                    break :fcntl_call;
                                }
                                state.duplicate_descriptor = fd;
                                setArguments(&regs, .{ args[0], linux.F.DUPFD_CLOEXEC, args[2], 0, 0, 0 });
                                state.restore_args = args;
                                host_number = @backingInt(linux.SYS.fcntl);
                            },
                            101 => speculative_read: { // F_SPECULATIVE_READ
                                var stat: filesystem.Stat64 = undefined;
                                const queried = readGuestDescriptorStat(stopped_pid, root_fd, fd, &stat);
                                if (linux.errno(queried) != .SUCCESS) {
                                    state.emulated_result = @bitCast(queried);
                                    break :speculative_read;
                                }
                                if (stat.mode & linux.S.IFMT != linux.S.IFREG) {
                                    state.emulated_result = syscallError(.BADF);
                                    break :speculative_read;
                                }
                                const Request = extern struct { flags: u32, reserved: u32, offset: i64, length: i64 };
                                var hint: Request = undefined;
                                if (!readGuest(stopped_pid, args[2], std.mem.asBytes(&hint))) {
                                    state.emulated_result = syscallError(.FAULT);
                                    break :speculative_read;
                                }
                                if (hint.offset < 0 or hint.length < 0) {
                                    state.emulated_result = syscallError(.INVAL);
                                    break :speculative_read;
                                }
                                const end = std.math.add(i64, hint.offset, hint.length) catch {
                                    state.emulated_result = syscallError(.OVERFLOW);
                                    break :speculative_read;
                                };
                                const offset = std.mem.alignBackward(usize, @intCast(hint.offset), std.heap.pageSize());
                                const length = @as(usize, @intCast(end)) - offset;
                                if (length == 0) {
                                    state.emulated_result = 0;
                                    break :speculative_read;
                                }
                                setArguments(&regs, .{ args[0], offset, length, 3, 0, 0 }); // POSIX_FADV_WILLNEED
                                state.restore_args = args;
                                host_number = @backingInt(linux.SYS.fadvise64);
                            },
                            else => {},
                        }
                    },
                    bsdNumber(33) => state.emulated_result = guestAccess(stopped_pid, root_fd, task_state.working_directory.path(), -2, args[0], args[1], 0, metadata_policy),
                    bsdNumber(466) => state.emulated_result = guestAccess(stopped_pid, root_fd, task_state.working_directory.path(), @bitCast(@as(u32, @truncate(args[0]))), args[1], args[2], args[3], metadata_policy),
                    bsdNumber(42) => {
                        setArguments(&regs, .{ scratch_address, 0, 0, 0, 0, 0 });
                        state.restore_args = args;
                        state.return_pipe = true;
                        host_number = @backingInt(linux.SYS.pipe2);
                    },
                    bsdNumber(220), bsdNumber(228), bsdNumber(476) => state.emulated_result = guestGetattrlist(stopped_pid, root_fd, task_state.working_directory.path(), number, args, metadata_policy),
                    bsdNumber(366) => register: {
                        if (task_state.pthread_registration != null) {
                            state.emulated_result = syscallError(.INVAL);
                            break :register;
                        }
                        task_state.pthread_registration = PthreadRegistration.read(stopped_pid, args) catch |err| {
                            state.emulated_result = syscallError(if (err == error.Fault) .FAULT else .INVAL);
                            break :register;
                        };
                        state.emulated_result = Workqueue.registration_features;
                    },
                    bsdNumber(367) => {
                        if (task_state.pthread_registration == null) {
                            state.emulated_result = syscallError(.INVAL);
                        } else {
                            task_state.workqueue.open = true;
                            state.emulated_result = 0;
                        }
                    },
                    bsdNumber(368) => workqueue_call: {
                        const named = args[0] == 0x100 and state.bound_workloop != null;
                        if ((args[0] == 0x40 or named) and args[2] != 0 and
                            state.workqueue_worker != null and state.workqueue_worker.?.worker_event != null)
                        {
                            var changes: [workqueue_event_capacity]DarwinEventQos = undefined;
                            if (args[2] > changes.len) {
                                state.emulated_result = syscallError(.INVAL);
                                break :workqueue_call;
                            }
                            const batch = changes[0..args[2]];
                            if (!readGuest(stopped_pid, args[1], std.mem.sliceAsBytes(batch))) {
                                state.emulated_result = syscallError(.FAULT);
                                break :workqueue_call;
                            }
                            for (batch) |change| {
                                const port = if (change.filter == -8)
                                    task_state.local_ports.getPtr(std.math.cast(u32, change.ident) orelse 0)
                                else
                                    null;
                                const result = if (change.filter == -1 or change.filter == -2)
                                    task_state.workqueue.changeDescriptor(allocator, state.thread_group orelse stopped_pid, stopped_pid, root_fd, if (named) state.bound_workloop else null, change)
                                else if (named)
                                    task_state.workqueue.changeWorkloop(allocator, stopped_pid, session, state.bound_workloop.?, 0, change, port, if (change.filter == -5) processes.getPtr(std.math.cast(linux.pid_t, change.ident) orelse 0) else null)
                                else switch (change.filter) {
                                    -5 => task_state.workqueue.changeWorkloop(allocator, stopped_pid, session, null, 0, change, null, processes.getPtr(std.math.cast(linux.pid_t, change.ident) orelse 0)),
                                    -7 => task_state.workqueue.changeTimer(allocator, change),
                                    -8 => task_state.workqueue.changeMach(allocator, change, port),
                                    -10 => if (state.workqueue_worker.?.worker_flags.? & 0x100000 != 0)
                                        task_state.workqueue.deferManagerTrigger(change)
                                    else
                                        syscallError(.NOSYS),
                                    else => syscallError(.NOSYS),
                                };
                                if (named and change.filter == -17 and result == syscallError(.STALE)) {
                                    // XNU returns a stale dequeue as an
                                    // EV_ERROR event so libdispatch can retry
                                    // using the current queue state.
                                    var event = change;
                                    if (!readGuest(stopped_pid, event.ext[1], std.mem.asBytes(&event.ext[3]))) {
                                        state.emulated_result = syscallError(.FAULT);
                                        break :workqueue_call;
                                    }
                                    event.flags |= 0x4000; // EV_ERROR
                                    event.data = @intCast(darwinErrno(.STALE));
                                    state.workqueue_return_event = event;
                                    break;
                                }
                                if (result < 0) {
                                    state.emulated_result = result;
                                    break :workqueue_call;
                                }
                                if (named)
                                    wakeWorkloopWaiter(&processes, workloop_wake_words, state.thread_group orelse stopped_pid, state.bound_workloop.?, change);
                            }
                            state.workqueue_return = true;
                            state.emulated_result = 0;
                            break :workqueue_call;
                        }
                        if (state.workqueue_worker != null and
                            (args[0] == 4 or
                                (args[0] == 0x40 and args[2] == 0 and state.workqueue_worker.?.worker_event != null) or
                                (args[0] == 0x100 and args[2] == 0 and state.bound_workloop != null)))
                        {
                            state.workqueue_return = true;
                            state.emulated_result = 0;
                            break :workqueue_call;
                        }
                        if ((args[0] == 0x20 or args[0] == 0x30) and task_state.workqueue.open) {
                            const registration = task_state.pthread_registration orelse unreachable;
                            const priority: u32 = @truncate(args[3]);
                            const cooperative = args[0] == 0x30; // WQOPS_QUEUE_REQTHREADS2
                            const overcommit = priority & 0x80000000 != 0;
                            const qos_bits = (priority & 0x003fff00) >> 8;
                            const count: u32 = @truncate(args[2]);
                            if (count == 0 or count > std.math.maxInt(u16) or @popCount(qos_bits) != 1 or qos_bits > 32 or registration.tsd_offset == 0) {
                                state.emulated_result = syscallError(.INVAL);
                                break :workqueue_call;
                            }
                            if (cooperative) {
                                if (count != 1) {
                                    state.darwin_errno_override = 45; // ENOTSUP
                                    state.emulated_result = syscallError(.OPNOTSUPP);
                                    break :workqueue_call;
                                }
                                if (overcommit) {
                                    state.emulated_result = syscallError(.INVAL);
                                    break :workqueue_call;
                                }
                            }
                            var free_slots = availableThreadSlots(&processes);
                            if (count > @popCount(free_slots)) {
                                state.emulated_result = syscallError(.AGAIN);
                                break :workqueue_call;
                            }
                            var reserved: SlotMask = 0;
                            for (0..count) |_| {
                                const bit = free_slots & (0 -% free_slots);
                                reserved |= bit;
                                free_slots ^= bit;
                            }
                            const slot = @ctz(reserved);
                            const worker_flags: usize = 0x244000 | (@as(usize, @ctz(qos_bits)) + 1) |
                                (if (overcommit) @as(usize, 0x10000) else 0) |
                                (if (cooperative) @as(usize, 0x1000000) else 0);
                            const page = std.heap.pageSize();
                            const length = page + workqueue_stack_size + std.mem.alignForward(usize, registration.object_size, page);
                            state.workqueue_start = .{
                                .launch = .{ .registration = registration, .args = @splat(0), .slot = slot, .worker_flags = worker_flags },
                                .length = length,
                                .remaining_slots = reserved & (reserved - 1),
                            };
                            setArguments(&regs, workqueueStackArguments(length));
                            state.restore_args = args;
                            host_number = @backingInt(linux.SYS.mmap);
                            break :workqueue_call;
                        }
                        const result = if (task_state.pthread_registration == null)
                            syscallError(.INVAL)
                        else
                            task_state.workqueue.configure(stopped_pid, args);
                        if (result == syscallError(.OPNOTSUPP)) state.darwin_errno_override = 45; // ENOTSUP
                        state.emulated_result = result;
                    },
                    bsdNumber(478) => state.emulated_result = switch (args[0]) {
                        0x100 => set_self: { // BSDTHREAD_CTL_SET_SELF
                            const set_qos = 1;
                            const set_voucher = 2;
                            const flags = args[3];
                            if (flags & ~@as(usize, set_qos | set_voucher) != 0)
                                break :set_self syscallError(.OPNOTSUPP);
                            if (flags & set_qos != 0) {
                                const qos = args[1] & 0x003fff00;
                                if (qos > 0x2000 or @popCount(qos) > 1)
                                    break :set_self syscallError(.INVAL);
                            }
                            // libpthread commits the effective priority to its TSD
                            // after a successful QoS update.
                            if (flags & set_voucher != 0 and args[2] != 0)
                                break :set_self syscallError(.NOENT);
                            break :set_self 0;
                        },
                        0x800 => parallelism: { // BSDTHREAD_CTL_QOS_MAX_PARALLELISM
                            const logical = 1;
                            const realtime = 2;
                            const cluster_shared_resource = 4;
                            const qos = args[1];
                            const flags = args[2];
                            if (flags & ~@as(usize, logical | realtime | cluster_shared_resource) != 0)
                                break :parallelism syscallError(.INVAL);
                            if (flags & cluster_shared_resource != 0) {
                                // Linux aliases ENOTSUP and EOPNOTSUPP. Darwin does not.
                                state.darwin_errno_override = 45;
                                break :parallelism syscallError(.OPNOTSUPP);
                            }
                            if (if (flags & realtime != 0) qos != 0 else qos == 0 or qos >= 7)
                                break :parallelism syscallError(.INVAL);
                            break :parallelism @intCast(if (flags & logical != 0) topology.logical else topology.physical);
                        },
                        else => syscallError(.NOSYS),
                    },
                    bsdNumber(360) => create_thread: {
                        const registration = task_state.pthread_registration orelse {
                            state.emulated_result = syscallError(.INVAL);
                            break :create_thread;
                        };
                        if (args[2] == 0 or args[2] & 15 != 0 or args[3] == 0 or args[4] & 0x21000000 != 0x01000000 or
                            registration.tsd_offset == 0 or args[3] > std.math.maxInt(usize) - registration.object_size)
                        {
                            state.emulated_result = syscallError(.INVAL);
                            break :create_thread;
                        }
                        const slot = @ctz(availableThreadSlots(&processes));
                        if (slot == scratch_slots) {
                            state.emulated_result = syscallError(.AGAIN);
                            break :create_thread;
                        }
                        state.new_thread = .{ .registration = registration, .args = args, .slot = slot };
                        state.restore_args = args;
                        setArguments(&regs, .{ pthread_clone_flags, args[2], 0, 0, 0, 0 });
                        host_number = @backingInt(linux.SYS.clone);
                    },
                    bsdNumber(361) => {
                        if (args[3] == 0) {
                            if (args[2] == state.thread_port_name) state.thread_port_refs -|= 1;
                            state.terminating_thread = true;
                            // The loader owns the initial stack. Only release
                            // stacks allocated for secondary pthreads here.
                            const unmap_stack = state.thread_group != null and args[1] != 0;
                            setArguments(&regs, if (unmap_stack)
                                .{ args[0], args[1], 0, 0, 0, 0 }
                            else
                                .{ 0, 0, 0, 0, 0, 0 });
                            state.restore_args = args;
                            host_number = if (unmap_stack) @backingInt(linux.SYS.munmap) else @backingInt(linux.SYS.exit);
                        } else state.emulated_result = syscallError(.NOSYS);
                    },
                    bsdNumber(188), bsdNumber(189), bsdNumber(190), bsdNumber(338), bsdNumber(339), bsdNumber(340) => state.emulated_result = guestStat(stopped_pid, root_fd, task_state.working_directory.path(), number, args[0], args[1], metadata_policy, &kernel_log),
                    bsdNumber(191), bsdNumber(192) => state.emulated_result = guestPathconf(stopped_pid, root_fd, task_state.working_directory.path(), number == bsdNumber(192), args[0], args[1], metadata_policy),
                    bsdNumber(5), bsdNumber(398), bsdNumber(463), bsdNumber(464) => open_call: {
                        const at = number == bsdNumber(463) or number == bsdNumber(464);
                        const dirfd: i32 = if (at) @bitCast(@as(u32, @truncate(args[0]))) else -2;
                        const path_address = args[@intFromBool(at)];
                        const flags: u32 = @truncate(args[1 + @as(usize, @intFromBool(at))]);
                        const mode = args[2 + @as(usize, @intFromBool(at))];
                        var lookup_buffer: [linux.PATH_MAX]u8 = undefined;
                        const raw_path = readGuestPath(stopped_pid, path_address, &lookup_buffer) catch |err| {
                            state.emulated_result = syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG);
                            break :open_call;
                        };
                        const first = raw_path[0];
                        if (guestOpenFlags(flags)) |translated_flags| {
                            var open_flags = translated_flags;
                            var base_buffer: [linux.PATH_MAX]u8 = undefined;
                            const base = guestPathBase(stopped_pid, root_fd, task_state.working_directory.path(), dirfd, first, &base_buffer) catch |err| {
                                state.emulated_result = directoryError(err);
                                break :open_call;
                            };
                            const path = anchorGuestPath(raw_path, base, &lookup_buffer) catch {
                                state.emulated_result = syscallError(.NAMETOOLONG);
                                break :open_call;
                            };
                            const policy = filesystem_policy;
                            var device_buffer: [64]u8 = undefined;
                            const device = guestDevicePath(stopped_pid, root_fd, path, &device_buffer);
                            if (policy) |profile| {
                                if (descriptor_listener == null) {
                                    state.emulated_result = syscallError(.OPNOTSUPP);
                                    break :open_call;
                                }
                                const cookie_bytes = std.mem.asBytes(&open_cookie);
                                if (linux.getrandom(cookie_bytes.ptr, cookie_bytes.len, 0) != cookie_bytes.len) {
                                    state.emulated_result = syscallError(.IO);
                                    break :open_call;
                                }
                                const result = if (device) |alias| blk: {
                                    // Only the fixed null device can be opened through
                                    // the broker. Check the guest profile before opening it.
                                    if (!std.mem.eql(u8, path, "/dev/null") or open_flags.CREAT or open_flags.TRUNC or open_flags.EXCL or open_flags.DIRECTORY) {
                                        state.emulated_result = syscallError(.OPNOTSUPP);
                                        break :open_call;
                                    }
                                    var operations: u32 = 0;
                                    if (open_flags.ACCMODE != .WRONLY) operations |= sandbox_profile.file_read_data;
                                    if (open_flags.ACCMODE != .RDONLY) operations |= sandbox_profile.file_write_data;
                                    if (!(profile.permits(operations, .{ .path = path }) catch false)) {
                                        state.emulated_result = syscallError(.PERM);
                                        break :open_call;
                                    }
                                    open_flags.CLOEXEC = true;
                                    break :blk linux.openat(linux.AT.FDCWD, alias.path, open_flags, 0);
                                } else filesystem.PinnedPath.openWithPolicy(root_fd, path, open_flags, @intCast(mode & 0o7777), profile);
                                const open_error = linux.errno(result);
                                if (open_error != .SUCCESS) {
                                    if (open_error == .PERM or open_error == .ACCES) {
                                        var log_path: [256]u8 = undefined;
                                        const visible_path = log_path[0..@min(path.len, log_path.len)];
                                        for (path[0..visible_path.len], visible_path) |byte, *out|
                                            out.* = if (std.ascii.isPrint(byte)) byte else '?';
                                        var line: [384]u8 = undefined;
                                        const entry = std.fmt.bufPrint(&line, "Seatbelt: pid {d} thread {d} open {s} failed ({s})\n", .{
                                            state.thread_group orelse stopped_pid, stopped_pid, visible_path, @tagName(open_error),
                                        }) catch unreachable;
                                        kernel_log.append(entry);
                                    }
                                    state.emulated_result = @bitCast(result);
                                    break :open_call;
                                }
                                if (open_flags.PATH) {
                                    // seccomp ADDFD cannot install an O_PATH descriptor.
                                    const rendezvous = memory_backing.Rendezvous.init() catch {
                                        _ = linux.close(@intCast(result));
                                        state.emulated_result = syscallError(.NOMEM);
                                        break :open_call;
                                    };
                                    state.backing_map = .{
                                        .rendezvous = rendezvous,
                                        .backing = @intCast(result),
                                        .offset = 0,
                                        .return_descriptor = true,
                                        .descriptor_cloexec = open_flags.CLOEXEC,
                                        .mapping = syscallError(.IO),
                                    };
                                    state.restore_args = args;
                                    setArguments(&regs, .{ linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0, 0, 0, 0 });
                                    host_number = @backingInt(linux.SYS.socket);
                                    break :open_call;
                                }
                                open_descriptor = @intCast(result);
                                setArguments(&regs, .{ 0, open_cookie, 0, 0, 0, 0 });
                                state.restore_args = args;
                                open_cloexec = open_flags.CLOEXEC;
                                host_number = descriptor_notification.syscall_number;
                                break :open_call;
                            }
                            if (device) |alias| {
                                if (open_flags.EXCL and open_flags.CREAT) {
                                    state.emulated_result = syscallError(.EXIST);
                                    break :open_call;
                                }
                                if (alias.descriptor) |fd| {
                                    const descriptor_flags = guestDescriptorFlags(stopped_pid, fd) orelse {
                                        state.emulated_result = syscallError(.BADF);
                                        break :open_call;
                                    };
                                    if (open_flags.DIRECTORY) {
                                        state.emulated_result = syscallError(.NOTDIR);
                                        break :open_call;
                                    }
                                    if (!descriptorAllows(descriptor_flags, open_flags.ACCMODE != .WRONLY, open_flags.ACCMODE != .RDONLY)) {
                                        state.emulated_result = syscallError(.ACCES);
                                        break :open_call;
                                    }
                                    const operation: usize = if (open_flags.CLOEXEC) linux.F.DUPFD_CLOEXEC else linux.F.DUPFD;
                                    state.duplicate_descriptor = fd;
                                    setArguments(&regs, .{ @intCast(fd), operation, 0, 0, 0, 0 });
                                    host_number = @backingInt(linux.SYS.fcntl);
                                    state.restore_args = args;
                                    break :open_call;
                                }
                                if (alias.read_only and open_flags.ACCMODE != .RDONLY) {
                                    state.emulated_result = syscallError(.ACCES);
                                    break :open_call;
                                }
                                open_flags.CREAT = false;
                                open_flags.TRUNC = false;
                                const host_path = alias.path;
                                if (!writeGuest(stopped_pid, scratch_address, host_path[0 .. host_path.len + 1])) return error.GuestScratchUnavailable;
                                setArguments(&regs, .{ @bitCast(@as(isize, linux.AT.FDCWD)), scratch_address, @as(u32, @bitCast(open_flags)), 0, 0, 0 });
                                host_number = @backingInt(linux.SYS.openat);
                            } else {
                                var how: filesystem.OpenHow = .init(open_flags);
                                if (open_flags.CREAT) how.mode = mode & 0o7777;
                                if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&how))) return error.GuestScratchUnavailable;
                                const stored_path = scratch_address + @sizeOf(filesystem.OpenHow);
                                if (!writeGuest(stopped_pid, stored_path, path[0 .. path.len + 1])) return error.GuestScratchUnavailable;
                                setArguments(&regs, .{ @intCast(root_fd), stored_path, scratch_address, @sizeOf(filesystem.OpenHow), 0, 0 });
                                host_number = @backingInt(linux.SYS.openat2);
                            }
                            state.restore_args = args;
                        } else state.emulated_result = syscallError(.INVAL);
                    },
                    bsdNumber(41) => {
                        const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
                        if (fd == root_fd) {
                            state.emulated_result = syscallError(.BADF);
                        } else if (task_state.guarded_descriptors.contains(fd)) {
                            state.emulated_result = syscallError(.PERM);
                        } else {
                            state.duplicate_descriptor = @bitCast(@as(u32, @truncate(args[0])));
                            host_number = @backingInt(linux.SYS.dup);
                        }
                    },
                    bsdNumber(90) => {
                        const from: u32 = @truncate(args[0]);
                        const to: u32 = @truncate(args[1]);
                        const reserved: u32 = @intCast(root_fd);
                        if (from == reserved or to == reserved) {
                            state.emulated_result = syscallError(.BADF);
                        } else if (from != to and (task_state.guarded_descriptors.contains(@bitCast(from)) or task_state.guarded_descriptors.contains(@bitCast(to)))) {
                            state.emulated_result = syscallError(.PERM);
                        } else {
                            if (from == to) {
                                setArguments(&regs, .{ from, linux.F.GETFD, 0, 0, 0, 0 });
                                host_number = @backingInt(linux.SYS.fcntl);
                                state.return_dup_target = to;
                            } else {
                                state.duplicate_descriptor = @bitCast(from);
                                setArguments(&regs, .{ from, to, 0, 0, 0, 0 });
                                host_number = @backingInt(linux.SYS.dup3);
                            }
                            state.restore_args = args;
                        }
                    },
                    bsdNumber(6), bsdNumber(399), bsdNumber(442) => close_call: {
                        const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
                        if (fd == root_fd) {
                            state.emulated_result = syscallError(.BADF);
                        } else {
                            const expected = task_state.guarded_descriptors.get(fd);
                            if (number == bsdNumber(442)) {
                                var supplied: u64 = undefined;
                                if (!readGuest(stopped_pid, args[1], std.mem.asBytes(&supplied))) {
                                    state.emulated_result = syscallError(.FAULT);
                                    break :close_call;
                                }
                                if (expected == null or expected.? != supplied) {
                                    state.emulated_result = syscallError(.PERM);
                                    break :close_call;
                                }
                                _ = task_state.guarded_descriptors.remove(fd);
                            } else if (expected != null) {
                                state.emulated_result = syscallError(.PERM);
                                break :close_call;
                            }
                            task_state.workqueue.closeDescriptorSources(fd);
                            closeEventDescriptor(task_state, fd);
                            host_number = @backingInt(linux.SYS.close);
                        }
                    },
                    bsdNumber(197) => {
                        const flags = args[3];
                        if (flags & 3 == 0 or flags & 3 == 3 or args[2] & ~@as(usize, 7) != 0) {
                            state.emulated_result = syscallError(.INVAL);
                        } else {
                            const host_flags: linux.MAP = .{
                                .TYPE = if (flags & 1 != 0) .SHARED else .PRIVATE,
                                .FIXED = flags & 0x10 != 0,
                                .ANONYMOUS = flags & 0x1000 != 0,
                            };
                            var mapped_args = args;
                            if (arm and !host_flags.FIXED) {
                                const length = args[1];
                                const page_size = std.heap.pageSize();
                                const hint = std.mem.alignBackward(usize, args[0], page_size);
                                if (length == 0) {
                                    state.emulated_result = syscallError(.NOMEM);
                                } else if (hint >= page_size and length <= std.math.maxInt(usize) - hint) {
                                    mapped_args[0] = hint;
                                } else if (length <= 0x1000000000 - task_state.vm_cursor) {
                                    mapped_args[0] = task_state.vm_cursor;
                                    task_state.vm_cursor += std.mem.alignForward(usize, length, page_size);
                                } else mapped_args[0] = 0;
                            }
                            if (state.emulated_result == null) {
                                var mapping_flags = host_flags;
                                if (arm and !host_flags.FIXED and mapped_args[0] != 0) mapping_flags.FIXED_NOREPLACE = true;
                                mapped_args[3] = @as(u32, @bitCast(mapping_flags));
                                if (mapping_flags.FIXED_NOREPLACE)
                                    state.mmap_retry = .{ .args = mapped_args, .alignment = std.heap.pageSize(), .allow_kernel_choice = true };
                                setArguments(&regs, mapped_args);
                                state.restore_args = args;
                                host_number = @backingInt(linux.SYS.mmap);
                                if (host_flags.FIXED)
                                    state.removed_mapping = .{ .start = args[0], .end = MachMapping.endOf(args[0], args[1]), .mmap = true };
                                state.translate_mapping = arm and args[2] & 4 != 0 and !host_flags.ANONYMOUS and host_flags.TYPE == .PRIVATE;
                            }
                        }
                    },
                    else => {},
                }
                if (number == machNumber(61)) {
                    const option: u32 = @truncate(args[1]);
                    switch (option) {
                        0, 1, 4 => host_number = @backingInt(linux.SYS.sched_yield),
                        2, 3, 5 => {
                            // Dispatch contention takes microseconds. Other waits take milliseconds.
                            const interval: u64 = @as(u32, @truncate(args[2]));
                            const ns = interval * if (option == 3) @as(u64, std.time.ns_per_us) else std.time.ns_per_ms;
                            const duration: linux.kernel_timespec = .{
                                .sec = @intCast(ns / std.time.ns_per_s),
                                .nsec = @intCast(ns % std.time.ns_per_s),
                            };
                            if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&duration))) return error.GuestScratchUnavailable;
                            setArguments(&regs, .{ scratch_address, 0, 0, 0, 0, 0 });
                            state.restore_args = args;
                            state.thread_switch_wait = true;
                            host_number = @backingInt(linux.SYS.nanosleep);
                        },
                        else => state.emulated_result = 4, // KERN_INVALID_ARGUMENT
                    }
                }
                if (number == machNumber(28)) {
                    task_state.task_port_refs +|= 1;
                    state.emulated_result = mach.task_port;
                }
                if (number == machNumber(44)) {
                    const target = resolveGuestPid(&processes, task_state, @as(u32, @truncate(args[1]))) orelse 0;
                    const candidate = processes.getPtr(target);
                    var granted = false;
                    if (args[0] == mach.task_port and task_state.task_port_refs != 0) {
                        if (candidate) |owner| {
                            if (owner.thread_group == null and owner.task_generation != 0 and
                                owner.exit_status == null and !owner.host_exec and guest_process.contains(session, target))
                            {
                                const identity: mach.Endpoint = .{ .task = target, .name = owner.task_generation };
                                var ports = task_state.local_ports.iterator();
                                while (ports.next()) |entry| {
                                    const right = entry.value_ptr;
                                    if (right.kind != .task or !sameEndpoint(right.target.?, identity)) continue;
                                    if (writeGuest(stopped_pid, args[2], std.mem.asBytes(entry.key_ptr))) {
                                        right.refs +|= 1;
                                        granted = true;
                                    }
                                    break;
                                } else {
                                    granted = allocateLocalPort(stopped_pid, args[2], .{ .kind = .task, .refs = 1, .target = identity }, task_state) != null;
                                }
                            }
                        }
                    }
                    if (!granted) _ = writeGuest(stopped_pid, args[2], &.{ 0, 0, 0, 0 });
                    state.emulated_result = if (granted) 0 else 5;
                }
                if (number == machNumber(46)) {
                    const name: u32 = @truncate(args[0]);
                    const group = state.thread_group orelse stopped_pid;
                    const host_target = if (name == mach.task_port and task_state.task_port_refs != 0)
                        group
                    else if (task_state.local_ports.getPtr(name)) |right| target: {
                        if (right.kind != .task) break :target -1;
                        const identity = right.target orelse break :target -1;
                        const owner = processes.getPtr(identity.task) orelse break :target -1;
                        break :target if (owner.task_generation == identity.name and owner.exit_status == null) identity.task else -1;
                    } else -1;
                    const target = if (host_target >= 0 and task_state.namespace_pid != null)
                        if (processes.getPtr(host_target)) |owner| owner.namespace_pid orelse -1 else -1
                    else
                        host_target;
                    // XNU reports the lookup result even when PID copyout fails.
                    _ = writeGuest(stopped_pid, args[1], std.mem.asBytes(&target));
                    state.emulated_result = if (target == -1) 5 else 0; // KERN_FAILURE / KERN_SUCCESS
                }
                if (number == machNumber(29)) {
                    task_state.host_port_refs +|= 1;
                    state.emulated_result = mach.host_port;
                }
                if (number == machNumber(26))
                    state.emulated_result = allocateLocalPort(stopped_pid, null, .{}, task_state) orelse 0;
                // MIG's synchronous reply port starts with a receive right
                // and one send reference, consumed by its usual destructor.
                if (number == machNumber(50))
                    state.emulated_result = allocateLocalPort(stopped_pid, null, .{ .refs = 1 }, task_state) orelse 0;
                // The libSystem wrapper retries this trap as a MIG request.
                if (number == machNumber(77)) state.emulated_result = mach.invalid_destination;
                if (number == machNumber(27)) {
                    state.thread_port_refs +|= 1;
                    state.emulated_result = state.thread_port_name;
                }
                if (number == machNumber(33) or number == machNumber(34) or number == machNumber(36) or
                    number == machNumber(37) or number == machNumber(38) or number == machNumber(39))
                semaphore: {
                    const name: u32 = @truncate(args[0]);
                    const group = state.thread_group orelse stopped_pid;
                    const right = task_state.local_ports.getPtr(name) orelse {
                        state.emulated_result = 15; // KERN_INVALID_NAME
                        break :semaphore;
                    };
                    const endpoint = right.target orelse mach.Endpoint{ .task = group, .name = name };
                    const port = semaphoreOwner(&processes, endpoint) orelse {
                        state.emulated_result = 4; // KERN_INVALID_ARGUMENT
                        break :semaphore;
                    };
                    const permits = if (port.semaphore_count) |*count| count else {
                        state.emulated_result = 4; // KERN_INVALID_ARGUMENT
                        break :semaphore;
                    };
                    if (number == machNumber(33) or number == machNumber(34)) {
                        const all = number == machNumber(34);
                        if (!wakeSemaphoreWaiters(&processes, wake_words, endpoint, 0, all, port.semaphore_lifo) and !all)
                            permits.* +|= 1;
                        state.emulated_result = 0;
                        break :semaphore;
                    }
                    const combined = number == machNumber(37) or number == machNumber(39);
                    const timed = number == machNumber(38) or number == machNumber(39);
                    const seconds = args[if (combined) 2 else 1];
                    const nanoseconds = args[if (combined) 3 else 2];
                    var timeout: usize = 0;
                    if (timed) {
                        if (nanoseconds >= std.time.ns_per_s or seconds > std.math.maxInt(u32)) {
                            state.emulated_result = 18; // KERN_INVALID_VALUE
                            break :semaphore;
                        }
                        const duration: linux.kernel_timespec = .{ .sec = @intCast(seconds), .nsec = @intCast(nanoseconds) };
                        if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&duration))) return error.GuestScratchUnavailable;
                        timeout = scratch_address;
                    }
                    const signal_name: u32 = @truncate(args[1]);
                    const signal_endpoint = if (combined) signal: {
                        const signal_right = task_state.local_ports.getPtr(signal_name) orelse {
                            state.emulated_result = 15; // KERN_INVALID_NAME
                            break :semaphore;
                        };
                        const target = signal_right.target orelse mach.Endpoint{ .task = group, .name = signal_name };
                        if (semaphoreOwner(&processes, target) == null) {
                            state.emulated_result = 4; // KERN_INVALID_ARGUMENT
                            break :semaphore;
                        }
                        break :signal target;
                    } else null;
                    // Publish this wait before signaling, including when both names match.
                    defer if (signal_endpoint) |target| {
                        const owner = semaphoreOwner(&processes, target).?;
                        if (!wakeSemaphoreWaiters(&processes, wake_words, target, 0, false, owner.semaphore_lifo))
                            owner.semaphore_count.? +|= 1;
                    };
                    if (permits.* != 0) {
                        permits.* -= 1;
                        state.emulated_result = 0;
                        break :semaphore;
                    }
                    if (timed and seconds == 0 and nanoseconds == 0) {
                        state.emulated_result = 49; // KERN_OPERATION_TIMED_OUT
                        break :semaphore;
                    }
                    const slot = nextSemaphoreSlot(&processes) orelse {
                        state.emulated_result = 6; // KERN_RESOURCE_SHORTAGE
                        break :semaphore;
                    };
                    prepareSemaphoreWait(&regs, state, wake_words, slot, endpoint, &semaphore_sequence, timeout);
                    host_number = @backingInt(linux.SYS.futex);
                }
                if (number == machNumber(40)) {
                    state.emulated_result = guestMachPortAttributes(stopped_pid, state.thread_group orelse stopped_pid, task_state, &processes, args);
                }
                if (number == machNumber(89)) {
                    const timebase = [2]u32{ 1, 1 }; // The emulated clock counts nanoseconds.
                    state.emulated_result = if (writeGuest(stopped_pid, args[0], std.mem.asBytes(&timebase))) 0 else 1;
                }
                if (number == machNumber(90)) {
                    const deadline: linux.kernel_timespec = .{
                        .sec = @intCast(args[0] / std.time.ns_per_s),
                        .nsec = @intCast(args[0] % std.time.ns_per_s),
                    };
                    if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&deadline))) return error.GuestScratchUnavailable;
                    setArguments(&regs, .{ @backingInt(linux.clockid_t.MONOTONIC), 1, scratch_address, 0, 0, 0 }); // TIMER_ABSTIME
                    state.restore_args = args;
                    state.mach_deadline_wait = true;
                    host_number = @backingInt(linux.SYS.clock_nanosleep);
                }
                if (arm and (number == 0xfffffffd or number == 0xfffffffc)) {
                    // The ARM commpage leaves direct timebase access disabled.
                    var now: linux.timespec = undefined;
                    const clock: linux.clockid_t = if (number == 0xfffffffd) .MONOTONIC else .BOOTTIME;
                    state.emulated_result = if (linux.errno(linux.clock_gettime(clock, &now)) == .SUCCESS)
                        now.sec * std.time.ns_per_s + now.nsec
                    else
                        0;
                }
                if (number == machNumber(47) or (!arm and number == machNumber(31))) {
                    const result = guestMachMessage(stopped_pid, &regs, session, root_fd, state, task_state, topology, scratch_address, &host_number, &processes, mach_wake_words, &bootstrap, if (desktop_job) |desktop| desktop.display else framebuffer_session, gpu_devices, config_pid, notify_pid, &kernel_log, keychain_host, &keychain_job);
                    if (result == defer_mach_mapping) {
                        // Keep the tracee at this stop until fork has finished
                        // taking its descriptor-table and mapping snapshots.
                        state.parked_memory_stop = .{ .status = raw_status, .kind = .mapping };
                        parked_memory_stops += 1;
                        continue :trace_events;
                    }
                    if (result == mach.receive_too_large or task_state.notification_queue_full)
                        deliverPortNotifications(&processes, mach_wake_words);
                    if (state.destroyed_semaphore) |name| {
                        state.destroyed_semaphore = null;
                        _ = wakeSemaphoreWaiters(&processes, wake_words, .{ .task = state.thread_group orelse stopped_pid, .name = name }, 37, true, false); // KERN_TERMINATED
                    }
                    if (state.memory_call != null or state.framebuffer_unmap_message != null or state.timer_wait != null or state.mach_send_wait != null or state.mach_receive_mapping != null or state.removed_mapping != null) {
                        state.restore_args = args;
                    } else if (state.mach_out_of_line) |kind| {
                        const flags: linux.MAP = .{ .TYPE = .PRIVATE, .ANONYMOUS = true };
                        const bytes = switch (kind) {
                            .processor_info => topology.logical * @sizeOf(mach.ProcessorInfo),
                            .processor_ports => topology.logical * @sizeOf(u32),
                            .task_threads => scratch_slots * @sizeOf(u32),
                            .iokit_property => state.iokit_property_data.len,
                            .port_set_members => state.mach_port_set_members.?.len * @sizeOf(u32),
                        };
                        setArguments(&regs, .{ 0, bytes, 3, @as(u32, @bitCast(flags)), std.math.maxInt(usize), 0 });
                        state.restore_args = args;
                        host_number = @backingInt(linux.SYS.mmap);
                    } else state.emulated_result = result;
                }
                if (number == machNumber(91)) {
                    state.emulated_result = allocateLocalPort(stopped_pid, null, .{ .timer = true, .queue_limit = 1 }, task_state) orelse 0;
                } else if (number == machNumber(92) or number == machNumber(93) or number == machNumber(94) or number == machNumber(95)) {
                    wakeMachReceivers(task_state, state.thread_group orelse stopped_pid, @truncate(args[0]), &processes, mach_wake_words);
                    state.emulated_result = guestMachTimer(stopped_pid, number, args, task_state);
                }
                if (args[0] == mach.task_port) {
                    if (number == machNumber(18) or number == machNumber(19) or number == machNumber(76)) {
                        if (builtinSendRefs(task_state, &processes, state.thread_group orelse stopped_pid, @truncate(args[1]))) |refs| {
                            state.emulated_result = if (number == machNumber(76))
                                (if (refs.* == 0) 15 else if (writeGuest(stopped_pid, args[2], std.mem.asBytes(&mach.port_type_send))) 0 else 1)
                            else
                                builtinSendModRefs(refs, number == machNumber(18), args);
                        }
                    }
                    const local_name = (args[1] >= mach.local_port_base and args[1] < mach.local_port_limit) or
                        (args[1] >= thread_port_base and args[1] < thread_port_limit and state.emulated_result == null);
                    if (number == machNumber(16) or number == machNumber(24) or
                        (local_name and (number == machNumber(18) or number == machNumber(19) or
                            number == machNumber(20) or number == machNumber(21) or number == machNumber(22) or number == machNumber(23) or
                            number == machNumber(25) or number == machNumber(76))))
                    {
                        state.emulated_result = localMachPort(stopped_pid, state.thread_group orelse stopped_pid, number, args, task_state, &processes, mach_wake_words);
                        if (state.emulated_result == 0 and (number == machNumber(19) or number == machNumber(25))) {
                            if (number == machNumber(25) or ((args[2] == 1 or args[2] == 3) and @as(i32, @bitCast(@as(u32, @truncate(args[3])))) == -1))
                                wakeMachReceivers(task_state, state.thread_group orelse stopped_pid, @truncate(args[1]), &processes, mach_wake_words);
                        }
                        if (state.emulated_result == 0 and (number == machNumber(18) or number == machNumber(19) or number == machNumber(25)))
                            deliverPortNotifications(&processes, mach_wake_words);
                    }
                }
                const memory_port = args[1] >= mach.memory_port_base and args[1] < mach.memory_port_limit;
                const port_type = number == machNumber(76);
                const mod_refs = number == machNumber(19);
                if ((number == machNumber(18) or mod_refs or port_type) and args[0] == mach.task_port and memory_port) {
                    state.emulated_result = 15; // KERN_INVALID_NAME
                    for (task_state.memory_entries.items, 0..) |*entry, index| {
                        if (entry.port != args[1]) continue;
                        if (port_type) {
                            state.emulated_result = if (writeGuest(stopped_pid, args[2], std.mem.asBytes(&mach.port_type_send))) 0 else 1;
                            break;
                        }
                        if (mod_refs and args[2] != 0) {
                            state.emulated_result = 17; // KERN_INVALID_RIGHT
                            break;
                        }
                        const delta: i64 = if (mod_refs) @as(i32, @bitCast(@as(u32, @truncate(args[3])))) else -1;
                        const maximum: i64 = std.math.maxInt(u16);
                        const refs = @as(i64, entry.send_refs) + delta;
                        if (delta > maximum or delta < -maximum or refs < 0) {
                            state.emulated_result = 18; // KERN_INVALID_VALUE
                            break;
                        }
                        if (refs != 0) {
                            // A saturated send right stays pegged until all refs are removed at once.
                            if (entry.send_refs != maximum) entry.send_refs = @intCast(@min(refs, maximum));
                            state.emulated_result = 0;
                            break;
                        }
                        _ = linux.close(entry.object.fd);
                        _ = task_state.memory_entries.swapRemove(index);
                        state.emulated_result = 0;
                        break;
                    }
                }
                if (number == machNumber(12) or number == machNumber(14)) {
                    const protect = number == machNumber(14);
                    const page_size = std.heap.pageSize();
                    const start = std.mem.alignBackward(usize, args[1], page_size);
                    const end = std.math.add(usize, args[1], args[2]) catch 0;
                    if (@as(u32, @truncate(args[0])) != mach.task_port or end < start or
                        (protect and (args[3] != 0 or args[4] & ~@as(usize, 7) != 0)))
                    {
                        state.emulated_result = 4;
                    } else if (args[2] == 0) {
                        state.emulated_result = 0;
                    } else if (protect and
                        MachMapping.denies(task_state.mach_mappings.items, start, MachMapping.endOf(start, end - start), args[4]))
                    {
                        state.emulated_result = 2; // KERN_PROTECTION_FAILURE
                    } else {
                        setArguments(&regs, .{ start, end - start, args[4], 0, 0, 0 });
                        state.restore_args = args;
                        state.vm_status = true;
                        host_number = if (protect) @backingInt(linux.SYS.mprotect) else @backingInt(linux.SYS.munmap);
                        if (!protect) state.removed_mapping = .{ .start = start, .end = MachMapping.endOf(start, end - start) };
                    }
                }
                if (number == machNumber(10) or number == machNumber(15)) {
                    const is_map = number == machNumber(15);
                    const flags_word = if (is_map) args[4] else args[3];
                    const vm_flags = flags_word & 0x00ffffff;
                    const anywhere = vm_flags == 1;
                    const overwrite = vm_flags == 0x4000; // VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE
                    const protection = if (is_map) args[5] else 3;
                    const mask = if (is_map) args[3] else 0;
                    if (@as(u32, @truncate(args[0])) != mach.task_port or (is_map and args[2] == 0) or (vm_flags != 0 and !anywhere and !overwrite) or protection & ~@as(usize, 7) != 0 or
                        mask > 0xffffffff or !std.math.isPowerOfTwo(mask + 1) or args[2] > 0x10000000000)
                    {
                        state.emulated_result = 4; // KERN_INVALID_ARGUMENT
                    } else if (args[2] == 0) {
                        const address: usize = 0;
                        state.emulated_result = if (writeGuest(stopped_pid, args[1], std.mem.asBytes(&address))) 0 else 1;
                    } else {
                        var original: usize = undefined;
                        if (!readGuest(stopped_pid, args[1], std.mem.asBytes(&original)) or !writeGuest(stopped_pid, args[1], std.mem.asBytes(&original))) {
                            state.emulated_result = 1; // KERN_INVALID_ADDRESS
                        } else if (!anywhere and args[2] > std.math.maxInt(usize) - original) {
                            state.emulated_result = 4; // KERN_INVALID_ARGUMENT
                        } else {
                            state.vm_allocate = args;
                            const page_size = std.heap.pageSize();
                            const alignment = @max(page_size, mask + 1);
                            const candidate = std.mem.alignForward(usize, task_state.vm_cursor, alignment);
                            const limit = 0x1000000000;
                            const fits_arena = candidate < limit and args[2] <= limit - candidate;
                            const choose_address = anywhere and (mask >= page_size or (arm and fits_arena));
                            const address = if (!anywhere)
                                std.mem.alignBackward(usize, original, page_size)
                            else if (choose_address)
                                candidate
                            else
                                0;
                            const length = if (anywhere) args[2] else args[2] + (original - address);
                            if ((!anywhere and (address == 0 or address & mask != 0)) or
                                (choose_address and !fits_arena))
                            {
                                state.vm_allocate = null;
                                state.emulated_result = 3;
                            } else {
                                if (choose_address) task_state.vm_cursor = address + std.mem.alignForward(usize, args[2], page_size);
                                const flags: linux.MAP = .{
                                    .TYPE = .PRIVATE,
                                    .ANONYMOUS = true,
                                    .FIXED = overwrite,
                                    .FIXED_NOREPLACE = (!anywhere and !overwrite) or choose_address,
                                };
                                const mapping_args: [6]usize = .{ address, length, protection, @as(u32, @bitCast(flags)), std.math.maxInt(usize), 0 };
                                if (choose_address)
                                    state.mmap_retry = .{ .args = mapping_args, .alignment = alignment, .allow_kernel_choice = alignment == page_size };
                                setArguments(&regs, mapping_args);
                                host_number = @backingInt(linux.SYS.mmap);
                                if (overwrite)
                                    state.removed_mapping = .{ .start = address, .end = MachMapping.endOf(address, length), .mmap = true };
                            }
                        }
                    }
                }
                // Linux may leave the first argument in x0 for a skipped syscall.
                // Indirect Darwin syscall dispatch is unsupported. It must
                // not return the requested syscall ordinal as a result.
                if (host_number == -1 and state.emulated_result == null and
                    (number == bsdNumber(0) or outOfRangeBsdCall(number)))
                    state.emulated_result = syscallError(.NOSYS);
                if (arm) {
                    if (restore_entry_x0 or state.restore_args != null or state.vm_allocate != null) writeRegisters(stopped_pid, &regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    // AArch64 snapshots the syscall number separately from x8.
                    var nr = host_number;
                    var iov: std.posix.iovec = .{ .base = @ptrCast(&nr), .len = @sizeOf(i32) };
                    request(ptrace.SETREGSET, stopped_pid, 0x404, @intFromPtr(&iov)) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err; // NT_ARM_SYSTEM_CALL
                } else {
                    regs.orig_rax = @bitCast(@as(isize, host_number));
                    writeRegisters(stopped_pid, &regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                }
                state.pending = true;
            },
            2 => {
                if (!state.pending) return error.UnexpectedSyscallStop;
                if (state.tty_signal_mask) |*mask| {
                    request(ptrace.SETSIGMASK, stopped_pid, @sizeOf(linux.sigset_t), @intFromPtr(mask)) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    state.tty_signal_mask = null;
                }
                readRegisters(stopped_pid, &regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                if (state.terminating_thread) {
                    // The syscall wrapper is still mapped after discarding the
                    // thread stack, so the next instruction can enter exit.
                    rewindForHostCall(&regs, .exit, .{ 0, 0, 0, 0, 0, 0 });
                    writeRegisters(stopped_pid, &regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    continue;
                }
                var result: isize = state.emulated_result orelse @bitCast(if (arm) regs.x[0] else regs.rax);
                if (state.return_semaphore_set) |output| {
                    if (result == 0) {
                        var host: LinuxSemaphoreSet = undefined;
                        if (readGuest(stopped_pid, scratch_address, std.mem.asBytes(&host))) {
                            const guest = host.darwin();
                            if (!writeGuest(stopped_pid, output, std.mem.asBytes(&guest))) result = syscallError(.FAULT);
                        } else result = syscallError(.FAULT);
                    }
                }
                if (state.psynch_cond) |cond| {
                    state.psynch_cond = null;
                    switch (cond) {
                        .signal => if (result >= 0) {
                            result = 0;
                        },
                        .wait => if (result == 0 or result == syscallError(.AGAIN)) {
                            result = 0x100; // One completed waiter advances Darwin's S generation.
                        },
                        .unlock => |wait_args| if (result >= 0) {
                            state.psynch_cond = .wait;
                            rewindForHostCall(&regs, .futex, wait_args);
                            writeRegisters(stopped_pid, &regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                            request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                            continue;
                        },
                    }
                    state.private_cond_wait = null;
                }
                if (state.psynch_mutex_wait) |waiting| {
                    // Both a wake and a generation change before sleeping
                    // require rechecking the same Darwin ticket.
                    if (result == 0 or result == syscallError(.AGAIN)) {
                        var generation: u32 = undefined;
                        if (!readGuest(stopped_pid, waiting.address, std.mem.asBytes(&generation))) {
                            result = syscallError(.FAULT);
                        } else if (waiting.isReady(generation)) {
                            result = 0;
                        } else {
                            setArguments(&regs, state.restore_args.?);
                            if (arm) {
                                regs.x[8] = std.math.maxInt(usize);
                                regs.x[16] = bsdNumber(301);
                                regs.pc -= 4;
                            } else {
                                regs.rax = bsdNumber(301);
                                regs.rip -= 2;
                            }
                            writeRegisters(stopped_pid, &regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                            state.pending = false;
                            request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                            continue;
                        }
                    }
                }
                if (state.writing_kernel_log) {
                    state.writing_kernel_log = false;
                    if (service) |daemon| drainKernelLog(daemon.log, &kernel_log);
                }
                if (state.mmap_retry) |*retry| {
                    if (linux.errno(@as(usize, @bitCast(result))) == .EXIST and (retry.remaining != 0 or retry.allow_kernel_choice)) {
                        const length = std.mem.alignForward(usize, retry.args[1], std.heap.pageSize());
                        const start = guest_process.nextMappingGap(stopped_pid, task_state.vm_cursor, length, retry.alignment) orelse
                            std.mem.alignForward(usize, task_state.vm_cursor, retry.alignment);
                        const limit = 0x1000000000;
                        const use_arena = retry.remaining != 0 and start < limit and length <= limit - start;
                        const use_kernel = !use_arena and retry.allow_kernel_choice;
                        if (use_arena) {
                            task_state.vm_cursor = start + length;
                            retry.args[0] = start;
                            retry.remaining -= 1;
                        } else if (use_kernel) {
                            var flags: linux.MAP = @bitCast(@as(u32, @truncate(retry.args[3])));
                            flags.FIXED_NOREPLACE = false;
                            retry.args[0] = 0;
                            retry.args[3] = @as(u32, @bitCast(flags));
                            retry.remaining = 0;
                            retry.allow_kernel_choice = false;
                        }
                        if (use_arena or use_kernel) {
                            rewindForHostCall(&regs, .mmap, retry.args);
                            writeRegisters(stopped_pid, &regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                            request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                            continue;
                        }
                    }
                    state.mmap_retry = null;
                }
                if (state.workqueue_return) {
                    state.workqueue_return = false;
                    if (state.workqueue_return_event) |event| {
                        state.workqueue_return_event = null;
                        resumeWorkqueueWorker(stopped_pid, state, event, state.bound_workloop) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    } else if (state.workqueue_worker.?.worker_event != null and task_state.workqueue.hasSources()) {
                        state.workqueue_parked = true;
                    } else {
                        resumeWorkqueueWorker(stopped_pid, state, null, null) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    }
                    continue;
                }
                if (state.workqueue_start) |*pending| workqueue_start: {
                    const page = std.heap.pageSize();
                    switch (pending.stage) {
                        .mapping => {
                            if (result < 0) {
                                state.workqueue_start = null;
                                break :workqueue_start;
                            }
                            pending.base = @intCast(result);
                            pending.stage = .guard;
                            rewindForHostCall(&regs, .mprotect, .{ pending.base, page, 0, 0, 0, 0 });
                        },
                        .guard, .cloning => {
                            if (result < 0) {
                                pending.failure = result;
                                pending.stage = .cleanup;
                                state.new_thread = null;
                                rewindForHostCall(&regs, .munmap, .{ pending.base, pending.length, 0, 0, 0, 0 });
                            } else if (pending.stage == .guard) {
                                const stack_low = pending.base + page;
                                const stack_top = stack_low + workqueue_stack_size;
                                pending.launch.args = .{ stack_low, 0, stack_top, stack_top, 0, 0 };
                                if (pending.launch.worker_event) |event| {
                                    // Libdispatch reuses the returned event array
                                    // for deferred changes. Reserve the full XNU
                                    // array below the pthread object.
                                    const bytes = workqueue_event_capacity * @sizeOf(DarwinEventQos);
                                    const address = stack_top - std.mem.alignForward(usize, bytes, 16);
                                    if (!writeGuest(stopped_pid, address, std.mem.asBytes(&event))) return error.GuestThreadStorageUnavailable;
                                    pending.launch.args[1] = if (pending.launch.worker_idle) 0 else 1;
                                    pending.launch.args[2] = address;
                                    pending.launch.args[4] = address;
                                }
                                pending.stage = .cloning;
                                state.new_thread = pending.launch;
                                rewindForHostCall(&regs, .clone, .{ pthread_clone_flags, stack_top, 0, 0, 0, 0 });
                            } else if (pending.remaining_slots == 0) {
                                state.workqueue_start = null;
                                if (state.workloop_wait != null) {
                                    rewindForHostCall(&regs, .futex, workloopWaitArguments(&workloop_wake_words[state.scratch_slot]));
                                } else break :workqueue_start;
                            } else {
                                state.new_thread = null;
                                pending.launch.slot = @ctz(pending.remaining_slots);
                                pending.remaining_slots &= pending.remaining_slots - 1;
                                pending.stage = .mapping;
                                pending.child_registered = false;
                                rewindForHostCall(&regs, .mmap, workqueueStackArguments(pending.length));
                            }
                        },
                        .cleanup => {
                            result = pending.failure;
                            state.workqueue_start = null;
                            break :workqueue_start;
                        },
                    }
                    writeRegisters(stopped_pid, &regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    continue;
                }
                if (state.workloop_wait) |waiting| {
                    state.workloop_wait = null;
                    if (@atomicLoad(u32, &workloop_wake_words[state.scratch_slot], .acquire) != 0) {
                        result = 0;
                    } else if (waiting.receipt != 0 and (result == syscallError(.INTR) or result <= -512 and result >= -516)) {
                        var receipt = waiting.event;
                        receipt.flags |= 0x4000; // EV_ERROR
                        receipt.data = @intCast(darwinErrno(.INTR));
                        result = if (writeGuest(stopped_pid, waiting.receipt, std.mem.asBytes(&receipt))) 1 else syscallError(.FAULT);
                    }
                }
                if (state.semaphore_wait) |waiting| {
                    state.semaphore_wait = null;
                    if (waiting.endpoint.task == 0) named_semaphores.finishWait(waiting.endpoint.name);
                    result = waiting.result orelse if (waiting.endpoint.task == 0)
                        syscallError(.INTR)
                    else if (result == syscallError(.TIMEDOUT))
                        49 // KERN_OPERATION_TIMED_OUT
                    else
                        14; // KERN_ABORTED
                }
                if (state.mach_deadline_wait) {
                    state.mach_deadline_wait = false;
                    result = if (result == 0) 0 else 14; // KERN_ABORTED
                }
                if (state.mach_receive_mapping) |mapping| {
                    state.mach_receive_mapping = null;
                    if (mapping.cleanup_result) |saved| {
                        result = saved;
                    } else if (result < 0) {
                        result = mach.receive_vm_space;
                    } else {
                        var receive = mapping.receive;
                        receive.mapping_address = @intCast(result);
                        receive.mapping_length = mapping.length;
                        result = receiveLocalMachMessageWithMapping(stopped_pid, task_state, &receive);
                        if (result != 0 or receive.mapping_length != 0) {
                            // The receive clears mapping_length when ownership transfers.
                            state.mach_receive_mapping = .{
                                .receive = receive,
                                .length = mapping.length,
                                .cleanup_result = if (result < 0) mach.receive_vm_space else result,
                            };
                            rewindForHostCall(&regs, .munmap, .{ receive.mapping_address, mapping.length, 0, 0, 0, 0 });
                            writeRegisters(stopped_pid, &regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                            request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                            continue;
                        }
                    }
                }
                if (state.mach_send_wait) |waiting| {
                    state.mach_send_wait = null;
                    if (result == 0 or result == syscallError(.AGAIN)) {
                        state.mach_send_deadline = waiting.deadline;
                        regs = waiting.registers;
                        if (arm) {
                            regs.x[8] = std.math.maxInt(usize);
                            regs.pc -= 4;
                        } else {
                            regs.rax = regs.orig_rax;
                            regs.rip -= 2;
                        }
                        state.pending = false;
                        writeRegisters(stopped_pid, &regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                        request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                        continue :trace_events;
                    }
                    result = if (result == syscallError(.TIMEDOUT)) 0x10000004 else 0x10000007;
                }
                if (state.timer_wait) |receive| {
                    state.timer_wait = null;
                    if (result == 0 or result == syscallError(.AGAIN) or result == syscallError(.TIMEDOUT)) {
                        result = receiveLocalMachMessage(stopped_pid, task_state, receive);
                        if (result == mach.receive_invalid_name) result = mach.receive_port_died;
                        if (result < 0) {
                            const length: usize = @intCast(-result);
                            state.mach_receive_mapping = .{ .receive = receive, .length = length };
                            rewindForHostCall(&regs, .mmap, machReceiveMappingArguments(length));
                            writeRegisters(stopped_pid, &regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                            request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                            continue;
                        }
                        if (result == mach.receive_too_large or task_state.notification_queue_full)
                            deliverPortNotifications(&processes, mach_wake_words);
                        if (result == mach.receive_timed_out and monotonicTicks() < receive.deadline) {
                            const wait_args = machWaitArguments(stopped_pid, task_state, receive, scratch_address, &mach_wake_words[receive.slot]) orelse return error.GuestScratchUnavailable;
                            state.timer_wait = receive;
                            rewindForHostCall(&regs, .futex, wait_args);
                            writeRegisters(stopped_pid, &regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                            request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                            continue;
                        }
                    } else {
                        result = 0x10004005; // MACH_RCV_INTERRUPTED
                    }
                }
                if (state.new_thread) |launch| {
                    if (result >= 0) result = if (launch.worker_flags == null) @bitCast(launch.args[3]) else 0;
                    state.new_thread = null;
                }
                if (state.removed_mapping) |range| {
                    if (result == 0 or (range.mmap and result >= 0))
                        try MachMapping.remove(&task_state.mach_mappings, range.start, range.end);
                }
                if (state.backing_map) |*mapping| {
                    const call = state.memory_call;
                    if (mapping.advance(stopped_pid, state.thread_group orelse stopped_pid, scratch_address, if (call) |value| value.size else 0, if (call) |value| value.protection else 0, result, &regs)) {
                        writeRegisters(stopped_pid, &regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                        request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                        continue;
                    }
                    result = mapping.mapping;
                    if (call) |value| {
                        if (result >= 0 and value.remap) {
                            const start: usize = @intCast(result);
                            try MachMapping.remove(&task_state.mach_mappings, start, MachMapping.endOf(start, value.size));
                        } else if (result >= 0 and value.framebuffer_connection == null) {
                            const backing = try std.heap.page_allocator.create(MappedMemory);
                            backing.* = .{ .fd = mapping.backing };
                            state.memory_call.?.backing = backing;
                            state.memory_call.?.offset = mapping.offset;
                            mapping.backing = -1;
                        }
                    }
                    mapping.deinit();
                    state.backing_map = null;
                }
                if (state.memory_call) |call| {
                    if (state.memory_advice) |*advice| {
                        if (result != 0 and advice.stage != .cleanup) {
                            advice.stage = .cleanup;
                            rewindForHostCall(&regs, .munmap, .{ advice.address, advice.size, 0, 0, 0, 0 });
                            writeRegisters(stopped_pid, &regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                            request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                            continue;
                        }
                        if (result == 0 and advice.stage == .inheritance and call.protection != 3) {
                            advice.stage = .protection;
                            rewindForHostCall(&regs, .mprotect, .{ advice.address, advice.size, call.protection, 0, 0, 0 });
                            writeRegisters(stopped_pid, &regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                            request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                            continue;
                        }
                        result = if (advice.stage == .cleanup) syscallError(.NOMEM) else @bitCast(advice.address);
                        if (arm) regs.x[8] = advice.syscall_register;
                        state.memory_advice = null;
                    } else if (result >= 0) {
                        const size = call.size;
                        if (size != 0) {
                            const address: usize = @intCast(result);
                            state.memory_advice = .{ .address = address, .size = size, .syscall_register = if (arm) regs.x[8] else 0 };
                            const advice: usize = if (call.inherit_on_fork) linux.MADV.DOFORK else linux.MADV.DONTFORK;
                            rewindForHostCall(&regs, .madvise, .{ address, size, advice, 0, 0, 0 });
                            writeRegisters(stopped_pid, &regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                            request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                            continue;
                        }
                    }
                }
                if (state.positioned_write) |*write| {
                    switch (write.stage) {
                        .opening => if (result >= 0) {
                            write.descriptor = @intCast(result);
                            write.args[0] = write.descriptor;
                            write.stage = .writing;
                            rewindForHostCall(&regs, .pwritev, write.args);
                            writeRegisters(stopped_pid, &regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                            request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                            continue;
                        },
                        .writing => {
                            write.result = result;
                            write.stage = .closing;
                            rewindForHostCall(&regs, .close, .{ write.descriptor, 0, 0, 0, 0, 0 });
                            writeRegisters(stopped_pid, &regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                            request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                            continue;
                        },
                        .closing => result = write.result,
                    }
                    request(ptrace.SETSIGMASK, stopped_pid, @sizeOf(linux.sigset_t), @intFromPtr(&write.mask)) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    if (arm) regs.x[8] = write.syscall_register;
                    state.positioned_write = null;
                }
                if (state.return_interval_timer) |output| {
                    if (result == 0) {
                        var host: [2]linux.timeval = undefined;
                        if (!readGuest(stopped_pid, scratch_address, std.mem.asBytes(&host))) {
                            result = syscallError(.FAULT);
                        } else {
                            var values: [2]DarwinTimeval = undefined;
                            for (&values, host) |*item, value| {
                                item.* = .{ .sec = value.sec, .usec = @intCast(value.usec) };
                            }
                            if (!writeGuest(stopped_pid, output, std.mem.asBytes(&values))) result = syscallError(.FAULT);
                        }
                    }
                }
                if (state.unix_connect_retry) |*retry| {
                    const call: ?SpawnPlan.HostCall = switch (retry.stage) {
                        .open => if (result >= 0) call: {
                            retry.target = @intCast(result);
                            const close: SpawnPlan.HostCall = .{ .number = .close, .args = .{ retry.target, 0, 0, 0, 0, 0 } };
                            var original: filesystem.Stat64 = undefined;
                            var reopened: filesystem.Stat64 = undefined;
                            if (linux.errno(original.read(state.socket_path_fd.?, "", linux.AT.EMPTY_PATH)) != .SUCCESS or
                                linux.errno(readGuestDescriptorStat(stopped_pid, root_fd, @intCast(retry.target), &reopened)) != .SUCCESS or
                                original.dev != reopened.dev or original.ino != reopened.ino)
                            {
                                retry.stage = .close;
                                retry.result = syscallError(.AGAIN);
                                break :call close;
                            }
                            var address: linux.sockaddr.un = .{ .path = @splat(0) };
                            const path = std.fmt.bufPrintSentinel(&address.path, "/proc/self/fd/{d}", .{retry.target}, 0) catch unreachable;
                            const length = @offsetOf(linux.sockaddr.un, "path") + path.len + 1;
                            if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&address)[0..length])) {
                                retry.stage = .close;
                                retry.result = syscallError(.FAULT);
                                break :call close;
                            }
                            retry.stage = .connect;
                            break :call .{ .number = .connect, .args = .{ retry.socket, scratch_address, length, 0, 0, 0 } };
                        } else null,
                        .connect => call: {
                            retry.stage = .close;
                            retry.result = result;
                            break :call .{ .number = .close, .args = .{ retry.target, 0, 0, 0, 0, 0 } };
                        },
                        .close => null,
                    };
                    if (call) |next| {
                        rewindForHostCall(&regs, next.number, next.args);
                        try writeRegisters(stopped_pid, &regs);
                        try request(ptrace.SYSCALL, stopped_pid, 0, 0);
                        continue;
                    }
                    if (retry.stage == .close) result = retry.result;
                    if (arm) regs.x[8] = retry.syscall_register;
                    _ = linux.close(state.socket_path_fd.?);
                    state.socket_path_fd = null;
                    state.unix_connect_retry = null;
                }
                if (state.socket_path_fd) |fd| {
                    if (result == syscallError(.ACCES) and state.pending_socket_bind == null and task_state.guest_sandbox == null) retry: {
                        // A guest exec may lose access to the tracer's procfs links.
                        // The guest-owned descriptor must pin the same socket.
                        const args = state.restore_args orelse break :retry;
                        const pinned: filesystem.PinnedPath = .{ .fd = fd };
                        var buffer: [linux.PATH_MAX]u8 = undefined;
                        const path = pinned.guestPath(root_fd, &buffer) catch break :retry;
                        const how: filesystem.OpenHow = .init(.{ .PATH = true, .CLOEXEC = true });
                        const path_address = scratch_address + @sizeOf(filesystem.OpenHow);
                        if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&how)) or
                            !writeGuest(stopped_pid, path_address, path[0 .. path.len + 1])) break :retry;
                        state.unix_connect_retry = .{ .socket = args[0], .syscall_register = if (arm) regs.x[8] else 0 };
                        rewindForHostCall(&regs, .openat2, .{ @intCast(root_fd), path_address, scratch_address, @sizeOf(filesystem.OpenHow), 0, 0 });
                        try writeRegisters(stopped_pid, &regs);
                        try request(ptrace.SYSCALL, stopped_pid, 0, 0);
                        continue;
                    }
                    // Keep a bound socket's alias unique and reversible for this tracer.
                    if (result == 0 and state.pending_socket_bind != null) {
                        unix_bindings.appendAssumeCapacity(state.pending_socket_bind.?);
                    } else {
                        _ = linux.close(fd);
                    }
                    state.socket_path_fd = null;
                    state.pending_socket_bind = null;
                }
                if (state.return_thread_usage) {
                    var usage: linux.kernel_timespec = undefined;
                    result = if (result == 0 and readGuest(stopped_pid, scratch_address, std.mem.asBytes(&usage)))
                        usage.sec *| std.time.ns_per_s +| usage.nsec
                    else
                        0;
                }
                if (state.return_rusage) |kind| {
                    const args = state.restore_args orelse syscallArguments(regs);
                    const written = switch (kind) {
                        .current => result != 0 or finishResourceUsage(stopped_pid, args[1]),
                        .child => result <= 0 or finishResourceUsage(stopped_pid, args[3]),
                    };
                    if (!written) result = syscallError(.FAULT);
                }
                if (state.vm_allocate) |args| {
                    const mapped: usize = @bitCast(result);
                    setArguments(&regs, args);
                    result = if (linux.errno(mapped) != .SUCCESS)
                        3 // KERN_NO_SPACE
                    else if (!writeGuest(stopped_pid, args[1], std.mem.asBytes(&mapped)))
                        1 // KERN_INVALID_ADDRESS
                    else
                        0;
                }
                if (state.restore_args) |args| {
                    if (state.translate_mapping and linux.errno(@as(usize, @bitCast(result))) == .SUCCESS)
                        try translateLibraryMapping(stopped_pid, @bitCast(result), args[1]);
                    setArguments(&regs, args);
                    if (state.memory_call) |mapping| {
                        state.memory_call = null;
                        defer if (mapping.backing) |backing| backing.release();
                        const value: usize = @bitCast(result);
                        const success = linux.errno(value) == .SUCCESS;
                        var reply: [96]u8 = undefined;
                        if (success) {
                            try task_state.mach_mappings.append(allocator, .{
                                .start = value,
                                .end = MachMapping.endOf(value, mapping.size),
                                .maximum = mapping.maximum,
                                .inherited = mapping.inherit_on_fork,
                                .framebuffer_connection = mapping.framebuffer_connection,
                                .backing = mapping.backing,
                                .offset = mapping.offset,
                            });
                            if (mapping.backing) |backing| backing.refs += 1;
                        }
                        const bytes = if (mapping.remap)
                            mach.vmRemapReply(value, mapping.protection, mapping.maximum, if (success) 0 else 3, &reply)
                        else if (mapping.framebuffer_connection != null)
                            mach.framebufferMapReply(if (success) value else null, mapping.size, &reply)
                        else
                            mach.vmReply(mach.memory_entry_map_id, if (success) value else null, null, if (success) 0 else 3, &reply);
                        result = if (writeGuest(stopped_pid, mapping.message, bytes)) 0 else mach.invalid_data;
                    }
                    if (state.framebuffer_unmap_message) |message| {
                        state.framebuffer_unmap_message = null;
                        var reply: [96]u8 = undefined;
                        const bytes = mach.vmReply(2864, null, null, if (result == 0) 0 else 1, &reply);
                        result = if (writeGuest(stopped_pid, message, bytes)) 0 else mach.invalid_data;
                    }
                    if (state.return_wait_status and result > 0) {
                        const fatal = fatal_child_signals.fetchRemove(@intCast(result));
                        if (args[1] != 0 and !finishWaitStatus(stopped_pid, args[1], if (fatal) |entry| entry.value else null))
                            result = syscallError(.FAULT);
                    }
                    if (state.return_waitid_info and result == 0) {
                        var host: linux.siginfo_t = undefined;
                        if (!readGuest(stopped_pid, scratch_address, std.mem.asBytes(&host))) return error.GuestScratchUnavailable;
                        const child = host.fields.common.first.piduid;
                        if (child.pid != 0) {
                            const exited = host.code >= @backingInt(linux.CLD.EXITED) and host.code <= @backingInt(linux.CLD.DUMPED);
                            const fatal = if (exited) fatal_child_signals.get(child.pid) else null;
                            const child_status = host.fields.common.second.sigchld.status;
                            const child_info: DarwinFaultInfo = .{
                                .signo = @backingInt(GuestSignal.child),
                                .code = if (fatal != null) @backingInt(linux.CLD.KILLED) else host.code,
                                .pid = child.pid,
                                .uid = child.uid,
                                .status = if (fatal) |sig| sig else if (host.code == @backingInt(linux.CLD.EXITED)) child_status else darwinWaitSignal(@truncate(@as(u32, @bitCast(child_status)))),
                            };
                            if (exited and args[3] & 0x20 == 0 and args[2] != 0) _ = fatal_child_signals.remove(child.pid);
                            if (!writeGuest(stopped_pid, args[2], std.mem.asBytes(&child_info))) result = syscallError(.FAULT);
                        }
                    }
                    if (state.mach_out_of_line) |kind| {
                        defer if (state.mach_port_set_members) |members| {
                            std.heap.page_allocator.free(members);
                            state.mach_port_set_members = null;
                        };
                        var processor_info: [cpu.max_count]mach.ProcessorInfo = undefined;
                        var ports: [@max(cpu.max_count, scratch_slots)]u32 = undefined;
                        const bytes: []const u8 = switch (kind) {
                            .processor_info => blk: {
                                for (processor_info[0..topology.logical], 0..) |*item, index| item.* = mach.processorBasicInfo(@intCast(index));
                                break :blk std.mem.sliceAsBytes(processor_info[0..topology.logical]);
                            },
                            .processor_ports => blk: {
                                for (ports[0..topology.logical], 0..) |*port, index| port.* = mach.processor_port_base + @as(u32, @intCast(index));
                                break :blk std.mem.sliceAsBytes(ports[0..topology.logical]);
                            },
                            .iokit_property => &state.iokit_property_data,
                            .port_set_members => std.mem.sliceAsBytes(state.mach_port_set_members.?),
                            .task_threads => blk: {
                                const group = state.thread_group orelse stopped_pid;
                                var count: usize = 0;
                                var threads = processes.iterator();
                                while (threads.next()) |entry| {
                                    const thread = entry.value_ptr;
                                    if ((thread.thread_group orelse entry.key_ptr.*) != group or thread.exit_status != null or thread.host_exec or thread.newborn) continue;
                                    ports[count] = thread.thread_port_name;
                                    count += 1;
                                }
                                var thread_reply: [96]u8 = undefined;
                                const message = mach.outOfLinePortsReply(mach.task_threads_id, @intCast(count), &thread_reply);
                                if (!writeGuest(stopped_pid, args[0], message)) break :blk &.{};
                                break :blk std.mem.sliceAsBytes(ports[0..count]);
                            },
                        };
                        const mapped: usize = @bitCast(result);
                        result = if (linux.errno(mapped) != .SUCCESS)
                            mach.receive_vm_space
                        else if (bytes.len != 0 and writeGuest(stopped_pid, mapped, bytes) and
                            writeGuest(stopped_pid, args[0] + 28, std.mem.asBytes(&mapped)))
                            0
                        else
                            mach.invalid_data;
                        if (kind == .task_threads and result == 0) {
                            const group = state.thread_group orelse stopped_pid;
                            for (ports[0 .. bytes.len / @sizeOf(u32)]) |name| {
                                if (builtinSendRefs(task_state, &processes, group, name)) |refs| refs.* +|= 1;
                            }
                        }
                    }
                    if (state.return_dirents and result >= 0)
                        result = try writeDirents(stopped_pid, root_fd, .{ .guest = scratch_address }, @intCast(result), args[1], args[2], args[3], isGuestDevDirectory(stopped_pid, root_fd, args[0]));
                    if (state.return_poll and result >= 0 and !finishPoll(stopped_pid, scratch_address, args[0], @truncate(args[1])))
                        result = syscallError(.FAULT);
                    if (state.return_select and result >= 0 and !finishSelect(stopped_pid, scratch_address, args))
                        result = syscallError(.FAULT);
                    if (state.return_socket_message) |message| {
                        if (result >= 0 and !finishSocketMessage(stopped_pid, scratch_address, args[1], message, unix_bindings.items))
                            result = syscallError(.FAULT);
                    }
                    if (state.return_peer_credentials and result == 0)
                        result = finishPeerCredentials(stopped_pid, scratch_address, args);
                    if (state.return_pending_signals and result == 0) {
                        var pending: linux.sigset_t = undefined;
                        if (!readGuest(stopped_pid, scratch_address, std.mem.asBytes(&pending))) {
                            result = syscallError(.FAULT);
                        } else {
                            const mask = darwinSignalMask(&pending);
                            if (!writeGuest(stopped_pid, args[0], std.mem.asBytes(&mask))) result = syscallError(.FAULT);
                        }
                    }
                    if (state.return_waited_signal and result > 0) {
                        const signal_number: u32 = darwinWaitSignal(@intCast(result));
                        result = if (args[1] == 0 or writeGuest(stopped_pid, args[1], std.mem.asBytes(&signal_number))) 0 else syscallError(.FAULT);
                    }
                    if (state.return_socket_error and result == 0) {
                        var code: u32 = undefined;
                        if (!readGuest(stopped_pid, args[3], std.mem.asBytes(&code))) {
                            result = syscallError(.FAULT);
                        } else {
                            code = @intCast(darwinErrno(std.enums.fromInt(linux.E, code) orelse .IO));
                            if (!writeGuest(stopped_pid, args[3], std.mem.asBytes(&code)))
                                result = syscallError(.FAULT);
                        }
                    }
                    if (state.return_socket_timeout) |length| {
                        if (result == 0) {
                            var host: linux.timeval = undefined;
                            if (!readGuest(stopped_pid, scratch_address, std.mem.asBytes(&host))) {
                                result = syscallError(.FAULT);
                            } else {
                                const guest: DarwinTimeval = .{ .sec = host.sec, .usec = @intCast(host.usec) };
                                if ((args[3] != 0 and !writeGuest(stopped_pid, args[3], std.mem.asBytes(&guest)[0..length])) or
                                    !writeGuest(stopped_pid, args[4], std.mem.asBytes(&length))) result = syscallError(.FAULT);
                            }
                        }
                    }
                    if (state.return_socket_linger_ticks) |length| {
                        if (result == 0) {
                            var linger: SocketLinger = undefined;
                            if (!readGuest(stopped_pid, scratch_address, std.mem.asBytes(&linger))) return error.GuestScratchUnavailable;
                            linger.duration *|= 100;
                            if ((args[3] != 0 and !writeGuest(stopped_pid, args[3], std.mem.asBytes(&linger)[0..length])) or
                                !writeGuest(stopped_pid, args[4], std.mem.asBytes(&length))) result = syscallError(.FAULT);
                        }
                    }
                    if (state.socket_interface) |interface| switch (interface) {
                        .set => if (result == syscallError(.ADDRNOTAVAIL)) {
                            result = syscallError(.NXIO);
                        },
                        .get => |length| if (result == 0) {
                            var index: [4]u8 = undefined;
                            if (!readGuest(stopped_pid, scratch_address, &index)) return error.GuestScratchUnavailable;
                            std.mem.reverse(u8, &index);
                            if ((args[3] != 0 and length != 0 and !writeGuest(stopped_pid, args[3], index[0..length])) or
                                !writeGuest(stopped_pid, args[4], std.mem.asBytes(&length))) result = syscallError(.FAULT);
                        },
                    };
                    if (state.return_socket_address) |output| {
                        if (result >= 0 and !finishSocketAddress(stopped_pid, scratch_address, output.address, output.length, unix_bindings.items))
                            result = syscallError(.FAULT);
                    }
                    if (state.return_events) |events| {
                        if (result >= 0)
                            result = finishEvents(stopped_pid, state.thread_group orelse stopped_pid, scratch_address, @intCast(result), args, task_state, events.queue, events.format);
                    }
                }
                if (state.event_change) |entry| {
                    if (result == 0) {
                        const entries = &task_state.event_registrations;
                        if (EventRegistration.find(entries.items, entry.queue, entry.descriptor)) |index| {
                            if (entry.read == null and entry.write == null) {
                                _ = entries.swapRemove(index);
                            } else entries.items[index] = entry;
                        } else entries.appendAssumeCapacity(entry);
                    }
                }
                if (state.event_batch) |*batch| {
                    if (batch.change) |change| {
                        const wants_receipt = change.flags & 0x40 != 0;
                        if (batch.output_count < batch.args[4] and (wants_receipt or result < 0)) {
                            var receipt = change;
                            receipt.flags |= 0x4000; // EV_ERROR.
                            receipt.data = if (result < 0) @intCast(darwinErrno(linux.errno(@as(usize, @bitCast(result))))) else 0;
                            if (writeEvent(stopped_pid, batch.args[3], batch.output_count, &receipt, batch.format())) {
                                batch.output_count += 1;
                                result = 0;
                            } else {
                                result = syscallError(.FAULT);
                            }
                        }
                    }
                    batch.change = null;
                    batch.next += 1;
                    const scan = batch.args[4] > 0 and batch.output_count == 0 and !batch.errorsOnly();
                    if (result == 0 and (batch.next < batch.args[2] or scan)) {
                        // Each Linux epoll_ctl must run in the guest so its
                        // registrations use the guest's descriptor numbers.
                        // Replay the trap with the original Darwin arguments
                        // until all changes, then the wait, have completed.
                        setArguments(&regs, batch.args);
                        if (arm) {
                            regs.x[8] = std.math.maxInt(usize);
                            regs.x[16] = batch.number;
                            regs.pc -= 4;
                        } else {
                            regs.rax = batch.number;
                            regs.rip -= 2;
                        }
                        writeRegisters(stopped_pid, &regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                        state.pending = false;
                        request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                        continue;
                    }
                    if (result == 0) result = @intCast(batch.output_count);
                    state.event_batch = null;
                }
                if (state.vm_status and result != 0) result = 1; // KERN_INVALID_ADDRESS
                if (state.thread_switch_wait) {
                    // XNU reports success when either the timer or a signal ends the wait.
                    result = switch (result) {
                        0, syscallError(.INTR), -516 => 0, // ERESTART_RESTARTBLOCK
                        else => 4,
                    };
                }
                if (state.return_file_flags and result >= 0) result = darwinFileFlags(result);
                if (state.return_pty_name and result == 0) {
                    var index: u32 = undefined;
                    if (!readGuest(stopped_pid, scratch_address, std.mem.asBytes(&index))) return error.GuestScratchUnavailable;
                    var name: [128]u8 = @splat(0);
                    _ = std.fmt.bufPrintSentinel(&name, "/dev/pts/{d}", .{index}, 0) catch unreachable;
                    if (!writeGuest(stopped_pid, state.restore_args.?[2], &name)) result = syscallError(.FAULT);
                }
                if (state.return_file_lock and result == 0) {
                    const args = state.restore_args orelse unreachable;
                    if (!finishFileLock(stopped_pid, session, scratch_address, args[2])) result = syscallError(.FAULT);
                }
                if (state.return_timeout and result == 0) result = syscallError(.TIMEDOUT);
                if (result >= 0) {
                    if (state.return_event_queue) {
                        const fd: linux.fd_t = @intCast(result);
                        try task_state.event_queues.put(allocator, fd, task_state.next_event_queue);
                        task_state.next_event_queue += 1;
                    }
                    if (state.duplicate_descriptor) |from| {
                        const to: linux.fd_t = @intCast(result);
                        const queue = task_state.event_queues.get(from);
                        if (task_state.event_queues.contains(to)) closeEventDescriptor(task_state, to);
                        if (queue) |id| try task_state.event_queues.put(allocator, to, id);
                    }
                }
                if (state.return_dup_target) |target| if (result >= 0) {
                    result = target;
                };
                if (state.return_pipe and result == 0) {
                    var descriptors: [2]u32 = undefined;
                    if (!readGuest(stopped_pid, scratch_address, std.mem.asBytes(&descriptors)))
                        return error.GuestScratchUnavailable;
                    result = descriptors[0];
                    if (arm) regs.x[1] = descriptors[1] else regs.rdx = descriptors[1];
                }
                if (state.return_interface_info) |kind| {
                    if (result == syscallError(.NODEV)) result = syscallError(.NXIO);
                    if (result == 0) {
                        var data: [4]u8 = undefined;
                        const length: usize = if (kind == .flags) 2 else 4;
                        if (!readGuest(stopped_pid, scratch_address + 16, data[0..length])) return error.GuestScratchUnavailable;
                        if (kind == .flags) {
                            const flags = @import("routes.zig").darwinInterfaceFlags(std.mem.readInt(u16, data[0..2], .little));
                            std.mem.writeInt(u16, data[0..2], flags, .little);
                        }
                        if (!writeGuest(stopped_pid, state.restore_args.?[2] + 16, data[0..length])) result = syscallError(.FAULT);
                    }
                }
                if (state.return_drm_prime and result == 0) {
                    const original = state.restore_args.?;
                    const exporting = original[1] == 0xc00c642d;
                    var output: DrmPrimeHandle = undefined;
                    if (!readGuest(stopped_pid, scratch_address, std.mem.asBytes(&output))) return error.GuestScratchUnavailable;
                    const field: usize = if (exporting) @offsetOf(DrmPrimeHandle, "fd") else @offsetOf(DrmPrimeHandle, "handle");
                    if (!writeGuest(stopped_pid, original[2] + field, std.mem.asBytes(&output)[field..][0..4]))
                        result = syscallError(.FAULT);
                }
                if (state.descriptor_guard_change) |change| {
                    state.descriptor_guard_change = null;
                    if (result == 0) {
                        if (change.guard) |guard|
                            try task_state.guarded_descriptors.put(allocator, change.fd, guard)
                        else
                            _ = task_state.guarded_descriptors.remove(change.fd);
                    }
                }
                if (state.forking) {
                    if (arm) regs.x[1] = @intFromBool(result == 0) else regs.rdx = @intFromBool(result == 0);
                    state.forking = false;
                }
                if (state.spawn) |*spawn| {
                    if (result > 0) {
                        const child: linux.pid_t = @intCast(result);
                        if (spawn.outcome) |outcome| {
                            result = spawnResult(stopped_pid, child, spawn.pid_address, outcome);
                        } else {
                            spawn.child = child;
                            state.pending = false;
                            writeRegisters(stopped_pid, &regs) catch |err| if (err != error.TraceeUnavailable) return err;
                            continue :trace_events;
                        }
                    }
                    state.spawn = null;
                }
                // Linux's internal restart results can be observed before a
                // ptrace signal stop. Surface EINTR to the Darwin caller.
                switch (result) {
                    -512, -513, -514, -516 => result = syscallError(.INTR),
                    else => {},
                }
                if (state.ulock) |operation| switch (operation) {
                    .wait => if (result >= 0 or result == syscallError(.AGAIN)) {
                        result = 0; // XNU also succeeds when the value has already changed.
                    },
                    .wake => if (result >= 0) {
                        result = if (result == 0) syscallError(.NOENT) else 0;
                    },
                };
                if (result != syscallError(.INTR)) state.suspend_mask = null;
                const failed = result < 0 and result >= -4095;
                const errno_value = if (failed)
                    state.darwin_errno_override orelse darwinErrno(linux.errno(@as(usize, @bitCast(result))))
                else
                    0;
                const value: usize = if (!failed) @bitCast(result) else if (state.ulock_no_errno) 0 -% errno_value else errno_value;
                const carry: usize = if (arm) 1 << 29 else 1;
                const error_carry = if (failed and !state.ulock_no_errno) carry else 0;
                if (arm) {
                    regs.x[0] = value;
                    regs.pstate = (regs.pstate & ~carry) | error_carry;
                } else {
                    regs.rax = value;
                    regs.eflags = (regs.eflags & ~carry) | error_carry;
                }
                writeRegisters(stopped_pid, &regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                state.pending = false;
            },
            else => return error.UnexpectedSyscallStop,
        }
        request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
        if (descriptor_listener) |listener| {
            if (open_descriptor) |fd| try descriptor_notification.complete(listener, stopped_pid, open_cookie, fd, open_cloexec, &kernel_log);
        }
    }
}

fn spawnResult(parent: linux.pid_t, child: linux.pid_t, pid_address: usize, outcome: isize) isize {
    if (outcome != 0 or pid_address == 0) return outcome;
    return if (writeGuest(parent, pid_address, std.mem.asBytes(&child))) 0 else syscallError(.FAULT);
}

fn completeSpawn(processes: *TraceProcesses, child: linux.pid_t, outcome: isize) !void {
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
    request(ptrace.SYSCALL, parent, 0, 0) catch |err| if (err != error.TraceeUnavailable) return err;
}

fn setDarwinEntry(regs: *Registers, entry: usize, stack: usize) void {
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

fn nextSemaphoreSlot(processes: *TraceProcesses) ?usize {
    var used: SlotMask = 0;
    var tasks = processes.valueIterator();
    while (tasks.next()) |item| {
        if (item.semaphore_wait) |waiting| used |= slotBit(waiting.slot);
    }
    const slot = @ctz(~used);
    return if (slot == scratch_slots) null else slot;
}

fn prepareSemaphoreWait(regs: *Registers, state: *TraceState, words: *[scratch_slots]u32, slot: usize, endpoint: mach.Endpoint, sequence: *u64, timeout: usize) void {
    const word = &words[slot];
    @atomicStore(u32, word, 0, .release);
    const operation: u32 = @bitCast(linux.FUTEX_OP{ .cmd = .WAIT, .private = false });
    state.restore_args = syscallArguments(regs.*);
    setArguments(regs, .{ @intFromPtr(word), operation, 0, timeout, 0, 0 });
    state.semaphore_wait = .{ .endpoint = endpoint, .slot = slot, .sequence = sequence.* };
    sequence.* +%= 1;
}

fn wakeSemaphoreWaiter(waiter: *SemaphoreWait, words: *[scratch_slots]u32, result: isize) void {
    waiter.result = result;
    const word = &words[waiter.slot];
    @atomicStore(u32, word, 1, .release);
    _ = linux.futex_3arg(word, .{ .cmd = .WAKE, .private = false }, 1);
}

fn semaphoreOwner(processes: *TraceProcesses, endpoint: mach.Endpoint) ?*mach.LocalPort {
    const owner = processes.getPtr(endpoint.task) orelse return null;
    const port = owner.local_ports.getPtr(endpoint.name) orelse return null;
    return if (port.semaphore_count != null) port else null;
}

fn wakeSemaphoreWaiters(processes: *TraceProcesses, words: *[scratch_slots]u32, endpoint: mach.Endpoint, result: isize, all: bool, lifo: bool) bool {
    var signaled = false;
    var next: ?*SemaphoreWait = null;
    var tasks = processes.valueIterator();
    while (tasks.next()) |task| {
        if (task.semaphore_wait) |*waiter| {
            if (waiter.endpoint.task != endpoint.task or waiter.endpoint.name != endpoint.name or waiter.result != null) continue;
            if (all) {
                wakeSemaphoreWaiter(waiter, words, result);
                signaled = true;
            } else if (next == null or (if (lifo) waiter.sequence > next.?.sequence else waiter.sequence < next.?.sequence)) {
                next = waiter;
            }
        }
    }
    if (next) |waiter| {
        wakeSemaphoreWaiter(waiter, words, result);
        return true;
    }
    return signaled;
}

fn wakeWorkloopWaiter(processes: *TraceProcesses, words: *[scratch_slots]u32, group: linux.pid_t, id: u64, event: DarwinEventQos) void {
    if (event.filter != -17 or event.fflags & 0x8000000f != 8) return;
    var threads = processes.iterator();
    while (threads.next()) |thread| {
        const waiter = thread.value_ptr;
        if ((waiter.thread_group orelse thread.key_ptr.*) != group) continue;
        const pending = waiter.workloop_wait orelse continue;
        if (pending.id != id or pending.event.ident != event.ident) continue;
        const word = &words[waiter.scratch_slot];
        @atomicStore(u32, word, 1, .release);
        _ = linux.futex_3arg(word, .{ .cmd = .WAKE, .private = false }, 1);
        return;
    }
}

fn workloopWaitArguments(word: *u32) [6]usize {
    const operation: u32 = @bitCast(linux.FUTEX_OP{ .cmd = .WAIT, .private = false });
    return .{ @intFromPtr(word), operation, 0, 0, 0, 0 };
}

fn rewindForHostCall(regs: *Registers, number: linux.SYS, args: [6]usize) void {
    setArguments(regs, args);
    if (arm) {
        regs.x[8] = @backingInt(number);
        regs.pc -= 4;
    } else {
        regs.rax = @backingInt(number);
        regs.rip -= 2;
    }
}

fn startForkChild(pid: linux.pid_t, state: *TraceState) !void {
    var regs: Registers = undefined;
    try readRegisters(pid, &regs);
    if (state.fork_descriptor_closes.items.len != 0) {
        state.fork_close_registers = regs;
        rewindForHostCall(&regs, .close, .{ @intCast(state.fork_descriptor_closes.items[state.fork_descriptor_closes.items.len - 1]), 0, 0, 0, 0, 0 });
    } else if (state.spawned_exec) |*plan| {
        if (plan.signal_mask) |*mask|
            try request(ptrace.SETSIGMASK, pid, @sizeOf(linux.sigset_t), @intFromPtr(mask));
        const call = plan.callAt(0);
        rewindForHostCall(&regs, call.number, call.args);
    } else if (arm) {
        regs.x[0] = 0;
        regs.x[1] = 1;
        regs.pstate &= ~@as(usize, 1 << 29);
    } else {
        regs.rax = 0;
        regs.rdx = 1;
        regs.eflags &= ~@as(usize, 1);
    }
    try writeRegisters(pid, &regs);
    try request(ptrace.SYSCALL, pid, 0, 0);
}

fn startIdleEventWorker(processes: *TraceProcesses, pid: linux.pid_t, state: *TraceState, registration: PthreadRegistration, event: DarwinEventQos) ?usize {
    const group = state.thread_group orelse pid;
    var threads = processes.iterator();
    while (threads.next()) |thread| {
        const candidate = thread.value_ptr;
        if ((candidate.thread_group orelse thread.key_ptr.*) != group) continue;
        if (candidate.workqueue_start) |pending| {
            if (pending.launch.worker_event != null and !pending.child_registered and pending.stage != .cleanup)
                return null;
        }
        if (candidate.workqueue_worker) |worker| {
            if (worker.worker_event != null and !candidate.workqueue_retiring) return null;
        }
    }
    const slot = @ctz(availableThreadSlots(processes));
    if (slot == scratch_slots) return null;
    const page = std.heap.pageSize();
    const length = page + workqueue_stack_size + std.mem.alignForward(usize, registration.object_size, page);
    state.workqueue_start = .{
        .launch = .{
            .registration = registration,
            .args = @splat(0),
            .slot = slot,
            .worker_flags = 0x3c4004, // Event manager with an empty initial batch
            .worker_event = event,
            .worker_idle = true,
        },
        .length = length,
        .remaining_slots = 0,
    };
    return length;
}

fn workqueueStackArguments(length: usize) [6]usize {
    const flags: linux.MAP = .{ .TYPE = .PRIVATE, .ANONYMOUS = true };
    return .{ 0, length, 3, @as(u32, @bitCast(flags)), std.math.maxInt(usize), 0 };
}

fn availableThreadSlots(processes: *TraceProcesses) SlotMask {
    var allocated: SlotMask = 1;
    var states = processes.valueIterator();
    while (states.next()) |other| {
        allocated |= slotBit(other.scratch_slot);
        if (other.new_thread) |pending| allocated |= slotBit(pending.slot);
        if (other.workqueue_start) |pending|
            allocated |= pending.remaining_slots | slotBit(pending.launch.slot);
    }
    return ~allocated;
}

fn setPthreadEntry(regs: *Registers, port: u32, launch: PthreadStart) void {
    const values: [6]usize = if (launch.worker_flags) |flags|
        .{ launch.args[3], port, launch.args[0], launch.args[4], flags, launch.args[1] }
    else
        .{ launch.args[3], port, launch.args[0], launch.args[1], launch.args[2], launch.args[4] | 0x10000000 };
    const entry = if (launch.worker_flags != null) launch.registration.workqueue_entry else launch.registration.entry;
    if (arm) {
        regs.x[0..6].* = values;
        regs.sp = launch.args[2];
        regs.pc = entry;
    } else {
        regs.rdi, regs.rsi, regs.rdx, regs.rcx, regs.r8, regs.r9 = values;
        regs.rsp = launch.args[2];
        regs.rip = entry;
    }
}

fn startPthread(pid: linux.pid_t, port: u32, launch: PthreadStart) !void {
    var regs: Registers = undefined;
    try readRegisters(pid, &regs);
    var tsd = launch.args[3] + launch.registration.tsd_offset;
    if (arm) {
        var iov: std.posix.iovec = .{ .base = @ptrCast(&tsd), .len = @sizeOf(usize) };
        try request(ptrace.SETREGSET, pid, 0x401, @intFromPtr(&iov)); // NT_ARM_TLS
    } else {
        regs.gs_base = tsd;
    }
    setPthreadEntry(&regs, port, launch);
    try writeRegisters(pid, &regs);
    try request(ptrace.SYSCALL, pid, 0, 0);
}

fn translateLibraryMapping(pid: linux.pid_t, address: usize, length: usize) !void {
    const macho = std.macho;
    var header_bytes: [@sizeOf(macho.mach_header_64)]u8 = undefined;
    if (length < header_bytes.len) return;
    if (!readGuest(pid, address, &header_bytes)) return error.GuestMappingUnreadable;
    const header = std.mem.bytesToValue(macho.mach_header_64, &header_bytes);
    if (header.magic != macho.MH_MAGIC_64 or header.cputype != macho.CPU_TYPE_ARM64) return;
    if (header.sizeofcmds > length - header_bytes.len or header.sizeofcmds > 1024 * 1024) return error.InvalidGuestLibrary;
    const allocator = std.heap.page_allocator;
    const table = try allocator.alloc(u8, header.sizeofcmds);
    defer allocator.free(table);
    if (table.len != 0 and !readGuest(pid, address + header_bytes.len, table)) return error.GuestMappingUnreadable;

    var commands: []const u8 = table;
    for (0..header.ncmds) |_| {
        if (commands.len < @sizeOf(macho.load_command)) return error.InvalidGuestLibrary;
        const desc = std.mem.bytesToValue(macho.load_command, commands[0..@sizeOf(macho.load_command)]);
        if (desc.cmdsize < @sizeOf(macho.load_command) or desc.cmdsize > commands.len) return error.InvalidGuestLibrary;
        const cmd = commands[0..desc.cmdsize];
        commands = commands[desc.cmdsize..];
        if (desc.cmd != .SEGMENT_64) continue;
        if (cmd.len < @sizeOf(macho.segment_command_64)) return error.InvalidGuestLibrary;
        const segment = std.mem.bytesToValue(macho.segment_command_64, cmd[0..@sizeOf(macho.segment_command_64)]);
        var sections = cmd[@sizeOf(macho.segment_command_64)..];
        if (segment.nsects > sections.len / @sizeOf(macho.section_64)) return error.InvalidGuestLibrary;
        for (0..segment.nsects) |_| {
            const section = std.mem.bytesToValue(macho.section_64, sections[0..@sizeOf(macho.section_64)]);
            sections = sections[@sizeOf(macho.section_64)..];
            if (section.attrs() & macho.S_ATTR_PURE_INSTRUCTIONS == 0 or section.offset >= length) continue;
            // A section can start with padding or data before its first
            // instruction. ARM64 instructions still start on a word boundary.
            const start = std.mem.alignForward(usize, section.offset, 4);
            const end = @as(usize, section.offset) + @min(section.size, length - section.offset);
            if (start >= end) continue;
            const size = std.mem.alignBackward(usize, end - start, 4);
            try patchGuestTsd(pid, address + start, size);
        }
    }
}

fn patchGuestTsd(pid: linux.pid_t, address: usize, length: usize) !void {
    var buffer: [4096]u8 = undefined;
    var offset: usize = 0;
    while (offset < length) {
        const code = buffer[0..@min(buffer.len, length - offset)];
        if (!readGuest(pid, address + offset, code)) return error.GuestMappingUnreadable;
        var i: usize = 0;
        while (i < code.len) : (i += 4) {
            const replacement = loader.translatedArmTsdRead(std.mem.readInt(u32, code[i..][0..4], .little)) orelse continue;
            const target = address + offset + i;
            const aligned = target & ~@as(usize, 7);
            var word: [8]u8 = undefined;
            if (!readGuest(pid, aligned, &word)) return error.GuestMappingUnreadable;
            std.mem.writeInt(u32, word[(target & 7)..][0..4], replacement, .little);
            try request(ptrace.POKETEXT, pid, aligned, std.mem.readInt(usize, &word, .little));
        }
        offset += code.len;
    }
}

fn allocateLocalPort(pid: linux.pid_t, output: ?usize, port: mach.LocalPort, task: *TraceState) ?u32 {
    const name = task.next_local_port;
    if (name >= mach.local_port_limit) return null;
    task.local_ports.ensureUnusedCapacity(std.heap.page_allocator, 1) catch return null;
    if (output) |address| {
        if (!writeGuest(pid, address, std.mem.asBytes(&name))) return null;
    }
    task.local_ports.putAssumeCapacity(name, port);
    task.next_local_port += mach.local_port_stride;
    return name;
}

test "local Mach port names use distinct Darwin indexes" {
    var task: TraceState = .{ .working_directory = try WorkingDirectory.init("/") };
    defer task.local_ports.deinit(std.heap.page_allocator);
    const first = allocateLocalPort(0, null, .{}, &task).?;
    const second = allocateLocalPort(0, null, .{}, &task).?;
    try std.testing.expectEqual((first >> 8) + 1, second >> 8);
}

/// The x86_64 guest runs with rdtsc disabled. Complete a faulting rdtsc or
/// rdtscp with a counter that the commpage converts to CLOCK_MONOTONIC.
fn emulateTimestampCounter(pid: linux.pid_t) !bool {
    var regs: Registers = undefined;
    try readRegisters(pid, &regs);
    var info: linux.siginfo_t = undefined;
    try request(ptrace.GETSIGINFO, pid, 0, @intFromPtr(&info));
    if (info.code != 0x80) return false; // SI_KERNEL, a general protection fault.
    var instruction: [3]u8 = undefined;
    if (!readGuest(pid, regs.rip, &instruction)) return false;
    const length: usize = if (std.mem.eql(u8, instruction[0..2], &.{ 0x0f, 0x31 }))
        2
    else if (std.mem.eql(u8, &instruction, &.{ 0x0f, 0x01, 0xf9 }))
        3
    else
        return false;
    const counter = monotonicTicks() *% commpage.timestamp_counts_per_ns;
    regs.rax = @as(u32, @truncate(counter));
    regs.rdx = counter >> 32;
    if (length == 3) regs.rcx = 0; // IA32_TSC_AUX
    regs.rip += length;
    try writeRegisters(pid, &regs);
    return true;
}

fn monotonicTicks() u64 {
    var now: linux.timespec = undefined;
    if (linux.errno(linux.clock_gettime(.MONOTONIC, &now)) != .SUCCESS) return 0;
    return @intCast(now.sec * std.time.ns_per_s + now.nsec);
}

fn updateMachTimer(port: *mach.LocalPort, now: u64) void {
    if (port.deadline) |deadline| {
        if (deadline <= now) {
            port.deadline = null;
            port.timer_pending = true;
        }
    }
}

fn guestMachTimer(pid: linux.pid_t, number: usize, args: [6]usize, task: *TraceState) isize {
    const name: u32 = @truncate(args[0]);
    const port = task.local_ports.getPtr(name) orelse return 15; // KERN_INVALID_NAME
    if (!port.timer) return 17; // KERN_INVALID_RIGHT
    updateMachTimer(port, monotonicTicks());
    if (number == machNumber(92)) {
        removePortMemberships(task, name);
        removeLocalPort(task, name);
    } else if (number == machNumber(94)) {
        const deadline = port.deadline orelse 0;
        if (args[1] != 0 and !writeGuest(pid, args[1], std.mem.asBytes(&deadline))) return 1;
        port.deadline = null;
    } else {
        if (number == machNumber(95) and args[1] & ~@as(usize, 1) != 0) return 4;
        port.deadline = if (number == machNumber(95)) args[2] else args[1];
    }
    return 0;
}

fn reportLargeMachMessage(pid: linux.pid_t, receive: MachReceive, member: u32, message_size: u32) isize {
    if (receive.large_identity and receive.size >= 16) {
        const address = std.math.add(usize, receive.address, 12) catch return mach.invalid_data;
        if (!writeGuest(pid, address, std.mem.asBytes(&member))) return mach.invalid_data;
    }
    if (receive.size >= 8) {
        const address = std.math.add(usize, receive.address, 4) catch return mach.invalid_data;
        if (!writeGuest(pid, address, std.mem.asBytes(&message_size))) return mach.invalid_data;
    }
    return mach.receive_too_large;
}

fn deinitLocalPorts(task: *TraceState, allocator: std.mem.Allocator) void {
    var ports = task.local_ports.valueIterator();
    while (ports.next()) |port| port.discardMessages(allocator);
    task.local_ports.deinit(allocator);
}

fn removeLocalPort(task: *TraceState, name: u32) void {
    if (task.clock_port == name) task.clock_port = null;
    if (task.local_ports.getPtr(name)) |port| port.discardMessages(std.heap.page_allocator);
    _ = task.local_ports.remove(name);
}

fn popLocalMessage(port: *mach.LocalPort) void {
    const message = port.messages[port.message_head];
    if (message.out_of_line) |regions| for (regions) |region| {
        port.out_of_line_bytes -= region.bytes.len;
    };
    message.deinit(std.heap.page_allocator);
    port.receive_sequence +%= 1;
    port.message_count -= 1;
    port.message_head = (port.message_head + 1) % port.messages.len;
}

fn receiveLocalMachMessage(pid: linux.pid_t, task: *TraceState, receive: MachReceive) isize {
    var copy = receive;
    return receiveLocalMachMessageWithMapping(pid, task, &copy);
}

fn receiveLocalMachMessageWithMapping(pid: linux.pid_t, task: *TraceState, receive: *MachReceive) isize {
    const receiver = task.local_ports.getPtr(receive.name) orelse return mach.receive_invalid_name;
    if (receiver.kind != .receive and receiver.kind != .set) return mach.receive_invalid_name;
    const is_set = receiver.kind == .set;
    var direct_pending = !is_set;
    var entries = task.local_ports.iterator();
    while (if (is_set) entries.next() else if (direct_pending) direct: {
        direct_pending = false;
        break :direct @as(@TypeOf(entries.next()), .{ .key_ptr = &receive.name, .value_ptr = receiver });
    } else null) |entry| {
        const port = entry.value_ptr;
        if (is_set and !portMatches(task, receive.name, entry.key_ptr.*)) continue;
        if (port.message_count != 0) {
            const member = entry.key_ptr.*;
            const queued = &port.messages[port.message_head];
            const message_size = 24 + queued.payload.len;
            const trailer = std.mem.alignForward(usize, message_size, 4);
            const length = trailer + @as(usize, @backingInt(receive.trailer));
            if (receive.size < length) {
                if (receive.large) return reportLargeMachMessage(pid, receive.*, member, @intCast(message_size));
                popLocalMessage(port);
                return mach.receive_too_large;
            }
            const page = std.heap.pageSize();
            if (queued.out_of_line) |regions| {
                if (receive.workqueue and regions.len != 0)
                    return reportLargeMachMessage(pid, receive.*, member, @intCast(message_size));
                var mapping_length: usize = 0;
                for (regions) |region| mapping_length += std.mem.alignForward(usize, region.bytes.len, page);
                if (receive.mapping_length != mapping_length)
                    return -@as(isize, @intCast(mapping_length));
            }
            var small: [512]u8 = undefined;
            const allocator = std.heap.page_allocator;
            const message = if (length <= small.len) small[0..length] else allocator.alloc(u8, length) catch return mach.receive_vm_space;
            defer if (length > small.len) allocator.free(message);
            @memset(message[0..trailer], 0);
            _ = receive.trailer.write(message[trailer..], port.receive_sequence, queued.sender);
            const reply_target = queued.reply_target;
            const reply_disposition = queued.reply_disposition;
            const disposition = queued.received_disposition;
            const has_out_of_line = queued.out_of_line != null;
            std.mem.writeInt(u32, message[4..8], @intCast(message_size), .little);
            std.mem.writeInt(u32, message[12..16], member, .little);
            std.mem.writeInt(u32, message[20..24], queued.id, .little);
            @memcpy(message[24..message_size], queued.payload);
            var installed_small: [mach.LocalMessage.max_port_descriptors]u32 = undefined;
            var required = installed_small.len;
            if (queued.out_of_line) |regions| for (regions) |region| {
                if (region.send_rights) |rights| required += rights.len;
            };
            const installed = if (required == installed_small.len)
                &installed_small
            else
                allocator.alloc(u32, required) catch return mach.receive_vm_space;
            defer if (required != installed_small.len) allocator.free(installed);
            var installed_count: usize = 0;
            var delivered = false;
            defer if (!delivered) {
                for (installed[0..installed_count]) |name| {
                    if (name >= mach.memory_port_base and name < mach.memory_port_limit)
                        dropMachMemoryRight(task, name)
                    else
                        removeLocalPort(task, name);
                }
            };
            if (queued.out_of_line) |regions| {
                var address = receive.mapping_address;
                for (regions) |region| {
                    if (!writeGuest(pid, address, region.bytes)) return mach.invalid_data;
                    if (region.send_rights) |rights| {
                        for (rights, 0..) |right, index| {
                            const endpoint = right orelse continue;
                            const name = allocateLocalPort(pid, null, .{ .kind = .send, .refs = 1, .target = endpoint }, task) orelse
                                return mach.receive_vm_space;
                            installed[installed_count] = name;
                            installed_count += 1;
                            if (!writeGuest(pid, address + index * @sizeOf(u32), std.mem.asBytes(&name))) return mach.invalid_data;
                        }
                    }
                    const offset = 24 + region.descriptor_offset;
                    std.mem.writeInt(u64, message[offset..][0..8], address, .little);
                    address += std.mem.alignForward(usize, region.bytes.len, page);
                }
            }
            const inline_start = installed_count;
            const descriptors = queued.descriptors;
            if (descriptors) |rights| {
                var port_offsets: [mach.LocalMessage.max_port_descriptors]usize = undefined;
                var region_offsets: [mach.LocalMessage.max_port_descriptors]usize = undefined;
                const layout = parseMachDescriptorLayout(queued.payload, &port_offsets, &region_offsets).?;
                for (rights, layout.ports) |right, offset| {
                    const descriptor = message[24 + offset ..][0..mach.LocalMessage.port_descriptor_size];
                    @memset(descriptor, 0);
                    if (right == .empty) {
                        descriptor[10] = right.empty;
                        continue;
                    }
                    const name = (switch (right) {
                        .empty => unreachable,
                        .memory => |object| copyMachMemoryRight(task, object),
                        .task => |target| allocateLocalPort(pid, null, .{ .kind = .task, .refs = 1, .target = target }, task),
                        .receive => allocateLocalPort(pid, null, .{}, task),
                        .port => |port_right| allocateLocalPort(pid, null, if (port_right.send_once)
                            .{ .kind = .send_once, .target = port_right.endpoint }
                        else
                            .{ .kind = .send, .refs = 1, .target = port_right.endpoint }, task),
                    }) orelse return mach.receive_vm_space;
                    installed[installed_count] = name;
                    installed_count += 1;
                    std.mem.writeInt(u32, descriptor[0..4], name, .little);
                    descriptor[10] = switch (right) {
                        .receive => 16,
                        .port => |sent| if (sent.send_once) 18 else 17,
                        else => 17,
                    };
                }
            }
            const reply = if (reply_target) |target|
                allocateLocalPort(pid, null, if (reply_disposition == 18)
                    .{ .kind = .send_once, .target = target }
                else
                    .{ .kind = .send, .refs = 1, .target = target }, task) orelse return mach.receive_vm_space
            else
                0;
            const complex: u32 = if (descriptors != null or has_out_of_line) mach.LocalMessage.complex_bit else 0;
            std.mem.writeInt(u32, message[0..4], complex | (disposition << 8) | reply_disposition, .little);
            std.mem.writeInt(u32, message[8..12], reply, .little);
            if (!writeGuest(pid, receive.address, message[0..length])) {
                if (reply != 0) removeLocalPort(task, reply);
                return mach.invalid_data;
            }
            delivered = true;
            if (descriptors) |rights| {
                var index: usize = inline_start;
                for (rights) |right| {
                    if (right == .empty) continue;
                    // Publish the receive right only after copying the message out.
                    if (right == .receive) {
                        const moved = right.receive.?;
                        task.local_ports.getPtr(installed[index]).?.* = moved.*;
                        if (moved.no_senders != null) task.has_port_notification_watch = true;
                        moved.messages = &.{};
                        moved.message_count = 0;
                        moved.out_of_line_bytes = 0;
                    }
                    index += 1;
                }
            }
            if (has_out_of_line) receive.mapping_length = 0;
            popLocalMessage(task.local_ports.getPtr(member).?);
            return 0;
        }
        if (!port.timer) continue;
        if (port.deadline != null) updateMachTimer(port, monotonicTicks());
        if (!port.timer_pending) continue;
        var message: [48 + @as(usize, @backingInt(mach.Trail.access))]u8 = @splat(0);
        const length = 48 + receive.trailer.write(message[48..], port.receive_sequence, mach.Sender.kernel);
        if (length > receive.size) {
            if (receive.large) return reportLargeMachMessage(pid, receive.*, entry.key_ptr.*, 48);
            port.receive_sequence +%= 1;
            port.timer_pending = false;
            return mach.receive_too_large;
        }
        std.mem.writeInt(u32, message[0..4], 17 << 8, .little);
        std.mem.writeInt(u32, message[4..8], 48, .little);
        std.mem.writeInt(u32, message[12..16], entry.key_ptr.*, .little);
        if (!writeGuest(pid, receive.address, message[0..length])) return mach.invalid_data;
        port.receive_sequence +%= 1;
        port.timer_pending = false;
        return 0;
    }
    return mach.receive_timed_out;
}

fn portMatches(task: *const TraceState, receiver: u32, member: u32) bool {
    if (receiver == member) return true;
    for (task.port_memberships.items) |link| {
        if (link.set == receiver and link.port == member) return true;
    }
    return false;
}

fn localMachPort(pid: linux.pid_t, group: linux.pid_t, number: usize, args: [6]usize, task: *TraceState, processes: *TraceProcesses, words: *[scratch_slots]u32) isize {
    const invalid_name = 15;
    const invalid_right = 17;
    const invalid_value = 18;
    const invalid_argument = 4;
    const allocator = std.heap.page_allocator;
    if (number == machNumber(16) or number == machNumber(24)) {
        var port: mach.LocalPort = .{};
        const construct = number == machNumber(24);
        if (construct) {
            var options: [24]u8 = undefined;
            if (!readGuest(pid, args[1], &options)) return 1;
            const flags = std.mem.readInt(u32, options[0..4], .little);
            if (flags & ~@as(u32, 0x33) != 0 or (flags & 0x20 != 0 and flags & 1 == 0)) return invalid_argument;
            if (flags & 1 != 0) port.guard = args[2];
            if (flags & 2 != 0) {
                port.queue_limit = std.mem.readInt(u32, options[4..8], .little);
                if (port.queue_limit > mach.port_queue_limit_max) return invalid_value;
            }
            if (flags & 0x10 != 0) port.refs = 1;
        } else switch (args[1]) {
            1 => {},
            3 => port.kind = .set,
            else => return invalid_value,
        }
        const address = if (construct) args[3] else args[2];
        var current: u32 = undefined;
        if (!readGuest(pid, address, std.mem.asBytes(&current)) or !writeGuest(pid, address, std.mem.asBytes(&current))) return 1;
        return if (allocateLocalPort(pid, address, port, task) != null) 0 else 6;
    }

    const name: u32 = @intCast(args[1]);
    const port = task.local_ports.getPtr(name) orelse return invalid_name;
    if (number == machNumber(18) and port.kind == .send_once) {
        if (queuePortNotification(processes, words, port.target.?, mach.send_once_notification, null) == .retry)
            return 6; // KERN_RESOURCE_SHORTAGE.
        removeLocalPort(task, name);
        return 0;
    }
    switch (number) {
        machNumber(76) => {
            const kind = port.portType();
            return if (writeGuest(pid, args[2], std.mem.asBytes(&kind))) 0 else 1;
        },
        machNumber(20), machNumber(22), machNumber(23) => {
            if (port.kind != .receive) return invalid_right;
            const move = number == machNumber(20);
            const extract = number == machNumber(23);
            const set_name: u32 = @truncate(args[2]);
            if (set_name != 0 or !move) {
                const set = task.local_ports.get(set_name) orelse return invalid_name;
                if (set.kind != .set) return invalid_right;
            }
            if (!move) {
                for (task.port_memberships.items, 0..) |member, i| {
                    if (member.port != name or member.set != set_name) continue;
                    if (!extract) return 11; // KERN_ALREADY_IN_SET
                    _ = task.port_memberships.swapRemove(i);
                    return 0;
                }
                if (extract) return 12; // KERN_NOT_IN_SET
            }
            if (set_name != 0) task.port_memberships.ensureUnusedCapacity(allocator, 1) catch return 6;
            if (move) removePortMemberships(task, name);
            if (set_name != 0) task.port_memberships.appendAssumeCapacity(.{ .port = name, .set = set_name });
            return 0;
        },
        machNumber(21) => {
            if (port.kind != .receive or args[1] != args[2] or args[3] != 20) return invalid_right;
            port.refs +|= 1;
            port.make_send_count +%= 1;
            return 0;
        },
        else => {},
    }
    const destruct = number == machNumber(25);
    const deallocate = number == machNumber(18);
    const delta: i32 = if (deallocate) -1 else @bitCast(@as(u32, @truncate(if (destruct) args[2] else args[3])));
    if (destruct or (!deallocate and (args[2] == 1 or args[2] == 3))) {
        if (destruct) {
            if (port.kind != .receive) return invalid_right;
            if (args[3] != (port.guard orelse 0)) return invalid_argument;
            if (delta > 0 or delta < -@as(i32, port.refs)) return invalid_value;
            port.refs = @intCast(@as(i32, port.refs) + delta);
        } else {
            if ((args[2] == 1 and port.kind != .receive) or (args[2] == 3 and port.kind != .set)) return invalid_right;
            if (delta == 0) return 0;
            if (delta != -1) return invalid_value;
            if (port.guard != null) return invalid_argument;
        }
        if (port.port_destroyed_notify) |target| {
            switch (queuePortDestroyed(processes, words, task, group, name, port, target)) {
                .queued => return 0,
                .retry => {
                    if (destruct) port.refs = @intCast(@as(i32, port.refs) - delta);
                    return 6; // KERN_RESOURCE_SHORTAGE.
                },
                .dropped => {},
            }
        }
        removePortMemberships(task, name);
        if (port.refs != 0 or port.dead_name_notify != null) {
            port.discardMessages(allocator);
            port.kind = .dead;
            port.guard = null;
        } else removeLocalPort(task, name);
        return 0;
    }
    const right: usize = if (deallocate) (if (port.kind == .dead) 4 else 0) else args[2];
    if (port.references(@truncate(right)) == 0 or (right != 0 and right != 4)) return invalid_right;
    const refs = @as(i64, port.refs) + delta;
    const maximum: i64 = std.math.maxInt(u16);
    if (delta < -maximum or delta > maximum or refs < 0) return invalid_value;
    if (refs == 0 and port.kind == .send) {
        if (port.dead_name_notify) |target| {
            if (queuePortNotification(processes, words, target, mach.port_deleted_notification, name) == .retry)
                return 6; // KERN_RESOURCE_SHORTAGE.
        }
    }
    if (port.refs != maximum or refs == 0) port.refs = @intCast(@min(maximum, refs));
    if (port.kind != .receive and port.refs == 0) removeLocalPort(task, name);
    return 0;
}

fn removePortMemberships(task: *TraceState, name: u32) void {
    var index: usize = 0;
    while (index < task.port_memberships.items.len) {
        const member = task.port_memberships.items[index];
        if (member.port == name or member.set == name) {
            _ = task.port_memberships.swapRemove(index);
        } else index += 1;
    }
}

fn validIOKitMatchingNotification(message: []const u8, binary: bool) bool {
    if (message.len < 68 or message[3] & 0x80 == 0) return false;
    if (std.mem.readInt(u32, message[24..28], .little) != 1 or message[38] != 20 or message[39] != 0)
        return false;
    var offset: usize = 48;
    const limits: [2]usize = .{ 128, if (binary) 4096 else 512 };
    for (limits, 0..) |limit, index| {
        if (offset + 8 > message.len or std.mem.readInt(u32, message[offset..][0..4], .little) != 0)
            return false;
        const count = std.mem.readInt(u32, message[offset + 4 ..][0..4], .little);
        offset += 8;
        if (count == 0 or count > limit or count > message.len - offset) return false;
        if ((index == 0 or !binary) and message[offset + count - 1] != 0) return false;
        offset += std.mem.alignForward(usize, count, 4);
    }
    if (offset + 4 > message.len) return false;
    const references = std.mem.readInt(u32, message[offset..][0..4], .little);
    return references <= 8 and message.len == offset + 4 + @as(usize, references) * 8;
}

fn ioKitRegistryString(message: []const u8, cursor: *usize) ?[]const u8 {
    if (message.len < cursor.* + 8) return null;
    if (std.mem.readInt(u32, message[cursor.*..][0..4], .little) != 0) return null;
    const length = std.mem.readInt(u32, message[cursor.* + 4 ..][0..4], .little);
    const start = cursor.* + 8;
    if (length == 0 or length > 128) return null;
    cursor.* = start + std.mem.alignForward(usize, length, 4);
    if (message.len < cursor.* or message[start + length - 1] != 0) return null;
    return message[start..][0 .. length - 1];
}

fn ioKitMatchesRegistryID(matching: []const u8, registry_id: u64) bool {
    const key = "<key>IORegistryEntryID</key><integer";
    const start = (std.mem.indexOf(u8, matching, key) orelse return false) + key.len;
    const value_start = (std.mem.indexOfScalarPos(u8, matching, start, '>') orelse return false) + 1;
    const value_end = std.mem.indexOfPos(u8, matching, value_start, "</integer>") orelse return false;
    const value = std.fmt.parseInt(u64, matching[value_start..value_end], 0) catch return false;
    return value == registry_id;
}

fn gpuRegistryID(minor: u8, parent: bool) u64 {
    return mach.gpu_registry_id + 2 * @as(u64, minor - 128) + @intFromBool(parent);
}

fn matchingGpu(devices: []const filesystem.RenderDevice, match: mach.GpuMatch, index: usize) ?u8 {
    var remaining = index;
    for (devices) |device| {
        if (match == .agx and !device.asahi) continue;
        if (match == .pci and device.pci == null) continue;
        if (remaining == 0) return device.minor;
        remaining -= 1;
    }
    return null;
}

test "GPU service matching filters a mixed render-node inventory" {
    const devices = [_]filesystem.RenderDevice{
        .{ .minor = 128 },
        .{ .minor = 129, .vendor = 0x106b, .asahi = true },
        .{ .minor = 130, .vendor = 0x1002, .pci = .{
            .address = "0000:03:00.0".*,
            .device = 0x73bf,
            .subsystem_vendor = 0x1002,
            .subsystem_device = 0x73bf,
            .revision = 0,
            .class_code = 0x030000,
        } },
    };
    try std.testing.expectEqual(@as(?u8, 128), matchingGpu(&devices, .all, 0));
    try std.testing.expectEqual(@as(?u8, 129), matchingGpu(&devices, .agx, 0));
    try std.testing.expectEqual(@as(?u8, 130), matchingGpu(&devices, .pci, 0));
    try std.testing.expectEqual(null, matchingGpu(&devices, .agx, 1));
    try std.testing.expectEqual(null, matchingGpu(&devices, .pci, 1));
}

fn permitsGpuConnection(policy: ?GuestSandbox) bool {
    const sandbox = policy orelse return true;
    const profile = sandbox.iokit_policy orelse return false;
    if (profile.version < sandbox_profile.iokit_open_version) return false;
    return profile.permits(sandbox_profile.iokit_open_operation, .{ .iokit_connection = "IOAccelerator" }) catch false;
}

fn openGpuRenderNode(root_fd: linux.fd_t, minor: u8) ?linux.fd_t {
    var path_buffer: [32]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&path_buffer, "/dev/dri/renderD{d}", .{minor}, 0) catch unreachable;
    const pinned = filesystem.PinnedPath.open(root_fd, path, .{ .NOFOLLOW = true });
    if (linux.errno(pinned) != .SUCCESS) return null;
    const node: filesystem.PinnedPath = .{ .fd = @intCast(pinned) };
    defer node.close();
    var stat: filesystem.Stat64 = undefined;
    if (linux.errno(stat.read(node.fd, "", linux.AT.EMPTY_PATH)) != .SUCCESS) return null;
    const device = filesystem.RenderDevice.fromStat(stat) orelse return null;
    if (device.minor != minor) return null;
    var host_buffer: [64]u8 = undefined;
    const host_path = node.hostPath(&host_buffer) catch return null;
    const opened = linux.openat(linux.AT.FDCWD, host_path, .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
    return if (linux.errno(opened) == .SUCCESS) @intCast(opened) else null;
}

fn ioKitRegistry(pid: linux.pid_t, root_fd: linux.fd_t, state: *TraceState, task: *TraceState, display: ?Framebuffer.Session, gpu_devices: []const filesystem.RenderDevice, destination: u32, id: u32, address: usize, sent: usize, capacity: usize, log: *sysctl.KernelMessages) ?isize {
    const no_device = 0xe00002c0;
    const not_found = 0xe00002f0;
    const port = task.local_ports.get(destination);
    const kind = if (port) |entry| entry.kind else null;
    var reply: [96]u8 = undefined;
    var iterator_entry: @FieldType(mach.LocalPort, "iokit_iterator_entry") = null;
    var gpu_minor: ?u8 = null;
    var gpu_match: ?mach.GpuMatch = null;
    var new_kind: @FieldType(mach.LocalPort, "kind") = switch (id) {
        205 => if (destination == mach.host_port) .iokit_main else return null,
        2800, 2801 => {
            var accelerator_class: ?[]const u8 = null;
            var pci_parent = false;
            if (kind == .gpu_service or kind == .gpu_device) {
                for (gpu_devices) |device| {
                    if (device.minor != port.?.iokit_gpu_minor) continue;
                    if (device.asahi) accelerator_class = "AGXAccelerator";
                    if (device.pci != null) {
                        accelerator_class = "IOGraphicsAccelerator2";
                        pci_parent = true;
                    }
                    break;
                }
            }
            const name: []const u8 = switch (kind orelse return null) {
                .framebuffer_service => "IOFramebuffer",
                .gpu_service => accelerator_class orelse "IOAccelerator",
                .gpu_device => if (pci_parent) "IOPCIDevice" else "IOPlatformDevice",
                else => return null,
            };
            const bytes = if (id == 2800) blk: {
                if (sent != 24) return mach.invalid_data;
                break :blk mach.iokitClassReply(name, &reply);
            } else blk: {
                var class_request: [40 + 128]u8 = undefined;
                if (sent > class_request.len or !readGuest(pid, address, class_request[0..sent])) return mach.invalid_data;
                var cursor: usize = 32;
                const requested = ioKitRegistryString(class_request[0..sent], &cursor) orelse return mach.invalid_data;
                if (cursor != sent) return mach.invalid_data;
                const conforms = std.mem.eql(u8, requested, name) or
                    (kind == .gpu_service and std.mem.eql(u8, requested, "IOAccelerator")) or
                    std.mem.eql(u8, requested, "IOService") or
                    std.mem.eql(u8, requested, "IORegistryEntry") or
                    std.mem.eql(u8, requested, "OSObject");
                break :blk mach.iokitConformanceReply(conforms, &reply);
            };
            if (bytes.len > capacity) return mach.receive_too_large;
            return if (writeGuest(pid, address, bytes)) 0 else mach.invalid_data;
        },
        2802, 2803 => if (kind == .iokit_iterator) blk: {
            if (sent != 24) return mach.invalid_data;
            if (id == 2802) {
                const iterator = port.?;
                const selected = if (iterator.iokit_gpu_match) |match|
                    matchingGpu(gpu_devices, match, iterator.iokit_iterator_index)
                else
                    iterator.iokit_gpu_minor;
                const has_entry = if (iterator.iokit_gpu_match != null) selected != null else iterator.iokit_iterator_index == 0;
                if (has_entry) {
                    if (iterator.iokit_iterator_entry) |entry| {
                        gpu_minor = selected;
                        break :blk switch (entry) {
                            .framebuffer_service => .framebuffer_service,
                            .gpu_service => .gpu_service,
                            .gpu_device => .gpu_device,
                        };
                    }
                }
            }
            const bytes = mach.vmReply(id, null, null, if (id == 2802) no_device else 0, &reply);
            if (bytes.len > capacity) return mach.receive_too_large;
            if (!writeGuest(pid, address, bytes)) return mach.invalid_data;
            if (id == 2803) task.local_ports.getPtr(destination).?.iokit_iterator_index = 0;
            return 0;
        } else return null,
        2804, 2868, 2873, 2884 => if (kind == .iokit_main) .iokit_iterator else return null,
        2814 => if (kind == .gpu_service or kind == .gpu_device) blk: {
            var plane_request: [40 + 128]u8 = undefined;
            if (sent > plane_request.len or !readGuest(pid, address, plane_request[0..sent])) return mach.invalid_data;
            var cursor: usize = 32;
            const plane = ioKitRegistryString(plane_request[0..sent], &cursor) orelse return mach.invalid_data;
            if (cursor != sent) return mach.invalid_data;
            if (kind == .gpu_service and std.mem.eql(u8, plane, "IOService")) {
                iterator_entry = .gpu_device;
                gpu_minor = port.?.iokit_gpu_minor;
            }
            break :blk .iokit_iterator;
        } else return null,
        2871 => if (kind == .gpu_service or kind == .gpu_device) {
            if (sent != 24) return mach.invalid_data;
            const bytes = mach.iokitRegistryIDReply(id, gpuRegistryID(port.?.iokit_gpu_minor.?, kind == .gpu_device), &reply);
            if (bytes.len > capacity) return mach.receive_too_large;
            return if (writeGuest(pid, address, bytes)) 0 else mach.invalid_data;
        } else return null,
        2805, 2855 => if (kind == .gpu_service or kind == .gpu_device) {
            var message: [32 + 2 * (8 + 128) + 4]u8 = undefined;
            if (sent > message.len or !readGuest(pid, address, message[0..sent])) return mach.invalid_data;
            var cursor: usize = 32;
            const plane = if (id == 2855) ioKitRegistryString(message[0..sent], &cursor) orelse return mach.invalid_data else "";
            const property = ioKitRegistryString(message[0..sent], &cursor) orelse return mach.invalid_data;
            if (sent != cursor + @as(usize, if (id == 2855) 4 else 0)) return mach.invalid_data;
            const options = if (id == 2855) std.mem.readInt(u32, message[cursor..][0..4], .little) else 0;
            const search_parents = std.mem.eql(u8, plane, "IOService") and options & 3 == 3;
            var numeric: ?u32 = null;
            for (gpu_devices) |device| {
                if (device.minor != port.?.iokit_gpu_minor) continue;
                if (kind == .gpu_device or search_parents or device.asahi) {
                    if (std.mem.eql(u8, property, "vendor-id")) numeric = device.vendor;
                }
                if (kind == .gpu_device or search_parents) {
                    if (std.mem.eql(u8, property, "device-id")) if (device.pci) |pci| {
                        numeric = pci.device;
                    };
                    if (device.pci) |pci| {
                        if (std.mem.eql(u8, property, "class-code")) numeric = pci.class_code;
                        if (std.mem.eql(u8, property, "revision-id")) numeric = pci.revision;
                    }
                }
                break;
            }
            const bytes = if (numeric != null) mach.iokitPropertyReply(id, &reply) else mach.vmReply(id, null, null, not_found, &reply);
            if (bytes.len > capacity) return mach.receive_too_large;
            if (!writeGuest(pid, address, bytes)) return mach.invalid_data;
            if (numeric) |value| {
                state.iokit_property_data = mach.iokitNumericProperty(value);
                state.mach_out_of_line = .iokit_property;
            }
            return 0;
        } else return null,
        2862 => if (kind == .framebuffer_service or kind == .gpu_service) blk: {
            var open_request: [80]u8 = undefined;
            if (sent != open_request.len or !readGuest(pid, address, &open_request)) return mach.invalid_data;
            if (open_request[3] & 0x80 == 0 or std.mem.readInt(u32, open_request[24..28], .little) != 2 or
                std.mem.readInt(u32, open_request[28..32], .little) != mach.task_port or
                std.mem.readInt(u32, open_request[76..80], .little) != 0) return mach.invalid_data;
            const connection_type = std.mem.readInt(u32, open_request[64..68], .little);
            const presenter = kind == .framebuffer_service and connection_type == mach.framebuffer_presenter_type;
            const supported = if (kind == .gpu_service)
                connection_type == mach.gpu_render_connection_type
            else if (presenter)
                display != null and display.?.flip_buffers != null and display.?.flip_queue != null
            else
                connection_type == 0;
            const allowed = (kind != .gpu_service and !presenter) or permitsGpuConnection(task.guest_sandbox);
            if (!supported or !allowed) {
                if (supported and !allowed) log.print("Seatbelt: thread {d} iokit-open IOAccelerator denied (profile version {d})\n", .{
                    pid, if (task.guest_sandbox.?.iokit_policy) |profile| profile.version else 0,
                });
                const bytes = mach.vmReply(id, null, null, if (supported) 0xe00002e2 else 0xe00002c7, &reply);
                if (bytes.len > capacity) return mach.receive_too_large;
                return if (writeGuest(pid, address, bytes)) 0 else mach.invalid_data;
            }
            if (kind == .gpu_service) {
                gpu_minor = port.?.iokit_gpu_minor;
                break :blk .gpu_connection;
            }
            break :blk if (presenter) .framebuffer_presenter else .framebuffer_connection;
        } else return null,
        2865 => if (kind == .gpu_connection) {
            var method_request: [84]u8 = undefined;
            if (sent != method_request.len or !readGuest(pid, address, &method_request) or !mach.gpuFileportRequest(&method_request))
                return mach.invalid_data;
            if (!permitsGpuConnection(task.guest_sandbox)) {
                const bytes = mach.vmReply(id, null, null, 0xe00002e2, &reply);
                if (bytes.len > capacity) return mach.receive_too_large;
                return if (writeGuest(pid, address, bytes)) 0 else mach.invalid_data;
            }
            if (capacity < 60) return mach.receive_too_large;
            const minor = port.?.iokit_gpu_minor.?;
            const fd = openGpuRenderNode(root_fd, minor) orelse {
                log.print("brackish: thread {d} could not open renderD{d} for IOAccelerator\n", .{ pid, minor });
                const bytes = mach.vmReply(id, null, null, no_device, &reply);
                return if (writeGuest(pid, address, bytes)) 0 else mach.invalid_data;
            };
            defer _ = linux.close(fd);
            const name = copyMachMemoryRight(task, .{ .fd = fd, .size = 0, .fileport = true }) orelse return mach.invalid_data;
            const bytes = mach.gpuFileportReply(name, &reply);
            if (!writeGuest(pid, address, bytes)) {
                dropMachMemoryRight(task, name);
                return mach.invalid_data;
            }
            return 0;
        } else if (kind == .framebuffer_presenter) {
            const framebuffer = display orelse return mach.invalid_data;
            const pair = framebuffer.flip_buffers orelse return mach.invalid_data;
            const queue = framebuffer.flip_queue orelse return mach.invalid_data;
            var method_request: [92]u8 = undefined;
            if (sent > method_request.len or !readGuest(pid, address, method_request[0..sent])) return mach.invalid_data;
            const presenter_request = mach.framebufferPresenterRequest(method_request[0..sent]) orelse return mach.invalid_data;
            if (!permitsGpuConnection(task.guest_sandbox)) {
                const bytes = mach.vmReply(id, null, null, 0xe00002e2, &reply);
                if (bytes.len > capacity) return mach.receive_too_large;
                return if (writeGuest(pid, address, bytes)) 0 else mach.invalid_data;
            }
            // Check room before mutating ownership, so failure can be retried.
            const required_capacity: usize = switch (presenter_request) {
                .info => 92,
                .flip => 76,
                .export_fileport => 68,
                .acquire, .cancel => 60,
                .unsupported => 44,
            };
            if (capacity < required_capacity) return mach.receive_too_large;
            const busy = 0xe00002d5;
            var fileport: ?u32 = null;
            const bytes = switch (presenter_request) {
                .info => mach.framebufferPresenterScalars(&.{ pair.geometry.width, pair.geometry.height, pair.pitch, pair.descriptors.len }, &reply),
                .acquire => |index| if (!queue.isEnabled())
                    mach.vmReply(id, null, null, 0xe00002c7, &reply)
                else if (queue.transition(index, .free, .drawing))
                    mach.framebufferPresenterScalars(&.{}, &reply)
                else
                    mach.vmReply(id, null, null, busy, &reply),
                .cancel => |index| if (queue.transition(index, .drawing, .free))
                    mach.framebufferPresenterScalars(&.{}, &reply)
                else
                    mach.vmReply(id, null, null, busy, &reply),
                .flip => |index| if (queue.isEnabled() and queue.transition(index, .drawing, .queued)) blk: {
                    queue.notify(display.?.flip_event_fd);
                    break :blk mach.framebufferPresenterScalars(&.{ 0, 0 }, &reply);
                } else mach.vmReply(id, null, null, busy, &reply),
                .export_fileport => |index| blk: {
                    fileport = copyMachMemoryRight(task, .{ .fd = pair.descriptors[index], .size = 0, .fileport = true }) orelse return mach.invalid_data;
                    break :blk mach.framebufferPresenterScalars(&.{fileport.?}, &reply);
                },
                .unsupported => mach.vmReply(id, null, null, 0xe00002c7, &reply),
            };
            if (bytes.len > capacity or !writeGuest(pid, address, bytes)) {
                if (fileport) |name| dropMachMemoryRight(task, name);
                return if (bytes.len > capacity) mach.receive_too_large else mach.invalid_data;
            }
            return 0;
        } else if (kind == .framebuffer_connection) {
            var method_request: [mach.framebuffer_method_request_max]u8 = undefined;
            if (sent > method_request.len or !readGuest(pid, address, method_request[0..sent])) return mach.invalid_data;
            var method_reply: [mach.framebuffer_method_reply_max]u8 = undefined;
            const framebuffer = display orelse return mach.invalid_data;
            var presented = false;
            const bytes = mach.framebufferMethodReply(method_request[0..sent], framebuffer.geometry, &presented, &method_reply) orelse return mach.invalid_data;
            if (bytes.len > capacity) return mach.receive_too_large;
            if (!writeGuest(pid, address, bytes)) return mach.invalid_data;
            if (presented) framebuffer.notifyPresent();
            return 0;
        } else return null,
        2816 => if (kind == .framebuffer_connection or kind == .framebuffer_presenter or kind == .gpu_connection) {
            if (sent != 24) return mach.invalid_data;
            const bytes = mach.vmReply(id, null, null, 0, &reply);
            if (bytes.len > capacity) return mach.receive_too_large;
            if (!writeGuest(pid, address, bytes)) return mach.invalid_data;
            if (kind != .framebuffer_connection) removeLocalPort(task, destination);
            return 0;
        } else return null,
        else => return null,
    };
    if (id == 205) {
        if (sent != 24) return mach.invalid_data;
    } else if (id == 2868 or id == 2884) {
        var message: [68 + 128 + 4096 + 8 * 8]u8 = undefined;
        if (sent > message.len or !readGuest(pid, address, message[0..sent]) or
            !validIOKitMatchingNotification(message[0..sent], id == 2884))
            return mach.invalid_data;
        const wake_port = std.mem.readInt(u32, message[28..32], .little);
        const wake_entry = task.local_ports.get(wake_port) orelse return mach.invalid_data;
        if (wake_entry.kind != .receive) return mach.invalid_data;
    } else if (id == 2804 or id == 2873) {
        var matching_request: [mach.iokit_matching_request_max]u8 = undefined;
        if (sent > matching_request.len or !readGuest(pid, address, matching_request[0..sent])) return mach.invalid_data;
        const matching = mach.iokitMatchingPayload(matching_request[0..sent]) orelse return mach.invalid_data;
        const matches_framebuffer = display != null and std.mem.indexOf(u8, matching, "<key>IOProviderClass</key><string>IOFramebuffer</string>") != null;
        const provider = "<key>IOProviderClass</key><string>";
        const accelerator: ?mach.GpuMatch = if (std.mem.indexOf(u8, matching, provider ++ "IOAccelerator</string>") != null)
            .all
        else if (std.mem.indexOf(u8, matching, provider ++ "AGXAccelerator</string>") != null)
            .agx
        else if (std.mem.indexOf(u8, matching, provider ++ "IOGraphicsAccelerator2</string>") != null)
            .pci
        else
            null;
        var matched: @FieldType(mach.LocalPort, "iokit_iterator_entry") = if (matches_framebuffer) .framebuffer_service else null;
        if (accelerator) |match| {
            gpu_minor = matchingGpu(gpu_devices, match, 0);
            if (gpu_minor != null) matched = .gpu_service;
        }
        if (matched == null) {
            for (gpu_devices) |device| {
                const minor = device.minor;
                if (ioKitMatchesRegistryID(matching, gpuRegistryID(minor, false))) {
                    gpu_minor = minor;
                    matched = .gpu_service;
                    break;
                }
                if (ioKitMatchesRegistryID(matching, gpuRegistryID(minor, true))) {
                    gpu_minor = minor;
                    matched = .gpu_device;
                    break;
                }
            }
        }
        if (id == 2804) {
            iterator_entry = matched;
            if (matched == .gpu_service) gpu_match = accelerator;
        } else if (matched) |service| {
            new_kind = switch (service) {
                .framebuffer_service => .framebuffer_service,
                .gpu_service => .gpu_service,
                .gpu_device => .gpu_device,
            };
        } else {
            const bytes = mach.vmReply(id, null, null, not_found, &reply);
            if (bytes.len > capacity) return mach.receive_too_large;
            return if (writeGuest(pid, address, bytes)) 0 else mach.invalid_data;
        }
    }
    if (capacity < @as(usize, if (id == 2862) 60 else 48)) return mach.receive_too_large;
    if (new_kind == .framebuffer_service or new_kind == .gpu_service or new_kind == .gpu_device) {
        var entries = task.local_ports.iterator();
        while (entries.next()) |entry| {
            if (entry.value_ptr.kind != new_kind or entry.value_ptr.iokit_gpu_minor != gpu_minor) continue;
            const bytes = mach.portReply(id, entry.key_ptr.*, &reply);
            if (!writeGuest(pid, address, bytes)) return mach.invalid_data;
            entry.value_ptr.refs +|= 1;
            if (id == 2802) task.local_ports.getPtr(destination).?.iokit_iterator_index += 1;
            return 0;
        }
    }
    const name = allocateLocalPort(pid, null, .{
        .kind = new_kind,
        .refs = 1,
        .iokit_iterator_entry = iterator_entry,
        .iokit_gpu_minor = gpu_minor,
        .iokit_gpu_match = gpu_match,
    }, task) orelse return mach.invalid_data;
    const bytes = if (id == 2862) mach.iokitOpenReply(name, &reply) else mach.portReply(id, name, &reply);
    if (!writeGuest(pid, address, bytes)) {
        removeLocalPort(task, name);
        return mach.invalid_data;
    }
    if (id == 2802) task.local_ports.getPtr(destination).?.iokit_iterator_index += 1;
    return 0;
}

fn machWaitArguments(pid: linux.pid_t, task: *TraceState, receive: MachReceive, scratch_address: usize, word: *u32) ?[6]usize {
    var wake = receive.deadline;
    if (task.local_ports.getPtr(receive.name)) |receiver| {
        if (receiver.deadline) |deadline| wake = @min(wake, deadline);
        if (receiver.kind == .set) {
            for (task.port_memberships.items) |membership| {
                if (membership.set != receive.name) continue;
                const member = task.local_ports.getPtr(membership.port) orelse continue;
                if (member.deadline) |deadline| wake = @min(wake, deadline);
            }
        }
    }
    var timeout: usize = 0;
    if (wake != std.math.maxInt(u64)) {
        const until: linux.kernel_timespec = .{ .sec = @intCast(wake / std.time.ns_per_s), .nsec = @intCast(wake % std.time.ns_per_s) };
        if (!writeGuest(pid, scratch_address, std.mem.asBytes(&until))) return null;
        timeout = scratch_address;
    }
    @atomicStore(u32, word, 0, .release);
    const operation: u32 = @bitCast(linux.FUTEX_OP{ .cmd = .WAIT_BITSET, .private = false });
    return .{ @intFromPtr(word), operation, 0, timeout, 0, std.math.maxInt(u32) };
}

fn pendingMachMember(task: *TraceState, name: u32, check_timers: bool) ?u32 {
    const receiver = task.local_ports.getPtr(name) orelse return null;
    if (receiver.kind != .set) {
        if (check_timers and receiver.timer) updateMachTimer(receiver, monotonicTicks());
        return if (receiver.message_count != 0 or (check_timers and receiver.timer_pending)) name else null;
    }
    var ports = task.local_ports.iterator();
    while (ports.next()) |entry| {
        const member = entry.key_ptr.*;
        const port = entry.value_ptr;
        if (port.message_count == 0 and !(check_timers and port.timer)) continue;
        if (!portMatches(task, name, member)) continue;
        if (check_timers and port.timer) updateMachTimer(port, monotonicTicks());
        if (port.message_count != 0 or (check_timers and port.timer_pending)) return member;
    }
    return null;
}

fn peekMachPort(task: *TraceState, body: *const [48]u8, reply: *[96]u8, peek_reply: *[112]u8) []const u8 {
    const name = std.mem.readInt(u32, body[32..36], .little);
    const options = std.mem.readInt(u32, body[36..40], .little);
    const requested_sequence = std.mem.readInt(u32, body[40..44], .little);
    const capacity = std.mem.readInt(u32, body[44..48], .little);
    const id = mach.port_peek_id;
    if (name == 0 or name == std.math.maxInt(u32)) return mach.vmReply(id, null, null, 17, reply);
    const trailer = mach.Trail.requested(options) orelse return mach.vmReply(id, null, null, 18, reply);
    if (@backingInt(trailer) > @backingInt(mach.Trail.audit) or @backingInt(trailer) > capacity)
        return mach.vmReply(id, null, null, 18, reply);
    const port = task.local_ports.getPtr(name) orelse return mach.vmReply(id, null, null, 15, reply);
    if (port.kind != .receive) return mach.vmReply(id, null, null, 17, reply);
    const sequence = if (requested_sequence == 0) port.receive_sequence else requested_sequence;
    const index = sequence -% port.receive_sequence;
    if (index < port.message_count) {
        const message = &port.messages[(port.message_head + index) % port.messages.len];
        return mach.portPeekReply(sequence, @intCast(24 + message.payload.len), message.id, trailer, message.sender, peek_reply);
    }
    if (port.timer and index == 0) {
        updateMachTimer(port, monotonicTicks());
        if (port.timer_pending) return mach.portPeekReply(sequence, 48, 0, trailer, mach.Sender.kernel, peek_reply);
    }
    return mach.vmReply(id, null, null, 5, reply); // KERN_FAILURE: no matching message.
}

fn wakeMachReceivers(task: *TraceState, group: linux.pid_t, member: u32, processes: *TraceProcesses, words: *[scratch_slots]u32) void {
    for (task.event_sources.items) |source| {
        if (source.filter == EventSource.mach_filter and portMatches(task, @intCast(source.ident), member))
            _ = triggerEventSource(source.descriptor);
    }
    var threads = processes.iterator();
    while (threads.next()) |entry| {
        const thread = entry.value_ptr;
        const receive = thread.timer_wait orelse continue;
        if ((thread.thread_group orelse entry.key_ptr.*) != group or !portMatches(task, receive.name, member)) continue;
        const word = &words[receive.slot];
        @atomicStore(u32, word, 1, .release);
        _ = linux.futex_3arg(word, .{ .cmd = .WAKE, .private = false }, 1);
    }
}

fn sameEndpoint(a: mach.Endpoint, b: mach.Endpoint) bool {
    return a.task == b.task and a.name == b.name;
}

fn guestMachPortAttributes(pid: linux.pid_t, group: linux.pid_t, task: *TraceState, processes: *TraceProcesses, args: [6]usize) isize {
    if (args[0] != mach.task_port) return mach.invalid_destination;
    const name: u32 = @truncate(args[1]);
    const port = task.local_ports.getPtr(name) orelse return 15; // KERN_INVALID_NAME
    if (port.kind != .receive or port.semaphore_count != null) return 17; // KERN_INVALID_RIGHT
    var available: u32 = undefined;
    if (!readGuest(pid, args[4], std.mem.asBytes(&available))) return mach.invalid_data;
    const count: u32 = switch (args[2]) {
        1 => 1, // MACH_PORT_LIMITS_INFO
        2 => 10, // MACH_PORT_RECEIVE_STATUS
        else => return 4, // KERN_INVALID_ARGUMENT
    };
    if (available < count) return 6; // KERN_RESOURCE_SHORTAGE
    var info: [10]u32 = undefined;
    if (count == 1) {
        info[0] = port.queue_limit;
    } else {
        var sets: u32 = 0;
        for (task.port_memberships.items) |membership| {
            if (membership.port == name) sets += 1;
        }
        const identity = port.receiveIdentity(.{ .task = group, .name = name });
        info = .{
            sets,
            port.receive_sequence,
            port.make_send_count,
            port.queue_limit,
            @intCast(port.message_count),
            0, // Outstanding send-once rights are not counted here.
            @intFromBool(port.refs != 0 or hasMachSendRights(processes, identity)),
            0, // No port-deleted notification.
            @intFromBool(port.no_senders != null),
            (if (port.guard != null) @as(u32, 2) else 0) | (if (port.importance_receiver) @as(u32, 8) else 0),
        };
    }
    if (!writeGuest(pid, args[3], std.mem.sliceAsBytes(info[0..count])) or
        !writeGuest(pid, args[4], std.mem.asBytes(&count))) return mach.invalid_data;
    return 0;
}

fn machReceiveOwner(processes: *TraceProcesses, identity: mach.Endpoint) ?mach.Endpoint {
    if (processes.getPtr(identity.task)) |task| {
        if (task.local_ports.getPtr(identity.name)) |port| {
            if (port.kind == .receive and sameEndpoint(port.receiveIdentity(identity), identity))
                return identity;
        }
    }
    var tasks = processes.iterator();
    while (tasks.next()) |task| {
        var ports = task.value_ptr.local_ports.iterator();
        while (ports.next()) |entry| {
            const port = entry.value_ptr;
            if (port.kind == .receive and port.receive_identity != null and sameEndpoint(port.receive_identity.?, identity))
                return .{ .task = task.key_ptr.*, .name = entry.key_ptr.* };
        }
    }
    return null;
}

fn machReceiveInTransit(processes: *TraceProcesses, identity: mach.Endpoint) ?*mach.LocalPort {
    var tasks = processes.valueIterator();
    while (tasks.next()) |task| {
        var ports = task.local_ports.valueIterator();
        while (ports.next()) |port| {
            for (0..port.message_count) |offset| {
                const message = &port.messages[(port.message_head + offset) % port.messages.len];
                for (message.descriptors orelse continue) |right| {
                    if (right == .receive) {
                        const moved = right.receive.?;
                        if (sameEndpoint(moved.receive_identity.?, identity)) return moved;
                    }
                }
            }
        }
    }
    return null;
}

test "Mach send routing resolves the current owner of a receive identity" {
    const allocator = std.testing.allocator;
    var processes: TraceProcesses = .empty;
    defer processes.deinit(allocator);
    const cwd = try WorkingDirectory.init("/");
    try processes.put(allocator, 10, .{ .working_directory = cwd });
    try processes.put(allocator, 20, .{ .working_directory = cwd });
    const old = processes.getPtr(10).?;
    const current = processes.getPtr(20).?;
    defer old.local_ports.deinit(allocator);
    defer current.local_ports.deinit(allocator);
    const identity: mach.Endpoint = .{ .task = 10, .name = 30 };
    const new_owner: mach.Endpoint = .{ .task = 20, .name = 40 };
    try old.local_ports.put(allocator, 30, .{});
    try std.testing.expectEqual(identity, machReceiveOwner(&processes, identity).?);
    old.local_ports.getPtr(30).?.* = .{ .kind = .send, .refs = 1, .target = identity };
    try current.local_ports.put(allocator, 40, .{ .receive_identity = identity });
    try std.testing.expectEqual(new_owner, machReceiveOwner(&processes, identity).?);
    try std.testing.expect(machReceiveOwner(&processes, new_owner) == null);
    _ = current.local_ports.remove(40);
    try std.testing.expect(machReceiveOwner(&processes, identity) == null);
}

fn hasMachSendRights(processes: *TraceProcesses, endpoint: mach.Endpoint) bool {
    var tasks = processes.valueIterator();
    while (tasks.next()) |task| {
        if (task.bootstrap_port == .endpoint and sameEndpoint(task.bootstrap_port.endpoint, endpoint))
            return true;
        for (task.registered_ports) |registered| {
            if (registered == .endpoint and sameEndpoint(registered.endpoint, endpoint)) return true;
        }
        var ports = task.local_ports.valueIterator();
        while (ports.next()) |port| {
            if (port.kind == .send and port.refs != 0) {
                if (port.target) |target| {
                    if (sameEndpoint(target, endpoint)) return true;
                }
            }
            for (0..port.message_count) |offset| {
                const message = &port.messages[(port.message_head + offset) % port.messages.len];
                if (message.reply_disposition == 17 and sameEndpoint(message.reply_target.?, endpoint)) return true;
                if (message.out_of_line) |regions| for (regions) |region| {
                    for (region.send_rights orelse continue) |right| {
                        if (right != null and sameEndpoint(right.?, endpoint)) return true;
                    }
                };
                if (message.descriptors) |descriptors| {
                    for (descriptors) |right| {
                        if (right == .port and !right.port.send_once and sameEndpoint(right.port.endpoint, endpoint)) return true;
                    }
                }
            }
        }
    }
    return false;
}

fn queuePortDestroyed(processes: *TraceProcesses, words: *[scratch_slots]u32, task: *TraceState, group: linux.pid_t, name: u32, port: *mach.LocalPort, target: mach.Endpoint) enum { queued, dropped, retry } {
    const owner = machReceiveOwner(processes, target) orelse return .dropped;
    const destination_task = processes.getPtr(owner.task).?;
    const destination = destination_task.local_ports.getPtr(owner.name).?;
    if (destination == port) return .dropped;
    if (destination.message_count == mach.port_queue_limit_kernel) return .retry;
    const allocator = std.heap.page_allocator;
    destination.reserveMessage(allocator) catch return .retry;
    const payload = allocator.alloc(u8, 4 + mach.LocalMessage.port_descriptor_size) catch return .retry;
    const descriptors = allocator.alloc(mach.LocalMessage.PortDescriptor, 1) catch {
        allocator.free(payload);
        return .retry;
    };
    const moved = allocator.create(mach.LocalPort) catch {
        allocator.free(descriptors);
        allocator.free(payload);
        return .retry;
    };
    @memset(payload, 0);
    std.mem.writeInt(u32, payload[0..4], 1, .little);
    payload[14] = 16; // MOVE_RECEIVE.
    const identity = port.receiveIdentity(.{ .task = group, .name = name });
    moved.* = port.*;
    moved.receive_identity = identity;
    moved.refs = 0;
    moved.guard = null;
    moved.dead_name_notify = null;
    moved.port_destroyed_notify = null;
    moved.send_possible = .none;
    descriptors[0] = .{ .receive = moved };
    destination.messages[(destination.message_head + destination.message_count) % destination.messages.len] = .{
        .id = mach.port_destroyed_notification,
        .sender = mach.Sender.kernel,
        .reply_target = null,
        .reply_disposition = 0,
        .received_disposition = 18,
        .payload = payload,
        .descriptors = descriptors,
    };
    destination.message_count += 1;
    const refs = port.refs;
    port.* = .{ .kind = .send, .refs = refs, .target = identity, .dead_name_notify = port.dead_name_notify, .send_possible = port.send_possible };
    // The old name has lost its receive right even though the port survives.
    wakeMachReceivers(task, group, name, processes, words);
    removePortMemberships(task, name);
    if (refs == 0) removeLocalPort(task, name);
    wakeMachReceivers(destination_task, owner.task, owner.name, processes, words);
    return .queued;
}

fn queuePortNotification(processes: *TraceProcesses, words: *[scratch_slots]u32, target: mach.Endpoint, id: u32, value: ?u32) enum { queued, dropped, retry } {
    const owner = machReceiveOwner(processes, target);
    const receiver_task = if (owner) |receiver| processes.getPtr(receiver.task).? else null;
    const port = if (owner) |receiver|
        receiver_task.?.local_ports.getPtr(receiver.name).?
    else
        machReceiveInTransit(processes, target) orelse return .dropped;
    if (port.message_count == mach.port_queue_limit_kernel) {
        if (receiver_task) |receiver| receiver.notification_queue_full = true;
        return .retry;
    }
    const allocator = std.heap.page_allocator;
    port.reserveMessage(allocator) catch return .retry;
    const payload = allocator.alloc(u8, if (value != null) 12 else 0) catch return .retry;
    if (value) |body| {
        @memset(payload, 0);
        payload[4] = 1; // NDR little-endian integer representation.
        std.mem.writeInt(u32, payload[8..12], body, .little);
    }
    port.messages[(port.message_head + port.message_count) % port.messages.len] = .{
        .id = id,
        .sender = mach.Sender.kernel,
        .reply_target = null,
        .reply_disposition = 0,
        .received_disposition = 18,
        .payload = payload,
    };
    port.message_count += 1;
    if (owner) |receiver|
        wakeMachReceivers(receiver_task.?, receiver.task, receiver.name, processes, words);
    return .queued;
}

fn deliverPortNotifications(processes: *TraceProcesses, words: *[scratch_slots]u32) void {
    var receivers = processes.valueIterator();
    while (receivers.next()) |receiver| receiver.notification_queue_full = false;
    var senders = processes.valueIterator();
    while (senders.next()) |sender| {
        const waiting = sender.mach_send_wait orelse continue;
        if (machReceiveOwner(processes, waiting.destination)) |owner| {
            const receiver = processes.getPtr(owner.task).?;
            const destination = receiver.local_ports.getPtr(owner.name).?;
            const limit = if (waiting.bypass_limit) mach.port_queue_limit_kernel else destination.queue_limit;
            if (destination.message_count >= limit) {
                receiver.notification_queue_full = true;
                continue;
            }
        }
        const word = &words[waiting.slot];
        @atomicStore(u32, word, 1, .release);
        _ = linux.futex_4arg(word, .{ .cmd = .WAKE, .private = false }, 1, null);
    }
    var tasks = processes.iterator();
    while (tasks.next()) |task_entry| {
        const task = task_entry.value_ptr;
        if (!task.has_port_notification_watch) continue;
        task.has_port_notification_watch = false;
        var ports = task.local_ports.iterator();
        while (ports.next()) |entry| {
            const port = entry.value_ptr;
            if (port.dead_name_notify) |target| {
                task.has_port_notification_watch = true;
                if (port.kind == .send and port.target != null and
                    machReceiveOwner(processes, port.target.?) == null and machReceiveInTransit(processes, port.target.?) == null)
                {
                    port.kind = .dead;
                    port.target = null;
                }
                if (port.kind == .dead) switch (queuePortNotification(processes, words, target, mach.dead_name_notification, entry.key_ptr.*)) {
                    .queued => {
                        port.refs +|= 1;
                        port.dead_name_notify = null;
                    },
                    .dropped => port.dead_name_notify = null,
                    .retry => {},
                };
                if (port.send_possible == .armed and port.kind != .dead) {
                    const owner: mach.Endpoint = .{ .task = task_entry.key_ptr.*, .name = entry.key_ptr.* };
                    const watched = port.target orelse port.receiveIdentity(owner);
                    const receiver = if (machReceiveOwner(processes, watched)) |destination|
                        processes.getPtr(destination.task).?.local_ports.getPtr(destination.name)
                    else
                        machReceiveInTransit(processes, watched);
                    if (receiver) |queue| {
                        if (queue.message_count >= queue.queue_limit) {
                            if (machReceiveOwner(processes, watched)) |destination|
                                processes.getPtr(destination.task).?.notification_queue_full = true;
                        }
                        if (queue.message_count < queue.queue_limit and
                            queuePortNotification(processes, words, target, mach.send_possible_notification, entry.key_ptr.*) != .retry)
                        {
                            port.dead_name_notify = null;
                            port.send_possible = .none;
                        }
                    }
                }
            }
            const notification = port.no_senders orelse continue;
            if (port.kind != .receive) continue;
            task.has_port_notification_watch = true;
            if (port.make_send_count < notification.sync or port.refs != 0) continue;
            const endpoint: mach.Endpoint = .{ .task = task_entry.key_ptr.*, .name = entry.key_ptr.* };
            if (hasMachSendRights(processes, port.receiveIdentity(endpoint))) continue;
            if (queuePortNotification(processes, words, notification.destination, mach.no_senders_notification, port.make_send_count) != .retry)
                port.no_senders = null;
        }
    }
}

fn machReceiveMappingArguments(length: usize) [6]usize {
    const flags: linux.MAP = .{ .TYPE = .PRIVATE, .ANONYMOUS = true };
    return .{ 0, length, 3, @as(u32, @bitCast(flags)), std.math.maxInt(usize), 0 };
}

/// Tell mach_msg2_trap from the x86_64 mach_msg_trap. Both have Darwin
/// numbers on x86_64, AArch64 has only mach_msg2_trap.
fn isMachMessage2(regs: Registers) bool {
    return arm or regs.orig_rax == machNumber(47);
}

/// mach_msg2_trap has eight arguments. Darwin x86_64 passes the last two on
/// the user stack, after the return address.
fn machMessageArguments(pid: linux.pid_t, regs: Registers) ?[8]usize {
    if (arm) return regs.x[0..8].*;
    var args: [8]usize = @splat(0);
    args[0..6].* = syscallArguments(regs);
    if (isMachMessage2(regs) and !readGuest(pid, regs.rsp +% @sizeOf(usize), std.mem.sliceAsBytes(args[6..8]))) return null;
    return args;
}

fn beginMachReceive(pid: linux.pid_t, regs: *Registers, state: *TraceState, task_state: *TraceState, scratch_address: usize, host_number: *i32, processes: *TraceProcesses, words: *[scratch_slots]u32, args: [8]usize, receive_size: u32) isize {
    const msg2 = isMachMessage2(regs.*);
    const name: u32 = @truncate(if (msg2) args[5] >> 32 else args[4]);
    const now = monotonicTicks();
    const timeout: u64 = if (msg2) @as(u32, @truncate(args[7])) else @as(u32, @truncate(args[5]));
    const deadline = if (args[1] & 0x100 != 0) now +| (timeout * std.time.ns_per_ms) else std.math.maxInt(u64);
    const trailer = mach.Trail.requested(args[1]) orelse return mach.invalid_data;
    var receive: MachReceive = .{
        .name = name,
        .address = args[0],
        .size = receive_size,
        .deadline = deadline,
        .trailer = trailer,
        .large = args[1] & 4 != 0,
        .large_identity = args[1] & 8 != 0,
    };
    const received = receiveLocalMachMessage(pid, task_state, receive);
    if (received < 0) {
        const length: usize = @intCast(-received);
        state.mach_receive_mapping = .{ .receive = receive, .length = length };
        setArguments(regs, machReceiveMappingArguments(length));
        host_number.* = @backingInt(linux.SYS.mmap);
        return 0;
    }
    if (received != mach.receive_timed_out or deadline == now) return received;
    var used: SlotMask = 0;
    var tasks = processes.valueIterator();
    while (tasks.next()) |thread| {
        if (thread.timer_wait) |waiting| used |= slotBit(waiting.slot);
        if (thread.mach_send_wait) |waiting| used |= slotBit(waiting.slot);
    }
    receive.slot = @ctz(~used);
    if (receive.slot == scratch_slots) return mach.receive_vm_space;
    setArguments(regs, machWaitArguments(pid, task_state, receive, scratch_address, &words[receive.slot]) orelse return mach.invalid_data);
    host_number.* = @backingInt(linux.SYS.futex);
    state.timer_wait = receive;
    return 0;
}

fn bootstrapMessage(pid: linux.pid_t, task_pid: linux.pid_t, task: *TraceState, registry: *BootstrapRegistry, processes: *TraceProcesses, id: u32, address: usize, sent_size: usize, capacity: usize, config_pid: ?linux.pid_t, notify_pid: ?linux.pid_t, host_keychain: bool) isize {
    const allocator = std.heap.page_allocator;
    var input: [188]u8 = undefined;
    var reply: [96]u8 = undefined;
    const expected: usize = switch (id) {
        402 => 168,
        404 => 188,
        else => return mach.invalid_destination,
    };
    if (sent_size != expected or !readGuest(pid, address, input[0..expected])) return mach.invalid_data;
    const flags = std.mem.readInt(u64, input[expected - 8 ..][0..8], .little);
    const privileged_server: u64 = 1 << 3; // BOOTSTRAP_PRIVILEGED_SERVER
    if (flags & ~(if (id == 404) privileged_server else 0) != 0) return mach.invalid_data;
    if (id == 404 and std.mem.readInt(u32, input[160..164], .little) != 0) return mach.invalid_data;
    const end = std.mem.indexOfScalar(u8, input[32..160], 0) orelse return mach.invalid_data;
    if (end == 0) return mach.invalid_data;
    const service = input[32..][0..end];
    const privileged_pid = if (std.mem.eql(u8, service, configd_service))
        config_pid
    else if (std.mem.eql(u8, service, notifyd_service))
        notify_pid
    else
        null;
    if (id == 404 and task.guest_sandbox != null and
        task.guest_sandbox.?.named_mach.denies(service, false, task.guest_sandbox.?.mach_lookup_denied))
    {
        const result = mach.vmReply(id, null, null, 1100, &reply); // BOOTSTRAP_NOT_PRIVILEGED.
        if (result.len > capacity) return mach.receive_too_large;
        return if (writeGuest(pid, address, result)) 0 else mach.invalid_data;
    }
    const existing = registry.get(service);
    const registered = if (existing) |candidate| endpoint: {
        if (machReceiveOwner(processes, candidate) != null) break :endpoint candidate;
        if (registry.fetchRemove(service)) |removed| allocator.free(removed.key);
        break :endpoint null;
    } else null;
    const endpoint = registered orelse if (id == 404 and host_keychain and std.mem.eql(u8, service, secd_service))
        host_keychain_endpoint
    else
        null;
    // Only session-managed daemons may satisfy these privileged lookups.
    const trusted_service = if (endpoint) |owner| privileged_pid == owner.task else false;
    const error_code: u32 = if (id == 402 and privileged_pid != null and task_pid != privileged_pid.?)
        1100
    else if (id == 402 and endpoint != null)
        1101
    else if (id == 404 and endpoint == null)
        1102
    else if (flags & privileged_server != 0 and linux.geteuid() != 0 and !trusted_service)
        1100
    else
        0;
    if (error_code != 0) {
        const result = mach.vmReply(id, null, null, error_code, &reply);
        if (result.len > capacity) return mach.receive_too_large;
        return if (writeGuest(pid, address, result)) 0 else mach.invalid_data;
    }
    if (capacity < (if (id == 402) @as(usize, 72) else 92)) return mach.receive_too_large;
    if (id == 402 and registry.count() >= bootstrap_service_limit) return mach.receive_vm_space;
    const owned_name = if (id == 402) allocator.dupe(u8, service) catch return mach.receive_vm_space else null;
    if (owned_name != null) registry.ensureUnusedCapacity(allocator, 1) catch {
        allocator.free(owned_name.?);
        return mach.receive_vm_space;
    };
    const port = allocateLocalPort(pid, null, if (endpoint) |target| .{ .kind = .send, .refs = 1, .target = target } else .{}, task) orelse {
        if (owned_name) |key| allocator.free(key);
        return mach.receive_vm_space;
    };
    const bytes = mach.bootstrapReply(id, port, if (endpoint) |target| target.task else task_pid, trusted_service, &reply);
    if (!writeGuest(pid, address, bytes)) {
        removeLocalPort(task, port);
        if (owned_name) |key| allocator.free(key);
        return mach.invalid_data;
    }
    if (owned_name) |key| registry.putAssumeCapacity(key, .{ .task = task_pid, .name = port });
    return 0;
}

fn builtinSendRefs(task: *TraceState, processes: *TraceProcesses, group: linux.pid_t, name: u32) ?*u16 {
    if (name == mach.task_port) return &task.task_port_refs;
    if (name == mach.host_port) return &task.host_port_refs;
    if (name == mach.thread_port) return &task.thread_port_refs;
    if (name < thread_port_base or name >= thread_port_limit or task.local_ports.contains(name)) return null;
    var entries = processes.valueIterator();
    while (entries.next()) |thread| {
        if (thread.thread_port_name == name and thread.thread_group == group and thread.exit_status == null)
            return &thread.thread_port_refs;
    }
    return null;
}

fn builtinSendModRefs(refs: *u16, deallocate: bool, args: [6]usize) isize {
    if (refs.* == 0) return 15; // KERN_INVALID_NAME
    if (!deallocate and args[2] != 0) return 17; // KERN_INVALID_RIGHT
    const delta: i32 = if (deallocate) -1 else @bitCast(@as(u32, @truncate(args[3])));
    const maximum = std.math.maxInt(u16);
    const count = @as(i64, refs.*) + delta;
    if (delta < -@as(i32, maximum) or delta > maximum or count < 0) return 18; // KERN_INVALID_VALUE
    if (refs.* != maximum or count == 0) refs.* = @intCast(@min(maximum, count));
    return 0;
}

fn parseMachPortDescriptors(payload: []const u8, offsets: []const usize, task: *const TraceState, pid: linux.pid_t, header_move: ?u32, destination: mach.Endpoint, reply: ?mach.Endpoint, destination_in_transit: bool, output: []mach.LocalMessage.PortDescriptor) ?[]mach.LocalMessage.PortDescriptor {
    const count = offsets.len;
    const size = mach.LocalMessage.port_descriptor_size;
    for (output[0..count], offsets, 0..) |*right, descriptor_offset, index| {
        const descriptor = payload[descriptor_offset..][0..size];
        const name = std.mem.readInt(u32, descriptor[0..4], .little);
        if (name == 0) {
            right.* = .{ .empty = switch (descriptor[10]) {
                16 => 16,
                17, 19, 20 => 17,
                18, 21 => 18,
                else => return null,
            } };
            continue;
        }
        var moves: usize = 1 + @as(usize, @intFromBool(header_move == name));
        if (descriptor[10] == 17) {
            for (0..index) |previous_index| {
                const previous = payload[offsets[previous_index]..][0..size];
                if (previous[10] == 17 and std.mem.readInt(u32, previous[0..4], .little) == name) moves += 1;
            }
        }
        if (name == mach.task_port) {
            if ((descriptor[10] != 17 and descriptor[10] != 19) or task.task_port_refs == 0 or
                (descriptor[10] == 17 and moves > task.task_port_refs)) return null;
            right.* = .{ .task = .{ .task = pid, .name = task.task_generation } };
            continue;
        }
        if (name >= mach.memory_port_base and name < mach.memory_port_limit) {
            if (descriptor[10] != 17 and descriptor[10] != 19) return null;
            for (task.memory_entries.items) |entry| {
                if (entry.port != name) continue;
                if (descriptor[10] == 17 and moves > entry.send_refs) return null;
                right.* = .{ .memory = entry.object };
                break;
            } else return null;
            continue;
        }
        const port = task.local_ports.getPtr(name) orelse return null;
        if (port.timer) return null;
        if (port.kind == .task) {
            if ((descriptor[10] != 17 and descriptor[10] != 19) or port.refs == 0 or
                (descriptor[10] == 17 and moves > port.refs)) return null;
            right.* = .{ .task = port.target.? };
            continue;
        }
        switch (descriptor[10]) {
            16 => { // MOVE_RECEIVE
                const identity = port.receiveIdentity(.{ .task = pid, .name = name });
                if (destination_in_transit or port.kind != .receive or port.semaphore_count != null or
                    port.guard != null or sameEndpoint(identity, destination) or
                    (reply != null and sameEndpoint(identity, reply.?))) return null;
                for (0..count) |other_index| {
                    if (other_index == index) continue;
                    const other = payload[offsets[other_index]..][0..size];
                    if (std.mem.readInt(u32, other[0..4], .little) == name) return null;
                }
                // Keep transfer messages out of an in-transit queue so
                // ownership stays acyclic and a dropped message can free it.
                for (0..port.message_count) |offset| {
                    const queued = &port.messages[(port.message_head + offset) % port.messages.len];
                    for (queued.descriptors orelse continue) |other| {
                        if (other == .receive) return null;
                    }
                }
                right.* = .{ .receive = null };
                continue;
            },
            17, 19 => {
                if ((port.kind != .receive and port.kind != .send) or port.refs == 0) return null;
                if (descriptor[10] == 17) {
                    if (port.semaphore_count != null) return null;
                    if (moves > port.refs) return null;
                }
            },
            18 => { // MOVE_SEND_ONCE
                if (port.kind != .send_once or port.target == null or header_move == name) return null;
                for (0..index) |previous_index| {
                    const previous = payload[offsets[previous_index]..][0..size];
                    if (previous[10] == 18 and std.mem.readInt(u32, previous[0..4], .little) == name) return null;
                }
            },
            20, 21 => if (port.kind != .receive or port.semaphore_count != null) return null,
            else => return null,
        }
        right.* = .{ .port = .{
            .endpoint = port.target orelse port.receiveIdentity(.{ .task = pid, .name = name }),
            .send_once = descriptor[10] == 18 or descriptor[10] == 21,
        } };
    }
    return output[0..count];
}

fn mapFramebuffer(pid: linux.pid_t, task_pid: linux.pid_t, regs: *Registers, state: *TraceState, processes: *TraceProcesses, host_number: *i32, display: Framebuffer.Session, connection: u32, message: usize, sent: usize, capacity: usize) isize {
    var map_request: [72]u8 = undefined;
    if (sent != map_request.len or !readGuest(pid, message, &map_request) or
        map_request[3] & 0x80 == 0 or std.mem.readInt(u32, map_request[24..28], .little) != 1 or
        std.mem.readInt(u32, map_request[28..32], .little) != mach.task_port or
        std.mem.readInt(u32, map_request[48..52], .little) != 110 or
        std.mem.readInt(u32, map_request[68..72], .little) != 1) return mach.invalid_data;
    if (capacity < 60) return mach.receive_too_large;

    const size = display.geometry.byteLength();
    const backing = blk: {
        var tasks = processes.iterator();
        while (tasks.next()) |item| {
            const sibling = item.value_ptr;
            if ((sibling.thread_group orelse item.key_ptr.*) == task_pid and (sibling.forking or sibling.spawn != null))
                break :blk null;
        }
        const duplicate = linux.fcntl(display.fd, linux.F.DUPFD_CLOEXEC, 0);
        if (linux.errno(duplicate) != .SUCCESS) break :blk null;
        const rendezvous = memory_backing.Rendezvous.init() catch {
            _ = linux.close(@intCast(duplicate));
            break :blk null;
        };
        break :blk MachBackingMap{ .rendezvous = rendezvous, .backing = @intCast(duplicate), .offset = 0 };
    };
    state.backing_map = backing orelse {
        var reply: [96]u8 = undefined;
        const bytes = mach.framebufferMapReply(null, 0, &reply);
        return if (writeGuest(pid, message, bytes)) 0 else mach.invalid_data;
    };
    state.memory_call = .{
        .message = message,
        .size = size,
        .protection = 3,
        .maximum = 3,
        .inherit_on_fork = false,
        .framebuffer_connection = connection,
    };
    setArguments(regs, .{ linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0, 0, 0, 0 });
    host_number.* = @backingInt(linux.SYS.socket);
    return 0;
}

fn unmapFramebuffer(pid: linux.pid_t, regs: *Registers, state: *TraceState, task: *const TraceState, host_number: *i32, geometry: Framebuffer.Geometry, connection: u32, message: usize, sent: usize, capacity: usize) isize {
    var unmap_request: [60]u8 = undefined;
    if (sent != unmap_request.len or !readGuest(pid, message, &unmap_request) or
        unmap_request[3] & 0x80 == 0 or std.mem.readInt(u32, unmap_request[24..28], .little) != 1 or
        std.mem.readInt(u32, unmap_request[28..32], .little) != mach.task_port or
        std.mem.readInt(u32, unmap_request[48..52], .little) != 110) return mach.invalid_data;
    if (capacity < 44) return mach.receive_too_large;
    const address = std.mem.readInt(u64, unmap_request[52..60], .little);
    const size = geometry.byteLength();
    const end = MachMapping.endOf(address, size);
    for (task.mach_mappings.items) |mapping| {
        if (mapping.framebuffer_connection != connection or mapping.start != address or mapping.end != end) continue;
        state.removed_mapping = .{ .start = address, .end = end };
        state.framebuffer_unmap_message = message;
        setArguments(regs, .{ address, size, 0, 0, 0, 0 });
        host_number.* = @backingInt(linux.SYS.munmap);
        return 0;
    }
    var reply: [96]u8 = undefined;
    const bytes = mach.vmReply(2864, null, null, 1, &reply);
    return if (writeGuest(pid, message, bytes)) 0 else mach.invalid_data;
}

const MachDescriptorLayout = struct { ports: []const usize, regions: []const usize };

fn parseMachDescriptorLayout(payload: []const u8, port_offsets: *[mach.LocalMessage.max_port_descriptors]usize, region_offsets: *[mach.LocalMessage.max_port_descriptors]usize) ?MachDescriptorLayout {
    if (payload.len < 4) return null;
    const count = std.mem.readInt(u32, payload[0..4], .little);
    if (count > mach.LocalMessage.max_port_descriptors) return null;
    var offset: usize = 4;
    var port_count: usize = 0;
    var region_count: usize = 0;
    for (0..count) |_| {
        if (payload.len - offset < 12) return null;
        switch (payload[offset + 11]) {
            0 => {
                port_offsets[port_count] = offset;
                port_count += 1;
                offset += 12;
            },
            1, 2, 3 => { // OOL memory, OOL ports, OOL volatile memory.
                if (payload.len - offset < 16) return null;
                region_offsets[region_count] = offset;
                region_count += 1;
                offset += 16;
            },
            else => return null,
        }
    }
    return .{ .ports = port_offsets[0..port_count], .regions = region_offsets[0..region_count] };
}

const MachSendSpace = struct { task: *const TraceState, group: linux.pid_t };

fn copyMachOutOfLine(pid: linux.pid_t, allocator: std.mem.Allocator, payload: []u8, offsets: []const usize, queued_bytes: usize, sender_unmap: ?*@FieldType(TraceState, "removed_mapping"), space: ?MachSendSpace) ![]mach.LocalMessage.OutOfLine {
    var regions: [mach.LocalMessage.max_port_descriptors]mach.LocalMessage.OutOfLine = undefined;
    var used: usize = 0;
    errdefer for (regions[0..used]) |region| region.deinit(allocator);
    var copied: usize = 0;
    for (offsets) |offset| {
        const descriptor = payload[offset..][0..16];
        const port_array = descriptor[11] == 2;
        const count = std.mem.readInt(u32, descriptor[12..16], .little);
        const size = if (port_array) @as(usize, count) * @sizeOf(u32) else count;
        if (descriptor[8] > 1 or descriptor[9] > 1) return error.InvalidDescriptor;
        if (size > mach.port_out_of_line_capacity - copied) return error.InvalidDescriptor;
        copied += size;
        if (copied > mach.port_out_of_line_capacity - queued_bytes) return error.QueueFull;
        const source = std.mem.readInt(u64, descriptor[0..8], .little);
        if (descriptor[8] == 1 and size != 0) {
            const unmap = sender_unmap orelse return error.InvalidDescriptor;
            if (unmap.* != null) return error.InvalidDescriptor;
            const page = std.heap.pageSize();
            const start = std.mem.alignBackward(usize, source, page);
            const end = std.math.add(usize, source, size) catch return error.InvalidDescriptor;
            const rounded_end = std.mem.alignBackward(usize, std.math.add(usize, end, page - 1) catch return error.InvalidDescriptor, page);
            unmap.* = .{ .start = start, .end = rounded_end };
        }
        @memset(descriptor[0..8], 0);
        if (size == 0) continue;
        const bytes = try allocator.alloc(u8, size);
        regions[used] = .{ .bytes = bytes, .descriptor_offset = offset };
        used += 1;
        if (!readGuest(pid, source, bytes)) return error.InvalidDescriptor;
        if (port_array) {
            const sender = space orelse return error.InvalidDescriptor;
            const make_send = descriptor[10] == 20;
            if (!make_send and descriptor[10] != 19) return error.InvalidDescriptor;
            const rights = try allocator.alloc(?mach.Endpoint, count);
            regions[used - 1].send_rights = rights;
            regions[used - 1].make_send = make_send;
            for (rights, 0..) |*right, index| {
                const name = std.mem.readInt(u32, bytes[index * 4 ..][0..4], .little);
                if (name == 0 or name == std.math.maxInt(u32)) {
                    right.* = null;
                    continue;
                }
                const port = sender.task.local_ports.getPtr(name) orelse return error.InvalidDescriptor;
                if (port.timer or port.semaphore_count != null or
                    (port.kind != .receive and (make_send or port.kind != .send)) or
                    (!make_send and port.refs == 0)) return error.InvalidDescriptor;
                right.* = port.target orelse port.receiveIdentity(.{ .task = sender.group, .name = name });
            }
            descriptor[10] = 17; // Copyout produces send rights.
        }
    }
    return allocator.dupe(mach.LocalMessage.OutOfLine, regions[0..used]);
}

fn logMachMapShortage(log: *sysctl.KernelMessages, pid: linux.pid_t, reason: []const u8) void {
    var buffer: [128]u8 = undefined;
    const line = std.fmt.bufPrint(&buffer, "Mach: pid {d} vm_map failed ({s})\n", .{ pid, reason }) catch return;
    log.append(line);
}

const KeychainJob = struct {
    const Result = struct {
        message: ?mach.LocalMessage = null,
        failure: ?anyerror = null,
    };

    ready: std.atomic.Value(bool) = .init(false),
    future: ?std.Io.Future(Result) = null,
    recipient: mach.Endpoint = undefined,
    identity: mach.Endpoint = undefined,
    generation: u32 = 0,

    fn work(ready: *std.atomic.Value(bool), host: SecretService.Host, call: KeychainCall, regions: []mach.LocalMessage.OutOfLine, executable: [32]u8) Result {
        defer ready.store(true, .release);
        const allocator = std.heap.page_allocator;
        defer freeRequest(regions);
        var backend = host.connectInteractive(allocator) catch |err| return .{
            .message = call.encodeReply(allocator, @import("keychain_message.zig").backendFailure(err)) catch null,
            .failure = err,
        };
        defer backend.deinit();
        const application = std.fmt.bytesToHex(executable, .lower);
        const message = call.handle(allocator, &backend, &host.guest_scope, &application) catch |err| return .{
            .message = call.encodeReply(allocator, @import("keychain_message.zig").backendFailure(err)) catch null,
            .failure = err,
        };
        return .{ .message = message };
    }

    fn freeRequest(regions: []mach.LocalMessage.OutOfLine) void {
        const allocator = std.heap.page_allocator;
        for (regions) |region| {
            std.crypto.secureZero(u8, region.bytes);
            allocator.free(region.bytes);
        }
        allocator.free(regions);
    }

    fn cancel(self: *KeychainJob, io: std.Io) void {
        if (self.future) |*future| {
            const result = future.cancel(io);
            if (result.message) |message| message.deinit(std.heap.page_allocator);
        }
    }

    fn deliver(self: *KeychainJob, io: std.Io, processes: *TraceProcesses, words: *[scratch_slots]u32, log: *sysctl.KernelMessages) void {
        const future = if (self.future) |*future| future else return;
        if (!self.ready.load(.acquire)) return;
        const result = future.await(io);
        self.future = null;
        if (result.failure) |err| switch (err) {
            error.DuplicateKeychainItem => {},
            else => log.print("Keychain: host request failed ({s})\n", .{@errorName(err)}),
        };
        const reply = result.message orelse return;
        var delivered = false;
        defer if (!delivered) reply.deinit(std.heap.page_allocator);
        const task = processes.getPtr(self.recipient.task) orelse return;
        if (task.task_generation != self.generation) return;
        const port = task.local_ports.getPtr(self.recipient.name) orelse return;
        const identity = port.receiveIdentity(self.recipient);
        if (port.kind != .receive or identity.task != self.identity.task or identity.name != self.identity.name or
            port.message_count == mach.port_queue_limit_kernel) return;
        const bytes = reply.out_of_line.?[0].bytes.len;
        if (bytes > mach.port_out_of_line_capacity - port.out_of_line_bytes) return;
        port.reserveMessage(std.heap.page_allocator) catch return;
        port.messages[(port.message_head + port.message_count) % port.messages.len] = reply;
        port.message_count += 1;
        port.out_of_line_bytes += bytes;
        delivered = true;
        wakeMachReceivers(task, self.recipient.task, self.recipient.name, processes, words);
    }
};

fn queueHostKeychainReply(pid: linux.pid_t, address: usize, sent_size: usize, id: u32, bits: u32, reply_identity: ?mach.Endpoint, reply_name: u32, task_pid: linux.pid_t, task: *TraceState, host: SecretService.Host, job: *KeychainJob, kernel_log: *sysctl.KernelMessages) ?isize {
    const executable = task.executable_identity orelse return null;
    const target = reply_identity orelse return null;
    const port = task.local_ports.getPtr(reply_name) orelse return null;
    var payload: [56]u8 = undefined;
    if (id != 0 or bits & mach.LocalMessage.complex_bit == 0 or sent_size != 24 + payload.len or
        !readGuest(pid, address + 24, &payload)) return null;
    const count = std.mem.readInt(u32, payload[16..20], .little);
    if (count == 0 or count > 64 * 1024 or payload[15] != 1 or payload[31] != 2)
        return null;
    const allocator = std.heap.page_allocator;
    const regions = copyMachOutOfLine(pid, allocator, &payload, &.{ 4, 20 }, 0, null, null) catch return null;
    var submitted = false;
    defer if (!submitted) KeychainJob.freeRequest(regions);
    const call = KeychainCall.decode(.{
        .id = id,
        .payload = &payload,
        .out_of_line = regions,
        .reply_target = target,
        .reply_disposition = 0,
        .received_disposition = 17,
    }) catch return null;
    _ = call.request.genericPassword() catch |err| {
        const persistent = ((call.request.query.find("r_PersistentRef") catch null) != null or
            (call.request.query.find("v_PersistentRef") catch null) != null);
        kernel_log.print("Keychain: pid {d} {s} not handled by host bridge ({s}{s})\n", .{
            task_pid, @tagName(call.request.operation), @errorName(err), if (persistent) ", persistent reference" else "",
        });
        return null;
    };
    if (task.guest_sandbox) |policy| {
        if (policy.named_mach.denies(secd_service, false, policy.mach_lookup_denied))
            return mach.invalid_destination;
    }
    if (job.future != null or port.message_count >= port.queue_limit) return 0x10000004; // MACH_SEND_TIMED_OUT
    job.recipient = .{ .task = task_pid, .name = reply_name };
    job.identity = target;
    job.generation = task.task_generation;
    job.ready.store(false, .monotonic);
    job.future = host.io.concurrent(KeychainJob.work, .{ &job.ready, host, call, regions, executable }) catch return mach.receive_vm_space;
    submitted = true;
    return 0;
}

fn auditPidVersion(task: *const TraceState) u32 {
    return if (task.audit_pid_version != 0) task.audit_pid_version else task.task_generation;
}

fn guestTaskInfo(pid: linux.pid_t, task: *const TraceState, message: *const [40]u8, reply: *[96]u8) ?[]const u8 {
    if (std.mem.readInt(u32, message[32..36], .little) == 15) { // TASK_AUDIT_TOKEN
        if (std.mem.readInt(u32, message[36..40], .little) < 8)
            return mach.vmReply(3405, null, null, 4, reply);
        var token = guest_process.auditToken(pid, auditPidVersion(task)) orelse return null;
        if (task.namespace_pid) |guest_pid| token[5] = @intCast(guest_pid);
        if (task.guest_init) @memset(token[1..5], 0);
        return mach.taskAuditTokenReply(token, reply);
    }
    const usage = guest_process.taskUsage(pid) orelse return null;
    return mach.taskInfoReply(message, usage, reply);
}

fn guestMachMessage(pid: linux.pid_t, regs: *Registers, session: linux.pid_t, root_fd: linux.fd_t, state: *TraceState, task_state: *TraceState, topology: cpu.Topology, scratch_address: usize, host_number: *i32, processes: *TraceProcesses, wake_words: *[scratch_slots]u32, bootstrap: *BootstrapRegistry, framebuffer_session: ?Framebuffer.Session, gpu_devices: []const filesystem.RenderDevice, config_pid: ?linux.pid_t, notify_pid: ?linux.pid_t, kernel_log: *sysctl.KernelMessages, keychain_host: ?SecretService.Host, keychain_job: *KeychainJob) isize {
    const retry_deadline = state.mach_send_deadline;
    state.mach_send_deadline = null;
    const msg2 = isMachMessage2(regs.*);
    const args = machMessageArguments(pid, regs.*) orelse return mach.invalid_data;
    const address = args[0];
    const options = args[1];
    const receive_size: u32 = if (msg2) @truncate(args[6]) else @truncate(args[3]);
    if (options & 3 == 2)
        return beginMachReceive(pid, regs, state, task_state, scratch_address, host_number, processes, wake_words, args, receive_size);
    if (options & 3 == 0) return mach.invalid_destination;
    var request_bytes: [40]u8 = undefined;
    if (!msg2 and (args[2] < 24 or !readGuest(pid, address, request_bytes[0..24]))) return mach.invalid_data;
    const sent_size = if (msg2) args[2] >> 32 else args[2];
    const destination: u32 = if (msg2) @truncate(args[3]) else std.mem.readInt(u32, request_bytes[8..12], .little);
    if (destination == mach.host_port and task_state.host_port_refs == 0) return mach.invalid_destination;
    const message_id = if (msg2) args[4] >> 32 else std.mem.readInt(u32, request_bytes[20..24], .little);
    const task_pid = state.thread_group orelse pid;
    if (destination == mach.bootstrap_port and options & 3 == 3)
        return bootstrapMessage(pid, task_pid, task_state, bootstrap, processes, @truncate(message_id), address, sent_size, receive_size, config_pid, notify_pid, keychain_host != null);
    if (options & 3 == 3 and message_id <= std.math.maxInt(u32)) {
        const id: u32 = @intCast(message_id);
        if (framebuffer_session) |display| {
            if (task_state.local_ports.get(destination)) |port| {
                if (port.kind == .framebuffer_connection) switch (id) {
                    2863 => return mapFramebuffer(pid, task_pid, regs, state, processes, host_number, display, destination, address, sent_size, receive_size),
                    2864 => return unmapFramebuffer(pid, regs, state, task_state, host_number, display.geometry, destination, address, sent_size, receive_size),
                    else => {},
                };
            }
        }
        if (ioKitRegistry(pid, root_fd, state, task_state, framebuffer_session, gpu_devices, destination, id, address, sent_size, receive_size, kernel_log)) |result| return result;
        if (id == 3405) { // task_info: a task name permits metadata queries.
            if (task_state.local_ports.getPtr(destination)) |right| {
                if (right.kind == .task) {
                    const identity = right.target orelse return mach.invalid_destination;
                    const owner = processes.getPtr(identity.task) orelse return mach.invalid_destination;
                    if (right.refs == 0 or owner.task_generation != identity.name or owner.exit_status != null)
                        return mach.invalid_destination;
                    var info_request: [40]u8 = undefined;
                    if (sent_size != info_request.len or !readGuest(pid, address, &info_request) or info_request[3] & 0x80 != 0)
                        return mach.invalid_data;
                    var reply: [96]u8 = undefined;
                    const bytes = guestTaskInfo(identity.task, owner, &info_request, &reply) orelse return mach.invalid_destination;
                    if (bytes.len > receive_size) return mach.receive_too_large;
                    return if (writeGuest(pid, address, bytes)) 0 else mach.invalid_data;
                }
            }
        }
    }
    if (task_state.clock_port == destination) {
        if (message_id != 1000 or options & 3 != 3) return mach.invalid_destination;
        if (sent_size != 24) return mach.invalid_data;
        var reply: [96]u8 = undefined;
        const bytes = mach.clockTimeReply(&reply) orelse return mach.invalid_data;
        if (bytes.len > receive_size) return mach.receive_too_large;
        return if (writeGuest(pid, address, bytes)) 0 else mach.invalid_data;
    }
    if (options & 3 == 1 or task_state.local_ports.contains(destination)) {
        if (sent_size < 24 or sent_size > 24 + mach.LocalMessage.payload_capacity) return mach.invalid_data;
        const bits: u32 = if (msg2) @truncate(args[2]) else std.mem.readInt(u32, request_bytes[0..4], .little);
        const destination_right = task_state.local_ports.getPtr(destination) orelse return mach.invalid_destination;
        const disposition = bits & 0xff;
        const move_send = disposition == 17; // MOVE_SEND
        const once = disposition == 18; // MOVE_SEND_ONCE
        const make_send = disposition == 20;
        const make_once = disposition == 21;
        if (!move_send and !once and disposition != 19 and !make_send and !make_once) return mach.invalid_data; // COPY_SEND
        if (bits & ~@as(u32, 0xffff | mach.LocalMessage.complex_bit) != 0) return mach.invalid_data;
        const local = (bits >> 8) & 0xff;
        const reply_disposition: u32 = switch (local) {
            0 => 0,
            20 => 17, // MAKE_SEND becomes PORT_SEND
            21 => 18, // MAKE_SEND_ONCE becomes PORT_SEND_ONCE
            else => return mach.invalid_data,
        };
        const reply_target: u32 = if (local == 0) 0 else if (msg2) @truncate(args[3] >> 32) else std.mem.readInt(u32, request_bytes[12..16], .little);
        const reply_identity = if (local != 0) blk: {
            const response_port = task_state.local_ports.getPtr(reply_target) orelse return mach.invalid_data;
            if (response_port.kind != .receive or response_port.semaphore_count != null) return mach.invalid_data;
            break :blk response_port.receiveIdentity(.{ .task = task_pid, .name = reply_target });
        } else null;
        if (once and destination_right.kind != .send_once) return mach.invalid_destination;
        if (make_send or make_once) {
            if (destination_right.kind != .receive) return mach.invalid_destination;
        } else if (!once and (destination_right.kind != .receive and destination_right.kind != .send or destination_right.refs == 0))
            return mach.invalid_destination;
        const identity = destination_right.target orelse destination_right.receiveIdentity(.{ .task = task_pid, .name = destination });
        if (keychain_host) |host| {
            const builtin_keychain = std.meta.eql(identity, host_keychain_endpoint);
            const registered_keychain = if (bootstrap.get(secd_service)) |service| std.meta.eql(identity, service) else false;
            if ((builtin_keychain or registered_keychain) and disposition == 19 and message_id == 0) {
                if (queueHostKeychainReply(pid, address, sent_size, 0, bits, reply_identity, reply_target, task_pid, task_state, host, keychain_job, kernel_log)) |result| {
                    if (result != 0 or options & 3 == 1) return result;
                    return beginMachReceive(pid, regs, state, task_state, scratch_address, host_number, processes, wake_words, args, receive_size);
                }
            }
            if (builtin_keychain) return mach.invalid_destination;
        }
        const endpoint = machReceiveOwner(processes, identity);
        const port = if (endpoint) |owner|
            processes.getPtr(owner.task).?.local_ports.getPtr(owner.name).?
        else
            machReceiveInTransit(processes, identity) orelse return mach.invalid_destination;
        if (port.kind != .receive or port.semaphore_count != null) return mach.invalid_destination;
        if (port.message_count >= port.queue_limit and options & 0x80 != 0 and destination_right.send_possible == .registered) {
            destination_right.send_possible = .armed;
            if (endpoint) |owner| processes.getPtr(owner.task).?.notification_queue_full = true;
        }
        const bypass_limit = once or make_once;
        const limit = if (bypass_limit) mach.port_queue_limit_kernel else port.queue_limit;
        if (port.message_count >= limit) {
            const timeout: u32 = @truncate(if (msg2) args[7] else args[5]);
            const now = monotonicTicks();
            const deadline = retry_deadline orelse if (options & 0x10 != 0)
                now +| (@as(u64, timeout) * std.time.ns_per_ms)
            else
                std.math.maxInt(u64);
            if (now >= deadline) return 0x10000004; // MACH_SEND_TIMED_OUT.
            const owner = endpoint orelse return 0x1000000d; // MACH_SEND_NO_BUFFER.
            var used: SlotMask = 0;
            var threads = processes.valueIterator();
            while (threads.next()) |thread| {
                if (thread.timer_wait) |waiter| used |= slotBit(waiter.slot);
                if (thread.mach_send_wait) |waiter| used |= slotBit(waiter.slot);
            }
            const slot = @ctz(~used);
            if (slot == scratch_slots) return 0x1000000d;
            var until_address: usize = 0;
            if (deadline != std.math.maxInt(u64)) {
                const until: linux.kernel_timespec = .{ .sec = @intCast(deadline / std.time.ns_per_s), .nsec = @intCast(deadline % std.time.ns_per_s) };
                if (!writeGuest(pid, scratch_address, std.mem.asBytes(&until))) return mach.invalid_data;
                until_address = scratch_address;
            }
            const word = &wake_words[slot];
            @atomicStore(u32, word, 0, .release);
            const operation: u32 = @bitCast(linux.FUTEX_OP{ .cmd = .WAIT_BITSET, .private = false });
            state.mach_send_wait = .{ .registers = regs.*, .destination = identity, .deadline = deadline, .slot = slot, .bypass_limit = bypass_limit };
            processes.getPtr(owner.task).?.notification_queue_full = true;
            setArguments(regs, .{ @intFromPtr(word), operation, 0, until_address, 0, std.math.maxInt(u32) });
            host_number.* = @backingInt(linux.SYS.futex);
            return 0;
        }
        const payload_address = std.math.add(usize, address, 24) catch return mach.invalid_data;
        const allocator = std.heap.page_allocator;
        port.reserveMessage(allocator) catch return mach.receive_vm_space;
        const payload = allocator.alloc(u8, sent_size - 24) catch return mach.receive_vm_space;
        if (payload.len != 0 and !readGuest(pid, payload_address, payload)) {
            allocator.free(payload);
            return mach.invalid_data;
        }
        var port_offsets: [mach.LocalMessage.max_port_descriptors]usize = undefined;
        var region_offsets: [mach.LocalMessage.max_port_descriptors]usize = undefined;
        const layout: MachDescriptorLayout = if (bits & mach.LocalMessage.complex_bit != 0)
            parseMachDescriptorLayout(payload, &port_offsets, &region_offsets) orelse {
                allocator.free(payload);
                return mach.invalid_data;
            }
        else
            .{ .ports = &.{}, .regions = &.{} };
        var sender_unmap: @FieldType(TraceState, "removed_mapping") = null;
        const out_of_line = if (layout.regions.len != 0)
            copyMachOutOfLine(pid, allocator, payload, layout.regions, port.out_of_line_bytes, if (options & 3 == 1) &sender_unmap else null, .{ .task = task_state, .group = task_pid }) catch |err| {
                allocator.free(payload);
                return switch (err) {
                    error.OutOfMemory => mach.receive_vm_space,
                    error.QueueFull => 0x10000004, // MACH_SEND_TIMED_OUT
                    else => mach.invalid_data,
                };
            }
        else
            null;
        var queued = false;
        defer if (!queued) {
            if (out_of_line) |regions| {
                for (regions) |region| region.deinit(allocator);
                allocator.free(regions);
            }
        };
        const descriptors = if (bits & mach.LocalMessage.complex_bit != 0 and (layout.ports.len != 0 or out_of_line == null)) descriptors: {
            var rights: [mach.LocalMessage.max_port_descriptors]mach.LocalMessage.PortDescriptor = undefined;
            const parsed = parseMachPortDescriptors(payload, layout.ports, task_state, task_pid, if (move_send or once) destination else null, identity, reply_identity, endpoint == null, &rights) orelse {
                allocator.free(payload);
                return mach.invalid_data;
            };
            const retained = allocator.dupe(mach.LocalMessage.PortDescriptor, parsed) catch {
                allocator.free(payload);
                return mach.receive_vm_space;
            };
            for (retained, 0..) |*right, index| {
                const staged = switch (right.*) {
                    .memory => blk: {
                        const duplicate = linux.fcntl(right.memory.fd, linux.F.DUPFD_CLOEXEC, 0);
                        if (linux.errno(duplicate) != .SUCCESS) break :blk false;
                        right.memory.fd = @intCast(duplicate);
                        break :blk true;
                    },
                    .receive => blk: {
                        const moved = allocator.create(mach.LocalPort) catch break :blk false;
                        moved.* = .{};
                        right.receive = moved;
                        break :blk true;
                    },
                    else => true,
                };
                if (!staged) {
                    for (retained[0..index]) |prior| prior.deinit(allocator);
                    allocator.free(retained);
                    allocator.free(payload);
                    return mach.receive_vm_space;
                }
            }
            break :descriptors retained;
        } else null;
        for (layout.regions) |offset| {
            const descriptor = payload[offset..][0..16];
            // XNU derives the receiver's deallocate bit from the copy mode.
            if (descriptor[11] != 2) descriptor[8] = @intFromBool(descriptor[9] == 1);
        }
        const sender_pid = task_state.namespace_pid orelse task_pid;
        var sender: mach.Sender = if (task_state.guest_init) .{ .pid = sender_pid } else mach.Sender.current(sender_pid);
        sender.pid_version = auditPidVersion(task_state);
        port.messages[(port.message_head + port.message_count) % port.messages.len] = .{
            .id = @truncate(message_id),
            .out_of_line = out_of_line,
            .reply_target = reply_identity,
            .reply_disposition = reply_disposition,
            .received_disposition = if (once or make_once) 18 else 17,
            .sender = sender,
            .payload = payload,
            .descriptors = descriptors,
        };
        port.message_count += 1;
        queued = true;
        if (out_of_line) |regions| for (regions) |region| {
            port.out_of_line_bytes += region.bytes.len;
            if (region.make_send) {
                for (region.send_rights.?, 0..) |right, index| {
                    if (right == null) continue;
                    const name = std.mem.readInt(u32, region.bytes[index * 4 ..][0..4], .little);
                    task_state.local_ports.getPtr(name).?.make_send_count +%= 1;
                }
            }
        };
        if (make_send) port.make_send_count +%= 1;
        if (local == 20) task_state.local_ports.getPtr(reply_target).?.make_send_count +%= 1;
        if (descriptors) |rights| {
            const size = mach.LocalMessage.port_descriptor_size;
            for (rights, layout.ports) |transferred, offset| {
                if (transferred == .empty) continue;
                const descriptor = payload[offset..][0..size];
                const name = std.mem.readInt(u32, descriptor[0..4], .little);
                if (transferred == .receive) {
                    const right = task_state.local_ports.getPtr(name).?;
                    const moved = transferred.receive.?;
                    moved.* = right.*;
                    const moved_identity = right.receiveIdentity(.{ .task = task_pid, .name = name });
                    moved.receive_identity = moved_identity;
                    moved.refs = 0;
                    moved.dead_name_notify = null;
                    moved.send_possible = .none;
                    const refs = right.refs;
                    right.* = .{ .kind = .send, .refs = refs, .target = moved_identity, .dead_name_notify = right.dead_name_notify, .send_possible = right.send_possible };
                    wakeMachReceivers(task_state, task_pid, name, processes, wake_words);
                    removePortMemberships(task_state, name);
                    // Removing a different entry does not relocate hash-map values.
                    if (refs == 0) removeLocalPort(task_state, name);
                    continue;
                }
                if (descriptor[10] == 18) {
                    removeLocalPort(task_state, name);
                    continue;
                }
                if (descriptor[10] != 17 and descriptor[10] != 20) continue;
                if (descriptor[10] == 20) {
                    task_state.local_ports.getPtr(name).?.make_send_count +%= 1;
                    continue;
                }
                if (transferred == .memory) {
                    dropMachMemoryRight(task_state, name);
                    continue;
                }
                if (name == mach.task_port) {
                    task_state.task_port_refs -= 1;
                    continue;
                }
                const right = task_state.local_ports.getPtr(name).?;
                right.refs -= 1;
                if ((right.kind == .send or right.kind == .task) and right.refs == 0) removeLocalPort(task_state, name);
            }
        }
        if (once) {
            removeLocalPort(task_state, destination);
        } else if (move_send) {
            destination_right.refs -= 1;
            if (destination_right.kind == .send and destination_right.refs == 0)
                removeLocalPort(task_state, destination);
            deliverPortNotifications(processes, wake_words);
        }
        if (endpoint) |owner|
            wakeMachReceivers(processes.getPtr(owner.task).?, owner.task, owner.name, processes, wake_words);
        if (sender_unmap) |range| {
            state.removed_mapping = range;
            setArguments(regs, .{ range.start, range.end - range.start, 0, 0, 0, 0 });
            host_number.* = @backingInt(linux.SYS.munmap);
        }
        if (options & 3 == 1) return 0;
        return beginMachReceive(pid, regs, state, task_state, scratch_address, host_number, processes, wake_words, args, receive_size);
    }
    var reply: [96]u8 = undefined;
    var stats_reply: [mach.host_statistics64_reply_size]u8 = undefined;
    var peek_reply: [112]u8 = undefined;
    var suppression_reply: [mach.task_suppression_reply_size]u8 = undefined;
    var out_of_line: @FieldType(TraceState, "mach_out_of_line") = null;
    var returns_host_port = false;
    var task_category: ?u32 = null;
    const bytes = if (destination == mach.task_port and message_id == 3403) blk: { // mach_ports_register3
        var input: [64]u8 = undefined;
        if (sent_size != input.len or !readGuest(pid, address, &input) or std.mem.readInt(u32, input[24..28], .little) != 3)
            return mach.invalid_data;
        var registered: [3]RegisteredPort = @splat(.none);
        var committed = false;
        defer if (!committed) RegisteredPort.release(registered);
        for (&registered, 0..) |*slot, index| {
            const offset = 28 + index * mach.LocalMessage.port_descriptor_size;
            if (input[offset + 10] != 19 or input[offset + 11] != 0) return mach.invalid_data;
            const name = std.mem.readInt(u32, input[offset..][0..4], .little);
            if (name == 0) continue;
            for (task_state.memory_entries.items) |entry| {
                if (entry.port != name) continue;
                slot.* = (RegisteredPort{ .memory = .{ .object = entry.object, .name = name } }).duplicate() catch
                    break :blk mach.vmReply(3403, null, null, 6, &reply);
                break;
            }
            if (slot.* != .none) continue;
            const port = task_state.local_ports.getPtr(name) orelse break :blk mach.vmReply(3403, null, null, 17, &reply);
            if ((port.kind != .send and port.kind != .receive) or port.refs == 0 or port.semaphore_count != null)
                break :blk mach.vmReply(3403, null, null, 17, &reply);
            slot.* = .{ .endpoint = port.target orelse port.receiveIdentity(.{ .task = task_pid, .name = name }) };
        }
        const message = mach.vmReply(3403, null, null, 0, &reply);
        if (message.len > receive_size) return mach.receive_too_large;
        if (!writeGuest(pid, address, message)) return mach.invalid_data;
        RegisteredPort.release(task_state.registered_ports);
        task_state.registered_ports = registered;
        committed = true;
        deliverPortNotifications(processes, wake_words);
        return 0;
    } else if (destination == mach.task_port and message_id == 3404) blk: { // mach_ports_lookup3
        if (sent_size != 24) return mach.invalid_data;
        var names: [3]u32 = @splat(0);
        var delivered = false;
        defer if (!delivered) for (names) |name| {
            if (name >= mach.memory_port_base and name < mach.memory_port_limit)
                dropMachMemoryRight(task_state, name)
            else if (name != 0)
                removeLocalPort(task_state, name);
        };
        for (&task_state.registered_ports, &names) |*slot, *name| switch (slot.*) {
            .none => {},
            .endpoint => |target| {
                if (machReceiveOwner(processes, target) == null and machReceiveInTransit(processes, target) == null) continue;
                name.* = allocateLocalPort(pid, null, .{ .kind = .send, .refs = 1, .target = target }, task_state) orelse
                    break :blk mach.vmReply(3404, null, null, 6, &reply);
            },
            .memory => |*memory| {
                for (task_state.memory_entries.items) |*entry| {
                    if (entry.port != memory.name) continue;
                    if (entry.send_refs == std.math.maxInt(u16)) break :blk mach.vmReply(3404, null, null, 6, &reply);
                    entry.send_refs += 1;
                    name.* = entry.port;
                    break;
                } else {
                    name.* = copyMachMemoryRight(task_state, memory.object) orelse break :blk mach.vmReply(3404, null, null, 6, &reply);
                    memory.name = name.*;
                }
            },
        };
        const message = mach.registeredPortsReply(names, &reply);
        if (message.len > receive_size) return mach.receive_too_large;
        if (!writeGuest(pid, address, message)) return mach.invalid_data;
        delivered = true;
        return 0;
    } else if (destination == mach.task_port and message_id == 3409) blk: { // task_get_special_port
        if (sent_size != 36 or !readGuest(pid, address, request_bytes[0..36])) return mach.invalid_data;
        const selector = std.mem.readInt(u32, request_bytes[32..36], .little);
        const name: u32 = switch (selector) {
            1 => mach.task_port,
            2 => mach.host_port,
            4 => switch (task_state.bootstrap_port) {
                .builtin => mach.bootstrap_port,
                .none, .endpoint => 0,
            },
            else => break :blk mach.vmReply(3409, null, null, 4, &reply), // KERN_INVALID_ARGUMENT
        };
        returns_host_port = name == mach.host_port;
        if (selector != 4 or task_state.bootstrap_port != .endpoint) break :blk mach.portReply(3409, name, &reply);
        const target = task_state.bootstrap_port.endpoint;
        const owner = machReceiveOwner(processes, target) orelse break :blk mach.portReply(3409, 0, &reply);
        const local = owner.task == task_pid;
        const port_name = if (local) owner.name else allocateLocalPort(pid, null, .{
            .kind = .send,
            .refs = 1,
            .target = target,
        }, task_state) orelse break :blk mach.vmReply(3409, null, null, 6, &reply);
        const message = mach.portReply(3409, port_name, &reply);
        var delivered = false;
        defer if (!local and !delivered) removeLocalPort(task_state, port_name);
        if (message.len > receive_size) return mach.receive_too_large;
        if (!writeGuest(pid, address, message)) return mach.invalid_data;
        if (local) task_state.local_ports.getPtr(port_name).?.refs +|= 1;
        delivered = true;
        return 0;
    } else if (destination == mach.task_port and message_id == 3410) blk: { // task_set_special_port
        var request_bytes_with_port: [52]u8 = undefined;
        if (sent_size != request_bytes_with_port.len or !readGuest(pid, address, &request_bytes_with_port)) return mach.invalid_data;
        const request_body = &request_bytes_with_port;
        if (std.mem.readInt(u32, request_body[24..28], .little) != 1 or request_body[38] != 19 or request_body[39] != 0)
            return mach.invalid_data;
        const selector = std.mem.readInt(u32, request_body[48..52], .little);
        if (selector != 4) break :blk mach.vmReply(3410, null, null, 4, &reply);
        const name = std.mem.readInt(u32, request_body[28..32], .little);
        const replacement: @FieldType(TraceState, "bootstrap_port") = if (name == 0) .none else replacement: {
            const port = task_state.local_ports.getPtr(name) orelse break :blk mach.vmReply(3410, null, null, 17, &reply); // KERN_INVALID_RIGHT
            if ((port.kind != .receive and port.kind != .send) or port.refs == 0 or port.semaphore_count != null)
                break :blk mach.vmReply(3410, null, null, 17, &reply);
            break :replacement .{ .endpoint = port.target orelse port.receiveIdentity(.{ .task = task_pid, .name = name }) };
        };
        const message = mach.vmReply(3410, null, null, 0, &reply);
        if (message.len > receive_size) return mach.receive_too_large;
        if (!writeGuest(pid, address, message)) return mach.invalid_data;
        task_state.bootstrap_port = replacement;
        deliverPortNotifications(processes, wake_words);
        return 0;
    } else if (destination == mach.task_port and message_id == mach.task_set_exception_ports_id) blk: {
        var body: [60]u8 = undefined;
        if (sent_size != body.len or !readGuest(pid, address, &body) or body[3] & 0x80 == 0 or
            std.mem.readInt(u32, body[24..28], .little) != 1 or body[38] != 19 or body[39] != 0)
            return mach.invalid_data;
        const name = std.mem.readInt(u32, body[28..32], .little);
        const mask = std.mem.readInt(u32, body[48..52], .little);
        const behavior = std.mem.readInt(u32, body[52..56], .little);
        const flavor = std.mem.readInt(u32, body[56..60], .little);
        if (mask & ~mach.exception_mask_valid != 0) break :blk mach.vmReply(@intCast(message_id), null, null, 4, &reply);
        switch (flavor) {
            0...7, 9, 10, 14...17, 27 => {},
            else => break :blk mach.vmReply(@intCast(message_id), null, null, 4, &reply),
        }
        // Handler registration also requires delivery of Mach exceptions.
        if (name != 0) break :blk mach.vmReply(@intCast(message_id), null, null, 46, &reply); // KERN_NOT_SUPPORTED.
        const message = mach.vmReply(@intCast(message_id), null, null, 0, &reply);
        if (message.len > receive_size) return mach.receive_too_large;
        if (!writeGuest(pid, address, message)) return mach.invalid_data;
        for (&task_state.exception_port_metadata, 0..) |*action, i| {
            if (mask & (@as(u32, 1) << @intCast(i)) != 0) action.* = .{ .behavior = behavior, .flavor = flavor };
        }
        return 0;
    } else if (destination == mach.task_port and message_id == mach.task_get_exception_ports_id) blk: {
        var body: [36]u8 = undefined;
        if (sent_size != body.len or !readGuest(pid, address, &body) or body[3] & 0x80 != 0)
            return mach.invalid_data;
        const mask = std.mem.readInt(u32, body[32..36], .little);
        if (mask & ~mach.exception_mask_valid != 0) break :blk mach.vmReply(@intCast(message_id), null, null, 4, &reply);
        var exception_reply: [mach.exception_ports_reply_capacity]u8 = undefined;
        const message = mach.exceptionPortsReply(mask, &task_state.exception_port_metadata, &exception_reply);
        if (message.len > receive_size) return mach.receive_too_large;
        return if (writeGuest(pid, address, message)) 0 else mach.invalid_data;
    } else if (destination == mach.task_port and message_id == mach.port_extract_right_id) blk: {
        if (sent_size != request_bytes.len or !readGuest(pid, address, &request_bytes)) return mach.invalid_data;
        const name = std.mem.readInt(u32, request_bytes[32..36], .little);
        const disposition = std.mem.readInt(u32, request_bytes[36..40], .little);
        const port = task_state.local_ports.getPtr(name) orelse
            break :blk mach.vmReply(mach.port_extract_right_id, null, null, 15, &reply); // KERN_INVALID_NAME
        switch (disposition) {
            19 => if ((port.kind != .send and port.kind != .receive) or port.refs == 0)
                break :blk mach.vmReply(mach.port_extract_right_id, null, null, 17, &reply),
            20, 21 => if (port.kind != .receive or port.semaphore_count != null)
                break :blk mach.vmReply(mach.port_extract_right_id, null, null, 17, &reply),
            else => break :blk mach.vmReply(mach.port_extract_right_id, null, null, 4, &reply),
        }
        if (disposition == 21) { // MAKE_SEND_ONCE
            if (receive_size < 48) return mach.receive_too_large;
            const identity = port.receiveIdentity(.{ .task = task_pid, .name = name });
            const extracted = allocateLocalPort(pid, null, .{ .kind = .send_once, .target = identity }, task_state) orelse
                break :blk mach.vmReply(mach.port_extract_right_id, null, null, 6, &reply);
            const message = mach.portReply(mach.port_extract_right_id, extracted, &reply);
            reply[38] = 18; // MACH_MSG_TYPE_PORT_SEND_ONCE
            if (!writeGuest(pid, address, message)) {
                removeLocalPort(task_state, extracted);
                return mach.invalid_data;
            }
            return 0;
        }
        const message = mach.portReply(mach.port_extract_right_id, name, &reply);
        if (message.len > receive_size) return mach.receive_too_large;
        if (!writeGuest(pid, address, message)) return mach.invalid_data;
        // The reply arrives in the same IPC space, so the send right coalesces with the original name.
        port.refs +|= 1;
        if (disposition == 20) port.make_send_count +%= 1;
        return 0;
    } else if (destination == mach.task_port and message_id == mach.port_destroy_id) blk: {
        var body: [36]u8 = undefined;
        if (sent_size != body.len or !readGuest(pid, address, &body) or body[3] & 0x80 != 0)
            return mach.invalid_data;
        const id = mach.port_destroy_id;
        const name = std.mem.readInt(u32, body[32..36], .little);
        const message = mach.vmReply(id, null, null, 0, &reply);
        if (message.len > receive_size) return mach.receive_too_large;
        const port = task_state.local_ports.getPtr(name) orelse
            break :blk mach.vmReply(id, null, null, 15, &reply); // KERN_INVALID_NAME
        if (port.guard != null)
            break :blk mach.vmReply(id, null, null, 17, &reply); // KERN_INVALID_RIGHT
        if (port.kind == .send_once) {
            const status = localMachPort(pid, task_pid, machNumber(18), .{ mach.task_port, name, 0, 0, 0, 0 }, task_state, processes, wake_words);
            if (status != 0) break :blk mach.vmReply(id, null, null, @intCast(status), &reply);
        } else {
            if (port.dead_name_notify) |target| {
                if (queuePortNotification(processes, wake_words, target, mach.port_deleted_notification, name) == .retry)
                    break :blk mach.vmReply(id, null, null, 6, &reply);
                port.dead_name_notify = null;
            }
            if (port.kind == .receive) if (port.port_destroyed_notify) |target| {
                const refs = port.refs;
                port.refs = 0;
                switch (queuePortDestroyed(processes, wake_words, task_state, task_pid, name, port, target)) {
                    .queued => {
                        deliverPortNotifications(processes, wake_words);
                        break :blk message;
                    },
                    .retry => {
                        port.refs = refs;
                        break :blk mach.vmReply(id, null, null, 6, &reply);
                    },
                    .dropped => {},
                }
            };
            wakeMachReceivers(task_state, task_pid, name, processes, wake_words);
            removePortMemberships(task_state, name);
            removeLocalPort(task_state, name);
        }
        deliverPortNotifications(processes, wake_words);
        break :blk message;
    } else if (destination == mach.task_port and message_id == mach.port_get_refs_id) blk: {
        if (sent_size != request_bytes.len or !readGuest(pid, address, &request_bytes)) return mach.invalid_data;
        const name = std.mem.readInt(u32, request_bytes[32..36], .little);
        const right = std.mem.readInt(u32, request_bytes[36..40], .little);
        if (builtinSendRefs(task_state, processes, task_pid, name)) |refs| {
            if (right >= 6) break :blk mach.portRefsReply(null, 18, &reply);
            if (refs.* == 0) break :blk mach.portRefsReply(null, 15, &reply);
            break :blk mach.portRefsReply(if (right == 0) refs.* else 0, 0, &reply);
        }
        if ((name >= mach.local_port_base and name < mach.local_port_limit) or
            (name >= thread_port_base and name < thread_port_limit))
        {
            if (right >= 6) break :blk mach.portRefsReply(null, 18, &reply);
            const port = task_state.local_ports.get(name) orelse break :blk mach.portRefsReply(null, 15, &reply);
            break :blk mach.portRefsReply(port.references(right), 0, &reply);
        }
        if (name < mach.memory_port_base or name >= mach.memory_port_limit) return mach.invalid_destination;
        if (right >= 6) break :blk mach.portRefsReply(null, 18, &reply); // KERN_INVALID_VALUE
        for (task_state.memory_entries.items) |entry| {
            if (entry.port == name) break :blk mach.portRefsReply(if (right == 0) entry.send_refs else 0, 0, &reply);
        }
        break :blk mach.portRefsReply(null, 15, &reply); // KERN_INVALID_NAME
    } else if (destination == mach.task_port and message_id == mach.port_peek_id) blk: {
        var body: [48]u8 = undefined;
        if (sent_size != body.len or !readGuest(pid, address, &body)) return mach.invalid_data;
        break :blk peekMachPort(task_state, &body, &reply, &peek_reply);
    } else if (destination == mach.task_port and message_id == mach.port_get_set_status_id) {
        var body: [36]u8 = undefined;
        if (sent_size != body.len or !readGuest(pid, address, &body)) return mach.invalid_data;
        const name = std.mem.readInt(u32, body[32..36], .little);
        const port = task_state.local_ports.get(name);
        if (port == null or port.?.kind != .set) {
            const failure = mach.vmReply(mach.port_get_set_status_id, null, null, if (port == null) 15 else 17, &reply);
            if (failure.len > receive_size) return mach.receive_too_large;
            return if (writeGuest(pid, address, failure)) 0 else mach.invalid_data;
        }
        var count: u32 = 0;
        for (task_state.port_memberships.items) |membership| {
            if (membership.set == name) count += 1;
        }
        const response = mach.portSetStatusReply(count, &reply);
        if (response.len > receive_size) return mach.receive_too_large;
        if (count == 0) return if (writeGuest(pid, address, response)) 0 else mach.invalid_data;
        const allocator = std.heap.page_allocator;
        const members = allocator.alloc(u32, count) catch return mach.receive_vm_space;
        var kept = false;
        defer if (!kept) allocator.free(members);
        var index: usize = 0;
        for (task_state.port_memberships.items) |membership| {
            if (membership.set != name) continue;
            members[index] = membership.port;
            index += 1;
        }
        if (!writeGuest(pid, address, response)) return mach.invalid_data;
        state.mach_port_set_members = members;
        state.mach_out_of_line = .port_set_members;
        kept = true;
        return 0;
    } else if (destination == mach.task_port and message_id == mach.port_get_attributes_id) blk: {
        var body: [44]u8 = undefined;
        if (sent_size != body.len or !readGuest(pid, address, &body)) return mach.invalid_data;
        const id = mach.port_get_attributes_id;
        const name = std.mem.readInt(u32, body[32..36], .little);
        const flavor = std.mem.readInt(u32, body[36..40], .little);
        const count = std.mem.readInt(u32, body[40..44], .little);
        if (flavor != 2 or count < 10) break :blk mach.vmReply(id, null, null, 4, &reply);
        const port = task_state.local_ports.get(name) orelse break :blk mach.vmReply(id, null, null, 15, &reply);
        if (port.kind != .receive) break :blk mach.vmReply(id, null, null, 17, &reply);
        var sets: u32 = 0;
        for (task_state.port_memberships.items) |membership| {
            if (membership.port == name) sets += 1;
        }
        break :blk mach.portReceiveStatusReply(.{
            sets, port.receive_sequence,        port.make_send_count,                             port.queue_limit,                      @intCast(port.message_count),
            0,    @intFromBool(port.refs != 0), @intFromBool(port.port_destroyed_notify != null), @intFromBool(port.no_senders != null), 0,
        }, &reply);
    } else if (destination == mach.task_port and message_id == mach.port_set_attributes_id) blk: {
        var body: [48]u8 = undefined;
        if ((sent_size != 44 and sent_size != body.len) or !readGuest(pid, address, body[0..sent_size])) return mach.invalid_data;
        const name = std.mem.readInt(u32, body[32..36], .little);
        const flavor = std.mem.readInt(u32, body[36..40], .little);
        const count = std.mem.readInt(u32, body[40..44], .little);
        if (sent_size != 44 + @as(usize, count) * 4) return mach.invalid_data;
        const limit = if (count == 1) std.mem.readInt(u32, body[44..48], .little) else 0;
        if (!((flavor == 1 and count == 1 and limit <= mach.port_queue_limit_max) or (flavor == 5 and count == 0)))
            break :blk mach.vmReply(mach.port_set_attributes_id, null, null, 4, &reply); // KERN_INVALID_ARGUMENT
        const port = task_state.local_ports.getPtr(name) orelse
            break :blk mach.vmReply(mach.port_set_attributes_id, null, null, 15, &reply); // KERN_INVALID_NAME
        if (port.kind != .receive or port.semaphore_count != null)
            break :blk mach.vmReply(mach.port_set_attributes_id, null, null, 17, &reply); // KERN_INVALID_RIGHT
        if (flavor == 5 and port.timer)
            break :blk mach.vmReply(mach.port_set_attributes_id, null, null, 4, &reply);
        const message = mach.vmReply(mach.port_set_attributes_id, null, null, 0, &reply);
        if (message.len > receive_size) return mach.receive_too_large;
        if (!writeGuest(pid, address, message)) return mach.invalid_data;
        if (flavor == 1) port.queue_limit = limit else port.importance_receiver = true;
        return 0;
    } else if (destination == mach.task_port and message_id == mach.port_request_notification_id) blk: {
        var body: [60]u8 = undefined;
        if (sent_size != body.len or !readGuest(pid, address, &body)) return mach.invalid_data;
        const notify = std.mem.readInt(u32, body[28..32], .little);
        const name = std.mem.readInt(u32, body[48..52], .little);
        const id = std.mem.readInt(u32, body[52..56], .little);
        const sync = std.mem.readInt(u32, body[56..60], .little);
        const send_possible = id == mach.send_possible_notification;
        const dead_name = id == mach.dead_name_notification or send_possible;
        const destroyed = id == mach.port_destroyed_notification;
        if (std.mem.readInt(u32, body[24..28], .little) != 1 or body[39] != 0 or
            (!dead_name and !destroyed and id != mach.no_senders_notification) or (notify != 0 and body[38] != 21) or
            (destroyed and (sync != 0 or notify == name)))
            break :blk mach.vmReply(mach.port_request_notification_id, null, null, 4, &reply);
        const watched = task_state.local_ports.getPtr(name) orelse
            break :blk mach.vmReply(mach.port_request_notification_id, null, null, 15, &reply);
        if ((!dead_name and watched.kind != .receive) or
            (dead_name and watched.kind != .send and watched.kind != .dead and watched.kind != .receive) or watched.semaphore_count != null)
            break :blk mach.vmReply(mach.port_request_notification_id, null, null, 17, &reply);
        if (dead_name) {
            const live = watched.kind == .receive or if (watched.target) |target|
                machReceiveOwner(processes, target) != null or machReceiveInTransit(processes, target) != null
            else
                false;
            if (!live and (sync == 0 or notify == 0))
                break :blk mach.vmReply(mach.port_request_notification_id, null, null, 4, &reply);
        }
        const notify_destination = if (notify != 0) destination: {
            const receiver = task_state.local_ports.getPtr(notify) orelse
                break :blk mach.vmReply(mach.port_request_notification_id, null, null, 15, &reply);
            if (receiver.kind != .receive or receiver.semaphore_count != null)
                break :blk mach.vmReply(mach.port_request_notification_id, null, null, 17, &reply);
            break :destination receiver.receiveIdentity(.{ .task = task_pid, .name = notify });
        } else null;
        if (receive_size < 48) return mach.receive_too_large;
        const previous_destination = if (destroyed) watched.port_destroyed_notify else if (dead_name) watched.dead_name_notify else if (watched.no_senders) |old| old.destination else null;
        const previous = if (previous_destination) |old|
            allocateLocalPort(pid, null, .{ .kind = .send_once, .target = old }, task_state) orelse
                break :blk mach.vmReply(mach.port_request_notification_id, null, null, 6, &reply)
        else
            0;
        const bytes = mach.notificationReply(previous, &reply);
        if (!writeGuest(pid, address, bytes)) {
            if (previous != 0) removeLocalPort(task_state, previous);
            return mach.invalid_data;
        }
        const port = task_state.local_ports.getPtr(name).?;
        if (destroyed) {
            port.port_destroyed_notify = notify_destination;
        } else if (dead_name) {
            port.dead_name_notify = notify_destination;
            port.send_possible = if (!send_possible or notify_destination == null) .none else if (sync != 0) .armed else .registered;
        } else {
            port.no_senders = if (notify_destination) |receiver| .{ .sync = sync, .destination = receiver } else null;
        }
        if (notify_destination != null) {
            task_state.has_port_notification_watch = true;
            deliverPortNotifications(processes, wake_words);
        }
        return 0;
    } else if (destination == mach.task_port and message_id == mach.vm_read_overwrite_id) blk: {
        var body: [56]u8 = undefined;
        if (sent_size != body.len or !readGuest(pid, address, &body)) return mach.invalid_data;
        const source = std.mem.readInt(u64, body[32..40], .little);
        const size = std.mem.readInt(u64, body[40..48], .little);
        const target = std.mem.readInt(u64, body[48..56], .little);
        if (receive_size < 52) return mach.receive_too_large;
        const copied = copyGuestMemory(pid, source, target, size);
        break :blk mach.vmReply(mach.vm_read_overwrite_id, if (copied) size else null, null, if (copied) 0 else 1, &reply);
    } else if (destination == mach.task_port and message_id == mach.vm_remap_id) blk: {
        var body: [92]u8 = undefined;
        if (sent_size != body.len or !readGuest(pid, address, &body)) return mach.invalid_data;
        if (receive_size < 60) return mach.receive_too_large;
        const target = std.mem.readInt(u64, body[48..56], .little);
        const size = std.mem.readInt(u64, body[56..64], .little);
        const mask = std.mem.readInt(u64, body[64..72], .little);
        const flags = std.mem.readInt(u32, body[72..76], .little);
        const source = std.mem.readInt(u64, body[76..84], .little);
        const copy = std.mem.readInt(u32, body[84..88], .little);
        const inheritance = std.mem.readInt(u32, body[88..92], .little);
        const page = std.heap.pageSize();
        if (std.mem.readInt(u32, body[24..28], .little) != 1 or
            std.mem.readInt(u32, body[28..32], .little) != mach.task_port or body[39] != 0 or
            target == 0 or target % page != 0 or source % page != 0 or size == 0 or size % page != 0 or
            size > 0x10000000000 or target > std.math.maxInt(usize) - size or
            mask >= page or !std.math.isPowerOfTwo(mask + 1) or
            flags & 0x00ffffff != 0x4000 or copy != 1 or inheritance > 2)
            break :blk mach.vmRemapReply(0, 0, 0, 4, &reply);
        const region = guest_process.nextMapping(pid, source) orelse
            break :blk mach.vmRemapReply(0, 0, 0, 1, &reply);
        if (source < region.start or size > region.end - source or region.protection & 1 == 0)
            break :blk mach.vmRemapReply(0, 0, 0, 1, &reply);
        var maximum = region.max_protection;
        for (task_state.mach_mappings.items) |mapping| {
            if (mapping.start < source + size and source < mapping.end)
                maximum &= mapping.maximum;
        }
        if (taskIsForking(processes, task_pid)) return defer_mach_mapping;
        // Finish copying before replacing the destination, including overlapping ranges.
        const fd = memory_backing.allocate(size) catch break :blk mach.vmRemapReply(0, 0, 0, 6, &reply);
        var transferred = false;
        defer {
            if (!transferred) _ = linux.close(fd);
        }
        const snapshot = linux.mmap(null, size, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED }, fd, 0);
        if (linux.errno(snapshot) != .SUCCESS) break :blk mach.vmRemapReply(0, 0, 0, 6, &reply);
        const buffer: [*]u8 = @ptrFromInt(snapshot);
        const copied = readGuest(pid, source, buffer[0..size]);
        _ = linux.munmap(buffer, size);
        if (!copied) break :blk mach.vmRemapReply(0, 0, 0, 1, &reply);

        const rendezvous = memory_backing.Rendezvous.init() catch break :blk mach.vmRemapReply(0, 0, 0, 6, &reply);
        state.backing_map = .{ .rendezvous = rendezvous, .backing = fd, .offset = 0, .overwrite_address = target };
        transferred = true;
        state.memory_call = .{
            .message = address,
            .size = size,
            .protection = region.protection,
            .maximum = maximum,
            .inherit_on_fork = inheritance != 2,
            .remap = true,
        };
        setArguments(regs, .{ linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0, 0, 0, 0 });
        host_number.* = @backingInt(linux.SYS.socket);
        return 0;
    } else if (destination == mach.task_port and message_id == mach.memory_entry_create_id) blk: {
        var memory_request: [68]u8 = undefined;
        if (sent_size != memory_request.len or !readGuest(pid, address, &memory_request)) return mach.invalid_data;
        const size = std.mem.readInt(u64, memory_request[48..56], .little);
        const offset = std.mem.readInt(u64, memory_request[56..64], .little);
        const permission = std.mem.readInt(u32, memory_request[64..68], .little);
        const parent = std.mem.readInt(u32, memory_request[28..32], .little);
        const page = std.heap.pageSize();
        if (parent != 0 or size == 0 or size > 0x10000000000 or offset % page != 0 or
            (permission != 1 and (permission != 0x020003 or offset != 0)))
            break :blk mach.vmReply(mach.memory_entry_create_id, null, null, 4, &reply);
        if (receive_size < 64) return mach.receive_too_large;
        if (!writeGuest(pid, address, &memory_request)) return mach.invalid_data;
        const port = task_state.next_memory_port;
        if (port == mach.memory_port_limit)
            break :blk mach.vmReply(mach.memory_entry_create_id, null, null, 6, &reply);
        const rounded = std.mem.alignForward(usize, size, page);
        task_state.memory_entries.ensureUnusedCapacity(std.heap.page_allocator, 1) catch
            break :blk mach.vmReply(mach.memory_entry_create_id, null, null, 6, &reply);
        const object: mach.MemoryRight = if (permission == 1) read_only: {
            for (task_state.mach_mappings.items) |mapping| {
                if (offset < mapping.start or offset >= mapping.end or rounded > mapping.end - offset) continue;
                const backing = mapping.backing orelse continue;
                if (mapping.maximum & 1 == 0) break;
                var path: [64]u8 = undefined;
                const name = std.fmt.bufPrintSentinel(&path, "/proc/self/fd/{d}", .{backing.fd}, 0) catch unreachable;
                const fd = linux.openat(linux.AT.FDCWD, name, .{ .CLOEXEC = true }, 0);
                if (linux.errno(fd) != .SUCCESS) break :blk mach.vmReply(mach.memory_entry_create_id, null, null, 6, &reply);
                break :read_only .{ .fd = @intCast(fd), .size = rounded, .offset = mapping.offset + (offset - mapping.start), .maximum = 1 };
            }
            break :blk mach.vmReply(mach.memory_entry_create_id, null, null, 4, &reply);
        } else .{
            .fd = memory_backing.allocate(rounded) catch break :blk mach.vmReply(mach.memory_entry_create_id, null, null, 6, &reply),
            .size = rounded,
        };
        const bytes = mach.vmReply(mach.memory_entry_create_id, rounded, port, 0, &reply);
        if (!writeGuest(pid, address, bytes)) {
            _ = linux.close(object.fd);
            return mach.invalid_data;
        }
        task_state.memory_entries.appendAssumeCapacity(.{ .port = port, .object = object });
        task_state.next_memory_port += 1;
        return 0;
    } else if (destination == mach.task_port and message_id == mach.memory_entry_map_id) blk: {
        var memory_request: [100]u8 = undefined;
        if (sent_size != memory_request.len or !readGuest(pid, address, &memory_request)) return mach.invalid_data;
        const name = std.mem.readInt(u32, memory_request[28..32], .little);
        const size = std.mem.readInt(u64, memory_request[56..64], .little);
        const mask = std.mem.readInt(u64, memory_request[64..72], .little);
        const flags = std.mem.readInt(u32, memory_request[72..76], .little);
        const offset = std.mem.readInt(u64, memory_request[76..84], .little);
        const copy = std.mem.readInt(u32, memory_request[84..88], .little);
        const protection = std.mem.readInt(u32, memory_request[88..92], .little);
        const maximum = std.mem.readInt(u32, memory_request[92..96], .little);
        const inheritance = std.mem.readInt(u32, memory_request[96..100], .little);
        const page = std.heap.pageSize();
        if (size == 0 or size > 0x10000000000 or offset % page != 0 or
            mask >= page or !std.math.isPowerOfTwo(mask + 1) or flags & 0x00ffffff != 1 or copy != 0 or
            protection & ~maximum != 0 or maximum & ~@as(u32, 7) != 0 or inheritance > 2)
            break :blk mach.vmReply(mach.memory_entry_map_id, null, null, 4, &reply);
        if (receive_size < 52) return mach.receive_too_large;
        if (!writeGuest(pid, address, &memory_request)) return mach.invalid_data;
        if (name == 0) {
            if (offset != 0) break :blk mach.vmReply(mach.memory_entry_map_id, null, null, 4, &reply);
            const mapping_flags: linux.MAP = .{ .TYPE = if (inheritance == 0) .SHARED else .PRIVATE, .ANONYMOUS = true };
            setArguments(regs, .{ 0, size, 3, @as(u32, @bitCast(mapping_flags)), std.math.maxInt(usize), 0 });
            host_number.* = @backingInt(linux.SYS.mmap);
        } else {
            if ((maximum != 1 and maximum != 3) or inheritance == 1)
                break :blk mach.vmReply(mach.memory_entry_map_id, null, null, 4, &reply);
            const object = for (task_state.memory_entries.items) |entry| {
                if (entry.port != name or entry.object.fileport) continue;
                if (maximum & ~entry.object.maximum != 0)
                    break :blk mach.vmReply(mach.memory_entry_map_id, null, null, 17, &reply); // KERN_INVALID_RIGHT
                if (offset < entry.object.size and size <= entry.object.size - offset)
                    break entry.object;
            } else break :blk mach.vmReply(mach.memory_entry_map_id, null, null, 4, &reply);
            if (taskIsForking(processes, task_pid)) return defer_mach_mapping;
            const duplicate = linux.fcntl(object.fd, linux.F.DUPFD_CLOEXEC, 0);
            if (linux.errno(duplicate) != .SUCCESS) {
                logMachMapShortage(kernel_log, pid, @tagName(linux.errno(duplicate)));
                break :blk mach.vmReply(mach.memory_entry_map_id, null, null, 6, &reply);
            }
            const rendezvous = memory_backing.Rendezvous.init() catch {
                _ = linux.close(@intCast(duplicate));
                logMachMapShortage(kernel_log, pid, "descriptor transfer setup failed");
                break :blk mach.vmReply(mach.memory_entry_map_id, null, null, 6, &reply);
            };
            state.backing_map = .{ .rendezvous = rendezvous, .backing = @intCast(duplicate), .offset = object.offset + offset };
            setArguments(regs, .{ linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0, 0, 0, 0 });
            host_number.* = @backingInt(linux.SYS.socket);
        }
        state.memory_call = .{
            .message = address,
            .size = size,
            .protection = protection,
            .maximum = maximum,
            .inherit_on_fork = inheritance != 2,
        };
        return 0;
    } else if (destination == mach.host_port and message_id == 200) blk: {
        if (sent_size < request_bytes.len or !readGuest(pid, address, &request_bytes))
            return mach.invalid_data;
        break :blk mach.hostInfoReply(&request_bytes, topology, &reply);
    } else if (destination == mach.host_port and message_id == mach.host_kernel_version_id) blk: {
        if (sent_size != 24) return mach.invalid_data;
        break :blk mach.hostKernelVersionReply(&reply);
    } else if (destination == mach.host_port and message_id == mach.host_processor_info_id) blk: {
        if (sent_size != 36 or !readGuest(pid, address, request_bytes[0..36])) return mach.invalid_data;
        const supported = std.mem.readInt(u32, request_bytes[32..36], .little) == 1;
        if (supported) out_of_line = .processor_info;
        break :blk mach.hostProcessorInfoReply(if (supported) topology.logical else 0, &reply);
    } else if (destination == mach.host_port and message_id == mach.host_special_port_id) blk: {
        if (sent_size != 40 or !readGuest(pid, address, &request_bytes)) return mach.invalid_data;
        if (std.mem.readInt(i32, request_bytes[32..36], .little) != -1 or
            std.mem.readInt(u32, request_bytes[36..40], .little) != 2) return mach.invalid_destination;
        break :blk mach.portReply(mach.host_special_port_id, mach.host_priv_port, &reply);
    } else if (destination == mach.host_priv_port and message_id == mach.host_processors_id) blk: {
        if (sent_size != 24) return mach.invalid_data;
        out_of_line = .processor_ports;
        break :blk mach.hostProcessorsReply(topology.logical, &reply);
    } else if (destination -% mach.processor_port_base < topology.logical and message_id == mach.processor_info_id) blk: {
        if (sent_size != 40 or !readGuest(pid, address, &request_bytes)) return mach.invalid_data;
        if (std.mem.readInt(u32, request_bytes[32..36], .little) != 1 or
            std.mem.readInt(u32, request_bytes[36..40], .little) < @typeInfo(mach.ProcessorInfo).array.len) return mach.invalid_data;
        returns_host_port = true;
        break :blk mach.processorInfoReply(destination - mach.processor_port_base, &reply);
    } else if (destination == mach.host_port and message_id == mach.host_statistics64_id) blk: {
        if (sent_size < request_bytes.len or !readGuest(pid, address, &request_bytes)) return mach.invalid_data;
        break :blk mach.hostStatistics64Reply(&request_bytes, &stats_reply);
    } else if (destination == mach.host_port and message_id == mach.processor_set_default_id) blk: {
        if (sent_size != 24) return mach.invalid_data;
        break :blk mach.portReply(mach.processor_set_default_id, mach.processor_set_port, &reply);
    } else if (destination == mach.processor_set_port and (message_id == mach.processor_set_info_id or message_id == mach.processor_set_statistics_id)) blk: {
        if (sent_size < request_bytes.len or !readGuest(pid, address, &request_bytes)) return mach.invalid_data;
        const response = mach.processorSetReply(@intCast(message_id), &request_bytes, session, topology, &reply);
        returns_host_port = response[3] & 0x80 != 0;
        break :blk response;
    } else if (destination == mach.host_port and message_id == 206) {
        if (sent_size < 36 or !readGuest(pid, address, request_bytes[0..36]))
            return mach.invalid_data;
        const clock_id = std.mem.readInt(u32, request_bytes[32..36], .little);
        if (clock_id != 0) return mach.invalid_destination;
        if (receive_size < 48) return mach.receive_too_large;
        const existing = task_state.clock_port;
        const name = existing orelse allocateLocalPort(pid, null, .{ .kind = .clock }, task_state) orelse return mach.receive_vm_space;
        if (!writeGuest(pid, address, mach.portReply(206, name, &reply))) {
            if (existing == null) removeLocalPort(task_state, name);
            return mach.invalid_data;
        }
        task_state.clock_port = name;
        task_state.local_ports.getPtr(name).?.refs +|= 1;
        return 0;
    } else if (destination == mach.task_port and (message_id == mach.task_policy_set_id or message_id == mach.task_policy_get_id)) blk: {
        if (task_state.task_port_refs == 0) return mach.invalid_destination;
        const id: u32 = @intCast(message_id);
        const setting = id == mach.task_policy_set_id;
        var policy_request: [40 + 16 * 4]u8 = undefined;
        if (sent_size < 40 or sent_size > policy_request.len or
            !readGuest(pid, address, policy_request[0..sent_size]) or policy_request[3] & 0x80 != 0)
            return mach.invalid_data;
        const flavor = std.mem.readInt(u32, policy_request[32..36], .little);
        const count = std.mem.readInt(u32, policy_request[36..40], .little);
        if (count == 0 or count > 16)
            break :blk mach.vmReply(id, null, null, 4, &reply);
        if (sent_size != (if (setting) 40 + @as(usize, count) * 4 else @as(usize, 44)))
            return mach.invalid_data;
        const value = std.mem.readInt(u32, policy_request[40..44], .little);
        // Guest tasks have no Darwin suppression policy applied.
        if (flavor == 3 and !setting and count == mach.task_suppression_policy_count)
            break :blk mach.taskSuppressionReply(value != 0, &suppression_reply);
        if (flavor != 1)
            break :blk mach.vmReply(id, null, null, 4, &reply);
        if (!setting)
            break :blk mach.taskCategoryReply(if (value != 0) 0 else task_state.task_category, value != 0, &reply);
        // These are the unprivileged foreground, background and default roles.
        if (value != 1 and value != 2 and value != 7)
            break :blk mach.vmReply(id, null, null, 4, &reply);
        task_category = value;
        break :blk mach.vmReply(id, null, null, 0, &reply);
    } else if (destination == mach.task_port and message_id == mach.task_threads_id) blk: {
        if (sent_size != 24) return mach.invalid_data;
        out_of_line = .task_threads;
        break :blk mach.outOfLinePortsReply(mach.task_threads_id, 0, &reply);
    } else if (destination == mach.task_port and message_id == 3418) {
        if (sent_size != request_bytes.len or !readGuest(pid, address, &request_bytes))
            return mach.invalid_data;
        const policy = std.mem.readInt(u32, request_bytes[32..36], .little);
        const count = std.mem.readInt(i32, request_bytes[36..40], .little);
        if ((policy != 0 and policy != 2) or count < 0) return mach.invalid_data;
        if (receive_size < 48) return mach.receive_too_large;
        const name = allocateLocalPort(pid, null, .{ .refs = 1, .semaphore_count = @intCast(count), .semaphore_lifo = policy == 2 }, task_state) orelse return mach.invalid_data;
        const message = mach.portReply(3418, name, &reply);
        if (!writeGuest(pid, address, message)) {
            removeLocalPort(task_state, name);
            return mach.invalid_data;
        }
        return 0;
    } else if (destination == mach.task_port and message_id == 3419) {
        if (sent_size != request_bytes.len or !readGuest(pid, address, &request_bytes)) return mach.invalid_data;
        if (std.mem.readInt(u32, request_bytes[24..28], .little) != 1 or request_bytes[39] != 0) return mach.invalid_data;
        const name = std.mem.readInt(u32, request_bytes[28..32], .little);
        const port = task_state.local_ports.get(name);
        const exists = port != null and port.?.semaphore_count != null;
        const message = mach.vmReply(3419, null, null, if (exists) 0 else 4, &reply);
        if (message.len > receive_size) return mach.receive_too_large;
        if (!writeGuest(pid, address, message)) return mach.invalid_data;
        if (exists) {
            removeLocalPort(task_state, name);
            state.destroyed_semaphore = name;
        }
        return 0;
    } else if (message_id == mach.vm_region_64_id and destination == mach.task_port) blk: {
        var region_request: [48]u8 = undefined;
        if (sent_size != region_request.len or !readGuest(pid, address, &region_request)) return mach.invalid_data;
        const flavor = std.mem.readInt(u32, region_request[40..44], .little);
        const count = std.mem.readInt(u32, region_request[44..48], .little);
        const required: u32 = switch (flavor) {
            mach.vm_region_basic_info_64 => 9,
            mach.vm_region_top_info => 5,
            else => break :blk mach.vmReply(mach.vm_region_64_id, null, null, 4, &reply),
        };
        if (count < required) break :blk mach.vmReply(mach.vm_region_64_id, null, null, 4, &reply);
        const cursor = std.mem.readInt(u64, region_request[32..40], .little);
        const mapping = guest_process.nextMapping(task_pid, cursor) orelse
            break :blk mach.vmReply(mach.vm_region_64_id, null, null, 1, &reply);
        break :blk mach.vmRegion64Reply(mapping, flavor, &peek_reply);
    } else if (message_id == 3405 and (destination == mach.task_port or destination & 0xc0000000 == mach.task_read_prefix)) blk: {
        const target: linux.pid_t = if (destination == mach.task_port) pid else @intCast(destination & ~mach.task_read_prefix);
        if (target != pid and !guest_process.contains(session, target)) return mach.invalid_destination;
        if (sent_size < request_bytes.len or !readGuest(pid, address, &request_bytes)) return mach.invalid_data;
        if (destination == mach.task_port)
            break :blk guestTaskInfo(task_pid, task_state, &request_bytes, &reply) orelse return mach.invalid_destination;
        const usage = guest_process.taskUsage(target) orelse return mach.invalid_destination;
        break :blk mach.taskInfoReply(&request_bytes, usage, &reply);
    } else return mach.invalid_destination;
    if (bytes.len > receive_size) return mach.receive_too_large;
    if (!writeGuest(pid, address, bytes)) return mach.invalid_data;
    if (returns_host_port) task_state.host_port_refs +|= 1;
    if (task_category) |role| task_state.task_category = role;
    state.mach_out_of_line = out_of_line;
    return 0;
}

fn guestOpenFlags(flags: u32) ?linux.O {
    const execute = 0x40000000;
    const directory = 0x00100000;
    const event_only = 0x00008000;
    const sync = 0x80;
    const data_sync = 0x00400000;
    if (flags & event_only != 0) {
        const accepted = event_only | directory | 0x01000000 | 0x20000 | 0x100 | 4;
        if (flags & ~@as(u32, accepted) != 0) return null;
        return .{
            .PATH = true,
            .DIRECTORY = flags & directory != 0,
            .CLOEXEC = flags & 0x01000000 != 0,
            .NOFOLLOW = flags & 0x100 != 0,
        };
    }
    if (flags & execute != 0) {
        // Darwin O_SEARCH opens a directory for use as a lookup base.
        const search = execute | directory;
        // O_NOCTTY and O_NONBLOCK have no effect on a search-only directory.
        const accepted = search | 0x01000000 | 0x20000 | 0x100 | 4;
        if (flags & search != search or flags & ~@as(u32, accepted) != 0) return null;
        return .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = flags & 0x01000000 != 0, .NOFOLLOW = flags & 0x100 != 0 };
    }
    const accepted = 0x01000000 | directory | 0x20000 | 0xf00 | 0xf | sync | data_sync;
    if (flags & ~@as(u32, accepted) != 0 or flags & 3 == 3) return null;
    return .{
        .ACCMODE = @fromBackingInt(@intCast(flags & 3)),
        .CLOEXEC = flags & 0x01000000 != 0,
        .DIRECTORY = flags & directory != 0,
        .NOFOLLOW = flags & 0x100 != 0,
        .NOCTTY = flags & 0x20000 != 0,
        .NONBLOCK = flags & 4 != 0,
        .APPEND = flags & 8 != 0,
        .SYNC = flags & sync != 0,
        .DSYNC = flags & (sync | data_sync) != 0,
        .CREAT = flags & 0x200 != 0,
        .TRUNC = flags & 0x400 != 0,
        .EXCL = flags & 0x800 != 0,
    };
}

fn validateSpawn(pid: linux.pid_t, root: linux.fd_t, address: usize, replace: *bool, plan: *SpawnPlan, cwd: *WorkingDirectory, scratch: usize, capacity: *usize, restricted: bool) isize {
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
        if (flags & ~@as(u16, 0x404e) != 0) return syscallError(.NOSYS);
        replace.* = flags & 0x40 != 0; // POSIX_SPAWN_SETEXEC
        if (replace.* and flags & 0x400e != 0) return syscallError(.NOSYS);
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
fn writeExecArguments(pid: linux.pid_t, root: linux.fd_t, session: linux.pid_t, scratch: usize, capacity: usize, executable: [:0]const u8, cwd: []const u8, argv: usize, envp: usize, exec_policy_mask: u8, named_mach: []const u8, profile_wire: []const u8) ?[6]usize {
    const loader_path = "/proc/self/exe";
    const marker = @import("startup.zig").exec_argv0;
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

    var pointers: [512]usize = undefined;
    // Keep strings beyond the fixed-size argument vector.
    const executable_at = scratch + prefix.len + @sizeOf(@TypeOf(pointers));
    const cwd_at = executable_at + executable.len + 1;
    const named_mach_at = cwd_at + cwd.len + 1;
    const profile_at = named_mach_at + named_mach.len + 1;
    if (profile_at - scratch + profile_wire.len + 1 > capacity) return null;
    if (!writeGuest(pid, executable_at, executable[0 .. executable.len + 1]) or
        !writeGuest(pid, cwd_at, cwd) or !writeGuest(pid, cwd_at + cwd.len, &.{0}) or
        !writeGuest(pid, named_mach_at, named_mach) or !writeGuest(pid, named_mach_at + named_mach.len, &.{0}) or
        !writeGuest(pid, profile_at, profile_wire) or !writeGuest(pid, profile_at + profile_wire.len, &.{0})) return null;
    pointers[0..9].* = .{ scratch + marker_offset, scratch + root_offset, executable_at, scratch + session_offset, cwd_at, scratch + argc_offset, scratch + policy_offset, named_mach_at, profile_at };
    const argc = appendExecVector(pid, argv, pointers[9 .. pointers.len - 2]) orelse return null;
    _ = std.fmt.bufPrintSentinel(prefix[argc_offset..], "{d}", .{argc}, 0) catch return null;
    if (!writeGuest(pid, scratch, &prefix)) return null;
    // Pass guest environment strings as arguments to the loader. The Linux
    // execve environment stays empty, including during ELF initialization.
    const env_count = appendExecVector(pid, envp, pointers[9 + argc .. pointers.len - 2]) orelse return null;
    const count = 9 + argc + env_count;
    pointers[count] = 0;
    pointers[count + 1] = 0;
    const args_bytes = std.mem.sliceAsBytes(pointers[0 .. count + 2]);
    if (prefix.len + args_bytes.len > capacity) return null;
    const vector = scratch + prefix.len;
    if (!writeGuest(pid, vector, args_bytes)) return null;
    return .{ scratch, vector, vector + (count + 1) * @sizeOf(usize), 0, 0, 0 };
}

fn appendExecVector(pid: linux.pid_t, vector: usize, output: []usize) ?usize {
    if (vector == 0) return 0;
    for (0..output.len + 1) |index| {
        var value: usize = undefined;
        const address = std.math.add(usize, vector, index * @sizeOf(usize)) catch return null;
        if (!readGuest(pid, address, std.mem.asBytes(&value))) return null;
        if (value == 0) return index;
        if (index == output.len) return null;
        output[index] = value;
    }
    unreachable;
}

fn guestRestrictedDirents(pid: linux.pid_t, process: linux.pid_t, root: linux.fd_t, args: [6]usize, profile: sandbox_profile.Profile) !isize {
    const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
    if (fd < 0 or fd == root) return syscallError(.BADF);
    const copied = duplicateThreadDescriptor(process, pid, fd);
    if (linux.errno(copied) != .SUCCESS) return @bitCast(copied);
    const dir: filesystem.PinnedPath = .{ .fd = @intCast(copied) };
    defer dir.close();
    if (!dir.permits(root, sandbox_profile.file_read_data, profile))
        return syscallError(.PERM);
    var buffer: [16 * 1024]u8 = undefined;
    const count = linux.getdents64(dir.fd, &buffer, @intCast(@min(args[2] / 2, buffer.len)));
    if (linux.errno(count) != .SUCCESS) return @bitCast(count);
    var name: [linux.PATH_MAX]u8 = undefined;
    const canonical = dir.guestPath(root, &name) catch return syscallError(.PERM);
    return writeDirents(pid, root, .{ .host = buffer[0..count] }, count, args[1], args[2], args[3], std.mem.eql(u8, canonical, "/dev"));
}

const DirentSource = union(enum) {
    guest: usize,
    host: []const u8,

    fn read(self: DirentSource, pid: linux.pid_t, offset: usize, bytes: []u8) bool {
        switch (self) {
            .guest => |address| return readGuest(pid, address + offset, bytes),
            .host => |buffer| {
                @memcpy(bytes, buffer[offset..][0..bytes.len]);
                return true;
            },
        }
    }
};

fn writeDirents(pid: linux.pid_t, root: linux.fd_t, source: DirentSource, count: usize, guest_buffer: usize, capacity: usize, position: usize, dev_directory: bool) !isize {
    var record: [1048]u8 = undefined;
    var consumed: usize = 0;
    var produced: usize = 0;
    var cookie: u64 = 0;
    var dot_entry = false;
    const usable = capacity -| (if (capacity >= 1024) @as(usize, 4) else 0);
    while (consumed < count) {
        var header: [19]u8 = undefined;
        if (count - consumed < header.len or !source.read(pid, consumed, &header))
            return error.InvalidHostDirent;
        const length = std.mem.readInt(u16, header[16..18], .little);
        if (length <= header.len or length > count - consumed or length - header.len > record.len - 21)
            return error.InvalidHostDirent;
        const names = record[21..][0 .. length - header.len];
        if (!source.read(pid, consumed + header.len, names)) return error.InvalidHostDirent;
        const name_size = std.mem.indexOfScalar(u8, names, 0) orelse return error.InvalidHostDirent;
        if (name_size == 1 and names[0] == '.') dot_entry = true;
        const out_length = std.mem.alignForward(usize, 22 + name_size, 4);
        if (out_length > usable - produced) return error.GuestDirentOverflow;

        @memcpy(record[0..16], header[0..16]);
        cookie = std.mem.readInt(u64, header[8..16], .little);
        std.mem.writeInt(u16, record[16..18], @intCast(out_length), .little);
        std.mem.writeInt(u16, record[18..20], @intCast(name_size), .little);
        record[20] = header[18];
        @memset(record[21 + name_size .. out_length], 0);
        const out_address = std.math.add(usize, guest_buffer, produced) catch return syscallError(.FAULT);
        if (!writeGuest(pid, out_address, record[0..out_length])) return syscallError(.FAULT);
        produced += out_length;
        consumed += length;
    }
    if (dot_entry and dev_directory) {
        if (TerminalAlias.forProcess(pid, root)) |alias| {
            const size = std.mem.alignForward(usize, 22 + alias.length, 4);
            if (size <= usable - produced) {
                @memset(record[0..size], 0);
                std.mem.writeInt(u64, record[0..8], alias.stat.ino, .little);
                std.mem.writeInt(u64, record[8..16], cookie, .little);
                std.mem.writeInt(u16, record[16..18], @intCast(size), .little);
                std.mem.writeInt(u16, record[18..20], @intCast(alias.length), .little);
                record[20] = 2; // DT_CHR
                @memcpy(record[21..][0..alias.length], alias.name[0..alias.length]);
                const address = std.math.add(usize, guest_buffer, produced) catch return syscallError(.FAULT);
                if (!writeGuest(pid, address, record[0..size])) return syscallError(.FAULT);
                produced += size;
            }
        }
    }
    if (!writeGuest(pid, position, std.mem.asBytes(&cookie))) return syscallError(.FAULT);
    if (capacity >= 1024) {
        const flags: u32 = @intFromBool(count == 0);
        const out_address = std.math.add(usize, guest_buffer, usable) catch return syscallError(.FAULT);
        if (!writeGuest(pid, out_address, std.mem.asBytes(&flags))) return syscallError(.FAULT);
    }
    return @intCast(produced);
}

fn guestMounts(pid: linux.pid_t, root: linux.fd_t, out: usize, length: usize) isize {
    const capacity: i32 = @bitCast(@as(u32, @truncate(length)));
    if (capacity < 0) return syscallError(.INVAL);
    if (out == 0) return 1;
    if (capacity < @sizeOf(filesystem.Statfs64)) return 0;
    var stat: filesystem.Statfs64 = undefined;
    const result = stat.read(root);
    if (linux.errno(result) != .SUCCESS) return @bitCast(result);
    stat.setGuestRoot();
    return if (writeGuest(pid, out, std.mem.asBytes(&stat))) 1 else syscallError(.FAULT);
}

fn guestResourceLimit(pid: linux.pid_t, selector: usize, address: usize, set: bool) isize {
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

fn guestGetLogin(pid: linux.pid_t, root: linux.fd_t, address: usize, capacity: u32) isize {
    // XNU copies no more than MAXLOGNAME bytes from the session's login slot.
    var login: [255]u8 = @splat(0);
    const length = @min(capacity, login.len);
    if (length == 0) return 0;
    filesystem.readLoginName(root, linux.getuid(), &login);
    return if (writeGuest(pid, address, login[0..length])) 0 else syscallError(.FAULT);
}

fn guestDeviceType(pid: linux.pid_t, process: linux.pid_t, root: linux.fd_t, fd: linux.fd_t, address: usize) isize {
    var stat: filesystem.Stat64 = undefined;
    const status = readGuestDescriptorStat(pid, root, fd, &stat);
    if (linux.errno(status) != .SUCCESS) return @bitCast(status);
    const kind: i32 = switch (stat.mode & linux.S.IFMT) {
        linux.S.IFBLK => 2, // D_DISK
        linux.S.IFCHR => blk: {
            const opened = duplicateThreadDescriptor(process, pid, fd);
            if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
            const device: linux.fd_t = @intCast(opened);
            defer _ = linux.close(device);
            var termios: terminal.KernelTermios = undefined;
            const result = linux.ioctl(device, 0x5401, @intFromPtr(&termios)); // TCGETS
            break :blk switch (linux.errno(result)) {
                .SUCCESS => 3, // D_TTY
                .NOTTY => 0, // Character device without a specific Darwin type.
                else => return @bitCast(result),
            };
        },
        else => return syscallError(.NOTTY),
    };
    return if (writeGuest(pid, address, std.mem.asBytes(&kind))) 0 else syscallError(.FAULT);
}

fn guestTermios(pid: linux.pid_t, process: linux.pid_t, root: linux.fd_t, descriptor: usize, command: usize, address: usize) isize {
    const guest_fd: i32 = @bitCast(@as(u32, @truncate(descriptor)));
    if (guest_fd < 0 or guest_fd == root) return syscallError(.BADF);
    const opened = duplicateThreadDescriptor(process, pid, guest_fd);
    if (linux.errno(opened) != .SUCCESS) return @bitCast(opened);
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    var current: terminal.KernelTermios = undefined;
    const result = linux.ioctl(fd, 0x5401, @intFromPtr(&current)); // TCGETS
    if (linux.errno(result) != .SUCCESS) return @bitCast(result);
    if (command == 0x40487413) {
        const guest = current.toDarwin();
        return if (writeGuest(pid, address, std.mem.asBytes(&guest))) 0 else syscallError(.FAULT);
    }
    var guest: terminal.DarwinTermios = undefined;
    if (!readGuest(pid, address, std.mem.asBytes(&guest))) return syscallError(.FAULT);
    current.applyDarwin(guest);
    const request_number: u32 = 0x5402 + @as(u32, @intCast((command & 0xff) - 20));
    // The tracer may be in a background process group while the guest owns
    // the terminal. Do not stop the host job for a guest termios update.
    var mask = linux.sigemptyset();
    var previous: linux.sigset_t = undefined;
    linux.sigaddset(&mask, .TTOU);
    const masked = linux.sigprocmask(linux.SIG.BLOCK, &mask, &previous);
    if (linux.errno(masked) != .SUCCESS) return @bitCast(masked);
    defer _ = linux.sigprocmask(linux.SIG.SETMASK, &previous, null);
    return @bitCast(linux.ioctl(fd, request_number, @intFromPtr(&current)));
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

fn guestProcInfo(pid: linux.pid_t, root: linux.fd_t, session: linux.pid_t, tracer_session: linux.pid_t, processes: *const TraceProcesses, task: *const TraceState, args: [6]usize, kernel_log: *const sysctl.KernelMessages) isize {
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
            var entry: [1]guest_process.Entry = undefined;
            if (guest_process.snapshotViewWithRoots(session, jobSnapshotRoots(processes, task, &job_pids), task.namespace_pid != null, 1, target, &entry) != 1) return syscallError(.SRCH);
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

fn guestProcessList(pid: linux.pid_t, session: linux.pid_t, roots: []const linux.pid_t, isolated: bool, selector: u32, flag: u32, output: usize, length: usize) isize {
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

const DeviceAlias = struct {
    path: [:0]const u8,
    read_only: bool = false,
    descriptor: ?linux.fd_t = null,
};

fn guestDevicePath(pid: linux.pid_t, root: linux.fd_t, path: []const u8, output: *[64]u8) ?DeviceAlias {
    const name = std.mem.trimStart(u8, path, "/");
    // The guest console is the launch's diagnostic stream.
    const descriptor: ?linux.fd_t = if (std.mem.eql(u8, name, "dev/stdin"))
        0
    else if (std.mem.eql(u8, name, "dev/stdout"))
        1
    else if (std.mem.eql(u8, name, "dev/stderr") or std.mem.eql(u8, name, "dev/console"))
        2
    else if (std.mem.startsWith(u8, name, "dev/fd/")) blk: {
        const number = name["dev/fd/".len..];
        if (number.len == 0) return null;
        for (number) |digit| {
            if (!std.ascii.isDigit(digit)) return null;
        }
        const fd = std.fmt.parseInt(linux.fd_t, number, 10) catch return null;
        if (fd == root) return null;
        break :blk fd;
    } else null;
    if (descriptor) |fd| return .{
        .path = std.fmt.bufPrintSentinel(output, "/proc/{d}/fd/{d}", .{ pid, fd }, 0) catch unreachable,
        .descriptor = fd,
    };
    for ([_][:0]const u8{ "/dev/null", "/dev/zero", "/dev/tty" }) |host| {
        if (std.mem.eql(u8, name, host[1..])) return .{ .path = host };
    }
    for ([_][:0]const u8{ "/dev/random", "/dev/urandom" }) |host| {
        if (std.mem.eql(u8, name, host[1..])) return .{ .path = host, .read_only = true };
    }
    if (!std.mem.startsWith(u8, name, "dev/ttys")) return null;
    const alias = TerminalAlias.forProcess(pid, root) orelse return null;
    if (!std.mem.eql(u8, name["dev/".len..], alias.name[0..alias.length])) return null;
    return .{ .path = std.fmt.bufPrintSentinel(output, "/proc/{d}/fd/{d}", .{ pid, alias.fd }, 0) catch return null };
}
