const JobChannel = @import("JobChannel.zig");
const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const ptrace = linux.PTRACE;
const arm = builtin.cpu.arch == .aarch64;
pub const trace_options = ptrace.O.TRACESYSGOOD | ptrace.O.EXITKILL | ptrace.O.TRACEFORK | ptrace.O.TRACECLONE |
    ptrace.O.TRACEEXEC | ptrace.O.TRACEEXIT | (if (arm) @as(u32, ptrace.O.TRACESECCOMP) else 0);
const coreaudiod_path = "/usr/sbin/coreaudiod";
const coreaudio_service = "org.puredarwin.audio.coreaudiod";
const configd_path = "/usr/libexec/configd";
pub const configd_service = "com.apple.SystemConfiguration.configd";
const trustd_path = "/usr/libexec/trustd";
const secd_path = "/usr/libexec/secd";
pub const secd_service = "com.apple.securityd.xpc";
const notifyd_path = "/usr/sbin/notifyd";
pub const notifyd_service = "com.apple.system.notification_center";
const mdnsd_path = "/usr/sbin/mdnsd";
const mdnsd_service = "com.apple.mDNSResponder";
/// mdnsd has no Mach service. It is ready when its socket exists.
const mdnsd_socket = "var/run/mDNSResponder";
const SecretService = @import("SecretService.zig");
const TaskSpace = @import("mach_server/TaskSpace.zig");
const MachServer = @import("mach_server/MachServer.zig");
const MachArea = @import("mach_server/Area.zig");
const darwin_errno = @import("darwin_errno.zig");
pub const host_keychain_endpoint: mach.Endpoint = .{ .task = 0, .name = 1 };
// x86_64 machine-dependent call 3, thread_fast_set_cthread_self64.
const x86_set_tsd_base = 0x03000003;
pub const pthread_clone_flags = linux.CLONE.VM | linux.CLONE.FS | linux.CLONE.FILES | linux.CLONE.SIGHAND | linux.CLONE.THREAD | linux.CLONE.SYSVSEM;
pub const workqueue_stack_size = 512 * 1024;
pub const workqueue_event_capacity = 16; // WQ_KEVENT_LIST_LEN
const loader = @import("macho.zig");
const filesystem = @import("filesystem.zig");
const mach = @import("mach.zig");
const Framebuffer = @import("Framebuffer.zig");
const memory_backing = @import("MachMemoryBacking.zig");
const TraceMemory = @import("TraceMemory.zig");
const exec_handoff = @import("ExecHandoff.zig");
const guest_process = @import("process.zig");
const library_overlay = @import("library_overlay.zig");
const cpu = @import("cpu.zig");
const sysctl = @import("sysctl.zig");
const routes = @import("routes.zig");
const commpage = @import("commpage.zig");
const syscall_gate = @import("syscall_gate.zig");

const descriptor_notification = @import("descriptor_notification.zig");
const sandbox_profile = @import("sandbox_profile.zig");

const trace_events = @import("trace/events.zig");
const trace_gpu = @import("trace/gpu.zig");
const trace_usb = @import("trace/usb.zig");
const trace_guest_memory = @import("trace/guest_memory.zig");
const trace_mach_traps = @import("trace/mach_traps.zig");
const mach_rpc = @import("trace/mach_rpc.zig");
const trace_mach = @import("trace/mach.zig");
const trace_foreign_task = @import("trace/foreign_task.zig");
const trace_pages = @import("trace/pages.zig");
pub const library_patches = @import("trace/library_patches.zig");
const guest_syscall = @import("trace/guest_syscall.zig");
const InstructionIslands = @import("InstructionIslands.zig");
const GuestPages = @import("GuestPages.zig");
const trace_paths = @import("trace/paths.zig");
const trace_processes = @import("trace/processes.zig");
const volume_mount = @import("trace/volume_mount.zig");
const trace_sockets = @import("trace/sockets.zig");
const trace_syscall_exit = @import("trace/syscall_exit.zig");
const trace_syscalls_events = @import("trace/syscalls_events.zig");
const trace_syscalls_files = @import("trace/syscalls_files.zig");
const trace_syscalls_tasks = @import("trace/syscalls_tasks.zig");

const DarwinEventQos = trace_events.DarwinEventQos;
const EventBatch = trace_events.EventBatch;
const EventFormat = trace_events.EventFormat;
const EventRegistration = trace_events.EventRegistration;
const EventSource = trace_events.EventSource;
const Workqueue = trace_events.Workqueue;
const jobSnapshotRoots = trace_events.jobSnapshotRoots;
const publishProcessEvent = trace_events.publishProcessEvent;
const resolveGuestPid = trace_events.resolveGuestPid;
const serviceWorkqueueSources = trace_events.serviceWorkqueueSources;
const triggerEventSource = trace_events.triggerEventSource;
const guestRenderDevices = trace_gpu.guestRenderDevices;
const readGuest = trace_guest_memory.readGuest;
const writeGuest = trace_guest_memory.writeGuest;
const writeGuestForced = trace_guest_memory.writeGuestForced;
const BootstrapRegistry = trace_mach.BootstrapRegistry;
const KeychainJob = trace_mach.KeychainJob;
const MachBackingMap = trace_mach.MachBackingMap;
const MachMapping = trace_mach.MachMapping;
const MachMemoryEntry = trace_mach.MachMemoryEntry;
const MachReceive = trace_mach.MachReceive;
const MachSendWait = trace_mach.MachSendWait;
const MappedMemory = trace_mach.MappedMemory;
const ParkedStop = trace_mach.ParkedStop;
const MachExceptionHandler = trace_mach.MachExceptionHandler;
const MachExceptionWait = trace_mach.MachExceptionWait;
const raiseMachException = trace_mach.raiseMachException;
const RegisteredPort = trace_mach.RegisteredPort;
const deinitMachMemory = trace_mach.deinitMachMemory;
const deliverPortNotifications = trace_mach.deliverPortNotifications;
const readyParkedStop = trace_mach.readyParkedStop;
const removeBootstrapServices = trace_mach.removeBootstrapServices;
const WorkingDirectory = trace_paths.WorkingDirectory;
const readGuestPath = trace_paths.readGuestPath;
const DesktopJob = trace_processes.DesktopJob;
const FatalSignals = trace_processes.FatalSignals;
const GuestSandbox = trace_processes.GuestSandbox;
const GuestService = trace_processes.GuestService;
const GuestSignal = trace_processes.GuestSignal;
const GuestSignalAction = trace_processes.GuestSignalAction;
const GuestSignalFrame = trace_processes.GuestSignalFrame;
const GuestSignalStack = trace_processes.GuestSignalStack;
const SpawnPlan = trace_processes.SpawnPlan;
const completeSpawn = trace_processes.completeSpawn;
const darwinWaitSignal = trace_processes.darwinWaitSignal;
const darwinWaitStatus = trace_processes.darwinWaitStatus;
const dispatchJob = trace_processes.dispatchJob;
const dropFatalSignals = trace_processes.dropFatalSignals;
const guestProcessList = trace_processes.guestProcessList;
const hostSignal = trace_processes.hostSignal;
const instructionPointer = trace_processes.instructionPointer;
const isJobStop = trace_processes.isJobStop;
const needsOnlyMetadataChecks = trace_processes.needsOnlyMetadataChecks;
const prepareSignalHandler = trace_processes.prepareSignalHandler;
const returnsFromSignalHandler = trace_processes.returnsFromSignalHandler;
const serviceForTask = trace_processes.serviceForTask;
const setDarwinEntry = trace_processes.setDarwinEntry;
const setStackPointer = trace_processes.setStackPointer;
const stackPointer = trace_processes.stackPointer;
const startGuestService = trace_processes.startGuestService;
const DarwinSocketMessage = trace_sockets.DarwinSocketMessage;
const SocketSignalOptions = trace_sockets.SocketSignalOptions;
const UnixBinding = trace_sockets.UnixBinding;
const X11 = @import("X11.zig");
const ArmEmulation = @import("ArmEmulation.zig");
const nt_prfpreg = 2;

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

pub const Registers = if (arm) ArmRegisters else X86Registers;
const SyscallInfo = extern struct {
    op: u8,
    arch: u32,
    instruction_pointer: u64,
    stack_pointer: u64,
    data: [8]u64,
};

pub fn request(op: u32, pid: linux.pid_t, address: usize, data: usize) !void {
    switch (linux.errno(linux.ptrace(op, pid, address, data, 0))) {
        .SUCCESS => {},
        .SRCH => return error.TraceeUnavailable,
        else => return error.TraceFailed,
    }
}

/// Resume a stopped thread. On arm64 a seccomp stop reports each syscall
/// entry, so only a thread inside a syscall asks for the exit stop. A thread
/// in the native launcher is traced with syscall stops until it enters the guest.
pub fn resumeTracee(pid: linux.pid_t, state: *const TraceState) !void {
    try resumeWithSignal(pid, state, 0);
}

pub fn resumeWithSignal(pid: linux.pid_t, state: *const TraceState, signal: usize) !void {
    const stop_at_exit = !arm or state.pending or state.loader_exec != null;
    try request(if (stop_at_exit) ptrace.SYSCALL else ptrace.CONT, pid, 0, signal);
}

/// Resume a thread outside a syscall so that it stops at its next syscall entry.
pub fn resumeToEntry(pid: linux.pid_t) !void {
    try request(if (arm) ptrace.CONT else ptrace.SYSCALL, pid, 0, 0);
}

pub fn installArmTraceFilter() bool {
    const Program = extern struct { length: u16, instructions: [*]const syscall_gate.Instruction };
    const instructions = syscall_gate.filter(descriptor_notification.syscall_number, descriptor_notification.call_marker);
    const program: Program = .{ .length = instructions.len, .instructions = &instructions };
    if (linux.errno(linux.prctl(38, 1, 0, 0, 0)) != .SUCCESS) return false; // PR_SET_NO_NEW_PRIVS
    return linux.errno(linux.seccomp(linux.SECCOMP.SET_MODE_FILTER, 0, &program)) == .SUCCESS;
}

pub fn readRegisters(pid: linux.pid_t, regs: *Registers) !void {
    var iov: std.posix.iovec = .{ .base = @ptrCast(regs), .len = @sizeOf(Registers) };
    try request(ptrace.GETREGSET, pid, 1, @intFromPtr(&iov)); // NT_PRSTATUS
    if (iov.len != @sizeOf(Registers)) return error.UnexpectedRegisters;
}

pub fn writeRegisters(pid: linux.pid_t, regs: *Registers) !void {
    var iov: std.posix.iovec = .{ .base = @ptrCast(regs), .len = @sizeOf(Registers) };
    try request(ptrace.SETREGSET, pid, 1, @intFromPtr(&iov));
}

pub fn wait(pid: linux.pid_t) !u32 {
    var status: i32 = undefined;
    while (true) {
        switch (linux.errno(linux.waitpid(pid, &status, 0))) {
            .SUCCESS => return @bitCast(status),
            .INTR => continue,
            else => return error.WaitFailed,
        }
    }
}

pub fn killAndReap(pid: linux.pid_t) void {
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

/// The host UUID for gethostuuid. CoreFoundation uses it to name ByHost
/// preferences, thus the value stays the same for each host. The guest gets
/// a hash of the host machine ID and never the machine ID.
fn hostUuid() [16]u8 {
    const Sha256 = std.crypto.hash.sha2.Sha256;
    var hash = Sha256.init(.{});
    hash.update("brackish gethostuuid\x00");
    var machine_id: [64]u8 = undefined;
    const opened = linux.open("/etc/machine-id", .{ .CLOEXEC = true }, 0);
    if (linux.errno(opened) == .SUCCESS) {
        const fd: linux.fd_t = @intCast(opened);
        defer _ = linux.close(fd);
        const count = linux.read(fd, &machine_id, machine_id.len);
        if (linux.errno(count) == .SUCCESS) hash.update(machine_id[0..count]);
    }
    var digest: [Sha256.digest_length]u8 = undefined;
    hash.final(&digest);
    var uuid = digest[0..16].*;
    // Name-based UUID version 5 and the RFC 4122 variant.
    uuid[6] = (uuid[6] & 0x0f) | 0x50;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
    return uuid;
}

fn guestGethostuuid(pid: linux.pid_t, address: usize) isize {
    if (address == 0) return -@as(isize, @backingInt(linux.E.FAULT));
    const uuid = hostUuid();
    if (!writeGuest(pid, address, &uuid)) return -@as(isize, @backingInt(linux.E.FAULT));
    return 0;
}

pub fn setArguments(regs: *Registers, args: [6]usize) void {
    if (arm) {
        regs.x[0..6].* = args;
    } else {
        regs.rdi, regs.rsi, regs.rdx, regs.r10, regs.r8, regs.r9 = args;
    }
}

pub fn syscallArguments(regs: Registers) [6]usize {
    return if (arm) regs.x[0..6].* else .{ regs.rdi, regs.rsi, regs.rdx, regs.r10, regs.r8, regs.r9 };
}

/// Forget the guest thread that used this area, so a stale thread pointer cannot match it.
fn clearAreaOwner(pid: linux.pid_t, id: usize) void {
    const zero: [8]u8 = @splat(0);
    _ = writeGuest(pid, MachArea.address(id) + MachArea.header_offset, &zero);
}

pub fn machNumber(comptime ordinal: usize) usize {
    return if (arm) 0 -% ordinal else 0x01000000 | ordinal;
}

pub fn bsdNumber(comptime ordinal: usize) usize {
    return bsdOrdinal(ordinal);
}

fn bsdOrdinal(ordinal: usize) usize {
    return if (arm) ordinal else 0x02000000 | ordinal;
}

pub const Redirect = struct {
    number: usize,
    args: [6]usize,
};

/// Rewrite a call that names another call. Indirect syscall 0 takes the
/// target number first. The guarded descriptor calls take a guard second and
/// then the arguments of the plain call. Argument `seventh` follows the
/// sixth argument register.
pub fn redirectCall(number: usize, args: [6]usize, seventh: usize) ?Redirect {
    switch (number) {
        bsdNumber(0) => {
            const target = args[0];
            // Targets that need the seventh and eighth registers cannot be shifted.
            if (target == 0 or target > 0x1fff or target == 305 or target == 374 or target == 375) return null;
            return .{ .number = bsdOrdinal(target), .args = .{ args[1], args[2], args[3], args[4], args[5], seventh } };
        },
        bsdNumber(441) => return .{ .number = bsdNumber(5), .args = .{ args[0], args[3], args[4], 0, 0, 0 } },
        bsdNumber(484) => return .{ .number = bsdNumber(5), .args = .{ args[0], args[3], seventh, 0, 0, 0 } },
        bsdNumber(485) => return .{ .number = bsdNumber(4), .args = .{ args[0], args[2], args[3], 0, 0, 0 } },
        bsdNumber(486) => return .{ .number = bsdNumber(154), .args = .{ args[0], args[2], args[3], args[4], 0, 0 } },
        bsdNumber(487) => return .{ .number = bsdNumber(121), .args = .{ args[0], args[2], args[3], 0, 0, 0 } },
        else => return null,
    }
}

/// Read the argument after the sixth register. Arm64 passes it in x6. On
/// x86_64 it is the first stack word above the return address.
pub fn seventhArgument(pid: linux.pid_t, regs: Registers) usize {
    if (arm) return regs.x[6];
    var word: usize = 0;
    _ = readGuest(pid, regs.rsp +% @sizeOf(usize), std.mem.asBytes(&word));
    return word;
}

test "redirectCall shifts indirect and guarded arguments" {
    const indirect = redirectCall(bsdNumber(0), .{ 4, 1, 2, 3, 4, 5 }, 6).?;
    try std.testing.expectEqual(bsdNumber(4), indirect.number);
    try std.testing.expectEqualSlices(usize, &.{ 1, 2, 3, 4, 5, 6 }, &indirect.args);
    try std.testing.expectEqual(null, redirectCall(bsdNumber(0), .{ 0, 1, 2, 3, 4, 5 }, 0));
    try std.testing.expectEqual(null, redirectCall(bsdNumber(0), .{ 305, 1, 2, 3, 4, 5 }, 0));
    const open = redirectCall(bsdNumber(484), .{ 10, 11, 12, 13, 14, 15 }, 16).?;
    try std.testing.expectEqual(bsdNumber(5), open.number);
    try std.testing.expectEqualSlices(usize, &.{ 10, 13, 16, 0, 0, 0 }, &open.args);
    const write = redirectCall(bsdNumber(486), .{ 3, 0, 0x1000, 8, 64, 0 }, 0).?;
    try std.testing.expectEqual(bsdNumber(154), write.number);
    try std.testing.expectEqualSlices(usize, &.{ 3, 0x1000, 8, 64, 0, 0 }, &write.args);
    try std.testing.expectEqual(null, redirectCall(bsdNumber(3), .{ 0, 0, 0, 0, 0, 0 }, 0));
}

/// The arm64 platform call, 0x80000000 read as a 32-bit int.
const platform_syscall: usize = 0xffffffff80000000;

fn isMachTrap(number: usize) bool {
    return if (arm) number > std.math.maxInt(isize) else number >> 24 == 1;
}

pub fn syscallError(err: linux.E) isize {
    return -@as(isize, @backingInt(err));
}

pub fn darwinErrno(err: linux.E) usize {
    return darwin_errno.fromLinux(@intCast(@backingInt(err)));
}

test "Darwin socket errors preserve network reachability failures" {
    try std.testing.expectEqual(@as(usize, 50), darwinErrno(.NETDOWN));
    try std.testing.expectEqual(@as(usize, 51), darwinErrno(.NETUNREACH));
    try std.testing.expectEqual(@as(usize, 64), darwinErrno(.HOSTDOWN));
    try std.testing.expectEqual(@as(usize, 65), darwinErrno(.HOSTUNREACH));
}

pub const DarwinTimeval = extern struct {
    sec: i64,
    usec: i32,
    padding: u32 = 0,
};

pub fn guestGettimeofday(pid: linux.pid_t, args: [6]usize) isize {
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

    fn access(self: *GuestKernelIdentity, pid: linux.pid_t, guest_init: bool, root: bool, mib: [2]u32, args: [6]usize) ?isize {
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
        } else if (!guest_init and !root) return syscallError(.PERM);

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

pub fn guestSysctl(pid: linux.pid_t, session: linux.pid_t, tracer_session: linux.pid_t, processes: *const TraceProcesses, task: *const TraceState, number: usize, args: [6]usize, topology: cpu.Topology, gpu_devices: []const filesystem.RenderDevice, identity: *GuestKernelIdentity) isize {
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
            if (components.len != 3) return syscallError(.INVAL);
            const known = if (resolveGuestPid(processes, task, mib[2])) |host| guest_process.contains(session, host) or trace_foreign_task.knownTask(processes, host) else trace_foreign_task.zombieHostPid(processes, mib[2]) != null;
            if (!known) return syscallError(.INVAL);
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
    if (identity.access(pid, task.guest_init, guestEuid(task) == 0, mib, args)) |result| return result;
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

pub const PsynchMutexTicket = struct {
    address: usize,
    number: u32,
    owner: u32,

    pub fn isReady(self: PsynchMutexTicket, generation: u32) bool {
        const available = (generation & 0xffffff00) +% self.owner;
        return @as(i32, @bitCast(available -% self.number)) >= 0;
    }
};

/// A reader or writer that waits for its ticket in a Darwin rwlock.
pub const PsynchRwTicket = struct {
    number: usize,
    ticket: u32,
    exclusive: bool,

    pub const count_mask: u32 = 0xffffff00;
    pub const increment: u32 = 0x100;
    pub const kernel_bit: u32 = 0x01;
    pub const exclusive_bit: u32 = 0x02;
    pub const handoff_bit: u32 = 0x02;

    /// Return the grant word when the S and U words let this ticket run.
    pub fn grant(self: PsynchRwTicket, granted: u32, released: u32) ?u32 {
        if (granted & handoff_bit == 0 or granted & count_mask != released or released +% increment != self.ticket) return null;
        return increment | kernel_bit | if (self.exclusive) exclusive_bit else 0;
    }
};

/// Return the guest address of the S word of a pthread rwlock. The L, S and U
/// words start at the first 16-byte boundary at or after offset 32.
pub fn rwlockSequenceAddress(rwlock: usize) ?usize {
    const start = std.math.add(usize, rwlock, 32 + 15) catch return null;
    return std.math.add(usize, start & ~@as(usize, 15), 4) catch null;
}

test "rwlock tickets are granted in order" {
    const writer: PsynchRwTicket = .{ .number = 307, .ticket = 0x300, .exclusive = true };
    try std.testing.expectEqual(@as(?u32, 0x103), writer.grant(0x202, 0x200));
    try std.testing.expectEqual(@as(?u32, null), writer.grant(0x202, 0x100));
    try std.testing.expectEqual(@as(?u32, null), writer.grant(0x200, 0x200));
    const reader: PsynchRwTicket = .{ .number = 306, .ticket = 0x300, .exclusive = false };
    try std.testing.expectEqual(@as(?u32, 0x101), reader.grant(0x202, 0x200));
    try std.testing.expectEqual(@as(?usize, 0x1024), rwlockSequenceAddress(0x1000));
    try std.testing.expectEqual(@as(?usize, 0x1034), rwlockSequenceAddress(0x1001));
    try std.testing.expectEqual(@as(?usize, null), rwlockSequenceAddress(std.math.maxInt(usize)));
}

pub fn psynchMutexWakeArguments(address: usize, flags: u32, generation: u32) [6]usize {
    const owner: u32 = if ((flags >> 6) & 7 == 1) 0x100 else 0;
    const ticket = (generation & 0xffffff00) +% owner;
    const mask = @as(u32, 1) << @as(u5, @truncate(ticket >> 8));
    const op: u32 = @bitCast(linux.FUTEX_OP{ .cmd = .WAKE_BITSET, .private = (flags & 0x30) != 0x10 });
    return .{ address, op, std.math.maxInt(i32), 0, 0, mask };
}

pub const PthreadRegistration = struct {
    entry: usize,
    workqueue_entry: usize,
    object_size: usize,
    tsd_offset: u32 = 0,
    thread_port_offset: u32 = 0,

    pub fn read(pid: linux.pid_t, args: [6]usize) error{ Invalid, Fault }!PthreadRegistration {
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

pub const DarwinSemaphoreSet = extern struct {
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

pub const LinuxSemaphoreSet = extern struct {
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

    pub fn darwin(self: LinuxSemaphoreSet) DarwinSemaphoreSet {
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

/// A receive that waits in the shim on the reply word of its area.
pub const ShimWait = struct { name: u32, area: u16 };

pub const TraceState = struct {
    // Branch islands for patched instructions. Only the thread group leader uses it.
    islands: InstructionIslands.Table = .{},
    named_semaphore_handles: std.ArrayList(?u32) = .empty,
    executable_identity: ?[32]u8 = null,
    parked_stop: ?ParkedStop = null,
    return_semaphore_set: ?usize = null,
    guest_sandbox: ?GuestSandbox = null,
    thread_group: ?linux.pid_t = null,
    scratch_slot: usize = 0,
    new_thread: ?PthreadStart = null,
    // The guest buffer for the thread_create_running reply, and the new thread's port.
    mach_thread_reply: ?struct { address: usize, receive_size: u32, port: u32 = 0 } = null,
    workqueue_worker: ?PthreadStart = null,
    workqueue_idle_since: ?u64 = null,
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
    // Mach thread control from other threads. A suspended thread waits at
    // the stop from PTRACE_INTERRUPT and runs no guest code.
    suspend_count: u32 = 0,
    interrupt_pending: bool = false,
    terminate_requested: bool = false,
    // A syscall instruction in the task. The thread runs it to exit.
    exit_instruction: usize = 0,
    // Guest registers at the current syscall entry. After a skipped entry,
    // pc points at the syscall instruction.
    syscall_registers: Registers = std.mem.zeroes(Registers),
    /// A BSD syscall that a signal interrupted with a Linux restart code. The
    /// signal stop that follows decides if the syscall runs again.
    interrupted_syscall: ?InterruptedSyscall = null,
    entry_skipped: bool = false,
    replaced_registers: ?Registers = null,
    // The thread this thread waits for in a thread message. holds is true
    // when the wait added a suspend that the message must remove.
    thread_stop_wait: ?struct { thread: linux.pid_t, holds: bool } = null,
    pending: bool = false,
    emulated_result: ?isize = null,
    darwin_errno_override: ?u16 = null,
    translate_mapping: bool = false,
    page_run: ?trace_pages.Run = null,
    positioned_write: ?struct {
        stage: enum { opening, writing, closing } = .opening,
        args: [6]usize,
        mask: linux.sigset_t,
        syscall_register: usize,
        descriptor: usize = 0,
        result: isize = 0,
    } = null,
    pthread_registration: ?PthreadRegistration = null,
    // Set when the open that is running can give a plain descriptor.
    mark_plain_open: bool = false,
    workqueue: Workqueue = .{},
    semaphore_wait: ?SemaphoreWait = null,
    destroyed_semaphore: ?u32 = null,
    restore_args: ?[6]usize = null,
    vm_allocate: ?[6]usize = null,
    mmap_retry: ?struct { args: [6]usize, alignment: usize, remaining: u8 = 32, allow_kernel_choice: bool = false } = null,
    // The flock stage of a Darwin open with O_SHLOCK or O_EXLOCK.
    open_lock: ?struct { operation: u32, stage: enum { open, lock, close } = .open, descriptor: i32 = -1, failure: isize = 0 } = null,
    iokit_property_data: mach.IOKitProperty = .{},
    jit_write_protect: u64 = 0,
    mach_out_of_line: ?enum { processor_info, processor_ports, task_threads, iokit_property, port_set_members } = null,
    mach_port_set_members: ?[]u32 = null,
    memory_entries: std.ArrayList(MachMemoryEntry) = .empty,
    /// The Mach port space. Only the task state uses it.
    mach_space: ?*TaskSpace = null,
    exception_port_metadata: [mach.exception_type_count]mach.ExceptionPortMetadata = @splat(.{}),
    /// The task exception handlers. Only the task state has them.
    exception_handlers: [mach.exception_type_count]?MachExceptionHandler = @splat(null),
    /// The handlers of this thread. A thread handler comes before the task handler.
    thread_exception_handlers: [mach.exception_type_count]?MachExceptionHandler = @splat(null),
    /// The exception of a fault while the thread waits for the handler's reply.
    mach_exception: ?MachExceptionWait = null,
    /// The IDs of a task that runs as another user than the tracer. Only the
    /// task state has them. Null means the tracer's IDs.
    guest_credentials: ?GuestCredentials = null,
    task_generation: u32 = 0,
    namespace_pid: ?linux.pid_t = null,
    guest_init: bool = false,
    audit_pid_version: u32 = 0,
    task_category: u32 = 0,
    /// True after the kernel log has a keychain query that the host bridge cannot serve.
    keychain_query_logged: bool = false,
    thread_port_refs: u16 = 0,
    thread_port_name: u32 = mach.thread_port,
    bootstrap_port: union(enum) { builtin, none, endpoint: mach.Endpoint } = .builtin,
    /// The bootstrap port of the first job that launchd started, which is its root bootstrap.
    launchd_root_bootstrap: ?mach.Endpoint = null,
    registered_ports: [3]RegisteredPort = @splat(.none),
    special_ports: [mach.special_port_slots]?mach.Endpoint = @splat(null),
    timer_wait: ?MachReceive = null,
    /// A thread is a receiver of its task while `timer_wait` or `shim_wait` is set.
    shim_wait: ?ShimWait = null,
    mach_send_wait: ?MachSendWait = null,
    mach_send_deadline: ?u64 = null,
    mach_receive_mapping: ?struct {
        receive: MachReceive,
        length: usize,
        cleanup_result: ?isize = null,
    } = null,
    mach_deadline_wait: bool = false,
    mach_mappings: std.ArrayList(MachMapping) = .empty,
    removed_mapping: ?struct { start: usize, end: usize, mmap: bool = false } = null,
    next_memory_port: u32 = mach.memory_port_base,
    memory_call: ?struct { message: usize, size: usize, protection: u32, maximum: u32, inherit_on_fork: bool, framebuffer_connection: ?u32 = null, backing: ?*MappedMemory = null, offset: usize = 0, remap: bool = false, planned: bool = false } = null,
    framebuffer_unmap_message: ?usize = null,
    backing_map: ?MachBackingMap = null,
    memory_advice: ?struct {
        address: usize,
        size: usize,
        /// The host pages that hold the mapping. Advice and protection changes need whole host pages.
        host: GuestPages.Range,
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
    unix_socket_retry: ?struct {
        stage: enum { open, socket_call, close } = .open,
        operation: linux.SYS,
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
    return_socket_dont_fragment: ?u32 = null,
    return_pending_signals: bool = false,
    return_waited_signal: bool = false,
    return_interval_timer: ?usize = null,
    ulock: ?enum { wait, wake } = null,
    ulock_no_errno: bool = false,
    psynch_mutex_wait: ?PsynchMutexTicket = null,
    psynch_rw_wait: ?PsynchRwTicket = null,
    return_plain_value: bool = false,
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
    guest_pages: ?GuestPages = null,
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
    /// True until the first seccomp stop of a launcher the tracer started.
    launching: bool = false,
    writing_kernel_log: bool = false,
    job_client: ?linux.fd_t = null,
    /// The descriptor listener of a task that a job started. Other tasks use the main one.
    descriptor_listener: ?linux.fd_t = null,
    loader_exec: ?union(enum) {
        starting,
        waiting: memory_backing.Rendezvous,
        mapped,
        entering: struct { entry: usize, stack: usize, cwd: WorkingDirectory, identity: [32]u8 },
    } = null,
    working_directory: WorkingDirectory,
    signal_actions: [32]GuestSignalAction = @splat(.{}),
};

pub const PthreadStart = struct {
    registration: PthreadRegistration = .{ .entry = 0, .workqueue_entry = 0, .object_size = 0 },
    args: [6]usize = @splat(0),
    slot: usize,
    worker_flags: ?usize = null,
    worker_event: ?DarwinEventQos = null,
    worker_idle: bool = false,
    mach_state: ?MachThreadState = null,
};

/// The arm64 registers that thread_create_running gives a new thread.
pub const MachThreadState = struct {
    x: [29]u64,
    fp: u64,
    lr: u64,
    sp: u64,
    pc: u64,
};

pub const SlotMask = @Int(.unsigned, TraceMemory.max_slots);
pub const scratch_slots = @bitSizeOf(SlotMask);

pub fn slotBit(slot: usize) SlotMask {
    return @as(SlotMask, 1) << @intCast(slot);
}

pub const TraceProcesses = std.AutoHashMapUnmanaged(linux.pid_t, TraceState);
// Darwin unfair locks reserve bit zero for the uncontended owner name.
pub const thread_port_base: u32 = 0x90000003;
pub const thread_port_limit: u32 = 0xa0000000;

const SemaphoreWait = struct {
    endpoint: mach.Endpoint,
    slot: usize,
    sequence: u64,
    result: ?isize = null,
};

pub const NamedSemaphores = struct {
    pub const handle_base = 0x100000;
    pub const value_max = 32767;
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

    pub fn collect(self: *NamedSemaphores, index: u32) void {
        const item = self.entries.items[index].?;
        if (item.name == null and item.references == 0 and item.waiters == 0) self.entries.items[index] = null;
    }

    pub fn finishWait(self: *NamedSemaphores, name: u32) void {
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

    pub fn lookup(self: *NamedSemaphores, pid: linux.pid_t, address: usize, args: [6]usize, task: *TraceState, unlink: bool, allocator: std.mem.Allocator) isize {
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

    fn waitForStop(self: TraceStopNotification, interval: *linux.timespec, jobs: ?linux.fd_t, trace_wake: linux.fd_t, queue: *StopQueue) bool {
        var fds = [_]linux.pollfd{
            .{ .fd = self.fd, .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = jobs orelse -1, .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = trace_wake, .events = linux.POLL.IN, .revents = 0 },
        };
        if (linux.errno(linux.ppoll(&fds, fds.len, interval, null)) != .SUCCESS) return false;
        // A hint can go to another thread of the process, so every sleep needs a full wait afterwards.
        queue.unverified = true;
        if (fds[0].revents & linux.POLL.IN != 0) {
            queue.hints.wake();
            if (queue.hints.take(self.fd, SignalfdReader{})) |pid| queue.hint_pid = pid;
        }
        if (fds[2].revents != 0) drainTraceWake(trace_wake);
        return fds[1].revents != 0;
    }
};

/// Stops that the kernel reported and the tracer has not served yet. The
/// kernel reports stopped threads in a fixed order, so a thread that stops very
/// often would hide the stops of older threads. Collecting every pending stop
/// before serving any of them gives each stopped thread one turn per round.
pub const StopQueue = struct {
    pub const Entry = struct { pid: linux.pid_t, status: i32 };

    const capacity = 256;

    // One extra place lets a served stop go back to the front when the queue is full.
    entries: [capacity + 1]Entry = undefined,
    head: usize = 0,
    len: usize = 0,
    served_since_scan: u32 = 0,
    scanned_at: u64 = 0,
    /// Signalfd that carries the SIGCHLD hints, -1 when there is none.
    hint_fd: linux.fd_t = -1,
    /// A hint that the idle wait read and fill has not used yet.
    hint_pid: linux.pid_t = 0,
    hints: HintBuffer = .{},
    /// A hint was read since the last full wait, so a merged SIGCHLD can hide a stop.
    unverified: bool = true,
    /// Threads that were served since the last full wait.
    served: ServedSet = .{},
    /// Served threads that came back by hint since the last full wait, all threads together.
    repeats: u32 = 0,
    /// More repeats than the budget, so a full wait is due at once.
    repeated: bool = false,
    /// Number of traced threads at the last wait.
    traced: usize = 0,
    drained_at: u64 = 0,
    /// Time to wait after a full wait that found nothing before the next one.
    drain_gap: u64 = 0,

    /// Stops served between two scans of the workqueue sources.
    const scan_batch = 16;
    /// A scan visits every parked worker, so it runs at most once in this time.
    const scan_interval = std.time.ns_per_ms;
    /// Longest time that a stop can wait for a full wait.
    const drain_interval = std.time.ns_per_ms;
    /// A wait for all threads walks the whole list of traced threads. With fewer
    /// threads than this the walk costs less than the hint reads.
    const hint_threads = 256;
    /// Repeats of all threads together that need no full wait. The next repeat forces one, so the other threads get their turn.
    const repeat_budget = 4;

    fn scanDue(self: *StopQueue) bool {
        if (self.served_since_scan < scan_batch) return false;
        return monotonicTicks() -% self.scanned_at >= scan_interval;
    }

    /// Put a stop back so that the next pop returns it.
    pub fn pushFront(self: *StopQueue, entry: Entry) void {
        self.head = (self.head + self.entries.len - 1) % self.entries.len;
        self.entries[self.head] = entry;
        self.len += 1;
    }

    fn pop(self: *StopQueue) ?Entry {
        if (self.len == 0) return null;
        const entry = self.entries[self.head];
        self.head = (self.head + 1) % self.entries.len;
        self.len -= 1;
        return entry;
    }

    /// Hints start with a full wait, because stops from before can lack a hint.
    fn setTraced(self: *StopQueue, count: usize) void {
        if (count >= hint_threads and self.traced < hint_threads) self.unverified = true;
        self.traced = count;
    }

    fn hinting(self: *const StopQueue) bool {
        return self.hint_fd >= 0 and self.traced >= hint_threads;
    }

    /// Time until a stop with a merged hint must be looked for.
    fn drainWait(self: *const StopQueue) u64 {
        return self.drain_gap -| (monotonicTicks() -% self.drained_at);
    }

    fn peekHint(self: *StopQueue) bool {
        if (!self.hinting()) return false;
        if (self.hint_pid != 0) return true;
        self.hint_pid = self.hints.take(self.hint_fd, SignalfdReader{}) orelse return false;
        return self.hint_pid != 0;
    }

    /// Collect the stops that the SIGCHLD hints name. Waiting for one thread does
    /// not walk the whole list of traced threads.
    fn collectHints(self: *StopQueue, flags: u32) void {
        if (!self.hinting()) return;
        self.hints.wake();
        var reads: usize = 0;
        while (self.len < capacity and reads < capacity) : (reads += 1) {
            var pid = self.hint_pid;
            self.hint_pid = 0;
            if (pid == 0) pid = self.hints.take(self.hint_fd, SignalfdReader{}) orelse return;
            self.unverified = true;
            if (pid == 0) continue;
            var status: i32 = undefined;
            const waited = linux.waitpid(pid, &status, flags | 1);
            if (linux.errno(waited) != .SUCCESS or waited == 0) continue;
            if (self.served.mark(@intCast(waited))) {
                self.repeats += 1;
                self.repeated = self.repeats > repeat_budget;
            }
            self.entries[(self.head + self.len) % self.entries.len] = .{ .pid = @intCast(waited), .status = status };
            self.len += 1;
            if (self.repeated) return;
        }
    }

    fn fill(self: *StopQueue, flags: u32) !void {
        self.collectHints(flags);
        const now = monotonicTicks();
        if (!drainDue(self.hinting(), self.repeated, self.unverified, now -% self.drained_at, self.drain_gap)) return;
        self.drained_at = now;
        self.unverified = false;
        self.repeated = false;
        self.repeats = 0;
        self.served.next();
        for (0..self.len) |i| _ = self.served.mark(self.entries[(self.head + i) % self.entries.len].pid);
        const before = self.len;
        // A pending hint belongs to one of the stops that this wait found.
        defer self.drain_gap = nextDrainGap(self.len - before > @intFromBool(self.peekHint()), self.drain_gap);
        while (self.len < capacity) {
            var status: i32 = undefined;
            const waited = linux.waitpid(-1, &status, flags | 1);
            switch (linux.errno(waited)) {
                .SUCCESS => {
                    if (waited == 0) return;
                    self.entries[(self.head + self.len) % self.entries.len] = .{ .pid = @intCast(waited), .status = status };
                    self.len += 1;
                    _ = self.served.mark(@intCast(waited));
                },
                .INTR => {},
                else => return if (self.len != 0) {} else error.WaitFailed,
            }
        }
        self.unverified = true;
    }
};

/// Threads that were served since the last full wait. A slot that a second
/// thread shares counts as served, which causes an early full wait and no loss.
const ServedSet = struct {
    const slots = 1024;

    marks: [slots]u32 = @splat(0),
    generation: u32 = 1,

    /// Return true when the thread was served already.
    fn mark(self: *ServedSet, pid: linux.pid_t) bool {
        const slot = @as(usize, @intCast(pid)) % slots;
        if (self.marks[slot] == self.generation) return true;
        self.marks[slot] = self.generation;
        return false;
    }

    fn next(self: *ServedSet) void {
        self.generation +%= 1;
        if (self.generation == 0) self.generation = 1;
    }
};

/// A full wait finds the stops whose SIGCHLD was merged with an earlier one. It
/// is needed only after a hint was read, and then after `gap`, or at once when
/// the repeats go over the budget. Without hints it is always needed.
fn drainDue(hinting: bool, forced: bool, unverified: bool, since_drain: u64, gap: u64) bool {
    return !hinting or forced or (unverified and since_drain >= gap);
}

/// Many threads that stop together merge their hints, and then the full waits
/// find stops that have no hint. A full wait that finds none makes the next one
/// wait longer.
fn nextDrainGap(unhinted: bool, gap: u64) u64 {
    if (unhinted) return 0;
    return @min(StopQueue.drain_interval, gap * 2 + StopQueue.drain_interval / 64);
}

/// Hints that one read took from the signalfd and the tracer did not use yet.
const HintBuffer = struct {
    const capacity = 16;

    pids: [capacity]linux.pid_t = undefined,
    len: u8 = 0,
    next: u8 = 0,
    /// The last read returned less than a full buffer, so the fd was empty then.
    dry: bool = false,

    /// Return the next hint pid, 0 for a hint that names no pid, or null when there is none.
    fn take(self: *HintBuffer, fd: linux.fd_t, reader: anytype) ?linux.pid_t {
        if (self.next == self.len) {
            if (self.dry) return null;
            self.next = 0;
            self.len = reader.read(fd, &self.pids);
            self.dry = self.len < capacity;
            if (self.len == 0) return null;
        }
        defer self.next += 1;
        return self.pids[self.next];
    }

    fn pending(self: *const HintBuffer) bool {
        return self.next != self.len;
    }

    /// Signals can arrive after the last read, so the next take reads again.
    fn wake(self: *HintBuffer) void {
        self.dry = false;
    }
};

const SignalfdReader = struct {
    fn read(_: SignalfdReader, fd: linux.fd_t, pids: *[HintBuffer.capacity]linux.pid_t) u8 {
        var events: [HintBuffer.capacity]linux.signalfd_siginfo = undefined;
        const count = linux.read(fd, @ptrCast(&events), @sizeOf(@TypeOf(events)));
        if (linux.errno(count) != .SUCCESS) return 0;
        const n = count / @sizeOf(linux.signalfd_siginfo);
        for (events[0..n], pids[0..n]) |event, *pid| {
            pid.* = if (event.pid > std.math.maxInt(linux.pid_t)) 0 else @intCast(event.pid);
        }
        return @intCast(n);
    }
};

const ScriptedReader = struct {
    batches: []const []const linux.pid_t,
    calls: usize = 0,

    fn read(self: *ScriptedReader, _: linux.fd_t, pids: *[HintBuffer.capacity]linux.pid_t) u8 {
        const batch = self.batches[self.calls];
        self.calls += 1;
        @memcpy(pids[0..batch.len], batch);
        return @intCast(batch.len);
    }
};

test "a short read tells that the signalfd is empty" {
    var reader: ScriptedReader = .{ .batches = &.{&.{ 4, 5 }} };
    var buffer: HintBuffer = .{};
    try std.testing.expectEqual(@as(?linux.pid_t, 4), buffer.take(0, &reader));
    try std.testing.expectEqual(@as(?linux.pid_t, 5), buffer.take(0, &reader));
    try std.testing.expectEqual(@as(?linux.pid_t, null), buffer.take(0, &reader));
    try std.testing.expectEqual(@as(usize, 1), reader.calls);
}

test "a full batch is followed by another read" {
    const full: [HintBuffer.capacity]linux.pid_t = @splat(9);
    var reader: ScriptedReader = .{ .batches = &.{ &full, &.{} } };
    var buffer: HintBuffer = .{};
    for (0..HintBuffer.capacity) |_| try std.testing.expectEqual(@as(?linux.pid_t, 9), buffer.take(0, &reader));
    try std.testing.expectEqual(@as(usize, 1), reader.calls);
    try std.testing.expectEqual(@as(?linux.pid_t, null), buffer.take(0, &reader));
    try std.testing.expectEqual(@as(usize, 2), reader.calls);
}

test "wake lets the next take read again" {
    var reader: ScriptedReader = .{ .batches = &.{ &.{3}, &.{6} } };
    var buffer: HintBuffer = .{};
    try std.testing.expectEqual(@as(?linux.pid_t, 3), buffer.take(0, &reader));
    try std.testing.expectEqual(@as(?linux.pid_t, null), buffer.take(0, &reader));
    buffer.wake();
    try std.testing.expectEqual(@as(?linux.pid_t, 6), buffer.take(0, &reader));
    try std.testing.expectEqual(@as(usize, 2), reader.calls);
}

test "pending tells that taken hints are left in the buffer" {
    var reader: ScriptedReader = .{ .batches = &.{&.{ 1, 2, 3 }} };
    var buffer: HintBuffer = .{};
    try std.testing.expect(!buffer.pending());
    _ = buffer.take(0, &reader);
    try std.testing.expect(buffer.pending());
    _ = buffer.take(0, &reader);
    _ = buffer.take(0, &reader);
    try std.testing.expect(!buffer.pending());
}

test "a stop that goes back is served first" {
    var queue: StopQueue = .{};
    queue.len = StopQueue.capacity;
    queue.pushFront(.{ .pid = 7, .status = 9 });
    try std.testing.expectEqual(@as(linux.pid_t, 7), queue.pop().?.pid);
    try std.testing.expectEqual(StopQueue.capacity, queue.len);
}

test "a full wait is due without hints or after a hint and the gap" {
    const gap = 100;
    try std.testing.expect(drainDue(false, false, false, 0, gap));
    try std.testing.expect(!drainDue(true, false, false, gap, gap));
    try std.testing.expect(!drainDue(true, false, true, gap - 1, gap));
    try std.testing.expect(drainDue(true, false, true, gap, gap));
    try std.testing.expect(drainDue(true, true, false, 0, gap));
}

test "the wait between full waits grows up to the interval and resets when one finds a stop" {
    var gap: u64 = 0;
    for (0..16) |_| {
        const next = nextDrainGap(false, gap);
        try std.testing.expect(next > gap or next == StopQueue.drain_interval);
        gap = next;
    }
    try std.testing.expectEqual(StopQueue.drain_interval, gap);
    try std.testing.expectEqual(@as(u64, 0), nextDrainGap(true, gap));
}

test "a thread is served once per generation" {
    var served: ServedSet = .{};
    try std.testing.expect(!served.mark(7));
    try std.testing.expect(served.mark(7));
    served.next();
    try std.testing.expect(!served.mark(7));
    try std.testing.expect(!served.mark(8));
}

test "a workqueue scan is due after a batch of stops and the interval" {
    var queue: StopQueue = .{};
    try std.testing.expect(!queue.scanDue());
    queue.served_since_scan = StopQueue.scan_batch;
    queue.scanned_at = monotonicTicks();
    try std.testing.expect(!queue.scanDue());
    queue.scanned_at -%= StopQueue.scan_interval;
    try std.testing.expect(queue.scanDue());
}

fn nextTraceEvent(status: *i32, processes: *TraceProcesses, mach_words: *[scratch_slots]u32, deadline: ?u64, notification: ?TraceStopNotification, jobs: ?linux.fd_t, queue: *StopQueue, workers: *trace_events.WorkerRegistry, mach_server: *MachServer, trace_wake: linux.fd_t) !?linux.pid_t {
    // __WALL includes ptrace stops. __WNOTHREAD keeps the wait local to
    // this host thread when the library is used concurrently.
    // While an event worker is parked at syscall exit, check its event sources
    // between ptrace stops so it can run even when the guest is idle.
    const trace_wait_flags = 0x60000000;
    while (true) {
        queue.setTraced(processes.count());
        var filled = false;
        // Serve a bounded batch of queued stops before scanning all workers.
        // Scan immediately when the queue empties, before blocking.
        if (!queue.scanDue()) {
            if (queue.len == 0) {
                filled = true;
                try queue.fill(trace_wait_flags);
            }
            if (queue.pop()) |entry| {
                queue.served_since_scan += 1;
                status.* = entry.status;
                return entry.pid;
            }
        }
        queue.served_since_scan = 0;
        queue.scanned_at = monotonicTicks();
        const parked = try serviceWorkqueueSources(processes, mach_words, workers);
        if (queue.hinting() and !filled) queue.collectHints(trace_wait_flags);
        if (queue.len != 0) continue;
        // A hint that is waiting for its turn must not sleep.
        if ((queue.hint_pid != 0 or queue.hints.pending()) and queue.hinting()) continue;
        // With hints the signalfd ends the sleep below, so no wait walks the traced threads here.
        const blocking = !queue.hinting() and !(parked or deadline != null or jobs != null);
        if (blocking) mach_server.unlock();
        const result = if (queue.hinting()) 0 else linux.waitpid(-1, status, trace_wait_flags | @as(u32, if (parked or deadline != null or jobs != null) 1 else 0));
        if (blocking) mach_server.lock();
        switch (linux.errno(result)) {
            .SUCCESS => {
                if (result != 0) return @intCast(result);
                // Keep a fallback for SIGCHLD delivered to an I/O thread.
                var delay: u64 = if (parked or notification == null) std.time.ns_per_ms else 50 * std.time.ns_per_ms;
                if (queue.hinting() and queue.unverified) delay = @min(delay, queue.drainWait());
                if (deadline) |until| {
                    const now = monotonicTicks();
                    if (now >= until) return null;
                    delay = @min(delay, until - now);
                }
                var interval: linux.timespec = .{ .sec = 0, .nsec = @intCast(delay) };
                mach_server.unlock();
                defer mach_server.lock();
                if (notification) |stop| {
                    if (stop.waitForStop(&interval, jobs, trace_wake, queue)) return null;
                } else {
                    var fds = [_]linux.pollfd{
                        .{ .fd = jobs orelse -1, .events = linux.POLL.IN, .revents = 0 },
                        .{ .fd = trace_wake, .events = linux.POLL.IN, .revents = 0 },
                    };
                    if (linux.errno(linux.ppoll(&fds, fds.len, &interval, null)) == .SUCCESS) {
                        if (fds[1].revents != 0) drainTraceWake(trace_wake);
                        if (fds[0].revents != 0) return null;
                    }
                }
            },
            .INTR => continue,
            else => return error.WaitFailed,
        }
    }
}

/// Clear the wake count that the Mach server wrote. The next turn of the loop scans the workqueue sources.
fn drainTraceWake(trace_wake: linux.fd_t) void {
    var count: u64 = 0;
    _ = linux.read(trace_wake, std.mem.asBytes(&count), @sizeOf(u64));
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

pub fn drainKernelLog(fd: ?linux.fd_t, log: *sysctl.KernelMessages) void {
    const source = fd orelse return;
    var buffer: [4096]u8 = undefined;
    for (0..16) |_| {
        const count = linux.read(source, &buffer, buffer.len);
        if (linux.errno(count) == .INTR) continue;
        if (linux.errno(count) != .SUCCESS or count == 0) break;
        log.append(buffer[0..count]);
    }
}

fn guestPathExists(root: linux.fd_t, path: [:0]const u8) bool {
    const how: filesystem.OpenHow = .init(.{ .PATH = true, .CLOEXEC = true });
    const opened = how.open(root, path);
    if (linux.errno(opened) != .SUCCESS) return false;
    _ = linux.close(@intCast(opened));
    return true;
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

/// Time that launchd has to publish its root bootstrap port. The daemon waits 10 s for the start reply.
const launchd_bootstrap_timeout = 8 * std.time.ns_per_s;

/// Longest time between job, service and device checks while stops wait to be served.
const poll_interval = std.time.ns_per_ms;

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
        // A guest can install Seatbelt after loading. Its first restricted open
        // still needs a listener, which fork and exec preserve from this bootstrap.
        if (!descriptor_notification.announceListener(self.descriptor_channel[1])) linux.exit(125);
        _ = linux.close(self.descriptor_channel[1]);
        if (!exec_handoff.configureGuestPointerAuthentication()) linux.exit(125);
        if (arm and !installArmTraceFilter()) linux.exit(125);
        if (linux.errno(linux.kill(linux.getpid(), .STOP)) != .SUCCESS) linux.exit(125);
        linux.exit(125);
    }
};

/// The run() state that the syscall handlers use at one syscall stop.
pub const SyscallContext = struct {
    inotify_pool: *trace_events.InotifyPool,
    patch_cache: *library_patches.Cache,
    shipped_libraries: *const library_overlay.Table,
    state: *TraceState,
    task_state: *TraceState,
    stopped_pid: linux.pid_t,
    regs: *Registers,
    processes: *TraceProcesses,
    allocator: std.mem.Allocator,
    kernel_log: *sysctl.KernelMessages,
    root_fd: linux.fd_t,
    session: linux.pid_t,
    main_pid: linux.pid_t,
    starts_launchd: bool,
    private_ipc: bool,
    profiles: *std.heap.ArenaAllocator,
    raw_status: i32,
    next_sandbox_id: *u64,
    named_semaphores: *NamedSemaphores,
    nullfs_mounts: *volume_mount.Nullfs,
    semaphore_sequence: *u64,
    socket_signal_options: *SocketSignalOptions,
    unix_bindings: *std.ArrayList(UnixBinding),
    x11_sockets: *const X11.Sockets,
    services: *[6]?GuestService,
    service: ?GuestService,
    config_pid: *?linux.pid_t,
    notify_pid: *?linux.pid_t,
    configd_identity: ?[32]u8,
    descriptor_listener: ?linux.fd_t,
    usb: *trace_usb.Host,
    gpu_devices: []const filesystem.RenderDevice,
    kernel_identity: *GuestKernelIdentity,
    wake_words: *[scratch_slots]u32,
    mach_wake_words: *[scratch_slots]u32,
    mach_server: *MachServer,
    cond_wake_words: *[scratch_slots]u32,
    workloop_wake_words: *[scratch_slots]u32,
    scratch_address: usize,
    scratch_size: usize,
    parked_stops: *usize,
    workers: *trace_events.WorkerRegistry,
    powering_off: *bool,
    siblings: *const cpu.Siblings,
    open_descriptor: *?linux.fd_t,
    open_cloexec: *bool,
    open_cookie: *usize,
    bootstrap: *BootstrapRegistry,
    desktop_job: *?DesktopJob,
    framebuffer_session: ?Framebuffer.Session,
    keychain_host: ?SecretService.Host,
    keychain_job: *KeychainJob,
    fatal_child_signals: *FatalSignals,
};

/// The decoded values of one syscall entry stop.
pub const SyscallEntry = struct {
    number: usize,
    args: [6]usize,
    host_number: *i32,
    file_profile: ?sandbox_profile.Profile,
    metadata_policy: ?sandbox_profile.Profile,
    filesystem_policy: ?sandbox_profile.Profile,
};

/// A handler returns next_event when run() must go to the next trace event.
pub const SyscallOutcome = enum { proceed, next_event };

pub fn run(entry_point: usize, stack_pointer: usize, root_fd: linux.fd_t, session: linux.pid_t, executable: []const u8, initial_identity: [32]u8, cwd: []const u8, wayland_socket: ?linux.fd_t, close_after_fork: *?linux.fd_t, startup_pid_pipe: ?linux.fd_t, exec_policy_mask: u8, exec_mach_wire: []const u8, exec_profile_wire: []const u8, has_audio: bool, start_services: bool, start_resolver: bool, dedicated_tracer: bool, framebuffer_session: ?Framebuffer.Session, private_ipc: bool, configured_keychain_host: ?SecretService.Host, job_channel: ?linux.fd_t) !Exit {
    var profiles = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer profiles.deinit();
    const initial_policy = try GuestSandbox.restore(exec_policy_mask, exec_mach_wire, exec_profile_wire, profiles.allocator());
    const siblings = cpu.Siblings.load();
    var gpu_storage: [128]filesystem.RenderDevice = undefined;
    const gpu_devices = guestRenderDevices(root_fd, &gpu_storage);
    const memory = try TraceMemory.init(scratch_slots);
    defer memory.deinit();
    const scratch_size = TraceMemory.scratchSize();
    const scratch_base = memory.layout.scratch;
    const wake_mapping = memory.layout.wake;
    const restorer = memory.layout.restorer;
    const wake_words: *[scratch_slots]u32 = @ptrFromInt(wake_mapping);
    const mach_wake_words: *[scratch_slots]u32 = @ptrFromInt(TraceMemory.machWords(wake_mapping));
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
        .topology = cpu.detectWith(&siblings),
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
    raiseTracerFileLimit(pid);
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
    // The trace filter also reports the bootstrap calls that precede its stop.
    var initial_status = try wait(pid);
    while (arm and initial_status & 0xff == 0x7f and initial_status >> 16 == ptrace.EVENT.SECCOMP) {
        try request(ptrace.CONT, pid, 0, 0);
        initial_status = try wait(pid);
    }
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
    var inotify_pool: trace_events.InotifyPool = .{};
    defer inotify_pool.deinit();
    var processes: TraceProcesses = .empty;
    var mach_server = MachServer.init(std.heap.page_allocator);
    defer mach_server.deinit();
    var next_sandbox_id: u64 = 1;
    var next_thread_port: u32 = thread_port_base;
    var next_task_generation: u32 = 1;
    var bootstrap: BootstrapRegistry = .empty;
    var semaphore_sequence: u64 = 0;
    var named_semaphores: NamedSemaphores = .{};
    var nullfs_mounts: volume_mount.Nullfs = .{};
    var signal_frames: std.AutoHashMapUnmanaged(linux.pid_t, std.ArrayList(GuestSignalFrame)) = .empty;
    var fatal_child_signals: FatalSignals = .empty;
    var unix_bindings: std.ArrayList(UnixBinding) = .empty;
    var x11_sockets: X11.Sockets = .{};
    defer x11_sockets.deinit();
    var socket_signal_options: SocketSignalOptions = .empty;
    var services: [6]?GuestService = @splat(null);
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
    var patch_cache: library_patches.Cache = .{};
    defer patch_cache.deinit(allocator);
    var shipped_libraries = try library_overlay.Table.load(allocator, root_fd);
    defer shipped_libraries.deinit(allocator);
    var keychain_job: KeychainJob = .{};
    var usb_host: trace_usb.Host = .{};
    defer usb_host.deinit();
    usb_host.start();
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
    defer cleanup: {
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
            if (state.mach_port_set_members) |members| std.heap.page_allocator.free(members);
            MachMapping.deinit(&state.mach_mappings, allocator);
            if (state.guest_pages) |*pages| pages.deinit(allocator);
            state.islands.deinit(allocator);
        }
        var children = processes.keyIterator();
        while (children.next()) |child_pid| {
            if (child_pid.* != main_pid) {
                _ = linux.kill(child_pid.*, .KILL);
                // A namespace init cannot exit while another tracee is held
                // at a reported exit stop.
                request(ptrace.CONT, child_pid.*, 0, 0) catch {};
            }
        }
        if (starts_launchd and dedicated_tracer) {
            if (child_alive) _ = linux.kill(main_pid, .KILL);
            // PID 1 waits for the whole namespace to exit. Process ptrace
            // exits in arrival order so no child can block that shutdown.
            while (true) {
                var raw_status: i32 = undefined;
                const waited = linux.waitpid(-1, &raw_status, 0x60000000);
                switch (linux.errno(waited)) {
                    .SUCCESS => {},
                    .INTR => continue,
                    else => break,
                }
                const status: u32 = @bitCast(raw_status);
                if (status & 0xff == 0x7f)
                    request(ptrace.CONT, @intCast(waited), 0, 0) catch {};
            }
            child_alive = false;
            break :cleanup;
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
        .mach_space = try mach_server.createTask(main_pid),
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
        // -debug keeps mdnsd in the foreground, as the launchd job does.
        if (start_resolver and !std.mem.eql(u8, executable, mdnsd_path)) {
            services[5] = startGuestService(root_fd, session, memory.wake_fd, mdnsd_path, mdnsd_service, &.{"-debug"});
            if (services[5]) |*resolver| resolver.socket = mdnsd_socket;
        }
    }
    for (services) |item| {
        const daemon = item orelse continue;
        next_task_generation += 1;
        processes.putAssumeCapacity(daemon.pid, .{ .working_directory = service_directory, .task_generation = next_task_generation, .launching = true, .mach_space = try mach_server.createTask(daemon.pid) });
    }
    if (services[1]) |service| config_pid = service.pid;
    if (services[4]) |service| notify_pid = service.pid;
    var service_deadline: ?u64 = monotonicTicks() +| 2 * std.time.ns_per_s;
    var launchd_deadline: ?u64 = null;
    // SIGCHLD can be delivered to a sibling host thread in embedded callers.
    const notification = if (dedicated_tracer) TraceStopNotification.init() else null;
    defer if (notification) |stop| stop.deinit();
    const keychain_host = if (configured_keychain_host) |host| host: {
        const two_workers = KeychainJob.prepare(host.io) catch |err| {
            kernel_log.print("Keychain: host worker unavailable ({s})\n", .{@errorName(err)});
            break :host null;
        };
        if (!two_workers) kernel_log.print("Keychain: one host worker only, a request can fail to start\n", .{});
        break :host host;
    } else null;
    defer if (keychain_host) |host| keychain_job.cancel(host.io);
    var parked_stops: usize = 0;
    var stop_queue: StopQueue = .{ .hint_fd = if (notification) |stop| stop.fd else -1 };
    var workers: trace_events.WorkerRegistry = .{ .allocator = allocator };
    defer workers.deinit();
    var active_job_channel = if (starts_launchd) job_channel else null;
    var joined_job_namespace = false;
    var desktop_job: ?DesktopJob = null;
    defer if (desktop_job) |desktop| desktop.deinit();
    var polled_at: u64 = 0;
    var powering_off = false;
    // The Mach server writes it after a send that a parked workqueue worker can take.
    const trace_wake_result = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
    if (linux.errno(trace_wake_result) != .SUCCESS) return error.TraceWakeUnavailable;
    const trace_wake: linux.fd_t = @intCast(trace_wake_result);
    defer _ = linux.close(trace_wake);
    var rpc: mach_rpc.Context = .{
        .server = &mach_server,
        .processes = &processes,
        .mach_words = mach_wake_words,
        .wake = wake_mapping,
        .keychain_bootstrap = if (keychain_host != null) &bootstrap else null,
        .trace_wake = trace_wake,
    };
    const rpc_thread = try std.Thread.spawn(.{}, mach_rpc.run, .{&rpc});
    defer {
        mach_rpc.stop(&rpc);
        rpc_thread.join();
    }
    trace_events: while (true) {
        // Server threads change the Mach state between stops.
        mach_server.lock();
        defer mach_server.unlock();
        // Many stops can wait in the queue. Job, service and device checks run when the queue is empty or after this time.
        const poll_due = stop_queue.len == 0 or monotonicTicks() -% polled_at >= poll_interval;
        if (poll_due) {
            polled_at = monotonicTicks();
            if (active_job_channel) |fd| {
                if (!dispatchJob(fd, root_fd, session, memory.wake_fd, main_pid, &joined_job_namespace, &processes, &next_task_generation, &desktop_job, &x11_sockets, &usb_host, &mach_server))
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
            if (keychain_host) |host| keychain_job.deliver(host, &processes, mach_wake_words, &kernel_log);
            trace_usb.deliver(&usb_host, &processes, mach_wake_words);
            if (service_deadline) |deadline| {
                const ready = for (services) |item| {
                    const service = item orelse continue;
                    if (!processes.contains(service.pid)) continue;
                    const registered = if (service.socket) |path|
                        guestPathExists(root_fd, path)
                    else
                        bootstrap.contains(service.name);
                    if (!registered) break false;
                } else true;
                if (ready or monotonicTicks() >= deadline) {
                    try resumeTracee(main_pid, processes.getPtr(main_pid) orelse return error.TraceeUnavailable);
                    service_deadline = null;
                    if (active_job_channel != null) launchd_deadline = monotonicTicks() +| launchd_bootstrap_timeout;
                }
            }
            if (launchd_deadline) |deadline| {
                const known = if (processes.get(main_pid)) |launchd| launchd.launchd_root_bootstrap != null else true;
                if (known or monotonicTicks() >= deadline) {
                    launchd_deadline = null;
                    if (active_job_channel) |fd| JobChannel.reply(fd, if (known) "R" else "ELaunchdBootstrapTimedOut");
                }
            }
        }
        var raw_status: i32 = undefined;
        const ready = if (parked_stops != 0) readyParkedStop(&processes, &raw_status) else null;
        const pending_deadline = service_deadline orelse launchd_deadline;
        const base_deadline = if (keychain_job.busy())
            @min(pending_deadline orelse std.math.maxInt(u64), monotonicTicks() +| 10 * std.time.ns_per_ms)
        else if (desktop_job != null)
            @min(pending_deadline orelse std.math.maxInt(u64), monotonicTicks() +| 100 * std.time.ns_per_ms)
        else
            pending_deadline;
        const idle_deadline = if (workers.idle.items.len != 0)
            try trace_events.reapIdleWorkers(&workers, &processes, monotonicTicks())
        else
            null;
        const reap_deadline = if (idle_deadline) |due| @min(base_deadline orelse due, due) else base_deadline;
        const trace_deadline = if (usb_host.needsPolling())
            @min(reap_deadline orelse std.math.maxInt(u64), monotonicTicks() +| 20 * std.time.ns_per_ms)
        else
            reap_deadline;
        const stopped_pid = ready orelse (try nextTraceEvent(&raw_status, &processes, mach_wake_words, trace_deadline, notification, active_job_channel, &stop_queue, &workers, &mach_server, trace_wake)) orelse continue;
        const status: u32 = @bitCast(raw_status);
        const state = processes.getPtr(stopped_pid) orelse {
            // The automatically attached child can report its initial stop
            // before the parent's PTRACE_EVENT_FORK arrives.
            if (isForkStop(status)) try processes.put(allocator, stopped_pid, .{ .newborn = true, .working_directory = try WorkingDirectory.init("/") });
            // A child that gets SIGKILL before its first stop goes directly to its
            // exit stop, and its parent reports no clone or fork event. Let it exit.
            if (status >> 16 == ptrace.EVENT.EXIT)
                request(ptrace.CONT, stopped_pid, 0, 0) catch |err| if (err != error.TraceeUnavailable) return err;
            continue;
        };
        if (state.parked_stop != null) {
            state.parked_stop = null;
            parked_stops -= 1;
        }
        const task_state = if (state.thread_group) |group| processes.getPtr(group) orelse state else state;
        // File operations for a task of another user use that user's file IDs
        // until the end of this stop.
        const guest_files = useGuestFileCredentials(task_state);
        defer if (guest_files) useTracerFileCredentials();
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
            if (state.mach_space) |space| {
                var ports = space.local_ports.iterator();
                while (ports.next()) |entry| {
                    if (entry.value_ptr.semaphore_count != null)
                        _ = wakeSemaphoreWaiters(&processes, wake_words, .{ .task = stopped_pid, .name = entry.key_ptr.* }, 37, true, false);
                }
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
            usb_host.releaseTask(stopped_pid);
            if (state.timer_wait != null or state.shim_wait != null) {
                state.shim_wait = null;
                if (task_state.mach_space) |space| space.untrackReceiver(stopped_pid);
            }
            mach_server.removeTask(stopped_pid);
            if (mach_server.unregisterThread(stopped_pid)) |id| {
                if (state.thread_group) |group| clearAreaOwner(group, id);
            }
            if (state.mach_port_set_members) |members| std.heap.page_allocator.free(members);
            MachMapping.deinit(&state.mach_mappings, allocator);
            if (state.guest_pages) |*pages| pages.deinit(allocator);
            state.islands.deinit(allocator);
            if (signal_frames.fetchRemove(stopped_pid)) |removed| {
                var stack = removed.value;
                stack.deinit(allocator);
            }
            if (state.thread_group == null) removeBootstrapServices(&bootstrap, allocator, stopped_pid);
            const job_client = state.job_client;
            const exiting_thread = state.thread_group != null;
            const exiting_listener = state.descriptor_listener;
            _ = processes.remove(stopped_pid);
            if (exiting_listener) |listener| {
                // Forked children share the listener until the last one exits.
                var shared = false;
                var others = processes.valueIterator();
                while (others.next()) |other| {
                    if (other.descriptor_listener == listener) shared = true;
                }
                if (!shared) _ = linux.close(listener);
            }
            // A thread owns no ports, so its exit changes no notification.
            if (!exiting_thread) deliverPortNotifications(&processes, mach_wake_words);
            if (job_client) |fd| {
                defer _ = linux.close(fd);
                const code: u8 = if (fatal_child_signals.fetchRemove(stopped_pid)) |fatal|
                    128 + (fatal.value.signal & 0x7f)
                else if (signal == 0)
                    @truncate(status >> 8)
                else
                    128 + (signal & 0x7f);
                JobChannel.reply(fd, &.{ 'X', code });
            }
            if (stopped_pid == main_pid) {
                child_alive = false;
                if (powering_off) return .{ .exited = 0 };
                if (fatal_child_signals.get(main_pid)) |fatal| return .{ .signaled = fatal.signal };
                return if (signal == 0) .{ .exited = @truncate(status >> 8) } else .{ .signaled = signal & 0x7f };
            }
            continue;
        }
        if (status >> 16 == ptrace.EVENT.EXIT) {
            try completeSpawn(&processes, stopped_pid, syscallError(.NOEXEC));
            if (state.thread_stop_wait) |stop_wait| {
                if (stop_wait.holds) {
                    if (processes.getPtr(stop_wait.thread)) |target| target.suspend_count -|= 1;
                }
                state.thread_stop_wait = null;
            }
            // A worker parked at syscall exit can still receive a fatal
            // signal. Its exit stop supersedes any queued timer delivery.
            state.workqueue_parked = false;
            state.workqueue_idle_since = null;
            state.workqueue_return = false;
            state.workqueue_retiring = true;
            state.bound_workloop = null;
            if (task_state != state and state.thread_port_refs != 0) {
                try task_state.mach_space.?.local_ports.put(allocator, state.thread_port_name, .{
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
                @as(u32, darwinWaitSignal(fatal.signal))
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
                        if (source.process_fd != null and source.process_target == stopped_pid)
                            source.exit_status = exit_status;
                    }
                }
            }
            request(ptrace.CONT, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
            continue;
        }
        if (state.host_exec and (status >> 16 == ptrace.EVENT.CLONE or status >> 16 == ptrace.EVENT.FORK or status >> 16 == ptrace.EVENT.VFORK)) {
            // Children of a host program keep the trace filter, so they stay traced.
            var new_pid: usize = 0;
            request(ptrace.GETEVENTMSG, stopped_pid, 0, @intFromPtr(&new_pid)) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
            const child: linux.pid_t = @intCast(new_pid);
            const stopped_early = processes.contains(child);
            try processes.put(allocator, child, .{ .host_exec = true, .working_directory = state.working_directory, .mach_space = try mach_server.createTask(child) });
            if (stopped_early) request(ptrace.CONT, child, 0, 0) catch |err| if (err != error.TraceeUnavailable) return err;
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
            if (state.mach_thread_reply) |*pending| pending.port = thread_port;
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
            resumeTracee(stopped_pid, processes.getPtr(stopped_pid).?) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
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
            child_state.islands = try task_state.islands.clone(allocator);
            errdefer child_state.islands.deinit(allocator);
            child_state.spawned_exec = if (state.spawn) |spawn| spawn.plan else null;
            child_state.spawn_parent = if (state.spawn != null) stopped_pid else null;
            child_state.spawn = null;
            child_state.job_client = null;
            child_state.descriptor_listener = task_state.descriptor_listener;
            child_state.socket_path_fd = null;
            child_state.unix_socket_retry = null;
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
            child_state.guest_pages = if (task_state.guest_pages) |*pages| try pages.clone(allocator) else null;
            child_state.page_run = null;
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
            child_state.mach_space = try mach_server.forkTask(parent, @intCast(new_pid));
            if (mach_server.areaOf(stopped_pid)) |id| clearAreaOwner(@intCast(new_pid), id);
            child_state.task_category = 0;
            child_state.keychain_query_logged = false;
            next_task_generation = std.math.add(u32, next_task_generation, 1) catch return error.GuestTaskPortExhausted;
            child_state.task_generation = next_task_generation;
            child_state.audit_pid_version = 0;
            child_state.thread_port_refs = 0;
            child_state.thread_port_name = mach.thread_port;
            child_state.suspend_count = 0;
            child_state.interrupt_pending = false;
            child_state.terminate_requested = false;
            child_state.replaced_registers = null;
            child_state.thread_stop_wait = null;
            child_state.bootstrap_port = task_state.bootstrap_port;
            child_state.special_ports = task_state.special_ports;
            child_state.exception_port_metadata = task_state.exception_port_metadata;
            // fork copies the task exception ports. Thread ports stay with the thread.
            child_state.exception_handlers = task_state.exception_handlers;
            child_state.thread_exception_handlers = @splat(null);
            child_state.mach_exception = null;
            child_state.guest_credentials = task_state.guest_credentials;
            child_state.registered_ports = @splat(.none);
            errdefer RegisteredPort.release(child_state.registered_ports);
            for (task_state.registered_ports, &child_state.registered_ports) |port, *inherited| {
                inherited.* = try port.duplicate();
                if (inherited.* == .memory) inherited.memory.name = 0;
            }
            child_state.timer_wait = null;
            child_state.shim_wait = null;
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
            // A new process can reuse the guest PID of a child that no wait collected.
            if (child_state.namespace_pid) |guest| dropFatalSignals(&fatal_child_signals, guest);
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
            resumeTracee(stopped_pid, processes.getPtr(stopped_pid).?) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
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
                if (wantsStop(state)) interruptThread(stopped_pid, state);
            } else if (stop_signal == @backingInt(linux.SIG.TRAP) and !state.host_exec) {
                // The stop from PTRACE_INTERRUPT, with the thread in guest code.
                state.interrupt_pending = false;
                const hold = finishInterrupt(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                if (hold) {
                    state.parked_stop = .{ .status = raw_status, .kind = .suspended };
                    parked_stops += 1;
                    continue;
                }
                resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
            } else if (isJobStop(@fromBackingInt(@as(u32, stop_signal)))) {
                // Keep the process group stopped, but let the kernel wake
                // the tracer on SIGCONT from any permitted sender.
                request(ptrace.LISTEN, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
            } else {
                try if (state.host_exec) request(ptrace.CONT, stopped_pid, 0, 0) else resumeTracee(stopped_pid, state);
            }
            continue;
        }
        if (arm and status >> 16 == ptrace.EVENT.SECCOMP and (state.host_exec or state.launching)) {
            // The launcher exec and a host program also run under the trace filter.
            state.launching = false;
            request(ptrace.CONT, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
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
                if (former_tid == @as(usize, @intCast(stopped_pid)) and
                    (!needs_new_listener or task_state.descriptor_listener != null or descriptor_listener != null))
                {
                    state.loader_exec = .starting;
                    try resumeTracee(stopped_pid, state);
                    continue;
                }
                try completeSpawn(&processes, stopped_pid, 0);
                request(ptrace.SETOPTIONS, stopped_pid, 0, ptrace.O.EXITKILL | ptrace.O.TRACEEXIT | ptrace.O.TRACEFORK | ptrace.O.TRACECLONE | ptrace.O.TRACEVFORK | (if (arm) @as(u32, ptrace.O.TRACESECCOMP) else 0)) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
            }
            state.host_exec = true;
            request(ptrace.CONT, stopped_pid, 0, deliver) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
            continue;
        }
        if (state.loader_exec) |phase| {
            if (stop_signal != (@backingInt(linux.SIG.TRAP) | 0x80)) {
                const seccomp_stop = arm and status >> 16 == ptrace.EVENT.SECCOMP;
                try resumeWithSignal(stopped_pid, state, if (seccomp_stop) 0 else stop_signal);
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
                mach_server.execTask(stopped_pid);
                MachMapping.deinit(&state.mach_mappings, allocator);
                if (state.guest_pages) |*pages| pages.deinit(allocator);
                task_state.islands.deinit(allocator);
                task_state.islands = .{};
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
                    .descriptor_listener = state.descriptor_listener,
                    .scratch_slot = state.scratch_slot,
                    .mach_space = mach_server.space(stopped_pid) orelse try mach_server.createTask(stopped_pid),
                    .bootstrap_port = state.bootstrap_port,
                    .special_ports = state.special_ports,
                    .exception_port_metadata = state.exception_port_metadata,
                    .exception_handlers = handlersAfterExec(state.exception_handlers, stopped_pid),
                    .guest_credentials = state.guest_credentials,
                    .registered_ports = state.registered_ports,
                    .next_memory_port = state.next_memory_port,
                    .task_generation = state.task_generation,
                    .namespace_pid = state.namespace_pid,
                    .job_client = state.job_client,
                    .audit_pid_version = next_task_generation,
                    .task_category = state.task_category,
                };
                // A configd that launchd starts is the trusted configuration service.
                if (configd_identity) |identity| {
                    if (std.mem.eql(u8, &identity, &entry.identity)) config_pid = state.thread_group orelse stopped_pid;
                }
                deliverPortNotifications(&processes, mach_wake_words);
            }
            try resumeTracee(stopped_pid, state);
            continue;
        }
        const seccomp_stop = arm and status >> 16 == ptrace.EVENT.SECCOMP;
        if (!seccomp_stop and stop_signal != (@backingInt(linux.SIG.TRAP) | 0x80)) {
            if (state.mach_exception) |pending| {
                // The exception handler set the thread state. The fault does
                // not become a signal.
                if (pending.outcome == .handled) {
                    state.mach_exception = null;
                    resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    continue;
                }
            }
            if (arm and stop_signal == @backingInt(linux.SIG.ILL) and status >> 16 == 0) {
                const trap = emulateIllegalInstruction(stopped_pid, &state.jit_write_protect, &task_state.islands) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                switch (trap) {
                    .unhandled => {},
                    .patched => {
                        resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                        continue;
                    },
                    .emulated => |site| {
                        if (!state.host_exec and islandFamiliesMissing()) {
                            // A stop that came during the patch goes to the main loop, which serves it next.
                            if (patchTrappingSite(stopped_pid, site.site, site.word, &task_state.islands, &stop_queue, allocator)) continue;
                        }
                        resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                        continue;
                    },
                }
            }
            if (!arm and stop_signal == @backingInt(linux.SIG.SEGV) and status >> 16 == 0) {
                const emulated = emulateTimestampCounter(stopped_pid) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                if (emulated) {
                    resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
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
                        frame.applyMachineContext(stopped_pid);
                        frame.restore(stopped_pid) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                        if (frame.mach_area) |saved| mach_rpc.leaveSignalHandler(stopped_pid, state, task_state, saved);
                        state.event_batch = frame.event_batch;
                        resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                        continue;
                    }
                }
            }
            // XNU sends a fault to the Mach exception handler of the thread,
            // then of the task, before the fault becomes a signal. The thread
            // stays stopped until the handler replies.
            if (arm and status >> 16 == 0 and isFaultSignal(stop_signal) and
                (state.mach_exception != null or hasExceptionHandlers(state, task_state)))
            mach_exception: {
                var first: MachExceptionWait.Level = .thread;
                if (state.mach_exception) |declined| {
                    state.mach_exception = null;
                    if (declined.level == .task) break :mach_exception;
                    first = .task;
                }
                var info: linux.siginfo_t = undefined;
                request(ptrace.GETSIGINFO, stopped_pid, 0, @intFromPtr(&info)) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                var fault_registers: Registers = undefined;
                readRegisters(stopped_pid, &fault_registers) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                if (raiseMachException(&processes, mach_wake_words, stopped_pid, state, task_state, stop_signal, &info, fault_registers, first)) {
                    state.parked_stop = .{ .status = raw_status, .kind = .mach_exception };
                    parked_stops += 1;
                    continue;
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
                        _ = restartInterruptedSyscall(stopped_pid, state, false, false) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                        resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                        continue;
                    }
                }
                if (action.handler > 1) {
                    // SA_RESTART: the handler returns to the syscall instruction.
                    _ = restartInterruptedSyscall(stopped_pid, state, true, action.flags & 0x2 != 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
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
                    frame.mach_area = mach_rpc.enterSignalHandler(&mach_server, stopped_pid, state, task_state, mach_wake_words);
                    const saved = try signal_frames.getOrPut(allocator, stopped_pid);
                    if (!saved.found_existing) saved.value_ptr.* = .empty;
                    try saved.value_ptr.append(allocator, frame);
                    state.event_batch = null;
                    state.suspend_mask = null;
                    if (action.flags & 4 != 0) action.* = .{}; // SA_RESETHAND
                    writeRegisters(stopped_pid, &handler) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                } else {
                    const deliver = if (signal_kind == .child or signal_kind == .resize or signal_kind == .information or action.handler == 1) 0 else stop_signal;
                    _ = restartInterruptedSyscall(stopped_pid, state, false, false) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    resumeWithSignal(stopped_pid, state, deliver) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                }
                continue;
            }
            if (stop_signal == @backingInt(linux.SIG.CONT) or stop_signal == @backingInt(linux.SIG.STOP)) {
                _ = restartInterruptedSyscall(stopped_pid, state, false, false) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                resumeWithSignal(stopped_pid, state, stop_signal) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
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
            if (!fatal.found_existing) fatal.value_ptr.* = .{ .signal = stop_signal, .guest_pid = task_state.namespace_pid orelse group };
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
        if (seccomp_stop) {
            if (info.op != 3) return error.UnexpectedSyscallStop;
            if (info.instruction_pointer == syscall_gate.gate_return) {
                // The gate allows only fixed calls. Any other call there gets ENOSYS.
                // A skipped call keeps x0, so set the result first.
                var gate_regs: Registers = undefined;
                readRegisters(stopped_pid, &gate_regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                gate_regs.x[0] = @bitCast(@as(isize, -@as(isize, @backingInt(linux.E.NOSYS))));
                writeRegisters(stopped_pid, &gate_regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                var skip: i32 = -1;
                var iov: std.posix.iovec = .{ .base = @ptrCast(&skip), .len = @sizeOf(i32) };
                request(ptrace.SETREGSET, stopped_pid, 0x404, @intFromPtr(&iov)) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err; // NT_ARM_SYSTEM_CALL
                request(ptrace.CONT, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                continue;
            }
            info.op = 1;
        }
        var regs: Registers = undefined;
        if (state.fork_close_registers) |saved| {
            if (info.op == 1) {
                if (info.data[0] != @backingInt(linux.SYS.close)) return error.UnexpectedSyscallStop;
                state.fork_close_started = true;
            } else if (info.op == 2 and state.fork_close_started) {
                syscall_gate.markPlain(stopped_pid, @intCast(state.fork_descriptor_closes.items[state.fork_descriptor_closes.items.len - 1]), false);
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
            try if (info.op == 1) request(ptrace.SYSCALL, stopped_pid, 0, 0) else resumeToEntry(stopped_pid);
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
            (if (info.op == 1) request(ptrace.SYSCALL, stopped_pid, 0, 0) else resumeToEntry(stopped_pid)) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
            continue;
        }
        var open_descriptor: ?linux.fd_t = null;
        var open_cloexec = false;
        var open_cookie: usize = undefined;
        defer if (open_descriptor) |fd| {
            _ = linux.close(fd);
        };
        const syscall_context: SyscallContext = .{
            .inotify_pool = &inotify_pool,
            .patch_cache = &patch_cache,
            .shipped_libraries = &shipped_libraries,
            .state = state,
            .task_state = task_state,
            .stopped_pid = stopped_pid,
            .regs = &regs,
            .processes = &processes,
            .allocator = allocator,
            .kernel_log = &kernel_log,
            .root_fd = root_fd,
            .session = session,
            .main_pid = main_pid,
            .starts_launchd = starts_launchd,
            .private_ipc = private_ipc,
            .profiles = &profiles,
            .raw_status = raw_status,
            .next_sandbox_id = &next_sandbox_id,
            .named_semaphores = &named_semaphores,
            .nullfs_mounts = &nullfs_mounts,
            .semaphore_sequence = &semaphore_sequence,
            .socket_signal_options = &socket_signal_options,
            .unix_bindings = &unix_bindings,
            .x11_sockets = &x11_sockets,
            .services = &services,
            .service = service,
            .config_pid = &config_pid,
            .notify_pid = &notify_pid,
            .configd_identity = configd_identity,
            .descriptor_listener = task_state.descriptor_listener orelse descriptor_listener,
            .gpu_devices = gpu_devices,
            .usb = &usb_host,
            .kernel_identity = &kernel_identity,
            .wake_words = wake_words,
            .mach_wake_words = mach_wake_words,
            .mach_server = &mach_server,
            .cond_wake_words = cond_wake_words,
            .workloop_wake_words = workloop_wake_words,
            .scratch_address = scratch_address,
            .scratch_size = scratch_size,
            .parked_stops = &parked_stops,
            .workers = &workers,
            .powering_off = &powering_off,
            .siblings = &siblings,
            .open_descriptor = &open_descriptor,
            .open_cloexec = &open_cloexec,
            .open_cookie = &open_cookie,
            .bootstrap = &bootstrap,
            .desktop_job = &desktop_job,
            .framebuffer_session = framebuffer_session,
            .keychain_host = keychain_host,
            .keychain_job = &keychain_job,
            .fatal_child_signals = &fatal_child_signals,
        };
        switch (info.op) {
            1 => {
                if (state.pending and state.mach_receive_mapping != null) {
                    const mapping = state.mach_receive_mapping.?;
                    const call: linux.SYS = if (mapping.cleanup_result == null) .mmap else .munmap;
                    if (info.data[0] != @backingInt(call)) return error.UnexpectedSyscallStop;
                    resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    continue;
                }
                if (state.pending and state.psynch_cond != null) {
                    if (info.data[0] != @backingInt(linux.SYS.futex)) return error.UnexpectedSyscallStop;
                    resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    continue;
                }
                if (state.pending and state.open_lock != null) {
                    const call: linux.SYS = if (state.open_lock.?.stage == .lock) .flock else .close;
                    if (info.data[0] != @backingInt(call)) return error.UnexpectedSyscallStop;
                    resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    continue;
                }
                if (state.pending and state.mmap_retry != null) {
                    if (info.data[0] != @backingInt(linux.SYS.mmap)) return error.UnexpectedSyscallStop;
                    resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    continue;
                }
                if (state.timer_wait != null or state.mach_send_wait != null or (state.workloop_wait != null and state.workqueue_start == null)) {
                    if (info.data[0] != @backingInt(linux.SYS.futex)) return error.UnexpectedSyscallStop;
                    resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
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
                    resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    continue;
                }
                if (state.terminating_thread and state.page_run == null) {
                    if (info.data[0] != @backingInt(linux.SYS.exit)) return error.UnexpectedSyscallStop;
                    resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    continue;
                }
                if (state.memory_advice) |advice| {
                    const expected: linux.SYS = switch (advice.stage) {
                        .inheritance => .madvise,
                        .protection => .mprotect,
                        .cleanup => .munmap,
                    };
                    if (info.data[0] != @backingInt(expected)) return error.UnexpectedSyscallStop;
                    resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    continue;
                }
                if (state.page_run != null) {
                    const call = info.data[0];
                    if (call != @backingInt(linux.SYS.mmap) and call != @backingInt(linux.SYS.mprotect) and call != @backingInt(linux.SYS.munmap))
                        return error.UnexpectedSyscallStop;
                    resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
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
                    resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    continue;
                }
                if (state.positioned_write) |write| {
                    const expected: linux.SYS = switch (write.stage) {
                        .opening => return error.UnexpectedSyscallStop,
                        .writing => .pwritev,
                        .closing => .close,
                    };
                    if (info.data[0] != @backingInt(expected)) return error.UnexpectedSyscallStop;
                    resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    continue;
                }
                if (state.unix_socket_retry) |retry| {
                    const expected: linux.SYS = switch (retry.stage) {
                        .open => .openat2,
                        .socket_call => retry.operation,
                        .close => .close,
                    };
                    if (info.data[0] != @backingInt(expected)) return error.UnexpectedSyscallStop;
                    try resumeTracee(stopped_pid, state);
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
                // XNU reads the arm64 trap number as a 32-bit int. libSystem uses w16 and
                // raw callers may use x16, so both forms must give the same number.
                const trap_number: usize = if (arm) @bitCast(@as(isize, @as(i32, @bitCast(@as(u32, @truncate(regs.x[16])))))) else regs.orig_rax;
                const redirect = redirectCall(trap_number, syscallArguments(regs), if (trap_number == bsdNumber(0) or trap_number == bsdNumber(484)) seventhArgument(stopped_pid, regs) else 0);
                const number = if (redirect) |call| call.number else trap_number;
                if (wantsStop(state)) {
                    holdSyscallEntry(stopped_pid, &regs, state) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    resumeTracee(stopped_pid, state) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    continue;
                }
                state.syscall_registers = regs;
                state.interrupted_syscall = null;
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
                state.return_socket_dont_fragment = null;
                state.return_pending_signals = false;
                state.return_waited_signal = false;
                state.return_interval_timer = null;
                state.ulock = null;
                state.ulock_no_errno = false;
                state.psynch_mutex_wait = null;
                state.psynch_rw_wait = null;
                state.return_plain_value = false;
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
                if (redirect) |call| setArguments(&regs, call.args);
                if (arm and number == platform_syscall and regs.x[3] == 2) {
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
                // gethostuuid. The timeout does not apply because the UUID is always available.
                if (number == bsdNumber(142)) state.emulated_result = guestGethostuuid(stopped_pid, args[0]);
                if (number == bsdNumber(74) and
                    MachMapping.denies(task_state.mach_mappings.items, args[0], MachMapping.endOf(args[0], args[1]), args[2]))
                {
                    host_number = -1;
                    state.emulated_result = syscallError(.ACCES);
                }
                if (number == bsdNumber(73))
                    state.removed_mapping = .{ .start = args[0], .end = MachMapping.endOf(args[0], args[1]) };
                if ((number == bsdNumber(74) or number == bsdNumber(73)) and host_number >= 0) {
                    const protection: ?usize = if (number == bsdNumber(74)) args[2] else null;
                    if (trace_pages.planRange(stopped_pid, &task_state.guest_pages, args[0], args[1], protection)) |planned| switch (planned) {
                        .failed => |code| {
                            host_number = -1;
                            state.emulated_result = syscallError(code);
                        },
                        .run => |planned_run| {
                            var page_run = planned_run;
                            if (page_run.next(stopped_pid) catch null) |call| {
                                setArguments(&regs, call.args);
                                host_number = @intCast(@backingInt(call.number));
                                state.restore_args = args;
                                state.page_run = page_run;
                            } else {
                                try task_state.guest_pages.?.commit(allocator, &page_run.plan);
                                host_number = -1;
                                state.emulated_result = 0;
                            }
                        },
                    };
                }
                const file_profile = if (task_state.guest_sandbox) |*sandbox| sandbox.filesystem_policy else null;
                const metadata_policy = if (file_profile) |rules|
                    if (rules.allowsUnconditionally(sandbox_profile.file_read_metadata)) null else rules
                else
                    null;
                const filesystem_policy = if (file_profile) |rules|
                    if (needsOnlyMetadataChecks(rules)) null else rules
                else
                    null;
                const syscall_entry: SyscallEntry = .{
                    .number = number,
                    .args = args,
                    .host_number = &host_number,
                    .file_profile = file_profile,
                    .metadata_policy = metadata_policy,
                    .filesystem_policy = filesystem_policy,
                };
                state.mark_plain_open = false;
                const handled = try trace_syscalls_files.dispatch(&syscall_context, &syscall_entry) orelse
                    try trace_syscalls_tasks.dispatch(&syscall_context, &syscall_entry) orelse
                    try trace_syscalls_events.dispatch(&syscall_context, &syscall_entry) orelse
                    .proceed;
                if (handled == .next_event) continue :trace_events;
                if (try trace_mach_traps.dispatch(&syscall_context, &syscall_entry) == .next_event) continue :trace_events;
                // Linux may leave the first argument in x0 for a skipped syscall,
                // so a call without a handler must get the XNU result for an empty slot.
                if (host_number == -1 and state.emulated_result == null and state.page_run == null) {
                    kernel_log.print("brackish: unsupported guest syscall 0x{x} in pid {d}\n", .{ number, stopped_pid });
                    state.emulated_result = if (isMachTrap(number)) 4 else syscallError(.NOSYS); // KERN_INVALID_ARGUMENT
                }
                if (islandRisk(number, args, state.removed_mapping)) |range| releaseIslands(stopped_pid, &task_state.islands, range.start, range.end, allocator);
                if (arm) {
                    if (restore_entry_x0 or redirect != null or state.restore_args != null or state.vm_allocate != null) writeRegisters(stopped_pid, &regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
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
                if (state.entry_skipped) {
                    // Put the thread back at its syscall instruction.
                    state.entry_skipped = false;
                    state.pending = false;
                    writeRegisters(stopped_pid, &state.syscall_registers) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                } else if (try trace_syscall_exit.finish(&syscall_context) == .next_event) continue :trace_events;
                if (!state.pending and wantsStop(state)) interruptThread(stopped_pid, state);
            },
            else => return error.UnexpectedSyscallStop,
        }
        resumeTracee(stopped_pid, processes.getPtr(stopped_pid) orelse continue :trace_events) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
        if (task_state.descriptor_listener orelse descriptor_listener) |listener| {
            if (open_descriptor) |fd| try descriptor_notification.complete(listener, stopped_pid, open_cookie, fd, open_cloexec, &kernel_log);
        }
    }
}

pub fn nextSemaphoreSlot(processes: *TraceProcesses) ?usize {
    var used: SlotMask = 0;
    var tasks = processes.valueIterator();
    while (tasks.next()) |item| {
        if (item.semaphore_wait) |waiting| used |= slotBit(waiting.slot);
    }
    const slot = @ctz(~used);
    return if (slot == scratch_slots) null else slot;
}

pub fn prepareSemaphoreWait(regs: *Registers, state: *TraceState, words: *[scratch_slots]u32, slot: usize, endpoint: mach.Endpoint, sequence: *u64, timeout: usize) void {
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

pub fn semaphoreOwner(processes: *TraceProcesses, endpoint: mach.Endpoint) ?*mach.LocalPort {
    const owner = processes.getPtr(endpoint.task) orelse return null;
    const space = owner.mach_space orelse return null;
    const port = space.local_ports.getPtr(endpoint.name) orelse return null;
    return if (port.semaphore_count != null) port else null;
}

pub fn wakeSemaphoreWaiters(processes: *TraceProcesses, words: *[scratch_slots]u32, endpoint: mach.Endpoint, result: isize, all: bool, lifo: bool) bool {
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

pub fn wakeWorkloopWaiter(processes: *TraceProcesses, words: *[scratch_slots]u32, group: linux.pid_t, id: u64, event: DarwinEventQos) void {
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

pub fn workloopWaitArguments(word: *u32) [6]usize {
    const operation: u32 = @bitCast(linux.FUTEX_OP{ .cmd = .WAIT, .private = false });
    return .{ @intFromPtr(word), operation, 0, 0, 0, 0 };
}

pub fn guestMappingPlan(pid: linux.pid_t, task: *TraceState, args: [6]usize, flags: linux.MAP) ?trace_pages.Planned {
    return trace_pages.planMapping(pid, &task.guest_pages, &task.vm_cursor, args, flags);
}

pub fn rewindForHostCall(regs: *Registers, number: linux.SYS, args: [6]usize) void {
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
    if (state.mach_space) |space| {
        if (space.clock_slot_stale) {
            syscall_gate.publishClockPort(pid, 0);
            space.clock_slot_stale = false;
        }
    }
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
    try resumeToEntry(pid);
}

pub fn startIdleEventWorker(processes: *TraceProcesses, pid: linux.pid_t, state: *TraceState, registration: PthreadRegistration, event: DarwinEventQos) ?usize {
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

pub fn workqueueStackArguments(length: usize) [6]usize {
    const flags: linux.MAP = .{ .TYPE = .PRIVATE, .ANONYMOUS = true };
    return .{ 0, length, 3, @as(u32, @bitCast(flags)), std.math.maxInt(usize), 0 };
}

pub fn availableThreadSlots(processes: *TraceProcesses) SlotMask {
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

pub fn wantsStop(state: *const TraceState) bool {
    return state.suspend_count != 0 or state.terminate_requested or
        state.replaced_registers != null or state.interrupt_pending;
}

/// Send PTRACE_INTERRUPT. The thread must not be in a syscall, because the
/// interrupt would end a blocked call early.
pub fn interruptThread(pid: linux.pid_t, state: *TraceState) void {
    if (state.interrupt_pending) return;
    request(ptrace.INTERRUPT, pid, 0, 0) catch return;
    state.interrupt_pending = true;
}

/// The descriptor limit that guest processes start with. Loaders that the
/// tracer forks set it again before they exec.
pub var guest_file_limit: ?linux.rlimit = null;

/// launchd gives macOS processes this soft limit. Daemons such as sshd and
/// dbus-daemon test each descriptor up to the soft limit when they start.
const darwin_file_limit = 256;

/// One tracer serves every process of a guest, and each kqueue file watch
/// costs the tracer two descriptors. Give the first guest its own limit, then
/// raise the tracer's soft limit to its hard limit.
fn raiseTracerFileLimit(guest: linux.pid_t) void {
    var limit: linux.rlimit = undefined;
    if (linux.errno(linux.prlimit(0, .NOFILE, null, &limit)) != .SUCCESS) return;
    guest_file_limit = .{ .cur = @min(limit.cur, darwin_file_limit), .max = limit.max };
    _ = linux.prlimit(guest, .NOFILE, &guest_file_limit.?, null);
    if (limit.cur >= limit.max) return;
    var raised = limit;
    raised.cur = limit.max;
    _ = linux.prlimit(0, .NOFILE, &raised, null);
}

pub const InterruptedSyscall = struct {
    /// ERESTARTSYS, ERESTARTNOINTR or ERESTARTNOHAND.
    code: isize,
    /// The registers at syscall entry.
    registers: Registers,
};

/// True for a BSD syscall. Mach traps and machine-dependent calls keep EINTR.
pub fn isBsdSyscall(entry: Registers) bool {
    if (arm) return @as(i32, @bitCast(@as(u32, @truncate(entry.x[16])))) > 0;
    return entry.orig_rax >> 24 == 2;
}

/// When a signal interrupts a blocking syscall, XNU runs the syscall again
/// if no handler runs, or if the handler has SA_RESTART. Linux does the same
/// without a tracer. The tracer sees the restart code first, so it rewinds
/// the guest to the syscall instruction here. Returns true after a rewind.
fn restartInterruptedSyscall(pid: linux.pid_t, state: *TraceState, handler_runs: bool, sa_restart: bool) !bool {
    const interrupted = state.interrupted_syscall orelse return false;
    state.interrupted_syscall = null;
    const restart = switch (interrupted.code) {
        -513 => true, // ERESTARTNOINTR
        -512 => !handler_runs or sa_restart, // ERESTARTSYS
        -514 => !handler_runs, // ERESTARTNOHAND
        else => false,
    };
    if (!restart) return false;
    var registers = interrupted.registers;
    if (arm) {
        registers.pc -= 4; // svc #0x80
    } else {
        registers.rip -= 2; // syscall
        registers.rax = registers.orig_rax;
    }
    try writeRegisters(pid, &registers);
    return true;
}

pub const GuestCredentials = struct {
    pub const max_groups = 32;

    uid: linux.uid_t,
    gid: linux.gid_t,
    groups: [max_groups]linux.gid_t = undefined,
    group_count: usize = 0,
};

var tracer_groups: [64]linux.gid_t = undefined;
var tracer_group_count: ?usize = null;

/// The tracer does many file operations for the guest, such as mkdir and
/// open. For a task of another user, do them with that user's file IDs, so
/// the kernel checks that user's permissions and new files belong to that
/// user. The file IDs do not change ptrace access or mount rights.
fn useGuestFileCredentials(task: *const TraceState) bool {
    const ids = task.guest_credentials orelse return false;
    if (tracer_group_count == null) {
        const count = linux.getgroups(tracer_groups.len, &tracer_groups);
        if (linux.errno(count) != .SUCCESS) return false;
        tracer_group_count = count;
    }
    // A direct setgroups changes only this thread, the tracer thread.
    _ = linux.setgroups(ids.group_count, &ids.groups);
    _ = linux.syscall1(.setfsgid, ids.gid);
    _ = linux.syscall1(.setfsuid, ids.uid);
    return true;
}

fn useTracerFileCredentials() void {
    _ = linux.syscall1(.setfsuid, linux.geteuid());
    _ = linux.syscall1(.setfsgid, linux.getegid());
    _ = linux.setgroups(tracer_group_count.?, &tracer_groups);
    // A change of the file IDs clears the dumpable flag. A loader that the
    // tracer forks inherits the flag, and PTRACE_SEIZE then fails.
    _ = linux.prctl(4, 1, 0, 0, 0); // PR_SET_DUMPABLE
}

/// The IDs that a guest task has. The tracer answers the ID calls, so it must
/// not give its own IDs to a task that runs as another user.
pub fn guestUid(task: *const TraceState) linux.uid_t {
    return if (task.guest_credentials) |ids| ids.uid else linux.getuid();
}

pub fn guestEuid(task: *const TraceState) linux.uid_t {
    return if (task.guest_credentials) |ids| ids.uid else linux.geteuid();
}

pub fn guestGid(task: *const TraceState) linux.gid_t {
    return if (task.guest_credentials) |ids| ids.gid else linux.getgid();
}

pub fn guestEgid(task: *const TraceState) linux.gid_t {
    return if (task.guest_credentials) |ids| ids.gid else linux.getegid();
}

/// The signals of the faults that XNU first sends to Mach exception handlers.
fn isFaultSignal(signal: u8) bool {
    return signal == @backingInt(linux.SIG.SEGV) or signal == @backingInt(linux.SIG.BUS) or
        signal == @backingInt(linux.SIG.ILL) or signal == @backingInt(linux.SIG.TRAP);
}

fn hasExceptionHandlers(thread: *const TraceState, task: *const TraceState) bool {
    for (thread.thread_exception_handlers, task.exception_handlers) |own, shared| {
        if (own != null or shared != null) return true;
    }
    return false;
}

/// exec keeps the task exception ports, but it destroys the ports of the old
/// image. Keep only the handlers on ports of other tasks.
fn handlersAfterExec(handlers: [mach.exception_type_count]?MachExceptionHandler, task: linux.pid_t) [mach.exception_type_count]?MachExceptionHandler {
    var kept = handlers;
    for (&kept) |*slot| {
        if (slot.*) |handler| {
            if (handler.port.task == task) slot.* = null;
        }
    }
    return kept;
}

/// A quiescent thread runs no guest code until the tracer lets it.
pub fn threadQuiescent(state: *const TraceState) bool {
    if (state.pending) return true;
    const parked = state.parked_stop orelse return false;
    return parked.kind == .suspended or parked.kind == .mach_exception;
}

/// Stop a thread at a guest syscall entry before the syscall runs. The
/// syscall is skipped and runs again after the thread is resumed.
fn holdSyscallEntry(pid: linux.pid_t, regs: *Registers, state: *TraceState) !void {
    var number: i32 = -1;
    if (state.terminate_requested) {
        state.terminating_thread = true;
        setArguments(regs, @splat(0));
        number = @backingInt(linux.SYS.exit);
    } else {
        state.syscall_registers = regs.*;
        if (arm) {
            state.syscall_registers.pc -= 4;
        } else {
            state.syscall_registers.rax = regs.orig_rax;
            state.syscall_registers.rip -= 2;
        }
        state.entry_skipped = true;
        state.pending = true;
    }
    if (arm) {
        try writeRegisters(pid, regs);
        var iov: std.posix.iovec = .{ .base = @ptrCast(&number), .len = @sizeOf(i32) };
        try request(ptrace.SETREGSET, pid, 0x404, @intFromPtr(&iov)); // NT_ARM_SYSTEM_CALL
    } else {
        regs.orig_rax = @bitCast(@as(isize, number));
        try writeRegisters(pid, regs);
    }
}

/// Apply thread messages at an interrupt stop. Returns true when the thread
/// must stay stopped.
fn finishInterrupt(pid: linux.pid_t, state: *TraceState) !bool {
    if (state.replaced_registers) |*replaced| {
        try writeRegisters(pid, replaced);
        state.replaced_registers = null;
    }
    if (!state.terminate_requested) return state.suspend_count != 0;
    var regs: Registers = undefined;
    try readRegisters(pid, &regs);
    if (arm) {
        regs.pc = state.exit_instruction;
        regs.x[8] = @backingInt(linux.SYS.exit);
        regs.x[0] = 0;
    } else {
        regs.rip = state.exit_instruction;
        regs.rax = @backingInt(linux.SYS.exit);
        regs.rdi = 0;
    }
    try writeRegisters(pid, &regs);
    state.terminating_thread = true;
    return false;
}

pub fn setPthreadEntry(regs: *Registers, port: u32, launch: PthreadStart) void {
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
    // A Mach thread starts without a thread pointer and sets its own.
    var tsd = if (launch.mach_state != null) 0 else launch.args[3] + launch.registration.tsd_offset;
    if (arm) {
        var iov: std.posix.iovec = .{ .base = @ptrCast(&tsd), .len = @sizeOf(usize) };
        try request(ptrace.SETREGSET, pid, 0x401, @intFromPtr(&iov)); // NT_ARM_TLS
    } else {
        regs.gs_base = tsd;
    }
    if (arm and launch.mach_state != null) {
        const machine = launch.mach_state.?;
        regs.x[0..29].* = machine.x;
        regs.x[29] = machine.fp;
        regs.x[30] = machine.lr;
        regs.sp = machine.sp;
        regs.pc = machine.pc;
    } else setPthreadEntry(&regs, port, launch);
    try writeRegisters(pid, &regs);
    try resumeToEntry(pid);
}

pub fn pageAllocation(pid: linux.pid_t, table: *?GuestPages, anywhere: bool, original: usize, size: usize, mask: usize, protection: usize, overwrite: bool) ?trace_pages.Planned {
    if (anywhere or !GuestPages.emulated()) return null;
    const start = std.mem.alignBackward(usize, original, GuestPages.darwin_page);
    const limit = std.math.maxInt(usize) - GuestPages.darwin_page + 1;
    if (start == 0 or start & mask != 0 or original + size > limit) return .{ .failed = .INVAL };
    const end = std.mem.alignForward(usize, original + size, GuestPages.darwin_page);
    return trace_pages.planAllocation(pid, table, start, end - start, protection, overwrite);
}

/// A library mapping of `file` gets the patches of the first mapping of the same file.
pub fn translateLibraryMapping(pid: linux.pid_t, address: usize, length: usize, file: ?library_patches.Key, cache: *library_patches.Cache, cache_allocator: std.mem.Allocator) !void {
    if (file) |key| {
        if (cache.get(key)) |patches| {
            for (patches) |patch| try patchGuestInstruction(pid, address + patch.offset, patch.instruction);
            return;
        }
    }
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

    var found: std.ArrayList(library_patches.Patch) = .empty;
    defer found.deinit(cache_allocator);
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
            try patchGuestTsd(pid, address, start, size, &found, cache_allocator);
        }
    }
    if (file) |key| {
        const patches = try found.toOwnedSlice(cache_allocator);
        errdefer cache_allocator.free(patches);
        try cache.put(cache_allocator, key, patches);
    }
}

fn patchGuestTsd(pid: linux.pid_t, base: usize, start: usize, length: usize, found: *std.ArrayList(library_patches.Patch), allocator: std.mem.Allocator) !void {
    var buffer: [64 * 1024]u8 = undefined;
    var offset: usize = 0;
    while (offset < length) {
        const code = buffer[0..@min(buffer.len, length - offset)];
        if (!readGuest(pid, base + start + offset, code)) return error.GuestMappingUnreadable;
        var i: usize = 0;
        while (i < code.len) : (i += 4) {
            const replacement = loader.translatedArmInstruction(std.mem.readInt(u32, code[i..][0..4], .little)) orelse continue;
            const relative = start + offset + i;
            try patchGuestInstruction(pid, base + relative, replacement);
            try found.append(allocator, .{ .offset = @intCast(relative), .instruction = replacement });
        }
        offset += code.len;
    }
}

fn patchGuestInstruction(pid: linux.pid_t, target: usize, replacement: u32) !void {
    const aligned = target & ~@as(usize, 7);
    var word: [8]u8 = undefined;
    if (!readGuest(pid, aligned, &word)) return error.GuestMappingUnreadable;
    std.mem.writeInt(u32, word[(target & 7)..][0..4], replacement, .little);
    try request(ptrace.POKETEXT, pid, aligned, std.mem.readInt(usize, &word, .little));
}

const authenticated_mask: u64 = 0x0000ffffffffffff;

const Emulated = struct { site: usize, word: u32 };

const Trap = union(enum) {
    unhandled,
    emulated: Emulated,
    /// Another thread patched the site after this thread trapped. The thread runs the branch.
    patched,
};

fn emulateIllegalInstruction(pid: linux.pid_t, jit_write_protect: *u64, islands: *InstructionIslands.Table) !Trap {
    var info: linux.siginfo_t = undefined;
    try request(ptrace.GETSIGINFO, pid, 0, @intFromPtr(&info));
    if (info.code <= 0) return .unhandled; // Sent by a process, not raised by an instruction.
    var regs: Registers = undefined;
    try readRegisters(pid, &regs);
    var instruction: u32 = undefined;
    if (!readGuest(pid, regs.pc, std.mem.asBytes(&instruction))) return .unhandled;
    const site = regs.pc;
    if (islands.siteAt(site)) |patched| {
        if (InstructionIslands.branch(site, patched.slot) == instruction) return .patched;
        islands.forget(site);
    }
    if (!loader.hostHasPointerAuthentication() and try emulatePointerAuthentication(pid, &regs, instruction)) return .{ .emulated = .{ .site = site, .word = instruction } };
    if (!try emulateMissingInstruction(pid, &regs, instruction, jit_write_protect)) return .unhandled;
    return .{ .emulated = .{ .site = site, .word = instruction } };
}

const island_high: usize = 0x0000_7fff_ffff_0000;
const island_low: usize = 0x1_0000_0000;

/// True when the host lacks a family that has slots.
fn islandFamiliesMissing() bool {
    const missing = ArmEmulation.Features.missingOnHost();
    return missing.lrcpc2 or missing.sha3 or missing.sha512;
}

/// Patch the site to a branch. Returns true when a stop of the thread went to `queue`
/// and the main loop must serve it before the thread runs.
fn patchTrappingSite(pid: linux.pid_t, site: usize, word: u32, table: *InstructionIslands.Table, queue: *StopQueue, allocator: std.mem.Allocator) bool {
    var words: [InstructionIslands.max_body_words + 1]u32 = undefined;
    const body = InstructionIslands.slotBody(word, words[0..InstructionIslands.max_body_words]) orelse return false;
    const size = (body.len + 1) * @sizeOf(u32);
    if (table.isSkipped(site)) return false;
    var current: u32 = undefined;
    if (!readGuest(pid, site, std.mem.asBytes(&current)) or current != word) return false;
    const span = guest_process.mappingSpan(pid, site) orelse return false;
    const private = span.start <= site and site < span.end and span.protection & 4 != 0 and !span.shared;
    if (!private) {
        table.skip(allocator, site);
        return false;
    }
    var regs: Registers = undefined;
    readRegisters(pid, &regs) catch return false;
    const slot = table.slotFor(site, size) orelse blk: {
        const page = std.heap.pageSize();
        const base = mapIsland(pid, &regs, site, page, queue) catch |err| {
            if (err == error.NoGap) table.skip(allocator, site);
            return err == error.StopReturned;
        };
        table.addIsland(allocator, base, page) catch return false;
        // A new island can be in reach of the skipped sites.
        table.skipped.clearRetainingCapacity();
        break :blk table.slotFor(site, size) orelse return false;
    };
    const back = InstructionIslands.branch(slot + size - 4, site + 4);
    const jump = InstructionIslands.branch(site, slot);
    if (back == null or jump == null) {
        table.skip(allocator, site);
        return false;
    }
    words[body.len] = back.?;
    if (!writeGuestForced(pid, slot, std.mem.sliceAsBytes(words[0 .. body.len + 1]))) {
        table.skip(allocator, site);
        return false;
    }
    table.record(allocator, site, word, slot) catch return false;
    // Other threads can still run the old word. They trap and the table sends them to the branch.
    patchGuestInstruction(pid, site, jump.?) catch return false;
    return false;
}

/// Put the original word back at every site whose island overlaps [start, end), then drop the island.
/// The guest must not branch into memory that goes away.
pub fn releaseIslands(pid: linux.pid_t, table: *InstructionIslands.Table, start: usize, end: usize, allocator: std.mem.Allocator) void {
    table.clearSkipped(start, end);
    while (table.islandIn(start, end)) |base| {
        const sites = table.takeSites(allocator, base) catch return;
        defer allocator.free(sites);
        for (sites) |site| {
            var word: u32 = undefined;
            if (!readGuest(pid, site.address, std.mem.asBytes(&word))) continue;
            if (word == InstructionIslands.branch(site.address, site.slot)) patchGuestInstruction(pid, site.address, site.original) catch {};
        }
        table.removeIsland(base);
    }
}

/// The guest range that a call can unmap, replace or change, or null for any other call.
fn islandRisk(number: usize, args: [6]usize, removed: @FieldType(TraceState, "removed_mapping")) ?InstructionIslands.Range {
    if (removed) |range| return .{ .start = range.start, .end = range.end };
    if (number == bsdNumber(74) or number == bsdNumber(75)) return .{ .start = args[0], .end = MachMapping.endOf(args[0], args[1]) };
    if (number == machNumber(14)) return .{ .start = args[1], .end = MachMapping.endOf(args[1], args[2]) };
    return null;
}

/// Ask the kernel for the mappings one at a time, in address order.
const GuestMaps = struct {
    pid: linux.pid_t,

    pub fn next(self: GuestMaps, address: usize) ?InstructionIslands.Range {
        const span = guest_process.mappingSpan(self.pid, address) orelse return null;
        return .{ .start = span.start, .end = span.end };
    }
};

fn mapIsland(pid: linux.pid_t, regs: *Registers, site: usize, size: usize, queue: *StopQueue) error{ StopReturned, NoGap, Failed }!usize {
    const base = InstructionIslands.placeIsland(GuestMaps{ .pid = pid }, site, size, island_low, island_high) orelse return error.NoGap;
    const prot: u32 = @bitCast(linux.PROT{ .READ = true, .EXEC = true });
    const flags: u32 = @bitCast(linux.MAP{ .TYPE = .PRIVATE, .ANONYMOUS = true, .FIXED_NOREPLACE = true });
    const result = guest_syscall.run(pid, regs, @backingInt(linux.SYS.mmap), .{ base, size, prot, flags, std.math.maxInt(usize), 0 }, queue) catch |err| {
        if (err == error.StopReturned) return error.StopReturned;
        return error.Failed;
    };
    return if (result == base) base else error.Failed;
}

fn emulatePointerAuthentication(pid: linux.pid_t, regs: *Registers, instruction: u32) !bool {
    const emulation = loader.emulatedPointerAuthentication(instruction) orelse return false;
    const next = regs.pc + 4;
    switch (emulation) {
        .next => regs.pc = next,
        .zero => |target| {
            if (target != 31) regs.x[target] = 0;
            regs.pc = next;
        },
        .strip => |target| {
            regs.x[target] &= authenticated_mask;
            regs.pc = next;
        },
        .branch => |branch| {
            const target = if (branch.target == 31) 0 else regs.x[branch.target] & authenticated_mask;
            if (branch.link) regs.x[30] = next;
            regs.pc = target;
        },
        .load => |load| {
            const base = (if (load.base == 31) regs.sp else regs.x[load.base]) & authenticated_mask;
            const address = base +% @as(u64, @bitCast(load.offset));
            var value: u64 = undefined;
            if (!readGuest(pid, address, std.mem.asBytes(&value))) return false;
            if (load.writeback) {
                if (load.base == 31) regs.sp = address else regs.x[load.base] = address;
            }
            if (load.target != 31) regs.x[load.target] = value;
            regs.pc = next;
        },
    }
    try writeRegisters(pid, regs);
    return true;
}

fn emulateMissingInstruction(pid: linux.pid_t, regs: *Registers, instruction: u32, jit_write_protect: *u64) !bool {
    const enabled = ArmEmulation.Features.missingOnHost();
    if (!ArmEmulation.recognizes(instruction, enabled)) return false;

    var fp = std.mem.zeroes(ArmEmulation.FpState);
    var iov: std.posix.iovec = .{ .base = @ptrCast(&fp), .len = @sizeOf(ArmEmulation.FpState) };
    if (ArmEmulation.usesVectors(instruction)) {
        try request(ptrace.GETREGSET, pid, nt_prfpreg, @intFromPtr(&iov));
        if (iov.len != @sizeOf(ArmEmulation.FpState)) return error.UnexpectedRegisters;
    }
    const loaded = fp;
    var state: ArmEmulation.State = .{
        .x = regs.x,
        .sp = regs.sp,
        .pc = regs.pc,
        .pstate = regs.pstate,
        .v = fp.v,
        .fpsr = fp.fpsr,
        .jit_write_protect = jit_write_protect.*,
    };
    const Guest = struct {
        pid: linux.pid_t,

        fn read(context: *anyopaque, address: u64, bytes: []u8) bool {
            const self: *@This() = @ptrCast(@alignCast(context));
            return readGuest(self.pid, address, bytes);
        }

        fn write(context: *anyopaque, address: u64, bytes: []const u8) bool {
            const self: *@This() = @ptrCast(@alignCast(context));
            return writeGuest(self.pid, address, bytes);
        }
    };
    var guest: Guest = .{ .pid = pid };
    const memory: ArmEmulation.Memory = .{ .context = &guest, .read = Guest.read, .write = Guest.write };
    if (ArmEmulation.emulate(&state, instruction, memory, enabled) != .done) return false;

    regs.x = state.x;
    regs.sp = state.sp;
    regs.pc = state.pc;
    regs.pstate = state.pstate;
    fp.v = state.v;
    fp.fpsr = state.fpsr;
    jit_write_protect.* = state.jit_write_protect;
    if (!std.mem.eql(u8, std.mem.asBytes(&fp), std.mem.asBytes(&loaded))) {
        iov.len = @sizeOf(ArmEmulation.FpState);
        try request(ptrace.SETREGSET, pid, nt_prfpreg, @intFromPtr(&iov));
    }
    try writeRegisters(pid, regs);
    return true;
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

pub fn monotonicTicks() u64 {
    var now: linux.timespec = undefined;
    if (linux.errno(linux.clock_gettime(.MONOTONIC, &now)) != .SUCCESS) return 0;
    return @intCast(now.sec * std.time.ns_per_s + now.nsec);
}

pub fn updateMachTimer(port: *mach.LocalPort, now: u64) void {
    if (port.deadline) |deadline| {
        if (deadline <= now) {
            port.deadline = null;
            port.timer_pending = true;
        }
    }
}

pub fn guestMachTimer(pid: linux.pid_t, number: usize, args: [6]usize, task: *TraceState) isize {
    const name: u32 = @truncate(args[0]);
    const port = task.mach_space.?.local_ports.getPtr(name) orelse return 15; // KERN_INVALID_NAME
    if (!port.timer) return 17; // KERN_INVALID_RIGHT
    updateMachTimer(port, monotonicTicks());
    if (number == machNumber(92)) {
        task.mach_space.?.removeMemberships(name);
        task.mach_space.?.removePort(name);
    } else if (number == machNumber(94)) {
        // Deadlines are kept as CLOCK_MONOTONIC nanoseconds and given back as Mach time.
        const deadline = if (port.deadline) |wake| commpage.monotonicToMach(wake) else 0;
        if (args[1] != 0 and !writeGuest(pid, args[1], std.mem.asBytes(&deadline))) return 1;
        port.deadline = null;
    } else {
        if (number == machNumber(95) and args[1] & ~@as(usize, 1) != 0) return 4;
        port.deadline = commpage.machToMonotonic(if (number == machNumber(95)) args[2] else args[1]);
    }
    return 0;
}
