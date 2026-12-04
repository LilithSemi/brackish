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
const SecretService = @import("SecretService.zig");
pub const host_keychain_endpoint: mach.Endpoint = .{ .task = 0, .name = 1 };
// Outside the Linux syscall table. Only the tracer selects this number.
const arm_argument_stop = 8192;
// x86_64 machine-dependent call 3, thread_fast_set_cthread_self64.
const x86_set_tsd_base = 0x03000003;
pub const pthread_clone_flags = linux.CLONE.VM | linux.CLONE.FS | linux.CLONE.FILES | linux.CLONE.SIGHAND | linux.CLONE.THREAD | linux.CLONE.SYSVSEM;
const workqueue_stack_size = 512 * 1024;
const workqueue_event_capacity = 16; // WQ_KEVENT_LIST_LEN
const loader = @import("macho.zig");
const filesystem = @import("filesystem.zig");
const mach = @import("mach.zig");
const Framebuffer = @import("Framebuffer.zig");
const memory_backing = @import("MachMemoryBacking.zig");
const TraceMemory = @import("TraceMemory.zig");
const exec_handoff = @import("ExecHandoff.zig");
const guest_process = @import("process.zig");
const cpu = @import("cpu.zig");
const sysctl = @import("sysctl.zig");
const routes = @import("routes.zig");
const commpage = @import("commpage.zig");

const descriptor_notification = @import("descriptor_notification.zig");
const sandbox_profile = @import("sandbox_profile.zig");
const code_signature = @import("CodeSignature.zig");

const trace_events = @import("trace/events.zig");
const trace_gpu = @import("trace/gpu.zig");
const trace_guest_memory = @import("trace/guest_memory.zig");
const trace_iokit = @import("trace/iokit.zig");
const trace_mach = @import("trace/mach.zig");
const trace_pages = @import("trace/pages.zig");
const GuestPages = @import("GuestPages.zig");
const trace_paths = @import("trace/paths.zig");
const trace_processes = @import("trace/processes.zig");
const trace_sockets = @import("trace/sockets.zig");

const DarwinEvent64 = trace_events.DarwinEvent64;
const DarwinEventQos = trace_events.DarwinEventQos;
const EventBatch = trace_events.EventBatch;
const EventFormat = trace_events.EventFormat;
const EventRegistration = trace_events.EventRegistration;
const EventSource = trace_events.EventSource;
const Workqueue = trace_events.Workqueue;
const changeEventSource = trace_events.changeEventSource;
const closeEventDescriptor = trace_events.closeEventDescriptor;
const drainWorkloop = trace_events.drainWorkloop;
const finishEvents = trace_events.finishEvents;
const finishPoll = trace_events.finishPoll;
const finishSelect = trace_events.finishSelect;
const finishWorkqueueChange = trace_events.finishWorkqueueChange;
const jobSnapshotRoots = trace_events.jobSnapshotRoots;
const preparePoll = trace_events.preparePoll;
const prepareSelect = trace_events.prepareSelect;
const publishProcessEvent = trace_events.publishProcessEvent;
const resolveGuestPid = trace_events.resolveGuestPid;
const resumeWorkqueueWorker = trace_events.resumeWorkqueueWorker;
const select_timeout_offset = trace_events.select_timeout_offset;
const serviceWorkqueueSources = trace_events.serviceWorkqueueSources;
const triggerEventSource = trace_events.triggerEventSource;
const writeEvent = trace_events.writeEvent;
const DrmPrimeHandle = trace_gpu.DrmPrimeHandle;
const guestRenderDevices = trace_gpu.guestRenderDevices;
const nvidiaDescriptor = trace_gpu.nvidiaDescriptor;
const nvidiaIoctl = trace_gpu.nvidiaIoctl;
const renderDescriptor = trace_gpu.renderDescriptor;
const readGuest = trace_guest_memory.readGuest;
const writeGuest = trace_guest_memory.writeGuest;
const BootstrapRegistry = trace_mach.BootstrapRegistry;
const KeychainJob = trace_mach.KeychainJob;
const MachBackingMap = trace_mach.MachBackingMap;
const MachMapping = trace_mach.MachMapping;
const MachMemoryEntry = trace_mach.MachMemoryEntry;
const MachReceive = trace_mach.MachReceive;
const MachSendWait = trace_mach.MachSendWait;
const MappedMemory = trace_mach.MappedMemory;
const ParkedMemoryStop = trace_mach.ParkedMemoryStop;
const RegisteredPort = trace_mach.RegisteredPort;
const allocateLocalPort = trace_mach.allocateLocalPort;
const builtinSendModRefs = trace_mach.builtinSendModRefs;
const builtinSendRefs = trace_mach.builtinSendRefs;
const copyMachMemoryRight = trace_mach.copyMachMemoryRight;
const defer_mach_mapping = trace_mach.defer_mach_mapping;
const deinitLocalPorts = trace_mach.deinitLocalPorts;
const deinitMachMemory = trace_mach.deinitMachMemory;
const deliverPortNotifications = trace_mach.deliverPortNotifications;
const dropMachMemoryRight = trace_mach.dropMachMemoryRight;
const guestMachMessage = trace_mach.guestMachMessage;
const guestMachPortAttributes = trace_mach.guestMachPortAttributes;
const localMachPort = trace_mach.localMachPort;
const machReceiveMappingArguments = trace_mach.machReceiveMappingArguments;
const machWaitArguments = trace_mach.machWaitArguments;
const readyMemoryStop = trace_mach.readyMemoryStop;
const receiveLocalMachMessage = trace_mach.receiveLocalMachMessage;
const receiveLocalMachMessageWithMapping = trace_mach.receiveLocalMachMessageWithMapping;
const removeBootstrapServices = trace_mach.removeBootstrapServices;
const removeLocalPort = trace_mach.removeLocalPort;
const removePortMemberships = trace_mach.removePortMemberships;
const sameEndpoint = trace_mach.sameEndpoint;
const taskHasMachMapping = trace_mach.taskHasMachMapping;
const wakeMachReceivers = trace_mach.wakeMachReceivers;
const DarwinFlock = trace_paths.DarwinFlock;
const WorkingDirectory = trace_paths.WorkingDirectory;
const anchorGuestPath = trace_paths.anchorGuestPath;
const changeGuestDirectory = trace_paths.changeGuestDirectory;
const changeGuestOwner = trace_paths.changeGuestOwner;
const darwinFileFlags = trace_paths.darwinFileFlags;
const descriptorAllows = trace_paths.descriptorAllows;
const directoryError = trace_paths.directoryError;
const duplicateThreadDescriptor = trace_paths.duplicateThreadDescriptor;
const finishFileLock = trace_paths.finishFileLock;
const guestAccess = trace_paths.guestAccess;
const guestChmod = trace_paths.guestChmod;
const guestChown = trace_paths.guestChown;
const guestDescriptorFlags = trace_paths.guestDescriptorFlags;
const guestDescriptorInfo = trace_paths.guestDescriptorInfo;
const guestDevicePath = trace_paths.guestDevicePath;
const guestDeviceType = trace_paths.guestDeviceType;
const guestDirectoryPath = trace_paths.guestDirectoryPath;
const guestExtendedAttributes = trace_paths.guestExtendedAttributes;
const guestFchmod = trace_paths.guestFchmod;
const guestFstatfs = trace_paths.guestFstatfs;
const guestFtruncate = trace_paths.guestFtruncate;
const guestGetattrlist = trace_paths.guestGetattrlist;
const guestLink = trace_paths.guestLink;
const guestMounts = trace_paths.guestMounts;
const guestOpenFlags = trace_paths.guestOpenFlags;
const guestPathBase = trace_paths.guestPathBase;
const guestPathconf = trace_paths.guestPathconf;
const guestReadlink = trace_paths.guestReadlink;
const guestRestrictedDirents = trace_paths.guestRestrictedDirents;
const guestSetTimes = trace_paths.guestSetTimes;
const guestStat = trace_paths.guestStat;
const guestStatfs = trace_paths.guestStatfs;
const guestTermios = trace_paths.guestTermios;
const guestTruncate = trace_paths.guestTruncate;
const guestUtimes = trace_paths.guestUtimes;
const isGuestDevDirectory = trace_paths.isGuestDevDirectory;
const mutateGuestPath = trace_paths.mutateGuestPath;
const mutateGuestPathAt = trace_paths.mutateGuestPathAt;
const prepareSharedMemory = trace_paths.prepareSharedMemory;
const readGuestDescriptorStat = trace_paths.readGuestDescriptorStat;
const readGuestPath = trace_paths.readGuestPath;
const resolveGuestPath = trace_paths.resolveGuestPath;
const writeDirents = trace_paths.writeDirents;
const DarwinFaultInfo = trace_processes.DarwinFaultInfo;
const DesktopJob = trace_processes.DesktopJob;
const GuestSandbox = trace_processes.GuestSandbox;
const GuestService = trace_processes.GuestService;
const GuestSignal = trace_processes.GuestSignal;
const GuestSignalAction = trace_processes.GuestSignalAction;
const GuestSignalFrame = trace_processes.GuestSignalFrame;
const GuestSignalStack = trace_processes.GuestSignalStack;
const SpawnPlan = trace_processes.SpawnPlan;
const checkGuestSandbox = trace_processes.checkGuestSandbox;
const completeSpawn = trace_processes.completeSpawn;
const darwinSignalMask = trace_processes.darwinSignalMask;
const darwinWaitSignal = trace_processes.darwinWaitSignal;
const darwinWaitStatus = trace_processes.darwinWaitStatus;
const dispatchJob = trace_processes.dispatchJob;
const finishResourceUsage = trace_processes.finishResourceUsage;
const finishWaitStatus = trace_processes.finishWaitStatus;
const guestGetLogin = trace_processes.guestGetLogin;
const guestKillGroup = trace_processes.guestKillGroup;
const guestKillProcess = trace_processes.guestKillProcess;
const guestProcInfo = trace_processes.guestProcInfo;
const guestProcessList = trace_processes.guestProcessList;
const guestResourceLimit = trace_processes.guestResourceLimit;
const guestSignalAction = trace_processes.guestSignalAction;
const guestSignalMask = trace_processes.guestSignalMask;
const guestThreadId = trace_processes.guestThreadId;
const hostSignal = trace_processes.hostSignal;
const hostSignalMask = trace_processes.hostSignalMask;
const installGuestSandbox = trace_processes.installGuestSandbox;
const instructionPointer = trace_processes.instructionPointer;
const isJobStop = trace_processes.isJobStop;
const needsOnlyMetadataChecks = trace_processes.needsOnlyMetadataChecks;
const prepareSignalHandler = trace_processes.prepareSignalHandler;
const returnsFromSignalHandler = trace_processes.returnsFromSignalHandler;
const sandboxAllowsSignal = trace_processes.sandboxAllowsSignal;
const serviceForTask = trace_processes.serviceForTask;
const setDarwinEntry = trace_processes.setDarwinEntry;
const setStackPointer = trace_processes.setStackPointer;
const spawnResult = trace_processes.spawnResult;
const stackPointer = trace_processes.stackPointer;
const startGuestService = trace_processes.startGuestService;
const validateSpawn = trace_processes.validateSpawn;
const waitSignalMask = trace_processes.waitSignalMask;
const writeExecArguments = trace_processes.writeExecArguments;
const DarwinSocketMessage = trace_sockets.DarwinSocketMessage;
const InetDatagram = trace_sockets.InetDatagram;
const LinuxPeerCredentials = trace_sockets.LinuxPeerCredentials;
const SocketLinger = trace_sockets.SocketLinger;
const SocketSignalOptions = trace_sockets.SocketSignalOptions;
const UnixBinding = trace_sockets.UnixBinding;
const bindPinnedUnixSocket = trace_sockets.bindPinnedUnixSocket;
const connectPinnedUnixSocket = trace_sockets.connectPinnedUnixSocket;
const darwin_af_inet6 = trace_sockets.darwin_af_inet6;
const filteredInetSocket = trace_sockets.filteredInetSocket;
const finishPeerCredentials = trace_sockets.finishPeerCredentials;
const finishSocketAddress = trace_sockets.finishSocketAddress;
const finishSocketMessage = trace_sockets.finishSocketMessage;
const prepareSocketAddress = trace_sockets.prepareSocketAddress;
const prepareSocketAddressOutput = trace_sockets.prepareSocketAddressOutput;
const prepareSocketControl = trace_sockets.prepareSocketControl;
const sendAuthorizedUnixMessage = trace_sockets.sendAuthorizedUnixMessage;
const socketAddressWritable = trace_sockets.socketAddressWritable;
const socketFlags = trace_sockets.socketFlags;
const socketInode = trace_sockets.socketInode;
const socketNoSigpipe = trace_sockets.socketNoSigpipe;
const socketSigpipeOption = trace_sockets.socketSigpipeOption;
const socket_address_length_offset = trace_sockets.socket_address_length_offset;
const socket_control_offset = trace_sockets.socket_control_offset;
const socket_message_address_offset = trace_sockets.socket_message_address_offset;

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

pub fn installArmArgumentFilter() bool {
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

pub fn machNumber(comptime ordinal: usize) usize {
    return if (arm) 0 -% ordinal else 0x01000000 | ordinal;
}

pub fn bsdNumber(comptime ordinal: usize) usize {
    return if (arm) ordinal else 0x02000000 | ordinal;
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

pub const DarwinTimeval = extern struct {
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

pub const TraceState = struct {
    named_semaphore_handles: std.ArrayList(?u32) = .empty,
    executable_identity: ?[32]u8 = null,
    parked_memory_stop: ?ParkedMemoryStop = null,
    return_semaphore_set: ?usize = null,
    guest_sandbox: ?GuestSandbox = null,
    thread_group: ?linux.pid_t = null,
    scratch_slot: usize = 0,
    new_thread: ?PthreadStart = null,
    // The guest buffer for the thread_create_running reply, and the new thread's port.
    mach_thread_reply: ?struct { address: usize, receive_size: u32, port: u32 = 0 } = null,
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
            if (state.guest_pages) |*pages| pages.deinit(allocator);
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
            if (state.guest_pages) |*pages| pages.deinit(allocator);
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
                if (state.guest_pages) |*pages| pages.deinit(allocator);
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
            if (arm and stop_signal == @backingInt(linux.SIG.ILL) and status >> 16 == 0 and !loader.hostHasPointerAuthentication()) {
                const emulated = emulatePointerAuthentication(stopped_pid) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                if (emulated) {
                    request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                    continue;
                }
            }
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
                if (state.terminating_thread and state.page_run == null) {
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
                if (state.page_run != null) {
                    const call = info.data[0];
                    if (call != @backingInt(linux.SYS.mmap) and call != @backingInt(linux.SYS.mprotect) and call != @backingInt(linux.SYS.munmap))
                        return error.UnexpectedSyscallStop;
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
                // XNU reads the arm64 trap number as a 32-bit int. libSystem uses w16 and
                // raw callers may use x16, so both forms must give the same number.
                const number: usize = if (arm) @bitCast(@as(isize, @as(i32, @bitCast(@as(u32, @truncate(regs.x[16])))))) else regs.orig_rax;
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
                    bsdNumber(286) => state.emulated_result = syscallError(.SRCH), // gettid: no thread has an assumed identity.
                    bsdNumber(331) => state.emulated_result = 0, // __disable_threadsignal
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
                    bsdNumber(2), bsdNumber(66) => {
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
                            var call: trace_pages.Call = .{ .number = .exit, .args = .{ 0, 0, 0, 0, 0, 0 } };
                            if (unmap_stack) call = .{ .number = .munmap, .args = .{ args[0], args[1], 0, 0, 0, 0 } };
                            // A stack that is not whole host pages is unmapped one guest page plan at a time.
                            if (unmap_stack) if (trace_pages.planRange(stopped_pid, &task_state.guest_pages, args[0], args[1], null)) |planned| switch (planned) {
                                .failed => call = .{ .number = .exit, .args = .{ 0, 0, 0, 0, 0, 0 } },
                                .run => |planned_run| {
                                    var page_run = planned_run;
                                    if (page_run.next(stopped_pid) catch null) |next| {
                                        call = next;
                                        state.page_run = page_run;
                                    } else {
                                        try task_state.guest_pages.?.commit(allocator, &page_run.plan);
                                        call = .{ .number = .exit, .args = .{ 0, 0, 0, 0, 0, 0 } };
                                    }
                                },
                            };
                            setArguments(&regs, call.args);
                            state.restore_args = args;
                            host_number = @intCast(@backingInt(call.number));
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
                            if (guestMappingPlan(stopped_pid, task_state, args, host_flags)) |planned| {
                                switch (planned) {
                                    .failed => |code| state.emulated_result = syscallError(code),
                                    .run => |planned_run| {
                                        var page_run = planned_run;
                                        if (page_run.next(stopped_pid) catch null) |call| {
                                            setArguments(&regs, call.args);
                                            host_number = @intCast(@backingInt(call.number));
                                            state.restore_args = args;
                                            state.page_run = page_run;
                                        } else {
                                            try task_state.guest_pages.?.commit(allocator, &page_run.plan);
                                            state.emulated_result = @intCast(page_run.value);
                                        }
                                        if (host_flags.FIXED)
                                            state.removed_mapping = .{ .start = args[0], .end = MachMapping.endOf(args[0], args[1]), .mmap = true };
                                        state.translate_mapping = arm and args[2] & 4 != 0 and !host_flags.ANONYMOUS and host_flags.TYPE == .PRIVATE;
                                    },
                                }
                            } else if (arm and !host_flags.FIXED) {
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
                            if (state.emulated_result == null and state.page_run == null) {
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
                    const timebase = commpage.machTimebase();
                    state.emulated_result = if (writeGuest(stopped_pid, args[0], std.mem.asBytes(&timebase))) 0 else 1;
                }
                if (number == machNumber(90)) {
                    const wake = commpage.machToMonotonic(args[0]);
                    const deadline: linux.kernel_timespec = .{
                        .sec = @intCast(wake / std.time.ns_per_s),
                        .nsec = @intCast(wake % std.time.ns_per_s),
                    };
                    if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&deadline))) return error.GuestScratchUnavailable;
                    setArguments(&regs, .{ @backingInt(linux.clockid_t.MONOTONIC), 1, scratch_address, 0, 0, 0 }); // TIMER_ABSTIME
                    state.restore_args = args;
                    state.mach_deadline_wait = true;
                    host_number = @backingInt(linux.SYS.clock_nanosleep);
                }
                if (arm and (number == machNumber(3) or number == machNumber(4))) {
                    // The same count the commpage gives. Continuous time equals absolute time.
                    state.emulated_result = @bitCast(commpage.machNow());
                }
                if (number == machNumber(47) or number == machNumber(31)) {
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
                    if (state.memory_call != null or state.framebuffer_unmap_message != null or state.timer_wait != null or state.mach_send_wait != null or state.mach_receive_mapping != null or state.removed_mapping != null or
                        state.mach_thread_reply != null or state.terminating_thread)
                    {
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
                        const guest_start = std.mem.alignBackward(usize, args[1], GuestPages.darwin_page);
                        const guest_end = std.mem.alignForward(usize, end, GuestPages.darwin_page);
                        const planned = trace_pages.planRange(stopped_pid, &task_state.guest_pages, guest_start, guest_end - guest_start, if (protect) args[4] else null);
                        if (planned) |plan| switch (plan) {
                            .failed => state.emulated_result = if (protect) 2 else 1, // KERN_PROTECTION_FAILURE, KERN_INVALID_ADDRESS
                            .run => |planned_run| {
                                var page_run = planned_run;
                                if (page_run.next(stopped_pid) catch null) |call| {
                                    setArguments(&regs, call.args);
                                    host_number = @intCast(@backingInt(call.number));
                                    state.restore_args = args;
                                    state.vm_status = true;
                                    state.page_run = page_run;
                                } else {
                                    try task_state.guest_pages.?.commit(allocator, &page_run.plan);
                                    state.emulated_result = 0;
                                }
                            },
                        } else {
                            setArguments(&regs, .{ start, end - start, args[4], 0, 0, 0 });
                            state.restore_args = args;
                            state.vm_status = true;
                            host_number = if (protect) @backingInt(linux.SYS.mprotect) else @backingInt(linux.SYS.munmap);
                        }
                        if (!protect) state.removed_mapping = .{ .start = guest_start, .end = MachMapping.endOf(guest_start, guest_end - guest_start) };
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
                        } else if (pageAllocation(stopped_pid, &task_state.guest_pages, anywhere, original, args[2], mask, protection, overwrite)) |planned| switch (planned) {
                            .failed => state.emulated_result = 3, // KERN_NO_SPACE
                            .run => |planned_run| {
                                var page_run = planned_run;
                                if (page_run.next(stopped_pid)) |maybe_call| {
                                    if (maybe_call) |call| {
                                        setArguments(&regs, call.args);
                                        host_number = @intCast(@backingInt(call.number));
                                        state.vm_allocate = args;
                                        state.page_run = page_run;
                                        if (overwrite)
                                            state.removed_mapping = .{ .start = page_run.value, .end = MachMapping.endOf(page_run.value, args[2]), .mmap = true };
                                    } else {
                                        try task_state.guest_pages.?.commit(allocator, &page_run.plan);
                                        state.emulated_result = if (writeGuest(stopped_pid, args[1], std.mem.asBytes(&page_run.value))) 0 else 1;
                                    }
                                } else |_| state.emulated_result = 3;
                            },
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
                // Linux may leave the first argument in x0 for a skipped syscall,
                // so a call without a handler must get the XNU result for an empty slot.
                if (host_number == -1 and state.emulated_result == null and state.page_run == null) {
                    kernel_log.print("brackish: unsupported guest syscall 0x{x} in pid {d}\n", .{ number, stopped_pid });
                    state.emulated_result = if (isMachTrap(number)) 4 else syscallError(.NOSYS); // KERN_INVALID_ARGUMENT
                }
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
                    // Finish unmapping the thread stack on guest pages, then exit. The syscall
                    // wrapper is still mapped after discarding the stack.
                    var call: trace_pages.Call = .{ .number = .exit, .args = .{ 0, 0, 0, 0, 0, 0 } };
                    if (state.page_run) |*page_run| {
                        if (page_run.next(stopped_pid) catch null) |next| {
                            call = next;
                        } else {
                            try task_state.guest_pages.?.commit(allocator, &page_run.plan);
                            state.page_run = null;
                        }
                    }
                    rewindForHostCall(&regs, call.number, call.args);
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
                if (state.mach_thread_reply) |pending| {
                    // thread_create_running: the clone result becomes a MIG reply.
                    var reply: [96]u8 = undefined;
                    const message = if (result >= 0 and pending.port != 0)
                        mach.portReply(3412, pending.port, &reply)
                    else
                        mach.vmReply(3412, null, null, 6, &reply); // KERN_RESOURCE_SHORTAGE
                    result = if (message.len > pending.receive_size)
                        mach.receive_too_large
                    else if (writeGuest(stopped_pid, pending.address, message)) 0 else mach.invalid_data;
                    state.mach_thread_reply = null;
                    state.new_thread = null;
                } else if (state.new_thread) |launch| {
                    if (result >= 0) result = if (launch.worker_flags == null) @bitCast(launch.args[3]) else 0;
                    state.new_thread = null;
                }
                if (state.page_run) |*page_run| page: {
                    if (linux.errno(@as(usize, @bitCast(result))) != .SUCCESS) {
                        state.page_run = null;
                        break :page;
                    }
                    const call = page_run.next(stopped_pid) catch {
                        state.page_run = null;
                        result = syscallError(.FAULT);
                        break :page;
                    };
                    if (call) |host_call| {
                        rewindForHostCall(&regs, host_call.number, host_call.args);
                        writeRegisters(stopped_pid, &regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                        request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                        continue;
                    }
                    try task_state.guest_pages.?.commit(allocator, &page_run.plan);
                    result = @intCast(page_run.value);
                    state.page_run = null;
                }
                if (state.removed_mapping) |range| {
                    if (result == 0 or (range.mmap and result >= 0))
                        try MachMapping.remove(&task_state.mach_mappings, range.start, range.end);
                }
                if (state.backing_map) |*mapping| {
                    const call = state.memory_call;
                    if (mapping.advance(stopped_pid, state.thread_group orelse stopped_pid, scratch_address, if (call) |value| value.size else 0, if (call) |value| value.protection else 0, result, &regs, .{ .table = &task_state.guest_pages, .run = &state.page_run, .allocator = allocator })) {
                        writeRegisters(stopped_pid, &regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                        request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                        continue;
                    }
                    result = mapping.mapping;
                    if (state.memory_call) |*value| value.planned = mapping.planned;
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
                            const unmap: GuestPages.Range = if (call.planned) .{ .start = advice.address, .end = advice.address + advice.size } else advice.host;
                            rewindForHostCall(&regs, .munmap, .{ unmap.start, unmap.len(), 0, 0, 0, 0 });
                            writeRegisters(stopped_pid, &regs) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                            request(ptrace.SYSCALL, stopped_pid, 0, 0) catch |err| if (err == error.TraceeUnavailable) continue :trace_events else return err;
                            continue;
                        }
                        if (result == 0 and advice.stage == .inheritance and call.protection != 3 and !call.planned) {
                            advice.stage = .protection;
                            rewindForHostCall(&regs, .mprotect, .{ advice.host.start, advice.host.len(), call.protection, 0, 0, 0 });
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
                            const host_page = std.heap.pageSize();
                            const host: GuestPages.Range = .{ .start = std.mem.alignBackward(usize, address, host_page), .end = std.mem.alignForward(usize, address + size, host_page) };
                            state.memory_advice = .{ .address = address, .size = size, .host = host, .syscall_register = if (arm) regs.x[8] else 0 };
                            const advice: usize = if (call.inherit_on_fork) linux.MADV.DOFORK else linux.MADV.DONTFORK;
                            rewindForHostCall(&regs, .madvise, .{ host.start, host.len(), advice, 0, 0, 0 });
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
                        @bitCast(commpage.nanosecondsToMach(@intCast(usage.sec *| std.time.ns_per_s +| usage.nsec)))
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

fn guestMappingPlan(pid: linux.pid_t, task: *TraceState, args: [6]usize, flags: linux.MAP) ?trace_pages.Planned {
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
    try request(ptrace.SYSCALL, pid, 0, 0);
}

fn pageAllocation(pid: linux.pid_t, table: *?GuestPages, anywhere: bool, original: usize, size: usize, mask: usize, protection: usize, overwrite: bool) ?trace_pages.Planned {
    if (anywhere or !GuestPages.emulated()) return null;
    const start = std.mem.alignBackward(usize, original, GuestPages.darwin_page);
    const limit = std.math.maxInt(usize) - GuestPages.darwin_page + 1;
    if (start == 0 or start & mask != 0 or original + size > limit) return .{ .failed = .INVAL };
    const end = std.mem.alignForward(usize, original + size, GuestPages.darwin_page);
    return trace_pages.planAllocation(pid, table, start, end - start, protection, overwrite);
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
            const replacement = loader.translatedArmInstruction(std.mem.readInt(u32, code[i..][0..4], .little)) orelse continue;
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

/// The x86_64 guest runs with rdtsc disabled. Complete a faulting rdtsc or
/// rdtscp with a counter that the commpage converts to CLOCK_MONOTONIC.
fn emulatePointerAuthentication(pid: linux.pid_t) !bool {
    var info: linux.siginfo_t = undefined;
    try request(ptrace.GETSIGINFO, pid, 0, @intFromPtr(&info));
    if (info.code <= 0) return false; // Sent by a process, not raised by an instruction.
    var regs: Registers = undefined;
    try readRegisters(pid, &regs);
    var instruction: u32 = undefined;
    if (!readGuest(pid, regs.pc, std.mem.asBytes(&instruction))) return false;
    const emulation = loader.emulatedPointerAuthentication(instruction) orelse return false;
    const next = regs.pc + 4;
    switch (emulation) {
        .next => regs.pc = next,
        .zero => |target| {
            if (target != 31) regs.x[target] = 0;
            regs.pc = next;
        },
        .branch => |branch| {
            const target = if (branch.target == 31) 0 else regs.x[branch.target];
            if (branch.link) regs.x[30] = next;
            regs.pc = target;
        },
        .load => |load| {
            const base = if (load.base == 31) regs.sp else regs.x[load.base];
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
    try writeRegisters(pid, &regs);
    return true;
}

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

fn guestMachTimer(pid: linux.pid_t, number: usize, args: [6]usize, task: *TraceState) isize {
    const name: u32 = @truncate(args[0]);
    const port = task.local_ports.getPtr(name) orelse return 15; // KERN_INVALID_NAME
    if (!port.timer) return 17; // KERN_INVALID_RIGHT
    updateMachTimer(port, monotonicTicks());
    if (number == machNumber(92)) {
        removePortMemberships(task, name);
        removeLocalPort(task, name);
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
