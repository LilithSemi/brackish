//! Handle Darwin file, path and descriptor syscalls at syscall entry.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const ptrace = linux.PTRACE;
const arm = builtin.cpu.arch == .aarch64;
const code_signature = @import("../CodeSignature.zig");
const descriptor_notification = @import("../descriptor_notification.zig");
const filesystem = @import("../filesystem.zig");
const guest_process = @import("../process.zig");
const library_overlay = @import("../library_overlay.zig");
const memory_backing = @import("../MachMemoryBacking.zig");
const syscall_gate = @import("../syscall_gate.zig");
const routes = @import("../routes.zig");
const sandbox_profile = @import("../sandbox_profile.zig");
const trace = @import("../trace.zig");
const trace_events = @import("events.zig");
const trace_gpu = @import("gpu.zig");
const trace_guest_memory = @import("guest_memory.zig");
const trace_mach = @import("mach.zig");
const trace_paths = @import("paths.zig");
const trace_processes = @import("processes.zig");
const trace_sockets = @import("sockets.zig");

const closeEventDescriptor = trace_events.closeEventDescriptor;
const DrmPrimeHandle = trace_gpu.DrmPrimeHandle;
const nvidiaDescriptor = trace_gpu.nvidiaDescriptor;
const nvidiaIoctl = trace_gpu.nvidiaIoctl;
const renderDescriptor = trace_gpu.renderDescriptor;
const syncFileDescriptor = trace_gpu.syncFileDescriptor;
const syncFileIoctl = trace_gpu.syncFileIoctl;
const readGuest = trace_guest_memory.readGuest;
const writeGuest = trace_guest_memory.writeGuest;
const copyMachMemoryRight = trace_mach.copyMachMemoryRight;
const dropMachMemoryRight = trace_mach.dropMachMemoryRight;
const DarwinFlock = trace_paths.DarwinFlock;
const WorkingDirectory = trace_paths.WorkingDirectory;
const anchorGuestPath = trace_paths.anchorGuestPath;
const changeGuestDirectory = trace_paths.changeGuestDirectory;
const changeGuestOwner = trace_paths.changeGuestOwner;
const descriptorAllows = trace_paths.descriptorAllows;
const directoryError = trace_paths.directoryError;
const duplicateThreadDescriptor = trace_paths.duplicateThreadDescriptor;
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
const guestGetattrlist = trace_paths.guestGetattrlist;
const guestGetattrlistbulk = trace_paths.guestGetattrlistbulk;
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
const mutateGuestPath = trace_paths.mutateGuestPath;
const mutateGuestPathAt = trace_paths.mutateGuestPathAt;
const readGuestDescriptorStat = trace_paths.readGuestDescriptorStat;
const readGuestPath = trace_paths.readGuestPath;
const GuestSignal = trace_processes.GuestSignal;
const socketInode = trace_sockets.socketInode;
const socketNoSigpipe = trace_sockets.socketNoSigpipe;
const SyscallContext = trace.SyscallContext;
const SyscallEntry = trace.SyscallEntry;
const SyscallOutcome = trace.SyscallOutcome;
const bsdNumber = trace.bsdNumber;
const request = trace.request;
const setArguments = trace.setArguments;
const syscallError = trace.syscallError;

/// Return null when no arm handles the syscall number.
pub fn dispatch(ctx: *const SyscallContext, syscall_entry: *const SyscallEntry) !?SyscallOutcome {
    const state = ctx.state;
    const task_state = ctx.task_state;
    const stopped_pid = ctx.stopped_pid;
    const regs = ctx.regs;
    const allocator = ctx.allocator;
    const kernel_log = ctx.kernel_log;
    const root_fd = ctx.root_fd;
    const socket_signal_options = ctx.socket_signal_options;
    const service = ctx.service;
    const descriptor_listener = ctx.descriptor_listener;
    const gpu_devices = ctx.gpu_devices;
    const scratch_address = ctx.scratch_address;
    const scratch_size = ctx.scratch_size;
    const open_descriptor = ctx.open_descriptor;
    const open_cloexec = ctx.open_cloexec;
    const open_cookie = ctx.open_cookie;
    const number = syscall_entry.number;
    const args = syscall_entry.args;
    const host_number = syscall_entry.host_number;
    const file_profile = syscall_entry.file_profile;
    const metadata_policy = syscall_entry.metadata_policy;
    const filesystem_policy = syscall_entry.filesystem_policy;
    switch (number) {
        bsdNumber(234)...bsdNumber(241) => state.emulated_result = guestExtendedAttributes(stopped_pid, root_fd, task_state.working_directory.path(), number, args, file_profile),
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
            setArguments(regs, .{ linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0, 0, 0, 0 });
            host_number.* = @backingInt(linux.SYS.socket);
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
                setArguments(regs, .{ args[0], args[1], origin, 0, 0, 0 });
                state.restore_args = args;
                host_number.* = @backingInt(linux.SYS.lseek);
            }
        },
        bsdNumber(4), bsdNumber(397) => {
            state.writing_kernel_log = (args[0] == 1 or args[0] == 2) and service != null;
            if (socketNoSigpipe(stopped_pid, root_fd, args[0], socket_signal_options)) {
                setArguments(regs, .{ args[0], args[1], args[2], linux.MSG.NOSIGNAL, 0, 0 });
                state.restore_args = args;
                host_number.* = @backingInt(linux.SYS.sendto);
            }
        },
        bsdNumber(121), bsdNumber(412) => {
            state.writing_kernel_log = (args[0] == 1 or args[0] == 2) and service != null;
            host_number.* = @backingInt(linux.SYS.writev);
            if (socketNoSigpipe(stopped_pid, root_fd, args[0], socket_signal_options)) {
                var header: [@sizeOf(linux.msghdr)]u8 = @splat(0);
                std.mem.writeInt(usize, header[@offsetOf(linux.msghdr, "iov")..][0..@sizeOf(usize)], args[1], .little);
                std.mem.writeInt(usize, header[@offsetOf(linux.msghdr, "iovlen")..][0..@sizeOf(usize)], args[2], .little);
                if (!writeGuest(stopped_pid, scratch_address, &header)) return error.GuestScratchUnavailable;
                setArguments(regs, .{ args[0], scratch_address, linux.MSG.NOSIGNAL, 0, 0, 0 });
                state.restore_args = args;
                host_number.* = @backingInt(linux.SYS.sendmsg);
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
                    request(ptrace.GETSIGMASK, stopped_pid, @sizeOf(linux.sigset_t), @intFromPtr(&mask)) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
                    const blocked: linux.sigset_t = @splat(std.math.maxInt(@typeInfo(linux.sigset_t).array.child));
                    request(ptrace.SETSIGMASK, stopped_pid, @sizeOf(linux.sigset_t), @intFromPtr(&blocked)) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
                    state.positioned_write = .{ .args = host_args, .mask = mask, .syscall_register = if (arm) regs.x[8] else 0 };
                    host_args = .{ @as(u32, @bitCast(@as(i32, linux.AT.FDCWD))), path_address, @as(u32, @bitCast(flags)), 0, 0, 0 };
                }
            }
            setArguments(regs, host_args);
            state.restore_args = args;
            host_number.* = if (reading) @backingInt(linux.SYS.preadv) else if (state.positioned_write != null) @backingInt(linux.SYS.openat) else @backingInt(linux.SYS.pwritev);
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
                host_number.* = @backingInt(linux.SYS.fchown);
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
                host_number.* = @backingInt(linux.SYS.fchmod);
            }
        },
        // No file system here keeps BSD file flags, so the flags are accepted and dropped.
        bsdNumber(34), bsdNumber(35) => state.emulated_result = 0,
        bsdNumber(242), bsdNumber(245) => state.emulated_result = syscallError(.NOTTY),
        bsdNumber(341), bsdNumber(342), bsdNumber(343) => {
            const plain = switch (number) {
                bsdNumber(341) => bsdNumber(338),
                bsdNumber(342) => bsdNumber(340),
                else => bsdNumber(339),
            };
            const result = guestStat(stopped_pid, root_fd, task_state.working_directory.path(), plain, args[0], args[1], metadata_policy, kernel_log);
            // No file carries an ACL, so the security size is zero.
            const empty: u64 = 0;
            state.emulated_result = if (result == 0 and args[3] != 0 and !writeGuest(stopped_pid, args[3], std.mem.asBytes(&empty)))
                syscallError(.FAULT)
            else
                result;
        },
        // No volume here supports copy-on-write clones, and callers copy the bytes instead.
        bsdNumber(462), bsdNumber(517) => {
            state.darwin_errno_override = 45; // ENOTSUP
            state.emulated_result = syscallError(.OPNOTSUPP);
        },
        // fsgetpath and map_with_linking_np have no host equivalent.
        bsdNumber(427), bsdNumber(550) => {
            state.darwin_errno_override = 45; // ENOTSUP
            state.emulated_result = syscallError(.OPNOTSUPP);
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
            setArguments(regs, .{ @intCast(fd), linux.F.SETFD, close_on_exec, 0, 0, 0 });
            state.restore_args = args;
            host_number.* = @backingInt(linux.SYS.fcntl);
        },
        bsdNumber(443) => state.emulated_result = syscallError(.NOSYS),
        // sendfile only sends to sockets. A regular file fails like on XNU, so libuv copies the bytes itself.
        bsdNumber(337) => {
            var inode: u64 = undefined;
            const checked = socketInode(stopped_pid, root_fd, @bitCast(@as(u32, @truncate(args[1]))), &inode);
            state.emulated_result = if (checked != 0) checked else syscallError(.NOSYS);
        },
        bsdNumber(131) => {
            const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
            if (fd < 0 or fd == root_fd) {
                state.emulated_result = syscallError(.BADF);
            } else {
                // Darwin and Linux use the same LOCK_SH/EX/NB/UN bits.
                host_number.* = @backingInt(linux.SYS.flock);
            }
        },
        bsdNumber(200) => state.emulated_result = guestTruncate(stopped_pid, root_fd, task_state.working_directory.path(), args[0], args[1], filesystem_policy),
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
            } else {
                const host_call: linux.SYS = switch (number) {
                    bsdNumber(187) => .fdatasync,
                    // Darwin honors an already-open writable descriptor here,
                    // including one passed into a sandbox.
                    bsdNumber(201) => .ftruncate,
                    else => .fsync,
                };
                host_number.* = @intCast(@backingInt(host_call));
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
                setArguments(regs, .{ args[0], if (flags) 0x8913 else 0x8921, scratch_address, 0, 0, 0 });
                state.restore_args = args;
                state.return_interface_info = if (flags) .flags else .mtu;
                host_number.* = @backingInt(linux.SYS.ioctl);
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
                setArguments(regs, .{ args[0], command, args[2], 0, 0, 0 });
                state.restore_args = args;
                host_number.* = @backingInt(linux.SYS.ioctl);
            },
            0xc0303e03,
            0xc0383e04,
            0x40103e05,
            0x80103e05,
            => sync_file: {
                const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
                if (!syncFileDescriptor(stopped_pid, fd)) {
                    state.emulated_result = syscallError(.NOTTY);
                    break :sync_file;
                }
                const command = syncFileIoctl(args[1]) orelse unreachable;
                setArguments(regs, .{ args[0], command, args[2], 0, 0, 0 });
                state.restore_args = args;
                host_number.* = @backingInt(linux.SYS.ioctl);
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
                setArguments(regs, .{ args[0], args[1], scratch_address, 0, 0, 0 });
                state.restore_args = args;
                state.return_drm_prime = true;
                host_number.* = @backingInt(linux.SYS.ioctl);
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
                    setArguments(regs, .{ args[0], args[1] ^ 0xc0000000, args[2], 0, 0, 0 });
                    state.restore_args = args;
                }
                host_number.* = @backingInt(linux.SYS.ioctl);
            },
            0x4004667a => { // FIODTYPE
                const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
                state.emulated_result = guestDeviceType(stopped_pid, state.thread_group orelse stopped_pid, root_fd, fd, args[2]);
            },
            0x40487413, 0x80487414, 0x80487415, 0x80487416 => state.emulated_result = guestTermios(stopped_pid, state.thread_group orelse stopped_pid, root_fd, args[0], args[1], args[2]),
            0x80047410 => { // TIOCFLUSH
                if (args[0] == @as(usize, @intCast(root_fd))) {
                    state.emulated_result = syscallError(.BADF);
                } else {
                    var flags: u32 = undefined;
                    if (!readGuest(stopped_pid, args[2], std.mem.asBytes(&flags))) {
                        state.emulated_result = syscallError(.FAULT);
                    } else if (flags != 0 and flags & 3 == 0) {
                        state.emulated_result = 0;
                    } else {
                        const selector: usize = switch (flags & 3) {
                            1 => 0, // FREAD -> TCIFLUSH
                            2 => 1, // FWRITE -> TCOFLUSH
                            else => 2, // Both directions, including Darwin's zero mask.
                        };
                        setArguments(regs, .{ args[0], 0x540b, selector, 0, 0, 0 }); // TCFLSH
                        state.restore_args = args;
                        host_number.* = @backingInt(linux.SYS.ioctl);
                    }
                }
            },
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
                    setArguments(regs, .{ args[0], command, if (controlling) 0 else scratch_address, 0, 0, 0 });
                    state.return_pty_name = args[1] == 0x40807453;
                    state.restore_args = args;
                    host_number.* = @backingInt(linux.SYS.ioctl);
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
                        request(ptrace.GETSIGMASK, stopped_pid, @sizeOf(linux.sigset_t), @intFromPtr(&original)) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
                        var blocked = original;
                        linux.sigaddset(&blocked, .TTOU);
                        request(ptrace.SETSIGMASK, stopped_pid, @sizeOf(linux.sigset_t), @intFromPtr(&blocked)) catch |err| if (err == error.TraceeUnavailable) return .next_event else return err;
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
                    setArguments(regs, host_args);
                    state.restore_args = args;
                    host_number.* = @backingInt(linux.SYS.ioctl);
                }
            },
            else => {
                const fd: linux.fd_t = @bitCast(@as(u32, @truncate(args[0])));
                if (nvidiaIoctl(args[1]) and nvidiaDescriptor(stopped_pid, root_fd, fd))
                    host_number.* = @backingInt(linux.SYS.ioctl)
                else
                    state.emulated_result = syscallError(.NOTTY);
            },
        },
        bsdNumber(221), bsdNumber(229), bsdNumber(524) => state.emulated_result = guestSetTimes(stopped_pid, root_fd, task_state.working_directory.path(), number, args, filesystem_policy),
        bsdNumber(138), bsdNumber(139) => state.emulated_result = guestUtimes(stopped_pid, root_fd, task_state.working_directory.path(), number == bsdNumber(139), args[0], args[1], filesystem_policy),
        bsdNumber(345) => state.emulated_result = guestStatfs(stopped_pid, root_fd, task_state.working_directory.path(), args[0], args[1]),
        bsdNumber(346) => state.emulated_result = guestFstatfs(stopped_pid, root_fd, args[0], args[1]),
        bsdNumber(347), bsdNumber(426) => state.emulated_result = guestMounts(stopped_pid, root_fd, args[0], args[1]),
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
            state.emulated_result = guestStat(stopped_pid, root_fd, base, if (args[3] & 0x20 != 0) bsdNumber(340) else bsdNumber(338), args[1], args[2], metadata_policy, kernel_log);
        },
        bsdNumber(344) => dirents: {
            if (filesystem_policy) |profile| {
                const process = state.thread_group orelse stopped_pid;
                state.emulated_result = try guestRestrictedDirents(stopped_pid, process, root_fd, args, profile);
                break :dirents;
            }
            const count = @min(args[2] / 2, scratch_size);
            setArguments(regs, .{ args[0], scratch_address, count, 0, 0, 0 });
            state.restore_args = args;
            state.return_dirents = true;
            host_number.* = @backingInt(linux.SYS.getdents64);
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
                    host_number.* = @backingInt(linux.SYS.fcntl);
                },
                linux.F.GETFD, linux.F.SETFD => {
                    if (args[1] == linux.F.SETFD and args[2] & 1 == 0 and task_state.guarded_descriptors.contains(fd))
                        state.emulated_result = syscallError(.PERM)
                    else
                        host_number.* = @backingInt(linux.SYS.fcntl);
                },
                linux.F.GETFL => {
                    host_number.* = @backingInt(linux.SYS.fcntl);
                    state.return_file_flags = true;
                },
                linux.F.SETFL => {
                    const flags: linux.O = .{
                        .NONBLOCK = args[2] & 0x4 != 0,
                        .APPEND = args[2] & 0x8 != 0,
                        .ASYNC = args[2] & 0x40 != 0,
                    };
                    if (flags.APPEND) syscall_gate.markPlain(stopped_pid, @intCast(fd), false);
                    setArguments(regs, .{ args[0], linux.F.SETFL, @as(u32, @bitCast(flags)), 0, 0, 0 });
                    state.restore_args = args;
                    host_number.* = @backingInt(linux.SYS.fcntl);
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
                    setArguments(regs, .{ args[0], command, scratch_address, 0, 0, 0 });
                    state.restore_args = args;
                    state.return_file_lock = args[1] == 7;
                    host_number.* = @backingInt(linux.SYS.fcntl);
                },
                48 => { // F_NOCACHE.
                    // NOREUSE approximates Darwin's one-pass I/O without
                    // imposing the alignment requirements of Linux O_DIRECT.
                    const advice: usize = if (@as(u32, @truncate(args[2])) == 0) 0 else 5; // NORMAL or NOREUSE.
                    setArguments(regs, .{ args[0], 0, 0, advice, 0, 0 });
                    state.restore_args = args;
                    host_number.* = @backingInt(linux.SYS.fadvise64);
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
                0x5044 => { // F_PD_SAMEFILE: kcmp order of two descriptors.
                    const other: linux.fd_t = @bitCast(@as(u32, @truncate(args[2])));
                    if (other < 0 or other == root_fd) {
                        state.emulated_result = syscallError(.BADF);
                    } else {
                        const owner: usize = @intCast(stopped_pid);
                        const result = linux.syscall5(.kcmp, owner, owner, 0, @intCast(fd), @intCast(other));
                        state.emulated_result = @bitCast(result);
                    }
                },
                51, 85 => host_number.* = @backingInt(linux.SYS.fsync), // F_FULLFSYNC and F_BARRIERFSYNC.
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
                    const covered = code_signature.coveredLengthCached(host_fd, signature_args[0], signature_args[1], signature_args[2]) orelse {
                        state.emulated_result = syscallError(.PERM);
                        break :signature;
                    };
                    state.emulated_result = if (writeGuest(stopped_pid, args[2], std.mem.asBytes(&covered))) 0 else syscallError(.FAULT);
                },
                42 => preallocate: { // F_PREALLOCATE
                    const flags = guestDescriptorFlags(stopped_pid, fd) orelse {
                        state.emulated_result = syscallError(.BADF);
                        break :preallocate;
                    };
                    if (flags.PATH or flags.ACCMODE == .RDONLY) {
                        state.emulated_result = syscallError(if (flags.PATH) .BADF else .PERM);
                        break :preallocate;
                    }
                    const Store = extern struct { flags: u32, position_mode: i32, offset: i64, length: i64, allocated: i64 };
                    var store: Store = undefined;
                    if (!readGuest(stopped_pid, args[2], std.mem.asBytes(&store))) {
                        state.emulated_result = syscallError(.FAULT);
                        break :preallocate;
                    }
                    var stat: filesystem.Stat64 = undefined;
                    const queried = readGuestDescriptorStat(stopped_pid, root_fd, fd, &stat);
                    if (linux.errno(queried) != .SUCCESS) {
                        state.emulated_result = @bitCast(queried);
                        break :preallocate;
                    }
                    // The position mode is F_PEOFPOSMODE (3) or F_VOLPOSMODE (4).
                    const base: i64 = switch (store.position_mode) {
                        3 => stat.size,
                        4 => 0,
                        else => {
                            state.emulated_result = syscallError(.INVAL);
                            break :preallocate;
                        },
                    };
                    const start = std.math.add(i64, base, store.offset) catch -1;
                    if (start < 0 or store.length < 0 or stat.mode & linux.S.IFMT != linux.S.IFREG) {
                        state.emulated_result = syscallError(.INVAL);
                        break :preallocate;
                    }
                    store.allocated = store.length;
                    if (!writeGuest(stopped_pid, args[2], std.mem.asBytes(&store))) {
                        state.emulated_result = syscallError(.FAULT);
                        break :preallocate;
                    }
                    if (store.length == 0) {
                        state.emulated_result = 0;
                        break :preallocate;
                    }
                    setArguments(regs, .{ args[0], linux.FALLOC.FL_KEEP_SIZE, @intCast(start), @intCast(store.length), 0, 0 });
                    state.restore_args = args;
                    host_number.* = @backingInt(linux.SYS.fallocate);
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
                    setArguments(regs, .{ args[0], mode, @intCast(range.offset), @intCast(range.length), 0, 0 });
                    state.restore_args = args;
                    host_number.* = @backingInt(linux.SYS.fallocate);
                },
                67 => { // F_DUPFD_CLOEXEC
                    if (task_state.guarded_descriptors.contains(fd)) {
                        state.emulated_result = syscallError(.PERM);
                        break :fcntl_call;
                    }
                    state.duplicate_descriptor = fd;
                    setArguments(regs, .{ args[0], linux.F.DUPFD_CLOEXEC, args[2], 0, 0, 0 });
                    state.restore_args = args;
                    host_number.* = @backingInt(linux.SYS.fcntl);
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
                    setArguments(regs, .{ args[0], offset, length, 3, 0, 0 }); // POSIX_FADV_WILLNEED
                    state.restore_args = args;
                    host_number.* = @backingInt(linux.SYS.fadvise64);
                },
                else => kernel_log.print("brackish: unsupported fcntl command {d} in pid {d}\n", .{ args[1], stopped_pid }),
            }
        },
        bsdNumber(33) => state.emulated_result = guestAccess(stopped_pid, root_fd, task_state.working_directory.path(), -2, args[0], args[1], 0, metadata_policy),
        bsdNumber(466) => state.emulated_result = guestAccess(stopped_pid, root_fd, task_state.working_directory.path(), @bitCast(@as(u32, @truncate(args[0]))), args[1], args[2], args[3], metadata_policy),
        bsdNumber(42) => {
            setArguments(regs, .{ scratch_address, 0, 0, 0, 0, 0 });
            state.restore_args = args;
            state.return_pipe = true;
            host_number.* = @backingInt(linux.SYS.pipe2);
        },
        bsdNumber(220), bsdNumber(228), bsdNumber(476) => state.emulated_result = guestGetattrlist(stopped_pid, root_fd, task_state.working_directory.path(), number, args, metadata_policy),
        bsdNumber(461) => state.emulated_result = guestGetattrlistbulk(stopped_pid, state.thread_group orelse stopped_pid, root_fd, args, metadata_policy),
        bsdNumber(188), bsdNumber(189), bsdNumber(190), bsdNumber(338), bsdNumber(339), bsdNumber(340) => state.emulated_result = guestStat(stopped_pid, root_fd, task_state.working_directory.path(), number, args[0], args[1], metadata_policy, kernel_log),
        bsdNumber(191), bsdNumber(192) => state.emulated_result = guestPathconf(stopped_pid, root_fd, task_state.working_directory.path(), number == bsdNumber(192), args[0], args[1], metadata_policy),
        bsdNumber(5), bsdNumber(398), bsdNumber(463), bsdNumber(464) => open_call: {
            const at = number == bsdNumber(463) or number == bsdNumber(464);
            const dirfd: i32 = if (at) @bitCast(@as(u32, @truncate(args[0]))) else -2;
            const path_address = args[@intFromBool(at)];
            const flags: u32 = @truncate(args[1 + @as(usize, @intFromBool(at))]);
            const mode = args[2 + @as(usize, @intFromBool(at))];
            var lookup_buffer: [linux.PATH_MAX]u8 = undefined;
            const read_path = readGuestPath(stopped_pid, path_address, &lookup_buffer) catch |err| {
                state.emulated_result = syscallError(if (err == error.Fault) .FAULT else .NAMETOOLONG);
                break :open_call;
            };
            // Only absolute names match the shipped libraries, so a relative
            // name or a descriptor base never changes.
            var rewritten: [linux.PATH_MAX]u8 = undefined;
            const caller_is_dyld = ctx.shipped_libraries.contains(read_path) and callerIsDyld(stopped_pid, trace_processes.instructionPointer(regs.*));
            const swapped = library_overlay.rewrite(ctx.shipped_libraries, read_path, caller_is_dyld, &rewritten);
            const raw_path = if (swapped.kind == .none) read_path else blk: {
                if (swapped.path.len >= lookup_buffer.len) {
                    state.emulated_result = syscallError(.NAMETOOLONG);
                    break :open_call;
                }
                std.mem.copyForwards(u8, lookup_buffer[0..swapped.path.len], swapped.path);
                lookup_buffer[swapped.path.len] = 0;
                break :blk lookup_buffer[0..swapped.path.len :0];
            };
            const first = raw_path[0];
            // Darwin O_SHLOCK and O_EXLOCK take a flock lock after the open.
            // The LOCK_SH, LOCK_EX and LOCK_NB values are the same on Linux.
            const lock_flags = flags & 0x30;
            const lock_operation: u32 = switch (lock_flags) {
                0 => 0,
                0x10 => 1 | if (flags & 4 != 0) @as(u32, 4) else 0,
                0x20 => 2 | if (flags & 4 != 0) @as(u32, 4) else 0,
                else => {
                    state.emulated_result = syscallError(.INVAL);
                    break :open_call;
                },
            };
            if (guestOpenFlags(flags & ~lock_flags)) |translated_flags| {
                state.mark_plain_open = !translated_flags.PATH and !translated_flags.APPEND;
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
                    const cookie_bytes = std.mem.asBytes(open_cookie);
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
                        setArguments(regs, .{ linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0, 0, 0, 0 });
                        host_number.* = @backingInt(linux.SYS.socket);
                        break :open_call;
                    }
                    open_descriptor.* = @intCast(result);
                    setArguments(regs, .{ 0, open_cookie.*, descriptor_notification.call_marker, 0, 0, 0 });
                    state.restore_args = args;
                    open_cloexec.* = open_flags.CLOEXEC;
                    host_number.* = descriptor_notification.syscall_number;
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
                        setArguments(regs, .{ @intCast(fd), operation, 0, 0, 0, 0 });
                        host_number.* = @backingInt(linux.SYS.fcntl);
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
                    setArguments(regs, .{ @bitCast(@as(isize, linux.AT.FDCWD)), scratch_address, @as(u32, @bitCast(open_flags)), 0, 0, 0 });
                    host_number.* = @backingInt(linux.SYS.openat);
                } else {
                    var how: filesystem.OpenHow = .init(open_flags);
                    if (open_flags.CREAT) how.mode = mode & 0o7777;
                    if (!writeGuest(stopped_pid, scratch_address, std.mem.asBytes(&how))) return error.GuestScratchUnavailable;
                    const stored_path = scratch_address + @sizeOf(filesystem.OpenHow);
                    if (!writeGuest(stopped_pid, stored_path, path[0 .. path.len + 1])) return error.GuestScratchUnavailable;
                    setArguments(regs, .{ @intCast(root_fd), stored_path, scratch_address, @sizeOf(filesystem.OpenHow), 0, 0 });
                    host_number.* = @backingInt(linux.SYS.openat2);
                }
                state.restore_args = args;
                if (lock_operation != 0) state.open_lock = .{ .operation = lock_operation };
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
                host_number.* = @backingInt(linux.SYS.dup);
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
                    setArguments(regs, .{ from, linux.F.GETFD, 0, 0, 0, 0 });
                    host_number.* = @backingInt(linux.SYS.fcntl);
                    state.return_dup_target = to;
                } else {
                    syscall_gate.markPlain(stopped_pid, to, false);
                    state.duplicate_descriptor = @bitCast(from);
                    setArguments(regs, .{ from, to, 0, 0, 0, 0 });
                    host_number.* = @backingInt(linux.SYS.dup3);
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
                if (fd >= 0) syscall_gate.markPlain(stopped_pid, @intCast(fd), false);
                task_state.workqueue.closeDescriptorSources(fd);
                closeEventDescriptor(task_state, fd);
                host_number.* = @backingInt(linux.SYS.close);
            }
        },
        else => return null,
    }
    return .proceed;
}

/// The loader maps dyld from memory, so no file path names its code. dyld is
/// the dynamic linker image that holds the program counter.
fn callerIsDyld(pid: linux.pid_t, pc: usize) bool {
    const region = guest_process.nextMappingBasic(pid, pc) orelse return false;
    if (region.start > pc) return false;
    var header: std.macho.mach_header_64 = undefined;
    if (!readGuest(pid, region.start, std.mem.asBytes(&header))) return false;
    return header.magic == std.macho.MH_MAGIC_64 and header.filetype == std.macho.MH_DYLINKER;
}
