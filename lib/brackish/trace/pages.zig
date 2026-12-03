//! Run guest page plans on hosts whose pages are larger than the guest's pages.

const std = @import("std");
const linux = std.os.linux;
const GuestPages = @import("../GuestPages.zig");
const guest_process = @import("../process.zig");
const guest_memory = @import("guest_memory.zig");

pub const Call = struct { number: linux.SYS, args: [6]usize };

/// Reports what the host has mapped at a host page that the table does not track.
pub const HostMaps = struct {
    pid: linux.pid_t,

    pub fn hostProtection(self: HostMaps, page: usize) ?GuestPages.Protection {
        const mapping = guest_process.nextMapping(self.pid, page) orelse return null;
        if (mapping.start > page) return null;
        return @intCast(mapping.protection & 7);
    }

    pub fn hostVacant(self: HostMaps, range: GuestPages.Range) bool {
        const mapping = guest_process.nextMapping(self.pid, range.start) orelse return true;
        return mapping.start >= range.end;
    }
};

pub const Run = struct {
    plan: GuestPages.Plan,
    /// The guest result when every step succeeds: the address for a mapping, else 0.
    value: usize,
    /// The guest's descriptor for steps that read or map a file.
    descriptor: linux.fd_t = -1,
    index: usize = 0,

    /// Do the fill steps up to the next host call and return that call, or null when the plan is done.
    pub fn next(self: *Run, pid: linux.pid_t) error{GuestFillFailed}!?Call {
        while (self.index < self.plan.count) {
            const step = self.plan.steps[self.index];
            self.index += 1;
            switch (step) {
                .fill => |fill| try self.fillGuest(pid, fill.range, fill.file_offset),
                .map => |map| {
                    const anonymous = map.file_offset == null;
                    const flags: linux.MAP = .{
                        .TYPE = if (map.shared) .SHARED else .PRIVATE,
                        .FIXED = true,
                        .ANONYMOUS = anonymous,
                    };
                    return .{ .number = .mmap, .args = .{
                        map.range.start,
                        map.range.len(),
                        map.protection,
                        @as(u32, @bitCast(flags)),
                        if (anonymous) @as(usize, @bitCast(@as(isize, -1))) else @intCast(self.descriptor),
                        map.file_offset orelse 0,
                    } };
                },
                .protect => |protect| return .{ .number = .mprotect, .args = .{ protect.range.start, protect.range.len(), protect.protection, 0, 0, 0 } },
                .unmap => |range| return .{ .number = .munmap, .args = .{ range.start, range.len(), 0, 0, 0, 0 } },
            }
        }
        return null;
    }

    fn fillGuest(self: *Run, pid: linux.pid_t, range: GuestPages.Range, file_offset: ?u64) error{GuestFillFailed}!void {
        var buffer: [16 * 1024]u8 = undefined;
        var source: linux.fd_t = -1;
        if (file_offset != null) {
            var path: [64]u8 = undefined;
            const name = std.fmt.bufPrintSentinel(&path, "/proc/{d}/fd/{d}", .{ pid, self.descriptor }, 0) catch unreachable;
            const opened = linux.openat(linux.AT.FDCWD, name, .{ .CLOEXEC = true }, 0);
            if (linux.errno(opened) != .SUCCESS) return error.GuestFillFailed;
            source = @intCast(opened);
        }
        defer if (source >= 0) {
            _ = linux.close(source);
        };
        var done: usize = 0;
        while (done < range.len()) {
            const chunk = buffer[0..@min(buffer.len, range.len() - done)];
            @memset(chunk, 0);
            if (file_offset) |offset| {
                // Bytes past the end of the file stay zero, as in a file mapping.
                var read: usize = 0;
                while (read < chunk.len) {
                    const count = linux.pread(source, chunk[read..].ptr, chunk.len - read, @intCast(offset + done + read));
                    if (linux.errno(count) == .INTR) continue;
                    if (linux.errno(count) != .SUCCESS) return error.GuestFillFailed;
                    if (count == 0) break;
                    read += count;
                }
            }
            if (!guest_memory.writeGuest(pid, range.start + done, chunk)) return error.GuestFillFailed;
            done += chunk.len;
        }
    }
};

pub const Planned = union(enum) { failed: linux.E, run: Run };

/// Plan a guest mmap that the host cannot do in one call, or return null to map directly.
pub fn planMapping(pid: linux.pid_t, table: *?GuestPages, vm_cursor: *usize, args: [6]usize, flags: linux.MAP) ?Planned {
    if (!GuestPages.emulated()) return null;
    const host_page = std.heap.pageSize();
    const address = args[0];
    const length = args[1];
    const offset = args[5];
    const offset_aligned = flags.ANONYMOUS or offset % host_page == 0;
    if (!flags.FIXED and offset_aligned) return null;
    // A shared file or device mapping must stay a host mapping, so its tail is rounded up.
    const shared_file = flags.TYPE == .SHARED and !flags.ANONYMOUS;
    if (flags.FIXED and address % host_page == 0 and offset_aligned and (length % host_page == 0 or shared_file)) {
        if (table.*) |*pages| pages.forget(address, std.mem.alignForward(usize, address +| length, host_page));
        return null;
    }
    if (length == 0) return .{ .failed = .INVAL };
    var start = address;
    if (!flags.FIXED) {
        const rounded = std.mem.alignForward(usize, length, host_page);
        const cursor = std.mem.alignForward(usize, vm_cursor.*, host_page);
        start = guest_process.nextMappingGap(pid, cursor, rounded, host_page) orelse return .{ .failed = .NOMEM };
        if (start > 0x1000000000 - rounded) return .{ .failed = .NOMEM };
        vm_cursor.* = start + rounded;
    }
    const backing: GuestPages.Backing = if (flags.ANONYMOUS) .anonymous else .{ .file = .{ .offset = offset, .shared = flags.TYPE == .SHARED } };
    const plan = ensure(table).planMap(start, length, @intCast(args[2] & 7), backing, HostMaps{ .pid = pid }) catch |err|
        return .{ .failed = failure(err) };
    const descriptor: linux.fd_t = if (flags.ANONYMOUS) -1 else @bitCast(@as(u32, @truncate(args[4])));
    return .{ .run = .{ .plan = plan, .value = start, .descriptor = descriptor } };
}

/// Plan an anonymous Mach allocation at a fixed guest address that is not on a host page,
/// or return null to map directly. Without `overwrite` the guest range must be vacant.
pub fn planAllocation(pid: linux.pid_t, table: *?GuestPages, start: usize, length: usize, protection: usize, overwrite: bool) ?Planned {
    if (!GuestPages.emulated()) return null;
    const host_page = std.heap.pageSize();
    if (start % host_page == 0 and length % host_page == 0) {
        if (overwrite) if (table.*) |*pages| pages.forget(start, start +| length);
        return null;
    }
    const pages = ensure(table);
    const lookup: HostMaps = .{ .pid = pid };
    if (!overwrite) {
        const free = pages.vacant(start, length, lookup) catch |err| return .{ .failed = failure(err) };
        if (!free) return .{ .failed = .EXIST };
    }
    const plan = pages.planMap(start, length, @intCast(protection & 7), .anonymous, lookup) catch |err|
        return .{ .failed = failure(err) };
    return .{ .run = .{ .plan = plan, .value = start } };
}

/// Plan a private copy of the guest's descriptor at a fixed guest address that is not on a host page,
/// or return null to map directly.
pub fn planCopy(pid: linux.pid_t, table: *?GuestPages, start: usize, length: usize, protection: u32, descriptor: linux.fd_t, offset: usize) ?Planned {
    if (!GuestPages.emulated()) return null;
    const host_page = std.heap.pageSize();
    if (start % host_page == 0 and length % host_page == 0 and offset % host_page == 0) {
        if (table.*) |*pages| pages.forget(start, start +| length);
        return null;
    }
    const backing: GuestPages.Backing = .{ .file = .{ .offset = offset, .shared = false } };
    const plan = ensure(table).planMap(start, length, @intCast(protection & 7), backing, HostMaps{ .pid = pid }) catch |err|
        return .{ .failed = failure(err) };
    return .{ .run = .{ .plan = plan, .value = start, .descriptor = descriptor } };
}

/// Plan a guest mprotect or munmap over part of a host page, or return null to call the host directly.
pub fn planRange(pid: linux.pid_t, table: *?GuestPages, start: usize, length: usize, protection: ?usize) ?Planned {
    if (!GuestPages.emulated()) return null;
    const host_page = std.heap.pageSize();
    if (start % host_page == 0 and length % host_page == 0) {
        if (table.*) |*pages| pages.forget(start, start +| length);
        return null;
    }
    const pages = ensure(table);
    const lookup: HostMaps = .{ .pid = pid };
    const plan = if (protection) |value|
        pages.planProtect(start, length, @intCast(value & 7), lookup) catch |err| return .{ .failed = failure(err) }
    else
        pages.planUnmap(start, length, lookup) catch |err| return .{ .failed = failure(err) };
    return .{ .run = .{ .plan = plan, .value = 0 } };
}

fn ensure(table: *?GuestPages) *GuestPages {
    if (table.* == null) table.* = GuestPages.init(GuestPages.darwin_page, std.heap.pageSize());
    return &table.*.?;
}

fn failure(err: GuestPages.Error) linux.E {
    return switch (err) {
        error.Misaligned, error.SharedWritableMisaligned => .INVAL,
        error.NotMapped => .NOMEM,
    };
}
