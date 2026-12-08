//! Instance limits: cores, CPU time and memory.

const std = @import("std");
const linux = std.os.linux;

const Limits = @This();

cpus: ?linux.cpu_set_t = null,
cpu_count: ?u32 = null,
quota_millis: ?u32 = null,
memory_bytes: ?u64 = null,

const memory_floor = 64 << 20;
const cpu_bits = @sizeOf(linux.cpu_set_t) * 8;

pub fn setCpu(set: *linux.cpu_set_t, cpu: usize) void {
    std.mem.asBytes(set)[cpu / 8] |= @as(u8, 1) << @intCast(cpu % 8);
}

pub fn hasCpu(set: linux.cpu_set_t, cpu: usize) bool {
    return std.mem.asBytes(&set)[cpu / 8] & (@as(u8, 1) << @intCast(cpu % 8)) != 0;
}

pub fn countCpus(set: linux.cpu_set_t) usize {
    var count: usize = 0;
    for (std.mem.asBytes(&set)) |byte| count += @popCount(byte);
    return count;
}

pub fn isEmpty(self: Limits) bool {
    return self.cpus == null and self.cpu_count == null and self.quota_millis == null and self.memory_bytes == null;
}

/// Removes the limit flags and their values from `args` and returns the other arguments.
pub fn split(allocator: std.mem.Allocator, args: []const [:0]const u8, out: *Limits) ![]const [:0]const u8 {
    var kept: std.ArrayList([:0]const u8) = .empty;
    errdefer kept.deinit(allocator);
    var index: usize = 0;
    while (index < args.len) : (index += 1) {
        const flag = args[index];
        const known = std.mem.eql(u8, flag, "--cpus") or std.mem.eql(u8, flag, "--cpuset") or
            std.mem.eql(u8, flag, "--cpu-quota") or std.mem.eql(u8, flag, "--memory");
        if (!known) {
            try kept.append(allocator, flag);
            continue;
        }
        index += 1;
        if (index == args.len) return error.InvalidLimit;
        const value = args[index];
        if (std.mem.eql(u8, flag, "--cpus")) {
            const count = std.fmt.parseInt(u32, value, 10) catch return error.InvalidLimit;
            if (count == 0 or out.cpus != null) return error.InvalidLimit;
            out.cpu_count = count;
        } else if (std.mem.eql(u8, flag, "--cpuset")) {
            if (out.cpu_count != null) return error.InvalidLimit;
            out.cpus = try parseCpuList(value);
        } else if (std.mem.eql(u8, flag, "--cpu-quota")) {
            out.quota_millis = try parseMillis(value);
        } else {
            out.memory_bytes = try parseSize(value);
        }
    }
    return kept.toOwnedSlice(allocator);
}

fn parseCpuList(text: []const u8) error{InvalidLimit}!linux.cpu_set_t {
    var set = std.mem.zeroes(linux.cpu_set_t);
    var ranges = std.mem.splitScalar(u8, text, ',');
    while (ranges.next()) |range| {
        const dash = std.mem.indexOfScalar(u8, range, '-');
        const first = std.fmt.parseInt(usize, range[0 .. dash orelse range.len], 10) catch return error.InvalidLimit;
        const last = if (dash) |at| std.fmt.parseInt(usize, range[at + 1 ..], 10) catch return error.InvalidLimit else first;
        if (last < first or last >= cpu_bits) return error.InvalidLimit;
        for (first..last + 1) |cpu| setCpu(&set, cpu);
    }
    if (countCpus(set) == 0) return error.InvalidLimit;
    return set;
}

fn parseMillis(text: []const u8) error{InvalidLimit}!u32 {
    const value = std.fmt.parseFloat(f64, text) catch return error.InvalidLimit;
    if (!(value >= 0.01) or value > 4096) return error.InvalidLimit;
    return @intFromFloat(@round(value * 1000));
}

fn parseSize(text: []const u8) error{InvalidLimit}!u64 {
    if (text.len == 0) return error.InvalidLimit;
    const shift: u6 = switch (std.ascii.toUpper(text[text.len - 1])) {
        'K' => 10,
        'M' => 20,
        'G' => 30,
        'T' => 40,
        '0'...'9' => 0,
        else => return error.InvalidLimit,
    };
    const digits = if (shift == 0) text else text[0 .. text.len - 1];
    const value = std.fmt.parseInt(u64, digits, 10) catch return error.InvalidLimit;
    const bytes = std.math.shlExact(u64, value, shift) catch return error.InvalidLimit;
    if (bytes < memory_floor) return error.InvalidLimit;
    return bytes;
}

/// Turns `cpu_count` into `cpus` and checks that `cpus` is inside `allowed`.
pub fn resolve(self: *Limits, allowed: linux.cpu_set_t) error{InvalidLimit}!void {
    if (self.cpu_count) |count| {
        var set = std.mem.zeroes(linux.cpu_set_t);
        var taken: u32 = 0;
        var cpu: usize = 0;
        while (cpu < cpu_bits and taken < count) : (cpu += 1) {
            if (!hasCpu(allowed, cpu)) continue;
            setCpu(&set, cpu);
            taken += 1;
        }
        if (taken < count) return error.InvalidLimit;
        self.cpus = set;
        self.cpu_count = null;
    }
    if (self.cpus) |set| {
        for (0..cpu_bits) |cpu| if (hasCpu(set, cpu) and !hasCpu(allowed, cpu)) return error.InvalidLimit;
    }
}

fn writeCpuList(set: linux.cpu_set_t, writer: *std.Io.Writer) !void {
    var cpu: usize = 0;
    var first = true;
    while (cpu < cpu_bits) {
        if (!hasCpu(set, cpu)) {
            cpu += 1;
            continue;
        }
        var last = cpu;
        while (last + 1 < cpu_bits and hasCpu(set, last + 1)) last += 1;
        if (!first) try writer.writeByte(',');
        first = false;
        if (last == cpu) try writer.print("{d}", .{cpu}) else try writer.print("{d}-{d}", .{ cpu, last });
        cpu = last + 1;
    }
}

pub fn encode(self: Limits, out: []u8) error{NoSpace}![]const u8 {
    var writer: std.Io.Writer = .fixed(out);
    var first = true;
    if (self.cpus) |set| {
        writer.writeAll("cpus=") catch return error.NoSpace;
        writeCpuList(set, &writer) catch return error.NoSpace;
        first = false;
    }
    if (self.cpu_count) |value| {
        writer.print("{s}count={d}", .{ if (first) "" else ";", value }) catch return error.NoSpace;
        first = false;
    }
    if (self.quota_millis) |value| {
        writer.print("{s}quota={d}", .{ if (first) "" else ";", value }) catch return error.NoSpace;
        first = false;
    }
    if (self.memory_bytes) |value| {
        writer.print("{s}memory={d}", .{ if (first) "" else ";", value }) catch return error.NoSpace;
    }
    return writer.buffered();
}

pub fn decode(text: []const u8) error{InvalidLimit}!Limits {
    var out: Limits = .{};
    if (text.len == 0) return out;
    var pairs = std.mem.splitScalar(u8, text, ';');
    while (pairs.next()) |pair| {
        const equal = std.mem.indexOfScalar(u8, pair, '=') orelse return error.InvalidLimit;
        const key = pair[0..equal];
        const value = pair[equal + 1 ..];
        if (std.mem.eql(u8, key, "cpus")) {
            out.cpus = try parseCpuList(value);
        } else if (std.mem.eql(u8, key, "count")) {
            out.cpu_count = std.fmt.parseInt(u32, value, 10) catch return error.InvalidLimit;
            if (out.cpu_count.? == 0) return error.InvalidLimit;
        } else if (std.mem.eql(u8, key, "quota")) {
            out.quota_millis = std.fmt.parseInt(u32, value, 10) catch return error.InvalidLimit;
        } else if (std.mem.eql(u8, key, "memory")) {
            out.memory_bytes = std.fmt.parseInt(u64, value, 10) catch return error.InvalidLimit;
        } else return error.InvalidLimit;
    }
    return out;
}

/// Takes each value that the update names.
pub fn merge(self: *Limits, update: Limits) void {
    if (update.cpus) |set| self.cpus = set;
    if (update.quota_millis) |value| self.quota_millis = value;
    if (update.memory_bytes) |value| self.memory_bytes = value;
}

pub fn format(self: Limits, out: []u8) []const u8 {
    if (self.isEmpty()) return "-";
    var writer: std.Io.Writer = .fixed(out);
    if (self.cpus) |set| {
        writer.writeAll("cpus=") catch return "?";
        writeCpuList(set, &writer) catch return "?";
        writer.writeByte(' ') catch return "?";
    }
    if (self.quota_millis) |value| writer.print("quota={d}.{d:0>3} ", .{ value / 1000, value % 1000 }) catch return "?";
    if (self.memory_bytes) |value| writer.print("memory={d}M ", .{value >> 20}) catch return "?";
    return std.mem.trimEnd(u8, writer.buffered(), " ");
}

test "flags are taken out of a start command" {
    var limits: Limits = .{};
    const args = [_][:0]const u8{ "start", "--cpus", "2", "box", "--memory", "512M", "/root", "--cpu-quota", "1.5" };
    const rest = try split(std.testing.allocator, &args, &limits);
    defer std.testing.allocator.free(rest);
    try std.testing.expectEqual(@as(usize, 3), rest.len);
    try std.testing.expectEqualStrings("box", rest[1]);
    try std.testing.expectEqual(@as(?u32, 2), limits.cpu_count);
    try std.testing.expectEqual(@as(?u32, 1500), limits.quota_millis);
    try std.testing.expectEqual(@as(?u64, 512 << 20), limits.memory_bytes);
}

test "cpu list text round trips" {
    var limits: Limits = .{};
    const args = [_][:0]const u8{ "update", "box", "--cpuset", "0-3,6", "--memory", "4G" };
    const rest = try split(std.testing.allocator, &args, &limits);
    defer std.testing.allocator.free(rest);
    var buffer: [128]u8 = undefined;
    const text = try limits.encode(&buffer);
    try std.testing.expectEqualStrings("cpus=0-3,6;memory=4294967296", text);
    const back = try decode(text);
    try std.testing.expectEqual(@as(usize, 5), countCpus(back.cpus.?));
    try std.testing.expectEqual(@as(?u64, 4 << 30), back.memory_bytes);
}

test "bad values are refused" {
    var limits: Limits = .{};
    for ([_][]const [:0]const u8{
        &.{ "start", "--cpus", "0" },
        &.{ "start", "--cpus", "x" },
        &.{ "start", "--memory", "12Q" },
        &.{ "start", "--memory", "1M" },
        &.{ "start", "--cpu-quota", "0" },
        &.{ "start", "--cpuset", "3-1" },
        &.{ "start", "--cpus", "2", "--cpuset", "0-1" },
        &.{ "start", "--memory" },
    }) |args| try std.testing.expectError(error.InvalidLimit, split(std.testing.allocator, args, &limits));
}

test "resolve takes the first allowed cpus" {
    var allowed = std.mem.zeroes(linux.cpu_set_t);
    for ([_]usize{ 2, 3, 5, 7 }) |cpu| setCpu(&allowed, cpu);
    var limits: Limits = .{ .cpu_count = 3 };
    try limits.resolve(allowed);
    var buffer: [64]u8 = undefined;
    try std.testing.expectEqualStrings("cpus=2-3,5", try limits.encode(&buffer));
    var too_many: Limits = .{ .cpu_count = 5 };
    try std.testing.expectError(error.InvalidLimit, too_many.resolve(allowed));
}

test "merge keeps what the update does not name" {
    var current: Limits = .{ .quota_millis = 1500, .memory_bytes = 1 << 30 };
    current.merge(.{ .memory_bytes = 2 << 30 });
    try std.testing.expectEqual(@as(?u32, 1500), current.quota_millis);
    try std.testing.expectEqual(@as(?u64, 2 << 30), current.memory_bytes);
    var buffer: [64]u8 = undefined;
    try std.testing.expectEqualStrings("quota=1.500 memory=2048M", current.format(&buffer));
}
