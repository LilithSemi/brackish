//! Guest page granularity on hosts with larger pages, such as 16 KiB Darwin pages on a 64 KiB
//! Linux kernel. Each guest memory operation becomes a short plan of host page operations.
//! A host page that holds guest pages with different states is "mixed" and has a table entry.
//! The tracer runs the steps, then calls `commit` when they all succeed.

const std = @import("std");

const GuestPages = @This();

/// The Darwin page size. Guests always have the host architecture.
pub const darwin_page: usize = if (@import("builtin").cpu.arch == .aarch64) 0x4000 else 0x1000;

/// Return true when host pages are larger than guest pages and guest memory operations need plans.
pub fn emulated() bool {
    return std.heap.pageSize() > darwin_page;
}

/// PROT_READ, PROT_WRITE and PROT_EXEC have the same bits on Darwin and Linux.
pub const Protection = u3;
pub const read_write: Protection = 3;
/// The largest host page to guest page ratio, 64 KiB hosts with 4 KiB guests.
pub const max_ratio = 16;
const max_steps = 9;
const unmapped: u8 = 0xff;
const Slots = [max_ratio]u8;

guest_page: usize,
host_page: usize,
mixed: std.AutoHashMapUnmanaged(usize, Slots) = .empty,

pub const Range = struct {
    start: usize,
    end: usize,

    pub fn len(self: Range) usize {
        return self.end - self.start;
    }
};

pub const Backing = union(enum) {
    anonymous,
    file: struct { offset: u64, shared: bool },
};

pub const Step = union(enum) {
    /// MAP_FIXED over host-aligned memory. Anonymous and private without a file offset.
    map: struct { range: Range, protection: Protection, file_offset: ?u64 = null, shared: bool = false },
    protect: struct { range: Range, protection: Protection },
    unmap: Range,
    /// The tracer writes zeros, or the file bytes at file_offset, into a writable range.
    fill: struct { range: Range, file_offset: ?u64 },
};

pub const Plan = struct {
    steps: [max_steps]Step = undefined,
    count: usize = 0,
    updates: [2]?Update = .{ null, null },

    pub fn items(self: *const Plan) []const Step {
        return self.steps[0..self.count];
    }

    fn add(self: *Plan, step: Step) void {
        std.debug.assert(self.count < max_steps);
        self.steps[self.count] = step;
        self.count += 1;
    }
};

const Update = struct { page: usize, slots: Slots };

pub const Error = error{ Misaligned, NotMapped, SharedWritableMisaligned };

pub fn init(guest_page: usize, host_page: usize) GuestPages {
    std.debug.assert(std.math.isPowerOfTwo(guest_page) and std.math.isPowerOfTwo(host_page));
    std.debug.assert(host_page > guest_page and host_page / guest_page <= max_ratio);
    return .{ .guest_page = guest_page, .host_page = host_page };
}

pub fn deinit(self: *GuestPages, gpa: std.mem.Allocator) void {
    self.mixed.deinit(gpa);
}

/// Copy the table for a forked child, which starts with the same address space.
pub fn clone(self: *const GuestPages, gpa: std.mem.Allocator) error{OutOfMemory}!GuestPages {
    return .{ .guest_page = self.guest_page, .host_page = self.host_page, .mixed = try self.mixed.clone(gpa) };
}

/// Plan a MAP_FIXED guest mapping. `lookup.hostProtection(page)` reports a host page that has no
/// table entry: null when the host has nothing there, else its protection.
pub fn planMap(self: *const GuestPages, start: usize, length: usize, protection: Protection, backing: Backing, lookup: anytype) Error!Plan {
    const range = try self.guestRange(start, length);
    const shared_write = backing == .file and backing.file.shared and protection & 2 != 0;
    var plan: Plan = .{};
    const interior = self.interiorOf(range);
    if (interior.len() != 0) {
        const offset: ?u64 = switch (backing) {
            .anonymous => null,
            .file => |file| file.offset + (interior.start - range.start),
        };
        if (offset == null or offset.? % self.host_page == 0) {
            plan.add(.{ .map = .{ .range = interior, .protection = protection, .file_offset = offset, .shared = backing == .file and backing.file.shared } });
        } else {
            if (shared_write) return error.SharedWritableMisaligned;
            plan.add(.{ .map = .{ .range = interior, .protection = read_write } });
            plan.add(.{ .fill = .{ .range = interior, .file_offset = offset } });
            if (protection != read_write) plan.add(.{ .protect = .{ .range = interior, .protection = protection } });
        }
    }
    var edges = self.edgesOf(range);
    for (&edges, 0..) |maybe, index| {
        const part = maybe orelse continue;
        if (shared_write) return error.SharedWritableMisaligned;
        const page = std.mem.alignBackward(usize, part.start, self.host_page);
        var slots = self.current(page, lookup);
        const existed = anyMapped(slots) or self.mixed.contains(page);
        var host = unionOf(slots);
        if (!existed) {
            plan.add(.{ .map = .{ .range = .{ .start = page, .end = page + self.host_page }, .protection = read_write } });
            host = read_write;
        } else if (host & read_write != read_write) {
            host |= read_write;
            plan.add(.{ .protect = .{ .range = .{ .start = page, .end = page + self.host_page }, .protection = host } });
        }
        const offset: ?u64 = switch (backing) {
            .anonymous => null,
            .file => |file| file.offset + (part.start - range.start),
        };
        if (existed or offset != null) plan.add(.{ .fill = .{ .range = part, .file_offset = offset } });
        self.setSlots(&slots, page, part, protection);
        const final = unionOf(slots);
        if (final != host) plan.add(.{ .protect = .{ .range = .{ .start = page, .end = page + self.host_page }, .protection = final } });
        plan.updates[index] = .{ .page = page, .slots = slots };
    }
    return plan;
}

pub fn planProtect(self: *const GuestPages, start: usize, length: usize, protection: Protection, lookup: anytype) Error!Plan {
    const range = try self.guestRange(start, length);
    var plan: Plan = .{};
    const interior = self.interiorOf(range);
    if (interior.len() != 0) plan.add(.{ .protect = .{ .range = interior, .protection = protection } });
    var edges = self.edgesOf(range);
    for (&edges, 0..) |maybe, index| {
        const part = maybe orelse continue;
        const page = std.mem.alignBackward(usize, part.start, self.host_page);
        var slots = self.current(page, lookup);
        for (self.slotIndices(page, part)) |slot| {
            if (slots[slot] == unmapped) return error.NotMapped;
        }
        const before = unionOf(slots);
        self.setSlots(&slots, page, part, protection);
        const after = unionOf(slots);
        if (after != before) plan.add(.{ .protect = .{ .range = .{ .start = page, .end = page + self.host_page }, .protection = after } });
        plan.updates[index] = .{ .page = page, .slots = slots };
    }
    return plan;
}

pub fn planUnmap(self: *const GuestPages, start: usize, length: usize, lookup: anytype) Error!Plan {
    const range = try self.guestRange(start, length);
    var plan: Plan = .{};
    const interior = self.interiorOf(range);
    if (interior.len() != 0) plan.add(.{ .unmap = interior });
    var edges = self.edgesOf(range);
    for (&edges, 0..) |maybe, index| {
        const part = maybe orelse continue;
        const page = std.mem.alignBackward(usize, part.start, self.host_page);
        var slots = self.current(page, lookup);
        if (!anyMapped(slots) and !self.mixed.contains(page)) continue;
        const before = unionOf(slots);
        for (self.slotIndices(page, part)) |slot| slots[slot] = unmapped;
        const whole: Range = .{ .start = page, .end = page + self.host_page };
        if (!anyMapped(slots))
            plan.add(.{ .unmap = whole })
        else if (unionOf(slots) != before)
            plan.add(.{ .protect = .{ .range = whole, .protection = unionOf(slots) } });
        plan.updates[index] = .{ .page = page, .slots = slots };
    }
    return plan;
}

/// Return true when no guest page in the range is mapped. `lookup.hostVacant(range)` reports
/// whether the host has nothing mapped in a range of whole host pages.
pub fn vacant(self: *const GuestPages, start: usize, length: usize, lookup: anytype) Error!bool {
    const range = try self.guestRange(start, length);
    const interior = self.interiorOf(range);
    if (interior.len() != 0 and !lookup.hostVacant(interior)) return false;
    for (self.edgesOf(range)) |maybe| {
        const part = maybe orelse continue;
        const page = std.mem.alignBackward(usize, part.start, self.host_page);
        const slots = self.current(page, lookup);
        for (self.slotIndices(page, part)) |slot| {
            if (slots[slot] != unmapped) return false;
        }
    }
    return true;
}

/// Drop the entries for host pages in [start, end) after a whole-page host operation replaced them.
pub fn forget(self: *GuestPages, start: usize, end: usize) void {
    var page = std.mem.alignBackward(usize, start, self.host_page);
    while (page < end) : (page += self.host_page) _ = self.mixed.remove(page);
}

/// Record the result of a plan whose host steps all succeeded.
pub fn commit(self: *GuestPages, gpa: std.mem.Allocator, plan: *const Plan) error{OutOfMemory}!void {
    for (plan.updates) |maybe| {
        const update = maybe orelse continue;
        if (self.uniform(update.slots)) {
            _ = self.mixed.remove(update.page);
        } else {
            try self.mixed.put(gpa, update.page, update.slots);
        }
    }
}

fn guestRange(self: *const GuestPages, start: usize, length: usize) Error!Range {
    if (length == 0 or start % self.guest_page != 0) return error.Misaligned;
    const rounded = std.math.add(usize, length, self.guest_page - 1) catch return error.Misaligned;
    const end = std.math.add(usize, start, rounded & ~(self.guest_page - 1)) catch return error.Misaligned;
    return .{ .start = start, .end = end };
}

fn interiorOf(self: *const GuestPages, range: Range) Range {
    const start = std.mem.alignForward(usize, range.start, self.host_page);
    const end = std.mem.alignBackward(usize, range.end, self.host_page);
    return if (start < end) .{ .start = start, .end = end } else .{ .start = start, .end = start };
}

/// The parts of a guest range that cover host pages only partly, at most a head and a tail.
fn edgesOf(self: *const GuestPages, range: Range) [2]?Range {
    var result: [2]?Range = .{ null, null };
    const head = std.mem.alignBackward(usize, range.start, self.host_page);
    if (range.start != head or range.end < head + self.host_page)
        result[0] = .{ .start = range.start, .end = @min(range.end, head + self.host_page) };
    const tail = std.mem.alignBackward(usize, range.end, self.host_page);
    if (range.end != tail and !(result[0] != null and tail == head))
        result[1] = .{ .start = @max(range.start, tail), .end = range.end };
    return result;
}

fn current(self: *const GuestPages, page: usize, lookup: anytype) Slots {
    if (self.mixed.get(page)) |slots| return slots;
    var slots: Slots = @splat(unmapped);
    if (lookup.hostProtection(page)) |protection| {
        for (slots[0..self.ratio()]) |*slot| slot.* = protection;
    }
    return slots;
}

fn setSlots(self: *const GuestPages, slots: *Slots, page: usize, part: Range, protection: Protection) void {
    for (self.slotIndices(page, part)) |slot| slots[slot] = protection;
}

fn slotIndices(self: *const GuestPages, page: usize, part: Range) []const u8 {
    const all = comptime blk: {
        var indices: [max_ratio]u8 = undefined;
        for (&indices, 0..) |*index, value| index.* = value;
        break :blk indices;
    };
    const first = (part.start - page) / self.guest_page;
    return all[first..][0 .. part.len() / self.guest_page];
}

fn ratio(self: *const GuestPages) usize {
    return self.host_page / self.guest_page;
}

fn uniform(self: *const GuestPages, slots: Slots) bool {
    for (slots[1..self.ratio()]) |slot| {
        if (slot != slots[0]) return false;
    }
    return true;
}

fn anyMapped(slots: Slots) bool {
    for (slots) |slot| {
        if (slot != unmapped) return true;
    }
    return false;
}

fn unionOf(slots: Slots) Protection {
    var result: Protection = 0;
    for (slots) |slot| {
        if (slot != unmapped) result |= @intCast(slot);
    }
    return result;
}

const testing = std.testing;
const guest_size = 0x4000;
const host_size = 0x10000;

const Host = struct {
    pages: []const struct { usize, Protection } = &.{},

    pub fn hostProtection(self: Host, page: usize) ?Protection {
        for (self.pages) |entry| {
            if (entry[0] == page) return entry[1];
        }
        return null;
    }

    pub fn hostVacant(self: Host, range: Range) bool {
        for (self.pages) |entry| {
            if (entry[0] >= range.start and entry[0] < range.end) return false;
        }
        return true;
    }
};

fn expectSteps(expected: []const Step, plan: Plan) !void {
    try testing.expectEqualSlices(Step, expected, plan.items());
}

test "a guest_size page inside an empty host_size page maps the host_size page and narrows its protection" {
    var pages = init(guest_size, host_size);
    defer pages.deinit(testing.allocator);
    const plan = try pages.planMap(0x10004000, guest_size, 1, .anonymous, Host{});
    try expectSteps(&.{
        .{ .map = .{ .range = .{ .start = 0x10000000, .end = 0x10010000 }, .protection = read_write } },
        .{ .protect = .{ .range = .{ .start = 0x10000000, .end = 0x10010000 }, .protection = 1 } },
    }, plan);
    try pages.commit(testing.allocator, &plan);
    const slots = pages.mixed.get(0x10000000).?;
    try testing.expectEqualSlices(u8, &.{ unmapped, 1, unmapped, unmapped }, slots[0..4]);
}

test "a host_size aligned anonymous mapping is one host_size step and leaves no table entry" {
    var pages = init(guest_size, host_size);
    defer pages.deinit(testing.allocator);
    const plan = try pages.planMap(0x20000000, 2 * host_size, 5, .anonymous, Host{});
    try expectSteps(&.{.{ .map = .{ .range = .{ .start = 0x20000000, .end = 0x20020000 }, .protection = 5 } }}, plan);
    try pages.commit(testing.allocator, &plan);
    try testing.expectEqual(0, pages.mixed.count());
}

test "a file segment at a 16 KiB offset is copied into anonymous memory" {
    const pages = init(guest_size, host_size);
    const plan = try pages.planMap(0x30000000, host_size, 5, .{ .file = .{ .offset = 0x178000, .shared = false } }, Host{});
    try expectSteps(&.{
        .{ .map = .{ .range = .{ .start = 0x30000000, .end = 0x30010000 }, .protection = read_write } },
        .{ .fill = .{ .range = .{ .start = 0x30000000, .end = 0x30010000 }, .file_offset = 0x178000 } },
        .{ .protect = .{ .range = .{ .start = 0x30000000, .end = 0x30010000 }, .protection = 5 } },
    }, plan);
}

test "a file mapping with aligned address and offset stays file backed" {
    const pages = init(guest_size, host_size);
    const plan = try pages.planMap(0x30000000, host_size, 1, .{ .file = .{ .offset = 0x20000, .shared = true } }, Host{});
    try expectSteps(&.{.{ .map = .{ .range = .{ .start = 0x30000000, .end = 0x30010000 }, .protection = 1, .file_offset = 0x20000, .shared = true } }}, plan);
}

test "a guest_size page mapped into an executable host_size page gets zeroed and the union protection" {
    var pages = init(guest_size, host_size);
    defer pages.deinit(testing.allocator);
    const lookup: Host = .{ .pages = &.{.{ 0x40000000, 5 }} };
    const plan = try pages.planMap(0x4000c000, guest_size, read_write, .anonymous, lookup);
    try expectSteps(&.{
        .{ .protect = .{ .range = .{ .start = 0x40000000, .end = 0x40010000 }, .protection = 7 } },
        .{ .fill = .{ .range = .{ .start = 0x4000c000, .end = 0x40010000 }, .file_offset = null } },
    }, plan);
    try pages.commit(testing.allocator, &plan);
    try testing.expectEqualSlices(u8, &.{ 5, 5, 5, read_write }, pages.mixed.get(0x40000000).?[0..4]);
}

test "a range with a head, interior and tail plans each part" {
    const pages = init(guest_size, host_size);
    const plan = try pages.planMap(0x5000c000, host_size + 2 * guest_size, read_write, .anonymous, Host{});
    try expectSteps(&.{
        .{ .map = .{ .range = .{ .start = 0x50010000, .end = 0x50020000 }, .protection = read_write } },
        .{ .map = .{ .range = .{ .start = 0x50000000, .end = 0x50010000 }, .protection = read_write } },
        .{ .map = .{ .range = .{ .start = 0x50020000, .end = 0x50030000 }, .protection = read_write } },
    }, plan);
    try testing.expectEqual(0x50000000, plan.updates[0].?.page);
    try testing.expectEqual(0x50020000, plan.updates[1].?.page);
}

test "protecting one guest_size page changes the host_size page to the union" {
    var pages = init(guest_size, host_size);
    defer pages.deinit(testing.allocator);
    const lookup: Host = .{ .pages = &.{.{ 0x60000000, read_write }} };
    const plan = try pages.planProtect(0x60000000, guest_size, 5, lookup);
    try expectSteps(&.{.{ .protect = .{ .range = .{ .start = 0x60000000, .end = 0x60010000 }, .protection = 7 } }}, plan);
    try pages.commit(testing.allocator, &plan);
    const narrowed = try pages.planProtect(0x60004000, 3 * guest_size, 5, lookup);
    try expectSteps(&.{.{ .protect = .{ .range = .{ .start = 0x60000000, .end = 0x60010000 }, .protection = 5 } }}, narrowed);
    try pages.commit(testing.allocator, &narrowed);
    try testing.expectEqual(0, pages.mixed.count());
}

test "protecting an unmapped guest_size page fails" {
    var pages = init(guest_size, host_size);
    defer pages.deinit(testing.allocator);
    const plan = try pages.planMap(0x70000000, guest_size, read_write, .anonymous, Host{});
    try pages.commit(testing.allocator, &plan);
    try testing.expectError(error.NotMapped, pages.planProtect(0x70004000, guest_size, 1, Host{}));
    try testing.expectError(error.NotMapped, pages.planProtect(0x70100000, guest_size, 1, Host{}));
}

test "unmapping the last guest_size page of a host_size page unmaps the host_size page" {
    var pages = init(guest_size, host_size);
    defer pages.deinit(testing.allocator);
    const mapped = try pages.planMap(0x80008000, 2 * guest_size, read_write, .anonymous, Host{});
    try pages.commit(testing.allocator, &mapped);
    const first = try pages.planUnmap(0x80008000, guest_size, Host{});
    try expectSteps(&.{}, first);
    try pages.commit(testing.allocator, &first);
    const last = try pages.planUnmap(0x8000c000, guest_size, Host{});
    try expectSteps(&.{.{ .unmap = .{ .start = 0x80000000, .end = 0x80010000 } }}, last);
    try pages.commit(testing.allocator, &last);
    try testing.expectEqual(0, pages.mixed.count());
}

test "unmapping nothing plans nothing" {
    const pages = init(guest_size, host_size);
    const plan = try pages.planUnmap(0x90004000, guest_size, Host{});
    try expectSteps(&.{}, plan);
    try testing.expectEqual(null, plan.updates[0]);
}

test "a writable shared mapping that needs copying is refused" {
    const pages = init(guest_size, host_size);
    const shared: Backing = .{ .file = .{ .offset = 0, .shared = true } };
    try testing.expectError(error.SharedWritableMisaligned, pages.planMap(0xa0004000, guest_size, read_write, shared, Host{}));
    try testing.expectError(error.SharedWritableMisaligned, pages.planMap(0xa0000000, host_size, read_write, .{ .file = .{ .offset = guest_size, .shared = true } }, Host{}));
}

test "guest_size ranges must start on a guest_size page" {
    const pages = init(guest_size, host_size);
    try testing.expectError(error.Misaligned, pages.planMap(0xb0001000, guest_size, 1, .anonymous, Host{}));
    try testing.expectError(error.Misaligned, pages.planUnmap(0xb0000000, 0, Host{}));
    try testing.expectError(error.Misaligned, pages.planProtect(std.math.maxInt(usize) - guest_size + 1, 2 * guest_size, 1, Host{}));
}

test "a whole-page host operation forgets the mixed pages it covers" {
    var pages = init(guest_size, host_size);
    defer pages.deinit(testing.allocator);
    const first = try pages.planMap(0xc0004000, guest_size, 1, .anonymous, Host{});
    try pages.commit(testing.allocator, &first);
    const second = try pages.planMap(0xc0024000, guest_size, 1, .anonymous, Host{});
    try pages.commit(testing.allocator, &second);
    pages.forget(0xc0000000, 0xc0010000);
    try testing.expect(!pages.mixed.contains(0xc0000000));
    try testing.expect(pages.mixed.contains(0xc0020000));
}

test "a range is vacant only when every guest page in it is unmapped" {
    var pages = init(guest_size, host_size);
    defer pages.deinit(testing.allocator);
    const plan = try pages.planMap(0xd0004000, guest_size, read_write, .anonymous, Host{});
    try pages.commit(testing.allocator, &plan);
    try testing.expect(try pages.vacant(0xd0008000, 2 * guest_size, Host{}));
    try testing.expect(!try pages.vacant(0xd0000000, 2 * guest_size, Host{}));
    const lookup: Host = .{ .pages = &.{.{ 0xd0020000, 1 }} };
    try testing.expect(try pages.vacant(0xd0010000, host_size, lookup));
    try testing.expect(!try pages.vacant(0xd000c000, 2 * host_size, lookup));
    try testing.expect(!try pages.vacant(0xd002c000, guest_size, lookup));
}

test "unmapping the edge of an untracked host_size page asks the host once per edge" {
    const Counting = struct {
        calls: *usize,

        pub fn hostProtection(self: @This(), page: usize) ?Protection {
            self.calls.* += 1;
            return if (page == 0xe0000000 or page == 0xe0010000) read_write else null;
        }
    };
    var calls: usize = 0;
    const pages = init(guest_size, host_size);
    const plan = try pages.planUnmap(0xe000c000, host_size, Counting{ .calls = &calls });
    try expectSteps(&.{}, plan);
    try testing.expectEqual(2, calls);
    try testing.expectEqual(0xe0000000, plan.updates[0].?.page);
    try testing.expectEqual(0xe0010000, plan.updates[1].?.page);
    try testing.expectEqual(unmapped, plan.updates[0].?.slots[3]);
}
