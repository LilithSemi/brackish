//! Branch islands for arm64 instructions that the host does not have. A trapping
//! site gets a branch to a slot that does the same work with host instructions.

const std = @import("std");
const isLoadAcquireUnscaled = @import("ArmEmulation.zig").isLoadAcquireUnscaled;
const SimdSlots = @import("SimdSlots.zig");

/// The most words that `slotBody` gives. A slot also holds the return branch.
pub const max_body_words = SimdSlots.max_words;
const branch_reach: usize = 128 * 1024 * 1024;
const dmb_ish: u32 = 0xD5033BBF;
const dmb_ishld: u32 = 0xD50339BF;

/// The words that replace `word`. The caller adds the return branch.
pub fn slotBody(word: u32, out: *[max_body_words]u32) ?[]const u32 {
    if (isLoadAcquireUnscaled(word)) {
        const plain = (word & 0xC0FFFFFF) | 0x38000000;
        const store = word >> 22 & 3 == 0;
        out[0..2].* = if (store) .{ dmb_ish, plain } else .{ plain, dmb_ishld };
        return out[0..2];
    }
    return SimdSlots.body(word, out);
}

pub fn branch(from: usize, to: usize) ?u32 {
    const bytes: i64 = @as(i64, @bitCast(to)) -% @as(i64, @bitCast(from));
    if (@rem(bytes, 4) != 0) return null;
    const words = @divExact(bytes, 4);
    if (words < -(1 << 25) or words >= (1 << 25)) return null;
    return 0x14000000 | (@as(u32, @truncate(@as(u64, @bitCast(words)))) & 0x03FFFFFF);
}

pub const Range = struct { start: usize, end: usize };

/// The free address nearest to `site` where `size` bytes fit and every byte stays in branch reach.
/// `low` and `high` bound the guest address space. `lookup.next(address)` gives the first range
/// that ends above `address`, or null. The search walks outward from the mapping of `site`
/// and asks for one range at a time.
pub fn placeIsland(lookup: anytype, site: usize, size: usize, low: usize, high: usize) ?usize {
    const reach_low = @max(low, site -| (branch_reach - size));
    const reach_high = @min(high, site +| (branch_reach - size));
    var lower = site;
    var upper = site;
    if (lookup.next(site)) |range| {
        if (range.start <= site) {
            lower = range.start;
            upper = range.end;
        }
    }
    const below = placeBelow(lookup, @min(lower, reach_high), size, reach_low);
    var bound = reach_high;
    if (below) |address| bound = @min(bound, site +| (site - address));
    const above = placeAbove(lookup, @max(upper, reach_low), size, bound, reach_high);
    if (below == null) return above;
    if (above == null) return below;
    return if (distance(above.?, site) < distance(below.?, site)) above else below;
}

/// The highest aligned block of `size` bytes that ends at or below `cursor` and is free.
fn placeBelow(lookup: anytype, start: usize, size: usize, reach_low: usize) ?usize {
    var cursor = start;
    while (cursor >= reach_low +| size) {
        const candidate = std.mem.alignBackward(usize, cursor - size, size);
        if (candidate < reach_low) return null;
        const range = lookup.next(candidate) orelse return candidate;
        if (range.start >= candidate + size) return candidate;
        cursor = range.start;
    }
    return null;
}

/// The lowest aligned block of `size` bytes that starts at or above `cursor` and is free.
/// The search ends when a block starts at `bound` or higher.
fn placeAbove(lookup: anytype, start: usize, size: usize, bound: usize, reach_high: usize) ?usize {
    var cursor = start;
    while (true) {
        const candidate = std.mem.alignForward(usize, cursor, size);
        if (candidate >= bound or candidate +| size > reach_high) return null;
        const range = lookup.next(candidate) orelse return candidate;
        if (range.start >= candidate + size) return candidate;
        cursor = range.end;
    }
}

fn distance(a: usize, b: usize) usize {
    return if (a > b) a - b else b - a;
}

pub const Site = struct { address: usize, original: u32, slot: usize };
const Island = struct { base: usize, size: usize, used: usize };

pub const skip_limit = 64;

pub const Table = struct {
    islands: std.ArrayList(Island) = .empty,
    sites: std.ArrayList(Site) = .empty,
    // The position in `sites` of each site address.
    site_index: std.AutoHashMapUnmanaged(usize, usize) = .empty,
    // Sites that cannot be patched. A trap at one of them is only emulated.
    skipped: std.ArrayList(usize) = .empty,

    pub fn deinit(self: *Table, allocator: std.mem.Allocator) void {
        self.islands.deinit(allocator);
        self.sites.deinit(allocator);
        self.site_index.deinit(allocator);
        self.skipped.deinit(allocator);
    }

    pub fn clone(self: *const Table, allocator: std.mem.Allocator) !Table {
        var islands = try self.islands.clone(allocator);
        errdefer islands.deinit(allocator);
        var sites = try self.sites.clone(allocator);
        errdefer sites.deinit(allocator);
        var site_index = try self.site_index.clone(allocator);
        errdefer site_index.deinit(allocator);
        return .{
            .islands = islands,
            .sites = sites,
            .site_index = site_index,
            .skipped = try self.skipped.clone(allocator),
        };
    }

    /// Remember a site that cannot be patched. A full set keeps only the first sites.
    pub fn skip(self: *Table, allocator: std.mem.Allocator, site: usize) void {
        if (self.isSkipped(site) or self.skipped.items.len >= skip_limit) return;
        self.skipped.append(allocator, site) catch {};
    }

    pub fn isSkipped(self: *const Table, site: usize) bool {
        return std.mem.indexOfScalar(usize, self.skipped.items, site) != null;
    }

    /// Forget the skipped sites in [start, end).
    pub fn clearSkipped(self: *Table, start: usize, end: usize) void {
        var index: usize = 0;
        while (index < self.skipped.items.len) {
            const site = self.skipped.items[index];
            if (site >= start and site < end) {
                _ = self.skipped.swapRemove(index);
            } else {
                index += 1;
            }
        }
    }

    /// Reserve `size` bytes for a slot in branch reach of `site`. The last word of the slot returns to `site + 4`.
    pub fn slotFor(self: *Table, site: usize, size: usize) ?usize {
        for (self.islands.items) |*island| {
            if (island.used + size > island.size) continue;
            const slot = island.base + island.used;
            if (branch(site, slot) == null or branch(slot + size - 4, site + 4) == null) continue;
            island.used += size;
            return slot;
        }
        return null;
    }

    pub fn addIsland(self: *Table, allocator: std.mem.Allocator, base: usize, size: usize) !void {
        try self.islands.append(allocator, .{ .base = base, .size = size, .used = 0 });
    }

    /// A second record for the same address replaces the first.
    pub fn record(self: *Table, allocator: std.mem.Allocator, site: usize, original: u32, slot: usize) !void {
        const entry: Site = .{ .address = site, .original = original, .slot = slot };
        if (self.site_index.get(site)) |index| {
            self.sites.items[index] = entry;
            return;
        }
        try self.sites.ensureUnusedCapacity(allocator, 1);
        try self.site_index.ensureUnusedCapacity(allocator, 1);
        self.site_index.putAssumeCapacity(site, self.sites.items.len);
        self.sites.appendAssumeCapacity(entry);
    }

    pub fn siteAt(self: *const Table, site: usize) ?Site {
        const index = self.site_index.get(site) orelse return null;
        return self.sites.items[index];
    }

    pub fn forget(self: *Table, site: usize) void {
        if (self.site_index.get(site)) |index| self.removeAt(index);
    }

    fn removeAt(self: *Table, index: usize) void {
        const removed = self.sites.swapRemove(index);
        _ = self.site_index.remove(removed.address);
        if (index < self.sites.items.len) {
            self.site_index.putAssumeCapacity(self.sites.items[index].address, index);
        }
    }

    /// The base of an island that overlaps [start, end).
    pub fn islandIn(self: *const Table, start: usize, end: usize) ?usize {
        for (self.islands.items) |island| {
            if (island.base < end and start < island.base + island.size) return island.base;
        }
        return null;
    }

    /// Remove and return the sites that branch into the island at `base`.
    /// The table keeps its sites when the allocation fails.
    pub fn takeSites(self: *Table, allocator: std.mem.Allocator, base: usize) ![]Site {
        var size: usize = 0;
        for (self.islands.items) |island| {
            if (island.base == base) size = island.size;
        }
        var count: usize = 0;
        for (self.sites.items) |site| {
            if (site.slot >= base and site.slot < base + size) count += 1;
        }
        const taken = try allocator.alloc(Site, count);
        var filled: usize = 0;
        var index: usize = 0;
        while (index < self.sites.items.len) {
            const site = self.sites.items[index];
            if (site.slot >= base and site.slot < base + size) {
                taken[filled] = site;
                filled += 1;
                self.removeAt(index);
            } else {
                index += 1;
            }
        }
        return taken;
    }

    pub fn removeIsland(self: *Table, base: usize) void {
        for (self.islands.items, 0..) |island, index| {
            if (island.base == base) {
                _ = self.islands.swapRemove(index);
                return;
            }
        }
    }
};

test "ldapur and stlur get plain access with barriers" {
    var buffer: [max_body_words]u32 = undefined;
    // ldapur x1, [x2, #-8]
    const load: u32 = 0xD9400000 | (0x1F8 << 12) | (2 << 5) | 1;
    const load_slot = slotBody(load, &buffer).?;
    try std.testing.expectEqual(@as(u32, 0xF8400000 | (0x1F8 << 12) | (2 << 5) | 1), load_slot[0]);
    try std.testing.expectEqual(dmb_ishld, load_slot[1]);
    // stlur w3, [sp, #4]
    const store: u32 = 0x99000000 | (4 << 12) | (31 << 5) | 3;
    const store_slot = slotBody(store, &buffer).?;
    try std.testing.expectEqual(dmb_ish, store_slot[0]);
    try std.testing.expectEqual(@as(u32, 0xB8000000 | (4 << 12) | (31 << 5) | 3), store_slot[1]);
    // ldapursb x0, [x1] keeps the sign extension.
    try std.testing.expectEqual(@as(u32, 0x38800020), slotBody(0x19800020, &buffer).?[0]);
    try std.testing.expect(slotBody(0xF8400020, &buffer) == null);
}

test "branch reach is plus or minus 128 MB" {
    try std.testing.expectEqual(@as(?u32, 0x14000001), branch(0x1000, 0x1004));
    try std.testing.expectEqual(@as(?u32, 0x17FFFFFF), branch(0x1004, 0x1000));
    try std.testing.expect(branch(0x1000, 0x1000 + branch_reach) == null);
    try std.testing.expect(branch(0x1000, 0x1002) == null);
}

test "an island goes in the nearest gap in reach" {
    const page = 0x10000;
    const used = [_]Range{ .{ .start = 0x100000000, .end = 0x100800000 }, .{ .start = 0x100810000, .end = 0x110000000 } };
    const site = 0x100400000;
    const island = placeIsland(Slice{ .ranges = &used }, site, page, 0x10000, 0x7FFFFFFFFFFF).?;
    try std.testing.expectEqual(@as(usize, 0x100800000), island);
    const full = [_]Range{.{ .start = 0, .end = 0x7FFFFFFFFFFF }};
    try std.testing.expect(placeIsland(Slice{ .ranges = &full }, site, page, 0x10000, 0x7FFFFFFFFFFF) == null);
}

test "slots fill and sites come back for revert" {
    const allocator = std.testing.allocator;
    var table: Table = .{};
    defer table.deinit(allocator);
    try table.addIsland(allocator, 0x200000, 32);
    const first = table.slotFor(0x210000, 12).?;
    const second = table.slotFor(0x210004, 12).?;
    try std.testing.expect(table.slotFor(0x210008, 12) == null);
    try table.record(allocator, 0x210000, 1, first);
    try table.record(allocator, 0x210004, 2, second);
    try std.testing.expectEqual(@as(?usize, 0x200000), table.islandIn(0x1F0000, 0x200010));
    const sites = try table.takeSites(allocator, 0x200000);
    defer allocator.free(sites);
    try std.testing.expectEqual(@as(usize, 2), sites.len);
    table.removeIsland(0x200000);
    try std.testing.expect(table.islandIn(0, std.math.maxInt(usize)) == null);
}

test "slotBody keeps every field for each size" {
    var buffer: [max_body_words]u32 = undefined;
    const fields: u32 = (0x1A5 << 12) | (7 << 5) | 9;
    for ([_]u32{ 0, 1, 2, 3 }) |size| {
        const load_slot = slotBody(0x19400000 | (size << 30) | fields, &buffer).?;
        try std.testing.expectEqual(0x38400000 | (size << 30) | fields, load_slot[0]);
        try std.testing.expectEqual(dmb_ishld, load_slot[1]);
        const store_slot = slotBody(0x19000000 | (size << 30) | fields, &buffer).?;
        try std.testing.expectEqual(dmb_ish, store_slot[0]);
        try std.testing.expectEqual(0x38000000 | (size << 30) | fields, store_slot[1]);
    }
}

test "slotBody rejects invalid size and opc pairs" {
    var buffer: [max_body_words]u32 = undefined;
    try std.testing.expect(slotBody(0x19800000 | (3 << 30), &buffer) == null);
    try std.testing.expect(slotBody(0x19C00000 | (2 << 30), &buffer) == null);
    try std.testing.expect(slotBody(0x19C00000 | (3 << 30), &buffer) == null);
    try std.testing.expect(slotBody(0x19800000 | (2 << 30), &buffer) != null);
    try std.testing.expect(slotBody(0x19C00000 | (1 << 30), &buffer) != null);
}

test "branch accepts and rejects the exact edges" {
    const from: usize = 0x20000000;
    try std.testing.expectEqual(@as(?u32, 0x15FFFFFF), branch(from, from + branch_reach - 4));
    try std.testing.expect(branch(from, from + branch_reach) == null);
    try std.testing.expectEqual(@as(?u32, 0x16000000), branch(from, from - branch_reach));
    try std.testing.expect(branch(from, from - branch_reach - 4) == null);
}

test "placeIsland aligns inside gaps with unaligned bounds" {
    const size = 0x10000;
    const low = 0x1000;
    const high = 0x7FFFFFFFFFFF;
    const above = [_]Range{ .{ .start = 0, .end = 0x100000 }, .{ .start = 0x120800, .end = 0x200000 } };
    try std.testing.expectEqual(@as(?usize, 0x110000), placeIsland(Slice{ .ranges = &above }, 0x121000, size, low, high));
    const inside = [_]Range{ .{ .start = 0, .end = 0x108000 }, .{ .start = 0x130800, .end = 0x200000 } };
    try std.testing.expectEqual(@as(?usize, 0x110000), placeIsland(Slice{ .ranges = &inside }, 0x107000, size, low, high));
    const below = [_]Range{.{ .start = 0x10000, .end = 0x108000 }};
    try std.testing.expectEqual(@as(?usize, 0x110000), placeIsland(Slice{ .ranges = &below }, 0x20000, size, low, high));
    const last = [_]Range{.{ .start = 0, .end = 0x1000800 }};
    try std.testing.expectEqual(@as(?usize, 0x1010000), placeIsland(Slice{ .ranges = &last }, 0x1000000, size, low, high));
    const small = [_]Range{ .{ .start = 0, .end = 0x108000 }, .{ .start = 0x118000, .end = 0x7FFFFFFFFFFF } };
    try std.testing.expect(placeIsland(Slice{ .ranges = &small }, 0x110000, size, low, high) == null);
}

test "placeIsland finds the same gap as a scan of every range" {
    var prng = std.Random.DefaultPrng.init(0x5eed);
    const random = prng.random();
    const size = 0x10000;
    var ranges: [64]Range = undefined;
    for (0..200) |_| {
        var cursor: usize = 0x100000000;
        var count: usize = 0;
        while (count < ranges.len) : (count += 1) {
            cursor += random.intRangeAtMost(usize, 0, 12) * 0x10000 + random.intRangeAtMost(usize, 0, 3) * 0x1000;
            const length = random.intRangeAtMost(usize, 1, 6) * 0x1000 + random.intRangeAtMost(usize, 0, 3) * 0x10000;
            ranges[count] = .{ .start = cursor, .end = cursor + length };
            cursor += length;
        }
        const pick = ranges[random.uintLessThan(usize, ranges.len)];
        const site = pick.start + random.uintLessThan(usize, pick.end - pick.start);
        const used = ranges[0..count];
        const got = placeIsland(Slice{ .ranges = used }, site, size, 0x100000000, 0x7FFFFFFF0000);
        const want = placeIslandScan(used, site, size, 0x100000000, 0x7FFFFFFF0000);
        try std.testing.expectEqual(want == null, got == null);
        if (want) |address| try std.testing.expectEqual(distance(address, site), distance(got.?, site));
    }
}

test "slotFor skips an island out of reach" {
    const allocator = std.testing.allocator;
    var table: Table = .{};
    defer table.deinit(allocator);
    try table.addIsland(allocator, 0x40000000, 32);
    try table.addIsland(allocator, 0x1000, 32);
    try std.testing.expectEqual(@as(?usize, 0x1000), table.slotFor(0x2000, 12));
    try std.testing.expectEqual(@as(?usize, 0x100C), table.slotFor(0x2000, 12));
    try std.testing.expect(table.slotFor(0x2000, 12) == null);
}

test "takeSites keeps the sites when the allocation fails" {
    const allocator = std.testing.allocator;
    var table: Table = .{};
    defer table.deinit(allocator);
    try table.addIsland(allocator, 0x200000, 32);
    try table.record(allocator, 0x210000, 1, 0x200000);
    try table.record(allocator, 0x210004, 2, 0x200010);
    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, table.takeSites(failing.allocator(), 0x200000));
    try std.testing.expectEqual(@as(usize, 2), table.sites.items.len);
    const sites = try table.takeSites(allocator, 0x200000);
    defer allocator.free(sites);
    try std.testing.expectEqual(@as(usize, 2), sites.len);
    try std.testing.expectEqual(@as(usize, 0), table.sites.items.len);
}

test "many sites are found, forgotten and taken by address" {
    const allocator = std.testing.allocator;
    var table: Table = .{};
    defer table.deinit(allocator);
    try table.addIsland(allocator, 0x200000, 0x10000);
    const count = 20000;
    for (0..count) |index| {
        const slot: usize = if (index % 2 == 0) 0x200000 + index else 0x400000 + index;
        try table.record(allocator, 0x1000000 + index * 4, @intCast(index), slot);
    }
    for (0..count) |index| {
        try std.testing.expectEqual(@as(u32, @intCast(index)), table.siteAt(0x1000000 + index * 4).?.original);
    }
    for (0..count / 4) |index| table.forget(0x1000000 + index * 8);
    try std.testing.expectEqual(@as(usize, count - count / 4), table.sites.items.len);
    for (0..count) |index| {
        const found = table.siteAt(0x1000000 + index * 4);
        try std.testing.expectEqual(!(index % 2 == 0 and index / 2 < count / 4), found != null);
    }
    var copy = try table.clone(allocator);
    defer copy.deinit(allocator);
    const taken = try table.takeSites(allocator, 0x200000);
    defer allocator.free(taken);
    for (taken) |site| try std.testing.expect(table.siteAt(site.address) == null);
    try std.testing.expectEqual(copy.sites.items.len - taken.len, table.sites.items.len);
    for (table.sites.items) |site| try std.testing.expectEqual(site.slot, table.siteAt(site.address).?.slot);
    try std.testing.expect(copy.siteAt(taken[0].address) != null);
}

test "a second record for a site replaces the first" {
    var table: Table = .{};
    defer table.deinit(std.testing.allocator);
    try table.record(std.testing.allocator, 0x1000, 1, 0x2000);
    try table.record(std.testing.allocator, 0x1000, 2, 0x2010);
    try std.testing.expectEqual(@as(usize, 1), table.sites.items.len);
    try std.testing.expectEqual(@as(u32, 2), table.siteAt(0x1000).?.original);
    table.forget(0x1000);
    try std.testing.expect(table.siteAt(0x1000) == null);
}

test "skipped sites clear by range and stay bounded" {
    const allocator = std.testing.allocator;
    var table: Table = .{};
    defer table.deinit(allocator);
    table.skip(allocator, 0x1000);
    table.skip(allocator, 0x1000);
    table.skip(allocator, 0x2000);
    try std.testing.expectEqual(@as(usize, 2), table.skipped.items.len);
    try std.testing.expect(table.isSkipped(0x1000));
    var copy = try table.clone(allocator);
    defer copy.deinit(allocator);
    table.clearSkipped(0x1800, 0x3000);
    try std.testing.expect(table.isSkipped(0x1000));
    try std.testing.expect(!table.isSkipped(0x2000));
    try std.testing.expect(copy.isSkipped(0x2000));
    table.clearSkipped(0, 0x1001);
    try std.testing.expectEqual(@as(usize, 0), table.skipped.items.len);
    for (0..skip_limit + 10) |index| table.skip(allocator, 0x10000 + index * 4);
    try std.testing.expectEqual(skip_limit, table.skipped.items.len);
}

test "slots of different sizes share an island" {
    const allocator = std.testing.allocator;
    var table: Table = .{};
    defer table.deinit(allocator);
    try table.addIsland(allocator, 0x200000, 64);
    try std.testing.expectEqual(@as(?usize, 0x200000), table.slotFor(0x210000, 12));
    try std.testing.expectEqual(@as(?usize, 0x20000C), table.slotFor(0x210004, 36));
    try std.testing.expectEqual(@as(?usize, 0x200030), table.slotFor(0x210008, 16));
    try std.testing.expect(table.slotFor(0x21000C, 4) == null);
}

test "slotBody covers the sha families and leaves fjcvtzs alone" {
    var buffer: [max_body_words]u32 = undefined;
    // eor3 v0, v1, v2, v3 needs no spill.
    try std.testing.expectEqual(@as(usize, 2), slotBody(0xCE020C20, &buffer).?.len);
    // sha512h q0, q1, v2.2d
    try std.testing.expect(slotBody(0xCE628020, &buffer).?.len > 2);
    // fjcvtzs w0, d1
    try std.testing.expect(slotBody(0x1E7E0020, &buffer) == null);
}

/// A lookup over a sorted slice of ranges.
const Slice = struct {
    ranges: []const Range,

    fn next(self: Slice, address: usize) ?Range {
        for (self.ranges) |range| {
            if (range.end > address) return range;
        }
        return null;
    }
};

fn placeIslandScan(used: []const Range, site: usize, size: usize, low: usize, high: usize) ?usize {
    const reach_low = @max(low, site -| (branch_reach - size));
    const reach_high = @min(high, site +| (branch_reach - size));
    var best: ?usize = null;
    var gap_start = reach_low;
    for (used) |range| {
        considerGap(gap_start, @min(range.start, reach_high), site, size, &best);
        gap_start = @max(gap_start, range.end);
        if (gap_start >= reach_high) return best;
    }
    considerGap(gap_start, reach_high, site, size, &best);
    return best;
}

fn considerGap(gap_start: usize, gap_end: usize, site: usize, size: usize, best: *?usize) void {
    if (gap_end <= gap_start or gap_end - gap_start < size) return;
    const first = std.mem.alignForward(usize, gap_start, size);
    const last = std.mem.alignBackward(usize, gap_end - size, size);
    if (first > last) return;
    const below = std.math.clamp(std.mem.alignBackward(usize, site, size), first, last);
    const above = std.math.clamp(std.mem.alignForward(usize, site, size), first, last);
    for ([_]usize{ below, above }) |candidate| {
        if (best.* == null or distance(candidate, site) < distance(best.*.?, site)) best.* = candidate;
    }
}
