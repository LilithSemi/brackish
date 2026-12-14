//! Branch islands for arm64 instructions that the host does not have. A trapping
//! site gets a branch to a slot that does the same work with host instructions.

const std = @import("std");
const isLoadAcquireUnscaled = @import("ArmEmulation.zig").isLoadAcquireUnscaled;

pub const slot_size: usize = 16;
const branch_reach: usize = 128 * 1024 * 1024;
const dmb_ish: u32 = 0xD5033BBF;
const dmb_ishld: u32 = 0xD50339BF;

/// The third word is filled with the return branch by the caller.
pub fn slotWords(word: u32) ?[3]u32 {
    if (!isLoadAcquireUnscaled(word)) return null;
    const plain = (word & 0xC0FFFFFF) | 0x38000000;
    const store = word >> 22 & 3 == 0;
    return if (store) .{ dmb_ish, plain, 0 } else .{ plain, dmb_ishld, 0 };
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
/// `low` and `high` bound the guest address space.
pub fn placeIsland(used: []const Range, site: usize, size: usize, low: usize, high: usize) ?usize {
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

fn distance(a: usize, b: usize) usize {
    return if (a > b) a - b else b - a;
}

pub const Site = struct { address: usize, original: u32, slot: usize };
const Island = struct { base: usize, size: usize, used: usize };

pub const skip_limit = 64;

pub const Table = struct {
    islands: std.ArrayList(Island) = .empty,
    sites: std.ArrayList(Site) = .empty,
    // Sites that cannot be patched. A trap at one of them is only emulated.
    skipped: std.ArrayList(usize) = .empty,

    pub fn deinit(self: *Table, allocator: std.mem.Allocator) void {
        self.islands.deinit(allocator);
        self.sites.deinit(allocator);
        self.skipped.deinit(allocator);
    }

    pub fn clone(self: *const Table, allocator: std.mem.Allocator) !Table {
        var islands = try self.islands.clone(allocator);
        errdefer islands.deinit(allocator);
        var sites = try self.sites.clone(allocator);
        errdefer sites.deinit(allocator);
        return .{ .islands = islands, .sites = sites, .skipped = try self.skipped.clone(allocator) };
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

    /// Reserve a slot in branch reach of `site`.
    pub fn slotFor(self: *Table, site: usize) ?usize {
        for (self.islands.items) |*island| {
            if (island.used + slot_size > island.size) continue;
            const slot = island.base + island.used;
            if (branch(site, slot) == null or branch(slot + 8, site + 4) == null) continue;
            island.used += slot_size;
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
        if (self.siteIndex(site)) |index| {
            self.sites.items[index] = entry;
            return;
        }
        try self.sites.append(allocator, entry);
    }

    pub fn siteAt(self: *const Table, site: usize) ?Site {
        const index = self.siteIndex(site) orelse return null;
        return self.sites.items[index];
    }

    pub fn forget(self: *Table, site: usize) void {
        if (self.siteIndex(site)) |index| _ = self.sites.swapRemove(index);
    }

    fn siteIndex(self: *const Table, site: usize) ?usize {
        for (self.sites.items, 0..) |entry, index| {
            if (entry.address == site) return index;
        }
        return null;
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
                _ = self.sites.swapRemove(index);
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
    // ldapur x1, [x2, #-8]
    const load: u32 = 0xD9400000 | (0x1F8 << 12) | (2 << 5) | 1;
    const load_slot = slotWords(load).?;
    try std.testing.expectEqual(@as(u32, 0xF8400000 | (0x1F8 << 12) | (2 << 5) | 1), load_slot[0]);
    try std.testing.expectEqual(dmb_ishld, load_slot[1]);
    // stlur w3, [sp, #4]
    const store: u32 = 0x99000000 | (4 << 12) | (31 << 5) | 3;
    const store_slot = slotWords(store).?;
    try std.testing.expectEqual(dmb_ish, store_slot[0]);
    try std.testing.expectEqual(@as(u32, 0xB8000000 | (4 << 12) | (31 << 5) | 3), store_slot[1]);
    // ldapursb x0, [x1] keeps the sign extension.
    try std.testing.expectEqual(@as(u32, 0x38800020), slotWords(0x19800020).?[0]);
    try std.testing.expect(slotWords(0xF8400020) == null);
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
    const island = placeIsland(&used, site, page, 0x10000, 0x7FFFFFFFFFFF).?;
    try std.testing.expectEqual(@as(usize, 0x100800000), island);
    const full = [_]Range{.{ .start = 0, .end = 0x7FFFFFFFFFFF }};
    try std.testing.expect(placeIsland(&full, site, page, 0x10000, 0x7FFFFFFFFFFF) == null);
}

test "slots fill and sites come back for revert" {
    const allocator = std.testing.allocator;
    var table: Table = .{};
    defer table.deinit(allocator);
    try table.addIsland(allocator, 0x200000, 32);
    const first = table.slotFor(0x210000).?;
    const second = table.slotFor(0x210004).?;
    try std.testing.expect(table.slotFor(0x210008) == null);
    try table.record(allocator, 0x210000, 1, first);
    try table.record(allocator, 0x210004, 2, second);
    try std.testing.expectEqual(@as(?usize, 0x200000), table.islandIn(0x1F0000, 0x200010));
    const sites = try table.takeSites(allocator, 0x200000);
    defer allocator.free(sites);
    try std.testing.expectEqual(@as(usize, 2), sites.len);
    table.removeIsland(0x200000);
    try std.testing.expect(table.islandIn(0, std.math.maxInt(usize)) == null);
}

test "slotWords keeps every field for each size" {
    const fields: u32 = (0x1A5 << 12) | (7 << 5) | 9;
    for ([_]u32{ 0, 1, 2, 3 }) |size| {
        const load_slot = slotWords(0x19400000 | (size << 30) | fields).?;
        try std.testing.expectEqual(0x38400000 | (size << 30) | fields, load_slot[0]);
        try std.testing.expectEqual(dmb_ishld, load_slot[1]);
        const store_slot = slotWords(0x19000000 | (size << 30) | fields).?;
        try std.testing.expectEqual(dmb_ish, store_slot[0]);
        try std.testing.expectEqual(0x38000000 | (size << 30) | fields, store_slot[1]);
    }
}

test "slotWords rejects invalid size and opc pairs" {
    try std.testing.expect(slotWords(0x19800000 | (3 << 30)) == null);
    try std.testing.expect(slotWords(0x19C00000 | (2 << 30)) == null);
    try std.testing.expect(slotWords(0x19C00000 | (3 << 30)) == null);
    try std.testing.expect(slotWords(0x19800000 | (2 << 30)) != null);
    try std.testing.expect(slotWords(0x19C00000 | (1 << 30)) != null);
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
    try std.testing.expectEqual(@as(?usize, 0x110000), placeIsland(&above, 0x121000, size, low, high));
    const inside = [_]Range{ .{ .start = 0, .end = 0x108000 }, .{ .start = 0x130800, .end = 0x200000 } };
    try std.testing.expectEqual(@as(?usize, 0x110000), placeIsland(&inside, 0x10A000, size, low, high));
    const below = [_]Range{.{ .start = 0x10000, .end = 0x108000 }};
    try std.testing.expectEqual(@as(?usize, 0x110000), placeIsland(&below, 0x20000, size, low, high));
    const last = [_]Range{.{ .start = 0, .end = 0x1000000 }};
    try std.testing.expectEqual(@as(?usize, 0x1000000), placeIsland(&last, 0x1000800, size, low, high));
    const small = [_]Range{ .{ .start = 0, .end = 0x108000 }, .{ .start = 0x118000, .end = 0x7FFFFFFFFFFF } };
    try std.testing.expect(placeIsland(&small, 0x110000, size, low, high) == null);
}

test "slotFor skips an island out of reach" {
    const allocator = std.testing.allocator;
    var table: Table = .{};
    defer table.deinit(allocator);
    try table.addIsland(allocator, 0x40000000, 32);
    try table.addIsland(allocator, 0x1000, 32);
    try std.testing.expectEqual(@as(?usize, 0x1000), table.slotFor(0x2000));
    try std.testing.expectEqual(@as(?usize, 0x1010), table.slotFor(0x2000));
    try std.testing.expect(table.slotFor(0x2000) == null);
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
