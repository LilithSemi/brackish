const std = @import("std");
const linux = std.os.linux;
const DesktopInput = @This();

keyboard: linux.fd_t,
mouse: linux.fd_t,
sequence: u32 = 0,
buttons: u8 = 0,
pressed_keys: std.StaticBitSet(128) = .empty,
x: u16 = 0,
y: u16 = 0,

const KeyboardEvent = extern struct {
    sequence: u32,
    usage: u8,
    down: u8,
    reserved: [2]u8 = .{ 0, 0 },
};

const MouseEvent = extern struct {
    sequence: u32,
    mouse_index: u8 = 0,
    buttons: u8,
    dx: u8,
    dy: u8,
    wheel: i8,
    flags: u8 = 1,
    abs_y: u16,
};

pub fn init(io: std.Io, workspace: []const u8, allocator: std.mem.Allocator) !DesktopInput {
    const path = try std.fs.path.join(allocator, &.{ workspace, "input" });
    defer allocator.free(path);
    const directory = try std.Io.Dir.cwd().createDirPathOpen(io, path, .{ .permissions = .fromMode(0o700) });
    defer directory.close(io);
    return openDevices(directory.handle, true);
}

pub fn open(io: std.Io, workspace: []const u8, allocator: std.mem.Allocator) !DesktopInput {
    const path = try std.fs.path.join(allocator, &.{ workspace, "input" });
    defer allocator.free(path);
    const directory = try std.Io.Dir.cwd().openDir(io, path, .{ .follow_symlinks = false });
    defer directory.close(io);
    return openDevices(directory.handle, false);
}

fn openDevices(directory: linux.fd_t, create: bool) !DesktopInput {
    const keyboard = try openFifo(directory, "usb_hid_kbd", create);
    errdefer _ = linux.close(keyboard);
    return .{ .keyboard = keyboard, .mouse = try openFifo(directory, "usb_hid_mouse", create) };
}

pub fn mountDevices(root: linux.fd_t, workspace: []const u8) !void {
    for ([_][:0]const u8{ "usb_hid_kbd", "usb_hid_mouse" }) |name| {
        var path: [linux.PATH_MAX]u8 = undefined;
        const source = try std.fmt.bufPrintSentinel(&path, "{s}/input/{s}", .{ workspace, name }, 0);
        try @import("overlay.zig").mountInputFifo(root, source, name);
    }
}

fn openFifo(dir: linux.fd_t, name: [:0]const u8, create: bool) !linux.fd_t {
    if (create) switch (linux.errno(linux.mknodat(dir, name, linux.S.IFIFO | 0o600, 0))) {
        .SUCCESS, .EXIST => {},
        else => return error.DesktopInputDeviceUnavailable,
    };
    const fd = linux.openat(dir, name, .{ .ACCMODE = .RDWR, .NONBLOCK = true, .CLOEXEC = true, .NOFOLLOW = true }, 0);
    if (linux.errno(fd) != .SUCCESS) return error.DesktopInputDeviceUnavailable;
    const handle: linux.fd_t = @intCast(fd);
    errdefer _ = linux.close(handle);
    var stat: linux.Statx = undefined;
    if (linux.errno(linux.statx(handle, "", linux.AT.EMPTY_PATH, .{ .TYPE = true }, &stat)) != .SUCCESS or
        stat.mode & linux.S.IFMT != linux.S.IFIFO)
        return error.DesktopInputDeviceUnavailable;
    return handle;
}

pub fn deinit(self: DesktopInput) void {
    _ = linux.close(self.keyboard);
    _ = linux.close(self.mouse);
}

// PureDarwin's keyboard stream carries USB HID usage IDs. Lattice supplies
// evdev codes, so use the inverse of the guest seat's supported mapping.
const evdev_to_hid = blk: {
    var map: [128]u8 = @splat(0);
    for ([_][2]u8{
        .{ 1, 0x29 },   .{ 2, 0x1e },   .{ 3, 0x1f },   .{ 4, 0x20 },   .{ 5, 0x21 },   .{ 6, 0x22 },
        .{ 7, 0x23 },   .{ 8, 0x24 },   .{ 9, 0x25 },   .{ 10, 0x26 },  .{ 11, 0x27 },  .{ 12, 0x2d },
        .{ 13, 0x2e },  .{ 14, 0x2a },  .{ 15, 0x2b },  .{ 16, 0x14 },  .{ 17, 0x1a },  .{ 18, 0x08 },
        .{ 19, 0x15 },  .{ 20, 0x17 },  .{ 21, 0x1c },  .{ 22, 0x18 },  .{ 23, 0x0c },  .{ 24, 0x12 },
        .{ 25, 0x13 },  .{ 26, 0x2f },  .{ 27, 0x30 },  .{ 28, 0x28 },  .{ 29, 0xe0 },  .{ 30, 0x04 },
        .{ 31, 0x16 },  .{ 32, 0x07 },  .{ 33, 0x09 },  .{ 34, 0x0a },  .{ 35, 0x0b },  .{ 36, 0x0d },
        .{ 37, 0x0e },  .{ 38, 0x0f },  .{ 39, 0x33 },  .{ 40, 0x34 },  .{ 41, 0x35 },  .{ 42, 0xe1 },
        .{ 43, 0x31 },  .{ 44, 0x1d },  .{ 45, 0x1b },  .{ 46, 0x06 },  .{ 47, 0x19 },  .{ 48, 0x05 },
        .{ 49, 0x11 },  .{ 50, 0x10 },  .{ 51, 0x36 },  .{ 52, 0x37 },  .{ 53, 0x38 },  .{ 54, 0xe5 },
        .{ 55, 0x55 },  .{ 56, 0xe2 },  .{ 57, 0x2c },  .{ 58, 0x39 },  .{ 59, 0x3a },  .{ 60, 0x3b },
        .{ 61, 0x3c },  .{ 62, 0x3d },  .{ 63, 0x3e },  .{ 64, 0x3f },  .{ 65, 0x40 },  .{ 66, 0x41 },
        .{ 67, 0x42 },  .{ 68, 0x43 },  .{ 69, 0x53 },  .{ 71, 0x5f },  .{ 72, 0x60 },  .{ 73, 0x61 },
        .{ 74, 0x56 },  .{ 75, 0x5c },  .{ 76, 0x5d },  .{ 77, 0x5e },  .{ 78, 0x57 },  .{ 79, 0x59 },
        .{ 80, 0x5a },  .{ 81, 0x5b },  .{ 82, 0x62 },  .{ 83, 0x63 },  .{ 86, 0x64 },  .{ 87, 0x44 },
        .{ 88, 0x45 },  .{ 96, 0x58 },  .{ 97, 0xe4 },  .{ 98, 0x54 },  .{ 100, 0xe6 }, .{ 102, 0x4a },
        .{ 103, 0x52 }, .{ 104, 0x4b }, .{ 105, 0x50 }, .{ 106, 0x4f }, .{ 107, 0x4d }, .{ 108, 0x51 },
        .{ 109, 0x4e }, .{ 110, 0x49 }, .{ 111, 0x4c }, .{ 125, 0xe3 }, .{ 126, 0xe7 }, .{ 127, 0x65 },
    }) |entry| map[entry[0]] = entry[1];
    break :blk map;
};

pub fn keyHeld(self: *const DesktopInput, code: u32) bool {
    return code < evdev_to_hid.len and self.pressed_keys.isSet(code);
}

pub fn buttonHeld(self: *const DesktopInput, code: u32) bool {
    if (code < 0x110 or code > 0x112) return false;
    return self.buttons & (@as(u8, 1) << @intCast(code - 0x110)) != 0;
}

pub fn releaseHeld(self: *DesktopInput) void {
    var keys = self.pressed_keys.iterator(.{});
    while (keys.next()) |code| self.key(@intCast(code), false);
    if (self.buttons != 0) {
        const previous = self.buttons;
        self.buttons = 0;
        if (!self.sendMouse(0)) self.buttons = previous;
    }
}

pub fn key(self: *DesktopInput, code: u32, down: bool) void {
    if (code >= evdev_to_hid.len or evdev_to_hid[code] == 0) return;
    self.sequence +%= 1;
    const event: KeyboardEvent = .{ .sequence = self.sequence, .usage = evdev_to_hid[code], .down = @intFromBool(down) };
    if (writeRecord(self.keyboard, std.mem.asBytes(&event))) self.pressed_keys.setValue(code, down);
}

pub fn motion(self: *DesktopInput, x: f64, y: f64) void {
    self.x = @intFromFloat(@round(std.math.clamp(x, 0, 1) * 65535));
    self.y = @intFromFloat(@round(std.math.clamp(y, 0, 1) * 65535));
    _ = self.sendMouse(0);
}

pub fn button(self: *DesktopInput, code: u32, down: bool) void {
    if (code < 0x110 or code > 0x112) return;
    const mask = @as(u8, 1) << @intCast(code - 0x110);
    const previous = self.buttons;
    if (down) self.buttons |= mask else self.buttons &= ~mask;
    if (!self.sendMouse(0)) self.buttons = previous;
}

pub fn scroll(self: *DesktopInput, vertical: f64) void {
    if (vertical == 0) return;
    const steps = @max(1, @round(@abs(vertical) / 10));
    const wheel: i8 = @intFromFloat(@min(127, steps));
    _ = self.sendMouse(if (vertical > 0) -wheel else wheel);
}

fn sendMouse(self: *DesktopInput, wheel: i8) bool {
    self.sequence +%= 1;
    const event: MouseEvent = .{
        .sequence = self.sequence,
        .buttons = self.buttons,
        .dx = @truncate(self.x),
        .dy = @truncate(self.x >> 8),
        .wheel = wheel,
        .abs_y = self.y,
    };
    return writeRecord(self.mouse, std.mem.asBytes(&event));
}

fn writeRecord(fd: linux.fd_t, bytes: []const u8) bool {
    while (true) {
        const result = linux.write(fd, bytes.ptr, bytes.len);
        if (linux.errno(result) == .INTR) continue;
        return result == bytes.len;
    }
}

comptime {
    if (@sizeOf(KeyboardEvent) != 8 or @sizeOf(MouseEvent) != 12)
        @compileError("unexpected PureDarwin HID event layout");
}

test "deactivation releases delivered keys and buttons" {
    var keyboard: [2]linux.fd_t = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.pipe2(&keyboard, .{ .NONBLOCK = true })));
    defer for (keyboard) |fd| {
        _ = linux.close(fd);
    };
    var mouse: [2]linux.fd_t = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.pipe2(&mouse, .{ .NONBLOCK = true })));
    defer for (mouse) |fd| {
        _ = linux.close(fd);
    };
    var input: DesktopInput = .{ .keyboard = keyboard[1], .mouse = mouse[1] };
    input.key(42, true);
    input.button(0x110, true);
    input.releaseHeld();
    try std.testing.expect(!input.keyHeld(42));
    try std.testing.expect(!input.buttonHeld(0x110));

    var keys: [2]KeyboardEvent = undefined;
    var clicks: [2]MouseEvent = undefined;
    try std.testing.expectEqual(@sizeOf(@TypeOf(keys)), linux.read(keyboard[0], std.mem.asBytes(&keys), @sizeOf(@TypeOf(keys))));
    try std.testing.expectEqual(@sizeOf(@TypeOf(clicks)), linux.read(mouse[0], std.mem.asBytes(&clicks), @sizeOf(@TypeOf(clicks))));
    try std.testing.expectEqual(@as(u8, 0xe1), keys[1].usage);
    try std.testing.expectEqual(@as(u8, 0), keys[1].down);
    try std.testing.expectEqual(@as(u8, 0), clicks[1].buttons);
}
