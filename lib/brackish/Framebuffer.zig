// The initial virtual display uses an XRGB8888 framebuffer at the desktop's
// logical size. IOFramebuffer describes the aperture using byte strides.
pub const default_geometry: Geometry = .{ .width = 1280, .height = 800 };
pub const bytes_per_pixel = 4;

pub const Geometry = struct {
    width: u32,
    height: u32,

    pub fn stride(self: Geometry) u32 {
        return self.width * bytes_per_pixel;
    }

    pub fn byteLength(self: Geometry) u32 {
        return self.stride() * self.height;
    }
};

pub const Session = struct {
    fd: linux.fd_t,
    geometry: Geometry,
    present_fd: ?linux.fd_t = null,
    flip_buffers: ?FlipBuffers = null,
    flip_queue: ?*FlipQueue = null,
    flip_event_fd: ?linux.fd_t = null,

    pub fn notifyPresent(self: Session) void {
        const fd = self.present_fd orelse return;
        const count: u64 = 1;
        while (linux.errno(linux.write(fd, std.mem.asBytes(&count), @sizeOf(u64))) == .INTR) {}
    }
};

const std = @import("std");
const linux = std.os.linux;
const memory_backing = @import("MachMemoryBacking.zig");

/// Stored in shared memory inherited by the guest's syscall translator.
/// Only one frame can be in production or queued for host submission.
pub const FlipQueue = struct {
    states: u32 = 0,
    enabled: u32 = 1,
    event_fd: linux.fd_t = -1,

    pub const State = enum(u2) { free, drawing, queued, displayed };

    fn state(value: u32, index: u1) State {
        const shift: u5 = @as(u5, index) * 2;
        return @fromBackingInt(@intCast(@as(u2, @truncate(value >> shift))));
    }

    pub fn get(self: *const FlipQueue, index: u1) State {
        return state(@atomicLoad(u32, &self.states, .acquire), index);
    }

    pub fn isEnabled(self: *const FlipQueue) bool {
        return @atomicLoad(u32, &self.enabled, .acquire) != 0;
    }

    pub fn disable(self: *FlipQueue) void {
        @atomicStore(u32, &self.enabled, 0, .release);
    }

    pub fn notify(self: *const FlipQueue, event_fd: ?linux.fd_t) void {
        const count: u64 = 1;
        while (linux.errno(linux.write(event_fd orelse self.event_fd, std.mem.asBytes(&count), @sizeOf(u64))) == .INTR) {}
    }

    pub fn transition(self: *FlipQueue, index: u1, from: State, to: State) bool {
        const shift: u5 = @as(u5, index) * 2;
        var previous = @atomicLoad(u32, &self.states, .acquire);
        while (true) {
            if (state(previous, index) != from) return false;
            const other = state(previous, index ^ 1);
            if (to == .drawing and (other == .drawing or other == .queued)) return false;
            const next = (previous & ~(@as(u32, 3) << shift)) | (@as(u32, @backingInt(to)) << shift);
            previous = @cmpxchgWeak(u32, &self.states, previous, next, .acq_rel, .acquire) orelse return true;
        }
    }
};

test "flip buffers stay unavailable until released by the host" {
    var queue: FlipQueue = .{};
    try std.testing.expect(queue.transition(1, .free, .drawing));
    try std.testing.expect(!queue.transition(0, .free, .drawing));
    try std.testing.expect(queue.transition(1, .drawing, .queued));
    try std.testing.expect(!queue.transition(0, .free, .drawing));
    try std.testing.expect(queue.transition(1, .queued, .displayed));
    try std.testing.expect(queue.transition(0, .free, .drawing));
    try std.testing.expect(!queue.transition(1, .free, .drawing));
    try std.testing.expect(queue.transition(1, .displayed, .free));
    try std.testing.expectEqual(FlipQueue.State.free, queue.get(1));
}

pub const FlipBuffers = struct {
    geometry: Geometry,
    pitch: u32,
    descriptors: [2]linux.fd_t,

    // Argon's presenter currently imports linear, single-plane XRGB8888.
    pub const format: u32 = 0x34325258;

    pub fn init(device_path: [:0]const u8, geometry: Geometry) !FlipBuffers {
        const row_bytes = @as(u64, geometry.width) * bytes_per_pixel;
        if (geometry.width == 0 or geometry.height == 0 or row_bytes > std.math.maxInt(u32))
            return error.InvalidFramebufferGeometry;

        const opened = linux.openat(linux.AT.FDCWD, device_path, .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
        if (linux.errno(opened) != .SUCCESS) return error.ScanoutDeviceUnavailable;
        const device: linux.fd_t = @intCast(opened);
        // Closing the device drops its GEM handles. The exported descriptors
        // keep the buffers alive independently.
        defer _ = linux.close(device);

        var pair: FlipBuffers = .{ .geometry = geometry, .pitch = 0, .descriptors = .{ -1, -1 } };
        errdefer pair.deinit();
        for (&pair.descriptors) |*fd| {
            var create: CreateDumb = .{ .width = geometry.width, .height = geometry.height };
            if (linux.errno(linux.ioctl(device, linux.IOCTL.IOWR('d', 0xb2, CreateDumb), @intFromPtr(&create))) != .SUCCESS)
                return error.ScanoutAllocationFailed;
            if (create.pitch < row_bytes or @as(u64, create.pitch) * geometry.height > create.size or
                (pair.pitch != 0 and pair.pitch != create.pitch))
                return error.InvalidScanoutLayout;
            pair.pitch = create.pitch;

            var prime: PrimeHandle = .{ .handle = create.handle };
            if (linux.errno(linux.ioctl(device, linux.IOCTL.IOWR('d', 0x2d, PrimeHandle), @intFromPtr(&prime))) != .SUCCESS or prime.fd < 0)
                return error.ScanoutExportFailed;
            fd.* = prime.fd;
        }
        return pair;
    }

    pub fn deinit(self: FlipBuffers) void {
        for (self.descriptors) |fd| {
            if (fd >= 0) _ = linux.close(fd);
        }
    }

    const CreateDumb = extern struct {
        height: u32,
        width: u32,
        bpp: u32 = 32,
        flags: u32 = 0,
        handle: u32 = 0,
        pitch: u32 = 0,
        size: u64 = 0,
    };

    const PrimeHandle = extern struct {
        handle: u32,
        flags: u32 = @bitCast(@as(linux.O, .{ .CLOEXEC = true, .ACCMODE = .RDWR })), // DRM_CLOEXEC | DRM_RDWR
        fd: i32 = -1,
    };
};

pub const Backing = struct {
    session: Session,
    pixels: []const u8,

    pub fn createDescriptor() !linux.fd_t {
        return memory_backing.create();
    }

    pub fn map(fd: linux.fd_t, geometry: Geometry) !Backing {
        if (geometry.width == 0 or geometry.height == 0 or
            @as(u64, geometry.width) * bytes_per_pixel > std.math.maxInt(u32) or
            @as(u64, geometry.stride()) * geometry.height > std.math.maxInt(u32))
            return error.InvalidFramebufferGeometry;
        const length = geometry.byteLength();
        try memory_backing.sizeAndSeal(fd, length);
        const address = linux.mmap(null, length, .{ .READ = true }, .{ .TYPE = .SHARED }, fd, 0);
        if (linux.errno(address) != .SUCCESS) return error.FramebufferMappingFailed;
        const pixels: [*]const u8 = @ptrFromInt(address);
        return .{ .session = .{ .fd = fd, .geometry = geometry }, .pixels = pixels[0..length] };
    }

    pub fn deinit(self: Backing) void {
        _ = linux.munmap(@constCast(self.pixels.ptr), self.pixels.len);
    }
};

test "framebuffer host mapping sees writes at both ends of the aperture" {
    const geometry: Geometry = .{ .width = 640, .height = 480 };
    const fd = try Backing.createDescriptor();
    defer _ = linux.close(fd);
    const backing = try Backing.map(fd, geometry);
    const length = geometry.byteLength();
    defer backing.deinit();
    const address = linux.mmap(null, length, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED }, backing.session.fd, 0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(address));
    const writer: [*]u8 = @ptrFromInt(address);
    defer _ = linux.munmap(writer, length);
    writer[0] = 0x12;
    writer[length - 1] = 0x34;
    try std.testing.expectEqual(@as(u8, 0x12), backing.pixels[0]);
    try std.testing.expectEqual(@as(u8, 0x34), backing.pixels[length - 1]);
}

pub const PixelInformation = extern struct {
    bytes_per_row: u32,
    bytes_per_plane: u32,
    bits_per_pixel: u32 = bytes_per_pixel * 8,
    pixel_type: u32 = 2, // kIORGBDirectPixels
    component_count: u32 = 3,
    bits_per_component: u32 = 8,
    component_masks: [16]u32 = .{ 0x00ff0000, 0x0000ff00, 0x000000ff } ++ @as([13]u32, @splat(0)),
    pixel_format: [64]u8 = "--------RRRRRRRRGGGGGGGGBBBBBBBB".* ++ @as([32]u8, @splat(0)),
    flags: u32 = 0,
    active_width: u32,
    active_height: u32,
    reserved: [2]u32 = @splat(0),

    pub fn init(geometry: Geometry) PixelInformation {
        return .{
            .bytes_per_row = geometry.stride(),
            .bytes_per_plane = geometry.byteLength(),
            .active_width = geometry.width,
            .active_height = geometry.height,
        };
    }
};

comptime {
    // IOPixelInformation's fixed-size result in the Darwin framebuffer ABI.
    if (@sizeOf(PixelInformation) != 172 or @offsetOf(PixelInformation, "active_width") != 156)
        @compileError("unexpected IOPixelInformation layout");
}
