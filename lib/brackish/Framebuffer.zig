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

    pub fn notifyPresent(self: Session) void {
        const fd = self.present_fd orelse return;
        const count: u64 = 1;
        while (linux.errno(linux.write(fd, std.mem.asBytes(&count), @sizeOf(u64))) == .INTR) {}
    }
};

const std = @import("std");
const linux = std.os.linux;
const memory_backing = @import("MachMemoryBacking.zig");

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
