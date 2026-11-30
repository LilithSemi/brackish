const std = @import("std");
const linux = std.os.linux;
const prism = @import("prism");
const Resource = prism.hal.Resource;

const Operation = enum(u32) { create = 1, clear, readback, destroy, draw, _ };
const max_dimension = 128;

// A single connected guest owns its image handles and GPU resources.
pub fn serve(client: linux.fd_t, gpa: std.mem.Allocator, io: std.Io) !void {
    const selected = prism.drivers.createBestDevice(gpa, io) orelse return error.PrismDeviceUnavailable;
    const device = selected.device;
    defer device.deinit();
    if (selected.driver.drm_driver == null) return error.PrismHardwareUnavailable;
    const context = try device.createContext();
    defer context.deinit();
    const Image = struct { id: u32, ptr: *Resource, size: usize, rendered: bool = false };
    var images: [8]?Image = @splat(null);
    defer for (images) |maybe| {
        if (maybe) |image| device.destroyResource(image.ptr);
    };
    var next_id: u32 = 1;
    var request: [16]u8 = undefined;
    while (try readRequest(client, &request)) {
        const op: Operation = @fromBackingInt(@intCast(std.mem.readInt(u32, request[0..4], .little)));
        const id = std.mem.readInt(u32, request[4..8], .little);
        if (op == .create) {
            const width = id;
            const height = std.mem.readInt(u32, request[8..12], .little);
            if (width == 0 or height == 0 or width > max_dimension or height > max_dimension or next_id == std.math.maxInt(u32)) {
                try respond(client, 1, 0);
                continue;
            }
            const slot = for (&images) |*entry| {
                if (entry.* == null) break entry;
            } else {
                try respond(client, 1, 0);
                continue;
            };
            const image = try device.createResource(.{ .image = .{ .width = width, .height = height, .format = .rgba8_unorm, .usage = .{ .render_target = true } } });
            slot.* = .{ .id = next_id, .ptr = image, .size = width * height * 4 };
            try respond(client, 0, next_id);
            next_id += 1;
            continue;
        }
        const slot = for (&images) |*entry| {
            if (entry.* != null and entry.*.?.id == id) break entry;
        } else {
            if (op == .draw) return error.InvalidImage;
            try respond(client, 2, 0);
            continue;
        };
        const image = &slot.*.?;
        switch (op) {
            .draw => {
                var sizes: [12]u8 = undefined;
                if (!try readRequest(client, &sizes)) return error.PartialRequest;
                const vs_len = std.mem.readInt(u32, sizes[0..4], .little);
                const fs_len = std.mem.readInt(u32, sizes[4..8], .little);
                const count = std.mem.readInt(u32, sizes[8..12], .little);
                if (vs_len < 20 or fs_len < 20 or vs_len > 65536 or fs_len > 65536 or vs_len % 4 != 0 or fs_len % 4 != 0 or count == 0 or count > 3072 or count % 3 != 0) return error.InvalidDraw;
                const decoded = try gpa.alloc(u8, vs_len + fs_len + count * 8);
                defer gpa.free(decoded);
                if (!try readRequest(client, decoded)) return error.PartialRequest;
                if (std.mem.readInt(u32, decoded[0..4], .little) != 0x07230203 or
                    std.mem.readInt(u32, decoded[vs_len..][0..4], .little) != 0x07230203)
                    return error.InvalidDraw;
                const vs = try device.createShaderModule(.{ .stage = .vertex, .code = decoded[0..vs_len] });
                defer device.destroyShaderModule(vs);
                const fs = try device.createShaderModule(.{ .stage = .fragment, .code = decoded[vs_len..][0..fs_len] });
                defer device.destroyShaderModule(fs);
                const pipeline = try device.createPipeline(.{
                    .vertex = vs,
                    .fragment = fs,
                    .color_format = .rgba8_unorm,
                    .vertex_layout = .{ .stride = 8, .attributes = &.{.{ .location = 0, .format = .r32g32_float, .offset = 0 }} },
                });
                defer device.destroyPipeline(pipeline);
                const vertices = decoded[vs_len + fs_len ..];
                const buffer = try device.createResource(.{ .buffer = .{ .size = vertices.len, .usage = .{ .vertex = true } } });
                defer device.destroyResource(buffer);
                const mapped = try device.mapResource(buffer);
                @memcpy(mapped[0..vertices.len], vertices);
                const commands = try context.beginCommands();
                defer commands.deinit();
                const color = request[8..12];
                try commands.setRenderTarget(image.ptr);
                try commands.clear(.{ .r = unit(color[0]), .g = unit(color[1]), .b = unit(color[2]), .a = unit(color[3]) });
                try commands.bindPipeline(pipeline);
                try commands.bindVertexBuffer(buffer);
                try commands.draw(count, 0);
                try context.submit(commands);
                image.rendered = true;
                try respond(client, 0, 0);
            },
            .clear => {
                const color = request[8..12];
                const commands = try context.beginCommands();
                defer commands.deinit();
                try commands.setRenderTarget(image.ptr);
                try commands.clear(.{ .r = unit(color[0]), .g = unit(color[1]), .b = unit(color[2]), .a = unit(color[3]) });
                try context.submit(commands);
                image.rendered = true;
                try respond(client, 0, 0);
            },
            .readback => {
                if (!image.rendered) {
                    try respond(client, 1, 0);
                    continue;
                }
                const pixels = try device.mapResource(image.ptr);
                defer device.unmapResource(image.ptr);
                if (pixels.len < image.size) return error.IncompleteReadback;
                try respond(client, 0, @intCast(image.size));
                try writeAll(client, pixels[0..image.size]);
            },
            .destroy => {
                device.destroyResource(image.ptr);
                slot.* = null;
                try respond(client, 0, 0);
            },
            else => try respond(client, 1, 0),
        }
    }
}

fn readRequest(fd: linux.fd_t, bytes: []u8) !bool {
    var done: usize = 0;
    while (done < bytes.len) {
        const count = linux.read(fd, bytes[done..].ptr, bytes.len - done);
        if (linux.errno(count) == .INTR) continue;
        try check(count);
        if (count == 0) return if (done == 0) false else error.PartialRequest;
        done += count;
    }
    return true;
}
fn writeAll(fd: linux.fd_t, bytes: []const u8) !void {
    var rest = bytes;
    while (rest.len != 0) {
        const count = linux.sendto(fd, rest.ptr, rest.len, linux.MSG.NOSIGNAL, null, 0);
        if (linux.errno(count) == .INTR) continue;
        try check(count);
        if (count == 0) return error.WriteFailed;
        rest = rest[count..];
    }
}
fn respond(fd: linux.fd_t, status: u32, value: u32) !void {
    var reply: [8]u8 = undefined;
    std.mem.writeInt(u32, reply[0..4], status, .little);
    std.mem.writeInt(u32, reply[4..8], value, .little);
    try writeAll(fd, &reply);
}
fn unit(value: u8) f32 {
    return @as(f32, @floatFromInt(value)) / 255;
}
fn check(result: usize) !void {
    if (linux.errno(result) != .SUCCESS) return error.SocketFailed;
}
