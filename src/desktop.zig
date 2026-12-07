const std = @import("std");
const lattice = @import("lattice");
const guest_launch = @import("guest_launch.zig");
const brackish = @import("brackish");
const framebuffer = brackish.Framebuffer;
const linux = std.os.linux;
const HostWayland = lattice.backends.backends_wayland.Wayland;
const HostX11 = lattice.backends.X11;
const has_external_dmabuf = @hasDecl(HostWayland, "importExternalDmabuf");

fn hostWayland(context: *lattice.Context) ?*HostWayland {
    return if (context.kind == .wayland) @ptrCast(@alignCast(context.backend.ptr)) else null;
}

const Desktop = struct {
    context: *lattice.Context,
    compositor: *lattice.Compositor,
    surface: lattice.SurfaceId,
    positive_y_viewport: bool,
    cpu_blit: bool,
    framebuffer_pixels: []const u8,
    framebuffer_geometry: framebuffer.Geometry,
    window_geometry: framebuffer.Geometry,
    guest_input: brackish.DesktopInput,
    pointer_on_framebuffer: bool = false,
    framebuffer_hash: u64,
    framebuffer_present_fd: std.os.linux.fd_t,
    framebuffer_explicit_present: bool = false,
    flip_queue: ?*framebuffer.FlipQueue = null,
    direct_active: bool = false,
    redraw: bool = true,
    framebuffer_draw: ?lattice.compositor_draw.DrawCache = null,
    framebuffer_texture: struct {
        surface: struct {
            texture: ?@FieldType(lattice.RenderTarget, "target") = null,
            tex_format: @FieldType(lattice.compositor_types.HostedSurface, "tex_format") = .rgba8_unorm,
        } = .{},
        texture_width: u32 = 0,
        texture_height: u32 = 0,
    } = .{},

    fn updateFramebuffer(self: *Desktop) !void {
        var events: u64 = undefined;
        const presented = linux.read(self.framebuffer_present_fd, std.mem.asBytes(&events), @sizeOf(u64)) == @sizeOf(u64);
        self.framebuffer_explicit_present = self.framebuffer_explicit_present or presented;
        // Clients that only map and write the aperture can still be displayed.
        const hash = if (self.framebuffer_explicit_present or self.direct_active) self.framebuffer_hash else std.hash.Wyhash.hash(0, self.framebuffer_pixels);
        if (presented or hash != self.framebuffer_hash) {
            if (!self.cpu_blit) try lattice.compositor_types.uploadToTexture(self.compositor.device, &self.framebuffer_texture, self.framebuffer_pixels, self.framebuffer_geometry.width, self.framebuffer_geometry.height, self.framebuffer_geometry.stride(), 0x34325258);
            self.framebuffer_hash = hash;
            self.direct_active = false;
            self.redraw = true;
        }
    }

    // The NVIDIA driver faults (Xid 31, texture unit) on every sampled
    // texture draw, so the framebuffer is scaled into the target on the CPU.
    fn blitFramebuffer(self: *Desktop, target: lattice.RenderTarget) !void {
        const device = self.compositor.device;
        const pixels = try device.mapResource(target.target);
        defer device.unmapResource(target.target);
        const image = fitFramebuffer(self.framebuffer_geometry, target.width, target.height);
        const left: usize = @intFromFloat(@round(image.x));
        const top: usize = @intFromFloat(@round(image.y));
        const width: usize = @min(@as(usize, @intFromFloat(@round(image.width))), target.width - left);
        const height: usize = @min(@as(usize, @intFromFloat(@round(image.height))), target.height - top);
        const source_width: usize = self.framebuffer_geometry.width;
        const source_height: usize = self.framebuffer_geometry.height;
        const target_stride: usize = @as(usize, target.width) * 4;
        const background = [4]u8{ 20, 20, 20, 255 };
        for (0..target.height) |y| {
            const row = pixels[y * target_stride ..][0..target_stride];
            const inside = y >= top and y < top + height;
            for (0..target.width) |x| {
                const out = row[x * 4 ..][0..4];
                if (!inside or x < left or x >= left + width) {
                    out.* = background;
                    continue;
                }
                const source_y = (y - top) * source_height / height;
                const source_x = (x - left) * source_width / width;
                const source = self.framebuffer_pixels[(source_y * source_width + source_x) * 4 ..][0..4];
                out.* = .{ source[2], source[1], source[0], 255 };
            }
        }
        device.flushMappedImage(target.target);
    }

    fn drawFramebuffer(self: *Desktop, target: lattice.RenderTarget, commands: anytype) !void {
        const device = self.compositor.device;
        const texture = self.framebuffer_texture.surface.texture orelse return;
        if (self.framebuffer_draw == null)
            self.framebuffer_draw = try lattice.compositor_draw.DrawCache.init(self.compositor.gpa, device);
        const draw = &self.framebuffer_draw.?;
        const width: f32 = @floatFromInt(target.width);
        const height: f32 = @floatFromInt(target.height);
        const image = fitFramebuffer(self.framebuffer_geometry, target.width, target.height);
        const vertices = lattice.compositor_draw.quadVertices(.{
            .x = @floatCast(image.x),
            .y = if (self.positive_y_viewport) height - @as(f32, @floatCast(image.y)) else @floatCast(image.y),
            .w = @floatCast(image.width),
            .h = @floatCast(if (self.positive_y_viewport) -image.height else image.height),
        }, width, height);
        const vertex_bytes = try device.mapResource(draw.vbuf);
        @memcpy(vertex_bytes[0..@sizeOf(@TypeOf(vertices))], std.mem.asBytes(&vertices));
        device.unmapResource(draw.vbuf);

        try commands.bindPipeline(draw.pipeline);
        try commands.bindVertexBuffer(draw.vbuf);
        try commands.bindTexture(.{
            .binding = draw.sampler_binding,
            .image = texture,
            .filter = .linear,
            .address_u = .clamp_to_edge,
            .address_v = .clamp_to_edge,
        });
        try commands.draw(6, 0);
    }

    fn handleOuter(data: *anyopaque, event: lattice.Event) void {
        const self: *Desktop = @ptrCast(@alignCast(data));
        switch (event) {
            .close_requested => self.context.quit(),
            .window_configured => |config| {
                if (!config.state.activated) self.guest_input.releaseHeld();
                self.redraw = true;
            },
            .resized => |size| if (size.width != 0 and size.height != 0) {
                self.window_geometry = .{ .width = size.width, .height = size.height };
                self.pointer_on_framebuffer = false;
                self.redraw = true;
            },
            .input => |input| switch (input) {
                .pointer_motion => |motion| self.movePointer(motion.x, motion.y),
                .pointer_relative => |relative| self.compositor.pointerRelative(relative.dx, relative.dy, relative.dx_unaccel, relative.dy_unaccel),
                .pointer_button => |button| {
                    const down = button.state == .pressed;
                    if (!down and self.guest_input.buttonHeld(button.button)) {
                        self.guest_input.button(button.button, false);
                    } else if (self.compositor.seat_ctx.focus_tracker.focused != null) {
                        self.compositor.pointerButton(button.button, down);
                    } else if (down and self.pointer_on_framebuffer) self.guest_input.button(button.button, true);
                },
                .pointer_axis => |axis| if (self.compositor.seat_ctx.focus_tracker.focused != null)
                    self.compositor.pointerAxis(axis.horizontal, axis.vertical)
                else if (self.pointer_on_framebuffer)
                    self.guest_input.scroll(axis.vertical),
                .key => |key| {
                    const down = key.state == .pressed;
                    if (!down and self.guest_input.keyHeld(key.keycode)) {
                        self.guest_input.key(key.keycode, false);
                    } else if (self.compositor.seat_ctx.focus_tracker.focused != null) {
                        _ = self.compositor.key(key.keycode, down);
                    } else if (down) self.guest_input.key(key.keycode, true);
                },
                else => {},
            },
            else => {},
        }
    }

    fn movePointer(self: *Desktop, x: f64, y: f64) void {
        self.pointer_on_framebuffer = false;
        var left: f64 = 0;
        for (self.compositor.surfaces()) |window| {
            if (self.guest_input.buttons != 0) break;
            if (self.cpu_blit or !window.mapped or window.texture == null) continue;
            const right = left + @as(f64, @floatFromInt(window.width));
            if (x >= left and x < right and y >= 0 and y < @as(f64, @floatFromInt(window.height))) {
                self.compositor.focus(window.id);
                self.compositor.pointerMotion(x - left, y);
                return;
            }
            left = right;
        }
        self.compositor.focus(null);
        const image = fitFramebuffer(self.framebuffer_geometry, self.window_geometry.width, self.window_geometry.height);
        const normalized_x = (x - image.x) / image.width;
        const normalized_y = (y - image.y) / image.height;
        self.pointer_on_framebuffer = normalized_x >= 0 and normalized_x < 1 and normalized_y >= 0 and normalized_y < 1;
        if (self.pointer_on_framebuffer or self.guest_input.buttons != 0)
            self.guest_input.motion(normalized_x, normalized_y);
    }

    fn handleGuest(data: *anyopaque, event: lattice.CompositorEvent) void {
        const self: *Desktop = @ptrCast(@alignCast(data));
        switch (event) {
            .pointer_constraint => |request| self.context.applyPointerConstraint(request),
            .surface_mapped => |id| {
                self.redraw = true;
                // Give the first guest window keyboard focus before the
                // host pointer moves over the desktop.
                if (self.compositor.seat_ctx.focus_tracker.focused == null)
                    self.compositor.focus(id);
            },
            .surface_committed, .surface_resized, .surface_unmapped, .client_disconnected => self.redraw = true,
            else => {},
        }
    }

    fn render(self: *Desktop) !void {
        if (comptime has_external_dmabuf) {
            if (try self.renderFlip()) return;
        }
        if (!self.context.renderAvailable(self.surface)) return;
        try self.updateFramebuffer();
        if (!self.redraw) {
            self.compositor.endFrame();
            return;
        }
        const target = try self.context.renderTarget(self.surface);
        if (self.cpu_blit) {
            try self.blitFramebuffer(target);
        } else {
            const commands = try target.context.beginCommands();
            defer commands.deinit();
            try commands.setRenderTarget(target.target);
            try commands.clear(.{ .r = 0.08, .g = 0.08, .b = 0.08, .a = 1 });
            try self.drawFramebuffer(target, commands);
            try target.context.submit(commands);
        }
        var left: f32 = 0;
        for (self.compositor.surfaces()) |window| {
            if (self.cpu_blit or !window.mapped or window.texture == null) continue;
            const width: f32 = @floatFromInt(window.width);
            const height: f32 = @floatFromInt(window.height);
            try self.compositor.drawSurface(target.target, target.width, target.height, window.id, .{
                .x = left,
                .y = if (self.positive_y_viewport) @floatFromInt(target.height) else 0,
                .w = width,
                .h = if (self.positive_y_viewport) -height else height,
            });
            left += width;
        }
        try self.context.commit(self.surface);
        self.redraw = false;
        self.compositor.endFrame();
    }

    fn renderFlip(self: *Desktop) !bool {
        const queue = self.flip_queue orelse return false;
        const wayland = hostWayland(self.context) orelse return false;
        for (0..2) |slot| {
            const index: u1 = @intCast(slot);
            const state = wayland.externalDmabufState(self.surface, slot) orelse continue;
            if (state == .ready and !state.ready.busy) _ = queue.transition(index, .displayed, .free);
        }
        if (!queue.isEnabled()) return false;
        if (self.window_geometry.width != self.framebuffer_geometry.width or
            self.window_geometry.height != self.framebuffer_geometry.height)
        {
            queue.disable();
            guest_launch.writeDiagnostic(self.compositor.io, "brackish: direct scanout paused after resize from {d}x{d} to {d}x{d}\n", .{
                self.framebuffer_geometry.width,
                self.framebuffer_geometry.height,
                self.window_geometry.width,
                self.window_geometry.height,
            });
            return false;
        }
        for (self.compositor.surfaces()) |window| {
            if (window.mapped and window.texture != null) {
                queue.disable();
                guest_launch.writeDiagnostic(self.compositor.io, "brackish: direct scanout paused for a hosted surface\n", .{});
                return false;
            }
        }
        if (!self.context.renderAvailable(self.surface)) return false;
        var events: u64 = undefined;
        _ = linux.read(queue.event_fd, std.mem.asBytes(&events), @sizeOf(u64));
        for (0..2) |slot| {
            const index: u1 = @intCast(slot);
            if (queue.get(index) != .queued) continue;
            try wayland.presentExternalDmabuf(self.surface, slot, self.framebuffer_geometry.width, self.framebuffer_geometry.height);
            if (!queue.transition(index, .queued, .displayed)) return error.InvalidFramebufferFlip;
            self.direct_active = true;
            self.redraw = false;
            self.compositor.endFrame();
            return true;
        }
        return false;
    }
};

fn initCompositor(init: std.process.Init, context: *lattice.Context, runtime_dir: []const u8, xkb_root: []const u8) !*lattice.Compositor {
    const device = context.renderDevice() orelse return error.MissingRenderDevice;
    const compositor = try lattice.Compositor.init(init.gpa, init.io, device, .{
        .runtime_dir = runtime_dir,
        .xkb_config_root = xkb_root,
    });
    if (compositor.seat_ctx.xkb_state) |keyboard| {
        // Lattice builds a US map. Some XKB databases compile without the
        // Shift binding, leaving shifted punctuation at its base level.
        const pressed = keyboard.updateKey(42 + 8, .down);
        const shifted = if (pressed) |_| keyboard.keyGetUtf32(52 + 8) == '>' else |_| false;
        _ = keyboard.updateKey(42 + 8, .up) catch {};
        if (shifted) return compositor;
    }
    compositor.deinit();
    return lattice.Compositor.init(init.gpa, init.io, device, .{ .runtime_dir = runtime_dir });
}

const FramebufferRect = struct { x: f64, y: f64, width: f64, height: f64 };

fn fitFramebuffer(geometry: framebuffer.Geometry, width: u32, height: u32) FramebufferRect {
    const target_width: f64 = @floatFromInt(width);
    const target_height: f64 = @floatFromInt(height);
    const source_width: f64 = @floatFromInt(geometry.width);
    const source_height: f64 = @floatFromInt(geometry.height);
    const scale = @min(target_width / source_width, target_height / source_height);
    const fitted_width = source_width * scale;
    const fitted_height = source_height * scale;
    return .{
        .x = (target_width - fitted_width) / 2,
        .y = (target_height - fitted_height) / 2,
        .width = fitted_width,
        .height = fitted_height,
    };
}

const InitialWindow = struct {
    closed: bool = false,
    redraw: bool = false,

    fn handle(data: *anyopaque, event: lattice.Event) void {
        const self: *InitialWindow = @ptrCast(@alignCast(data));
        switch (event) {
            .close_requested => self.closed = true,
            .redraw_requested => self.redraw = true,
            else => {},
        }
    }
};

pub fn run(init: std.process.Init, requested_args: []const [:0]const u8) !u8 {
    const storage = @import("storage.zig");
    if (!storage.validName(requested_args[0]) or
        (requested_args.len > 1 and !std.fs.path.isAbsolute(requested_args[1])))
        return error.InvalidRequest;
    const guest_args: []const [:0]const u8 = if (requested_args.len == 1)
        &.{ requested_args[0], "/usr/libexec/argon-session" }
    else
        requested_args;
    const allocator = init.arena.allocator();
    const io = init.io;
    const environment = init.environ_map;
    const runtime_dir = environment.get("XDG_RUNTIME_DIR") orelse return error.MissingRuntimeDirectory;
    const framebuffer_fd = try framebuffer.Backing.createDescriptor();
    defer _ = std.os.linux.close(framebuffer_fd);
    const event = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
    if (linux.errno(event) != .SUCCESS) return error.FramebufferNotificationUnavailable;
    const present_fd: linux.fd_t = @intCast(event);
    defer _ = linux.close(present_fd);
    const devices = try @import("daemon.zig").DesktopClient.openDevices(init, guest_args[0]);
    defer devices.deinit();
    var context = try lattice.Context.init(init.gpa, io, environment, .{});
    defer context.deinit();
    const driver_name = switch (context.kind) {
        .wayland => blk: {
            const host = hostWayland(&context).?;
            if (@hasField(HostWayland, "hide_host_cursor")) host.hide_host_cursor = true;
            break :blk host.driver_name;
        },
        .x11 => blk: {
            const host: *HostX11 = @ptrCast(@alignCast(context.backend.ptr));
            host.hide_host_cursor = true;
            break :blk host.driver_name;
        },
        else => return error.UnsupportedDesktopBackend,
    };
    // Lattice builds its quads for NDC +Y at the top. These pinned Prism
    // drivers use a positive viewport scale, so mirror the quad in NDC.
    const positive_y_viewport = std.mem.eql(u8, driver_name, "apple") or
        std.mem.eql(u8, driver_name, "vulkan");
    const cpu_blit = std.mem.eql(u8, driver_name, "nvidia");
    const surface = try context.createSurface(.{
        .title = "Brackish",
        .width = framebuffer.default_geometry.width,
        .height = framebuffer.default_geometry.height,
        .color = lattice.ColorConfig.sdr(.xrgb8888),
    });
    defer context.destroySurface(surface.id);
    var window: InitialWindow = .{};
    for (0..5) |_| {
        if (context.renderAvailable(surface.id)) break;
        try context.poll(1000, InitialWindow.handle, &window);
        if (window.closed) return 0;
    }
    if (!context.renderAvailable(surface.id)) return error.DesktopConfigureTimeout;
    {
        const initial_target = try context.renderTarget(surface.id);
        const commands = try initial_target.context.beginCommands();
        defer commands.deinit();
        try commands.setRenderTarget(initial_target.target);
        try commands.clear(.{ .r = 0.08, .g = 0.08, .b = 0.08, .a = 1 });
        try initial_target.context.submit(commands);
        try context.commit(surface.id);
    }
    // Tiling compositors can assign the actual window size after the first buffer.
    window.redraw = false;
    for (0..5) |_| {
        try context.poll(50, InitialWindow.handle, &window);
        if (window.closed) return 0;
        if (window.redraw and context.renderAvailable(surface.id)) break;
    }
    try context.poll(0, InitialWindow.handle, &window);
    if (window.closed) return 0;
    const target = try context.renderTarget(surface.id);
    const backing = try framebuffer.Backing.map(framebuffer_fd, .{ .width = target.width, .height = target.height });
    defer backing.deinit();
    const direct_device = if (has_external_dmabuf and context.kind == .wayland) environment.get("BRACKISH_SCANOUT_DEVICE") else null;
    const direct_queue_fd: ?linux.fd_t = if (direct_device != null) framebuffer.Backing.createDescriptor() catch null else null;
    defer if (direct_queue_fd) |fd| {
        _ = linux.close(fd);
    };
    const direct_queue: ?*framebuffer.FlipQueue = if (direct_queue_fd) |fd| blk: {
        if (linux.errno(linux.ftruncate(fd, @sizeOf(framebuffer.FlipQueue))) != .SUCCESS) break :blk null;
        const addr = linux.mmap(null, @sizeOf(framebuffer.FlipQueue), .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED }, fd, 0);
        if (linux.errno(addr) != .SUCCESS) break :blk null;
        const queue: *framebuffer.FlipQueue = @ptrFromInt(addr);
        queue.* = .{};
        break :blk queue;
    } else null;
    defer if (direct_queue) |queue| {
        _ = linux.munmap(@ptrCast(queue), @sizeOf(framebuffer.FlipQueue));
    };
    const direct: ?@import("daemon.zig").DesktopClient.Scanout = if (comptime has_external_dmabuf) blk: {
        const queue = direct_queue orelse break :blk null;
        const notification = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (linux.errno(notification) != .SUCCESS) break :blk null;
        const fd: linux.fd_t = @intCast(notification);
        const device_path = try allocator.dupeSentinel(u8, direct_device.?, 0);
        const pair = prepareFlipBuffers(&context, hostWayland(&context).?, surface.id, &window, device_path, backing.session.geometry) catch {
            _ = linux.close(fd);
            break :blk null;
        };
        queue.event_fd = fd;
        break :blk .{ .queue_fd = direct_queue_fd.?, .event_fd = fd, .buffers = pair };
    } else null;
    defer if (direct) |scanout| {
        scanout.buffers.deinit();
        _ = linux.close(scanout.event_fd);
    };
    if (window.closed) return 0;
    const initial_framebuffer_hash = std.hash.Wyhash.hash(0, backing.pixels);
    const compositor = try initCompositor(init, &context, runtime_dir, environment.get("XKB_CONFIG_ROOT") orelse "/usr/share/X11/xkb");
    defer compositor.deinit();
    try @import("desktop_data_device.zig").register(compositor.display);
    const socket = try std.fs.path.join(allocator, &.{ runtime_dir, compositor.socketName() });

    const job = try @import("daemon.zig").DesktopClient.start(init, guest_args, socket, backing.session, present_fd, direct);
    defer job.deinit();
    var audio: brackish.AudioOutput = undefined;
    const audio_started = if (devices.audio) |fd| blk: {
        audio.init(io, environment, fd) catch break :blk false;
        break :blk true;
    } else false;
    defer if (audio_started) audio.deinit();
    var audio_active = audio_started;
    var desktop: Desktop = .{
        .context = &context,
        .compositor = compositor,
        .surface = surface.id,
        .positive_y_viewport = positive_y_viewport,
        .cpu_blit = cpu_blit,
        .framebuffer_pixels = backing.pixels,
        .framebuffer_geometry = backing.session.geometry,
        .window_geometry = backing.session.geometry,
        .guest_input = devices.input,
        .framebuffer_hash = initial_framebuffer_hash,
        .framebuffer_present_fd = present_fd,
        .flip_queue = if (direct != null) direct_queue else null,
    };
    defer if (desktop.framebuffer_draw) |*draw| draw.deinit(compositor.device);
    defer if (desktop.framebuffer_texture.surface.texture) |texture| compositor.device.destroyResource(texture);

    context.running = true;
    while (context.running) {
        if (try job.wait(io)) |code| return code;
        if (audio_active) audio.dispatch() catch {
            audio_active = false;
        };
        var descriptors = [_]std.posix.pollfd{
            .{ .fd = compositor.fd(), .events = std.posix.POLL.IN, .revents = 0 },
            .{ .fd = context.fd() orelse -1, .events = std.posix.POLL.IN, .revents = 0 },
            .{ .fd = if (context.renderAvailable(surface.id)) present_fd else -1, .events = std.posix.POLL.IN, .revents = 0 },
            .{ .fd = if (desktop.flip_queue) |queue| eligibleFlipEvent(queue, &context, surface.id) else -1, .events = std.posix.POLL.IN, .revents = 0 },
        };
        _ = try std.posix.poll(&descriptors, 16);
        try compositor.pump(0, Desktop.handleGuest, &desktop);
        try context.poll(0, Desktop.handleOuter, &desktop);
        if (context.running) try desktop.render();
    }
    return 0;
}

fn eligibleFlipEvent(queue: *framebuffer.FlipQueue, context: *lattice.Context, surface: lattice.SurfaceId) linux.fd_t {
    return if (queue.isEnabled() and context.renderAvailable(surface)) queue.event_fd else -1;
}

fn prepareFlipBuffers(context: *lattice.Context, host: *HostWayland, surface: lattice.SurfaceId, window: *InitialWindow, device_path: [:0]const u8, geometry: framebuffer.Geometry) !framebuffer.FlipBuffers {
    const pair = try framebuffer.FlipBuffers.init(device_path, geometry);
    errdefer pair.deinit();
    for (pair.descriptors, 0..) |fd, index| {
        try host.importExternalDmabuf(surface, index, .{
            .fd = fd,
            .width = geometry.width,
            .height = geometry.height,
            .stride = pair.pitch,
            .format = framebuffer.FlipBuffers.format,
            .offset = 0,
            .modifier = 0,
        });
    }
    for (0..10) |_| {
        try context.poll(50, InitialWindow.handle, window);
        if (window.closed) return error.DesktopClosed;
        const first = host.externalDmabufState(surface, 0) orelse return error.ScanoutImportFailed;
        const second = host.externalDmabufState(surface, 1) orelse return error.ScanoutImportFailed;
        if (first == .rejected or second == .rejected) return error.ScanoutImportFailed;
        if (first == .ready and second == .ready) return pair;
    }
    return error.ScanoutImportTimeout;
}
