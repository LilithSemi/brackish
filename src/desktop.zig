const std = @import("std");
const lattice = @import("lattice");
const guest_launch = @import("guest_launch.zig");
const brackish = @import("brackish");
const framebuffer = brackish.Framebuffer;

const Desktop = struct {
    context: *lattice.Context,
    compositor: *lattice.Compositor,
    surface: lattice.SurfaceId,
    positive_y_viewport: bool,
    framebuffer_pixels: []const u8,
    framebuffer_geometry: framebuffer.Geometry,
    window_geometry: framebuffer.Geometry,
    guest_input: brackish.DesktopInput,
    pointer_on_framebuffer: bool = false,
    framebuffer_hash: u64,
    framebuffer_present_fd: std.os.linux.fd_t,
    framebuffer_explicit_present: bool = false,
    framebuffer_draw: ?lattice.compositor_draw.DrawCache = null,
    framebuffer_texture: struct {
        surface: struct {
            texture: ?@FieldType(lattice.RenderTarget, "target") = null,
            tex_format: @FieldType(lattice.compositor_types.HostedSurface, "tex_format") = .rgba8_unorm,
        } = .{},
        texture_width: u32 = 0,
        texture_height: u32 = 0,
    } = .{},

    fn drawFramebuffer(self: *Desktop, target: lattice.RenderTarget) !void {
        const device = self.compositor.device;
        const linux = std.os.linux;
        var events: u64 = undefined;
        const presented = linux.read(self.framebuffer_present_fd, std.mem.asBytes(&events), @sizeOf(u64)) == @sizeOf(u64);
        self.framebuffer_explicit_present = self.framebuffer_explicit_present or presented;
        // Clients that only map and write the aperture can still be displayed.
        const hash = if (self.framebuffer_explicit_present) self.framebuffer_hash else std.hash.Wyhash.hash(0, self.framebuffer_pixels);
        if (presented or hash != self.framebuffer_hash) {
            try lattice.compositor_types.uploadToTexture(device, &self.framebuffer_texture, self.framebuffer_pixels, self.framebuffer_geometry.width, self.framebuffer_geometry.height, self.framebuffer_geometry.stride(), 0x34325258);
            self.framebuffer_hash = hash;
        }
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

        const commands = try draw.ctx.beginCommands();
        defer commands.deinit();
        try commands.setRenderTarget(target.target);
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
        try draw.ctx.submit(commands);
    }

    fn handleOuter(data: *anyopaque, event: lattice.Event) void {
        const self: *Desktop = @ptrCast(@alignCast(data));
        switch (event) {
            .close_requested => self.context.quit(),
            .window_configured => |config| if (!config.state.activated) self.guest_input.releaseHeld(),
            .resized => |size| if (size.width != 0 and size.height != 0) {
                self.window_geometry = .{ .width = size.width, .height = size.height };
                self.pointer_on_framebuffer = false;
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
            if (!window.mapped or window.texture == null) continue;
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
                // Give the first guest window keyboard focus before the
                // host pointer moves over the desktop.
                if (self.compositor.seat_ctx.focus_tracker.focused == null)
                    self.compositor.focus(id);
            },
            else => {},
        }
    }

    fn render(self: *Desktop) !void {
        if (!self.context.renderAvailable(self.surface)) return;
        const target = try self.context.renderTarget(self.surface);
        {
            const commands = try target.context.beginCommands();
            defer commands.deinit();
            try commands.setRenderTarget(target.target);
            try commands.clear(.{ .r = 0.08, .g = 0.08, .b = 0.08, .a = 1 });
            try target.context.submit(commands);
        }
        try self.drawFramebuffer(target);
        var left: f32 = 0;
        for (self.compositor.surfaces()) |window| {
            if (!window.mapped or window.texture == null) continue;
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
        self.compositor.endFrame();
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

pub fn run(init: std.process.Init, guest_args: []const [:0]const u8) !u8 {
    const allocator = init.arena.allocator();
    const io = init.io;
    const environment = init.environ_map;
    const runtime_dir = environment.get("XDG_RUNTIME_DIR") orelse return error.MissingRuntimeDirectory;
    const workspace = try guest_launch.createWorkspace(init, runtime_dir);
    defer guest_launch.removeWorkspace(init, workspace);
    const framebuffer_fd = try framebuffer.Backing.createDescriptor();
    defer _ = std.os.linux.close(framebuffer_fd);
    const linux = std.os.linux;
    const event = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
    if (linux.errno(event) != .SUCCESS) return error.FramebufferNotificationUnavailable;
    const present_fd: linux.fd_t = @intCast(event);
    defer _ = linux.close(present_fd);
    var child = try guest_launch.Child.start(init, workspace, guest_args, true, framebuffer_fd, present_fd);
    defer child.deinit();
    const guest_input = try brackish.DesktopInput.init(io, workspace, allocator);
    defer guest_input.deinit();
    var context = try lattice.Context.init(init.gpa, io, environment, .{ .backend = .wayland });
    defer context.deinit();
    const host_wayland: *lattice.backends.backends_wayland.Wayland = @ptrCast(@alignCast(context.backend.ptr));
    if (@hasField(@TypeOf(host_wayland.*), "hide_host_cursor")) host_wayland.hide_host_cursor = true;
    // Lattice builds its quads for NDC +Y at the top. These pinned Prism
    // drivers use a positive viewport scale, so mirror the quad in NDC.
    const positive_y_viewport = std.mem.eql(u8, host_wayland.driver_name, "apple") or
        std.mem.eql(u8, host_wayland.driver_name, "vulkan");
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
    const initial_framebuffer_hash = std.hash.Wyhash.hash(0, backing.pixels);
    const guest_xkb = try std.fs.path.join(allocator, &.{ guest_args[0], "usr/share/X11/xkb" });
    const compositor = try initCompositor(init, &context, runtime_dir, environment.get("XKB_CONFIG_ROOT") orelse guest_xkb);
    defer compositor.deinit();
    try @import("desktop_data_device.zig").register(compositor.display);
    const socket = try std.fs.path.join(allocator, &.{ runtime_dir, compositor.socketName() });

    var audio: @import("brackish").AudioOutput = undefined;
    const audio_fd = guest_launch.startAudio(init, workspace, &audio);
    defer if (audio_fd) |fd| guest_launch.stopAudio(&audio, fd);
    var audio_active = audio_fd != null;
    try child.sendSocket(socket, backing.session.geometry);
    var desktop: Desktop = .{
        .context = &context,
        .compositor = compositor,
        .surface = surface.id,
        .positive_y_viewport = positive_y_viewport,
        .framebuffer_pixels = backing.pixels,
        .framebuffer_geometry = backing.session.geometry,
        .window_geometry = backing.session.geometry,
        .guest_input = guest_input,
        .framebuffer_hash = initial_framebuffer_hash,
        .framebuffer_present_fd = present_fd,
    };
    defer if (desktop.framebuffer_draw) |*draw| draw.deinit(compositor.device);
    defer if (desktop.framebuffer_texture.surface.texture) |texture| compositor.device.destroyResource(texture);

    context.running = true;
    while (context.running) {
        if (try child.wait(true)) |code| return code;
        if (audio_active) audio.dispatch() catch {
            audio_active = false;
        };
        var descriptors = [_]std.posix.pollfd{
            .{ .fd = compositor.fd(), .events = std.posix.POLL.IN, .revents = 0 },
            .{ .fd = context.fd() orelse -1, .events = std.posix.POLL.IN, .revents = 0 },
            .{ .fd = if (context.renderAvailable(surface.id)) present_fd else -1, .events = std.posix.POLL.IN, .revents = 0 },
        };
        _ = try std.posix.poll(&descriptors, 16);
        try compositor.pump(0, Desktop.handleGuest, &desktop);
        try context.poll(0, Desktop.handleOuter, &desktop);
        if (context.running) try desktop.render();
    }
    return 0;
}
