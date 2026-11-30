const wl = @import("wayland");
const protocol = @import("wayland_protocol");

const manager_version = 2;

pub fn register(display: *wl.Display) !void {
    _ = try display.globalCreate(&protocol.WlDataDeviceManager.interface, manager_version, bind, null);
}

fn bind(client: *wl.server_client.Client, _: ?*anyopaque, version: u32, id: u32) void {
    const resource = wl.Object.create(client, &protocol.WlDataDeviceManager.interface, version, id) catch return;
    protocol.WlDataDeviceManager.setImplementation(resource, &manager_impl, null, null);
}

const manager_impl: protocol.WlDataDeviceManager.Implementation = .{
    .create_data_source = createSource,
    .get_data_device = getDevice,
};

fn createSource(_: ?*anyopaque, manager: *wl.Object, id: u32) void {
    const source = wl.Object.create(manager.client, &protocol.WlDataSource.interface, manager.version, id) catch return;
    protocol.WlDataSource.setImplementation(source, &source_impl, null, null);
}

fn getDevice(_: ?*anyopaque, manager: *wl.Object, id: u32, seat: *wl.Object) void {
    if (seat.iface != &protocol.WlSeat.interface) return;
    const device = wl.Object.create(manager.client, &protocol.WlDataDevice.interface, manager.version, id) catch return;
    protocol.WlDataDevice.setImplementation(device, &device_impl, null, null);
    protocol.WlDataDevice.sendSelection(device, null);
}

const source_impl: protocol.WlDataSource.Implementation = .{ .destroy = release };
const device_impl: protocol.WlDataDevice.Implementation = .{
    .start_drag = startDrag,
    .set_selection = setSelection,
    .release = release,
};

fn release(_: ?*anyopaque, object: *wl.Object) void {
    object.destroy();
}

fn startDrag(_: ?*anyopaque, _: *wl.Object, source: ?*wl.Object, _: *wl.Object, _: ?*wl.Object, _: u32) void {
    cancel(source);
}

fn setSelection(_: ?*anyopaque, device: *wl.Object, source: ?*wl.Object, _: u32) void {
    cancel(source);
    protocol.WlDataDevice.sendSelection(device, null);
}

fn cancel(source: ?*wl.Object) void {
    if (source) |object| {
        if (object.iface == &protocol.WlDataSource.interface) protocol.WlDataSource.sendCancelled(object);
    }
}
