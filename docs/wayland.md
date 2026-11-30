# Wayland graphics

For Wayland transport testing, a launcher can pass an already-connected
Unix stream socket as an inherited descriptor and set `BRACKISH_WAYLAND_FD`
to its number. Brackish sets `WAYLAND_SOCKET` in the initial guest executable's
environment. The socket and exported guest variables can pass through a guest
shell to the Wayland client.
To connect from the CLI, set `BRACKISH_WAYLAND_DISPLAY` to the absolute path
of that compositor's socket:

```sh
BRACKISH_WAYLAND_DISPLAY="$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY" \
  zig-out/bin/brackish run ./result-graphical /path/to/guest-wayland-client
```

To let several guest apps open independent connections to the host compositor,
mount its socket into a private overlay and launch the apps from a guest shell:

```sh
zig-out/bin/brackish window ./result-graphical /bin/sh
```

Guest apps inherit `WAYLAND_DISPLAY=wayland-brackish` and libwayland resolves
it inside `XDG_RUNTIME_DIR`. On ARM64, two concurrent guest clients used
independent connections to submit separate shared-memory buffers. A host-side Wayland test
server checked pixels in each buffer and returned both frame callbacks.

On ARM64, a Mach-O client built with PureDarwin's vendored libwayland used
this path to submit a shared-memory xdg-shell window and receive a frame
callback from the host compositor. The window probe also worked with a
buffer created by `shm_open` and unlinked before submission.
An ARM64 client dynamically linking the PureDarwin Wayland package also drew
into an IOSurface, copied its pixels to a Wayland buffer, and received a frame
callback from the host desktop compositor.
In a separate test, Lattice's nested compositor hosted two Brackish clients
drawing with PureDarwin CoreGraphics. Both guest windows received frame
callbacks and exited cleanly inside the same host window.
PureDarwin's vendored libwayland server also accepted a separate guest
client over a socket inside the guest root and verified pixels in a
shared-memory buffer passed by that client. In an overlay launch, the nested
server used the private runtime directory for its guest socket and the
mounted host socket to present those pixels in an xdg-shell window. The host
compositor returned a frame callback.
A separate guest-to-guest probe verified delivery of a synthetic keyboard
event and mapping of the accompanying keymap descriptor.

On a Wayland host, `desktop` opens a Lattice window, runs a nested compositor,
and routes guest Wayland windows into that window:

```sh
zig-out/bin/brackish desktop ./result-graphical /bin/sh
```

To start the graphical rootfs's Sway as a nested compositor, use its packaged
configuration and let it connect to Lattice over Wayland:

```sh
zig-out/bin/brackish desktop ./result-graphical /bin/sway -c /etc/sway/config
```

Starting Sway from a plain guest shell without a parent display makes wlroots
try to open a DRM session.

Guest Wayland applications can also open individual windows on the host
compositor. `window` uses the host Wayland display:

```sh
zig-out/bin/brackish window ./result-graphical /bin/netsurf-gtk3
```
