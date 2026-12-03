# Wayland graphics

Start the daemon and a graphical container before opening a display. Use the
same daemon identity for `start` and the graphical commands.

```sh
zig-out/bin/brackish start graphical "$(realpath result-graphical)"
zig-out/bin/brackish window graphical /Applications/Utilities/Terminal.app/Contents/MacOS/Terminal
zig-out/bin/brackish desktop graphical
```

`window` connects to the host compositor named by `WAYLAND_DISPLAY` in
`XDG_RUNTIME_DIR` and passes that connection to the guest program as
`WAYLAND_SOCKET`. Run `window` for each independent Wayland connection.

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
and routes guest Wayland windows into that window. By default it starts
Argon with `/usr/libexec/argon-session`. You can also pass a guest executable:

```sh
zig-out/bin/brackish desktop graphical /bin/sh
```

To start the graphical rootfs's Sway as a nested compositor, use its packaged
configuration and let it connect to Lattice over Wayland:

```sh
zig-out/bin/brackish desktop graphical /bin/sway -c /etc/sway/config
```

Starting Sway from a plain guest shell without a parent display makes wlroots
try to open a DRM session.

Guest Wayland applications can also open individual windows on the host
compositor. `window` uses the host Wayland display:

```sh
zig-out/bin/brackish window graphical /Applications/Utilities/Terminal.app/Contents/MacOS/Terminal
```
