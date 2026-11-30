# Guest environment

When launched with a host login and home directory, Brackish uses the host
UID and primary GID and mounts the home at `/Users/<login>`. Writes there
go to the host home. Other guest filesystem writes go to a temporary overlay.
Read-only rootfs launches and both graphics modes also use temporary overlays.
Each overlay provides a private `XDG_RUNTIME_DIR` at `/var/run/user/$UID`
and requires unprivileged Linux user namespaces and OverlayFS support.
When a compositor is connected, `WAYLAND_DISPLAY` names the
`wayland-brackish` socket in that directory.
Brackish mounts the host session bus when it finds a filesystem socket in
`DBUS_SESSION_BUS_ADDRESS`. If the variable is unset, it looks for
`$XDG_RUNTIME_DIR/bus`. The guest's `DBUS_SESSION_BUS_ADDRESS` points to the
mounted socket, giving guest processes access to host session-bus services,
including the keyring, as the current user.

Overlay launches set zsh's `ZDOTDIR` to a private directory for the session,
so guest shells skip host zsh startup files and keep their history and
completion cache in the overlay.
If the host has a `/nix/store`, Brackish mounts it read-only at the same
path in the overlay so guest software can access store paths.
Overlay launches copy the host resolver configuration and start the
PureDarwin DNS service when the rootfs provides `/usr/sbin/mdnsd`.
The DNS service exits with the launch.

Guest POSIX named shared memory uses `/.brackish-shm`. On an overlay this
directory is a private tmpfs shared by processes in the launch. Its names
disappear when the launch ends. On a directly opened writable root, the
names are backed by files in that root and can be removed with `shm_unlink`.
