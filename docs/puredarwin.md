# PureDarwin root filesystems and startup

Run `zig-out/bin/brackish daemon` in a separate terminal before starting a container.

```sh
nix build .#puredarwin-rootfs
zig-out/bin/brackish start basic "$(realpath result)"
zig-out/bin/brackish exec basic [/absolute/guest/executable [args...]]
```

The default executable is `/bin/sh`. The Nix package selects PureDarwin's
minimal filesystem tree for the host architecture. The ARM64 rootfs targets
use PureDarwin's userspace packages without building a guest kernel. Brackish uses Linux
`openat2` to resolve both the executable and its `LC_LOAD_DYLINKER` path
inside that tree, including absolute symlinks. This requires Linux 5.6 or newer.

The Wayland desktop tree is available as a separate package for graphics
development:

```sh
nix build .#puredarwin-graphical-rootfs --out-link result-graphical
zig-out/bin/brackish start graphical "$(realpath result-graphical)"
zig-out/bin/brackish exec graphical /bin/sh
```

This selects PureDarwin's ARM64 Virt Wayland or x86_64 Wayland minimal
filesystem tree. It supplies the guest desktop software. Brackish's display
and input integration is still in progress.

For Cocoa apps, build `puredarwin-cocoa-rootfs`. On ARM64 this adds
PureDarwin's Argon desktop bundle, including AppKit, CoreGraphics, and its
Wayland-backed `libWindowServer.dylib`. It also includes application
frameworks such as AVFoundation and the versioned Foundation and AppKit
paths used by Xcode-built apps. On x86_64 the Wayland minimal tree
already has AppKit, WindowServer, and the Argon session. The Cocoa target
adds the audio services, the Swift runtime, the optional application
frameworks, and a guest `ld`.

```sh
nix build .#puredarwin-cocoa-rootfs --out-link result-cocoa
```

## NixOS service

Import the Brackish flake's module and enable the service in your NixOS
configuration:

```nix
{
  imports = [ inputs.brackish.nixosModules.default ];
  virtualisation.brackish.enable = true;
  users.users.alice.extraGroups = [ "brackish" ];
}
```

The module installs the CLI and starts `brackish.service` at boot. Root and
members of the `brackish` group can access the system socket at
`/run/brackish.sock`. Group members can manage the root-run daemon, so grant
membership only to trusted users. Log out and back in after changing groups.
A root daemon that you start manually (`sudo brackish daemon`) uses the same
rules. It gives the socket to the `brackish` group with mode `0660`. If the
group does not exist, only root can use the socket.
Images and overlays live under `/run/brackish`.
Service restarts preserve those files. Rebooting clears them with the rest of
`/run`.

The flake's Linux checks include a NixOS VM test for service startup and image
management. They also exercise container lifecycle and overlay isolation with
a small Darwin test root.
The container check uses KVM. Builders that sandbox access to devices need
`/dev/kvm` in `nix.settings.extra-sandbox-paths`.
