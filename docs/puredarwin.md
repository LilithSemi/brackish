# PureDarwin root filesystems and startup

```sh
nix build .#puredarwin-rootfs
zig-out/bin/brackish run ./result [/absolute/guest/executable [args...]]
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
zig-out/bin/brackish run ./result-graphical /bin/sh
```

This selects PureDarwin's ARM64 Virt Wayland or x86_64 Wayland minimal
filesystem tree. It supplies the guest desktop software. Brackish's display
and input integration is still in progress.

For Cocoa apps, build `puredarwin-cocoa-rootfs`. On ARM64 this adds
PureDarwin's Argon desktop bundle, including AppKit, CoreGraphics, and its
Wayland-backed `libWindowServer.dylib`. It also includes application
frameworks such as AVFoundation and the versioned Foundation and AppKit
paths used by Xcode-built apps. On x86_64 the Cocoa target uses the
Wayland minimal tree.

```sh
nix build .#puredarwin-cocoa-rootfs --out-link result-cocoa
```
