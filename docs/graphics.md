# Graphics

Hardware and software rendering have both been tested and work on Apple M1
hardware. Other GPUs are untested.

## Direct Asahi rendering

On ARM64, the Cocoa rootfs selects Gallium Asahi and the DRM-enabled libdrm
when the PureDarwin input provides `pd.arm64.mesa-asahi`.

```sh
nix build .#puredarwin-cocoa-rootfs -o result-cocoa
zig-out/bin/brackish start cocoa "$(realpath result-cocoa)"
zig-out/bin/brackish window cocoa /bin/zsh -fi
```

Brackish detects an accessible Asahi render node and mounts it into the
guest overlay. The image also includes llvmpipe and Lavapipe for software OpenGL
and Vulkan.
