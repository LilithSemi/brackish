# Brackish

Brackish is a Zig runtime for Darwin userland on Linux. It targets AArch64 and
x86_64.

## Features

- GPU passthru for Asahi
- Virtual desktop
- Pipewire to CoreAudio
- Build Darwin Nix derivations on Linux

## Documentation

- [Build and test](docs/build.md)
- [PureDarwin root filesystems and startup](docs/puredarwin.md)
- [Guest environment](docs/guest-environment.md)
- [Wayland graphics](docs/wayland.md)
- [Runtime behavior and compatibility](docs/runtime.md)
- [Building Darwin derivations with Nix external builders](docs/external-builders.md)
- [Graphics](docs/graphics.md)
