# Building Darwin derivations with Determinate Nix

On an ARM64 Linux host, add the following to the Nix configuration used by
the process that performs builds. Use absolute paths to the installed
Brackish binary and the PureDarwin rootfs. With the Brackish daemon running,
the Nix daemon can instead pass an imported image name or running container
ID as the second argument. A container ID selects its base image. Each
build still uses a private overlay and publishes outputs with the calling
Nix builder's credentials. Named lookup is available to the Brackish
daemon's owner.

```ini
extra-experimental-features = external-builders
external-builders = [{"systems":["aarch64-darwin"],"program":"/absolute/path/to/brackish","args":["nix-builder","/absolute/path/to/puredarwin-rootfs"]}]
```

Determinate Nix appends the path to its version 1 build JSON. Brackish runs
the Darwin builder with the supplied arguments, environment, and build
directory. It exposes declared store inputs read-only and stages build
outputs in a private directory. After a successful build, Brackish
publishes the declared outputs to the real store so Nix can register them.
The helper needs store write access for publication. If it inherits a
read-only store bind mount, it needs permission to make that mount writable
in a private mount namespace.

Package compatibility depends on the Darwin APIs provided by the rootfs and
Brackish.
