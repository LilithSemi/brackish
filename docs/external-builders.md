# Building Darwin derivations with Nix external builders

Brackish is a Nix external builder for Darwin derivations. External builders
are available in Nix 2.32.0 and later
([NixOS/nix#14145](https://github.com/NixOS/nix/pull/14145)) and in
Determinate Nix. Both use the `external-builders` experimental feature.

On NixOS, import `inputs.brackish.nixosModules.default` and configure a named
builder:

```nix
virtualisation.brackish.builders.puredarwin = {
  enable = true;
  system = "aarch64-darwin";
  root = "default";
};
```

Each enabled entry registers a builder with its own root and enables the
Brackish daemon. The root can be an imported image name, a running
container ID, or an absolute rootfs path. If omitted, `root` defaults to
the entry name. With no `builders` configuration, the module registers
an enabled builder named `root` for the host CPU's Darwin system.
Explicit entries require a `system` when enabled. The current runtime supports builds for
`aarch64-darwin` on ARM64 Linux and `x86_64-darwin` on x86_64 Linux.

For a manual setup, add the following to the Nix configuration used by the
process that performs builds. Use absolute paths to the installed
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

On an x86_64 Linux host, use `x86_64-darwin` in `systems`.

Nix appends the path to its version 1 build JSON. Brackish runs
the Darwin builder with the supplied arguments, environment, and build
directory. It exposes declared store inputs read-only and stages build
outputs in a private directory. After a successful build, Brackish
publishes the declared outputs to the real store so Nix can register them.
The helper needs store write access for publication. If it inherits a
read-only store bind mount, it needs permission to make that mount writable
in a private mount namespace.

Package compatibility depends on the Darwin APIs provided by the rootfs and
Brackish.
