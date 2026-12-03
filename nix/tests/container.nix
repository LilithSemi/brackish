{
  pkgs,
  module,
  rootfs,
}:
let
  darwinArch = if pkgs.stdenv.hostPlatform.isAarch64 then "arm64" else "x86_64";
  darwinSystem = "${pkgs.stdenv.hostPlatform.parsed.cpu.name}-darwin";
  fixture =
    pkgs.runCommand "brackish-container-test-root"
      {
        nativeBuildInputs = [
          pkgs.llvmPackages.clang-unwrapped
          pkgs.llvmPackages.lld
        ];
      }
      ''
        mkdir -p "$out"/{bin,sbin,usr/lib,dev,private/var/run,tmp}
        ln -s private/var "$out/var"
        cp ${rootfs}/bin/{sh,zsh} "$out/bin/"
        cp -a ${rootfs}/usr/lib/. "$out/usr/lib/"

        # Keep a guest PID 1 resident so this test isolates Brackish's lifecycle
        # from the PureDarwin image's distribution-specific boot jobs.
        cat > init.c <<'SOURCE'
        extern unsigned int sleep(unsigned int);
        int main(void) {
          for (;;) sleep(60);
        }
        SOURCE
        clang --target=${darwinArch}-apple-macos26.5 -c init.c -o init.o
        ld64.lld -arch ${darwinArch} -platform_version macos 26.5 26.5 -adhoc_codesign \
          -syslibroot "$out" -L"$out/usr/lib" -lSystem -e _main -o "$out/sbin/launchd" init.o
      '';
in
pkgs.testers.runNixOSTest {
  name = "brackish-container";
  qemu.forceAccel = true;
  nodes.machine = {
    imports = [ module ];
    virtualisation.brackish.enable = true;
  };
  testScript = ''
    import json
    import shlex

    start_all()
    machine.wait_for_unit("brackish.service")
    machine.wait_until_succeeds("brackish ps")

    machine.succeed("brackish start one ${fixture}")
    machine.succeed("brackish start two ${fixture}")
    machine.wait_until_succeeds("brackish ps | grep launchd", timeout=15)
    machine.succeed("brackish exec one /bin/sh -c 'echo first >/brackish-test'")
    machine.succeed("brackish exec one /bin/sh -c 'test -f /brackish-test'")
    machine.succeed("brackish exec two /bin/sh -c 'test ! -e /brackish-test'")
    machine.fail("brackish rm one")

    machine.succeed("mkdir -p /tmp/brackish-build/work /tmp/brackish-build/store")
    request = {
        "version": 1,
        "system": "${darwinSystem}",
        "builder": "/bin/sh",
        "args": ["-c", 'test ! -f /brackish-test && echo built > "$out"'],
        "env": {"out": "/nix/store/brackish-vm-output"},
        "inputPaths": [],
        "outputs": {"out": "/nix/store/brackish-vm-output"},
        "storeDir": "/nix/store",
        "realStoreDir": "/tmp/brackish-build/store",
        "tmpDir": "/tmp/brackish-build/work",
        "tmpDirInSandbox": "/build",
        "topTmpDir": "/tmp/brackish-build",
    }
    machine.succeed("printf %s " + shlex.quote(json.dumps(request)) + " > /tmp/brackish-build/request.json")
    machine.succeed("brackish nix-builder one /tmp/brackish-build/request.json")
    machine.succeed("grep -Fx built /tmp/brackish-build/store/brackish-vm-output")

    machine.succeed("brackish stop one")
    machine.succeed("brackish ps --all | grep '^one[[:space:]].*stopped$'")
    machine.succeed("brackish start one")
    machine.succeed("brackish exec one /bin/sh -c 'test -f /brackish-test'")
    machine.succeed("brackish dmesg one >/dev/null")

    machine.succeed("systemctl restart brackish")
    machine.wait_until_succeeds("brackish ps --all | grep '^one[[:space:]].*stopped$'")
    machine.succeed("brackish ps --all | grep '^two[[:space:]].*stopped$'")
    machine.succeed("brackish rm one && brackish rm two")
    machine.succeed("test ! -e /run/brackish/overlays/instances/one")
  '';
}
