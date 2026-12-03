{ pkgs, module }:
let
  image =
    pkgs.runCommand "brackish-test.img"
      {
        nativeBuildInputs = [
          pkgs.e2fsprogs
          pkgs.util-linux
        ];
      }
      ''
        mkdir root
        echo brackish-image > root/marker
        truncate -s 16M root.ext4
        mkfs.ext4 -q -b 4096 -d root root.ext4
        truncate -s 20M "$out"
        sfdisk "$out" <<PARTITIONS
        label: gpt
        start=2048, size=32768, type=linux
        PARTITIONS
        dd if=root.ext4 of="$out" bs=1M seek=1 conv=notrunc status=none
      '';
in
pkgs.testers.runNixOSTest {
  name = "brackish-daemon";
  nodes.machine = {
    imports = [ module ];
    virtualisation.brackish.enable = true;
    users.users.operator = {
      isNormalUser = true;
      extraGroups = [ "brackish" ];
    };
    users.users.outsider.isNormalUser = true;
  };
  testScript = ''
    start_all()
    machine.wait_for_unit("brackish.service")
    machine.wait_until_succeeds("test -S /run/brackish.sock && brackish ps")
    machine.succeed("test $(stat -c '%a' /run/brackish.sock) = 660")
    machine.succeed("test $(stat -c '%a' /run/brackish) = 700")
    machine.succeed("test $(stat -c '%U:%G' /run/brackish.sock) = brackish:brackish")
    machine.succeed("runuser -u operator -- brackish ps")
    machine.fail("runuser -u outsider -- brackish ps")

    machine.succeed("runuser -u operator -- brackish import ${image} example")
    machine.succeed("brackish images | grep '^example[[:space:]]'")
    machine.succeed("grep -Fx brackish-image /run/brackish/images/example/marker")
    machine.fail("brackish import ${image} example")
    machine.fail("brackish exec missing /bin/sh")

    machine.succeed("systemctl restart brackish")
    machine.wait_until_succeeds("brackish images | grep '^example[[:space:]]'")
    machine.succeed("runuser -u operator -- brackish rmi example")
    machine.succeed("test ! -e /run/brackish/images/example")
    machine.succeed("systemctl stop brackish.socket brackish.service")
    machine.succeed("test ! -e /run/brackish.sock")
  '';
}
