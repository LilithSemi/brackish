{
  lib,
  stdenv,
  zig,
  mkShell,
  flakever,
}:
stdenv.mkDerivation (finalAttrs: {
  pname = "brackish";
  inherit (flakever) version;

  src = lib.cleanSource ../../.;

  zigDeps = zig.fetchDeps {
    inherit (finalAttrs) src pname version;
    hash = "sha256-KbR51LbVjKhXdMFpws0JKE2EldMHc79rZjZgdxx8hWs=";
  };

  nativeBuildInputs = [
    zig
  ];

  postConfigure = ''
    ln -s ${finalAttrs.zigDeps} "$ZIG_GLOBAL_CACHE_DIR/p"
  '';

  doCheck = true;

  passthru.shell = mkShell {
    name = "brackish-dev-shell";
    packages = [
      zig
    ];
  };
})
