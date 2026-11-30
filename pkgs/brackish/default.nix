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
    hash = "sha256-e6KjKbeeyaX/74OOJQpESYKwP0vmrkoVCSXDEB+sO6M=";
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
