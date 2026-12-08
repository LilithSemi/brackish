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
    hash = "sha256-a34Rk0v7UD6Ueo+y+8LEj/GxwqH1CHcdvkyGkE3TGFo=";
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
