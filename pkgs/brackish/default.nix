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
    hash = "sha256-oWT2tpxP5Y2MnNg0D2Sc8F7PY2wwMSIL+h7ViySAzZ4=";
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
