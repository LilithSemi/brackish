{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs";
    treefmt-nix = {
      url = "github:numtide/treefmt-nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    flakever.url = "github:numinit/flakever";
    puredarwin = {
      url = "git+https://github.com/LilithSemi/PureDarwin.git?ref=chock-linux-brackish&submodules=1";
      # Keep these sources resolvable for CI.
      inputs.corecrypto-src = {
        url = "github:Vali0004/corecrypto/fa94ec601f8d6b3a2a39b974f29c5acaf8a9fa2d";
        flake = false;
      };
      inputs.pd-sb-key = {
        url = "github:LilithSemi/PureDarwin/e54ebf05165d743bd803675ee652923f1f0bd5fa?dir=nix/secureboot/no-key";
        flake = false;
      };
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      treefmt-nix,
      flakever,
      puredarwin,
      ...
    }@inputs:
    let
      inherit (nixpkgs) lib;

      nameValuePair = name: value: { inherit name value; };
      genAttrs = names: f: builtins.listToAttrs (map (n: nameValuePair n (f n)) names);
      allSystems = [
        "x86_64-linux"
        "aarch64-linux"
      ];

      flakeverConfig = flakever.lib.mkFlakever {
        inherit inputs;

        digits = [
          1
          2
          2
        ];
      };

      forAllSystems =
        f:
        genAttrs allSystems (
          system:
          f {
            inherit system;
            pkgs = import nixpkgs {
              inherit system;
              overlays = [
                self.overlays.default
              ];
            };
          }
        );

      treefmtEval = forAllSystems ({ pkgs, ... }: treefmt-nix.lib.evalModule pkgs (import ./treefmt.nix));
    in
    {
      versionTemplate = "0.1.0pre-<lastModifiedDate>-<rev>";

      overlays.default = final: prev: {
        brackish = final.callPackage ./pkgs/brackish {
          flakever = flakeverConfig;
          zig = final.zig_0_17;
        };
      };

      nixosModules = {
        default = self.nixosModules.brackish;
        brackish = { pkgs, ... }: {
          imports = [ ./nix/module.nix ];
          virtualisation.brackish.package =
            lib.mkDefault
              self.packages.${pkgs.stdenv.hostPlatform.system}.default;
        };
      };

      packages = forAllSystems (
        { pkgs, system }:
        let
          arm = system == "aarch64-linux";
          images = puredarwin.packages.${system};
          pdArm = puredarwin.legacyPackages.${system}.pd.arm64;
          # Brackish runs the userspace tree directly. Reuse the image's
          # filesystem setup and package lists with a kernel-free base.
          armUserspace = pkgs.runCommand "puredarwin-arm64-userspace" { } ''
            mkdir -p "$out"
            for package in ${
              lib.escapeShellArgs (
                map toString [
                  pdArm.libSystem
                  pdArm.icu
                  pdArm.libcxxabiDylib
                  pdArm.libcxxDylib
                  pdArm.libobjc
                  pdArm.corefoundation
                  pdArm.foundation
                  pdArm.iokit
                  pdArm.launchd
                  pdArm.launchctl
                  puredarwin.legacyPackages.${system}.pd.x86_64.localeData
                ]
              )
            }; do
              cp -a "$package/." "$out/"
              chmod -R u+w "$out"
            done
            if [ -e "$out/pd-sbin/launchd" ]; then
              install -Dm755 "$out/pd-sbin/launchd" "$out/sbin/launchd"
              rm "$out/pd-sbin/launchd"
              rmdir "$out/pd-sbin"
            fi
            cp -a ${pdArm.userland}/. "$out/"
          '';
          armImage = image: image.override { baseSystem = armUserspace; };
          usbPackages = lib.optional (pdTools ? iousblib) pdTools.iousblib;
          minimalImage = if arm then armImage images.image-arm64-virt-minimal else images.image-minimal;
          minimal = minimalImage.override (old: {
            extraPackages = old.extraPackages ++ usbPackages;
          });
          # The Wayland images leave out X11. Guest X11 clients use the host X server.
          x11Packages =
            if arm then
              with pdArm;
              [
                libX11
                libxcb
                libXau
                libXdmcp
                libXext
                libXrender
                libXfixes
                libXcursor
                xlibLocale
                xterm
                xeyes
              ]
            else
              map (name: pdX86.${name}) [
                "libX11-shared"
                "libxcb-shared"
                "libXau-shared"
                "libXdmcp-shared"
                "libXext-shared"
                "libXrender-shared"
                "libXfixes"
                "libXcursor"
                "xlibLocale"
                "xterm"
                "xeyes"
              ];
          pdTools = if arm then pdArm else puredarwin.legacyPackages.${system}.pd.x86_64;
          guestTests = pkgs.callPackage ./nix/guest-tests.nix (
            {
              src = ./tests/guest;
              testDmgs = pdTools.test-dmgs or null;
              inherit (pdTools)
                darwinCrossToolchain
                nativeLd
                appleSdk
                libSystem
                corefoundation
                iokit
                ;
            }
            // lib.optionalAttrs arm { inherit (pdTools) targetTriple; }
          );
          cursorTheme = pkgs.runCommand "brackish-cursor-theme" { } ''
            icons="$out/usr/share/icons"
            mkdir -p "$icons/Adwaita" "$icons/default"
            cp -a ${pkgs.adwaita-icon-theme}/share/icons/Adwaita/cursors "$icons/Adwaita/"
            ln -s ../Adwaita/cursors "$icons/default/cursors"
          '';
          graphical =
            if arm then
              (armImage images.image-arm64-virt-wayland).override (old: {
                extraPackages =
                  map (
                    package:
                    if lib.getName package == "puredarwin-wlroots-nox" then
                      armWaylandWlroots package
                    else if lib.getName package == "puredarwin-sway-nox" then
                      package.override (args: {
                        wlroots = armWaylandWlroots args.wlroots;
                      })
                    else
                      package
                  ) old.extraPackages
                  ++ [
                    pdArm.gluBuild
                    cursorTheme
                  ]
                  ++ lib.optional (pdArm ? nvk-vulkan) pdArm.nvk-vulkan
                  ++ lib.optional (pdArm ? mslc-pd) pdArm.mslc-pd
                  ++ lib.optional (pdTools ? appinstall) pdTools.appinstall
                  ++ usbPackages
                  ++ x11Packages;
              })
            else
              images.image-wayland-minimal.override (old: {
                extraPackages =
                  old.extraPackages
                  ++ [
                    cursorTheme
                  ]
                  ++ lib.optional (pdTools ? appinstall) pdTools.appinstall
                  ++ usbPackages
                  ++ x11Packages;
              });
          armWaylandWlroots =
            package:
            package.overrideAttrs (old: {
              # Wayland sends native dev_t bytes. A Linux compositor's IDs
              # cannot name guest Darwin render nodes.
              postPatch = (old.postPatch or "") + ''
                substituteInPlace backend/wayland/backend.c \
                  --replace-fail 'dev_t main_device_id;' $'dev_t main_device_id;\n\tbool foreign_device;' \
                  --replace-fail 'assert(dev_id_arr->size == sizeof(dev_id));' $'if (dev_id_arr->size != sizeof(dev_id)) {\n\t\tfeedback_data->foreign_device = true;\n\t\treturn;\n\t}' \
                  --replace-fail 'if (feedback_data->format_table == NULL)' 'if (feedback_data->foreign_device || feedback_data->format_table == NULL)' \
                  --replace-fail 'zwp_linux_dmabuf_feedback_v1_destroy(linux_dmabuf_feedback_v1);' \
                    $'zwp_linux_dmabuf_feedback_v1_destroy(linux_dmabuf_feedback_v1);\n\t\tif (feedback_data.foreign_device) {\n\t\t\tzwp_linux_dmabuf_v1_destroy(wl->zwp_linux_dmabuf_v1);\n\t\t\twl->zwp_linux_dmabuf_v1 = NULL;\n\t\t}'
              '';
            });
          armMesa = pdArm.mesa-asahi or pdArm.mesa-msm;
          armGlu = pdArm.gluBuild.override { mesa = armMesa; };
          armOpenGL = pdArm.openglFrameworkNox.override {
            mesa = armMesa;
            glu = armGlu;
          };
          armAppFrameworks = pdArm.appFrameworks.override {
            appkit = pdArm.appkit-msm;
            quartzcore = pdArm.quartzcore-msm;
            openglFramework = armOpenGL;
            mesa = armMesa;
            corevideo = pdArm.corevideo.override {
              openglFramework = armOpenGL;
              mesa = armMesa;
              glu = armGlu;
            };
            libz = pdArm.libzDylib;
          };
          armArgonCompositor = pkgs.runCommand "brackish-argon-compositor" { } ''
            install -Dm755 ${pdArm.neuswc-msm}/bin/neuswc "$out/bin/neuswc"
          '';
          armGuestLinker =
            (pdArm.cctools.override {
              pname = "brackish-arm64-guest-linker";
              puredarwinArch = "arm64";
              arm64CrossToolchain = puredarwin.legacyPackages.${system}.toolchain.arm64-cross-toolchain;
              buildTargets = [ "ld64_selfhost" ];
              installUserland = false;
            }).overrideAttrs
              (old: {
                postInstall = (old.postInstall or "") + ''
                  install -Dm755 build-nix/tools/cctools/ld64-selfhost/ld "$out/usr/bin/ld"
                '';
              });
          pdX86 = puredarwin.legacyPackages.${system}.pd.x86_64;
          x86GuestLinker =
            (pdX86.cctools.override {
              pname = "brackish-x86_64-guest-linker";
              buildTargets = [ "ld64_selfhost" ];
              installUserland = false;
            }).overrideAttrs
              (old: {
                postInstall = (old.postInstall or "") + ''
                  install -Dm755 build-nix/tools/cctools/ld64-selfhost/ld "$out/usr/bin/ld"
                '';
              });
          # The x86_64 Wayland tree already has AppKit, WindowServer, the
          # application frameworks and the Argon session.
          x86CocoaPackages = [
            x86GuestLinker
            pdX86.vulkanLoader
            pdX86.gluBuild
            pdX86.applicationservices
            pdX86.audiotoolbox
            pdX86.coreaudiod
            pdX86.swiftRuntime
            pdX86.framework-compat
            pdX86.clang
          ]
          ++ map (name: pdX86.${name}) (
            builtins.filter (name: pdX86 ? ${name}) [
              "swiftSupplemental"
              "swiftFoundation"
              "swiftFoundationOverlay"
              "quartz"
              "quicklookui"
              "securityinterface"
              "storekit"
              "opendirectory"
              "cryptotokenkit"
              "network"
              "libpmenergy"
              "libsandbox"
              "bzip2"
              "libbz2Dylib"
              "accelerate"
              "coremediaio"
              "corebluetooth"
              "mediaaccessibility"
              "corewlan"
              "coreml"
              "mslc-pd"
              "pd-metal-surface"
              "openal"
              "certificates-bundle"
              "quicklookthumbnailing"
            ]
          );
          cocoa =
            if arm then
              graphical.override (old: {
                extraPackages =
                  old.extraPackages
                  ++ [
                    pdArm.argon-desktop-msm
                    armGuestLinker
                    armArgonCompositor
                    armGlu
                    pdArm.vulkanLoader
                    pdArm.applicationservices
                    pdArm.audiotoolbox
                    pdArm.coreaudiod
                    (armAppFrameworks.overrideAttrs (old: {
                      # PureDarwin's speech classes live in AVFoundation.
                      postBuild = (old.postBuild or "") + ''
                        if [ ! -f AVFAudio ]; then
                        cat > AVFAudio.c <<'EOF'
                        const float AVSpeechUtteranceDefaultSpeechRate = 0.5f;
                        const float AVSpeechUtteranceMaximumSpeechRate = 1.0f;
                        EOF
                          $CC $CFLAGS -c AVFAudio.c -o AVFAudio.o
                          $CC $LDFLAGS $(fw AVFAudio) AVFAudio.o -Wl,-reexport_library,AVFoundation -lSystem -o AVFAudio
                        fi

                        # PureDarwin implements the CI classes inside QuartzCore.
                        if [ ! -f CoreImage ]; then
                          $CC $CFLAGS -x c -c /dev/null -o CoreImage.o
                          $CC $LDFLAGS $(fw CoreImage) CoreImage.o \
                            -Wl,-reexport_library,${pdArm.quartzcore-msm}/usr/lib/libQuartzCore.dylib -lSystem -o CoreImage
                        fi
                      '';
                      postInstall = (old.postInstall or "") + ''
                        for name in AVFAudio CoreImage; do
                          F="$out/System/Library/Frameworks/$name.framework"
                          if [ -f "$F/Versions/A/$name" ]; then continue; fi
                          install -Dm755 "$name" "$F/Versions/A/$name"
                          ln -s A "$F/Versions/Current"
                          ln -s "Versions/Current/$name" "$F/$name"
                        done
                      '';
                    }))
                    pdArm.swiftRuntime
                    pdArm.framework-compat
                  ]
                  ++ lib.optional (pdArm ? swiftSupplemental) pdArm.swiftSupplemental
                  ++ lib.optional (pdArm ? swiftFoundation) pdArm.swiftFoundation
                  ++ lib.optional (pdArm ? swiftFoundationOverlay) pdArm.swiftFoundationOverlay
                  ++ lib.optional (pdArm ? quartz) pdArm.quartz
                  ++ lib.optional (pdArm ? quicklookui) (pdArm.quicklookui.override { appkit = pdArm.appkit-msm; })
                  ++ lib.optional (pdArm ? securityinterface) (
                    pdArm.securityinterface.override { appkit = pdArm.appkit-msm; }
                  )
                  ++ lib.optional (pdArm ? storekit) pdArm.storekit
                  ++ lib.optional (pdArm ? opendirectory) pdArm.opendirectory
                  ++ lib.optional (pdArm ? cryptotokenkit) pdArm.cryptotokenkit
                  ++ lib.optional (pdArm ? network) pdArm.network
                  ++ lib.optional (pdArm ? libpmenergy) pdArm.libpmenergy
                  ++ lib.optional (pdArm ? libsandbox) pdArm.libsandbox
                  ++ lib.optional (pdArm ? bzip2) pdArm.bzip2
                  ++ lib.optional (pdArm ? libbz2Dylib) pdArm.libbz2Dylib
                  ++ lib.optional (pdArm ? accelerate) pdArm.accelerate
                  ++ lib.optional (pdArm ? coremediaio) pdArm.coremediaio
                  ++ lib.optional (pdArm ? corebluetooth) pdArm.corebluetooth
                  ++ lib.optional (pdArm ? mediaaccessibility) pdArm.mediaaccessibility
                  ++ lib.optional (pdArm ? corewlan) pdArm.corewlan
                  ++ lib.optional (pdArm ? coreml) pdArm.coreml
                  ++ lib.optional (pdArm ? mslc-pd) pdArm.mslc-pd
                  ++ lib.optional (pdArm ? pd-metal-surface) pdArm.pd-metal-surface
                  ++ lib.optional (pdArm ? kerberos) pdArm.kerberos
                  ++ lib.optional (pdArm ? openal) pdArm.openal
                  ++ lib.optional (pdArm ? certificates-bundle) pdArm.certificates-bundle
                  ++ lib.optional (pdArm ? quicklookthumbnailing) (
                    pdArm.quicklookthumbnailing.override { appkit = pdArm.appkit-msm; }
                  )
                  ++ (pdArm.metalRuntime or (lib.optionals (pdArm ? metalObjcPdNox) [
                    (pdArm.metalObjcPdNox.override {
                      appkit = pdArm.appkit-msm;
                      quartzcore = pdArm.quartzcore-msm;
                      openglFramework = armOpenGL;
                      mesa = armMesa;
                      appFrameworks = armAppFrameworks;
                      metalPd = pdArm.metalPdNox.override { mesa = armMesa; };
                    })
                    pdArm.glfw
                    pdArm.spirvCross
                  ])
                  )
                  ++ lib.optionals (pdArm ? mesa-asahi) [
                    pdArm.libdrm-dri
                    armMesa
                  ];
              })
            else
              graphical.override (old: {
                extraPackages = lib.unique (old.extraPackages ++ x86CocoaPackages);
              });
          cocoaTree =
            if arm then
              cocoa.systemTree.overrideAttrs (old: {
                nativeBuildInputs = (old.nativeBuildInputs or [ ]) ++ [ pkgs.rsync ];
                postInstall = (old.postInstall or "") + ''
                  # Cocoa's OpenGL clients use RTLD_NOLOAD through multiple
                  # framework paths. Restore their shared identity after the Argon merge.
                  opengl="$out/System/Library/Frameworks/OpenGL.framework"
                  if [ -f "$opengl/Versions/A/OpenGL" ]; then
                    ln -sfnT Versions/A/OpenGL "$opengl/OpenGL"
                    if [ -d "$opengl/Versions/Current" ] && [ ! -L "$opengl/Versions/Current" ]; then
                      ln -sfnT ../A/OpenGL "$opengl/Versions/Current/OpenGL"
                    fi
                    ln -sfnT ../../System/Library/Frameworks/OpenGL.framework/Versions/A/OpenGL \
                      "$out/usr/lib/libOpenGL.dylib"
                  fi
                  iosurface="$out/System/Library/Frameworks/IOSurface.framework"
                  if [ -f "$iosurface/Versions/A/IOSurface" ]; then
                    ln -sfnT Versions/A/IOSurface "$iosurface/IOSurface"
                    if [ -d "$iosurface/Versions/Current" ] && [ ! -L "$iosurface/Versions/Current" ]; then
                      ln -sfnT ../A/IOSurface "$iosurface/Versions/Current/IOSurface"
                    fi
                  fi
                '';
                # Argon materializes framework directories that are symlinks
                # in the base packages. Merge them without following links.
                installPhase =
                  lib.replaceStrings
                    [
                      ''cp -a --remove-destination -- "$entry" "$staging"/''
                      ''ln -sf ../../bin/clang "$staging/usr/bin/cc"''
                    ]
                    [
                      ''rsync -a --ignore-times --force -- "$entry" "$staging"/''
                      ''ln -sf clang "$staging/usr/bin/cc"''
                    ]
                    old.installPhase;
              })
            else
              cocoa.systemTree;
          withDarwinPaths =
            tree:
            tree.overrideAttrs (old: {
              postInstall = (old.postInstall or "") + ''
                # Darwin applications and sandbox profiles name the same
                # configuration files via /etc and /private/etc.
                if [ -d "$out/etc" ] && [ ! -L "$out/etc" ] &&
                   [ ! -e "$out/private/etc" ] && [ ! -L "$out/private/etc" ]; then
                  mkdir -p "$out/private"
                  mv -T "$out/etc" "$out/private/etc"
                  ln -sT private/etc "$out/etc"
                fi
                # Keep the runtime directory on the canonical Darwin path
                # used by sandbox rules for sockets such as mDNSResponder.
                if [ -d "$out/var/run" ] && [ ! -L "$out/var/run" ] &&
                   [ ! -e "$out/private/var/run" ] && [ ! -L "$out/private/var/run" ]; then
                  mkdir -p "$out/private/var"
                  mv -T "$out/var/run" "$out/private/var/run"
                  ln -sT ../private/var/run "$out/var/run"
                fi
              '';
            });
        in
        {
          default = pkgs.brackish;
          guest-tests = guestTests;

          puredarwin-rootfs = withDarwinPaths minimal.systemTree;
          puredarwin-graphical-rootfs = withDarwinPaths graphical.systemTree;
          puredarwin-cocoa-rootfs = withDarwinPaths cocoaTree;
          puredarwin-test-rootfs =
            withDarwinPaths
              (minimal.override (old: {
                extraPackages = old.extraPackages ++ [ guestTests ] ++ lib.optional (pdTools ? appinstall) pdTools.appinstall;
              })).systemTree;
        }
        # NVK for NVIDIA GPUs on the open kernel module, when the PureDarwin input has it.
        // lib.optionalAttrs (arm && pdArm ? nvk-vulkan) {
          puredarwin-nvk-rootfs =
            withDarwinPaths
              (minimal.override (old: {
                extraPackages = old.extraPackages ++ [ pdArm.nvk-vulkan ];
              })).systemTree;
        }
      );

      devShells = forAllSystems (
        { pkgs, ... }:
        {
          default = pkgs.brackish.shell;
        }
      );

      formatter = forAllSystems ({ system, ... }: treefmtEval.${system}.config.build.wrapper);

      checks = forAllSystems (
        { system, pkgs, ... }:
        {
          default = pkgs.brackish;
          formatting = treefmtEval.${system}.config.build.check self;
        }
        // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          nixos-daemon = import ./nix/tests/daemon.nix {
            inherit pkgs;
            module = self.nixosModules.brackish;
          };
          nixos-container = import ./nix/tests/container.nix {
            inherit pkgs;
            module = self.nixosModules.brackish;
            rootfs = self.packages.${system}.puredarwin-rootfs;
          };
        }
      );
    };
}
