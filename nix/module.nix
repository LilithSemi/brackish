{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.virtualisation.brackish;
  enabledBuilders = lib.filterAttrs (_: builder: builder.enable) cfg.builders;
in
{
  options.virtualisation.brackish = {
    enable = lib.mkEnableOption "the system Brackish container daemon";
    package = lib.mkPackageOption pkgs "brackish" { };

    builders = lib.mkOption {
      type = lib.types.attrsOf (
        lib.types.submodule (
          { name, ... }: {
            options = {
              enable = lib.mkEnableOption "this Determinate Nix external builder";
              system = lib.mkOption {
                type = lib.types.nonEmptyStr;
                example = "aarch64-darwin";
                description = "Darwin system advertised to the Nix daemon.";
              };
              root = lib.mkOption {
                type = lib.types.nonEmptyStr;
                example = "default";
                default = name;
                description = "Imported image name, running container ID, or absolute PureDarwin root filesystem path.";
              };
            };
          }
        )
      );
      default.root = {
        enable = false;
        system = "${pkgs.stdenv.hostPlatform.parsed.cpu.name}-darwin";
      };
      description = "Named Brackish external builders.";
    };
  };

  config = lib.mkMerge [
    (lib.mkIf (enabledBuilders != { }) {
      virtualisation.brackish.enable = lib.mkDefault true;
      assertions = [
        {
          assertion = cfg.enable;
          message = "The Brackish external builder requires virtualisation.brackish.enable.";
        }
      ];
      nix.settings = {
        extra-experimental-features = [ "external-builders" ];
        external-builders = builtins.toJSON (
          lib.mapAttrsToList (_: builder: {
            systems = [ builder.system ];
            program = lib.getExe' cfg.package "brackish";
            args = [
              "nix-builder"
              builder.root
            ];
          }) enabledBuilders
        );
      };
      systemd.services.nix-daemon = {
        after = [ "brackish.socket" ];
        wants = [ "brackish.socket" ];
      };
    })

    (lib.mkIf cfg.enable {
      environment.systemPackages = [ cfg.package ];

      users = {
        groups.brackish = { };
        users.brackish = {
          isSystemUser = true;
          group = "brackish";
        };
      };

      systemd = {
        sockets.brackish = {
          description = "Brackish container daemon socket";
          wantedBy = [ "sockets.target" ];
          socketConfig = {
            ListenSequentialPacket = "/run/brackish.sock";
            SocketUser = "brackish";
            SocketGroup = "brackish";
            SocketMode = "0660";
            RemoveOnStop = true;
          };
        };
        services.brackish = {
          description = "Brackish container daemon";
          wantedBy = [ "multi-user.target" ];
          requires = [ "brackish.socket" ];
          after = [ "brackish.socket" ];
          serviceConfig = {
            Type = "exec";
            Sockets = "brackish.socket";
            ExecStart = "${lib.getExe' cfg.package "brackish"} daemon";
            RuntimeDirectory = "brackish";
            RuntimeDirectoryMode = "0700";
            RuntimeDirectoryPreserve = "yes";
            UMask = "0077";
            KillMode = "mixed";
            Restart = "on-failure";
          };
        };
      };
    })
  ];
}
