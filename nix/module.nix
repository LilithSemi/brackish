{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.virtualisation.brackish;
in
{
  options.virtualisation.brackish = {
    enable = lib.mkEnableOption "the system Brackish container daemon";
    package = lib.mkPackageOption pkgs "brackish" { };
  };

  config = lib.mkIf cfg.enable {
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
  };
}
