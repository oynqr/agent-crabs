flake:
{
  config,
  lib,
  pkgs,
  utils,
  ...
}:
let
  inherit (lib)
    concatMap
    concatStringsSep
    escapeShellArg
    imap0
    mapAttrs'
    mapAttrsToList
    mkEnableOption
    mkIf
    mkOption
    nameValuePair
    optional
    optionals
    types
    ;

  cfg = config.services.agent-crabs;

  socketDirectory = "/run/agent-crabs";
  maximumUserNameLength = 19;
  fidoGroup = "agent-crabs-fido";
  fingerprintPattern = "SHA256:[A-Za-z0-9+/]{43}";
  certificateSuffix = "-cert.pub";

  keyOptions = description: {
    options = {
      file = mkOption {
        type = types.path;
        inherit description;
      };
      certificate = mkOption {
        type = types.nullOr types.path;
        default = null;
        description = "The OpenSSH user certificate of the key.";
      };
    };
  };

  constraintOptions = {
    options = {
      key = mkOption {
        type = types.strMatching fingerprintPattern;
        description = "The fingerprint of the key, for example SHA256:...";
      };
      confirm = mkOption {
        type = types.bool;
        default = false;
        description = "Whether the agent asks the user before each use of the key.";
      };
      destinations = mkOption {
        type = types.listOf (types.strMatching "[^[:space:]]+");
        default = [ ];
        example = [
          "host.example"
          "jump.example>alice@host.example"
        ];
        description = ''
          The destinations for which the agent uses the key to authenticate
          the user. Use the destination format of ssh-add -h. The agent reads
          the host keys from the known hosts files.
        '';
      };
    };
  };

  userOptions = {
    options = {
      keys = mkOption {
        type = types.listOf (
          types.submodule (keyOptions "An encrypted key file, as printed by agent-crabs export.")
        );
        default = [ ];
        description = "The declared post-quantum keys of the user.";
      };
      skKeys = mkOption {
        type = types.listOf (
          types.submodule (keyOptions "An OpenSSH private key file of a FIDO2 key (sk-ssh-ed25519).")
        );
        default = [ ];
        description = "The declared sk-ssh-ed25519 keys of the user.";
      };
      saltSecretFile = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = ''
          The path of a file that contains the salt secret, in the format
          that agent-crabs salt-secret export writes. The file must be
          outside the Nix store. If you set neither this option nor
          saltSecretCredential, the agent stores the salt secret in its state
          directory.
        '';
      };
      saltSecretCredential = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = ''
          The path of a file that contains the salt secret, encrypted with
          systemd-creds encrypt --name=salt-secret. The file must be outside
          the Nix store.
        '';
      };
      constraints = mkOption {
        type = types.listOf (types.submodule constraintOptions);
        default = [ ];
        description = "Constraints for keys. Only the configuration can remove them.";
      };
      knownHostsFiles = mkOption {
        type = types.listOf (types.either types.path types.str);
        default = [ ];
        example = [ "/etc/ssh/ssh_known_hosts" ];
        description = "Files in the known_hosts format that contain the host keys of the destinations.";
      };
      ticketMinutes = mkOption {
        type = types.ints.between 0 60;
        default = 0;
        description = ''
          The number of minutes that the agent retains the decrypted key for
          the terminal of the program after a touch. The value 0 turns tickets
          off.
        '';
      };
      ticketPrograms = mkOption {
        type = types.listOf (types.strMatching "/.+");
        default = [ ];
        example = lib.literalExpression ''[ "''${pkgs.openssh}/bin/ssh" ]'';
        description = "The programs that can receive tickets, as absolute paths.";
      };
      ticketPurposes = mkOption {
        type = types.listOf (types.strMatching "(userauth|sshsig)(:.+)?");
        default = [ ];
        description = "The purposes that can receive tickets. If the list is empty, tickets work for userauth and sshsig.";
      };
      allowForwardedTickets = mkOption {
        type = types.bool;
        default = false;
        description = "Whether tickets work for requests through a forwarded agent.";
      };
      touchTimeoutSeconds = mkOption {
        type = types.ints.between 1 3600;
        default = 30;
        description = "The number of seconds to wait for a touch on the security key.";
      };
      deviceWaitSeconds = mkOption {
        type = types.ints.between 0 3600;
        default = 60;
        description = "The number of seconds to wait for a security key to connect.";
      };
      logLevel = mkOption {
        type = types.nullOr (
          types.enum [
            "error"
            "warning"
            "notice"
            "info"
            "debug"
          ]
        );
        default = null;
        description = "The minimum level of the messages that the agent logs. If null, the level is info.";
      };
    };
  };

  agentSocket = name: "agent-crabs-agent-${name}";
  promptSocket = name: "agent-crabs-prompt-${name}";
  daemonService = name: "agent-crabs-${name}";

  constraintsFile =
    user:
    pkgs.writeText "agent-crabs-constraints" (
      concatStringsSep "\n" (
        concatMap (
          constraint:
          optional constraint.confirm "${constraint.key} confirm"
          ++ map (destination: "${constraint.key} destination ${destination}") constraint.destinations
        ) user.constraints
      )
      + "\n"
    );

  declaredCredentials =
    prefix: keys:
    concatMap (
      { index, key }:
      [ "${prefix}${toString index}:${key.file}" ]
      ++ optional (
        key.certificate != null
      ) "${prefix}${toString index}${certificateSuffix}:${key.certificate}"
    ) (imap0 (index: key: { inherit index key; }) keys);

  credentials =
    user:
    declaredCredentials "key-" user.keys
    ++ declaredCredentials "sk-" user.skKeys
    ++ optional (user.saltSecretFile != null) "salt-secret:${user.saltSecretFile}"
    ++ optional (user.constraints != [ ]) "constraints:${constraintsFile user}"
    ++ imap0 (index: file: "known-hosts-${toString index}:${file}") user.knownHostsFiles;

  daemonArguments =
    user:
    [
      "daemon"
      "--touch-timeout"
      (toString user.touchTimeoutSeconds)
      "--device-wait"
      (toString user.deviceWaitSeconds)
    ]
    ++ optionals (user.logLevel != null) [
      "--log-level"
      user.logLevel
    ]
    ++ optionals (user.ticketMinutes > 0) (
      [
        "--ticket-minutes"
        (toString user.ticketMinutes)
      ]
      ++ concatMap (program: [
        "--ticket-program"
        program
      ]) user.ticketPrograms
      ++ concatMap (purpose: [
        "--ticket-purpose"
        purpose
      ]) user.ticketPurposes
      ++ optional user.allowForwardedTickets "--allow-forwarded-tickets"
    );

  socketUnit = name: fileName: descriptorName: {
    description = "agent-crabs ${descriptorName} socket of ${name}";
    wantedBy = [ "sockets.target" ];
    listenStreams = [ "${socketDirectory}/${name}/${fileName}" ];
    socketConfig = {
      FileDescriptorName = descriptorName;
      SocketUser = name;
      SocketMode = "0600";
      DirectoryMode = "0755";
      Service = "${daemonService name}.service";
      RemoveOnStop = true;
    };
  };

  daemonUnit = name: user: {
    description = "agent-crabs SSH agent of ${name}";
    startLimitIntervalSec = 0;
    requires = [
      "${agentSocket name}.socket"
      "${promptSocket name}.socket"
    ];
    after = [
      "${agentSocket name}.socket"
      "${promptSocket name}.socket"
    ];
    serviceConfig = {
      ExecStart = utils.escapeSystemdExecArgs ([ (lib.getExe cfg.package) ] ++ daemonArguments user);
      Sockets = [
        "${agentSocket name}.socket"
        "${promptSocket name}.socket"
      ];
      DynamicUser = true;
      User = daemonService name;
      SupplementaryGroups = [ fidoGroup ];
      StateDirectory = "agent-crabs/${name}";
      StateDirectoryMode = "0700";
      LoadCredential = credentials user;
      LoadCredentialEncrypted = optional (
        user.saltSecretCredential != null
      ) "salt-secret:${user.saltSecretCredential}";
      UMask = "0077";
      CapabilityBoundingSet = "";
      AmbientCapabilities = "";
      NoNewPrivileges = true;
      PrivateTmp = true;
      PrivateNetwork = true;
      PrivateIPC = true;
      ProtectSystem = "strict";
      ProtectHome = true;
      ProtectKernelTunables = true;
      ProtectKernelModules = true;
      ProtectKernelLogs = true;
      ProtectClock = true;
      ProtectHostname = true;
      ProtectControlGroups = true;
      DevicePolicy = "closed";
      DeviceAllow = [ "char-hidraw rw" ];
      MemoryDenyWriteExecute = true;
      LockPersonality = true;
      RestrictAddressFamilies = [ "AF_UNIX" ];
      RestrictNamespaces = true;
      RestrictRealtime = true;
      RestrictSUIDSGID = true;
      RemoveIPC = true;
      SystemCallArchitectures = "native";
      SystemCallFilter = [
        "@system-service"
        "@keyring"
        "~@privileged @resources"
      ];
      KeyringMode = "private";
      MemorySwapMax = 0;
      LimitCORE = 0;
    };
  };

  forgetScript = pkgs.writeShellScript "agent-crabs-forget" (
    concatStringsSep "\n" (
      mapAttrsToList (name: _: ''
        if ${config.systemd.package}/bin/systemctl is-active --quiet ${escapeShellArg "${daemonService name}.service"}; then
          ${lib.getExe cfg.package} forget --all --user ${escapeShellArg name} || true
        fi
      '') cfg.users
    )
  );

  forbiddenAgent = path: lib.attrByPath path false config;

  forgetName = "forget";

  udevRules = pkgs.writeTextDir "lib/udev/rules.d/72-agent-crabs.rules" (
    ''
      SUBSYSTEM=="hidraw", ENV{ID_FIDO_TOKEN}=="1", GROUP="${fidoGroup}", MODE="0660"
    ''
    + lib.optionalString cfg.restrictFidoDevices ''
      SUBSYSTEM=="hidraw", ENV{ID_FIDO_TOKEN}=="1", TAG-="uaccess"
    ''
  );
in
{
  options.services.agent-crabs = {
    enable = mkEnableOption "the agent-crabs SSH agent";

    package = mkOption {
      type = types.package;
      default = flake.packages.${pkgs.stdenv.hostPlatform.system}.default;
      defaultText = lib.literalExpression "agent-crabs.packages.\${system}.default";
      description = "The agent-crabs package.";
    };

    restrictFidoDevices = mkOption {
      type = types.bool;
      default = false;
      description = ''
        Whether to restrict access to the FIDO security keys of the computer
        to agent-crabs. If true, web browsers have no access to the security
        keys.
      '';
    };

    users = mkOption {
      type = types.attrsOf (types.submodule userOptions);
      default = { };
      description = "The users of the agent. Each user has a separate agent.";
    };
  };

  config = mkIf cfg.enable {
    assertions = [
      {
        assertion = !config.programs.ssh.startAgent;
        message = "agent-crabs replaces ssh-agent. Set programs.ssh.startAgent to false.";
      }
      {
        assertion =
          !(forbiddenAgent [
            "services"
            "gnome"
            "gcr-ssh-agent"
            "enable"
          ]);
        message = "agent-crabs replaces the SSH agent of gcr. Set services.gnome.gcr-ssh-agent.enable to false.";
      }
      {
        assertion =
          !(forbiddenAgent [
            "services"
            "yubikey-agent"
            "enable"
          ]);
        message = "agent-crabs replaces yubikey-agent. Set services.yubikey-agent.enable to false.";
      }
      {
        assertion = !config.programs.gnupg.agent.enableSSHSupport;
        message = "agent-crabs replaces the SSH agent of GnuPG. Set programs.gnupg.agent.enableSSHSupport to false.";
      }
    ]
    ++ concatMap (name: [
      {
        assertion = config.users.users ? ${name};
        message = "services.agent-crabs.users.${name}: users.users has no user with this name.";
      }
      {
        assertion =
          builtins.stringLength name <= maximumUserNameLength
          && builtins.match "[a-z_][a-z0-9_-]*" name != null;
        message = "services.agent-crabs.users.${name}: the user name must have at most ${toString maximumUserNameLength} characters, and only a-z, 0-9, _, and -.";
      }
      {
        assertion = name != forgetName;
        message = "services.agent-crabs.users.${name}: the service agent-crabs-${forgetName} has this name. Choose a different user name.";
      }
      {
        assertion = cfg.users.${name}.ticketMinutes == 0 || cfg.users.${name}.ticketPrograms != [ ];
        message = "services.agent-crabs.users.${name}: tickets need at least one program in ticketPrograms.";
      }
      {
        assertion = lib.all (path: path == null || !lib.hasPrefix builtins.storeDir path) [
          cfg.users.${name}.saltSecretFile
          cfg.users.${name}.saltSecretCredential
        ];
        message = "services.agent-crabs.users.${name}: the salt secret file must be outside the Nix store.";
      }
      {
        assertion =
          cfg.users.${name}.saltSecretFile == null || cfg.users.${name}.saltSecretCredential == null;
        message = "services.agent-crabs.users.${name}: set saltSecretFile or saltSecretCredential, but not both.";
      }
    ]) (builtins.attrNames cfg.users);

    environment = {
      systemPackages = [ cfg.package ];
      extraInit = ''
        if [ -z "''${SSH_AUTH_SOCK:-}" ] && [ -n "''${USER:-}" ] && [ -S "${socketDirectory}/$USER/agent.sock" ]; then
          export SSH_AUTH_SOCK="${socketDirectory}/$USER/agent.sock"
        fi
      '';
    };

    boot.kernelModules = [ "hid" ];

    users.groups.${fidoGroup} = { };

    services.udev.packages = [ udevRules ];

    systemd = {
      sockets =
        mapAttrs' (
          name: _: nameValuePair (agentSocket name) (socketUnit name "agent.sock" "agent")
        ) cfg.users
        // mapAttrs' (
          name: _: nameValuePair (promptSocket name) (socketUnit name "prompt.sock" "prompt")
        ) cfg.users;

      services = lib.mkMerge [
        (mapAttrs' (name: user: nameValuePair (daemonService name) (daemonUnit name user)) cfg.users)
        (mkIf (cfg.users != { }) {
          "agent-crabs-${forgetName}" = {
            description = "End the tickets of agent-crabs before the system sleeps";
            before = [ "sleep.target" ];
            wantedBy = [ "sleep.target" ];
            serviceConfig = {
              Type = "oneshot";
              ExecStart = forgetScript;
            };
          };
        })
      ];

      user.services.agent-crabs-prompt = {
        description = "Prompt service of the agent-crabs SSH agent";
        wantedBy = [ "default.target" ];
        startLimitIntervalSec = 0;
        unitConfig.ConditionPathExists = "${socketDirectory}/%u/prompt.sock";
        serviceConfig = {
          ExecStart = "${lib.getExe cfg.package} prompt";
          Restart = "on-failure";
          RestartSec = "5s";
          RuntimeDirectory = "agent-crabs-prompt";
          CacheDirectory = "agent-crabs-prompt";
          NoNewPrivileges = true;
          LockPersonality = true;
          RestrictNamespaces = true;
          RestrictRealtime = true;
          RestrictSUIDSGID = true;
          UMask = "0077";
          RestrictAddressFamilies = [
            "AF_UNIX"
            "AF_NETLINK"
          ];
          SystemCallFilter = [ "@system-service" ];
          SystemCallArchitectures = "native";
          MemorySwapMax = 0;
          LimitCORE = 0;
        };
      };
    };
  };
}
