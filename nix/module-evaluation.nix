{
  pkgs,
  package,
  module,
  jobserver,
}:
let
  inherit (pkgs) lib;

  utils = import "${pkgs.path}/nixos/lib/utils.nix" {
    inherit lib pkgs;
    config = { };
  };

  keyFile = pkgs.writeText "declared-key" "encrypted key";
  certificateFile = pkgs.writeText "declared-certificate" "certificate";
  skKeyFile = pkgs.writeText "declared-sk-key" "sk key";
  saltSecretPath = "/run/keys/agent-crabs-salt";
  knownHostsPath = "/etc/ssh/ssh_known_hosts";
  fingerprint = "SHA256:" + lib.strings.replicate 43 "A";
  sshProgram = "${pkgs.openssh}/bin/ssh";

  evaluate =
    settings:
    (import "${pkgs.path}/nixos/lib/eval-config.nix" {
      inherit pkgs;
      inherit (pkgs.stdenv.hostPlatform) system;
      modules = [
        module
        {
          boot.loader.grub.enable = false;
          fileSystems."/" = {
            device = "none";
            fsType = "tmpfs";
          };
          system.stateVersion = lib.trivial.release;
          users.users = {
            alice.isNormalUser = true;
            bob.isNormalUser = true;
          };
          services.agent-crabs = {
            enable = true;
            inherit package;
          };
        }
        settings
      ];
    }).config;

  failedMessages =
    config:
    map (assertion: assertion.message) (
      lib.filter (
        assertion: !assertion.assertion && lib.hasInfix "agent-crabs" assertion.message
      ) config.assertions
    );

  good = evaluate {
    services.agent-crabs.users = {
      alice = {
        keys = [
          {
            file = keyFile;
            certificate = certificateFile;
          }
        ];
        skKeys = [ { file = skKeyFile; } ];
        saltSecretFile = saltSecretPath;
        constraints = [
          {
            key = fingerprint;
            confirm = true;
            destinations = [
              "host.example"
              "jump.example>alice@host.example"
            ];
          }
        ];
        knownHostsFiles = [ knownHostsPath ];
        ticketMinutes = 5;
        ticketPrograms = [ sshProgram ];
        ticketPurposes = [ "userauth" ];
      };
      bob.deviceWaitSeconds = 5;
    };
  };

  aliceService = good.systemd.services.agent-crabs-alice;
  bobService = good.systemd.services.agent-crabs-bob;
  credentials = aliceService.serviceConfig.LoadCredential;
  constraintsCredential = lib.findFirst (lib.hasPrefix "constraints:") null credentials;
  constraintsPath = lib.removePrefix "constraints:" constraintsCredential;

  expectFailure = description: settings: expected: {
    inherit description;
    ok = lib.any (lib.hasInfix expected) (failedMessages (evaluate settings));
  };

  facts = [
    {
      description = "the good configuration has no failed assertion";
      ok = failedMessages good == [ ];
    }
    {
      description = "the declared files are credentials";
      ok = lib.all (credential: lib.elem credential credentials) [
        "key-0:${keyFile}"
        "key-0-cert.pub:${certificateFile}"
        "sk-0:${skKeyFile}"
        "salt-secret:${saltSecretPath}"
        "known-hosts-0:${knownHostsPath}"
      ];
    }
    {
      description = "the constraints are a credential";
      ok = constraintsCredential != null;
    }
    {
      description = "bob has no constraints credential";
      ok = !lib.any (lib.hasPrefix "constraints:") (bobService.serviceConfig.LoadCredential or [ ]);
    }
    {
      description = "the daemons have no netlink";
      ok = lib.all (service: service.serviceConfig.RestrictAddressFamilies == [ "AF_UNIX" ]) [
        aliceService
        bobService
      ];
    }
    {
      description = "a failed start does not stop the sockets";
      ok = aliceService.startLimitIntervalSec == 0 && !(aliceService.serviceConfig ? Restart);
    }
    {
      description = "the forget service runs before sleep";
      ok = lib.elem "sleep.target" good.systemd.services.agent-crabs-forget.wantedBy;
    }
    {
      description = "the prompt user service exists";
      ok = good.systemd.user.services ? agent-crabs-prompt;
    }
    {
      description = "the prompt user service starts again after each failure";
      ok =
        let
          prompt = good.systemd.user.services.agent-crabs-prompt;
        in
        prompt.startLimitIntervalSec == 0
        && prompt.serviceConfig.Restart == "on-failure"
        && prompt.serviceConfig ? RestartSec;
    }
    {
      description = "the package is installed";
      ok = lib.elem package good.environment.systemPackages;
    }
    (expectFailure "a missing user is refused" {
      services.agent-crabs.users.carol = { };
    } "has no user with this name")
    (expectFailure "a long user name is refused" {
      users.users.a-very-long-user-name.isNormalUser = true;
      services.agent-crabs.users.a-very-long-user-name = { };
    } "at most 19 characters")
    (expectFailure "a user name with a dot is refused" {
      users.users."a.b".isNormalUser = true;
      services.agent-crabs.users."a.b" = { };
    } "only a-z")
    (expectFailure "a user named forget is refused" {
      users.users.forget.isNormalUser = true;
      services.agent-crabs.users.forget = { };
    } "Choose a different user name")
    (expectFailure "yubikey-agent is refused" {
      services.yubikey-agent.enable = true;
    } "replaces yubikey-agent")
    (expectFailure "tickets need a program" {
      services.agent-crabs.users.alice.ticketMinutes = 5;
    } "tickets need at least one program")
    (expectFailure "a salt secret in the store is refused" {
      services.agent-crabs.users.alice.saltSecretFile = "${builtins.storeDir}/salt";
    } "must be outside the Nix store")
    (expectFailure "two salt secrets are refused" {
      services.agent-crabs.users.alice = {
        saltSecretFile = saltSecretPath;
        saltSecretCredential = "/etc/credstore.encrypted/salt";
      };
    } "not both")
    {
      description = "an encrypted salt secret is an encrypted credential";
      ok =
        (evaluate {
          services.agent-crabs.users.bob.saltSecretCredential = "/etc/credstore.encrypted/salt";
        }).systemd.services.agent-crabs-bob.serviceConfig.LoadCredentialEncrypted == [
          "salt-secret:/etc/credstore.encrypted/salt"
        ];
    }
    (expectFailure "ssh-agent is refused" {
      programs.ssh.startAgent = true;
    } "replaces ssh-agent")
    (expectFailure "the SSH agent of GnuPG is refused" {
      programs.gnupg.agent = {
        enable = true;
        enableSSHSupport = true;
      };
    } "replaces the SSH agent of GnuPG")
  ];

  failedFacts = map (fact: fact.description) (lib.filter (fact: !fact.ok) facts);
in
assert lib.assertMsg (
  failedFacts == [ ]
) "module evaluation: ${lib.concatStringsSep "; " failedFacts}";
pkgs.runCommand "agent-crabs-module-evaluation"
  {
    agentSocket = good.systemd.units."agent-crabs-agent-alice.socket".text;
    promptSocket = good.systemd.units."agent-crabs-prompt-alice.socket".text;
    aliceService = good.systemd.units."agent-crabs-alice.service".text;
    bobService = good.systemd.units."agent-crabs-bob.service".text;
    promptService = good.systemd.user.units."agent-crabs-prompt.service".text;
    kernelModules = lib.concatLines good.boot.kernelModules;
    passAsFile = [
      "agentSocket"
      "promptSocket"
      "aliceService"
      "bobService"
      "promptService"
      "kernelModules"
    ];
    inherit constraintsPath;
    expectedConstraints = ''
      ${fingerprint} confirm
      ${fingerprint} destination host.example
      ${fingerprint} destination jump.example>alice@host.example
    '';
    udevRules = "${
      lib.findFirst (package: package.name == "72-agent-crabs.rules") null good.services.udev.packages
    }/lib/udev/rules.d/72-agent-crabs.rules";
    restrictedUdevRules = "${
      lib.findFirst (package: package.name == "72-agent-crabs.rules") null
        (evaluate { services.agent-crabs.restrictFidoDevices = true; }).services.udev.packages
    }/lib/udev/rules.d/72-agent-crabs.rules";
    passthru = { inherit good; };
    nativeBuildInputs = [ jobserver ];
  }
  ''
    jobserverAcquirePhase
    expect() {
      if ! grep -q -x -F -- "$2" "$1"; then
        echo "$1 does not have the line: $2" >&2
        exit 1
      fi
    }
    expect "$agentSocketPath" "ListenStream=/run/agent-crabs/alice/agent.sock"
    expect "$agentSocketPath" "FileDescriptorName=agent"
    expect "$agentSocketPath" "SocketUser=alice"
    expect "$agentSocketPath" "SocketMode=0600"
    expect "$agentSocketPath" "Service=agent-crabs-alice.service"
    expect "$promptSocketPath" "ListenStream=/run/agent-crabs/alice/prompt.sock"
    expect "$promptSocketPath" "FileDescriptorName=prompt"
    expect "$aliceServicePath" "DynamicUser=true"
    expect "$aliceServicePath" "StateDirectory=agent-crabs/alice"
    expect "$aliceServicePath" "SystemCallFilter=@system-service"
    expect "$aliceServicePath" "SystemCallFilter=@keyring"
    expect "$aliceServicePath" "SystemCallFilter=~@privileged @resources"
    expect "$aliceServicePath" "RestrictAddressFamilies=AF_UNIX"
    expect "$aliceServicePath" "Sockets=agent-crabs-agent-alice.socket"
    expect "$aliceServicePath" "Sockets=agent-crabs-prompt-alice.socket"
    expect "$aliceServicePath" ${lib.escapeShellArg "ExecStart=${
      utils.escapeSystemdExecArgs [
        (lib.getExe package)
        "daemon"
        "--touch-timeout"
        "30"
        "--device-wait"
        "60"
        "--ticket-minutes"
        "5"
        "--ticket-program"
        sshProgram
        "--ticket-purpose"
        "userauth"
      ]
    }"}
    expect "$bobServicePath" "RestrictAddressFamilies=AF_UNIX"
    if grep -q AF_NETLINK "$bobServicePath"; then
      echo "the daemon of bob has netlink" >&2
      exit 1
    fi
    expect "$aliceServicePath" "StartLimitIntervalSec=0"
    expect "$kernelModulesPath" "hid"
    expect "$promptServicePath" "ConditionPathExists=/run/agent-crabs/%u/prompt.sock"
    expect "$promptServicePath" "RestrictNamespaces=true"
    expect "$promptServicePath" "RestrictSUIDSGID=true"
    if grep -E -q '^(Protect|Private|ReadOnlyPaths|ReadWritePaths|InaccessiblePaths|ExecPaths|NoExecPaths|TemporaryFileSystem|BindPaths|BindReadOnlyPaths|ProcSubset|RootDirectory|RootImage|MountAPIVFS|MountFlags|MountImages|ExtensionImages|ExtensionDirectories|DynamicUser|LogNamespace)' "$promptServicePath"; then
      echo "the prompt service has a namespace option, so it cannot use the terminals of programs" >&2
      exit 1
    fi
    printf '%s' "$expectedConstraints" | cmp - "$constraintsPath"
    grep -q 'GROUP="agent-crabs-fido"' "$udevRules"
    if grep -q uaccess "$udevRules"; then
      echo "the default udev rules remove uaccess" >&2
      exit 1
    fi
    grep -q 'TAG-="uaccess"' "$restrictedUdevRules"
    test -f ${package}/share/applications/agent-crabs.desktop
    grep -q -x "Icon=dialog-password" ${package}/share/applications/agent-crabs.desktop
    touch "$out"
  ''
