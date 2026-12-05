{
  pkgs,
  module,
  package,
  jobserver,
}:
let
  inherit (pkgs) lib;
  user = "alice";
  uid = 1000;
  runtime = "/run/user/${toString uid}";
  cores = 4;
  pin = "246813";
  session = "XDG_RUNTIME_DIR=${runtime} DBUS_SESSION_BUS_ADDRESS=unix:path=${runtime}/bus";

  setPin = pkgs.writeScript "set-pin" ''
    #!${pkgs.expect}/bin/expect -f
    set timeout 30
    spawn ${pkgs.libfido2}/bin/fido2-token -S [lindex $argv 0]
    expect "Enter new PIN"
    send "${pin}\r"
    expect "Enter the same PIN again"
    send "${pin}\r"
    expect eof
    catch wait result
    exit [lindex $result 3]
  '';
in
(pkgs.testers.runNixOSTest {
  name = "agent-crabs-vm-plasma";
  enableOCR = true;
  qemu.package = pkgs.qemu_test.override { canokeySupport = true; };
  nodes.machine = {
    imports = [
      "${pkgs.path}/nixos/tests/common/user-account.nix"
      module
    ];
    programs.kde-pim.enable = false;
    services = {
      xserver.enable = true;
      fwupd.enable = false;
      geoclue2.enable = false;
      orca.enable = false;
      pipewire.enable = false;
      power-profiles-daemon.enable = false;
      desktopManager.plasma6.enable = true;
      displayManager = {
        plasma-login-manager.enable = true;
        autoLogin = {
          enable = true;
          inherit user;
        };
      };
      agent-crabs = {
        enable = true;
        inherit package;
        users.${user} = { };
      };
    };
    environment = {
      plasma6.excludePackages = with pkgs.kdePackages; [
        ark
        baloo-widgets
        dolphin
        dolphin-plugins
        elisa
        ffmpegthumbs
        gwenview
        kate
        khelpcenter
        krdp
        ktexteditor
        okular
        plasma-browser-integration
        plasma-keyboard
        plasma-workspace-wallpapers
        qtvirtualkeyboard
        spectacle
        union
      ];
      systemPackages = [
        pkgs.libfido2
        pkgs.openssh
      ];
      etc = {
        "xdg/baloofilerc".text = lib.generators.toINI { } {
          "Basic Settings".Indexing-Enabled = false;
        };
        "xdg/kscreenlockerrc".text = lib.generators.toINI { } {
          Daemon = {
            Autolock = false;
            LockOnResume = false;
          };
        };
        "xdg/powerdevilrc".text = lib.generators.toINI { } {
          "AC][Display" = {
            DimDisplayWhenIdle = false;
            TurnOffDisplayWhenIdle = false;
          };
          "AC][SuspendAndShutdown".AutoSuspendAction = 0;
        };
      };
    };
    virtualisation = {
      memorySize = 4096;
      inherit cores;
      qemu.options = [
        "-device pci-ohci,id=usb-bus"
        "-device canokey,id=canokey,bus=usb-bus.0,file=/tmp/canokey-file"
      ];
    };
  };
  testScript = ''
    import os
    import re
    import shlex
    import time
    from datetime import timedelta

    pin = "${pin}"
    open_timeout = 300
    answer_timeout = timedelta(seconds=60)

    def as_user(command):
        return f"su - ${user} -c {shlex.quote('${session} ' + command)}"

    def screen_has(patterns, variants):
        return all(any(re.search(pattern, text) for text in variants) for pattern in patterns)

    def wait_for_texts(patterns, timeout):
        deadline = time.monotonic() + timeout
        variants = []
        while time.monotonic() < deadline:
            variants = [machine.get_screen_text()]
            if screen_has(patterns, variants):
                return
            variants = machine.get_screen_text_variants()
            if screen_has(patterns, variants):
                return
        machine.log(f"last OCR text: {variants}")
        raise Exception(f"timed out before the screen showed: {patterns}")

    def start_request(name, command):
        machine.succeed(f"rm -f /tmp/{name}.status")
        inner = f"WAYLAND_DISPLAY={socket} {command} > /tmp/{name}.out 2>&1; echo $? > /tmp/{name}.status"
        machine.succeed(f"systemd-run --expand-environment=no --collect --unit=request-{name} " + as_user(inner))

    def finish_request(name):
        machine.wait_until_succeeds(f"test -s /tmp/{name}.status", timeout=answer_timeout)
        status = machine.succeed(f"cat /tmp/{name}.status").strip()
        output = machine.execute(f"cat /tmp/{name}.out")[1]
        assert status == "0", output
        machine.wait_until_fails("pgrep -f '^/proc/self/exe prompt-window$'", timeout=answer_timeout)

    def window_matches():
        command = "busctl --user call org.kde.KWin /WindowsRunner org.kde.krunner1 Match s agent-crabs"
        return machine.succeed(as_user(command))

    def answer_with_pin(name, patterns):
        try:
            wait_for_texts(["Type the PIN", *patterns], open_timeout)
        except Exception:
            machine.screenshot(f"failed-{name}")
            machine.log(machine.execute("journalctl -b --no-pager -n 60 -u agent-crabs-${user}.service")[1])
            machine.log(machine.execute("journalctl -b --no-pager -n 60 _SYSTEMD_USER_UNIT=agent-crabs-prompt.service")[1])
            raise
        machine.screenshot(name)
        matches = window_matches()
        assert '"dialog-password"' in matches, matches
        machine.send_chars(pin + "\n")
        finish_request(name)

    start_all()
    machine.wait_until_succeeds("pgrep plasmashell")
    machine.wait_until_succeeds(as_user("systemctl --user show-environment | grep -q ^WAYLAND_DISPLAY="))
    environment = machine.succeed(as_user("systemctl --user show-environment"))
    display = re.search(r"^WAYLAND_DISPLAY=(.+)$", environment, re.MULTILINE)
    if display is None:
        raise Exception("the session has no Wayland display")
    socket = os.path.join("${runtime}", display.group(1).strip())
    machine.wait_until_succeeds(f"test -S {socket}")
    machine.wait_until_succeeds(as_user("systemctl --user is-active plasma-plasmashell.service"))
    splash_ended = (
        "test \"$(systemctl --user -M ${user}@ show -P InactiveEnterTimestampMonotonic plasma-ksplash.service)\" != 0"
        " && systemctl --user -M ${user}@ show -P ActiveState plasma-ksplash.service | grep -qxE 'inactive|failed'"
    )
    machine.wait_until_succeeds(splash_ended, timeout=timedelta(seconds=180))
    machine.wait_until_succeeds(as_user("systemctl --user is-active agent-crabs-prompt.service"))
    machine.wait_until_succeeds("journalctl -u agent-crabs-${user}.service --grep 'prompt broker .* is registered'")
    device = machine.succeed("fido2-token -L | grep -o '^/dev/hidraw[0-9]*' | head -n 1").strip()
    machine.succeed(f"${setPin} {device}")

    with subtest("the window asks for the PIN to make a key"):
        start_request("keygen", "agent-crabs keygen --user-verification -C plasma -o /home/${user}/plasma.pub")
        answer_with_pin("keygen", [r"program .agent-crabs. \(process", r"key .plasma.", "make a new key"])
        machine.succeed("test -s /home/${user}/plasma.pub")

    with subtest("a second window asks for the PIN to sign"):
        start_request(
            "sign",
            "sh -c 'echo signed > /home/${user}/signed && ssh-keygen -Y sign -q -n git -f /home/${user}/plasma.pub /home/${user}/signed'",
        )
        answer_with_pin("sign", [r"program .ssh-keygen. \(process", r"key .plasma.", r"namespace .git."])
        machine.succeed("test -s /home/${user}/signed.sig")

    with subtest("the prompt service ran the window in its sandbox"):
        machine.succeed("journalctl -u agent-crabs-${user}.service --grep 'signed with .* for process'")
        properties = machine.succeed(as_user("systemctl --user show -p RestrictNamespaces -p NoNewPrivileges agent-crabs-prompt.service"))
        assert "NoNewPrivileges=yes" in properties, properties
        assert "RestrictNamespaces=yes" in properties, properties
  '';
}).overrideTestDerivation
  (old: {
    nativeBuildInputs = old.nativeBuildInputs ++ [ jobserver ];
    jobserverTokens = toString cores;
    buildCommand = "jobserverAcquirePhase\n" + old.buildCommand;
  })
