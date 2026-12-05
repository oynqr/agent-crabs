{
  pkgs,
  desktopTests,
  package,
  jobserver,
}:
let
  inherit (pkgs) lib;
  user = "alice";
  uid = 1000;
  runtime = "/run/user/${toString uid}";
  directory = "/tmp/agent-crabs-desktop";
  session = "XDG_RUNTIME_DIR=${runtime} DBUS_SESSION_BUS_ADDRESS=unix:path=${runtime}/bus";
in
(pkgs.testers.runNixOSTest {
  name = "agent-crabs-vm-window";
  enableOCR = true;
  nodes.machine = {
    imports = [ "${pkgs.path}/nixos/tests/common/user-account.nix" ];
    services = {
      xserver.enable = true;
      desktopManager.plasma6.enable = true;
      displayManager = {
        plasma-login-manager.enable = true;
        autoLogin = {
          enable = true;
          inherit user;
        };
      };
    };
    environment = {
      plasma6.excludePackages = [ pkgs.kdePackages.elisa ];
      systemPackages = [ desktopTests ];
    };
    virtualisation = {
      memorySize = 4096;
      cores = 2;
    };
  };
  testScript = ''
    import time
    from datetime import timedelta

    directory = "${directory}"
    pin = "2468"

    def as_user(command):
        return f"su - ${user} -c '${session} {command}'"

    def wait_for_line(line):
        deadline = time.monotonic() + 300
        while time.monotonic() < deadline:
            if machine.execute(f"grep -qx '{line}' {directory}/progress")[0] == 0:
                return
            if machine.execute(f"test -e {directory}/status")[0] == 0:
                machine.log(machine.execute(f"cat {directory}/log")[1])
                raise Exception(f"the desktop test ended before: {line}")
            time.sleep(0.5)
        machine.log(machine.execute(f"cat {directory}/log")[1])
        raise Exception(f"timed out before: {line}")

    def confirm(tabs):
        for _ in range(tabs):
            machine.send_key("tab")
        machine.send_key("spc")

    steps = [
        ("Type the PIN", "pin-light", lambda: machine.send_chars(pin + "\n")),
        ("Type the PIN", "pin-second", lambda: machine.send_key("esc")),
        ("approve this use", "confirm-light", lambda: confirm(1)),
        ("approve this use", None, lambda: confirm(2)),
        ("The key was used", "notice-light", lambda: machine.send_key("ret")),
        ("Touch the security key", "touch-light", lambda: machine.send_key("esc")),
        ("Connect one of these", "missing-light", lambda: machine.send_key("esc")),
        ("Type the PIN", "pin-dark", lambda: machine.send_chars(pin + "\n")),
    ]
    dark_step = len(steps) - 1

    start_all()
    machine.wait_until_succeeds("pgrep plasmashell")
    machine.wait_until_succeeds(as_user("systemctl --user show-environment | grep -q ^WAYLAND_DISPLAY="))
    machine.succeed(f"install -d -m 700 -o ${user} {directory}")
    machine.succeed(
        as_user(
            "AGENT_CRABS_EXECUTABLE=${lib.getExe package} "
            + f"AGENT_CRABS_DESKTOP_DIRECTORY={directory} "
            + "agent-crabs-desktop-tests --ignored --nocapture --test-threads 1 "
            + f">{directory}/log 2>&1; echo $? >{directory}/status"
        )
        + " >&2 &"
    )

    for number, (heading, screenshot, answer) in enumerate(steps):
        with subtest(f"step {number}: {heading}"):
            if number == dark_step:
                machine.succeed(as_user("QT_QPA_PLATFORM=offscreen plasma-apply-colorscheme BreezeDark"))
            machine.succeed(f"touch {directory}/start-{number}")
            wait_for_line(f"open {number}")
            machine.wait_for_text(heading, timeout=timedelta(minutes=2))
            if screenshot is not None:
                machine.screenshot(screenshot)
            answer()
            wait_for_line(f"answered {number}")

    with subtest("the test passed and left no activation script"):
        machine.wait_until_succeeds(f"test -e {directory}/status", timeout=timedelta(minutes=2))
        status = machine.succeed(f"cat {directory}/status").strip()
        if status != "0":
            machine.log(machine.execute(f"cat {directory}/log")[1])
            raise Exception(f"the desktop test failed with status {status}")
        scripts = "${runtime}/agent-crabs-prompt"
        machine.succeed(f"test -d {scripts} && test -z \"$(ls -A {scripts})\"")
  '';
}).overrideTestDerivation
  (old: {
    nativeBuildInputs = old.nativeBuildInputs ++ [ jobserver ];
    buildCommand = "jobserverAcquirePhase\n" + old.buildCommand;
  })
