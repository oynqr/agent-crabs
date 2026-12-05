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
      etc = {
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
      cores = 2;
    };
  };
  testScript = ''
    import os
    import re
    import time
    from datetime import timedelta

    directory = "${directory}"
    scripts = "${runtime}/agent-crabs-prompt"
    pin = "2468"
    open_timeout = 300
    answer_timeout = 30
    light_minimum = 160
    dark_maximum = 96
    patch_width = 200
    patch_height = 40

    def as_user(command):
        return f"su - ${user} -c '${session} {command}'"

    def show_log():
        machine.log(machine.execute(f"cat {directory}/log")[1])

    def wait_for_line(line, timeout):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if machine.execute(f"grep -qx '{line}' {directory}/progress")[0] == 0:
                return
            if machine.execute(f"test -e {directory}/status")[0] == 0:
                show_log()
                raise Exception(f"the desktop test ended before: {line}")
            time.sleep(0.5)
        show_log()
        raise Exception(f"timed out before: {line}")

    def script_loaded(plugin):
        command = f"busctl --user call org.kde.KWin /Scripting org.kde.kwin.Scripting isScriptLoaded s {plugin}"
        return as_user(command + " | grep -q true")

    def centre_luminance(name):
        path = os.path.join(machine.out_dir, f"{name}.ppm")
        machine.send_monitor_command(f"screendump {path}")
        with open(path, "rb") as dump:
            data = dump.read()
        os.remove(path)
        header = re.match(rb"P6\s+(\d+)\s+(\d+)\s+255\s", data)
        if header is None:
            raise Exception("the screen dump is not a PPM image")
        width, height = int(header.group(1)), int(header.group(2))
        total = 0
        count = 0
        for y in range((height - patch_height) // 2, (height + patch_height) // 2):
            for x in range((width - patch_width) // 2, (width + patch_width) // 2):
                offset = header.end() + (y * width + x) * 3
                red, green, blue = data[offset], data[offset + 1], data[offset + 2]
                total += 0.299 * red + 0.587 * green + 0.114 * blue
                count += 1
        return total / count

    def confirm(tabs):
        for _ in range(tabs):
            machine.send_key("tab")
        machine.send_key("spc")

    steps = [
        ("alpha", "Type the PIN", "pin-light", lambda: machine.send_chars(pin + "\n")),
        ("bravo", "Type the PIN", "pin-second", lambda: machine.send_key("esc")),
        ("charlie", "approve this use", "confirm-light", lambda: confirm(1)),
        ("delta", "approve this use", None, lambda: confirm(2)),
        ("echo", "The key was used", "notice-light", lambda: machine.send_key("ret")),
        ("foxtrot", "Touch the security key", "touch-light", lambda: machine.send_key("esc")),
        ("golf", "Connect one of these", "missing-light", lambda: machine.send_key("esc")),
        ("hotel", "Type the PIN", "pin-dark", lambda: machine.send_chars(pin + "\n")),
    ]
    light_step = 0
    dark_step = len(steps) - 1
    plugins = []

    start_all()
    machine.wait_until_succeeds("pgrep plasmashell")
    machine.wait_until_succeeds(as_user("systemctl --user show-environment | grep -q ^WAYLAND_DISPLAY="))
    environment = machine.succeed(as_user("systemctl --user show-environment"))
    display = re.search(r"^WAYLAND_DISPLAY=(.+)$", environment, re.MULTILINE)
    if display is None:
        raise Exception("the session has no Wayland display")
    socket = os.path.join("${runtime}", display.group(1).strip())
    machine.log(f"Wayland socket {socket}")
    machine.wait_until_succeeds(f"test -S {socket}")
    machine.wait_until_succeeds(as_user("systemctl --user is-active plasma-plasmashell.service"))
    machine.execute(as_user(f"WAYLAND_DISPLAY={socket} konsole >&2 &"))
    machine.wait_until_succeeds("pgrep -u ${user} -x .konsole-wrappe", timeout=timedelta(minutes=1))
    machine.wait_for_text("alice@machine|Konsole", timeout=timedelta(minutes=5))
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

    for number, (program, heading, screenshot, answer) in enumerate(steps):
        with subtest(f"step {number}: {program}"):
            if number == dark_step:
                machine.succeed(as_user("QT_QPA_PLATFORM=offscreen plasma-apply-colorscheme BreezeDark"))
            machine.wait_until_fails("pgrep -f '[a]gent-crabs prompt-window'")
            machine.succeed(f"touch {directory}/start-{number}")
            wait_for_line(f"open {number}", open_timeout)
            machine.wait_for_text(program, timeout=timedelta(minutes=2))
            machine.wait_for_text(heading, timeout=timedelta(minutes=1))
            machine.wait_until_succeeds(f"ls {scripts} | grep -q '[.]js$'", timeout=timedelta(minutes=1))
            names = machine.succeed(f"ls {scripts}").split()
            loaded = [name.removesuffix(".js") for name in names if name.endswith(".js")]
            for plugin in loaded:
                machine.wait_until_succeeds(script_loaded(plugin), timeout=timedelta(seconds=answer_timeout))
            plugins.extend(loaded)
            if screenshot is not None:
                machine.screenshot(screenshot)
            if number == light_step:
                luminance = centre_luminance("light")
                machine.log(f"light window luminance {luminance:.0f}")
                assert luminance > light_minimum, luminance
            if number == dark_step:
                luminance = centre_luminance("dark")
                machine.log(f"dark window luminance {luminance:.0f}")
                assert luminance < dark_maximum, luminance
            answer()
            wait_for_line(f"answered {number}", answer_timeout)

    with subtest("the test passed and KWin unloaded every activation script"):
        machine.wait_until_succeeds(f"test -e {directory}/status", timeout=timedelta(minutes=2))
        status = machine.succeed(f"cat {directory}/status").strip()
        if status != "0":
            show_log()
            raise Exception(f"the desktop test failed with status {status}")
        machine.succeed(f"test -d {scripts} && test -z \"$(ls -A {scripts})\"")
        assert len(plugins) == len(steps), plugins
        for plugin in plugins:
            machine.wait_until_fails(script_loaded(plugin), timeout=timedelta(seconds=answer_timeout))
  '';
}).overrideTestDerivation
  (old: {
    nativeBuildInputs = old.nativeBuildInputs ++ [ jobserver ];
    buildCommand = "jobserverAcquirePhase\n" + old.buildCommand;
  })
