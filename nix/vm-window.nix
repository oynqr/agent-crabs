{
  pkgs,
  testPrograms,
  package,
  jobserver,
}:
let
  inherit (pkgs) lib;
  user = "alice";
  uid = 1000;
  runtime = "/run/user/${toString uid}";
  directory = "/tmp/agent-crabs-desktop";
  cores = 4;
  notificationMilliseconds = 8000;
  session = "XDG_RUNTIME_DIR=${runtime} DBUS_SESSION_BUS_ADDRESS=unix:path=${runtime}/bus";
in
(pkgs.testers.runNixOSTest {
  name = "agent-crabs-vm-window";
  enableOCR = true;
  nodes.machine = {
    imports = [ "${pkgs.path}/nixos/tests/common/user-account.nix" ];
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
    };
    environment = {
      sessionVariables.QT_LOGGING_RULES = "kwin_scripting.debug=true";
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
      systemPackages = [ testPrograms ];
      etc = {
        "xdg/baloofilerc".text = lib.generators.toINI { } {
          "Basic Settings".Indexing-Enabled = false;
        };
        "xdg/plasmanotifyrc".text = lib.generators.toINI { } {
          Notifications.PopupTimeout = notificationMilliseconds;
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
    };
  };
  testScript = ''
    import os
    import re
    import time
    from datetime import timedelta

    directory = "${directory}"
    scripts = "${runtime}/agent-crabs-prompt"
    activation_source = "${../src/broker/kwin.rs}"
    desktop_source = "${../tests/desktop.rs}"
    notices_source = "${../src/broker/notices.rs}"
    notification_milliseconds = ${toString notificationMilliseconds}
    pin = "2468"
    open_timeout = 300
    answer_timeout = 30
    notice_timeout = 60
    expired_reason = "1"
    answer_margin = 30
    script_timeout = 60
    light_minimum = 160
    dark_maximum = 96
    patch_width = 200
    patch_height = 40
    minimum_changed = 0.8
    extreme_focus_protection = 4
    focus_attempts = 3
    focus_timeout = 10
    bytes_per_pixel = 3
    luma_weights = (0.299, 0.587, 0.114)

    def rust_answer_timeout():
        with open(desktop_source) as source:
            found = re.search(r"const ANSWER_TIMEOUT: Duration = Duration::from_secs\((\d+)\);", source.read())
        if found is None:
            raise Exception("tests/desktop.rs has no ANSWER_TIMEOUT")
        return int(found.group(1))

    step_budget = rust_answer_timeout() - answer_margin

    def source_number(path, pattern):
        with open(path) as source:
            found = re.search(pattern, source.read())
        if found is None:
            raise Exception(f"{path} has no match for {pattern}")
        return int(found.group(1))

    update_interval = source_number(notices_source, r"const UPDATE_INTERVAL: Duration = Duration::from_secs\((\d+)\);")
    if notification_milliseconds >= update_interval * 1000:
        raise Exception("the notification popups must expire before the notice update")
    notices = source_number(desktop_source, r"const NOTICES: usize = (\d+);")
    notice_pattern = rf"signed\s+{notices}\s+times"

    def expired_before_update(traffic):
        messages = re.split(r"^(?=signal |method call |method return |error )", traffic, flags=re.MULTILINE)
        expired = False
        for message in messages:
            values = re.findall(r"^\s+uint32 (\d+)$", message, re.MULTILINE)
            if "member=NotificationClosed" in message and values[1:2] == [expired_reason]:
                expired = True
            if "member=Notify" in message and f"signed {notices} times" in message:
                return expired
        return False

    def remaining(deadline, limit):
        left = min(limit, deadline - time.monotonic())
        if left <= 0:
            raise Exception("the step used all of the time of tests/desktop.rs")
        return left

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

    def screen_has(patterns, variants):
        return all(any(re.search(pattern, text) for text in variants) for pattern in patterns)

    def wait_for_texts(patterns, timeout):
        deadline = time.monotonic() + timeout
        variants = []
        while time.monotonic() < deadline:
            variants = [machine.get_screen_text()]
            if screen_has(patterns, variants):
                return
            if time.monotonic() >= deadline:
                break
            variants = machine.get_screen_text_variants()
            if screen_has(patterns, variants):
                return
        machine.log(f"last OCR text: {variants}")
        raise Exception(f"timed out before the screen showed: {patterns}")

    def script_state(plugin, state):
        command = f"busctl --user call org.kde.KWin /Scripting org.kde.kwin.Scripting isScriptLoaded s {plugin}"
        return as_user(command + f' | grep -qx "b {state}"')

    def expected_script():
        with open(activation_source) as source:
            text = source.read()
        placeholder = re.search(r'const PID_PLACEHOLDER: &str = "(\w+)";', text)
        script = re.search(r'const ACTIVATION_SCRIPT: &str = "([^"]*)";', text)
        if placeholder is None or script is None:
            raise Exception("the activation script was not found in the source")
        parts = script.group(1).split(placeholder.group(1))
        return re.compile("([0-9]+)".join(re.escape(part) for part in parts))

    def check_script(plugin, pattern):
        content = machine.succeed(f"cat {scripts}/{plugin}.js")
        match = pattern.fullmatch(content)
        if match is None:
            raise Exception(f"the script {plugin} is not the reviewed activation script")
        window = machine.succeed("pgrep -f '^/proc/self/exe prompt-window$'").split()
        assert len(window) == 1, window
        assert set(match.groups()) == {window[0]}, (match.groups(), window)

    def diagnose(number):
        machine.screenshot(f"failed-{number}")
        show_log()
        machine.log(machine.execute("ps -eo pid,args | grep '[p]rompt-window'")[1])
        machine.log(machine.execute(f"ls -la {scripts}; head -c 2000 {scripts}/*.js")[1])
        for name in machine.execute(f"ls {scripts}")[1].split():
            plugin = name.removesuffix(".js")
            command = f"busctl --user call org.kde.KWin /Scripting org.kde.kwin.Scripting isScriptLoaded s {plugin}"
            machine.log(plugin + " " + machine.execute(as_user(command))[1])
        machine.log(machine.execute("journalctl -b --no-pager -n 80 -t kwin_wayland")[1])

    def window_managed():
        command = "busctl --user call org.kde.KWin /WindowsRunner org.kde.krunner1 Match s agent-crabs"
        return as_user(command + ' | grep -qv "^a(sssida{sv}) 0$"')

    def mark_focus(name, step_deadline=float("inf")):
        for _ in range(focus_attempts):
            machine.send_key("ctrl-u")
            machine.send_chars(f"touch {directory}/{name}\n")
            deadline = time.monotonic() + remaining(step_deadline, focus_timeout)
            while time.monotonic() < deadline:
                if machine.execute(f"test -e {directory}/{name}")[0] == 0:
                    return
                time.sleep(0.5)
        raise Exception(f"the keys did not reach Konsole: {name}")

    def screen_patch(name):
        path = os.path.join(machine.out_dir, f"{name}.ppm")
        machine.send_monitor_command(f"screendump {path}")
        with open(path, "rb") as dump:
            data = dump.read()
        os.remove(path)
        header = re.match(rb"P6\s+(\d+)\s+(\d+)\s+255\s", data)
        if header is None:
            raise Exception("the screen dump is not a PPM image")
        width, height = int(header.group(1)), int(header.group(2))
        patch = []
        for y in range((height - patch_height) // 2, (height + patch_height) // 2):
            for x in range((width - patch_width) // 2, (width + patch_width) // 2):
                offset = header.end() + (y * width + x) * bytes_per_pixel
                patch.append(tuple(data[offset : offset + bytes_per_pixel]))
        return patch

    def window_luminance(name, before):
        after = screen_patch(name)
        changed = [pixel for pixel, old in zip(after, before) if pixel != old]
        fraction = len(changed) / len(after)
        machine.log(f"{name} window changed {fraction:.2f} of the patch")
        assert fraction >= minimum_changed, fraction
        total = sum(sum(weight * channel for weight, channel in zip(luma_weights, pixel)) for pixel in changed)
        return total / len(changed)

    def confirm(tabs):
        for _ in range(tabs):
            machine.send_key("tab")
        machine.send_key("spc")

    steps = [
        ("alpha", "Enter the PIN", "pin-light", lambda: machine.send_chars(pin + "\n")),
        ("india", "approve this use", None, None),
        ("bravo", "Enter the PIN", "pin-second", lambda: machine.send_key("esc")),
        ("charlie", "approve this use", "confirm-light", lambda: confirm(1)),
        ("delta", "approve this use", None, lambda: confirm(2)),
        ("echo", "The key was used", "notice-light", lambda: machine.send_key("ret")),
        ("foxtrot", "Touch the security key", "touch-light", lambda: machine.send_key("esc")),
        ("golf", "Connect one of these", "missing-light", lambda: machine.send_key("esc")),
        ("hotel", "Enter the PIN", "pin-dark", lambda: machine.send_chars(pin + "\n")),
    ]
    light_step = 0
    dark_step = len(steps) - 1
    plugins = []
    script_pattern = expected_script()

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
    wait_for_texts(["alice@machine|Konsole"], open_timeout)
    machine.succeed(as_user(f"kwriteconfig6 --file kwinrc --group Windows --key FocusStealingPreventionLevel {extreme_focus_protection}"))
    machine.succeed(as_user("busctl --user call org.kde.KWin /KWin org.kde.KWin reconfigure"))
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

    def run_step(number, program, heading, screenshot, answer):
        if number == dark_step:
            machine.succeed(as_user("QT_QPA_PLATFORM=offscreen plasma-apply-colorscheme BreezeDark"))
        machine.wait_until_fails("pgrep -f '^/proc/self/exe prompt-window$'")
        mark_focus(f"focus-{number}")
        before = screen_patch("before") if number in (light_step, dark_step) else None
        if answer is None:
            machine.succeed(f"chmod 000 {scripts}")
        machine.succeed(f"touch {directory}/start-{number}")
        wait_for_line(f"open {number}", open_timeout)
        step_deadline = time.monotonic() + step_budget
        if answer is None:
            machine.wait_until_succeeds(window_managed(), timeout=timedelta(seconds=remaining(step_deadline, open_timeout)))
            machine.succeed(f"test -z \"$(ls -A {scripts})\"")
            mark_focus(f"control-{number}", step_deadline)
            machine.succeed(f"chmod 700 {scripts}")
            machine.succeed(f"touch {directory}/close-{number}")
            wait_for_line(f"answered {number}", remaining(step_deadline, answer_timeout))
            return
        wait_for_texts([program, heading], remaining(step_deadline, open_timeout))
        machine.wait_until_succeeds(f"ls {scripts} | grep -q '[.]js$'", timeout=timedelta(seconds=remaining(step_deadline, script_timeout)))
        names = machine.succeed(f"ls {scripts}").split()
        loaded = [name.removesuffix(".js") for name in names if name.endswith(".js")]
        for plugin in loaded:
            check_script(plugin, script_pattern)
            machine.wait_until_succeeds(script_state(plugin, "true"), timeout=timedelta(seconds=remaining(step_deadline, answer_timeout)))
        plugins.extend(loaded)
        if screenshot is not None:
            machine.screenshot(screenshot)
        if number == light_step:
            luminance = window_luminance("light", before)
            machine.log(f"light window luminance {luminance:.0f}")
            assert luminance > light_minimum, luminance
        if number == dark_step:
            luminance = window_luminance("dark", before)
            machine.log(f"dark window luminance {luminance:.0f}")
            assert luminance < dark_maximum, luminance
        answer()
        wait_for_line(f"answered {number}", remaining(step_deadline, answer_timeout))

    for number, (program, heading, screenshot, answer) in enumerate(steps):
        with subtest(f"step {number}: {program}"):
            try:
                run_step(number, program, heading, screenshot, answer)
            except Exception:
                diagnose(number)
                raise

    with subtest("a notice update after the first notification expired shows a new notification"):
        machine.execute(f"su - ${user} -c \"${session} dbus-monitor --session \\\"interface='org.freedesktop.Notifications'\\\" >{directory}/notifications 2>&1\" >&2 &")
        machine.wait_until_succeeds(f"grep -q NameAcquired {directory}/notifications", timeout=timedelta(seconds=answer_timeout))
        machine.succeed(f"touch {directory}/start-notices")
        wait_for_line("sent notices", open_timeout)
        deadline = time.monotonic() + notice_timeout
        text = ""
        while not re.search(notice_pattern, text):
            if time.monotonic() >= deadline:
                machine.log(f"last OCR text: {text}")
                machine.log(machine.execute(f"cat {directory}/notifications")[1])
                raise Exception(f"timed out before the screen showed: {notice_pattern}")
            text = machine.get_screen_text()
        traffic = machine.succeed(f"cat {directory}/notifications")
        if not expired_before_update(traffic):
            machine.log(traffic)
            raise Exception("the first notification didn't expire before the update")
        machine.succeed(f"touch {directory}/close-notices")

    with subtest("the test passed and KWin unloaded every activation script"):
        machine.wait_until_succeeds(f"test -e {directory}/status", timeout=timedelta(minutes=2))
        status = machine.succeed(f"cat {directory}/status").strip()
        if status != "0":
            show_log()
            raise Exception(f"the desktop test failed with status {status}")
        machine.succeed(f"test -d {scripts} && test -z \"$(ls -A {scripts})\"")
        activated = [step for step in steps if step[3] is not None]
        assert len(plugins) == len(activated), plugins
        for plugin in plugins:
            machine.wait_until_succeeds(script_state(plugin, "false"), timeout=timedelta(seconds=answer_timeout))
  '';
}).overrideTestDerivation
  (old: {
    nativeBuildInputs = old.nativeBuildInputs ++ [ jobserver ];
    jobserverTokens = toString cores;
    buildCommand = "jobserverAcquirePhase\n" + old.buildCommand;
  })
