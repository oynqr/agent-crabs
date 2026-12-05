{
  pkgs,
  jobserver,
  module,
  package,
}:
let
  ticketMinutes = 1;

  terminal = pkgs.writeShellScript "terminal" ''
    fifo="/home/alice/$1.fifo"
    rm -f "$fifo"
    mkfifo -m 600 "$fifo"
    exec 3<>"$fifo"
    while read -r line <&3; do
      if [ "$line" = exit ]; then
        exit 0
      fi
      bash -c "$line" > "/home/alice/$1.out" 2>&1
      echo "$?" > "/home/alice/$1.status"
    done
  '';
in
(pkgs.testers.runNixOSTest {
  name = "agent-crabs-vm-tickets";
  qemu.package = pkgs.qemu_test.override { canokeySupport = true; };
  nodes = {
    client = {
      imports = [ module ];
      virtualisation.qemu.options = [
        "-device pci-ohci,id=usb-bus"
        "-device canokey,id=canokey,bus=usb-bus.0,file=/tmp/canokey-file"
      ];
      environment.systemPackages = [
        pkgs.openssh
        pkgs.strace
        pkgs.util-linux
      ];
      users.users.alice.isNormalUser = true;
      services.agent-crabs = {
        enable = true;
        inherit package;
        users.alice = {
          inherit ticketMinutes;
          ticketPrograms = [
            "${pkgs.openssh}/bin/ssh"
            "${pkgs.openssh}/bin/ssh-keygen"
          ];
          logLevel = "debug";
        };
      };
    };
    server = {
      services.openssh.enable = true;
      users.users.alice.isNormalUser = true;
      environment.systemPackages = [ pkgs.openssh ];
    };
  };
  testScript = ''
    import shlex
    import time
    from datetime import timedelta

    ssh_options = "-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
    ticket_seconds = ${toString ticketMinutes} * 60
    late_use_seconds = ticket_seconds - 15
    after_expiry_seconds = ticket_seconds + 2
    journal_wait = timedelta(seconds=10)
    removal_wait = timedelta(seconds=5)
    expiry_wait = timedelta(seconds=3)

    def alice(command):
        inner = f"script -qec {shlex.quote(command)} /dev/null < /dev/null"
        return client.succeed("su - alice -c " + shlex.quote(inner)).replace("\r", "")

    def open_terminal(name):
        inner = f"script -qfc {shlex.quote('${terminal} ' + name)} /dev/null < /dev/null"
        client.succeed(f"systemd-run --collect --unit=terminal-{name} su - alice -c {shlex.quote(inner)}")
        client.wait_until_succeeds(f"test -p /home/alice/{name}.fifo")

    def run_in(name, command):
        client.succeed(f"rm -f /home/alice/{name}.status")
        client.succeed(f"printf '%s\\n' {shlex.quote(command)} > /home/alice/{name}.fifo")
        client.wait_until_succeeds(f"test -s /home/alice/{name}.status")
        status = int(client.succeed(f"cat /home/alice/{name}.status"))
        output = client.succeed(f"cat /home/alice/{name}.out").replace("\r", "")
        return status, output

    def sign_command(name, program="ssh-keygen"):
        return f"echo {name} > /home/alice/{name} && {program} -Y sign -q -n git -f /home/alice/id.pub /home/alice/{name}"

    def sign_in(terminal, name, program="ssh-keygen"):
        status, output = run_in(terminal, sign_command(name, program))
        assert status == 0, output
        client.succeed(f"test -s /home/alice/{name}.sig")

    def journal_count(pattern, unit="agent-crabs-alice.service"):
        client.succeed("journalctl --sync")
        output = client.execute(f"journalctl -u {unit} -o cat --grep {shlex.quote(pattern)}")[1]
        return len([line for line in output.splitlines() if line and not line.startswith("-- ")])

    def ticket_uses():
        return journal_count("with the ticket of the terminal")

    def touch_signatures():
        return journal_count("^signed with .* for process [0-9]+$")

    def expect_counts(touches, uses):
        retry(lambda _: touch_signatures() >= touches and ticket_uses() >= uses, timeout=journal_wait)
        assert (touch_signatures(), ticket_uses()) == (touches, uses), (touch_signatures(), ticket_uses())

    def expect_refusal(reason, before):
        retry(lambda _: journal_count(reason) >= before + 1, timeout=journal_wait)
        assert journal_count(reason) == before + 1, reason

    def tickets():
        status = alice("agent-crabs status")
        counts = [line.split(":")[1].strip() for line in status.splitlines() if line.startswith("tickets:")]
        assert len(counts) == 1, status
        return int(counts[0])

    def wait_for_tickets(count, limit):
        retry(lambda _: tickets() == count, timeout=limit)

    def daemon_process():
        return client.succeed("systemctl show -p MainPID --value agent-crabs-alice.service").strip()

    start_all()
    client.wait_for_unit("multi-user.target")
    server.wait_for_unit("sshd.service")
    client.wait_until_succeeds("test -c /dev/hidraw0")
    client.succeed("loginctl enable-linger alice")
    client.wait_until_succeeds("systemctl --user -M alice@ is-active agent-crabs-prompt.service")
    client.wait_until_succeeds("journalctl -u agent-crabs-alice.service --grep 'prompt broker .* is registered'")

    alice("agent-crabs keygen -C alice@client -o /home/alice/id.pub")
    daemon = daemon_process()
    public_key = client.succeed("cat /home/alice/id.pub").strip()
    server.succeed(
        "install -d -m 700 -o alice -g users /home/alice/.ssh",
        f"echo {shlex.quote(public_key)} > /home/alice/.ssh/authorized_keys",
        f"echo {shlex.quote(public_key)} > /home/alice/id.pub",
        "chown alice:users /home/alice/.ssh/authorized_keys /home/alice/id.pub",
        "chmod 600 /home/alice/.ssh/authorized_keys",
    )
    client.succeed(
        "install -m 755 -o alice $(readlink -f $(command -v ssh-keygen)) /home/alice/other-keygen"
    )
    open_terminal("a")
    open_terminal("b")

    with subtest("a touch gives a ticket to the terminal"):
        assert tickets() == 0
        sign_in("a", "first")
        expect_counts(1, 0)
        assert tickets() == 1

    with subtest("a second program in the same terminal uses the ticket"):
        sign_in("a", "second")
        expect_counts(1, 1)
        client.wait_until_succeeds(
            "journalctl -u terminal-a.service --grep 'signed without a prompt for the program'",
            timeout=journal_wait.seconds,
        )

    with subtest("another terminal does not get the ticket"):
        sign_in("b", "other")
        expect_counts(2, 1)
        assert tickets() == 2

    with subtest("a program in the background does not get the ticket"):
        refusals = journal_count("is not in the foreground of its terminal")
        status, output = run_in("a", "set -m; (" + sign_command("background") + ") & wait $!")
        assert status == 0, output
        expect_refusal("is not in the foreground of its terminal", refusals)
        expect_counts(3, 1)

    with subtest("a program that is not in the ticket programs does not get the ticket"):
        refusals = journal_count("the program is not permitted")
        sign_in("a", "other-program", "/home/alice/other-keygen")
        expect_refusal("the program is not permitted", refusals)
        expect_counts(4, 1)

    with subtest("a traced program does not get the ticket"):
        refusals = journal_count("a debugger traces the program")
        sign_in("a", "traced", "strace -f -o /dev/null ssh-keygen")
        expect_refusal("a debugger traces the program", refusals)
        expect_counts(5, 1)

    with subtest("a forwarded request does not get the ticket"):
        refusals = journal_count("comes through a forwarded agent")
        remote = "echo forwarded > forwarded && ssh-keygen -Y sign -q -n git -f id.pub forwarded"
        status, output = run_in("a", f"ssh {ssh_options} -A alice@server {shlex.quote(remote)}")
        assert status == 0, output
        server.succeed("test -s /home/alice/forwarded.sig")
        expect_refusal("comes through a forwarded agent", refusals)
        expect_counts(6, 2)

    with subtest("forget removes the ticket of the terminal"):
        status, output = run_in("a", "agent-crabs forget")
        assert status == 0, output
        assert tickets() == 1
        sign_in("a", "after-forget")
        granted = time.monotonic()
        expect_counts(7, 2)
        assert tickets() == 2

    with subtest("the ticket ends with the first process of the terminal session"):
        client.succeed("printf 'exit\\n' > /home/alice/b.fifo")
        client.wait_until_fails("systemctl is-active terminal-b.service")
        wait_for_tickets(1, removal_wait)

    with subtest("the ticket works until it expires"):
        time.sleep(max(0, granted + late_use_seconds - time.monotonic()))
        sign_in("a", "late")
        expect_counts(7, 3)
        time.sleep(max(0, granted + after_expiry_seconds - time.monotonic()))
        wait_for_tickets(0, expiry_wait)
        sign_in("a", "expired")
        expect_counts(8, 3)

    with subtest("forget --all removes every ticket"):
        assert tickets() == 1
        alice("agent-crabs forget --all")
        assert tickets() == 0

    with subtest("the daemon did not restart"):
        assert daemon_process() == daemon
  '';
}).overrideTestDerivation
  (old: {
    nativeBuildInputs = old.nativeBuildInputs ++ [ jobserver ];
    buildCommand = "jobserverAcquirePhase\n" + old.buildCommand;
  })
