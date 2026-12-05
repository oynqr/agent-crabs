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
    while read -r line < "$fifo"; do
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

    ssh_options = "-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
    ticket_seconds = ${toString ticketMinutes} * 60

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

    def sign_command(name):
        return f"echo {name} > /home/alice/{name} && ssh-keygen -Y sign -q -n git -f /home/alice/id.pub /home/alice/{name}"

    def sign_in(terminal, name):
        status, output = run_in(terminal, sign_command(name))
        assert status == 0, output
        client.succeed(f"test -s /home/alice/{name}.sig")

    def journal_count(pattern):
        output = client.execute(
            f"journalctl -u agent-crabs-alice.service -o cat --grep {shlex.quote(pattern)}"
        )[1]
        return len([line for line in output.splitlines() if line and not line.startswith("-- ")])

    def ticket_uses():
        return journal_count("with the ticket of the terminal")

    def touch_signatures():
        return journal_count("^signed with .* for process [0-9]+$")

    def tickets():
        status = alice("agent-crabs status")
        counts = [line.split(":")[1].strip() for line in status.splitlines() if line.startswith("tickets:")]
        assert len(counts) == 1, status
        return int(counts[0])

    def wait_for_tickets(count):
        retry(lambda _: tickets() == count)

    start_all()
    client.wait_for_unit("multi-user.target")
    server.wait_for_unit("sshd.service")
    client.wait_until_succeeds("test -c /dev/hidraw0")
    client.succeed("loginctl enable-linger alice")
    client.wait_until_succeeds("systemctl --user -M alice@ is-active agent-crabs-prompt.service")
    client.wait_until_succeeds("journalctl -u agent-crabs-alice.service --grep 'prompt broker .* is registered'")

    alice("agent-crabs keygen -C alice@client -o /home/alice/id.pub")
    public_key = client.succeed("cat /home/alice/id.pub").strip()
    server.succeed(
        "install -d -m 700 -o alice -g users /home/alice/.ssh",
        f"echo {shlex.quote(public_key)} > /home/alice/.ssh/authorized_keys",
        f"echo {shlex.quote(public_key)} > /home/alice/id.pub",
        "chown alice:users /home/alice/.ssh/authorized_keys /home/alice/id.pub",
        "chmod 600 /home/alice/.ssh/authorized_keys",
    )
    open_terminal("a")
    open_terminal("b")

    with subtest("a touch gives a ticket to the terminal"):
        assert tickets() == 0
        sign_in("a", "first")
        assert touch_signatures() == 1 and ticket_uses() == 0
        assert tickets() == 1

    with subtest("a second program in the same terminal uses the ticket"):
        sign_in("a", "second")
        assert touch_signatures() == 1 and ticket_uses() == 1

    with subtest("another terminal does not get the ticket"):
        sign_in("b", "other")
        assert touch_signatures() == 2 and ticket_uses() == 1
        assert tickets() == 2

    with subtest("a program in the background does not get the ticket"):
        refusals = journal_count("is not in the foreground of its terminal")
        status, output = run_in("a", "set -m; (" + sign_command("background") + ") & wait $!")
        assert status == 0, output
        assert journal_count("is not in the foreground of its terminal") == refusals + 1
        assert touch_signatures() == 3 and ticket_uses() == 1

    with subtest("a forwarded request does not get the ticket"):
        refusals = journal_count("comes through a forwarded agent")
        remote = "echo forwarded > forwarded && ssh-keygen -Y sign -q -n git -f id.pub forwarded"
        status, output = run_in("a", f"ssh {ssh_options} -A alice@server {shlex.quote(remote)}")
        assert status == 0, output
        server.succeed("test -s /home/alice/forwarded.sig")
        assert journal_count("comes through a forwarded agent") == refusals + 1
        assert ticket_uses() == 2, "the login itself uses the ticket"
        assert touch_signatures() == 4

    with subtest("forget removes the ticket of the terminal"):
        status, output = run_in("a", "agent-crabs forget")
        assert status == 0, output
        assert tickets() == 1
        sign_in("a", "after-forget")
        assert touch_signatures() == 5 and ticket_uses() == 2
        assert tickets() == 2

    with subtest("the ticket ends with the first process of the terminal session"):
        client.succeed("printf 'exit\\n' > /home/alice/b.fifo")
        client.wait_until_fails("systemctl is-active terminal-b.service")
        wait_for_tickets(1)

    with subtest("the ticket expires"):
        client.sleep(ticket_seconds)
        wait_for_tickets(0)
        sign_in("a", "expired")
        assert touch_signatures() == 6 and ticket_uses() == 2
  '';
}).overrideTestDerivation
  (old: {
    nativeBuildInputs = old.nativeBuildInputs ++ [ jobserver ];
    buildCommand = "jobserverAcquirePhase\n" + old.buildCommand;
  })
