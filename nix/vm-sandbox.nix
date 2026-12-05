{
  pkgs,
  jobserver,
  module,
  package,
}:
(pkgs.testers.runNixOSTest {
  name = "agent-crabs-vm-sandbox";
  qemu.package = pkgs.qemu_test.override { canokeySupport = true; };
  nodes.machine = {
    imports = [ module ];
    virtualisation.qemu.options = [
      "-device pci-ohci,id=usb-bus"
      "-device canokey,bus=usb-bus.0,file=/tmp/canokey-file"
    ];
    environment.systemPackages = [
      pkgs.openssh
      pkgs.util-linux
      pkgs.iproute2
    ];
    users.users = {
      alice.isNormalUser = true;
      bob.isNormalUser = true;
    };
    services.agent-crabs = {
      enable = true;
      inherit package;
      users.alice.deviceWaitSeconds = 5;
    };
  };
  testScript = ''
    daemon = "agent-crabs-alice.service"
    socket = "/run/agent-crabs/alice/agent.sock"
    maximum_exposure = 1.5

    def show(name):
        return machine.succeed(f"systemctl show -P {name} {daemon}").strip()

    machine.wait_for_unit("multi-user.target")

    with subtest("the sockets belong to the user"):
        machine.wait_for_unit("agent-crabs-agent-alice.socket")
        machine.wait_for_unit("agent-crabs-prompt-alice.socket")
        for name in ["agent.sock", "prompt.sock"]:
            owner = machine.succeed(f"stat -c '%U %a' /run/agent-crabs/alice/{name}").strip()
            assert owner == "alice 600", owner
        machine.fail(f"systemctl is-active {daemon}")

    with subtest("the forget service does not start a daemon"):
        machine.succeed("systemctl start agent-crabs-forget.service")
        machine.fail(f"systemctl is-active {daemon}")

    with subtest("a connection starts the daemon"):
        output = machine.succeed("su - alice -c 'echo $SSH_AUTH_SOCK; agent-crabs status'")
        assert socket in output, output
        machine.wait_for_unit(daemon)
        output = machine.succeed("su - alice -c 'ssh-add -l || test $? -eq 1'")
        assert "no identities" in output, output

    pid = show("MainPID")

    with subtest("the daemon has its own user and cannot be dumped"):
        user = machine.succeed(f"ps -o user:32= -p {pid}").strip()
        assert user == "agent-crabs-alice", user
        assert machine.succeed(f"stat -c %u /proc/{pid}/mem").strip() == "0"
        groups = machine.succeed(f"grep ^Groups: /proc/{pid}/status").split()[1:]
        fido = machine.succeed("getent group agent-crabs-fido | cut -d: -f3").strip()
        assert fido in groups, groups

    with subtest("other users cannot use the agent"):
        machine.fail(f"su - bob -c 'SSH_AUTH_SOCK={socket} ssh-add -l'")
        machine.succeed("test ! -e /run/agent-crabs/bob")

    with subtest("the daemon cannot read the home directories"):
        machine.succeed("test -d /home/alice")
        machine.fail(f"nsenter -t {pid} -m -- test -e /home/alice")
        machine.fail(f"nsenter -t {pid} -m -- test -e /root/.bash_history -o -e /run/user/1000")

    with subtest("the daemon has no network"):
        links = machine.succeed(f"nsenter -t {pid} -n -- ip -o link").strip().splitlines()
        assert len(links) == 1 and " lo:" in links[0], links

    with subtest("the memory of the daemon is protected"):
        expected = {
            "MemorySwapMax": "0",
            "LimitCORE": "0",
            "MemoryDenyWriteExecute": "yes",
            "LockPersonality": "yes",
            "KeyringMode": "private",
            "NoNewPrivileges": "yes",
            "DynamicUser": "yes",
        }
        for name, value in expected.items():
            assert show(name) == value, (name, show(name))
        swap = machine.succeed(f"grep ^VmSwap: /proc/{pid}/status").split()
        assert swap[1] == "0", swap

    with subtest("only the FIDO group can open security keys"):
        machine.wait_until_succeeds("test -c /dev/hidraw0")
        mode = machine.succeed("stat -c '%G %a' /dev/hidraw0").strip()
        assert mode == "agent-crabs-fido 660", mode

    with subtest("the exposure of the daemon is low"):
        report = machine.succeed(f"systemd-analyze security --no-pager {daemon}")
        exposure = float(report.split("Overall exposure level for")[1].split(":")[1].split()[0])
        print(f"exposure: {exposure}")
        assert exposure < maximum_exposure, report

    with subtest("root removes the tickets of a user"):
        machine.succeed("agent-crabs forget --all --user alice")
        machine.succeed("systemctl start agent-crabs-forget.service")
        machine.succeed(f"journalctl -u {daemon} --grep 'removed 0 tickets'")

    with subtest("the prompt service of the user connects to the daemon"):
        machine.succeed(f"systemctl stop {daemon}")
        machine.succeed("loginctl enable-linger alice")
        machine.wait_until_succeeds("systemctl --user -M alice@ is-active agent-crabs-prompt.service")
        machine.wait_for_unit(daemon)
  '';
}).overrideTestDerivation
  (old: {
    nativeBuildInputs = old.nativeBuildInputs ++ [ jobserver ];
    buildCommand = "jobserverAcquirePhase\n" + old.buildCommand;
  })
