{
  pkgs,
  jobserver,
  module,
  package,
}:
(pkgs.testers.runNixOSTest {
  name = "agent-crabs-vm-basic";
  qemu.package = pkgs.qemu_test.override { canokeySupport = true; };
  nodes = {
    client = {
      imports = [ module ];
      virtualisation.qemu.options = [
        "-device pci-ohci,id=usb-bus"
        "-device canokey,id=canokey,bus=usb-bus.0,file=/tmp/canokey-file"
      ];
      environment.systemPackages = [
        pkgs.git
        pkgs.openssh
        pkgs.util-linux
      ];
      users.users.alice.isNormalUser = true;
      services.agent-crabs = {
        enable = true;
        inherit package;
        users.alice = { };
      };
    };
    server = {
      services.openssh.enable = true;
      users.users.alice.isNormalUser = true;
    };
  };
  testScript = ''
    import shlex
    import time

    ssh_options = "-n -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
    maximum_failure_seconds = 15

    def in_terminal(command):
        inner = f"script -qec {shlex.quote(command)} /dev/null < /dev/null"
        return "su - alice -c " + shlex.quote(inner)

    def alice(command):
        return client.succeed(in_terminal(command)).replace("\r", "")

    def authorize(public_key):
        server.succeed(
            "install -d -m 700 -o alice -g users /home/alice/.ssh",
            f"echo {shlex.quote(public_key)} >> /home/alice/.ssh/authorized_keys",
            "chown alice:users /home/alice/.ssh/authorized_keys",
            "chmod 600 /home/alice/.ssh/authorized_keys",
        )

    start_all()
    client.wait_for_unit("multi-user.target")
    server.wait_for_unit("sshd.service")
    client.wait_until_succeeds("test -c /dev/hidraw0")
    client.succeed("loginctl enable-linger alice")
    client.wait_until_succeeds("systemctl --user -M alice@ is-active agent-crabs-prompt.service")
    client.wait_until_succeeds("journalctl -u agent-crabs-alice.service --grep 'prompt broker .* is registered'")

    with subtest("keygen makes a key in the agent"):
        alice("agent-crabs keygen -C alice@client -o /home/alice/id.pub --allowed-signers /home/alice/allowed_signers")
        public_key = client.succeed("cat /home/alice/id.pub").strip()
        assert public_key.startswith("ssh-mldsa44-ed25519 "), public_key
        listed = alice("ssh-add -L")
        assert public_key.split()[1] in listed, listed
        client.succeed("test -n \"$(ls /var/lib/private/agent-crabs/alice/keys)\"")

    with subtest("the key logs in to another computer"):
        authorize(public_key)
        output = alice(f"ssh {ssh_options} alice@server whoami")
        assert output.strip().endswith("alice"), output

    with subtest("the key signs git commits"):
        alice(
            "git config --global user.name Alice"
            " && git config --global user.email alice@client"
            " && git config --global gpg.format ssh"
            " && git config --global user.signingkey /home/alice/id.pub"
            " && git config --global gpg.ssh.allowedSignersFile /home/alice/allowed_signers"
            " && git init -q /home/alice/repository"
        )
        alice("git -C /home/alice/repository commit -q -S --allow-empty -m signed")
        output = alice("git -C /home/alice/repository verify-commit HEAD 2>&1")
        assert "Good \"git\" signature" in output, output

    with subtest("a FIDO2 key of OpenSSH works through the agent"):
        client.succeed(
            "ssh-keygen -q -t ed25519-sk -N \"\" -C sk -f /home/alice/sk",
            "chown alice:users /home/alice/sk /home/alice/sk.pub",
        )
        alice("ssh-add /home/alice/sk")
        sk_public_key = client.succeed("cat /home/alice/sk.pub").strip()
        authorize(sk_public_key)
        output = alice(f"ssh {ssh_options} -o IdentitiesOnly=yes -i /home/alice/sk.pub alice@server whoami")
        assert output.strip().endswith("alice"), output

    with subtest("the agent fails fast without the security key"):
        client.send_monitor_command("device_del canokey")
        client.wait_until_fails("test -c /dev/hidraw0")
        started = time.monotonic()
        client.fail(in_terminal(f"ssh {ssh_options} -o IdentitiesOnly=yes -i /home/alice/id.pub alice@server true"))
        elapsed = time.monotonic() - started
        print(f"failed after {elapsed:.1f} seconds")
        assert elapsed < maximum_failure_seconds, elapsed
        client.succeed("journalctl -u agent-crabs-alice.service --grep 'no connected security key has this key'")
  '';
}).overrideTestDerivation
  (old: {
    nativeBuildInputs = old.nativeBuildInputs ++ [ jobserver ];
    buildCommand = "jobserverAcquirePhase\n" + old.buildCommand;
  })
