{
  pkgs,
  jobserver,
  module,
  package,
  openssh,
}:
let
  pin = "246813";
  touchTimeoutSeconds = 9;
  usbipPort = 3240;

  touchWhenAsked = pkgs.writeShellScript "touch-when-asked" ''
    export PATH=${
      pkgs.lib.makeBinPath [
        pkgs.coreutils
        pkgs.systemd
      ]
    }
    for attempt in $(seq 300); do
      if journalctl -q -u canokey-usbip.service --after-cursor="$1" --grep 'wait_for_user_presence.*: start' > /dev/null; then
        exec systemctl kill -s INT canokey-usbip.service
      fi
      sleep 0.2
    done
    exit 1
  '';

  canokeyWaitHook = pkgs.writeText "canokey-usbip-wait.c" ''
    void usbip_wait_hook(void) {
      if (wait_client_fd < 0) return;
      uint8_t pending;
      if (recv(wait_client_fd, &pending, sizeof(pending), MSG_PEEK | MSG_DONTWAIT) <= 0) return;
      uint8_t command[4];
      if (read_exact(wait_client_fd, command, sizeof(command)) < 0) {
        wait_client_fd = -1;
        return;
      }
      if (command[3] == 0x02) {
        usbip_unlink(wait_client_fd);
        return;
      }
      struct CmdSubmitBody body;
      if (read_exact(wait_client_fd, (uint8_t *)&body, sizeof(body)) < 0) {
        wait_client_fd = -1;
        return;
      }
      uint32_t ep = ntohl(body.ep) & 0x7F;
      int direction_out = ntohl(body.direction) == 0;
      if (!direction_out && endpoints[ep].type == USBD_EP_TYPE_INTR) {
        memcpy(&endpoints[ep].intr_in, &body, sizeof(body));
        if (!endpoint_ready(ep)) {
          USBD_LL_DataInStage(&usb_device, ep, NULL);
          endpoint_mark_ready(ep, 1);
        }
        if (endpoint_ready(ep)) usbip_tx_submit(wait_client_fd, ep);
        return;
      }
      memcpy(&endpoints[ep].submit, &body, sizeof(body));
      if (direction_out) {
        usbip_payload_rx(wait_client_fd, ep);
        usbip_tx_submit_zero(wait_client_fd, ep);
        if (endpoints[ep].type == USBD_EP_TYPE_INTR && endpoint_ready(ep)) usbip_tx_submit(wait_client_fd, ep);
      } else {
        usbip_tx_submit(wait_client_fd, ep);
      }
    }
  '';

  canokeyUsbip = pkgs.canokey-usbip.overrideAttrs (previous: {
    postPatch = (previous.postPatch or "") + ''
      substituteInPlace Src/usbip.c \
        --replace-fail \
          '  // if (ep != 0) USBD_LL_DataInStage(&usb_device, ep, NULL);' \
          '  if (ep != 0) USBD_LL_DataInStage(&usb_device, ep, NULL);' \
        --replace-fail \
          '  if (size > 0) { // skip ZLP' \
          '  if (size > 0 && endpoints[ep].tx_size + size <= EP_TX_BUFFER_MAXSIZE) {' \
        --replace-fail \
          '        endpoint_mark_ready(ep, 1);' \
          '        endpoint_mark_ready(ep, 1); device_loop(0); if (endpoint_ready(ep)) usbip_tx_submit(client_fd, ep);' \
        --replace-fail \
          $'      usbip_payload_rx(client_fd, ep);\n      device_loop(0);\n      usbip_tx_submit_zero(client_fd, ep); // OUT ZERO-LENGTH ACK' \
          $'      usbip_payload_rx(client_fd, ep);\n      usbip_tx_submit_zero(client_fd, ep);\n      device_loop(0);' \
        --replace-fail \
          'void usbip_loop(int client_fd) {' \
          'int wait_client_fd = -1; void usbip_loop(int client_fd) { wait_client_fd = client_fd;'
      cat ${canokeyWaitHook} >> Src/usbip.c
      substituteInPlace canokey-core/src/device.c \
        --replace-fail \
          'uint8_t wait_for_user_presence(uint8_t entry) {' \
          '__attribute__((weak)) void usbip_wait_hook(void) {} uint8_t wait_for_user_presence(uint8_t entry) {' \
        --replace-fail \
          '  while (get_touch_result() == TOUCH_NO) {' \
          '  while (get_touch_result() == TOUCH_NO) { usbip_wait_hook();'
    '';
  });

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

  withPin = pkgs.writeScript "with-pin" ''
    #!${pkgs.expect}/bin/expect -f
    set timeout 60
    spawn su - alice -c "script -qec '[lindex $argv 0]' /dev/null"
    expect {
      "Enter the PIN for the security key" { send "${pin}\r"; exp_continue }
      eof
    }
    catch wait result
    exit [lindex $result 3]
  '';

  stopWaiting = pkgs.writeScript "stop-waiting" ''
    #!${pkgs.expect}/bin/expect -f
    set timeout 60
    spawn su - alice -c "script -qec '[lindex $argv 0]' /dev/null"
    expect {
      "To stop waiting, press Enter." { send "\r"; exp_continue }
      eof
    }
    catch wait result
    exit [lindex $result 3]
  '';
in
(pkgs.testers.runNixOSTest {
  name = "agent-crabs-vm-basic";
  qemu.package = pkgs.qemu_test.override { canokeySupport = true; };
  nodes = {
    client =
      { config, ... }:
      {
        imports = [ module ];
        virtualisation.qemu.options = [
          "-device pci-ohci,id=usb-bus"
          "-device canokey,id=canokey,bus=usb-bus.0,file=/tmp/canokey-file"
        ];
        boot.kernelModules = [ "vhci-hcd" ];
        programs = {
          ssh.package = openssh;
          fish.enable = true;
          zsh.enable = true;
        };
        environment.systemPackages = [
          pkgs.git
          openssh
          pkgs.util-linux
          pkgs.libfido2
          config.boot.kernelPackages.usbip
        ];
        users.users.alice.isNormalUser = true;
        services.agent-crabs = {
          enable = true;
          inherit package;
          users.alice = { inherit touchTimeoutSeconds; };
        };
        systemd.services.canokey-usbip = {
          serviceConfig = {
            ExecStart = "${canokeyUsbip}/bin/canokey-usbip /var/lib/canokey-usbip/file ${toString usbipPort} $TOUCH";
            StateDirectory = "canokey-usbip";
            Environment = "TOUCH=";
          };
        };
      };
    server = {
      programs.ssh.package = openssh;
      services.openssh.enable = true;
      services.openssh.settings.PubkeyAcceptedAlgorithms = "+ssh-mldsa87-p384";
      users.users.alice.isNormalUser = true;
      environment.systemPackages = [ openssh ];
    };
    third = {
      services.openssh.enable = true;
      users.users.alice.isNormalUser = true;
    };
  };
  testScript = ''
    import json
    import shlex
    import time
    from datetime import timedelta

    ssh_options = "-n -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
    maximum_failure_seconds = 15
    journal_wait = timedelta(seconds=10)
    touch_timeout_seconds = ${toString touchTimeoutSeconds}
    parallel_signers = 16

    def in_terminal(command):
        inner = f"script -qec {shlex.quote(command)} /dev/null < /dev/null"
        return "su - alice -c " + shlex.quote(inner)

    def alice(command):
        return client.succeed(in_terminal(command)).replace("\r", "")

    def authorize(machine, public_key):
        machine.succeed(
            "install -d -m 700 -o alice -g users /home/alice/.ssh",
            f"echo {shlex.quote(public_key)} >> /home/alice/.ssh/authorized_keys",
            "chown alice:users /home/alice/.ssh/authorized_keys",
            "chmod 600 /home/alice/.ssh/authorized_keys",
        )

    def fido_devices():
        status, output = client.execute("fido2-token -L 2>/dev/null")
        return sorted(line.split(":")[0] for line in output.splitlines() if line.startswith("/dev/hidraw"))

    def wait_for_devices(count):
        retry(lambda _: len(fido_devices()) == count)

    def attach_usbip():
        client.wait_for_unit("canokey-usbip.service")
        client.wait_until_succeeds("usbip list -r 127.0.0.1 -p ${toString usbipPort} | grep -q ':'")
        bus = client.succeed(
            "usbip list -r 127.0.0.1 -p ${toString usbipPort} | grep -o '^ *[0-9]*-[0-9.]*' | head -n 1"
        ).strip()
        client.succeed(f"usbip --tcp-port ${toString usbipPort} attach -r 127.0.0.1 -b {bus}")

    def detach_usbip():
        client.succeed("usbip detach -p 0")

    def journal_cursor():
        client.succeed("journalctl --sync")
        return json.loads(client.succeed("journalctl -n 1 -o json"))["__CURSOR"]

    def wait_for_journal(unit, pattern, cursor):
        client.wait_until_succeeds(
            f"journalctl --sync && journalctl -u {unit} --after-cursor={shlex.quote(cursor)} --grep {shlex.quote(pattern)}",
            timeout=journal_wait,
        )

    def sign(name):
        return in_terminal(f"echo {name} > /home/alice/{name} && ssh-keygen -Y sign -q -n git -f /home/alice/id.pub /home/alice/{name}")

    start_all()
    client.wait_for_unit("multi-user.target")
    server.wait_for_unit("sshd.service")
    third.wait_for_unit("sshd.service")
    client.wait_until_succeeds("test -c /dev/hidraw0")
    client.succeed("loginctl enable-linger alice")
    client.wait_until_succeeds("systemctl --user -M alice@ is-active agent-crabs-prompt.service")
    client.wait_until_succeeds("journalctl -u agent-crabs-alice.service --grep 'prompt service .* is registered'")

    with subtest("keygen makes a key in the agent"):
        keygen_output = alice("agent-crabs keygen -C alice@client -o /home/alice/id.pub --allowed-signers /home/alice/allowed_signers")
        assert "asks to use the key" in keygen_output and "create a new key" in keygen_output, keygen_output
        public_key = client.succeed("cat /home/alice/id.pub").strip()
        assert public_key.startswith("ssh-mldsa44-ed25519 "), public_key
        listed = alice("ssh-add -L")
        assert public_key.split()[1] in listed, listed
        client.succeed("test -n \"$(ls /var/lib/private/agent-crabs/alice/keys)\"")
        fingerprint = client.succeed("ssh-keygen -lf /home/alice/id.pub").split()[1]

    with subtest("export of the key file needs a touch"):
        exported = alice(f"agent-crabs export {fingerprint}")
        assert "export the key file" in exported and "-----BEGIN " in exported, exported

    with subtest("the shells complete the commands"):
        share = "/run/current-system/sw/share"
        client.succeed(f"grep -q keygen {share}/bash-completion/completions/agent-crabs.bash")
        client.succeed(f"grep -q keygen {share}/zsh/site-functions/_agent-crabs")
        fish = client.succeed("su - alice -c " + shlex.quote("fish -c 'complete -C \"agent-crabs ke\"'"))
        assert "keygen" in fish, fish
        bash = alice("bash -ic '__load_completion agent-crabs; complete -p agent-crabs'")
        assert "-F _agent__crabs agent-crabs" in bash, bash

    with subtest("the key logs in to another computer"):
        authorize(server, public_key)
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

    with subtest("an ssh-mldsa87-p384 key logs in, signs git commits and is imported"):
        alice(
            "agent-crabs keygen -t mldsa87-p384 -C alice87@client -o /home/alice/id87.pub"
            " --allowed-signers /home/alice/allowed_signers87"
        )
        public_key_87 = client.succeed("cat /home/alice/id87.pub").strip()
        assert public_key_87.startswith("ssh-mldsa87-p384 "), public_key_87
        authorize(server, public_key_87)
        output = alice(
            f"ssh {ssh_options} -o PubkeyAcceptedAlgorithms=+ssh-mldsa87-p384"
            " -o IdentitiesOnly=yes -i /home/alice/id87.pub alice@server whoami"
        )
        assert output.strip().endswith("alice"), output
        alice(
            "git -C /home/alice/repository -c user.signingkey=/home/alice/id87.pub"
            " commit -q -S --allow-empty -m signed87"
        )
        output = alice(
            "git -C /home/alice/repository -c gpg.ssh.allowedSignersFile=/home/alice/allowed_signers87"
            " verify-commit HEAD 2>&1"
        )
        fingerprint_87 = client.succeed("ssh-keygen -lf /home/alice/id87.pub").split()[1]
        assert "Good \"git\" signature for alice87@client with" in output and fingerprint_87 in output, output
        alice(
            "echo file87 > /home/alice/file87"
            " && ssh-keygen -Y sign -q -n git -f /home/alice/id87.pub /home/alice/file87"
        )
        alice(
            "ssh-keygen -Y verify -n git -f /home/alice/allowed_signers87 -I alice87@client"
            " -s /home/alice/file87.sig < /home/alice/file87"
        )
        output = alice(
            f"ssh {ssh_options} -A alice@server"
            f" {shlex.quote('ssh ' + ssh_options + ' -o PubkeyAcceptedAlgorithms=ssh-mldsa87-p384 alice@server whoami')}"
        )
        assert output.strip().endswith("alice"), output
        alice("ssh-keygen -q -t mldsa87-p384 -N ''' -C imported87 -f /home/alice/plain87")
        cursor = journal_cursor()
        client.fail(in_terminal("ssh-add /home/alice/plain87"))
        wait_for_journal("agent-crabs-alice.service", "isn.t encrypted. To add it, run agent-crabs import", cursor)
        alice("agent-crabs import /home/alice/plain87")
        imported_87 = client.succeed("cat /home/alice/plain87.pub").split()[1]
        listed = alice("ssh-add -L")
        assert imported_87 in listed and public_key_87.split()[1] in listed, listed
        imported_fingerprint = client.succeed("ssh-keygen -lf /home/alice/plain87.pub").split()[1]
        for key_fingerprint in [fingerprint_87, imported_fingerprint]:
            alice(f"agent-crabs delete {key_fingerprint}")
        listed = alice("ssh-add -L")
        assert imported_87 not in listed and public_key_87.split()[1] not in listed, listed

    with subtest("the agent signs again after another program used the security key"):
        client.succeed(sign("before-other"))
        cursor = journal_cursor()
        client.succeed(f"fido2-token -I {fido_devices()[0]}")
        client.succeed(sign("after-other"))
        client.succeed("journalctl --sync")
        client.fail(
            f"journalctl -u agent-crabs-alice.service --after-cursor={shlex.quote(cursor)} --grep 'is opened again'"
        )

    with subtest("a FIDO2 key of OpenSSH works through the agent"):
        client.succeed(
            "ssh-keygen -q -t ed25519-sk -N \"\" -C sk -f /home/alice/sk",
            "chown alice:users /home/alice/sk /home/alice/sk.pub",
        )
        alice("ssh-add /home/alice/sk")
        sk_public_key = client.succeed("cat /home/alice/sk.pub").strip()
        authorize(server, sk_public_key)
        output = alice(f"ssh {ssh_options} -o IdentitiesOnly=yes -i /home/alice/sk.pub alice@server whoami")
        assert output.strip().endswith("alice"), output

    with subtest("a key with user verification asks for the PIN"):
        first = fido_devices()
        assert len(first) == 1, first
        status, output = client.execute(f"${setPin} {first[0]}")
        assert status == 0, output
        status, output = client.execute(
            f"${withPin} {shlex.quote('agent-crabs keygen --user-verification -C verified -o /home/alice/verified.pub')}"
        )
        assert status == 0 and "Enter the PIN" in output, output
        status, output = client.execute(
            f"${withPin} {shlex.quote('echo verified > /home/alice/verified && ssh-keygen -Y sign -q -n file -f /home/alice/verified.pub /home/alice/verified')}"
        )
        assert status == 0 and "Enter the PIN" in output, output
        client.succeed("test -s /home/alice/verified.sig")

    with subtest("a second security key is enrolled"):
        client.succeed("systemctl start canokey-usbip.service")
        attach_usbip()
        wait_for_devices(2)
        status, output = client.execute(f"${withPin} {shlex.quote('agent-crabs enroll ' + fingerprint)}")
        assert status == 0, output
        listed = alice("agent-crabs list")
        labels = [line.split("security keys:")[1].split(",") for line in listed.splitlines() if "security keys:" in line]
        assert sorted(len(label) for label in labels) == [1, 2], listed

    with subtest("many programs sign at the same time"):
        signers = "".join(f"{sign(f'parallel-{index}')} & pids=\"$pids $!\"; " for index in range(parallel_signers))
        client.succeed(f"pids=; {signers}for pid in $pids; do wait $pid || exit 1; done")
        for index in range(parallel_signers):
            alice(
                f"ssh-keygen -Y verify -n git -f /home/alice/allowed_signers -I alice@client"
                f" -s /home/alice/parallel-{index}.sig < /home/alice/parallel-{index}"
            )

    with subtest("a forwarded agent logs in to a third computer"):
        authorize(third, public_key)
        output = alice(
            f"ssh {ssh_options} -A alice@server"
            f" {shlex.quote('ssh ' + ssh_options + ' alice@third whoami')}"
        )
        assert output.strip().endswith("alice"), output

    with subtest("the second security key alone decrypts the key"):
        client.send_monitor_command("device_del canokey")
        wait_for_devices(1)
        output = alice(f"ssh {ssh_options} -o IdentitiesOnly=yes -i /home/alice/id.pub alice@server whoami")
        assert output.strip().endswith("alice"), output

    with subtest("the agent waits only for the touch timeout"):
        detach_usbip()
        wait_for_devices(0)
        client.succeed(
            "mkdir -p /run/systemd/system/canokey-usbip.service.d",
            "printf '[Service]\\nEnvironment=TOUCH=touch\\n' > /run/systemd/system/canokey-usbip.service.d/touch.conf",
            "systemctl daemon-reload",
            "systemctl restart canokey-usbip.service",
        )
        attach_usbip()
        wait_for_devices(1)
        cursor = journal_cursor()
        started = time.monotonic()
        client.fail(sign("untouched"))
        elapsed = time.monotonic() - started
        print(f"no touch: failed after {elapsed:.1f} seconds")
        assert touch_timeout_seconds - 1 <= elapsed < touch_timeout_seconds + maximum_failure_seconds, elapsed

        wait_for_journal("canokey-usbip.service", "Cancelled by host", cursor)
        wait_for_journal(
            "agent-crabs-alice.service",
            "refused to sign .*: The security key failed: the security key didn't answer in time",
            cursor,
        )
        detach_usbip()
        wait_for_devices(0)
        client.succeed("systemctl restart canokey-usbip.service")
        attach_usbip()
        wait_for_devices(1)
        cursor = journal_cursor()
        client.succeed(f"systemd-run --collect --unit=touch-when-asked ${touchWhenAsked} {shlex.quote(cursor)}")
        client.succeed(sign("touched"))
        alice(
            "ssh-keygen -Y verify -n git -f /home/alice/allowed_signers -I alice@client"
            " -s /home/alice/touched.sig < /home/alice/touched"
        )

    with subtest("the user can stop waiting for the security keys"):
        detach_usbip()
        wait_for_devices(0)
        cursor = journal_cursor()
        started = time.monotonic()
        command = f"ssh {ssh_options} -o IdentitiesOnly=yes -i /home/alice/id.pub alice@server true"
        status, output = client.execute(f"${stopWaiting} {shlex.quote(command)}")
        elapsed = time.monotonic() - started
        print(f"stopped after {elapsed:.1f} seconds")
        assert status != 0, output
        assert "Connect one of these security keys" in output, output
        assert elapsed < maximum_failure_seconds, elapsed
        wait_for_journal("agent-crabs-alice.service", "The user canceled the request", cursor)
  '';
}).overrideTestDerivation
  (old: {
    nativeBuildInputs = old.nativeBuildInputs ++ [ jobserver ];
    buildCommand = "jobserverAcquirePhase\n" + old.buildCommand;
  })
