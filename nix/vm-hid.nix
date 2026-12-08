{
  pkgs,
  jobserver,
  module,
  package,
}:
(pkgs.testers.runNixOSTest {
  name = "agent-crabs-vm-hid";
  nodes.machine = {
    imports = [ module ];
    boot.blacklistedKernelModules = [ "usbhid" ];
    users.users.alice.isNormalUser = true;
    services.agent-crabs = {
      enable = true;
      inherit package;
      users.alice = { };
    };
  };
  testScript = ''
    daemon = "agent-crabs-alice.service"
    cgroup = f"/sys/fs/cgroup/system.slice/{daemon}"

    machine.wait_for_unit("multi-user.target")

    with subtest("the HID module is loaded before a HID device is connected"):
        machine.fail("test -e /dev/hidraw0")
        machine.succeed("test -d /sys/module/hid")

    with subtest("the daemon can open a HID device that is connected after the daemon starts"):
        machine.succeed("su - alice -c 'agent-crabs status'")
        machine.wait_for_unit(daemon)
        machine.succeed("modprobe usbhid")
        machine.wait_until_succeeds("test -c /dev/hidraw0")
        machine.succeed(f"sh -c 'echo $$ > {cgroup}/cgroup.procs && exec 3< /dev/hidraw0'")
  '';
}).overrideTestDerivation
  (old: {
    nativeBuildInputs = old.nativeBuildInputs ++ [ jobserver ];
    buildCommand = "jobserverAcquirePhase\n" + old.buildCommand;
  })
