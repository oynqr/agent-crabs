{
  pkgs,
  hardwareTests,
  jobserver,
}:
(pkgs.testers.runNixOSTest {
  name = "agent-crabs-vm-ctap";
  qemu.package = pkgs.qemu_test.override { canokeySupport = true; };
  nodes.machine = {
    virtualisation.qemu.options = [
      "-device pci-ohci,id=usb-bus"
      "-device canokey,bus=usb-bus.0,file=/tmp/canokey-file"
    ];
    environment.systemPackages = [ hardwareTests ];
  };
  testScript = ''
    machine.wait_for_unit("multi-user.target")
    machine.wait_until_succeeds("test -c /dev/hidraw0")
    machine.succeed("agent-crabs-hardware-tests --ignored --test-threads 1 --nocapture >&2")
  '';
}).overrideTestDerivation
  (old: {
    nativeBuildInputs = old.nativeBuildInputs ++ [ jobserver ];
    buildCommand = "jobserverAcquirePhase\n" + old.buildCommand;
  })
