Development
===========

Nix builds, tests, and checks the code.

Build and test
--------------

.. code-block:: bash

  nix build
  nix flake check
  nix build .#checks.x86_64-linux.clippy
  nix build .#checks.x86_64-linux.tests

To enter the development shell, run ``nix develop``. The shell provides
``rust-analyzer``, ``hyperfine``, and ``samply``.

Checks
------

``nix flake check`` runs all checks. Each check is also available as
``.#checks.x86_64-linux.<name>``.

``package``, ``tests``
  Builds the package and runs the tests. The tests of ``tests/hardware.rs``
  are ignored here and run in ``vm-ctap``.

``clippy``, ``clippy-default``
  Runs Clippy on all targets with all features, and with the default features.
  Warnings are errors.

``format``, ``lint``
  Checks the format of the Rust files, and the format and lint of the Nix,
  TOML, YAML, workflow, Python, and shell files.

``documentation``
  Checks ``README.rst`` and ``DEVELOPING.rst``. Lines have at most 79
  characters, but table lines can be longer. The ``nix`` and ``json`` literal
  blocks must be formatted and clean.

``repository-rules``
  Checks the rules in ``nix/rules.py`` are upheld.

``toolchain``
  Checks that Cargo, rustc, Clippy, and rustfmt have the version in
  ``rustVersion``.

``duplicates``
  Checks the dependencies (see `Dependencies`_).

``module-evaluation``
  Evaluates the NixOS module with good and bad configurations.

``single-binary``, ``qt-linked``
  Checks that the package has one binary and that the binary links the Qt
  libraries.

``soft-authenticator-absent``
  Checks that the release binary doesn't contain the software security key of
  the ``soft-authenticator`` feature. The tests and the benchmarks use this
  feature.

``jobserver``
  Checks that each derivation of the project uses the jobserver hook in
  ``nix/jobserver``. A derivation can set ``jobserverTokens`` to hold more than
  one token. The hook and its ninja package are exempt.

``vm-*``
  Runs NixOS virtual machine tests (see `VM tests`_).

The ``tests`` check runs ``tests/openssh.rs`` with ``ssh-keygen`` of nixpkgs.
``nix/openssh.nix`` builds OpenSSH from a fixed commit of openssh-portable. The
tests of ``ssh-mldsa87-p384`` use the ``ssh-keygen`` in the
``UPSTREAM_SSH_KEYGEN`` variable, and ``vm-basic`` uses this OpenSSH.

Format and lint
---------------

To format the Nix, Rust, Python, TOML, YAML, and shell files that Git tracks,
run ``nix fmt``. Run the ``format``, ``lint``, and ``documentation`` checks
before each commit. To run one tool alone, get it from nixpkgs, for example
``nix shell nixpkgs#statix -c statix check``.

VM tests
--------

The ``vm-*`` checks start NixOS virtual machines. They need the ``kvm`` and
``nixos-test`` system features:

.. code-block:: bash

  nix build .#checks.x86_64-linux.vm-ctap
  nix build .#checks.x86_64-linux.vm-window

``vm-ctap``
  Runs ``tests/hardware.rs`` against an emulated CanoKey security key.

``vm-basic``
  Tests the module on a client with servers: ``ssh`` logins and key commands.

``vm-tickets``
  Tests tickets for ``ssh`` and ``ssh-keygen``.

``vm-plasma``
  Tests the module in a Plasma desktop session.

``vm-sandbox``
  Tests the systemd sandbox of the agent service.

``vm-window``
  Runs ``tests/desktop.rs`` in a Plasma session.

Dependencies
------------

``.cargo/config.toml`` controls the dependency versions. Cargo doesn't accept a
version that is less than two days old.

To change ``Cargo.lock``, run the following commands. They run Cargo in a
temporary directory in ``$XDG_RUNTIME_DIR``, which must be a tmpfs:

.. code-block:: bash

  nix run .#update-lock
  nix run .#update-lock -- --package lexopt

Benchmarks and profiles
-----------------------

The ``bench`` and ``profile`` applications run the benchmarks in ``benches``.
The name of a benchmark is the name of its file without ``.rs``. If you specify
a name that doesn't exist, the applications list the benchmarks. The
applications store the Criterion data in
``$XDG_RUNTIME_DIR/agent-crabs/criterion``, which must be a tmpfs:

.. code-block:: bash

  nix run .#bench -- <benchmark> --save-baseline before
  nix run .#bench -- <benchmark> --baseline before
  nix run .#profile -- <benchmark> [filter]

``AGENT_CRABS_PROFILE_SECONDS`` sets the duration of a profile. The default is
10 seconds. ``samply`` can record a profile only if
``/proc/sys/kernel/perf_event_paranoid`` is 1 or less.

``connections`` isn't a Criterion benchmark. It prints the memory and the
number of threads of each agent connection:

.. code-block:: bash

  nix run .#bench -- connections

The ``window`` benchmark needs the release package. The ``bench`` and
``profile`` applications set ``AGENT_CRABS_EXECUTABLE`` to its executable.
