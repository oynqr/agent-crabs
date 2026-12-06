Development
===========

Nix builds, tests and checks the code. Do not run Cargo in the development
shell, and do not make a ``target`` directory.

Build and test
--------------

.. code-block:: bash

  nix build
  nix flake check
  nix build .#checks.x86_64-linux.clippy
  nix build .#checks.x86_64-linux.tests

Enter the development shell with ``nix develop``. It has ``rust-analyzer``,
``hyperfine`` and ``samply``. It sets ``CARGO_TARGET_DIR`` to a directory in
``$XDG_RUNTIME_DIR``, so tools that start Cargo do not make a ``target``
directory.

Use the stable Rust compiler of nixpkgs with the version in ``rustVersion`` of
``flake.nix``. Do not use a nightly compiler.

Checks
------

``nix flake check`` runs all checks. Each check is also available as
``.#checks.x86_64-linux.<name>``.

``package``, ``tests``
  Build the package. Run the tests. The tests of ``tests/hardware.rs`` are
  ignored here and run in ``vm-ctap``.

``clippy``, ``clippy-default``
  Run Clippy on all targets with all features, and with the default
  features. Warnings are errors.

``format``, ``lint``
  Check the format of the Rust files, and the format and lint of the Nix,
  TOML, YAML, workflow, Python and shell files.

``documentation``
  Check ``README.rst`` and ``DEVELOPING.rst``. Lines have at most 79
  characters, but table lines can be longer. The ``nix`` and ``json`` literal
  blocks must be formatted and clean.

``repository-rules``
  Check the rules in `Repository rules`_. ``nix/rules.py`` is the
  specification.

``toolchain``
  Cargo, rustc, Clippy and rustfmt must have the version in ``rustVersion``.

``duplicates``
  See `Dependencies`_.

``module-evaluation``
  Evaluate the NixOS module with good and bad configurations.

``single-binary``, ``qt-linked``
  The package has one binary, and the binary links the Qt libraries.

``soft-authenticator-absent``
  The release binary must not contain the software security key of the
  ``soft-authenticator`` feature. The tests and the benchmarks use this
  feature.

``jobserver``
  Each derivation of the project uses the jobserver hook in
  ``nix/jobserver``. A derivation can set ``jobserverTokens`` to hold more
  than one token. The hook and its ninja package are exempt.

``vm-*``
  NixOS virtual machine tests (see `VM tests`_).

The ``tests`` check runs ``tests/openssh.rs`` with ``ssh-keygen`` of
nixpkgs. ``nix/openssh.nix`` builds OpenSSH from a fixed commit of
openssh-portable. The tests of ``ssh-mldsa87-p384`` use the ``ssh-keygen`` in
the ``UPSTREAM_SSH_KEYGEN`` variable, and ``vm-basic`` uses this OpenSSH.

Format and lint
---------------

Use ``nix fmt`` to format the Nix, Rust, Python, TOML, YAML and shell files
that Git knows. Run the ``format``, ``lint`` and ``documentation`` checks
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
  The module on a client with servers: ``ssh`` logins and key commands.

``vm-tickets``
  Tickets for ``ssh`` and ``ssh-keygen``.

``vm-plasma``
  The module in a Plasma desktop session.

``vm-sandbox``
  The systemd sandbox of the agent service.

``vm-window``
  Runs ``tests/desktop.rs`` in a Plasma session.

Dependencies
------------

``.cargo/config.toml`` controls the dependency versions. Cargo does not
accept a version that is less than two days old.

Change ``Cargo.lock`` with this command. It runs Cargo in a temporary
directory in ``$XDG_RUNTIME_DIR``, which must be a tmpfs:

.. code-block:: bash

  nix run .#update-lock
  nix run .#update-lock -- --package lexopt

Do not add a second version of a dependency. The ``duplicates`` check looks at
the dependency tree with all features. It fails if the tree has two versions
of a package, or the same version from two sources. Versions are the same if
Cargo sees them as compatible: ``1.2.0`` and ``1.3.0`` are one version, and
``0.0.1`` and ``0.0.2`` are two versions. Only the exceptions in
``duplicateExceptions`` of ``flake.nix`` are permitted. Each exception names
the dependency chain that forces the second version. Do not add an exception
without approval.

Keep ``flate2`` at version 1.1.9 and ``clru`` at version 0.6.2. Newer versions
add a second version of ``miniz_oxide`` and ``hashbrown``. If an update
changes them, run:

.. code-block:: bash

  nix run .#update-lock -- --package flate2 --precise 1.1.9
  nix run .#update-lock -- --package clru --precise 0.6.2

To add a direct dependency, add its name to the list in ``nix/rules.py``. A
dependency can set only a version and features. All packages in ``Cargo.lock``
must come from crates.io.

Repository rules
----------------

Files and text:

- Put only these files in a commit: ``flake.nix``, ``flake.lock``,
  ``.gitignore``, the Rust code with ``Cargo.toml``, ``Cargo.lock`` and
  ``.cargo/config.toml``, the tests in ``tests``, the benchmarks in
  ``benches``, the files in ``nix``, ``README.rst``, ``DEVELOPING.rst``,
  ``LICENSE``, ``.github/workflows`` and ``.github/dependabot.yml``. Put other
  local files in ``.git/info/exclude``.
- ``.gitignore`` has only ``/result`` and ``/target``.
- ``LICENSE`` is the text of the GNU Affero General Public License, version 3.
  The license of the project is AGPL-3.0-only.
- Use only ASCII characters in files, file names and commit messages. Input
  data and generated binary files are exempt. Put them in ``tests/data`` or
  ``benches/data``. A file there has no suffix or one of ``.bin``, ``.cbor``,
  ``.fp``, ``.hex``, ``.json``, ``.pem``, ``.pub``, ``.sig`` and ``.txt``, and
  does not start with ``#!``.
- The ``repository-rules`` check reads only the files that Git knows. It does
  not check an untracked file.
- Do not write comments in any file. The code must be clear without them.
  Give a name to each value that is not clear. This includes the code in Nix
  strings, the ``run`` values of workflows, the ``testScript`` of NixOS tests
  and the literal blocks of ``.rst`` files. A ``#`` that starts a shell word
  is a comment. A ``#!`` line is not. The two header lines of ``Cargo.lock``
  are the only exception.
- In ``.rst`` files, a literal block without a language is read as shell
  code. A ``text`` block is not read. Each substitution and target needs a
  reference. The directives ``include``, ``meta``, ``raw``, ``unicode``,
  ``role`` and ``default-role`` are not permitted.
- Write ``README.rst`` and the help text in ASD-STE100 Simplified Technical
  English. ``README.rst`` is reStructuredText. The help text and
  ``README.rst`` use the same words for the same thing.
- ``README.rst`` and the help text contain only what a user needs. They have
  no legal section and no safety warning.
- Workflow actions are local, or have a full commit pin. Workflows have no YAML
  anchors.

Rust code:

- Do not use ``unsafe`` code. The only exception is the code that the
  ``qtbridge`` attribute ``qobject`` makes in the ``bridge`` module of
  ``src/dialog.rs``.
- Do not add a ``build.rs`` file.
- Use only the macros, attributes and derives that are in ``MACRO_NAMES``,
  ``MACRO_PATHS``, ``ATTRIBUTE_NAMES`` and ``DERIVE_NAMES`` of
  ``nix/rules.py``. Only ``src/dialog.rs`` can use ``qtbridge`` and
  ``cxx_qt_lib``, and only the names in ``BRIDGE_NAMES`` and
  ``GUI_LIBRARY_NAMES``. The attributes ``qobject`` and ``qslot`` are
  permitted only in the ``bridge`` module, and ``qobject`` only once. To
  permit a new name, change the list in ``nix/rules.py``.
- The prompt window is QML text in ``src/dialog.rs``. It uses Kirigami and the
  ``org.kde.desktop`` style of Qt Quick Controls. The QML text has no
  comments.
- An attribute is one name, without a path.
- Do not use raw identifiers, ``macro_rules``, ``extern``, ``include!`` or
  ``include_modules!``.
- A ``use`` item can rename a name only to ``_``. It can import all names only
  from ``super``. It cannot import a crate. A name in
  ``MACRO_NAMES`` can come only from the standard library. The two Criterion
  macros can also come from ``criterion``.
- A module cannot have the name of a crate.
- ``src/main.rs``, each test and each benchmark start with
  ``#![forbid(unsafe_code)]``. ``src/lib.rs`` has only module declarations,
  and each module except ``dialog`` has ``#[forbid(unsafe_code)]``.
- A Rust file starts with ``#!`` only for an inner attribute. It has no control
  characters except the tab and the line feed.
- A test or a benchmark opens the ticket store before it starts other threads.

``nix/rules.py`` has the complete list of the rules for the code and the
files.

Commits
-------

- Use Conventional Commits with only a type and a description:
  ``type: description``. Do not use a scope, a body, a footer, an exclamation
  mark or a ``Co-Authored-By`` line.
- Use the name and the email address of the Git configuration. When you
  rewrite commits, keep the author date and the commit date.
- Format all files and run the lint tools before each commit.
- At each commit with Rust code, ``nix build``, the ``tests`` check and the
  ``clippy`` check must pass. At each commit, ``nix flake check`` must pass.

Benchmarks and profiles
-----------------------

The ``bench`` and ``profile`` applications run the benchmarks in ``benches``.
The name of a benchmark is the name of its file without ``.rs``. A name that
does not exist lists the benchmarks. The applications keep the Criterion data
in ``$XDG_RUNTIME_DIR/agent-crabs/criterion``, which must be a tmpfs:

.. code-block:: bash

  nix run .#bench -- <benchmark> --save-baseline before
  nix run .#bench -- <benchmark> --baseline before
  nix run .#profile -- <benchmark> [filter]

``AGENT_CRABS_PROFILE_SECONDS`` sets the duration of a profile. The default is
10 seconds. ``samply`` can record a profile only if
``/proc/sys/kernel/perf_event_paranoid`` is 1 or less.

``connections`` is not a Criterion benchmark. It writes the memory and the
number of threads of each agent connection:

.. code-block:: bash

  nix run .#bench -- connections

The ``window`` benchmark needs the release package. The ``bench`` and
``profile`` applications set ``AGENT_CRABS_EXECUTABLE`` to its executable.
