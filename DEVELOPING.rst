Development
===========

Build and check
---------------

Nix builds, tests and checks the code. Do not run Cargo in the development
shell, and do not make a ``target`` directory:

.. code-block:: bash

  nix build
  nix flake check
  nix build .#checks.x86_64-linux.clippy
  nix build .#checks.x86_64-linux.tests

Use ``nix fmt`` to format the Nix, Rust, Python, TOML, YAML and shell files
that Git knows. The ``format`` and ``lint`` checks show the necessary changes.

The development shell has ``rust-analyzer``, ``hyperfine`` and ``samply``.
It sets ``CARGO_TARGET_DIR`` to a directory in ``$XDG_RUNTIME_DIR``, so tools
that start Cargo do not make a ``target`` directory.

Each Nix derivation of the project uses the jobserver hook in
``nix/jobserver``. The hook uses ``/dev/steve`` if it is available. If it is
not available, the build uses the usual number of jobs. The ``jobserver``
check fails if a derivation does not use the hook. The hook itself and the
ninja package of the hook do not use the hook, because they supply it.

Dependencies
------------

``.cargo/config.toml`` controls the dependency versions. Cargo does not
accept a version that is less than two days old.

Change ``Cargo.lock`` with this command. It runs Cargo in a temporary
directory in ``$XDG_RUNTIME_DIR``, which must be a tmpfs. The command removes
the directory when it stops:

.. code-block:: bash

  nix run .#update-lock
  nix run .#update-lock -- --package lexopt

The ``duplicates`` check fails if two versions of a dependency are in the
dependency tree. Only the exceptions in ``duplicateExceptions`` of
``flake.nix`` are permitted. Each exception gives the dependency chain that
forces the second version. The check compares compatible versions in the
same way as Cargo: ``1.x`` and ``1.y`` are one version, ``0.1.x`` and
``0.1.y`` are one version, but ``0.0.1`` and ``0.0.2`` are two versions.

Safety rules
------------

Cargo forbids unsafe Rust code in all targets of this package. The
``repository-rules`` check reads all files that Git knows. It finds files that
must not be in a commit, the ``unsafe`` keyword, ``build.rs`` files, comments
and characters that are not ASCII. The check reads each Nix string and each
``run`` value of a workflow as shell code. Thus a ``#`` that starts a shell
word is a comment, but a ``#!/`` line at the start of the text is not. The
check does not read the text of a heredoc. The check also reads the literal
blocks of the ``.rst`` files. A literal block without a language is shell code.
The check does not read a ``text`` block. Put input data and binary test files
in ``tests/data`` or ``benches/data``. The check does not examine the text of
these files, but source files are not permitted there. The ``toolchain`` check
makes sure that Cargo, rustc, Clippy and rustfmt have the version in
``rustVersion`` of ``flake.nix``.

Performance
-----------

The ``bench`` and ``profile`` applications use the benchmark executables that
Nix builds with the ``bench`` profile. They keep the Criterion data in
``$XDG_RUNTIME_DIR/agent-crabs/criterion``:

.. code-block:: bash

  nix run .#bench -- <benchmark> --save-baseline before
  nix run .#bench -- <benchmark> --baseline before
  nix run .#profile -- <benchmark> [filter]

``AGENT_CRABS_PROFILE_SECONDS`` sets the duration of a profile. The default
is 10 seconds.
