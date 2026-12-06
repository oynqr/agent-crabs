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

The ``soft-authenticator-absent`` check makes sure that the release binary does
not contain the software security key of the ``soft-authenticator`` feature.
The tests and the benchmarks use this feature.

The ``clippy`` check examines all targets with all features. The
``clippy-default`` check examines all targets with the default features.

Use ``nix fmt`` to format the Nix, Rust, Python, TOML, YAML and shell files
that Git knows. The ``format`` and ``lint`` checks show the necessary changes.

The ``vm-ctap`` check starts a NixOS virtual machine with an emulated CanoKey
security key. It runs the tests in ``tests/hardware.rs`` against the security
key. These tests are ignored in the ``tests`` check. The check needs the
``kvm`` and ``nixos-test`` system features:

.. code-block:: bash

  nix build .#checks.x86_64-linux.vm-ctap

The ``vm-window`` check starts a NixOS virtual machine with Plasma. It runs
the test in ``tests/desktop.rs``, which opens each type of prompt window, and
it sends keys to the windows. Before each prompt, it types a command into
Konsole to make sure that Konsole has the keyboard. The check sets the focus
stealing prevention of KWin to the highest level. Thus only the activation
script can give the keyboard to a prompt window. In one step, the broker
cannot write the script, and the check makes sure that the keys go to
Konsole. The check compares each script that KWin loads with
``ACTIVATION_SCRIPT``. It also measures the brightness of the window in the
light and the dark color scheme. Each step must end before the
``ANSWER_TIMEOUT`` of ``tests/desktop.rs``. The virtual machine does not have
the optional Plasma applications. The check holds one jobserver token for each
processor of the virtual machine.

The ``tests`` check runs ``tests/openssh.rs`` with ``ssh-keygen`` of the
OpenSSH package of nixpkgs. No release of OpenSSH knows ``ssh-mldsa87-p384``.
Thus ``nix/openssh.nix`` builds OpenSSH from a fixed commit of
openssh-portable, and the tests of this key type use the ``ssh-keygen`` in
the ``UPSTREAM_SSH_KEYGEN`` variable. The ``vm-basic`` check uses this OpenSSH
on the client and on the server.

The development shell has ``rust-analyzer``, ``hyperfine`` and ``samply``.
It sets ``CARGO_TARGET_DIR`` to a directory in ``$XDG_RUNTIME_DIR``, so tools
that start Cargo do not make a ``target`` directory.

Each Nix derivation of the project uses the jobserver hook in
``nix/jobserver``. The hook uses ``/dev/steve`` if it is available. If it is
not available, the build uses the usual number of jobs. A derivation can set
``jobserverTokens`` to hold more than one token. The hook waits for the first
token. It waits at most 60 seconds for each other token, and then it continues
with the tokens that it has. The ``jobserver`` check fails if a derivation does
not use the hook. The hook itself and the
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
dependency tree with all features. The same version from two sources counts as
two versions. Only the exceptions in ``duplicateExceptions`` of
``flake.nix`` are permitted. Each exception gives the dependency chain that
forces the second version. The check compares compatible versions in the
same way as Cargo: ``1.x`` and ``1.y`` are one version, ``0.1.x`` and
``0.1.y`` are one version, but ``0.0.1`` and ``0.0.2`` are two versions.

``Cargo.lock`` keeps ``flate2`` at version 1.1.9 and ``clru`` at version
0.6.2. Newer versions add a second version of ``miniz_oxide`` and
``hashbrown``. If an update removes these versions, the ``duplicates`` check
fails. Then use these commands:

.. code-block:: bash

  nix run .#update-lock -- --package flate2 --precise 1.1.9
  nix run .#update-lock -- --package clru --precise 0.6.2

``nix/rules.py`` has the list of the direct dependencies. To add a
dependency, add its name to this list too. A dependency can set only a
version and features. All packages in ``Cargo.lock`` must come from
crates.io.

Safety rules
------------

Cargo forbids unsafe Rust code in all targets of this package. The code that
the ``slint::slint!`` macro makes in the ``ui`` module of ``src/dialog.rs``
is the only exception. The Rust lint does not find unsafe code that a macro
of a dependency makes. Thus the check also limits the macros. Only
``src/dialog.rs`` can use ``slint``, and only the names in ``SLINT_NAMES``.
A macro must have a name in ``MACRO_NAMES`` or a path in ``MACRO_PATHS``.
An attribute must be one name from ``ATTRIBUTE_NAMES``, without a path, and a
derive must be in ``DERIVE_NAMES``. A ``use`` item can change a name only to
``_``. It can import all names only from ``super`` or ``lexopt::prelude``. It
cannot import a crate, and a module cannot have the name of a crate. A ``use``
item can import a name from ``MACRO_NAMES`` only from the standard library,
but the two Criterion macros can come from ``criterion``. Raw identifiers,
``macro_rules``, ``extern``, ``include!`` and ``include_modules!`` are not
permitted. The check reads numbers, character literals, lifetimes and raw
identifiers in the same way as ``rustc_lexer``, so that it finds the same
strings and comments as the Rust compiler. A Rust file can start with ``#!``
only for an inner attribute that starts with ``#![``. A Rust file must not
have control characters other than the tab and the line feed.

The ``repository-rules`` check reads all files that Git knows. It finds files
that must not be in a commit, the ``unsafe`` keyword, ``build.rs`` files,
comments and characters that are not ASCII. The check reads each Nix string and
each ``run`` value of a workflow as shell code. It removes the indentation of a
Nix string in the same way as Nix. Thus a ``#`` that starts a shell word is a
comment, but a ``#!`` line with a path and at most one argument at the start of
the text is not. The check reads the ``testScript`` string of a NixOS test and
the text of ``writePython3`` as Python code.

The check reads the text of a heredoc as Python code if the command is
``python`` or ``python3`` (also with a minor version), and as shell code if
the command is a shell. The command can continue on the next line with a
backslash, and the heredoc can go to the command through a pipe. For other
commands, a ``#`` at the start of a word or after ``;``, ``&``, ``|``, ``(``
or a backtick is a comment. The check reads the quoted program of ``awk``,
``jq``, ``perl``, ``sed`` and ``python -c`` in the same way, in single, double
and ``$'...'`` quotes. It reads the quoted code of ``sh -c``, ``bash -c``,
``trap`` and ``eval``, and a here-string to Python or a shell, as code of that
language. The check does not read the quoted value of an option such as ``-F``
or ``--arg``. A ``#`` after a space in an arithmetic expression is a
comment.

The check also reads the literal blocks of the ``.rst`` files. A literal block
without a language is shell code. The check does not read a ``text`` block.
Each substitution and each target in a ``.rst`` file must have a reference,
and the ``meta``, ``role`` and ``default-role`` directives are not permitted.
Each action in a workflow must be a local action or have a full commit pin.
YAML anchors and aliases are not permitted in a workflow.

Put input data and binary test files in ``tests/data`` or ``benches/data``.
The check does not examine the text of these files, but each file must have no
suffix or one of the suffixes ``.bin``, ``.cbor``, ``.fp``, ``.hex``,
``.json``, ``.pem``, ``.pub``, ``.sig`` and ``.txt``, and a file must not
start with ``#!``. ``LICENSE`` must have the text of the GNU Affero General
Public License, version 3. Only the two lines of the Cargo header at the start
of ``Cargo.lock`` can be comments. The ``toolchain`` check makes sure that
Cargo, rustc, Clippy and rustfmt have the version in ``rustVersion`` of
``flake.nix``.

Management requests
-------------------

The commands ``list``, ``status``, ``forget`` and ``salt-secret`` send agent
extension requests with names that end in ``@agent-crabs``. The module
``src/manage.rs`` encodes these requests and their replies for the daemon and
the command line. The daemon refuses these requests on a connection that sent
a session bind, and from a user that is not the owner of the agent socket or
root. Only root can use the ``salt-secret`` requests. A locked agent answers
only the ``status`` request. A reply that is not a failure starts with an
outcome: done with data, or refused with a reason that the command shows.

The daemon keeps the salt secret in one shared cell. The signer and the
management requests read the same cell. An import or a new salt secret holds
the management lock while it writes the file, changes the cell and loads the
keys again. The daemon refuses to change the salt secret while a key file in
the state directory, in ``exports`` or in the declared keys uses it, or while
such a file or its directory cannot be read. If keys exist but no salt secret,
the daemon starts without a salt secret. Then only the security keys of OpenSSH
work until root imports the backup of the salt secret. The daemon does not make
a new salt secret while it has no salt secret and key files exist. The
``list`` and ``status`` requests copy the data of the management lock before
they read the keys, so they never hold the two locks at the same time.

The ``keygen`` request makes the seed of the new key in the daemon. The FIDO
thread then makes a credential on each usable security key and gets its
hmac-secret output with a second touch. If the security key needs the PIN, the
daemon asks for the PIN one time. It keeps the PIN only until it has the second
token, because a security key removes the permissions of a token after it makes
a credential. The daemon does not hold the management lock during the touches.
Before it writes the key file, it takes the lock and makes sure that the salt
secret did not change. The name of the key file is the SHA-256 fingerprint of
the public key in hexadecimal. The ``keygen-mldsa87-p384`` request makes an
``ssh-mldsa87-p384`` key with the same steps.

The ``import`` request uses the same steps with the seed of a plaintext
private key file. The daemon reads that file only from the request buffer,
which it clears after the request. The ``enroll`` request first decrypts the
data key with a security key that the key uses now. Then it makes a credential
on the new security key. The ``excludeList`` of that request has the
credentials of the key. If a credential of the key needs the PIN, the request
also has a token, because the security key can find such a credential only
with user verification. Before the daemon writes the changed key file, it
makes sure that the file did not change. For a declared key, the daemon writes
the file to ``exports`` and the user replaces the declared key file.

After the agent makes the wraps, it decrypts the key with each wrap. If a
wrap does not need the PIN, the agent also makes sure that the security key
finds the credential without user verification. A ``keygen`` request uses the
thread of the security keys until it ends. Signature requests wait during that
time.

The ``unenroll`` request removes the wrap from a copy of the key file. Then
the agent decrypts that copy with a touch. Thus a remaining wrap can decrypt
the key before the agent writes the file. The ``delete`` request decrypts the
key with a touch, except for root. Both requests remove the tickets of the
key. The ``export`` request needs no touch, because the file is encrypted.

Security model
--------------

The agent encrypts the seed of each post-quantum key with a data key
(XChaCha20-Poly1305). For each security key of the key, the file has one
wrap of the data key. The agent derives the hmac-secret salt of a wrap from
the salt secret, the file identifier and a random nonce of the wrap. HKDF
with SHA-256 makes the key encryption key of the wrap from the hmac-secret
output. Thus a key file, the salt secret and one security key of the key are
necessary to decrypt the key. Each decryption needs a touch, and the PIN if
the wrap needs user verification. The secret of an ``ssh-mldsa44-ed25519``
key is a seed of 64 bytes. The secret of an ``ssh-mldsa87-p384`` key has 80
bytes: the ML-DSA-87 seed and the P-384 private scalar.

The daemon decrypts a key only for one request and removes the decrypted
data after the signature. A ticket keeps the decrypted seed in the kernel
keyring of the daemon until the ticket ends. The daemon runs as a dynamic
system user without network access in a systemd sandbox. Only the user of
the agent and root can connect to its sockets. The daemon gets the process
data of each requester from the kernel and shows them in the request.

The agent does not protect against these attacks:

- A program of the user can send requests. A request for a post-quantum key
  needs a touch, unless a ticket of its terminal permits it. A FIDO2 key of
  OpenSSH that was made with ``no-touch-required`` signs without a touch.
- The request shows the program that connected to the agent. A different
  program can start that program, for example ``ssh``, and it can send its
  request at the same time as a request that you expect. Thus also examine
  the purpose and the host of each request.
- With a ticket, each program in the foreground of that terminal can sign
  without a touch until the ticket ends. If a program in that terminal sends
  the agent socket to a different computer, for example with ``ssh -R``, that
  computer can also use the ticket.
- A computer that gets a forwarded agent can send requests while the
  connection exists. These requests need a touch, unless
  ``--allow-forwarded-tickets`` is given and a ticket permits them.
- Root can read the memory of the daemon and the kernel keyring.
- A person who has a key file, the salt secret and a security key of the key
  can decrypt the key.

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

The ``connections`` benchmark is not a Criterion benchmark. It opens the
maximum number of agent connections and writes the resident memory and the
number of threads per connection:

.. code-block:: bash

  nix run .#bench -- connections

The ``session`` benchmark measures the session binds and the agent lock.
Before the Criterion measurements, it writes the resident memory of one
session bind for each host key type.

The ``requester`` benchmark measures how fast the agent reads the data of
the requesting process from ``/proc``.

The ``manage`` benchmark measures the management requests ``list``,
``status`` and ``export`` with 32 keys in the state directory, the load of
these keys and a new key file with two checked wraps. Before the Criterion
measurements, it writes the resident memory of one loaded key.

The ``broker`` benchmark measures the prompt broker: a prompt and a
``Describe`` request through the prompt socket, the text cleaning and the
environment filter. If a session bus is available, it also measures the
request for the environment of the systemd user manager.

The ``window`` benchmark starts the ``prompt-window`` command of the release
package with the ``offscreen`` Qt platform. It measures the time until the
window sends its ready message, with a user font cache that Fontconfig
already filled and with an empty user font cache. Before the Criterion
measurements, it writes the resident memory of one window to standard error.
The ``bench`` and ``profile`` applications give the path of the release
executable in ``AGENT_CRABS_EXECUTABLE``. Thus each benchmark needs the
release package.

The ``tickets`` benchmark measures the tickets: the checks before a ticket
is used, the read of a ticket from the kernel keyring and the read of the
terminal data from ``/proc``. Before the Criterion measurements, it keeps 100
tickets and writes the resident memory and the time for each ticket to
standard error. The kernel keyring of a process is only available to the
threads that start after the agent opens it. Thus the agent, the tests and
the benchmark open the ticket store before they start other threads.

When a program opens the hidraw file of a security key that no program has
open, the USB HID driver of the kernel starts the USB endpoint and waits 50
ms. Thus the agent keeps the file of a security key open for 20 seconds after
a request and uses it again for the next request. Each request starts the 20
seconds again. While the file is open, the USB controller asks the security
key for reports, which uses some power. A security key without remote wakeup
cannot go to autosuspend while the file is open. The agent keeps a file only
if the security key answered the initialisation and no read or write failed.
Before the agent uses the file again, it reads and discards all queued
reports, for example late replies and the reports for other programs. If the
initialisation on that file fails or takes more than 0.5 seconds, the agent
opens the security key again one time. It does not do this if the security
key is busy or gives a CTAP error status. ``agent-crabs forget --all``, which
runs before the computer goes to sleep, closes the files. A thread closes the
files when their time ends and stops when no file is open.

To show the prompt window above other windows, the broker gives KWin a
script and then calls ``org.kde.kwin.Scripting.start``. This call also
starts the KWin scripts that are enabled in ``kwinrc`` and the loaded
scripts that do not run. The broker does not use the ``run`` method of each
script, because KWin can give the number of an unloaded script to a new
script before the old object is removed.

``samply`` can record a profile only if
``/proc/sys/kernel/perf_event_paranoid`` is 1 or less.
