agent-crabs
===========

agent-crabs is an SSH agent for NixOS. It replaces ``ssh-agent``.

It keeps post-quantum SSH keys (``ssh-mldsa44-ed25519`` and
``ssh-mldsa87-p384``) encrypted. To use a key, you touch a FIDO2 security key.
You can log in with ``ssh`` and sign git commits. The agent holds OpenSSH FIDO2
keys (``sk-ssh-ed25519``) too.

Requirements
------------

- NixOS with flakes, on ``x86_64-linux`` or ``aarch64-linux``.
- Two or more security keys. If you lose one security key, you can still use
  your keys with the other security keys.

Install
-------

The flake has the NixOS module ``nixosModules.default``. In this example,
``agent-crabs`` is your flake input of this repository. Pass it to your modules
with ``specialArgs``. Add the module to your system and give each user of the
agent an entry:

.. code-block:: nix

  { agent-crabs, ... }:
  {
    imports = [ agent-crabs.nixosModules.default ];

    services.agent-crabs = {
      enable = true;
      users.alice = { };
    };
  }

Switch to the new configuration. Then log out and log in again, so that your
shell sets ``SSH_AUTH_SOCK``. Section `Options`_ lists all settings.

You do not start the agent. Each user gets a separate agent, which starts when
a program uses it. The ``agent-crabs`` command is in your path.

The module refuses a configuration with another SSH agent:
``programs.ssh.startAgent``, ``services.gnome.gcr-ssh-agent.enable``,
``services.yubikey-agent.enable`` or ``programs.gnupg.agent.enableSSHSupport``.
The module sets ``SSH_AUTH_SOCK`` only if it is empty, so remove other
settings of this variable.

First use
---------

Do the steps of `Install`_ first. Then do these steps one time for each user:

1. Connect all your security keys.

2. Make a key. This command writes the public key to a file and adds a line
   to the allowed signers file for git:

   .. code-block:: bash

     agent-crabs keygen -o ~/.ssh/id_mldsa.pub \
       --allowed-signers ~/.ssh/allowed_signers

   Touch each security key two times. Type the PIN if the agent asks for it.
   If two or more security keys are connected and one of them needs a PIN,
   the agent first asks you to touch the security key that you want to use
   next. Then it asks for the PIN of that security key.
   For an ``ssh-mldsa87-p384`` key, add ``-t mldsa87-p384``.

3. If the command shows a note about the salt secret, back up the salt secret.
   Run this command as root. Root has no ``SSH_AUTH_SOCK``, so root gives the
   socket of the user. Replace ``<user>`` with your user name:

   .. code-block:: bash

     sudo agent-crabs salt-secret export \
       --socket /run/agent-crabs/<user>/agent.sock

   Keep the output in a safe place.

4. Add the public key to ``~/.ssh/authorized_keys`` on each server.

   OpenSSH does not accept ``ssh-mldsa87-p384`` by default. For this key type,
   add this line to ``sshd_config`` on each server and to ``ssh_config`` on
   each computer that runs ``ssh``:

   .. code-block:: text

     PubkeyAcceptedAlgorithms +ssh-mldsa87-p384,ssh-mldsa87-p384-cert

   Add this line only to an OpenSSH that knows the key type: OpenSSH from the
   openssh-portable repository, commit ``fc6f265`` or later, or a release that
   has this commit. Other versions of OpenSSH do not start with it. On NixOS,
   set the package in ``programs.ssh.package`` and the line in
   ``services.openssh.settings.PubkeyAcceptedAlgorithms``.

5. Log in with ``ssh``. Touch the security key when the prompt asks for it.

Sign git commits
----------------

Tell git to sign with the key:

.. code-block:: bash

  git config --global gpg.format ssh
  git config --global user.signingkey ~/.ssh/id_mldsa.pub
  git config --global gpg.ssh.allowedSignersFile ~/.ssh/allowed_signers
  git config --global commit.gpgSign true

``git verify-commit`` uses the allowed signers file. To sign with an
``ssh-mldsa87-p384`` key, the computer needs an OpenSSH that knows the key
type.

Prompts
-------

When a program uses a key, the agent asks you. A window opens if the program
has a graphical display. Otherwise the prompt shows in the terminal of the
program. The user service ``agent-crabs-prompt`` shows the prompts.

To use your keys on another computer, log in with ``ssh -A``. The prompts for
this forwarded agent show on your computer, in a window or in the terminal of
``ssh``.

Each prompt names the program, the key and the purpose: ``SSH login as
<user>`` to a host, or ``a signature in the namespace <namespace>`` (git uses
``git``).

``Touch the security key.``
  The request fails after ``touchTimeoutSeconds``.

``Type the PIN of the security key (N attempts remain).``
  A terminal accepts the PIN only if the program runs in the foreground of the
  terminal and the request is not forwarded. Otherwise, use the window.

``Connect one of these security keys: ...``
  No security key that can decrypt the key is connected.

``Do you approve this use of the key?``
  The key has ``confirm``.

``agent-crabs: a key signed without a prompt``
  A program used a ticket.

Tickets
-------

After you touch the security key for a request, the agent keeps the key for
``ticketMinutes`` minutes. In this time, the programs in that terminal use the
key without a touch. Each use shows a notice.

A ticket works for every purpose in ``ticketPurposes``, not only for the
purpose of the first touch. With the default purposes, a touch for an ``ssh``
login also permits git signatures. To narrow the tickets, set
``ticketPurposes``.

To turn tickets on, set ``ticketMinutes`` and ``ticketPrograms``:

.. code-block:: nix

  { pkgs, ... }:
  {
    services.agent-crabs.users.alice = {
      ticketMinutes = 10;
      ticketPrograms = [
        "${pkgs.openssh}/bin/ssh"
        "${pkgs.openssh}/bin/ssh-keygen"
      ];
      ticketPurposes = [
        "userauth"
        "sshsig:git"
      ];
    };
  }

A ticket ends after ``ticketMinutes`` minutes, when the terminal session ends,
when you lock the agent or remove the key, and before the computer sleeps.
``agent-crabs forget`` ends the tickets of a terminal earlier.

The agent gives no ticket in these cases:

- The key is not a post-quantum key, or it has ``confirm``.
- The program is not in ``ticketPrograms``, has no terminal (for example a
  graphical git client), or is not in the foreground of its terminal.
- A debugger traces the program.
- The request comes through a forwarded agent.
- The prompt service does not run.

Set ``logLevel`` to ``debug`` to see the reason in the log: a line that starts
with ``no ticket for``.

A program in a terminal with a ticket can pass the agent socket to another
computer, for example with ``ssh -R``. That computer can then use the ticket
for every purpose that ``ticketPurposes`` permits. If ``ticketPurposes`` is
``userauth:<host key fingerprint>``, tickets work only for logins to that host.

Declare keys
------------

To keep your keys in the configuration, declare them. Run ``agent-crabs
export <key>``, save the file with your configuration, and add it to ``keys``:

.. code-block:: nix

  {
    services.agent-crabs.users.alice = {
      keys = [
        {
          file = ./alice.key;
          certificate = ./alice-cert.pub;
        }
      ];
      saltSecretFile = "/run/secrets/agent-crabs-salt";
    };
  }

To remove a declared key, remove it from the configuration. ``delete`` removes
only the copies in the agent.

After ``enroll`` or ``unenroll`` on a declared key, run ``agent-crabs export
<key> -o <path>`` and replace the declared key file with the new file. Then,
as root, remove the file that the note of ``enroll`` or ``unenroll`` names.
Until you remove it, the agent refuses ``enroll`` and ``unenroll`` for this
key.

If you declare the salt secret, change it in the configuration. ``salt-secret
import`` and ``generate`` do not work.

Add and remove security keys
----------------------------

To add a security key that can decrypt ``<key>``, connect the security key and
run ``agent-crabs enroll <key>``. Touch one of the security keys that can
decrypt the key. If more than one new security key is connected, touch the one
to add. Then touch the new security key two times.

To remove a security key, run ``agent-crabs unenroll <key> <security key>``.
Give the name of the security key or its number in the output of ``list``.
Touch one of the other security keys that can decrypt the key. ``unenroll``
refuses to remove the last security key that can decrypt the key. Old copies
of the key file still work with a removed security key.

For a declared key, there is one more step (see `Declare keys`_).

Limit a key
-----------

Set ``constraints`` to limit a key:

.. code-block:: nix

  {
    services.agent-crabs.users.alice = {
      constraints = [
        {
          key = "SHA256:...";
          confirm = true;
        }
        {
          key = "SHA256:...";
          destinations = [ "host.example" ];
        }
      ];
      knownHostsFiles = [ "/etc/ssh/ssh_known_hosts" ];
    };
  }

``confirm``
  The agent asks you before each use of the key.

``destinations``
  The agent uses the key only to log in to these destinations. Use the
  destination format of ``ssh-add -h``, for example ``host.example`` or
  ``jump.example>alice@host.example``.

Each host of a destination needs a host key in ``knownHostsFiles``. Without
it, the agent does not use the key, and ``agent-crabs list`` shows a problem.
The agent uses ``@cert-authority`` lines for host certificates. It does not use
``@revoked`` lines or hashed host names.

The limits apply to the certificates of the key too. ``ssh-add`` cannot remove
them, and ``ssh-add -h`` cannot add a key that has configured destinations. If
the configuration and ``ssh-add -h`` both give destinations for the same key,
the agent removes the key from its list. Add the key again with ``ssh-add``
without ``-h``.

Keys with destinations and tickets do not work for a connection with an
``ssh-rsa`` (SHA-1) host key signature.

Other keys and ssh-add
----------------------

To use an ``sk-ssh-ed25519`` key, declare it in ``skKeys`` or add it with
``ssh-add``. The agent keeps a key from ``ssh-add`` until the agent stops. To
move an ``ssh-mldsa44-ed25519`` or ``ssh-mldsa87-p384`` key that
``ssh-keygen`` made into the agent, run ``agent-crabs import <path>``. Then
remove the private key file.

``ssh-add`` accepts only ``sk-ssh-ed25519`` keys. It adds the file
``<file>-cert.pub``, if it exists, too. The options ``-t``, ``-c`` and ``-h``
work as in OpenSSH. A key with ``-h`` logs in only to the given destinations
and does not sign git commits. ``-d`` and ``-D`` remove keys from the list,
but stored and declared keys come back when the agent starts again. To remove
a stored key, use ``agent-crabs delete``. ``-x`` and ``-X`` lock and unlock
the agent. A locked agent shows no keys, signs nothing and runs only
``agent-crabs status``.

Back up and recover
-------------------

Keep two backups in a safe place:

- The salt secret. Export it as root (see `First use`_).
- The key file of each key. Run ``agent-crabs export <key>``.

Root has no ``SSH_AUTH_SOCK``. For each ``agent-crabs`` command that root runs
in this section, add ``--socket /run/agent-crabs/<user>/agent.sock``.

If you lose a security key, add a new one with ``enroll`` and remove the lost
one with ``unenroll``. If you lose all security keys that can decrypt a key,
root can run ``agent-crabs delete <key>``. Then make a new key.

To restore the salt secret, run ``agent-crabs salt-secret import`` as root and
give the backup on the standard input. Until you restore it, only
``sk-ssh-ed25519`` keys work.

If you lose the salt secret and have no backup, the agent cannot decrypt the
keys. To start again, do these steps and then make new keys:

1. Remove the declared keys from the configuration.
2. As root, remove the files in the directories ``keys`` and ``exports`` in
   ``/var/lib/private/agent-crabs/<user>``.
3. As root, run ``agent-crabs salt-secret generate``.

Troubleshooting
---------------

``agent-crabs list`` shows lines that start with ``problem:``. They name key
files and constraints that the agent cannot use.

``ssh`` does not find the agent.
  Check ``echo $SSH_AUTH_SOCK``. If it is empty, log out and log in again. If
  it names another agent, remove the setting that makes it.

No prompt shows.
  Run ``systemctl --user status agent-crabs-prompt.service``.

A request fails at once.
  No security key that can decrypt the key is connected. Connect one, or set
  ``deviceWaitSeconds`` to wait for it.

The agent does not start, or refuses all requests.
  Read the log: ``journalctl -u agent-crabs-<user>.service``. A file that an
  option names can be missing.

Security
--------

To use a key, a person needs the key file, the salt secret, one of its
security keys and a touch, and the PIN or the fingerprint if the key asks for
user verification.

The agent runs as its own system user, without network access. Only you and
root can connect to the agent.

The agent does not protect against these things:

- A program that you run can send requests. Each request needs a touch,
  unless a ticket permits it. An ``sk-ssh-ed25519`` key made with
  ``no-touch-required`` signs without a touch.
- A different program can start ``ssh`` and send a request at the same time as
  a request that you expect. Each prompt shows the program, the purpose and the
  host.
- With a ticket, each program in the foreground of that terminal can sign
  without a touch, for each purpose in ``ticketPurposes``, until the ticket
  ends.
- A computer that gets your forwarded agent can send requests while the
  connection exists.
- Root can read the memory of the agent.

Options
-------

The options are in ``services.agent-crabs``:

``enable``
  Default: ``false``. Turn the agent on.

``package``
  Default: the package of this flake.

``restrictFidoDevices``
  Default: ``false``. Only agent-crabs can use the FIDO security keys of the
  computer. Web browsers cannot use them.

``users.<user>``
  One entry for each user of the agent. The user must exist. The name has at
  most 19 characters. It starts with ``a-z`` or ``_`` and has only ``a-z``,
  ``0-9``, ``_`` and ``-``. The name ``forget`` is not permitted.

The options of ``users.<user>`` are:

``keys``
  Default: ``[ ]``. The declared post-quantum keys (see `Declare keys`_). Each
  entry has a key ``file`` and an optional OpenSSH user ``certificate``.

``skKeys``
  Default: ``[ ]``. The declared ``sk-ssh-ed25519`` keys. Each entry has an
  OpenSSH private key ``file`` and an optional ``certificate``.

``saltSecretFile``
  Default: ``null``. The path of a file with the salt secret, in the format
  that ``agent-crabs salt-secret export`` writes. The file must not be in the
  Nix store.

``saltSecretCredential``
  Default: ``null``. The path of a file with the salt secret that
  ``systemd-creds encrypt --name=salt-secret`` encrypted. The file must not be
  in the Nix store. Give this option or ``saltSecretFile``, not both. With
  neither option, the agent makes a salt secret and keeps it.

``constraints``
  Default: ``[ ]``. Limits for keys (see `Limit a key`_). Each entry has
  ``key`` (a fingerprint), ``confirm`` (default ``false``) and
  ``destinations`` (default ``[ ]``).

``knownHostsFiles``
  Default: ``[ ]``. Files in the ``known_hosts`` format. They give the host
  keys for ``destinations``.

``ticketMinutes``
  Default: ``0``. From ``0`` to ``60``. The time of a ticket in minutes (see
  `Tickets`_). ``0`` turns tickets off.

``ticketPrograms``
  Default: ``[ ]``. The programs that can get tickets, as absolute paths.
  Tickets need at least one program.

``ticketPurposes``
  Default: ``[ ]``, which means ``userauth`` and ``sshsig``. The purposes
  that can get tickets: ``userauth``, ``userauth:<host key fingerprint>``,
  ``sshsig`` or ``sshsig:<namespace>``.

``allowForwardedTickets``
  Default: ``false``. Give tickets for requests through a forwarded agent.

``touchTimeoutSeconds``
  Default: ``30``. From ``1`` to ``3600``. Wait this number of seconds for a
  touch.

``deviceWaitSeconds``
  Default: ``0``. From ``0`` to ``3600``. Wait this number of seconds for a
  security key that is not connected.

``logLevel``
  Default: ``null``, which means ``info``. Write only the messages of this
  level or of a higher level: ``error``, ``warning``, ``notice``, ``info`` or
  ``debug``.

The files that these options name must exist when the agent starts, and must
be smaller than 1 MiB. If a file is missing, the agent does not start. Make
sure that files from a secret manager exist before the first request.

Commands
--------

``<key>`` is the fingerprint of a key. ``agent-crabs list`` shows it. All
commands that use the agent accept ``--socket <path>``. The default is the
value of ``SSH_AUTH_SOCK``. Root gives the socket of the user (see
`First use`_).

``agent-crabs keygen``
  Make a new key. Each connected security key can decrypt it.

  ``-C, --comment <text>``
    The comment of the key. The default is ``<user>@<host>``.

  ``-o, --output <path>``
    Write the public key to this new file. The default is the standard
    output. If the command cannot write the file, it shows the key.

  ``--allowed-signers <path>``
    Add a line for the key to this allowed signers file for git. The comment
    is the principal. It must not have spaces, commas, quotes, ``*``, ``?`` or
    ``!``, and it must not start with ``#``.

  ``--min-devices <number>``
    Make the key only if this number of security keys is connected. The
    default is ``1``. The maximum is ``16``.

  ``--user-verification``
    Ask for the PIN or the fingerprint at each use of the key.

  ``-t, --type <type>``
    The key type: ``mldsa44-ed25519`` (default) or ``mldsa87-p384``.

``agent-crabs import <path>``
  Move an ``ssh-mldsa44-ed25519`` or ``ssh-mldsa87-p384`` private key file of
  OpenSSH into the agent. The file must not have a passphrase. It accepts the
  options of ``keygen`` except ``-t``. The default comment is the comment in
  the file. With ``--allowed-signers``, give ``--comment`` too.

``agent-crabs enroll <key>``
  Add a security key that can decrypt ``<key>``. Touch one of the security keys
  that can decrypt the key, then touch the new security key two times (see
  `Add and remove security keys`_). ``--user-verification`` asks for the PIN or
  the fingerprint at each use of the key with the new security key.

``agent-crabs unenroll <key> <security key>``
  Remove ``<security key>`` from ``<key>``. Touch one of the other security
  keys that can decrypt the key. The command refuses to remove the last
  security key that can decrypt the key.

``agent-crabs delete <key>``
  Remove a stored key. Touch one of its security keys. Root needs no touch.

``agent-crabs export <key>``
  Show the key file of a key. Touch one of its security keys. Root needs no
  touch. ``-o, --output <path>`` writes it to a new file.

``agent-crabs certify <path>``
  Add an OpenSSH user certificate to a stored key. The agent shows the
  certificate as one more key. For a declared key, set ``certificate`` in the
  configuration.

``agent-crabs uncertify <key>``
  Remove the certificate of a stored key.

``agent-crabs list``
  Show each key (declared, stored or added with ``ssh-add``), its fingerprint
  and its security keys. Show problems with key files and constraints.

``agent-crabs status``
  Show if the agent is locked, the number of keys and tickets, and the salt
  secret, with a note if you did not export a backup.

``agent-crabs forget``
  Remove the tickets of this terminal. ``--all`` removes all tickets.
  ``--user <name>`` uses the agent of this user, for root. Do not give
  ``--socket`` too.

``agent-crabs salt-secret export``, ``import`` and ``generate``
  Export, import or generate the salt secret. Only root can use these
  commands. ``import`` reads the text from the standard input. ``import`` and
  ``generate`` work only if no key uses the current salt secret. If the salt
  secret is missing, ``generate`` works only if no key file exists.

``agent-crabs completions <shell>``
  Write the completion script for ``bash``, ``elvish``, ``fish``, ``nushell``,
  ``powershell`` or ``zsh``. The package installs these scripts. Bash, zsh,
  fish and Nushell load them when their completion is on. For Elvish and
  PowerShell, load the script from ``share/elvish/lib`` or
  ``share/powershell`` of the package.

``agent-crabs version``
  Show the version.

``agent-crabs help [<command>]``
  Show the help text, or the help text of a command.
