agent-crabs
===========

agent-crabs is an SSH agent for NixOS that replaces ``ssh-agent``.

It stores post-quantum SSH keys (``ssh-mldsa44-ed25519`` and
``ssh-mldsa87-p384``) in encrypted form. To use a key, you touch a FIDO2
security key. You can log in with ``ssh`` and sign git commits. The agent also
holds OpenSSH FIDO2 keys (``sk-ssh-ed25519``).

Requirements
------------

- NixOS with flakes, on ``x86_64-linux`` or ``aarch64-linux``.
- Two or more FIDO2 security keys. If you lose one security key, you can still
  use your keys with the remaining security keys.

Install
-------

The flake provides the NixOS module ``nixosModules.default``. In this example,
``agent-crabs`` is your flake input for this repository, which you pass to your
modules with ``specialArgs``. Add the module to your system, and add an entry
for each user of the agent:

.. code-block:: nix

  { agent-crabs, ... }:
  {
    imports = [ agent-crabs.nixosModules.default ];

    services.agent-crabs = {
      enable = true;
      users.alice = { };
    };
  }

After you switch to the new configuration, log out and log in again so that
your shell sets ``SSH_AUTH_SOCK``. For all settings, see `Options`_.

You don't start the agent yourself. Each user has a separate agent that starts
when a program uses it. The ``agent-crabs`` command is in your path.

The module rejects a configuration that enables another SSH agent:
``programs.ssh.startAgent``, ``services.gnome.gcr-ssh-agent.enable``,
``services.yubikey-agent.enable``, or
``programs.gnupg.agent.enableSSHSupport``. The module sets ``SSH_AUTH_SOCK``
only if the variable is empty, so delete any other setting of this variable.

First use
---------

Complete the steps in `Install`_ first. Then, for each user, do the following
steps once:

1. Connect all your security keys.

2. Create a key. The following command writes the public key to a file and
   adds a line to the allowed signers file for git:

   .. code-block:: bash

     agent-crabs keygen -o ~/.ssh/id_mldsa.pub \
       --allowed-signers ~/.ssh/allowed_signers

   Touch each security key twice. If the agent asks for a PIN, enter it. If two
   or more security keys are connected and one of them needs a PIN, the agent
   first asks you to touch the security key that you want to use next. Then it
   asks for the PIN of that security key. To create an ``ssh-mldsa87-p384``
   key, add ``-t mldsa87-p384``.

3. If the command prints a note about the salt secret, back up the salt secret.
   Root has no ``SSH_AUTH_SOCK``, so as root, specify the socket of the user
   with ``--socket``. Replace ``<user>`` with your user name:

   .. code-block:: bash

     sudo agent-crabs salt-secret export \
       --socket /run/agent-crabs/<user>/agent.sock

   Store the output in a secure location.

4. Add the public key to ``~/.ssh/authorized_keys`` on each server.

   OpenSSH doesn't accept ``ssh-mldsa87-p384`` by default. For this key type,
   add the following line to ``sshd_config`` on each server and to
   ``ssh_config`` on each computer that runs ``ssh``:

   .. code-block:: text

     PubkeyAcceptedAlgorithms +ssh-mldsa87-p384,ssh-mldsa87-p384-cert

   Add this line only if your OpenSSH supports the key type. OpenSSH supports
   it in the openssh-portable repository from commit ``fc6f265`` onward and in
   releases that include this commit. Other versions of OpenSSH fail to start
   with this line. On NixOS, set the package in ``programs.ssh.package`` and
   the line in ``services.openssh.settings.PubkeyAcceptedAlgorithms``.

5. Log in with ``ssh``. When the prompt asks, touch the security key.

Sign git commits
----------------

To sign with your key, configure git:

.. code-block:: bash

  git config --global gpg.format ssh
  git config --global user.signingkey ~/.ssh/id_mldsa.pub
  git config --global gpg.ssh.allowedSignersFile ~/.ssh/allowed_signers
  git config --global commit.gpgSign true

``git verify-commit`` uses the allowed signers file. To sign with an
``ssh-mldsa87-p384`` key, the computer needs an OpenSSH that supports the key
type.

Prompts
-------

When a program uses a key, the agent asks you. If the program has a graphical
display, the prompt appears in a window. Otherwise, it appears in the terminal
of the program. The prompt service ``agent-crabs-prompt``, a systemd user
service, displays the prompts.

To use your keys on another computer, log in with ``ssh -A``. The prompts for
this forwarded agent appear on your computer, in a window or in the terminal
of ``ssh``.

Each prompt names the program, the key, and the purpose. The purpose is an SSH
login as a user to a host, a signature in a namespace, or a key operation such
as ``create a new key``. Git uses the namespace ``git``.

The prompts are:

``Touch the security key.``
  The request fails after ``touchTimeoutSeconds``.

``Enter the PIN for the security key (N attempts remain).``
  A terminal accepts the PIN only if the program runs in the foreground of the
  terminal and the request isn't forwarded. Otherwise, use the window.

``Connect one of these security keys: ...``
  No security key that can decrypt the key is connected. The request continues
  when you connect one. To stop waiting, click **Cancel** in the window or
  press Enter in the terminal. SSH can then try another authentication method,
  such as a password. The request fails after ``deviceWaitSeconds``.

``Do you approve this use of the key?``
  The key has ``confirm``.

``Key signed without a prompt``
  A program used a ticket.

``Security key not connected``
  ``deviceWaitSeconds`` is ``0`` and no security key that can decrypt the key
  is connected, so the agent rejected the request.

Tickets
-------

After you touch the security key for a request, the agent retains the decrypted
key for ``ticketMinutes`` minutes. During this time, programs in that terminal
use the key without a touch. Each use displays a notice.

A ticket works for every purpose in ``ticketPurposes``, not only for the
purpose of the first touch. With the default purposes, a touch for an ``ssh``
login also allows git signatures. To limit the purposes, set
``ticketPurposes``.

To turn on tickets, set ``ticketMinutes`` and ``ticketPrograms``:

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
when you lock the agent or delete the key, and before the computer sleeps. To
end the tickets of a terminal sooner, run ``agent-crabs forget``.

The agent doesn't issue a ticket in these cases:

- The key isn't a post-quantum key, or it has ``confirm``.
- The program isn't in ``ticketPrograms``, has no terminal (for example, a
  graphical git client), or isn't in the foreground of its terminal.
- A debugger traces the program.
- The request comes through a forwarded agent.
- The prompt service isn't running.

To find the reason, set ``logLevel`` to ``debug`` and search the log for a line
that starts with ``no ticket for``.

A program in a terminal with a ticket can pass the agent socket to another
computer, for example with ``ssh -R``. That computer can then use the ticket
for every purpose that ``ticketPurposes`` allows. If ``ticketPurposes`` is
``userauth:<host key fingerprint>``, tickets work only for logins to that host.

Declare keys
------------

To store your keys in the configuration, declare them. Run ``agent-crabs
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

To stop declaring a key, delete it from the configuration. The ``delete``
command deletes only the copies of the key in the agent.

After you run ``enroll`` or ``unenroll`` on a declared key, run
``agent-crabs export <key> -o <path>`` and replace the declared key file with
the new file. Then, as root, delete the file that the note of ``enroll`` or
``unenroll`` names. Until you delete that file, the agent rejects ``enroll``
and ``unenroll`` for this key.

If you declare the salt secret, change it in the configuration.
``salt-secret import`` and ``salt-secret generate`` don't work.

Add and remove security keys
----------------------------

To add a security key that can decrypt ``<key>``, connect the security key and
run ``agent-crabs enroll <key>``. Touch one of the security keys that can
decrypt the key. If more than one new security key is connected, touch the one
that you want to add. Then touch the new security key twice.

To remove a security key, run ``agent-crabs unenroll <key> <security key>``.
Specify the name of the security key, or its number in the output of ``list``.
Touch one of the other security keys that can decrypt the key. The
``unenroll`` command fails for the last security key that can decrypt the key.
Old copies of the key file still work with a removed security key.

For a declared key, you must also update the configuration. See `Declare
keys`_.

Limit a key
-----------

To limit a key, set ``constraints``:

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

Each host of a destination needs a host key in ``knownHostsFiles``. Without a
host key, the agent doesn't use the key, and ``agent-crabs list`` reports a
problem. The agent uses ``@cert-authority`` lines for host certificates. It
ignores ``@revoked`` lines and hashed host names.

The limits also apply to the certificates of the key. ``ssh-add`` can't remove
the limits, and ``ssh-add -h`` can't add a key that has configured
destinations. If the configuration and ``ssh-add -h`` both specify destinations
for the same key, the agent drops the key from its list. To add the key again,
run ``ssh-add`` without ``-h``.

Keys with destinations and tickets don't work for a connection with an
``ssh-rsa`` (SHA-1) host key signature.

Other keys and ssh-add
----------------------

To use an ``sk-ssh-ed25519`` key, declare it in ``skKeys`` or add it with
``ssh-add``. The agent retains a key from ``ssh-add`` until the agent stops. To
move an ``ssh-mldsa44-ed25519`` or ``ssh-mldsa87-p384`` key that ``ssh-keygen``
created into the agent, run ``agent-crabs import <path>``. Then delete the
private key file.

``ssh-add`` accepts only ``sk-ssh-ed25519`` keys. If the file
``<file>-cert.pub`` exists, ``ssh-add`` adds it as well. The agent handles
these ``ssh-add`` options:

- ``-t``, ``-c``, and ``-h`` work as in OpenSSH. A key added with ``-h`` logs
  in only to the specified destinations and doesn't sign git commits.
- ``-d`` and ``-D`` hide keys from the list. Stored and declared keys return
  when the agent starts again. To delete a stored key, use ``agent-crabs
  delete``.
- ``-x`` and ``-X`` lock and unlock the agent. A locked agent lists no keys,
  signs nothing, and runs only ``agent-crabs status``.

Back up and recover
-------------------

Store two backups in a secure location:

- The salt secret. Export it as root (see `First use`_).
- The key file of each key. Run ``agent-crabs export <key>``.

Root has no ``SSH_AUTH_SOCK``. For each ``agent-crabs`` command that root runs
in this section, add ``--socket /run/agent-crabs/<user>/agent.sock``.

If you lose a security key, add a new one with ``enroll`` and remove the lost
one with ``unenroll``. If you lose all security keys that can decrypt a key,
root can run ``agent-crabs delete <key>``. Then create a new key.

To restore the salt secret, run ``agent-crabs salt-secret import`` as root and
pass the backup on the standard input. Until you restore it, only
``sk-ssh-ed25519`` keys work.

If you lose the salt secret and have no backup, the agent can't decrypt your
keys. To start over, complete the following steps and then create new keys:

1. Delete the declared keys from the configuration.
2. As root, delete the files in the directories ``keys`` and ``exports`` in
   ``/var/lib/private/agent-crabs/<user>``.
3. As root, run ``agent-crabs salt-secret generate``.

Troubleshooting
---------------

``agent-crabs list`` reports lines that start with ``problem:``. They name key
files and constraints that the agent can't use.

``ssh`` doesn't find the agent.
  Run ``echo $SSH_AUTH_SOCK``. If the output is empty, log out and log in
  again. If it names another agent, delete the setting that creates it.

No prompt appears.
  Run ``systemctl --user status agent-crabs-prompt.service``.

A request fails without a prompt.
  No security key that can decrypt the key is connected, and the agent can't
  wait for one: ``deviceWaitSeconds`` is ``0``, no prompt can appear, or the
  terminal can't accept input. Connect a security key and try again.

The agent doesn't start, or it rejects all requests.
  Read the log: ``journalctl -u agent-crabs-<user>.service``. A file that an
  option names might be missing.

Security
--------

To use a key, a person needs the key file, the salt secret, one of its
security keys, and a touch. If the key requires user verification, the person
also needs the PIN or the fingerprint.

The agent runs as its own system user, without network access. Only you and
root can connect to the agent.

The agent doesn't protect against the following cases:

- A program that you run can send requests. Each request needs a touch, unless
  a ticket allows it. An ``sk-ssh-ed25519`` key created with
  ``no-touch-required`` signs without a touch.
- A different program can start ``ssh`` and send a request at the same time as
  a request that you expect. Each prompt names the program, the purpose, and
  the host.
- With a ticket, each program in the foreground of that terminal can sign
  without a touch, for each purpose in ``ticketPurposes``, until the ticket
  ends.
- A computer that receives your forwarded agent can send requests while the
  connection exists.
- Root can read the memory of the agent.

Options
-------

The options are in ``services.agent-crabs``:

``enable``
  Runs the agent. The default is ``false``.

``package``
  The agent-crabs package. The default is the package of this flake.

``restrictFidoDevices``
  Restricts access to the FIDO security keys of the computer to agent-crabs, so
  that web browsers have no access to them. The default is ``false``.

``users.<user>``
  One entry for each user of the agent. The user must exist. The name has at
  most 19 characters. It starts with ``a-z`` or ``_`` and contains only
  ``a-z``, ``0-9``, ``_``, and ``-``. The name ``forget`` isn't allowed.

The options of ``users.<user>`` are:

``keys``
  The declared post-quantum keys (see `Declare keys`_). Each entry has a key
  ``file`` and an optional OpenSSH user ``certificate``. The default is
  ``[ ]``.

``skKeys``
  The declared ``sk-ssh-ed25519`` keys. Each entry has an OpenSSH private key
  ``file`` and an optional ``certificate``. The default is ``[ ]``.

``saltSecretFile``
  The path of a file with the salt secret, in the format that ``agent-crabs
  salt-secret export`` writes. The file must be outside the Nix store. The
  default is ``null``.

``saltSecretCredential``
  The path of a file with the salt secret that ``systemd-creds encrypt
  --name=salt-secret`` encrypted. The file must be outside the Nix store. Set
  this option or ``saltSecretFile``, but not both. If you set neither option,
  the agent generates a salt secret and stores it. The default is ``null``.

``constraints``
  Limits for keys (see `Limit a key`_). Each entry has ``key`` (a
  fingerprint), ``confirm`` (default ``false``), and ``destinations`` (default
  ``[ ]``). The default is ``[ ]``.

``knownHostsFiles``
  Files in the ``known_hosts`` format that contain the host keys for
  ``destinations``. The default is ``[ ]``.

``ticketMinutes``
  The lifetime of a ticket in minutes (see `Tickets`_). The value ``0`` turns
  tickets off. The range is ``0`` to ``60``. The default is ``0``.

``ticketPrograms``
  The programs that can receive tickets, as absolute paths. Tickets need at
  least one program. The default is ``[ ]``.

``ticketPurposes``
  The purposes that can receive tickets: ``userauth``,
  ``userauth:<host key fingerprint>``, ``sshsig``, or ``sshsig:<namespace>``.
  The default is ``[ ]``, which means ``userauth`` and ``sshsig``.

``allowForwardedTickets``
  Allows tickets for requests through a forwarded agent. The default is
  ``false``.

``touchTimeoutSeconds``
  The number of seconds to wait for a touch. The range is ``1`` to ``3600``.
  The default is ``30``.

``deviceWaitSeconds``
  The number of seconds to wait for a security key to connect. The range is
  ``0`` to ``3600``. The default is ``60``. If the value is ``0``, the agent
  rejects the request without waiting and shows a notification.

``logLevel``
  The minimum level of the messages that the agent logs: ``error``,
  ``warning``, ``notice``, ``info``, or ``debug``. The default is ``null``,
  which means ``info``.

The files that these options name must exist when the agent starts, and each
file must be smaller than 1 MiB. If a file is missing, the agent doesn't start.
The agent starts when a program first uses it, so a secret manager must create
its files before that.

Commands
--------

``<key>`` is the fingerprint of a key. Run ``agent-crabs list`` to display it.
Every command that uses the agent accepts ``--socket <path>``. The default is
the value of ``SSH_AUTH_SOCK``. As root, set ``--socket`` to the socket of the
user. For an example, see `First use`_.

``agent-crabs keygen``
  Create a key that every connected security key can decrypt. Connect two or
  more security keys, and touch each security key twice.

  ``-C, --comment <text>``
    Set the comment of the key. The default is ``<user>@<host>``.

  ``-o, --output <path>``
    Write the public key to this new file. The default is the standard output.
    If the command can't write the file, it prints the key.

  ``--allowed-signers <path>``
    Add a line for the key to this allowed signers file for git. The comment of
    the key is the principal. It can't contain spaces, commas, quotation marks,
    ``*``, ``?``, or ``!``, and can't start with ``#``.

  ``--min-devices <number>``
    Create the key only if at least this number of security keys is connected.
    The default is ``1``. The maximum is ``16``.

  ``--user-verification``
    Ask for the PIN or the fingerprint at each use of the key.

  ``-t, --type <type>``
    Set the type of the key: ``mldsa44-ed25519`` or ``mldsa87-p384``. The
    default is ``mldsa44-ed25519``.

``agent-crabs import <path>``
  Move an ``ssh-mldsa44-ed25519`` or ``ssh-mldsa87-p384`` OpenSSH private key
  file into the agent. The file can't have a passphrase. The command accepts
  the options of ``keygen`` except ``-t``. The default comment is the comment
  in the file. If you use ``--allowed-signers``, also specify ``--comment``.

``agent-crabs enroll <key>``
  Add a security key that can decrypt ``<key>``. Connect the new security key.
  Touch one of the security keys that can already decrypt the key, and then
  touch the new security key twice (see `Add and remove security keys`_). The
  option ``--user-verification`` asks for the PIN or the fingerprint at each
  use of the key with the new security key.

``agent-crabs unenroll <key> <security key>``
  Remove ``<security key>`` from ``<key>``. Touch one of the other security
  keys that can decrypt the key. The command fails for the last security key
  that can decrypt the key.

``agent-crabs delete <key>``
  Delete a stored key. Touch one of its security keys. Root doesn't need to
  touch a security key.

``agent-crabs export <key>``
  Print the key file of a key. Touch one of its security keys. Root doesn't
  need to touch a security key. The option ``-o, --output <path>`` writes the
  key file to a new file.

``agent-crabs certify <path>``
  Add an OpenSSH user certificate to a stored key. The agent lists the
  certificate as an additional key. For a declared key, set ``certificate`` in
  the configuration.

``agent-crabs uncertify <key>``
  Delete the certificate of a stored key.

``agent-crabs list``
  List each key with its source, its fingerprint, and the security keys that
  can decrypt it. The source is ``declared`` (in the configuration),
  ``stored`` (created or imported with agent-crabs), or ``added`` (with
  ``ssh-add``). The command also reports problems with key files and
  constraints.

``agent-crabs status``
  Print whether the agent is locked, the number of keys and tickets, and the
  state of the salt secret, including whether you exported a backup.

``agent-crabs forget``
  End the tickets of this terminal. The option ``--all`` ends all tickets. As
  root, use ``--user <name>`` to select the agent of a user. You can't combine
  ``--user`` with ``--socket``.

``agent-crabs salt-secret export``, ``import``, and ``generate``
  Export, import, or generate the salt secret. Only root can run these
  commands. The ``import`` command reads the text from the standard input. The
  ``import`` and ``generate`` commands work only if no key uses the current
  salt secret. If the salt secret is missing, ``generate`` works only if no key
  file exists.

``agent-crabs completions <shell>``
  Print the completion script for ``bash``, ``elvish``, ``fish``, ``nushell``,
  ``powershell``, or ``zsh``. The package installs these scripts. Bash, zsh,
  fish, and Nushell load them when their completion is on. For Elvish and
  PowerShell, load the script from ``share/elvish/lib`` or
  ``share/powershell`` of the package.

``agent-crabs version``
  Print the version.

``agent-crabs help [<command>]``
  Print the help text, or the help text of a command.
