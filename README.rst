agent-crabs
===========

agent-crabs is an SSH agent for NixOS that stores post-quantum SSH keys
(``ssh-mldsa44-ed25519`` and ``ssh-mldsa87-p384``) in encrypted form. To use a
key, you touch a FIDO2 security key. You can log in with ``ssh`` and sign git
commits.

Requirements
------------

- NixOS with flakes, on ``x86_64-linux`` or ``aarch64-linux``.
- Two or more FIDO2 security keys, so that you can still use your keys if you
  lose one.

Install
-------

Add the module ``nixosModules.default`` of this flake, and add an entry for
each user. In this example, ``agent-crabs`` is the flake input for this
repository, which you pass to your modules with ``specialArgs``:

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
your shell sets ``SSH_AUTH_SOCK``. The agent starts when a program first uses
it.

Create a key
------------

1. Connect all your security keys.

2. Create a key. The following command writes the public key to a file and
   adds a line to the allowed signers file for git:

   .. code-block:: bash

     agent-crabs keygen -o ~/.ssh/id_mldsa.pub \
       --allowed-signers ~/.ssh/allowed_signers

   Touch each security key twice. If the prompt asks for a PIN, enter it.

3. If the command prints a note about the salt secret, back it up. See
   `Back up and recover`_.

4. Add the public key to ``~/.ssh/authorized_keys`` on each server.

5. Log in with ``ssh``. When the prompt asks, touch a security key.

To create an ``ssh-mldsa87-p384`` key, add ``-t mldsa87-p384``. Only OpenSSH
from openssh-portable commit ``fc6f265`` onward supports this key type. Use
such a version on each server, on each computer that runs ``ssh``, and on each
computer that signs git commits with the key. Add this line to ``sshd_config``
on each server and to ``ssh_config`` on each computer that runs ``ssh``:

.. code-block:: text

  PubkeyAcceptedAlgorithms +ssh-mldsa87-p384,ssh-mldsa87-p384-cert

Older versions of OpenSSH don't start with this line.

Back up and recover
-------------------

Store these two backups in a secure location:

- The salt secret. Root has no ``SSH_AUTH_SOCK``, so set ``--socket`` to the
  socket of the user. Replace ``<user>`` with your user name:

  .. code-block:: bash

    sudo agent-crabs salt-secret export \
      --socket /run/agent-crabs/<user>/agent.sock

- The key file of each key. Run ``agent-crabs export <key> -o <path>`` and
  touch a security key. ``<key>`` is the fingerprint of a key. Run
  ``agent-crabs list`` to display it.

If you lose a security key, connect a new one and run
``agent-crabs enroll <key>`` for each key. Then remove the lost one with
``agent-crabs unenroll <key> <security key>``, and export each key file again
to replace its backup.

If you lose all security keys of a key, delete the key as root with
``agent-crabs delete <key>`` and create a new key.

To restore the salt secret, run ``agent-crabs salt-secret import`` as root,
with the same ``--socket`` option, and pass the backup on the standard input.
Restore it before you create a key. If you set ``saltSecretFile`` or
``saltSecretCredential``, put the backup in that file instead. To restore a
key, add its key file to ``keys``.

If you lose the salt secret and have no backup, the agent can't decrypt your
keys. Remove them from ``keys``, delete the other keys as root with
``agent-crabs delete``, run ``agent-crabs salt-secret generate`` as root, and
create new keys.

Troubleshooting
---------------

``ssh`` doesn't find the agent.
  Run ``echo $SSH_AUTH_SOCK``. If the output is empty, log out and log in
  again. If it names another agent, remove the setting that starts that agent.

No prompt appears.
  Run ``systemctl --user status agent-crabs-prompt.service``.

A request fails without a prompt.
  No security key that can decrypt the key is connected, and the agent can't
  wait for one: ``deviceWaitSeconds`` is ``0``, no prompt can appear, or the
  terminal can't accept input. Connect a security key and try again.

The agent doesn't start.
  Run ``journalctl -u agent-crabs-<user>.service``. A file that an option names
  might be missing.

Options
-------

The options are in ``services.agent-crabs``:

``enable``
  Runs the agent. The default is ``false``.

``package``
  The agent-crabs package. The default is the package of this flake.

``restrictFidoDevices``
  Allows only agent-crabs to use the FIDO2 security keys of the computer. Web
  browsers can't use them. The default is ``false``.

``users.<user>``
  One entry for each user of the agent. The user must exist. The name has at
  most 19 characters, starts with ``a-z`` or ``_``, and contains only
  ``a-z``, ``0-9``, ``_``, and ``-``. The name ``forget`` isn't allowed.

The options of ``users.<user>`` are:

``keys``
  Key files that ``agent-crabs export`` printed. Each entry has a ``file`` and
  an optional OpenSSH user ``certificate``. The default is ``[ ]``.

``skKeys``
  OpenSSH ``sk-ssh-ed25519`` private key files. Each entry has a ``file`` and
  an optional ``certificate``. The default is ``[ ]``.

``saltSecretFile``
  A file with the salt secret, in the format of
  ``agent-crabs salt-secret export``. The file must be outside the Nix store.
  The default is ``null``. If you set neither this option nor
  ``saltSecretCredential``, the agent generates and stores the salt secret.

``saltSecretCredential``
  Like ``saltSecretFile``, but encrypted with
  ``systemd-creds encrypt --name=salt-secret``. Set only one of the two
  options. The default is ``null``.

``constraints``
  Constraints for keys. Each entry has these options:

  - ``key``: the fingerprint of the key.
  - ``confirm``: ask before each use of the key. The default is ``false``.
  - ``destinations``: log in only to these destinations, in the format of
    ``ssh-add -h``. A key with destinations doesn't sign git commits. The
    default is ``[ ]``.

  The default is ``[ ]``.

``knownHostsFiles``
  Files in the ``known_hosts`` format with the host keys of ``destinations``.
  The default is ``[ ]``.

``ticketMinutes``
  After you touch a security key for a program in a terminal, programs in that
  terminal can use the key without a touch for this number of minutes. The
  range is ``0`` to ``60``. The default is ``0``, which turns tickets off.

``ticketPrograms``
  The programs that can use tickets, as absolute paths, for example
  ``"${pkgs.openssh}/bin/ssh"``. Tickets need at least one program. The default
  is ``[ ]``.

``ticketPurposes``
  The purposes that can use tickets: ``userauth``,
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
  ``0`` to ``3600``. The default is ``60``.

``logLevel``
  The minimum level of the messages that the agent logs: ``error``,
  ``warning``, ``notice``, ``info``, or ``debug``. The default is ``null``,
  which means ``info``.

Files that these options name must exist when the agent starts.

Commands
--------

Run ``agent-crabs help`` to list the commands, and
``agent-crabs help <command>`` to show the options of a command.

AI disclosure
-------------

This project was largely implemented by Claude Code with Claude Opus 5.5.
I personally set strict guidelines and requirements to ensure decent quality.
The general design and plan of the project was *not* conceived by Claude, but
by myself. Furthermore, I actively use and test this application, as it is my
default SSH agent.

Commit signing
--------------

All commits in this repository are signed by a shiny new ``ssh-mldsa87-p384``
key. As GitHub currently does not support this key type, all commits will show
as ``Unverified`` for now. I would love to post the public key here, but it is
*large*.
