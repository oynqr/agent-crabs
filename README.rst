agent-crabs
===========

agent-crabs is an SSH agent. It replaces ``ssh-agent``.

agent-crabs keeps post-quantum SSH keys (``ssh-mldsa44-ed25519`` and
``ssh-mldsa87-p384``) encrypted.
A FIDO2 security key is necessary to decrypt a key.

Build
-----

Use Nix to build the executable:

.. code-block:: bash

  nix build
  ./result/bin/agent-crabs --help

The flake supports ``x86_64-linux`` and ``aarch64-linux``.

Configuration on NixOS
----------------------

Add the module ``nixosModules.default`` of the flake to the configuration of
the computer. Then give the users of the agent:

.. code-block:: nix

  {
    services.agent-crabs = {
      enable = true;
      users.alice = {
        keys = [
          {
            file = ./alice.key;
            certificate = ./alice-cert.pub;
          }
        ];
        saltSecretFile = "/run/secrets/agent-crabs-salt";
        constraints = [
          {
            key = "SHA256:...";
            destinations = [ "host.example" ];
          }
        ];
        knownHostsFiles = [ "/etc/ssh/ssh_known_hosts" ];
      };
    };
  }

For each user, the module starts one daemon with its own system user. The
daemon uses the sockets ``/run/agent-crabs/<user>/agent.sock`` and
``/run/agent-crabs/<user>/prompt.sock``. systemd starts the daemon when a
program connects to a socket. The module sets ``SSH_AUTH_SOCK`` for the user
in login shells. A user service starts ``agent-crabs prompt`` for the
requests to the user.

Options of ``services.agent-crabs``:

``restrictFidoDevices``
  Remove the access of the logged-in users to FIDO security keys. Only
  agent-crabs can then use the security keys. Web browsers cannot use them.
  The default is ``false``.

Options of ``services.agent-crabs.users.<user>``:

``keys``
  The declared post-quantum keys. ``file`` is an encrypted key file that
  ``agent-crabs export`` shows. ``certificate`` is an optional OpenSSH user
  certificate of the key.

``skKeys``
  The declared FIDO2 keys of OpenSSH (``sk-ssh-ed25519``). ``file`` is the
  OpenSSH private key file. ``certificate`` is an optional OpenSSH user
  certificate of the key.

``saltSecretFile``
  A file with the salt secret that ``agent-crabs salt-secret export`` writes.
  The file must not be in the Nix store.

``saltSecretCredential``
  A file with the salt secret that ``systemd-creds encrypt
  --name=salt-secret`` encrypted. Give ``saltSecretFile`` or
  ``saltSecretCredential``, not both. Without the two options, the daemon
  keeps the salt secret in its state directory.

``constraints``
  The constraints of the keys (see `Constraints of keys`_). ``key`` is the
  fingerprint of the key. ``confirm`` and ``destinations`` are the
  constraints.

``knownHostsFiles``
  Files in the ``known_hosts`` format with the host keys of the destinations.

``ticketMinutes``, ``ticketPrograms``, ``ticketPurposes``
  The options ``--ticket-minutes``, ``--ticket-program`` and
  ``--ticket-purpose`` of the daemon command. Tickets need at least one
  program.

``allowForwardedTickets``
  The option ``--allow-forwarded-tickets`` of the daemon command.

``touchTimeoutSeconds``, ``deviceWaitSeconds`` and ``logLevel``
  The options ``--touch-timeout``, ``--device-wait`` and ``--log-level`` of
  the daemon command.

systemd gives the files of these options to the daemon. Each file must exist
and must be smaller than 1 MiB. If systemd cannot read a file, the daemon does
not start, and the agent refuses all requests. Make sure that the files exist
before the first request, for example the files of a secret manager.

Before the computer goes to sleep, the module removes all tickets.

First use
---------

Do these steps one time for each user:

1. After you add the user to the configuration, log out and log in again.
   Then the login shell sets ``SSH_AUTH_SOCK``, and the user service of
   ``agent-crabs prompt`` runs.

2. Connect all your security keys. Use a minimum of two security keys.

3. Make a key. The command writes the public key and a line for the allowed
   signers file for git:

   .. code-block:: bash

     agent-crabs keygen -o ~/.ssh/id_mldsa.pub \
       --allowed-signers ~/.ssh/allowed_signers

   Touch each security key two times. If the agent asks for the PIN of a
   security key, type the PIN. To make an ``ssh-mldsa87-p384`` key, also give
   ``-t mldsa87-p384``.

4. If the command shows a note about the salt secret, export the salt secret
   as root. Replace ``<user>`` with your user name. Keep the text in a safe
   location:

   .. code-block:: bash

     sudo agent-crabs salt-secret export \
       --socket /run/agent-crabs/<user>/agent.sock

5. Add the public key to the file ``~/.ssh/authorized_keys`` on each server.
   OpenSSH on the servers and on your computer must accept the public key
   type: ``ssh-mldsa44-ed25519`` or ``ssh-mldsa87-p384``.

   No release of OpenSSH knows ``ssh-mldsa87-p384`` at this time. Only
   OpenSSH from the Git repository openssh-portable, commit ``fc6f265`` or
   later, knows it. Each computer that uses an ``ssh-mldsa87-p384`` key must
   have this OpenSSH. This is also necessary for git signatures. This OpenSSH
   does not accept ``ssh-mldsa87-p384`` keys by default. Add this line to
   ``sshd_config`` on each server and to ``ssh_config`` on each computer that
   runs ``ssh``:

   .. code-block:: text

     PubkeyAcceptedAlgorithms +ssh-mldsa87-p384,ssh-mldsa87-p384-cert

   Do not add this line to an OpenSSH release. A release does not know the
   key type, and ``sshd`` or ``ssh`` then does not start. On NixOS, set the
   OpenSSH package in ``programs.ssh.package`` and the line in
   ``services.openssh.settings.PubkeyAcceptedAlgorithms``.

When a program uses the key, touch a security key of the key. A window or the
terminal of the program shows the key, the program and the purpose (see
``agent-crabs prompt``). If no security key of the key is connected, the agent
refuses the request immediately. Use ``deviceWaitSeconds`` to wait for a
security key.

Signatures of git commits
-------------------------

Tell git to sign with the key:

.. code-block:: bash

  git config --global gpg.format ssh
  git config --global user.signingkey ~/.ssh/id_mldsa.pub
  git config --global gpg.ssh.allowedSignersFile ~/.ssh/allowed_signers
  git config --global commit.gpgSign true

Then git sends each signature request to the agent. ``git verify-commit`` uses
the allowed signers file.

Agent forwarding
----------------

Use ``ssh -A`` to use the keys on a different computer. For a request that
comes through a forwarded agent, the window or the terminal of the ``ssh``
command on your computer shows the request. The terminal does not accept
the PIN for such a request. Thus a request that needs a PIN needs the window.
Tickets are not used for such requests, unless ``allowForwardedTickets`` is
``true``.

Other SSH agents and keys
-------------------------

The module refuses a configuration that starts a different SSH agent:
``programs.ssh.startAgent``, ``services.gnome.gcr-ssh-agent.enable``,
``services.yubikey-agent.enable`` and
``programs.gnupg.agent.enableSSHSupport``. The module sets ``SSH_AUTH_SOCK``
only if it has no value. Thus remove other settings of ``SSH_AUTH_SOCK``.

To use a FIDO2 key of OpenSSH (``sk-ssh-ed25519``) with the agent, declare it
in ``skKeys`` or add it with ``ssh-add``. To move an
``ssh-mldsa44-ed25519`` or ``ssh-mldsa87-p384`` key that ``ssh-keygen`` made
into the agent, use ``agent-crabs import``.

Commands
--------

``agent-crabs daemon``
  Start the agent. Usually, systemd starts this command. Without the two
  socket options, the daemon command uses the sockets that it gets from
  systemd.

  ``--agent-socket <path>``
    Make the agent socket at this path.

  ``--prompt-socket <path>``
    Make the prompt socket at this path.

  ``--state-directory <path>``
    Keep the keys and the salt secret in this directory.

  ``--touch-timeout <seconds>``
    Wait this number of seconds for a touch on the security key. The default
    is 30. The maximum is 3600.

  ``--device-wait <seconds>``
    Wait this number of seconds for a security key that is not connected.
    The default is 0. The maximum is 3600.

  ``--log-level <level>``
    Write only the messages of this level or of a higher level: error,
    warning, notice, info or debug.

  ``--ticket-minutes <minutes>``
    After a touch, keep the decrypted key for this number of minutes for the
    terminal of the program. This is a ticket. The programs in that terminal
    can then use the key without a touch. The default is 0 (no tickets). The
    maximum is 60.

  ``--ticket-program <path>``
    Give tickets only to the connections that this program opens, for example
    the ssh program of OpenSSH. Tickets need at least one program. You can give
    this option more than one time.

  ``--ticket-purpose <purpose>``
    Give tickets only for this purpose: userauth, userauth:<host key
    fingerprint>, sshsig or sshsig:<namespace>. You can give this option more
    than one time. The default is userauth and sshsig.

  ``--allow-forwarded-tickets``
    Give tickets also for requests that come through a forwarded agent.

  A ticket is only for the programs in the same terminal session. When the
  first process of that session stops, the agent removes the ticket. The agent
  gives no ticket to a program that a debugger traces, and no ticket for a key
  that needs a confirmation. Each use of a ticket shows a notification. The
  agent keeps the decrypted key of a ticket in the kernel keyring of the
  daemon. When you lock the agent or remove the keys, the agent removes all
  tickets. Each program that you start in the foreground of that terminal can
  use the ticket. The agent refuses programs in the background, for example a
  program that you start with ``&``. This stops background programs that send
  requests by accident. It does not stop a program that wants to get the
  ticket, because such a program can move to the foreground. A ticket is for
  all purposes that the ticket options permit, not only for the purpose of the
  first request.

  If a program in that terminal sends the agent socket to a different
  computer, for example ``ssh -R <path>:$SSH_AUTH_SOCK``, the agent cannot see
  this. Then the other computer can use the ticket while the program runs,
  also for signatures with ``ssh-keygen -Y sign``. Do not send the agent
  socket from a terminal that has a ticket. Use ``--ticket-purpose
  userauth:<host key fingerprint>`` to limit the tickets to known hosts and to
  user authentication.

``agent-crabs prompt``
  Show the requests of the agent to the user. Usually, a systemd user service
  starts this command. If the requesting program has a graphical display and
  the desktop session is available, the prompt command shows a window.
  Otherwise, if the requesting program has a terminal, the prompt command
  writes the request to that terminal. If the window does not open, the prompt
  command uses the terminal. You can type the PIN of the security key in the
  terminal only if the request does not come through a forwarded agent, the
  program is in the foreground of the terminal and the terminal is in line
  mode. If the connection to the agent stops, the prompt command connects
  again.

  ``--socket <path>``
    Connect to the prompt socket at this path. The default is
    ``/run/agent-crabs/<user>/prompt.sock``.

``agent-crabs prompt-window``
  Show one request in a window. Only the prompt command starts this command.

``agent-crabs keygen``
  Make a new key in the agent. Each usable connected security key can decrypt
  the new key. The command shows these security keys. Connect all your
  security keys before you use this command. Use a minimum of two security
  keys. Then you can use the key if you lose one security key. Touch each
  security key two times. The agent writes the encrypted key in its state
  directory and shows the public key. If the agent cannot write the file of
  ``--output``, it shows the public key.

  ``-C, --comment <text>``
    Give this comment to the key. The default is ``<user>@<host>``.

  ``-o, --output <path>``
    Write the public key to this new file. The default is the standard output.

  ``--allowed-signers <path>``
    Add a line for the key to this allowed signers file for git. The comment is
    the principal.

  ``--min-devices <number>``
    Make the key only if this number of usable security keys is connected. The
    default is 1. The maximum is 16.

  ``--user-verification``
    Ask for the PIN or the fingerprint at each use of the key.

  ``-t, --type <type>``
    Make a key of this type: ``mldsa44-ed25519`` or ``mldsa87-p384``. The
    default is ``mldsa44-ed25519``.

  ``--socket <path>``
    Use the agent socket at this path. The default is the value of
    ``SSH_AUTH_SOCK``.

  A security key is usable if it has the hmac-secret extension. If the salt
  secret has no backup, the command shows a note. Then export the salt secret
  as root and keep the text in a safe location.

``agent-crabs import <path>``
  Encrypt an ssh-mldsa44-ed25519 or ssh-mldsa87-p384 private key file of
  OpenSSH in the agent. Each usable connected security key can decrypt the
  key. The file must not have a passphrase. Use this command for keys that
  ``ssh-keygen`` made. The command accepts the same options as
  ``agent-crabs keygen``. Only the keygen command accepts ``-t, --type``. The
  default comment is the comment in the file. With ``--allowed-signers``, also
  give ``--comment``. After the import, remove the private key file.

``agent-crabs enroll <key>``
  Add a connected security key to a key of the agent. Give the fingerprint of
  the key. The list command shows it. First, touch a security key that the key
  uses now. If you connect more than one new security key, touch the security
  key to add. Then touch the new security key two times. If the configuration
  declares the key, the agent writes the changed key file to the ``exports``
  directory in its state directory. Then replace the declared key file with
  that file.

  ``--user-verification``
    Ask for the PIN or the fingerprint at each use of the key with the new
    security key. If each security key of the key asks for it, the new
    security key also asks for it.

  ``--socket <path>``
    Use the agent socket at this path. The default is the value of
    ``SSH_AUTH_SOCK``.

``agent-crabs unenroll <key> <security key>``
  Remove a security key from a key of the agent. Give the fingerprint of the
  key and the name of the security key or its number in the output of the
  list command. Touch one of the other security keys of the key. Then the
  agent knows that the key stays usable. The agent does not remove the last
  security key of a key. Old copies of the key file can still use the removed
  security key. If the configuration declares the key, the agent writes the
  changed key file to the ``exports`` directory in its state directory.

``agent-crabs delete <key>``
  Remove a key from the state directory of the agent. Touch a security key of
  the key. Root does not touch a security key. Thus root can remove a key if
  all its security keys are lost. The agent also removes the certificate of
  the key, the file of the key in the ``exports`` directory and the tickets of
  the key. To remove a key that the configuration declares, change the
  configuration. For such a key, the command removes only the copies of the
  key file in the state directory of the agent.

``agent-crabs export <key>``
  Show the encrypted key file of a key. You can declare this file in the
  configuration. If the ``exports`` directory has a changed file of the key,
  the command shows that file.

  ``-o, --output <path>``
    Write the key file to this file. The file must not exist.

  The unenroll, delete, export, certify and uncertify commands also accept
  ``--socket <path>``.

``agent-crabs certify <path>``
  Add an OpenSSH user certificate to a key in the state directory. The agent
  shows the certificate as one more key and signs with the key. The agent
  keeps the certificate in a file next to the key file. The name of this file
  is the name of the key file without ``.key`` and with ``-cert.pub``. To add
  a certificate to a key that the configuration declares, declare the
  certificate in the configuration.

``agent-crabs uncertify <key>``
  Remove the certificate of a key from the state directory. Give the
  fingerprint of the key.

``agent-crabs forget``
  Remove the tickets of this terminal from the agent.

  ``--all``
    Remove all tickets.

  ``--user <name>``
    Use the agent socket of this user. Root uses this option, for example
    before the computer goes to sleep.

  ``--socket <path>``
    Use the agent socket at this path. The default is the value of
    ``SSH_AUTH_SOCK``.

``agent-crabs list``
  Show the keys of the agent, their fingerprints and the security keys that can
  decrypt each key.
  The command also shows the key files that the agent cannot use.

  ``--socket <path>``
    Use the agent socket at this path. The default is the value of
    ``SSH_AUTH_SOCK``.

``agent-crabs status``
  Show the state of the agent: locked or unlocked, the number of keys, the
  number of tickets and the salt secret.

  ``--socket <path>``
    Use the agent socket at this path. The default is the value of
    ``SSH_AUTH_SOCK``.

``agent-crabs salt-secret export``
  Write the salt secret as text. Keep this text in a safe location. Only root
  can use this command. Without the salt secret, the security keys cannot
  decrypt the keys.

``agent-crabs salt-secret import``
  Read the text of a salt secret from the standard input and use that salt
  secret. Only root can use this command. This is possible only if no key uses
  the current salt secret. If the configuration declares a salt secret, change
  the configuration instead.

``agent-crabs salt-secret generate``
  Make a new salt secret. Only root can use this command. This is possible only
  if no key uses the current salt secret. If the salt secret is missing, this
  is possible only if no key file exists. Then import the backup instead. If
  the configuration declares a salt secret, change the configuration instead.

  The three salt-secret commands also accept ``--socket <path>``.

``agent-crabs version``
  Show the version.

``agent-crabs help``
  Show the help text.

Constraints of keys
-------------------

The configuration can give constraints to keys. The daemon reads them from
the file ``constraints`` in its credentials directory (the systemd
``CREDENTIALS_DIRECTORY``). Each line of this file gives one constraint to
one key. The line starts with the fingerprint of the key. A line that starts
with ``#`` is a comment:

``<key> confirm``
  The agent asks you before each use of the key.

``<key> destination <destination>``
  The agent uses the key only for the user authentication to this
  destination. Use the destination format of ``ssh-add -h``. You can give
  more than one destination for a key. If the configuration gives
  destinations for a key, ``ssh-add -h`` cannot add this key.

The agent finds the host keys of the destinations in the files of the
credentials directory with a name that starts with ``known-hosts``. These
files have the format of the ``known_hosts`` file of OpenSSH. The agent uses
the lines with ``@cert-authority`` for host certificates. The agent does not
use the lines with ``@revoked`` and the lines with hashed host names.

The constraints also apply to the certificates of the key, and to the key
and its certificates when you add them with ``ssh-add``. ``ssh-add`` cannot
remove these constraints from a key.

The agent reads the file when the daemon starts. The agent also reads the
file when a command changes the keys, for example ``agent-crabs certify``.
Then the agent uses the new constraints and keeps the constraints that you
gave with ``ssh-add``. If the configuration and ``ssh-add -h`` give
destinations for the same key, the agent removes the key from its list. To
use the key again, add it with ``ssh-add`` without ``-h``.

If a line is not correct, the agent does not use the key of the line, and
``ssh-add`` cannot add this key. If a line does not start with a
fingerprint, the agent does not use the keys of the state directory and of
the configuration. Then ``ssh-add`` cannot add a key. The agent also removes
the keys from ``ssh-add`` that the problem affects. The ``agent-crabs list``
command shows the problem.

Use with ssh-add
----------------

``ssh-add <file>``
  Add a key for a security key (``sk-ssh-ed25519``) from an OpenSSH file. The
  agent keeps the key until the daemon stops. The agent does not add other
  keys. It does not add a post-quantum key that is not encrypted. If a user
  certificate for the key is in the file ``<file>-cert.pub``, ``ssh-add`` also
  adds the certificate. The agent shows the certificate as one more key and
  signs with the same security key.

``ssh-add -t <seconds> <file>``
  Add a key for a security key for this number of seconds.

``ssh-add -c <file>``
  Add a key for a security key. The agent asks you before each use of the key.

``ssh-add -h <destination> <file>``
  Add a key for a security key that the agent uses only for the given
  destinations. Use the destination format of ``ssh-add``. You can give
  ``-h`` more than one time. The agent does not show the key to SSH
  connections to other hosts. The agent uses the key only for the user
  authentication to the given hosts. The agent does not use the key for other
  signatures, for example for signatures of Git commits.

``ssh-add -d <file>`` and ``ssh-add -D``
  Remove one key or all keys from the list of the agent. A key from the state
  directory or from the configuration stays in its file. The agent shows the
  key again when the daemon starts again.

``ssh-add -x`` and ``ssh-add -X``
  Lock and unlock the agent with a password. A locked agent shows no keys and
  signs nothing. After each wrong password, the agent waits longer before it
  examines the next password.

Host keys
---------

``ssh`` sends the host key of each SSH connection to the agent. The agent
examines the signature of the host key. The agent refuses a host key with an
RSA signature that uses SHA-1 (``ssh-rsa``). If the agent refuses a host key,
the agent does not use the host key for the connection.
