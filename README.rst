agent-crabs
===========

agent-crabs is an SSH agent. It replaces ``ssh-agent``.

agent-crabs keeps post-quantum SSH keys (``ssh-mldsa44-ed25519``) encrypted.
A FIDO2 security key is necessary to decrypt a key.

Build
-----

Use Nix to build the executable:

.. code-block:: bash

  nix build
  ./result/bin/agent-crabs --help

The flake supports ``x86_64-linux`` and ``aarch64-linux``.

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

``agent-crabs prompt``
  Show the requests of the agent to the user. Usually, a systemd user service
  starts this command. If the requesting program has a graphical display and
  the desktop session is available, the prompt command shows a window.
  Otherwise, if the requesting program has a terminal, the prompt command
  writes the request to that terminal. If the window cannot open, the prompt
  command uses the terminal. You can type the PIN of the security key in the
  terminal only if the request does not come through a forwarded agent, the
  program is in the foreground of the terminal and the terminal is in line
  mode.

  When a key signs without a prompt, the prompt command shows a desktop
  notification. If no desktop is available, it writes a line to the terminal
  of the requesting program. If the connection to the agent stops, the prompt
  command connects again.

  ``--socket <path>``
    Connect to the prompt socket at this path. The default is
    ``/run/agent-crabs/<user>/prompt.sock``.

``agent-crabs version``
  Show the version.

``agent-crabs help``
  Show the help text.

Use with ssh-add
----------------

``ssh-add <file>``
  Add a key for a security key (``sk-ssh-ed25519``) from an OpenSSH file. The
  agent keeps the key until the daemon stops. The agent does not add other
  keys. It does not add a post-quantum key that is not encrypted.

``ssh-add -t <seconds> <file>``
  Add a key for a security key for this number of seconds.

``ssh-add -c <file>``
  Add a key for a security key. The agent asks you before each use of the key.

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
