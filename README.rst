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

``agent-crabs version``
  Show the version.

``agent-crabs help``
  Show the help text.
