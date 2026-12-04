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

``agent-crabs version``
  Show the version.

``agent-crabs help``
  Show the help text.
