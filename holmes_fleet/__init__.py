"""holmes-fleet: the control plane of the Holmes fleet.

It connects to each server over SSH (OpenSSH client, pinned host keys, a key
that the server only lets run ``holmes-node serve``), pulls new signals and
their evidence, and keeps everything in one portable data folder (SQLite +
evidence files) until someone deletes it. See local-sre/FLEET_PLAN.md.
"""

__version__ = "0.1.0"
