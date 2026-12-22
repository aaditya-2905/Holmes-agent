"""holmes-node: the per-server agent of the Holmes fleet.

It runs as a non-root user, needs only the Python standard library
(Python >= 3.8), and never talks to an LLM. It discovers the apps on the
server and where they log, watches them, captures evidence, and answers
read-only requests from the control plane. See local-sre/FLEET_PLAN.md.
"""

__version__ = "0.1.0"
