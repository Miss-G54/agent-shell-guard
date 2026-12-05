"""Module execution entrypoint (`python -m agent_shell_guard`)."""
from __future__ import annotations

import sys

from agent_shell_guard.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
