"""Module entry point for ``python -m agent.tray``."""

from __future__ import annotations

import sys

from agent.tray.app import main

if __name__ == "__main__":
    sys.exit(main())