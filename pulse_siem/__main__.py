"""Module entrypoint for `python3 -m pulse_siem`."""

from __future__ import annotations

import sys

from pulse_siem.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
