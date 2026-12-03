"""Convenience entry point for the local Foundry Guard demonstration."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from foundry_guard.cli import main


if __name__ == "__main__":
    main()
