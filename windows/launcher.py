"""The program that the installer brings, as a window or as a command.

Both executables run this file, and the name of the running one decides.
"""

from __future__ import annotations

import sys
from pathlib import Path

from memocypher.cli import gui_main, main

if __name__ == "__main__":
    sys.exit(gui_main() if Path(sys.executable).stem.endswith("-gui") else main())
