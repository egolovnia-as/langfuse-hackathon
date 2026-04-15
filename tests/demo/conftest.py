from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEMO_SRC = ROOT / "demo" / "src"

if str(DEMO_SRC) not in sys.path:
    sys.path.insert(0, str(DEMO_SRC))
