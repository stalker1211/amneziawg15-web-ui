"""The tests, with web-ui on the path before any of them is imported: one module may run alone."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "web-ui"))
