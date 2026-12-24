"""Makes the catch-up scripts importable from hooks."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "skills/catch-up/scripts"))
