import sys
from pathlib import Path

proj = Path(__file__).resolve().parents[2]
backend = proj / "backend"

if str(backend) not in sys.path:
    sys.path.insert(0, str(backend))

if str(proj) not in sys.path:
    sys.path.insert(0, str(proj))
