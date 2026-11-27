"""Root entrypoint for Vercel FastAPI framework preset."""

from pathlib import Path
import sys

_SRC_DIR = str(Path(__file__).resolve().parent / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from jobtruth.main import app  # noqa: F401
