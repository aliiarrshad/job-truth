"""Vercel serverless entrypoint exposing the FastAPI app."""

from pathlib import Path
import sys

# Ensure src/ is importable on serverless runtimes that skip editable installs
_SRC_DIR = str(Path(__file__).resolve().parent.parent / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from jobtruth.main import app  # noqa: E402, F401
