"""Every test module runs against a throwaway database and key, never against data/."""
import os
import sys
import tempfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

_TMP = Path(tempfile.mkdtemp(prefix="urielscan_tests_"))
os.environ["URIELSCAN_DB_PATH"] = str(_TMP / "test.db")
os.environ["URIELSCAN_ADMIN_PASSWORD"] = "admin"
os.environ.pop("URIELSCAN_SESSION_SECRET", None)

from backend import crypto  # noqa: E402

crypto.KEY_PATH = _TMP / ".cloud_key"
