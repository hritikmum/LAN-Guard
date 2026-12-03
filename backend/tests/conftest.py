import os
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
TEST_DATABASE = BACKEND_DIR / "data" / "test-layerguard.db"
TEST_DATABASE.parent.mkdir(parents=True, exist_ok=True)
TEST_DATABASE.unlink(missing_ok=True)

os.environ["LAYERGUARD_DATABASE_URL"] = f"sqlite:///{TEST_DATABASE.as_posix()}"
sys.path.insert(0, str(BACKEND_DIR))
