import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

DATABASE_URL = os.getenv("LAYERGUARD_DATABASE_URL", f"sqlite:///{(DATA_DIR / 'layerguard.db').as_posix()}")
HOST = os.getenv("LAYERGUARD_HOST", "127.0.0.1")
PORT = int(os.getenv("LAYERGUARD_PORT", "8000"))
DEFAULT_CAPTURE_INTERFACE = os.getenv("LAYERGUARD_CAPTURE_INTERFACE")
SIMULATION_ONLY = os.getenv("LAYERGUARD_SIMULATION_ONLY", "true").lower() == "true"
CORS_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "LAYERGUARD_CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173,http://localhost:8080,http://127.0.0.1:8080,http://localhost:8081,http://127.0.0.1:8081",
    ).split(",")
    if origin.strip()
]
