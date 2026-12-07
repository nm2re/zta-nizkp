import os
from pathlib import Path
from config import Config


class Settings:

    # Base Path
    BASE_PATH = os.getenv("ZP_BASE_PATH", "/zero-proof")
    # Environment
    PUBLIC = os.getenv("ZP_PUBLIC") == "1"   # hides API docs when public
    WORKER_URL = os.getenv("ZP_WORKER_URL", "http://127.0.0.1:8001/verify")

    # Files
    POLICY_FILE = Path(__file__).parent / "policy.json"
    ROOT_FILE = Config.CIRCUIT_DIR / "revocation" / "revocation_root.json"
    REVOKED_LIST_FILE = Config.CIRCUIT_DIR / "revocation" / "revoked_list.json"
    WEB_DIR = Path(__file__).resolve().parents[2] / "web"

    # Composite public signals
    AUTH_SIGNALS = 4
    AUTH_COMMITMENT_INDEX = 0
    AUTH_THRESHOLD_INDEX = 1
    AUTH_DEVICE_INDEX = 2
    AUTH_CLEARANCE_INDEX = 3

    # Revocation public signals
    REV_SIGNALS = 2
    REV_COMMITMENT_INDEX = 0
    REV_ROOT_INDEX = 1
