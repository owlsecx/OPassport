

from .deps import json
from .constants import HISTORY_FILE, SESSION_LIMIT

# ═══════════════════════════════════════════════════════════════════════════
#  SESSION PERSISTENCE
# ═══════════════════════════════════════════════════════════════════════════

def load_history() -> list:
    try:
        if HISTORY_FILE.exists():
            data = json.loads(
                HISTORY_FILE.read_text("utf-8"))
            if isinstance(data, list):
                return data[-SESSION_LIMIT:]
    except Exception:
        pass
    return []


def save_history(history: list) -> None:
    # Persistent history is opt-in. Explicit clearing remains available.
    import os
    if history and os.environ.get("OPASSPORT_SAVE_HISTORY") != "1":
        return
    try:
        HISTORY_FILE.write_text(
            json.dumps(history[-SESSION_LIMIT:],
                       indent=2, default=str),
            encoding="utf-8")
    except Exception:
        pass
