import json
import os
import threading
from datetime import datetime, timezone


class Audit:
    _path = "output/audit.log"
    _lock = threading.Lock()

    @classmethod
    def configure(cls, path):
        cls._path = path
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, exist_ok=True)

    @classmethod
    def log(cls, action, module="", target="", result="", detail="", level="info"):
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": level,
            "action": action,
            "module": module,
            "target": target,
            "result": result,
            "detail": detail,
        }
        line = json.dumps(entry)
        with cls._lock:
            try:
                with open(cls._path, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
            except Exception:
                pass
