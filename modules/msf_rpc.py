import threading, time
from core.colors import Colors

try:
    import msgpack  # type: ignore
except ImportError:
    msgpack = None
try:
    import requests  # type: ignore
except ImportError:
    requests = None

class MSFRPC:
    def __init__(self, cfg):
        self.cfg = cfg
        self.host = cfg.get("msfrpc.host", "127.0.0.1")
        self.port = int(cfg.get("msfrpc.port", 55552))
        self.user = cfg.get("msfrpc.user", "msf")
        self.password = cfg.get("msfrpc.pass", "")
        self._url = f"http://{self.host}:{self.port}/api/1.0/"
        self._token = None; self._lock = threading.Lock(); self._connected = False; self._consoles = {}
    def connect(self):
        if msgpack is None or requests is None:
            Colors.err("msf_rpc: install msgpack and requests"); return False
        try:
            r = self._call("auth.login", [self.user, self.password], raw=True)
            if isinstance(r, dict) and r.get("result") == "success":
                self._token = r.get("token"); self._connected = True
                Colors.info(f"msf_rpc: connected {self.core_version() or ''}")
                return True
        except Exception as ex:
            Colors.err(f"msf_rpc connect failed: {ex}")
        return False
    def _call(self, method, args=None, raw=False, timeout=30):
        payload = [method] + (list(args or []) if raw else [self._token] + list(args or []))
        body = msgpack.packb(payload, use_bin_type=True)
        resp = requests.post(self._url, data=body, headers={"Content-Type": "binary/message-pack"}, timeout=timeout)
        return msgpack.unpackb(resp.content, raw=False)
    def core_version(self):
        try:
            r = self._call("core.version"); return f"Metasploit {r.get('version','?')}"
        except Exception: return None
    def search_modules(self, query):
        try:
            r = self._call("module.search", [query])
            return [m.get("fullname","") for m in (r.get("modules") or []) if m.get("fullname")]
        except Exception: return []
    def check_module(self, kind, name, options, timeout=60):
        try: r = self._call("module.check", [kind, name, options or {}], timeout=timeout)
        except Exception as ex: return {"vulnerable": None, "output": str(ex)}
        if isinstance(r, dict) and isinstance(r.get("vulnerable"), bool): return {"vulnerable": r["vulnerable"], "output": str(r.get("reason",""))}
        return {"vulnerable": None, "output": str(r)}
    def run_module(self, kind, name, options, timeout=180):
        try: r = self._call("module.execute", [kind, name, options or {}], timeout=timeout)
        except Exception as ex: return {"status": "error", "output": str(ex), "parsed": None}
        if not isinstance(r, dict) or r.get("error"): return {"status": "error", "output": str(r), "parsed": None}
        return {"status": "ok", "output": f"job={r.get('job_id')} uuid={r.get('uuid','')}", "parsed": None}
    def list_sessions(self):
        try:
            r = self._call("session.list")
            return {str(k): v for k, v in r.items() if isinstance(v, dict)} if isinstance(r, dict) else {}
        except Exception: return {}
    def run_session_command(self, sid, cmd, timeout=120):
        try:
            info = self.list_sessions().get(str(sid)) or {}
            stype = (info.get("type") or "").lower()
            if "meterpreter" in stype:
                self._call("session.meterpreter_write", [sid, cmd + "\n"])
                buf, end, empty = [], time.monotonic() + timeout, 0
                while time.monotonic() < end:
                    r = self._call("session.meterpreter_read", [sid]); d = r.get("data","") if isinstance(r, dict) else ""
                    if d: buf.append(d); empty = 0
                    else:
                        empty += 1
                        if empty >= 4: break
                    time.sleep(0.3)
                return "".join(buf)
            self._call("session.shell_write", [sid, cmd + "\n"])
            buf, end, empty = [], time.monotonic() + timeout, 0
            while time.monotonic() < end:
                r = self._call("session.shell_read", [sid]); d = r.get("data","") if isinstance(r, dict) else ""
                if d: buf.append(d); empty = 0
                else:
                    empty += 1
                    if empty >= 4: break
                time.sleep(0.3)
            return "".join(buf)
        except Exception: return ""
    def close(self):
        self._token = None; self._connected = False
