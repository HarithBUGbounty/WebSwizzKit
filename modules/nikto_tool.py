import json, os, re, shutil, subprocess, tempfile
from core.colors import Colors

def _cls(msg):
    m = msg.lower()
    if any(x in m for x in ("sql","rce","command inject","remote code","backdoor")): return "critical"
    if any(x in m for x in ("phpinfo",".git",".env","config","traversal","lfi","upload")): return "high"
    if any(x in m for x in ("xss","cross site","csrf","ssl","tls","outdated","cve-","vulnerable")): return "medium"
    if any(x in m for x in ("header","missing","disclose","banner","cookie")): return "low"
    return "info"

def run(engine, url):
    nk = engine.cfg.resolve_tool("nikto") or shutil.which("nikto")
    if not nk: return
    tmp = tempfile.mktemp(suffix=".json")
    try:
        subprocess.run([nk, "-h", url, "-Format", "json", "-output", tmp, "-maxtime", "180s", "-nointeractive", "-ask", "no"], capture_output=True, timeout=240)
        if os.path.exists(tmp):
            data = json.load(open(tmp, encoding="utf-8", errors="ignore"))
            for it in data.get("items") or []:
                msg = str(it.get("msg","")).strip(); uri = str(it.get("uri","")).strip()
                if not msg: continue
                sev = _cls(msg)
                engine.find(title=f"Nikto: {msg[:70]}", severity=sev, module="nikto", target=(url.split("/")[0] + "//" + url.split("/")[2] + uri) if uri.startswith("/") else url, description=msg[:300], evidence=f"uri={uri} id={it.get('id','')}", remediation="Patch/remediate reported server issue.")
            os.remove(tmp)
    except Exception as ex: engine.log(f"nikto error: {ex}")
