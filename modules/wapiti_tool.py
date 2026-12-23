import json, os, shutil, subprocess, tempfile
from core.colors import Colors

def _cls(cat, level):
    c = (cat or "").lower()
    if any(x in c for x in ("sql","command","rce","code","xxe","upload","rfi")): return "critical"
    if any(x in c for x in ("xss","ssrf","lfi","traversal")): return "high"
    if any(x in c for x in ("csrf","redirect","ldap","xpath","backup")): return "medium"
    if any(x in c for x in ("info","cookie","header")): return "low"
    return "high" if int(level or 0) >= 3 else ("medium" if int(level or 0) == 2 else "low")

def run(engine, url):
    wp = engine.cfg.resolve_tool("wapiti") or shutil.which("wapiti")
    if not wp: return
    tmp = tempfile.mktemp(suffix=".json")
    try:
        subprocess.run([wp, "-u", url, "-f", "json", "-o", tmp, "--flush-session", "-l", str(engine.cfg.get("web.wapiti_level", 1)), "-m", "all", "--verify-ssl", "0", "-q"], capture_output=True, timeout=300)
        if os.path.exists(tmp):
            data = json.load(open(tmp, encoding="utf-8", errors="ignore"))
            for cat, entries in (data.get("vulnerabilities") or {}).items():
                for e in entries or []:
                    sev = _cls(cat, e.get("level", 0))
                    engine.find(title=f"Wapiti: {cat} ({e.get('parameter','')})", severity=sev, module="wapiti", target=(url.split("://")[0] + "://" + url.split("/")[2] + e.get("path","")) if e.get("path") else url, description=f"{cat} on {e.get('method','GET')} {e.get('path','')} param {e.get('parameter','')}", evidence=str(e.get("info",""))[:200], remediation="Validate input; encode output; parameterize queries.")
            os.remove(tmp)
    except Exception as ex: engine.log(f"wapiti error: {ex}")
