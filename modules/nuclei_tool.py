import json, os, shutil, subprocess, tempfile
from core.colors import Colors

def run(engine, url):
    nu = engine.cfg.resolve_tool("nuclei") or shutil.which("nuclei")
    if not nu: return
    tmp = tempfile.mktemp(suffix=".jsonl")
    try:
        subprocess.run([nu, "-u", url, "-jsonl", "-o", tmp, "-silent", "-no-color"], capture_output=True, timeout=300)
        if os.path.exists(tmp):
            for line in open(tmp, encoding="utf-8", errors="ignore"):
                try: o = json.loads(line)
                except Exception: continue
                info = o.get("info") or {}
                tid = o.get("template-id", "")
                sev = (info.get("severity") or "info").lower()
                if sev not in ("critical","high","medium","low","info"): sev = "info"
                engine.find(title=f"Nuclei: {info.get('name', tid)[:70]}", severity=sev, module="nuclei", target=o.get("matched-at") or url, description=f"template={tid} — {str(info.get('description',''))[:200]}", evidence=f"matcher={o.get('matcher-name','')}", remediation="Apply vendor patch; review template finding.")
            os.remove(tmp)
    except Exception as ex: engine.log(f"nuclei error: {ex}")
