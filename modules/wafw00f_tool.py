import json, os, re, shutil, subprocess, tempfile
from core.colors import Colors

def run(engine, url):
    wf = engine.cfg.resolve_tool("wafw00f") or shutil.which("wafw00f")
    if not wf: return
    tmp = tempfile.mktemp(suffix=".json")
    try:
        proc = subprocess.run([wf, url, "-o", tmp, "-f", "json"], capture_output=True, text=True, timeout=90)
        detected, fw = False, ""
        if os.path.exists(tmp):
            data = json.load(open(tmp, encoding="utf-8", errors="ignore"))
            e = (data[0] if isinstance(data, list) and data else data) if data else {}
            detected = bool(e.get("detected")); fw = e.get("firewall", "")
            os.remove(tmp)
        if not detected:
            m = re.search(r"is behind\s+([^\n]+)", proc.stdout or "", re.I)
            if m: detected, fw = True, m.group(1).strip()
        if detected:
            name = fw.split("(")[0].strip() or "unknown"
            if engine.loot: engine.loot.set_technology({"cdn_waf": name})
            engine.find(title=f"WAF detected: {name}", severity="info", module="wafw00f", target=url, description=f"WAF: {fw}", source="wafw00f")
        else:
            engine.find(title="No WAF detected", severity="info", module="wafw00f", target=url, description="No WAF in front of target", source="wafw00f")
    except Exception as ex: engine.log(f"wafw00f error: {ex}")
