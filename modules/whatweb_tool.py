import json, os, shutil, subprocess, tempfile
from core.colors import Colors

def run(engine, url):
    ww = engine.cfg.resolve_tool("whatweb") or shutil.which("whatweb")
    if not ww: return
    tmp = tempfile.mktemp(suffix=".json")
    try:
        subprocess.run([ww, "-a3", f"--log-json={tmp}", "--color=never", "--no-errors", url], capture_output=True, timeout=120)
        if os.path.exists(tmp):
            data = json.load(open(tmp, encoding="utf-8", errors="ignore"))
            entries = data if isinstance(data, list) else [data]
            tech = {}
            for e in entries:
                for pname, pd in (e.get("plugins") or {}).items():
                    ver = (pd.get("version") or [""])[0] if isinstance(pd, dict) else ""
                    label = f"{pname} {ver}".strip()
                    pl = pname.lower()
                    if pl in ("nginx","apache","iis","lighttpd","tomcat"): tech["web_server"] = label
                    elif pl in ("wordpress","drupal","joomla"): tech["cms"] = label
                    elif pl in ("php","asp.net","python","ruby","java"): tech["language"] = label
                    elif pl in ("jquery","bootstrap","react","vue"): tech.setdefault("js",[]).append(label)
                    elif pl in ("cloudflare","akamai","cloudfront","fastly"): tech["cdn_waf"] = label
            if tech and engine.loot: engine.loot.set_technology(tech)
            if tech: engine.find(title=f"Technology fingerprinted: {len(tech)} item(s)", severity="info", module="whatweb", target=url, description=str(tech)[:250], source="whatweb")
            os.remove(tmp)
    except Exception as ex: engine.log(f"whatweb error: {ex}")
