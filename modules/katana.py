import os, shutil, subprocess, tempfile, json
from core.colors import Colors

def run(engine, url):
    k = engine.cfg.resolve_tool("katana") or shutil.which("katana")
    if not k: return
    tmp = tempfile.mktemp(suffix=".jsonl")
    try:
        subprocess.run([k, "-u", url, "-json", "-o", tmp, "-d", "2", "-silent"], capture_output=True, timeout=180)
        urls, params = set(), set()
        if os.path.exists(tmp):
            for line in open(tmp, encoding="utf-8", errors="ignore"):
                try:
                    o = json.loads(line); u = o.get("url") or o.get("endpoint") or ""
                    if u: urls.add(u)
                    if "?" in u:
                        for p in u.split("?")[1].split("&"):
                            if "=" in p: params.add(p.split("=")[0])
                except Exception: continue
            os.remove(tmp)
        engine.metadata["crawled_urls"] = list(urls)[:300]
        engine.metadata["discovered_params"] = sorted(params)[:100]
        engine.log(f"katana: {len(urls)} url(s) {len(params)} param(s)")
    except Exception as ex: engine.log(f"katana error: {ex}")
