from core.colors import Colors

def build(engine):
    raw = engine.loot.get_technology() if engine.loot else {}
    meta = engine.metadata or {}
    out = dict(raw or {})
    if not out.get("web_server") and meta.get("server"): out["web_server"] = meta["server"]
    h = {k.lower():v for k,v in (meta.get("headers") or {}).items()}
    if "cf-ray" in h and "cdn_waf" not in out: out["cdn_waf"] = "Cloudflare"
    if not out.get("language") and h.get("x-powered-by"): out["language"] = h["x-powered-by"]
    return out

def show(engine):
    data = build(engine)
    if not data: Colors.info("no technology recorded"); return
    print()
    Colors.header("===== TECHNOLOGY STACK =====")
    for k, v in data.items():
        print(f"  {Colors.CYAN}{k:<16}{Colors.RESET}: {', '.join(v) if isinstance(v,list) else v}")
    Colors.header("============================")
    print()
