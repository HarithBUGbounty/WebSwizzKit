from core import cleanup
from core.colors import Colors
from modules import cf_detect, cf_origin, cf_bypass

def _ask(p, d=""):
    try: v = input(Colors.prompt(f"{p} [{d}]> " if d != "" else f"{p}> ")).strip()
    except (KeyboardInterrupt, EOFError): print(); return ""
    return v or str(d)

def run(engine, target):
    if not cleanup.is_root(): Colors.warn("option 9 requires root"); return
    engine.log(f"CF bypass flow: {target}")
    ctx = cf_detect.detect(engine, target)
    if ctx.get("behind_cf"):
        ctx = cf_origin.discover(engine, target, ctx)
    th = int(_ask("threads", 200) or 200)
    ctx["threads"] = th
    ctx["alt_ports"] = engine.cfg.get("cf_bypass.alt_ports", [8443,2053,2083,8087,2096,8080,8880])
    cf_bypass.run(engine, target, ctx)
