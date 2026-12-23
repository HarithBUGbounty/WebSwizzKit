from core.colors import Colors

def run(engine, target, candidates):
    msf = None
    try:
        from modules import msf_rpc
        msf = msf_rpc.MSFRPC(engine.cfg)
        if not msf.connect(): msf = None
    except Exception: pass
    for c in candidates or []:
        mods = (c.get("auxiliary") or [])[:4]
        if not mods: continue
        engine.log(f"aux {c.get('service')}/{c.get('port')} — {len(mods)} module(s)")
        for m in mods:
            if not msf: break
            try:
                opts = {"RHOSTS": target, "RPORT": str(c.get("port",0)), "THREADS": "8"}
                if "login" in m:
                    opts["USER_FILE"] = engine.cfg.get("wordlists.users","wordlists/users.txt")
                    opts["PASS_FILE"] = engine.cfg.get("wordlists.passwords","wordlists/passwords.txt")
                msf.run_module("auxiliary", m, opts, timeout=60)
            except Exception as ex:
                engine.log(f"aux {m} error: {ex}")
