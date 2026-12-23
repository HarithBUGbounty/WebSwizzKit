def run_chain(engine, url):
    stages = []
    for name, mod in (("recon_ng","recon_ng"),("subfinder","subfinder"),("whatweb","whatweb_tool"),("wafw00f","wafw00f_tool"),("katana","katana"),("ffuf","ffuf_tool"),("wfuzz","wfuzz_tool"),("nuclei","nuclei_tool"),("nikto","nikto_tool"),("wapiti","wapiti_tool"),("sqlninja","sqlninja_tool"),("commix","commix_tool"),("msf_web_exploit","msf_web_exploit")):
        try:
            m = __import__(f"modules.{mod}", fromlist=["run"])
            run_fn = getattr(m, "run", None)
            if not callable(run_fn):
                stages.append(f"{name}: empty"); continue
            if name != "msf_web_exploit" and name not in ("recon_ng","subfinder") and not engine.cfg.resolve_tool(name):
                engine.mark_tool(name, False); stages.append(f"{name}: missing"); continue
            run_fn(engine, url); stages.append(f"{name}: ok")
        except Exception as ex:
            stages.append(f"{name}: err {ex}")
    engine.extra_blocks["web_tools_chain"] = stages
    return stages
