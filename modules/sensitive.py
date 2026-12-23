from core.colors import Colors

def build(engine):
    sens = engine.loot.get_sensitive() if engine.loot else {}
    out = {}
    if engine.target: out["target"] = engine.target
    for k in ("ips","subdomains","emails","open_ports","exposed_files","exposed_panels","open_dirs","leaked_secrets","shares_smb","users_smb","sessions","social_accounts"):
        v = sens.get(k)
        if v: out[k] = v
    if sens.get("whois"): out["whois"] = sens["whois"]
    if sens.get("dns_records"): out["dns"] = sens["dns_records"]
    if sens.get("header_leaks"): out["header_leaks"] = sens["header_leaks"]
    if sens.get("tls"): out["tls"] = sens["tls"]
    if sens.get("phone_info"): out["phone"] = sens["phone_info"]
    files = engine.loot.get_files() if engine.loot else []
    paths = list(dict.fromkeys([f.get("path") for f in files if f.get("path")] + list(sens.get("exposed_files") or [])))
    if paths: out["exposed_files"] = paths
    tech = engine.loot.get_technology() if engine.loot else {}
    if tech: out["tech"] = tech
    return out

def show(engine):
    data = build(engine)
    if not data:
        Colors.info("no sensitive information recorded"); return
    print()
    Colors.header("===== SENSITIVE INFORMATION =====")
    for k, v in data.items():
        if isinstance(v, list):
            print(f"  {Colors.CYAN}{k}{Colors.RESET}: " + ", ".join(str(x) for x in v[:15]) + (f" (+{len(v)-15} more)" if len(v)>15 else ""))
        elif isinstance(v, dict):
            print(f"  {Colors.CYAN}{k}{Colors.RESET}: " + ", ".join(f"{a}={b}" for a,b in v.items()))
        else:
            print(f"  {Colors.CYAN}{k}{Colors.RESET}: {v}")
    Colors.header("=================================")
    print()
