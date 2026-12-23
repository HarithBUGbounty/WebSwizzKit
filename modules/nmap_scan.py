import os, shutil, subprocess, tempfile, xml.etree.ElementTree as ET
from core import cleanup as Cleanup
from core.colors import Colors

_PSEV = {21:"medium",22:"low",23:"high",25:"low",53:"low",139:"medium",445:"high",1433:"high",3306:"high",3389:"medium",5900:"high",5985:"medium",5986:"medium",6379:"high",80:"info",443:"info",8080:"info"}

def run(engine, target):
    nmap = engine.cfg.resolve_tool("nmap") or shutil.which("nmap")
    if not nmap: Colors.warn("nmap not found"); return []
    out_dir = tempfile.mkdtemp(prefix="swk_nmap_"); out_xml = os.path.join(out_dir, "s.xml")
    args = [nmap, "-sS", "-sV", "-sC", "-p-", "-T4", "-oX", out_xml, target]
    try:
        proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="ignore")
        Cleanup.register(proc); proc.wait(timeout=int(engine.cfg.get("nmap.timeout", 600)))
    except Exception as ex:
        Colors.err(f"nmap failed: {ex}"); return []
    services = []
    try:
        root = ET.parse(out_xml).getroot()
        for h in root.findall("host"):
            ip = (h.find("address").get("addr") if h.find("address") is not None else target)
            for pe in h.findall("ports/port"):
                st = pe.find("state")
                if st is None or st.get("state") != "open": continue
                port = int(pe.get("portid", 0)); proto = pe.get("protocol", "tcp")
                sv = pe.find("service") or {}
                name = sv.get("name", "") if hasattr(sv, "get") else ""
                prod = sv.get("product", "") if hasattr(sv, "get") else ""
                ver = sv.get("version", "") if hasattr(sv, "get") else ""
                scripts = {sc.get("id",""): sc.get("output","") for sc in pe.findall("script")}
                services.append({"port": port, "protocol": proto, "service": name or "unknown", "product": prod, "version": ver, "extrainfo": "", "cpe": [], "scripts": scripts, "host": ip})
                engine.find(title=f"Open port: {port}/{proto} {name}", severity=_PSEV.get(port, "info"), module="nmap", target=target, description=f"{name} {prod} {ver}".strip(), evidence=f"port={port} script_vuln={any('VULNERABLE' in v.upper() for v in scripts.values())}", source="nmap")
    except Exception as ex:
        Colors.err(f"nmap xml parse: {ex}")
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)
    if engine.loot: engine.loot.add_sensitive("open_ports", [f"{s['port']}/{s['protocol']} {s['service']}" for s in services])
    engine.extra_blocks["nmap"] = {"target": target, "open_ports": len(services), "ports": [f"{s['port']}/{s['protocol']} {s['service']}" for s in services]}
    return services
