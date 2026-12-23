import socket
from core.colors import Colors

_PORTS = [(5985, False), (5986, True), (47001, True)]
_BODY = '<?xml version="1.0"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><wsmid:Identify xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd"/></s:Body></s:Envelope>'

def scan(engine, target):
    out = []
    for port, tls in _PORTS:
        try:
            with socket.create_connection((target, port), timeout=3): pass
        except Exception: continue
        st = 0; auth = False
        try:
            import requests
            r = requests.post(f"{'https' if tls else 'http'}://{target}:{port}/wsman", data=_BODY, headers={"Content-Type":"application/soap+xml;charset=UTF-8","User-Agent":"Microsoft WinRM Client"}, timeout=5, verify=False)
            st = r.status_code; auth = st in (401, 403)
        except Exception: pass
        out.append({"port": port, "tls": tls, "status": st, "auth_required": auth})
        engine.log(f"winrm_scan: {port}/tcp open status={st} auth_required={auth}")
    return {"ports": out, "target": target, "open_count": len(out)}

def run(engine, target):
    return scan(engine, target)
