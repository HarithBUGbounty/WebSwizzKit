import concurrent.futures, json, re, socket, ssl, urllib.parse, urllib.request
from urllib.parse import urlparse
from modules import cf_detect

_SUBS = ["direct","origin","www","mail","ftp","cpanel","webmail","dev","staging","api","admin","portal","vpn","test","old","new","internal","backend","app"]
def _resolve(host):
    try: return sorted({i[4][0] for i in socket.getaddrinfo(host, None)})
    except Exception: return []
def _resolve_many(hosts):
    out = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        fm = {ex.submit(_resolve, h): h for h in hosts}
        for f in concurrent.futures.as_completed(fm):
            out[fm[f]] = f.result() or []
    return out
def _crt(domain):
    try:
        u = f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json"
        with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent":"WebSwizzKit/1.0"}), timeout=15) as r:
            data = json.loads(r.read().decode("utf-8","ignore"))
        subs = set()
        for e in data:
            for raw in ((e.get("name_value") or "") + "\n" + (e.get("common_name") or "")).split("\n"):
                n = raw.strip().lower().lstrip("*.")
                if n and n != domain.lower() and n.endswith("."+domain.lower()): subs.add(n)
        return sorted(subs)
    except Exception: return []
def discover(engine, target, ctx=None):
    ctx = ctx if ctx is not None else {}
    domain = urlparse(target if "://" in target else "https://"+target).hostname or target
    ranges = cf_detect.fetch_cf_ranges()
    origins = set(ctx.get("origin_ips") or []); grays = set(ctx.get("gray_cloud_subs") or [])
    subs = _crt(domain)
    cand = list(dict.fromkeys(subs[:40] + [f"{s}.{domain}" for s in _SUBS]))[:60]
    res = _resolve_many(cand)
    for h, ips in res.items():
        for ip in ips:
            if not cf_detect.is_in_any(ip, ranges) and h != domain:
                grays.add(h); origins.add(ip)
    try:
        mx = []
        u = f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(domain)}&type=MX"
        with urllib.request.urlopen(urllib.request.Request(u, headers={"Accept":"application/dns-json","User-Agent":"WebSwizzKit/1.0"}), timeout=8) as r:
            mx = [a.get("data","").split()[-1].rstrip(".").lower() for a in (json.loads(r.read().decode("utf-8","ignore")).get("Answer") or [])]
        for h, ips in _resolve_many(mx[:6]).items():
            for ip in ips:
                if not cf_detect.is_in_any(ip, ranges): origins.add(ip)
    except Exception: pass
    ctx["origin_ips"] = sorted(origins); ctx["gray_cloud_subs"] = sorted(grays); ctx["crt_subdomains"] = subs[:100]
    if origins: engine.find(title=f"Origin IPs: {', '.join(sorted(origins)[:3])}", severity="high", module="cf_origin", target=target, description=f"{len(origins)} origin candidate(s)", evidence=str(sorted(origins)[:10]), remediation="Restrict origin firewall to CF IPs; enable Authenticated Origin Pulls.")
    if grays: engine.find(title=f"Gray-cloud subdomains ({len(grays)})", severity="high", module="cf_origin", target=target, description="DNS-only subdomains bypass CF", evidence=", ".join(sorted(grays)[:8]), remediation="Proxy all subdomains via CF orange-cloud.")
    return ctx
def run(engine, target, ctx=None):
    return discover(engine, target, ctx)
