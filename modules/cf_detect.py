import os, random, socket, threading, time
from core import cleanup
from core.colors import Colors

_SIZES = [1, 8, 32, 64, 128, 256, 512, 1024, 1400]
_AMP = {53:"DNS",123:"NTP",161:"SNMP",1900:"SSDP",11211:"memcached",389:"LDAP"}

class DOSUDP:
    def __init__(self, engine, target, threads=200, port=80, spoof=False, spoof_prefix=None):
        self.e, self.target, self.threads, self.dst_port, self.sp

@'
import ipaddress, socket, urllib.request, urllib.error
from urllib.parse import urlparse

_V4 = ["173.245.48.0/20","103.21.244.0/22","103.22.200.0/22","103.31.4.0/22","141.101.64.0/18","108.162.192.0/18","190.93.240.0/20","188.114.96.0/20","197.234.240.0/22","198.41.128.0/17","162.158.0.0/15","104.16.0.0/13","104.24.0.0/14","172.64.0.0/13","131.0.72.0/22"]
_V6 = ["2400:cb00::/32","2606:4700::/32","2803:f800::/32","2405:b500::/32","2405:8100::/32","2a06:98c0::/29","2c0f:f248::/32"]
_HDRS = ("cf-ray","cf-cache-status","cf-mitigated","cf-apo-via")

def fetch_cf_ranges(timeout=5):
    ranges = []
    for url, fallback in (("https://www.cloudflare.com/ips-v4", _V4), ("https://www.cloudflare.com/ips-v6", _V6)):
        try:
            req = urllib.request.Request(url, headers={"User-Agent":"WebSwizzKit/1.0"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                ranges.extend(x.strip() for x in r.read().decode("utf-8","ignore").splitlines() if x.strip())
        except Exception:
            ranges.extend(fallback)
    return ranges

def is_in_any(ip, cidrs):
    try: addr = ipaddress.ip_address(ip)
    except ValueError: return False
    for c in cidrs:
        try:
            if addr in ipaddress.ip_network(c, strict=False): return True
        except Exception: continue
    return False

def detect(engine, target):
    url = target if "://" in target else "https://" + target
    p = urlparse(url); host = p.hostname or target
    dns_ips = []
    try: dns_ips = sorted({i[4][0] for i in socket.getaddrinfo(host, None)})
    except Exception: pass
    ranges = fetch_cf_ranges()
    cf_ips = [x for x in dns_ips if is_in_any(x, ranges)]
    headers = {}
    try:
        req = urllib.request.Request(url, headers={"User-Agent": engine.cfg.user_agent})
        with urllib.request.urlopen(req, timeout=engine.cfg.timeout) as r:
            headers = {k.lower():v for k,v in r.headers.items()}
    except urllib.error.HTTPError as e:
        if e.headers: headers = {k.lower():v for k,v in e.headers.items()}
    except Exception: pass
    hits = [h for h in _HDRS if h in headers]
    behind = bool(hits or cf_ips or "cloudflare" in (headers.get("server","") or "").lower())
    ctx = {"behind_cf": behind, "cf_ips": cf_ips, "origin_ips": [], "gray_cloud_subs": [], "dns_ips": dns_ips, "other_cdn": ""}
    engine.find(title=f"{'Cloudflare detected' if behind else 'No Cloudflare'}: {host}", severity="info", module="cf_detect", target=target, description=f"signals={hits} cf_ips={cf_ips}")
    return ctx

def run(engine, target):
    return detect(engine, target)
