import ftplib, shutil, socket, subprocess
from core.colors import Colors

def banner_grab(engine, target, port, timeout=3):
    try:
        with socket.create_connection((target, int(port)), timeout=timeout) as s:
            s.settimeout(timeout)
            try: data = s.recv(1024)
            except socket.timeout: data = b""
            txt = data.decode("utf-8", "ignore").strip()
            if txt: engine.log(f"banner {target}:{port} = {txt[:80]!r}")
            return txt
    except Exception: return None

def ssh_login(engine, target, user, password, port=22):
    try:
        import paramiko  # type: ignore
        c = paramiko.SSHClient(); c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        c.connect(target, port=port, username=user, password=password, timeout=10, allow_agent=False, look_for_keys=False)
        engine.find(title=f"Valid ssh creds: {user}@{target}", severity="critical", module="net_tools", target=target, description=f"ssh auth ok port {port}", evidence=f"{user}:{password}", remediation="Rotate credential; disable password auth.")
        if engine.loot: engine.loot.add_cred({"user": user, "secret": password, "kind": "password", "source": "net_tools:ssh", "service": "ssh", "port": port, "target": target})
        return c
    except Exception: return None

def ftp_login(engine, target, user, password, port=21):
    try:
        ftp = ftplib.FTP(); ftp.connect(target, port, timeout=10); ftp.login(user, password)
        engine.find(title=f"Valid ftp creds: {user}@{target}", severity="critical", module="net_tools", target=target, description="ftp auth ok", evidence=f"{user}:{password}", remediation="Rotate credential; restrict ftp.")
        if engine.loot: engine.loot.add_cred({"user": user, "secret": password, "kind": "password", "source": "net_tools:ftp", "service": "ftp", "port": port, "target": target})
        return ftp
    except Exception: return None
