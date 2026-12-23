import subprocess
from core.colors import Colors

def attach(engine, sessions):
    if not sessions: return
    if isinstance(sessions, dict): sessions = [sessions]
    try:
        from modules import msf_rpc
        msf = msf_rpc.MSFRPC(engine.cfg)
        if not msf.connect():
            for s in sessions: Colors.info(f"session {s.get('session_id')} live — use msfconsole sessions -i {s.get('session_id')}")
            return
    except Exception:
        for s in sessions: Colors.info(f"session {s.get('session_id')} live — use msfconsole")
        return
    for s in sessions:
        sid = s.get("session_id")
        print(f"\n--- session {sid} | {s.get('type')} | {s.get('target')} | user {s.get('user') or '?'} ---")
        while True:
            try: cmd = input(Colors.prompt(f"msf{sid} > ")).strip()
            except (KeyboardInterrupt, EOFError): print(); break
            if not cmd: continue
            if cmd in ("background","exit"): break
            if cmd.startswith("!"):
                try: subprocess.run(cmd[1:], shell=True)
                except Exception as ex: Colors.err(str(ex))
                continue
            out = msf.run_session_command(sid, cmd, timeout=int(engine.cfg.get("shell.timeout", 30)) * 4)
            print(out.rstrip() if out else "(no output)")
