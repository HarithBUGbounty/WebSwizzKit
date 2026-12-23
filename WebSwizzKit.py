#!/usr/bin/env python3
# language: Python 3.11, file: webswizzkit/WebSwizzKit.py
"""
WebSwizzKit — autonomous web hacking toolkit.

Entry point: menu router, root gate, lifecycle wiring, format prompt.
All heavy logic lives in modules/, core/, report/.
"""
import argparse
import os
import sys
import time
import traceback

_ROOT = os.path.dirname(os.path.abspath(__file__))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from core.colors import Colors
from core.config import Config
from core.engine import Engine
from core.logger import Audit
from core import cleanup as Cleanup


BANNER = r"""
 __        __   _    ____           _  ___ _   
 \ \      / /__| |__/ ___|_     __(_)_____| |_ 
  \ \ /\ / / _ \ '_ \___ \ \ /\ / /| |_  / / __|
   \ V  V /  __/ | | ___) \ V  V / | |/ /| | |_ 
    \_/\_/ \___|_| |_|____/ \_/\_/  |_/___|_|\__|
  swiss army knife for web hacking & exploitation
"""

MENU = """
[1]  Web Hacking (Autonomous + Report)
[2]  Exploiting (RCE + Metasploit)
[3]  DoS (Level 2 + No CF bypass)
[4]  Mr Holmes (OSINT)
[5]  Patator (Creds Brute-Force)
[6]  Mimikatz (Windows Creds-dump)
[7]  Hashcat (Offline Hash Crack)
[8]  Keylogger (Keystroke)
[9]  DoS (Cloudflare Bypass)
[10] Evil-WinRM (Windows Remote Shell + Initial Access)
[11] Wordlist (Generate Wordlist)
[12] Guide (Usage Guide)
[0]  Exit
"""


# ---------------------------------------------------------------- helpers

def ask(prompt_text: str) -> str:
    """Read one line. Ctrl+C at a prompt returns empty string."""
    try:
        return input(Colors.prompt(prompt_text)).strip()
    except (KeyboardInterrupt, EOFError):
        print()
        return ""


def ask_format_and_write(engine: Engine, target: str) -> None:
    fmt = ask("report format (json/txt/html/all)> ") or "all"
    formats = [f.strip() for f in fmt.split(",") if f.strip()]
    if not formats:
        formats = ["all"]
    engine.write_reports(target, formats)


def _need_root(opt: str) -> bool:
    return Cleanup.require_root(opt)


def _log_error(opt: str, ex: Exception) -> None:
    Colors.err(f"option {opt} error: {ex}")
    Audit.log("error", module=f"option_{opt}",
              detail=traceback.format_exc()[-2000:])


# ---------------------------------------------------------------- option 1

def run_option_1(cfg: Config) -> None:
    target = ask("target url (full, e.g. https://example.com/page?id=1)> ")
    if not target:
        Colors.warn("no url given")
        return

    try:
        from modules.recon import Recon
        from modules.bounty import BountyHunter
    except ImportError as ex:
        Colors.warn(f"option 1 not yet built: {ex}")
        return

    engine = Engine(cfg)
    engine.set_target(target)

    try:
        Recon(engine, target).run()
        BountyHunter(engine, target).run_autonomous()
    except KeyboardInterrupt:
        Colors.info("interrupted — partial results kept")
    except Exception as ex:
        _log_error("1", ex)

    engine.check_menu()


# ---------------------------------------------------------------- option 2

def run_option_2(cfg: Config) -> None:
    if not _need_root("2"):
        return

    target = ask("target ip/host> ")
    if not target:
        Colors.warn("no target given")
        return

    try:
        from modules import (
            nmap_scan, service_map, auxiliary_engine, exploit_engine,
            tool_dispatch, shell_handler,
        )
    except ImportError as ex:
        Colors.warn(f"option 2 not yet built: {ex}")
        return

    engine = Engine(cfg)
    engine.set_target(target)

    try:
        services = nmap_scan.run(engine, target)
        candidates = service_map.map(services, engine=engine)
        auxiliary_engine.run(engine, target, candidates)
        sessions = exploit_engine.run(engine, target, candidates)
        # fallback router — services MSF didn't cover
        tool_dispatch.run(engine, target, candidates, sessions=sessions)
        if sessions:
            shell_handler.attach(engine, sessions)
    except KeyboardInterrupt:
        Colors.info("interrupted — partial results kept")
    except Exception as ex:
        _log_error("2", ex)

    ask_format_and_write(engine, target)


# ---------------------------------------------------------------- option 3

def run_option_3(cfg: Config) -> None:
    target = ask("target url or ip> ")
    if not target:
        Colors.warn("no target given")
        return

    try:
        from modules import dos
    except ImportError as ex:
        Colors.warn(f"option 3 not yet built: {ex}")
        return

    engine = Engine(cfg)
    engine.set_target(target)

    try:
        dos.run(engine, target)
    except KeyboardInterrupt:
        Colors.info("interrupted")
    except Exception as ex:
        _log_error("3", ex)

    ask_format_and_write(engine, target)


# ---------------------------------------------------------------- option 4

def run_option_4(cfg: Config) -> None:
    target = ask("target (domain | username | phone | email)> ")
    if not target:
        Colors.warn("no target given")
        return
    use_proxy = ask("proxy? [y/N]> ").lower() in ("y", "yes")

    try:
        from modules import mr_holmes
    except ImportError as ex:
        Colors.warn(f"option 4 not yet built: {ex}")
        return

    engine = Engine(cfg)
    engine.set_target(target)

    try:
        mr_holmes.run(engine, target, use_proxy=use_proxy)
    except KeyboardInterrupt:
        Colors.info("interrupted")
    except Exception as ex:
        _log_error("4", ex)

    ask_format_and_write(engine, target)


# ---------------------------------------------------------------- option 5

def run_option_5(cfg: Config) -> None:
    target = ask("target (ip or host)> ")
    if not target:
        Colors.warn("no target given")
        return
    service = ask("service (ssh/ftp/http-basic/http-form/smb/telnet/"
                  "mysql/mssql/ldap/pop3/imap/rdp/vnc)> ")
    if not service:
        Colors.warn("no service given")
        return

    try:
        from modules import patator
    except ImportError as ex:
        Colors.warn(f"option 5 not yet built: {ex}")
        return

    engine = Engine(cfg)
    engine.set_target(target)

    try:
        patator.run(engine, target, service)
    except KeyboardInterrupt:
        Colors.info("interrupted")
    except Exception as ex:
        _log_error("5", ex)

    ask_format_and_write(engine, target)


# ---------------------------------------------------------------- option 6

def run_option_6(cfg: Config) -> None:
    if not _need_root("6"):
        return

    mode_raw = ask("mode (1=session from option 2, 2=remote smb, 3=local)> ")
    if mode_raw not in ("1", "2", "3"):
        Colors.warn("bad mode")
        return
    mode = int(mode_raw)

    session_id = None
    target = None
    auth = None

    if mode == 1:
        sid = ask("session id> ")
        if not sid.isdigit():
            Colors.warn("session id must be a number")
            return
        session_id = int(sid)
        target = f"session:{session_id}"
    elif mode == 2:
        target = ask("target (ip or host)> ")
        if not target:
            Colors.warn("no target given")
            return
        user = ask("auth user> ")
        pwd = ask("auth pass> ")
        domain = ask("domain [.]> ") or "."
        auth = (user, pwd, domain)
    else:
        target = "localhost"

    try:
        from modules import mimikatz
    except ImportError as ex:
        Colors.warn(f"option 6 not yet built: {ex}")
        return

    engine = Engine(cfg)
    engine.set_target(target)

    try:
        mimikatz.run(engine, mode, target, session_id=session_id, auth=auth)
    except KeyboardInterrupt:
        Colors.info("interrupted")
    except Exception as ex:
        _log_error("6", ex)

    ask_format_and_write(engine, target)


# ---------------------------------------------------------------- option 7

def run_option_7(cfg: Config) -> None:
    src = ask("hash source (1=pull from loot.creds, 2=file path)> ")
    if src not in ("1", "2"):
        Colors.warn("bad source")
        return

    try:
        from modules import hashcat
    except ImportError as ex:
        Colors.warn(f"option 7 not yet built: {ex}")
        return

    if src == "1":
        target = ask("target (for loot lookup)> ")
        if not target:
            Colors.warn("no target given")
            return
        source_spec = {"kind": "loot", "target": target}
    else:
        path = ask("hash file path> ")
        if not path:
            Colors.warn("no path given")
            return
        source_spec = {"kind": "file", "path": path}
        target = path

    engine = Engine(cfg)
    engine.set_target(target)

    try:
        hashcat.run(engine, source_spec)
    except KeyboardInterrupt:
        Colors.info("interrupted")
    except Exception as ex:
        _log_error("7", ex)

    ask_format_and_write(engine, target)


# ---------------------------------------------------------------- option 8

def run_option_8(cfg: Config) -> None:
    if not _need_root("8"):
        return

    mode = ask("mode (1=build only, 2=build+listen, 3=view results)> ")
    if mode not in ("1", "2", "3"):
        Colors.warn("bad mode")
        return
    target = ask("target (ip or host)> ")
    if not target:
        Colors.warn("no target given")
        return

    try:
        from modules import keylogger
    except ImportError as ex:
        Colors.warn(f"option 8 not yet built: {ex}")
        return

    engine = Engine(cfg)
    engine.set_target(target)

    try:
        keylogger.run(engine, int(mode), target)
    except KeyboardInterrupt:
        Colors.info("interrupted")
    except Exception as ex:
        _log_error("8", ex)

    ask_format_and_write(engine, target)


# ---------------------------------------------------------------- option 9

def run_option_9(cfg: Config) -> None:
    if not _need_root("9"):
        return

    target = ask("target (url or ip)> ")
    if not target:
        Colors.warn("no target given")
        return

    try:
        from modules import dos_cfbypass
    except ImportError as ex:
        Colors.warn(f"option 9 not yet built: {ex}")
        return

    engine = Engine(cfg)
    engine.set_target(target)

    try:
        dos_cfbypass.run(engine, target)
    except KeyboardInterrupt:
        Colors.info("interrupted")
    except Exception as ex:
        _log_error("9", ex)

    ask_format_and_write(engine, target)


# ---------------------------------------------------------------- option 10

def run_option_10(cfg: Config) -> None:
    target = ask("target ip> ")
    if not target:
        Colors.warn("no target given")
        return

    try:
        from modules import evilwinrm
    except ImportError as ex:
        Colors.warn(f"option 10 not yet built: {ex}")
        return

    engine = Engine(cfg)
    engine.set_target(target)

    try:
        evilwinrm.run(engine, target)
    except KeyboardInterrupt:
        Colors.info("interrupted")
    except Exception as ex:
        _log_error("10", ex)

    ask_format_and_write(engine, target)


# ---------------------------------------------------------------- option 11

def run_option_11(cfg: Config) -> None:
    """Wordlist (Generate Wordlist)."""
    try:
        from modules import wordlist_gen
    except ImportError as ex:
        Colors.warn(f"option 11 not yet built: {ex}")
        return

    engine = Engine(cfg)
    try:
        wordlist_gen.run(engine, cfg)
    except KeyboardInterrupt:
        Colors.info("interrupted")
    except Exception as ex:
        _log_error("11", ex)


# ---------------------------------------------------------------- option 12

def run_option_12(cfg: Config) -> None:
    """TIPS (Usage Guide) — no target, no root, no scanning."""
    try:
        from modules import tips
    except ImportError as ex:
        Colors.warn(f"option 12 not yet built: {ex}")
        return

    try:
        tips.show()
    except KeyboardInterrupt:
        Colors.info("interrupted")
    except Exception as ex:
        _log_error("12", ex)


# ---------------------------------------------------------------- dispatcher

DISPATCH = {
    "1":  run_option_1,
    "2":  run_option_2,
    "3":  run_option_3,
    "4":  run_option_4,
    "5":  run_option_5,
    "6":  run_option_6,
    "7":  run_option_7,
    "8":  run_option_8,
    "9":  run_option_9,
    "10": run_option_10,
    "11": run_option_11,
    "12": run_option_12,
}


# ---------------------------------------------------------------- post-option

def _post_option() -> None:
    """Print cleanup status, then reap children + reset terminal."""
    n = 0
    try:
        n = len(Cleanup._SUBPROCESSES)
    except Exception:
        pass
    label = "listener" if n == 1 else "listeners"
    try:
        Colors.dim(f"cleaning up — {n} {label} stopped")
        time.sleep(0.25)
        Colors.dim("terminal reset → main menu")
        time.sleep(0.25)
    except Exception:
        pass
    Cleanup.exit_option()


# ---------------------------------------------------------------- main

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="WebSwizzKit",
        description="autonomous web hacking toolkit",
    )
    p.add_argument("--config", default="config.json",
                   help="config file path (default: config.json)")
    return p


def main(argv=None) -> int:
    args = _build_parser().parse_args(argv)

    Colors.enable()
    os.chdir(_ROOT)

    if not Cleanup.startup():
        return 1

    cfg = Config.load(args.config)

    try:
        Cleanup.reset_terminal()
        while True:
            Colors.banner(BANNER)
            print(MENU)
            try:
                choice = input(Colors.prompt("select> ")).strip()
            except (KeyboardInterrupt, EOFError):
                print()
                break

            if choice == "0":
                break

            handler = DISPATCH.get(choice)
            if not handler:
                Colors.warn(f"bad choice: {choice!r}")
                time.sleep(0.4)
                Cleanup.reset_terminal()
                continue

            try:
                handler(cfg)
            except KeyboardInterrupt:
                Colors.info("interrupted — back to menu")
            except Exception as ex:
                Colors.err(f"unexpected error: {ex}")
            finally:
                _post_option()

    finally:
        Cleanup.shutdown()

    return 0


if __name__ == "__main__":
    sys.exit(main())