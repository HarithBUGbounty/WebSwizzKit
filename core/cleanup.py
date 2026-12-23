import atexit
import os
import shutil
import signal
import sys
import time
from typing import Any

from core.colors import Colors

LOCK_PATH = os.path.expanduser("~/.webswizzkit.lock")
_SUBPROCESSES: list[Any] = []
_shutdown_done = False


def _pid_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except OSError:
        return False


def acquire_lock():
    if os.path.exists(LOCK_PATH):
        pid = None
        try:
            with open(LOCK_PATH) as f:
                pid = int(f.read().strip())
        except Exception:
            pid = None
        if pid is not None and _pid_alive(pid):
            try:
                ans = input(Colors.prompt(f"previous run alive (pid {pid}) — kill? [Y/n]> ")).strip().lower()
            except Exception:
                ans = "y"
            if ans in ("", "y", "yes"):
                try:
                    os.kill(pid, signal.SIGTERM)
                except Exception:
                    pass
                time.sleep(0.2)
            else:
                return False
        try:
            os.remove(LOCK_PATH)
        except Exception:
            pass
    try:
        with open(LOCK_PATH, "w") as f:
            f.write(str(os.getpid()))
    except Exception:
        pass
    return True


def release_lock():
    try:
        os.remove(LOCK_PATH)
    except Exception:
        pass


def register(proc):
    _SUBPROCESSES.append(proc)


def kill_children():
    for p in list(_SUBPROCESSES):
        try:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=2)
                except Exception:
                    p.kill()
        except Exception:
            pass
    _SUBPROCESSES.clear()


def clean_tmp():
    for base in ("loot", "output"):
        if not os.path.exists(base):
            continue
        for name in os.listdir(base):
            p = os.path.join(base, name)
            if os.path.isdir(p) and name == ".tmp":
                try:
                    shutil.rmtree(p)
                except Exception:
                    pass


def reset_terminal():
    try:
        os.system("cls" if os.name == "nt" else "clear")
    except Exception:
        pass


def is_root():
    if os.name == "nt":
        try:
            import ctypes
            windll = getattr(ctypes, "windll", None)
            return bool(windll and windll.shell32.IsUserAnAdmin() != 0)
        except Exception:
            return False
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def require_root(opt):
    if is_root():
        return True
    Colors.warn(f"option {opt} requires root — re-run as: sudo python WebSwizzKit.py")
    return False


def install_handlers():
    atexit.register(shutdown)
    try:
        signal.signal(signal.SIGTERM, lambda s, f: (shutdown(), sys.exit(0)))
    except Exception:
        pass


def startup():
    if not acquire_lock():
        return False
    clean_tmp()
    install_handlers()
    if is_root():
        Colors.info("running as root — privileged options enabled (2, 3 raw, 6, 8, 9)")
    else:
        Colors.warn("not root — options 2, 6, 8, 9 and raw-socket DoS will be gated")
    return True


def exit_option():
    kill_children()
    reset_terminal()


def shutdown():
    global _shutdown_done
    if _shutdown_done:
        return
    _shutdown_done = True
    release_lock()
    kill_children()
    clean_tmp()
