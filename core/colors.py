# language: Python 3.11, file: webswizzkit/core/colors.py
"""Console color layer — ANSI palette + VT detection + helper functions."""
import os
import re
from typing import Any


def _detect_vt() -> bool:
    if os.name != "nt":
        return True
    try:
        import ctypes
        windll: Any = getattr(ctypes, "windll", None)
        if windll is None:
            return False
        k: Any = windll.kernel32
        h: Any = k.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if not k.GetConsoleMode(h, ctypes.byref(mode)):
            return False
        if not k.SetConsoleMode(h, mode.value | 0x0004):
            return False
        return True
    except Exception:
        return False


class Colors:
    ENABLED = False
    RESET = ""
    GREEN = ""
    GREEN_BOLD = ""
    CYAN = ""
    YELLOW = ""
    RED = ""
    RED_BOLD = ""
    DIM = ""
    BOLD_WHITE = ""
    SEV_COLORS: dict[str, str] = {}

    @classmethod
    def enable(cls) -> None:
        if not _detect_vt():
            cls.ENABLED = False
            return
        cls.ENABLED = True
        cls.RESET = "\033[0m"
        cls.GREEN = "\033[92m"
        cls.GREEN_BOLD = "\033[1;92m"
        cls.CYAN = "\033[96m"
        cls.YELLOW = "\033[93m"
        cls.RED = "\033[91m"
        cls.RED_BOLD = "\033[1;91m"
        cls.DIM = "\033[2;90m"
        cls.BOLD_WHITE = "\033[1;97m"
        cls.SEV_COLORS = {
            "critical": "\033[1;91m",
            "high":     "\033[38;5;208m",
            "medium":   "\033[93m",
            "low":      "\033[96m",
            "info":     "\033[2;37m",
        }

    @classmethod
    def info(cls, msg: str) -> None:
        print(f"{cls.CYAN}[*]{cls.RESET} {msg}")

    @classmethod
    def ok(cls, msg: str) -> None:
        print(f"{cls.GREEN}[+]{cls.RESET} {msg}")

    @classmethod
    def warn(cls, msg: str) -> None:
        print(f"{cls.YELLOW}[!]{cls.RESET} {msg}")

    @classmethod
    def err(cls, msg: str) -> None:
        print(f"{cls.RED}[-]{cls.RESET} {msg}")

    @classmethod
    def fatal(cls, msg: str) -> None:
        print(f"{cls.RED_BOLD}[x]{cls.RESET} {msg}")

    @classmethod
    def dim(cls, msg: str) -> None:
        print(f"{cls.DIM}[~]{cls.RESET} {msg}")

    @classmethod
    def header(cls, msg: str) -> None:
        print(f"{cls.GREEN_BOLD}{msg}{cls.RESET}")

    @classmethod
    def banner(cls, text: str) -> None:
        print(f"{cls.GREEN_BOLD}{text}{cls.RESET}")

    @classmethod
    def prompt(cls, text: str) -> str:
        return f"{cls.BOLD_WHITE}{text}{cls.RESET}"

    @classmethod
    def print_finding(cls, f: Any) -> None:
        sev = f.severity.upper().ljust(8)
        color = cls.SEV_COLORS.get(f.severity.lower(), "")
        print(f"{cls.GREEN}[+]{cls.RESET} {color}{sev}{cls.RESET} {f.title}")

    @classmethod
    def print_summary(cls, stats: dict[str, int]) -> None:
        print()
        print(f"{cls.GREEN_BOLD}===== SUMMARY ====={cls.RESET}")
        for sev in ("critical", "high", "medium", "low", "info"):
            count = stats.get(sev, 0)
            color = cls.SEV_COLORS.get(sev, "")
            label = (sev + ":").ljust(10)
            print(f"  {color}{label}{count} found{cls.RESET}")
        print(f"{cls.GREEN_BOLD}==================={cls.RESET}")
        print()

    @classmethod
    def strip(cls, text: str) -> str:
        if cls.ENABLED:
            return text
        return re.sub(r"\x1b\[[0-9;]*m", "", text)