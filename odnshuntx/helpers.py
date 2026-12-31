from __future__ import annotations

import os
import re
from datetime import datetime
from typing import List

from .colour_design_system import C, color
from .logging_setup import log
from .optional_deps import DNS_OK

# ═════════════════════════════════════════════════════════════════════════════
#   HELPERS
# ═════════════════════════════════════════════════════════════════════════════


def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def ts_compact() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def clear():
    os.system("cls" if os.name == "nt" else "clear")


def pause():
    input(color("\n  [↩] Press Enter to continue…", C.YELLOW))


def print_header(title: str, subtitle: str = ""):
    print()
    print(color("─" * 74, C.CYAN))
    print(color("  " + title, C.BOLD + C.CYAN))
    if subtitle:
        print(color("  " + subtitle, C.DIM))
    print(color("─" * 74, C.CYAN))


def section(title: str):
    print()
    print(color("  ┌─ " + title, C.YELLOW + C.BOLD))


def row(key: str, val: object, width: int = 26, val_color: str = "") -> None:
    vc  = val_color or C.WHITE
    pad = width - len(str(key))
    print("  " + color("│", C.YELLOW) +
          "  " + color(str(key) + ":" + " " * max(pad, 1), C.CYAN) +
          color(str(val), vc))


def ok(msg: str):
    print("  " + color("[✔]", C.GREEN)  + "  " + color(msg, C.WHITE))


def err(msg: str):
    print("  " + color("[✘]", C.RED)    + "  " + color(msg, C.RED))
    log.error(msg)


def warn(msg: str):
    print("  " + color("[!]", C.ORANGE) + "  " + color(msg, C.YELLOW))


def nfo(msg: str):
    print("  " + color("[*]", C.CYAN)   + "  " + color(msg, C.DIM + C.WHITE))


def alert(msg: str):
    print("  " + color("[ALERT]", C.RED + C.BOLD) +
          "  " + color(msg, C.RED + C.BOLD))


def hi(msg: str):
    """Highlighted info line."""
    print("  " + color("[+]", C.PURPLE) + "  " + color(msg, C.PURPLE))


def _prompt(label: str, default: str = "") -> str:
    hint = f" [{default}]" if default else ""
    val  = input(color("  [»] ", C.YELLOW) +
                 color(f"{label}{hint}: ", C.WHITE)).strip()
    return val if val else default


def _prompt_int(label: str, default: int, lo: int = 1, hi_: int = 9999) -> int:
    raw = _prompt(label, str(default))
    try:
        return max(lo, min(hi_, int(raw)))
    except ValueError:
        return default


def _prompt_float(label: str, default: float) -> float:
    raw = _prompt(label, str(default))
    try:
        return max(0.1, float(raw))
    except ValueError:
        return default


def _prompt_bool(label: str, default: bool = False) -> bool:
    d   = "Y/n" if default else "y/N"
    raw = input(color("  [»] ", C.YELLOW) +
                color(f"{label} [{d}]: ", C.WHITE)).strip().lower()
    if not raw:
        return default
    return raw in ("y", "yes", "1", "true")


def _prompt_list(label: str, default: List[str]) -> List[str]:
    raw = _prompt(label, ",".join(default))
    return [x.strip() for x in raw.split(",") if x.strip()]


def _validate_domain(domain: str) -> bool:
    pattern = re.compile(
        r"^(?:[a-zA-Z0-9]"
        r"(?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+"
        r"[a-zA-Z]{2,}$"
    )
    return bool(pattern.match(domain))


def _strip_ansi(text: str) -> str:
    return re.sub(r'\033\[[0-9;]*m', '', text)


def _humanize(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.1f}s"
    m, s = divmod(int(seconds), 60)
    return f"{m}m {s}s"


def _preflight_dns():
    if not DNS_OK:
        err("dnspython not installed — pip install dnspython")
        return False
    return True
