from __future__ import annotations

import sys

# ═════════════════════════════════════════════════════════════════════════════
#   COLORS
# ═════════════════════════════════════════════════════════════════════════════


class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    DIM     = "\033[2m"
    ORANGE  = "\033[38;5;208m"
    PURPLE  = "\033[38;5;135m"
    TEAL    = "\033[38;5;37m"
    PINK    = "\033[38;5;205m"
    GRAY    = "\033[38;5;244m"

    # Disable colors if not a TTY
    @staticmethod
    def disable():
        for attr in ("RED","GREEN","YELLOW","CYAN","WHITE","BOLD","RESET",
                     "MAGENTA","BLUE","DIM","ORANGE","PURPLE","TEAL","PINK","GRAY"):
            setattr(C, attr, "")


def color(text: object, clr: str) -> str:
    return clr + str(text) + C.RESET


if not sys.stdout.isatty():
    C.disable()
