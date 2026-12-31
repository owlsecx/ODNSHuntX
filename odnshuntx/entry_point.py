from __future__ import annotations

import argparse
import signal
import sys

from . import __version__

from .colour_design_system import C, color
from .logging_setup import log
from .main_menu import main_menu

# ═════════════════════════════════════════════════════════════════════════════
#   ENTRY POINT
# ═════════════════════════════════════════════════════════════════════════════


def _sigint_handler(sig, frame):
    print(color("\n\n  [!] Interrupted — owlsec.org  🦉\n", C.ORANGE))
    sys.exit(0)


def main():
    signal.signal(signal.SIGINT, _sigint_handler)
    parser = argparse.ArgumentParser(
        prog="ODNSHuntX",
        description="DNSSEC Chain Audit · CAA · DS/DNSKEY · Subdomain Discovery — owlsec.org",
    )
    parser.add_argument("--version", action="version", version=f"ODNSHuntX {__version__}")
    parser.parse_args()
    try:
        main_menu()
    except EOFError:
        print(color("\n\n  [✔] Goodbye! — owlsec.org  🦉\n", C.GREEN))
    except KeyboardInterrupt:
        print(color("\n\n  [✔] Terminated — owlsec.org  🦉\n", C.YELLOW))
    except SystemExit:
        pass
    except Exception as e:
        print(color(f"\n  [✘] Fatal error: {e}", C.RED))
        log.exception("Fatal error")
        sys.exit(1)


if __name__ == "__main__":
    main()
