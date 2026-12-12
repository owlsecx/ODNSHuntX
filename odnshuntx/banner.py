from __future__ import annotations

from .colour_design_system import C, color
from .optional_deps import DNS_OK, REQUESTS_OK

# ═════════════════════════════════════════════════════════════════════════════
#   BANNER
# ═════════════════════════════════════════════════════════════════════════════


def banner():
    print(color(r"""
  ██████╗ ██████╗ ███╗  ██╗███████╗██╗  ██╗██╗   ██╗███╗  ██╗████████╗██╗  ██╗
 ██╔═══██╗██╔══██╗████╗ ██║██╔════╝██║  ██║██║   ██║████╗ ██║╚══██╔══╝╚██╗██╔╝
 ██║   ██║██║  ██║██╔██╗██║███████╗███████║██║   ██║██╔██╗██║   ██║    ╚███╔╝
 ██║   ██║██║  ██║██║╚████║╚════██║██╔══██║██║   ██║██║╚████║   ██║    ██╔██╗
 ╚██████╔╝██████╔╝██║ ╚███║███████║██║  ██║╚██████╔╝██║ ╚███║   ██║   ██╔╝╚██╗
  ╚═════╝ ╚═════╝ ╚═╝  ╚══╝╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚══╝   ╚═╝   ╚═╝  ╚═╝
""", C.CYAN))
    print(color("   DNSSEC Chain Audit · CAA · DS/DNSKEY · Subdomain Discovery  ", C.BOLD + C.MAGENTA) +
          color("v1.0", C.ORANGE + C.BOLD))
    print(color("   DNSSEC-first · CAA · DS/DNSKEY/RRSIG · Cloud · ZoneXfer · HTTP", C.DIM))
    print()
    dc = C.GREEN if DNS_OK else C.RED
    dt = "OK" if DNS_OK else "MISSING — pip install dnspython"
    rc = C.GREEN if REQUESTS_OK else C.YELLOW
    rt = "OK" if REQUESTS_OK else "MISSING (HTTP probe disabled)"
    print(color("  Developer : ", C.DIM) + color("khaled.s.haddad", C.CYAN) +
          color("   |   owlsec.org", C.DIM))
    print(color("  dnspython : ", C.DIM) + color(dt, dc) +
          color("   |   requests : ", C.DIM) + color(rt, rc))
    print(color("─" * 74, C.CYAN))
    print()
