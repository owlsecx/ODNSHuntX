from __future__ import annotations

from .colour_design_system import C, color
from .helpers import _strip_ansi

# ═════════════════════════════════════════════════════════════════════════════
#   HELP
# ═════════════════════════════════════════════════════════════════════════════


def show_help():
    W = 74
    def hline(ch="═"):
        print(color("╠" + ch * (W-2) + "╣", C.CYAN))
    def eline():
        print(color("║", C.CYAN) + " " * (W-2) + color("║", C.CYAN))
    def hdr(txt):
        pad = W - 2 - len(txt)
        print(color("║", C.CYAN) + color(" " + txt, C.BOLD + C.WHITE) +
              " " * max(pad-1, 0) + color("║", C.CYAN))
    def ln(txt, clr=None):
        raw = _strip_ansi(txt)
        pad = W - 2 - len("   " + raw)
        print(color("║", C.CYAN) + "   " + (color(txt, clr) if clr else txt) +
              " " * max(pad, 0) + color("║", C.CYAN))

    print(color("╔" + "═" * (W-2) + "╗", C.CYAN))
    hdr("  ODNSHuntX v1.1 — DNSSEC Audit Help")
    hline()
    eline()
    hdr("  MODULES")
    eline()
    modules = [
        ("1", "Brute-Force Scan   ", "Wordlist subdomain discovery + full DNS audit",  C.GREEN),
        ("2", "Single Lookup      ", "Deep DNS query for one FQDN",                    C.CYAN),
        ("3", "Wildcard Check     ", "Detect wildcard DNS on target domain",            C.YELLOW),
        ("4", "Zone Transfer      ", "Attempt AXFR zone transfer on all NS records",   C.ORANGE),
        ("5", "Permutation Scan   ", "Generate & test common subdomain permutations",  C.PURPLE),
        ("6", "Reverse DNS Batch  ", "PTR lookups on a CIDR or IP list",               C.TEAL),
        ("7", "Last Results       ", "View/filter previous scan findings",             C.MAGENTA),
        ("8", "Export             ", "Save JSON / CSV / TXT / HTML report",            C.ORANGE),
        ("9", "Scan History       ", "List all scans run in this session",             C.DIM),
        ("D", "DNSSEC Chain Audit ", "DS/DNSKEY/RRSIG/NSEC3/CAA scoring (NEW)",        C.GREEN),
        ("C", "CAA Audit          ", "Certificate Authority Authorization (NEW)",      C.TEAL),
        ("S", "Settings           ", "Configure DNS, threads, features, output",       C.DIM + C.WHITE),
    ]
    for num, name, desc, clr in modules:
        raw_line = f"  [{num}]  {name}— {desc}"
        pad = W - 2 - len(raw_line)
        print(color("║", C.CYAN) +
              "  " + color(f"[{num}]", clr) +
              "  " + color(name, C.WHITE) +
              color("— ", C.DIM) + color(desc, C.DIM) +
              " " * max(pad, 0) + color("║", C.CYAN))
    eline()
    hline()
    eline()
    hdr("  DNSSEC STATUS LEGEND")
    eline()
    statuses = [
        ("SECURE  ", C.GREEN,   "RRSIG record found — DNSSEC fully signed"),
        ("INSECURE", C.YELLOW,  "A record found but no RRSIG present"),
        ("NXDOMAIN", C.RED,     "Domain does not exist"),
        ("WILDCARD", C.ORANGE,  "IP matches wildcard — likely false positive"),
        ("TIMEOUT ", C.DIM,     "DNS query timed out"),
        ("N/A     ", C.DIM,     "No A/AAAA record found"),
        ("ERROR   ", C.RED,     "Unexpected resolver error"),
    ]
    for s, sc, d in statuses:
        raw = f"   {s}  {d}"
        pad = W - 2 - len(raw)
        print(color("║", C.CYAN) +
              "   " + color(s, sc) +
              "  " + color(d, C.DIM) +
              " " * max(pad, 0) + color("║", C.CYAN))
    eline()
    hline()
    eline()
    hdr("  REQUIREMENTS")
    eline()
    for req in ["pip install dnspython requests",
                "Wordlist : /usr/share/seclists/Discovery/DNS/",
                "Debian   : apt install seclists"]:
        raw = f"   {req}"
        pad = W - 2 - len(raw)
        print(color("║", C.CYAN) + "   " + color(req, C.WHITE) +
              " " * max(pad, 0) + color("║", C.CYAN))
    eline()
    print(color("╚" + "═" * (W-2) + "╝", C.CYAN))
    print()
