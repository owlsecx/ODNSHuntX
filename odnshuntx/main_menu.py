from __future__ import annotations

import sys

from . import session_state as state
from .audit_modules import module_caa_audit, module_dnssec_audit
from .banner import banner
from .colour_design_system import C, color
from .helpers import clear, err, now_str, pause
from .help_text import show_help
from .lookup_modules import (
    module_reverse_dns, module_single_lookup, module_wildcard, module_zone_transfer,
)
from .report_modules import module_export, module_last_results, module_scan_history, module_settings
from .scan_modules import module_bruteforce, module_permutation

# ═════════════════════════════════════════════════════════════════════════════
#   MAIN MENU
# ═════════════════════════════════════════════════════════════════════════════


def main_menu():
    while True:
        clear()
        banner()
        print(color("  " + now_str(), C.DIM))

        if state.LAST_DOMAIN:
            fc = C.GREEN if state.LAST_RESULTS else C.DIM
            print("  " + color("Last scan: ", C.DIM) +
                  color(f"{len(state.LAST_RESULTS)} subdomains", fc) +
                  color(f"  on  {state.LAST_DOMAIN}", C.DIM))
        print()

        items = [
            ("1", "Brute-Force Scan  ", "Wordlist discovery · DNSSEC · HTTP · IPv6 · Cloud",  C.GREEN),
            ("2", "Single Lookup     ", "Deep DNS audit for one FQDN",                        C.CYAN),
            ("3", "Wildcard Check    ", "Detect wildcard DNS (IPv4 + IPv6)",                  C.YELLOW),
            ("4", "Zone Transfer     ", "AXFR attempt on all authoritative NS",               C.ORANGE),
            ("5", "Permutation Scan  ", "Smart pattern-based subdomain discovery",            C.PURPLE),
            ("6", "Reverse DNS Batch ", "PTR lookups on CIDR or IP list",                    C.TEAL),
            ("7", "Last Results      ", "View / filter previous scan findings",               C.MAGENTA),
            ("8", "Export            ", "Save JSON · CSV · TXT · HTML",                      C.ORANGE),
            ("9", "Scan History      ", "All scans in this session",                         C.DIM),
            ("D", "DNSSEC Chain Audit", "DS · DNSKEY · RRSIG · NSEC3 · scoring (NEW)",       C.GREEN + C.BOLD),
            ("C", "CAA Audit         ", "Certificate Authority Authorization (NEW)",         C.TEAL),
            ("S", "Settings          ", "DNS servers · threads · features · output",         C.DIM + C.WHITE),
        ]
        for num, name, desc, clr in items:
            print("  " + color(f"[{num}]", clr) +
                  "  " + color(name, C.WHITE) +
                  color("─ ", C.DIM) + color(desc, C.DIM))

        print()
        print(color("  [H]", C.YELLOW) +
              color("  Help           ", C.WHITE) +
              color("─ Legend, requirements, usage", C.DIM))
        print(color("  [0]", C.RED) +
              color("  Exit", C.WHITE))
        print()
        print(color("─" * 74, C.CYAN))

        choice = input(color("\n  [»] Select option: ", C.YELLOW)).strip().upper()

        dispatch = {
            "0": lambda: (
                print(color("\n  [✔] Goodbye — owlsec.org  🦉\n", C.GREEN)),
                sys.exit(0)
            ),
            "H": lambda: (clear(), banner(), show_help(), pause()),
            "1": lambda: (module_bruteforce(),    pause()),
            "2": lambda: (module_single_lookup(), pause()),
            "3": lambda: (module_wildcard(),      pause()),
            "4": lambda: (module_zone_transfer(),  pause()),
            "5": lambda: (module_permutation(),   pause()),
            "6": lambda: (module_reverse_dns(),   pause()),
            "7": lambda: (module_last_results(),  pause()),
            "8": lambda: (module_export(),        pause()),
            "9": lambda: (module_scan_history(),  pause()),
            "D": lambda: (module_dnssec_audit(),  pause()),
            "C": lambda: (module_caa_audit(),     pause()),
            "S": lambda: (module_settings(),      pause()),
        }

        action = dispatch.get(choice)
        if action:
            action()
        else:
            err("Invalid option — press H for help.")
            pause()
