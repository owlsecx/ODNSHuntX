from __future__ import annotations

from typing import Dict, List

from .colour_design_system import C, color
from .helpers import _humanize, alert, nfo, row, section, warn
from .result_model import DNSResult, DNSSEC_COLOR

# ═════════════════════════════════════════════════════════════════════════════
#   DISPLAY
# ═════════════════════════════════════════════════════════════════════════════


def _print_summary(results: List[DNSResult], domain: str, elapsed: float):
    print()
    print(color("  ══ SCAN COMPLETE ══", C.CYAN + C.BOLD))
    section("Summary")
    row("Domain",     domain)
    row("Subdomains", len(results),
        val_color=C.GREEN if results else C.DIM)
    row("Elapsed",    _humanize(elapsed))

    dnssec_counts: Dict[str, int] = {}
    for r in results:
        dnssec_counts[r.dnssec] = dnssec_counts.get(r.dnssec, 0) + 1
    for status, cnt in sorted(dnssec_counts.items()):
        dc = DNSSEC_COLOR.get(status, C.WHITE)
        row(f"  {status}", cnt, val_color=dc)

    wildcards = sum(1 for r in results if r.wildcard)
    if wildcards:
        row("Wildcards",  wildcards, val_color=C.ORANGE)

    http_ok = sum(1 for r in results if r.http_status and r.http_status < 400)
    if http_ok:
        row("HTTP 2xx/3xx", http_ok, val_color=C.GREEN)

    clouds: Dict[str, int] = {}
    for r in results:
        if r.cloud:
            clouds[r.cloud] = clouds.get(r.cloud, 0) + 1
    if clouds:
        section("Cloud Providers")
        for provider, cnt in sorted(clouds.items(), key=lambda x: -x[1]):
            row(f"  {provider}", cnt, val_color=C.TEAL)

    # Highlight DNSSEC insecure
    insecure = [r for r in results if r.dnssec == "INSECURE"]
    if insecure:
        print()
        warn(f"{len(insecure)} subdomain(s) without DNSSEC — consider enabling DNSSEC signing.")

    # Zone transfer warning
    zt = [r for r in results if r.zone_transfer_possible]
    if zt:
        alert("ZONE TRANSFER SUCCEEDED — critical misconfiguration!")


def _print_results_table(results: List[DNSResult], limit: int = 100):
    if not results:
        warn("No subdomains found."); return

    section(f"Results ({len(results)} found, showing {min(limit, len(results))})")
    hdr = (color("  Subdomain".ljust(44), C.CYAN + C.BOLD) +
           color("IP".ljust(16), C.CYAN + C.BOLD) +
           color("TTL".rjust(6), C.CYAN + C.BOLD) +
           color("  DNSSEC".ljust(11), C.CYAN + C.BOLD) +
           color("HTTP".ljust(7), C.CYAN + C.BOLD) +
           color("Cloud/CNAME", C.CYAN + C.BOLD))
    print("  " + color("│", C.YELLOW) + hdr)
    print("  " + color("│", C.YELLOW) + color("─" * 98, C.DIM))

    for r in results[:limit]:
        dc  = DNSSEC_COLOR.get(r.dnssec, C.WHITE)
        wc  = color(" [W]", C.ORANGE) if r.wildcard else ""
        cld = r.cloud or (r.cname[:18] if r.cname else "")
        http_s = ""
        if r.http_status:
            sc = r.http_status
            hc = C.GREEN if sc < 300 else (C.YELLOW if sc < 400 else C.RED)
            http_s = color(str(sc), hc)
        else:
            http_s = color("---", C.DIM)

        print("  " + color("│", C.YELLOW) +
              "  " + color(r.subdomain[:40].ljust(42), C.WHITE) +
              color(r.ip[:15].ljust(16), C.GREEN) +
              color(str(r.ttl).rjust(6), C.DIM) +
              "  " + color(r.dnssec.ljust(9), dc) + wc + " " +
              http_s.ljust(7) +
              color(cld, C.TEAL if r.cloud else C.DIM))

    if len(results) > limit:
        nfo(f"… {len(results) - limit} more — use Export to view all")
