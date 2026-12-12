from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Dict, List

from . import session_state as state
from .banner import banner
from .bruteforce_runner import run_bruteforce
from .colour_design_system import C, color
from .display import _print_summary
from .dns_engine import DNSEngine
from .export import save_report
from .helpers import (
    _preflight_dns, _prompt, _prompt_bool, _validate_domain, alert, clear, err,
    nfo, now_str, ok, print_header, row, section, warn,
)
from .optional_deps import REQUESTS_OK
from .permutations import generate_permutations

# ═════════════════════════════════════════════════════════════════════════════
#   MODULES — brute-force / permutation
# ═════════════════════════════════════════════════════════════════════════════


def module_bruteforce():
    clear(); banner()
    print_header("Brute-Force Subdomain Discovery",
                 "Threaded · DNSSEC · HTTP · Cloud · IPv6")
    print()

    if not _preflight_dns(): return

    cfg    = state.CFG
    domain = _prompt("Target domain", "example.com").strip().lower()
    if not domain:
        err("No domain provided."); return
    if not _validate_domain(domain):
        warn(f"'{domain}' may not be a valid domain — continuing anyway.")

    wl_path = _prompt(
        "Wordlist path",
        "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt"
    )

    words: List[str] = []
    if wl_path and os.path.isfile(wl_path):
        try:
            raw   = Path(wl_path).read_text(errors="ignore").splitlines()
            words = [w.strip() for w in raw if w.strip() and not w.startswith("#")]
        except Exception as e:
            err(f"Cannot read wordlist: {e}"); return
    else:
        if wl_path and not os.path.isfile(wl_path):
            warn(f"Wordlist not found: {wl_path}")
        if _prompt_bool("Generate smart permutation wordlist instead?", True):
            words = generate_permutations(domain)
            nfo(f"Generated {len(words):,} permutations.")
        else:
            err("No wordlist available."); return

    if not words:
        err("Wordlist is empty."); return

    section("Scan Configuration")
    row("Domain",       domain)
    row("Words",        f"{len(words):,}")
    row("DNS Servers",  ", ".join(cfg.dns_servers))
    row("Threads",      cfg.threads)
    row("Timeout",      f"{cfg.timeout}s")
    row("Retries",      cfg.retries)
    row("DNSSEC",       cfg.check_dnssec)
    row("IPv6",         cfg.query_aaaa)
    row("TXT",          cfg.query_txt)
    row("MX",           cfg.query_mx)
    row("NS",           cfg.query_ns)
    row("Wildcard det", cfg.wildcard_det)
    row("HTTP probe",   cfg.http_probe and REQUESTS_OK)
    row("Port scan",    cfg.port_scan)
    row("Cloud detect", cfg.cloud_detect)
    row("Zone transfer",cfg.zone_transfer)
    print()

    engine = DNSEngine(cfg)

    # Wildcard detection
    wildcard_ip = wildcard_ip6 = None
    if cfg.wildcard_det:
        nfo("Detecting IPv4 wildcard DNS…")
        wildcard_ip = engine.detect_wildcard(domain)
        if wildcard_ip:
            alert(f"IPv4 Wildcard: *.{domain} → {wildcard_ip}")
        else:
            ok("No IPv4 wildcard detected.")

        if cfg.query_aaaa:
            nfo("Detecting IPv6 wildcard DNS…")
            wildcard_ip6 = engine.detect_wildcard_v6(domain)
            if wildcard_ip6:
                alert(f"IPv6 Wildcard: *.{domain} → {wildcard_ip6}")
            else:
                ok("No IPv6 wildcard detected.")
    print()

    # Zone transfer attempt
    zt_results: Dict[str, List[str]] = {}
    if cfg.zone_transfer:
        nfo("Attempting zone transfer (AXFR) on NS records…")
        zt_results = engine.attempt_zone_transfer(domain)
        if zt_results:
            for ns, records in zt_results.items():
                alert(f"Zone transfer SUCCEEDED on {ns} — {len(records)} records!")
        else:
            ok("Zone transfer not allowed (expected).")
    print()

    t0      = time.time()
    results = run_bruteforce(domain, words, cfg, wildcard_ip, wildcard_ip6)
    elapsed = time.time() - t0

    # Tag zone-transfer-capable results
    if zt_results:
        for r in results:
            r.zone_transfer_possible = True

    state.LAST_RESULTS = results
    state.LAST_DOMAIN  = domain
    state.SCAN_HISTORY.append({
        "domain": domain, "count": len(results),
        "elapsed": elapsed, "ts": now_str(),
    })

    _print_summary(results, domain, elapsed)

    if results and (cfg.save_json or cfg.save_csv or cfg.save_txt or cfg.save_html):
        print()
        nfo("Saving reports…")
        extra = {"zone_transfer_ns": list(zt_results.keys())} if zt_results else {}
        paths = save_report(results, domain, cfg, extra)
        for fmt, p in paths.items():
            ok(f"{fmt.upper():5s}  →  {p}")

    if zt_results:
        print()
        section("Zone Transfer Records")
        for ns, records in zt_results.items():
            nfo(f"From: {ns}")
            for rec in records[:30]:
                print("  " + color("│", C.YELLOW) + "  " + color(rec, C.DIM))
            if len(records) > 30:
                nfo(f"… {len(records)-30} more records in JSON export.")


def module_permutation():
    clear(); banner()
    print_header("Permutation Scan",
                 "Smart wordlist generated from domain patterns")
    print()

    if not _preflight_dns(): return

    cfg    = state.CFG
    domain = _prompt("Target domain", "example.com").strip().lower()
    if not domain:
        err("No domain provided."); return

    words = generate_permutations(domain)
    nfo(f"Generated {len(words):,} permutations.")
    print()

    engine     = DNSEngine(cfg)
    wildcard_ip = engine.detect_wildcard(domain) if cfg.wildcard_det else None
    if wildcard_ip:
        alert(f"Wildcard detected: {wildcard_ip}")

    t0      = time.time()
    results = run_bruteforce(domain, words, cfg, wildcard_ip)
    elapsed = time.time() - t0

    state.LAST_RESULTS = results
    state.LAST_DOMAIN  = domain
    state.SCAN_HISTORY.append({
        "domain": domain, "count": len(results),
        "elapsed": elapsed, "ts": now_str(), "mode": "permutation",
    })

    _print_summary(results, domain, elapsed)

    if results:
        paths = save_report(results, domain, cfg)
        print()
        for fmt, p in paths.items():
            ok(f"{fmt.upper():5s}  →  {p}")
