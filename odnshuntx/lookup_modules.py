from __future__ import annotations

import ipaddress
import os
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import List

from . import session_state as state
from .banner import banner
from .colour_design_system import C, color
from .dns_engine import DNSEngine
from .helpers import (
    _preflight_dns, _prompt, _prompt_bool, alert, clear, err, hi, nfo, ok,
    print_header, row, section, ts_compact, warn,
)
from .http_probe import http_probe
from .optional_deps import REQUESTS_OK
from .port_scanner import quick_port_scan
from .result_model import DNSSEC_COLOR

# ═════════════════════════════════════════════════════════════════════════════
#   MODULES — single lookup / wildcard / zone transfer / reverse DNS
# ═════════════════════════════════════════════════════════════════════════════


def module_single_lookup():
    clear(); banner()
    print_header("Single Subdomain Lookup", "Full DNS record audit")
    print()

    if not _preflight_dns(): return

    cfg  = state.CFG
    fqdn = _prompt("Full domain/subdomain", "www.example.com").strip().lower()
    if not fqdn:
        err("No domain provided."); return

    engine = DNSEngine(cfg)
    nfo(f"Querying {fqdn}…")
    result = engine.lookup(fqdn)

    print()
    if result is None:
        warn(f"No records found for {fqdn}")
        return

    section("DNS Records")
    row("Domain",   result.subdomain)
    row("A (IPv4)", ", ".join(result.a_records) or "—",   val_color=C.GREEN)
    row("AAAA (v6)",", ".join(result.aaaa_records) or "—",val_color=C.BLUE)
    row("TTL",      result.ttl,                            val_color=C.DIM)
    row("CNAME",    result.cname or "—",
        val_color=C.DIM if not result.cname else C.CYAN)
    row("MX",       ", ".join(result.mx) or "—",
        val_color=C.DIM if not result.mx else C.CYAN)
    row("NS",       ", ".join(result.ns) or "—",
        val_color=C.DIM if not result.ns else C.CYAN)
    if result.txt:
        for i, t in enumerate(result.txt):
            row(f"TXT[{i}]", t[:70], val_color=C.DIM)
    if result.soa:
        row("SOA",  result.soa[:70], val_color=C.DIM)
    if result.ptr:
        row("PTR",  result.ptr, val_color=C.MAGENTA)

    dc = DNSSEC_COLOR.get(result.dnssec, C.WHITE)
    row("DNSSEC",   result.dnssec, val_color=dc)

    if result.wildcard:
        warn("Matches wildcard IP — likely false positive")

    if result.cloud:
        hi(f"Cloud/CDN Provider: {result.cloud}")

    if cfg.http_probe and REQUESTS_OK:
        nfo("HTTP probing…")
        status, title, server = http_probe(fqdn, cfg.timeout)
        if status:
            sc = status
            hc = C.GREEN if sc < 300 else (C.YELLOW if sc < 400 else C.RED)
            row("HTTP Status", status, val_color=hc)
            if title:  row("Page Title",  title[:70],  val_color=C.DIM)
            if server: row("HTTP Server", server[:50], val_color=C.DIM)
        else:
            row("HTTP", "No response", val_color=C.DIM)

    if cfg.port_scan and result.a_records:
        nfo("Port scanning…")
        ports = quick_port_scan(result.a_records[0], cfg.port_list)
        row("Open Ports", ", ".join(str(p) for p in ports) or "None",
            val_color=C.ORANGE if ports else C.DIM)

    print()
    # PTR lookups on all IPs
    if _prompt_bool("Reverse DNS (PTR) on all A records?", False):
        for ip in result.a_records:
            ptr = engine._query_ptr(ip)
            row(f"PTR {ip}", ptr or "—",
                val_color=C.MAGENTA if ptr else C.DIM)


def module_wildcard():
    clear(); banner()
    print_header("Wildcard DNS Detection")
    print()

    if not _preflight_dns(): return

    cfg    = state.CFG
    domain = _prompt("Target domain", "example.com").strip().lower()
    if not domain:
        err("No domain provided."); return

    engine = DNSEngine(cfg)
    for rtype, label in (("A", "IPv4"), ("AAAA", "IPv6")):
        nfo(f"Testing {label} wildcard on {domain}…")
        wc = (engine.detect_wildcard(domain) if rtype == "A"
              else engine.detect_wildcard_v6(domain))
        if wc:
            alert(f"WILDCARD DETECTED ({label}): *.{domain} → {wc}")
            warn("All brute-force results will match — treat with caution.")
        else:
            ok(f"No {label} wildcard on {domain}")

    # Also check multiple random probes for confirmation
    print()
    if _prompt_bool("Run 3-probe confirmation?", False):
        for i in range(3):
            nfo(f"Probe {i+1}/3…")
            wc = engine.detect_wildcard(domain)
            if wc:
                warn(f"Probe {i+1}: {wc}")
            else:
                ok(f"Probe {i+1}: NXDOMAIN (no wildcard)")


def module_zone_transfer():
    clear(); banner()
    print_header("Zone Transfer (AXFR)", "Tests all authoritative name servers")
    print()

    if not _preflight_dns(): return

    cfg    = state.CFG
    domain = _prompt("Target domain", "example.com").strip().lower()
    if not domain:
        err("No domain provided."); return

    engine = DNSEngine(cfg)
    nfo(f"Fetching NS records for {domain}…")
    ns_list = engine._query_ns(domain)

    if not ns_list:
        warn("No NS records found."); return

    section(f"Name Servers ({len(ns_list)} found)")
    for ns in ns_list:
        row("NS", ns)

    print()
    nfo("Attempting AXFR zone transfer…")
    zt = engine.attempt_zone_transfer(domain)

    if not zt:
        ok("Zone transfer not allowed on any NS (expected for secure zones).")
        return

    for ns, records in zt.items():
        alert(f"ZONE TRANSFER SUCCEEDED: {ns} — {len(records)} records")
        section(f"Records from {ns}")
        for rec in records[:50]:
            print("  " + color("│", C.YELLOW) + "  " + color(rec, C.DIM))
        if len(records) > 50:
            nfo(f"… {len(records)-50} more. Save to JSON to see all.")

        if _prompt_bool("Save zone transfer records to file?", True):
            os.makedirs(cfg.output_dir, exist_ok=True)
            p = os.path.join(cfg.output_dir,
                             f"zt_{domain}_{ns}_{ts_compact()}.txt")
            Path(p).write_text("\n".join(records), encoding="utf-8")
            ok(f"Saved: {p}")


def module_reverse_dns():
    clear(); banner()
    print_header("Reverse DNS (PTR) Batch Lookup",
                 "Enumerate PTR records on a CIDR or IP list")
    print()

    if not _preflight_dns(): return

    cfg  = state.CFG
    raw  = _prompt("CIDR or comma-separated IPs", "192.168.1.0/24")
    if not raw:
        err("No input."); return

    ips: List[str] = []
    if "/" in raw:
        try:
            network = ipaddress.ip_network(raw.strip(), strict=False)
            ips = [str(ip) for ip in network.hosts()]
            if len(ips) > 1024:
                warn(f"Large range ({len(ips)} hosts) — limiting to first 1024.")
                ips = ips[:1024]
        except ValueError as e:
            err(f"Invalid CIDR: {e}"); return
    else:
        ips = [x.strip() for x in raw.split(",") if x.strip()]

    nfo(f"Querying PTR for {len(ips)} IPs…")
    engine   = DNSEngine(cfg)
    results  = []
    lock     = threading.Lock()
    done     = [0]
    total    = len(ips)

    def _worker(ip: str):
        ptr = engine._query_ptr(ip)
        with lock:
            done[0] += 1
            pct = int(done[0] / total * 100)
            sys.stdout.write(f"\r  {done[0]:,}/{total:,}  {pct}%    ")
            sys.stdout.flush()
            if ptr:
                results.append((ip, ptr))

    with ThreadPoolExecutor(max_workers=min(cfg.threads, 100)) as ex:
        list(ex.map(_worker, ips))

    print()
    print()
    section(f"PTR Results ({len(results)} resolved)")
    for ip, ptr in sorted(results, key=lambda x: x[0]):
        row(ip, ptr, width=18, val_color=C.CYAN)

    if results and _prompt_bool("Save results to TXT?", True):
        os.makedirs(cfg.output_dir, exist_ok=True)
        p = os.path.join(cfg.output_dir, f"ptr_{ts_compact()}.txt")
        lines = [f"{ip}\t{ptr}" for ip, ptr in results]
        Path(p).write_text("\n".join(lines), encoding="utf-8")
        ok(f"Saved: {p}")
