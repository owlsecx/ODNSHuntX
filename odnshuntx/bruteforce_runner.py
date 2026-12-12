from __future__ import annotations

import signal
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional

from .colour_design_system import C, color
from .dns_engine import DNSEngine
from .helpers import _humanize, err, warn
from .http_probe import http_probe
from .logging_setup import log
from .optional_deps import DNS_OK, REQUESTS_OK
from .port_scanner import quick_port_scan
from .result_model import DNSResult, DNSSEC_COLOR

# ═════════════════════════════════════════════════════════════════════════════
#   BRUTE-FORCE RUNNER
# ═════════════════════════════════════════════════════════════════════════════


def run_bruteforce(domain: str,
                   words: List[str],
                   cfg,
                   wildcard_ip:  Optional[str] = None,
                   wildcard_ip6: Optional[str] = None) -> List[DNSResult]:
    """
    Threaded subdomain brute-force.
    Streams live results to terminal; returns sorted results.
    """
    if not DNS_OK:
        err("dnspython not installed — pip install dnspython")
        return []

    if not words:
        warn("Empty wordlist.")
        return []

    engine       = DNSEngine(cfg)
    results:     List[DNSResult] = []
    result_lock  = threading.Lock()
    counter_lock = threading.Lock()
    found_count  = [0]
    done_count   = [0]
    total        = len(words)
    stop_evt     = threading.Event()

    # Install scan-level SIGINT handler
    original_sig = signal.getsignal(signal.SIGINT)
    def _stop(s, f):
        stop_evt.set()
        print()
        warn("Scan interrupted by user.")
    signal.signal(signal.SIGINT, _stop)

    # Table header
    print()
    hdr = (color("  Subdomain".ljust(44), C.CYAN + C.BOLD) +
           color("IP".ljust(16), C.CYAN + C.BOLD) +
           color("TTL".rjust(6), C.CYAN + C.BOLD) +
           color("  DNSSEC".ljust(11), C.CYAN + C.BOLD) +
           color("HTTP".ljust(7), C.CYAN + C.BOLD) +
           color("Cloud/CNAME", C.CYAN + C.BOLD))
    print(hdr)
    print("  " + color("─" * 100, C.DIM))

    t0 = time.time()

    def _worker(word: str):
        if stop_evt.is_set():
            return
        fqdn   = f"{word}.{domain}"
        result = engine.lookup(fqdn, wildcard_ip, wildcard_ip6)

        with counter_lock:
            done_count[0] += 1
            done = done_count[0]

        # Progress bar
        pct     = int(done / total * 100)
        bar_w   = 20
        filled  = int(pct / 100 * bar_w)
        bar     = "█" * filled + "░" * (bar_w - filled)
        elapsed = time.time() - t0
        speed   = done / elapsed if elapsed > 0 else 0
        eta_s   = (total - done) / speed if speed > 0 else 0
        sys.stdout.write(
            f"\r  {color(f'[{bar}]', C.DIM)} "
            f"{color(f'{pct:3d}%', C.YELLOW)}  "
            f"{color(f'{done:,}/{total:,}', C.DIM)}  "
            f"{color(f'{speed:.0f}/s', C.CYAN)}  "
            f"{color(f'ETA:{_humanize(eta_s)}', C.DIM)}"
            "        ")
        sys.stdout.flush()

        if result is None:
            return

        # HTTP probe (optional)
        if cfg.http_probe and REQUESTS_OK and not result.wildcard:
            status, title, server = http_probe(fqdn, timeout=cfg.timeout)
            result.http_status = status
            result.http_title  = title
            result.http_server = server

        # Port scan (optional)
        if cfg.port_scan and not result.wildcard and result.a_records:
            result.open_ports = quick_port_scan(
                result.a_records[0], cfg.port_list, timeout=1.2)

        with result_lock:
            results.append(result)
            found_count[0] += 1

        # Print row
        dc  = DNSSEC_COLOR.get(result.dnssec, C.WHITE)
        wc  = color("[W]", C.ORANGE) if result.wildcard else "   "
        ip_s= result.ip[:15].ljust(16)
        sub = result.subdomain[:40].ljust(42)
        http_s = ""
        if result.http_status:
            sc = result.http_status
            hc = C.GREEN if sc < 300 else (C.YELLOW if sc < 400 else C.RED)
            http_s = color(str(sc), hc)
        else:
            http_s = color("---", C.DIM)

        cloud_s = result.cloud or (result.cname[:22] if result.cname else "")

        sys.stdout.write("\r" + " " * 110 + "\r")
        print("  " +
              color(sub, C.WHITE) +
              color(ip_s, C.GREEN) +
              color(str(result.ttl).rjust(6), C.DIM) +
              "  " + color(result.dnssec.ljust(9), dc) + wc + " " +
              http_s.ljust(7) +
              color(cloud_s, C.TEAL if result.cloud else C.DIM))

    # Execute
    with ThreadPoolExecutor(max_workers=cfg.threads) as ex:
        futs = {ex.submit(_worker, w): w for w in words}
        try:
            for f in as_completed(futs):
                if stop_evt.is_set():
                    ex.shutdown(wait=False, cancel_futures=True)
                    break
                try:
                    f.result()
                except Exception as e:
                    log.debug(f"Worker exception: {e}")
        except KeyboardInterrupt:
            stop_evt.set()

    sys.stdout.write("\r" + " " * 110 + "\r")
    sys.stdout.flush()
    signal.signal(signal.SIGINT, original_sig)

    results.sort(key=lambda r: r.subdomain)
    return results
