from __future__ import annotations

from . import session_state as state
from .banner import banner
from .colour_design_system import C, color
from .display import _print_results_table
from .export import save_report
from .helpers import (
    _humanize, _prompt, _prompt_bool, _prompt_float, _prompt_int, _prompt_list,
    clear, err, nfo, ok, print_header, row, section, warn,
)

# ═════════════════════════════════════════════════════════════════════════════
#   MODULES — last results / export / history / settings
# ═════════════════════════════════════════════════════════════════════════════


def module_last_results():
    clear(); banner()
    print_header("Last Scan Results")
    print()

    if not state.LAST_RESULTS and not state.LAST_DOMAIN:
        warn("No results yet — run a scan first."); return

    nfo(f"Domain: {state.LAST_DOMAIN}   |   Subdomains: {len(state.LAST_RESULTS)}")

    # Filter options
    print()
    filter_q = _prompt("Filter by keyword (leave blank for all)", "").lower()
    dns_filt = _prompt("Filter by DNSSEC status (SECURE/INSECURE/blank)", "").upper()
    limit    = _prompt_int("Max results to display", min(100, len(state.LAST_RESULTS)),
                           1, 9999)
    print()

    filtered = state.LAST_RESULTS
    if filter_q:
        filtered = [r for r in filtered if filter_q in r.subdomain.lower()]
    if dns_filt:
        filtered = [r for r in filtered if r.dnssec == dns_filt]

    _print_results_table(filtered, limit)


def module_export():
    clear(); banner()
    print_header("Export Report")
    print()

    if not state.LAST_RESULTS:
        warn("No results to export — run a scan first."); return

    cfg   = state.CFG
    nfo(f"Exporting {len(state.LAST_RESULTS)} results for: {state.LAST_DOMAIN}")
    paths = save_report(state.LAST_RESULTS, state.LAST_DOMAIN, cfg)
    print()
    for fmt, p in paths.items():
        ok(f"{fmt.upper():5s}  →  {p}")


def module_scan_history():
    clear(); banner()
    print_header("Scan History", "All scans performed in this session")
    print()

    if not state.SCAN_HISTORY:
        warn("No scans performed yet."); return

    section(f"History ({len(state.SCAN_HISTORY)} scans)")
    for i, entry in enumerate(state.SCAN_HISTORY, 1):
        mode = entry.get("mode", "bruteforce")
        print("  " + color(f"[{i:02d}]", C.CYAN) +
              "  " + color(entry["domain"], C.WHITE) +
              color(f"  {entry['count']} subs", C.GREEN) +
              color(f"  {_humanize(entry['elapsed'])}", C.DIM) +
              color(f"  [{mode}]", C.DIM) +
              color(f"  {entry['ts']}", C.DIM))


def module_settings():
    clear(); banner()
    print_header("Settings & Configuration")
    print()
    cfg = state.CFG

    section("DNS")
    row("Servers",     ", ".join(cfg.dns_servers))
    row("Timeout",     f"{cfg.timeout}s")
    row("Threads",     cfg.threads)
    row("Retries",     cfg.retries)

    section("Record Types")
    row("DNSSEC",      cfg.check_dnssec)
    row("CNAME",       cfg.query_cname)
    row("MX",          cfg.query_mx)
    row("TXT",         cfg.query_txt)
    row("AAAA (IPv6)", cfg.query_aaaa)
    row("NS",          cfg.query_ns)
    row("SOA",         cfg.query_soa)
    row("PTR",         cfg.query_ptr)

    section("Features")
    row("Wildcard det",  cfg.wildcard_det)
    row("Zone transfer", cfg.zone_transfer)
    row("HTTP probe",    cfg.http_probe)
    row("Port scan",     cfg.port_scan)
    row("Port list",     ", ".join(str(p) for p in cfg.port_list))
    row("Cloud detect",  cfg.cloud_detect)
    row("Rate limit",    f"{cfg.rate_limit_ms}ms"
        if cfg.rate_limit_ms else "off")

    section("Output")
    row("Directory",    cfg.output_dir)
    row("JSON",         cfg.save_json)
    row("CSV",          cfg.save_csv)
    row("TXT",          cfg.save_txt)
    row("HTML",         cfg.save_html)

    print()
    if not _prompt_bool("Edit settings?"):
        return

    section("DNS")
    cfg.dns_servers = _prompt_list(
        "DNS servers (comma-sep)", cfg.dns_servers)
    cfg.timeout     = _prompt_float("Timeout (s)", cfg.timeout)
    cfg.threads     = _prompt_int("Threads", cfg.threads, 1, 500)
    cfg.retries     = _prompt_int("Retries", cfg.retries, 0, 5)

    section("Record Types")
    cfg.check_dnssec = _prompt_bool("DNSSEC?",     cfg.check_dnssec)
    cfg.query_cname  = _prompt_bool("CNAME?",      cfg.query_cname)
    cfg.query_mx     = _prompt_bool("MX?",         cfg.query_mx)
    cfg.query_txt    = _prompt_bool("TXT?",        cfg.query_txt)
    cfg.query_aaaa   = _prompt_bool("AAAA (IPv6)?",cfg.query_aaaa)
    cfg.query_ns     = _prompt_bool("NS?",         cfg.query_ns)
    cfg.query_soa    = _prompt_bool("SOA?",        cfg.query_soa)
    cfg.query_ptr    = _prompt_bool("PTR reverse?",cfg.query_ptr)

    section("Features")
    cfg.wildcard_det  = _prompt_bool("Wildcard detection?",  cfg.wildcard_det)
    cfg.zone_transfer = _prompt_bool("Zone transfer?",       cfg.zone_transfer)
    cfg.http_probe    = _prompt_bool("HTTP probe?",          cfg.http_probe)
    cfg.port_scan     = _prompt_bool("Port scan?",           cfg.port_scan)
    if cfg.port_scan:
        raw_ports      = _prompt("Ports (comma-sep)",
                                  ",".join(str(p) for p in cfg.port_list))
        try:
            cfg.port_list = [int(x.strip()) for x in raw_ports.split(",") if x.strip()]
        except ValueError:
            pass
    cfg.cloud_detect  = _prompt_bool("Cloud/CDN detection?", cfg.cloud_detect)
    cfg.rate_limit_ms = _prompt_int("Rate limit ms (0=off)", cfg.rate_limit_ms,
                                    0, 10000)

    section("Output")
    cfg.output_dir = _prompt("Output directory", cfg.output_dir)
    cfg.save_json  = _prompt_bool("Save JSON?", cfg.save_json)
    cfg.save_csv   = _prompt_bool("Save CSV?",  cfg.save_csv)
    cfg.save_txt   = _prompt_bool("Save TXT?",  cfg.save_txt)
    cfg.save_html  = _prompt_bool("Save HTML?", cfg.save_html)

    print()
    ok("Settings saved.")
