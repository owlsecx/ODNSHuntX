from __future__ import annotations

import json
from pathlib import Path

from . import session_state as state
from .colour_design_system import C, color
from .dns_engine import DNSEngine
from .helpers import (
    _prompt, _validate_domain, err, nfo, ok, print_header, row, section, warn,
)
from .optional_deps import DNS_OK

# ═════════════════════════════════════════════════════════════════════════════
#   MODULE: DNSSEC CHAIN AUDIT  (NEW v1.1)
# ═════════════════════════════════════════════════════════════════════════════


def module_dnssec_audit():
    print_header("DNSSEC Chain Audit", "DS · DNSKEY · RRSIG · NSEC/NSEC3 · CAA")
    if not DNS_OK:
        err("dnspython required — pip install dnspython")
        return
    domain = _prompt("Domain (apex)", state.LAST_DOMAIN or "")
    domain = domain.lower().strip().rstrip(".")
    if not domain or not _validate_domain(domain):
        err("Invalid domain")
        return
    eng = DNSEngine(state.CFG)
    nfo(f"Auditing DNSSEC chain for {domain}…")
    audit = eng.dnssec_chain_audit(domain)
    gcol = {"A": C.GREEN, "B": C.TEAL, "C": C.YELLOW, "D": C.ORANGE, "F": C.RED}.get(
        str(audit["grade"]), C.WHITE)
    section("Score")
    row("Domain", audit["domain"])
    row("Grade", f"{audit['grade']} ({audit['score']}/100)", val_color=gcol)
    row("AD flag", "yes" if audit["ad_flag"] else "no",
        val_color=C.GREEN if audit["ad_flag"] else C.YELLOW)
    row("RRSIG seen", "yes" if audit["rrsig_present"] else "no",
        val_color=C.GREEN if audit["rrsig_present"] else C.YELLOW)
    row("NSEC", "yes" if audit["nsec"] else "no")
    row("NSEC3", "yes" if audit["nsec3"] else "no")
    section("NS")
    for ns in audit["ns"] or ["—"]:
        row("NS", ns)
    section("DNSKEY")
    if audit["dnskey"]:
        for k in audit["dnskey"]:
            row("KEY", k, val_color=C.GREEN)
    else:
        row("KEY", "none", val_color=C.RED)
    section("DS (parent)")
    if audit["ds"]:
        for d in audit["ds"]:
            row("DS", d, val_color=C.GREEN)
    else:
        row("DS", "none", val_color=C.RED)
    section("CAA")
    if audit["caa"]:
        for c_ in audit["caa"]:
            row("CAA", c_, val_color=C.GREEN)
    else:
        row("CAA", "none", val_color=C.YELLOW)
    if audit["issues"]:
        section("Issues")
        for issue in audit["issues"]:
            warn(str(issue))
    out = _prompt("Save JSON (Enter to skip)", "")
    if out:
        try:
            Path(out).write_text(json.dumps(audit, indent=2), encoding="utf-8")
            ok(f"Saved → {out}")
        except Exception as e:
            err(str(e))


# ═════════════════════════════════════════════════════════════════════════════
#   MODULE: CAA AUDIT  (NEW v1.1)
# ═════════════════════════════════════════════════════════════════════════════

def module_caa_audit():
    print_header("CAA Record Audit", "Certificate Authority Authorization")
    if not DNS_OK:
        err("dnspython required")
        return
    domain = _prompt("Domain", state.LAST_DOMAIN or "")
    domain = domain.lower().strip().rstrip(".")
    if not domain or not _validate_domain(domain):
        err("Invalid domain")
        return
    eng = DNSEngine(state.CFG)
    # Also check www and empty policy inheritance note
    targets = [domain, f"www.{domain}"]
    for t in targets:
        section(t)
        recs = eng.query_caa(t)
        if recs:
            for r in recs:
                ok(r)
        else:
            warn("No CAA — any public CA may issue for this name")
