from __future__ import annotations

import random
import socket
import string
import threading
import time
from typing import Dict, List, Optional, Tuple

from .cloud_detect import detect_cloud_from_cname
from .config_model import ODNSHuntConfig
from .logging_setup import log
from .optional_deps import dns
from .result_model import DNSResult

# ═════════════════════════════════════════════════════════════════════════════
#   DNS ENGINE
# ═════════════════════════════════════════════════════════════════════════════


class DNSEngine:
    def __init__(self, cfg: ODNSHuntConfig):
        self.cfg      = cfg
        self._lock    = threading.Lock()
        self._resolvers: List["dns.resolver.Resolver"] = []
        self._resolver_idx = 0
        for srv in cfg.dns_servers:
            r = dns.resolver.Resolver(configure=False)
            r.nameservers  = [srv]
            r.timeout      = cfg.timeout
            r.lifetime     = cfg.timeout * 3
            self._resolvers.append(r)
        if not self._resolvers:
            r = dns.resolver.Resolver()
            r.timeout  = cfg.timeout
            r.lifetime = cfg.timeout * 3
            self._resolvers.append(r)

    # ── round-robin resolver ──────────────────────────────────────────────────
    def _resolver(self) -> "dns.resolver.Resolver":
        with self._lock:
            r = self._resolvers[self._resolver_idx % len(self._resolvers)]
            self._resolver_idx += 1
        return r

    # ── query with retry ──────────────────────────────────────────────────────
    def _query(self, name: str, rtype: str, want_dnssec: bool = False):
        """Resolve with optional DNSSEC DO-bit (dnspython 2.3 compatible)."""
        last_exc = None
        for attempt in range(max(1, self.cfg.retries)):
            try:
                resolver = self._resolver()
                if want_dnssec:
                    # dnspython 2.3: enable EDNS(0) + DO flag instead of want_dnssec=
                    try:
                        resolver.use_edns(0, dns.flags.DO, 4096)
                    except Exception:
                        try:
                            resolver.use_edns(edns=0, ednsflags=dns.flags.DO, payload=4096)
                        except Exception:
                            pass
                return resolver.resolve(name, rtype)
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer,
                    dns.resolver.NoNameservers):
                raise
            except dns.exception.Timeout as e:
                last_exc = e
                continue
            except Exception as e:
                last_exc = e
                break
        raise last_exc or Exception("query failed")

    # ── wildcard detection ────────────────────────────────────────────────────
    def detect_wildcard(self, domain: str) -> Optional[str]:
        rand = "".join(random.choices(string.ascii_lowercase + string.digits, k=18))
        test = f"{rand}.{domain}"
        try:
            ans = self._query(test, "A")
            return str(ans[0].address)
        except Exception:
            return None

    def detect_wildcard_v6(self, domain: str) -> Optional[str]:
        rand = "".join(random.choices(string.ascii_lowercase + string.digits, k=18))
        test = f"{rand}.{domain}"
        try:
            ans = self._query(test, "AAAA")
            return str(ans[0].address)
        except Exception:
            return None

    # ── individual record queries ─────────────────────────────────────────────
    def _query_a(self, fqdn: str) -> Tuple[List[str], int]:
        try:
            ans = self._query(fqdn, "A")
            ips = [str(r.address) for r in ans]
            ttl = ans.rrset.ttl if ans.rrset else 0
            return ips, int(ttl)
        except Exception:
            return [], 0

    def _query_aaaa(self, fqdn: str) -> List[str]:
        try:
            ans = self._query(fqdn, "AAAA")
            return [str(r.address) for r in ans]
        except Exception:
            return []

    def _query_cname(self, fqdn: str) -> Optional[str]:
        try:
            ans = self._query(fqdn, "CNAME")
            return str(ans[0].target).rstrip(".")
        except Exception:
            return None

    def _query_mx(self, fqdn: str) -> List[str]:
        try:
            ans = self._query(fqdn, "MX")
            return sorted(
                [str(r.exchange).rstrip(".") for r in ans],
                key=lambda x: x
            )
        except Exception:
            return []

    def _query_txt(self, fqdn: str) -> List[str]:
        try:
            ans = self._query(fqdn, "TXT")
            result = []
            for r in ans:
                parts = [b.decode("utf-8", errors="replace") for b in r.strings]
                result.append("".join(parts))
            return result
        except Exception:
            return []

    def _query_ns(self, fqdn: str) -> List[str]:
        try:
            ans = self._query(fqdn, "NS")
            return [str(r.target).rstrip(".") for r in ans]
        except Exception:
            return []

    def _query_soa(self, fqdn: str) -> Optional[str]:
        try:
            ans = self._query(fqdn, "SOA")
            r   = ans[0]
            return (f"{r.mname} {r.rname} serial={r.serial} "
                    f"refresh={r.refresh} retry={r.retry}")
        except Exception:
            return None

    def _query_ptr(self, ip: str) -> Optional[str]:
        try:
            rev  = dns.reversename.from_address(ip)
            ans  = self._query(str(rev), "PTR")
            return str(ans[0].target).rstrip(".")
        except Exception:
            return None

    def _check_dnssec(self, fqdn: str) -> str:
        """Heuristic DNSSEC status: RRSIG on A, else DNSKEY/DS presence."""
        try:
            ans = self._query(fqdn, "A", want_dnssec=True)
            if ans.response:
                for rrset in list(ans.response.answer) + list(ans.response.authority) + list(ans.response.additional):
                    if rrset.rdtype == dns.rdatatype.RRSIG:
                        return "SECURE"
                    # AD flag set by validating resolver
                try:
                    if ans.response.flags & dns.flags.AD:
                        return "SECURE"
                except Exception:
                    pass
            # Fall back: DNSKEY at apex-ish name
            try:
                key_ans = self._query(fqdn, "DNSKEY", want_dnssec=True)
                if key_ans:
                    return "SECURE"
            except Exception:
                pass
            return "INSECURE"
        except dns.resolver.NoAnswer:
            return "N/A"
        except dns.resolver.NXDOMAIN:
            return "NXDOMAIN"
        except dns.exception.Timeout:
            return "TIMEOUT"
        except Exception as e:
            log.debug(f"DNSSEC check failed for {fqdn}: {e}")
            return "ERROR"

    def dnssec_chain_audit(self, domain: str) -> Dict[str, object]:
        """
        Deep DNSSEC chain audit for a domain apex:
        NS, DS (parent), DNSKEY, RRSIG, NSEC/NSEC3 presence, CAA.
        """
        audit: Dict[str, object] = {
            "domain": domain,
            "ns": [],
            "dnskey": [],
            "ds": [],
            "rrsig_present": False,
            "ad_flag": False,
            "nsec": False,
            "nsec3": False,
            "caa": [],
            "issues": [],
            "score": 0,
            "grade": "F",
        }
        try:
            audit["ns"] = self._query_ns(domain)
        except Exception:
            audit["ns"] = []
        if not audit["ns"]:
            audit["issues"].append("No NS records — cannot validate delegation")

        # DNSKEY
        try:
            ans = self._query(domain, "DNSKEY", want_dnssec=True)
            keys = []
            for r in ans:
                flags = getattr(r, "flags", 0)
                proto = getattr(r, "protocol", 0)
                algo  = getattr(r, "algorithm", 0)
                role = "KSK" if int(flags) & 0x100 else "ZSK"
                keys.append(f"{role} flags={flags} proto={proto} algo={algo}")
            audit["dnskey"] = keys
            if keys:
                audit["score"] = int(audit["score"]) + 30
            if ans.response:
                for rrset in ans.response.answer:
                    if rrset.rdtype == dns.rdatatype.RRSIG:
                        audit["rrsig_present"] = True
                try:
                    if ans.response.flags & dns.flags.AD:
                        audit["ad_flag"] = True
                        audit["score"] = int(audit["score"]) + 20
                except Exception:
                    pass
        except Exception as e:
            audit["issues"].append(f"DNSKEY query failed: {e}")

        if audit["rrsig_present"]:
            audit["score"] = int(audit["score"]) + 20
        elif audit["dnskey"]:
            audit["issues"].append("DNSKEY present but no RRSIG seen in answer")

        # DS at parent (best-effort via resolver)
        try:
            ans = self._query(domain, "DS")
            ds_list = []
            for r in ans:
                ds_list.append(
                    f"key_tag={getattr(r,'key_tag', '?')} "
                    f"algo={getattr(r,'algorithm','?')} "
                    f"digest_type={getattr(r,'digest_type','?')}"
                )
            audit["ds"] = ds_list
            if ds_list:
                audit["score"] = int(audit["score"]) + 20
            else:
                audit["issues"].append("No DS record at parent — chain of trust broken/absent")
        except dns.resolver.NoAnswer:
            audit["issues"].append("No DS record at parent — domain likely unsigned")
        except Exception as e:
            audit["issues"].append(f"DS query failed: {e}")

        # NSEC / NSEC3
        try:
            ans = self._query(domain, "NSEC")
            if ans:
                audit["nsec"] = True
        except Exception:
            pass
        try:
            ans = self._query(domain, "NSEC3PARAM")
            if ans:
                audit["nsec3"] = True
                audit["score"] = int(audit["score"]) + 5
        except Exception:
            pass

        # CAA
        try:
            ans = self._query(domain, "CAA")
            caa = []
            for r in ans:
                caa.append(str(r))
            audit["caa"] = caa
            if caa:
                audit["score"] = int(audit["score"]) + 5
            else:
                audit["issues"].append("No CAA records — any CA may issue certificates")
        except dns.resolver.NoAnswer:
            audit["issues"].append("No CAA records — any CA may issue certificates")
        except Exception:
            pass

        score = min(100, int(audit["score"]))
        audit["score"] = score
        audit["grade"] = (
            "A" if score >= 85 else "B" if score >= 70 else
            "C" if score >= 50 else "D" if score >= 30 else "F"
        )
        if score == 0 and not audit["dnskey"] and not audit["ds"]:
            audit["issues"].append("Domain appears unsigned (no DNSKEY/DS)")
        return audit

    def query_caa(self, domain: str) -> List[str]:
        try:
            ans = self._query(domain, "CAA")
            return [str(r) for r in ans]
        except Exception:
            return []

    # ── zone transfer ─────────────────────────────────────────────────────────
    def attempt_zone_transfer(self, domain: str) -> Dict[str, List[str]]:
        """
        Attempt AXFR zone transfer on all authoritative NS.
        Returns {ns: [records]} on success, empty dict otherwise.
        """
        results: Dict[str, List[str]] = {}
        ns_list = self._query_ns(domain)
        if not ns_list:
            return results
        for ns in ns_list:
            try:
                ns_ip = socket.gethostbyname(ns)
                z = dns.zone.from_xfr(
                    dns.query.xfr(ns_ip, domain,
                                  timeout=self.cfg.timeout * 2)
                )
                records = []
                for name, node in z.nodes.items():
                    for rdataset in node.rdatasets:
                        records.append(
                            f"{name}  {rdataset.ttl}  "
                            f"{dns.rdatatype.to_text(rdataset.rdtype)}  "
                            + "  ".join(str(r) for r in rdataset)
                        )
                if records:
                    results[ns] = records
            except Exception:
                pass
        return results

    # ── full lookup ───────────────────────────────────────────────────────────
    def lookup(self, fqdn: str,
               wildcard_ip: Optional[str]   = None,
               wildcard_ip6: Optional[str]  = None) -> Optional[DNSResult]:
        """
        Full DNS lookup for one FQDN.
        Returns DNSResult or None if completely unresolvable.
        """
        if self.cfg.rate_limit_ms > 0:
            time.sleep(self.cfg.rate_limit_ms / 1000.0)

        result = DNSResult(subdomain=fqdn)

        # ── A records ──────────────────────────────────────
        ips, ttl = self._query_a(fqdn)

        # ── CNAME fallback ─────────────────────────────────
        if not ips:
            cname = self._query_cname(fqdn)
            if cname:
                result.cname = cname
                ips, ttl = self._query_a(cname)
                if not ips and self.cfg.query_aaaa:
                    v6 = self._query_aaaa(cname)
                    result.aaaa_records = v6
            if not ips and not result.aaaa_records:
                # Try AAAA directly
                if self.cfg.query_aaaa:
                    v6 = self._query_aaaa(fqdn)
                    if v6:
                        result.aaaa_records = v6
                    else:
                        return None
                else:
                    return None

        result.a_records = ips
        result.ttl       = ttl

        # ── IPv6 ───────────────────────────────────────────
        if self.cfg.query_aaaa and not result.aaaa_records:
            result.aaaa_records = self._query_aaaa(fqdn)

        # ── Wildcard detection ──────────────────────────────
        if wildcard_ip and wildcard_ip in ips:
            result.wildcard = True
            result.dnssec   = "WILDCARD"
            return result
        if wildcard_ip6 and wildcard_ip6 in result.aaaa_records:
            result.wildcard = True
            result.dnssec   = "WILDCARD"
            return result

        # ── Optional records ────────────────────────────────
        if self.cfg.query_cname and not result.cname:
            result.cname = self._query_cname(fqdn)
        if self.cfg.query_mx:
            result.mx = self._query_mx(fqdn)
        if self.cfg.query_txt:
            result.txt = self._query_txt(fqdn)
        if self.cfg.query_ns:
            result.ns  = self._query_ns(fqdn)
        if self.cfg.query_soa:
            result.soa = self._query_soa(fqdn)

        # ── PTR reverse ─────────────────────────────────────
        if self.cfg.query_ptr and result.a_records:
            result.ptr = self._query_ptr(result.a_records[0])

        # ── DNSSEC ──────────────────────────────────────────
        if self.cfg.check_dnssec:
            result.dnssec = self._check_dnssec(fqdn)
        else:
            result.dnssec = "INSECURE"

        # ── Cloud provider ──────────────────────────────────
        if self.cfg.cloud_detect:
            result.cloud = detect_cloud_from_cname(result.cname)

        return result
