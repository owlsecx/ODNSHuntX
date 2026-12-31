from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .colour_design_system import C
from .helpers import now_str

# ═════════════════════════════════════════════════════════════════════════════
#   DATA STRUCTURES
# ═════════════════════════════════════════════════════════════════════════════

DNSSEC_COLOR: Dict[str, str] = {
    "SECURE":   C.GREEN,
    "INSECURE": C.YELLOW,
    "NXDOMAIN": C.RED,
    "WILDCARD": C.ORANGE,
    "TIMEOUT":  C.DIM,
    "ERROR":    C.RED,
    "N/A":      C.DIM,
}


@dataclass
class DNSResult:
    subdomain:   str
    a_records:   List[str]       = field(default_factory=list)
    aaaa_records:List[str]       = field(default_factory=list)
    cname:       Optional[str]   = None
    mx:          List[str]       = field(default_factory=list)
    txt:         List[str]       = field(default_factory=list)
    ns:          List[str]       = field(default_factory=list)
    soa:         Optional[str]   = None
    ptr:         Optional[str]   = None
    dnssec:      str             = "N/A"
    wildcard:    bool            = False
    ttl:         int             = 0
    timestamp:   str             = field(default_factory=lambda: now_str())
    http_status: Optional[int]   = None
    http_title:  str             = ""
    http_server: str             = ""
    cloud:       str             = ""
    open_ports:  List[int]       = field(default_factory=list)
    zone_transfer_possible: bool = False

    @property
    def ip(self) -> str:
        return self.a_records[0] if self.a_records else (
               self.aaaa_records[0] if self.aaaa_records else "N/A")

    @property
    def all_ips(self) -> List[str]:
        return self.a_records + self.aaaa_records

    def to_dict(self) -> dict:
        return {
            "subdomain":    self.subdomain,
            "a_records":    self.a_records,
            "aaaa_records": self.aaaa_records,
            "cname":        self.cname,
            "mx":           self.mx,
            "txt":          self.txt,
            "ns":           self.ns,
            "soa":          self.soa,
            "ptr":          self.ptr,
            "dnssec":       self.dnssec,
            "wildcard":     self.wildcard,
            "ttl":          self.ttl,
            "timestamp":    self.timestamp,
            "http_status":  self.http_status,
            "http_title":   self.http_title,
            "http_server":  self.http_server,
            "cloud":        self.cloud,
            "open_ports":   self.open_ports,
            "zone_transfer_possible": self.zone_transfer_possible,
        }
