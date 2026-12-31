from __future__ import annotations

from dataclasses import dataclass, field
from typing import List


@dataclass
class ODNSHuntConfig:
    # DNS
    dns_servers:  List[str]  = field(default_factory=lambda: ["8.8.8.8", "1.1.1.1"])
    timeout:      float      = 2.0
    threads:      int        = 75
    retries:      int        = 2
    # Record types
    check_dnssec: bool       = True
    query_cname:  bool       = True
    query_mx:     bool       = True
    query_txt:    bool       = True
    query_aaaa:   bool       = True
    query_ns:     bool       = True
    query_soa:    bool       = False
    query_ptr:    bool       = False
    # Features
    wildcard_det: bool       = True
    zone_transfer:bool       = True
    http_probe:   bool       = True
    port_scan:    bool       = False
    port_list:    List[int]  = field(default_factory=lambda: [80,443,8080,8443,22,21])
    cloud_detect: bool       = True
    # Output
    output_dir:   str        = "odnshuntx_results"
    save_json:    bool       = True
    save_csv:     bool       = True
    save_txt:     bool       = True
    save_html:    bool       = True
    # Misc
    show_wildcards:  bool    = True
    max_display:     int     = 200
    rate_limit_ms:   int     = 0    # ms delay between queries (0=off)
    recursive_enum:  bool    = False  # enumerate found CNAMEs recursively
    wordlist_generate: bool  = False  # generate wordlist from permutations
