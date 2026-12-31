# ODNSHuntX — DNSSEC Audit & Advanced Subdomain Discovery
# A DNSSEC-first DNS reconnaissance suite: threaded subdomain
# brute-force, a full DNSSEC chain-of-trust audit (DS / DNSKEY /
# RRSIG / AD flag / NSEC / NSEC3) scored A–F, CAA auditing, IPv4/IPv6
# wildcard detection, AXFR zone-transfer attempts, full record
# resolution (A/AAAA/CNAME/MX/TXT/NS/SOA/PTR), cloud/CDN fingerprint,
# HTTP probing, a light port scan, permutation and reverse-DNS
# modules, and JSON/CSV/TXT/HTML reports. Needs dnspython (requests
# optional for HTTP probing).

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
