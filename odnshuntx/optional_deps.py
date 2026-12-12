from __future__ import annotations

# dnspython powers all DNS work; requests is optional (HTTP banner grab).
# Both are guarded so the package imports even when they are absent.

# ── dnspython ────────────────────────────────────────────────────────────────
try:
    import dns  # noqa: F401  (top-level package, used as dns.* at call time)
    import dns.exception
    import dns.flags
    import dns.message
    import dns.name
    import dns.query
    import dns.rdatatype
    import dns.resolver
    import dns.reversename
    import dns.zone
    DNS_OK = True
except ImportError:
    dns = None
    DNS_OK = False

# ── requests (optional — used for HTTP banner grab) ──────────────────────────
try:
    import requests
    requests.packages.urllib3.disable_warnings()  # type: ignore
    REQUESTS_OK = True
except ImportError:
    requests = None
    REQUESTS_OK = False
