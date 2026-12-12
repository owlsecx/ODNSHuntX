from __future__ import annotations

import re
from typing import Optional, Tuple

from .optional_deps import REQUESTS_OK, requests

# ═════════════════════════════════════════════════════════════════════════════
#   HTTP PROBE
# ═════════════════════════════════════════════════════════════════════════════

_HTTP_TITLE_RE = re.compile(r'<title[^>]*>(.*?)</title>', re.IGNORECASE | re.DOTALL)


def http_probe(fqdn: str, timeout: float = 4.0) -> Tuple[Optional[int], str, str]:
    """
    Returns (status_code, page_title, server_header).
    Tries HTTPS first, then HTTP.
    """
    if not REQUESTS_OK:
        return None, "", ""
    headers = {
        "User-Agent": "Mozilla/5.0 ODNSHuntX/1.0 (+owlsec.org)"
    }
    for scheme in ("https", "http"):
        url = f"{scheme}://{fqdn}"
        try:
            r = requests.get(url, timeout=timeout,
                             verify=False, allow_redirects=True,
                             headers=headers)
            title = ""
            m = _HTTP_TITLE_RE.search(r.text[:8192])
            if m:
                title = re.sub(r'\s+', ' ', m.group(1)).strip()[:80]
            server = r.headers.get("Server", "")[:40]
            return r.status_code, title, server
        except Exception:
            continue
    return None, "", ""
