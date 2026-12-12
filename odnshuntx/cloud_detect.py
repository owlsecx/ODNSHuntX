from __future__ import annotations

from typing import Dict, List, Optional, Tuple

# ═════════════════════════════════════════════════════════════════════════════
#   CLOUD / CDN PROVIDER MAP
# ═════════════════════════════════════════════════════════════════════════════

CLOUD_RANGES: List[Tuple[str, str]] = []   # populated lazily
CLOUD_CNAME_PATTERNS: Dict[str, str] = {
    "amazonaws.com":        "AWS",
    "cloudfront.net":       "AWS CloudFront",
    "s3.amazonaws.com":     "AWS S3",
    "azure.com":            "Azure",
    "azurewebsites.net":    "Azure",
    "azureedge.net":        "Azure CDN",
    "cloudflare.com":       "Cloudflare",
    "cdn.cloudflare.net":   "Cloudflare",
    "fastly.net":           "Fastly",
    "akamaiedge.net":       "Akamai",
    "akamaized.net":        "Akamai",
    "edgesuite.net":        "Akamai",
    "googleplex.com":       "Google",
    "googleapis.com":       "Google",
    "googleusercontent.com":"Google",
    "heroku.com":           "Heroku",
    "herokudns.com":        "Heroku",
    "github.io":            "GitHub Pages",
    "netlify.com":          "Netlify",
    "netlify.app":          "Netlify",
    "vercel.app":           "Vercel",
    "now.sh":               "Vercel",
    "pantheon.io":          "Pantheon",
    "wpengine.com":         "WP Engine",
    "shopify.com":          "Shopify",
    "myshopify.com":        "Shopify",
}


def detect_cloud_from_cname(cname: Optional[str]) -> str:
    if not cname:
        return ""
    cname_lower = cname.lower()
    for pattern, provider in CLOUD_CNAME_PATTERNS.items():
        if pattern in cname_lower:
            return provider
    return ""
