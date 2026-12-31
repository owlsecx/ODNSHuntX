from __future__ import annotations

from typing import List, Set

# ═════════════════════════════════════════════════════════════════════════════
#   WORDLIST / PERMUTATION GENERATOR
# ═════════════════════════════════════════════════════════════════════════════

_PERM_PREFIXES = [
    "dev", "staging", "stage", "test", "qa", "uat", "prod",
    "admin", "portal", "dashboard", "api", "api2", "api-v2",
    "v1", "v2", "v3", "beta", "alpha",
    "app", "apps", "mobile", "m",
    "mail", "smtp", "mx", "webmail", "email",
    "ftp", "sftp", "ssh", "vpn", "remote",
    "www", "web", "www2",
    "cdn", "static", "assets", "media", "images", "img",
    "blog", "docs", "help", "support", "status",
    "shop", "store", "checkout",
    "login", "auth", "sso", "oauth",
    "db", "database", "mysql", "postgres", "mongo", "redis",
    "internal", "intranet", "corp", "private",
    "git", "gitlab", "github", "jira", "jenkins", "ci",
    "monitoring", "grafana", "kibana", "elastic",
    "s3", "bucket", "backup", "archive",
    "ns1", "ns2", "dns", "dns1", "dns2",
    "mx1", "mx2", "mail1", "mail2",
    "proxy", "lb", "haproxy", "nginx",
    "old", "new", "legacy", "deprecated",
    "eu", "us", "ap", "uk", "fr", "de",
    "east", "west", "north", "south",
]


def generate_permutations(domain: str) -> List[str]:
    """Generate a smart permutation wordlist for domain."""
    base = domain.split(".")[0]
    words: Set[str] = set(_PERM_PREFIXES)
    for pfx in _PERM_PREFIXES:
        words.add(f"{pfx}-{base}")
        words.add(f"{base}-{pfx}")
        words.add(f"{pfx}.{base}")
    for i in range(1, 5):
        words.update([f"{base}{i}", f"www{i}", f"api{i}",
                      f"mail{i}", f"ns{i}", f"mx{i}"])
    return sorted(words)
