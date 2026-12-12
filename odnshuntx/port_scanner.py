from __future__ import annotations

import socket
from typing import List

# ═════════════════════════════════════════════════════════════════════════════
#   PORT SCANNER (lightweight)
# ═════════════════════════════════════════════════════════════════════════════


def quick_port_scan(ip: str, ports: List[int], timeout: float = 1.5) -> List[int]:
    """Returns list of open ports."""
    open_ports: List[int] = []
    for port in ports:
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                open_ports.append(port)
        except Exception:
            pass
    return open_ports
