from __future__ import annotations

from typing import List

from .config_model import ODNSHuntConfig
from .result_model import DNSResult

# ═════════════════════════════════════════════════════════════════════════════
#   GLOBAL STATE
#   Reassigned at runtime, so modules access via qualified names
#   (state.CFG / state.LAST_RESULTS / state.LAST_DOMAIN / state.SCAN_HISTORY).
# ═════════════════════════════════════════════════════════════════════════════

CFG            = ODNSHuntConfig()
LAST_RESULTS:  List[DNSResult] = []
LAST_DOMAIN:   str             = ""
SCAN_HISTORY:  List[dict]      = []   # {domain, count, elapsed, ts}
