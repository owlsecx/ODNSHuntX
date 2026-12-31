from __future__ import annotations

import logging

# ─── LOGGING ─────────────────────────────────────────────────────────────────


def _setup_logger() -> logging.Logger:
    """Attach a safe file handler under /tmp; never pollute the CWD."""
    lg = logging.getLogger("ODNSHuntX")
    lg.setLevel(logging.WARNING)
    if lg.handlers:
        return lg
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
    try:
        fh = logging.FileHandler("/tmp/odnshuntx_errors.log", mode="a", encoding="utf-8")
        fh.setFormatter(fmt)
        lg.addHandler(fh)
    except Exception:
        lg.addHandler(logging.NullHandler())
    return lg


log = _setup_logger()
