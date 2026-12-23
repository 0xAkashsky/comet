"""Spend meter: list prices per million tokens, applied to the usage each call reports.

A meter, never a budget: it shows where money goes (per call, stage, lead and scan) and changes no decision.
Prices are Cursor's published on-demand rates; plan allowances are separate."""

import json
import os
from pathlib import Path
import threading

from .state import token_counts

# (input, cached input, output) USD per million tokens.
PRICES = {
    "composer-2.5": {"standard": (0.50, 0.20, 2.50), "fast": (3.00, 0.50, 15.00)},
    "composer-2": {"standard": (0.50, 0.20, 2.50), "fast": (1.50, 0.35, 7.50)},
}


# Prices for any other provider's models, supplied by the user because list prices change and differ by endpoint:
# ~/.config/comet2/prices.json (or COMET_PRICES_FILE) as {"model-id": {"input": 1.25, "cached_input": 0.125,
# "output": 10.0}} USD per million tokens. Read again when the file changes. Cursor's table above always wins.
_CUSTOM = {"key": None, "prices": {}}
_CUSTOM_LOCK = threading.Lock()


def prices_file():
    override = os.environ.get("COMET_PRICES_FILE")
    return Path(override) if override else Path.home() / ".config/comet2/prices.json"


def custom_prices():
    path = prices_file()
    try:stamp = (str(path), path.stat().st_mtime_ns)
    except OSError:return {}
    with _CUSTOM_LOCK:
        if _CUSTOM["key"] == stamp:return _CUSTOM["prices"]
        prices = {}
        try:raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):raw = {}
        for model, row in (raw.items() if isinstance(raw, dict) else []):
            try:
                rates = (float(row["input"]), float(row.get("cached_input", row["input"])), float(row["output"]))
            except (KeyError, TypeError, ValueError, AttributeError):continue
            if min(rates) >= 0:prices[str(model)] = rates
        _CUSTOM.update(key=stamp, prices=prices)
        return prices


def priced(model):
    """True when a call to this model can be priced (and so counted against dollar budgets)."""
    return str(model or "") in PRICES or str(model or "") in custom_prices()


def tier(params):
    for p in params or []:
        if isinstance(p, dict) and p.get("id") == "fast":
            return "fast" if str(p.get("value")).lower() in ("true", "1") else "standard"
    return "standard"


def tokens(usage):
    """(uncached input, cached input, output) from either SDK spelling."""
    counts = token_counts(usage)
    if counts is None:return None
    cached = counts["cache_read_tokens"]
    return counts["input_tokens"] - cached, cached, counts["output_tokens"]


def call_cost(model, params, usage):
    """USD at list price, or None for unknown models or incomplete usage."""
    table = PRICES.get(str(model or ""))
    if table:rate_in, rate_cached, rate_out = table[tier(params)]
    else:
        custom = custom_prices().get(str(model or ""))
        if not custom:return None
        rate_in, rate_cached, rate_out = custom
    measured = tokens(usage)
    if measured is None:return None
    uncached, cached, out = measured
    return round((uncached * rate_in + cached * rate_cached + out * rate_out) / 1_000_000, 6)
