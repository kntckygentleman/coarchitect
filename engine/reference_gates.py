#!/usr/bin/env python3
"""Executable Reference Governance & Math Gates for Executive Blueprints (`reference_gates.py`).

Zero external dependencies (Python 3.9+ stdlib only). Demonstrates how numeric invariants
described in `blueprints/*.md` run in deterministic Python code outside LLM prose:
1. Quantitative slippage + penny-floor + 60/40 OOS + hypothesis graveyard gates (Blueprint 02).
2. Multi-brand compartment isolation, active-campaign cap, and JSON-LD SEO gates (Blueprint 03).
3. Rolling 180d/365d evidence recency and 28d perishable stability gates (Blueprint 04).
"""

from __future__ import annotations

from datetime import date
import json
import re
from typing import Any


def compute_execution_slippage(
    price: float,
    shares: float,
    *,
    spread_bps: float = 2.0,
    impact_bps: float = 1.5,
    min_per_share: float = 0.02,
) -> float:
    """Compute realistic execution drag combining bps spread/impact and a $0.02/share penny floor."""
    if price <= 0 or shares <= 0:
        raise ValueError("price and shares must be positive")
    bps_per_share = price * ((spread_bps + impact_bps) / 10_000.0)
    effective_per_share = max(bps_per_share, min_per_share)
    return round(effective_per_share * shares, 4)


def evaluate_oos_stage_gates(
    *,
    in_sample_n: int,
    oos_n: int,
    oos_profit_factor: float,
    oos_t_stat: float,
    param_hash: str,
    rejected_hashes: set[str] | frozenset[str] = frozenset(),
    min_is_ratio: float = 0.55,
    max_is_ratio: float = 0.65,
) -> dict[str, Any]:
    """Enforce 60/40 IS/OOS split, Stage 1 falsification (N>=25, PF>=1.25, t>=1.0), Stage 2 (N>=100), and graveyard dedupe."""
    if param_hash in rejected_hashes:
        return {"approved": False, "stage": "GRAVEYARD_BLOCKED", "reason": "Parameter hash already falsified."}
    total_n = in_sample_n + oos_n
    if total_n <= 0:
        return {"approved": False, "stage": "REJECTED", "reason": "Empty sample size."}
    is_ratio = in_sample_n / total_n
    if not (min_is_ratio <= is_ratio <= max_is_ratio):
        return {
            "approved": False,
            "stage": "SPLIT_VIOLATION",
            "reason": f"In-sample ratio {is_ratio:.2f} outside strict 60/40 split tolerance.",
        }
    if oos_n < 25:
        return {"approved": False, "stage": "INSUFFICIENT_OOS", "reason": f"OOS N={oos_n} < 25 minimum."}
    if oos_profit_factor < 1.25 or oos_t_stat < 1.0:
        return {
            "approved": False,
            "stage": "STAGE_1_FALSIFIED",
            "reason": f"Failed Stage 1 screen (PF={oos_profit_factor:.2f}, t={oos_t_stat:.2f}).",
        }
    stage = "STAGE_2_QUALIFIED" if total_n >= 100 else "PAPER_QUARANTINE"
    return {"approved": True, "stage": stage, "total_n": total_n, "oos_n": oos_n}


def audit_brand_compartment_payload(
    *,
    compartment: str,
    text: str,
    forbidden_map: dict[str, tuple[str, ...]],
    active_campaigns_in_compartment: int,
    sample_n: int = 0,
    conversions: int = 0,
) -> dict[str, Any]:
    """Enforce zero cross-brand leakage, 1-active-campaign cap per compartment, and valid conversion bounds."""
    errors: list[str] = []
    if compartment not in forbidden_map:
        errors.append(f"Unknown compartment '{compartment}'.")
    else:
        for term in forbidden_map[compartment]:
            if term and re.search(rf"\b{re.escape(term)}\b", text, re.IGNORECASE):
                errors.append(f"Cross-compartment leak detected: '{term}' forbidden in '{compartment}'.")
    if active_campaigns_in_compartment > 1:
        errors.append(f"Bandwidth cap exceeded: {active_campaigns_in_compartment} active campaigns in '{compartment}' (max 1).")
    if conversions < 0 or sample_n < 0 or conversions > sample_n:
        errors.append(f"Invalid metric bounds: conversions={conversions} vs sample_n={sample_n}.")
    return {"ok": not errors, "errors": errors}


def audit_html_seo_payload(
    html_text: str,
    allowed_schema_types: tuple[str, ...] | set[str],
) -> dict[str, Any]:
    """Verify title, meta description, h1, canonical link, 4 OpenGraph tags, and JSON-LD @type allowlist."""
    errors: list[str] = []
    low = html_text.lower()
    if not re.search(r"<title>\s*\S+.*?</title>", html_text, re.IGNORECASE | re.DOTALL):
        errors.append("Missing non-empty <title>.")
    if not re.search(r'<meta[^>]+name=["\']description["\'][^>]+content=["\'][^"\']+["\']', low):
        errors.append("Missing meta description.")
    if not re.search(r"<h1\b[^>]*>\s*\S+", html_text, re.IGNORECASE):
        errors.append("Missing <h1> heading.")
    if not re.search(r'<link[^>]+rel=["\']canonical["\'][^>]+href=["\']https?://[^"\']+["\']', low):
        errors.append("Missing canonical URL.")
    for og in ("og:title", "og:description", "og:type", "og:url"):
        if not re.search(rf'<meta[^>]+property=["\']{re.escape(og)}["\'][^>]+content=["\'][^"\']+["\']', low):
            errors.append(f"Missing OpenGraph tag '{og}'.")

    ld_blocks = re.findall(
        r'<script[^>]+type=["\']application/ld\+json["\'][^>]*>(.*?)</script>',
        html_text,
        re.IGNORECASE | re.DOTALL,
    )
    if not ld_blocks:
        errors.append("Missing JSON-LD script block.")
    found_types: list[str] = []
    allowed_set = set(allowed_schema_types)
    for blk in ld_blocks:
        try:
            obj = json.loads(blk.strip())
        except json.JSONDecodeError as exc:
            errors.append(f"Invalid JSON-LD block: {exc.msg}")
            continue
        graph_list = obj.get("@graph") if isinstance(obj, dict) else None
        items: list[Any] = graph_list if isinstance(graph_list, list) else (obj if isinstance(obj, list) else [obj])
        for item in items:
            if not isinstance(item, dict):
                continue
            raw_t = item.get("@type")
            types_here = raw_t if isinstance(raw_t, list) else ([raw_t] if raw_t else [])
            for t_val in types_here:
                t_str = str(t_val)
                found_types.append(t_str)
                if allowed_set and t_str not in allowed_set:
                    errors.append(f"Disallowed JSON-LD @type '{t_str}'.")

    return {"ok": not errors, "errors": errors, "schema_types": found_types}


def classify_evidence_recency(
    sample_date_iso: str,
    ref_date_iso: str,
    *,
    active_days: int = 180,
    max_days: int = 365,
) -> dict[str, Any]:
    """Classify empirical evidence into ACTIVE (<=180d), AGING (181-365d), or EXPIRED (>365d)."""
    sample_d = date.fromisoformat(sample_date_iso[:10])
    ref_d = date.fromisoformat(ref_date_iso[:10])
    age_days = (ref_d - sample_d).days
    if age_days < 0:
        raise ValueError("sample_date cannot be in the future relative to ref_date")
    if age_days <= active_days:
        tier = "ACTIVE"
        usable = True
    elif age_days <= max_days:
        tier = "AGING"
        usable = True
    else:
        tier = "EXPIRED"
        usable = False
    return {"tier": tier, "age_days": age_days, "usable_for_active_decisions": usable}


def check_perishable_inventory_cutoff(
    opened_date_iso: str,
    ref_date_iso: str,
    *,
    max_days: int = 28,
) -> dict[str, Any]:
    """Enforce hard rolling stability cutoff (<=28d) for time-sensitive supplies or reagents."""
    open_d = date.fromisoformat(opened_date_iso[:10])
    ref_d = date.fromisoformat(ref_date_iso[:10])
    age_days = (ref_d - open_d).days
    if age_days < 0:
        raise ValueError("opened_date cannot be in the future relative to ref_date")
    expired = age_days > max_days
    return {"age_days": age_days, "max_days": max_days, "expired": expired}
