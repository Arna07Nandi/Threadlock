"""
Threadlock Agreement Continuity Diff Engine (Hardened — Zero Extra Dependencies)
Compares prior agreed terms vs. an incoming SOW/contract across 5 core dimensions:
  1. Price / Fee (supports currency symbols $50k / ₹1.5L AND bare labeled numbers like "Agreed 346477" / "Fee 4644")
  2. Revision Rounds (numbers & unlimited)
  3. Payment Terms (any increase like Net-15 -> Net-30, or any unagreed Net-45+)
  4. Usage / Perpetuity Rights (negation-aware)
  5. IP Ownership / Pre-existing Tools Grab (negation-aware)
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from compliance.legal_guard import LEGAL_DECISION_SUPPORT_DISCLAIMER


def _has_affirmative(text: str, pattern: str) -> bool:
    for m in re.finditer(pattern, text, flags=re.IGNORECASE):
        prefix = text[max(0, m.start() - 28):m.start()]
        if not re.search(r"\b(?:no|not|never|without|neither|nor|excludes?|excluding|cannot|won't)\b[^.,;:\n]*$", prefix, flags=re.IGNORECASE):
            return True
    return False


def _extract_money_minor(text: str) -> Optional[Dict[str, Any]]:
    # 1. Currency-prefixed amount ($5,000, ₹1.5L, Rs 50k, €2500.50)
    m = re.search(
        r"(₹|rs\.?|inr|\$|€|£)\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)\s*(k|l|lac|lakh|lakhs|m)?\b",
        text,
        flags=re.IGNORECASE,
    )
    if m:
        val = float(m.group(2).replace(",", ""))
        suf = (m.group(3) or "").lower()
        mult = 1000 if suf == "k" else 100000 if suf in ("l", "lac", "lakh", "lakhs") else 1000000 if suf == "m" else 1
        return {"raw": m.group(0).strip(), "minor": int(round(val * mult * 100))}

    # 2. Context-labeled bare number (e.g. "Agreed 346477", "Fee 4644", "Price: 50,000", "Total 1.5L")
    m2 = re.search(
        r"\b(?:agreed|fee|price|quote|quoted|total|budget|amount|cost|retainer|rate|pay|payout|invoice)\s*(?:is|of|:|=|at)?\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)\s*(k|l|lac|lakh|lakhs|m)?\b",
        text,
        flags=re.IGNORECASE,
    )
    if m2:
        val = float(m2.group(1).replace(",", ""))
        suf = (m2.group(2) or "").lower()
        mult = 1000 if suf == "k" else 100000 if suf in ("l", "lac", "lakh", "lakhs") else 1000000 if suf == "m" else 1
        raw_lbl = (m2.group(1) + (m2.group(2) or "")).strip()
        return {"raw": raw_lbl, "minor": int(round(val * mult * 100))}

    return None


def _extract_revisions(text: str) -> Optional[str]:
    if _has_affirmative(text, r"\bunlimited\b[^.\n]{0,20}\b(?:revisions?|edits?|rounds?)\b|\b(?:revisions?|edits?)\b[^.\n]{0,16}\b(?:remain\s+)?unlimited\b"):
        return "unlimited"
    m = re.search(r"\b(\d+|one|two|three|four|five)\s+(?:consolidated\s+)?(?:rounds?\s+of\s+)?(?:revisions?|edits?|rounds?)\b", text, flags=re.IGNORECASE)
    return m.group(1).lower() if m else None


def _extract_net_days(text: str) -> Optional[int]:
    m = re.search(r"\bnet[\s-]?(\d{1,3})\b", text, flags=re.IGNORECASE)
    return int(m.group(1)) if m else None


def compare_agreement_drift(prior_agreed: str, incoming_contract: str) -> Dict[str, Any]:
    drifts: List[Dict[str, str]] = []

    # 1. Price / Fee drift
    p_money = _extract_money_minor(prior_agreed)
    c_money = _extract_money_minor(incoming_contract)
    if p_money and c_money and p_money["minor"] != c_money["minor"]:
        drifts.append({
            "field": "Price / Fee",
            "severity": "HIGH",
            "agreed": p_money["raw"],
            "incoming": c_money["raw"],
            "note": f"Fee changed from {p_money['raw']} (agreed) to {c_money['raw']} (incoming contract).",
        })

    # 2. Revision limit drift
    p_rev = _extract_revisions(prior_agreed)
    c_rev = _extract_revisions(incoming_contract)
    if c_rev == "unlimited" and p_rev != "unlimited":
        drifts.append({
            "field": "Revisions",
            "severity": "HIGH",
            "agreed": f"{p_rev} rounds" if p_rev else "Limited / unspecified",
            "incoming": "Unlimited revisions",
            "note": "Incoming contract expanded revisions to unlimited.",
        })
    elif p_rev and c_rev and p_rev != c_rev:
        drifts.append({
            "field": "Revisions",
            "severity": "MEDIUM",
            "agreed": f"{p_rev} rounds",
            "incoming": f"{c_rev} rounds",
            "note": f"Revision cap drifted from {p_rev} to {c_rev}.",
        })

    # 3. Payment terms drift (catches Net-15 -> Net-30 AND any unagreed Net-45+)
    p_net = _extract_net_days(prior_agreed)
    c_net = _extract_net_days(incoming_contract)
    if c_net is not None and ((p_net is not None and c_net > p_net) or (p_net is None and c_net >= 45)):
        drifts.append({
            "field": "Payment Terms",
            "severity": "HIGH" if c_net >= 45 else "MEDIUM",
            "agreed": f"Net-{p_net}" if p_net is not None else "Faster / upfront terms",
            "incoming": f"Net-{c_net}",
            "note": f"Payment window stretched to Net-{c_net}.",
        })

    # 4. Usage / perpetuity drift
    perp_pat = r"\bperpetu(?:al|ity|ally)\b|\birrevocable\b|\bforever\b"
    if _has_affirmative(incoming_contract, perp_pat) and not _has_affirmative(prior_agreed, perp_pat):
        drifts.append({
            "field": "Usage Rights",
            "severity": "CRITICAL",
            "agreed": "Time-limited / standard license",
            "incoming": "Perpetual / irrevocable rights",
            "note": "Incoming contract added permanent/perpetual rights that were never agreed.",
        })

    # 5. IP ownership / pre-existing tools drift (retention-aware)
    ip_pat = r"\b(?:assigns?|transfers?|swaps?)\b[^.\n]{0,28}\b(?:all\s+)?(?:ip|intellectual\s+property)\b|\bpre-?existing\s+(?:tools?|code|ip|materials?)\b|\bwork[\s-]made[\s-]for[\s-]hire\b"
    ip_retain_pat = r"\b(?:retains?|keeps?|excludes?|owns?|reserves?)\b[^.\n]{0,30}\b(?:pre-?existing\s+(?:tools?|code|ip|materials?)|ip|intellectual\s+property)\b"
    prior_transferred_ip = _has_affirmative(prior_agreed, ip_pat) and not bool(re.search(ip_retain_pat, prior_agreed, re.I))
    incoming_transfers_ip = _has_affirmative(incoming_contract, ip_pat) and not bool(re.search(ip_retain_pat, incoming_contract, re.I))
    if incoming_transfers_ip and not prior_transferred_ip:
        drifts.append({
            "field": "IP Ownership",
            "severity": "CRITICAL",
            "agreed": "Deliverables only",
            "incoming": "All IP / pre-existing tools",
            "note": "Incoming contract claims broad IP or pre-existing tools not agreed earlier.",
        })

    return {
        "drift_detected": len(drifts) > 0,
        "drift_count": len(drifts),
        "drifts": drifts,
        "pushback_reply": generate_pushback_reply(drifts),
        "legal_disclaimer": LEGAL_DECISION_SUPPORT_DISCLAIMER,
    }


def generate_pushback_reply(drifts: List[Dict[str, str]]) -> str:
    """Drafts a calm, firm, ready-to-send email/Slack reply quoting exact drifted terms."""
    if not drifts:
        return ""
    lines = [
        "Hi — thanks for sending over the draft.",
        "",
        "Quick note before I sign: I spotted a couple of small mismatches compared to what we agreed earlier:",
    ]
    for d in drifts:
        lines.append(
            f"- {d['field']}: we agreed on {d['agreed'].rstrip('.,;')}, while the draft lists {d['incoming'].rstrip('.,;')}."
        )
    lines.extend([
        "",
        "Could we update these lines to match what we discussed? Once updated, I'll sign and get started right away.",
        "",
        "Thanks!",
    ])
    return "\n".join(lines)
