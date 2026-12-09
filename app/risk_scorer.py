"""Deterministic 0-100 Enterprise GRC Risk & Compliance Scorer."""

from __future__ import annotations

import math
from typing import Any

SEVERITY_WEIGHTS: dict[str, float] = {
    "CRITICAL": 20.0,
    "HIGH": 10.0,
    "MEDIUM": 5.0,
    "LOW": 2.0,
}


def _score_bucket(findings: list[dict[str, Any]], cap: float) -> float:
    """Compute diminishing-returns risk points up to a category cap."""
    if not findings:
        return 0.0
    raw = sum(SEVERITY_WEIGHTS.get(str(f.get("severity", "MEDIUM")).upper(), 5.0) for f in findings)
    # Smooth saturation so multiple critical issues push close to cap without overflowing
    return round(min(cap, cap * (1.0 - math.exp(-raw / (cap * 0.85)))), 2)


def calculate_risk_score(
    pii_result: dict[str, Any] | None = None,
    opa_result: dict[str, Any] | None = None,
    llm_result: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Calculate unified 0-100 Risk Score and Compliance Score across executed audit engines.

    - Risk Score: 0 (no risk) to 100 (maximum risk).
    - Compliance Score: 100 - Risk Score.
    - When only a subset of audit engines is executed, scores normalize over active engine weights
      so a single critical PII or OPA failure still registers accurately.
    """
    active_weights = 0.0
    weighted_points = 0.0

    pii_points = 0.0
    opa_points = 0.0
    llm_points = 0.0

    if pii_result is not None:
        active_weights += 40.0
        # Deduplicate repeated identical entity rows slightly by combining unique entity types + volume
        pii_findings = pii_result.get("findings", [])
        entity_counts = pii_result.get("entity_counts", {})
        if pii_findings:
            unique_type_raw = sum(
                SEVERITY_WEIGHTS.get(
                    "CRITICAL" if etype in {"IN_AADHAAR", "IN_PAN", "CREDIT_CARD"} else "HIGH",
                    5.0,
                )
                for etype in entity_counts
            )
            volume_bonus = min(15.0, 4.0 * math.log1p(len(pii_findings)))
            pii_points = round(min(40.0, unique_type_raw + volume_bonus), 2)
        weighted_points += pii_points

    if opa_result is not None:
        active_weights += 40.0
        opa_points = _score_bucket(opa_result.get("findings", []), cap=40.0)
        weighted_points += opa_points

    if llm_result is not None:
        active_weights += 20.0
        llm_points = _score_bucket(llm_result.get("findings", []), cap=20.0)
        weighted_points += llm_points

    if active_weights == 0.0:
        risk_score = 0.0
    else:
        risk_score = round(min(100.0, (weighted_points / active_weights) * 100.0), 2)

    compliance_score = round(max(0.0, 100.0 - risk_score), 2)

    if risk_score >= 70.0:
        risk_level = "CRITICAL"
        status = "FAIL"
    elif risk_score >= 45.0:
        risk_level = "HIGH"
        status = "FAIL"
    elif risk_score >= 20.0:
        risk_level = "MEDIUM"
        status = "WARN"
    else:
        risk_level = "LOW"
        status = "PASS"

    return {
        "risk_score": risk_score,
        "compliance_score": compliance_score,
        "risk_level": risk_level,
        "status": status,
        "breakdown": {
            "pii_risk_points": pii_points,
            "pii_max_points": 40.0 if pii_result is not None else 0.0,
            "opa_risk_points": opa_points,
            "opa_max_points": 40.0 if opa_result is not None else 0.0,
            "llm_risk_points": llm_points,
            "llm_max_points": 20.0 if llm_result is not None else 0.0,
        },
    }
