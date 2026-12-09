"""Automated pytest suite for GRC-Auditor engines and FastAPI endpoints."""

from __future__ import annotations

import io
import json

from fastapi.testclient import TestClient
from fpdf import FPDF
from fpdf.enums import XPos, YPos

from app.database import init_db
from app.llm_auditor import LlmPolicyAuditor
from app.main import app
from app.opa_client import OpaClient
from app.pii_scanner import PiiScannerService, is_valid_verhoeff
from app.risk_scorer import calculate_risk_score


def _build_test_csv_bytes() -> bytes:
    csv_text = (
        "customer_id,full_name,aadhaar_number,pan_card,email,mobile\n"
        "C1,Person One,4512 8934 7712,ABCDE1234F,one@example.in,+91 9876543210\n"
        "C2,Person Two,7821 4409 1123,BGHPN4821K,two@example.org,+91 9823456781\n"
    )
    return csv_text.encode("utf-8")


def _build_non_compliant_metadata() -> dict:
    return {
        "dataset_name": "test_asset",
        "environment": "staging",
        "criticality": "Critical",
        "data_classification": "Internal",
        "contains_personal_data": True,
        "pii_detected": True,
        "pii_masking_enabled": False,
        "consent_recorded": False,
        "purpose_limitation_documented": False,
        "encryption_at_rest": False,
        "encryption_in_transit": False,
        "encryption_algorithm": "SHA1",
        "retention_days": 1825,
        "legal_hold_exemption": False,
        "breach_notification_sla_hours": 168,
        "data_residency": "US",
        "cross_border_approved": False,
        "processes_childrens_data": False,
        "data_fiduciary_tier": "Significant",
        "dpo_appointed": False,
        "public_access_enabled": True,
        "rbac_enabled": False,
        "mfa_enforced": False,
        "audit_logging_enabled": False,
        "log_retention_days": 30,
        "backup_enabled": False,
        "third_party_shared": True,
        "vendor_dpa_signed": False,
    }


def _build_test_pdf_bytes() -> bytes:
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(0, 10, "VENDOR DATA HANDLING POLICY", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "", 10)
    pdf.multi_cell(
        pdf.epw,
        6,
        "We apply reasonable administrative safeguards across our environments and communicate "
        "with clients as determined appropriate by management once root cause analysis concludes.",
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    return bytes(pdf.output())


def test_verhoeff_checksum():
    prefix = "45128934771"
    valid_matches = [prefix + str(d) for d in range(10) if is_valid_verhoeff(prefix + str(d))]
    assert len(valid_matches) == 1
    assert is_valid_verhoeff(valid_matches[0]) is True
    assert is_valid_verhoeff("12345") is False


def test_pii_scanner_detects_indian_pii():
    scanner = PiiScannerService()
    sample = (
        "Customer record has PAN ABCDE1234F, Aadhaar 4512 8934 7712, "
        "email user@example.in and phone +91 9876543210."
    )
    res = scanner.scan_text(sample, anonymize=True)
    entities = set(res["entity_counts"].keys())
    assert "IN_PAN" in entities
    assert "IN_AADHAAR" in entities
    assert "EMAIL_ADDRESS" in entities
    assert "ABCDE1234F" not in res["anonymized_text"]
    assert "user@example.in" not in res["anonymized_text"]


def test_pii_scanner_csv_bytes():
    scanner = PiiScannerService()
    res = scanner.scan_csv_bytes(_build_test_csv_bytes(), filename="uploaded.csv")
    assert res["total_rows"] == 2
    assert res["affected_rows"] == 2
    assert res["total_findings"] >= 6
    assert "IN_AADHAAR" in res["entity_counts"]
    assert "IN_PAN" in res["entity_counts"]
    assert "EMAIL_ADDRESS" in res["entity_counts"]


def test_opa_local_fallback_non_compliant_vs_compliant():
    client = OpaClient(base_url="http://127.0.0.1:59999")
    bad_res = client.evaluate_metadata(_build_non_compliant_metadata(), allow_local_fallback=True)
    assert bad_res["evaluation_mode"] == "local_policy_fallback"
    assert bad_res["dpdp_compliant"] is False
    assert bad_res["iso27001_compliant"] is False
    assert bad_res["total_violations"] >= 10

    good_meta = {
        "dataset_name": "prod_encrypted_asset",
        "environment": "prod",
        "criticality": "High",
        "data_classification": "Restricted",
        "contains_personal_data": True,
        "pii_detected": True,
        "pii_masking_enabled": True,
        "consent_recorded": True,
        "purpose_limitation_documented": True,
        "encryption_at_rest": True,
        "encryption_in_transit": True,
        "encryption_algorithm": "AES-256-GCM",
        "retention_days": 180,
        "breach_notification_sla_hours": 6,
        "data_residency": "IN",
        "processes_childrens_data": False,
        "data_fiduciary_tier": "Significant",
        "dpo_appointed": True,
        "public_access_enabled": False,
        "rbac_enabled": True,
        "mfa_enforced": True,
        "audit_logging_enabled": True,
        "log_retention_days": 365,
        "backup_enabled": True,
        "third_party_shared": False,
    }
    good_res = client.evaluate_metadata(good_meta, allow_local_fallback=True)
    assert good_res["dpdp_compliant"] is True
    assert good_res["iso27001_compliant"] is True
    assert good_res["total_violations"] == 0


def test_llm_auditor_pdf_extraction_and_gap_fallback():
    auditor = LlmPolicyAuditor(base_url="http://127.0.0.1:59998")
    res = auditor.audit_pdf_bytes(_build_test_pdf_bytes(), filename="uploaded_policy.pdf", allow_heuristic_fallback=True)
    assert res["page_count"] >= 1
    assert res["char_count"] > 50
    assert res["analysis_mode"] == "heuristic_fallback"
    rule_ids = {f["rule_id"] for f in res["findings"]}
    assert "LLM-DPDP-BREACH-SLA" in rule_ids
    assert "LLM-DPDP-DPO" in rule_ids


def test_risk_scorer_bounds():
    clean = calculate_risk_score(
        pii_result={"findings": [], "entity_counts": {}},
        opa_result={"findings": []},
        llm_result={"findings": []},
    )
    assert clean["risk_score"] == 0.0
    assert clean["compliance_score"] == 100.0
    assert clean["status"] == "PASS"

    dirty = calculate_risk_score(
        pii_result={"findings": [{"severity": "CRITICAL"}] * 5, "entity_counts": {"IN_AADHAAR": 5, "IN_PAN": 5}},
        opa_result={"findings": [{"severity": "CRITICAL"}] * 4},
        llm_result={"findings": [{"severity": "CRITICAL"}, {"severity": "HIGH"}]},
    )
    assert 70.0 <= dirty["risk_score"] <= 100.0
    assert dirty["risk_level"] == "CRITICAL"
    assert dirty["status"] == "FAIL"


def test_fastapi_full_audit_and_exports():
    init_db()
    with TestClient(app) as client:
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"

        resp = client.post(
            "/api/v1/audit/full",
            data={"asset_name": "Pytest Uploaded Bundle"},
            files={
                "csv_file": ("uploaded.csv", io.BytesIO(_build_test_csv_bytes()), "text/csv"),
                "metadata_file": (
                    "metadata.json",
                    io.BytesIO(json.dumps(_build_non_compliant_metadata()).encode("utf-8")),
                    "application/json",
                ),
                "pdf_file": ("policy.pdf", io.BytesIO(_build_test_pdf_bytes()), "application/pdf"),
            },
        )
        assert resp.status_code == 200
        payload = resp.json()
        audit_id = payload["audit"]["id"]
        assert payload["audit"]["risk_level"] == "CRITICAL"
        assert payload["audit"]["pii_count"] >= 6
        assert payload["audit"]["opa_violation_count"] >= 10
        assert payload["audit"]["llm_gap_count"] >= 3

        csv_exp = client.get(f"/api/v1/audits/{audit_id}/export/csv")
        assert csv_exp.status_code == 200
        assert "IN_AADHAAR" in csv_exp.text

        pdf_exp = client.get(f"/api/v1/audits/{audit_id}/export/pdf")
        assert pdf_exp.status_code == 200
        assert pdf_exp.content.startswith(b"%PDF")

        ledger = client.get("/api/v1/ledger/verify")
        assert ledger.status_code == 200
        assert ledger.json()["valid"] is True
