"""Open Policy Agent (OPA) REST API client for DPDP Act 2023 & ISO/IEC 27001:2022 policy evaluation."""

from __future__ import annotations

import os
from typing import Any

import httpx
from dotenv import load_dotenv

load_dotenv()

OPA_URL = os.getenv("OPA_URL", "http://localhost:8181").rstrip("/")


class OpaClient:
    """Evaluates dataset & infrastructure metadata against OPA Rego policies."""

    def __init__(self, base_url: str | None = None, timeout_seconds: float = 5.0) -> None:
        self.base_url = (base_url or OPA_URL).rstrip("/")
        self.timeout_seconds = timeout_seconds

    def health_check(self) -> dict[str, Any]:
        """Check whether the OPA container REST server is reachable."""
        try:
            resp = httpx.get(f"{self.base_url}/health", timeout=2.0)
            return {"reachable": resp.status_code == 200, "status_code": resp.status_code}
        except Exception as exc:
            return {"reachable": False, "error": str(exc)}

    def evaluate_metadata(
        self,
        metadata: dict[str, Any],
        allow_local_fallback: bool = True,
    ) -> dict[str, Any]:
        """Send metadata JSON to OPA REST API for DPDP & ISO 27001 evaluation."""
        dpdp_result, dpdp_mode, dpdp_err = self._query_opa_package("grc/dpdp/summary", metadata)
        iso_result, iso_mode, iso_err = self._query_opa_package("grc/iso27001/summary", metadata)

        if (dpdp_result is None or iso_result is None) and allow_local_fallback:
            fallback = self._local_policy_fallback(metadata)
            if dpdp_result is None:
                dpdp_result = fallback["dpdp"]
                dpdp_mode = "local_policy_fallback"
            if iso_result is None:
                iso_result = fallback["iso27001"]
                iso_mode = "local_policy_fallback"
        elif dpdp_result is None or iso_result is None:
            raise RuntimeError(f"OPA evaluation failed: dpdp={dpdp_err}, iso={iso_err}")

        all_findings: list[dict[str, Any]] = []
        for source_tag, pkg in (("OPA_DPDP", dpdp_result), ("OPA_ISO27001", iso_result)):
            for f in pkg.get("findings", []):
                all_findings.append(
                    {
                        "source": source_tag,
                        "framework": f.get("framework", ""),
                        "rule_id": f.get("rule_id", ""),
                        "severity": f.get("severity", "MEDIUM"),
                        "description": f.get("message", ""),
                        "remediation": f.get("remediation", ""),
                        "location": f.get("control", "metadata"),
                    }
                )

        evaluation_mode = (
            "opa_rest_api"
            if dpdp_mode == "opa_rest_api" and iso_mode == "opa_rest_api"
            else "local_policy_fallback"
        )

        return {
            "evaluation_mode": evaluation_mode,
            "opa_errors": [e for e in (dpdp_err, iso_err) if e],
            "dpdp_compliant": bool(dpdp_result.get("compliant", False)),
            "iso27001_compliant": bool(iso_result.get("compliant", False)),
            "overall_compliant": bool(dpdp_result.get("compliant", False) and iso_result.get("compliant", False)),
            "total_violations": len(all_findings),
            "dpdp_summary": dpdp_result,
            "iso27001_summary": iso_result,
            "findings": all_findings,
        }

    def _query_opa_package(
        self, policy_path: str, input_payload: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, str, str | None]:
        """POST input JSON to `/v1/data/<policy_path>`."""
        url = f"{self.base_url}/v1/data/{policy_path}"
        try:
            resp = httpx.post(url, json={"input": input_payload}, timeout=self.timeout_seconds)
            resp.raise_for_status()
            body = resp.json()
            result = body.get("result")
            if isinstance(result, dict):
                return result, "opa_rest_api", None
            return None, "error", f"OPA returned unexpected empty result for {policy_path}"
        except Exception as exc:
            return None, "unreachable", str(exc)

    @staticmethod
    def _local_policy_fallback(data: dict[str, Any]) -> dict[str, Any]:
        """Mirror Rego logic locally when the OPA Docker container is offline."""
        dpdp_findings: list[dict[str, Any]] = []
        iso_findings: list[dict[str, Any]] = []

        contains_personal = bool(data.get("contains_personal_data", False))
        pii_detected = bool(data.get("pii_detected", False))
        sensitive = contains_personal or pii_detected

        # --- DPDP Act 2023 ---
        if contains_personal:
            if not data.get("consent_recorded"):
                dpdp_findings.append(
                    {
                        "rule_id": "DPDP-SEC-06-CONSENT",
                        "framework": "DPDP Act 2023",
                        "control": "Section 6 - Free, Specific, Informed Consent",
                        "severity": "CRITICAL",
                        "message": "Dataset contains personal data without a verifiable consent record.",
                        "remediation": "Capture and link an auditable, purpose-specific Consent Artifact before processing.",
                    }
                )
            if not data.get("purpose_limitation_documented"):
                dpdp_findings.append(
                    {
                        "rule_id": "DPDP-SEC-05-NOTICE",
                        "framework": "DPDP Act 2023",
                        "control": "Section 5 - Privacy Notice & Purpose Limitation",
                        "severity": "HIGH",
                        "message": "Processing purpose and itemized privacy notice are not documented.",
                        "remediation": "Document the lawful purpose and link an itemized privacy notice in metadata.",
                    }
                )
            if not data.get("encryption_at_rest"):
                dpdp_findings.append(
                    {
                        "rule_id": "DPDP-SEC-08-5-REST",
                        "framework": "DPDP Act 2023",
                        "control": "Section 8(5) - Reasonable Security Safeguards",
                        "severity": "CRITICAL",
                        "message": "Personal data store lacks encryption at rest.",
                        "remediation": "Enable AES-256 encryption at rest with managed KMS keys.",
                    }
                )
            if not data.get("encryption_in_transit"):
                dpdp_findings.append(
                    {
                        "rule_id": "DPDP-SEC-08-5-TRANSIT",
                        "framework": "DPDP Act 2023",
                        "control": "Section 8(5) - Transmission Safeguards",
                        "severity": "HIGH",
                        "message": "Data pipelines or APIs lack TLS encryption in transit.",
                        "remediation": "Enforce TLS 1.2+ / mTLS on all ingestion and query endpoints.",
                    }
                )

            retention = data.get("retention_days")
            valid_ret = isinstance(retention, (int, float)) and (
                (0 < retention <= 365) or (retention > 365 and bool(data.get("legal_hold_exemption")))
            )
            if not valid_ret:
                dpdp_findings.append(
                    {
                        "rule_id": "DPDP-SEC-08-7-RETENTION",
                        "framework": "DPDP Act 2023",
                        "control": "Section 8(7) - Data Retention & Erasure",
                        "severity": "HIGH",
                        "message": f"Retention policy invalid or excessive (retention_days={retention if retention is not None else 'unset'}). Must be 1-365 days unless legally exempted.",
                        "remediation": "Configure automated TTL/purge schedules <= 365 days or document statutory legal hold.",
                    }
                )

            breach_sla = data.get("breach_notification_sla_hours")
            if not (isinstance(breach_sla, (int, float)) and 0 < breach_sla <= 72):
                dpdp_findings.append(
                    {
                        "rule_id": "DPDP-SEC-08-6-BREACH",
                        "framework": "DPDP Act 2023",
                        "control": "Section 8(6) - Data Breach Intimation",
                        "severity": "HIGH",
                        "message": f"Breach notification SLA ({breach_sla if breach_sla is not None else 'unset'} hrs) is missing or exceeds 72 hours.",
                        "remediation": "Define an incident SLA <= 72 hours (6 hours for CERT-In reportable cyber incidents).",
                    }
                )

            residency = data.get("data_residency", "")
            if residency != "IN":
                if residency in {"KP", "IR", "SY"}:
                    dpdp_findings.append(
                        {
                            "rule_id": "DPDP-SEC-16-RESTRICTED",
                            "framework": "DPDP Act 2023",
                            "control": "Section 16 - Cross-Border Transfer Restriction",
                            "severity": "CRITICAL",
                            "message": f"Data residency '{residency}' is in a restricted transfer jurisdiction.",
                            "remediation": "Migrate personal data storage to an approved region (e.g., India - IN).",
                        }
                    )
                elif not data.get("cross_border_approved"):
                    dpdp_findings.append(
                        {
                            "rule_id": "DPDP-SEC-16-XBORDER",
                            "framework": "DPDP Act 2023",
                            "control": "Section 16 - Cross-Border Transfer Approval",
                            "severity": "MEDIUM",
                            "message": f"Data hosted outside India ('{residency}') lacks documented cross-border transfer approval.",
                            "remediation": "Complete cross-border transfer assessment or localize storage to India (IN).",
                        }
                    )

        if data.get("processes_childrens_data"):
            if not data.get("verifiable_parental_consent"):
                dpdp_findings.append(
                    {
                        "rule_id": "DPDP-SEC-09-CHILDREN",
                        "framework": "DPDP Act 2023",
                        "control": "Section 9 - Verifiable Parental Consent",
                        "severity": "CRITICAL",
                        "message": "Children's personal data is processed without verifiable parental consent.",
                        "remediation": "Implement age-gating and verifiable guardian consent before ingestion.",
                    }
                )
            if not data.get("behavioral_tracking_disabled"):
                dpdp_findings.append(
                    {
                        "rule_id": "DPDP-SEC-09-TRACKING",
                        "framework": "DPDP Act 2023",
                        "control": "Section 9(3) - Prohibition on Behavioral Monitoring of Children",
                        "severity": "CRITICAL",
                        "message": "Behavioral tracking or targeted advertising is not disabled for children's data.",
                        "remediation": "Disable profiling, behavioral tracking, and targeted ads for minor accounts.",
                    }
                )

        if data.get("data_fiduciary_tier") == "Significant" and not data.get("dpo_appointed"):
            dpdp_findings.append(
                {
                    "rule_id": "DPDP-SEC-10-DPO",
                    "framework": "DPDP Act 2023",
                    "control": "Section 10 - Significant Data Fiduciary DPO",
                    "severity": "HIGH",
                    "message": "Significant Data Fiduciary lacks an India-based Data Protection Officer (DPO).",
                    "remediation": "Appoint and register an India-resident DPO in system ownership metadata.",
                }
            )

        # --- ISO/IEC 27001:2022 ---
        cls = data.get("data_classification", "")
        if cls not in {"Public", "Internal", "Confidential", "Restricted"}:
            iso_findings.append(
                {
                    "rule_id": "ISO-A.5.12-CLASS",
                    "framework": "ISO/IEC 27001:2022",
                    "control": "A.5.12 - Classification of Information",
                    "severity": "MEDIUM",
                    "message": f"Missing or invalid data classification '{cls}'.",
                    "remediation": "Classify dataset as Public, Internal, Confidential, or Restricted.",
                }
            )
        elif sensitive and cls in {"Public", "Internal"}:
            iso_findings.append(
                {
                    "rule_id": "ISO-A.5.12-MISMATCH",
                    "framework": "ISO/IEC 27001:2022",
                    "control": "A.5.12 - Sensitive Data Misclassification",
                    "severity": "HIGH",
                    "message": f"Personal/PII dataset is misclassified as '{cls}'.",
                    "remediation": "Reclassify dataset to Confidential or Restricted and restrict access.",
                }
            )

        if not data.get("encryption_at_rest"):
            iso_findings.append(
                {
                    "rule_id": "ISO-A.8.24-AT-REST",
                    "framework": "ISO/IEC 27001:2022",
                    "control": "A.8.24 - Use of Cryptography (At Rest)",
                    "severity": "CRITICAL",
                    "message": "Storage asset does not have encryption at rest enabled.",
                    "remediation": "Enable strong disk/object encryption (AES-256-GCM or ChaCha20-Poly1305).",
                }
            )

        alg = str(data.get("encryption_algorithm", "")).upper()
        if alg and alg in {"DES", "3DES", "RC4", "MD5", "SHA1", "NONE"}:
            iso_findings.append(
                {
                    "rule_id": "ISO-A.8.24-WEAK-CIPHER",
                    "framework": "ISO/IEC 27001:2022",
                    "control": "A.8.24 - Cryptographic Strength",
                    "severity": "HIGH",
                    "message": f"Deprecated or weak cryptographic algorithm '{alg}' configured.",
                    "remediation": "Upgrade cryptographic cipher to AES-256 or TLS 1.3.",
                }
            )

        if data.get("public_access_enabled") and sensitive:
            iso_findings.append(
                {
                    "rule_id": "ISO-A.5.15-PUBLIC",
                    "framework": "ISO/IEC 27001:2022",
                    "control": "A.5.15 - Access Control",
                    "severity": "CRITICAL",
                    "message": "Public network access is enabled on a sensitive/PII data store.",
                    "remediation": "Disable public ingress immediately and place behind private VPC/Zero-Trust proxy.",
                }
            )

        if not data.get("rbac_enabled"):
            iso_findings.append(
                {
                    "rule_id": "ISO-A.5.15-RBAC",
                    "framework": "ISO/IEC 27001:2022",
                    "control": "A.5.15 - Least Privilege RBAC",
                    "severity": "HIGH",
                    "message": "Role-Based Access Control (RBAC) is not enforced on this asset.",
                    "remediation": "Enforce least-privilege RBAC policies mapped to identity groups.",
                }
            )

        if not data.get("mfa_enforced"):
            iso_findings.append(
                {
                    "rule_id": "ISO-A.8.5-MFA",
                    "framework": "ISO/IEC 27001:2022",
                    "control": "A.8.5 - Secure Authentication (MFA)",
                    "severity": "HIGH",
                    "message": "Multi-Factor Authentication (MFA) is not enforced for administrative/data access.",
                    "remediation": "Require phishing-resistant MFA for all human and privileged access.",
                }
            )

        if not data.get("audit_logging_enabled"):
            iso_findings.append(
                {
                    "rule_id": "ISO-A.8.15-LOGGING",
                    "framework": "ISO/IEC 27001:2022",
                    "control": "A.8.15 - Event Logging",
                    "severity": "HIGH",
                    "message": "Immutable audit logging is disabled for data access events.",
                    "remediation": "Enable tamper-evident access logging and ship logs to central SIEM.",
                }
            )
        elif data.get("log_retention_days", 0) < 180:
            iso_findings.append(
                {
                    "rule_id": "ISO-A.8.15-LOG-RETENTION",
                    "framework": "ISO/IEC 27001:2022",
                    "control": "A.8.15 - Audit Log Retention",
                    "severity": "MEDIUM",
                    "message": f"Audit log retention ({data.get('log_retention_days', 0)} days) is below the 180-day minimum baseline.",
                    "remediation": "Increase immutable audit log retention to at least 180 days.",
                }
            )

        if data.get("criticality") in {"High", "Critical"} and not data.get("backup_enabled"):
            iso_findings.append(
                {
                    "rule_id": "ISO-A.8.13-BACKUP",
                    "framework": "ISO/IEC 27001:2022",
                    "control": "A.8.13 - Information Backup",
                    "severity": "HIGH",
                    "message": "High/Critical asset lacks automated backup configuration.",
                    "remediation": "Enable automated, encrypted backups with periodic restore testing.",
                }
            )

        env = str(data.get("environment", "")).lower()
        if sensitive and env in {"dev", "development", "staging", "test", "qa", "uat"} and not data.get("pii_masking_enabled"):
            iso_findings.append(
                {
                    "rule_id": "ISO-A.8.11-MASKING",
                    "framework": "ISO/IEC 27001:2022",
                    "control": "A.8.11 - Data Masking",
                    "severity": "CRITICAL",
                    "message": "Unmasked PII/personal data detected in a non-production environment.",
                    "remediation": "Apply Presidio anonymization/pseudonymization before seeding non-prod datasets.",
                }
            )

        if data.get("third_party_shared") and not data.get("vendor_dpa_signed"):
            iso_findings.append(
                {
                    "rule_id": "ISO-A.5.19-SUPPLIER",
                    "framework": "ISO/IEC 27001:2022",
                    "control": "A.5.19 - Supplier Security & DPA",
                    "severity": "HIGH",
                    "message": "Data is shared with a third-party vendor without a signed Data Processing Agreement (DPA).",
                    "remediation": "Execute a binding DPA with security SLAs before sharing data externally.",
                }
            )

        return {
            "dpdp": {
                "framework": "DPDP Act 2023",
                "compliant": len(dpdp_findings) == 0,
                "violation_count": len(dpdp_findings),
                "findings": dpdp_findings,
                "violations": [f"[{f['rule_id']}] {f['message']}" for f in dpdp_findings],
            },
            "iso27001": {
                "framework": "ISO/IEC 27001:2022",
                "compliant": len(iso_findings) == 0,
                "violation_count": len(iso_findings),
                "findings": iso_findings,
                "violations": [f"[{f['rule_id']}] {f['message']}" for f in iso_findings],
            },
        }
