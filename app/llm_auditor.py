"""PDF policy extractor and local Ollama (llama3.2:3b) GRC gap analyzer."""

from __future__ import annotations

import io
import json
import os
import re
from typing import Any

import httpx
from dotenv import load_dotenv
from pypdf import PdfReader

load_dotenv()

OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.2:3b")
OLLAMA_TIMEOUT_SECONDS = float(os.getenv("OLLAMA_TIMEOUT_SECONDS", "90"))

POLICY_OBLIGATIONS = [
    {
        "rule_id": "LLM-DPDP-BREACH-SLA",
        "framework": "DPDP Act 2023 / CERT-In",
        "control": "Breach Notification SLA",
        "severity": "CRITICAL",
        "keywords": [r"breach", r"incident notification", r"notify", r"72\s*hours?", r"6\s*hours?", r"cert-in"],
        "require_sla_time": True,
        "description": "Policy lacks a binding data breach notification SLA (<= 72 hours under DPDP / 6 hours under CERT-In).",
        "remediation": "Add a mandatory breach notification clause specifying notification within 6-72 hours of discovery.",
    },
    {
        "rule_id": "LLM-DPDP-RETENTION",
        "framework": "DPDP Act 2023 Section 8(7)",
        "control": "Data Retention & Erasure Schedule",
        "severity": "HIGH",
        "keywords": [r"retention", r"erasure", r"purge", r"delete", r"deletion"],
        "require_sla_time": False,
        "description": "Policy does not clearly define personal data retention periods or secure erasure workflows.",
        "remediation": "Specify explicit retention timelines and automated deletion upon purpose fulfillment or consent withdrawal.",
    },
    {
        "rule_id": "LLM-DPDP-CONSENT",
        "framework": "DPDP Act 2023 Section 6",
        "control": "Explicit Consent & Withdrawal",
        "severity": "HIGH",
        "keywords": [r"consent", r"withdraw", r"opt-out", r"purpose limitation"],
        "require_sla_time": False,
        "description": "Policy lacks clear procedures for obtaining verifiable consent and honoring consent withdrawal.",
        "remediation": "Document itemized privacy notices, consent capture, and frictionless consent withdrawal mechanisms.",
    },
    {
        "rule_id": "LLM-DPDP-DPO",
        "framework": "DPDP Act 2023 / ISO A.5.2",
        "control": "DPO & Grievance Redressal Officer",
        "severity": "MEDIUM",
        "keywords": [r"data protection officer", r"\bdpo\b", r"grievance", r"privacy officer"],
        "require_sla_time": False,
        "description": "Policy omits designated Data Protection Officer (DPO) or Grievance Redressal contact details.",
        "remediation": "Name an accountable DPO / Grievance Officer with turnaround timelines for Data Principal requests.",
    },
    {
        "rule_id": "LLM-ISO-CRYPTO",
        "framework": "ISO/IEC 27001:2022 A.8.24",
        "control": "Encryption & Access Controls",
        "severity": "HIGH",
        "keywords": [r"encrypt", r"aes-256", r"tls", r"mfa", r"access control", r"rbac"],
        "require_sla_time": False,
        "description": "Policy fails to commit to concrete cryptographic standards (encryption at rest/in transit) and access controls.",
        "remediation": "Mandate AES-256 at rest, TLS 1.2+ in transit, RBAC, and MFA for all systems handling enterprise data.",
    },
    {
        "rule_id": "LLM-ISO-SUBPROCESSOR",
        "framework": "ISO/IEC 27001:2022 A.5.19",
        "control": "Sub-processor & Cross-Border Governance",
        "severity": "MEDIUM",
        "keywords": [r"sub-?processor", r"third[- ]party", r"cross[- ]border", r"transfer"],
        "require_sla_time": False,
        "description": "Policy lacks governance terms for third-party sub-processors or cross-border data transfers.",
        "remediation": "Include prior notification rights for sub-processor onboarding and regional residency commitments.",
    },
]


class LlmPolicyAuditor:
    """Extracts text from policy PDFs and evaluates compliance gaps via local Ollama."""

    def __init__(
        self,
        base_url: str | None = None,
        model: str | None = None,
        timeout_seconds: float | None = None,
    ) -> None:
        self.base_url = (base_url or OLLAMA_BASE_URL).rstrip("/")
        self.model = model or OLLAMA_MODEL
        self.timeout_seconds = timeout_seconds or OLLAMA_TIMEOUT_SECONDS

    def health_check(self) -> dict[str, Any]:
        """Verify local Ollama daemon and whether target model is pulled."""
        try:
            resp = httpx.get(f"{self.base_url}/api/tags", timeout=2.5)
            resp.raise_for_status()
            models = [m.get("name", "") for m in resp.json().get("models", [])]
            has_model = any(self.model in m for m in models)
            return {
                "reachable": True,
                "model": self.model,
                "model_available": has_model,
                "available_models": models,
            }
        except Exception as exc:
            return {"reachable": False, "model": self.model, "model_available": False, "error": str(exc)}

    @staticmethod
    def extract_pdf_text(pdf_bytes: bytes) -> dict[str, Any]:
        """Extract plain text and page count from a PDF byte payload."""
        reader = PdfReader(io.BytesIO(pdf_bytes))
        pages_text: list[str] = []
        for idx, page in enumerate(reader.pages, start=1):
            text = page.extract_text() or ""
            pages_text.append(f"--- Page {idx} ---\n{text.strip()}")
        combined = "\n\n".join(pages_text).strip()
        return {
            "page_count": len(reader.pages),
            "char_count": len(combined),
            "text": combined,
        }

    def audit_pdf_bytes(
        self,
        pdf_bytes: bytes,
        filename: str = "policy.pdf",
        allow_heuristic_fallback: bool = True,
    ) -> dict[str, Any]:
        """Extract PDF text and run compliance gap analysis using Ollama llama3.2:3b."""
        extracted = self.extract_pdf_text(pdf_bytes)
        policy_text = extracted["text"]

        if not policy_text:
            return {
                "filename": filename,
                "page_count": extracted["page_count"],
                "char_count": 0,
                "analysis_mode": "empty_document",
                "model": self.model,
                "ollama_error": None,
                "total_gaps": 1,
                "strengths": [],
                "overall_assessment": "PDF contained no extractable text (possibly scanned image without OCR).",
                "findings": [
                    {
                        "source": "LLM_AUDITOR",
                        "framework": "ISO/IEC 27001:2022 A.5.1",
                        "rule_id": "LLM-DOC-UNREADABLE",
                        "severity": "HIGH",
                        "description": "Uploaded PDF yielded zero extractable text for policy verification.",
                        "remediation": "Provide a text-searchable policy PDF for automated governance verification.",
                        "location": filename,
                    }
                ],
            }

        try:
            llm_result = self._query_ollama(policy_text)
            findings = []
            for idx, gap in enumerate(llm_result.get("gaps", []), start=1):
                sev = str(gap.get("severity", "MEDIUM")).upper()
                if sev not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
                    sev = "MEDIUM"
                findings.append(
                    {
                        "source": "LLM_AUDITOR",
                        "framework": gap.get("framework", "DPDP Act 2023 / ISO 27001"),
                        "rule_id": gap.get("rule_id") or f"LLM-GAP-{idx:02d}",
                        "severity": sev,
                        "description": gap.get("description", "Unspecified policy gap."),
                        "remediation": gap.get("remediation", "Update policy document with explicit control commitments."),
                        "location": f"{filename} ({gap.get('clause_area', 'Policy Text')})",
                    }
                )
            return {
                "filename": filename,
                "page_count": extracted["page_count"],
                "char_count": extracted["char_count"],
                "analysis_mode": "ollama_llm",
                "model": self.model,
                "ollama_error": None,
                "total_gaps": len(findings),
                "strengths": llm_result.get("strengths", []),
                "overall_assessment": llm_result.get("overall_assessment", "Completed via local Ollama LLM."),
                "findings": findings,
            }
        except Exception as exc:
            if not allow_heuristic_fallback:
                raise
            return self._heuristic_gap_fallback(
                policy_text=policy_text,
                filename=filename,
                page_count=extracted["page_count"],
                char_count=extracted["char_count"],
                ollama_error=str(exc),
            )

    def _query_ollama(self, policy_text: str) -> dict[str, Any]:
        """Prompt local Ollama `/api/generate` with deterministic JSON output."""
        truncated_text = policy_text[:10000]
        prompt = (
            "You are an enterprise GRC Auditor specializing in India's DPDP Act 2023 and ISO/IEC 27001:2022.\n"
            "Analyze the following vendor/internal policy document text and identify compliance gaps.\n"
            "Check specifically for:\n"
            "1. Breach notification SLA (must specify <= 72 hours for DPDP / 6 hours for CERT-In; flag CRITICAL if missing or vague).\n"
            "2. Data retention & automated erasure timelines.\n"
            "3. Explicit consent capture & withdrawal mechanism.\n"
            "4. Designated Data Protection Officer (DPO) / Grievance Redressal contact.\n"
            "5. Encryption (AES-256 / TLS) & access control (RBAC/MFA) commitments.\n"
            "6. Sub-processor & cross-border data transfer governance.\n\n"
            "Respond ONLY with valid JSON matching this exact schema:\n"
            "{\n"
            '  "overall_assessment": "short 1-2 sentence summary",\n'
            '  "strengths": ["list of controls present"],\n'
            '  "gaps": [\n'
            "    {\n"
            '      "rule_id": "LLM-...",\n'
            '      "framework": "DPDP Act 2023 or ISO/IEC 27001:2022",\n'
            '      "clause_area": "e.g. Breach Notification",\n'
            '      "severity": "CRITICAL|HIGH|MEDIUM|LOW",\n'
            '      "description": "specific gap found",\n'
            '      "remediation": "actionable fix"\n'
            "    }\n"
            "  ]\n"
            "}\n\n"
            f"POLICY DOCUMENT TEXT:\n{truncated_text}"
        )

        resp = httpx.post(
            f"{self.base_url}/api/generate",
            json={
                "model": self.model,
                "prompt": prompt,
                "stream": False,
                "format": "json",
                "options": {"temperature": 0.1},
            },
            timeout=self.timeout_seconds,
        )
        resp.raise_for_status()
        raw_response = resp.json().get("response", "").strip()
        cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw_response, flags=re.MULTILINE).strip()
        parsed = json.loads(cleaned)
        if not isinstance(parsed, dict):
            raise ValueError("Ollama JSON output was not a JSON object.")
        return parsed

    def _heuristic_gap_fallback(
        self,
        policy_text: str,
        filename: str,
        page_count: int,
        char_count: int,
        ollama_error: str,
    ) -> dict[str, Any]:
        """Deterministic clause-coverage analyzer used when Ollama daemon is offline."""
        lower_text = policy_text.lower()
        findings: list[dict[str, Any]] = []
        strengths: list[str] = []

        for obligation in POLICY_OBLIGATIONS:
            matched = any(re.search(pat, lower_text) for pat in obligation["keywords"])
            if obligation["require_sla_time"] and matched:
                # For breach SLA, require an explicit hour/day timeframe near breach/notify language
                has_timeframe = bool(
                    re.search(r"\b(?:6|12|24|48|72)\s*(?:hour|hr|hours|hrs)\b", lower_text)
                    or re.search(r"within\s+\d+\s*(?:hours?|days?)", lower_text)
                )
                matched = has_timeframe

            if matched:
                strengths.append(f"{obligation['control']} ({obligation['framework']})")
            else:
                findings.append(
                    {
                        "source": "LLM_AUDITOR",
                        "framework": obligation["framework"],
                        "rule_id": obligation["rule_id"],
                        "severity": obligation["severity"],
                        "description": obligation["description"],
                        "remediation": obligation["remediation"],
                        "location": f"{filename} ({obligation['control']})",
                    }
                )

        return {
            "filename": filename,
            "page_count": page_count,
            "char_count": char_count,
            "analysis_mode": "heuristic_fallback",
            "model": self.model,
            "ollama_error": ollama_error,
            "total_gaps": len(findings),
            "strengths": strengths,
            "overall_assessment": (
                f"Ollama unreachable ({ollama_error}); ran deterministic policy clause verification. "
                f"Found {len(findings)} missing control commitments."
            ),
            "findings": findings,
        }
