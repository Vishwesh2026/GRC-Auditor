"""Microsoft Presidio PII scanner with custom Indian PII recognizers (Aadhaar, PAN, IN Phone)."""

from __future__ import annotations

import csv
import io
import re
from collections import Counter
from typing import Any

from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerResult
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig

# Verhoeff checksum tables used by UIDAI for Aadhaar validation
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def is_valid_verhoeff(digits: str) -> bool:
    """Validate a 12-digit string against the Verhoeff checksum algorithm."""
    if not digits.isdigit() or len(digits) != 12:
        return False
    c = 0
    for idx, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[idx % 8][int(ch)]]
    return c == 0


class AadhaarRecognizer(PatternRecognizer):
    """Custom Presidio recognizer for Indian 12-digit Aadhaar numbers."""

    PATTERNS = [
        Pattern(
            name="aadhaar_spaced_or_dashed",
            regex=r"\b[2-9]\d{3}[\s-]\d{4}[\s-]\d{4}\b",
            score=0.75,
        ),
        Pattern(
            name="aadhaar_compact",
            regex=r"\b[2-9]\d{11}\b",
            score=0.65,
        ),
    ]
    CONTEXT = ["aadhaar", "aadhar", "uidai", "uid", "kyc", "national id"]

    def __init__(self) -> None:
        super().__init__(
            supported_entity="IN_AADHAAR",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            supported_language="en",
        )

    def validate_result(self, pattern_text: str) -> bool | None:
        cleaned = re.sub(r"[\s-]", "", pattern_text)
        if len(cleaned) != 12 or not cleaned.isdigit() or cleaned[0] in ("0", "1"):
            return False
        # Boost to validated if Verhoeff passes; still allow synthetic test IDs via None
        return True if is_valid_verhoeff(cleaned) else None


class PanRecognizer(PatternRecognizer):
    """Custom Presidio recognizer for Indian Permanent Account Number (PAN)."""

    PATTERNS = [
        Pattern(
            name="pan_standard",
            regex=r"\b[A-Z]{3}[ABCFGHLJPTF][A-Z]\d{4}[A-Z]\b",
            score=0.85,
        ),
        Pattern(
            name="pan_generic",
            regex=r"\b[A-Z]{5}\d{4}[A-Z]\b",
            score=0.70,
        ),
    ]
    CONTEXT = ["pan", "permanent account", "income tax", "tax id", "kyc"]

    def __init__(self) -> None:
        super().__init__(
            supported_entity="IN_PAN",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            supported_language="en",
        )


class IndianPhoneRecognizer(PatternRecognizer):
    """Custom Presidio recognizer for Indian mobile numbers (+91 / 10-digit)."""

    PATTERNS = [
        Pattern(
            name="in_mobile_with_code",
            regex=r"(?:\+91[\s-]?|91[\s-]?)[6-9]\d{9}\b",
            score=0.85,
        ),
        Pattern(
            name="in_mobile_10_digit",
            regex=r"\b[6-9]\d{9}\b",
            score=0.55,
        ),
    ]
    CONTEXT = ["phone", "mobile", "contact", "cell", "whatsapp", "tel"]

    def __init__(self) -> None:
        super().__init__(
            supported_entity="IN_PHONE",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            supported_language="en",
        )


ENTITY_SEVERITY_MAP: dict[str, str] = {
    "IN_AADHAAR": "CRITICAL",
    "IN_PAN": "CRITICAL",
    "CREDIT_CARD": "CRITICAL",
    "US_SSN": "CRITICAL",
    "EMAIL_ADDRESS": "HIGH",
    "IN_PHONE": "HIGH",
    "PHONE_NUMBER": "HIGH",
    "IP_ADDRESS": "MEDIUM",
    "PERSON": "MEDIUM",
    "LOCATION": "LOW",
}

TARGET_ENTITIES = [
    "IN_AADHAAR",
    "IN_PAN",
    "IN_PHONE",
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "CREDIT_CARD",
    "IP_ADDRESS",
    "PERSON",
]


class PiiScannerService:
    """Encapsulates Presidio Analyzer + Anonymizer with custom Indian PII rules."""

    def __init__(self) -> None:
        self.nlp_backend = "spacy:en_core_web_sm"
        try:
            nlp_config = {
                "nlp_engine_name": "spacy",
                "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
            }
            nlp_engine = NlpEngineProvider(nlp_configuration=nlp_config).create_engine()
            self.analyzer = AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["en"])
        except Exception:
            # Fallback if en_core_web_sm is unavailable in minimal environment
            self.nlp_backend = "default"
            self.analyzer = AnalyzerEngine(supported_languages=["en"])

        self.analyzer.registry.add_recognizer(AadhaarRecognizer())
        self.analyzer.registry.add_recognizer(PanRecognizer())
        self.analyzer.registry.add_recognizer(IndianPhoneRecognizer())
        self.anonymizer = AnonymizerEngine()

    def scan_text(self, text: str, anonymize: bool = True, score_threshold: float = 0.5) -> dict[str, Any]:
        """Analyze raw text for PII and return masked findings + anonymized output."""
        if not text or not text.strip():
            return {
                "total_findings": 0,
                "entity_counts": {},
                "findings": [],
                "anonymized_text": text,
                "nlp_backend": self.nlp_backend,
            }

        results: list[RecognizerResult] = self.analyzer.analyze(
            text=text,
            entities=TARGET_ENTITIES,
            language="en",
            score_threshold=score_threshold,
        )

        # Deduplicate overlapping spans keeping highest confidence
        results = self._deduplicate_overlaps(results)

        anonymized_text = text
        if anonymize and results:
            operators = {
                "DEFAULT": OperatorConfig("replace", {"new_value": "<REDACTED>"}),
                "IN_AADHAAR": OperatorConfig("mask", {"type": "mask", "masking_char": "*", "chars_to_mask": 8, "from_end": False}),
                "IN_PAN": OperatorConfig("mask", {"type": "mask", "masking_char": "*", "chars_to_mask": 6, "from_end": False}),
                "EMAIL_ADDRESS": OperatorConfig("replace", {"new_value": "<MASKED_EMAIL>"}),
                "IN_PHONE": OperatorConfig("mask", {"type": "mask", "masking_char": "*", "chars_to_mask": 6, "from_end": False}),
                "PHONE_NUMBER": OperatorConfig("mask", {"type": "mask", "masking_char": "*", "chars_to_mask": 6, "from_end": False}),
            }
            anonymized_text = self.anonymizer.anonymize(
                text=text,
                analyzer_results=results,
                operators=operators,
            ).text

        counts = Counter(r.entity_type for r in results)
        findings = []
        for r in results:
            raw_val = text[r.start : r.end]
            findings.append(
                {
                    "entity_type": r.entity_type,
                    "severity": ENTITY_SEVERITY_MAP.get(r.entity_type, "MEDIUM"),
                    "confidence": round(float(r.score), 3),
                    "masked_value": self._mask_value(raw_val),
                    "start": r.start,
                    "end": r.end,
                }
            )

        return {
            "total_findings": len(findings),
            "entity_counts": dict(counts),
            "findings": findings,
            "anonymized_text": anonymized_text,
            "nlp_backend": self.nlp_backend,
        }

    def scan_csv_bytes(self, content: bytes, filename: str = "dataset.csv") -> dict[str, Any]:
        """Scan a CSV dataset row-by-row and return masked PII detections and audit findings."""
        decoded = content.decode("utf-8", errors="replace")
        reader = csv.DictReader(io.StringIO(decoded))
        fieldnames = reader.fieldnames or []

        entity_counts: Counter[str] = Counter()
        affected_columns: set[str] = set()
        affected_rows: set[int] = set()
        detailed_findings: list[dict[str, Any]] = []
        masked_preview_rows: list[dict[str, str]] = []
        total_rows = 0

        for row_idx, row in enumerate(reader, start=1):
            total_rows += 1
            masked_row: dict[str, str] = {}
            for col in fieldnames:
                cell_val = str(row.get(col) or "")
                # Provide column header as light context for Presidio
                contextual_text = f"{col}: {cell_val}" if cell_val else ""
                if not contextual_text:
                    masked_row[col] = ""
                    continue

                prefix_len = len(col) + 2
                raw_results = self.analyzer.analyze(
                    text=contextual_text,
                    entities=TARGET_ENTITIES,
                    language="en",
                    score_threshold=0.5,
                )
                # Filter detections that fall within the actual cell value (after "<col>: ")
                cell_results = [
                    RecognizerResult(
                        entity_type=r.entity_type,
                        start=max(0, r.start - prefix_len),
                        end=max(0, r.end - prefix_len),
                        score=r.score,
                    )
                    for r in raw_results
                    if r.end > prefix_len
                ]
                cell_results = self._deduplicate_overlaps(cell_results)

                if cell_results:
                    affected_columns.add(col)
                    affected_rows.add(row_idx)
                    masked_cell = self.anonymizer.anonymize(
                        text=cell_val,
                        analyzer_results=cell_results,
                        operators={"DEFAULT": OperatorConfig("replace", {"new_value": "<REDACTED>"})},
                    ).text
                    masked_row[col] = masked_cell
                    for r in cell_results:
                        entity_counts[r.entity_type] += 1
                        snippet = cell_val[r.start : r.end]
                        detailed_findings.append(
                            {
                                "source": "PII_SCANNER",
                                "framework": "DPDP Act 2023 / ISO A.8.11",
                                "rule_id": f"PII-{r.entity_type}",
                                "severity": ENTITY_SEVERITY_MAP.get(r.entity_type, "MEDIUM"),
                                "description": (
                                    f"Unmasked {r.entity_type} detected in column '{col}' "
                                    f"(sample: {self._mask_value(snippet)}, confidence={r.score:.2f})."
                                ),
                                "remediation": f"Mask, tokenize, or encrypt '{col}' before storage or analytics exposure.",
                                "location": f"{filename}:row={row_idx},col={col}",
                                "entity_type": r.entity_type,
                                "confidence": round(float(r.score), 3),
                            }
                        )
                else:
                    masked_row[col] = cell_val

            if len(masked_preview_rows) < 20:
                masked_preview_rows.append(masked_row)

        return {
            "filename": filename,
            "total_rows": total_rows,
            "affected_rows": len(affected_rows),
            "affected_columns": sorted(affected_columns),
            "total_findings": len(detailed_findings),
            "entity_counts": dict(entity_counts),
            "findings": detailed_findings,
            "masked_preview": masked_preview_rows,
            "nlp_backend": self.nlp_backend,
        }

    @staticmethod
    def _mask_value(value: str) -> str:
        """Mask raw PII string before emitting into audit logs or UI."""
        if len(value) <= 4:
            return "*" * len(value)
        return f"{value[:2]}{'*' * (len(value) - 4)}{value[-2:]}"

    @staticmethod
    def _deduplicate_overlaps(results: list[RecognizerResult]) -> list[RecognizerResult]:
        """Keep non-overlapping spans, preferring higher score and longer match."""
        ordered = sorted(results, key=lambda r: (-r.score, -(r.end - r.start), r.start))
        kept: list[RecognizerResult] = []
        for candidate in ordered:
            if any(not (candidate.end <= k.start or candidate.start >= k.end) for k in kept):
                continue
            kept.append(candidate)
        return sorted(kept, key=lambda r: r.start)


_scanner_singleton: PiiScannerService | None = None


def get_pii_scanner() -> PiiScannerService:
    """Return lazily initialized singleton PiiScannerService."""
    global _scanner_singleton
    if _scanner_singleton is None:
        _scanner_singleton = PiiScannerService()
    return _scanner_singleton
