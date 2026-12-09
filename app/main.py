"""FastAPI entry point and GRC audit orchestration service."""

from __future__ import annotations

import csv
import io
import json
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from fpdf import FPDF
from fpdf.enums import XPos, YPos
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import (
    ACTIVE_DB_BACKEND,
    AuditFinding,
    AuditRun,
    get_db,
    init_db,
    record_audit_run,
    verify_ledger_integrity,
)
from app.llm_auditor import LlmPolicyAuditor
from app.opa_client import OpaClient
from app.pii_scanner import get_pii_scanner
from app.risk_scorer import calculate_risk_score


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize database schema on API startup."""
    init_db()
    yield


app = FastAPI(
    title="GRC-Auditor API",
    description="Automated Enterprise Risk & Data Governance Auditor (Presidio + OPA + Ollama + PostgreSQL)",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class TextPiiRequest(BaseModel):
    asset_name: str = Field(default="ad_hoc_text")
    text: str = Field(..., min_length=1)


class PolicyMetadataRequest(BaseModel):
    asset_name: str = Field(default="dataset_metadata")
    metadata: dict[str, Any]


def _serialize_run(run: AuditRun, include_findings: bool = False) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": run.id,
        "created_at": run.created_at.isoformat() if run.created_at else None,
        "asset_name": run.asset_name,
        "audit_type": run.audit_type,
        "compliance_score": run.compliance_score,
        "risk_score": run.risk_score,
        "risk_level": run.risk_level,
        "status": run.status,
        "pii_count": run.pii_count,
        "opa_violation_count": run.opa_violation_count,
        "llm_gap_count": run.llm_gap_count,
        "summary": run.summary,
        "prev_hash": run.prev_hash,
        "entry_hash": run.entry_hash,
    }
    if include_findings:
        payload["findings"] = [
            {
                "id": f.id,
                "source": f.source,
                "framework": f.framework,
                "rule_id": f.rule_id,
                "severity": f.severity,
                "description": f.description,
                "remediation": f.remediation,
                "location": f.location,
            }
            for f in run.findings
        ]
        payload["raw_result"] = run.raw_result_json
    return payload


@app.get("/health")
def health_check() -> dict[str, Any]:
    """Return status of backend services (DB, OPA, Ollama, Presidio)."""
    opa_status = OpaClient().health_check()
    ollama_status = LlmPolicyAuditor().health_check()
    scanner = get_pii_scanner()
    return {
        "status": "ok",
        "database_backend": ACTIVE_DB_BACKEND,
        "presidio_nlp": scanner.nlp_backend,
        "opa": opa_status,
        "ollama": ollama_status,
    }


@app.post("/api/v1/audit/pii/text")
def audit_pii_text(req: TextPiiRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    """Scan raw text for Indian & global PII using Presidio."""
    scanner = get_pii_scanner()
    pii_result = scanner.scan_text(req.text, anonymize=True)

    findings = [
        {
            "source": "PII_SCANNER",
            "framework": "DPDP Act 2023 / ISO A.8.11",
            "rule_id": f"PII-{f['entity_type']}",
            "severity": f["severity"],
            "description": f"Unmasked {f['entity_type']} detected ({f['masked_value']}, conf={f['confidence']}).",
            "remediation": "Mask or tokenize PII before storage or downstream sharing.",
            "location": f"{req.asset_name}:char={f['start']}-{f['end']}",
        }
        for f in pii_result["findings"]
    ]
    pii_result_for_score = {**pii_result, "findings": findings}
    score = calculate_risk_score(pii_result=pii_result_for_score)
    summary = f"Scanned text '{req.asset_name}': {pii_result['total_findings']} PII entities found."

    run = record_audit_run(
        db=db,
        asset_name=req.asset_name,
        audit_type="pii_scan_text",
        compliance_score=score["compliance_score"],
        risk_score=score["risk_score"],
        risk_level=score["risk_level"],
        status=score["status"],
        pii_count=pii_result["total_findings"],
        opa_violation_count=0,
        llm_gap_count=0,
        summary=summary,
        raw_result_json={"pii": pii_result, "score": score},
        findings=findings,
    )
    return {"audit": _serialize_run(run, include_findings=True), "pii_result": pii_result, "score": score}


@app.post("/api/v1/audit/pii/csv")
async def audit_pii_csv(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Scan an uploaded CSV dataset for Indian & global PII."""
    content = await file.read()
    scanner = get_pii_scanner()
    pii_result = scanner.scan_csv_bytes(content, filename=file.filename or "dataset.csv")
    score = calculate_risk_score(pii_result=pii_result)
    summary = (
        f"Scanned CSV '{pii_result['filename']}' ({pii_result['total_rows']} rows): "
        f"{pii_result['total_findings']} PII occurrences across {pii_result['affected_rows']} rows."
    )

    run = record_audit_run(
        db=db,
        asset_name=pii_result["filename"],
        audit_type="pii_scan_csv",
        compliance_score=score["compliance_score"],
        risk_score=score["risk_score"],
        risk_level=score["risk_level"],
        status=score["status"],
        pii_count=pii_result["total_findings"],
        opa_violation_count=0,
        llm_gap_count=0,
        summary=summary,
        raw_result_json={"pii": pii_result, "score": score},
        findings=pii_result["findings"],
    )
    return {"audit": _serialize_run(run, include_findings=True), "pii_result": pii_result, "score": score}


@app.post("/api/v1/audit/policy")
def audit_policy_metadata(req: PolicyMetadataRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    """Evaluate JSON asset metadata against OPA DPDP & ISO 27001 Rego policies."""
    opa_result = OpaClient().evaluate_metadata(req.metadata)
    score = calculate_risk_score(opa_result=opa_result)
    summary = (
        f"Evaluated '{req.asset_name}' ({opa_result['evaluation_mode']}): "
        f"{opa_result['total_violations']} policy violations."
    )

    run = record_audit_run(
        db=db,
        asset_name=req.asset_name,
        audit_type="policy_as_code",
        compliance_score=score["compliance_score"],
        risk_score=score["risk_score"],
        risk_level=score["risk_level"],
        status=score["status"],
        pii_count=0,
        opa_violation_count=opa_result["total_violations"],
        llm_gap_count=0,
        summary=summary,
        raw_result_json={"opa": opa_result, "score": score},
        findings=opa_result["findings"],
    )
    return {"audit": _serialize_run(run, include_findings=True), "opa_result": opa_result, "score": score}


@app.post("/api/v1/audit/pdf")
async def audit_pdf_policy(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Extract PDF text and run local Ollama llama3.2:3b policy gap analysis."""
    content = await file.read()
    filename = file.filename or "policy.pdf"
    llm_result = LlmPolicyAuditor().audit_pdf_bytes(content, filename=filename)
    score = calculate_risk_score(llm_result=llm_result)
    summary = (
        f"Audited PDF '{filename}' ({llm_result['analysis_mode']}): "
        f"{llm_result['total_gaps']} compliance gaps detected."
    )

    run = record_audit_run(
        db=db,
        asset_name=filename,
        audit_type="pdf_policy_gap",
        compliance_score=score["compliance_score"],
        risk_score=score["risk_score"],
        risk_level=score["risk_level"],
        status=score["status"],
        pii_count=0,
        opa_violation_count=0,
        llm_gap_count=llm_result["total_gaps"],
        summary=summary,
        raw_result_json={"llm": llm_result, "score": score},
        findings=llm_result["findings"],
    )
    return {"audit": _serialize_run(run, include_findings=True), "llm_result": llm_result, "score": score}


@app.post("/api/v1/audit/full")
async def run_full_enterprise_audit(
    asset_name: str = Form(default="Enterprise Data Asset"),
    csv_file: UploadFile | None = File(default=None),
    metadata_file: UploadFile | None = File(default=None),
    pdf_file: UploadFile | None = File(default=None),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Run unified multi-modal audit (Presidio CSV + OPA JSON + Ollama PDF) with cross-signal correlation."""
    if csv_file is None and metadata_file is None and pdf_file is None:
        raise HTTPException(status_code=400, detail="Provide at least one artifact (csv_file, metadata_file, or pdf_file).")

    pii_result: dict[str, Any] | None = None
    opa_result: dict[str, Any] | None = None
    llm_result: dict[str, Any] | None = None
    combined_findings: list[dict[str, Any]] = []

    if csv_file is not None:
        csv_bytes = await csv_file.read()
        pii_result = get_pii_scanner().scan_csv_bytes(csv_bytes, filename=csv_file.filename or "dataset.csv")
        combined_findings.extend(pii_result["findings"])

    if metadata_file is not None:
        meta_bytes = await metadata_file.read()
        try:
            metadata = json.loads(meta_bytes.decode("utf-8"))
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid metadata JSON: {exc}") from exc

        # Cross-engine correlation: feed actual PII scan discovery into OPA policy evaluation
        if pii_result is not None and pii_result["total_findings"] > 0:
            metadata["pii_detected"] = True
            metadata["contains_personal_data"] = True

        opa_result = OpaClient().evaluate_metadata(metadata)
        combined_findings.extend(opa_result["findings"])

    if pdf_file is not None:
        pdf_bytes = await pdf_file.read()
        llm_result = LlmPolicyAuditor().audit_pdf_bytes(pdf_bytes, filename=pdf_file.filename or "policy.pdf")
        combined_findings.extend(llm_result["findings"])

    score = calculate_risk_score(pii_result=pii_result, opa_result=opa_result, llm_result=llm_result)

    pii_cnt = pii_result["total_findings"] if pii_result else 0
    opa_cnt = opa_result["total_violations"] if opa_result else 0
    llm_cnt = llm_result["total_gaps"] if llm_result else 0
    summary = (
        f"Full audit on '{asset_name}': Risk={score['risk_score']}/100 ({score['risk_level']}), "
        f"PII={pii_cnt}, OPA Violations={opa_cnt}, PDF Policy Gaps={llm_cnt}."
    )

    run = record_audit_run(
        db=db,
        asset_name=asset_name,
        audit_type="full_audit",
        compliance_score=score["compliance_score"],
        risk_score=score["risk_score"],
        risk_level=score["risk_level"],
        status=score["status"],
        pii_count=pii_cnt,
        opa_violation_count=opa_cnt,
        llm_gap_count=llm_cnt,
        summary=summary,
        raw_result_json={"pii": pii_result, "opa": opa_result, "llm": llm_result, "score": score},
        findings=combined_findings,
    )

    return {
        "audit": _serialize_run(run, include_findings=True),
        "pii_result": pii_result,
        "opa_result": opa_result,
        "llm_result": llm_result,
        "score": score,
    }


@app.get("/api/v1/audits")
def list_audits(limit: int = 50, db: Session = Depends(get_db)) -> dict[str, Any]:
    """List recent audit runs from the ledger."""
    runs = db.query(AuditRun).order_by(AuditRun.created_at.desc()).limit(limit).all()
    return {"total": len(runs), "audits": [_serialize_run(r) for r in runs]}


@app.get("/api/v1/audits/{audit_id}")
def get_audit_detail(audit_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    """Fetch complete details and findings for a specific audit run."""
    run = db.query(AuditRun).filter(AuditRun.id == audit_id).first()
    if run is None:
        raise HTTPException(status_code=404, detail="Audit run not found")
    return _serialize_run(run, include_findings=True)


@app.get("/api/v1/ledger/verify")
def verify_ledger(db: Session = Depends(get_db)) -> dict[str, Any]:
    """Verify SHA-256 hash chain integrity across the immutable audit ledger."""
    return verify_ledger_integrity(db)


@app.get("/api/v1/audits/{audit_id}/export/csv")
def export_audit_csv(audit_id: str, db: Session = Depends(get_db)) -> StreamingResponse:
    """Export all findings of an audit run as a downloadable CSV report."""
    run = db.query(AuditRun).filter(AuditRun.id == audit_id).first()
    if run is None:
        raise HTTPException(status_code=404, detail="Audit run not found")

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Audit ID", "Asset Name", "Risk Score", "Compliance Score", "Risk Level", "Status", "Entry Hash"])
    writer.writerow([run.id, run.asset_name, run.risk_score, run.compliance_score, run.risk_level, run.status, run.entry_hash])
    writer.writerow([])
    writer.writerow(["Finding ID", "Source", "Framework", "Rule ID", "Severity", "Location", "Description", "Remediation"])
    for f in run.findings:
        writer.writerow([f.id, f.source, f.framework, f.rule_id, f.severity, f.location, f.description, f.remediation])

    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="grc_audit_{audit_id[:8]}.csv"'},
    )


def _safe_pdf_text(text: str) -> str:
    """Sanitize text for core PDF Helvetica font (Latin-1 safe)."""
    return text.encode("latin-1", errors="replace").decode("latin-1")


@app.get("/api/v1/audits/{audit_id}/export/pdf")
def export_audit_pdf(audit_id: str, db: Session = Depends(get_db)) -> StreamingResponse:
    """Export an executive PDF compliance audit report using fpdf2."""
    run = db.query(AuditRun).filter(AuditRun.id == audit_id).first()
    if run is None:
        raise HTTPException(status_code=404, detail="Audit run not found")

    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 10, _safe_pdf_text("GRC-Auditor Executive Compliance Report"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 6, _safe_pdf_text(f"Audit ID: {run.id}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.cell(0, 6, _safe_pdf_text(f"Timestamp (UTC): {run.created_at.isoformat() if run.created_at else 'N/A'}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.cell(0, 6, _safe_pdf_text(f"Asset Name: {run.asset_name} | Audit Type: {run.audit_type}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.cell(
        0,
        6,
        _safe_pdf_text(
            f"Risk Score: {run.risk_score}/100 ({run.risk_level}) | "
            f"Compliance Score: {run.compliance_score}/100 | Status: {run.status}"
        ),
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.cell(0, 6, _safe_pdf_text(f"Ledger Hash: {run.entry_hash}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(4)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, _safe_pdf_text("Executive Summary"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "", 10)
    pdf.multi_cell(pdf.epw, 6, _safe_pdf_text(run.summary), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(4)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, _safe_pdf_text(f"Detailed Findings ({len(run.findings)})"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "", 9)

    for idx, f in enumerate(run.findings[:100], start=1):
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 9)
        pdf.multi_cell(
            pdf.epw,
            5,
            _safe_pdf_text(f"{idx}. [{f.severity}] {f.rule_id} ({f.framework} - {f.source})"),
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
        pdf.set_font("Helvetica", "", 9)
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(pdf.epw, 5, _safe_pdf_text(f"   Location: {f.location}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(pdf.epw, 5, _safe_pdf_text(f"   Finding: {f.description}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(pdf.epw, 5, _safe_pdf_text(f"   Remediation: {f.remediation}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(1)

    pdf_bytes = bytes(pdf.output())
    return StreamingResponse(
        io.BytesIO(pdf_bytes),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="grc_audit_{audit_id[:8]}.pdf"'},
    )
