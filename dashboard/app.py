"""Streamlit Executive GRC Dashboard for GRC-Auditor."""

from __future__ import annotations

import os

import httpx
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from dotenv import load_dotenv

load_dotenv()

API_BASE_URL = os.getenv("API_BASE_URL", "http://localhost:8000").rstrip("/")

st.set_page_config(
    page_title="GRC-Auditor | Enterprise Risk & Data Governance",
    page_icon="🛡️",
    layout="wide",
)

st.title("🛡️ GRC-Auditor — Continuous Control Monitoring & Policy-as-Code")
st.caption("Local-first Enterprise Risk & Data Governance Auditor (Presidio + OPA Rego + Ollama llama3.2:3b + PostgreSQL)")


def fetch_health() -> dict | None:
    try:
        resp = httpx.get(f"{API_BASE_URL}/health", timeout=3.0)
        resp.raise_for_status()
        return resp.json()
    except Exception:
        return None


# Sidebar: Service Connectivity
with st.sidebar:
    st.header("System Health")
    health = fetch_health()
    if health is None:
        st.error(f"FastAPI backend unreachable at {API_BASE_URL}")
        st.info("Start API with: `uvicorn app.main:app --reload`")
    else:
        st.success(f"API: Online ({health.get('database_backend', 'unknown')})")
        st.write(f"**Presidio NLP:** `{health.get('presidio_nlp', 'N/A')}`")

        opa_ok = health.get("opa", {}).get("reachable", False)
        st.write(f"**OPA Engine:** {'🟢 Live Container' if opa_ok else '🟡 Local Fallback'}")

        ollama_info = health.get("ollama", {})
        ollama_ok = ollama_info.get("reachable", False)
        model_ok = ollama_info.get("model_available", False)
        if ollama_ok and model_ok:
            st.write(f"**Ollama LLM:** 🟢 `{ollama_info.get('model')}`")
        elif ollama_ok:
            st.write(f"**Ollama LLM:** 🟡 Running (pull `{ollama_info.get('model')}`)")
        else:
            st.write("**Ollama LLM:** 🟡 Heuristic Fallback")

    st.divider()
    st.markdown("**Frameworks Covered**")
    st.markdown("- India DPDP Act, 2023\n- ISO/IEC 27001:2022 Annex A\n- CERT-In Breach SLA Baseline")


tab_run, tab_posture, tab_ledger, tab_sandbox = st.tabs(
    ["🚀 Run Audit", "📊 Compliance Posture", "🔗 Immutable Ledger", "🔍 PII Text Sandbox"]
)


with tab_run:
    st.subheader("Upload Governance Artifacts for Multi-Engine Audit")
    col1, col2, col3 = st.columns(3)
    with col1:
        csv_upload = st.file_uploader("Dataset CSV (Presidio PII Scan)", type=["csv"])
    with col2:
        json_upload = st.file_uploader("Metadata JSON (OPA Policy-as-Code)", type=["json"])
    with col3:
        pdf_upload = st.file_uploader("Policy PDF (Ollama LLM Gap Check)", type=["pdf"])

    asset_name = st.text_input(
        "Asset / System Name",
        value="",
        placeholder="Enter asset or system name (e.g., Production Customer DB)",
    )

    run_uploaded = st.button("Run Audit on Uploaded Files", type="primary", use_container_width=True)

    if run_uploaded:
        files_payload = {}
        uploaded_names = []
        if csv_upload is not None:
            files_payload["csv_file"] = (csv_upload.name, csv_upload.getvalue(), "text/csv")
            uploaded_names.append(csv_upload.name)
        if json_upload is not None:
            files_payload["metadata_file"] = (json_upload.name, json_upload.getvalue(), "application/json")
            uploaded_names.append(json_upload.name)
        if pdf_upload is not None:
            files_payload["pdf_file"] = (pdf_upload.name, pdf_upload.getvalue(), "application/pdf")
            uploaded_names.append(pdf_upload.name)

        asset_label = asset_name.strip() or (uploaded_names[0] if uploaded_names else "Uploaded Asset")

        if not files_payload:
            st.warning("Please upload at least one file (CSV, JSON, or PDF) to run an audit.")
        else:
            with st.spinner("Running Presidio PII Scanner, OPA Rego Engine, and Local LLM Auditor..."):
                try:
                    resp = httpx.post(
                        f"{API_BASE_URL}/api/v1/audit/full",
                        data={"asset_name": asset_label},
                        files=files_payload,
                        timeout=120.0,
                    )
                    resp.raise_for_status()
                    result = resp.json()
                    st.session_state["latest_audit_id"] = result["audit"]["id"]
                    st.success(f"Audit completed! ID: `{result['audit']['id']}` — Switch to **Compliance Posture** tab to inspect.")
                except Exception as exc:
                    st.error(f"Audit request failed: {exc}")


with tab_posture:
    st.subheader("Executive Risk & Compliance Posture")
    try:
        audits_resp = httpx.get(f"{API_BASE_URL}/api/v1/audits?limit=25", timeout=5.0)
        audits_resp.raise_for_status()
        audits_list = audits_resp.json().get("audits", [])
    except Exception:
        audits_list = []

    if not audits_list:
        st.info("No audit runs recorded yet. Run an audit in the first tab.")
    else:
        options = {f"{a['asset_name']} | {a['risk_level']} ({a['risk_score']}/100) | {a['id'][:8]}": a["id"] for a in audits_list}
        default_idx = 0
        latest_id = st.session_state.get("latest_audit_id")
        if latest_id:
            for idx, aid in enumerate(options.values()):
                if aid == latest_id:
                    default_idx = idx
                    break

        selected_label = st.selectbox("Select Audit Run", list(options.keys()), index=default_idx)
        selected_id = options[selected_label]

        detail_resp = httpx.get(f"{API_BASE_URL}/api/v1/audits/{selected_id}", timeout=5.0)
        detail_resp.raise_for_status()
        detail = detail_resp.json()

        m1, m2, m3, m4, m5 = st.columns(5)
        m1.metric("Risk Score", f"{detail['risk_score']} / 100")
        m2.metric("Compliance Score", f"{detail['compliance_score']} / 100")
        m3.metric("Risk Level", detail["risk_level"])
        m4.metric("PII Detections", detail["pii_count"])
        m5.metric("OPA + LLM Gaps", detail["opa_violation_count"] + detail["llm_gap_count"])

        # Export Buttons
        exp1, exp2, _ = st.columns([1, 1, 3])
        csv_bytes = httpx.get(f"{API_BASE_URL}/api/v1/audits/{selected_id}/export/csv", timeout=10.0).content
        pdf_bytes = httpx.get(f"{API_BASE_URL}/api/v1/audits/{selected_id}/export/pdf", timeout=10.0).content
        exp1.download_button(
            "⬇️ Export CSV Report",
            data=csv_bytes,
            file_name=f"grc_audit_{selected_id[:8]}.csv",
            mime="text/csv",
            use_container_width=True,
        )
        exp2.download_button(
            "⬇️ Export PDF Report",
            data=pdf_bytes,
            file_name=f"grc_audit_{selected_id[:8]}.pdf",
            mime="application/pdf",
            use_container_width=True,
        )

        c1, c2 = st.columns(2)
        with c1:
            gauge_fig = go.Figure(
                go.Indicator(
                    mode="gauge+number",
                    value=detail["compliance_score"],
                    title={"text": "Compliance Posture (0-100)"},
                    gauge={
                        "axis": {"range": [0, 100]},
                        "bar": {"color": "#1f77b4"},
                        "steps": [
                            {"range": [0, 40], "color": "#ffcccc"},
                            {"range": [40, 75], "color": "#fff3cd"},
                            {"range": [75, 100], "color": "#d4edda"},
                        ],
                    },
                )
            )
            gauge_fig.update_layout(height=300, margin=dict(l=20, r=20, t=50, b=20))
            st.plotly_chart(gauge_fig, use_container_width=True)

        findings = detail.get("findings", [])
        with c2:
            if findings:
                fdf = pd.DataFrame(findings)
                sev_counts = fdf["severity"].value_counts().reset_index()
                sev_counts.columns = ["Severity", "Count"]
                bar_fig = px.bar(
                    sev_counts,
                    x="Severity",
                    y="Count",
                    color="Severity",
                    title="Findings by Severity",
                    color_discrete_map={
                        "CRITICAL": "#d62728",
                        "HIGH": "#ff7f0e",
                        "MEDIUM": "#ffbb78",
                        "LOW": "#2ca02c",
                    },
                )
                bar_fig.update_layout(height=300, margin=dict(l=20, r=20, t=50, b=20))
                st.plotly_chart(bar_fig, use_container_width=True)
            else:
                st.success("Zero compliance findings detected for this audit run.")

        if findings:
            st.markdown("### Findings & Remediation Backlog")
            fdf = pd.DataFrame(findings)
            sev_filter = st.multiselect(
                "Filter by Severity",
                options=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                default=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
            )
            filtered = fdf[fdf["severity"].isin(sev_filter)]
            st.dataframe(
                filtered[["severity", "source", "framework", "rule_id", "location", "description", "remediation"]],
                use_container_width=True,
                hide_index=True,
            )

        raw = detail.get("raw_result") or {}
        if raw.get("pii") and raw["pii"].get("masked_preview"):
            st.markdown("### Masked Dataset Preview (Presidio Anonymizer)")
            st.dataframe(pd.DataFrame(raw["pii"]["masked_preview"]), use_container_width=True, hide_index=True)


with tab_ledger:
    st.subheader("Immutable SHA-256 Hash-Chained Audit Ledger")
    if st.button("Verify Ledger Cryptographic Integrity"):
        try:
            ver = httpx.get(f"{API_BASE_URL}/api/v1/ledger/verify", timeout=5.0).json()
            if ver.get("valid"):
                st.success(f"Ledger Integrity Verified: {ver.get('total_entries')} entries intact, 0 tampered rows.")
            else:
                st.error(f"Integrity Violation Detected! Broken entries: {ver.get('broken_entries')}")
        except Exception as exc:
            st.error(f"Verification failed: {exc}")

    try:
        runs = httpx.get(f"{API_BASE_URL}/api/v1/audits?limit=50", timeout=5.0).json().get("audits", [])
        if runs:
            ldf = pd.DataFrame(runs)
            st.dataframe(
                ldf[["created_at", "asset_name", "audit_type", "risk_score", "risk_level", "status", "prev_hash", "entry_hash"]],
                use_container_width=True,
                hide_index=True,
            )
    except Exception:
        st.info("Connect FastAPI backend to view audit ledger.")


with tab_sandbox:
    st.subheader("Presidio Indian PII Redaction Sandbox")
    input_text = st.text_area(
        "Enter or paste text to scan for PII (Aadhaar, PAN, phone, email, etc.)",
        value="",
        placeholder="Paste text here...",
        height=120,
    )
    if st.button("Scan & Anonymize Text"):
        if not input_text.strip():
            st.warning("Please enter text to scan.")
        else:
            try:
                res = httpx.post(
                    f"{API_BASE_URL}/api/v1/audit/pii/text",
                    json={"asset_name": "sandbox_text", "text": input_text},
                    timeout=10.0,
                )
                res.raise_for_status()
                payload = res.json()["pii_result"]
                st.markdown("**Anonymized Output:**")
                st.code(payload["anonymized_text"], language="text")
                st.markdown(f"**Entities Detected ({payload['total_findings']}):** `{payload['entity_counts']}`")
                if payload["findings"]:
                    st.dataframe(pd.DataFrame(payload["findings"]), use_container_width=True, hide_index=True)
            except Exception as exc:
                st.error(f"Scan failed: {exc}")
