# GRC-Auditor — Automated Enterprise Risk & Data Governance Auditor

Lightweight, 100% local-first Continuous Control Monitoring & Policy-as-Code engine aligned with **India's DPDP Act, 2023** and **ISO/IEC 27001:2022**.

## Architecture

- **Backend API (`app/main.py`):** Python 3.12 + FastAPI + Uvicorn
- **PII Scanner (`app/pii_scanner.py`):** Microsoft Presidio + spaCy (`en_core_web_sm`) + custom recognizers (`IN_AADHAAR` with Verhoeff validation, `IN_PAN`, `IN_PHONE`)
- **Policy-as-Code (`policies/`, `app/opa_client.py`):** Open Policy Agent (OPA) Rego policies (`grc.dpdp`, `grc.iso27001`) with automatic local fallback if Docker OPA is offline
- **Local LLM Policy Auditor (`app/llm_auditor.py`):** `pypdf` extraction + Ollama (`llama3.2:3b`) JSON gap analysis with heuristic clause fallback if Ollama is offline
- **Audit Ledger (`app/database.py`):** PostgreSQL 16 (with SQLite fallback) storing SHA-256 hash-chained `AuditRun` & `AuditFinding` records
- **Dashboard (`dashboard/app.py`):** Streamlit + Plotly executive dashboard with CSV & PDF report export

## Quick Start (Windows PowerShell)

1. **Activate virtual environment:**
   ```powershell
   .\.venv\Scripts\Activate.ps1
   ```
2. **Start Docker services (PostgreSQL 16 + OPA):**
   ```powershell
   docker compose up -d
   ```
3. **Ensure Ollama model is available (optional, for live LLM PDF audits):**
   ```powershell
   ollama pull llama3.2:3b
   ```
4. **Start FastAPI backend:**
   ```powershell
   uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
   ```
5. **Start Streamlit dashboard (in a second terminal):**
   ```powershell
   streamlit run dashboard/app.py
   ```
6. **Run automated tests:**
   ```powershell
   pytest -v
   ```
