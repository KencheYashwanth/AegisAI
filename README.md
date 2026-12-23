# AegisAI — An Intelligent Multi-Agent Framework for Collaborative Cyber Threat Detection, Analysis and Response

> **Sreenidhi Institute of Science and Technology (Autonomous)**  
> Department of CSE-DS | Major Project (`9M889`) | Batch `A5`  
> **Team:** K. Yashwanth (`23311A6714`) · V. Venu (`23311A6749`) · C. Sreeteja (`23311A6710`)  
> **Guide:** Mr. PVK. Sandeep (Associate Professor) · **Coordinator:** Mrs. Samatha A (Assistant Professor) · **HOD, CSE-DS:** Dr. Md. Jaffar Sadiq (Professor)  
> **SDG Alignment:** SDG 9 (Industry, Innovation, and Infrastructure) & SDG 16 (Peace, Justice, and Strong Institutions)

---

## Overview

**AegisAI** is a complete, end-to-end defensive cybersecurity platform that coordinates **four specialized detection agents** through a genuine **LangGraph** stateful workflow, correlates related cross-domain observables into consolidated incidents, explains evidence using an **evidence-grounded Google Gemini LLM Security Analyst** (with an automatic offline fallback), and enforces **human-in-the-loop administrator approval** before any simulated response executes.

> **Core Principle:** Threat detection is performed by **deterministic security rules and Scikit-learn ML models**, never solely by an LLM. The LLM interprets consolidated findings, separates confirmed facts from uncertainties, and recommends prioritized mitigations.

---

## Project Status (All 8 Phases Completed)

- [x] **Phase 1:** Reference Analysis, Four-Tier Architecture Blueprint & Project Setup
- [x] **Phase 2:** FastAPI Backend, MongoDB (`12` indexed collections), Argon2 + JWT RBAC Auth
- [x] **Phase 3:** 4 Specialized Detection Agents (Network, Phishing URL/Email, Static Malware, User Behaviour) + ML Training CLI
- [x] **Phase 4:** LangGraph 9-Node Orchestration, Cross-Domain Correlation & 5-Level Severity Scoring
- [x] **Phase 5:** Live Google Gemini (`gemini-3.5-flash-lite`) Analyst, Offline Grounded Fallback & Downloadable `.md`/`.json` Reports
- [x] **Phase 6:** React.js + Vite Dark SOC Dashboard (all 9 routed pages — 7 authenticated + Login/Register — connected to live APIs with `React.lazy()` code splitting)
- [x] **Phase 7:** Full-Stack Verification (`26/26` pytest in `16.5s`, `3/3` Vitest smoke tests, `8/8` live E2E MongoDB + Gemini scenario, `37` OpenAPI routes, zero-warning `vite build`)
- [x] **Phase 8:** Final Documentation, Production Ops Upgrades (Model Registry, optional VirusTotal/AbuseIPDB enrichment, CSV batch ingestion, Docker Compose, GitHub Actions CI & PowerShell launcher)
- [x] **Phase 9:** Per-User Analysis Isolation (`owner_id` / `owner_email` stamping, scoped reads & dashboard stats, `403` cross-owner checks, MongoDB `owner_id` indexes, backfill migration CLI & real-Mongo isolation test; `3` live MongoDB checks)

---

## Prerequisites

- **Python** `3.11+` *(tested locally on Python `3.14.6`)*
- **Node.js** `18+` & **npm** *(tested locally on Node `v24.18.0`, npm `11.16.0`)*
- **MongoDB Server** *(tested locally on MongoDB Server `8.3` at `mongodb://127.0.0.1:27017`)* or MongoDB Atlas
- **Google Gemini API key** *(optional — offline grounded fallback runs automatically if omitted)*

---

## Installation & Quick Start (Windows PowerShell)

### 1. Environment Configuration
```powershell
cd "d:\Major Project\AegisAI"
Copy-Item .env.example .env

# Generate a strong JWT_SECRET_KEY and paste it into .env
python -c "import secrets; print(secrets.token_urlsafe(48))"
```
Open `d:\Major Project\AegisAI\.env` and configure:
- `JWT_SECRET_KEY` — paste the generated random string
- `MONGODB_URI` — default `mongodb://127.0.0.1:27017`
- `LLM_PROVIDER=gemini`
- `LLM_MODEL_NAME=gemini-3.5-flash-lite`
- `LLM_API_KEY=<your-google-ai-studio-key>` *(leave blank to run offline grounded fallback)*

> **Security:** Never commit `.env` or paste API keys into `.env.example`.

### 2. Backend Setup & Admin Bootstrap
```powershell
cd "d:\Major Project\AegisAI\backend"
python -m venv .venv            # Only needed once if .venv does not exist
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Optional: create initial administrator account interactively
python -m app.scripts.seed_admin

# Start FastAPI server (Swagger UI at http://127.0.0.1:8000/docs)
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

### 3. Frontend Setup
Open a second PowerShell terminal:
```powershell
cd "d:\Major Project\AegisAI\frontend"
npm install
npm run dev
```
Open **`http://127.0.0.1:5173`** in your browser. Vite proxies `/api` to `http://127.0.0.1:8000` automatically.

---

## Running Automated Tests

```powershell
cd "d:\Major Project\AegisAI\backend"
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe -m tests.live_mongo_check
.\.venv\Scripts\python.exe -m tests.e2e_live_scenario
```

Frontend production build check:
```powershell
cd "d:\Major Project\AegisAI\frontend"
npm run build
```

---

## Documentation Index

- [PHASE1_SPEC.md](documentation/PHASE1_SPEC.md) — Consolidated academic requirements, literature review gap & roadmap
- [ARCHITECTURE.md](documentation/ARCHITECTURE.md) — Four-tier architecture, LangGraph 9-node workflow, correlation & severity scoring
- [API_AND_DATABASE.md](documentation/API_AND_DATABASE.md) — All `37` REST endpoints & `12` MongoDB collections with indexes
- [ML_AND_LLM_GUIDE.md](documentation/ML_AND_LLM_GUIDE.md) — Detection baselines, dataset training CLI & Gemini analyst grounding
- [TESTING_AND_LIMITATIONS.md](documentation/TESTING_AND_LIMITATIONS.md) — Verified test results, honest limitations & future enhancements

---

## Defensive Safety & Ethics Notice

AegisAI is strictly a **defensive cybersecurity monitoring and analysis prototype**:
- Uploaded files are stored in non-public `storage/quarantine/` under a `.quar` extension and are **never executed**.
- Submitted URLs are analyzed **passively** (lexical features & rules only; **no HTTP/DNS requests** are sent).
- Approved response actions execute **only simulated handlers** (`executed_simulated`) with immutable audit logs; no live firewall, endpoint, or identity system is modified.
- All automated verification uses synthetic RFC 5737 / RFC 2606 test data and automatically cleans up created records.
