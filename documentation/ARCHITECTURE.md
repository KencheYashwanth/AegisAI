# AegisAI — System Architecture & LangGraph Workflow

## 1. Four-Tier Architecture

```mermaid
flowchart TB
    subgraph T1["Tier 1: Presentation & Dashboard Layer (React.js + Vite)"]
        UI1["Login / Register (RBAC)"]
        UI2["Dashboard (Live Recharts KPIs)"]
        UI3["Threat Analysis (6 Modes)"]
        UI4["Incidents, Agent Monitor & Reports"]
        UI5["Admin Console (Approval Gate & Audit)"]
    end

    subgraph T2["Tier 2: API Gateway & Orchestration Layer (FastAPI + LangGraph)"]
        API["FastAPI REST Gateway (37 Routes, JWT, Pydantic v2, Rate Limit)"]
        LG["LangGraph 9-Node StateGraph (AegisGraphState)"]
        CORR["Cross-Domain Observable Correlation Engine"]
        SEV["Transparent 5-Level Severity Engine"]
    end

    subgraph T3["Tier 3: Specialized AI Agents & LLM Analyst Layer"]
        A1["Agent 1: Network Threat (Flow Rules + Optional RF)"]
        A2["Agent 2: Phishing URL/Email (Passive Lexical/NLP + Optional ML)"]
        A3["Agent 3: Malware Indicator (Static Hash/Entropy/Magic + Optional RF)"]
        A4["Agent 4: User Behaviour (Baseline Rules + Optional IForest)"]
        LLM["Google Gemini (gemini-3.5-flash-lite) + Grounded Offline Fallback"]
    end

    subgraph T4["Tier 4: Persistence & Extensibility Layer (MongoDB)"]
        DB[("MongoDB 8.3 — aegisai_db (12 Indexed Collections)")]
        Q["Non-Public Quarantine Store (storage/quarantine/*.quar)"]
    end

    T1 <-->|"HTTP/JSON + Bearer JWT"| API
    API --> LG
    LG --> A1 & A2 & A3 & A4
    A1 & A2 & A3 & A4 --> CORR
    CORR --> SEV
    SEV --> LLM
    LLM --> API
    API <--> DB
    A3 --> Q
```

---

## 2. LangGraph 9-Node Workflow (`backend/app/orchestration/workflow.py`)

```mermaid
flowchart TD
    START([START]) --> V["validate_and_classify"]
    V -->|"conditional route"| N["network_agent_node"]
    V -->|"conditional route"| P["phishing_agent_node"]
    V -->|"conditional route"| M["malware_agent_node"]
    V -->|"conditional route"| U["user_behavior_agent_node"]
    N & P & M & U -->|"next queued agent or converge"| C["correlate_evidence"]
    C -->|"suspicious found"| INC["consolidate_incident"]
    C -->|"all benign"| FIN["finalize_result"]
    INC --> L["llm_analyst_node"]
    L --> FIN
    FIN --> END([END])
```

- **Shared Blackboard State (`AegisGraphState`):** `submission_id`, `input_category`, `raw_input_metadata`, `inputs_by_domain`, `active_agents`, `agent_queue`, `agent_execution_status`, per-agent finding lists, `correlation_results`, `severity_assessment`, `consolidated_incident`, `llm_explanation`, `recommended_actions`, `approval_status`, `final_result`, `errors`.
- **Conditional Routing:** Only agents with corresponding input execute (e.g., URL-only executes **only** `phishing_agent_node` and marks the other 3 `skipped`).
- **Fault Isolation:** Each node catches runtime exceptions independently, records `status="failed"` + error message, and permits remaining nodes to complete.

---

## 3. Cross-Domain Correlation Engine (`backend/app/correlation/engine.py`)

Correlation **never** groups two alerts merely because both are suspicious. Explicit shared observables are required:

| Rule ID | Shared Entity | Score Contribution |
|---------|---------------|--------------------|
| `CORR_SHARED_FILE_HASH` | `file_hashes` | `+0.50` |
| `CORR_SHARED_IP` | `ips` | `+0.45` |
| `CORR_SHARED_ACCOUNT_ID` | `account_ids` | `+0.40` |
| `CORR_SHARED_DOMAIN` | `domains` | `+0.40` |
| `CORR_SHARED_URL` | `urls` | `+0.40` |
| `CORR_SHARED_HOSTNAME` | `hostnames` | `+0.35` |
| `CORR_SHARED_EMAIL` | `emails` | `+0.30` |
| `CORR_TEMPORAL_PROXIMITY` | `timestamps` *(only when entity-linked)* | `+0.20` |

Defaults (configurable in `.env`): `CORRELATION_TIME_WINDOW_MINUTES=60`, `CORRELATION_SCORE_THRESHOLD=0.55`.

---

## 4. Threat Severity Scoring (`backend/app/correlation/severity.py`)

Individual agent `confidence` (`0.0–1.0`) and `evidence_strength` (`none`/`weak`/`moderate`/`strong`) remain separate from consolidated incident severity (`0–100`):
1. **Base score** anchored on strongest individual evidence strength (`weak=18`, `moderate=38`, `strong=58`).
2. **High/Critical indicator bonus:** `+4` pts per High/Critical-hint indicator (capped at `+15`).
3. **Peak confidence bump:** `+8` if ≥ `0.85`, `+4` if ≥ `0.65` (never blind-averaged).
4. **Correlation bonus:** up to `+22` pts when entity-linked cross-domain correlation meets threshold (`+5` awareness bump only if multiple suspicious domains are uncorrelated).
5. **Thresholds:** `>=80` **Critical** · `>=55` **High** · `>=35` **Medium** · `>=15` **Low** · `<15` **Informational**.

---

## 5. Human-in-the-Loop Response Governance

1. Consolidated incidents generate `pending` records in `administrator_approvals`.
2. Non-admin users receive HTTP `403` on approval/rejection endpoints.
3. Approving executes only a safe academic sandbox simulator (`simulate_block_control`, `simulate_quarantine_control`, `simulate_account_reset`, `manual_review_log`) and stores `status="executed_simulated"`.
4. Rejecting records `status="rejected"` and optional review notes.
5. Double-decisions are blocked with HTTP `409 Conflict`.
6. Every decision writes an immutable record to `audit_logs`.
