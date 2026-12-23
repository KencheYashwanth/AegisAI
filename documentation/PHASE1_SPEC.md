# AegisAI — Phase 1 Requirements Specification & Architecture Blueprint

> Derived strictly from:
> 1. `AegisAI-Project_Design_Presentation.pptx` (11 slides)
> 2. `AegisAI-6 Page Abstract.pdf` (6 pages)
> 3. `AegisAI-1 Page Abstract.pdf` (1 page)

---

## 1. Consolidated Requirements Specification

### 1.1 Academic Project Metadata
- **Title:** AegisAI – An Intelligent Multi-Agent Framework for Collaborative Cyber Threat Detection, Analysis and Response
- **Institution:** Sreenidhi Institute of Science and Technology (Autonomous), Department of CSE-DS
- **Course / Batch:** Major Project (9M889), Batch A5
- **Team Members:** K. Yashwanth (`23311A6714`), V. Venu (`23311A6749`), C. Sreeteja (`23311A6710`)
- **Faculty:** Internal Guide: Mr. PVK. Sandeep (Associate Professor) | Project Coordinator: Mrs. Samatha A (Assistant Professor) | HOD, CSE-DS: Dr. Md. Jaffar Sadiq (Professor)
- **Project Nature:** Application
- **Domains:** Artificial Intelligence / ML / Deep Learning; Computer Networks / Information Security / Cyber Security; Software Engineering
- **SDG Alignment:** **SDG 9** (Industry, Innovation, and Infrastructure) & **SDG 16** (Peace, Justice, and Strong Institutions)

### 1.2 Problem Statement & Research Gap
- **Problem:** Modern cyberattacks span multiple vectors (network intrusions, phishing URLs/emails, malware indicators, suspicious user activity). Traditional tools operate in isolated silos and produce fragmented alerts, forcing security administrators to manually cross-reference logs while threats progress.
- **Research Gap (from Slide 3–4 literature review):**
  1. *Isolated Detection vs. Multi-Stage Correlation:* Buczak & Guven (2016), Şahingöz et al. (2019), and Ucci et al. (2019) address single domains in isolation with no linkage between phishing delivery, malware indicators, network C2 flows, and anomalous user behavior.
  2. *Explainable Triage & Governance:* Standalone LLM setups (Hassanin & Moustafa, 2024; Habibzadeh et al., 2025) risk hallucinations and lack deterministic ML/rule detection, stateful multi-agent orchestration (Srinivas et al., 2025), and mandatory human-in-the-loop approval before response actions.

### 1.3 Functional Requirements
| ID | Requirement | Tier |
|----|-------------|------|
| FR-01 | User registration, login, JWT authentication, and RBAC (`user`, `admin`) | Tier 1 & 2 |
| FR-02 | Submit single-domain inputs: network traffic records, URLs, emails, files, user activity logs | Tier 1 & 2 |
| FR-03 | Support combined multi-source security investigations triggering multiple relevant agents | Tier 2 & 3 |
| FR-04 | Independent Network, Phishing/URL/Email, Malware Static, and User Behaviour detection agents | Tier 3 |
| FR-05 | Hybrid detection: ML models + deterministic rule-based evidence (LLM never sole detector) | Tier 3 |
| FR-06 | Stateful LangGraph workflow with shared blackboard state, conditional routing, and error isolation | Tier 2 |
| FR-07 | Explainable cross-domain correlation engine using real timestamps, identifiers, and indicators | Tier 2 |
| FR-08 | Consistent 5-level severity scoring (`Informational`, `Low`, `Medium`, `High`, `Critical`) separated from per-agent confidence & evidence strength | Tier 2 |
| FR-09 | Evidence-grounded LLM Security Analyst producing structured JSON explanations & mitigations (with offline fallback) | Tier 3 |
| FR-10 | Persistent storage in MongoDB across 12 indexed collections | Tier 4 |
| FR-11 | Human-in-the-loop response approval gate: approve/reject recommended actions, audit-log all decisions, simulate actions unless authorized handler configured | Tier 1, 2 & 4 |
| FR-12 | Centralized React.js dashboard with live backend stats, alerts, incidents, agent activity monitor, downloadable reports, and admin panel | Tier 1 |

### 1.4 Non-Functional & Safety Requirements
- **Security:** Password hashing (Argon2), JWT bearer tokens, RBAC guards, Pydantic validation, CORS allow-list, rate limiting, audit trails.
- **Defensive Safety:** Never execute uploaded binaries/scripts; never visit submitted URLs; store uploads outside public frontend dirs (`storage/quarantine/`); strict MIME/extension/size checks; distinguish *suspicious indicators* from *confirmed malware*; zero automatic destructive actions.
- **Reliability & Honesty:** Fault-tolerant LangGraph nodes (one failing agent does not crash the whole run); rule-based fallbacks explicitly labelled; never fabricate metrics or findings.
- **Hardware Target (Slide 8):** Intel Core i5+ workstation, 16 GB RAM, 256 GB SSD, 64-bit OS.

---

## 2. Final Four-Tier System Architecture

```mermaid
flowchart TB
    subgraph T1["Tier 1: Presentation & Dashboard Layer (React.js)"]
        UI1["Auth & Role-Based UI"]
        UI2["Threat Submission Console"]
        UI3["Alerts, Incidents & Agent Monitor"]
        UI4["Reports & Admin Approval Console"]
    end

    subgraph T2["Tier 2: API Gateway & Orchestration Layer (FastAPI + LangGraph)"]
        API["FastAPI REST Gateway + RBAC + Validation"]
        LG["LangGraph Stateful Orchestrator & Conditional Router"]
        CORR["Cross-Domain Event Correlation & Severity Engine"]
    end

    subgraph T3["Tier 3: Specialized AI Agents & LLM Analyst Layer"]
        A1["Network Threat Agent (ML + Rules)"]
        A2["Phishing URL/Email Agent (NLP/Lexical + Rules)"]
        A3["Malware Indicator Agent (Static + ML + Rules)"]
        A4["User Behaviour Agent (Anomaly ML + Rules)"]
        LLM["LLM Security Analyst (Pluggable + Grounded Fallback)"]
    end

    subgraph T4["Tier 4: Persistence & Extensibility Layer (MongoDB)"]
        DB[("MongoDB Central Repository (12 Collections)")]
        Q["Quarantine File Store (Non-Public)"]
        EXT["Extensible Agents & Threat-Intel Feeds"]
    end

    T1 <-->|"HTTPS / JSON + JWT"| API
    API --> LG
    LG --> A1
    LG --> A2
    LG --> A3
    LG --> A4
    A1 & A2 & A3 & A4 --> CORR
    CORR --> LLM
    LLM --> API
    API <--> DB
    API --> Q
    EXT -.->|"Pluggable"| LG
```

---

## 3. Complete 8-Phase Development Roadmap (Mapped to 6-Week Plan)

| Phase | Academic Week | Deliverables | Status |
|-------|---------------|--------------|--------|
| **Phase 1** | Week 1 | Requirements analysis, architecture blueprint, directory scaffold, `.env.example`, venv setup | **In Progress** |
| **Phase 2** | Week 2 | FastAPI core, MongoDB async connection + indexes, Argon2/JWT auth, RBAC, initial REST APIs | Pending |
| **Phase 3** | Week 2 | 4 Specialized Detection Agents (baseline rule engines + dataset pipelines + trained ML models) | Pending |
| **Phase 4** | Week 3 | LangGraph state graph, conditional edges, fault isolation, cross-domain correlation & severity engine | Pending |
| **Phase 5** | Week 3 | Pluggable LLM Security Analyst, strict JSON schema validation, evidence-grounded offline fallback | Pending |
| **Phase 6** | Week 4 | React.js dark SOC dashboard (all 7 pages connected to real APIs, zero hardcoded stats) | Pending |
| **Phase 7** | Week 5 | End-to-end integration, synthetic multi-vector scenario tests, approval gate verification, pytest suite | Pending |
| **Phase 8** | Week 6 | Final README, API/DB/ML/LangGraph docs, measured evaluation report, demo walkthrough | Pending |

---

## 4. Recommended Datasets & ML Algorithms per Agent

> Note: No dataset will be downloaded blindly and **zero metrics will be fabricated**. Every ML module starts with a clearly labelled deterministic rule-based baseline, then integrates a trained model once the dataset is verified and evaluated locally.

| Agent | Candidate Public Dataset(s) | Core Features | Algorithms to Evaluate | Key Metrics |
|-------|-----------------------------|---------------|------------------------|-------------|
| **1. Network Threat** | CIC-IDS2017 / CSE-CIC-IDS2018 (or UNSW-NB15 as compact alternative) | Flow duration, protocol, src/dst ports, packet/byte rates, TCP flags, inter-arrival stats | Random Forest, Decision Tree, Isolation Forest (anomaly), optional XGBoost | Recall, Precision, F1, FPR, ROC-AUC, Confusion Matrix |
| **2. Phishing URL/Email** | Phishing URL datasets (e.g. PhishTank / UCI Phishing Websites / verified Kaggle lexical URL CSV) + public spam/phishing email corpus | URL length, entropy, IP-in-host, `@`/hyphen/subdomain counts, suspicious TLD/keywords, TF-IDF n-grams on email text | Random Forest, Logistic Regression + TF-IDF, deterministic lexical/header rules | Recall, Precision, F1, FPR, ROC-AUC |
| **3. Malware Indicator** | EMBER (static PE features, JSONL) or compact benign/malicious static-feature subset | SHA-256/MD5/SHA-1, file size, Shannon entropy, magic bytes vs extension mismatch, PE section/import flags (when PE), suspicious strings | Random Forest, SVM, rule-based static indicator engine | Recall, Precision, F1, FPR, ROC-AUC |
| **4. User Behaviour** | CERT Insider Threat (synthetic) or LANL auth logs (or documented synthetic enterprise baseline for reproducible demo) | Hour-of-day, login frequency delta, geo/IP novelty, failed login bursts, privilege escalation indicators, resource access counts | Isolation Forest, K-Means Clustering, Z-score/IQR statistical + threshold rules | Precision@K, Recall, FPR, anomaly score distribution |

**ML Hygiene:** Strict train/test split *before* fitting scalers, vectorizers, or encoders (preventing leakage); class-imbalance awareness (`class_weight='balanced'` or threshold tuning); joblib persistence in `trained_models/`; metadata JSON recording dataset source, feature list, split strategy, and measured metrics.

---

## 5. Proposed MongoDB Database Design (12 Collections)

Database: `aegisai_db`

| # | Collection | Key Fields & Relationships | Key Indexes |
|---|------------|----------------------------|-------------|
| 1 | `users` | `_id`, `email`, `full_name`, `password_hash`, `role` (`user`/`admin`), `is_active`, `created_at` | Unique `email` |
| 2 | `security_submissions` | `_id`, `submission_id`, `submitted_by` → `users._id`, `category`, `input_summary`, `metadata`, `status`, `created_at` | Unique `submission_id`, `created_at`, `submitted_by` |
| 3 | `network_analysis_results` | `_id`, `result_id`, `submission_id`, `features`, `detection_mode`, `rule_findings`, `ml_prediction`, `confidence`, `evidence_strength`, `indicators`, `created_at` | `submission_id`, `created_at` |
| 4 | `phishing_analysis_results` | `_id`, `result_id`, `submission_id`, `target_type` (`url`/`email`), `extracted_features`, `detection_mode`, `confidence`, `evidence_strength`, `indicators`, `created_at` | `submission_id`, `created_at` |
| 5 | `malware_analysis_results` | `_id`, `result_id`, `submission_id`, `filename`, `hashes` (`md5`/`sha1`/`sha256`), `mime_type`, `extension`, `entropy`, `quarantine_ref`, `detection_mode`, `confidence`, `evidence_strength`, `indicators`, `created_at` | `submission_id`, `hashes.sha256` |
| 6 | `user_activity_analysis_results` | `_id`, `result_id`, `submission_id`, `account_id`, `activity_summary`, `baseline_comparison`, `detection_mode`, `confidence`, `evidence_strength`, `indicators`, `created_at` | `submission_id`, `account_id`, `created_at` |
| 7 | `alerts` | `_id`, `alert_id`, `submission_id`, `agent_name`, `severity`, `title`, `summary`, `evidence_refs`, `status`, `incident_id`, `created_at` | Unique `alert_id`, `severity`, `status`, `created_at` |
| 8 | `consolidated_incidents` | `_id`, `incident_id`, `submission_ids`, `categories`, `severity`, `severity_breakdown`, `correlation_details`, `agent_findings_refs`, `llm_analysis`, `recommended_actions`, `status`, `approval_status`, `created_at`, `updated_at` | Unique `incident_id`, `severity`, `status`, `updated_at` |
| 9 | `agent_execution_logs` | `_id`, `execution_id`, `submission_id`, `agent_name`, `status` (`pending`/`running`/`completed`/`skipped`/`failed`), `duration_ms`, `error`, `started_at`, `finished_at` | `submission_id`, `agent_name`, `status` |
| 10 | `security_reports` | `_id`, `report_id`, `incident_id`, `generated_by`, `format` (`json`/`markdown`/`html`), `content`, `created_at` | Unique `report_id`, `incident_id` |
| 11 | `administrator_approvals` | `_id`, `approval_id`, `incident_id`, `proposed_action`, `status` (`pending`/`approved`/`rejected`/`executed_simulated`), `reviewed_by`, `review_note`, `execution_result`, `requested_at`, `reviewed_at` | `incident_id`, `status`, `requested_at` |
| 12 | `audit_logs` | `_id`, `audit_id`, `actor_id`, `actor_role`, `action`, `resource_type`, `resource_id`, `details`, `timestamp` | `timestamp`, `actor_id`, `resource_id` |

---

## 6. LangGraph Multi-Agent Workflow Design

```mermaid
flowchart TD
    START([START]) --> V["1. validate_and_classify"]
    V -->|"Route only relevant agents"| R{"Conditional Dispatch"}
    R -->|"network / combined"| N["2. network_agent_node"]
    R -->|"url / email / combined"| P["3. phishing_agent_node"]
    R -->|"malware_file / combined"| M["4. malware_agent_node"]
    R -->|"user_behavior / combined"| U["5. user_behavior_agent_node"]
    R -->|"invalid input"| END_ERR([finalize_result: Error])

    N --> C["6. correlate_evidence"]
    P --> C
    M --> C
    U --> C

    C --> I{"Threat Indicators Detected?"}
    I -->|"No (Benign)"| F["9. finalize_result (Safe / Benign)"]
    I -->|"Yes"| INC["7. consolidate_incident & Score Severity"]
    INC --> L["8. llm_analyst_node (JSON + Fallback)"]
    L --> F
    F --> END([END])
```

**Shared Blackboard State (`AegisGraphState` TypedDict):**
- `submission_id`, `input_category`, `raw_input_metadata`, `inputs_by_domain`
- `active_agents`, `agent_execution_status` (per-agent status, timing, error)
- `network_findings`, `phishing_findings`, `malware_findings`, `user_behavior_findings`
- `correlation_results` (matched signals, shared entities/timestamps, explainable rules triggered, score vs threshold)
- `severity_assessment` (`level`, `score`, `agent_confidences`, `evidence_strength`, `rationale`)
- `consolidated_incident`
- `llm_explanation` (structured JSON: summary, evidence_facts, assumptions, severity_context, mitigations, confidence_note, provider_mode)
- `recommended_actions`, `approval_status`, `final_result`, `errors`

**Routing Principle:** URL-only submissions invoke **only** `phishing_agent_node` (never `malware_agent_node`). Combined investigation payloads trigger all included domains in sequence/fan-out, then converge at `correlate_evidence` where explicit matching rules (shared IP/domain, shared user/account ID, shared file hash, overlapping time window) decide whether separate alerts form one consolidated incident.

---

## 7. Initial Project Directory Structure

```text
AegisAI/
|-- frontend/
|   |-- src/
|   |   |-- components/
|   |   |-- pages/
|   |   |-- layouts/
|   |   |-- services/
|   |   |-- hooks/
|   |   |-- context/
|   |   |-- assets/
|-- backend/
|   |-- app/
|   |   |-- api/
|   |   |-- core/
|   |   |-- models/
|   |   |-- schemas/
|   |   |-- database/
|   |   |-- services/
|   |   |-- agents/
|   |   |   |-- network_agent/
|   |   |   |-- phishing_agent/
|   |   |   |-- malware_agent/
|   |   |   |-- user_behavior_agent/
|   |   |-- orchestration/
|   |   |-- correlation/
|   |   |-- llm/
|   |   |-- ml/
|   |   |-- reports/
|   |-- tests/
|   |-- requirements.txt
|-- storage/
|   |-- quarantine/        (non-public uploaded files, never executed)
|-- datasets/
|-- trained_models/
|-- documentation/
|   |-- PHASE1_SPEC.md
|-- .env.example
|-- .gitignore
|-- README.md
```
