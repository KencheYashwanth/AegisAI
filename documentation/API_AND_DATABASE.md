# AegisAI — REST API & MongoDB Database Reference

> Interactive Swagger / OpenAPI docs: `http://127.0.0.1:8000/docs`  
> Total verified endpoints: **37**

## 1. REST API Endpoints

> **RBAC & Visibility Policy:** See Section **1c. Per-User Analysis Isolation** below.

### 1c. Per-User Analysis Isolation

Every artefact produced by an analysis carries `owner_id` and `owner_email` (submissions retain `submitted_by`). Helpers live in `backend/app/core/ownership.py`: `OWNER_FIELD`, `is_admin(user)`, `owner_fields(user)`, `scope_query(current_user, query=None, field="owner_id")`, and `assert_can_access(doc, current_user, field="owner_id", resource="resource")`.

| Endpoint | Analyst (`role="user"`) | Admin (`role="admin"`) |
|----------|-------------------------|------------------------|
| `GET /api/v1/submissions` / `/{id}` | Own (`submitted_by`) | All |
| `GET /api/v1/alerts` | Own (`owner_id`) | All |
| `PATCH /api/v1/alerts/{id}/status` | Own (`403` on others) | All |
| `GET /api/v1/incidents` | Own (`owner_id`) | All |
| `GET /api/v1/incidents/{id}` | Own (`403` on others/unowned) | All |
| `GET /api/v1/agents/activity` | Own execution logs | All |
| `POST /api/v1/reports` | Own incidents only (`403` on others) | Any incident |
| `GET /api/v1/reports` / `/{id}` / `/download` | Own (`403` on others) | All |
| `GET /api/v1/dashboard/stats` | Own totals; `total_users=0` | Platform-wide totals |
| `PATCH /api/v1/incidents/{id}/status`, `/regenerate-analysis`, `/admin/*` | `403 Forbidden` | Allowed |

Backfill legacy documents missing `owner_id`:
```powershell
cd "D:\Major Project\AegisAI\backend"
.\.venv\Scripts\python.exe -m app.scripts.backfill_ownership --dry-run
.\.venv\Scripts\python.exe -m app.scripts.backfill_ownership
```

### Root & Health
| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/` | Public | App metadata, version & links |
| `GET` | `/api/v1/health` | Public | Service status & live MongoDB ping |

### Authentication (`/api/v1/auth`)
| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `POST` | `/api/v1/auth/register` | Public (rate limited) | Register standard `user` account (role forced server-side) |
| `POST` | `/api/v1/auth/login` | Public (rate limited) | Verify Argon2 hash & issue signed JWT |
| `GET` | `/api/v1/auth/me` | Bearer JWT | Return current authenticated user profile |

### Submissions & Dashboard
| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `POST` | `/api/v1/submissions` | Bearer JWT | Create security submission record |
| `GET` | `/api/v1/submissions` | Bearer JWT | List submissions (admin sees all; user sees own) |
| `GET` | `/api/v1/submissions/{submission_id}` | Bearer JWT | Fetch single submission |
| `GET` | `/api/v1/dashboard/stats` | Bearer JWT | Live MongoDB KPI & chart aggregations |

### Specialized Detection Agents
| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `POST` | `/api/v1/analyze/network` | Bearer JWT | Agent 1 — Network flow analysis |
| `POST` | `/api/v1/analyze/url` | Bearer JWT | Agent 2 — Passive URL phishing analysis |
| `POST` | `/api/v1/analyze/email` | Bearer JWT | Agent 2 — Email phishing analysis |
| `POST` | `/api/v1/analyze/malware` | Bearer JWT | Agent 3 — Static file upload scan (max 10 MB, `.quar`) |
| `POST` | `/api/v1/analyze/user-behavior` | Bearer JWT | Agent 4 — User activity anomaly analysis |
| `POST` | `/api/v1/analyze/network/batch-csv` | Bearer JWT | Bulk-analyze exported network flow CSV rows |
| `POST` | `/api/v1/analyze/user-behavior/batch-csv` | Bearer JWT | Bulk-analyze exported login/auth CSV logs grouped by `account_id` |
| `GET` | `/api/v1/alerts` | Bearer JWT | List persisted security alerts |
| `PATCH` | `/api/v1/alerts/{alert_id}/status` | Bearer JWT | Triage alert (`open`, `triaged`, `escalated`, `dismissed`) |

### Production Ops: Model Registry & Threat Intelligence
| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/api/v1/models/status` | Bearer JWT | Trained ML model availability & measured `.meta.json` metrics |
| `GET` | `/api/v1/threat-intel/status` | Bearer JWT | Optional VirusTotal/AbuseIPDB configuration readiness |
| `POST` | `/api/v1/threat-intel/enrich` | Bearer JWT | Passive IP/SHA-256/URL lookup (reports `not_configured` if keys absent) |

### LangGraph Orchestration & Incidents
| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/api/v1/orchestration/graph` | Bearer JWT | Compiled LangGraph nodes, edges & Mermaid source |
| `POST` | `/api/v1/investigate` | Bearer JWT | Run full conditional LangGraph + Correlation + Severity + LLM pipeline |
| `GET` | `/api/v1/incidents` | Bearer JWT | List consolidated incidents |
| `GET` | `/api/v1/incidents/{incident_id}` | Bearer JWT | Full incident dossier + approval records |
| `PATCH` | `/api/v1/incidents/{incident_id}/status` | Admin | Update incident status |
| `GET` | `/api/v1/agents/activity` | Bearer JWT | Per-agent execution telemetry & detection mode |

### LLM Analyst & Reports
| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/api/v1/llm/status` | Bearer JWT | Provider/model readiness (never exposes API key) |
| `POST` | `/api/v1/incidents/{incident_id}/regenerate-analysis` | Admin | Re-run Gemini/fallback analyst on existing incident |
| `POST` | `/api/v1/reports` | Bearer JWT | Generate & persist JSON or Markdown report |
| `GET` | `/api/v1/reports` | Bearer JWT | List generated reports |
| `GET` | `/api/v1/reports/{report_id}` | Bearer JWT | Fetch report record |
| `GET` | `/api/v1/reports/{report_id}/download` | Bearer JWT | Download `.md` or `.json` file attachment |

### Administrator Console
| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/api/v1/admin/approvals` | Admin | List pending/decided response approvals |
| `POST` | `/api/v1/admin/approvals/{approval_id}/approve` | Admin | Approve & run safe simulated handler |
| `POST` | `/api/v1/admin/approvals/{approval_id}/reject` | Admin | Reject recommended action |
| `GET` | `/api/v1/admin/users` | Admin | List users (excludes `password_hash`) |
| `PATCH` | `/api/v1/admin/users/{user_id}` | Admin | Activate/deactivate or update role |
| `GET` | `/api/v1/admin/audit-logs` | Admin | Immutable audit trail |

---

## 2. MongoDB Schema (`aegisai_db` — 12 Collections)

Indexes are ensured automatically at startup in `backend/app/database/mongodb.py`:

| # | Collection | Unique / Key Indexes | Purpose |
|---|------------|----------------------|---------|
| 1 | `users` | `email` (unique), `role` | Accounts, Argon2 password hashes & RBAC role |
| 2 | `security_submissions` | `submission_id` (unique), `submitted_by`, `category`, `created_at` | Raw submission tracking metadata |
| 3 | `network_analysis_results` | `submission_id`, `created_at` | Agent 1 findings & extracted flow features |
| 4 | `phishing_analysis_results` | `submission_id`, `created_at` | Agent 2 URL & email findings |
| 5 | `malware_analysis_results` | `submission_id`, `hashes.sha256` | Agent 3 static hashes, entropy & `.quar` ref |
| 6 | `user_activity_analysis_results` | `submission_id`, `account_id`, `created_at` | Agent 4 behavioral anomaly findings |
| 7 | `alerts` | `alert_id` (unique), `owner_id`, `severity`, `status`, `created_at` | Per-agent alerts linked by `incident_id` |
| 8 | `consolidated_incidents` | `incident_id` (unique), `owner_id`, `severity`, `status`, `updated_at` | Correlated dossiers, severity breakdown & LLM analysis |
| 9 | `agent_execution_logs` | `submission_id`, `owner_id`, `agent_name`, `status` | Per-node duration, status (`completed`/`skipped`/`failed`) & errors |
| 10 | `security_reports` | `report_id` (unique), `owner_id`, `incident_id` | Saved Markdown & JSON security reports |
| 11 | `administrator_approvals` | `approval_id` (unique), `owner_id`, `incident_id`, `status`, `requested_at` | Human-in-the-loop approval queue & outcomes |
| 12 | `audit_logs` | `timestamp`, `actor_id`, `resource_id` | Immutable security & governance audit trail |
