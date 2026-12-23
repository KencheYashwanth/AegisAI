# AegisAI — Agent & Contributor Conventions

## Per-User Analysis Isolation
- Every analysis artefact written to MongoDB (`network_analysis_results`, `phishing_analysis_results`, `malware_analysis_results`, `user_activity_analysis_results`, `agent_execution_logs`, `alerts`, `consolidated_incidents`, `administrator_approvals`, `security_reports`) must be stamped with `owner_fields(current_user)` from `app.core.ownership`.
- `security_submissions` retains `submitted_by` as its owner field — do not rename it.
- Scope all list/aggregate queries with `scope_query(current_user, query)` (or `field="submitted_by"` for submissions).
- Enforce single-record ownership checks with `assert_can_access(doc, current_user, resource=...)` so admins keep full visibility while analysts receive HTTP `403` on other users' artefacts or legacy documents missing `owner_id`.
- For existing MongoDB instances with legacy unscoped records, run:
  ```powershell
  cd "D:\Major Project\AegisAI\backend"
  .\.venv\Scripts\python.exe -m app.scripts.backfill_ownership --dry-run
  .\.venv\Scripts\python.exe -m app.scripts.backfill_ownership
  ```
