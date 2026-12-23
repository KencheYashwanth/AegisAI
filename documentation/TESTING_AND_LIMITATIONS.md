# AegisAI — Testing Report, Known Limitations & Future Enhancements

## 1. Verified Testing Results (Actual Measured Runs)

All tests were executed locally on Windows 11 with **Python `3.14.6`**, **Node `v24.18.0`**, **MongoDB Server `8.3`**, and **Google Gemini `gemini-3.5-flash-lite`**.

| Verification Suite | Command | Result | Key Assertions Verified |
|--------------------|---------|--------|-------------------------|
| Automated Backend Suite (`pytest`) | `python -m pytest -v` | **23 / 23 PASSED** (`94.00s`, 0 warnings) | Phase 1 layout/config; Argon2 hashing, JWT roundtrip, role-injection prevention, duplicate email `409`, bad login `401`, RBAC `403`, rate limit `429`, security headers; benign/suspicious cases for all 4 agents, path traversal & oversized upload `413`, isolated `tmp_path` ML CLI smoke test; LangGraph conditional routing, multi-vector correlation, anti-false-correlation, fault isolation, approvals; Gemini schema validation, fallback on API error, `.md`/`.json` report downloads; Model Registry, Threat-Intel `not_configured` mode, alert triage & network/UBA CSV batch ingestion |
| Live MongoDB Integration | `python -m tests.live_mongo_check` | **PASS** | Real MongoDB `8.3` connection, indexes across 12 collections, register/login, all 4 agents persisted, live stats, automatic cleanup |
| Live E2E Multi-Vector Scenario | `python -m tests.e2e_live_scenario` | **8 / 8 PASSED** (`11s`) | Real 4-domain LangGraph campaign (`INC-B9FEFFB95D`, `Critical 100/100`, `correlation=1.0`), **live Gemini HTTP 200 OK** (`gemini_live`, `gemini-3.5-flash-lite`), non-admin `403`, admin approve (`executed_simulated`), admin reject, `.md`/`.json` downloads, live stats/activity/graph metadata, spotless teardown |
| OpenAPI Route Check | `len(app.openapi()["paths"])` | **37 paths verified** | Includes core v0.5 routes plus v1.0 Model Registry, Threat-Intel, Alert Triage & CSV Batch Ingestion routes |
| React Production Build | `npm run build` | **PASS** (`7.20s`, 0 warnings) | `2071` modules transformed with `React.lazy()` code splitting (`index` bundle `245.04 kB` / `82.42 kB` gzipped) |

*(Note: `e2e_live_scenario.py` was run prior to the v1.0.0 ops patch; the 23-test `pytest` suite and `vite build` were re-run after all v1.0.0 changes.)*

---

## 2. Known Limitations (Honest Academic Scope)

1. **ML Models Awaiting Real Datasets:** Currently `trained_models/` is intentionally empty and all 4 agents run clearly labelled `rule_based_baseline` detection because no public datasets have been placed in `datasets/`. Running `python -m app.ml.train_models` with CIC-IDS2017/UNSW-NB15, Phishing URL/Email, EMBER, and user-behavior CSVs upgrades them to `hybrid_ml_and_rules`.
2. **Simulated Response Execution:** Approved actions execute safe academic sandbox simulators (`executed_simulated`). Integrating live firewall/EDR/IdP containment requires explicitly authorized enterprise APIs.
3. **Static-Only Malware Analysis:** No dynamic sandbox execution is performed; suspicious indicators do not constitute confirmed malware.
4. **Passive URL Inspection:** URLs are never fetched or rendered, so redirects/cloaking/live DOM phishing cannot be inspected.
5. **In-Memory Rate Limiter:** Suitable for single-process academic deployment; horizontally scaled production requires Redis.
6. **Threat-Intel Keys Optional:** VirusTotal v3 and AbuseIPDB passive lookup hooks are implemented and safely report `not_configured` until API keys are added to `.env`.
7. **Browser PDF Export:** Print-to-PDF is supported via `@media print` styling (`window.print()`); server-side headless PDF rendering is not included.
8. **Local Dev Tooling:** `JWT_SECRET_KEY` in local `.env` should be replaced with a random secret before demo/deployment (already done in the user's running instance); Git was not installed on this workstation `PATH`.

---

## 3. Future Enhancements

- Train, cross-validate, and benchmark real models across CIC-IDS2017, UNSW-NB15, PhishTank/UCI, EMBER, and CERT/LANL datasets, including optional XGBoost / PyTorch autoencoder comparisons.
- Add Redis-backed distributed rate limiting and multi-worker production session management.
- Integrate authorized live firewall, EDR, and IdP response webhooks behind explicit enterprise credentials and admin MFA.
- Add server-side dynamic malware sandbox integration (e.g., isolated Cuckoo/CAPE) for confirming suspicious binaries.
- Support WebSocket/SSE live alert push notifications in the React dashboard.
- Add automated browser end-to-end tests using Playwright/Vitest alongside existing backend `pytest` CI checks.
