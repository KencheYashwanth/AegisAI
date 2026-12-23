# AegisAI — Machine Learning Models, Datasets & LLM Analyst Guide

## 1. Current Detection Mode (Honest Baseline Disclosure)

Because no public CSV datasets have been downloaded into `AegisAI/datasets/` yet, **all four agents currently operate in clearly labelled `rule_based_baseline` mode** and **no fabricated ML accuracy numbers are reported**.

The training pipeline (`backend/app/ml/train_models.py`) is fully implemented and smoke-tested on isolated temporary data. Once you place a verified public dataset in `datasets/` and train a model, the corresponding agent **automatically upgrades to `hybrid_ml_and_rules`** on startup without code changes.

---

## 2. Recommended Public Datasets & Algorithms

| Agent | Domain CSV Target | Recommended Public Datasets | Algorithm (`train_models.py`) | Expected Artifact |
|-------|-------------------|-----------------------------|-------------------------------|-------------------|
| **Network Threat** | `datasets/network/flows.csv` | CIC-IDS2017 / CSE-CIC-IDS2018 / UNSW-NB15 | `SimpleImputer + RandomForestClassifier(class_weight="balanced")` | `trained_models/network_classifier.joblib` |
| **Phishing URL** | `datasets/phishing/urls.csv` | PhishTank / UCI Phishing Websites / verified lexical URL CSV | Lexical extractor + `SimpleImputer + RandomForestClassifier` | `trained_models/phishing_url_model.joblib` |
| **Phishing Email** | `datasets/phishing/emails.csv` | Public spam/phishing email corpus | `TfidfVectorizer(1-2 grams) + LogisticRegression` | `trained_models/phishing_email_pipeline.joblib` |
| **Malware Static** | `datasets/malware/static_features.csv` | EMBER static PE feature JSONL/CSV *(NO raw malware binaries)* | `SimpleImputer + RandomForestClassifier` | `trained_models/malware_static_model.joblib` |
| **User Behaviour** | `datasets/user_behavior/auth_summary.csv` | CERT Insider Threat / LANL Auth Logs (synthetic/authorized) | `SimpleImputer + StandardScaler + IsolationForest` | `trained_models/user_behavior_iforest.joblib` |

---

## 3. Training Commands (Windows PowerShell)

```powershell
cd "d:\Major Project\AegisAI\backend"
.\.venv\Scripts\Activate.ps1

# Train Network Threat model
python -m app.ml.train_models --domain network --csv ..\datasets\network\flows.csv --label-col label

# Train Phishing URL model
python -m app.ml.train_models --domain phishing_url --csv ..\datasets\phishing\urls.csv --url-col url --label-col label

# Train Phishing Email NLP model
python -m app.ml.train_models --domain phishing_email --csv ..\datasets\phishing\emails.csv --text-col text --label-col label

# Train Malware Static model
python -m app.ml.train_models --domain malware --csv ..\datasets\malware\static_features.csv --label-col label

# Train User Behaviour Isolation Forest
python -m app.ml.train_models --domain user_behavior --csv ..\datasets\user_behavior\auth_summary.csv
```

Every trained artifact writes a companion `.meta.json` recording: dataset path, feature list, split strategy (`80/20 stratified`), total rows, and measured **Accuracy, Precision, Recall, F1-score, False-Positive Rate (FPR), ROC-AUC, and Confusion Matrix**. Preprocessing (`SimpleImputer`, `StandardScaler`, `TfidfVectorizer`) is fit strictly inside the training split via `sklearn.pipeline.Pipeline` to prevent data leakage.

---

## 4. Google Gemini LLM Security Analyst (`backend/app/llm/analyst.py`)

- **Primary Provider:** Google Gemini API via `google-genai` (`LLM_MODEL_NAME=gemini-3.5-flash-lite`)
- **Verified Live:** Confirmed HTTP `200 OK` structured JSON output (`provider_mode="gemini_live"`) inside the live E2E LangGraph scenario.
- **Note on Model Version:** `gemini-2.5-flash` returned `404 NOT_FOUND` for new accounts during testing; default was updated to Google's recommended `gemini-3.5-flash-lite`.
- **Grounding Safeguards:**
  - `temperature=0.1` + `response_mime_type="application/json"` + strict Pydantic validation (`LLMAnalystContent`).
  - System instruction prohibits inventing IPs, domains, hashes, CVEs, or claiming actions were executed.
  - Output separates `detected_facts` from `assumptions_and_uncertainties`.
  - Raw binaries/base64 file payloads are stripped before building the prompt.
- **Automatic Offline Fallback:** If `LLM_API_KEY` is missing, `LLM_PROVIDER=fallback`, quota fails, or JSON validation fails, `SecurityLLMAnalyst` switches seamlessly to `offline_evidence_fallback` (`deterministic-grounded-template-v1`) with `fallback_reason` explicitly recorded.
