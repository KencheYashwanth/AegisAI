"""Reproducible ML training CLI for AegisAI specialized detection agents.

No fake metrics or synthetic-as-real claims are produced. Supply a verified
public CSV dataset placed under `AegisAI/datasets/` and this script performs:
  1. Cleaning & missing-value handling (fit inside train split to avoid leakage)
  2. Stratified train/test split
  3. Candidate model training with class-imbalance awareness
  4. Real metric evaluation (accuracy, precision, recall, F1, FPR, ROC-AUC, CM)
  5. Saving `.joblib` + `.meta.json` into `AegisAI/trained_models/`

Examples (Windows PowerShell, from AegisAI/backend with .venv active):
  python -m app.ml.train_models --domain network --csv ../datasets/network/flows.csv --label-col label
  python -m app.ml.train_models --domain phishing_url --csv ../datasets/phishing/urls.csv --url-col url --label-col label
  python -m app.ml.train_models --domain phishing_email --csv ../datasets/phishing/emails.csv --text-col text --label-col label
  python -m app.ml.train_models --domain malware --csv ../datasets/malware/static_features.csv --label-col label
  python -m app.ml.train_models --domain user_behavior --csv ../datasets/user_behavior/auth_summary.csv
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import List

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from app.agents.base import compute_feature_schema_hash
from app.agents.malware_agent.agent import MALWARE_FEATURE_ORDER
from app.agents.network_agent.agent import NETWORK_FEATURE_ORDER
from app.agents.phishing_agent.agent import URL_FEATURE_ORDER, extract_url_features
from app.agents.user_behavior_agent.agent import UBA_FEATURE_ORDER
from app.core.config import get_settings
from app.ml.evaluation import evaluate_binary_classifier


def _normalize_binary_labels(series: pd.Series) -> np.ndarray:
    """Convert common binary labels (0/1, benign/malicious, legit/phishing) to {0, 1}."""
    if pd.api.types.is_numeric_dtype(series):
        return (series.fillna(0).astype(float) > 0).astype(int).to_numpy()
    benign_tokens = {"0", "benign", "normal", "legitimate", "legit", "ham", "safe"}
    return np.array(
        [0 if str(v).strip().lower() in benign_tokens else 1 for v in series],
        dtype=int,
    )


def _save_artifact(model: object, filename: str, metadata: dict) -> Path:
    out_dir = get_settings().trained_models_path
    out_dir.mkdir(parents=True, exist_ok=True)
    model_path = out_dir / filename
    joblib.dump(model, model_path)
    meta_path = model_path.with_suffix(".meta.json")
    meta_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    print(f"Saved model: {model_path}")
    print(f"Saved metadata: {meta_path}")
    return model_path


def _train_tabular_rf(
    df: pd.DataFrame,
    feature_cols: List[str],
    label_col: str,
    artifact_name: str,
    dataset_path: str,
) -> None:
    missing = [c for c in feature_cols + [label_col] if c not in df.columns]
    if missing:
        raise ValueError(f"Dataset is missing required columns: {missing}")

    X = df[feature_cols].replace([np.inf, -np.inf], np.nan)
    y = _normalize_binary_labels(df[label_col])

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    pipeline = Pipeline(
        [
            ("imputer", SimpleImputer(strategy="median")),
            (
                "clf",
                RandomForestClassifier(
                    n_estimators=200,
                    class_weight="balanced",
                    random_state=42,
                    n_jobs=-1,
                ),
            ),
        ]
    )
    pipeline.fit(X_train, y_train)
    y_pred = pipeline.predict(X_test)
    y_proba = pipeline.predict_proba(X_test)[:, 1]
    metrics = evaluate_binary_classifier(y_test, y_pred, y_proba)

    _save_artifact(
        pipeline,
        artifact_name,
        {
            "dataset_source": str(dataset_path),
            "feature_columns": feature_cols,
            "feature_schema_hash": compute_feature_schema_hash(feature_cols),
            "model_version": "1.0.0",
            "algorithm": "Pipeline(SimpleImputer + RandomForestClassifier)",
            "split": "80/20 stratified train/test (random_state=42)",
            "rows_total": int(len(df)),
            "metrics": metrics,
            "trained_at": datetime.now(timezone.utc).isoformat(),
        },
    )
    print(json.dumps(metrics, indent=2))


def train_phishing_email(df: pd.DataFrame, text_col: str, label_col: str, dataset_path: str) -> None:
    if text_col not in df.columns or label_col not in df.columns:
        raise ValueError(f"Required columns missing: '{text_col}', '{label_col}'")

    texts = df[text_col].fillna("").astype(str)
    y = _normalize_binary_labels(df[label_col])
    X_train, X_test, y_train, y_test = train_test_split(
        texts, y, test_size=0.2, random_state=42, stratify=y
    )
    pipeline = Pipeline(
        [
            ("tfidf", TfidfVectorizer(max_features=10000, ngram_range=(1, 2), sublinear_tf=True)),
            ("clf", LogisticRegression(max_iter=1000, class_weight="balanced")),
        ]
    )
    pipeline.fit(X_train, y_train)
    y_pred = pipeline.predict(X_test)
    y_proba = pipeline.predict_proba(X_test)[:, 1]
    metrics = evaluate_binary_classifier(y_test, y_pred, y_proba)

    _save_artifact(
        pipeline,
        "phishing_email_pipeline.joblib",
        {
            "dataset_source": str(dataset_path),
            "text_column": text_col,
            "algorithm": "Pipeline(TfidfVectorizer + LogisticRegression)",
            "split": "80/20 stratified train/test (random_state=42)",
            "rows_total": int(len(df)),
            "metrics": metrics,
            "trained_at": datetime.now(timezone.utc).isoformat(),
        },
    )
    print(json.dumps(metrics, indent=2))


def train_user_behavior_iforest(df: pd.DataFrame, dataset_path: str, contamination: float) -> None:
    missing = [c for c in UBA_FEATURE_ORDER if c not in df.columns]
    if missing:
        raise ValueError(f"Dataset is missing required UBA columns: {missing}")

    X = df[UBA_FEATURE_ORDER].replace([np.inf, -np.inf], np.nan)
    pipeline = Pipeline(
        [
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
            ("iforest", IsolationForest(n_estimators=200, contamination=contamination, random_state=42)),
        ]
    )
    pipeline.fit(X)
    preds = pipeline.predict(X)
    anomaly_count = int((preds == -1).sum())
    _save_artifact(
        pipeline,
        "user_behavior_iforest.joblib",
        {
            "dataset_source": str(dataset_path),
            "feature_columns": UBA_FEATURE_ORDER,
            "feature_schema_hash": compute_feature_schema_hash(UBA_FEATURE_ORDER),
            "model_version": "1.0.0",
            "algorithm": "Pipeline(SimpleImputer + StandardScaler + IsolationForest)",
            "contamination": contamination,
            "rows_total": int(len(df)),
            "flagged_anomalies_in_fit": anomaly_count,
            "trained_at": datetime.now(timezone.utc).isoformat(),
        },
    )
    print(f"Fitted IsolationForest on {len(df)} rows; flagged {anomaly_count} anomalies.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Train AegisAI ML models from verified CSV datasets.")
    parser.add_argument(
        "--domain",
        required=True,
        choices=["network", "phishing_url", "phishing_email", "malware", "user_behavior"],
    )
    parser.add_argument("--csv", required=True, help="Path to input CSV dataset")
    parser.add_argument("--label-col", default="label")
    parser.add_argument("--url-col", default="url")
    parser.add_argument("--text-col", default="text")
    parser.add_argument("--contamination", type=float, default=0.05)
    args = parser.parse_args()

    csv_path = Path(args.csv).resolve()
    if not csv_path.exists():
        raise FileNotFoundError(f"Dataset CSV not found: {csv_path}")

    df = pd.read_csv(csv_path)
    if args.domain == "network":
        _train_tabular_rf(df, NETWORK_FEATURE_ORDER, args.label_col, "network_classifier.joblib", str(csv_path))
    elif args.domain == "phishing_url":
        if args.url_col in df.columns:
            extracted = pd.DataFrame([extract_url_features(str(u)) for u in df[args.url_col].fillna("")])
            extracted[args.label_col] = df[args.label_col].values
            df = extracted
        _train_tabular_rf(df, URL_FEATURE_ORDER, args.label_col, "phishing_url_model.joblib", str(csv_path))
    elif args.domain == "phishing_email":
        train_phishing_email(df, args.text_col, args.label_col, str(csv_path))
    elif args.domain == "malware":
        _train_tabular_rf(df, MALWARE_FEATURE_ORDER, args.label_col, "malware_static_model.joblib", str(csv_path))
    elif args.domain == "user_behavior":
        train_user_behavior_iforest(df, str(csv_path), args.contamination)


if __name__ == "__main__":
    main()
