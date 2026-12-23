"""Shared utilities for AegisAI specialized detection agents."""

from __future__ import annotations

import hashlib
import json
import logging
import math
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Tuple

import joblib

from app.core.config import get_settings
from app.schemas.agents import EvidenceIndicator

logger = logging.getLogger(__name__)


def compute_shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy (0.0 to 8.0 bits/byte) for static file or string analysis."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return round(
        -sum((count / length) * math.log2(count / length) for count in counts.values()),
        4,
    )


def compute_evidence_strength(
    indicators: List[EvidenceIndicator],
    ml_malicious_prob: Optional[float] = None,
) -> Literal["none", "weak", "moderate", "strong"]:
    """Assess evidence strength independently from raw model probability."""
    if not indicators and (ml_malicious_prob is None or ml_malicious_prob < 0.5):
        return "none"

    weight_sum = sum(ind.weight for ind in indicators)
    high_or_crit = sum(1 for ind in indicators if ind.severity_hint in ("High", "Critical"))
    has_ml_support = ml_malicious_prob is not None and ml_malicious_prob >= 0.7

    if high_or_crit >= 2 or weight_sum >= 0.85 or (high_or_crit >= 1 and has_ml_support):
        return "strong"
    if high_or_crit >= 1 or weight_sum >= 0.45 or has_ml_support:
        return "moderate"
    return "weak"


def compute_rule_confidence(indicators: List[EvidenceIndicator]) -> float:
    """Combine independent rule weights monotonically without exceeding 0.98."""
    if not indicators:
        return 0.08  # Baseline benign-check confidence, never claiming absolute zero risk
    complement = 1.0
    for ind in indicators:
        complement *= 1.0 - min(max(ind.weight, 0.0), 0.75)
    return round(min(1.0 - complement, 0.98), 4)


def compute_feature_schema_hash(feature_order: List[str]) -> str:
    """Deterministic hash of ordered feature names to detect train/serve schema drift."""
    payload = "|".join(feature_order).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:16]


def load_model_artifact(
    filename: str,
    expected_features: Optional[List[str]] = None,
) -> Tuple[Optional[Any], Optional[Dict[str, Any]]]:
    """Load a trained `.joblib` artifact and companion `.meta.json` if present.

    If `expected_features` is supplied and metadata contains a mismatched
    `feature_schema_hash`, the artifact is safely rejected so agents fall back
    to deterministic rules instead of scoring misaligned columns.
    """
    settings = get_settings()
    model_path: Path = settings.trained_models_path / filename
    if not model_path.exists():
        return None, None

    meta_path = model_path.with_suffix(".meta.json")
    metadata: Dict[str, Any] = {}
    if meta_path.exists():
        try:
            metadata = json.loads(meta_path.read_text(encoding="utf-8"))
        except Exception as exc:
            logger.warning("Failed reading metadata '%s': %s", meta_path.name, exc)

    if expected_features and metadata.get("feature_schema_hash"):
        expected_hash = compute_feature_schema_hash(expected_features)
        if metadata["feature_schema_hash"] != expected_hash:
            logger.error(
                "Rejecting ML artifact '%s': feature schema hash mismatch (found=%s, expected=%s).",
                model_path.name,
                metadata["feature_schema_hash"],
                expected_hash,
            )
            return None, None

    try:
        artifact = joblib.load(model_path)
        logger.info("Loaded ML artifact '%s'.", model_path.name)
        return artifact, metadata
    except Exception as exc:
        logger.error("Failed loading ML artifact '%s': %s", model_path.name, exc)
        return None, None


def dedupe_keep_order(items: List[str]) -> List[str]:
    seen = set()
    result = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            result.append(item)
    return result
