"""Agent 4: User Behaviour Analysis Agent.

Evaluates user authentication and activity logs against optional baseline
statistics using rule-based threshold checks plus optional Isolation Forest
anomaly model loaded from trained_models/.
"""

from __future__ import annotations

import time
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

import numpy as np

from app.agents.base import (
    compute_evidence_strength,
    compute_rule_confidence,
    dedupe_keep_order,
    load_model_artifact,
)
from app.core.constants import AgentName, InputCategory
from app.schemas.agents import (
    AgentFinding,
    CorrelationEntities,
    EvidenceIndicator,
    MLPredictionInfo,
    UserBehaviorAnalysisInput,
    UserBehaviorBaseline,
)

UBA_FEATURE_ORDER = [
    "event_count",
    "failed_login_count",
    "max_failed_attempts_hour",
    "off_hours_event_count",
    "distinct_locations",
    "distinct_ips",
    "privilege_change_count",
    "total_bytes_transferred",
    "novel_ip_count",
]


def _parse_hour_utc(ts: str) -> Optional[int]:
    try:
        cleaned = ts.replace("Z", "+00:00")
        return datetime.fromisoformat(cleaned).hour
    except ValueError:
        return None


class UserBehaviorAgent:
    """Specialized agent for anomalous user activity and account misuse detection."""

    def __init__(self) -> None:
        self._model, self._model_meta = load_model_artifact(
            "user_behavior_iforest.joblib", expected_features=UBA_FEATURE_ORDER
        )

    def analyze(self, payload: UserBehaviorAnalysisInput, submission_id: str) -> AgentFinding:
        start = time.perf_counter()
        baseline: UserBehaviorBaseline = payload.baseline or UserBehaviorBaseline()
        events = payload.events

        failed_login_count = sum(1 for e in events if not e.success)
        max_failed_hour = max((e.failed_attempts_last_hour for e in events), default=0)
        total_bytes = sum(e.bytes_transferred for e in events)
        ips = dedupe_keep_order([e.source_ip for e in events if e.source_ip])
        locations = dedupe_keep_order([e.location for e in events if e.location])
        devices = dedupe_keep_order([e.device_id for e in events if e.device_id])
        hostnames = dedupe_keep_order([e.hostname for e in events if e.hostname])
        timestamps = dedupe_keep_order([e.timestamp for e in events if e.timestamp])

        typical_hours = set(baseline.typical_hours_utc)
        off_hours_count = sum(
            1
            for e in events
            if (h := _parse_hour_utc(e.timestamp)) is not None and h not in typical_hours
        )
        privilege_events = [
            e
            for e in events
            if "priv" in e.event_type.lower()
            or "admin" in e.event_type.lower()
            or (e.privilege_level or "").lower() in ("admin", "root", "system")
        ]
        sensitive_resources = [
            e.resource_accessed
            for e in events
            if e.resource_accessed
            and any(
                kw in e.resource_accessed.lower()
                for kw in ("secret", "vault", "payroll", "admin", "credential", "backup", "db_dump")
            )
        ]

        novel_locations = (
            [loc for loc in locations if loc not in baseline.typical_locations]
            if baseline.typical_locations
            else []
        )
        novel_ips = (
            [ip for ip in ips if ip not in baseline.known_ips]
            if baseline.known_ips
            else []
        )
        novel_devices = (
            [dev for dev in devices if dev not in baseline.known_devices]
            if baseline.known_devices
            else []
        )

        indicators: List[EvidenceIndicator] = []

        # 1. Failed login burst / possible brute force
        if failed_login_count >= 5 or max_failed_hour >= 5:
            peak = max(failed_login_count, max_failed_hour)
            indicators.append(
                EvidenceIndicator(
                    code="UBA_FAILED_LOGIN_BURST",
                    description=f"Account '{payload.account_id}' recorded {peak} failed login attempts.",
                    severity_hint="High",
                    weight=0.55,
                    value=peak,
                )
            )

        # 2. Novel / multiple rapid locations
        if novel_locations:
            indicators.append(
                EvidenceIndicator(
                    code="UBA_UNUSUAL_LOCATION",
                    description=(
                        f"Activity observed from location(s) outside account baseline: "
                        f"{', '.join(novel_locations)}."
                    ),
                    severity_hint="Medium",
                    weight=0.4,
                    value=novel_locations,
                )
            )
        elif len(locations) >= 3:
            indicators.append(
                EvidenceIndicator(
                    code="UBA_MULTI_LOCATION_ACCESS",
                    description=f"Account accessed from {len(locations)} distinct locations in batch.",
                    severity_hint="Medium",
                    weight=0.35,
                    value=locations,
                )
            )

        # 3. Novel IP or device
        if novel_ips:
            indicators.append(
                EvidenceIndicator(
                    code="UBA_NOVEL_SOURCE_IP",
                    description=f"Access from unknown IP address(es): {', '.join(novel_ips)}.",
                    severity_hint="Medium",
                    weight=0.3,
                    value=novel_ips,
                )
            )
        if novel_devices:
            indicators.append(
                EvidenceIndicator(
                    code="UBA_NOVEL_DEVICE",
                    description=f"Access from unrecognized device(s): {', '.join(novel_devices)}.",
                    severity_hint="Low",
                    weight=0.25,
                    value=novel_devices,
                )
            )

        # 4. Off-hours activity
        if off_hours_count > 0:
            indicators.append(
                EvidenceIndicator(
                    code="UBA_OFF_HOURS_ACTIVITY",
                    description=f"{off_hours_count} event(s) occurred outside typical account hours.",
                    severity_hint="Low",
                    weight=0.22,
                    value=off_hours_count,
                )
            )

        # 5. Privilege escalation / admin event
        if privilege_events:
            indicators.append(
                EvidenceIndicator(
                    code="UBA_PRIVILEGE_ESCALATION_SIGNAL",
                    description=(
                        f"Detected {len(privilege_events)} elevated-privilege or admin-related event(s)."
                    ),
                    severity_hint="High",
                    weight=0.45,
                    value=[e.event_type for e in privilege_events[:5]],
                )
            )

        # 6. Sensitive resource access
        if sensitive_resources:
            indicators.append(
                EvidenceIndicator(
                    code="UBA_SENSITIVE_RESOURCE_ACCESS",
                    description=(
                        f"Account accessed sensitive resource(s): "
                        f"{', '.join(dedupe_keep_order(sensitive_resources)[:5])}."
                    ),
                    severity_hint="High",
                    weight=0.45,
                    value=dedupe_keep_order(sensitive_resources)[:5],
                )
            )

        # 7. Excessive event frequency vs baseline
        if baseline.avg_events_per_hour > 0 and len(events) >= max(baseline.avg_events_per_hour * 4, 20):
            indicators.append(
                EvidenceIndicator(
                    code="UBA_FREQUENCY_SPIKE",
                    description=(
                        f"Observed {len(events)} events vs baseline average of "
                        f"{baseline.avg_events_per_hour}/hr."
                    ),
                    severity_hint="Medium",
                    weight=0.35,
                    value=len(events),
                )
            )

        # 8. Large data transfer anomaly vs baseline
        if baseline.avg_bytes_transferred > 0 and total_bytes >= max(
            baseline.avg_bytes_transferred * 10, 10_000_000
        ):
            indicators.append(
                EvidenceIndicator(
                    code="UBA_DATA_VOLUME_SPIKE",
                    description=(
                        f"Total bytes transferred ({total_bytes}) greatly exceeds baseline "
                        f"({baseline.avg_bytes_transferred:.0f})."
                    ),
                    severity_hint="High",
                    weight=0.45,
                    value=total_bytes,
                )
            )

        features: Dict[str, Any] = {
            "account_id": payload.account_id,
            "event_count": len(events),
            "failed_login_count": failed_login_count,
            "max_failed_attempts_hour": max_failed_hour,
            "off_hours_event_count": off_hours_count,
            "distinct_locations": len(locations),
            "distinct_ips": len(ips),
            "novel_ip_count": len(novel_ips),
            "novel_location_count": len(novel_locations),
            "privilege_change_count": len(privilege_events),
            "sensitive_resource_hits": len(sensitive_resources),
            "total_bytes_transferred": total_bytes,
        }

        ml_pred = self._run_ml(features)
        if ml_pred and ml_pred.predicted_label == "anomaly":
            indicators.append(
                EvidenceIndicator(
                    code="UBA_ML_ANOMALY_FLAG",
                    description=(
                        f"Trained {ml_pred.model_type} flagged activity batch as anomalous "
                        f"(score={ml_pred.anomaly_score})."
                    ),
                    severity_hint="High",
                    source="ml",
                    weight=0.5,
                    value=ml_pred.anomaly_score,
                )
            )

        confidence = compute_rule_confidence(indicators)
        mode = "hybrid_ml_and_rules" if ml_pred else "rule_based_baseline"
        strength = compute_evidence_strength(
            indicators, 0.75 if (ml_pred and ml_pred.predicted_label == "anomaly") else None
        )
        is_suspicious = len(indicators) > 0 or (
            ml_pred is not None and ml_pred.predicted_label == "anomaly"
        )
        verdict = (
            "high_risk_indicator"
            if strength == "strong"
            else ("suspicious" if is_suspicious else "benign")
        )

        actions: List[str] = []
        if is_suspicious:
            actions = [
                f"Verify recent login activity directly with account owner '{payload.account_id}'.",
                "Inspect authentication and VPN audit logs for correlated IP/device activity.",
                "If unauthorized access is confirmed, trigger MFA review or credential reset (requires admin approval).",
            ]

        limitations = []
        if payload.baseline is None:
            limitations.append(
                "No historical baseline supplied; compared against default business-hours baseline."
            )
        if self._model is None:
            limitations.append(
                "No trained Isolation Forest model found in trained_models/user_behavior_iforest.joblib; "
                "using deterministic rule-based baseline."
            )

        entities = CorrelationEntities(
            ips=ips,
            account_ids=[payload.account_id],
            hostnames=hostnames,
            timestamps=timestamps[:20],
        )

        summary = (
            f"Identified {len(indicators)} behavioral anomaly indicator(s) for account '{payload.account_id}'."
            if is_suspicious
            else f"No unusual activity indicators detected for account '{payload.account_id}'."
        )

        return AgentFinding(
            result_id=f"UBA-{uuid.uuid4().hex[:10].upper()}",
            submission_id=submission_id,
            agent_name=AgentName.USER_BEHAVIOR.value,
            category=InputCategory.USER_BEHAVIOR.value,
            is_suspicious=is_suspicious,
            verdict=verdict,
            confidence=confidence,
            evidence_strength=strength,
            detection_mode=mode,
            indicators=indicators,
            extracted_features=features,
            ml_prediction=ml_pred,
            entities=entities,
            summary=summary,
            recommended_actions=actions,
            limitations=limitations,
            duration_ms=round((time.perf_counter() - start) * 1000, 2),
        )

    def _run_ml(self, features: Dict[str, Any]) -> Optional[MLPredictionInfo]:
        if self._model is None:
            return None
        try:
            vec = np.array(
                [[float(features.get(col, 0.0)) for col in UBA_FEATURE_ORDER]],
                dtype=float,
            )
            pred = int(self._model.predict(vec)[0])
            score = None
            if hasattr(self._model, "decision_function"):
                score = round(float(self._model.decision_function(vec)[0]), 4)
            return MLPredictionInfo(
                model_name="user_behavior_iforest.joblib",
                model_type=type(self._model).__name__,
                predicted_label="anomaly" if pred == -1 else "normal",
                anomaly_score=score,
                metadata=self._model_meta or {},
            )
        except Exception:
            return None
