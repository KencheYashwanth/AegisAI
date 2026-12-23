"""Agent 1: Network Threat Detection Agent.

Analyzes structured network flow telemetry using deterministic intrusion rules
plus optional Scikit-learn classifier / anomaly detector loaded from trained_models/.
"""

from __future__ import annotations

import ipaddress
import time
import uuid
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
    NetworkFlowInput,
)

# Common C2 / remote administration / legacy risky destination ports
HIGH_RISK_C2_PORTS = {4444, 1337, 5555, 6666, 6667, 9001, 31337}
SENSITIVE_ADMIN_PORTS = {22, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 5900}

NETWORK_FEATURE_ORDER = [
    "src_port",
    "dst_port",
    "duration_seconds",
    "packets_sent",
    "packets_received",
    "bytes_sent",
    "bytes_received",
    "connection_count_window",
    "failed_connections",
    "distinct_dst_ports",
    "bytes_per_packet_out",
    "outbound_inbound_ratio",
    "failure_ratio",
]


_INTERNAL_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("::1/128"),
)


def _is_private_ip(ip_str: str) -> Optional[bool]:
    """Return True for RFC1918/ULA/loopback internal addresses, False for external/public/TEST-NET IPs."""
    try:
        addr = ipaddress.ip_address(ip_str)
        return any(addr in net for net in _INTERNAL_NETWORKS if addr.version == net.version)
    except ValueError:
        return None


class NetworkThreatAgent:
    """Specialized agent for network flow intrusion and anomaly detection."""

    def __init__(self) -> None:
        self._model, self._model_meta = load_model_artifact(
            "network_classifier.joblib", expected_features=NETWORK_FEATURE_ORDER
        )

    def extract_features(self, flow: NetworkFlowInput) -> Dict[str, Any]:
        total_packets = flow.packets_sent + flow.packets_received
        bytes_per_pkt_out = (
            flow.bytes_sent / flow.packets_sent if flow.packets_sent > 0 else float(flow.bytes_sent)
        )
        outbound_inbound_ratio = (
            flow.bytes_sent / max(flow.bytes_received, 1)
            if flow.bytes_sent > 0
            else 0.0
        )
        failure_ratio = flow.failed_connections / max(flow.connection_count_window, 1)
        pkt_rate = (
            total_packets / flow.duration_seconds
            if flow.duration_seconds > 0
            else float(total_packets)
        )

        return {
            "src_ip_is_private": _is_private_ip(flow.src_ip),
            "dst_ip_is_private": _is_private_ip(flow.dst_ip),
            "protocol": flow.protocol.upper(),
            "src_port": flow.src_port,
            "dst_port": flow.dst_port,
            "duration_seconds": round(flow.duration_seconds, 4),
            "packets_sent": flow.packets_sent,
            "packets_received": flow.packets_received,
            "bytes_sent": flow.bytes_sent,
            "bytes_received": flow.bytes_received,
            "connection_count_window": flow.connection_count_window,
            "failed_connections": flow.failed_connections,
            "distinct_dst_ports": flow.distinct_dst_ports,
            "bytes_per_packet_out": round(bytes_per_pkt_out, 2),
            "outbound_inbound_ratio": round(outbound_inbound_ratio, 2),
            "failure_ratio": round(failure_ratio, 4),
            "packets_per_second": round(pkt_rate, 2),
            "tcp_flags": (flow.tcp_flags or "").upper(),
        }

    def _run_rules(
        self, flow: NetworkFlowInput, features: Dict[str, Any]
    ) -> List[EvidenceIndicator]:
        indicators: List[EvidenceIndicator] = []
        dst_private = features["dst_ip_is_private"]
        src_private = features["src_ip_is_private"]
        flags = features["tcp_flags"]

        # 1. Invalid IP syntax check
        if src_private is None or dst_private is None:
            indicators.append(
                EvidenceIndicator(
                    code="NET_MALFORMED_IP",
                    description="Source or destination address is not a valid IPv4/IPv6 address.",
                    severity_hint="Low",
                    weight=0.15,
                    value={"src_ip": flow.src_ip, "dst_ip": flow.dst_ip},
                )
            )

        # 2. High-risk C2 / non-standard listener ports
        if flow.dst_port in HIGH_RISK_C2_PORTS:
            indicators.append(
                EvidenceIndicator(
                    code="NET_SUSPICIOUS_C2_PORT",
                    description=f"Traffic targets commonly abused C2/reverse-shell port {flow.dst_port}.",
                    severity_hint="High",
                    weight=0.55,
                    value=flow.dst_port,
                )
            )
        elif flow.dst_port in SENSITIVE_ADMIN_PORTS and src_private is False:
            indicators.append(
                EvidenceIndicator(
                    code="NET_EXTERNAL_ADMIN_ACCESS",
                    description=(
                        f"External IP {flow.src_ip} targeted sensitive administrative/service "
                        f"port {flow.dst_port}."
                    ),
                    severity_hint="High",
                    weight=0.45,
                    value=flow.dst_port,
                )
            )
        elif flow.dst_port in SENSITIVE_ADMIN_PORTS and flow.failed_connections >= 5:
            indicators.append(
                EvidenceIndicator(
                    code="NET_INTERNAL_ADMIN_BRUTEFORCE",
                    description=(
                        f"Multiple failed connections ({flow.failed_connections}) to sensitive "
                        f"port {flow.dst_port}."
                    ),
                    severity_hint="High",
                    weight=0.5,
                    value=flow.failed_connections,
                )
            )

        # 3. Port scanning indicator
        if flow.distinct_dst_ports >= 15:
            indicators.append(
                EvidenceIndicator(
                    code="NET_PORT_SCAN_PATTERN",
                    description=(
                        f"Source contacted {flow.distinct_dst_ports} distinct destination ports "
                        "within the observation window."
                    ),
                    severity_hint="High",
                    weight=0.55,
                    value=flow.distinct_dst_ports,
                )
            )
        elif flow.distinct_dst_ports >= 8:
            indicators.append(
                EvidenceIndicator(
                    code="NET_PORT_PROBE_ACTIVITY",
                    description=f"Source probed {flow.distinct_dst_ports} distinct destination ports.",
                    severity_hint="Medium",
                    weight=0.3,
                    value=flow.distinct_dst_ports,
                )
            )

        # 4. SYN flood / high-volume burst indicator
        if "SYN" in flags and "ACK" not in flags and flow.connection_count_window >= 50:
            indicators.append(
                EvidenceIndicator(
                    code="NET_SYN_FLOOD_INDICATOR",
                    description=(
                        f"High volume of unacknowledged SYN connections "
                        f"({flow.connection_count_window}) observed."
                    ),
                    severity_hint="High",
                    weight=0.55,
                    value=flow.connection_count_window,
                )
            )
        elif features["packets_per_second"] >= 500 and flow.packets_sent >= 1000:
            indicators.append(
                EvidenceIndicator(
                    code="NET_HIGH_PACKET_RATE",
                    description=(
                        f"Abnormally high packet rate ({features['packets_per_second']} pkt/s)."
                    ),
                    severity_hint="Medium",
                    weight=0.35,
                    value=features["packets_per_second"],
                )
            )

        # 5. Possible data exfiltration ratio (private -> external heavy upload)
        if (
            src_private is True
            and dst_private is False
            and flow.bytes_sent >= 5_000_000
            and features["outbound_inbound_ratio"] >= 10.0
        ):
            indicators.append(
                EvidenceIndicator(
                    code="NET_EXFILTRATION_VOLUME_ANOMALY",
                    description=(
                        f"Large outbound transfer ({flow.bytes_sent} bytes) to external IP "
                        f"{flow.dst_ip} with {features['outbound_inbound_ratio']}x upload/download ratio."
                    ),
                    severity_hint="High",
                    weight=0.5,
                    value={
                        "bytes_sent": flow.bytes_sent,
                        "outbound_inbound_ratio": features["outbound_inbound_ratio"],
                    },
                )
            )

        # 6. High connection failure ratio
        if flow.failed_connections >= 10 and features["failure_ratio"] >= 0.6:
            indicators.append(
                EvidenceIndicator(
                    code="NET_HIGH_FAILURE_RATIO",
                    description=(
                        f"{flow.failed_connections} of {flow.connection_count_window} "
                        f"connections failed ({features['failure_ratio']*100:.1f}%)."
                    ),
                    severity_hint="Medium",
                    weight=0.35,
                    value=features["failure_ratio"],
                )
            )

        return indicators

    def _run_ml(self, features: Dict[str, Any]) -> Optional[MLPredictionInfo]:
        if self._model is None:
            return None
        try:
            vector = np.array(
                [[float(features.get(col, 0.0)) for col in NETWORK_FEATURE_ORDER]],
                dtype=float,
            )
            pred = self._model.predict(vector)[0]
            prob = None
            if hasattr(self._model, "predict_proba"):
                proba = self._model.predict_proba(vector)[0]
                prob = round(float(proba[1]) if len(proba) > 1 else float(proba[0]), 4)
            label = "malicious" if int(pred) == 1 else "benign"
            return MLPredictionInfo(
                model_name="network_classifier.joblib",
                model_type=type(self._model).__name__,
                predicted_label=label,
                malicious_probability=prob,
                metadata=self._model_meta or {},
            )
        except Exception:
            return None

    def analyze(self, flow: NetworkFlowInput, submission_id: str) -> AgentFinding:
        start = time.perf_counter()
        features = self.extract_features(flow)
        indicators = self._run_rules(flow, features)
        ml_pred = self._run_ml(features)

        if ml_pred and ml_pred.predicted_label == "malicious":
            indicators.append(
                EvidenceIndicator(
                    code="NET_ML_INTRUSION_FLAG",
                    description=(
                        f"Trained {ml_pred.model_type} classified network flow as malicious "
                        f"(probability={ml_pred.malicious_probability})."
                    ),
                    severity_hint="High",
                    source="ml",
                    weight=min(ml_pred.malicious_probability or 0.5, 0.7),
                    value=ml_pred.malicious_probability,
                )
            )

        rule_conf = compute_rule_confidence(indicators)
        if ml_pred and ml_pred.malicious_probability is not None:
            confidence = round(max(rule_conf, ml_pred.malicious_probability), 4)
            detection_mode = "hybrid_ml_and_rules"
        else:
            confidence = rule_conf
            detection_mode = "rule_based_baseline"

        strength = compute_evidence_strength(
            indicators, ml_pred.malicious_probability if ml_pred else None
        )
        is_suspicious = len(indicators) > 0 or (
            ml_pred is not None and ml_pred.predicted_label == "malicious"
        )
        verdict = (
            "high_risk_indicator"
            if strength == "strong"
            else ("suspicious" if is_suspicious else "benign")
        )

        actions: List[str] = []
        if is_suspicious:
            actions.extend(
                [
                    f"Review firewall and proxy logs involving {flow.src_ip} and {flow.dst_ip}.",
                    "Verify whether the destination port and transfer volume match authorized business traffic.",
                ]
            )
            if any(ind.code in ("NET_SUSPICIOUS_C2_PORT", "NET_EXFILTRATION_VOLUME_ANOMALY") for ind in indicators):
                actions.append(
                    f"Consider recommending temporary egress review/block for {flow.dst_ip}:{flow.dst_port} (requires admin approval)."
                )

        limitations = []
        if self._model is None:
            limitations.append(
                "No trained network ML model found in trained_models/network_classifier.joblib; "
                "using deterministic rule-based baseline. Train with backend/app/ml/train_models.py "
                "(--domain network) using CIC-IDS2017 or UNSW-NB15 for ML inference."
            )

        summary = (
            f"Detected {len(indicators)} network threat indicator(s) on "
            f"{flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port} ({flow.protocol.upper()})."
            if is_suspicious
            else f"No suspicious network indicators detected on {flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port}."
        )

        entities = CorrelationEntities(
            ips=dedupe_keep_order([flow.src_ip, flow.dst_ip]),
            hostnames=dedupe_keep_order([flow.hostname] if flow.hostname else []),
            account_ids=dedupe_keep_order([flow.account_id] if flow.account_id else []),
            timestamps=dedupe_keep_order([flow.timestamp] if flow.timestamp else []),
        )

        return AgentFinding(
            result_id=f"NET-{uuid.uuid4().hex[:10].upper()}",
            submission_id=submission_id,
            agent_name=AgentName.NETWORK.value,
            category=InputCategory.NETWORK.value,
            is_suspicious=is_suspicious,
            verdict=verdict,
            confidence=confidence,
            evidence_strength=strength,
            detection_mode=detection_mode,
            indicators=indicators,
            extracted_features=features,
            ml_prediction=ml_pred,
            entities=entities,
            summary=summary,
            recommended_actions=actions,
            limitations=limitations,
            duration_ms=round((time.perf_counter() - start) * 1000, 2),
        )
