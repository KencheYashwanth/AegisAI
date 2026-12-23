"""Explainable Cross-Domain Threat Correlation Engine.

STRICT PRINCIPLE (Section 5):
Alerts are NOT automatically assumed to belong to the same incident merely because
they are suspicious. Correlation requires explicit shared entity evidence
(account_id, IP, domain/URL, hostname, email, file hash) with transparent weights
and configurable thresholds. Temporal proximity boosts confidence only when backed
by at least one concrete entity match.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from typing import Dict, List, Optional, Set, Tuple

from app.core.config import get_settings
from app.schemas.agents import AgentFinding
from app.schemas.orchestration import CorrelationMatch, CorrelationResult

ENTITY_RULES: List[Tuple[str, str, float, str]] = [
    ("file_hashes", "CORR_SHARED_FILE_HASH", 0.50, "Multiple detections reference the same file hash."),
    ("ips", "CORR_SHARED_IP", 0.45, "Multiple detections share a common IP address."),
    ("account_ids", "CORR_SHARED_ACCOUNT_ID", 0.40, "Multiple detections involve the same user account ID."),
    ("domains", "CORR_SHARED_DOMAIN", 0.40, "Multiple detections reference the same domain/host."),
    ("hostnames", "CORR_SHARED_HOSTNAME", 0.35, "Multiple detections involve the same endpoint hostname."),
    ("urls", "CORR_SHARED_URL", 0.40, "Multiple detections reference the same URL."),
    ("emails", "CORR_SHARED_EMAIL", 0.30, "Multiple detections share the same email address."),
]


def _parse_iso(ts: str) -> Optional[datetime]:
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def correlate_findings(
    findings: List[AgentFinding],
    *,
    time_window_minutes: Optional[int] = None,
    threshold: Optional[float] = None,
) -> CorrelationResult:
    settings = get_settings()
    window_min = (
        time_window_minutes
        if time_window_minutes is not None
        else settings.CORRELATION_TIME_WINDOW_MINUTES
    )
    corr_threshold = (
        threshold if threshold is not None else settings.CORRELATION_SCORE_THRESHOLD
    )

    suspicious = [f for f in findings if f.is_suspicious]
    if len(suspicious) == 0:
        return CorrelationResult(
            correlated=False,
            correlation_score=0.0,
            threshold=corr_threshold,
            time_window_minutes=window_min,
            suspicious_domain_count=0,
            unrelated_reason="No suspicious findings were reported by any agent.",
            summary="No threat correlation required (all executed agents returned benign results).",
        )

    if len(suspicious) == 1:
        only = suspicious[0]
        return CorrelationResult(
            correlated=False,
            correlation_score=0.0,
            threshold=corr_threshold,
            time_window_minutes=window_min,
            suspicious_domain_count=1,
            unrelated_reason=(
                f"Only a single suspicious finding ({only.agent_name}) was available; "
                "cross-domain correlation requires at least two suspicious findings."
            ),
            summary=f"Single-domain alert from {only.agent_name}; no second suspicious domain to correlate.",
        )

    matches: List[CorrelationMatch] = []
    shared_summary: Dict[str, List[str]] = {}
    score = 0.0

    # Check explicit shared observables across distinct findings
    for field_name, rule_id, weight, desc in ENTITY_RULES:
        value_to_agents: Dict[str, Set[str]] = defaultdict(set)
        for idx, finding in enumerate(suspicious):
            # Use agent_name + category label so e.g. url+network or url+email distinguish clearly
            label = f"{finding.agent_name}:{finding.category}" if len(suspicious) > 1 else finding.agent_name
            values = getattr(finding.entities, field_name, []) or []
            for raw_val in values:
                norm = str(raw_val).strip().lower()
                if norm:
                    value_to_agents[norm].add(label)

        shared_vals = sorted([val for val, agents in value_to_agents.items() if len(agents) >= 2])
        if shared_vals:
            involved_agents = sorted(
                {ag for val in shared_vals for ag in value_to_agents[val]}
            )
            matches.append(
                CorrelationMatch(
                    rule_id=rule_id,
                    description=desc,
                    matched_agents=involved_agents,
                    shared_entity_type=field_name,
                    shared_values=shared_vals[:10],
                    score_contribution=weight,
                )
            )
            shared_summary[field_name] = shared_vals[:10]
            score += weight

    # Temporal proximity ONLY boosts an existing entity match (never correlates alone!)
    if matches:
        dated_findings: List[Tuple[str, datetime]] = []
        for f in suspicious:
            for ts in f.entities.timestamps:
                parsed = _parse_iso(ts)
                if parsed is not None:
                    dated_findings.append((f"{f.agent_name}:{f.category}", parsed))
                    break
        if len(dated_findings) >= 2:
            # Normalize naive vs aware datetimes cautiously
            times = [dt.replace(tzinfo=None) for _, dt in dated_findings]
            delta_minutes = (max(times) - min(times)).total_seconds() / 60.0
            if delta_minutes <= window_min:
                bonus = 0.20
                matches.append(
                    CorrelationMatch(
                        rule_id="CORR_TEMPORAL_PROXIMITY",
                        description=(
                            f"Entity-linked findings occurred within {delta_minutes:.1f} minutes "
                            f"(window limit: {window_min} min)."
                        ),
                        matched_agents=sorted({a for a, _ in dated_findings}),
                        shared_entity_type="timestamps",
                        shared_values=[f"delta_minutes={delta_minutes:.1f}"],
                        score_contribution=bonus,
                    )
                )
                score += bonus

    final_score = round(min(score, 1.0), 4)
    is_correlated = len(matches) > 0 and final_score >= corr_threshold

    if is_correlated:
        summary = (
            f"Correlated {len(suspicious)} suspicious findings across "
            f"{len(matches)} explainable rule match(es) (score={final_score:.2f} >= {corr_threshold:.2f})."
        )
        unrelated_reason = None
    elif not matches:
        unrelated_reason = (
            "Multiple findings were suspicious, but no shared account IDs, IPs, domains, URLs, "
            "emails, hostnames, or file hashes were found between them."
        )
        summary = "Suspicious findings kept separate: no shared observable evidence found."
    else:
        unrelated_reason = (
            f"Shared evidence score ({final_score:.2f}) fell below configured correlation "
            f"threshold ({corr_threshold:.2f})."
        )
        summary = unrelated_reason

    return CorrelationResult(
        correlated=is_correlated,
        correlation_score=final_score,
        threshold=corr_threshold,
        time_window_minutes=window_min,
        suspicious_domain_count=len(suspicious),
        matches=matches,
        shared_entities_summary=shared_summary,
        unrelated_reason=unrelated_reason,
        summary=summary,
    )
