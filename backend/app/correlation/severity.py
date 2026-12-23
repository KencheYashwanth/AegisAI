"""Transparent 5-level Threat Severity Assessment Engine.

Keeps individual agent confidence and evidence strength strictly separate from
the consolidated incident severity level (never blindly averages probabilities).
"""

from __future__ import annotations

from typing import Dict, List

from app.core.constants import ThreatSeverity
from app.schemas.agents import AgentFinding
from app.schemas.orchestration import CorrelationResult, SeverityAssessment

_STRENGTH_BASE_SCORE = {
    "none": 0,
    "weak": 18,
    "moderate": 38,
    "strong": 58,
}


def assess_incident_severity(
    findings: List[AgentFinding],
    correlation: CorrelationResult,
) -> SeverityAssessment:
    agent_confidences: Dict[str, float] = {}
    agent_strengths: Dict[str, str] = {}

    for f in findings:
        key = f"{f.agent_name}:{f.category}"
        agent_confidences[key] = f.confidence
        agent_strengths[key] = f.evidence_strength

    suspicious = [f for f in findings if f.is_suspicious]
    if not suspicious:
        return SeverityAssessment(
            level=ThreatSeverity.INFORMATIONAL,
            numeric_score=0,
            agent_confidences=agent_confidences,
            agent_evidence_strengths=agent_strengths,
            correlation_bonus=0,
            suspicious_domain_count=0,
            reasons=["No suspicious indicators were reported by any executed detection agent."],
        )

    reasons: List[str] = []

    # 1. Anchor on strongest evidence strength across agents (not averaged)
    best_strength = max(
        (f.evidence_strength for f in suspicious),
        key=lambda s: _STRENGTH_BASE_SCORE.get(s, 0),
    )
    score = _STRENGTH_BASE_SCORE[best_strength]
    reasons.append(f"Strongest individual evidence strength is '{best_strength}' (+{score} pts).")

    # 2. High/Critical indicator density bonus (capped at +15)
    high_count = sum(
        1
        for f in suspicious
        for ind in f.indicators
        if ind.severity_hint in ("High", "Critical")
    )
    indicator_bonus = min(high_count * 4, 15)
    if indicator_bonus > 0:
        score += indicator_bonus
        reasons.append(
            f"Observed {high_count} High/Critical-hint indicator(s) (+{indicator_bonus} pts)."
        )

    # 3. Supporting confidence bump (only from the highest-confidence suspicious agent)
    peak_conf = max(f.confidence for f in suspicious)
    if peak_conf >= 0.85:
        score += 8
        reasons.append(f"Peak agent confidence {peak_conf:.2f} >= 0.85 (+8 pts).")
    elif peak_conf >= 0.65:
        score += 4
        reasons.append(f"Peak agent confidence {peak_conf:.2f} >= 0.65 (+4 pts).")

    # 4. Cross-domain breadth & correlation bonus
    distinct_domains = len({f.agent_name for f in suspicious})
    correlation_bonus = 0
    if correlation.correlated:
        correlation_bonus = min(int(round(correlation.correlation_score * 22)), 22)
        score += correlation_bonus
        reasons.append(
            f"Cross-domain correlation confirmed (score={correlation.correlation_score:.2f}, "
            f"{distinct_domains} agent domain(s)) (+{correlation_bonus} pts)."
        )
    elif distinct_domains >= 2:
        # Uncorrelated multi-domain alerts get only a tiny triage awareness bump
        score += 5
        reasons.append(
            f"Multiple suspicious domains ({distinct_domains}) observed without entity correlation (+5 pts)."
        )

    numeric_score = max(0, min(score, 100))

    if numeric_score >= 80:
        level = ThreatSeverity.CRITICAL
    elif numeric_score >= 55:
        level = ThreatSeverity.HIGH
    elif numeric_score >= 35:
        level = ThreatSeverity.MEDIUM
    elif numeric_score >= 15:
        level = ThreatSeverity.LOW
    else:
        level = ThreatSeverity.INFORMATIONAL

    return SeverityAssessment(
        level=level,
        numeric_score=numeric_score,
        agent_confidences=agent_confidences,
        agent_evidence_strengths=agent_strengths,
        correlation_bonus=correlation_bonus,
        suspicious_domain_count=len(suspicious),
        reasons=reasons,
    )
