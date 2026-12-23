"""Evidence-grounded prompt construction for the AegisAI LLM Security Analyst."""

from __future__ import annotations

import json
from typing import Any, Dict, List

SYSTEM_INSTRUCTION = """You are the AegisAI Security Analyst, a defensive cybersecurity assistant.
Your role is to EXPLAIN consolidated findings produced by specialized ML and rule-based detection agents.

STRICT GROUNDING RULES:
1. Use ONLY the evidence supplied in the JSON payload below.
2. NEVER invent IP addresses, domains, URLs, file hashes, logs, CVE numbers, timestamps, or detection results.
3. Clearly distinguish confirmed `detected_facts` from `assumptions_and_uncertainties`.
4. Do NOT describe suspicious indicators or static heuristics as confirmed malware or confirmed breaches.
5. State clearly when an assessment is based on rule-based baseline detection rather than a trained ML model.
6. NEVER claim to have executed, blocked, quarantined, or modified any system; every mitigation requires administrator approval.
7. Return STRICT JSON ONLY matching this schema (no markdown fences):
{
  "executive_summary": "string",
  "threat_explanation": "string",
  "why_suspicious": ["string"],
  "detected_facts": ["string"],
  "assumptions_and_uncertainties": ["string"],
  "correlated_narrative": "string",
  "severity_context": "string",
  "recommended_mitigations": [
    {
      "priority": "Immediate | High | Medium | Low",
      "action": "string",
      "rationale": "string",
      "requires_admin_approval": true
    }
  ]
}
"""


def build_compact_evidence_payload(state: Dict[str, Any]) -> Dict[str, Any]:
    """Extract only safe, concise structured evidence (strips raw binaries/base64)."""
    raw_findings: List[Dict[str, Any]] = (
        list(state.get("network_findings") or [])
        + list(state.get("phishing_findings") or [])
        + list(state.get("malware_findings") or [])
        + list(state.get("user_behavior_findings") or [])
    )

    compact_findings = []
    for f in raw_findings:
        compact_findings.append(
            {
                "result_id": f.get("result_id"),
                "agent_name": f.get("agent_name"),
                "category": f.get("category"),
                "is_suspicious": f.get("is_suspicious"),
                "verdict": f.get("verdict"),
                "confidence": f.get("confidence"),
                "evidence_strength": f.get("evidence_strength"),
                "detection_mode": f.get("detection_mode"),
                "summary": f.get("summary"),
                "indicators": [
                    {
                        "code": ind.get("code"),
                        "description": ind.get("description"),
                        "severity_hint": ind.get("severity_hint"),
                        "source": ind.get("source"),
                    }
                    for ind in (f.get("indicators") or [])
                ],
                "entities": f.get("entities") or {},
                "recommended_actions": f.get("recommended_actions") or [],
                "limitations": f.get("limitations") or [],
            }
        )

    incident = state.get("consolidated_incident") or {}
    return {
        "submission_id": state.get("submission_id"),
        "incident_id": incident.get("incident_id"),
        "incident_title": incident.get("title"),
        "input_category": state.get("input_category"),
        "severity_assessment": state.get("severity_assessment") or {},
        "correlation_results": state.get("correlation_results") or {},
        "findings": compact_findings,
        "agent_execution_errors": state.get("errors") or [],
    }


def build_user_prompt(evidence_payload: Dict[str, Any]) -> str:
    return (
        "Analyze ONLY the following structured AegisAI detection evidence and return "
        "the required strict JSON object:\n\n"
        f"{json.dumps(evidence_payload, indent=2, default=str)}"
    )
