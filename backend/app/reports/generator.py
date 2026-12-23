"""Security report generator (structured JSON & downloadable Markdown)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List


def build_json_report(
    incident: Dict[str, Any],
    approvals: List[Dict[str, Any]],
) -> Dict[str, Any]:
    return {
        "report_metadata": {
            "platform": "AegisAI",
            "incident_id": incident.get("incident_id"),
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "notice": "Defensive analysis report. Automated response execution requires administrator approval.",
        },
        "incident_summary": {
            "title": incident.get("title"),
            "status": incident.get("status"),
            "categories": incident.get("categories") or [],
            "submission_ids": incident.get("submission_ids") or [],
            "severity": incident.get("severity"),
            "severity_breakdown": incident.get("severity_breakdown") or {},
            "created_at": str(incident.get("created_at")),
        },
        "correlation_analysis": incident.get("correlation_details") or {},
        "agent_findings": incident.get("findings") or [],
        "llm_security_analysis": incident.get("llm_analysis") or {},
        "recommended_actions": incident.get("recommended_actions") or [],
        "approval_history": [
            {
                "approval_id": a.get("approval_id"),
                "action_title": (a.get("proposed_action") or {}).get("title"),
                "status": a.get("status"),
                "reviewed_by": a.get("reviewed_by"),
                "review_note": a.get("review_note"),
                "execution_result": a.get("execution_result"),
                "reviewed_at": str(a.get("reviewed_at")) if a.get("reviewed_at") else None,
            }
            for a in approvals
        ],
    }


def build_markdown_report(
    incident: Dict[str, Any],
    approvals: List[Dict[str, Any]],
) -> str:
    data = build_json_report(incident, approvals)
    meta = data["report_metadata"]
    summary = data["incident_summary"]
    sev_bd = summary.get("severity_breakdown") or {}
    corr = data["correlation_analysis"]
    llm = data["llm_security_analysis"] or {}

    lines = [
        f"# AegisAI Security Incident Report — {meta['incident_id']}",
        "",
        f"**Title:** {summary['title']}  ",
        f"**Severity:** {summary['severity']} ({sev_bd.get('numeric_score', 'N/A')}/100)  ",
        f"**Status:** {summary['status']}  ",
        f"**Categories:** {', '.join(summary['categories']) or 'None'}  ",
        f"**Submissions:** {', '.join(summary['submission_ids']) or 'None'}  ",
        f"**Generated At:** {meta['generated_at']}  ",
        "",
        "---",
        "",
        "## 1. Executive Summary",
        llm.get("executive_summary") or "No LLM analysis attached.",
        "",
        f"*Analysis Provider:* `{llm.get('provider_mode', 'unavailable')}` (`{llm.get('model_name', 'n/a')}`)",
    ]
    if llm.get("fallback_reason"):
        lines.append(f"*Fallback Note:* {llm['fallback_reason']}")

    lines.extend([
        "",
        "## 2. Severity Assessment Rationale",
    ])
    for reason in sev_bd.get("reasons") or ["No severity rationale recorded."]:
        lines.append(f"- {reason}")

    lines.extend([
        "",
        "## 3. Cross-Domain Correlation Analysis",
        f"**Correlated:** `{corr.get('correlated', False)}` | "
        f"**Score:** `{corr.get('correlation_score', 0)}` (threshold `{corr.get('threshold', 'n/a')}`) | "
        f"**Window:** `{corr.get('time_window_minutes', 'n/a')} min`",
        "",
        corr.get("summary") or "",
    ])
    for match in corr.get("matches") or []:
        lines.append(
            f"- **{match.get('rule_id')}** (+{match.get('score_contribution')}): "
            f"{match.get('description')} — shared: `{', '.join(match.get('shared_values', []))}`"
        )

    lines.extend([
        "",
        "## 4. Specialized Agent Evidence",
    ])
    for f in data["agent_findings"]:
        lines.append(
            f"### {f.get('agent_name')} (`{f.get('category')}`) — Verdict: `{f.get('verdict')}`"
        )
        lines.append(
            f"- Confidence: `{f.get('confidence')}` | Evidence Strength: `{f.get('evidence_strength')}` | Mode: `{f.get('detection_mode')}`"
        )
        lines.append(f"- Summary: {f.get('summary')}")
        for ind in f.get("indicators") or []:
            lines.append(
                f"  - `[{ind.get('code')}]` ({ind.get('severity_hint')}, {ind.get('source')}): {ind.get('description')}"
            )
        lines.append("")

    if llm:
        lines.extend([
            "## 5. LLM Analyst Narrative (Facts vs. Uncertainties)",
            f"**Threat Explanation:** {llm.get('threat_explanation', '')}",
            "",
            "### Detected Facts",
        ])
        for fact in llm.get("detected_facts") or ["None listed."]:
            lines.append(f"- {fact}")
        lines.extend(["", "### Assumptions & Uncertainties"])
        for u in llm.get("assumptions_and_uncertainties") or ["None listed."]:
            lines.append(f"- {u}")

    lines.extend(["", "## 6. Recommended Mitigations"])
    for m in llm.get("recommended_mitigations") or []:
        lines.append(
            f"- **[{m.get('priority')}]** {m.get('action')} — *{m.get('rationale')}* "
            f"(Admin Approval Required: `{m.get('requires_admin_approval', True)}`)"
        )
    if not llm.get("recommended_mitigations"):
        for act in data["recommended_actions"]:
            lines.append(f"- **[{act.get('priority')}]** {act.get('description')}")

    lines.extend(["", "## 7. Administrator Approval History"])
    if not data["approval_history"]:
        lines.append("- No approval actions recorded.")
    for a in data["approval_history"]:
        lines.append(
            f"- `{a['approval_id']}` | **{a['status']}** | {a.get('action_title')} "
            f"| Reviewer: `{a.get('reviewed_by') or 'Pending'}`"
            + (f" | Note: {a['review_note']}" if a.get("review_note") else "")
        )

    lines.extend([
        "",
        "---",
        f"*{meta['notice']}*",
    ])
    return "\n".join(lines)
