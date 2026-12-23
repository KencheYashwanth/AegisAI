"""Genuine LangGraph Multi-Agent Orchestration Workflow for AegisAI.

Graph Topology (9 nodes matching Section 4 of requirements):
  1. validate_and_classify    -> routes ONLY relevant agents into `agent_queue`
  2. network_agent_node       -> conditional dispatch
  3. phishing_agent_node      -> conditional dispatch (URL &/or email)
  4. malware_agent_node       -> conditional dispatch (static-only, never executes)
  5. user_behavior_agent_node -> conditional dispatch
  6. correlate_evidence       -> cross-domain observable matching
  7. consolidate_incident     -> builds incident dossier & transparent severity score
  8. llm_analyst_node         -> pluggable LLM analyst hook (Gemini wired in Phase 5)
  9. finalize_result          -> emits structured workflow output

Fault isolation: Each agent node catches exceptions independently, records
`failed` status + error message in shared state, and continues orchestration
so one failing detector never crashes the entire investigation.
"""

from __future__ import annotations

import base64
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from langgraph.graph import END, START, StateGraph

from app.agents.malware_agent.agent import MalwareIndicatorAgent
from app.agents.network_agent.agent import NetworkThreatAgent
from app.agents.phishing_agent.agent import PhishingDetectionAgent
from app.agents.user_behavior_agent.agent import UserBehaviorAgent
from app.core.config import get_settings
from app.core.constants import ALLOWED_UPLOAD_EXTENSIONS, AgentExecutionStatus, AgentName, ApprovalStatus
from app.correlation.engine import correlate_findings
from app.correlation.severity import assess_incident_severity
from app.orchestration.state import AegisGraphState
from app.schemas.agents import (
    AgentFinding,
    EmailAnalysisInput,
    NetworkFlowInput,
    UrlAnalysisInput,
    UserBehaviorAnalysisInput,
)
from app.schemas.orchestration import (
    CombinedInvestigationInput,
    MalwareBase64Input,
    RecommendedActionItem,
)

# Optional hook injected by Phase 5 LLM Analyst service
LLMAnalystCallback = Callable[[Dict[str, Any]], Optional[Dict[str, Any]]]


class AegisOrchestrator:
    """Stateful LangGraph orchestrator coordinating specialized detection agents."""

    def __init__(
        self,
        *,
        network_agent: Optional[NetworkThreatAgent] = None,
        phishing_agent: Optional[PhishingDetectionAgent] = None,
        malware_agent: Optional[MalwareIndicatorAgent] = None,
        user_behavior_agent: Optional[UserBehaviorAgent] = None,
        llm_callback: Optional[LLMAnalystCallback] = None,
    ) -> None:
        self.network_agent = network_agent or NetworkThreatAgent()
        self.phishing_agent = phishing_agent or PhishingDetectionAgent()
        self.malware_agent = malware_agent or MalwareIndicatorAgent()
        self.user_behavior_agent = user_behavior_agent or UserBehaviorAgent()
        self.llm_callback = llm_callback
        self.graph = self._build_graph()

    def _collect_all_findings(self, state: AegisGraphState) -> List[AgentFinding]:
        raw_items = (
            list(state.get("network_findings") or [])
            + list(state.get("phishing_findings") or [])
            + list(state.get("malware_findings") or [])
            + list(state.get("user_behavior_findings") or [])
        )
        return [AgentFinding.model_validate(item) for item in raw_items]

    # --- Node 1: Validate & Classify ---
    def _validate_and_classify(self, state: AegisGraphState) -> Dict[str, Any]:
        inputs = state.get("inputs_by_domain") or {}
        active: List[str] = []
        if inputs.get("network_flow"):
            active.append(AgentName.NETWORK.value)
        if inputs.get("url_input") or inputs.get("email_input"):
            active.append(AgentName.PHISHING.value)
        if inputs.get("malware_input"):
            active.append(AgentName.MALWARE.value)
        if inputs.get("user_behavior"):
            active.append(AgentName.USER_BEHAVIOR.value)

        all_agents = [
            AgentName.NETWORK.value,
            AgentName.PHISHING.value,
            AgentName.MALWARE.value,
            AgentName.USER_BEHAVIOR.value,
        ]
        status_map: Dict[str, Dict[str, Any]] = {}
        for agent_name in all_agents:
            if agent_name in active:
                status_map[agent_name] = {
                    "status": AgentExecutionStatus.PENDING.value,
                    "duration_ms": 0.0,
                    "error": None,
                    "finding_count": 0,
                }
            else:
                status_map[agent_name] = {
                    "status": AgentExecutionStatus.SKIPPED.value,
                    "duration_ms": 0.0,
                    "error": None,
                    "finding_count": 0,
                }

        errors = list(state.get("errors") or [])
        if not active:
            errors.append("No supported security domain inputs were supplied for analysis.")

        # Derive input category label
        if len(active) == 0:
            category = "invalid"
        elif len(active) > 1 or (inputs.get("url_input") and inputs.get("email_input")):
            category = "combined"
        elif inputs.get("network_flow"):
            category = "network"
        elif inputs.get("url_input"):
            category = "url"
        elif inputs.get("email_input"):
            category = "email"
        elif inputs.get("malware_input"):
            category = "malware_file"
        else:
            category = "user_behavior"

        return {
            "input_category": category,
            "active_agents": active,
            "agent_queue": list(active),
            "agent_execution_status": status_map,
            "network_findings": [],
            "phishing_findings": [],
            "malware_findings": [],
            "user_behavior_findings": [],
            "errors": errors,
            "approval_status": "not_required",
        }

    # --- Conditional Router ---
    def _route_next_agent(self, state: AegisGraphState) -> str:
        queue = state.get("agent_queue") or []
        if not queue:
            return "correlate_evidence"
        next_agent = queue[0]
        route_map = {
            AgentName.NETWORK.value: "network_agent_node",
            AgentName.PHISHING.value: "phishing_agent_node",
            AgentName.MALWARE.value: "malware_agent_node",
            AgentName.USER_BEHAVIOR.value: "user_behavior_agent_node",
        }
        return route_map.get(next_agent, "correlate_evidence")

    def _pop_queue(self, state: AegisGraphState, agent_name: str) -> List[str]:
        return [a for a in (state.get("agent_queue") or []) if a != agent_name]

    # --- Node 2: Network Threat Agent ---
    def _network_node(self, state: AegisGraphState) -> Dict[str, Any]:
        agent_name = AgentName.NETWORK.value
        t0 = time.perf_counter()
        status_map = dict(state.get("agent_execution_status") or {})
        errors = list(state.get("errors") or [])
        findings: List[Dict[str, Any]] = []
        try:
            flow = NetworkFlowInput.model_validate(state["inputs_by_domain"]["network_flow"])
            res = self.network_agent.analyze(flow, submission_id=state["submission_id"])
            findings.append(res.model_dump(mode="json"))
            status_map[agent_name] = {
                "status": AgentExecutionStatus.COMPLETED.value,
                "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
                "error": None,
                "finding_count": 1,
                "is_suspicious": res.is_suspicious,
            }
        except Exception as exc:
            err_msg = f"{agent_name} failed: {exc}"
            errors.append(err_msg)
            status_map[agent_name] = {
                "status": AgentExecutionStatus.FAILED.value,
                "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
                "error": str(exc),
                "finding_count": 0,
            }
        return {
            "network_findings": findings,
            "agent_queue": self._pop_queue(state, agent_name),
            "agent_execution_status": status_map,
            "errors": errors,
        }

    # --- Node 3: Phishing URL / Email Agent ---
    def _phishing_node(self, state: AegisGraphState) -> Dict[str, Any]:
        agent_name = AgentName.PHISHING.value
        t0 = time.perf_counter()
        status_map = dict(state.get("agent_execution_status") or {})
        errors = list(state.get("errors") or [])
        findings: List[Dict[str, Any]] = []
        try:
            inputs = state["inputs_by_domain"]
            if inputs.get("url_input"):
                url_obj = UrlAnalysisInput.model_validate(inputs["url_input"])
                res_u = self.phishing_agent.analyze_url(url_obj, submission_id=state["submission_id"])
                findings.append(res_u.model_dump(mode="json"))
            if inputs.get("email_input"):
                email_obj = EmailAnalysisInput.model_validate(inputs["email_input"])
                res_e = self.phishing_agent.analyze_email(email_obj, submission_id=state["submission_id"])
                findings.append(res_e.model_dump(mode="json"))
            status_map[agent_name] = {
                "status": AgentExecutionStatus.COMPLETED.value,
                "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
                "error": None,
                "finding_count": len(findings),
                "is_suspicious": any(f.get("is_suspicious") for f in findings),
            }
        except Exception as exc:
            errors.append(f"{agent_name} failed: {exc}")
            status_map[agent_name] = {
                "status": AgentExecutionStatus.FAILED.value,
                "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
                "error": str(exc),
                "finding_count": 0,
            }
        return {
            "phishing_findings": findings,
            "agent_queue": self._pop_queue(state, agent_name),
            "agent_execution_status": status_map,
            "errors": errors,
        }

    # --- Node 4: Malware Static Indicator Agent ---
    def _malware_node(self, state: AegisGraphState) -> Dict[str, Any]:
        agent_name = AgentName.MALWARE.value
        t0 = time.perf_counter()
        status_map = dict(state.get("agent_execution_status") or {})
        errors = list(state.get("errors") or [])
        findings: List[Dict[str, Any]] = []
        try:
            settings = get_settings()
            m_in = MalwareBase64Input.model_validate(state["inputs_by_domain"]["malware_input"])
            safe_name = Path(m_in.filename).name
            ext = Path(safe_name.lower()).suffix
            if ext and ext not in ALLOWED_UPLOAD_EXTENSIONS:
                raise ValueError(f"Unsupported file extension '{ext}'.")
            content = base64.b64decode(m_in.content_base64, validate=True)
            if len(content) == 0:
                raise ValueError("Decoded malware sample is empty.")
            if len(content) > settings.MAX_UPLOAD_SIZE_BYTES:
                raise ValueError("Decoded malware sample exceeds max upload size.")

            res = self.malware_agent.analyze_bytes(
                filename=safe_name,
                content=content,
                declared_mime=m_in.declared_mime,
                submission_id=state["submission_id"],
                account_id=m_in.account_id,
                timestamp=m_in.timestamp,
                save_to_quarantine=True,
            )
            findings.append(res.model_dump(mode="json"))
            status_map[agent_name] = {
                "status": AgentExecutionStatus.COMPLETED.value,
                "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
                "error": None,
                "finding_count": 1,
                "is_suspicious": res.is_suspicious,
            }
        except Exception as exc:
            errors.append(f"{agent_name} failed: {exc}")
            status_map[agent_name] = {
                "status": AgentExecutionStatus.FAILED.value,
                "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
                "error": str(exc),
                "finding_count": 0,
            }
        return {
            "malware_findings": findings,
            "agent_queue": self._pop_queue(state, agent_name),
            "agent_execution_status": status_map,
            "errors": errors,
        }

    # --- Node 5: User Behaviour Analysis Agent ---
    def _user_behavior_node(self, state: AegisGraphState) -> Dict[str, Any]:
        agent_name = AgentName.USER_BEHAVIOR.value
        t0 = time.perf_counter()
        status_map = dict(state.get("agent_execution_status") or {})
        errors = list(state.get("errors") or [])
        findings: List[Dict[str, Any]] = []
        try:
            uba_in = UserBehaviorAnalysisInput.model_validate(
                state["inputs_by_domain"]["user_behavior"]
            )
            res = self.user_behavior_agent.analyze(uba_in, submission_id=state["submission_id"])
            findings.append(res.model_dump(mode="json"))
            status_map[agent_name] = {
                "status": AgentExecutionStatus.COMPLETED.value,
                "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
                "error": None,
                "finding_count": 1,
                "is_suspicious": res.is_suspicious,
            }
        except Exception as exc:
            errors.append(f"{agent_name} failed: {exc}")
            status_map[agent_name] = {
                "status": AgentExecutionStatus.FAILED.value,
                "duration_ms": round((time.perf_counter() - t0) * 1000, 2),
                "error": str(exc),
                "finding_count": 0,
            }
        return {
            "user_behavior_findings": findings,
            "agent_queue": self._pop_queue(state, agent_name),
            "agent_execution_status": status_map,
            "errors": errors,
        }

    # --- Node 6: Cross-Domain Correlation ---
    def _correlate_node(self, state: AegisGraphState) -> Dict[str, Any]:
        findings = self._collect_all_findings(state)
        meta = state.get("raw_input_metadata") or {}
        corr = correlate_findings(
            findings,
            time_window_minutes=meta.get("correlation_time_window_minutes"),
            threshold=meta.get("correlation_threshold"),
        )
        severity = assess_incident_severity(findings, corr)
        return {
            "correlation_results": corr.model_dump(mode="json"),
            "severity_assessment": severity.model_dump(mode="json"),
        }

    def _route_after_correlation(self, state: AegisGraphState) -> str:
        findings = self._collect_all_findings(state)
        if any(f.is_suspicious for f in findings):
            return "consolidate_incident"
        return "finalize_result"

    # --- Node 7: Consolidate Incident ---
    def _consolidate_incident_node(self, state: AegisGraphState) -> Dict[str, Any]:
        findings = self._collect_all_findings(state)
        suspicious = [f for f in findings if f.is_suspicious]
        sev = state["severity_assessment"]
        corr = state["correlation_results"]
        sev_level = sev["level"]

        priority = (
            "Critical"
            if sev_level == "Critical"
            else ("High" if sev_level == "High" else ("Medium" if sev_level == "Medium" else "Low"))
        )

        # Deduplicate recommended actions & require explicit admin approval
        seen_titles = set()
        actions: List[Dict[str, Any]] = []
        for f in suspicious:
            for rec in f.recommended_actions:
                short_title = rec[:90]
                if short_title not in seen_titles:
                    seen_titles.add(short_title)
                    sim_handler = "manual_review_log"
                    lower_rec = rec.lower()
                    if "blocklist" in lower_rec or "block" in lower_rec:
                        sim_handler = "simulate_block_control"
                    elif "quarantine" in lower_rec:
                        sim_handler = "simulate_quarantine_control"
                    elif "reset" in lower_rec or "mfa" in lower_rec:
                        sim_handler = "simulate_account_reset"
                    actions.append(
                        RecommendedActionItem(
                            action_id=f"ACT-{uuid.uuid4().hex[:8].upper()}",
                            title=short_title,
                            description=rec,
                            priority=priority,
                            source=f.agent_name,
                            requires_admin_approval=True,
                            simulation_handler=sim_handler,
                        ).model_dump(mode="json")
                    )

        incident_id = f"INC-{uuid.uuid4().hex[:10].upper()}"
        meta = state.get("raw_input_metadata") or {}
        title = meta.get("title") or (
            f"Correlated Multi-Domain Threat ({len(suspicious)} findings)"
            if corr.get("correlated")
            else f"{suspicious[0].agent_name.replace('_', ' ').title()} Alert"
        )
        incident_doc = {
            "incident_id": incident_id,
            "title": title,
            "submission_ids": [state["submission_id"]],
            "categories": sorted({f.category for f in suspicious}),
            "severity": sev_level,
            "severity_breakdown": sev,
            "correlation_details": corr,
            "agent_findings_refs": [f.result_id for f in findings],
            "status": "open",
            "approval_status": ApprovalStatus.PENDING.value if actions else "not_required",
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        return {
            "consolidated_incident": incident_doc,
            "recommended_actions": actions,
            "approval_status": incident_doc["approval_status"],
        }

    # --- Node 8: LLM Analyst Hook (upgraded to live Gemini + grounded fallback in Phase 5) ---
    def _llm_analyst_node(self, state: AegisGraphState) -> Dict[str, Any]:
        if self.llm_callback is not None:
            try:
                output = self.llm_callback(dict(state))
                if output is not None:
                    return {"llm_explanation": output}
            except Exception as exc:
                errors = list(state.get("errors") or [])
                errors.append(f"llm_analyst_node error (using safe placeholder): {exc}")
                return {"llm_explanation": None, "errors": errors}
        return {"llm_explanation": None}

    # --- Node 9: Finalize Result ---
    def _finalize_node(self, state: AegisGraphState) -> Dict[str, Any]:
        findings = self._collect_all_findings(state)
        any_suspicious = any(f.is_suspicious for f in findings)
        incident = state.get("consolidated_incident")
        status_label = (
            "escalated"
            if any_suspicious and incident
            else ("benign" if not state.get("errors") else "completed_with_errors")
        )
        final = {
            "submission_id": state["submission_id"],
            "incident_id": incident["incident_id"] if incident else None,
            "input_category": state.get("input_category", "unknown"),
            "status": status_label,
            "active_agents": state.get("active_agents") or [],
            "agent_execution_status": state.get("agent_execution_status") or {},
            "findings": [f.model_dump(mode="json") for f in findings],
            "correlation": state.get("correlation_results"),
            "severity": state.get("severity_assessment"),
            "llm_analysis": state.get("llm_explanation"),
            "recommended_actions": state.get("recommended_actions") or [],
            "errors": state.get("errors") or [],
        }
        return {"final_result": final}

    def _build_graph(self):
        builder = StateGraph(AegisGraphState)
        builder.add_node("validate_and_classify", self._validate_and_classify)
        builder.add_node("network_agent_node", self._network_node)
        builder.add_node("phishing_agent_node", self._phishing_node)
        builder.add_node("malware_agent_node", self._malware_node)
        builder.add_node("user_behavior_agent_node", self._user_behavior_node)
        builder.add_node("correlate_evidence", self._correlate_node)
        builder.add_node("consolidate_incident", self._consolidate_incident_node)
        builder.add_node("llm_analyst_node", self._llm_analyst_node)
        builder.add_node("finalize_result", self._finalize_node)

        builder.add_edge(START, "validate_and_classify")

        route_targets = {
            "network_agent_node": "network_agent_node",
            "phishing_agent_node": "phishing_agent_node",
            "malware_agent_node": "malware_agent_node",
            "user_behavior_agent_node": "user_behavior_agent_node",
            "correlate_evidence": "correlate_evidence",
        }
        builder.add_conditional_edges("validate_and_classify", self._route_next_agent, route_targets)
        for node_name in (
            "network_agent_node",
            "phishing_agent_node",
            "malware_agent_node",
            "user_behavior_agent_node",
        ):
            builder.add_conditional_edges(node_name, self._route_next_agent, route_targets)

        builder.add_conditional_edges(
            "correlate_evidence",
            self._route_after_correlation,
            {
                "consolidate_incident": "consolidate_incident",
                "finalize_result": "finalize_result",
            },
        )
        builder.add_edge("consolidate_incident", "llm_analyst_node")
        builder.add_edge("llm_analyst_node", "finalize_result")
        builder.add_edge("finalize_result", END)

        return builder.compile()

    def run(
        self,
        payload: CombinedInvestigationInput,
        *,
        submission_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        sub_id = submission_id or f"SUB-{uuid.uuid4().hex[:12].upper()}"
        inputs_by_domain = {
            "network_flow": payload.network_flow.model_dump() if payload.network_flow else None,
            "url_input": payload.url_input.model_dump() if payload.url_input else None,
            "email_input": payload.email_input.model_dump() if payload.email_input else None,
            "malware_input": payload.malware_input.model_dump() if payload.malware_input else None,
            "user_behavior": payload.user_behavior.model_dump() if payload.user_behavior else None,
        }
        initial_state: AegisGraphState = {
            "submission_id": sub_id,
            "raw_input_metadata": {
                "title": payload.title,
                "context_notes": payload.context_notes,
                "correlation_time_window_minutes": payload.correlation_time_window_minutes,
                "correlation_threshold": payload.correlation_threshold,
            },
            "inputs_by_domain": inputs_by_domain,
            "errors": [],
        }
        result_state = self.graph.invoke(initial_state)
        return result_state

    def get_architecture_metadata(self) -> Dict[str, Any]:
        drawable = self.graph.get_graph()
        return {
            "nodes": [n for n in drawable.nodes.keys() if n not in ("__start__", "__end__")],
            "edges": [
                {"source": e.source, "target": e.target, "conditional": bool(e.conditional)}
                for e in drawable.edges
            ],
            "mermaid": drawable.draw_mermaid(),
        }
