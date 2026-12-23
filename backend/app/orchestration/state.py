"""Shared Blackboard State schema for the AegisAI LangGraph workflow."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, TypedDict


class AegisGraphState(TypedDict, total=False):
    # Identification & input payload
    submission_id: str
    input_category: str
    raw_input_metadata: Dict[str, Any]
    inputs_by_domain: Dict[str, Any]

    # Routing & execution tracking
    active_agents: List[str]
    agent_queue: List[str]
    agent_execution_status: Dict[str, Dict[str, Any]]

    # Per-agent structured findings (serialized AgentFinding dicts)
    network_findings: List[Dict[str, Any]]
    phishing_findings: List[Dict[str, Any]]
    malware_findings: List[Dict[str, Any]]
    user_behavior_findings: List[Dict[str, Any]]

    # Correlation, severity & incident consolidation
    correlation_results: Dict[str, Any]
    severity_assessment: Dict[str, Any]
    consolidated_incident: Optional[Dict[str, Any]]

    # LLM analyst output & governance
    llm_explanation: Optional[Dict[str, Any]]
    recommended_actions: List[Dict[str, Any]]
    approval_status: str

    # Final output & non-fatal errors
    final_result: Dict[str, Any]
    errors: List[str]
