"""Real-world SOC endpoints: Model Registry metrics, Threat-Intel enrichment & CSV batch ingestion."""

from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from motor.motor_asyncio import AsyncIOMotorDatabase
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from app.api.deps import get_current_user, get_db, require_admin
from app.api.routes_analysis import network_agent, user_behavior_agent
from app.core.config import get_settings
from app.core.constants import Collections, InputCategory
from app.core.ownership import assert_can_access
from app.core.rate_limit import strict_rate_limit_dependency
from app.schemas.agents import NetworkFlowInput, UserBehaviorAnalysisInput, UserBehaviorEvent
from app.services.analysis_persistence import persist_single_agent_result
from app.services.threat_intel import ThreatIntelService

router = APIRouter(tags=["Production Ops: Models, Threat Intel & Batch Ingestion"])

threat_intel_service = ThreatIntelService()

MODEL_REGISTRY = [
    ("network_agent", "network_classifier.joblib", "CIC-IDS2017 / UNSW-NB15"),
    ("phishing_agent_url", "phishing_url_model.joblib", "PhishTank / UCI Phishing URLs"),
    ("phishing_agent_email", "phishing_email_pipeline.joblib", "SpamAssassin / Phishing Email Corpus"),
    ("malware_agent", "malware_static_model.joblib", "EMBER Static PE Features"),
    ("user_behavior_agent", "user_behavior_iforest.joblib", "CERT Insider Threat / LANL Auth Logs"),
]


class ThreatIntelEnrichRequest(BaseModel):
    ips: List[str] = Field(default_factory=list, max_length=10)
    sha256_hashes: List[str] = Field(default_factory=list, max_length=10)
    urls: List[str] = Field(default_factory=list, max_length=10)


class AlertStatusUpdateRequest(BaseModel):
    status: str = Field(..., pattern="^(open|triaged|dismissed|escalated)$")


@router.get(
    "/models/status",
    summary="Inspect trained ML model availability and real measured evaluation metrics",
)
async def get_models_status(
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    models_dir = get_settings().trained_models_path
    items = []
    for agent_key, filename, recommended_dataset in MODEL_REGISTRY:
        model_path = models_dir / filename
        meta_path = model_path.with_suffix(".meta.json")
        metadata: Optional[Dict[str, Any]] = None
        if meta_path.exists():
            try:
                metadata = json.loads(meta_path.read_text(encoding="utf-8"))
            except Exception:
                metadata = None
        items.append(
            {
                "agent": agent_key,
                "artifact": filename,
                "loaded": model_path.exists(),
                "mode": "hybrid_ml_and_rules" if model_path.exists() else "rule_based_baseline",
                "recommended_dataset": recommended_dataset,
                "metrics": metadata.get("metrics") if metadata else None,
                "dataset_source": metadata.get("dataset_source") if metadata else None,
                "trained_at": metadata.get("trained_at") if metadata else None,
            }
        )
    return {"models": items, "checked_at": datetime.now(timezone.utc)}


@router.get(
    "/threat-intel/status",
    summary="Check optional passive threat-intel feed configuration (no secrets exposed)",
)
async def get_threat_intel_status(
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    return threat_intel_service.get_status()


@router.post(
    "/threat-intel/enrich",
    dependencies=[Depends(strict_rate_limit_dependency)],
    summary="Passively enrich IPs, SHA-256 hashes, or URLs via optional VirusTotal/AbuseIPDB keys",
)
async def enrich_observables(
    payload: ThreatIntelEnrichRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    return await threat_intel_service.enrich_observables(
        ips=payload.ips,
        sha256_hashes=payload.sha256_hashes,
        urls=payload.urls,
    )


@router.patch(
    "/alerts/{alert_id}/status",
    summary="Update an individual alert status (triaged/dismissed/escalated/open)",
)
async def update_alert_status(
    alert_id: str,
    payload: AlertStatusUpdateRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
) -> Dict[str, Any]:
    existing = await db[Collections.ALERTS].find_one({"alert_id": alert_id}, {"_id": 0})
    if not existing:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert '{alert_id}' not found.",
        )
    assert_can_access(existing, current_user, resource="alert")
    updated = await db[Collections.ALERTS].find_one_and_update(
        {"alert_id": alert_id},
        {"$set": {"status": payload.status, "updated_at": datetime.now(timezone.utc)}},
        return_document=True,
        projection={"_id": 0},
    )
    return updated


@router.post(
    "/analyze/network/batch-csv",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(strict_rate_limit_dependency)],
    summary="Batch-analyze exported network flow CSV rows (Wireshark/firewall/CIC-style)",
)
async def analyze_network_batch_csv(
    file: UploadFile = File(...),
    max_rows: int = Query(default=100, ge=1, le=500),
    current_user: Dict[str, Any] = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
) -> Dict[str, Any]:
    if not (file.filename or "").lower().endswith(".csv"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Only .csv files are accepted.")

    raw = await file.read(get_settings().MAX_UPLOAD_SIZE_BYTES + 1)
    if not raw or len(raw) > get_settings().MAX_UPLOAD_SIZE_BYTES:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="CSV file is empty or exceeds max size.")

    try:
        text = raw.decode("utf-8-sig")
        reader = csv.DictReader(io.StringIO(text))
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Invalid CSV file: {exc}") from exc

    required = {"src_ip", "dst_ip", "src_port", "dst_port"}
    headers = {h.strip() for h in (reader.fieldnames or [])}
    missing = required - headers
    if missing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"CSV is missing required columns: {sorted(missing)}",
        )

    processed = 0
    suspicious_count = 0
    errors: List[str] = []
    findings_preview: List[Dict[str, Any]] = []

    for idx, row in enumerate(reader, start=1):
        if processed >= max_rows:
            break
        try:
            flow = NetworkFlowInput(
                src_ip=str(row["src_ip"]).strip(),
                dst_ip=str(row["dst_ip"]).strip(),
                src_port=int(float(row["src_port"])),
                dst_port=int(float(row["dst_port"])),
                protocol=str(row.get("protocol") or "TCP").strip(),
                duration_seconds=float(row.get("duration_seconds") or 0.0),
                packets_sent=int(float(row.get("packets_sent") or 0)),
                packets_received=int(float(row.get("packets_received") or 0)),
                bytes_sent=int(float(row.get("bytes_sent") or 0)),
                bytes_received=int(float(row.get("bytes_received") or 0)),
                tcp_flags=(row.get("tcp_flags") or None),
                connection_count_window=max(int(float(row.get("connection_count_window") or 1)), 1),
                failed_connections=int(float(row.get("failed_connections") or 0)),
                distinct_dst_ports=max(int(float(row.get("distinct_dst_ports") or 1)), 1),
                timestamp=(row.get("timestamp") or None),
                hostname=(row.get("hostname") or None),
                account_id=(row.get("account_id") or None),
            )
            sub_id = f"SUB-{uuid.uuid4().hex[:12].upper()}"
            finding = await run_in_threadpool(network_agent.analyze, flow, submission_id=sub_id)
            await persist_single_agent_result(
                db,
                current_user=current_user,
                category=InputCategory.NETWORK.value,
                input_summary=f"CSV batch row {idx}: {flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port}",
                raw_metadata={"batch_file": file.filename, "row_number": idx},
                finding=finding,
            )
            processed += 1
            if finding.is_suspicious:
                suspicious_count += 1
            if len(findings_preview) < 25:
                findings_preview.append(
                    {
                        "row": idx,
                        "submission_id": sub_id,
                        "flow": f"{flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port}",
                        "verdict": finding.verdict,
                        "confidence": finding.confidence,
                        "indicator_count": len(finding.indicators),
                    }
                )
        except Exception as exc:
            errors.append(f"Row {idx}: {exc}")

    return {
        "filename": file.filename,
        "processed_rows": processed,
        "suspicious_rows": suspicious_count,
        "benign_rows": processed - suspicious_count,
        "error_count": len(errors),
        "errors": errors[:15],
        "preview": findings_preview,
    }


@router.post(
    "/analyze/user-behavior/batch-csv",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(strict_rate_limit_dependency)],
    summary="Batch-analyze exported auth/login CSV logs grouped by account_id",
)
async def analyze_uba_batch_csv(
    file: UploadFile = File(...),
    current_user: Dict[str, Any] = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
) -> Dict[str, Any]:
    if not (file.filename or "").lower().endswith(".csv"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Only .csv files are accepted.")

    raw = await file.read(get_settings().MAX_UPLOAD_SIZE_BYTES + 1)
    if not raw or len(raw) > get_settings().MAX_UPLOAD_SIZE_BYTES:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="CSV file is empty or exceeds max size.")

    reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))
    headers = {h.strip() for h in (reader.fieldnames or [])}
    missing = {"account_id", "timestamp"} - headers
    if missing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"CSV is missing required columns: {sorted(missing)}",
        )

    grouped: Dict[str, List[UserBehaviorEvent]] = {}
    errors: List[str] = []
    for idx, row in enumerate(reader, start=1):
        try:
            acct = str(row["account_id"]).strip()
            success_raw = str(row.get("success", "true")).strip().lower()
            event = UserBehaviorEvent(
                account_id=acct,
                event_type=str(row.get("event_type") or "login").strip(),
                timestamp=str(row["timestamp"]).strip(),
                source_ip=(row.get("source_ip") or None),
                location=(row.get("location") or None),
                device_id=(row.get("device_id") or None),
                hostname=(row.get("hostname") or None),
                success=success_raw not in ("false", "0", "no", "failed"),
                privilege_level=str(row.get("privilege_level") or "standard").strip(),
                resource_accessed=(row.get("resource_accessed") or None),
                bytes_transferred=int(float(row.get("bytes_transferred") or 0)),
                failed_attempts_last_hour=int(float(row.get("failed_attempts_last_hour") or 0)),
            )
            grouped.setdefault(acct, []).append(event)
        except Exception as exc:
            errors.append(f"Row {idx}: {exc}")

    results = []
    suspicious_accounts = 0
    for acct, events in list(grouped.items())[:100]:
        sub_id = f"SUB-{uuid.uuid4().hex[:12].upper()}"
        finding = await run_in_threadpool(
            user_behavior_agent.analyze,
            UserBehaviorAnalysisInput(account_id=acct, events=events[:500]),
            submission_id=sub_id,
        )
        await persist_single_agent_result(
            db,
            current_user=current_user,
            category=InputCategory.USER_BEHAVIOR.value,
            input_summary=f"CSV auth batch for '{acct}' ({len(events)} events)",
            raw_metadata={"batch_file": file.filename, "account_id": acct},
            finding=finding,
        )
        if finding.is_suspicious:
            suspicious_accounts += 1
        results.append(
            {
                "account_id": acct,
                "event_count": len(events),
                "submission_id": sub_id,
                "verdict": finding.verdict,
                "confidence": finding.confidence,
                "indicator_count": len(finding.indicators),
            }
        )

    return {
        "filename": file.filename,
        "accounts_analyzed": len(results),
        "suspicious_accounts": suspicious_accounts,
        "error_count": len(errors),
        "errors": errors[:15],
        "results": results,
    }
