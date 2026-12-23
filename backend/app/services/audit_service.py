import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from motor.motor_asyncio import AsyncIOMotorDatabase

from app.core.constants import Collections


async def record_audit_event(
    db: AsyncIOMotorDatabase,
    *,
    actor_id: str,
    actor_role: str,
    action: str,
    resource_type: str,
    resource_id: str,
    details: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Persist an immutable audit trail entry to the `audit_logs` collection."""
    doc = {
        "audit_id": f"AUD-{uuid.uuid4().hex[:12].upper()}",
        "actor_id": actor_id,
        "actor_role": actor_role,
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "details": details or {},
        "timestamp": datetime.now(timezone.utc),
    }
    await db[Collections.AUDIT_LOGS].insert_one(doc)
    return doc
