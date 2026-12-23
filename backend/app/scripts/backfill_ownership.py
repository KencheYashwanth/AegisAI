"""Backfill `owner_id` and `owner_email` on legacy analysis artefacts missing them.

Usage (from AegisAI/backend with .venv active):
    python -m app.scripts.backfill_ownership [--dry-run]

Resolution order per document:
  1. Document's own `generated_by` (reports)
  2. Referenced submission (`submission_id` -> `security_submissions.submitted_by`)
  3. Incident's first `submission_ids` entry (`consolidated_incidents`)
  4. First administrator user in `users`
"""

from __future__ import annotations

import argparse
import asyncio
from typing import Any, Dict, Optional, Tuple

from motor.motor_asyncio import AsyncIOMotorDatabase

from app.core.constants import Collections, UserRole
from app.database.mongodb import mongo_manager

TARGET_COLLECTIONS = [
    Collections.NETWORK_RESULTS,
    Collections.PHISHING_RESULTS,
    Collections.MALWARE_RESULTS,
    Collections.USER_ACTIVITY_RESULTS,
    Collections.AGENT_EXECUTION_LOGS,
    Collections.ALERTS,
    Collections.CONSOLIDATED_INCIDENTS,
    Collections.ADMINISTRATOR_APPROVALS,
    Collections.SECURITY_REPORTS,
]


async def _resolve_owner(
    db: AsyncIOMotorDatabase,
    doc: Dict[str, Any],
    users_by_id: Dict[str, str],
    submissions_by_id: Dict[str, Tuple[str, str]],
    incidents_first_sub: Dict[str, str],
    fallback_admin: Optional[Tuple[str, str]],
) -> Optional[Tuple[str, str]]:
    # 1. Reports carry `generated_by`
    gen_by = doc.get("generated_by")
    if gen_by and gen_by in users_by_id:
        return gen_by, users_by_id[gen_by]

    # 2. Direct `submission_id` reference
    sub_id = doc.get("submission_id")
    if sub_id and sub_id in submissions_by_id:
        return submissions_by_id[sub_id]

    # 3. Incident's first `submission_ids` entry (directly or via `incident_id`)
    sub_ids = doc.get("submission_ids") or []
    if sub_ids and sub_ids[0] in submissions_by_id:
        return submissions_by_id[sub_ids[0]]

    inc_id = doc.get("incident_id")
    if inc_id and inc_id in incidents_first_sub:
        linked_sub = incidents_first_sub[inc_id]
        if linked_sub in submissions_by_id:
            return submissions_by_id[linked_sub]

    # 4. Fallback to first admin account
    return fallback_admin


async def backfill_ownership(db: AsyncIOMotorDatabase, *, dry_run: bool = False) -> Dict[str, int]:
    users_by_id: Dict[str, str] = {}
    fallback_admin: Optional[Tuple[str, str]] = None
    async for user in db[Collections.USERS].find({}, {"user_id": 1, "email": 1, "role": 1}):
        uid = user.get("user_id")
        email = user.get("email", "")
        if uid:
            users_by_id[uid] = email
            if fallback_admin is None and user.get("role") == UserRole.ADMIN.value:
                fallback_admin = (uid, email)

    submissions_by_id: Dict[str, Tuple[str, str]] = {}
    async for sub in db[Collections.SECURITY_SUBMISSIONS].find(
        {}, {"submission_id": 1, "submitted_by": 1, "submitted_by_email": 1}
    ):
        sid = sub.get("submission_id")
        uid = sub.get("submitted_by")
        if sid and uid:
            email = sub.get("submitted_by_email") or users_by_id.get(uid, "")
            submissions_by_id[sid] = (uid, email)

    incidents_first_sub: Dict[str, str] = {}
    async for inc in db[Collections.CONSOLIDATED_INCIDENTS].find(
        {}, {"incident_id": 1, "submission_ids": 1}
    ):
        iid = inc.get("incident_id")
        sids = inc.get("submission_ids") or []
        if iid and sids:
            incidents_first_sub[iid] = sids[0]

    missing_filter = {"$or": [{"owner_id": {"$exists": False}}, {"owner_id": None}]}
    counts: Dict[str, int] = {}

    for col_name in TARGET_COLLECTIONS:
        updated = 0
        async for doc in db[col_name].find(missing_filter):
            resolved = await _resolve_owner(
                db, doc, users_by_id, submissions_by_id, incidents_first_sub, fallback_admin
            )
            if not resolved:
                continue
            uid, email = resolved
            if not dry_run:
                await db[col_name].update_one(
                    {"_id": doc["_id"]},
                    {"$set": {"owner_id": uid, "owner_email": email}},
                )
            updated += 1
        counts[col_name] = updated
    return counts


async def _main(dry_run: bool) -> None:
    await mongo_manager.connect()
    if not mongo_manager.connected or mongo_manager.db is None:
        print(f"ERROR: Could not connect to MongoDB: {mongo_manager.last_error}")
        return

    mode = "DRY RUN" if dry_run else "APPLY"
    print(f"Running ownership backfill ({mode})...")
    counts = await backfill_ownership(mongo_manager.db, dry_run=dry_run)
    for col_name, count in counts.items():
        print(f"  {col_name}: {count} document(s) {'would be updated' if dry_run else 'updated'}")
    print(f"Total: {sum(counts.values())}")
    await mongo_manager.disconnect()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Backfill owner_id/owner_email on legacy AegisAI documents.")
    parser.add_argument("--dry-run", action="store_true", help="Report counts without modifying MongoDB.")
    args = parser.parse_args()
    asyncio.run(_main(dry_run=args.dry_run))
