"""Explicit CLI script to bootstrap an initial AegisAI administrator account.

Usage (Windows PowerShell, from AegisAI/backend with .venv active):
    python -m app.scripts.seed_admin

Reads DEFAULT_ADMIN_EMAIL / DEFAULT_ADMIN_NAME / DEFAULT_ADMIN_PASSWORD from .env,
or prompts securely via getpass if DEFAULT_ADMIN_PASSWORD is empty.
"""

import asyncio
import getpass
import uuid
from datetime import datetime, timezone

from app.core.config import get_settings
from app.core.constants import Collections, UserRole
from app.core.security import hash_password
from app.database.mongodb import mongo_manager
from app.services.audit_service import record_audit_event


async def main() -> None:
    settings = get_settings()
    await mongo_manager.connect()
    if not mongo_manager.connected or mongo_manager.db is None:
        print(f"ERROR: Could not connect to MongoDB: {mongo_manager.last_error}")
        return

    email = settings.DEFAULT_ADMIN_EMAIL.strip().lower()
    full_name = settings.DEFAULT_ADMIN_NAME.strip()
    existing = await mongo_manager.db[Collections.USERS].find_one({"email": email})
    if existing:
        print(f"Admin/user with email '{email}' already exists (role={existing['role']}).")
        await mongo_manager.disconnect()
        return

    password = settings.DEFAULT_ADMIN_PASSWORD
    if not password:
        password = getpass.getpass(f"Enter password for admin '{email}' (min 8 chars): ")
    if len(password) < 8:
        print("ERROR: Password must be at least 8 characters long.")
        await mongo_manager.disconnect()
        return

    user_doc = {
        "user_id": f"USR-{uuid.uuid4().hex[:10].upper()}",
        "full_name": full_name,
        "email": email,
        "password_hash": hash_password(password),
        "role": UserRole.ADMIN.value,
        "is_active": True,
        "created_at": datetime.now(timezone.utc),
    }
    await mongo_manager.db[Collections.USERS].insert_one(user_doc)
    await record_audit_event(
        mongo_manager.db,
        actor_id=user_doc["user_id"],
        actor_role=UserRole.ADMIN.value,
        action="ADMIN_BOOTSTRAPPED",
        resource_type="user",
        resource_id=user_doc["user_id"],
        details={"email": email},
    )
    print(f"Created admin account: {email} (user_id={user_doc['user_id']})")
    await mongo_manager.disconnect()


if __name__ == "__main__":
    asyncio.run(main())
