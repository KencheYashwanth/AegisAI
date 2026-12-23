import logging
from typing import Optional

from motor.motor_asyncio import AsyncIOMotorClient, AsyncIOMotorDatabase
from pymongo import ASCENDING, DESCENDING, IndexModel
from pymongo.errors import PyMongoError

from app.core.config import get_settings
from app.core.constants import Collections

logger = logging.getLogger(__name__)


class MongoDBManager:
    """Manages the Motor async MongoDB client lifecycle and collection indexes."""

    def __init__(self) -> None:
        self.client: Optional[AsyncIOMotorClient] = None
        self.db: Optional[AsyncIOMotorDatabase] = None
        self.connected: bool = False
        self.last_error: Optional[str] = None

    async def connect(self) -> None:
        settings = get_settings()
        try:
            self.client = AsyncIOMotorClient(
                settings.MONGODB_URI,
                serverSelectionTimeoutMS=settings.MONGODB_SERVER_SELECTION_TIMEOUT_MS,
            )
            self.db = self.client[settings.MONGODB_DB_NAME]
            # Verify live connectivity before reporting connected
            await self.client.admin.command("ping")
            await self.ensure_indexes()
            self.connected = True
            self.last_error = None
            logger.info("Connected to MongoDB database '%s'.", settings.MONGODB_DB_NAME)
        except PyMongoError as exc:
            self.connected = False
            self.last_error = str(exc)
            logger.warning(
                "MongoDB is not reachable at startup (%s). "
                "Database-backed routes will return HTTP 503 until MongoDB is available.",
                exc,
            )

    async def disconnect(self) -> None:
        if self.client is not None:
            self.client.close()
            self.client = None
            self.db = None
            self.connected = False
            logger.info("Disconnected from MongoDB.")

    async def ping(self) -> bool:
        if self.client is None:
            return False
        try:
            await self.client.admin.command("ping")
            self.connected = True
            self.last_error = None
            return True
        except PyMongoError as exc:
            self.connected = False
            self.last_error = str(exc)
            return False

    async def ensure_indexes(self) -> None:
        """Create indexes across all 12 AegisAI collections defined in PHASE1_SPEC.md."""
        if self.db is None:
            return

        index_specs = {
            Collections.USERS: [
                IndexModel([("email", ASCENDING)], unique=True, name="idx_users_email_unique"),
                IndexModel([("role", ASCENDING)], name="idx_users_role"),
            ],
            Collections.SECURITY_SUBMISSIONS: [
                IndexModel([("submission_id", ASCENDING)], unique=True, name="idx_sub_id_unique"),
                IndexModel([("submitted_by", ASCENDING)], name="idx_sub_user"),
                IndexModel([("category", ASCENDING)], name="idx_sub_category"),
                IndexModel([("created_at", DESCENDING)], name="idx_sub_created_at"),
            ],
            Collections.NETWORK_RESULTS: [
                IndexModel([("submission_id", ASCENDING)], name="idx_net_sub_id"),
                IndexModel([("created_at", DESCENDING)], name="idx_net_created_at"),
            ],
            Collections.PHISHING_RESULTS: [
                IndexModel([("submission_id", ASCENDING)], name="idx_phish_sub_id"),
                IndexModel([("created_at", DESCENDING)], name="idx_phish_created_at"),
            ],
            Collections.MALWARE_RESULTS: [
                IndexModel([("submission_id", ASCENDING)], name="idx_mal_sub_id"),
                IndexModel([("hashes.sha256", ASCENDING)], name="idx_mal_sha256"),
            ],
            Collections.USER_ACTIVITY_RESULTS: [
                IndexModel([("submission_id", ASCENDING)], name="idx_uba_sub_id"),
                IndexModel([("account_id", ASCENDING)], name="idx_uba_account"),
                IndexModel([("created_at", DESCENDING)], name="idx_uba_created_at"),
            ],
            Collections.ALERTS: [
                IndexModel([("alert_id", ASCENDING)], unique=True, name="idx_alert_id_unique"),
                IndexModel([("owner_id", ASCENDING)], name="idx_alert_owner"),
                IndexModel([("severity", ASCENDING)], name="idx_alert_severity"),
                IndexModel([("status", ASCENDING)], name="idx_alert_status"),
                IndexModel([("created_at", DESCENDING)], name="idx_alert_created_at"),
            ],
            Collections.CONSOLIDATED_INCIDENTS: [
                IndexModel([("incident_id", ASCENDING)], unique=True, name="idx_inc_id_unique"),
                IndexModel([("owner_id", ASCENDING)], name="idx_inc_owner"),
                IndexModel([("severity", ASCENDING)], name="idx_inc_severity"),
                IndexModel([("status", ASCENDING)], name="idx_inc_status"),
                IndexModel([("updated_at", DESCENDING)], name="idx_inc_updated_at"),
            ],
            Collections.AGENT_EXECUTION_LOGS: [
                IndexModel([("submission_id", ASCENDING)], name="idx_exec_sub_id"),
                IndexModel([("owner_id", ASCENDING)], name="idx_exec_owner"),
                IndexModel([("agent_name", ASCENDING)], name="idx_exec_agent"),
                IndexModel([("status", ASCENDING)], name="idx_exec_status"),
            ],
            Collections.SECURITY_REPORTS: [
                IndexModel([("report_id", ASCENDING)], unique=True, name="idx_rep_id_unique"),
                IndexModel([("owner_id", ASCENDING)], name="idx_rep_owner"),
                IndexModel([("incident_id", ASCENDING)], name="idx_rep_inc_id"),
            ],
            Collections.ADMINISTRATOR_APPROVALS: [
                IndexModel([("approval_id", ASCENDING)], unique=True, name="idx_app_id_unique"),
                IndexModel([("owner_id", ASCENDING)], name="idx_app_owner"),
                IndexModel([("incident_id", ASCENDING)], name="idx_app_inc_id"),
                IndexModel([("status", ASCENDING)], name="idx_app_status"),
                IndexModel([("requested_at", DESCENDING)], name="idx_app_requested_at"),
            ],
            Collections.AUDIT_LOGS: [
                IndexModel([("timestamp", DESCENDING)], name="idx_audit_ts"),
                IndexModel([("actor_id", ASCENDING)], name="idx_audit_actor"),
                IndexModel([("resource_id", ASCENDING)], name="idx_audit_resource"),
            ],
        }

        for collection_name, indexes in index_specs.items():
            await self.db[collection_name].create_indexes(indexes)
        logger.info("MongoDB indexes ensured across %d collections.", len(index_specs))


mongo_manager = MongoDBManager()
