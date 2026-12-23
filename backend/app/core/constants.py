from enum import Enum


class UserRole(str, Enum):
    USER = "user"
    ADMIN = "admin"


class ThreatSeverity(str, Enum):
    INFORMATIONAL = "Informational"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


class InputCategory(str, Enum):
    NETWORK = "network"
    URL = "url"
    EMAIL = "email"
    MALWARE_FILE = "malware_file"
    USER_BEHAVIOR = "user_behavior"
    COMBINED = "combined"


class AgentName(str, Enum):
    NETWORK = "network_agent"
    PHISHING = "phishing_agent"
    MALWARE = "malware_agent"
    USER_BEHAVIOR = "user_behavior_agent"
    CORRELATION = "correlation_engine"
    LLM_ANALYST = "llm_analyst"


class SubmissionStatus(str, Enum):
    RECEIVED = "received"
    PROCESSING = "processing"
    ANALYZED = "analyzed"
    BENIGN = "benign"
    ESCALATED = "escalated"
    FAILED = "failed"


class IncidentStatus(str, Enum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    DISMISSED = "dismissed"


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXECUTED_SIMULATED = "executed_simulated"


class AgentExecutionStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    SKIPPED = "skipped"
    FAILED = "failed"


# Canonical MongoDB collection names (12 collections from PHASE1_SPEC.md)
class Collections:
    USERS = "users"
    SECURITY_SUBMISSIONS = "security_submissions"
    NETWORK_RESULTS = "network_analysis_results"
    PHISHING_RESULTS = "phishing_analysis_results"
    MALWARE_RESULTS = "malware_analysis_results"
    USER_ACTIVITY_RESULTS = "user_activity_analysis_results"
    ALERTS = "alerts"
    CONSOLIDATED_INCIDENTS = "consolidated_incidents"
    AGENT_EXECUTION_LOGS = "agent_execution_logs"
    SECURITY_REPORTS = "security_reports"
    ADMINISTRATOR_APPROVALS = "administrator_approvals"
    AUDIT_LOGS = "audit_logs"


# Safe extension allow-list for static malware analysis (files are NEVER executed)
ALLOWED_UPLOAD_EXTENSIONS = {
    ".txt", ".log", ".csv", ".json", ".xml", ".html", ".htm",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".zip", ".js", ".ps1", ".py", ".sh", ".bat", ".vbs",
    ".exe", ".dll", ".bin", ".eml",
}
