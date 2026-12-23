"""Agent 2: Phishing and Suspicious URL/Email Detection Agent.

Strictly passive analysis: NEVER fetches URLs, performs DNS/HTTP requests,
or opens attachments. Combines lexical URL/NLP email rules with optional
trained Scikit-learn models.
"""

from __future__ import annotations

import ipaddress
import re
import time
import uuid
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import numpy as np

from app.agents.base import (
    compute_evidence_strength,
    compute_rule_confidence,
    compute_shannon_entropy,
    dedupe_keep_order,
    load_model_artifact,
)
from app.core.constants import AgentName, InputCategory
from app.schemas.agents import (
    AgentFinding,
    CorrelationEntities,
    EmailAnalysisInput,
    EvidenceIndicator,
    MLPredictionInfo,
    UrlAnalysisInput,
)

SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "gq", "tk", "ml", "cf", "ga",
    "click", "work", "support", "buzz", "rest", "icu", "monster",
}
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rb.gy",
}
PHISHING_URL_KEYWORDS = {
    "login", "signin", "verify", "verification", "account", "secure", "update",
    "confirm", "banking", "wallet", "password", "credential", "webscr", "sso",
    "unlock", "suspend", "invoice", "auth",
}
URGENCY_EMAIL_PATTERNS = [
    r"urgent(?:ly)?",
    r"immediately",
    r"account\s+(?:has\s+been\s+)?(?:suspended|locked|compromised|limited)",
    r"verify\s+your\s+(?:account|identity|password|credentials)",
    r"click\s+(?:the\s+)?link\s+below",
    r"within\s+\d+\s*(?:hours?|minutes?|hrs?)",
    r"wire\s+transfer|gift\s+card|invoice\s+overdue",
    r"reset\s+your\s+password",
]
RISKY_ATTACHMENT_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".iso",
    ".docm", ".xlsm", ".pptm", ".zip", ".rar", ".lnk",
}
EMAIL_URL_REGEX = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)

URL_FEATURE_ORDER = [
    "url_length",
    "host_length",
    "dot_count",
    "hyphen_count",
    "digit_count",
    "has_ip_host",
    "has_at_symbol",
    "uses_https",
    "subdomain_depth",
    "suspicious_keyword_count",
    "has_suspicious_tld",
    "is_shortener",
    "host_entropy",
]


def _host_is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def extract_url_features(raw_url: str) -> Dict[str, Any]:
    candidate = raw_url if "://" in raw_url else f"http://{raw_url}"
    parsed = urlparse(candidate)
    host = (parsed.hostname or "").lower()
    path_and_query = f"{parsed.path}?{parsed.query}".lower()
    full_lower = raw_url.lower()

    parts = [p for p in host.split(".") if p]
    tld = parts[-1] if parts else ""
    subdomain_depth = max(len(parts) - 2, 0)
    keyword_hits = [kw for kw in PHISHING_URL_KEYWORDS if kw in full_lower]

    return {
        "normalized_scheme": parsed.scheme.lower(),
        "hostname": host,
        "tld": tld,
        "url_length": len(raw_url),
        "host_length": len(host),
        "dot_count": raw_url.count("."),
        "hyphen_count": host.count("-"),
        "digit_count": sum(ch.isdigit() for ch in host),
        "has_ip_host": int(_host_is_ip(host)),
        "has_at_symbol": int("@" in raw_url),
        "uses_https": int(parsed.scheme.lower() == "https"),
        "subdomain_depth": subdomain_depth,
        "has_punycode": int("xn--" in host),
        "suspicious_keyword_count": len(keyword_hits),
        "suspicious_keywords": keyword_hits,
        "has_suspicious_tld": int(tld in SUSPICIOUS_TLDS),
        "is_shortener": int(host in URL_SHORTENERS),
        "host_entropy": compute_shannon_entropy(host.encode("utf-8")),
        "has_double_slash_path": int("//" in parsed.path),
        "path_query_length": len(path_and_query) - 1,
    }


def _evaluate_url_rules(raw_url: str, feat: Dict[str, Any]) -> List[EvidenceIndicator]:
    inds: List[EvidenceIndicator] = []
    if feat["has_ip_host"]:
        inds.append(
            EvidenceIndicator(
                code="PHISH_IP_IN_URL",
                description="URL uses a raw IP address instead of a registered domain name.",
                severity_hint="High",
                weight=0.5,
                value=feat["hostname"],
            )
        )
    if feat["has_at_symbol"]:
        inds.append(
            EvidenceIndicator(
                code="PHISH_AT_SYMBOL_TRICK",
                description="URL contains '@', which can obscure the actual destination host.",
                severity_hint="High",
                weight=0.55,
                value=raw_url[:120],
            )
        )
    if feat["has_punycode"]:
        inds.append(
            EvidenceIndicator(
                code="PHISH_PUNYCODE_HOST",
                description="Hostname contains punycode ('xn--'), a common lookalike/homograph indicator.",
                severity_hint="High",
                weight=0.45,
                value=feat["hostname"],
            )
        )
    if feat["has_suspicious_tld"]:
        inds.append(
            EvidenceIndicator(
                code="PHISH_SUSPICIOUS_TLD",
                description=f"Domain uses high-abuse TLD '.{feat['tld']}'.",
                severity_hint="Medium",
                weight=0.3,
                value=feat["tld"],
            )
        )
    if feat["is_shortener"]:
        inds.append(
            EvidenceIndicator(
                code="PHISH_URL_SHORTENER",
                description=f"URL uses shortening service '{feat['hostname']}' concealing its target.",
                severity_hint="Low",
                weight=0.2,
                value=feat["hostname"],
            )
        )
    if feat["subdomain_depth"] >= 3:
        inds.append(
            EvidenceIndicator(
                code="PHISH_DEEP_SUBDOMAINS",
                description=f"Hostname contains {feat['subdomain_depth']} subdomain levels.",
                severity_hint="Medium",
                weight=0.3,
                value=feat["subdomain_depth"],
            )
        )
    if feat["hyphen_count"] >= 3:
        inds.append(
            EvidenceIndicator(
                code="PHISH_EXCESSIVE_HYPHENS",
                description=f"Hostname contains {feat['hyphen_count']} hyphens (possible brand impersonation).",
                severity_hint="Medium",
                weight=0.25,
                value=feat["hyphen_count"],
            )
        )
    if feat["url_length"] >= 90:
        inds.append(
            EvidenceIndicator(
                code="PHISH_LONG_URL",
                description=f"URL length ({feat['url_length']} chars) exceeds typical safe threshold.",
                severity_hint="Low",
                weight=0.15,
                value=feat["url_length"],
            )
        )
    if feat["suspicious_keyword_count"] >= 2:
        inds.append(
            EvidenceIndicator(
                code="PHISH_CREDENTIAL_KEYWORDS",
                description=(
                    f"URL contains multiple credential/phishing keywords: "
                    f"{', '.join(feat['suspicious_keywords'][:6])}."
                ),
                severity_hint="Medium",
                weight=0.35,
                value=feat["suspicious_keywords"],
            )
        )
    if feat["uses_https"] == 0 and feat["suspicious_keyword_count"] >= 1:
        inds.append(
            EvidenceIndicator(
                code="PHISH_INSECURE_HTTP_LOGIN",
                description="Sensitive keyword present over unencrypted HTTP scheme.",
                severity_hint="High",
                weight=0.4,
                value=feat["normalized_scheme"],
            )
        )
    if feat["host_entropy"] >= 3.8:
        inds.append(
            EvidenceIndicator(
                code="PHISH_HIGH_HOST_ENTROPY",
                description=f"Hostname shows elevated randomness (entropy={feat['host_entropy']}).",
                severity_hint="Low",
                weight=0.2,
                value=feat["host_entropy"],
            )
        )
    return inds


def _extract_email_domain(address: Optional[str]) -> str:
    if not address or "@" not in address:
        return ""
    return address.rsplit("@", 1)[-1].strip().strip(">").lower()


class PhishingDetectionAgent:
    """Specialized agent for passive URL and email phishing detection."""

    def __init__(self) -> None:
        self._url_model, self._url_meta = load_model_artifact(
            "phishing_url_model.joblib", expected_features=URL_FEATURE_ORDER
        )
        self._email_model, self._email_meta = load_model_artifact("phishing_email_pipeline.joblib")

    def _run_url_ml(self, feat: Dict[str, Any]) -> Optional[MLPredictionInfo]:
        if self._url_model is None:
            return None
        try:
            vec = np.array(
                [[float(feat.get(col, 0.0)) for col in URL_FEATURE_ORDER]],
                dtype=float,
            )
            pred = self._url_model.predict(vec)[0]
            prob = None
            if hasattr(self._url_model, "predict_proba"):
                proba = self._url_model.predict_proba(vec)[0]
                prob = round(float(proba[1]) if len(proba) > 1 else float(proba[0]), 4)
            return MLPredictionInfo(
                model_name="phishing_url_model.joblib",
                model_type=type(self._url_model).__name__,
                predicted_label="phishing" if int(pred) == 1 else "benign",
                malicious_probability=prob,
                metadata=self._url_meta or {},
            )
        except Exception:
            return None

    def _run_email_ml(self, combined_text: str) -> Optional[MLPredictionInfo]:
        if self._email_model is None:
            return None
        try:
            pred = self._email_model.predict([combined_text])[0]
            prob = None
            if hasattr(self._email_model, "predict_proba"):
                proba = self._email_model.predict_proba([combined_text])[0]
                prob = round(float(proba[1]) if len(proba) > 1 else float(proba[0]), 4)
            return MLPredictionInfo(
                model_name="phishing_email_pipeline.joblib",
                model_type=type(self._email_model).__name__,
                predicted_label="phishing" if int(pred) == 1 else "benign",
                malicious_probability=prob,
                metadata=self._email_meta or {},
            )
        except Exception:
            return None

    def analyze_url(self, payload: UrlAnalysisInput, submission_id: str) -> AgentFinding:
        start = time.perf_counter()
        feat = extract_url_features(payload.url)
        indicators = _evaluate_url_rules(payload.url, feat)
        ml_pred = self._run_url_ml(feat)

        if ml_pred and ml_pred.predicted_label == "phishing":
            indicators.append(
                EvidenceIndicator(
                    code="PHISH_ML_URL_FLAG",
                    description=(
                        f"Trained {ml_pred.model_type} flagged URL as phishing "
                        f"(probability={ml_pred.malicious_probability})."
                    ),
                    severity_hint="High",
                    source="ml",
                    weight=min(ml_pred.malicious_probability or 0.5, 0.7),
                    value=ml_pred.malicious_probability,
                )
            )

        rule_conf = compute_rule_confidence(indicators)
        confidence = (
            round(max(rule_conf, ml_pred.malicious_probability), 4)
            if (ml_pred and ml_pred.malicious_probability is not None)
            else rule_conf
        )
        mode = "hybrid_ml_and_rules" if ml_pred else "rule_based_baseline"
        strength = compute_evidence_strength(
            indicators, ml_pred.malicious_probability if ml_pred else None
        )
        is_suspicious = len(indicators) > 0 or (
            ml_pred is not None and ml_pred.predicted_label == "phishing"
        )
        verdict = (
            "high_risk_indicator"
            if strength == "strong"
            else ("suspicious" if is_suspicious else "benign")
        )

        actions: List[str] = []
        if is_suspicious:
            actions = [
                "Do not visit or enter credentials into the submitted URL.",
                f"Consider adding domain '{feat['hostname']}' to URL blocklist pending admin approval.",
                "Inspect proxy/DNS logs for any internal hosts that may have resolved this domain.",
            ]

        limitations = [
            "Analysis is strictly passive (lexical and rule-based); URL was NOT fetched or rendered."
        ]
        if self._url_model is None:
            limitations.append(
                "No trained URL model found in trained_models/phishing_url_model.joblib; "
                "using deterministic rule-based baseline."
            )

        entities = CorrelationEntities(
            urls=dedupe_keep_order([payload.url]),
            domains=dedupe_keep_order([feat["hostname"]] if feat["hostname"] else []),
            emails=dedupe_keep_order([payload.sender_email] if payload.sender_email else []),
            account_ids=dedupe_keep_order([payload.account_id] if payload.account_id else []),
            timestamps=dedupe_keep_order([payload.timestamp] if payload.timestamp else []),
        )

        summary = (
            f"Identified {len(indicators)} phishing indicator(s) in URL host '{feat['hostname']}'."
            if is_suspicious
            else f"No phishing indicators detected in URL host '{feat['hostname']}'."
        )

        return AgentFinding(
            result_id=f"PHI-{uuid.uuid4().hex[:10].upper()}",
            submission_id=submission_id,
            agent_name=AgentName.PHISHING.value,
            category=InputCategory.URL.value,
            is_suspicious=is_suspicious,
            verdict=verdict,
            confidence=confidence,
            evidence_strength=strength,
            detection_mode=mode,
            indicators=indicators,
            extracted_features=feat,
            ml_prediction=ml_pred,
            entities=entities,
            summary=summary,
            recommended_actions=actions,
            limitations=limitations,
            duration_ms=round((time.perf_counter() - start) * 1000, 2),
        )

    def analyze_email(self, payload: EmailAnalysisInput, submission_id: str) -> AgentFinding:
        start = time.perf_counter()
        combined_text = f"{payload.subject}\n{payload.body}"
        lower_text = combined_text.lower()
        indicators: List[EvidenceIndicator] = []

        # 1. Sender vs Reply-To domain mismatch
        sender_domain = _extract_email_domain(payload.sender)
        reply_domain = _extract_email_domain(payload.reply_to)
        if sender_domain and reply_domain and sender_domain != reply_domain:
            indicators.append(
                EvidenceIndicator(
                    code="EMAIL_REPLY_TO_MISMATCH",
                    description=(
                        f"Sender domain '{sender_domain}' does not match Reply-To domain "
                        f"'{reply_domain}'."
                    ),
                    severity_hint="High",
                    weight=0.45,
                    value={"sender_domain": sender_domain, "reply_domain": reply_domain},
                )
            )

        # 2. Urgency / social-engineering language
        matched_patterns = [
            pat for pat in URGENCY_EMAIL_PATTERNS if re.search(pat, lower_text)
        ]
        if matched_patterns:
            indicators.append(
                EvidenceIndicator(
                    code="EMAIL_URGENCY_LURE",
                    description=(
                        f"Email text matched {len(matched_patterns)} urgency/credential-lure pattern(s)."
                    ),
                    severity_hint="Medium" if len(matched_patterns) == 1 else "High",
                    weight=min(0.2 * len(matched_patterns), 0.55),
                    value=len(matched_patterns),
                )
            )

        # 3. Extract & passively inspect all embedded URLs
        extracted_urls = dedupe_keep_order(
            list(payload.urls) + EMAIL_URL_REGEX.findall(combined_text)
        )
        extracted_domains: List[str] = [sender_domain] if sender_domain else []
        for url in extracted_urls[:10]:
            u_feat = extract_url_features(url)
            if u_feat["hostname"]:
                extracted_domains.append(u_feat["hostname"])
            u_inds = _evaluate_url_rules(url, u_feat)
            if u_inds:
                indicators.append(
                    EvidenceIndicator(
                        code="EMAIL_SUSPICIOUS_EMBEDDED_URL",
                        description=(
                            f"Embedded URL host '{u_feat['hostname']}' triggered "
                            f"{len(u_inds)} phishing indicator(s)."
                        ),
                        severity_hint="High",
                        weight=min(0.3 + 0.1 * len(u_inds), 0.6),
                        value={"url": url[:200], "rules": [i.code for i in u_inds]},
                    )
                )

        # 4. Risky attachment extensions
        risky_files = []
        for fname in payload.attachments:
            lower_f = fname.lower().strip()
            if any(lower_f.endswith(ext) for ext in RISKY_ATTACHMENT_EXTENSIONS):
                risky_files.append(fname)
        if risky_files:
            indicators.append(
                EvidenceIndicator(
                    code="EMAIL_RISKY_ATTACHMENT",
                    description=f"Email references risky attachment type(s): {', '.join(risky_files)}.",
                    severity_hint="High",
                    weight=0.5,
                    value=risky_files,
                )
            )

        # 5. Optional SPF/DKIM failure headers
        auth_results = (payload.headers.get("Authentication-Results") or "").lower()
        if "spf=fail" in auth_results or "dkim=fail" in auth_results:
            indicators.append(
                EvidenceIndicator(
                    code="EMAIL_AUTH_HEADER_FAIL",
                    description="Email Authentication-Results header reports SPF or DKIM failure.",
                    severity_hint="High",
                    weight=0.5,
                    value=auth_results[:200],
                )
            )

        ml_pred = self._run_email_ml(combined_text)
        if ml_pred and ml_pred.predicted_label == "phishing":
            indicators.append(
                EvidenceIndicator(
                    code="EMAIL_ML_PHISHING_FLAG",
                    description=(
                        f"Trained {ml_pred.model_type} flagged email text as phishing "
                        f"(probability={ml_pred.malicious_probability})."
                    ),
                    severity_hint="High",
                    source="ml",
                    weight=min(ml_pred.malicious_probability or 0.5, 0.7),
                    value=ml_pred.malicious_probability,
                )
            )

        rule_conf = compute_rule_confidence(indicators)
        confidence = (
            round(max(rule_conf, ml_pred.malicious_probability), 4)
            if (ml_pred and ml_pred.malicious_probability is not None)
            else rule_conf
        )
        mode = "hybrid_ml_and_rules" if ml_pred else "rule_based_baseline"
        strength = compute_evidence_strength(
            indicators, ml_pred.malicious_probability if ml_pred else None
        )
        is_suspicious = len(indicators) > 0 or (
            ml_pred is not None and ml_pred.predicted_label == "phishing"
        )
        verdict = (
            "high_risk_indicator"
            if strength == "strong"
            else ("suspicious" if is_suspicious else "benign")
        )

        actions: List[str] = []
        if is_suspicious:
            actions = [
                "Advise the recipient not to click embedded links or open attachments.",
                "Quarantine the email and check mail gateway logs for other recipients of this sender/subject.",
                "If credentials may have been entered, initiate account password reset (requires admin approval).",
            ]

        limitations = [
            "Embedded URLs were analyzed passively without visiting external websites."
        ]
        if self._email_model is None:
            limitations.append(
                "No trained email NLP model found in trained_models/phishing_email_pipeline.joblib; "
                "using deterministic rule-based baseline."
            )

        entities = CorrelationEntities(
            urls=extracted_urls[:20],
            domains=dedupe_keep_order(extracted_domains),
            emails=dedupe_keep_order(
                [e for e in (payload.sender, payload.recipient, payload.reply_to) if e]
            ),
            account_ids=dedupe_keep_order([payload.account_id] if payload.account_id else []),
            timestamps=dedupe_keep_order([payload.timestamp] if payload.timestamp else []),
        )

        features = {
            "sender_domain": sender_domain,
            "reply_to_domain": reply_domain,
            "subject_length": len(payload.subject),
            "body_length": len(payload.body),
            "extracted_url_count": len(extracted_urls),
            "attachment_count": len(payload.attachments),
            "urgency_pattern_hits": len(matched_patterns),
        }

        summary = (
            f"Detected {len(indicators)} phishing indicator(s) in email from '{payload.sender}'."
            if is_suspicious
            else f"No phishing indicators detected in email from '{payload.sender}'."
        )

        return AgentFinding(
            result_id=f"PHM-{uuid.uuid4().hex[:10].upper()}",
            submission_id=submission_id,
            agent_name=AgentName.PHISHING.value,
            category=InputCategory.EMAIL.value,
            is_suspicious=is_suspicious,
            verdict=verdict,
            confidence=confidence,
            evidence_strength=strength,
            detection_mode=mode,
            indicators=indicators,
            extracted_features=features,
            ml_prediction=ml_pred,
            entities=entities,
            summary=summary,
            recommended_actions=actions,
            limitations=limitations,
            duration_ms=round((time.perf_counter() - start) * 1000, 2),
        )
