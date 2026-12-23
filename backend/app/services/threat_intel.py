"""Pluggable Passive Threat-Intelligence Enrichment Service.

Strictly opt-in and defensive:
- VirusTotal API v3 (file SHA-256 hash & URL ID lookup — passive GET only, NO uploads/visits)
- AbuseIPDB API v2 (IPv4/IPv6 reputation check)

When API keys are NOT configured in `.env`, returns explicit `status="not_configured"`
and never fabricates threat-intelligence scores or verdicts.
"""

from __future__ import annotations

import base64
import ipaddress
import logging
from typing import Any, Dict, List, Optional

import httpx

from app.core.config import get_settings

logger = logging.getLogger(__name__)


def _is_public_routable_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr.is_global
    except ValueError:
        return False


class ThreatIntelService:
    """Queries optional authorized passive threat-intel feeds safely."""

    def get_status(self) -> Dict[str, Any]:
        settings = get_settings()
        return {
            "virustotal": {
                "configured": bool(getattr(settings, "VIRUSTOTAL_API_KEY", "").strip()),
                "capabilities": ["sha256_lookup", "url_report_passive"],
            },
            "abuseipdb": {
                "configured": bool(getattr(settings, "ABUSEIPDB_API_KEY", "").strip()),
                "capabilities": ["ip_reputation_lookup"],
            },
        }

    async def enrich_ip(self, ip_str: str) -> Dict[str, Any]:
        settings = get_settings()
        api_key = getattr(settings, "ABUSEIPDB_API_KEY", "").strip()
        if not api_key:
            return {"provider": "abuseipdb", "indicator": ip_str, "status": "not_configured"}
        if not _is_public_routable_ip(ip_str):
            return {
                "provider": "abuseipdb",
                "indicator": ip_str,
                "status": "skipped_non_public_ip",
            }
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                resp = await client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    params={"ipAddress": ip_str, "maxAgeInDays": 90},
                    headers={"Key": api_key, "Accept": "application/json"},
                )
            if resp.status_code != 200:
                return {
                    "provider": "abuseipdb",
                    "indicator": ip_str,
                    "status": "error",
                    "http_status": resp.status_code,
                }
            data = resp.json().get("data") or {}
            return {
                "provider": "abuseipdb",
                "indicator": ip_str,
                "status": "ok",
                "abuse_confidence_score": data.get("abuseConfidenceScore"),
                "total_reports": data.get("totalReports"),
                "country_code": data.get("countryCode"),
                "isp": data.get("isp"),
                "is_whitelisted": data.get("isWhitelisted"),
            }
        except Exception as exc:
            logger.warning("AbuseIPDB lookup failed for %s: %s", ip_str, exc)
            return {
                "provider": "abuseipdb",
                "indicator": ip_str,
                "status": "error",
                "error": type(exc).__name__,
            }

    async def enrich_sha256(self, sha256: str) -> Dict[str, Any]:
        settings = get_settings()
        api_key = getattr(settings, "VIRUSTOTAL_API_KEY", "").strip()
        if not api_key:
            return {"provider": "virustotal", "indicator": sha256, "status": "not_configured"}
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                resp = await client.get(
                    f"https://www.virustotal.com/api/v3/files/{sha256}",
                    headers={"x-apikey": api_key},
                )
            if resp.status_code == 404:
                return {"provider": "virustotal", "indicator": sha256, "status": "not_found"}
            if resp.status_code != 200:
                return {
                    "provider": "virustotal",
                    "indicator": sha256,
                    "status": "error",
                    "http_status": resp.status_code,
                }
            attrs = (resp.json().get("data") or {}).get("attributes") or {}
            stats = attrs.get("last_analysis_stats") or {}
            return {
                "provider": "virustotal",
                "indicator": sha256,
                "status": "ok",
                "malicious_detections": stats.get("malicious", 0),
                "suspicious_detections": stats.get("suspicious", 0),
                "harmless_detections": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
                "meaningful_name": attrs.get("meaningful_name"),
            }
        except Exception as exc:
            logger.warning("VirusTotal hash lookup failed for %s: %s", sha256, exc)
            return {
                "provider": "virustotal",
                "indicator": sha256,
                "status": "error",
                "error": type(exc).__name__,
            }

    async def enrich_url_passive(self, url: str) -> Dict[str, Any]:
        settings = get_settings()
        api_key = getattr(settings, "VIRUSTOTAL_API_KEY", "").strip()
        if not api_key:
            return {"provider": "virustotal", "indicator": url, "status": "not_configured"}
        # VirusTotal v3 passive lookup uses unpadded base64url of the URL string (no fetch!)
        url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                resp = await client.get(
                    f"https://www.virustotal.com/api/v3/urls/{url_id}",
                    headers={"x-apikey": api_key},
                )
            if resp.status_code == 404:
                return {"provider": "virustotal", "indicator": url, "status": "not_found"}
            if resp.status_code != 200:
                return {
                    "provider": "virustotal",
                    "indicator": url,
                    "status": "error",
                    "http_status": resp.status_code,
                }
            stats = ((resp.json().get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {}
            return {
                "provider": "virustotal",
                "indicator": url,
                "status": "ok",
                "malicious_detections": stats.get("malicious", 0),
                "suspicious_detections": stats.get("suspicious", 0),
                "harmless_detections": stats.get("harmless", 0),
            }
        except Exception as exc:
            logger.warning("VirusTotal URL lookup failed: %s", exc)
            return {
                "provider": "virustotal",
                "indicator": url,
                "status": "error",
                "error": type(exc).__name__,
            }

    async def enrich_observables(
        self,
        *,
        ips: Optional[List[str]] = None,
        sha256_hashes: Optional[List[str]] = None,
        urls: Optional[List[str]] = None,
        max_per_type: int = 3,
    ) -> Dict[str, Any]:
        results: Dict[str, Any] = {"ips": [], "hashes": [], "urls": []}
        for ip_addr in (ips or [])[:max_per_type]:
            results["ips"].append(await self.enrich_ip(ip_addr))
        for h in (sha256_hashes or [])[:max_per_type]:
            if len(h) == 64:
                results["hashes"].append(await self.enrich_sha256(h))
        for u in (urls or [])[:max_per_type]:
            results["urls"].append(await self.enrich_url_passive(u))
        return results
