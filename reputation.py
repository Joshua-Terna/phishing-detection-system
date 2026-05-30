import base64
import datetime
from functools import lru_cache
import socket
import ssl

import requests

from config import (
    GOOGLE_SAFE_BROWSING_API_KEY,
    SAFE_BROWSING_KEY_LOADED,
    VIRUSTOTAL_API_KEY,
    VIRUSTOTAL_KEY_LOADED,
)

try:
    import whois

    WHOIS_AVAILABLE = True
except ImportError:
    whois = None
    WHOIS_AVAILABLE = False


@lru_cache(maxsize=1)
def get_requests_session():
    return requests.Session()


@lru_cache(maxsize=512)
def get_domain_age_days(domain: str):
    if not WHOIS_AVAILABLE or not domain:
        return None
    try:
        w = whois.whois(domain)
        created = w.creation_date
        if isinstance(created, list):
            created = created[0]
        if created is None:
            return None
        delta = datetime.datetime.utcnow() - created.replace(tzinfo=None)
        return delta.days
    except Exception:
        return None


@lru_cache(maxsize=512)
def get_ssl_info(host: str, port: int = 443):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=4) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        return {
            "valid": True,
            "not_before": cert.get("notBefore"),
            "not_after": cert.get("notAfter"),
        }
    except Exception:
        return {"valid": False, "not_before": None, "not_after": None}


@lru_cache(maxsize=1024)
def check_google_safe_browsing(url: str):
    if not SAFE_BROWSING_KEY_LOADED:
        return None
    session = get_requests_session()
    endpoint = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
    body = {
        "client": {"clientId": "phishguard-ai", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        response = session.post(
            endpoint,
            params={"key": GOOGLE_SAFE_BROWSING_API_KEY},
            json=body,
            timeout=5,
        )
        response.raise_for_status()
        data = response.json()
        return bool(data.get("matches"))
    except Exception:
        return None


def _virustotal_url_id(url: str) -> str:
    encoded = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    return encoded


def _parse_virustotal_stats(data: dict):
    attributes = data.get("data", {}).get("attributes", {})
    stats = attributes.get("last_analysis_stats") or attributes.get("stats") or {}
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    harmless = int(stats.get("harmless", 0) or 0)
    return {
        "flagged": malicious > 0 or suspicious > 0,
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "status": "complete" if stats else "queued",
    }


@lru_cache(maxsize=1024)
def check_virustotal(url: str):
    if not VIRUSTOTAL_KEY_LOADED:
        return None
    session = get_requests_session()
    headers = {"x-apikey": VIRUSTOTAL_API_KEY}
    try:
        lookup = session.get(
            f"https://www.virustotal.com/api/v3/urls/{_virustotal_url_id(url)}",
            headers=headers,
            timeout=8,
        )
        if lookup.status_code == 200:
            return _parse_virustotal_stats(lookup.json())

        submit = session.post(
            "https://www.virustotal.com/api/v3/urls",
            data={"url": url},
            headers=headers,
            timeout=8,
        )
        if submit.status_code not in (200, 201):
            return None

        submit_data = submit.json().get("data", {})
        analysis_url = submit_data.get("links", {}).get("self")
        analysis_id = submit_data.get("id")
        if not analysis_url and analysis_id:
            analysis_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
        if not analysis_url:
            return {
                "flagged": False,
                "malicious": 0,
                "suspicious": 0,
                "harmless": 0,
                "status": "submitted",
            }

        analysis = session.get(analysis_url, headers=headers, timeout=8)
        if analysis.status_code != 200:
            return {
                "flagged": False,
                "malicious": 0,
                "suspicious": 0,
                "harmless": 0,
                "status": "submitted",
            }

        return _parse_virustotal_stats(analysis.json())
    except Exception:
        return None
