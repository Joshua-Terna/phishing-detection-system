from email import policy
from email.parser import Parser
from email.utils import parseaddr


def _domain_from_address(value: str) -> str:
    address = parseaddr(value or "")[1]
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[1].lower()


def extract_email_headers(raw_text: str):
    try:
        message = Parser(policy=policy.default).parsestr(raw_text or "")
    except Exception:
        return {}
    headers = {
        "from": message.get("From", ""),
        "reply_to": message.get("Reply-To", ""),
        "return_path": message.get("Return-Path", ""),
        "subject": message.get("Subject", ""),
        "authentication_results": message.get("Authentication-Results", ""),
        "received_count": len(message.get_all("Received", [])),
    }
    return {key: value for key, value in headers.items() if value not in {"", None, 0}}


def analyze_email_headers(raw_text: str):
    headers = extract_email_headers(raw_text)
    signals = []
    from_domain = _domain_from_address(headers.get("from", ""))
    reply_to_domain = _domain_from_address(headers.get("reply_to", ""))
    return_path_domain = _domain_from_address(headers.get("return_path", ""))

    if reply_to_domain and from_domain and reply_to_domain != from_domain:
        signals.append("Reply-To domain differs from From domain")
    if return_path_domain and from_domain and return_path_domain != from_domain:
        signals.append("Return-Path domain differs from From domain")

    auth = str(headers.get("authentication_results", "")).lower()
    if "spf=fail" in auth:
        signals.append("SPF authentication failed")
    if "dkim=fail" in auth:
        signals.append("DKIM authentication failed")
    if "dmarc=fail" in auth:
        signals.append("DMARC authentication failed")
    if headers.get("received_count", 0) > 8:
        signals.append("Email has an unusually long Received chain")

    return {
        "headers": headers,
        "signals": signals,
        "from_domain": from_domain,
        "reply_to_domain": reply_to_domain,
        "return_path_domain": return_path_domain,
    }
