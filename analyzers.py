import re
from html.parser import HTMLParser
from urllib.parse import urlparse

from feature_extractor import (
    extract_url_features_df,
    extract_url_features_raw,
    sanitize_url,
)
from email_headers import analyze_email_headers
from model_loader import load_email_model, load_url_model
from model_metadata import load_url_model_metadata
from reputation import (
    SAFE_BROWSING_KEY_LOADED,
    VIRUSTOTAL_KEY_LOADED,
    WHOIS_AVAILABLE,
    check_google_safe_browsing,
    check_virustotal,
    get_domain_age_days,
    get_ssl_info,
)
from risk import (
    classify_risk,
    confidence_language,
    label_from_tier,
    score_email_risk,
    score_url_risk,
)
from trust_signals import find_brand_impersonation, is_allowlisted_url

SUSPICIOUS_KEYWORDS = [
    "urgent",
    "verify",
    "account suspended",
    "password",
    "reset",
    "confirm",
    "security alert",
    "unusual activity",
    "login",
    "click here",
]

SAFETY_ADVICE = [
    "Do not enter passwords, payment details, or one-time codes on this page.",
    "Open the service from a trusted bookmark or by typing the address yourself.",
    "Contact the sender through a separate known-good channel before acting.",
    "Report suspicious messages to your security team or email provider.",
]


class LinkHTMLParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self._active_href = None
        self._active_text = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() != "a":
            return
        attrs_dict = dict(attrs)
        href = attrs_dict.get("href")
        if href:
            self._active_href = href
            self._active_text = []

    def handle_data(self, data):
        if self._active_href:
            self._active_text.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self._active_href:
            self.links.append(
                {
                    "href": self._active_href.strip(),
                    "text": " ".join(self._active_text).strip(),
                }
            )
            self._active_href = None
            self._active_text = []


def extract_html_links(text: str):
    parser = LinkHTMLParser()
    try:
        parser.feed(text or "")
    except Exception:
        return []
    return parser.links


def extract_urls_from_text(text: str):
    plain_urls = re.findall(r"https?://[^\s<>'\"`]+", text)
    href_urls = [
        link["href"]
        for link in extract_html_links(text)
        if link["href"].lower().startswith(("http://", "https://"))
    ]
    return list(dict.fromkeys([*plain_urls, *href_urls]))


def find_mismatched_html_links(text: str):
    mismatches = []
    for link in extract_html_links(text):
        href = link["href"]
        visible_urls = extract_urls_from_text(link["text"])
        if not href.lower().startswith(("http://", "https://")) or not visible_urls:
            continue
        href_host = urlparse(sanitize_url(href)).hostname
        for visible_url in visible_urls:
            visible_host = urlparse(sanitize_url(visible_url)).hostname
            if visible_host and href_host and visible_host != href_host:
                mismatches.append(
                    {
                        "text_url": visible_url,
                        "href_url": href,
                        "text_host": visible_host,
                        "href_host": href_host,
                    }
                )
    return mismatches


def explain_url_features(features: dict, domain_age=None, ssl_info=None):
    signals = []
    if features.get("is_ip"):
        signals.append("Hostname is an IP address")
    if features.get("has_punycode"):
        signals.append("Hostname uses punycode / IDN encoding")
    if features.get("shortening_service"):
        signals.append("Uses a URL shortening service")
    if features.get("suspicious_tld"):
        signals.append("Uses a higher-risk top-level domain")
    if features.get("brand_in_subdomain"):
        signals.append("Brand-like term appears in the subdomain")
    if features.get("has_sensitive_term"):
        signals.append("URL contains login, account, payment, or security wording")
    if features.get("nb_subdomains", 0) >= 3:
        signals.append("Contains many subdomains")
    if features.get("length_url", 0) >= 90:
        signals.append("URL is unusually long")
    if features.get("ratio_digits_host", 0) >= 0.25:
        signals.append("Hostname contains many digits")
    if features.get("path_depth", 0) >= 5:
        signals.append("URL path is deeply nested")
    if features.get("max_repeated_char_run", 0) >= 4:
        signals.append("URL contains repeated characters")
    if domain_age is not None and domain_age < 30:
        signals.append(f"Domain is very young ({domain_age} days)")
    if ssl_info and ssl_info.get("valid") is False:
        signals.append("SSL certificate is invalid or missing")
    return signals


def predict_email_distilbert(text: str):
    tokenizer, model = load_email_model()
    if tokenizer is None or model is None:
        return None, None

    import torch

    inputs = tokenizer(
        text,
        truncation=True,
        padding="max_length",
        max_length=192,
        return_tensors="pt",
    )
    with torch.inference_mode():
        outputs = model(**inputs)
        probs = torch.softmax(outputs.logits, dim=-1).cpu().numpy()[0]
    phishing_prob = float(probs[1])
    label = 1 if phishing_prob >= 0.5 else 0
    return label, phishing_prob


def analyze_email(
    email_text: str,
    enable_url_scoring: bool = True,
    enable_email_model: bool = True,
    sensitivity: str = "Balanced",
):
    email_clean = re.sub(r"\s+", " ", email_text.strip().lower())
    urls = list(dict.fromkeys(extract_urls_from_text(email_text)))
    mismatched_links = find_mismatched_html_links(email_text)
    header_analysis = analyze_email_headers(email_text)

    url_results = []
    phishing_url_count = 0
    if urls:
        url_model = load_url_model() if enable_url_scoring else None
        if url_model is not None:
            feats = extract_url_features_df(
                urls, getattr(url_model, "feature_names_in_", None)
            )
            preds = url_model.predict(feats)
            probas = url_model.predict_proba(feats)[:, 1]
            for url_value, prediction, probability in zip(urls, preds, probas):
                url_results.append((url_value, int(prediction), float(probability)))
                if prediction == 1:
                    phishing_url_count += 1
        else:
            for url_value in urls:
                url_results.append((url_value, None, 0.0))

    ml_label, ml_score = (
        predict_email_distilbert(email_clean) if enable_email_model else (None, None)
    )

    heuristic = sum(1 for keyword in SUSPICIOUS_KEYWORDS if keyword in email_clean) >= 2

    reasons = []
    if phishing_url_count > 0:
        reasons.append(f"{phishing_url_count} suspicious URL(s)")
    if ml_label == 1:
        reasons.append("DistilBERT model flagged content")
    if heuristic:
        reasons.append("Suspicious keywords detected")
    if mismatched_links:
        reasons.append("HTML link text does not match the actual destination")
    for signal in header_analysis["signals"]:
        reasons.append(signal)
    if urls and not enable_url_scoring:
        reasons.append("URL scoring disabled for email analysis")
    if not enable_email_model:
        reasons.append("DistilBERT email model disabled")

    risk_score, risk_components = score_email_risk(
        model_score=ml_score,
        suspicious_url_count=phishing_url_count,
        heuristic=heuristic,
        mismatched_links=bool(mismatched_links),
        header_signal_count=len(header_analysis["signals"]),
    )
    risk_tier = classify_risk(risk_score, sensitivity)
    label = label_from_tier(risk_tier)
    components = []
    if ml_score is not None:
        components.append(ml_score)
    if phishing_url_count > 0:
        components.append(min(1.0, 0.4 + 0.2 * phishing_url_count))
    if heuristic:
        components.append(0.7)
    if mismatched_links:
        components.append(0.85)
    confidence = sum(components) / len(components) if components else 0.5

    return {
        "label": label,
        "confidence": float(confidence),
        "urls": url_results,
        "reasons": reasons,
        "model_score": ml_score,
        "heuristic": heuristic,
        "mismatched_links": mismatched_links,
        "header_analysis": header_analysis,
        "risk_score": risk_score,
        "risk_tier": risk_tier,
        "risk_components": risk_components,
        "confidence_language": confidence_language(risk_tier),
        "advice": SAFETY_ADVICE if label == "Phishing" else [],
    }


def analyze_url(
    url: str,
    enable_reputation_checks: bool = True,
    enable_whois_checks: bool = True,
    sensitivity: str = "Balanced",
):
    url_model = load_url_model()
    metadata = load_url_model_metadata()
    score_label = (
        "calibrated phishing score"
        if metadata.get("calibration")
        else "model phishing score"
    )
    if url_model is None:
        return {
            "label": "Model unavailable",
            "probability": 0.0,
            "features": {},
            "domain_age": None,
            "ssl_info": {"valid": None},
            "gsb_flag": None,
            "vt_flag": None,
            "vt_result": None,
            "explainable_features": {},
            "reasons": ["URL model is not loaded."],
            "advice": [],
            "score_label": score_label,
            "external_status": {
                "reputation_checks": "model unavailable",
                "domain_ssl_checks": "model unavailable",
            },
        }

    url = sanitize_url(url)
    feats = extract_url_features_df(
        [url],
        getattr(url_model, "feature_names_in_", None),
    )
    raw_features = extract_url_features_raw(url)
    pred = int(url_model.predict(feats)[0])
    proba = float(url_model.predict_proba(feats)[0][1])

    parsed = urlparse(url)
    host = parsed.hostname or ""
    domain_age = get_domain_age_days(host) if enable_whois_checks else None
    ssl_info = (
        get_ssl_info(host)
        if enable_whois_checks and parsed.scheme == "https"
        else {"valid": None}
    )
    gsb_flag = check_google_safe_browsing(url) if enable_reputation_checks else None
    vt_result = check_virustotal(url) if enable_reputation_checks else None
    vt_flag = vt_result.get("flagged") if isinstance(vt_result, dict) else None
    allowlisted = is_allowlisted_url(url)
    brand_signals = find_brand_impersonation(url)
    external_status = {
        "reputation_checks": "enabled" if enable_reputation_checks else "disabled",
        "domain_ssl_checks": "enabled" if enable_whois_checks else "disabled",
        "google_safe_browsing": (
            "configured" if SAFE_BROWSING_KEY_LOADED else "missing key"
        ),
        "virustotal": "configured" if VIRUSTOTAL_KEY_LOADED else "missing key",
    }

    reasons = explain_url_features(raw_features, domain_age, ssl_info)
    if allowlisted:
        reasons.append("Registered domain is on the known-safe allowlist")
    for signal in brand_signals:
        reasons.append(signal)
    if enable_reputation_checks and SAFE_BROWSING_KEY_LOADED and gsb_flag:
        reasons.append("Flagged by Google Safe Browsing")
    if enable_reputation_checks and VIRUSTOTAL_KEY_LOADED and vt_result:
        if vt_flag:
            reasons.append(
                "Flagged by VirusTotal "
                f"({vt_result['malicious']} malicious, "
                f"{vt_result['suspicious']} suspicious)"
            )
        elif vt_result.get("status") in {"submitted", "queued"}:
            reasons.append("Submitted to VirusTotal; verdict pending")
        else:
            reasons.append("VirusTotal returned no malicious detections")
    if enable_reputation_checks and not SAFE_BROWSING_KEY_LOADED:
        reasons.append("Google Safe Browsing key unavailable")
    if enable_reputation_checks and not VIRUSTOTAL_KEY_LOADED:
        reasons.append("VirusTotal key unavailable")
    if enable_whois_checks and not WHOIS_AVAILABLE:
        reasons.append("WHOIS package unavailable")

    probability = max(proba, 0.99 if gsb_flag or vt_flag else proba)
    risk_score, risk_components = score_url_risk(
        probability,
        [*explain_url_features(raw_features, domain_age, ssl_info), *brand_signals],
        gsb_flag=gsb_flag,
        vt_flag=vt_flag,
        allowlisted=allowlisted,
    )
    risk_tier = classify_risk(risk_score, sensitivity)
    label = label_from_tier(risk_tier)

    return {
        "label": label,
        "probability": probability,
        "features": feats.to_dict(orient="records")[0],
        "explainable_features": raw_features,
        "model_prediction": pred,
        "domain_age": domain_age,
        "ssl_info": ssl_info,
        "gsb_flag": gsb_flag,
        "vt_flag": vt_flag,
        "vt_result": vt_result,
        "allowlisted": allowlisted,
        "brand_impersonation_signals": brand_signals,
        "reasons": reasons,
        "risk_score": risk_score,
        "risk_tier": risk_tier,
        "risk_components": risk_components,
        "confidence_language": confidence_language(risk_tier),
        "advice": SAFETY_ADVICE if label == "Phishing" else [],
        "score_label": score_label,
        "external_status": external_status,
    }
