SENSITIVITY_THRESHOLDS = {
    "Strict": {"high": 70, "suspicious": 40},
    "Balanced": {"high": 80, "suspicious": 55},
    "Lenient": {"high": 90, "suspicious": 70},
}


def clamp_score(score: float) -> int:
    return int(max(0, min(100, round(score))))


def classify_risk(score: float, sensitivity: str = "Balanced") -> str:
    thresholds = SENSITIVITY_THRESHOLDS.get(
        sensitivity,
        SENSITIVITY_THRESHOLDS["Balanced"],
    )
    score = clamp_score(score)
    if score >= thresholds["high"]:
        return "High Risk"
    if score >= thresholds["suspicious"]:
        return "Suspicious"
    return "Low Risk"


def label_from_tier(tier: str) -> str:
    return "Phishing" if tier in {"High Risk", "Suspicious"} else "Legitimate"


def confidence_language(tier: str) -> str:
    if tier == "High Risk":
        return "Strong evidence of phishing"
    if tier == "Suspicious":
        return "Some suspicious indicators"
    return "No major risk signals found"


def score_url_risk(
    model_probability: float,
    feature_signals: list[str],
    gsb_flag=False,
    vt_flag=False,
    allowlisted=False,
):
    components = {
        "ML model": round(model_probability * 70, 1),
        "URL structure": min(20, len(feature_signals) * 4),
    }
    if gsb_flag:
        components["Google Safe Browsing"] = 60
    if vt_flag:
        components["VirusTotal"] = 60
    if allowlisted and not gsb_flag and not vt_flag:
        components["Known-safe allowlist"] = -30
    return clamp_score(sum(components.values())), components


def score_email_risk(
    model_score=None,
    suspicious_url_count=0,
    heuristic=False,
    mismatched_links=False,
    header_signal_count=0,
):
    components = {}
    if model_score is not None:
        components["DistilBERT email model"] = round(model_score * 60, 1)
    if suspicious_url_count:
        components["Suspicious URLs"] = min(70, 45 + suspicious_url_count * 15)
    if heuristic:
        components["Suspicious wording"] = 35
    if mismatched_links:
        components["Mismatched HTML links"] = 75
    if header_signal_count:
        components["Email header anomalies"] = min(50, header_signal_count * 15)
    return clamp_score(sum(components.values())), components
