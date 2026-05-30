from email_headers import analyze_email_headers
from risk import classify_risk, score_email_risk
from trust_signals import find_brand_impersonation, is_allowlisted_url


def test_risk_tiers_follow_sensitivity():
    assert classify_risk(45, "Strict") == "Suspicious"
    assert classify_risk(45, "Balanced") == "Low Risk"


def test_email_risk_scores_mismatched_links_as_suspicious():
    score, components = score_email_risk(mismatched_links=True)
    assert score >= 70
    assert "Mismatched HTML links" in components


def test_header_analysis_detects_reply_to_mismatch_and_auth_failures():
    result = analyze_email_headers(
        "From: Team <team@example.com>\n"
        "Reply-To: attacker@evil.example\n"
        "Authentication-Results: example.com; spf=fail dkim=fail dmarc=fail\n\n"
        "Body"
    )
    assert "Reply-To domain differs from From domain" in result["signals"]
    assert "SPF authentication failed" in result["signals"]


def test_allowlist_and_brand_impersonation():
    assert is_allowlisted_url("https://github.com/login")
    signals = find_brand_impersonation("https://paypa1-login.example.com")
    assert signals
