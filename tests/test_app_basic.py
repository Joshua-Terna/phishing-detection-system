from app import analyze_email, extract_urls_from_text


def test_extract_urls_from_text():
    text = "Visit https://test.com and http://example.com"
    assert extract_urls_from_text(text) == ["https://test.com", "http://example.com"]


def test_extract_urls_from_html_href():
    text = '<a href="https://actual.example/login">https://shown.example</a>'
    assert extract_urls_from_text(text) == [
        "https://actual.example/login",
        "https://shown.example",
    ]


def test_analyze_email_reports_suspicious_keywords():
    result = analyze_email(
        "Your account has been suspended. Click here to verify your password.",
        enable_url_scoring=False,
        enable_email_model=False,
    )
    assert any("Suspicious keywords detected" in reason for reason in result["reasons"])
    assert result["label"] in {"Phishing", "Legitimate"}


def test_analyze_email_reports_mismatched_html_link():
    result = analyze_email(
        '<a href="https://evil.example/login">https://bank.example</a>',
        enable_url_scoring=False,
        enable_email_model=False,
    )
    assert result["label"] == "Phishing"
    assert result["mismatched_links"]
