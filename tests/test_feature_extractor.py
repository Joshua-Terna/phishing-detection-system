from feature_extractor import extract_url_features_df, sanitize_url


def test_sanitize_url_adds_scheme():
    assert sanitize_url("example.com").startswith("http://")


def test_sanitize_url_strips_unsafe_chars():
    assert "<" not in sanitize_url("http://example.com/<script>")


def test_extract_url_features_df_contains_expected_columns():
    df = extract_url_features_df(["https://example.com/test"])
    assert "length_url" in df.columns
    assert "is_ip" in df.columns
    assert "url_entropy" in df.columns
    assert "has_sensitive_term" in df.columns


def test_extract_url_features_marks_sensitive_terms():
    df = extract_url_features_df(["https://login.example.xyz/account/verify"])
    assert df.loc[0, "suspicious_tld"] == 1
    assert df.loc[0, "has_sensitive_term"] == 1
