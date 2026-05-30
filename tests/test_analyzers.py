import analyzers
import numpy as np


class FakeUrlModel:
    feature_names_in_ = None

    def __init__(self, prediction=1, probability=0.92):
        self.prediction = prediction
        self.probability = probability

    def predict(self, features):
        return [self.prediction for _ in range(len(features))]

    def predict_proba(self, features):
        return np.array(
            [[1.0 - self.probability, self.probability] for _ in range(len(features))]
        )


def test_analyze_email_deduplicates_urls_and_uses_url_model(monkeypatch):
    monkeypatch.setattr(analyzers, "load_url_model", lambda: FakeUrlModel())

    result = analyzers.analyze_email(
        "Open https://example.com/login then https://example.com/login",
        enable_url_scoring=True,
        enable_email_model=False,
    )

    assert len(result["urls"]) == 1
    assert result["label"] == "Phishing"
    assert any("1 suspicious URL" in reason for reason in result["reasons"])


def test_analyze_url_uses_reputation_verdicts(monkeypatch):
    monkeypatch.setattr(analyzers, "load_url_model", lambda: FakeUrlModel(0, 0.2))
    monkeypatch.setattr(analyzers, "check_google_safe_browsing", lambda url: False)
    monkeypatch.setattr(
        analyzers,
        "check_virustotal",
        lambda url: {
            "flagged": True,
            "malicious": 2,
            "suspicious": 1,
            "harmless": 10,
            "status": "complete",
        },
    )

    result = analyzers.analyze_url(
        "https://example.com/login",
        enable_reputation_checks=True,
        enable_whois_checks=False,
    )

    assert result["label"] == "Phishing"
    assert result["vt_flag"] is True
    assert result["probability"] == 0.99
    assert result["advice"]
