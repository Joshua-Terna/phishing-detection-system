from analyzers import analyze_email, analyze_url
from model_loader import load_email_model, load_url_model


def main():
    print("Running smoke test...")

    url_model = load_url_model()
    email_tokenizer, email_model = load_email_model()

    print("URL model loaded:", url_model is not None)
    print(
        "Email model loaded:", email_tokenizer is not None and email_model is not None
    )

    url = "http://example.com/login?user=test"
    url_result = analyze_url(url)
    print(
        "URL analysis result:",
        url_result["label"],
        "probability",
        url_result["probability"],
    )

    email = (
        "Dear user, your account will be locked. "
        "Click here: http://phishy.example.com/login"
    )
    email_result = analyze_email(email, enable_email_model=email_model is not None)
    print(
        "Email analysis result:",
        email_result["label"],
        "confidence",
        email_result["confidence"],
    )
    print("Reasons:", email_result["reasons"])

    print("Smoke test complete.")


if __name__ == "__main__":
    main()
