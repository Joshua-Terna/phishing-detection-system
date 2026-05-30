# Model Card

## Intended Use

PhishGuard AI is intended for local phishing triage of URLs and email content. It should help surface suspicious signals and guide manual review.

## Not Intended For

- Fully automated blocking without human review
- Legal, compliance, or incident-response conclusions by itself
- High-stakes security decisions without additional telemetry

## Models

### URL Model

- Type: RandomForest classifier with optional probability calibration
- Input: lexical URL features
- Output: phishing score plus risk tier
- Retrain with: `python train_url_model.py`
- Evaluate with: `python evaluate_url_model.py`

### Email Model

- Type: DistilBERT sequence classifier
- Input: email text/body
- Output: phishing score plus risk tier
- Retrain with: `python train_email_model.py`
- Evaluate with: `python evaluate_email_model.py`

## Risk Tiers

The app converts model scores and rule-based signals into:

- `High Risk`
- `Suspicious`
- `Low Risk`

Sensitivity can be set to `Strict`, `Balanced`, or `Lenient`.

## Explainability

The app reports risk signals such as:

- URL shorteners
- suspicious top-level domains
- punycode / IDN usage
- sensitive login/payment terms
- brand impersonation and lookalikes
- young domains
- invalid SSL certificates
- mismatched HTML link text
- SPF/DKIM/DMARC failures

## Limitations

- URL lexical features cannot prove malicious intent.
- Reputation APIs can be stale, unavailable, or rate-limited.
- Email body classification can miss image-only or attachment-based phishing.
- Header analysis depends on complete `.eml` input.
- Allowlists reduce false positives but can be abused by lookalike domains.

## Feedback Loop

The app stores local feedback for:

- correct
- false positive
- false negative

Use this feedback to guide dataset cleanup and future retraining.
