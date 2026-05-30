# Dataset Notes

This project uses two local CSV datasets:

- `dataset_phishing.csv` for URL phishing detection
- `emails_phishing.csv` for email phishing detection

## Label Meaning

Labels are normalized into:

- `0`: legitimate / benign / not phishing
- `1`: phishing / malicious / suspicious / spam

## Known Limitations

- Public phishing datasets can become stale quickly.
- Dataset labels may not reflect current reputation or takedown status.
- Benign samples may not represent every organization or user workflow.
- Phishing campaigns change often, especially brand impersonation patterns.
- Model scores should be treated as risk signals, not proof.

## Recommended Maintenance

- Re-evaluate models after every dataset or feature change.
- Track false positives and false negatives from the in-app feedback table.
- Keep a small holdout set that is never used for training.
- Record dataset source, collection date, row count, and class balance for each release.

## Local Privacy

Datasets and feedback remain local unless you explicitly upload, commit, or share them.
External reputation checks in the app may send scanned URLs to configured third-party APIs.
