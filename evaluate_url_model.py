import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split

from config import BASE_DIR
from feature_extractor import extract_url_features_df
from train_url_model import DATA_PATH, MODEL_PATH, load_data

REPORT_PATH = BASE_DIR / "url_model_evaluation.json"


def json_default(value):
    if isinstance(value, np.generic):
        return value.item()
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def build_report(limit_examples=10):
    urls, labels = load_data(DATA_PATH)
    _, test_urls, _, y_test = train_test_split(
        urls,
        labels,
        test_size=0.2,
        random_state=42,
        stratify=labels,
    )
    model = joblib.load(MODEL_PATH)
    features = extract_url_features_df(
        test_urls, getattr(model, "feature_names_in_", None)
    )
    y_pred = model.predict(features)
    y_proba = model.predict_proba(features)[:, 1]

    examples = pd.DataFrame(
        {
            "url": test_urls,
            "actual": list(y_test),
            "predicted": list(y_pred),
            "phishing_score": list(y_proba),
        }
    )

    false_positives = examples[
        (examples["actual"] == 0) & (examples["predicted"] == 1)
    ].head(limit_examples)
    false_negatives = examples[
        (examples["actual"] == 1) & (examples["predicted"] == 0)
    ].head(limit_examples)

    return {
        "dataset": str(DATA_PATH),
        "rows_evaluated": len(test_urls),
        "accuracy": accuracy_score(y_test, y_pred),
        "precision": precision_score(y_test, y_pred, zero_division=0),
        "recall": recall_score(y_test, y_pred, zero_division=0),
        "f1": f1_score(y_test, y_pred, zero_division=0),
        "roc_auc": roc_auc_score(y_test, y_proba),
        "confusion_matrix": confusion_matrix(y_test, y_pred).tolist(),
        "classification_report": classification_report(
            y_test,
            y_pred,
            zero_division=0,
            output_dict=True,
        ),
        "false_positives": false_positives.to_dict(orient="records"),
        "false_negatives": false_negatives.to_dict(orient="records"),
    }


def main():
    report = build_report()
    output = json.dumps(report, indent=2, default=json_default)
    REPORT_PATH.write_text(output, encoding="utf-8")
    print(output)
    print("Saved report to", REPORT_PATH)


if __name__ == "__main__":
    main()
