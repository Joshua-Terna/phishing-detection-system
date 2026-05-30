import json
from pathlib import Path

import numpy as np
import torch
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
from model_loader import load_email_model
from train_email_model import DATA_PATH, load_email_data

REPORT_PATH = BASE_DIR / "email_model_evaluation.json"


def json_default(value):
    if isinstance(value, np.generic):
        return value.item()
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def predict_batch(texts, batch_size=16):
    tokenizer, model = load_email_model()
    if tokenizer is None or model is None:
        raise RuntimeError("Email model is unavailable.")

    probabilities = []
    predictions = []
    for start in range(0, len(texts), batch_size):
        batch = texts[start : start + batch_size]
        inputs = tokenizer(
            batch,
            truncation=True,
            padding=True,
            max_length=192,
            return_tensors="pt",
        )
        with torch.inference_mode():
            outputs = model(**inputs)
            probs = torch.softmax(outputs.logits, dim=-1)[:, 1].cpu().numpy()
        probabilities.extend(float(prob) for prob in probs)
        predictions.extend(1 if prob >= 0.5 else 0 for prob in probs)
    return predictions, probabilities


def build_report(limit_examples=10):
    df = load_email_data(DATA_PATH)
    _, test_df = train_test_split(
        df,
        test_size=0.2,
        random_state=42,
        stratify=df["label"],
    )
    texts = test_df["text"].astype(str).tolist()
    y_test = test_df["label"].astype(int).tolist()
    y_pred, y_proba = predict_batch(texts)

    examples = test_df[["text", "label"]].copy()
    examples["predicted"] = y_pred
    examples["phishing_score"] = y_proba

    false_positives = examples[
        (examples["label"] == 0) & (examples["predicted"] == 1)
    ].head(limit_examples)
    false_negatives = examples[
        (examples["label"] == 1) & (examples["predicted"] == 0)
    ].head(limit_examples)

    return {
        "dataset": str(DATA_PATH),
        "rows_evaluated": len(test_df),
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
