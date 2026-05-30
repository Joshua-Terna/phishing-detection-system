import datetime
import random
from pathlib import Path

import pandas as pd
import torch
from datasets import Dataset
from transformers import (
    DistilBertForSequenceClassification,
    DistilBertTokenizerFast,
    Trainer,
    TrainingArguments,
    set_seed,
)

from config import BASE_DIR, EMAIL_MODEL_METADATA_PATH
from model_metadata import save_json_metadata

DATA_PATH = BASE_DIR / "emails_phishing.csv"
MODEL_DIR = BASE_DIR / "distilbert_email_model"

LABEL_MAP = {
    "legitimate": 0,
    "benign": 0,
    "phishing": 1,
    "malicious": 1,
    "suspicious": 1,
    "spam": 1,
    "not phishing": 0,
    "not_phishing": 0,
    "0": 0,
    "1": 1,
}

TEXT_CANDIDATES = ["text", "body", "email_text", "content", "subject", "sender_email"]
LABEL_CANDIDATES = ["label", "is_phishing", "phishing", "target", "class"]


def load_email_data(path: Path = DATA_PATH):
    if not path.exists():
        raise FileNotFoundError(f"Dataset not found: {path}")

    df = pd.read_csv(path)

    text_col = next((c for c in TEXT_CANDIDATES if c in df.columns), None)
    label_col = next((c for c in LABEL_CANDIDATES if c in df.columns), None)

    if text_col is None:
        text_cols = [
            c for c in df.columns if df[c].dtype == object and c not in ["email_id"]
        ]
        if text_cols:
            df["text"] = df[text_cols].astype(str).agg(" ".join, axis=1)
            text_col = "text"

    if text_col is None or label_col is None:
        raise ValueError(
            f"Could not locate email text and label columns in {path}. "
            f"Found columns: {df.columns.tolist()}"
        )

    df = df[[text_col, label_col]].dropna()
    df = df.rename(columns={text_col: "text", label_col: "label"})

    if pd.api.types.is_string_dtype(df["label"].dtype):
        df["label"] = df["label"].str.lower().map(LABEL_MAP)
    else:
        df["label"] = df["label"].map(
            lambda value: (
                LABEL_MAP.get(str(value).strip().lower()) if pd.notna(value) else None
            )
        )

    if df["label"].isna().any():
        raise ValueError(
            "Label column contains unmapped values: "
            f"{df[df['label'].isna()]['label'].unique().tolist()}"
        )

    df["label"] = df["label"].astype(int)
    df = df.reset_index(drop=True)
    return df


def main():
    df = load_email_data()
    set_seed(42)
    random.seed(42)
    torch.manual_seed(42)

    dataset = Dataset.from_pandas(df, preserve_index=False).shuffle(seed=42)

    tokenizer = DistilBertTokenizerFast.from_pretrained("distilbert-base-uncased")

    def tokenize(batch):
        return tokenizer(
            batch["text"],
            truncation=True,
            padding="max_length",
            max_length=256,
        )

    tokenized = dataset.map(tokenize, batched=True, remove_columns=["text"])
    tokenized = tokenized.train_test_split(
        test_size=0.2,
        seed=42,
        stratify_by_column="label",
    )

    tokenized.set_format("torch")

    model = DistilBertForSequenceClassification.from_pretrained(
        "distilbert-base-uncased",
        num_labels=2,
    )

    args = TrainingArguments(
        output_dir=str(MODEL_DIR),
        eval_strategy="epoch",
        save_strategy="epoch",
        learning_rate=2e-5,
        per_device_train_batch_size=16,
        per_device_eval_batch_size=32,
        num_train_epochs=3,
        weight_decay=0.01,
        logging_steps=50,
        report_to=["none"],
        dataloader_pin_memory=False,
        load_best_model_at_end=True,
        metric_for_best_model="f1",
        greater_is_better=True,
    )

    def compute_metrics(eval_pred):
        from sklearn.metrics import accuracy_score, f1_score

        logits, labels = eval_pred
        preds = logits.argmax(axis=-1)
        return {
            "accuracy": accuracy_score(labels, preds),
            "f1": f1_score(labels, preds),
        }

    trainer = Trainer(
        model=model,
        args=args,
        train_dataset=tokenized["train"],
        eval_dataset=tokenized["test"],
        tokenizer=tokenizer,
        compute_metrics=compute_metrics,
    )

    trainer.train()

    print("Final evaluation on held-out test set:")
    eval_metrics = trainer.evaluate(tokenized["test"])
    print(eval_metrics)

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    trainer.save_model(str(MODEL_DIR))
    tokenizer.save_pretrained(str(MODEL_DIR))
    save_json_metadata(
        EMAIL_MODEL_METADATA_PATH,
        {
            "trained_at_utc": datetime.datetime.utcnow().isoformat(),
            "dataset": str(DATA_PATH),
            "rows": len(df),
            "test_rows": len(tokenized["test"]),
            "model_type": "DistilBERT sequence classifier",
            "base_model": "distilbert-base-uncased",
            "max_length": 256,
            "metrics": eval_metrics,
        },
    )


if __name__ == "__main__":
    main()
