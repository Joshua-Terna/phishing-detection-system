# train_url_model.py
import datetime
import numpy as np
import pandas as pd
from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.calibration import CalibratedClassifierCV
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
import joblib

from config import BASE_DIR, URL_MODEL_METADATA_PATH
from feature_extractor import extract_url_features_df
from model_metadata import save_json_metadata

try:
    from sklearn.frozen import FrozenEstimator
except ImportError:
    FrozenEstimator = None

DATA_PATH = BASE_DIR / "dataset_phishing.csv"
MODEL_PATH = BASE_DIR / "phishing_model.pkl"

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

URL_CANDIDATES = ["url", "URL", "link"]
LABEL_CANDIDATES = ["label", "status", "class", "target"]


def as_float(value):
    return float(value)


def build_calibrated_classifier(fitted_estimator):
    if FrozenEstimator is not None:
        return CalibratedClassifierCV(
            FrozenEstimator(fitted_estimator),
            method="sigmoid",
        )
    try:
        return CalibratedClassifierCV(
            fitted_estimator,
            cv="prefit",
            method="sigmoid",
        )
    except TypeError:
        return CalibratedClassifierCV(
            base_estimator=fitted_estimator,
            cv="prefit",
            method="sigmoid",
        )


def load_data(path: Path = DATA_PATH):
    if not path.exists():
        raise FileNotFoundError(f"Dataset not found: {path}")

    df = pd.read_csv(path)

    url_col = next((c for c in URL_CANDIDATES if c in df.columns), None)
    label_col = next((c for c in LABEL_CANDIDATES if c in df.columns), None)

    if url_col is None or label_col is None:
        raise ValueError(
            f"Could not locate URL and label columns in {path}. "
            f"Found columns: {df.columns.tolist()}"
        )

    df = df[[url_col, label_col]].dropna()
    X_urls = df[url_col].astype(str).tolist()
    y = df[label_col]

    if pd.api.types.is_string_dtype(y.dtype) or y.dtype == "O":
        y = y.str.lower().map(LABEL_MAP)
    else:
        y = y.map(
            lambda value: (
                LABEL_MAP.get(str(value).strip().lower()) if pd.notna(value) else None
            )
        )

    if y.isna().any():
        raise ValueError(
            f"Label column contains unmapped values: {y[y.isna()].unique().tolist()}"
        )

    return X_urls, y.astype(int)


def main():
    X_urls, y = load_data()

    try:
        X_train_urls, X_test_urls, y_train, y_test = train_test_split(
            X_urls,
            y,
            test_size=0.2,
            random_state=42,
            stratify=y,
        )
    except ValueError:
        print("Warning: stratified split failed. Using non-stratified split.")
        X_train_urls, X_test_urls, y_train, y_test = train_test_split(
            X_urls,
            y,
            test_size=0.2,
            random_state=42,
        )

    X_train_urls, X_cal_urls, y_train, y_cal = train_test_split(
        X_train_urls,
        y_train,
        test_size=0.2,
        random_state=42,
        stratify=y_train if len(set(y_train)) > 1 else None,
    )

    X_train_feats = extract_url_features_df(X_train_urls)
    feature_names = list(X_train_feats.columns)

    X_train = extract_url_features_df(X_train_urls, feature_names)
    X_cal = extract_url_features_df(X_cal_urls, feature_names)
    X_test = extract_url_features_df(X_test_urls, feature_names)

    clf = RandomForestClassifier(
        n_estimators=300,
        max_depth=None,
        n_jobs=-1,
        random_state=42,
        class_weight="balanced_subsample",
    )
    clf.fit(X_train, y_train)

    calibrated = build_calibrated_classifier(clf)
    calibrated.fit(X_cal, y_cal)

    y_pred = calibrated.predict(X_test)
    y_proba = calibrated.predict_proba(X_test)[:, 1]

    metrics = {
        "accuracy": as_float(accuracy_score(y_test, y_pred)),
        "precision": as_float(precision_score(y_test, y_pred, zero_division=0)),
        "recall": as_float(recall_score(y_test, y_pred, zero_division=0)),
        "f1": as_float(f1_score(y_test, y_pred, zero_division=0)),
        "roc_auc": as_float(roc_auc_score(y_test, y_proba)),
        "confusion_matrix": confusion_matrix(y_test, y_pred).tolist(),
    }

    print(classification_report(y_test, y_pred))
    print("ROC-AUC:", metrics["roc_auc"])

    calibrated.feature_names_in_ = np.array(feature_names, dtype=object)
    joblib.dump(calibrated, MODEL_PATH)
    save_json_metadata(
        URL_MODEL_METADATA_PATH,
        {
            "trained_at_utc": datetime.datetime.utcnow().isoformat(),
            "dataset": str(DATA_PATH),
            "rows": len(X_urls),
            "train_rows": len(X_train_urls),
            "calibration_rows": len(X_cal_urls),
            "test_rows": len(X_test_urls),
            "model_type": "Calibrated RandomForestClassifier",
            "calibration": "sigmoid",
            "features": feature_names,
            "metrics": metrics,
        },
    )
    print("Saved model to", MODEL_PATH)
    print("Saved metadata to", URL_MODEL_METADATA_PATH)


if __name__ == "__main__":
    main()
