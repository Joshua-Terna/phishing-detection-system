from functools import lru_cache
from pathlib import Path

import joblib

from config import EMAIL_MODEL_DIR, MODEL_PATH
from model_metadata import load_email_model_metadata, load_url_model_metadata


def _cache_resource(func):
    try:
        import streamlit as st

        return st.cache_resource(show_spinner=False)(func)
    except Exception:
        return lru_cache(maxsize=1)(func)


@_cache_resource
def load_url_model(path: Path = MODEL_PATH):
    if not path.exists():
        return None
    try:
        return joblib.load(path)
    except Exception:
        return None


@_cache_resource
def load_email_model(path: Path = EMAIL_MODEL_DIR):
    if not path.exists():
        return None, None
    try:
        from transformers import (
            DistilBertForSequenceClassification,
            DistilBertTokenizerFast,
        )
    except ImportError:
        return None, None

    try:
        tokenizer = DistilBertTokenizerFast.from_pretrained(path)
        model = DistilBertForSequenceClassification.from_pretrained(
            path,
            low_cpu_mem_usage=True,
        )
        model.eval()
        return tokenizer, model
    except Exception:
        return None, None


def url_model_available() -> bool:
    return MODEL_PATH.exists()


def email_model_available() -> bool:
    return EMAIL_MODEL_DIR.exists()


def get_model_status():
    return {
        "url_available": url_model_available(),
        "email_available": email_model_available(),
        "url_metadata": load_url_model_metadata(),
        "email_metadata": load_email_model_metadata(),
    }
