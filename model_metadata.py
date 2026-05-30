import json
from pathlib import Path

from config import EMAIL_MODEL_METADATA_PATH, URL_MODEL_METADATA_PATH


def load_json_metadata(path: Path):
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def save_json_metadata(path: Path, metadata: dict):
    path.write_text(json.dumps(metadata, indent=2, sort_keys=True), encoding="utf-8")


def load_url_model_metadata():
    return load_json_metadata(URL_MODEL_METADATA_PATH)


def load_email_model_metadata():
    return load_json_metadata(EMAIL_MODEL_METADATA_PATH)
