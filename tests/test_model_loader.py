from pathlib import Path

import config
from model_loader import load_email_model, load_url_model


def test_base_dir_is_absolute_and_contains_repo_files():
    assert config.BASE_DIR.is_absolute()
    assert config.MODEL_PATH.parent == config.BASE_DIR
    assert config.EMAIL_MODEL_DIR.parent == config.BASE_DIR


def test_load_url_model_missing_path_returns_none():
    assert load_url_model(Path("does_not_exist_model.pkl")) is None


def test_load_email_model_missing_dir_returns_none():
    tokenizer, model = load_email_model(Path("does_not_exist_email_model_dir"))
    assert tokenizer is None
    assert model is None
