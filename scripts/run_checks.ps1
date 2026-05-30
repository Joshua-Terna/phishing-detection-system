$ErrorActionPreference = "Stop"

.\venv\Scripts\python.exe -m py_compile app.py analyzers.py config.py email_headers.py feature_extractor.py model_loader.py model_metadata.py reputation.py risk.py storage.py trust_signals.py train_url_model.py train_email_model.py evaluate_url_model.py evaluate_email_model.py smoke_test.py
.\venv\Scripts\python.exe -m pytest -q
.\venv\Scripts\python.exe -m black .
.\venv\Scripts\python.exe -m ruff check . --exclude venv --exclude distilbert_email_model
.\venv\Scripts\python.exe smoke_test.py
