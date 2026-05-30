import os
from pathlib import Path

try:
    from dotenv import load_dotenv

    DOTENV_AVAILABLE = True
except ImportError:

    def load_dotenv(*args, **kwargs):
        return False

    DOTENV_AVAILABLE = False


BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "phishing_model.pkl"
URL_MODEL_METADATA_PATH = BASE_DIR / "url_model_metadata.json"
EMAIL_MODEL_DIR = BASE_DIR / "distilbert_email_model"
EMAIL_MODEL_METADATA_PATH = BASE_DIR / "email_model_metadata.json"
DB_PATH = BASE_DIR / "phishguard_logs.db"
ENV_PATH = BASE_DIR / ".env"

if DOTENV_AVAILABLE:
    load_dotenv(dotenv_path=ENV_PATH)

GOOGLE_SAFE_BROWSING_API_KEY = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "").strip()

ENV_FILE_LOADED = DOTENV_AVAILABLE and ENV_PATH.exists()
SAFE_BROWSING_KEY_LOADED = bool(GOOGLE_SAFE_BROWSING_API_KEY)
VIRUSTOTAL_KEY_LOADED = bool(VIRUSTOTAL_API_KEY)
