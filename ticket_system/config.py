import os
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent


class Config:
    DATABASE = os.environ.get(
        "DATABASE_PATH",
        str(BASE_DIR / "instance" / "tickets.sqlite"),
    )

    QR_CODE_FOLDER = os.environ.get(
        "QR_CODE_FOLDER",
        str(BASE_DIR / "static" / "qrcodes"),
    )

    AI_MODEL_PATH = os.environ.get(
        "AI_MODEL_PATH",
        str(BASE_DIR / "instance" / "isolation_forest_model.joblib"),
    )

    AI_TRAINING_DATA_PATH = os.environ.get(
        "AI_TRAINING_DATA_PATH",
        str(BASE_DIR / "data" / "scan_training_data.csv"),
    )

    # Fixed secrets — must NOT use secrets.token_hex() here because that
    # regenerates on every restart, invalidating all sessions and signed tickets.
    SECRET_KEY = os.environ.get("SECRET_KEY", "transitsec-fixed-secret-key-2024")
    TICKET_SIGNING_SECRET = os.environ.get(
        "TICKET_SIGNING_SECRET", "transitsec-fixed-signing-secret-2024"
    )

    MAX_VALID_MINUTES = 24 * 60

    ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "unimegraduate@gmail.com")
    ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "graduateonoctober")

    # ── Email (Gmail SMTP) ────────────────────────────────────────────────────
    # Set these environment variables to enable automatic ticket emails.
    # MAIL_SENDER   → the Gmail address that sends emails, e.g. transitsec.demo@gmail.com
    # MAIL_PASSWORD → a Gmail App Password (16-char code, NOT your login password).
    #                 Create one: myaccount.google.com → Security → App passwords
    # If either is empty the app still works — emails are just silently skipped.
    MAIL_SENDER   = os.environ.get("MAIL_SENDER",   "")
    MAIL_PASSWORD = os.environ.get("MAIL_PASSWORD", "")
    MAIL_ENABLED  = bool(MAIL_SENDER and MAIL_PASSWORD)

    # ── Session cookie security ───────────────────────────────────────────────
    # HttpOnly: JavaScript cannot read the cookie → protects against XSS theft.
    # SameSite=Lax: Cookie is not sent on cross-site POST requests → CSRF protection
    #               for all JSON API endpoints automatically.
    # Secure: Only send cookie over HTTPS — keep False for local dev, True in prod.
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE   = False  # Set True when deployed with HTTPS
