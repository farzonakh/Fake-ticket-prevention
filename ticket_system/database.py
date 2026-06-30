import sqlite3
from pathlib import Path

import click
from flask import current_app, g
from werkzeug.security import generate_password_hash


# SECURITY: SQLite does not support parameterised table or column names
# (only values can use the ? placeholder). Interpolating identifiers into
# f-strings creates a SQL injection risk even when the input looks internal.
# A static whitelist is the standard defence-in-depth pattern.
_ALLOWED_TABLES = frozenset({
    "admins",
    "passengers",
    "tickets",
    "scan_logs",
    "fraud_logs",
    "validation_logs",
    "journey_caps",
})


def _check_identifier(value, label):
    """Raise if a SQL identifier is not a safe alphanumeric+underscore string."""
    if not value.replace("_", "").isalnum():
        raise ValueError(f"Unsafe SQL identifier for {label}: '{value}'")


def get_db():
    """Return one SQLite connection for the current request."""
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row

    return g.db


def close_db(error=None):
    """Close the database connection after each request."""
    db = g.pop("db", None)

    if db is not None:
        db.close()


def init_db():
    """Create database tables from schema.sql."""
    db = get_db()
    schema_path = Path(current_app.root_path).parent / "schema.sql"

    with schema_path.open("r", encoding="utf-8") as schema_file:
        db.executescript(schema_file.read())


def apply_schema_migrations():
    """Apply any missing tables and columns to an existing database.

    Safe to run on every startup — all statements use IF NOT EXISTS and
    ALTER TABLE ... ADD COLUMN only when the column is absent, so no data
    is ever lost or overwritten.
    """
    db = get_db()
    schema_path = Path(current_app.root_path).parent / "schema.sql"

    with schema_path.open("r", encoding="utf-8") as schema_file:
        db.executescript(schema_file.read())

    ensure_column(db, "scan_logs", "ai_risk_score", "INTEGER NOT NULL DEFAULT 0")
    ensure_column(db, "scan_logs", "ai_is_anomaly", "INTEGER NOT NULL DEFAULT 0")
    ensure_column(db, "scan_logs", "ai_model_version", "TEXT")
    ensure_column(db, "tickets", "passenger_id", "INTEGER")
    ensure_column(db, "tickets", "activated_at", "TEXT")
    ensure_column(db, "tickets", "price", "TEXT")

    # ── Seed the default admin account ────────────────────────────────────────
    # On a fresh database the admins table is empty. We create one record from
    # the credentials stored in config so the admin can log in immediately.
    # On subsequent startups this INSERT is skipped (OR IGNORE).
    admin_email = current_app.config.get("ADMIN_EMAIL", "")
    admin_password = current_app.config.get("ADMIN_PASSWORD", "")
    if admin_email and admin_password:
        admin_hash = generate_password_hash(admin_password)
        db.execute(
            """
            INSERT OR IGNORE INTO admins (full_name, email, password_hash, role)
            VALUES (?, ?, ?, ?)
            """,
            ("System Administrator", admin_email, admin_hash, "superadmin"),
        )

    db.commit()


def ensure_column(db, table_name, column_name, column_definition):
    """Add a column only when an older SQLite database does not have it yet.

    SECURITY NOTE: SQLite identifiers cannot be parameterised with ?, so we
    validate both names against a whitelist before interpolating them into SQL.
    This prevents SQL injection even from accidental or malicious internal calls.
    """
    if table_name not in _ALLOWED_TABLES:
        raise ValueError(f"Table '{table_name}' is not in the allowed list.")
    _check_identifier(table_name, "table_name")
    _check_identifier(column_name, "column_name")

    existing_columns = {
        row["name"]
        for row in db.execute(f"PRAGMA table_info({table_name})").fetchall()
    }

    if column_name not in existing_columns:
        db.execute(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {column_definition}")


@click.command("init-db")
def init_db_command():
    """CLI command: flask --app app init-db."""
    init_db()
    click.echo("Initialized the ticket database.")


def init_app(app):
    """Register database hooks with the Flask app."""
    app.teardown_appcontext(close_db)
    app.cli.add_command(init_db_command)
