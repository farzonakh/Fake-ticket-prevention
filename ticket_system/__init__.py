import os

from flask import Flask, render_template

from .config import Config
from .database import apply_schema_migrations, init_app
from .passenger_routes import passenger_bp
from .routes import bp
from .security import get_csrf_token


def create_app(config_class=Config):
    """Application factory used by Flask and tests."""
    app = Flask(
        __name__,
        instance_relative_config=True,
        static_folder="../static",
        static_url_path="/static",
    )
    app.config.from_object(config_class)

    # Flask's instance folder is a safe place for local SQLite databases.
    os.makedirs(app.instance_path, exist_ok=True)
    os.makedirs(app.config["QR_CODE_FOLDER"], exist_ok=True)

    init_app(app)

    # Apply any missing tables/columns on every startup (safe — uses IF NOT EXISTS).
    with app.app_context():
        apply_schema_migrations()

    app.register_blueprint(bp)
    app.register_blueprint(passenger_bp)

    # ── Make csrf_token() available in every Jinja2 template ─────────────────
    # Templates call {{ csrf_token() }} to get the hidden field value.
    app.jinja_env.globals["csrf_token"] = get_csrf_token

    # ── Clean error pages ─────────────────────────────────────────────────────
    # Replace Flask's default debug tracebacks with friendly HTML pages.
    # This prevents internal details (file paths, stack frames) leaking to users.
    @app.errorhandler(404)
    def not_found(e):
        return render_template("errors/404.html"), 404

    @app.errorhandler(500)
    def server_error(e):
        return render_template("errors/500.html"), 500

    @app.errorhandler(429)
    def too_many_requests(e):
        return render_template("errors/429.html"), 429

    return app
