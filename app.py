import os

from ticket_system import create_app


app = create_app()


if __name__ == "__main__":
    # SECURITY FIX: debug=True exposes the Werkzeug interactive debugger to
    # anyone who triggers an error — a critical vulnerability in production.
    # We read from an environment variable instead so the default is safe.
    # To enable debug locally: export FLASK_DEBUG=1
    debug_mode = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(debug=debug_mode)
