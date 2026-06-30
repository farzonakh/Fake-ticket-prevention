import hmac
from functools import wraps

from flask import (
    Blueprint,
    current_app,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from .ai_model import FEATURE_NAMES, load_or_train_model, predict_fraud_risk, train_isolation_forest
from .attack_simulator import run_attack_simulations
from .database import get_db
from .security import clear_failed, is_rate_limited, lockout_expires_in, record_failed, validate_csrf
from .ticket_service import (
    create_ticket,
    get_ai_analytics,
    get_dashboard_analytics,
    get_database_snapshot,
    get_fraud_statistics,
    get_recent_scan_logs,
    get_recent_fraud_events,
    get_recent_tickets,
    utc_now,
    validate_ticket,
)


bp = Blueprint("ticket_routes", __name__)


def require_login(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("logged_in"):
            if request.path.startswith("/api/"):
                return jsonify({"error": "Admin login required.", "login_url": "/login"}), 401
            return redirect(url_for("ticket_routes.login_page"))
        return f(*args, **kwargs)
    return decorated


def clean_text(value):
    if not isinstance(value, str):
        return ""
    return value.strip()


def clean_number(value, default=0):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


@bp.get("/health")
def health_check():
    return jsonify({"status": "ok"})


@bp.get("/")
def home():
    if session.get("logged_in"):
        return redirect(url_for("ticket_routes.admin_dashboard"))
    if session.get("passenger_id"):
        return redirect(url_for("passenger.dashboard"))
    return redirect(url_for("ticket_routes.login_page"))


@bp.get("/login")
def login_page():
    if session.get("logged_in"):
        return redirect(url_for("ticket_routes.admin_dashboard"))
    if session.get("passenger_id"):
        return redirect(url_for("passenger.dashboard"))
    return render_template("login.html")


@bp.post("/login")
def login():
    # ── 1. CSRF check ─────────────────────────────────────────────────────────
    # The form must include the hidden _csrf field that matches the session token.
    if not validate_csrf(request.form.get("_csrf")):
        return render_template("login.html", error="Invalid request. Please try again."), 403

    # ── 2. Rate limiting ──────────────────────────────────────────────────────
    # Extract real IP (works behind proxies too).
    ip = (request.headers.get("X-Forwarded-For") or request.remote_addr or "unknown").split(",")[0].strip()

    if is_rate_limited(ip):
        wait = lockout_expires_in(ip)
        return render_template(
            "login.html",
            error=f"Too many failed attempts. Try again in {wait // 60}m {wait % 60}s.",
        ), 429

    # ── 3. Credential check ───────────────────────────────────────────────────
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")

    db = get_db()

    # Check admins table first (DB-backed — supports multiple admins and roles).
    admin_row = db.execute(
        "SELECT * FROM admins WHERE email = ?", (email,)
    ).fetchone()
    if admin_row and check_password_hash(admin_row["password_hash"], password):
        clear_failed(ip)
        session["logged_in"] = True
        session["admin_role"] = admin_row["role"]
        session["admin_name"] = admin_row["full_name"]
        return redirect(url_for("ticket_routes.admin_dashboard"))

    # Config fallback: supports deployments where the DB has not been seeded yet.
    admin_email = current_app.config["ADMIN_EMAIL"].lower()
    admin_password = current_app.config["ADMIN_PASSWORD"]
    if hmac.compare_digest(email, admin_email) and hmac.compare_digest(password, admin_password):
        clear_failed(ip)
        session["logged_in"] = True
        return redirect(url_for("ticket_routes.admin_dashboard"))

    passenger = db.execute("SELECT * FROM passengers WHERE email = ?", (email,)).fetchone()
    if passenger and check_password_hash(passenger["password_hash"], password):
        clear_failed(ip)
        session["passenger_id"] = passenger["id"]
        session["passenger_name"] = passenger["full_name"]
        return redirect(url_for("passenger.dashboard"))

    # ── 4. Failed: record attempt and warn ────────────────────────────────────
    remaining = record_failed(ip)
    if remaining == 0:
        return render_template("login.html", error="Too many failed attempts. Account locked for 15 minutes."), 429
    return render_template(
        "login.html",
        error=f"Invalid email or password. {remaining} attempt(s) remaining.",
    )


@bp.get("/register")
def register_page():
    if session.get("logged_in"):
        return redirect(url_for("ticket_routes.admin_dashboard"))
    if session.get("passenger_id"):
        return redirect(url_for("passenger.dashboard"))
    return render_template("register.html")


@bp.post("/register")
def register():
    if not validate_csrf(request.form.get("_csrf")):
        return render_template("register.html", error="Invalid request. Please try again."), 403

    full_name = request.form.get("full_name", "").strip()
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")

    if not full_name or not email or not password:
        return render_template("register.html", error="All fields are required.")

    if "@" not in email or "." not in email.split("@")[-1]:
        return render_template("register.html", error="Please enter a valid email address.")

    if len(password) < 8:
        return render_template("register.html", error="Password must be at least 8 characters.")

    db = get_db()
    existing = db.execute("SELECT id FROM passengers WHERE email = ?", (email,)).fetchone()
    if existing:
        return render_template("register.html", error="An account with that email already exists.")

    cursor = db.execute(
        "INSERT INTO passengers (full_name, email, password_hash) VALUES (?, ?, ?)",
        (full_name, email, generate_password_hash(password)),
    )
    db.commit()

    session["passenger_id"] = cursor.lastrowid
    session["passenger_name"] = full_name
    return redirect(url_for("passenger.dashboard"))


@bp.post("/logout")
def logout():
    # CSRF check prevents a malicious page from silently logging the admin out
    # by embedding <img src="/logout"> (cross-site logout attack).
    if not validate_csrf(request.form.get("_csrf")):
        return redirect(url_for("ticket_routes.admin_dashboard"))
    # Clear all admin session keys set during login.
    session.pop("logged_in", None)
    session.pop("admin_role", None)
    session.pop("admin_name", None)
    return redirect(url_for("ticket_routes.login_page"))


@bp.get("/admin/dashboard")
@require_login
def admin_dashboard():
    return render_template("admin_dashboard.html")


@bp.get("/admin/tickets")
@require_login
def ticket_management_page():
    return render_template("tickets.html")


@bp.get("/admin/scanner")
@require_login
def qr_scanner_page():
    return render_template("scanner.html")


@bp.get("/admin/fraud")
@require_login
def fraud_monitoring_page():
    return render_template("fraud.html")


@bp.get("/admin/ai")
@require_login
def ai_analytics_page():
    return render_template("ai_analytics.html")


@bp.get("/admin/database")
@require_login
def database_visualization_page():
    return render_template("database.html")


@bp.get("/zone-map")
def zone_map_page():
    back = request.args.get("back", "/")
    return render_template("zone_map.html", back_url=back)


@bp.post("/api/tickets")
@require_login
def generate_ticket():
    data = request.get_json(silent=True) or {}

    passenger_name = clean_text(data.get("passenger_name"))
    route = clean_text(data.get("route"))
    valid_minutes = data.get("valid_minutes", 60)

    if not passenger_name:
        return jsonify({"error": "passenger_name is required."}), 400

    if not route:
        return jsonify({"error": "route is required."}), 400

    try:
        valid_minutes = int(valid_minutes)
    except (TypeError, ValueError):
        return jsonify({"error": "valid_minutes must be a number."}), 400

    if valid_minutes <= 0 or valid_minutes > current_app.config["MAX_VALID_MINUTES"]:
        return jsonify({
            "error": f"valid_minutes must be between 1 and {current_app.config['MAX_VALID_MINUTES']}."
        }), 400

    ticket = create_ticket(passenger_name, route, valid_minutes)
    return jsonify(ticket), 201


@bp.post("/api/validate")
def validate_ticket_endpoint():
    # NOTE: This endpoint is intentionally public (no @require_login).
    # The scanner hardware or app submits QR codes here — it may not have
    # an admin session. The admin dashboard scanner page already requires login.
    data = request.get_json(silent=True) or {}
    qr_payload = clean_text(data.get("qr_payload"))

    if not qr_payload:
        return jsonify({"valid": False, "reason": "qr_payload is required."}), 400

    scanner_context = {
        "scan_route": clean_text(data.get("scan_route")),
        "scanner_id": clean_text(data.get("scanner_id")),
        "scanner_location": clean_text(data.get("scanner_location")),
        "scanner_note": clean_text(data.get("scanner_note")),
        "client_ip": request.headers.get("X-Forwarded-For", request.remote_addr),
        "user_agent": request.headers.get("User-Agent"),
    }
    scanner_context = {k: v for k, v in scanner_context.items() if v}

    is_valid, reason, ticket = validate_ticket(qr_payload, scanner_context)
    status_code = 200 if is_valid else 400
    return jsonify({"valid": is_valid, "reason": reason, "ticket": ticket}), status_code


@bp.get("/api/tickets/<ticket_id>")
@require_login
def get_ticket(ticket_id):
    db = get_db()
    ticket = db.execute(
        "SELECT * FROM tickets WHERE ticket_id = ?",
        (ticket_id,),
    ).fetchone()

    if ticket is None:
        return jsonify({"error": "Ticket not found."}), 404

    return jsonify(dict(ticket))


@bp.get("/api/admin/scans")
@require_login
def admin_scan_logs():
    try:
        limit = int(request.args.get("limit", 50))
    except ValueError:
        return jsonify({"error": "limit must be a number."}), 400

    if limit < 1 or limit > 200:
        return jsonify({"error": "limit must be between 1 and 200."}), 400

    scans = get_recent_scan_logs(limit)
    return jsonify({"count": len(scans), "scans": scans})


@bp.get("/api/admin/tickets")
@require_login
def admin_tickets():
    return jsonify({"tickets": get_recent_tickets()})


@bp.get("/api/admin/fraud-events")
@require_login
def admin_fraud_events():
    return jsonify({"events": get_recent_fraud_events()})


@bp.get("/api/admin/fraud-events/latest")
@require_login
def admin_fraud_events_latest():
    """
    Returns fraud events newer than the given timestamp.

    Query param:
      ?since=<ISO timestamp>   — return events where created_at > since
      (omit)                   — return nothing (just server_time for init)

    Response:
      { "events": [...], "server_time": "<ISO>" }

    The frontend calls this every 5 seconds, passing the last server_time it
    received as ?since=. Only genuinely new events come back, so the client
    can show a toast for each one without re-showing history.
    """
    since = request.args.get("since", "").strip()
    db = get_db()

    if since:
        rows = db.execute(
            """SELECT id, ticket_id, event_type, severity, description, created_at, status
               FROM fraud_logs
               WHERE created_at > ?
               ORDER BY created_at DESC
               LIMIT 20""",
            (since,),
        ).fetchall()
    else:
        # Initial call — return empty events but give the client a server_time
        # anchor so it only gets truly new events from this moment forward.
        rows = []

    return jsonify({
        "events": [dict(r) for r in rows],
        "server_time": utc_now().isoformat(timespec="seconds"),
    })


@bp.get("/api/admin/fraud-stats")
@require_login
def admin_fraud_statistics():
    return jsonify(get_fraud_statistics())


@bp.get("/api/admin/dashboard-data")
@require_login
def admin_dashboard_data():
    return jsonify({
        "statistics": get_fraud_statistics(),
        "analytics": get_dashboard_analytics(),
    })


@bp.get("/api/admin/database")
@require_login
def admin_database_snapshot():
    return jsonify(get_database_snapshot())


@bp.post("/api/admin/create-admin")
@require_login
def api_create_admin():
    """Create a new admin account.

    Security controls:
    - Requires existing admin session (require_login decorator)
    - CSRF token validated via hmac.compare_digest
    - Password stored as PBKDF2-SHA256 hash (never plaintext)
    - Duplicate emails rejected by UNIQUE constraint (INSERT OR IGNORE)
    """
    if not validate_csrf(request.form.get("_csrf")):
        return jsonify({"ok": False, "error": "Invalid CSRF token."}), 403

    full_name = request.form.get("full_name", "").strip()
    email     = request.form.get("email", "").strip().lower()
    password  = request.form.get("password", "")
    role      = request.form.get("role", "admin").strip()

    if not full_name or not email or not password:
        return jsonify({"ok": False, "error": "Full name, email, and password are required."}), 400

    if len(password) < 8:
        return jsonify({"ok": False, "error": "Password must be at least 8 characters."}), 400

    if role not in {"admin", "superadmin", "inspector"}:
        return jsonify({"ok": False, "error": "Invalid role."}), 400

    db = get_db()
    existing = db.execute("SELECT id FROM admins WHERE email = ?", (email,)).fetchone()
    if existing:
        return jsonify({"ok": False, "error": f"An admin with email '{email}' already exists."}), 409

    pw_hash = generate_password_hash(password)
    db.execute(
        "INSERT INTO admins (full_name, email, password_hash, role) VALUES (?, ?, ?, ?)",
        (full_name, email, pw_hash, role),
    )
    db.commit()
    return jsonify({"ok": True, "message": f"Admin '{full_name}' ({role}) created successfully."})


@bp.get("/api/admin/ai-analytics")
@require_login
def admin_ai_analytics():
    model_bundle = load_or_train_model()
    return jsonify({
        "model": {
            "algorithm": "Isolation Forest",
            "features": model_bundle["feature_names"],
            "training_data": current_app.config["AI_TRAINING_DATA_PATH"],
        },
        "statistics": get_fraud_statistics(),
        "analytics": get_ai_analytics(),
    })


@bp.post("/api/admin/simulate-attacks")
@require_login
def simulate_attacks_endpoint():
    return jsonify(run_attack_simulations())


@bp.post("/api/admin/ai/train")
@require_login
def train_ai_model_endpoint():
    model_bundle = train_isolation_forest(
        current_app.config["AI_TRAINING_DATA_PATH"],
        current_app.config["AI_MODEL_PATH"],
    )
    return jsonify({
        "status": "trained",
        "features": model_bundle["feature_names"],
        "model_path": current_app.config["AI_MODEL_PATH"],
    })


@bp.get("/api/admin/ai/model")
@require_login
def ai_model_info_endpoint():
    model_bundle = load_or_train_model()
    return jsonify({
        "algorithm": "Isolation Forest",
        "features": model_bundle["feature_names"],
        "training_data": current_app.config["AI_TRAINING_DATA_PATH"],
    })


@bp.post("/api/admin/ai/predict")
@require_login
def ai_predict_endpoint():
    data = request.get_json(silent=True) or {}
    features = {
        name: clean_number(data.get(name), 0)
        for name in FEATURE_NAMES
    }
    return jsonify(predict_fraud_risk(features))
