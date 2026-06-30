from functools import wraps
from pathlib import Path

from flask import Blueprint, current_app, jsonify, redirect, render_template, request, session, url_for
from .security import validate_csrf

from .database import get_db
from .email_service import send_purchase_confirmation, send_ticket_activated
from .ticket_service import (
    DAILY_TRIP_CAP,
    QR_TOKEN_VALID_SECONDS,
    build_qr_payload,
    create_ticket,
    from_iso,
    get_daily_trip_count,
    save_qr_code,
    utc_now,
)

# Project root — needed to resolve QR file paths for email attachments.
_PROJECT_ROOT = Path(__file__).resolve().parent.parent

passenger_bp = Blueprint("passenger", __name__, url_prefix="/passenger")

_ALLOWED_ROUTES = {"Messina AB zone", "Messina ABC zone"}
_ACTIVATION_DELAY_SECONDS = 60

_PRICES = {
    ("Messina AB zone",  60): "1.50",
    ("Messina ABC zone", 60): "2.00",
    ("Messina AB zone",   5): "1.50",
    ("Messina ABC zone",  5): "2.00",
}


def _get_price(route, valid_minutes):
    return _PRICES.get((route, valid_minutes), "2.50")


def require_passenger(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("passenger_id"):
            return redirect(url_for("ticket_routes.login_page"))
        return f(*args, **kwargs)
    return decorated


@passenger_bp.get("/dashboard")
@require_passenger
def dashboard():
    return render_template(
        "passenger/dashboard.html",
        passenger_name=session.get("passenger_name", "Passenger"),
    )


@passenger_bp.post("/logout")
def logout():
    # CSRF check prevents logout CSRF attacks (e.g. <img src="/passenger/logout">).
    if not validate_csrf(request.form.get("_csrf")):
        return redirect(url_for("passenger.dashboard"))
    session.pop("passenger_id", None)
    session.pop("passenger_name", None)
    return redirect(url_for("ticket_routes.login_page"))


@passenger_bp.post("/buy-ticket")
@require_passenger
def buy_ticket():
    data = request.get_json(silent=True) or {}
    route = data.get("route", "").strip()
    valid_minutes = data.get("valid_minutes", 60)

    if route not in _ALLOWED_ROUTES:
        return jsonify({"error": "Invalid route selected."}), 400

    try:
        valid_minutes = int(valid_minutes)
    except (TypeError, ValueError):
        return jsonify({"error": "valid_minutes must be a number."}), 400

    if valid_minutes not in (5, 60):
        return jsonify({"error": "Duration must be 5 or 60 minutes."}), 400

    price = _get_price(route, valid_minutes)
    passenger_name = session.get("passenger_name", "Passenger")

    ticket = create_ticket(
        passenger_name,
        route,
        valid_minutes,
        passenger_id=session["passenger_id"],
        initial_status="pending",
        price=price,
    )

    # ── Send purchase confirmation email ──────────────────────────────────────
    # Fire-and-forget in a background thread — never delays the HTTP response.
    if current_app.config.get("MAIL_ENABLED"):
        db = get_db()
        passenger = db.execute(
            "SELECT email FROM passengers WHERE id = ?",
            (session["passenger_id"],),
        ).fetchone()
        if passenger:
            ticket_with_minutes = dict(ticket)
            ticket_with_minutes["valid_minutes"] = valid_minutes
            send_purchase_confirmation(
                sender         = current_app.config["MAIL_SENDER"],
                password       = current_app.config["MAIL_PASSWORD"],
                passenger_email= passenger["email"],
                passenger_name = passenger_name,
                ticket         = ticket_with_minutes,
            )

    return jsonify(ticket), 201


@passenger_bp.post("/activate-ticket/<ticket_id>")
@require_passenger
def activate_ticket(ticket_id):
    db = get_db()
    ticket = db.execute(
        "SELECT * FROM tickets WHERE ticket_id = ? AND passenger_id = ?",
        (ticket_id, session["passenger_id"]),
    ).fetchone()

    if not ticket:
        return jsonify({"error": "Ticket not found."}), 404

    if ticket["status"] != "pending":
        return jsonify({"error": "Ticket is not pending activation."}), 400

    issued_at = from_iso(ticket["issued_at"])
    now = utc_now()
    elapsed = (now - issued_at).total_seconds()

    if elapsed < _ACTIVATION_DELAY_SECONDS:
        remaining = int(_ACTIVATION_DELAY_SECONDS - elapsed) + 1
        return jsonify({"error": f"Please wait {remaining} more second(s)."}), 400

    activated_at_iso = now.isoformat(timespec="seconds")
    db.execute(
        "UPDATE tickets SET status = 'active', activated_at = ? WHERE ticket_id = ?",
        (activated_at_iso, ticket_id),
    )
    db.commit()

    # ── Send activation email with QR code ────────────────────────────────────
    # Fetch the passenger's email and full ticket data, then send in background.
    if current_app.config.get("MAIL_ENABLED"):
        passenger = db.execute(
            "SELECT email, full_name FROM passengers WHERE id = ?",
            (session["passenger_id"],),
        ).fetchone()
        full_ticket = db.execute(
            "SELECT * FROM tickets WHERE ticket_id = ?", (ticket_id,)
        ).fetchone()

        if passenger and full_ticket:
            send_ticket_activated(
                sender          = current_app.config["MAIL_SENDER"],
                password        = current_app.config["MAIL_PASSWORD"],
                passenger_email = passenger["email"],
                passenger_name  = passenger["full_name"],
                ticket          = dict(full_ticket) | {"activated_at": activated_at_iso},
                qr_code_path    = full_ticket["qr_code_path"],
                project_root    = _PROJECT_ROOT,
            )

    return jsonify({"status": "active", "activated_at": activated_at_iso}), 200


@passenger_bp.post("/ticket/<ticket_id>/refresh-qr")
@require_passenger
def refresh_qr(ticket_id):
    """Reissue a fresh 90-second QR payload for an active or pending ticket.

    The old QR is immediately worthless — its qr_expires_at is in the past.
    This is called automatically by the dashboard every ~80 seconds, and can
    also be triggered manually by the passenger pressing the Refresh button.
    """
    db = get_db()
    ticket = db.execute(
        "SELECT * FROM tickets WHERE ticket_id = ? AND passenger_id = ?",
        (ticket_id, session["passenger_id"]),
    ).fetchone()

    if not ticket:
        return jsonify({"error": "Ticket not found."}), 404

    if ticket["status"] not in ("active", "pending"):
        return jsonify({"error": "Only active or pending tickets can be refreshed."}), 400

    expires_at = from_iso(ticket["expires_at"])
    if utc_now() > expires_at:
        return jsonify({"error": "Ticket has expired and cannot be refreshed."}), 400

    new_qr_payload = build_qr_payload(ticket_id, expires_at)
    new_qr_path    = save_qr_code(ticket_id, new_qr_payload)

    db.execute(
        "UPDATE tickets SET qr_payload = ?, qr_code_path = ? WHERE ticket_id = ?",
        (new_qr_payload, new_qr_path, ticket_id),
    )
    db.commit()

    return jsonify({
        "ticket_id":     ticket_id,
        "qr_payload":    new_qr_payload,
        "qr_code_path":  new_qr_path,
        "qr_expires_in": QR_TOKEN_VALID_SECONDS,
    }), 200


@passenger_bp.get("/my-tickets")
@require_passenger
def my_tickets():
    db = get_db()
    rows = db.execute(
        """
        SELECT ticket_id, passenger_name, route, issued_at, expires_at,
               used_at, activated_at, qr_code_path, qr_payload, status, price
        FROM tickets
        WHERE passenger_id = ?
        ORDER BY issued_at DESC
        """,
        (session["passenger_id"],),
    ).fetchall()
    return jsonify({"tickets": [dict(row) for row in rows]})


@passenger_bp.get("/trips-today")
@require_passenger
def trips_today():
    """Return the passenger's trip count for today and the daily cap.

    The dashboard polls this on load to show the "X / N trips today" widget.
    """
    count = get_daily_trip_count(session["passenger_id"])
    return jsonify({
        "trips_today": count,
        "daily_cap": DAILY_TRIP_CAP,
        "cap_date": utc_now().strftime("%Y-%m-%d"),
    })
