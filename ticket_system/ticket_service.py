import base64
import hashlib
import hmac
import json
import os
import secrets
from datetime import datetime, timedelta, timezone

import qrcode
from flask import current_app

from .ai_model import hour_to_cyclic, predict_fraud_risk
from .database import get_db


REPEATED_SCAN_WINDOW_MINUTES = 10
REPEATED_SCAN_THRESHOLD = 2
RAPID_SCAN_THRESHOLD = 5
ROUTE_MOVEMENT_WINDOW_MINUTES = 30

# ── Journey capping ───────────────────────────────────────────────────────────
# After DAILY_TRIP_CAP trips in a single UTC day, further journeys are free.
# This mirrors the London Oyster daily-cap model used in London.
DAILY_TRIP_CAP = 3

# ── Fare zone hierarchy (Messina network) ─────────────────────────────────────
# Maps each ticket route to the frozenset of scan routes that ticket permits.
#
# ABC zone ticket → valid on AB and ABC scanners   (higher tier, more coverage)
# AB  zone ticket → valid on AB scanners only       (C-zone buses rejected)
#
# This mirrors London Oyster / Messina zone logic: buying a bigger zone gives
# access to all smaller zones, but not the reverse.
ZONE_PERMITS: dict[str, frozenset] = {
    "Messina AB zone":  frozenset({"Messina AB zone"}),
    "Messina ABC zone": frozenset({"Messina AB zone", "Messina ABC zone"}),
}

# All route names that participate in the zone system (union of keys + values).
_ALL_ZONE_ROUTES: frozenset = frozenset(ZONE_PERMITS.keys()) | frozenset(
    r for permitted in ZONE_PERMITS.values() for r in permitted
)

# Dynamic QR: each generated code is valid for this many seconds.
# After expiry the code is worthless even if photographed or shared —
# the passenger must refresh to get a new one. This is the same mechanism
# used by Chinese and South Korean transit QR systems.
QR_TOKEN_VALID_SECONDS = 90


def utc_now():
    return datetime.now(timezone.utc)


def to_iso(value):
    return value.isoformat(timespec="seconds")


def from_iso(value):
    return datetime.fromisoformat(value)


def generate_ticket_id():
    return f"BUS-{secrets.token_urlsafe(16)}"


def sign_payload(payload_data):
    """Create an HMAC-SHA256 signature for a ticket payload dict.

    Steps:
    1. Serialize the dict to a compact, sorted JSON string (no spaces, keys alphabetical).
       sort_keys=True and separators=(",",":") ensure the same bytes every time.
    2. Hash that string with our secret key using HMAC-SHA256.
    3. Return the hex digest (64 hex characters).

    If even one character of the payload changes, the signature changes completely.
    """
    secret = current_app.config["TICKET_SIGNING_SECRET"].encode("utf-8")
    message = json.dumps(payload_data, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def build_qr_payload(ticket_id, expires_at):
    # Two expiry timestamps serve different purposes:
    #   expires_at     — when the ticket itself stops being valid (set at purchase)
    #   qr_expires_at  — when THIS specific QR image expires (90 s from now)
    # Separating them lets a ticket remain valid while its QR codes rotate.
    qr_issued_at = utc_now()
    qr_expires_at = qr_issued_at + timedelta(seconds=QR_TOKEN_VALID_SECONDS)
    payload_data = {
        "ticket_id":    ticket_id,
        "expires_at":   to_iso(expires_at),
        "qr_issued_at": to_iso(qr_issued_at),
        "qr_expires_at": to_iso(qr_expires_at),
    }
    payload_data["signature"] = sign_payload(payload_data)
    raw_payload = json.dumps(payload_data, sort_keys=True, separators=(",", ":"))
    encoded_payload = base64.urlsafe_b64encode(raw_payload.encode("utf-8")).decode("utf-8")
    return encoded_payload


def decode_qr_payload(qr_payload):
    """Decode and verify a base64-encoded QR payload string.

    Returns (payload_dict, None) on success, or (None, error_message) on failure.

    Verification steps:
    1. Base64-decode → JSON string → Python dict.
    2. Check that required fields are present.
    3. Remove the 'signature' field and re-compute the expected signature.
       hmac.compare_digest() is used instead of == to prevent timing attacks.
    4. If qr_expires_at is present, check the 90-second token window.
    """
    try:
        raw_payload = base64.urlsafe_b64decode(qr_payload.encode("utf-8")).decode("utf-8")
        payload_data = json.loads(raw_payload)
    except (ValueError, json.JSONDecodeError):
        return None, "QR payload is not valid JSON/base64 data."

    required_fields = {"ticket_id", "expires_at", "signature"}
    if not required_fields.issubset(payload_data):
        return None, "QR payload is missing required fields."

    # Pop the signature before re-signing so we hash the same data as at creation.
    supplied_signature = payload_data.pop("signature")
    expected_signature = sign_payload(payload_data)

    # Constant-time comparison: prevents an attacker from measuring how many
    # characters of the signature are correct by timing the response.
    if not hmac.compare_digest(supplied_signature, expected_signature):
        return None, "QR signature does not match."

    payload_data["signature"] = supplied_signature

    # Dynamic QR: reject codes older than 90 seconds.
    # Tickets without qr_expires_at (created before this feature) still work.
    qr_expires_at_str = payload_data.get("qr_expires_at")
    if qr_expires_at_str:
        try:
            if utc_now() > from_iso(qr_expires_at_str):
                return None, "QR code has expired. Please refresh your ticket to get a new code."
        except ValueError:
            return None, "QR payload contains an invalid token expiry timestamp."

    return payload_data, None


def hash_qr_payload(qr_payload):
    return hashlib.sha256(qr_payload.encode("utf-8")).hexdigest()


def save_qr_code(ticket_id, qr_payload):
    file_name = f"{ticket_id}.png"
    output_path = os.path.join(current_app.config["QR_CODE_FOLDER"], file_name)
    image = qrcode.make(qr_payload)
    image.save(output_path)
    return f"/static/qrcodes/{file_name}"


def create_ticket(passenger_name, route, valid_minutes, passenger_id=None, initial_status="active", price=None):
    issued_at = utc_now()
    expires_at = issued_at + timedelta(minutes=valid_minutes)
    ticket_id = generate_ticket_id()
    qr_payload = build_qr_payload(ticket_id, expires_at)
    qr_code_path = save_qr_code(ticket_id, qr_payload)

    db = get_db()
    db.execute(
        """
        INSERT INTO tickets (
            ticket_id, passenger_name, route, issued_at, expires_at,
            qr_payload, qr_code_path, status, passenger_id, price
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            ticket_id,
            passenger_name,
            route,
            to_iso(issued_at),
            to_iso(expires_at),
            qr_payload,
            qr_code_path,
            initial_status,
            passenger_id,
            price,
        ),
    )
    db.commit()

    return {
        "ticket_id": ticket_id,
        "passenger_name": passenger_name,
        "route": route,
        "issued_at": to_iso(issued_at),
        "expires_at": to_iso(expires_at),
        "qr_payload": qr_payload,
        "qr_code_path": qr_code_path,
        "status": initial_status,
        "activated_at": None,
        "price": price,
    }


def count_recent_scans(ticket_id, now):
    if not ticket_id:
        return 0

    window_start = now - timedelta(minutes=REPEATED_SCAN_WINDOW_MINUTES)
    db = get_db()
    row = db.execute(
        """
        SELECT COUNT(*) AS scan_count
        FROM scan_logs
        WHERE ticket_id = ? AND scanned_at >= ?
        """,
        (ticket_id, to_iso(window_start)),
    ).fetchone()

    return row["scan_count"] if row else 0


def count_scanner_rejections(scanner_id, now):
    if not scanner_id:
        return 0

    window_start = now - timedelta(hours=1)
    db = get_db()
    row = db.execute(
        """
        SELECT COUNT(*) AS rejection_count
        FROM scan_logs
        WHERE scanner_id = ? AND result = 'rejected' AND scanned_at >= ?
        """,
        (scanner_id, to_iso(window_start)),
    ).fetchone()

    return row["rejection_count"] if row else 0


def get_recent_route_movement(ticket_id, current_route, now):
    if not ticket_id or not current_route:
        return None

    window_start = now - timedelta(minutes=ROUTE_MOVEMENT_WINDOW_MINUTES)
    db = get_db()
    row = db.execute(
        """
        SELECT scan_route, ticket_route, scanned_at, scanner_id, scanner_location
        FROM scan_logs
        WHERE ticket_id = ? AND scanned_at >= ?
        ORDER BY scanned_at DESC
        LIMIT 1
        """,
        (ticket_id, to_iso(window_start)),
    ).fetchone()

    if row is None:
        return None

    previous_route = row["scan_route"] or row["ticket_route"]
    if not previous_route or previous_route.casefold() == current_route.casefold():
        return None

    return dict(row)


def build_ai_features(
    now,
    recent_scan_count=0,
    duplicate_after_use=False,
    route_mismatch=False,
    invalid_qr=False,
    rejected_scan=False,
    scanner_context=None,
):
    scanner_context = scanner_context or {}
    hour_sin, hour_cos = hour_to_cyclic(now.hour)
    return {
        "scan_count_10m": recent_scan_count + 1,
        "duplicate_after_use": 1 if duplicate_after_use else 0,
        "route_mismatch": 1 if route_mismatch else 0,
        "invalid_qr": 1 if invalid_qr else 0,
        "rejected_scan": 1 if rejected_scan else 0,
        "hour_sin": hour_sin,
        "hour_cos": hour_cos,
        "scanner_rejections_1h": count_scanner_rejections(
            scanner_context.get("scanner_id"),
            now,
        ),
    }


def ai_scan_prediction(**feature_options):
    """Build the AI feature vector for this scan and run it through the model.

    Accepts the same keyword arguments as build_ai_features().
    Returns a dict with ai_is_anomaly, ai_risk_score, ai_raw_score, features.
    """
    features = build_ai_features(**feature_options)
    return predict_fraud_risk(features)


def log_scan(
    ticket_id,
    qr_payload,
    result,
    reason,
    scanned_at,
    ticket_route=None,
    scan_route=None,
    scanner_id=None,
    scanner_location=None,
    scanner_note=None,
    client_ip=None,
    user_agent=None,
    risk_score=0,
    is_suspicious=False,
    ai_risk_score=0,
    ai_is_anomaly=False,
):
    db = get_db()
    cursor = db.execute(
        """
        INSERT INTO scan_logs (
            ticket_id, qr_payload_hash, result, reason, scanned_at,
            ticket_route, scan_route, scanner_id, scanner_location,
            scanner_note, client_ip, user_agent, risk_score, is_suspicious,
            ai_risk_score, ai_is_anomaly
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            ticket_id,
            hash_qr_payload(qr_payload),
            result,
            reason,
            to_iso(scanned_at),
            ticket_route,
            scan_route,
            scanner_id,
            scanner_location,
            scanner_note,
            client_ip,
            user_agent,
            risk_score,
            1 if is_suspicious else 0,
            ai_risk_score,
            1 if ai_is_anomaly else 0,
        ),
    )

    return cursor.lastrowid


def log_fraud_event(ticket_id, scan_log_id, event_type, severity, description, evidence):
    db = get_db()
    db.execute(
        """
        INSERT INTO fraud_logs (
            ticket_id, scan_log_id, event_type, severity, description, evidence, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            ticket_id,
            scan_log_id,
            event_type,
            severity,
            description,
            json.dumps(evidence, sort_keys=True),
            to_iso(utc_now()),
        ),
    )


def build_fraud_event(ticket_id, event_type, severity, description, evidence):
    return {
        "ticket_id": ticket_id,
        "event_type": event_type,
        "severity": severity,
        "description": description,
        "evidence": evidence,
    }


def build_ai_fraud_event(ticket_id, ai_prediction):
    return build_fraud_event(
        ticket_id=ticket_id,
        event_type="ai_anomaly",
        severity="medium",
        description="The Isolation Forest model marked this scan behavior as unusual.",
        evidence={
            "ai_risk_score": ai_prediction["ai_risk_score"],
            "ai_raw_score": ai_prediction["ai_raw_score"],
            "features": ai_prediction["features"],
        },
    )


def commit_scan_with_optional_fraud(
    ticket_id,
    qr_payload,
    result,
    reason,
    scanned_at,
    ticket_route=None,
    scan_route=None,
    scanner_context=None,
    risk_score=0,
    is_suspicious=False,
    ai_prediction=None,
    fraud_event=None,
):
    scanner_context = scanner_context or {}
    scan_log_id = log_scan(
        ticket_id=ticket_id,
        qr_payload=qr_payload,
        result=result,
        reason=reason,
        scanned_at=scanned_at,
        ticket_route=ticket_route,
        scan_route=scan_route,
        scanner_id=scanner_context.get("scanner_id"),
        scanner_location=scanner_context.get("scanner_location"),
        scanner_note=scanner_context.get("scanner_note"),
        client_ip=scanner_context.get("client_ip"),
        user_agent=scanner_context.get("user_agent"),
        risk_score=risk_score,
        is_suspicious=is_suspicious,
        ai_risk_score=(ai_prediction or {}).get("ai_risk_score", 0),
        ai_is_anomaly=(ai_prediction or {}).get("ai_is_anomaly", False),
    )

    if fraud_event:
        log_fraud_event(scan_log_id=scan_log_id, **fraud_event)

    get_db().commit()
    return scan_log_id


def get_daily_trip_count(passenger_id: int) -> int:
    """Return how many first-scan trips this passenger has made today (UTC)."""
    if not passenger_id:
        return 0
    today = utc_now().strftime("%Y-%m-%d")
    db = get_db()
    row = db.execute(
        "SELECT trip_count FROM journey_caps WHERE passenger_id = ? AND cap_date = ?",
        (passenger_id, today),
    ).fetchone()
    return row["trip_count"] if row else 0


def increment_daily_trip_count(passenger_id: int) -> int:
    """Atomically increment today's trip count for a passenger and return the new total.

    Uses SQLite's UPSERT so this is safe against concurrent inserts.
    """
    if not passenger_id:
        return 0
    today = utc_now().strftime("%Y-%m-%d")
    now_iso = to_iso(utc_now())
    db = get_db()
    db.execute(
        """
        INSERT INTO journey_caps (passenger_id, cap_date, trip_count, updated_at)
        VALUES (?, ?, 1, ?)
        ON CONFLICT(passenger_id, cap_date) DO UPDATE SET
            trip_count = trip_count + 1,
            updated_at = excluded.updated_at
        """,
        (passenger_id, today, now_iso),
    )
    row = db.execute(
        "SELECT trip_count FROM journey_caps WHERE passenger_id = ? AND cap_date = ?",
        (passenger_id, today),
    ).fetchone()
    return row["trip_count"] if row else 1


def check_zone_access(ticket_route: str, scan_route: str):
    """Return (allowed: bool | None, reason: str | None).

    Three outcomes:
      (True,  None)   — ticket's zone covers the scan route; proceed normally.
      (False, reason) — zone violation; ticket's zone does NOT cover scan route.
      (None,  None)   — neither route is in the zone map; caller should fall
                        back to the legacy exact-match route_mismatch logic.
    """
    permitted = ZONE_PERMITS.get(ticket_route)

    if permitted is None:
        # Ticket route is not in the zone map (e.g. custom admin ticket) →
        # signal caller to use the old exact-match comparison.
        return None, None

    if scan_route not in _ALL_ZONE_ROUTES:
        # Scanner reports a route we don't recognise → also defer to caller.
        return None, None

    if scan_route in permitted:
        return True, None

    return False, (
        f"Zone violation: your '{ticket_route}' ticket does not cover "
        f"'{scan_route}' service. Please purchase the correct zone ticket."
    )


def validate_ticket(qr_payload, scanner_context=None):
    scanner_context = scanner_context or {}
    scan_route = scanner_context.get("scan_route")
    now = utc_now()

    payload_data, error = decode_qr_payload(qr_payload)
    if error:
        ai_prediction = ai_scan_prediction(
            now=now,
            invalid_qr=True,
            rejected_scan=True,
            scanner_context=scanner_context,
        )
        fraud_event = build_fraud_event(
            ticket_id=None,
            event_type="fake_ticket_injection",
            severity="high",
            description="A submitted QR payload failed cryptographic validation and may be a fake ticket.",
            evidence={"reason": error, "defense": "HMAC signature and payload structure validation"},
        )
        commit_scan_with_optional_fraud(
            ticket_id=None,
            qr_payload=qr_payload,
            result="rejected",
            reason=error,
            scanned_at=now,
            scan_route=scan_route,
            scanner_context=scanner_context,
            risk_score=max(90, ai_prediction["ai_risk_score"]),
            is_suspicious=True,
            ai_prediction=ai_prediction,
            fraud_event=fraud_event,
        )
        return False, error, None

    ticket_id = payload_data["ticket_id"]
    db = get_db()
    ticket = db.execute(
        "SELECT * FROM tickets WHERE ticket_id = ?",
        (ticket_id,),
    ).fetchone()

    if ticket is None:
        reason = "Ticket was not found in the database."
        ai_prediction = ai_scan_prediction(
            now=now,
            invalid_qr=False,
            rejected_scan=True,
            scanner_context=scanner_context,
        )
        fraud_event = build_fraud_event(
            ticket_id=ticket_id,
            event_type="unknown_ticket",
            severity="high",
            description="A signed QR referred to a ticket ID that is not stored.",
            evidence={"ticket_id": ticket_id},
        )
        commit_scan_with_optional_fraud(
            ticket_id=ticket_id,
            qr_payload=qr_payload,
            result="rejected",
            reason=reason,
            scanned_at=now,
            scan_route=scan_route,
            scanner_context=scanner_context,
            risk_score=max(85, ai_prediction["ai_risk_score"]),
            is_suspicious=True,
            ai_prediction=ai_prediction,
            fraud_event=fraud_event,
        )
        return False, reason, None

    ticket_route = ticket["route"]

    if ticket["status"] == "pending":
        reason = "Ticket is not yet activated."
        ai_prediction = ai_scan_prediction(now=now, rejected_scan=True, scanner_context=scanner_context)
        commit_scan_with_optional_fraud(
            ticket_id=ticket_id,
            qr_payload=qr_payload,
            result="rejected",
            reason=reason,
            scanned_at=now,
            ticket_route=ticket_route,
            scan_route=scan_route,
            scanner_context=scanner_context,
            risk_score=0,
            is_suspicious=False,
            ai_prediction=ai_prediction,
        )
        return False, reason, dict(ticket)

    if scan_route:
        zone_allowed, zone_reason = check_zone_access(ticket_route, scan_route)

        # Zone violation: e.g. AB-zone ticket scanned at an ABC-zone bus.
        # check_zone_access() returns False when both routes are known but the
        # ticket's zone doesn't cover this scanner.
        if zone_allowed is False:
            recent_scan_count = count_recent_scans(ticket_id, now)
            ai_prediction = ai_scan_prediction(
                now=now,
                recent_scan_count=recent_scan_count,
                route_mismatch=True,
                rejected_scan=True,
                scanner_context=scanner_context,
            )
            fraud_event = build_fraud_event(
                ticket_id=ticket_id,
                event_type="zone_violation",
                severity="high",
                description=(
                    "Passenger attempted to board a bus outside their ticket's fare zone. "
                    "This may indicate zone evasion or an incorrect ticket purchase."
                ),
                evidence={
                    "ticket_route": ticket_route,
                    "scan_route": scan_route,
                    "permitted_zones": sorted(ZONE_PERMITS.get(ticket_route, set())),
                },
            )
            commit_scan_with_optional_fraud(
                ticket_id=ticket_id,
                qr_payload=qr_payload,
                result="rejected",
                reason=zone_reason,
                scanned_at=now,
                ticket_route=ticket_route,
                scan_route=scan_route,
                scanner_context=scanner_context,
                risk_score=max(70, ai_prediction["ai_risk_score"]),
                is_suspicious=True,
                ai_prediction=ai_prediction,
                fraud_event=fraud_event,
            )
            return False, zone_reason, dict(ticket)

        # Route mismatch for non-zone routes (e.g. custom admin tickets).
        # check_zone_access() returns None when a route isn't in the zone map.
        if zone_allowed is None and scan_route.casefold() != ticket_route.casefold():
            reason = "Ticket route does not match the scanned bus route."
            recent_scan_count = count_recent_scans(ticket_id, now)
            route_movement = get_recent_route_movement(ticket_id, scan_route, now)
            ai_prediction = ai_scan_prediction(
                now=now,
                recent_scan_count=recent_scan_count,
                route_mismatch=True,
                rejected_scan=True,
                scanner_context=scanner_context,
            )
            event_type = "route_mismatch"
            severity = "medium"
            description = "A ticket was scanned on a different route."
            evidence = {"ticket_route": ticket_route, "scan_route": scan_route}

            if route_movement:
                event_type = "suspicious_route_movement"
                severity = "high"
                description = "One ticket appeared on different routes within a short time window."
                evidence.update({
                    "previous_route": route_movement["scan_route"] or route_movement["ticket_route"],
                    "previous_scan_time": route_movement["scanned_at"],
                    "window_minutes": ROUTE_MOVEMENT_WINDOW_MINUTES,
                })

                # used_at is set on first boarding — status stays 'active' by design
                # so that inspectors can re-scan the QR on the same bus.
                if ticket["used_at"] is not None:
                    event_type = "cloned_qr_route_movement"
                    severity = "critical"
                    description = "A used ticket appeared on another route, which suggests a cloned QR code."

            fraud_event = build_fraud_event(
                ticket_id=ticket_id,
                event_type=event_type,
                severity=severity,
                description=description,
                evidence=evidence,
            )
            commit_scan_with_optional_fraud(
                ticket_id=ticket_id,
                qr_payload=qr_payload,
                result="rejected",
                reason=reason,
                scanned_at=now,
                ticket_route=ticket_route,
                scan_route=scan_route,
                scanner_context=scanner_context,
                risk_score=max(65, ai_prediction["ai_risk_score"]),
                is_suspicious=True,
                ai_prediction=ai_prediction,
                fraud_event=fraud_event,
            )
            return False, reason, dict(ticket)

    expires_at = from_iso(ticket["expires_at"])

    if now > expires_at:
        reason = "Ticket has expired."
        recent_scan_count = count_recent_scans(ticket_id, now)
        ai_prediction = ai_scan_prediction(
            now=now,
            recent_scan_count=recent_scan_count,
            rejected_scan=True,
            scanner_context=scanner_context,
        )
        fraud_event = None
        if ai_prediction["ai_is_anomaly"]:
            fraud_event = build_ai_fraud_event(ticket_id, ai_prediction)

        db.execute(
            "UPDATE tickets SET status = ? WHERE ticket_id = ?",
            ("expired", ticket_id),
        )
        commit_scan_with_optional_fraud(
            ticket_id=ticket_id,
            qr_payload=qr_payload,
            result="rejected",
            reason=reason,
            scanned_at=now,
            ticket_route=ticket_route,
            scan_route=scan_route,
            scanner_context=scanner_context,
            risk_score=max(25, ai_prediction["ai_risk_score"]),
            is_suspicious=ai_prediction["ai_is_anomaly"],
            ai_prediction=ai_prediction,
            fraud_event=fraud_event,
        )
        return False, reason, dict(ticket)

    recent_scan_count = count_recent_scans(ticket_id, now)
    is_rapid_attack = recent_scan_count >= RAPID_SCAN_THRESHOLD

    if is_rapid_attack:
        reason = "Too many scans detected for this ticket."
        ai_prediction = ai_scan_prediction(
            now=now,
            recent_scan_count=recent_scan_count,
            duplicate_after_use=True,
            rejected_scan=True,
            scanner_context=scanner_context,
        )
        fraud_event = build_fraud_event(
            ticket_id=ticket_id,
            event_type="rapid_scan_attack",
            severity="critical",
            description="The same ticket was scanned too many times in a short period.",
            evidence={
                "recent_scan_count": recent_scan_count,
                "window_minutes": REPEATED_SCAN_WINDOW_MINUTES,
                "threshold": RAPID_SCAN_THRESHOLD,
            },
        )
        commit_scan_with_optional_fraud(
            ticket_id=ticket_id,
            qr_payload=qr_payload,
            result="rejected",
            reason=reason,
            scanned_at=now,
            ticket_route=ticket_route,
            scan_route=scan_route,
            scanner_context=scanner_context,
            risk_score=99,
            is_suspicious=True,
            ai_prediction=ai_prediction,
            fraud_event=fraud_event,
        )
        return False, reason, dict(ticket)

    if ticket["used_at"] is not None:
        first_scan = db.execute(
            """SELECT scan_route, scanner_id, scanner_location, scanned_at
               FROM scan_logs
               WHERE ticket_id = ? AND result = 'accepted'
               ORDER BY scanned_at ASC LIMIT 1""",
            (ticket_id,),
        ).fetchone()

        current_bus = scanner_context.get("scanner_location")
        first_bus = first_scan["scanner_location"] if first_scan else None

        if first_bus and current_bus and current_bus != first_bus:
            reason = "Ticket already used on a different bus."
            ai_prediction = ai_scan_prediction(
                now=now,
                recent_scan_count=recent_scan_count,
                duplicate_after_use=True,
                rejected_scan=True,
                scanner_context=scanner_context,
            )
            fraud_event = build_fraud_event(
                ticket_id=ticket_id,
                event_type="cloned_qr_route_movement",
                severity="critical",
                description="This ticket was already boarded on a different bus — possible shared or cloned QR.",
                evidence={
                    "first_bus": first_bus,
                    "current_bus": current_bus,
                    "first_scan_time": first_scan["scanned_at"],
                },
            )
            commit_scan_with_optional_fraud(
                ticket_id=ticket_id,
                qr_payload=qr_payload,
                result="rejected",
                reason=reason,
                scanned_at=now,
                ticket_route=ticket_route,
                scan_route=scan_route,
                scanner_context=scanner_context,
                risk_score=98,
                is_suspicious=True,
                ai_prediction=ai_prediction,
                fraud_event=fraud_event,
            )
            return False, reason, dict(ticket)

        if first_scan:
            location = first_scan["scanner_location"] or "unknown location"
            route = first_scan["scan_route"] or ticket_route
            time = first_scan["scanned_at"]
            reason = f"Ticket valid. First boarded on {route} at {location} at {time}."
        else:
            reason = "Ticket valid. Previously checked."

        ai_prediction = ai_scan_prediction(
            now=now,
            recent_scan_count=recent_scan_count,
            scanner_context=scanner_context,
        )
        commit_scan_with_optional_fraud(
            ticket_id=ticket_id,
            qr_payload=qr_payload,
            result="accepted",
            reason=reason,
            scanned_at=now,
            ticket_route=ticket_route,
            scan_route=scan_route,
            scanner_context=scanner_context,
            risk_score=max(5, ai_prediction["ai_risk_score"]),
            is_suspicious=False,
            ai_prediction=ai_prediction,
        )
        updated_ticket = db.execute(
            "SELECT * FROM tickets WHERE ticket_id = ?", (ticket_id,)
        ).fetchone()
        return True, reason, dict(updated_ticket)

    db.execute(
        "UPDATE tickets SET used_at = ? WHERE ticket_id = ? AND used_at IS NULL",
        (to_iso(now), ticket_id),
    )
    db.commit()

    # Count today's trips and grant a free ride if the daily cap is exceeded.
    passenger_id = ticket["passenger_id"]
    new_trip_count = increment_daily_trip_count(passenger_id)

    recent_scan_count = count_recent_scans(ticket_id, now)
    ai_prediction = ai_scan_prediction(
        now=now,
        recent_scan_count=recent_scan_count,
        scanner_context=scanner_context,
    )

    if new_trip_count > DAILY_TRIP_CAP:
        free_reason = (
            f"Free ride granted — daily cap of {DAILY_TRIP_CAP} trips reached. "
            f"Journey #{new_trip_count} today travels free."
        )
        commit_scan_with_optional_fraud(
            ticket_id=ticket_id,
            qr_payload=qr_payload,
            result="accepted",
            reason=free_reason,
            scanned_at=now,
            ticket_route=ticket_route,
            scan_route=scan_route,
            scanner_context=scanner_context,
            risk_score=0,
            is_suspicious=False,
            ai_prediction=ai_prediction,
            fraud_event=None,
        )
        updated_ticket = db.execute(
            "SELECT * FROM tickets WHERE ticket_id = ?", (ticket_id,)
        ).fetchone()
        return True, free_reason, dict(updated_ticket)

    fraud_event = None
    if ai_prediction["ai_is_anomaly"]:
        fraud_event = build_ai_fraud_event(ticket_id, ai_prediction)

    commit_scan_with_optional_fraud(
        ticket_id=ticket_id,
        qr_payload=qr_payload,
        result="accepted",
        reason="Ticket is valid.",
        scanned_at=now,
        ticket_route=ticket_route,
        scan_route=scan_route,
        scanner_context=scanner_context,
        risk_score=max(5, ai_prediction["ai_risk_score"]),
        is_suspicious=ai_prediction["ai_is_anomaly"],
        ai_prediction=ai_prediction,
        fraud_event=fraud_event,
    )

    updated_ticket = db.execute(
        "SELECT * FROM tickets WHERE ticket_id = ?",
        (ticket_id,),
    ).fetchone()

    return True, "Ticket is valid.", dict(updated_ticket)


def get_recent_scan_logs(limit=50):
    db = get_db()
    rows = db.execute(
        """
        SELECT *
        FROM scan_logs
        ORDER BY scanned_at DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    return [dict(row) for row in rows]


def get_recent_tickets(limit=100):
    db = get_db()
    rows = db.execute(
        """
        SELECT
            ticket_id, passenger_name, route, issued_at, expires_at,
            used_at, qr_code_path, status, created_at
        FROM tickets
        ORDER BY created_at DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    return [dict(row) for row in rows]


def get_recent_fraud_events(limit=100):
    db = get_db()
    rows = db.execute(
        """
        SELECT *
        FROM fraud_logs
        ORDER BY created_at DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    return [dict(row) for row in rows]


_SNAPSHOT_TABLES = [
    "admins",
    "passengers",
    "tickets",
    "scan_logs",
    "fraud_logs",
    "journey_caps",
]

_TABLE_META = {
    "admins": {
        "label": "Admins",
        "icon": "shield-lock",
        "category": "auth",
        "description": (
            "Staff accounts that can access the admin dashboard, scanner, and "
            "fraud detection tools. Passwords are stored as PBKDF2-SHA256 hashes "
            "— never in plaintext."
        ),
    },
    "passengers": {
        "label": "Passengers",
        "icon": "person-badge",
        "category": "auth",
        "description": (
            "Registered travellers who purchase and activate tickets. "
            "Authentication uses Werkzeug's generate_password_hash / "
            "check_password_hash (PBKDF2-SHA256 with a random salt)."
        ),
    },
    "tickets": {
        "label": "Tickets",
        "icon": "ticket-perforated",
        "category": "transit",
        "description": (
            "Every issued transit ticket. Each ticket carries a unique "
            "HMAC-SHA256 signed QR payload that rotates every 90 seconds, "
            "making screenshots and replay attacks ineffective."
        ),
    },
    "scan_logs": {
        "label": "Scan Logs",
        "icon": "upc-scan",
        "category": "security",
        "description": (
            "Complete audit trail of every QR scan attempt: accepted, rejected, "
            "and suspicious. Stores the Isolation Forest AI risk score and anomaly "
            "flag alongside the rule-based risk score for each event."
        ),
    },
    "fraud_logs": {
        "label": "Fraud Logs",
        "icon": "exclamation-triangle",
        "category": "security",
        "description": (
            "Security incidents surfaced by the rule-based engine (fake tickets, "
            "replay attacks, rapid scans, zone violations) and the Isolation Forest "
            "ML model. Each event links to its originating scan_log entry."
        ),
    },
    "journey_caps": {
        "label": "Journey Caps",
        "icon": "calendar-check",
        "category": "transit",
        "description": (
            "Daily trip counter per passenger (UTC date). Once a passenger reaches "
            "the cap (3 trips/day), further journeys are granted free — mirroring "
            "the London Oyster daily-cap model. Also helps flag account sharing."
        ),
    },
}


def get_database_snapshot(limit=40):
    db = get_db()
    tables = {}
    total_rows = 0
    total_indexes = 0

    for table_name in _SNAPSHOT_TABLES:
        # ── Column metadata (name, type, constraints) ─────────────────────────
        pragma_cols = db.execute(f"PRAGMA table_info({table_name})").fetchall()
        columns = [
            {
                "name": row["name"],
                "type": row["type"] or "TEXT",
                "notnull": bool(row["notnull"]),
                "pk": bool(row["pk"]),
                "default": row["dflt_value"],
            }
            for row in pragma_cols
        ]

        # ── Index metadata ────────────────────────────────────────────────────
        idx_rows = db.execute(f"PRAGMA index_list({table_name})").fetchall()
        indexes = [row["name"] for row in idx_rows]
        total_indexes += len(indexes)

        # ── Row count ─────────────────────────────────────────────────────────
        count_row = db.execute(f"SELECT COUNT(*) AS n FROM {table_name}").fetchone()
        row_count = count_row["n"]
        total_rows += row_count

        # ── Sample rows (most recent first) ───────────────────────────────────
        rows = db.execute(
            f"SELECT * FROM {table_name} ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()

        meta = _TABLE_META.get(table_name, {})
        tables[table_name] = {
            "label": meta.get("label", table_name),
            "icon": meta.get("icon", "table"),
            "category": meta.get("category", "other"),
            "description": meta.get("description", ""),
            "columns": columns,
            "indexes": indexes,
            "row_count": row_count,
            "rows": [dict(row) for row in rows],
        }

    return {
        "tables": tables,
        "table_order": _SNAPSHOT_TABLES,
        "stats": {
            "table_count": len(_SNAPSHOT_TABLES),
            "total_rows": total_rows,
            "total_indexes": total_indexes,
        },
    }


def get_ai_analytics():
    db = get_db()
    high_risk_scans = db.execute(
        """
        SELECT *
        FROM scan_logs
        WHERE ai_is_anomaly = 1 OR ai_risk_score >= 50
        ORDER BY ai_risk_score DESC, scanned_at DESC
        LIMIT 25
        """
    ).fetchall()
    average_by_route = db.execute(
        """
        SELECT
            COALESCE(scan_route, ticket_route, 'unknown') AS route,
            COUNT(*) AS scan_count,
            COALESCE(ROUND(AVG(ai_risk_score), 2), 0) AS average_ai_risk
        FROM scan_logs
        GROUP BY COALESCE(scan_route, ticket_route, 'unknown')
        ORDER BY average_ai_risk DESC, scan_count DESC
        LIMIT 10
        """
    ).fetchall()
    return {
        "high_risk_scans": [dict(row) for row in high_risk_scans],
        "average_by_route": [dict(row) for row in average_by_route],
    }


def get_suspicious_activity(limit=25):
    db = get_db()
    rows = db.execute(
        """
        SELECT *
        FROM scan_logs
        WHERE is_suspicious = 1 OR ai_is_anomaly = 1 OR result = 'rejected'
        ORDER BY risk_score DESC, ai_risk_score DESC, scanned_at DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    return [dict(row) for row in rows]


def get_dashboard_analytics():
    db = get_db()

    daily_scans = db.execute(
        """
        SELECT
            substr(scanned_at, 1, 10) AS scan_date,
            SUM(CASE WHEN result = 'accepted' THEN 1 ELSE 0 END) AS accepted,
            SUM(CASE WHEN result = 'rejected' THEN 1 ELSE 0 END) AS rejected,
            COUNT(*) AS total
        FROM scan_logs
        GROUP BY substr(scanned_at, 1, 10)
        ORDER BY scan_date ASC
        LIMIT 14
        """
    ).fetchall()

    risk_buckets = db.execute(
        """
        SELECT
            SUM(CASE WHEN ai_risk_score BETWEEN 0 AND 24 THEN 1 ELSE 0 END) AS low,
            SUM(CASE WHEN ai_risk_score BETWEEN 25 AND 49 THEN 1 ELSE 0 END) AS medium,
            SUM(CASE WHEN ai_risk_score BETWEEN 50 AND 74 THEN 1 ELSE 0 END) AS high,
            SUM(CASE WHEN ai_risk_score >= 75 THEN 1 ELSE 0 END) AS critical
        FROM scan_logs
        """
    ).fetchone()

    route_activity = db.execute(
        """
        SELECT
            COALESCE(scan_route, ticket_route, 'unknown') AS route,
            COUNT(*) AS total_scans,
            SUM(CASE WHEN is_suspicious = 1 OR ai_is_anomaly = 1 THEN 1 ELSE 0 END) AS suspicious_scans
        FROM scan_logs
        GROUP BY COALESCE(scan_route, ticket_route, 'unknown')
        ORDER BY suspicious_scans DESC, total_scans DESC
        LIMIT 8
        """
    ).fetchall()

    latest_alerts = db.execute(
        """
        SELECT *
        FROM fraud_logs
        ORDER BY created_at DESC
        LIMIT 6
        """
    ).fetchall()

    attack_events = db.execute(
        """
        SELECT event_type, COUNT(*) AS count
        FROM fraud_logs
        WHERE event_type IN (
            'fake_ticket_injection',
            'unknown_ticket',
            'rapid_scan_attack',
            'cloned_qr_route_movement',
            'suspicious_route_movement',
            'zone_violation',
            'route_mismatch'
        )
        GROUP BY event_type
        ORDER BY count DESC
        """
    ).fetchall()

    return {
        "daily_scans": [dict(row) for row in daily_scans],
        "ai_risk_buckets": dict(risk_buckets) if risk_buckets else {},
        "route_activity": [dict(row) for row in route_activity],
        "latest_alerts": [dict(row) for row in latest_alerts],
        "attack_events": [dict(row) for row in attack_events],
        "suspicious_activity": get_suspicious_activity(),
    }


def get_fraud_statistics():
    db = get_db()
    totals = db.execute(
        """
        SELECT
            COUNT(*) AS total_scans,
            SUM(CASE WHEN result = 'accepted' THEN 1 ELSE 0 END) AS accepted_scans,
            SUM(CASE WHEN result = 'rejected' THEN 1 ELSE 0 END) AS rejected_scans,
            SUM(CASE WHEN is_suspicious = 1 THEN 1 ELSE 0 END) AS suspicious_scans,
            SUM(CASE WHEN ai_is_anomaly = 1 THEN 1 ELSE 0 END) AS ai_anomalies,
            COALESCE(ROUND(AVG(risk_score), 2), 0) AS average_risk_score,
            COALESCE(ROUND(AVG(ai_risk_score), 2), 0) AS average_ai_risk_score
        FROM scan_logs
        """
    ).fetchone()

    fraud_total = db.execute("SELECT COUNT(*) AS count FROM fraud_logs").fetchone()
    attack_total = db.execute(
        """
        SELECT COUNT(*) AS count
        FROM fraud_logs
        WHERE event_type IN (
            'fake_ticket_injection',
            'unknown_ticket',
            'rapid_scan_attack',
            'cloned_qr_route_movement',
            'suspicious_route_movement',
            'zone_violation',
            'route_mismatch'
        )
        """
    ).fetchone()
    by_event_type = db.execute(
        """
        SELECT event_type, COUNT(*) AS count
        FROM fraud_logs
        GROUP BY event_type
        ORDER BY count DESC
        """
    ).fetchall()
    by_route = db.execute(
        """
        SELECT COALESCE(scan_route, ticket_route, 'unknown') AS route, COUNT(*) AS count
        FROM scan_logs
        WHERE is_suspicious = 1
        GROUP BY COALESCE(scan_route, ticket_route, 'unknown')
        ORDER BY count DESC
        """
    ).fetchall()
    recent_events = db.execute(
        """
        SELECT *
        FROM fraud_logs
        ORDER BY created_at DESC
        LIMIT 10
        """
    ).fetchall()

    # Fraud events grouped by day — last 14 days (used for timeline chart).
    by_day = db.execute(
        """
        SELECT substr(created_at, 1, 10) AS day, COUNT(*) AS count
        FROM fraud_logs
        GROUP BY substr(created_at, 1, 10)
        ORDER BY day ASC
        LIMIT 14
        """
    ).fetchall()

    # Fraud events grouped by severity (critical / high / medium / low).
    by_severity = db.execute(
        """
        SELECT severity, COUNT(*) AS count
        FROM fraud_logs
        GROUP BY severity
        ORDER BY count DESC
        """
    ).fetchall()

    # Events still open (unresolved).
    open_events = db.execute(
        "SELECT COUNT(*) AS count FROM fraud_logs WHERE status = 'open'"
    ).fetchone()

    # Events created today (UTC date comparison).
    today_events = db.execute(
        """
        SELECT COUNT(*) AS count
        FROM fraud_logs
        WHERE substr(created_at, 1, 10) = date('now')
        """
    ).fetchone()

    return {
        "total_scans": totals["total_scans"] or 0,
        "accepted_scans": totals["accepted_scans"] or 0,
        "rejected_scans": totals["rejected_scans"] or 0,
        "suspicious_scans": totals["suspicious_scans"] or 0,
        "ai_anomalies": totals["ai_anomalies"] or 0,
        "average_risk_score": totals["average_risk_score"] or 0,
        "average_ai_risk_score": totals["average_ai_risk_score"] or 0,
        "fraud_events": fraud_total["count"] or 0,
        "attack_events": attack_total["count"] or 0,
        "open_fraud_events": open_events["count"] or 0,
        "today_fraud_events": today_events["count"] or 0,
        "fraud_by_event_type": [dict(row) for row in by_event_type],
        "fraud_by_day": [dict(row) for row in by_day],
        "fraud_by_severity": [dict(row) for row in by_severity],
        "suspicious_scans_by_route": [dict(row) for row in by_route],
        "recent_fraud_events": [dict(row) for row in recent_events],
    }
