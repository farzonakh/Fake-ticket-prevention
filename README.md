# Fake Ticket Detection for Bus Transportation

A fraud detection system for bus ticketing that combines cryptographic security, machine learning anomaly detection, real-time monitoring, and a secure admin dashboard. Built with Flask for the Messina urban bus network.

## Overview

This system generates cryptographically signed QR-code tickets, monitors every scan for suspicious patterns, and uses an Isolation Forest AI model to detect behavioural anomalies that rule-based checks alone might miss. Administrators get a live dashboard with real-time fraud alerts, analytics charts, and a complete audit trail. Passengers get a self-service portal with rotating QR codes, zone-aware ticketing, and a daily journey counter.

## Key Features

**Phase 1 — Core Security**
- **Cryptographic Ticket Signing** — HMAC-SHA256 signed QR payloads; any tampering is detected at scan time
- **AI Anomaly Detection** — Isolation Forest model scores each scan 0–100 for fraud risk
- **Live Fraud Alerts** — Admin dashboard polls for new fraud events every 5 seconds with toast notifications
- **Rate Limiting & CSRF Protection** — Pure-Python brute-force lockout and CSRF token validation on all forms
- **Email Notifications** — Ticket confirmation and activation emails with embedded QR code (Gmail SMTP)
- **Attack Simulations** — Built-in test suite for replay, injection, cloning, and rapid-scan attacks

**Phase 2 — Transit System Improvements**
- **Dynamic QR Codes** — QR tokens rotate every 90 seconds (HMAC re-signed each time); a photographed or shared QR is worthless after it expires. Inspired by Chinese/South Korean transit systems.
- **Fare Zone Enforcement** — Zone hierarchy check (`ABC zone ⊇ AB zone`); an AB-zone ticket on an ABC-zone bus logs a `zone_violation` fraud event and is rejected. ABC-zone tickets are correctly accepted on AB-zone buses.
- **Journey Capping** — Daily trip counter per passenger (cap = 3). Exceeding the cap triggers a soft `cap_exceeded` fraud event for security review — inspired by the London Oyster daily cap model.
- **Passenger Trip Widget** — Dashboard shows "X / 3 trips today" with a colour-coded progress bar.

## Project Structure

```text
fake-ticket-detection/
├── app.py                              # Flask application entry point
├── schema.sql                          # SQLite schema (5 tables, all indexed)
├── requirements.txt                    # Python dependencies
├── .env.example                        # Environment variable setup guide
├── README.md                           # This file
├── uml_diagrams.html                   # Interactive UML: Use Case, Class, Sequence, State
│
├── data/
│   └── scan_training_data.csv          # Training data for the AI model
│
├── instance/
│   ├── tickets.sqlite                  # SQLite database (auto-created)
│   └── isolation_forest_model.joblib   # Trained ML model (auto-created)
│
├── scripts/
│   └── train_ai_model.py               # Standalone AI model training script
│
├── static/
│   ├── css/
│   │   └── admin_dashboard.css         # Dashboard styles + toast/live-dot animations
│   ├── js/
│   │   └── admin_dashboard.js          # Fraud poller, Chart.js charts, toast notifications
│   └── qrcodes/                        # Generated QR code images
│
├── tests/
│   ├── test_ticket_hmac.py             # HMAC signing unit tests          (6 tests)
│   ├── test_security.py                # Rate limiter + CSRF unit tests   (14 tests)
│   ├── test_api.py                     # Flask API smoke tests             (10 tests)
│   ├── test_dynamic_qr.py             # Dynamic QR rotation tests ★       (8 tests)
│   ├── test_zone_enforcement.py        # Fare zone hierarchy tests ★      (13 tests)
│   └── test_journey_cap.py             # Journey cap logic tests ★        (18 tests)
│
└── ticket_system/
    ├── __init__.py                     # App factory, error handlers, CSRF global
    ├── config.py                       # Config: secret key, mail, session cookie flags
    ├── database.py                     # SQLite connection, schema init, safe migrations
    ├── security.py                     # Rate limiting + CSRF (pure Python, no dependencies)
    ├── routes.py                       # Admin routes and API endpoints
    ├── passenger_routes.py             # Passenger routes (register, buy, activate, refresh-qr)
    ├── ticket_service.py               # Ticket creation, QR signing, validation, zone + cap logic
    ├── ai_model.py                     # Isolation Forest training and prediction
    ├── email_service.py                # Gmail SMTP email sender (background thread)
    ├── attack_simulator.py             # Security attack simulation scenarios
    └── templates/
        ├── base.html                   # Shared layout (POST logout, CSRF)
        ├── login.html                  # Admin login (CSRF protected)
        ├── register.html               # Passenger registration
        ├── admin_dashboard.html        # Live fraud monitoring dashboard
        ├── fraud.html                  # Fraud event feed + analytics charts
        ├── tickets.html                # Ticket registry and QR preview
        ├── scanner.html                # Live QR validation interface
        ├── ai_analytics.html           # AI model metadata and risk analytics
        ├── database.html               # Visual database table viewer
        ├── zone_map.html               # Messina bus zone map (public)
        ├── errors/
        │   ├── 404.html
        │   ├── 429.html                # Rate limit exceeded
        │   └── 500.html
        └── passenger/
            ├── login.html
            ├── register.html
            └── dashboard.html          # Passenger ticket portal (QR timer, trip counter)
```

## Getting Started

### Prerequisites

```bash
python3 -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

### Environment Variables (optional — for email)

Copy `.env.example` to `.env` and fill in your Gmail App Password to enable email notifications. Email is disabled gracefully if these are not set.

```bash
MAIL_SENDER=your@gmail.com
MAIL_PASSWORD=your_app_password
```

### Run

```bash
flask --app app init-db   # Create the database (first run only)
flask --app app run --debug
```

Open `http://127.0.0.1:5000`.

**Admin login:** `unimegraduate@gmail.com` / `graduateonoctober`

### Run the Tests

```bash
python -m unittest discover tests -v
```

The pure-Python test suites (`test_ticket_hmac`, `test_dynamic_qr`, `test_zone_enforcement`, `test_journey_cap`) require no Flask installation and can be run standalone. `test_security` and `test_api` require a virtual environment with Flask installed.

---

## Security Architecture

### Cryptographic Ticket Signing

Every ticket's QR payload is signed with HMAC-SHA256 using a server-side secret key. The payload is base64-encoded JSON containing the ticket ID, expiry timestamp, and signature. Any modification — changing the ticket ID, forging a route, extending expiry — invalidates the signature and the ticket is rejected at scan time.

### Dynamic QR Codes (Phase 2)

Each QR code now contains two expiry timestamps: `expires_at` (the ticket's full lifetime, set at purchase) and `qr_expires_at` (90 seconds from the moment the QR was generated). The HMAC signature covers both fields.

At scan time, `decode_qr_payload()` checks `qr_expires_at` after verifying the HMAC. An expired QR is rejected even if the ticket itself is still valid — the passenger must refresh to get a new one. The passenger dashboard auto-refreshes at 10 seconds remaining.

This prevents replay attacks where someone photographs or screenshots a QR and tries to use it later. Legacy tickets without `qr_expires_at` are still accepted for backward compatibility.

### Fare Zone Enforcement (Phase 2)

Zone hierarchy for the Messina network:

```
ABC zone ticket → valid on AB-zone and ABC-zone buses
AB  zone ticket → valid on AB-zone buses ONLY
```

The `check_zone_access()` function consults a `ZONE_PERMITS` dictionary. If the ticket's zone does not cover the scanner's zone, the scan is rejected and a `zone_violation` fraud event is logged. Routes outside the zone map fall back to the previous exact-match logic for backward compatibility.

### Journey Capping (Phase 2)

A `journey_caps` table tracks daily first-scan boardings per passenger (indexed on `(passenger_id, cap_date)`). On each first-scan acceptance, `increment_daily_trip_count()` performs an atomic SQLite UPSERT. If the new count exceeds `DAILY_TRIP_CAP = 3`, a `cap_exceeded` fraud event (severity: medium) is logged and the security team reviews. The passenger is still allowed to board — this is a soft cap.

### Rate Limiting

Login attempts are tracked per IP address using an in-memory sliding-window counter. After 5 failed attempts within 15 minutes the IP is locked out. Implemented in `security.py` using only the Python standard library.

### CSRF Protection

All state-changing forms include a hidden CSRF token generated with `secrets.token_hex(32)` and stored in the server-side session. Submissions are validated using `hmac.compare_digest()` to prevent timing attacks. Logout is POST-only — the `<img src="/logout">` CSRF attack is blocked.

### Session Cookie Hardening

Session cookies are set with `HttpOnly=True` and `SameSite=Lax`. `Secure=True` should be enabled when deploying over HTTPS.

---

## Machine Learning Anomaly Detection

The system uses scikit-learn's Isolation Forest algorithm (unsupervised, `contamination=0.05`) to detect unusual scan patterns that may evade rule-based checks.

### Features used by the model

| Feature | Description |
|---|---|
| `scan_count_10m` | How many times this ticket was scanned in the last 10 minutes |
| `duplicate_after_use` | Whether the ticket was already marked as used |
| `route_mismatch` | Whether the scan route differs from the ticket's assigned route |
| `invalid_qr` | Whether the QR payload failed HMAC validation |
| `rejected_scan` | Whether this scan was rejected by rule-based checks |
| `hour_sin` / `hour_cos` | Cyclic encoding of the hour of day |
| `scanner_rejections_1h` | Recent rejection count from the same scanner device |

### Train the model

```bash
python3 scripts/train_ai_model.py
# or via the admin dashboard: Admin → AI Analytics → Retrain
```

---

## Database Schema

Five tables store the complete audit trail:

| Table | Purpose |
|---|---|
| `passengers` | Registered passenger accounts |
| `tickets` | All issued tickets with status, QR payload, and qr_expires_at |
| `scan_logs` | Every scan attempt with rule-based and AI risk scores |
| `fraud_logs` | Higher-level fraud events derived from suspicious scans |
| `journey_caps` ★ | Daily trip counts per passenger (Phase 2) |

Indexes are defined on all columns used in `WHERE` and `ORDER BY` clauses. The `journey_caps` table has a unique index on `(passenger_id, cap_date)` to make the UPSERT atomic.

### Ticket lifecycle

A ticket starts as `pending` after purchase. The passenger activates it (status → `active`) after 60 seconds. The first valid scan sets `used_at` and increments the daily journey cap; subsequent scans on the same bus are still accepted. The ticket moves to `expired` when `expires_at` is reached.

---

## Admin Dashboard Pages

| Route | Description |
|---|---|
| `/admin/dashboard` | Executive overview — metrics, live fraud feed, scan charts |
| `/admin/tickets` | Ticket registry — create tickets, preview QR codes |
| `/admin/scanner` | Live QR validation interface for inspectors |
| `/admin/fraud` | Fraud event feed with timeline and severity charts |
| `/admin/ai` | AI model metadata and high-risk scan analytics |
| `/admin/database` | Visual preview of all database tables |

---

## Fraud Detection Rules

| Trigger | Event type | Severity |
|---|---|---|
| Invalid HMAC signature | `fake_ticket_injection` | High |
| Ticket ID not in database | `unknown_ticket` | High |
| Route mismatch (unknown routes) | `route_mismatch` | Medium |
| Same ticket on different route within 30 min | `suspicious_route_movement` | High |
| Used ticket scanned on a different bus | `cloned_qr_route_movement` | Critical |
| 5+ scans of same ticket within 10 min | `rapid_scan_attack` | Critical |
| Lower-zone ticket on higher-zone bus ★ | `zone_violation` | High |
| Daily trip count exceeds cap of 3 ★ | `cap_exceeded` | Medium |
| AI model flags scan as anomalous | `ai_anomaly` | Medium |

★ Added in Phase 2.

---

## Software Engineering Design

### Blueprint architecture

The application uses Flask Blueprints to separate concerns:

- `ticket_routes` — admin interface, API endpoints, fraud monitoring
- `passenger` — passenger registration, ticket purchase, activation, QR refresh

### Module responsibilities

| Module | Responsibility |
|---|---|
| `security.py` | Rate limiting and CSRF — pure Python, no external dependencies |
| `ticket_service.py` | All ticket business logic: creation, signing, validation, zone checks, journey caps, fraud logging |
| `ai_model.py` | Isolation Forest training and prediction |
| `email_service.py` | SMTP email sending in background daemon threads |
| `database.py` | SQLite connection management, schema initialisation, safe `ALTER TABLE` migrations |

### Key design decisions

- **No external security libraries** — rate limiting, CSRF, and HMAC signing are written from scratch so every mechanism can be explained and tested independently.
- **Dynamic QR separation of concerns** — `expires_at` (ticket lifetime) and `qr_expires_at` (token window) are separate fields. This lets a ticket remain valid while its QR codes rotate every 90 seconds without any DB status change.
- **Soft journey cap** — exceeding the daily cap logs a fraud event but does not block boarding. This matches real transit operator practice: automated hard-blocks create customer service incidents; human review is preferred.
- **Zone hierarchy as a lookup table** — `ZONE_PERMITS` is a plain dict that maps each ticket route to the frozenset of scanner routes it permits. Adding a new zone means adding one line to the dict, not modifying validation logic.
- **Atomic UPSERT for journey caps** — `INSERT ... ON CONFLICT DO UPDATE` is a single SQLite statement, avoiding race conditions without application-level locking.
- **Email never blocks HTTP** — all SMTP calls run in daemon threads; a failed email delivery never causes an HTTP error response.
- **Fail-closed validation** — if any step of ticket validation fails (bad signature, expired QR token, zone violation) the ticket is rejected and the event is logged.
- **Defence in depth** — HMAC + QR token expiry + zone enforcement + journey cap + AI scoring are independent layers; bypassing one does not bypass the others.

### Test suite

| File | Tests | Requires Flask |
|---|---|---|
| `test_ticket_hmac.py` | 6 | No |
| `test_dynamic_qr.py` | 8 | No |
| `test_zone_enforcement.py` | 13 | No |
| `test_journey_cap.py` | 18 | No |
| `test_security.py` | 14 | Yes |
| `test_api.py` | 10 | Yes |
| **Total** | **69** | |

---

## Requirements

```
Flask==3.0.3
qrcode[pil]==7.4.2
scikit-learn==1.8.0
joblib==1.5.3
```

## License

MIT License
