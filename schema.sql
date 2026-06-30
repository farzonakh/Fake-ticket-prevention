-- Admin accounts: staff who can access the admin dashboard, scanner, and fraud tools.
-- Passwords are stored as Werkzeug PBKDF2-SHA256 hashes (never plaintext).
CREATE TABLE IF NOT EXISTS admins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'admin',   -- 'admin' | 'superadmin' | 'inspector'
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_admins_email ON admins(email);

-- Passenger accounts: registered travellers who buy and activate tickets.
CREATE TABLE IF NOT EXISTS passengers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_passengers_email ON passengers(email);

CREATE TABLE IF NOT EXISTS tickets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id TEXT NOT NULL UNIQUE,
    passenger_name TEXT NOT NULL,
    route TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    activated_at TEXT,
    qr_payload TEXT NOT NULL,
    qr_code_path TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    passenger_id INTEGER REFERENCES passengers(id),
    price TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_tickets_ticket_id ON tickets(ticket_id);
CREATE INDEX IF NOT EXISTS idx_tickets_status ON tickets(status);

-- Day 2: every QR scan is stored here, including failed and suspicious scans.
-- These fields are intentionally useful for future AI anomaly detection:
-- time, route, scanner identity/location, result, risk score, and client metadata.
CREATE TABLE IF NOT EXISTS scan_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id TEXT,
    qr_payload_hash TEXT,
    result TEXT NOT NULL,
    reason TEXT NOT NULL,
    scanned_at TEXT NOT NULL,
    ticket_route TEXT,
    scan_route TEXT,
    scanner_id TEXT,
    scanner_location TEXT,
    scanner_note TEXT,
    client_ip TEXT,
    user_agent TEXT,
    risk_score INTEGER NOT NULL DEFAULT 0,
    is_suspicious INTEGER NOT NULL DEFAULT 0,
    ai_risk_score INTEGER NOT NULL DEFAULT 0,
    ai_is_anomaly INTEGER NOT NULL DEFAULT 0,
    ai_model_version TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_scan_logs_ticket_id ON scan_logs(ticket_id);
CREATE INDEX IF NOT EXISTS idx_scan_logs_scanned_at ON scan_logs(scanned_at);
CREATE INDEX IF NOT EXISTS idx_scan_logs_scan_route ON scan_logs(scan_route);
CREATE INDEX IF NOT EXISTS idx_scan_logs_suspicious ON scan_logs(is_suspicious);

-- Fraud events are higher-level security records created from suspicious scans.
-- A single scan can produce one fraud event, making it easy for an admin or
-- future ML pipeline to separate normal activity from security incidents.
CREATE TABLE IF NOT EXISTS fraud_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id TEXT,
    scan_log_id INTEGER,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    description TEXT NOT NULL,
    evidence TEXT,
    created_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    FOREIGN KEY (scan_log_id) REFERENCES scan_logs(id)
);

CREATE INDEX IF NOT EXISTS idx_fraud_logs_ticket_id ON fraud_logs(ticket_id);
CREATE INDEX IF NOT EXISTS idx_fraud_logs_event_type ON fraud_logs(event_type);
CREATE INDEX IF NOT EXISTS idx_fraud_logs_created_at ON fraud_logs(created_at);
CREATE INDEX IF NOT EXISTS idx_fraud_logs_status ON fraud_logs(status);

-- Legacy table kept so existing databases are not broken on restart.
-- All scan data is written exclusively to scan_logs. This table is no longer written to.
CREATE TABLE IF NOT EXISTS validation_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id TEXT,
    result TEXT NOT NULL,
    reason TEXT NOT NULL,
    scanned_at TEXT NOT NULL,
    scanner_note TEXT
);

CREATE INDEX IF NOT EXISTS idx_validation_logs_ticket_id ON validation_logs(ticket_id);

-- Journey caps: counts how many trips each passenger has taken on a given UTC date.
-- Incremented once per valid first-scan acceptance. Used to enforce the daily trip cap
-- and detect potential ticket-sharing (cap_exceeded fraud event).
CREATE TABLE IF NOT EXISTS journey_caps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    passenger_id INTEGER NOT NULL REFERENCES passengers(id),
    cap_date TEXT NOT NULL,           -- YYYY-MM-DD UTC
    trip_count INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(passenger_id, cap_date)
);

CREATE INDEX IF NOT EXISTS idx_journey_caps_passenger_date ON journey_caps(passenger_id, cap_date);
