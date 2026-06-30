"""
email_service.py — sends ticket confirmation emails via Gmail SMTP.

No external libraries required — uses only Python's built-in:
  smtplib   (SMTP connection)
  ssl       (TLS wrapping)
  email.*   (MIME message construction)
  threading (non-blocking background send)
  base64    (QR code path handling)

Configuration (set as environment variables before running Flask):
  MAIL_SENDER   — the Gmail address to send from, e.g. transitsec.demo@gmail.com
  MAIL_PASSWORD — a Gmail App Password (NOT your login password).
                  Create one at: myaccount.google.com → Security → App passwords

If either variable is missing, email sending is silently disabled so the
app works perfectly in demo / offline mode too.
"""

import ssl
import smtplib
import threading
from email.mime.image import MIMEImage
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path

_SMTP_HOST = "smtp.gmail.com"
_SMTP_PORT = 465          # SSL — no STARTTLS needed


# ── Internal helpers ──────────────────────────────────────────────────────────

def _build_purchase_email(sender: str, to: str, name: str, ticket: dict) -> MIMEMultipart:
    """Plain confirmation email sent right after purchase (QR not yet active)."""
    msg = MIMEMultipart("alternative")
    msg["Subject"] = f"TransitSec — Ticket purchase confirmed ({ticket['ticket_id'][:12]})"
    msg["From"]    = f"TransitSec <{sender}>"
    msg["To"]      = to

    html = f"""
    <html><body style="background:#0f172a;color:#e2e8f0;font-family:Arial,sans-serif;padding:32px;">
      <div style="max-width:520px;margin:0 auto;">
        <div style="text-align:center;margin-bottom:28px;">
          <span style="font-size:2.5rem;">🛡️</span>
          <h1 style="color:#38bdf8;margin:8px 0 4px;">TransitSec</h1>
          <p style="color:#64748b;margin:0;">Bus Ticket Verification System</p>
        </div>

        <div style="background:#1e293b;border:1px solid #334155;border-radius:12px;padding:24px;margin-bottom:20px;">
          <h2 style="color:#f1f5f9;margin:0 0 16px;">Purchase confirmed ✓</h2>
          <p style="color:#94a3b8;margin:0 0 20px;">
            Hi <strong style="color:#e2e8f0;">{name}</strong>, your ticket has been purchased.
            It will be ready to use <strong style="color:#38bdf8;">60 seconds</strong> after purchase.
          </p>

          <table style="width:100%;border-collapse:collapse;">
            <tr>
              <td style="padding:8px 0;color:#64748b;font-size:0.85rem;">Ticket ID</td>
              <td style="padding:8px 0;color:#e2e8f0;font-family:monospace;font-size:0.85rem;">{ticket['ticket_id']}</td>
            </tr>
            <tr>
              <td style="padding:8px 0;color:#64748b;font-size:0.85rem;">Zone / Route</td>
              <td style="padding:8px 0;color:#e2e8f0;">{ticket['route']}</td>
            </tr>
            <tr>
              <td style="padding:8px 0;color:#64748b;font-size:0.85rem;">Price paid</td>
              <td style="padding:8px 0;color:#34d399;font-weight:bold;">€ {ticket.get('price', '—')}</td>
            </tr>
            <tr>
              <td style="padding:8px 0;color:#64748b;font-size:0.85rem;">Valid for</td>
              <td style="padding:8px 0;color:#e2e8f0;">{ticket.get('valid_minutes', 60)} minutes after activation</td>
            </tr>
            <tr>
              <td style="padding:8px 0;color:#64748b;font-size:0.85rem;">Expires at</td>
              <td style="padding:8px 0;color:#e2e8f0;">{ticket.get('expires_at', '—')}</td>
            </tr>
          </table>
        </div>

        <div style="background:#1e3a5f;border:1px solid #1e40af;border-radius:10px;padding:16px;margin-bottom:20px;">
          <p style="margin:0;color:#93c5fd;font-size:0.9rem;">
            <strong>⏱ Next step:</strong> Open your dashboard, wait for the 60-second countdown,
            then tap <em>Activate Ticket</em>. A second email with your QR code will arrive immediately.
          </p>
        </div>

        <p style="color:#475569;font-size:0.8rem;text-align:center;">
          This is an automated message from TransitSec · Messina Bus Verification System
        </p>
      </div>
    </body></html>
    """
    msg.attach(MIMEText(html, "html"))
    return msg


def _build_activation_email(
    sender: str,
    to: str,
    name: str,
    ticket: dict,
    qr_bytes: bytes | None,
) -> MIMEMultipart:
    """
    Full QR ticket email sent when the ticket becomes active.
    The QR code is embedded inline (Content-ID) so it renders
    inside the email body without needing an external URL.
    """
    msg = MIMEMultipart("related")
    msg["Subject"] = f"TransitSec — Your active ticket QR ({ticket['ticket_id'][:12]})"
    msg["From"]    = f"TransitSec <{sender}>"
    msg["To"]      = to

    has_qr = qr_bytes is not None

    html = f"""
    <html><body style="background:#0f172a;color:#e2e8f0;font-family:Arial,sans-serif;padding:32px;">
      <div style="max-width:520px;margin:0 auto;">
        <div style="text-align:center;margin-bottom:28px;">
          <span style="font-size:2.5rem;">🛡️</span>
          <h1 style="color:#38bdf8;margin:8px 0 4px;">TransitSec</h1>
          <p style="color:#64748b;margin:0;">Bus Ticket Verification System</p>
        </div>

        <div style="background:#1e293b;border:1px solid #334155;border-radius:12px;padding:24px;margin-bottom:20px;">
          <h2 style="color:#34d399;margin:0 0 4px;">🎟 Ticket activated!</h2>
          <p style="color:#94a3b8;margin:0 0 20px;">
            Hi <strong style="color:#e2e8f0;">{name}</strong>! Show this QR code to the bus controller.
          </p>

          {"<div style='text-align:center;margin:20px 0;'><img src='cid:qr_code' style='width:220px;height:220px;border-radius:12px;border:3px solid #334155;background:#fff;' alt='Ticket QR Code'></div>" if has_qr else "<p style='color:#f59e0b;text-align:center;'>QR code image not available — use the dashboard.</p>"}

          <table style="width:100%;border-collapse:collapse;">
            <tr>
              <td style="padding:8px 0;color:#64748b;font-size:0.85rem;">Ticket ID</td>
              <td style="padding:8px 0;color:#e2e8f0;font-family:monospace;font-size:0.85rem;">{ticket['ticket_id']}</td>
            </tr>
            <tr>
              <td style="padding:8px 0;color:#64748b;font-size:0.85rem;">Zone / Route</td>
              <td style="padding:8px 0;color:#e2e8f0;">{ticket['route']}</td>
            </tr>
            <tr>
              <td style="padding:8px 0;color:#64748b;font-size:0.85rem;">Price paid</td>
              <td style="padding:8px 0;color:#34d399;font-weight:bold;">€ {ticket.get('price', '—')}</td>
            </tr>
            <tr>
              <td style="padding:8px 0;color:#64748b;font-size:0.85rem;">Activated at</td>
              <td style="padding:8px 0;color:#e2e8f0;">{ticket.get('activated_at', '—')}</td>
            </tr>
            <tr>
              <td style="padding:8px 0;color:#64748b;font-size:0.85rem;">Valid until</td>
              <td style="padding:8px 0;color:#f87171;font-weight:bold;">{ticket.get('expires_at', '—')}</td>
            </tr>
          </table>
        </div>

        <div style="background:#1a2a1a;border:1px solid #166534;border-radius:10px;padding:16px;margin-bottom:20px;">
          <p style="margin:0;color:#86efac;font-size:0.9rem;">
            <strong>🔒 Security notice:</strong> This QR code is cryptographically signed
            and tied to your identity. If a controller scans it on a different bus than
            the one that first validated it, the system will flag it as fraudulent.
          </p>
        </div>

        <p style="color:#475569;font-size:0.8rem;text-align:center;">
          This is an automated message from TransitSec · Messina Bus Verification System
        </p>
      </div>
    </body></html>
    """

    msg.attach(MIMEText(html, "html"))

    if has_qr:
        img = MIMEImage(qr_bytes)
        img.add_header("Content-ID", "<qr_code>")
        img.add_header("Content-Disposition", "inline", filename="ticket_qr.png")
        msg.attach(img)

    return msg


def _send(msg: MIMEMultipart, sender: str, password: str, recipient: str) -> None:
    """Open an SSL connection to Gmail and deliver the message."""
    ctx = ssl.create_default_context()
    with smtplib.SMTP_SSL(_SMTP_HOST, _SMTP_PORT, context=ctx) as smtp:
        smtp.login(sender, password)
        smtp.sendmail(sender, recipient, msg.as_string())


def _run_in_thread(msg: MIMEMultipart, sender: str, password: str, recipient: str) -> None:
    """
    Fire-and-forget email in a daemon thread.
    The HTTP response returns immediately — email failure never breaks the app.
    """
    def _worker():
        try:
            _send(msg, sender, password, recipient)
        except Exception as exc:
            # Log to stdout so it shows in Flask's dev console without crashing.
            print(f"[email_service] Failed to send to {recipient}: {exc}")

    t = threading.Thread(target=_worker, daemon=True)
    t.start()


# ── Public API ────────────────────────────────────────────────────────────────

def send_purchase_confirmation(
    sender: str,
    password: str,
    passenger_email: str,
    passenger_name: str,
    ticket: dict,
) -> None:
    """
    Send a plain purchase confirmation (no QR yet — ticket is still pending).
    Called right after the passenger completes the card payment flow.
    Runs in a background thread; never raises.
    """
    try:
        msg = _build_purchase_email(sender, passenger_email, passenger_name, ticket)
        _run_in_thread(msg, sender, password, passenger_email)
    except Exception as exc:
        print(f"[email_service] Could not build purchase email: {exc}")


def send_ticket_activated(
    sender: str,
    password: str,
    passenger_email: str,
    passenger_name: str,
    ticket: dict,
    qr_code_path: str | None,
    project_root: Path,
) -> None:
    """
    Send the full activation email with the QR code embedded inline.
    Called when the passenger activates the ticket (60 s after purchase).
    Runs in a background thread; never raises.

    qr_code_path — web path stored in DB, e.g. '/static/qrcodes/BUS-xxx.png'
    project_root — filesystem root of the project (used to find the PNG file)
    """
    qr_bytes: bytes | None = None

    if qr_code_path:
        # Convert web path '/static/qrcodes/…' → real filesystem path
        fs_path = project_root / qr_code_path.lstrip("/")
        try:
            qr_bytes = fs_path.read_bytes()
        except OSError as exc:
            print(f"[email_service] Could not read QR file {fs_path}: {exc}")

    try:
        msg = _build_activation_email(sender, passenger_email, passenger_name, ticket, qr_bytes)
        _run_in_thread(msg, sender, password, passenger_email)
    except Exception as exc:
        print(f"[email_service] Could not build activation email: {exc}")
