import base64
import json

from .ticket_service import build_qr_payload, create_ticket, get_dashboard_analytics, utc_now, validate_ticket

ROUTE_AB = "Bus 1"
ROUTE_ABC = "Bus 22"


def scanner_context(route, scanner_id, location):
    return {
        "scan_route": route,
        "scanner_id": scanner_id,
        "scanner_location": location,
        "scanner_note": "Attack simulation",
        "client_ip": "127.0.0.1",
        "user_agent": "attack-simulator/1.0",
    }


def validation_result(name, description, response):
    is_valid, reason, ticket = response
    return {
        "scenario": name,
        "description": description,
        "valid": is_valid,
        "reason": reason,
        "ticket_id": ticket["ticket_id"] if ticket else None,
    }


def fake_payload():
    payload = {
        "ticket_id": "BUS-FAKE-INJECTION",
        "expires_at": "2035-01-01T00:00:00+00:00",
        "signature": "attacker-made-signature",
    }
    raw_payload = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return base64.urlsafe_b64encode(raw_payload.encode("utf-8")).decode("utf-8")


def simulate_replay_attack():
    ticket = create_ticket("Replay Attack Demo", ROUTE_AB, 60)
    first_scan = validate_ticket(
        ticket["qr_payload"],
        scanner_context(ROUTE_AB, "scanner-replay-01", "Messina Central Stop"),
    )
    replay_scan = validate_ticket(
        ticket["qr_payload"],
        scanner_context(ROUTE_AB, "scanner-replay-02", "Messina North Stop"),
    )
    return {
        "attack": "replay_attack",
        "defense": "The first scan marks the ticket as used. Later scans are rejected.",
        "steps": [
            validation_result("original_scan", "Legitimate first use.", first_scan),
            validation_result("replay_scan", "Same QR payload submitted again.", replay_scan),
        ],
    }


def simulate_fake_ticket_injection():
    response = validate_ticket(
        fake_payload(),
        scanner_context(ROUTE_AB, "scanner-fake-01", "Messina Central Stop"),
    )
    return {
        "attack": "fake_ticket_injection",
        "defense": "The QR payload is rejected because the HMAC signature does not match.",
        "steps": [
            validation_result("fake_payload", "Attacker submits a forged QR payload.", response),
        ],
    }


def simulate_cloned_qr_attack():
    ticket = create_ticket("Cloned QR Demo", ROUTE_AB, 60)
    first_scan = validate_ticket(
        ticket["qr_payload"],
        scanner_context(ROUTE_AB, "scanner-clone-01", "Messina Central Stop"),
    )
    cloned_scan = validate_ticket(
        ticket["qr_payload"],
        scanner_context(ROUTE_ABC, "scanner-clone-99", "Messina Airport Stop"),
    )
    return {
        "attack": "cloned_qr_route_movement",
        "defense": "The system detects duplicate use plus impossible route movement.",
        "steps": [
            validation_result("original_scan", "Real passenger scans the ticket on AB zone.", first_scan),
            validation_result("cloned_scan", "Copied QR appears on ABC zone shortly after.", cloned_scan),
        ],
    }


def simulate_rapid_scan_attack():
    ticket = create_ticket("Rapid Scan Demo", ROUTE_AB, 60)
    steps = [
        validation_result(
            "original_scan",
            "Legitimate first use.",
            validate_ticket(
                ticket["qr_payload"],
                scanner_context(ROUTE_AB, "scanner-rapid-01", "Messina Central Stop"),
            ),
        )
    ]
    for index in range(6):
        response = validate_ticket(
            ticket["qr_payload"],
            scanner_context(ROUTE_AB, f"scanner-rapid-{index + 2:02d}", "Messina Central Stop"),
        )
        steps.append(
            validation_result(
                f"rapid_replay_{index + 1}",
                "Same QR submitted repeatedly within minutes.",
                response,
            )
        )
    return {
        "attack": "rapid_scan_attack",
        "defense": "The scan counter raises the event to a critical rapid-scan alert.",
        "steps": steps,
    }


def simulate_suspicious_route_movement():
    ticket = create_ticket("Route Movement Demo", ROUTE_AB, 60)
    first_wrong_route = validate_ticket(
        ticket["qr_payload"],
        scanner_context(ROUTE_ABC, "scanner-route-abc-01", "Messina Airport Stop"),
    )
    second_wrong_route = validate_ticket(
        ticket["qr_payload"],
        scanner_context(ROUTE_ABC, "scanner-route-abc-02", "Messina South Stop"),
    )
    return {
        "attack": "suspicious_route_movement",
        "defense": "The dashboard records impossible movement across zones.",
        "steps": [
            validation_result("wrong_zone_1", "AB zone ticket scanned on ABC zone.", first_wrong_route),
            validation_result("wrong_zone_2", "Same ticket appears on ABC zone again.", second_wrong_route),
        ],
    }


def simulate_unknown_signed_ticket():
    payload = build_qr_payload("BUS-NOT-IN-DATABASE", utc_now())
    response = validate_ticket(
        payload,
        scanner_context(ROUTE_AB, "scanner-unknown-01", "Messina Central Stop"),
    )
    return {
        "attack": "unknown_ticket",
        "defense": "Even a well-formed QR must match a ticket stored in the database.",
        "steps": [
            validation_result("unknown_ticket_id", "Signed payload refers to no saved ticket.", response),
        ],
    }


def run_attack_simulations():
    scenarios = [
        simulate_replay_attack(),
        simulate_fake_ticket_injection(),
        simulate_cloned_qr_attack(),
        simulate_rapid_scan_attack(),
        simulate_suspicious_route_movement(),
        simulate_unknown_signed_ticket(),
    ]
    return {
        "status": "completed",
        "scenario_count": len(scenarios),
        "scenarios": scenarios,
        "dashboard_summary": get_dashboard_analytics(),
    }
