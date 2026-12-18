#!/usr/bin/env python3
"""
Automated checker. Grades a submitted answers file against the answer key.

Usage:
    python3 check.py my_answers.json
    python3 check.py solution/answers.json   # self-test of the reference solution
"""
import json
import sys
from pathlib import Path

KEY = {
    "q1_phish_delivered_utc": "2026-11-03T14:02:11Z",
    "q2_users_who_reached_phish_page": 2,
    "q3_user_who_submitted_credentials": "a.reyes",
    "q4_attacker_ip": "203.0.113.77",
    "q5_mfa_denials_before_success": 4,
    "q6_minutes_creds_to_attacker_login": 16,
    "q7_inbox_rule_name": "RSS Sync",
    "q8_forwarding_address": "remit.desk@mailbox-relay.example",
    "q9_messages_forwarded_before_containment": 6,
}

# Common wrong answers and what they usually mean, so feedback is useful.
HINTS = {
    ("q1_phish_delivered_utc", "2026-11-03T08:02:11Z"): "Gateway times are America/Chicago local, not UTC.",
    ("q2_users_who_reached_phish_page", 3): "Receiving the email is not the same as reaching the page.",
    ("q4_attacker_ip", "192.0.2.44"): "That IP is k.walsh's documented travel (see SOURCES.md).",
    ("q4_attacker_ip", "198.51.100.10"): "That is the corporate egress IP.",
    ("q9_messages_forwarded_before_containment", 5): "Containment starts at session revocation, not the email purge.",
}


def norm(v):
    return v.strip().lower() if isinstance(v, str) else v


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sub = json.loads(Path(sys.argv[1]).read_text())
    passed = 0
    for q, expected in KEY.items():
        got = sub.get(q)
        ok = norm(got) == norm(expected)
        passed += ok
        line = f"[{'PASS' if ok else 'FAIL'}] {q}: {got!r}"
        if not ok:
            hint = HINTS.get((q, got))
            line += f"  -> {hint}" if hint else ""
        print(line)
    print(f"\nScore: {passed}/{len(KEY)}")
    sys.exit(0 if passed == len(KEY) else 1)


if __name__ == "__main__":
    main()
