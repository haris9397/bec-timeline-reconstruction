#!/usr/bin/env python3
"""
Generate the evidence set for the "Invoice 44817" business email compromise case.

Everything here is fictional: the company, the users, the domains and the IP
addresses (all IPs come from the RFC 5737 documentation ranges). The output is
deterministic, so anyone who runs this script gets byte-identical evidence.

Usage:
    python3 generate.py            # writes ./evidence/
"""
import csv
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

SEED = 44817
OUT = Path(__file__).resolve().parent / "evidence"

CORP_DOMAIN = "bluebonnetfreight.com"
PHISH_DOMAIN = "b1uebonnetfreight-support.com"
CORP_EGRESS = "198.51.100.10"          # corporate web proxy / SSE egress
ATTACKER_IP = "203.0.113.77"
TRAVEL_IP = "192.0.2.44"               # legitimate user travelling abroad
CST = timezone(timedelta(hours=-6))    # mail gateway is set to America/Chicago (CST in Nov)

USERS = ["a.reyes", "m.chen", "t.okafor", "s.patel", "d.nguyen", "k.walsh", "j.brooks", "l.ortiz"]
HOME_IPS = {u: f"192.0.2.{10 + i}" for i, u in enumerate(USERS)}
DAY = datetime(2026, 11, 3, tzinfo=timezone.utc)


def utc(h, m, s=0):
    return DAY.replace(hour=h, minute=m, second=s)


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def upn(user):
    return f"{user}@{CORP_DOMAIN}"


def mail_gateway(rng):
    """Mail gateway export. Timestamps are LOCAL (America/Chicago) with no offset."""
    rows = []
    senders = ["payroll@adp-notices.example", "noreply@docusign.example", f"it-helpdesk@{CORP_DOMAIN}",
               f"ops@{CORP_DOMAIN}", "billing@carrier-partner.example", "news@freightweekly.example"]
    subjects = ["Pay statement available", "Please DocuSign: rate agreement", "Scheduled maintenance tonight",
                "Dock schedule update", "Remittance advice", "This week in freight"]
    for _ in range(60):
        t = utc(12, 0) + timedelta(seconds=rng.randint(0, 6 * 3600))
        i = rng.randrange(len(senders))
        rows.append({
            "timestamp": t.astimezone(CST).strftime("%Y-%m-%d %H:%M:%S"),
            "message_id": f"<{rng.getrandbits(40):x}@{senders[i].split('@')[1]}>",
            "sender": senders[i],
            "recipient": upn(rng.choice(USERS)),
            "subject": subjects[i],
            "action": "delivered",
            "spam_score": rng.randint(0, 3),
        })
    for user in ["a.reyes", "m.chen", "t.okafor"]:
        rows.append({
            "timestamp": utc(14, 2, 11).astimezone(CST).strftime("%Y-%m-%d %H:%M:%S"),
            "message_id": f"<inv44817.7731@{PHISH_DOMAIN}>",
            "sender": f"billing@{PHISH_DOMAIN}",
            "recipient": upn(user),
            "subject": "Action required: invoice INV-44817 on hold",
            "action": "delivered",
            "spam_score": 4,
        })
        # Retroactive purge by the security team later that day
        rows.append({
            "timestamp": utc(16, 58, 30).astimezone(CST).strftime("%Y-%m-%d %H:%M:%S"),
            "message_id": f"<inv44817.7731@{PHISH_DOMAIN}>",
            "sender": f"billing@{PHISH_DOMAIN}",
            "recipient": upn(user),
            "subject": "Action required: invoice INV-44817 on hold",
            "action": "purged",
            "spam_score": 4,
        })
    rows.sort(key=lambda r: r["timestamp"])
    with open(OUT / "mail_gateway.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


def web_proxy(rng):
    """Web proxy log, UTC, one space-separated line per request."""
    lines = []
    benign = ["outlook.office.example", "carrier-partner.example", "maps.example", "freightweekly.example",
              "docusign.example", "weather.example"]
    for _ in range(150):
        t = utc(12, 0) + timedelta(seconds=rng.randint(0, 6 * 3600))
        lines.append((t, rng.choice(USERS), "GET", f"https://{rng.choice(benign)}/", 200, "allowed"))
    lines += [
        (utc(14, 9, 40), "a.reyes", "GET", f"https://{PHISH_DOMAIN}/inv/44817", 200, "allowed"),
        (utc(14, 10, 52), "a.reyes", "POST", f"https://{PHISH_DOMAIN}/login.php", 302, "allowed"),
        (utc(14, 10, 53), "a.reyes", "GET", "https://outlook.office.example/", 200, "allowed"),
        (utc(14, 21, 5), "m.chen", "GET", f"https://{PHISH_DOMAIN}/inv/44817", 200, "allowed"),
        (utc(15, 2, 0), "m.chen", "GET", f"https://{PHISH_DOMAIN}/inv/44817", 403, "blocked"),
    ]
    lines.sort(key=lambda x: x[0])
    with open(OUT / "web_proxy.log", "w") as f:
        for t, user, method, url, status, action in lines:
            f.write(f"{iso(t)} user={user} src_egress={CORP_EGRESS} method={method} url={url} "
                    f"status={status} action={action}\n")


def signin(t, user, ip, location, code, reason, mfa, app="Office 365 Exchange Online"):
    return {
        "createdDateTime": iso(t),
        "userPrincipalName": upn(user),
        "ipAddress": ip,
        "location": location,
        "appDisplayName": app,
        "status": {"errorCode": code, "failureReason": reason},
        "mfaResult": mfa,
    }


def signins(rng):
    """Identity provider sign-in log, UTC, JSON lines."""
    ev = []
    for _ in range(80):
        user = rng.choice([u for u in USERS if u != "k.walsh"])
        t = utc(11, 0) + timedelta(seconds=rng.randint(0, 8 * 3600))
        ip = rng.choice([CORP_EGRESS, HOME_IPS[user]])
        ev.append(signin(t, user, ip, "Austin, TX, US", 0, "", "satisfied by token"))
    # a.reyes's own normal sign-ins before the compromise
    ev.append(signin(utc(13, 1, 12), "a.reyes", CORP_EGRESS, "Austin, TX, US", 0, "", "approved"))
    ev.append(signin(utc(14, 10, 58), "a.reyes", CORP_EGRESS, "Austin, TX, US", 0, "", "satisfied by token"))
    # Decoy: k.walsh is travelling and signs in legitimately from abroad
    for t in [utc(13, 40, 2), utc(15, 12, 44), utc(16, 30, 9)]:
        ev.append(signin(t, "k.walsh", TRAVEL_IP, "Monterrey, NL, MX", 0, "", "approved"))
    # Attacker: MFA fatigue against a.reyes
    for t in [utc(14, 23, 5), utc(14, 23, 51), utc(14, 24, 40), utc(14, 25, 33)]:
        ev.append(signin(t, "a.reyes", ATTACKER_IP, "Amsterdam, NH, NL", 500121,
                         "Authentication failed during strong authentication request.", "denied"))
    ev.append(signin(utc(14, 27, 2), "a.reyes", ATTACKER_IP, "Amsterdam, NH, NL", 0, "", "approved"))
    ev.append(signin(utc(15, 48, 19), "a.reyes", ATTACKER_IP, "Amsterdam, NH, NL", 0, "", "satisfied by token"))
    # After containment, the attacker's token no longer works
    ev.append(signin(utc(17, 25, 0), "a.reyes", ATTACKER_IP, "Amsterdam, NH, NL", 50173,
                     "The provided grant has expired due to it being revoked.", "n/a"))
    ev.sort(key=lambda e: e["createdDateTime"])
    with open(OUT / "signin_logs.jsonl", "w") as f:
        for e in ev:
            f.write(json.dumps(e) + "\n")


def audit():
    """Mailbox / directory audit log, UTC, JSON lines."""
    ev = [
        {"CreationTime": iso(utc(12, 15, 0)), "Operation": "Set-MailboxAutoReplyConfiguration",
         "UserId": upn("j.brooks"), "ClientIP": CORP_EGRESS, "Parameters": {"AutoReplyState": "Enabled"}},
        {"CreationTime": iso(utc(14, 29, 44)), "Operation": "MailItemsAccessed",
         "UserId": upn("a.reyes"), "ClientIP": ATTACKER_IP, "Parameters": {"Folder": "Inbox", "Count": 214}},
        {"CreationTime": iso(utc(14, 31, 18)), "Operation": "New-InboxRule",
         "UserId": upn("a.reyes"), "ClientIP": ATTACKER_IP,
         "Parameters": {"Name": "RSS Sync",
                        "SubjectOrBodyContainsWords": "invoice;payment;wire;remittance",
                        "ForwardTo": "remit.desk@mailbox-relay.example",
                        "MarkAsRead": True, "MoveToFolder": "RSS Subscriptions"}},
    ]
    for t in [utc(14, 52, 7), utc(15, 18, 40), utc(15, 55, 2), utc(16, 20, 31), utc(16, 49, 58), utc(17, 5, 44)]:
        ev.append({"CreationTime": iso(t), "Operation": "AutoForward", "UserId": upn("a.reyes"),
                   "ClientIP": "", "Parameters": {"RuleName": "RSS Sync",
                                                  "ForwardTo": "remit.desk@mailbox-relay.example"}})
    ev += [
        {"CreationTime": iso(utc(17, 12, 0)), "Operation": "Revoke user sessions",
         "UserId": upn("s.patel"), "ClientIP": CORP_EGRESS, "Parameters": {"Target": upn("a.reyes")}},
        {"CreationTime": iso(utc(17, 13, 26)), "Operation": "Reset user password",
         "UserId": upn("s.patel"), "ClientIP": CORP_EGRESS, "Parameters": {"Target": upn("a.reyes")}},
        {"CreationTime": iso(utc(17, 15, 3)), "Operation": "Remove-InboxRule",
         "UserId": upn("s.patel"), "ClientIP": CORP_EGRESS,
         "Parameters": {"Mailbox": upn("a.reyes"), "Name": "RSS Sync"}},
    ]
    ev.sort(key=lambda e: e["CreationTime"])
    with open(OUT / "audit_log.jsonl", "w") as f:
        for e in ev:
            f.write(json.dumps(e) + "\n")


def sources_note():
    (OUT / "SOURCES.md").write_text(
        "# Evidence sources\n\n"
        "| File | Source | Time zone |\n|---|---|---|\n"
        "| mail_gateway.csv | Email security gateway export | **Appliance local time (America/Chicago), no offset** |\n"
        "| web_proxy.log | Corporate web proxy | UTC |\n"
        "| signin_logs.jsonl | Identity provider sign-in log | UTC |\n"
        "| audit_log.jsonl | Mailbox and directory audit log | UTC |\n\n"
        f"Corporate egress IP (all on-network and proxied traffic): `{CORP_EGRESS}`\n\n"
        "Travel on file: k.walsh is at a customer site in Monterrey, MX, Nov 2 to Nov 6.\n"
    )


def main():
    OUT.mkdir(exist_ok=True)
    rng = random.Random(SEED)
    mail_gateway(rng)
    web_proxy(rng)
    signins(rng)
    audit()
    sources_note()
    print(f"Evidence written to {OUT}")


if __name__ == "__main__":
    main()
