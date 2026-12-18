#!/usr/bin/env python3
"""
Reference solution. Derives every answer from the evidence files alone
(no hard-coded answers) and writes solution/answers.json plus a merged
UTC timeline at solution/timeline.csv.

Usage:
    python3 solution/solve.py
"""
import csv
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EV = ROOT / "evidence"
OUT = Path(__file__).resolve().parent

CORP_DOMAIN = "bluebonnetfreight.com"
GATEWAY_TZ = timezone(timedelta(hours=-6))  # America/Chicago, CST on 2026-11-03 (per SOURCES.md)


def parse_utc(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load():
    with open(EV / "mail_gateway.csv") as f:
        mail = list(csv.DictReader(f))
    for r in mail:
        # Pitfall 1: the gateway exports local time with no offset. Normalize to UTC.
        r["t"] = datetime.strptime(r["timestamp"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=GATEWAY_TZ)

    proxy = []
    pat = re.compile(r"^(\S+) user=(\S+) src_egress=(\S+) method=(\S+) url=(\S+) status=(\d+) action=(\S+)$")
    for line in (EV / "web_proxy.log").read_text().splitlines():
        m = pat.match(line)
        t, user, _, method, url, status, action = m.groups()
        proxy.append({"t": parse_utc(t), "user": user, "method": method,
                      "domain": url.split("/")[2], "url": url, "status": int(status), "action": action})

    signins = [json.loads(l) for l in (EV / "signin_logs.jsonl").read_text().splitlines()]
    for s in signins:
        s["t"] = parse_utc(s["createdDateTime"])
        s["user"] = s["userPrincipalName"].split("@")[0]

    audit = [json.loads(l) for l in (EV / "audit_log.jsonl").read_text().splitlines()]
    for a in audit:
        a["t"] = parse_utc(a["CreationTime"])
    return mail, proxy, signins, audit


def main():
    mail, proxy, signins, audit = load()
    corp_egress = re.search(r"`([\d.]+)`", (EV / "SOURCES.md").read_text()).group(1)

    # Phishing domain: an external sender domain that users also POSTed data to.
    sender_domains = {r["sender"].split("@")[1] for r in mail} - {CORP_DOMAIN}
    post_domains = {p["domain"] for p in proxy if p["method"] == "POST"}
    phish_domain = (sender_domains & post_domains).pop()

    phish_mail = [r for r in mail if r["sender"].endswith("@" + phish_domain) and r["action"] == "delivered"]
    delivered_utc = min(r["t"] for r in phish_mail)

    phish_web = [p for p in proxy if p["domain"] == phish_domain]
    # Pitfall 2: a click is not a credential submission. Count only allowed visits as clicks that reached the page.
    clickers = sorted({p["user"] for p in phish_web if p["action"] == "allowed" and p["method"] == "GET"})
    posts = sorted((p for p in phish_web if p["method"] == "POST"), key=lambda p: p["t"])
    victim, cred_time = posts[0]["user"], posts[0]["t"]

    # Attacker IP: first sign-in for the victim after credential submission from an IP that is
    # neither corporate egress nor one the victim used before the compromise.
    baseline = {s["ipAddress"] for s in signins if s["user"] == victim and s["t"] < cred_time} | {corp_egress}
    after = sorted((s for s in signins if s["user"] == victim and s["t"] > cred_time), key=lambda s: s["t"])
    attacker_ip = next(s["ipAddress"] for s in after if s["ipAddress"] not in baseline)
    # Pitfall 3: k.walsh's foreign sign-ins are documented travel, not the attacker.

    att = [s for s in after if s["ipAddress"] == attacker_ip]
    first_success = next(s for s in att if s["status"]["errorCode"] == 0)
    denials = sum(1 for s in att if s["t"] < first_success["t"] and s["mfaResult"] == "denied")
    minutes = int((first_success["t"] - cred_time).total_seconds() // 60)

    rule = next(a for a in audit if a["Operation"] == "New-InboxRule" and a["ClientIP"] == attacker_ip)
    rule_name, fwd = rule["Parameters"]["Name"], rule["Parameters"]["ForwardTo"]
    containment = min(a["t"] for a in audit
                      if a["Operation"] in ("Revoke user sessions", "Reset user password")
                      and a["Parameters"].get("Target", "").startswith(victim + "@"))
    forwarded = sum(1 for a in audit if a["Operation"] == "AutoForward"
                    and a["Parameters"]["RuleName"] == rule_name and a["t"] < containment)

    answers = {
        "q1_phish_delivered_utc": iso(delivered_utc),
        "q2_users_who_reached_phish_page": len(clickers),
        "q3_user_who_submitted_credentials": victim,
        "q4_attacker_ip": attacker_ip,
        "q5_mfa_denials_before_success": denials,
        "q6_minutes_creds_to_attacker_login": minutes,
        "q7_inbox_rule_name": rule_name,
        "q8_forwarding_address": fwd,
        "q9_messages_forwarded_before_containment": forwarded,
    }
    (OUT / "answers.json").write_text(json.dumps(answers, indent=2) + "\n")

    timeline = [
        (delivered_utc, "mail_gateway.csv", f"Phish from billing@{phish_domain} delivered to {len(phish_mail)} users"),
        *[(p["t"], "web_proxy.log", f"{p['user']} {p['method']} {p['url']} ({p['action']})") for p in phish_web],
        *[(s["t"], "signin_logs.jsonl",
           f"{s['user']} sign-in from {s['ipAddress']} code={s['status']['errorCode']} mfa={s['mfaResult']}")
          for s in att],
        *[(a["t"], "audit_log.jsonl", f"{a['Operation']} by {a['UserId']} from {a['ClientIP'] or 'n/a'}")
          for a in audit if a["UserId"].startswith(victim + "@") or a["Parameters"].get("Target", "").startswith(victim)
          or a["Parameters"].get("Mailbox", "").startswith(victim)],
    ]
    timeline.append((min(r["t"] for r in mail if r["action"] == "purged"), "mail_gateway.csv", "Phish purged from mailboxes"))
    timeline.sort(key=lambda x: x[0])
    with open(OUT / "timeline.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["utc_time", "source", "event"])
        for t, src, e in timeline:
            w.writerow([iso(t), src, e])

    print(json.dumps(answers, indent=2))


if __name__ == "__main__":
    main()
