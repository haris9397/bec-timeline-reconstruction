# Invoice 44817: BEC Timeline Reconstruction

An offline, reproducible forensic reconstruction task. A phishing email leads to a credential harvest, MFA fatigue, a mailbox takeover and a hidden forwarding rule. Your job is to rebuild the incident timeline from four log sources and answer nine questions, each with a single verifiable answer.

All data is synthetic. The company, users and domains are fictional, and every IP address comes from the RFC 5737 documentation ranges.

## Quick start

```bash
python3 generate.py                      # builds ./evidence (deterministic, seed 44817)
# investigate the evidence, then write my_answers.json
python3 check.py my_answers.json         # automated grading
```

Python 3.8+ and the standard library only. No network access needed.

## Evidence

| File | Source | Time zone |
|---|---|---|
| `mail_gateway.csv` | Email security gateway | America/Chicago local, no offset |
| `web_proxy.log` | Corporate web proxy | UTC |
| `signin_logs.jsonl` | Identity provider sign-ins | UTC |
| `audit_log.jsonl` | Mailbox and directory audit | UTC |

Read `evidence/SOURCES.md` before starting.

## Questions

Answer in UTC. Submit a JSON file with these keys:

| Key | Question |
|---|---|
| `q1_phish_delivered_utc` | When was the phishing email first delivered? (`YYYY-MM-DDTHH:MM:SSZ`) |
| `q2_users_who_reached_phish_page` | How many users loaded the phishing page (request allowed)? |
| `q3_user_who_submitted_credentials` | Which user submitted credentials? (username only) |
| `q4_attacker_ip` | Which IP did the attacker sign in from? |
| `q5_mfa_denials_before_success` | How many MFA prompts were denied before the attacker got in? |
| `q6_minutes_creds_to_attacker_login` | Whole minutes (rounded down) from credential submission to the attacker's first successful sign-in |
| `q7_inbox_rule_name` | Name of the malicious inbox rule |
| `q8_forwarding_address` | External address the rule forwarded mail to |
| `q9_messages_forwarded_before_containment` | Messages auto-forwarded before containment (first session revocation or password reset) |

## Reference solution

`solution/solve.py` derives every answer from the evidence with no hard-coded values. It also writes a merged UTC timeline to `solution/timeline.csv`. The checker passes it 9/9.

## Design notes: what makes this task hard

Each one is a realistic analyst mistake the task is built to catch:

1. **Time zone normalization.** The mail gateway logs in local time without an offset. Reading it as UTC puts delivery six hours early and breaks the sequence of events.
2. **A click is not a compromise.** Three users received the email, two loaded the page, and only one submitted credentials. A second click later in the day was blocked after the domain was added to the blocklist.
3. **A decoy foreign sign-in.** A travelling user signs in legitimately from Mexico. Attributing it to the attacker is an unsupported conclusion; `SOURCES.md` documents the trip.
4. **Corporate egress.** The victim's normal sign-ins come through the corporate egress IP, so a baseline is needed before calling an IP anomalous.
5. **Where containment starts.** The phishing email is purged before the account is contained. Using the purge as the cutoff undercounts forwarded messages.

## MITRE ATT&CK mapping

| Stage | Technique |
|---|---|
| Phishing link | T1566.002 Phishing: Spearphishing Link |
| Use of harvested credentials | T1078.004 Valid Accounts: Cloud Accounts |
| MFA push spam | T1621 Multi-Factor Authentication Request Generation |
| Forwarding rule | T1114.003 Email Collection: Email Forwarding Rule |
| Rule marks mail read and moves it to "RSS Subscriptions" | T1564.008 Hide Artifacts: Email Hiding Rules |
