# Write-up: Invoice 44817 BEC Reconstruction

## Summary

A lookalike-domain phishing email (`b1uebonnetfreight-support.com`, a "1" in place of the "l") reached three users at 14:02 UTC. One user, a.reyes, entered credentials on the fake login page at 14:10. Sixteen minutes later, an attacker at 203.0.113.77 used those credentials. They sent four MFA push requests that were denied, and the fifth was approved. Within five minutes of getting in, the attacker read 214 inbox items and created a hidden inbox rule named "RSS Sync". The rule forwarded anything mentioning invoices, payments, wires or remittances to an outside mailbox. Six messages were forwarded before the security team revoked the account's sessions at 17:12. The attacker had access for about 2 hours 45 minutes. The business risk is payment fraud: the attacker now holds live invoice threads they can use to redirect payments.

## Evidence and normalization

Four sources: the email gateway export, the web proxy log, the identity provider sign-in log, and the mailbox/directory audit log.

The first problem was time. Three sources log in UTC, but `SOURCES.md` notes the gateway appliance exports in America/Chicago local time with no offset. Read as UTC, the phish seems to arrive at 08:02, six hours before anyone clicked. The sequence makes no sense until the gateway time is converted. On 2026-11-03, after the end of daylight saving time, Central time is UTC-6, so 08:02:11 local is 14:02:11 UTC. I converted every gateway row before merging the timelines.

I've hit the same issue in real triage, correlating Proofpoint and Defender alerts against Palo Alto firewall and Rapid7 SIEM data at the Texas Secretary of State. Tools that disagree on time zone produce timelines that look plausible and are wrong. Normalizing to UTC first is now the first thing I do.

## Timeline (UTC)

| Time | Source | Event |
|---|---|---|
| 14:02:11 | Mail gateway | Phishing email from `billing@b1uebonnetfreight-support.com` delivered to a.reyes, m.chen, t.okafor |
| 14:09:40 | Proxy | a.reyes loads `/inv/44817` (allowed) |
| 14:10:52 | Proxy | a.reyes POSTs to `/login.php`, gets a 302 (credential submission) |
| 14:21:05 | Proxy | m.chen loads `/inv/44817` (allowed, no POST) |
| 14:23:05 to 14:25:33 | Sign-in | 4 failed sign-ins for a.reyes from 203.0.113.77, error 500121, MFA denied |
| 14:27:02 | Sign-in | Attacker sign-in succeeds, MFA approved |
| 14:29:44 | Audit | MailItemsAccessed: 214 inbox items read from 203.0.113.77 |
| 14:31:18 | Audit | New-InboxRule "RSS Sync" from 203.0.113.77 |
| 14:52:07 to 16:49:58 | Audit | 5 AutoForward events to `remit.desk@mailbox-relay.example` |
| 15:02:00 | Proxy | m.chen's second visit blocked (403) |
| 15:48:19 | Sign-in | Attacker returns on a cached token |
| 16:58:30 | Mail gateway | Phishing email purged from all 3 mailboxes |
| 17:05:44 | Audit | 6th AutoForward (after the purge, the attacker is still in) |
| 17:12:00 | Audit | s.patel revokes a.reyes's sessions (containment) |
| 17:13:26 | Audit | Password reset |
| 17:15:03 | Audit | "RSS Sync" rule removed |
| 17:25:00 | Sign-in | Attacker token rejected, error 50173 (grant revoked) |

## Findings and supporting evidence

**Q1. Phish delivered at 2026-11-03T14:02:11Z.**
`mail_gateway.csv`: `2026-11-03 08:02:11,<inv44817.7731@b1uebonnetfreight-support.com>,...,delivered`. That's local time, converted to UTC as described above.

**Q2. Two users reached the phishing page.**
`web_proxy.log` has allowed GETs from a.reyes (14:09:40) and m.chen (14:21:05). t.okafor received the email but never requested the domain. m.chen's 15:02 request was blocked, so it isn't counted again.

**Q3. a.reyes submitted credentials.**
`web_proxy.log`: `14:10:52 user=a.reyes method=POST url=https://b1uebonnetfreight-support.com/login.php status=302`. A POST to a login form followed by a redirect is the usual pattern for a credential harvester. It's the only POST to that domain in the log.

**Q4. The attacker IP is 203.0.113.77.**
Before the compromise, a.reyes signed in only from corporate egress (198.51.100.10). After 14:10, the first new IP for that account is 203.0.113.77 (geolocated to Amsterdam). The same IP created the inbox rule in the audit log.

**Q5. Four MFA denials.**
`signin_logs.jsonl` has four entries from 203.0.113.77 at 14:23:05, 14:23:51, 14:24:40 and 14:25:33, each with `errorCode 500121` and `mfaResult: denied`. The fifth, at 14:27:02, succeeded. Rapid prompts like this are MFA fatigue.

**Q6. Sixteen minutes from credentials to attacker sign-in.**
Credential POST at 14:10:52 to first success at 14:27:02 is 16 minutes 10 seconds, which rounds down to 16.

**Q7–Q8. Rule "RSS Sync", forwarding to `remit.desk@mailbox-relay.example`.**
`audit_log.jsonl` New-InboxRule at 14:31:18 from 203.0.113.77. The rule matches invoice, payment, wire and remittance keywords, marks mail as read and moves it to "RSS Subscriptions". A rule named to blend in that hides mail the victim would notice is a classic BEC persistence move.

**Q9. Six messages forwarded before containment.**
Six AutoForward events (14:52, 15:18, 15:55, 16:20, 16:49, 17:05), all before session revocation at 17:12. None appear after it.

## Pitfalls avoided

- **Time zone.** Taking gateway times as UTC would put the phish six hours before any other activity, and the timeline would fall apart.
- **k.walsh's foreign sign-ins.** k.walsh signs in from Monterrey, MX (192.0.2.44), which looks suspicious at first. But `SOURCES.md` documents the trip, MFA was approved normally, and that IP never touches a.reyes's account. Calling it the attacker would be a conclusion the evidence doesn't support.
- **Click vs. compromise.** Three users got the email and two clicked, but only one POSTed credentials. m.chen's account shows no attacker activity, so it can't be called compromised from this evidence.
- **Purge vs. containment.** The email purge at 16:58 removes the lure. It doesn't stop an attacker already inside the mailbox. Containment starts at session revocation (17:12). Using the purge as the cutoff gives 5 and misses the forward at 17:05:44, which happened after the lure was gone but while the attacker still held a valid session.

## Gaps and what would change the conclusion

- **Who approved the MFA push?** The logs show "approved" but not whether a.reyes tapped it or a device was compromised. Interviewing the user and checking authenticator device registrations would settle that.
- **m.chen's exposure.** The proxy shows no POST, but credentials could have been entered on a personal device off-network. m.chen's sign-ins should be reviewed for the same IP, and a password reset is a cheap precaution.
- **What was forwarded?** The six forwarded messages should be pulled and reviewed. If any contain banking details or pending payments, finance needs to verify payment instructions out-of-band right away.
- **Other activity in the 2h45m window.** Check whether the attacker sent mail from the account (internal phishing or fake invoices), registered an MFA method, or granted an OAuth app consent.

## Recommendations

**Contain.** Already done: sessions revoked, password reset, rule removed. Also confirm that no new MFA methods or OAuth grants remain on the account.

**Eradicate and block.**
- Block `b1uebonnetfreight-support.com`, `mailbox-relay.example` and 203.0.113.77 at the proxy, firewall and email gateway.
- Search all mailboxes for the message ID and for other mail from the lookalike domain.

**Prevent.**
- Require number matching or phishing-resistant MFA (FIDO2) to defeat push fatigue.
- Alert on new inbox rules that forward externally or move mail to obscure folders.
- Block automatic external forwarding at the tenant level.
- Alert on repeated MFA denials followed by a success from the same new IP.
- Monitor for typosquats of the company domain.
