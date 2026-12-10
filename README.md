# Garland AI Guardian — Anti-AI-Hacking Design

**By Joel Garland — Garland AI**
**Price: US$99 one-off**

## What this is

A defensive design and a small working detector that helps a small business
spot the signs of an automated / AI-assisted attack — and act on them with
human review.

Read `DESIGN.md` first. It explains the threat model (AI phishing, prompt
injection, automated scanning, credential stuffing, API abuse), the six
defence layers, and the architecture. This README is the quick start.

## What it does

- Loads attack / event data from a JSON file (sample data included).
- Detects AI-like attack patterns:
  - Prompt-injection phrases in chat messages and form fields.
  - Rapid automated requests (high requests per minute).
  - Repeated failed logins with varied usernames / payloads.
  - Probing for sensitive paths (`/admin`, `/.env`, `/wp-admin`, backups).
  - API abuse (very high request rate, scraping IDs in order).
- Scores each event for risk and prints plain-English alerts.
- Writes a **suggested** blocklist file of suspicious IPs — for human
  review only. It blocks nothing by itself.

## What it does NOT do

- It does **not** attack, hack, scan, or bypass any other system.
- It does **not** stop all hacking or all AI attacks. No tool can promise that.
- It does **not** replace a firewall, WAF, intrusion-prevention system,
  or professional security audit.
- It does **not** watch live traffic and has **no network access**. It reads
  a local file you give it.
- It does **not** block anyone automatically. A human must review the
  suggested blocklist before anything is blocked.
- It does **not** include real attack data. `sample_attacks.json` is 12
  made-up examples for training and testing.
- No alerts does not mean a system is safe.

## Setup — 5 steps

1. You need Python 3 (3.8 or newer). No extra packages are needed —
   the tool uses the standard library only.
2. Unzip the pack and open a terminal in the folder.
3. Run the demo:
   ```
   python3 guardian.py --demo
   ```
4. To check your own event file (same format as `sample_attacks.json`):
   ```
   python3 guardian.py --file your-events.json
   ```
5. Read the alerts on screen, open `suggested-blocklist.txt`, check each
   IP yourself, and only then decide what to block in your own firewall
   or hosting panel.

## Files in this pack

- `DESIGN.md` — full design: threat model, defence layers, architecture.
- `guardian.py` — the detector (standard library only, no network).
- `sample_attacks.json` — 12 made-up attack examples (demo data only).
- `README.md` — this file.
- `config.example.json` — example thresholds. Copy it to `config.json`
  and tune it for your own site. No real keys belong in it.

## Limits

- Demo / educational only. For any real system that holds customer data
  or money, use a proper firewall / WAF, keep software updated, use MFA,
  and get an independent security audit.
- Attackers change their patterns. The filter phrases and thresholds in
  this pack are a starting point — they need updating as new patterns appear.
- The buyer must test everything with sample data first.

## Price

**US$99 one-off.** No API key, no hosting, no support beyond this README.
Buyers may use it in their own business, but may not resell the pack
itself as their own work.
