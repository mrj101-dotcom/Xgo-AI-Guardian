# Xgo AI Guardian — Anti-AI-Hacking Design

**By Joel Garland — Xgo AI**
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

## Try it — example output

```bash
python3 guardian.py --demo
```

```
Scanned 12 events from sample_attacks.json

[HIGH] ATK-003  IP 198.51.100.22  score 10
        - very high request rate (120/min)
        - many failed logins (42)
        - attack type: credential_stuffing
[ ok ] ATK-010  IP 203.0.113.200  score 0 — no alert

9 alert(s) from 12 events.
Suggested blocklist (2 IP(s)) written to suggested-blocklist.txt
```

A missing file, a bad JSON file, or a file that is not a list of events
gives a clear `Error:` message and exit code 1 — not a crash.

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

## Speed — quicker response time

- **Demo mode is instant.** This tool runs offline on your own computer — no network, no account, no API key, and no artificial delays. A demo scan runs in well under a second.
- **Live speed, where it applies, depends on the buyer's computer, model, and endpoint** — not on Xgo. Small local models are faster; large models are slower.
- Speed here means the demo is instant and there is nothing to wait for — not a claim to be faster than ChatGPT, Grok, or any big platform.

## How Xgo compares with the big platforms — honestly

- **Simple:** single-file or standard-library code a buyer can read, edit, and run on their own computer. No hidden service, no black box, no 100-file install.
- **Offline demo, no subscription:** the demo runs with no account, no API key, and no internet connection. One-off price, no monthly fee, no per-message bill.
- **Yours to keep:** the files are the buyer's to run and change. No account to be locked out of, no platform change that takes a feature away overnight.
- **Honest limits, in writing:** every pack says what it does not do.

We do **not** claim to outperform Grok / xAI, OpenAI, or any big platform on capability, speed, or scale. They are far bigger systems, built by far bigger teams. Xgo wins on being small, simple, readable, cheap, and yours.

## Google Gemini (1.3.2)

**What Gemini can do:** Google's Gemini models (for example `gemini-3.8-flash`) understand text and images, handle long documents, and answer fast through the Gemini API. You use your own API key from Google AI Studio — see `GEMINI.md` for the exact endpoint, model, and setup.

**Gemini 3 models (Dec 2026):** default `gemini-3.8-flash` — 1,048,576-token context, up to 64,000 tokens of output, multimodal text/image/audio/video input, $0.75/$3.75 per 1M tokens intro, rising to $1.50/$7.50 after 31 Dec 2026. Pro option `gemini-3-pro` — $1.25/$5.00 per 1M tokens, 2M context for paid customers. Gemini 3 Flash Preview — $0.50/$3.00, 1M context.

No Gemini 5 exists as of Dec 2026 — latest is Gemini 3.8 Flash / Gemini 3 Pro. Updated Dec 2026.

**What this product does with it:** Optional upgrade: send a short, de-identified summary of an alert (never raw logs with personal data) to Gemini and ask it to explain the pattern in plain language for a human reviewer. The detector itself stays local and offline — Gemini only helps explain what was already found.

**Honest limits:** This product does not beat Gemini on raw capability, model size, or scale — Gemini is Google's model, and this starter simply gives you a simple way to use it. Gemini needs internet, your own key, and Google's usage terms (which may include charges). The product still works fully offline without Gemini. Gemini can get things wrong, so check its answers before acting on them. What Xgo offers instead is honest and simple: a one-off price, no subscription, no account needed, and a starter made to help people.

## Future-proofing (v1.3.2 — Dec 2026)

- **Version:** 1.3.2.
- **New in 1.3.2:** Gemini 3 models — default `gemini-3.8-flash`, pro option `gemini-3-pro` — see `GEMINI.md`; version bump only, no price change. Python tools print it with `--version`; HTML products carry it in this README and in a comment at the top of the file.
- **New in v1.3.0:** realistic output wording (sample data, no demo labels in what the buyer sees); honest limits stay in this README.
- **How to run it:** python3 guardian.py --demo. Run the demo first after any change — if the demo works, the product works.
- **How to update it:** Edit the files in this folder, re-run the demo / checks above, then re-zip the folder. Keep the price and the honest limits in this README the same unless you deliberately change them.
- **If a platform changes its API:** There is no external API here: it reads a local JSON file of events. If an attack pattern changes, add the new phrase to the detector lists in guardian.py and re-run --demo.
- **No API keys included:** No key, token, password or account is included in this product. Any live connection needs the buyer's own key/token, kept in an environment variable or in their own config file — never in the code, and never shared.
- **What stays working:** The offline demo needs nothing from the internet and no account, so it keeps working even if a platform, a model provider or a browser changes. That is the part to re-test first.
