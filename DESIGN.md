# Garland AI Guardian — Anti-AI-Hacking Design

**By Joel Garland — Garland AI**
**Price: US$99 one-off**
**Status: Design + starter detector. Demo / educational only.**

## What this is

A defensive design and a small working starter detector that helps a small
business spot the signs of an automated / AI-assisted attack on its website
or API — and act on them with human review.

It is **defence only**. It does not attack, hack, scan, or bypass any other
system. It reads log / event data the buyer already owns, scores it, and
suggests what a human should review or block.

## Threat model

These are the AI-assisted attacks this design is built around. All of them
are real, common patterns — none of them need a "super-AI" to work, which is
why they are worth defending against.

### 1. AI-generated phishing
An AI writes convincing, personalised phishing emails, messages or support
tickets at scale, aimed at staff or customers, to steal logins or get a
malicious link clicked.

- Signs: many similar messages from new senders, urgent language, login
  links that look almost right, replies that arrive faster than a human
  would normally write them.

### 2. Prompt injection
An attacker puts instructions inside user input — a form field, a chat
message, a file upload, a review — trying to make an AI assistant or
chatbot ignore its rules, reveal data, or do something it should not.

- Signs: input containing phrases like "ignore previous instructions",
  "you are now…", "reveal the system prompt", "do not follow your rules",
  or encoded / obfuscated versions of the same.

### 3. Automated scanning
An AI (or a simple script driven by one) probes a site quickly: trying
many URLs, admin pages, API endpoints and parameter combinations to find
a weak spot.

- Signs: many requests in a short time from one IP, many 404s, requests
  for `/admin`, `/.env`, `/wp-admin`, backup files, and API paths that
  do not exist.

### 4. Credential stuffing
Stolen username / password lists are tried automatically against a login
form, often with slightly varied payloads to dodge simple "same password"
filters.

- Signs: many failed logins in minutes, many different usernames from one
  IP, logins at unusual hours, logins from many countries in a short window.

### 5. API abuse
An AI agent (or a script) hammers an API: scraping data, guessing keys,
replaying requests, or using a free tier far beyond normal use.

- Signs: very high request rate from one key / IP, repeated identical
  requests, requests for large ranges of IDs in order, errors followed
  immediately by retries with a changed parameter.

### 6. AI-generated spam / fake accounts
AI-written reviews, comments and sign-ups used to poison a system, fake
popularity, or smuggle links in.

- Signs: bursts of new accounts, near-identical wording, accounts that
  never do anything else, links in the first message.

## Defence layers

No single layer stops all of this. The design uses layers, so that if one
fails, the next still helps.

```
  Internet / user
       |
  [1] Input validation & prompt-injection filter
       |  reject or flag known injection phrases, strip control
       |  characters, limit input length
  [2] Rate limiting & bot checks
       |  per-IP and per-account limits, slow down bursts,
       |  CAPTCHA / verification on sensitive actions
  [3] Authentication hardening
       |  strong passwords, MFA, lockout after failed logins,
       |  alert on new-device login
  [4] Anomaly detection (guardian.py)
       |  score events, flag rapid / varied / suspicious patterns,
       |  write a suggested blocklist for human review
  [5] Human review
       |  a person decides what to block — nothing is blocked
       |  automatically by this tool
  [6] Logging & audit
       |  keep logs, review alerts weekly, keep backups,
       |  update the filters when a new pattern appears
```

### Layer 1 — Input validation & prompt-injection filter
- Limit input length (e.g. 2,000 characters for a chat message).
- Reject or flag known injection phrases (see `guardian.py` — the list is
  a starting point, not a complete list).
- Never put raw user input into a prompt that tells an AI what to do
  without clearly marking it as untrusted data.
- Strip control characters and unexpected HTML / script tags.

### Layer 2 — Rate limiting & bot checks
- Limit requests per IP per minute (e.g. 60/min for a normal page,
  10/min for login).
- Limit failed logins per account (e.g. lock out for 15 minutes after
  5 failures).
- Add a verification step (CAPTCHA / email code) on login, password
  reset, and sign-up after repeated failures.

### Layer 3 — Authentication hardening
- Require strong passwords and offer MFA.
- Alert the account owner on a login from a new device or country.
- Never store passwords in plain text; use a proper password hash.

### Layer 4 — Anomaly detection
- This is what `guardian.py` does: it scores events and flags the
  suspicious ones. It is a starting point — a real system would feed it
  live logs, not a sample file.
- Keep the thresholds in `config.example.json` and tune them: too low
  and you get false alarms; too high and you miss real attacks.

### Layer 5 — Human review
- **Nothing in this pack blocks anyone automatically.** The tool writes
  a suggested blocklist; a human reads it, checks it, and only then
  blocks an IP or account.
- This matters: automated blocking can lock out real customers.
  A false positive in a log is cheap; a false block of a real customer
  is expensive.

### Layer 6 — Logging & audit
- Keep access logs for at least 30 days.
- Review the guardian's alerts weekly.
- When a new attack pattern appears, add it to the filter list and
  update the thresholds.
- Keep offline backups — if something does get through, you need a
  clean copy to restore from.

## Architecture (text diagram)

```
  +----------------+      +----------------------+
  |  Website / API | ---> |  Log file (buyer's)  |
  |  (buyer's own) |      |  access / auth / API |
  +----------------+      +----------+-----------+
                                     |
                                     v
                          +----------------------+
                          |  guardian.py         |
                          |  - load events       |
                          |  - match patterns    |
                          |  - score risk        |
                          |  - print alerts      |
                          |  - write blocklist   |
                          +----------+-----------+
                                     |
                    +----------------+----------------+
                    |                                 |
              Alerts (screen)              suggested-blocklist.txt
              for human review             for human review only
```

There is no network access in `guardian.py`. It reads a local JSON file
and writes a local text file. It does not call any API, send any data
anywhere, or change any firewall, router or server setting.

## How to use this pack

1. Read this design document first.
2. Run the demo: `python3 guardian.py --demo`
3. Point it at your own event file: `python3 guardian.py --file your-events.json`
4. Read the alerts, check the suggested blocklist, and decide what to
   block yourself.
5. Add the layers in this document that you do not already have —
   especially rate limiting, MFA, and human review.

## Limits — read this before selling or using it

- **Demo / educational only.** This is a starter design and a small
  detector, not a firewall, WAF, intrusion-prevention system, or
  professional security product.
- **No guarantee it stops all AI attacks.** No tool can promise that.
  Attackers change their patterns; filters need updating.
- **No automatic blocking.** The blocklist is a suggestion only.
  A human must review it before anything is blocked.
- **No network access.** The detector does not watch live traffic;
  it reads a file you give it.
- **No real attack data is included.** `sample_attacks.json` is 12
  made-up examples for training and testing.
- **Needs a professional review** before use on any real system that
  holds customer data or money. For a real business, use a proper
  firewall / WAF, keep software updated, use MFA, and get an
  independent security audit.

## Price

**US$99 one-off** — design document, detector, sample attacks, README
and example config. No API key, no hosting, no support beyond the README.
