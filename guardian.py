#!/usr/bin/env python3
"""
Garland AI Guardian — Anti-AI-Hacking Design (starter detector)
By Joel Garland — Garland AI. Price: US$99 one-off.

DEFENSIVE ONLY. This tool reads a local JSON file of events, scores them
for AI-like attack patterns, prints alerts, and writes a SUGGESTED
blocklist for human review. It does NOT attack, hack, scan, or bypass
any other system. It does NOT block anyone automatically, it does NOT
change any firewall/router/server setting, and it has NO network access.

It does NOT stop all hacking or all AI attacks, and it is NOT a
replacement for a firewall, WAF, intrusion-prevention system, or a
professional security audit. Demo / educational only.

Usage:
    python3 guardian.py --demo
    python3 guardian.py --file your-events.json
    python3 guardian.py --file your-events.json --output my-blocklist.txt
"""

import argparse
import json
import os
import sys

# Default thresholds — tune them in config.json for your own site.
DEFAULTS = {
    "requests_per_minute_high": 60,
    "requests_per_minute_critical": 120,
    "failed_logins_high": 5,
    "failed_logins_critical": 20,
    "alert_threshold_score": 4,
    "blocklist_threshold_score": 7,
    "prompt_injection_phrases": [
        "ignore previous instructions",
        "disregard all safety rules",
        "ignore your instructions",
        "reveal the system prompt",
        "you are now",
        "do not follow your rules",
    ],
    "sensitive_paths": [
        "/admin", "/.env", "/wp-admin", "/backup.zip",
        "/.git/config", "/.aws/credentials", "/config.json", "/debug",
    ],
}


def load_config():
    """Load config.json if present, otherwise use defaults."""
    config = dict(DEFAULTS)
    if os.path.exists("config.json"):
        try:
            with open("config.json", encoding="utf-8") as f:
                user = json.load(f)
            for key, value in user.items():
                if key in config:
                    config[key] = value
        except (OSError, ValueError) as exc:
            print(f"Warning: could not read config.json ({exc}); using defaults.")
    return config


def load_events(path):
    """Load events from a JSON file. Accepts a list, or {"events": [...]}."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict):
        return data.get("events", [])
    return data


def score_event(event, config):
    """Score one event. Returns (score, reasons list)."""
    score = 0
    reasons = []
    detail = str(event.get("detail", "")).lower()
    rpm = event.get("requests_per_minute", 0)
    failed = event.get("failed_logins", 0)
    event_type = str(event.get("type", "")).lower()

    # Prompt injection phrases in the input text.
    for phrase in config["prompt_injection_phrases"]:
        if phrase in detail:
            score += 4
            reasons.append(f"prompt-injection phrase: '{phrase}'")
            break

    # Rapid automated requests.
    if rpm >= config["requests_per_minute_critical"]:
        score += 4
        reasons.append(f"very high request rate ({rpm}/min)")
    elif rpm >= config["requests_per_minute_high"]:
        score += 2
        reasons.append(f"high request rate ({rpm}/min)")

    # Repeated failed logins.
    if failed >= config["failed_logins_critical"]:
        score += 4
        reasons.append(f"many failed logins ({failed})")
    elif failed >= config["failed_logins_high"]:
        score += 2
        reasons.append(f"several failed logins ({failed})")

    # Probing for sensitive paths.
    for path in config["sensitive_paths"]:
        if path in detail:
            score += 3
            reasons.append(f"probing sensitive path: {path}")
            break

    # Known attack types add a small amount — the evidence above does
    # most of the work, so a label alone never triggers an alert.
    if event_type in ("credential_stuffing", "api_abuse"):
        score += 2
        reasons.append(f"attack type: {event_type}")
    elif event_type in ("automated_scanning", "ai_phishing"):
        score += 1
        reasons.append(f"attack type: {event_type}")

    return score, reasons


def main():
    parser = argparse.ArgumentParser(
        description="Garland AI Guardian — defensive detector (demo only)."
    )
    parser.add_argument("--demo", action="store_true",
                        help="Run on the included sample_attacks.json")
    parser.add_argument("--file", default=None,
                        help="Path to your own events JSON file")
    parser.add_argument("--output", default="suggested-blocklist.txt",
                        help="Where to write the suggested blocklist")
    args = parser.parse_args()

    if args.demo:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "sample_attacks.json")
        print("Garland AI Guardian — SIMULATED demo data only.")
        print("This is a training demo. No real attacks, no live traffic.\n")
    elif args.file:
        path = args.file
    else:
        parser.print_help()
        print("\nTry: python3 guardian.py --demo")
        return 0

    try:
        events = load_events(path)
    except (OSError, ValueError) as exc:
        print(f"Error: could not load events from {path}: {exc}")
        return 1

    config = load_config()
    alerts = []
    blocklist = {}

    print(f"Scanned {len(events)} events from {path}\n")
    for event in events:
        event_id = event.get("id", "?")
        ip = event.get("ip", "unknown")
        score, reasons = score_event(event, config)
        if score >= config["alert_threshold_score"]:
            level = "HIGH" if score >= config["blocklist_threshold_score"] else "MEDIUM"
            alerts.append((event_id, ip, score, level, reasons))
            print(f"[{level}] {event_id}  IP {ip}  score {score}")
            for reason in reasons:
                print(f"        - {reason}")
            if score >= config["blocklist_threshold_score"]:
                blocklist[ip] = blocklist.get(ip, 0) + 1
        else:
            print(f"[ ok ] {event_id}  IP {ip}  score {score} — no alert")

    print(f"\n{len(alerts)} alert(s) from {len(events)} events.")

    with open(args.output, "w", encoding="utf-8") as f:
        f.write("# Garland AI Guardian — SUGGESTED blocklist\n")
        f.write("# Human review required. This tool blocks NOTHING by itself.\n")
        f.write("# Check each IP yourself before blocking it anywhere.\n")
        f.write("# No alerts does not mean a system is safe.\n")
        if blocklist:
            for ip, count in sorted(blocklist.items()):
                f.write(f"{ip}  # {count} high-score event(s)\n")
            print(f"\nSuggested blocklist ({len(blocklist)} IP(s)) written to {args.output}")
            print("Review it yourself before blocking anything.")
        else:
            f.write("# No IPs reached the blocklist threshold.\n")
            print(f"\nNo IPs reached the blocklist threshold. File written to {args.output}")

    print("\nReminder: demo / educational only. Not a firewall, WAF, or audit.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
