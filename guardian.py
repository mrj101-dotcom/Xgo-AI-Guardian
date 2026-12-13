#!/usr/bin/env python3
"""
Xgo AI Guardian — Anti-AI-Hacking Design (starter detector)
By Joel Garland — Xgo AI. Price: US$99 one-off.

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

VERSION = "1.3.2"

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
    """Load config.json if present (next to this file, or in the current
    folder), otherwise use defaults. A bad config warns and falls back
    to defaults instead of crashing; bad values are ignored."""
    config = dict(DEFAULTS)
    here = os.path.dirname(os.path.abspath(__file__))
    for path in (os.path.join(here, "config.json"), "config.json"):
        if os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as f:
                    user = json.load(f)
                if not isinstance(user, dict):
                    raise ValueError("config must be a JSON object")
                for key, value in user.items():
                    if key in config:
                        config[key] = value
            except (OSError, ValueError) as exc:
                print(f"Warning: could not read config {path} ({exc}); using defaults.")
            break
    # Validate numeric thresholds; ignore any that are not numbers.
    for key in ("requests_per_minute_high", "requests_per_minute_critical",
                "failed_logins_high", "failed_logins_critical",
                "alert_threshold_score", "blocklist_threshold_score"):
        try:
            config[key] = int(config[key])
        except (TypeError, ValueError):
            print(f"Warning: bad {key} in config; using default {DEFAULTS[key]}.")
            config[key] = DEFAULTS[key]
    for key in ("prompt_injection_phrases", "sensitive_paths"):
        if not isinstance(config.get(key), list):
            config[key] = DEFAULTS[key]
    return config


def _as_number(value, default=0):
    """Coerce a possibly-missing or text value to a number, safely."""
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def load_events(path):
    """Load events from a JSON file. Accepts a list, or {"events": [...]}.
    Raises ValueError with a clear message for anything else."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict):
        data = data.get("events", [])
    if not isinstance(data, list):
        raise ValueError("events file must be a JSON list, or an object with an 'events' list")
    for e in data:
        if not isinstance(e, dict):
            raise ValueError(f"each event must be a JSON object, got: {e!r}")
    return data


def score_event(event, config):
    """Score one event. Returns (score, reasons list)."""
    score = 0
    reasons = []
    detail = str(event.get("detail", "")).lower()
    rpm = _as_number(event.get("requests_per_minute", 0))
    failed = _as_number(event.get("failed_logins", 0))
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
        description="Xgo AI Guardian — defensive detector (sample data)."
    )
    parser.add_argument("--version", action="version", version="%(prog)s " + VERSION)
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
        print("Xgo AI Guardian — sample data only.")
        print("No real attacks, no live traffic.\n")
    elif args.file:
        path = args.file
    else:
        parser.print_help()
        print("\nTry: python3 guardian.py --demo")
        return 0

    try:
        events = load_events(path)
    except FileNotFoundError:
        print(f"Error: events file not found: {path}")
        print("Try: python3 guardian.py --demo")
        return 1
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

    try:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write("# Xgo AI Guardian — SUGGESTED blocklist\n")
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
    except OSError as exc:
        print(f"Error: could not write blocklist to {args.output}: {exc}")
        return 1

    print("\nReminder: not a firewall, WAF, or audit. Human review required.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
