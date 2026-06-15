#!/usr/bin/env python3
"""
deploy.py — deploy detections to Splunk via the REST API.

Creates or updates saved searches from YAML detection files.
Dry-run by default; use --apply to write to Splunk.

Environment variables:
    SPLUNK_HOST   — https://your-splunk:8089
    SPLUNK_TOKEN  — Bearer token (generated in Settings → Tokens)
    SPLUNK_APP    — App context for saved searches (default: search)

Usage:
    python scripts/deploy.py --dry-run
    python scripts/deploy.py --apply
    python scripts/deploy.py --apply --path detections/execution/
    python scripts/deploy.py --apply --id DET-010
"""
import argparse
import os
import sys
import urllib.parse
from pathlib import Path

try:
    import yaml
    import requests
    requests.packages.urllib3.disable_warnings()   # self-signed Splunk certs
except ImportError:
    print("ERROR: Install dependencies: pip install pyyaml requests")
    sys.exit(1)

REQUIRED_ENV = ["SPLUNK_HOST", "SPLUNK_TOKEN"]

# ANSI
GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
RESET  = "\033[0m"


def get_config() -> dict:
    missing = [k for k in REQUIRED_ENV if not os.environ.get(k)]
    if missing:
        print(f"{RED}Missing required environment variables: {', '.join(missing)}{RESET}")
        sys.exit(1)
    return {
        "host":  os.environ["SPLUNK_HOST"].rstrip("/"),
        "token": os.environ["SPLUNK_TOKEN"],
        "app":   os.environ.get("SPLUNK_APP", "search"),
    }


def saved_search_params(det: dict) -> dict:
    """Map detection YAML fields to Splunk saved search parameters."""
    search_str = det["search"].strip()
    params = {
        "name":                   det["id"],
        "search":                 search_str,
        "description":            det.get("description", "").strip(),
        "alert.severity":         {"critical": "5", "high": "4", "medium": "3", "low": "2"}.get(det.get("severity", "medium"), "3"),
        "alert_type":             "number of events",
        "alert_comparator":       "greater than",
        "alert_threshold":        str(det.get("alert_threshold", 1) - 1),
        "counttype":              "number of events",
        "relation":               "greater than",
        "quantity":               str(det.get("alert_threshold", 1) - 1),
        "cron_schedule":          str(det.get("cron", "0 * * * *")).strip('"\''),
        "dispatch.earliest_time": det.get("earliest_time", "-60m"),
        "dispatch.latest_time":   "now",
        "is_scheduled":           "1",
        "alert.track":            "1",
        "actions":                "alert_manager",
    }

    # Suppression
    suppression = det.get("suppression", {})
    if suppression and isinstance(suppression, dict):
        field  = suppression.get("field", "")
        period = suppression.get("period", 3600)
        if field:
            params["alert.suppress"]         = "1"
            params["alert.suppress.fields"]  = field
            params["alert.suppress.period"]  = str(period)

    return params


def detection_exists(cfg: dict, det_id: str) -> bool:
    url = f"{cfg['host']}/servicesNS/nobody/{cfg['app']}/saved/searches/{urllib.parse.quote(det_id)}"
    resp = requests.get(url, headers={"Authorization": f"Bearer {cfg['token']}"}, verify=False, timeout=10)
    return resp.status_code == 200


def create_or_update(cfg: dict, det: dict, dry_run: bool) -> str:
    det_id = det["id"]
    params = saved_search_params(det)
    exists = detection_exists(cfg, det_id)

    if dry_run:
        action = "UPDATE" if exists else "CREATE"
        return f"{YELLOW}[DRY-RUN] {action}{RESET} {det_id} — {det.get('name', '')}"

    if exists:
        url = f"{cfg['host']}/servicesNS/nobody/{cfg['app']}/saved/searches/{urllib.parse.quote(det_id)}"
        resp = requests.post(url, data=params, headers={"Authorization": f"Bearer {cfg['token']}"}, verify=False, timeout=15)
    else:
        url = f"{cfg['host']}/servicesNS/nobody/{cfg['app']}/saved/searches"
        resp = requests.post(url, data=params, headers={"Authorization": f"Bearer {cfg['token']}"}, verify=False, timeout=15)

    if resp.status_code in (200, 201):
        action = "Updated" if exists else "Created"
        return f"{GREEN}✓ {action}{RESET} {det_id} — {det.get('name', '')}"
    else:
        return f"{RED}✗ FAILED{RESET} {det_id} — HTTP {resp.status_code}: {resp.text[:200]}"


def load_detections(path: Path, filter_id: str | None) -> list[dict]:
    files = sorted(path.rglob("*.yaml")) if path.is_dir() else [path]
    detections = []
    for f in files:
        if f.name.startswith("_"):
            continue
        try:
            with open(f) as fh:
                det = yaml.safe_load(fh)
            if not isinstance(det, dict):
                continue
            if det.get("status") == "deprecated":
                continue
            if filter_id and det.get("id") != filter_id:
                continue
            detections.append(det)
        except yaml.YAMLError as e:
            print(f"{RED}YAML error in {f}: {e}{RESET}")
    return detections


def main() -> int:
    parser = argparse.ArgumentParser(description="Deploy detections to Splunk")
    parser.add_argument("--apply",   action="store_true", help="Write to Splunk (default is dry-run)")
    parser.add_argument("--dry-run", action="store_true", help="Preview changes without writing (default)")
    parser.add_argument("--path",    default="detections", help="Path to detection files or directory")
    parser.add_argument("--id",      default=None, help="Deploy a single detection by ID (e.g. DET-010)")
    args = parser.parse_args()

    dry_run = not args.apply

    cfg = get_config()
    detections = load_detections(Path(args.path), args.id)

    if not detections:
        print(f"{YELLOW}No detections found to deploy.{RESET}")
        return 0

    print(f"\n{'DRY-RUN — ' if dry_run else ''}Deploying {len(detections)} detection(s) to {cfg['host']}\n")

    failed = 0
    for det in detections:
        result = create_or_update(cfg, det, dry_run)
        print(f"  {result}")
        if "FAILED" in result:
            failed += 1

    print(f"\n{'─' * 60}")
    print(f"  Total   : {len(detections)}")
    print(f"  Failed  : {failed}")
    if dry_run:
        print(f"\n  {YELLOW}Dry-run complete. Re-run with --apply to write to Splunk.{RESET}")

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
