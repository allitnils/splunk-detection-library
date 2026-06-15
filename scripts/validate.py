#!/usr/bin/env python3
"""
validate.py — validate all detection YAML files in the detections/ directory.

Checks:
- Required fields are present and non-empty
- MITRE technique IDs match expected format (T\d{4}(\.\d{3})?)
- Severity and status values are from the allowed set
- SPL search field is non-trivially populated (basic token check)
- No duplicate IDs across the library

Usage:
    python scripts/validate.py
    python scripts/validate.py --verbose
    python scripts/validate.py --path detections/execution/
"""
import argparse
import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    print("ERROR: PyYAML required. Run: pip install pyyaml")
    sys.exit(1)

REQUIRED_FIELDS = [
    "id", "name", "mitre_tactic", "mitre_technique",
    "severity", "status", "description", "search",
    "earliest_time", "cron", "alert_threshold",
]

VALID_SEVERITIES = {"critical", "high", "medium", "low"}
VALID_STATUSES   = {"production", "testing", "deprecated"}
MITRE_PATTERN    = re.compile(r"^T\d{4}(\.\d{3})?$")
CRON_PATTERN     = re.compile(r"^(\*|[\d,\-/]+)\s+(\*|[\d,\-/]+)\s+(\*|[\d,\-/]+)\s+(\*|[\d,\-/]+)\s+(\*|[\d,\-/]+)$")
SPL_MIN_TOKENS   = 3

# ANSI colours
GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
RESET  = "\033[0m"
BOLD   = "\033[1m"


def validate_detection(path: Path) -> list[str]:
    """Return list of error strings; empty list means valid."""
    errors = []

    try:
        with open(path) as f:
            det = yaml.safe_load(f)
    except yaml.YAMLError as e:
        return [f"YAML parse error: {e}"]

    if not isinstance(det, dict):
        return ["File does not contain a YAML mapping"]

    # Skip template
    if det.get("id", "").startswith("DET-XXX"):
        return []

    # Required fields
    for field in REQUIRED_FIELDS:
        if field not in det or det[field] is None or str(det[field]).strip() == "":
            errors.append(f"Missing or empty required field: '{field}'")

    # MITRE technique format
    technique = str(det.get("mitre_technique", ""))
    if technique and not MITRE_PATTERN.match(technique):
        errors.append(f"Invalid MITRE technique format: '{technique}' (expected T1234 or T1234.001)")

    subtechnique = str(det.get("mitre_subtechnique", "") or "")
    if subtechnique and not MITRE_PATTERN.match(subtechnique):
        errors.append(f"Invalid MITRE subtechnique format: '{subtechnique}'")

    # Severity
    severity = str(det.get("severity", "")).lower()
    if severity and severity not in VALID_SEVERITIES:
        errors.append(f"Invalid severity: '{severity}'. Must be one of: {sorted(VALID_SEVERITIES)}")

    # Status
    status = str(det.get("status", "")).lower()
    if status and status not in VALID_STATUSES:
        errors.append(f"Invalid status: '{status}'. Must be one of: {sorted(VALID_STATUSES)}")

    # SPL search non-trivial check
    search = str(det.get("search", "")).strip()
    tokens = [t for t in re.split(r"\s+", search) if t]
    if len(tokens) < SPL_MIN_TOKENS:
        errors.append(f"Search field too short ({len(tokens)} tokens) — expected at least {SPL_MIN_TOKENS}")

    # Cron format
    cron = str(det.get("cron", "")).strip().strip('"\'')
    if cron and not CRON_PATTERN.match(cron):
        errors.append(f"Cron expression may be invalid: '{cron}'")

    # Alert threshold
    threshold = det.get("alert_threshold")
    if threshold is not None:
        try:
            if int(threshold) < 1:
                errors.append("alert_threshold must be >= 1")
        except (ValueError, TypeError):
            errors.append(f"alert_threshold must be an integer, got: {threshold!r}")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate Splunk detection YAML files")
    parser.add_argument("--path", default="detections", help="Path to scan (default: detections/)")
    parser.add_argument("--verbose", "-v", action="store_true", help="Show passing detections too")
    args = parser.parse_args()

    root = Path(args.path)
    if not root.exists():
        print(f"{RED}ERROR: Path not found: {root}{RESET}")
        return 1

    files = sorted(root.rglob("*.yaml"))
    files = [f for f in files if not f.name.startswith("_")]

    if not files:
        print(f"{YELLOW}No detection files found in {root}{RESET}")
        return 0

    total = 0
    passed = 0
    failed = 0
    seen_ids: dict[str, Path] = {}
    all_errors: list[tuple[Path, list[str]]] = []

    for path in files:
        total += 1
        errors = validate_detection(path)

        # Duplicate ID check
        try:
            with open(path) as f:
                det = yaml.safe_load(f) or {}
            det_id = det.get("id", "")
            if det_id and det_id != "DET-XXX":
                if det_id in seen_ids:
                    errors.append(f"Duplicate ID '{det_id}' — also in {seen_ids[det_id]}")
                else:
                    seen_ids[det_id] = path
        except Exception:
            pass

        if errors:
            failed += 1
            all_errors.append((path, errors))
        else:
            passed += 1
            if args.verbose:
                print(f"  {GREEN}✓{RESET} {path}")

    # Summary table
    print(f"\n{BOLD}Validation Results{RESET}")
    print(f"{'─' * 60}")

    if all_errors:
        for path, errors in all_errors:
            print(f"\n  {RED}✗ {path}{RESET}")
            for err in errors:
                print(f"      {YELLOW}→ {err}{RESET}")

    print(f"\n{'─' * 60}")
    print(f"  Files checked : {total}")
    print(f"  {GREEN}Passed{RESET}        : {passed}")
    print(f"  {RED}Failed{RESET}        : {failed}")
    print()

    if failed:
        print(f"{RED}Validation FAILED — {failed} file(s) have errors.{RESET}")
        return 1

    print(f"{GREEN}All detections valid.{RESET}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
