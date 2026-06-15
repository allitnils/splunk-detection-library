# Contributing to splunk-detection-library

Thank you for contributing. This library is a production-quality SIEM detection library and contributions must meet the same bar as the existing detections.

## Before you start

- Browse [MITRE ATT&CK](https://attack.mitre.org/) to confirm the technique you're addressing
- Check `docs/MITRE-COVERAGE.md` to avoid duplicating an existing detection
- Search for related detections — your rule may extend an existing one rather than stand alone

## Detection IDs

IDs are allocated by tactic range:

| Tactic | Range |
|---|---|
| Initial Access | DET-001 → DET-009 |
| Execution | DET-010 → DET-019 |
| Persistence | DET-020 → DET-029 |
| Privilege Escalation | DET-030 → DET-039 |
| Defense Evasion | DET-041 → DET-049 |
| Credential Access | DET-040 (reserved), DET-041+ |
| Lateral Movement | DET-050 → DET-059 |
| Exfiltration | DET-060 → DET-069 |
| Command & Control | DET-070 → DET-079 |
| Other / Cross-tactic | DET-080+ |

Pick the next free ID in the appropriate range. Check existing files to confirm it is unused.

## Writing a detection

Copy `detections/_template.yaml` and fill every field. Use the existing detections as style reference.

### Required fields

| Field | Notes |
|---|---|
| `id` | Allocated from range above |
| `name` | Sentence case, ≤ 60 characters |
| `mitre_tactic` | Match the ATT&CK tactic name exactly (e.g. `Execution`) |
| `mitre_technique` | Format: `T1234` |
| `severity` | `critical`, `high`, `medium`, or `low` |
| `status` | New detections use `testing` until validated in production |
| `description` | Two to four sentences: what the detection catches, why it matters |
| `search` | Valid SPL. Use macros from `lib/macros.conf` where appropriate |
| `earliest_time` | Rolling window (e.g. `-60m`, `-24h`) |
| `cron` | Five-field cron expression |
| `alert_threshold` | Integer ≥ 1 |

### SPL quality bar

- Use `stats`, `eval`, `where`, and `table` in preference to `rex` where possible
- Use macros for shared index/sourcetype definitions (see `lib/macros.conf`)
- Use lookups from `lib/lookups/` rather than hardcoding lists of values
- Comment non-obvious SPL logic with `| comment "..."` or inline `| eval _comment="..."`
- All field names must match the Splunk CIM schema where applicable

### Tune before submitting

Estimate the expected alert volume per day. If a detection fires > 20 times/day in a typical enterprise without tuning, add a `suppression` block or tighten the `where` clause. Include tuning notes in the `false_positives` list.

### False positive guidance

Document at least two known false positive scenarios in the `false_positives` list. This is the most important field for operators who inherit your detection.

## Lookups

If your detection requires a lookup, add the CSV to `lib/lookups/` with a header row and realistic sample data. Reference it in your SPL as `inputlookup <filename>.csv`.

## Validation

Run the validator before opening a PR:

```bash
pip install pyyaml
python scripts/validate.py --verbose
```

All files must pass with exit code 0. The GitHub Actions workflow runs the same check on every push.

## Pull request checklist

Before opening a PR, confirm:

- [ ] ID is unique (no duplicate in the library)
- [ ] `status: testing` (not `production`) for new detections
- [ ] `python scripts/validate.py` exits 0
- [ ] `MITRE-COVERAGE.md` updated with the new row
- [ ] Description explains the *why*, not just the *what*
- [ ] `false_positives` contains at least two entries
- [ ] Suppression block included if alert volume may be high

## Promoting to production

Change `status: testing` → `status: production` only after the detection has been validated in a real environment for at least 30 days with no runaway false-positive rate.

## Deprecating a detection

Do not delete detection files. Change `status: production` → `status: deprecated` and add a `deprecated_reason` field explaining why (superseded by DET-XXX, technique no longer relevant, too noisy, etc.). The validator and deploy script both skip deprecated files.
