# splunk-detection-library

A production-ready, detection-as-code library for Splunk SIEM. All detections are version-controlled YAML files, MITRE ATT&CK mapped, and deployed via the Splunk REST API — peer-review gated through GitHub Actions.

> Built for enterprise security teams who are tired of managing detections through the Splunk UI with no audit trail.

## Why detection-as-code?

| Pain point | This library |
|---|---|
| Detections modified without review | Every change goes through a PR |
| No idea who changed what or when | Git history is the audit trail |
| Duplicate or conflicting alerts | Structured YAML + CI validation |
| MITRE ATT&CK coverage is a guess | Coverage map generated from source |
| Onboarding a new detection takes hours | Templated YAML, validated in CI |

## MITRE ATT&CK Coverage

| ID | Name | Tactic | Technique | Severity | Status |
|---|---|---|---|---|---|
| DET-001 | Brute Force Authentication | Initial Access | T1110 | High | Production |
| DET-002 | Impossible Travel Login | Initial Access | T1078 | Critical | Production |
| DET-010 | Encoded PowerShell Execution | Execution | T1059.001 | High | Production |
| DET-011 | Living-off-the-Land Binary Abuse | Execution | T1218 | High | Production |
| DET-020 | New Local Administrator Added | Persistence | T1098 | Critical | Production |
| DET-021 | Suspicious Scheduled Task Created | Persistence | T1053.005 | High | Production |
| DET-030 | Token Impersonation via Logon | Privilege Escalation | T1134.001 | High | Production |
| DET-040 | LSASS Memory Dump Attempt | Credential Access | T1003.001 | Critical | Production |
| DET-050 | PsExec-Like Lateral Movement | Lateral Movement | T1570 | High | Production |
| DET-060 | DNS Exfiltration via Long Queries | Exfiltration | T1048.003 | Medium | Production |

## Detection format

Every detection is a YAML file:

```yaml
id: DET-001
name: Brute Force Authentication
mitre_tactic: Initial Access
mitre_technique: T1110
mitre_subtechnique: ""
severity: high          # critical / high / medium / low
status: production      # production / testing / deprecated
description: |
  Detects more than 10 failed authentication attempts from a single source IP
  within a 5-minute window, indicating a brute force or password spray attack.
search: |
  `auth_index` (EventCode=4625 OR "Failed password")
  | bucket _time span=5m
  | stats count by _time, src_ip, user
  | where count > 10
  | table _time, src_ip, user, count
earliest_time: -15m
cron: "*/5 * * * *"
alert_threshold: 1
suppression:
  field: src_ip
  period: 3600
references:
  - https://attack.mitre.org/techniques/T1110/
  - https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625
tags: [authentication, brute-force, windows, linux]
```

## Prerequisites

- Splunk Enterprise 9.0+ or Splunk Cloud
- Python 3.10+ (for validation and deployment scripts)
- PyYAML: `pip install pyyaml requests`
- Upload `lib/lookups/lolbas_binaries.csv` to Splunk as a lookup table
- Install macros from `lib/macros.conf` into your Splunk app

## Quickstart

### 1. Clone and validate

```bash
git clone https://github.com/allitnils/splunk-detection-library
cd splunk-detection-library
pip install pyyaml
python scripts/validate.py
```

### 2. Configure Splunk connection

```bash
export SPLUNK_HOST=https://your-splunk-instance:8089
export SPLUNK_TOKEN=your-splunk-hec-or-api-token
```

### 3. Dry-run deploy

```bash
python scripts/deploy.py --dry-run
```

### 4. Deploy

```bash
python scripts/deploy.py --apply
```

## Adding a new detection

1. Copy `detections/_template.yaml` to the appropriate tactic directory
2. Fill in all required fields (validator will catch missing ones)
3. Test the SPL in Splunk — paste the `search` field directly into the search bar
4. Open a PR — CI validates structure and MITRE technique IDs
5. After approval, run `deploy.py --apply` or let your CD pipeline handle it

## Macros

Define these in your Splunk app's `macros.conf` (or use the file in `lib/macros.conf`):

| Macro | Expands to |
|---|---|
| `auth_index` | `index=auth sourcetype IN (linux_secure, WinEventLog:Security)` |
| `windows_index` | `index=windows` |
| `network_index` | `index=network` |
| `baseline_period` | `-7d` |

## Lookups

| File | Purpose |
|---|---|
| `lib/lookups/lolbas_binaries.csv` | Risk scores for known living-off-the-land binaries |

Upload to Splunk: **Settings → Lookups → Lookup table files → Add new**

## Deployment via CI/CD

The included GitHub Actions workflow validates on every PR. To auto-deploy on merge to `main`, add a deploy step to `.github/workflows/validate.yml` using `scripts/deploy.py --apply` with your Splunk credentials stored as GitHub Secrets.

## Suppression

Each detection supports field-based suppression to prevent alert storms. The `suppression.field` and `suppression.period` are passed to the Splunk saved search `suppress` settings by `deploy.py`.

## Licence

MIT — fork, adapt, contribute back.
