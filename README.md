# SOC Home Lab – Splunk + Sysmon Detection Engineering

A home SOC lab on a Windows VM, built to collect endpoint telemetry, write detections mapped to MITRE ATT&CK, and validate each detection with controlled tests.

- **SIEM:** Splunk Enterprise 10.2.3 (Free license), index `homelab`
- **Telemetry:** Windows Security, System, PowerShell Operational, Sysmon Operational (SwiftOnSecurity config)
- **Forwarder:** Splunk Universal Forwarder 10.0.2 on the VM, port 9997
- **Test tooling:** Atomic Red Team, plus manual commands
- **Target:** Windows 10 Pro VM, host `DESKTOP-KRKJ9H6`

Every test is logged with timestamps and Event IDs in [`activity-log.md`](activity-log.md). That log is the ground truth used to check each detection.

## Detections

| ID | What it detects | Data source | MITRE | Status |
|----|-----------------|-------------|-------|--------|
| HL-001 | Local account discovery via `net user` / `net1` | Sysmon 1 | T1087.001 | Validated |
| HL-002 | System information discovery via `systeminfo` | Sysmon 1 | T1082 | Validated |
| HL-003 | Local account created (`4720`) | Security | T1136.001 | Validated |
| HL-004 | Local account deleted (`4726`) | Security | T1531 | Validated |
| HL-005 | Scheduled task created by a user (`4698`) | Security | T1053.005 | Validated |
| HL-006 | Scheduled task created by SYSTEM, Microsoft tasks excluded | Security | T1053.005 | Validated (SYSTEM-created task caught, 2026-12-14) |
| HL-007 | Run key persistence (`CurrentVersion\Run`) | Sysmon 13 | T1547.001 | Validated |
| HL-008 | Encoded PowerShell via `-EncodedCommand` and its prefixes | Sysmon 1 | T1059.001 | Validated (re-test on 2026-12-10, see activity log) |
| HL-009 | PowerShell download/execute keywords (`IEX`, `DownloadString`, `FromBase64String`) in decoded script content | PowerShell 4104 | T1059.001 | Validated (matched test and expected false positive) |
| HL-010 | Discovery burst: 2+ of `whoami` / `net` / `systeminfo` on one host within one hour | Sysmon 1 | T1082 / T1087.001 | Validated on test data |

**Summary:** 10 detections written, 10 validated against test data.

## Detection Engineering Notes

### HL-008: the evasion gap I found
The first version searched for `CommandLine="*-enc*"`. PowerShell accepts any unambiguous prefix of `-EncodedCommand`, so `powershell -ec ...` bypassed it. I reproduced the bypass on 2026-12-08 at 00:26 (`-ec`, run twice). The fix uses a regex that matches the flag as a whole token:

```
| where match(CommandLine, "(?i)(^|\s)[-/](e|ec|en\w*)(\s|:|$)")
```

This also covers `/enc` (PowerShell accepts `/` as a flag prefix on Windows) and excludes `-ExecutionPolicy`, which starts with `-e` and was a false positive in the first fix attempt.

### HL-009: noise from Microsoft's own scripts
PowerShell 4104 records the content of Microsoft diagnostic scripts (`TS_DiagnosticHistory`, `CL_Utility`) and Cloudbase-Init. A keyword match on `IEX` or `Invoke-Expression` alone generates many false positives. The detection is written to match the cradle keywords instead, and the noise sources are documented.

### HL-009: false positive confirmed in testing
Installing Atomic Red Team on 2026-11-25 (`IEX (IWR 'https://raw.githubusercontent.com/...')`) matched the download-cradle pattern. The install is legitimate, so this is a known false positive, and in a real SOC an analyst would triage it by checking whether the install was expected.

### HL-010: window size is a trade-off
A 5-minute window did not catch the discovery activity because the commands were 34 minutes apart. A 1-hour window caught it, at the cost of more noise from admins who run several discovery commands in the same hour.

## Test Evidence

Each entry in `activity-log.md` records the time, the command, and the Event IDs seen. Examples:

- **T1087.001:** `net user` (2026-11-25, 2026-11-30 17:19)
- **T1082:** `systeminfo` (2026-11-30 17:53)
- **T1136.001:** `net user labtest /add` and `New-LocalUser labtest2`, both cleaned up
- **T1053.005:** `schtasks /create` (`LabUpdater`), deleted after (2026-12-06 / 12-07)
- **T1547.001:** `reg add` to `HKCU\...\Run`, deleted after (2026-12-07)
- **T1059.001:** `-enc` and `-ec` encoded commands (2026-12-08 00:18 and 00:26)
- **HL-009 test:** `powershell -Command "IEX 'Write-Host iex-test'"` (2026-12-10)
- **HL-006 test:** scheduled task `LabSysTask` created by SYSTEM through `LabSystemCreator` (2026-12-14 00:54:41)

## Repository Layout

```
README.md            this file
activity-log.md      ground truth of every test, with timestamps and Event IDs
detections/          saved searches (SPL) per detection
```
