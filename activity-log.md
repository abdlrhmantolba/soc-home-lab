# Activity Log – SOC Home Lab

Ground truth of every activity performed on the lab VM (`DESKTOP-KRKJ9H6`, user `abdo`).
Used to validate that detections catch everything that happened.

> Times are VM local time, taken from Splunk `_time`.

## Setup & Telemetry Tests

| Time | Activity | What I ran | Event IDs |
|------|----------|------------|-----------|
| 2026-11-25 06:58:37 | Test – Process Creation audit | `whoami` | 4688 |
| 2026-11-25 17:01:09 | Test – PowerShell Script Block Logging | `powershell -enc VwBy...` (decodes to `Write-Host "lab-test-4104"`) | 4104 |
| 2026-11-25 ~17:25 | Setup – Atomic Red Team install (download cradle, expected noise) | `IEX (IWR ...install-atomicredteam.ps1)` | 4104 |

## Activities

| Time | Technique | What I ran | Event IDs |
|------|-----------|------------|-----------|
| 2026-11-30 17:19:11 | T1087.001 – Local Account Discovery | `net user` | 4104, 4688, Sysmon 1 (`net.exe` → `net1.exe`) |
| 2026-11-30 17:53:39 | T1082 – System Information Discovery | `systeminfo` | 4104, 4688, Sysmon 1 |
| 2026-11-30 17:59:43 | T1136.001 – Create Local Account | `net user labtest ... /add` | 4688, Sysmon 1, 4720, 4722, 4724, 4738 |
| 2026-11-30 21:51:50 | T1136.001 – Create Local Account (no net.exe) | `New-LocalUser -Name labtest2` | 4104, 4720, 4722, 4724, 4738 |
| 2026-11-30 22:28:03 | Cleanup – Delete account | `Remove-LocalUser -Name labtest` | 4104, 4726 |
| 2026-11-30 22:28:11 | Cleanup – Delete account | `Remove-LocalUser -Name labtest2` | 4104, 4726 |
| 2026-12-06 23:39:10 | T1053.005 – Scheduled Task | `schtasks /create /tn "LabUpdater" /tr "notepad.exe" /sc daily /st 09:00` | 4104, 4688, Sysmon 1, Sysmon 11, 4698 |
| 2026-12-07 23:26:30 | Cleanup – Delete scheduled task | `schtasks /delete /tn "LabUpdater" /f` | 4688, Sysmon 1, 4699 |
| 2026-12-07 23:47:57 | T1547.001 – Registry Run Key | `reg add "HKCU\...\CurrentVersion\Run" /v LabRunKey /d "notepad.exe"` | 4104, 4688, Sysmon 1, Sysmon 13 |
| 2026-12-07 23:59:50 | Cleanup – Delete Run Key value | `reg delete "HKCU\...\CurrentVersion\Run" /v LabRunKey /f` | 4104, 4688, Sysmon 1, Sysmon 12 (DeleteValue) |
| 2026-12-08 00:18:03 | T1059.001 – PowerShell Encoded Command | `powershell -enc VwBy...` (decodes to `Write-Host "exec-test-T1059"`) | 4104, 4688, Sysmon 1 |
| 2026-12-08 00:26:55 | T1059.001 – Evasion test (`-ec` instead of `-enc`) | `powershell -ec VwBy...` (run twice: 00:26:55 and 00:26:59) | 4104, 4688, Sysmon 1 – **missed by HL-008** |
| 2026-12-10 (time pending Splunk check) | Detection test – HL-009 download cradle keywords | `powershell -Command "IEX 'Write-Host iex-test'"` (first attempt failed on nested quotes, re-run without them) | 4104 – **matched HL-009** |
| 2026-12-10 14:07:47 / 14:08:03 | Evasion re-test – HL-008 after regex fix | `powershell -ExecutionPolicy Bypass -enc VwBy...`, `powershell /enc VwBy...`, and a negative case `powershell -ExecutionPolicy Bypass -File C:\Windows\System32\notepad.exe` (rejected: not a `.ps1`, but the process still started) | 4688, Sysmon 1 – **HL-008 verified in Splunk (All time): `-ExecutionPolicy Bypass -enc` and `/enc` matched; `-File` absent** |
| 2026-12-14 00:54:41 | Detection test – HL-006 SYSTEM-created scheduled task | Scheduled task `LabSystemCreator` (Run As SYSTEM) ran `C:\lab\make-systask.bat`, which created task `LabSysTask` (`schtasks /create ... /ru SYSTEM`). Manual control test at 00:51:59 created the same name as `abdo`. | 4698 with SubjectUserName `DESKTOP-KRKJ9H6$` (SYSTEM) |
| 2026-12-14 (time not provided) | Re-test – HL-008 after regex fix | Owner-reported test; the `-ExecutionPolicy -enc`, `/enc`, and `-File` cases are not recorded | pending details |

## Findings

- `net.exe` spawns `net1.exe`; detections must cover both.
- `New-LocalUser` creates an account without spawning a process: caught by 4720, missed by the Sysmon/`net.exe` detection.
- The password of `labtest` appears in clear text in the command line (4688 / Sysmon 1).
- Scheduled task file is written by `svchost.exe` (Task Scheduler service), not by `schtasks.exe`.
- Sysmon logs `HKCU` as `HKU\<user SID>`: Run Key detections must match on the key path, not on `HKCU`.
- Edge registers itself in the Run Key (`MicrosoftEdgeAutoLaunch_*`): this explains the Edge processes started with `--no-startup-window` seen on the first day of the lab. Legitimate software uses the same persistence technique as attackers.
- HL-008 (`*-enc*`) missed `powershell -ec`: PowerShell accepts any unambiguous prefix of `-EncodedCommand` (`-e`, `-ec`, `-en`, `-enc`). Detection gap. HL-008 was rewritten with a `match()` regex `(^|\s)[-/](e|ec|en\w*)(\s|:|$)` that also covers `/enc` and excludes `-ExecutionPolicy`. Re-verified on 2026-12-10 (14:07:47 and 14:08:03). The `-File` negative case did not produce a match.
- HL-009 (PowerShell 4104 keyword match on `IEX`, `DownloadString`, `FromBase64String`) also matches the Atomic Red Team install of 2026-11-25 (expected, legitimate). Noise from Microsoft diagnostic scripts and Cloudbase-Init still needs filtering.
- HL-010 (discovery burst, `bin _time span=1h` + `dc(Image)` >= 2) returned one bucket: host `DESKTOP-KRKJ9H6`, `2026-11-30 17:00`, `net.exe` + `systeminfo.exe`, count 3. Matches the 17:19 `net user`, 17:53 `systeminfo` and 17:59 `net user labtest /add` activities. `whoami` runs (2026-11-25, 2026-11-30 21:54) sit in other hours, so they do not correlate with this burst.
