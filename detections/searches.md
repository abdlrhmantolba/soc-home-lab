# Detections – SPL reference

All searches run against `index=homelab`. Each entry lists the MITRE technique, the search, and its status in the lab.

## HL-001 – Local account discovery (T1087.001)
Status: validated.
```
index=homelab source="*sysmon*" EventCode=1 (Image="*\\net1.exe" OR Image="*\\net.exe") CommandLine="*user*"
| table _time Image CommandLine ParentImage
```

## HL-002 – System information discovery (T1082)
Status: validated.
```
index=homelab source="*sysmon*" EventCode=1 Image="*\\systeminfo.exe"
| table _time Image CommandLine ParentImage
```

## HL-003 – Local account created (T1136.001)
Status: validated.
```
index=homelab EventCode=4720
| table _time SamAccountName SubjectUserName
```

## HL-004 – Local account deleted (T1531)
Status: validated.
```
index=homelab EventCode=4726
| table _time TargetUserName SubjectUserName
```

## HL-005 – Scheduled task created by a user (T1053.005)
Status: validated.
```
index=homelab EventCode=4698 SubjectUserName!="*$"
| rex field=TaskContent "<Command>(?<Command>[^<]+)</Command>"
| table _time TaskName Command SubjectUserName
```

## HL-006 – Scheduled task created by SYSTEM, Microsoft tasks excluded (T1053.005)
Status: written, not yet tested against a SYSTEM-created task.
```
index=homelab EventCode=4698 SubjectUserName="*$"
| rex field=TaskContent "<Command>(?<Command>[^<]+)</Command>"
| search NOT TaskName="\\Microsoft\\Windows\\*"
| table _time TaskName Command SubjectUserName
```

## HL-007 – Run key persistence (T1547.001)
Status: validated.
```
index=homelab EventCode=13 TargetObject="*\\Software\\Microsoft\\Windows\\CurrentVersion\\Run*"
| table _time Image TargetObject Details
```

## HL-008 – Encoded PowerShell, all -EncodedCommand prefixes (T1059.001)
Status: fixed.
```
index=homelab source="*sysmon*" EventCode=1 Image="*\\powershell.exe" (CommandLine="*-e*" OR CommandLine="*/e*")
| where match(CommandLine, "(?i)(^|\s)[-/](e|ec|en\w*)(\s|:|$)")
| table _time Image CommandLine
```

## HL-009 – Download/execute keywords in decoded PowerShell (T1059.001)
Status: validated. Matches the Atomic Red Team install (expected false positive) and the iex-test.
```
index=homelab EventCode=4104 (ScriptBlockText="*IEX*" OR ScriptBlockText="*DownloadString*" OR ScriptBlockText="*FromBase64String*")
| table _time ScriptBlockText
```

## HL-010 – Discovery burst on one host within one hour (T1082 / T1087.001)
Status: validated on test data.
```
index=homelab source="*sysmon*" EventCode=1 (Image="*\\whoami.exe" OR Image="*\\net.exe" OR Image="*\\systeminfo.exe")
| bin _time span=1h
| stats dc(Image) as distinct_cmds values(Image) as commands count by host, _time
| where distinct_cmds >= 2
```
