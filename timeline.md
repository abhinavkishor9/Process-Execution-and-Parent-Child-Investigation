
# Investigation Timeline – Process Execution and Parent-Child Process Investigation

## Investigation Details

| Field | Value |
|---|---|
| Endpoint | DESKTOP-9MMM37V |
| Date | 19-Dec-2026 |
| Start Time | 07:53:02 |
| End Time | 07:55:03 |
| Duration | 2 minutes 1 second |
| Sysmon Version | 15.21 |
| Event ID | 1 – Process Create |
| Events Collected | 38 |
| Controlled Process Records | 4 |

## Activity Timeline

| Sequence | Activity | Status | Findings |
|---:|---|---|---|
| 1 | Workspace preparation | Completed | Created evidence, logs, analysis, and reports directories. |
| 2 | Endpoint baseline collection | Completed | Collected system information and Sysmon service status. |
| 3 | Sysmon channel verification | Completed | Operational channel enabled; 52,742 records at baseline. |
| 4 | Investigation start | Completed | Recorded start time: 07:53:02. |
| 5 | Controlled Command Prompt execution | Completed | Launched cmd.exe from PowerShell. |
| 6 | Controlled whoami execution | Completed | Executed whoami.exe through Command Prompt. |
| 7 | Hostname execution | Completed | Executed hostname.exe; endpoint name returned. |
| 8 | Notepad execution | Completed | Launched Notepad from PowerShell. |
| 9 | Investigation end | Completed | Recorded end time: 07:55:03. |
| 10 | Sysmon Event ID 1 collection | Completed | Retrieved 38 process creation events. |
| 11 | Process event parsing | Completed | Extracted process, parent, command-line, GUID, and hash fields. |
| 12 | Controlled process identification | Completed | Identified four controlled process records. |
| 13 | Process-tree reconstruction | Completed | Correlated parent-child relationships using process information and GUIDs. |
| 14 | Background activity review | Completed | Identified repeated WMI-launched PowerShell activity for further investigation. |
| 15 | Evidence reporting | Completed | Generated inventory, hash report, and investigation summary. |

## Controlled Process Timeline

The collected process records established these relationships:

```text
pwsh.exe (PID 8852)
│
├── cmd.exe (PID 6436)
│   └── whoami.exe (PID 12040)
│
├── HOSTNAME.EXE (PID 24140)
│
└── notepad.exe (PID 10920)
```

## Additional Investigation Lead

Repeated Windows PowerShell 5.1 processes were observed with:

- Parent: `WmiPrvSE.exe`
- Parent PID: 8784
- User: `NT AUTHORITY\SYSTEM`
- Script: `C:\WMIPermanentEventLab\Payload\wmi-payload.ps1`

The activity was identified for further investigation. Its authorization and purpose were not established during this lab.

## Evidence Generated

- Sysmon process creation event export.
- Parsed process event CSV.
- Controlled process CSV.
- Process-tree CSV.
- Command-line analysis.
- Endpoint and Sysmon baseline.
- Investigation summary.
- Evidence inventory.
- SHA256 evidence report.

## Timeline Limitations

The collection window includes both controlled and background activity.

The timeline records the documented activity sequence and exact investigation boundaries. It does not assign artificial timestamps to steps for which individual timestamps were not separately recorded.
