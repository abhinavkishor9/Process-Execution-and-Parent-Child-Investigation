# Investigation Notes – Process Execution and Parent-Child Process Investigation
## 1. Investigation Details

| Field | Details |
|---|---|
| Endpoint | DESKTOP-9MMM37V |
| Date | 19-Dec-2026 |
| PowerShell | 7.7.1 |
| Sysmon | 15.21 |
| Event ID | 1 – Process Create |
| Start Time | 07:53:02 |
| End Time | 07:55:03 |
| Duration | 00:02:00.9974392 |
| Working Directory | C:\EPP-EDR-Labs\Step02-Lab06 |

## 2. Investigation Objective

The objective was to collect and analyze Sysmon process creation events to understand how processes were executed and how parent-child relationships could be reconstructed.

The investigation included controlled process execution and review of other process activity recorded during the same collection window.

## 3. Environment Baseline

### Sysmon Service

The following command was used:

```powershell
Get-Service Sysmon64 |
Select-Object Name, Status, StartType
```

Sysmon was installed and running.

### Sysmon Event Channel

Command:

```powershell
Get-WinEvent -ListLog "Microsoft-Windows-Sysmon/Operational" |
Select-Object LogName, IsEnabled, RecordCount
```

Observed output:

| Property | Value |
|---|---|
| LogName | Microsoft-Windows-Sysmon/Operational |
| IsEnabled | True |
| RecordCount | 52742 |

Sysmon version was checked using:

```powershell
& "C:\Tools\Sysmon\Sysmon64.exe" -?
```

The installed version was 15.21.

## 4. Controlled Process Execution

The following commands were executed:

### Command Prompt and whoami

```powershell
Start-Process -FilePath "cmd.exe" `
    -ArgumentList '/c "whoami.exe & echo LAB06_PROCESS_TEST"' `
    -Wait
```

This launched Command Prompt, which executed `whoami.exe` and printed the test marker.

### Hostname

```powershell
hostname.exe
```

Observed output:

```text
DESKTOP-9MMM37V
```

### Notepad

```powershell
Start-Process notepad.exe
```

Notepad was launched and subsequently closed.

## 5. Sysmon Event Collection

The collection window was:

```text
Start: 19-Dec-2026 07:53:02
End:   19-Dec-2026 07:55:03
```

The following query collected Sysmon Event ID 1:

```powershell
$ProcessEvents = Get-WinEvent -FilterHashtable @{
    LogName = "Microsoft-Windows-Sysmon/Operational"
    Id = 1
    StartTime = $StartTime
    EndTime = $EndTime
} -ErrorAction SilentlyContinue
```

Observed result:

```text
38
```

A total of 38 process creation events were returned during the collection window.

These records included both controlled activity and unrelated background processes.

## 6. Controlled Process Identification

Four records matched the controlled process filter.

| Process | PID | Parent Process | Parent PID |
|---|---:|---|---:|
| cmd.exe | 6436 | pwsh.exe | 8852 |
| whoami.exe | 12040 | cmd.exe | 6436 |
| HOSTNAME.EXE | 24140 | pwsh.exe | 8852 |
| notepad.exe | 10920 | pwsh.exe | 8852 |

The observed process tree was:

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

The process records showed:

- `cmd.exe` was launched by PowerShell.
- `whoami.exe` was launched by Command Prompt.
- `HOSTNAME.EXE` was launched by PowerShell.
- `notepad.exe` was launched by PowerShell.

The parent-child relationships were supported by the recorded parent process information.

## 7. Process GUID Correlation

Sysmon provides two important identifiers:

- ProcessGuid
- ParentProcessGuid

The `whoami.exe` event contained:

```text
ProcessId: 12040
ParentProcessId: 6436
ParentImage: C:\Windows\System32\cmd.exe
```

The `whoami.exe` ParentProcessGuid matched the ProcessGuid recorded for the `cmd.exe` event.

This supports the relationship between the two process creation records.

Process GUIDs are useful because Windows can reuse process IDs. A PID by itself is not always sufficient for reliable correlation across time.

## 8. Command-Line Analysis

The controlled Command Prompt event contained:

```text
"C:\Windows\System32\cmd.exe" /c "whoami.exe & echo LAB06_PROCESS_TEST"
```

The `whoami.exe` event contained:

```text
whoami.exe
```

The parent command line recorded for `whoami.exe` identified Command Prompt and the controlled test command.

This was consistent with the activity intentionally performed during the lab.

## 9. Background Process Investigation Lead

The collection also captured repeated Windows PowerShell 5.1 processes.

The observed fields included:

| Field | Observed Value |
|---|---|
| Process | powershell.exe |
| Parent Process | WmiPrvSE.exe |
| Parent PID | 8784 |
| User | NT AUTHORITY\SYSTEM |
| Integrity Level | System |
| Execution Policy Argument | Bypass |
| Script Path | C:\WMIPermanentEventLab\Payload\wmi-payload.ps1 |

Recorded command line:

```text
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\WMIPermanentEventLab\Payload\wmi-payload.ps1"
```

The records showed repeated execution of the same script through the WMI Provider Host process.

### Initial Assessment

This activity is separate from the controlled process chain.

The following characteristics make it worth investigating:

- Repeated PowerShell execution.
- WMI Provider Host as the parent.
- SYSTEM-level execution context.
- Execution policy bypass argument.
- Script execution from a dedicated lab directory.

These characteristics can occur in legitimate administrative or testing environments, but they can also appear in suspicious execution and persistence scenarios.

The Event ID 1 records alone do not establish the purpose of the activity or prove malicious execution.

### Recommended Follow-Up

Further investigation should examine:

1. Whether the WMI permanent event subscription lab was intentionally configured.
2. The contents and hash of `wmi-payload.ps1`.
3. WMI permanent event filters, consumers, and bindings.
4. The creation time and ownership of the relevant WMI objects.
5. Related Sysmon and Windows event records.
6. Whether the execution pattern is expected for the endpoint.

No conclusion about authorization or maliciousness was established in this lab.

## 10. Process Hash Review

Sysmon Event ID 1 included hash information for recorded processes where available.

The parsed process events preserved the `Hashes` field.

Hash values can support comparison with known files or threat intelligence sources, but a hash alone does not determine whether a process is malicious.

## 11. Evidence Generated

The following files were created:

```text
evidence/
├── baseline/
│   ├── system-information.txt
│   ├── sysmon-service.txt
│   └── sysmon-log-status.txt
│
├── process-events/
│   ├── parsed-process-events.csv
│   └── controlled-processes.csv
│
└── process-tree/
    └── process-tree.csv

logs/
└── sysmon-process-events.csv

analysis/
├── start-time.txt
├── end-time.txt
├── investigation-duration.txt
└── command-line-analysis.txt

reports/
├── investigation-summary.txt
├── evidence-inventory.csv
└── evidence-hashes.csv
```

## 12. Investigation Conclusion

The controlled process activity was successfully captured through Sysmon Event ID 1.

Four controlled process records were identified, and the parent-child relationships were reconstructed using process information and GUID correlation.

The investigation also identified repeated WMI-launched PowerShell activity executing a script from `C:\WMIPermanentEventLab\Payload`.

This is a separate investigation lead. Its purpose and authorization were not established through the collected process creation events alone.

The main takeaway is that process execution should be evaluated using its parent process, command line, execution context, executable path, and surrounding telemetry rather than the executable name alone.
