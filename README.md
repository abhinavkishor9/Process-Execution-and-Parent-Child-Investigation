# Process Execution and Parent-Child Process Investigation
## Overview

This lab focuses on investigating Windows process execution using Sysmon Event ID 1 (Process Create).

The objective was to understand how processes are launched, examine their command-line arguments, identify their parent processes, and reconstruct process relationships using Sysmon process GUIDs.

A controlled process chain was generated using PowerShell, Command Prompt, and standard Windows utilities. The resulting telemetry was collected and analyzed alongside background process activity recorded during the same investigation window.

## Lab Environment

| Component | Details |
|---|---|
| Endpoint | DESKTOP-9MMM37V |
| Operating System | Windows |
| Shell | PowerShell 7.7.1 |
| Sysmon Version | 15.21 |
| Sysmon Service | Sysmon64 |
| Event Channel | Microsoft-Windows-Sysmon/Operational |
| Working Directory | C:\EPP-EDR-Labs\Step02-Lab06 |
| Primary Event ID | 1 – Process Create |

## Investigation Workflow

1. Prepared the investigation workspace.
2. Collected system and Sysmon baseline information.
3. Recorded the investigation start and end times.
4. Generated controlled process execution activity.
5. Collected Sysmon Event ID 1 records.
6. Parsed process creation event data.
7. Identified the controlled processes.
8. Reconstructed parent-child process relationships.
9. Reviewed command-line arguments and executable paths.
10. Examined process hashes and generated evidence reports.

## Controlled Process Activity

The following activities were performed:

- Launched Command Prompt from PowerShell.
- Executed `whoami.exe` through Command Prompt.
- Executed `hostname.exe` directly from PowerShell.
- Launched Notepad from PowerShell.

The controlled process records confirmed these relationships:

| Process | PID | Parent Process | Parent PID |
|---|---:|---|---:|
| cmd.exe | 6436 | pwsh.exe | 8852 |
| whoami.exe | 12040 | cmd.exe | 6436 |
| HOSTNAME.EXE | 24140 | pwsh.exe | 8852 |
| notepad.exe | 10920 | pwsh.exe | 8852 |

The process GUID and parent process GUID values were also collected for correlation.

## Key Findings

### 1. Sysmon Process Creation Telemetry

The Sysmon Operational channel was enabled and contained 52,742 records at baseline collection.

During the investigation window:

- 38 Event ID 1 records were returned.
- Four records matched the controlled process filter.

### 2. Controlled Process Tree

The observed controlled process relationships were:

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

This confirms the parent-child relationships recorded for the controlled processes.

### 3. Background PowerShell Activity

The collected telemetry also contained repeated Windows PowerShell 5.1 processes.

The records showed:

- Parent process: `WmiPrvSE.exe`
- Parent PID: 8784
- User: `NT AUTHORITY\SYSTEM`
- Integrity level: System
- Command line: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\WMIPermanentEventLab\Payload\wmi-payload.ps1"`

The repeated execution pattern and WMI parent relationship warrant further investigation.

The available Event ID 1 evidence alone does not establish whether this activity was authorized, malicious, or associated with a known lab configuration.

### 4. Process Hashes

Sysmon recorded executable hash information for process creation events where available.

The parsed process records preserved the available hash values for later comparison and investigation.

A hash identifies file content; it does not independently establish whether a process is malicious.

## Investigation Window

| Detail | Value |
|---|---|
| Start | 19-Dec-2026 07:53:02 |
| End | 19-Dec-2026 07:55:03 |
| Duration | Approximately 2 minutes 1 second |
| Process Create Events | 38 |
| Controlled Process Records | 4 |

## Key Learning Outcomes

- Understanding Sysmon Event ID 1.
- Investigating process creation and command-line arguments.
- Identifying parent and child processes.
- Using ProcessGuid and ParentProcessGuid for correlation.
- Reconstructing process trees.
- Reviewing executable paths and recorded hashes.
- Separating controlled activity from background telemetry.
- Identifying unexplained process execution patterns for further investigation.

## Conclusion

Process execution investigation requires more than identifying executable names.

Parent-child relationships, command-line arguments, execution paths, user context, process GUIDs, and surrounding telemetry provide a more complete picture.

The controlled activity demonstrated expected process relationships. The background WMI-launched PowerShell activity provided an additional investigation lead that should not be dismissed or classified as malicious without further evidence.
