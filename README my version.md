# Process-Execution-and-Parent-Child-Investigation
## Overview
### 1. What Is Process Execution?

Process execution occurs whenever an application or executable is launched by a user, another application, a service, or the operating system.

Examples include:

- Launching Notepad.
- Executing Command Prompt.
- Running PowerShell scripts.
- Starting Windows utilities.
- Applications launching supporting processes.

For a SOC analyst, process execution telemetry helps explain what ran, when it ran, under which user context, and how it was initiated.

### 2. What Is a Parent-Child Process Relationship?

When one process launches another, the initiating process is called the parent process, and the newly created process is the child process.

Example:

```text
pwsh.exe
    └── cmd.exe
          └── whoami.exe
```

Here:

- PowerShell launches Command Prompt.
- Command Prompt launches whoami.exe.

Parent-child relationships help analysts reconstruct execution chains and understand how activity originated.

A process relationship alone does not establish malicious behavior. It must be interpreted alongside command lines, paths, user context, and other telemetry.

### 3. Sysmon Event ID 1 – Process Create

Sysmon Event ID 1 records process creation activity.

It provides useful information about the executable, its arguments, and the process that initiated it.

Important fields include:

| Field | Description |
|---|---|
| UtcTime | Process creation time in UTC |
| ProcessGuid | Unique Sysmon process identifier |
| ProcessId | Windows process ID |
| Image | Full executable path |
| CommandLine | Command used to launch the process |
| User | User associated with the process |
| Hashes | Available executable hashes |
| ParentProcessGuid | Unique identifier of the parent |
| ParentProcessId | Parent process ID |
| ParentImage | Parent executable path |
| ParentCommandLine | Parent command line |

### 4. Process ID vs Process GUID

Windows assigns a Process ID (PID) to each running process.

However, PIDs can be reused after processes terminate.

Sysmon also records a ProcessGuid, which provides a more reliable identifier for correlating process creation records.

For process-tree reconstruction, the relationship between ProcessGuid and ParentProcessGuid is especially useful.

### 5. Command-Line Analysis

The command line shows how an executable was launched and which arguments were supplied.

For example:

```text
cmd.exe /c "whoami.exe & echo LAB06_PROCESS_TEST"
```

This indicates that Command Prompt was instructed to execute two commands.

Command-line analysis helps identify:

- Script execution.
- Unusual arguments.
- Execution policy settings.
- Commands launched through interpreters.
- Unexpected use of administrative utilities.

A command line should be interpreted in context. Legitimate administrative tasks can also use powerful command-line options.

### 6. Executable Path Analysis

The `Image` field records the executable path.

The path can help determine whether a process was launched from an expected Windows or application directory.

For example:

```text
C:\Windows\System32\whoami.exe
```

An unexpected executable location may warrant investigation.

However, a familiar path or filename does not independently prove that a file is legitimate. File integrity, signature information, hashes, and surrounding activity may also be relevant.

### 7. Process Hashes

Sysmon can record hashes of executable files when the active configuration supports them.

Hashes can help analysts:

- Identify files consistently.
- Compare files across endpoints.
- Search threat intelligence sources.
- Verify whether collected files match known samples.

A hash is an identifier, not a malware verdict.

### 8. Background Process Activity

Windows generates process activity continuously.

Examples include:

- System services.
- Scheduled tasks.
- Application updates.
- WMI operations.
- User applications.
- Background maintenance.

An analyst should not assume every unexpected process is malicious.

The important task is to identify unexplained behavior and determine whether it is consistent with the endpoint's expected activity.

### 9. WMI-Launched PowerShell

Windows Management Instrumentation (WMI) provides management and monitoring capabilities.

The WMI Provider Host process, `WmiPrvSE.exe`, can initiate other processes as part of legitimate management operations.

However, WMI can also be abused for remote execution and persistence.

A process chain such as:

```text
WmiPrvSE.exe
    └── powershell.exe
          └── script.ps1
```

may warrant investigation, especially when combined with:

- Repeated execution.
- SYSTEM-level context.
- Unexpected script paths.
- Execution policy bypass arguments.
- Unusual WMI subscriptions.

These characteristics are investigative indicators, not proof of compromise.

### 10. Process-Tree Reconstruction

A process tree represents how processes were launched in relation to one another.

By correlating ProcessGuid and ParentProcessGuid, analysts can reconstruct process relationships from Sysmon records.

This helps answer:

- Which process initiated the activity?
- Which child processes were created?
- What commands were executed?
- Was the execution chain expected?
- Are there unexplained process relationships?

### 11. Evidence-Based Process Investigation

A process investigation should consider several data points together:

1. Process creation time.
2. Executable path.
3. Command-line arguments.
4. Parent process.
5. User and integrity level.
6. Process GUID relationships.
7. Available hashes.
8. Related endpoint telemetry.

No single field should determine the final incident classification.

### 12. Key Principle

Process investigation is about understanding execution context, not simply identifying executable names.

A legitimate executable can be used in suspicious ways, and an unusual process relationship may have a legitimate administrative explanation.

The analyst's responsibility is to reconstruct the execution chain, identify unexplained activity, preserve evidence, and validate findings before reaching a conclusion.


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

## Lab Objectives

### Primary Objective

Develop practical skills in investigating Windows process creation activity and reconstructing parent-child process relationships using Sysmon telemetry.

### Learning Objectives

By completing this lab, the analyst should be able to:

1. Verify Sysmon service and Operational event channel status.
2. Understand the purpose of Sysmon Event ID 1.
3. Generate controlled process execution activity.
4. Collect process creation events within a defined time window.
5. Extract structured information from Sysmon event XML.
6. Identify process IDs and executable paths.
7. Interpret process command-line arguments.
8. Understand the difference between ProcessId and ProcessGuid.
9. Correlate ParentProcessGuid with ProcessGuid.
10. Reconstruct parent-child process relationships.
11. Review executable hashes recorded by Sysmon.
12. Separate controlled process activity from background system activity.
13. Identify unusual process execution patterns for further investigation.
14. Preserve process telemetry and supporting evidence.
15. Generate an investigation summary, evidence inventory, and hash report.

### Practical Skills

The lab provides hands-on experience with:

- PowerShell process execution.
- Windows process relationships.
- Sysmon event collection.
- XML event parsing.
- CSV evidence generation.
- Process-tree reconstruction.
- Command-line investigation.
- Basic endpoint triage.

### Expected Deliverables

- Endpoint and Sysmon baseline information.
- Raw Sysmon Event ID 1 export.
- Parsed process event records.
- Controlled process records.
- Process-tree CSV.
- Command-line analysis.
- Investigation summary.
- Evidence inventory.
- SHA256 evidence report.

### Success Criteria

The exercise is successful when the analyst can:

- Collect Sysmon Event ID 1 events from a defined investigation window.
- Identify the processes intentionally executed during the exercise.
- Explain their parent-child relationships.
- Use process GUIDs to support process correlation.
- Identify background activity that requires additional investigation.
- Distinguish observed facts from assumptions.
- Preserve the collected evidence in a structured format.

### Investigation Discipline

The analyst must not classify an executable or process relationship as malicious based only on its name or command-line arguments.

Unexplained activity should be documented as an investigation lead until sufficient supporting evidence is available.

## Lab Scenario

### Scenario

A SOC analyst is reviewing endpoint telemetry from a Windows workstation.

The endpoint has Sysmon installed, and process creation events are being recorded in the Sysmon Operational event channel.

The analyst needs to understand how processes are launched, identify the parent process responsible for each execution, and determine whether the observed activity matches the expected behavior of the workstation.

A controlled process execution exercise will be performed to establish known process relationships. The collected telemetry will then be examined for both controlled and unrelated background activity.

### Investigation Environment

| Component | Details |
|---|---|
| Endpoint | DESKTOP-9MMM37V |
| Operating System | Windows |
| PowerShell | 7.7.1 |
| Sysmon | 15.21 |
| Event Channel | Microsoft-Windows-Sysmon/Operational |
| Primary Event | Event ID 1 – Process Create |

### Investigation Tasks

#### Task 1 – Establish the Baseline

Verify that Sysmon is running and its Operational event channel is enabled.

Record the endpoint information and existing event count.

#### Task 2 – Generate Known Process Activity

Execute a controlled set of Windows processes:

- Command Prompt.
- whoami.exe.
- hostname.exe.
- Notepad.

Record the investigation start and end times.

#### Task 3 – Collect Process Creation Events

Query Sysmon Event ID 1 within the recorded investigation window.

Preserve the returned events and export the results for analysis.

#### Task 4 – Parse Process Information

Extract process details, including:

- Process ID.
- Process GUID.
- Executable path.
- Command line.
- Parent process ID.
- Parent process GUID.
- Parent executable path.
- Available hashes.

#### Task 5 – Reconstruct the Process Tree

Identify the controlled processes and determine which process launched each child.

Use process GUID correlation to support the relationships.

#### Task 6 – Review Background Activity

Examine process creation records that were not part of the controlled exercise.

Look for unexpected parent processes, unusual command-line arguments, execution contexts, and repeated activity.

Document unexplained activity without automatically classifying it as malicious.

#### Task 7 – Preserve and Report Evidence

Generate the parsed event records, process tree, command-line analysis, investigation summary, evidence inventory, and SHA256 report.

### Actual Investigation Findings

The investigation collected 38 Sysmon Event ID 1 records during the approximately two-minute collection window.

Four records matched the controlled processes:

- `cmd.exe`
- `whoami.exe`
- `HOSTNAME.EXE`
- `notepad.exe`

The resulting process tree confirmed that PowerShell launched Command Prompt, hostname, and Notepad, while Command Prompt launched whoami.exe.

The collected telemetry also contained repeated PowerShell 5.1 execution initiated by `WmiPrvSE.exe`.

The command line referenced:

```text
C:\WMIPermanentEventLab\Payload\wmi-payload.ps1
```

This activity was identified as a separate investigation lead because its purpose and authorization were not established through the available process creation records.

### Analyst Assessment

The controlled process activity was consistent with the commands executed during the exercise.

The repeated WMI-launched PowerShell activity requires additional investigation, particularly examination of the referenced script and any related WMI permanent event subscriptions.

The presence of an execution policy bypass argument and SYSTEM-level execution context warrants attention, but neither characteristic independently proves malicious activity.

### Expected Conclusion

The analyst should be able to distinguish known process execution from unexplained background activity.

The final assessment must clearly separate:

- Confirmed process relationships.
- Observed background execution.
- Potential investigative concerns.
- Facts that remain unverified.

The objective is to reconstruct execution activity accurately and identify where additional evidence is required before making a security determination.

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

