# Investigation Timeline 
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

