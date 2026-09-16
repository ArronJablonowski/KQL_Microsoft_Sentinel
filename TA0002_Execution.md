# TA0002 - Execution

[[00_Master_KQL_Index|← Master KQL index]]

These behavior-based hunting starters cover selected ATT&CK v19.2 Execution techniques with telemetry commonly available to Microsoft Sentinel or Microsoft Defender XDR. Every example is a **Hunting starter** with **Syntax reviewed; tenant validation required** status; none is production-ready without connector, schema, baseline, threshold, and false-positive validation in the target tenant.

### [[T1059.001]] - PowerShell — Encoded or download-capable PowerShell

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0002-t1059-001-encoded-powershell
> tactic_id:: TA0002
> tactic:: Execution
> technique_id:: T1059.001
> technique_name:: PowerShell
> query_name:: Encoded or download-capable PowerShell
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: ASIM `_Im_ProcessCreate`
> asim_schemas:: ProcessEvent
> data_connectors:: Any enabled connector with an ASIM ProcessEvent parser
> required_columns:: TimeGenerated, Dvc, ActorUsername, ActingProcessName, TargetProcessName, TargetProcessCommandLine, TargetProcessId, EventProduct
> platforms:: Windows, Linux, macOS
> entity_mapping:: Host=Dvc; Account=ActorUsername; Process=TargetProcessName
> lookback:: 1d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, execution, T1059.001, asim, process, powershell, hunting

- **Detection hypothesis:** PowerShell launched with encoded-content or network/download primitives is more likely to represent scripted payload execution than ordinary interactive administration.
- **ATT&CK mapping rationale:** The behavior directly invokes the PowerShell interpreter, matching T1059.001.
- **Telemetry requirements:** An enabled ASIM ProcessEvent source must populate target process name and command line.
- **Surface note:** `_Im_ProcessCreate` is a Sentinel workspace parser; parser coverage and field completeness vary by connected source.

#### KQL hunting starter:

```kql
let Lookback = 1d;
_Im_ProcessCreate(starttime=ago(Lookback))
| where TargetProcessName endswith "powershell.exe"
    or TargetProcessName endswith "pwsh.exe"
    or TargetProcessName endswith "/powershell"
    or TargetProcessName endswith "/pwsh"
| where TargetProcessCommandLine has_any
    ("EncodedCommand", "FromBase64String", "DownloadString", "Invoke-WebRequest", "Invoke-RestMethod", "Invoke-Expression")
    or TargetProcessCommandLine contains " -enc "
    or TargetProcessCommandLine contains " iex "
| project TimeGenerated, Dvc, ActorUsername, ActingProcessName,
    TargetProcessName, TargetProcessCommandLine, TargetProcessId, EventProduct
| order by TimeGenerated desc
```

#### How it works:

- Filters through the ASIM parser before applying process-name and command-line tests.
- Combines explicit high-signal PowerShell primitives with common shortened switches.
- Preserves host, account, parent process, process ID, and source product for pivoting.

#### Operationalization:

- **Entity mappings:** Map `Dvc` to Host, `ActorUsername` to Account, and the target process fields to Process.
- **Triage:** Inspect the complete command, signer/hash in the underlying source, parent ancestry, outbound connections, and subsequent child processes.
- **Tuning and false positives:** Allowlist signed management scripts, software deployment tooling, and approved automation accounts only after reviewing their stable command patterns.
- **Validation:** Replay representative administrative and adversary-emulation commands; confirm every active parser supplies a usable command line before considering a rule.

#### Sources:

- [MITRE ATT&CK T1059.001 - PowerShell](https://attack.mitre.org/techniques/T1059/001/)
- [Microsoft Sentinel ASIM Process Event schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-process-event)

### [[T1059.003]] - Windows Command Shell — Command shell launching proxy utilities

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0002-t1059-003-command-shell-proxy-utilities
> tactic_id:: TA0002
> tactic:: Execution
> technique_id:: T1059.003
> technique_name:: Windows Command Shell
> query_name:: Command shell launching proxy utilities
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceProcessEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, FileName, ProcessCommandLine, ProcessId, InitiatingProcessFileName, InitiatingProcessCommandLine
> platforms:: Windows
> entity_mapping:: Device=DeviceId/DeviceName; Account=AccountDomain/AccountName; Process=FileName/ProcessId
> lookback:: 1d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, execution, T1059.003, defender-xdr, process, cmd, hunting

- **Detection hypothesis:** `cmd.exe` used as a launcher for commonly abused proxy or transfer utilities is more suspicious than a standalone shell.
- **ATT&CK mapping rationale:** The execution path relies on the Windows command shell, matching T1059.003.
- **Telemetry requirements:** Defender for Endpoint process creation with full command lines.
- **Surface note:** This is Defender Advanced Hunting KQL and uses `Timestamp`, not Sentinel workspace `TimeGenerated`.

#### KQL hunting starter:

```kql
let Lookback = 1d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName =~ "cmd.exe"
| where ProcessCommandLine contains "/c "
| where ProcessCommandLine has_any
    ("certutil", "bitsadmin", "rundll32", "regsvr32", "mshta", "powershell", "wmic")
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    FileName, ProcessCommandLine, ProcessId,
    InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

#### How it works:

- Restricts evaluation to command-shell process creation.
- Requires `/c` execution plus a utility frequently used for payload staging or proxy execution.
- Returns parent context to distinguish user activity from document, browser, service, or scheduled-task ancestry.

#### Operationalization:

- **Entity mappings:** Use `DeviceId`/`DeviceName`, account fields, and `ProcessId` with the process command line.
- **Triage:** Follow the process tree, inspect files and URLs referenced by the command, and review network events around the same timestamp.
- **Tuning and false positives:** Build narrow exceptions for known packaging, help-desk, and endpoint-management commands rather than excluding utilities globally.
- **Validation:** Run approved test commands on an onboarded device and confirm command-line collection and custom-detection compatibility.

#### Sources:

- [MITRE ATT&CK T1059.003 - Windows Command Shell](https://attack.mitre.org/techniques/T1059/003/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### [[T1047]] - Windows Management Instrumentation — WMI process creation from the command line

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0002-t1047-wmi-process-creation
> tactic_id:: TA0002
> tactic:: Execution
> technique_id:: T1047
> technique_name:: Windows Management Instrumentation
> query_name:: WMI process creation from the command line
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: SecurityEvent
> asim_schemas:: None
> data_connectors:: Windows Security Events via Azure Monitor Agent
> required_columns:: TimeGenerated, EventID, Computer, SubjectAccount, NewProcessName, CommandLine, ParentProcessName, NewProcessId
> platforms:: Windows
> entity_mapping:: Host=Computer; Account=SubjectAccount; Process=NewProcessName/NewProcessId
> lookback:: 1d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, execution, T1047, securityevent, wmi, hunting

- **Detection hypothesis:** A process-creation command issued through `wmic` or the `Win32_Process` class can indicate local or remote WMI execution.
- **ATT&CK mapping rationale:** WMI is the execution mechanism described by T1047.
- **Telemetry requirements:** Windows Security event 4688 with command-line auditing enabled and collected.
- **Surface note:** The query is workspace-native and returns `TimeGenerated`; environments without 4688 command lines cannot support this behavior reliably.

#### KQL hunting starter:

```kql
let Lookback = 1d;
SecurityEvent
| where TimeGenerated >= ago(Lookback)
| where EventID == 4688
| where NewProcessName endswith @"\wmic.exe"
    or CommandLine contains "Win32_Process"
| where CommandLine has_all ("process", "create")
    or CommandLine has_all ("process", "call", "create")
    or CommandLine contains "Win32_Process"
| project TimeGenerated, Computer, SubjectAccount, NewProcessName,
    CommandLine, ParentProcessName, NewProcessId
| order by TimeGenerated desc
```

#### How it works:

- Filters early to audited process creation.
- Identifies both legacy `wmic process call create` syntax and commands referencing `Win32_Process`.
- Keeps parent and user context for distinguishing remote administration from unusual execution.

#### Operationalization:

- **Entity mappings:** Map `Computer`, `SubjectAccount`, and the new-process fields.
- **Triage:** Determine whether a remote node was specified, inspect the created command, and correlate with logon 4624, network, and child-process activity.
- **Tuning and false positives:** Baseline endpoint-management and administrator use by exact account, source host, and command—not by `wmic.exe` alone.
- **Validation:** Confirm event 4688 includes `CommandLine` on representative endpoints and exercise both local and remote authorized WMI execution.

#### Sources:

- [MITRE ATT&CK T1047 - Windows Management Instrumentation](https://attack.mitre.org/techniques/T1047/)
- [Azure Monitor SecurityEvent table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent)

### [[T1053.005]] - Scheduled Task — Suspicious executable in a newly registered task

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0002-t1053-005-suspicious-scheduled-task
> tactic_id:: TA0002
> tactic:: Execution
> technique_id:: T1053.005
> technique_name:: Scheduled Task
> query_name:: Suspicious executable in a newly registered task
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: SecurityEvent
> asim_schemas:: None
> data_connectors:: Windows Security Events via Azure Monitor Agent
> required_columns:: TimeGenerated, EventID, Computer, SubjectAccount, EventData
> platforms:: Windows
> entity_mapping:: Host=Computer; Account=SubjectAccount; Process=task action from TaskContent
> lookback:: 1d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, execution, T1053.005, securityevent, scheduled-task, hunting

- **Detection hypothesis:** A newly registered task whose XML action launches a scripting or proxy-execution utility is a useful execution lead.
- **ATT&CK mapping rationale:** Event 4698 records creation of a Windows scheduled task, the mechanism in T1053.005.
- **Telemetry requirements:** Collected Security event 4698 with the `EventData` XML string retaining the named `TaskName` and `TaskContent` elements.
- **Surface note:** Validate the event payload shape because Windows versions and collection paths can expose task XML differently.

#### KQL hunting starter:

```kql
let Lookback = 1d;
SecurityEvent
| where TimeGenerated >= ago(Lookback)
| where EventID == 4698
| extend ParsedEventData = parse_xml(EventData)
| mv-apply EventField = ParsedEventData.EventData.Data on (
    extend FieldName = tostring(EventField["@Name"]),
        FieldValue = tostring(EventField["#text"])
    | summarize TaskName = take_anyif(FieldValue, FieldName == "TaskName"),
        TaskContent = take_anyif(FieldValue, FieldName == "TaskContent")
  )
| where TaskContent has_any
    ("powershell", "pwsh", "cmd", "rundll32", "regsvr32", "mshta", "wscript", "cscript")
| project TimeGenerated, Computer, SubjectAccount, TaskName, TaskContent
| order by TimeGenerated desc
```

#### How it works:

- Restricts input to scheduled-task registration events.
- Parses the `EventData` string as XML and extracts task name and content by each `<Data Name="...">` attribute.
- Searches the task action for interpreters and proxy binaries with frequent adversary use.

#### Operationalization:

- **Entity mappings:** Map `Computer` and `SubjectAccount`; derive a Process entity from the task action during rule engineering.
- **Triage:** Review trigger, principal, run level, hidden settings, action arguments, file origin, and the first observed task execution.
- **Tuning and false positives:** Exclude known deployment and updater tasks by stable task path, publisher, action, and creating identity.
- **Validation:** Create benign test tasks for each collection path and verify the extracted `TaskName` and `TaskContent` values are nonempty before operationalizing.

#### Sources:

- [MITRE ATT&CK T1053.005 - Scheduled Task](https://attack.mitre.org/techniques/T1053/005/)
- [Microsoft Windows security auditing event 4698](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698)
- [Azure Monitor SecurityEvent table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent)

### [[T1569.002]] - Service Execution — Service creation with a command interpreter

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0002-t1569-002-service-command-interpreter
> tactic_id:: TA0002
> tactic:: Execution
> technique_id:: T1569.002
> technique_name:: Service Execution
> query_name:: Service creation with a command interpreter
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: SecurityEvent
> asim_schemas:: None
> data_connectors:: Windows Security Events via Azure Monitor Agent
> required_columns:: TimeGenerated, EventID, Computer, SubjectAccount, ServiceName, ServiceFileName, ServiceAccount, ServiceStartType
> platforms:: Windows
> entity_mapping:: Host=Computer; Account=SubjectAccount; Process=ServiceFileName
> lookback:: 1d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, execution, T1569.002, securityevent, service, hunting

- **Detection hypothesis:** A newly installed service that directly launches a command interpreter, proxy binary, or UNC-hosted executable may be an execution mechanism.
- **ATT&CK mapping rationale:** The service control mechanism executes the configured service binary, matching T1569.002.
- **Telemetry requirements:** Security event 4697 must be audited and collected with service configuration fields.
- **Surface note:** Event 4697 is preferred here because its normalized `SecurityEvent` columns are documented and rule-friendly.

#### KQL hunting starter:

```kql
let Lookback = 1d;
SecurityEvent
| where TimeGenerated >= ago(Lookback)
| where EventID == 4697
| where ServiceFileName has_any
    ("cmd", "powershell", "pwsh", "rundll32", "regsvr32", "mshta")
    or ServiceFileName startswith @"\\"
| project TimeGenerated, Computer, SubjectAccount, ServiceName,
    ServiceFileName, ServiceAccount, ServiceStartType
| order by TimeGenerated desc
```

#### How it works:

- Filters to service-install audit events.
- Flags interpreter/proxy-binary service commands and executables loaded from UNC paths.
- Returns the creating account and service security context for privilege assessment.

#### Operationalization:

- **Entity mappings:** Map the host, creating account, and service image as a Process/File lead.
- **Triage:** Inspect the service binary, signature, creation source, remote logon evidence, service start, and subsequent process tree.
- **Tuning and false positives:** Validate software installers and remote administration products by signer, image path, service name, and deployment identity.
- **Validation:** Install a controlled test service and confirm event 4697 coverage on servers and workstations in scope.

#### Sources:

- [MITRE ATT&CK T1569.002 - Service Execution](https://attack.mitre.org/techniques/T1569/002/)
- [Azure Monitor SecurityEvent table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent)

### [[T1127.001]] - MSBuild — MSBuild with inline task or unusual ancestry

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0002-t1127-001-msbuild-inline-task
> tactic_id:: TA0002
> tactic:: Execution
> technique_id:: T1127.001
> technique_name:: MSBuild
> query_name:: MSBuild with inline task or unusual ancestry
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceProcessEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, FileName, FolderPath, ProcessCommandLine, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine
> platforms:: Windows
> entity_mapping:: Device=DeviceId/DeviceName; Account=AccountDomain/AccountName; File=SHA1/FolderPath/FileName
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, execution, T1127.001, defender-xdr, msbuild, hunting

- **Detection hypothesis:** MSBuild executing inline tasks, remote content, or from ancestry outside normal development/build tooling can indicate proxy execution.
- **ATT&CK mapping rationale:** The behavior abuses MSBuild to run code, matching T1127.001; ATT&CK v19.2 also places the parent proxy-execution family in Stealth.
- **Telemetry requirements:** Defender process telemetry with command lines and parent process data.
- **Surface note:** This is Defender Advanced Hunting syntax and is not directly portable to a Sentinel scheduled analytics rule.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName =~ "MSBuild.exe"
| where ProcessCommandLine has_any ("CodeTaskFactory", "RoslynCodeTaskFactory", "UsingTask")
    or ProcessCommandLine contains "http://"
    or ProcessCommandLine contains "https://"
    or InitiatingProcessFileName !in~ ("devenv.exe", "dotnet.exe", "MSBuild.exe")
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    FileName, FolderPath, ProcessCommandLine, SHA1,
    InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

#### How it works:

- Identifies MSBuild executions before testing inline-task and remote-content indicators.
- Retains unusual-parent executions even when the command lacks a known string.
- Provides file hash and ancestry for reputation and process-tree analysis.

#### Operationalization:

- **Entity mappings:** Use device, account, and file/hash fields.
- **Triage:** Retrieve the project/XML input, inspect inline code, verify signer/path, and trace child processes and outbound connections.
- **Tuning and false positives:** Baseline developer and build-agent devices separately; do not globally suppress signed `MSBuild.exe`.
- **Validation:** Exercise normal CI/build workloads and an approved inline-task simulation to determine environment-specific parents and paths.

#### Sources:

- [MITRE ATT&CK T1127.001 - MSBuild](https://attack.mitre.org/techniques/T1127/001/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### [[T1197]] - BITS Jobs — BITS transfer launched from a process command line

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0002-t1197-bits-remote-transfer
> tactic_id:: TA0002
> tactic:: Execution
> technique_id:: T1197
> technique_name:: BITS Jobs
> query_name:: BITS transfer launched from a process command line
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: ASIM `_Im_ProcessCreate`
> asim_schemas:: ProcessEvent
> data_connectors:: Any enabled connector with an ASIM ProcessEvent parser
> required_columns:: TimeGenerated, Dvc, ActorUsername, ActingProcessName, TargetProcessName, TargetProcessCommandLine, TargetProcessId
> platforms:: Windows
> entity_mapping:: Host=Dvc; Account=ActorUsername; Process=TargetProcessName
> lookback:: 1d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, execution, T1197, stealth, persistence, asim, bits, hunting

- **Detection hypothesis:** Command-line creation of a BITS transfer referencing a remote URL can stage or execute content outside normal browser and update workflows.
- **ATT&CK mapping rationale:** The activity creates or controls a Background Intelligent Transfer Service job, matching T1197, which ATT&CK v19.2 maps to Execution, Persistence, and Stealth.
- **Telemetry requirements:** An ASIM ProcessEvent parser with process names and complete command lines.
- **Surface note:** This query covers process evidence; BITS client operational logs can provide stronger job-level corroboration when collected.

#### KQL hunting starter:

```kql
let Lookback = 1d;
_Im_ProcessCreate(starttime=ago(Lookback))
| where TargetProcessName endswith @"\bitsadmin.exe"
    or TargetProcessName endswith @"\powershell.exe"
    or TargetProcessName endswith @"\pwsh.exe"
| where TargetProcessCommandLine contains "Start-BitsTransfer"
    or (TargetProcessCommandLine has "bitsadmin" and TargetProcessCommandLine has_any ("transfer", "addfile", "setnotifycmdline"))
| where TargetProcessCommandLine contains "http://"
    or TargetProcessCommandLine contains "https://"
| project TimeGenerated, Dvc, ActorUsername, ActingProcessName,
    TargetProcessName, TargetProcessCommandLine, TargetProcessId
| order by TimeGenerated desc
```

#### How it works:

- Narrows the hunt to BITS-capable command-line clients.
- Requires a BITS job verb plus an HTTP or HTTPS reference.
- Preserves the actor and parent process for determining whether the transfer was user-, script-, or service-driven.

#### Operationalization:

- **Entity mappings:** Map host, account, and target process.
- **Triage:** Recover job name, remote URL, destination path, notification command, created file hash, and later execution.
- **Tuning and false positives:** Compare against enterprise software distribution and updater command patterns; permit only stable publisher/account/path combinations.
- **Validation:** Test `bitsadmin` and `Start-BitsTransfer` on a monitored host and confirm URL and arguments survive normalization.

#### Sources:

- [MITRE ATT&CK T1197 - BITS Jobs](https://attack.mitre.org/techniques/T1197/)
- [Microsoft Sentinel ASIM Process Event schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-process-event)

### [[T1059.006]] - Python — Python one-liner with network or decoding primitives

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0002-t1059-006-python-one-liner
> tactic_id:: TA0002
> tactic:: Execution
> technique_id:: T1059.006
> technique_name:: Python
> query_name:: Python one-liner with network or decoding primitives
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceProcessEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, FileName, FolderPath, ProcessCommandLine, ProcessId, InitiatingProcessFileName, InitiatingProcessCommandLine
> platforms:: Windows, Linux, macOS
> entity_mapping:: Device=DeviceId/DeviceName; Account=AccountDomain/AccountName; Process=FileName/ProcessId
> lookback:: 1d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, execution, T1059.006, defender-xdr, python, hunting

- **Detection hypothesis:** A Python one-liner containing network, decoding, or direct-execution primitives may represent script-based payload execution.
- **ATT&CK mapping rationale:** Python is the command and scripting interpreter used to execute the logic, matching T1059.006.
- **Telemetry requirements:** Defender for Endpoint process creation and command-line telemetry on relevant platforms.
- **Surface note:** Cross-platform path and process-name variations should be validated on each operating system.

#### KQL hunting starter:

```kql
let Lookback = 1d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName in~ ("python.exe", "python3.exe", "python", "python3")
| where ProcessCommandLine contains " -c "
| where ProcessCommandLine has_any
    ("base64", "urllib", "requests", "socket", "subprocess", "exec", "eval")
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    FileName, FolderPath, ProcessCommandLine, ProcessId,
    InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

#### How it works:

- Limits the hunt to common Python executable names.
- Requires inline `-c` execution plus a primitive associated with retrieval, decoding, process creation, or dynamic evaluation.
- Returns the initiating process to expose office, browser, service, or shell ancestry.

#### Operationalization:

- **Entity mappings:** Use device, account, and process identifiers.
- **Triage:** Decode the inline program safely, inspect referenced hosts/files, review package imports, and trace descendants and network connections.
- **Tuning and false positives:** Baseline data-science, automation, and software-build hosts; tune exact scripts or signed parent workflows rather than Python globally.
- **Validation:** Run benign one-liner tests on each supported platform and confirm the field captures quoting and full inline content.

#### Sources:

- [MITRE ATT&CK T1059.006 - Python](https://attack.mitre.org/techniques/T1059/006/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### [[T1059.007]] - JavaScript — JavaScript interpreter execution from a risky context

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0002-t1059-007-javascript-risky-context
> tactic_id:: TA0002
> tactic:: Execution
> technique_id:: T1059.007
> technique_name:: JavaScript
> query_name:: JavaScript interpreter execution from a risky context
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceProcessEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, FileName, FolderPath, ProcessCommandLine, ProcessId, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1, ReportId
> platforms:: Windows, macOS
> entity_mapping:: Device=DeviceId/DeviceName; Account=AccountDomain/AccountName; Process=FileName/ProcessId; File=SHA1/FolderPath/FileName
> lookback:: 1d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, execution, T1059.007, defender-xdr, javascript, hunting

- **Detection hypothesis:** JavaScript executed through an operating-system interpreter from a user-writable or remote path, unusual parent, or obfuscated command line can represent payload execution outside normal development and administration.
- **ATT&CK mapping rationale:** The observed execution uses JScript, Node.js, or JavaScript for Automation as the command interpreter, matching T1059.007.
- **Telemetry requirements:** Defender for Endpoint process creation with complete command lines and initiating-process context on each covered operating system.
- **Surface note:** This is an Advanced Hunting starter. Interpreter names, quoting, paths, and parent processes vary by platform and require separate tenant validation.

#### KQL hunting starter:

```kql
let Lookback = 1d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where (
        FileName in~ ("wscript.exe", "cscript.exe")
        and (ProcessCommandLine contains ".js" or ProcessCommandLine contains "//E:jscript")
    )
    or (
        FileName in~ ("node.exe", "node")
        and (ProcessCommandLine contains " -e " or ProcessCommandLine contains " --eval ")
    )
    or (
        FileName in~ ("osascript", "osacompile")
        and ProcessCommandLine contains "-l JavaScript"
    )
| where ProcessCommandLine contains @"\Users\Public\"
    or ProcessCommandLine contains @"\AppData\Local\Temp\"
    or ProcessCommandLine contains @"\\"
    or ProcessCommandLine contains "/tmp/"
    or ProcessCommandLine contains "/var/tmp/"
    or InitiatingProcessFileName in~
        ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe")
    or ProcessCommandLine contains "fromCharCode"
    or ProcessCommandLine contains "atob("
    or ProcessCommandLine contains "eval("
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    FileName, FolderPath, ProcessCommandLine, ProcessId, SHA1,
    InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId
| order by Timestamp desc
```

#### How it works:

- Requires interpreter-specific evidence for Windows Script Host, Node inline evaluation, or macOS JXA.
- Adds execution context such as a writable or remote path, document-reader ancestry, or JavaScript decoding/evaluation primitive.
- Returns hash, account, and process ancestry for script recovery and process-tree analysis.

#### Operationalization:

- **Entity mappings:** Use device, account, process, and file/hash fields.
- **Triage:** Recover the script or inline program, deobfuscate it safely, inspect parent and child processes, and correlate referenced files, URLs, and network events.
- **Tuning and false positives:** Baseline software deployment, logon scripts, developer Node workflows, and approved macOS automation by exact parent, signer, path, account, and command—not interpreter name alone.
- **Validation:** Exercise benign `.js`, Node `--eval`, and JXA tests on representative onboarded systems and confirm full command-line capture before adapting this hunt.

#### Sources:

- [MITRE ATT&CK T1059.007 - JavaScript](https://attack.mitre.org/techniques/T1059/007/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### [[T1610]] - Deploy Container — Privileged or host-integrated container deployment

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0002-t1610-privileged-container-deployment
> tactic_id:: TA0002
> tactic:: Execution
> technique_id:: T1610
> technique_name:: Deploy Container
> query_name:: Privileged or host-integrated container deployment
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: AKSAudit
> asim_schemas:: None
> data_connectors:: Azure Kubernetes Service diagnostic settings using resource-specific tables
> required_columns:: TimeGenerated, Stage, Verb, ObjectRef, RequestObject, ResponseStatus, User, SourceIps, UserAgent, RequestUri, AuditId, _ResourceId
> platforms:: Containers, Azure Kubernetes Service
> entity_mapping:: AzureResource=_ResourceId; Account=Username; Container=Namespace/ObjectName/Image; IP=SourceIp
> lookback:: 1d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, execution, T1610, aksaudit, kubernetes, container, hunting

- **Detection hypothesis:** A successful workload deployment that requests privileged execution, host namespaces, or a host-path mount can provide adversary-controlled code access to a cluster or node.
- **ATT&CK mapping rationale:** The Kubernetes API request creates a pod-backed workload for code execution, which is the deployment behavior in T1610.
- **Telemetry requirements:** AKS kube-audit resource logs at `Request` or `RequestResponse` level with request bodies routed to the resource-specific `AKSAudit` table.
- **Surface note:** `RequestObject` can be omitted or replaced by `skipped-too-big-size-object`; this starter intentionally covers risky pod specifications and does not prove the deployed image is malicious.

#### KQL hunting starter:

```kql
let Lookback = 1d;
AKSAudit
| where TimeGenerated >= ago(Lookback)
| where Stage =~ "ResponseComplete" and Verb =~ "create"
| extend Resource = tostring(ObjectRef.resource),
    Namespace = tostring(ObjectRef.namespace),
    ObjectName = tostring(ObjectRef.name),
    Username = tostring(User.username),
    SourceIp = tostring(SourceIps[0]),
    ResponseCode = toint(ResponseStatus.code)
| where ResponseCode == 101 or ResponseCode between (200 .. 299)
| where Resource in~ ("pods", "deployments", "daemonsets", "jobs", "cronjobs")
| extend PodSpec = case(
    Resource =~ "pods", RequestObject.spec,
    Resource in~ ("deployments", "daemonsets", "jobs"), RequestObject.spec.template.spec,
    Resource =~ "cronjobs", RequestObject.spec.jobTemplate.spec.template.spec,
    dynamic(null))
| mv-expand Container = PodSpec.containers
| extend Image = tostring(Container.image),
    Privileged = tobool(Container.securityContext.privileged),
    HostPID = tobool(PodSpec.hostPID),
    HostNetwork = tobool(PodSpec.hostNetwork),
    PodSpecText = tostring(PodSpec)
| where Privileged == true
    or HostPID == true
    or HostNetwork == true
    or PodSpecText contains '"hostPath"'
| project TimeGenerated, _ResourceId, AuditId, Username, SourceIp, SourceIps, UserAgent,
    Verb, Namespace, Resource, ObjectName, Image, Privileged, HostPID,
    HostNetwork, RequestUri, ResponseCode
| order by TimeGenerated desc
```

#### How it works:

- Selects successful create requests for pod-backed Kubernetes workload resources.
- Normalizes the pod specification across direct pods, controllers, jobs, and cron jobs.
- Expands containers and retains deployments that request privileged or host-integrated access.

#### Operationalization:

- **Entity mappings:** Map cluster resource, authenticated user, source IPs, namespace, workload, and image.
- **Triage:** Inspect the complete manifest, image digest and registry, service account, RBAC grants, admission result, node placement, secrets, volumes, and subsequent pod exec or network activity.
- **Tuning and false positives:** Baseline approved controllers and infrastructure workloads by immutable image digest, namespace, service account, and deployment identity; do not suppress all privileged workloads globally.
- **Validation:** Create controlled test pods for each risky field and verify `RequestObject`, `ObjectRef`, `User`, and response-code shapes in the tenant’s selected AKS audit category.

#### Sources:

- [MITRE ATT&CK T1610 - Deploy Container](https://attack.mitre.org/techniques/T1610/)
- [Azure Monitor AKSAudit table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aksaudit)
- [Microsoft AKS monitoring and resource-log guidance](https://learn.microsoft.com/en-us/azure/aks/monitor-aks)

### [[T1651]] - Cloud Administration Command — Successful Azure VM Run Command operation

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0002-t1651-azure-vm-run-command
> tactic_id:: TA0002
> tactic:: Execution
> technique_id:: T1651
> technique_name:: Cloud Administration Command
> query_name:: Successful Azure VM Run Command operation
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: AzureActivity
> asim_schemas:: None
> data_connectors:: Azure Activity
> required_columns:: TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, Authorization_d, Claims_d, Properties_d, ResourceId, ResourceGroup, SubscriptionId, CorrelationId
> platforms:: Azure IaaS
> entity_mapping:: Account=Caller; IP=CallerIpAddress; AzureResource=ResourceId; CloudSubscription=SubscriptionId
> lookback:: 1d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, execution, T1651, azureactivity, run-command, iaas, hunting

- **Detection hypothesis:** A successful Azure Run Command action by an unexpected caller, source address, or automation identity can represent remote code execution through the cloud management plane.
- **ATT&CK mapping rationale:** Run Command uses the VM agent to execute a script inside a virtual machine, matching the cloud administration execution mechanism in T1651.
- **Telemetry requirements:** Azure subscription Activity Logs exported to the Sentinel workspace with caller, authorization, and resource context.
- **Surface note:** The Activity Log proves the control-plane operation but may not retain the script body; action and managed Run Command use different operation identifiers.

#### KQL hunting starter:

```kql
let Lookback = 1d;
AzureActivity
| where TimeGenerated >= ago(Lookback)
| where OperationNameValue in~
    ("Microsoft.Compute/virtualMachines/runCommand/action",
     "Microsoft.Compute/virtualMachines/runCommands/write",
     "Microsoft.Compute/virtualMachineScaleSets/virtualMachines/runCommand/action",
     "Microsoft.Compute/virtualMachineScaleSets/virtualMachines/runCommands/write")
| where ActivityStatusValue in~ ("Succeeded", "Success")
| extend AuthorizedAction = tostring(Authorization_d.action),
    AuthorizedScope = tostring(Authorization_d.scope)
| project TimeGenerated, Caller, CallerIpAddress, OperationNameValue,
    ActivityStatusValue, ResourceId, ResourceGroup, SubscriptionId,
    AuthorizedAction, AuthorizedScope, Claims_d, Properties_d, CorrelationId
| order by TimeGenerated desc
```

#### How it works:

- Matches action and managed-resource Run Command operation identifiers for both virtual machines and virtual-machine scale-set instances.
- Keeps only successful control-plane outcomes.
- Extracts RBAC action and scope while retaining claims and service-specific properties for attribution.

#### Operationalization:

- **Entity mappings:** Map caller, source IP, subscription, and target Azure resource.
- **Triage:** Resolve user or service principal, validate RBAC role and scope, recover the submitted script where available, and correlate VM-agent files, processes, network activity, and related operations by `CorrelationId`.
- **Tuning and false positives:** Baseline support, deployment, and remediation automation by immutable identity, source range, scope, and change record; investigate new scope or caller combinations.
- **Validation:** Run both action and managed Run Command in a test subscription and confirm tenant-specific operation and status strings before converting the hunt to a scheduled rule.

#### Sources:

- [MITRE ATT&CK T1651 - Cloud Administration Command](https://attack.mitre.org/techniques/T1651/)
- [Azure Monitor AzureActivity table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azureactivity)
- [Microsoft Azure VM Run Command overview](https://learn.microsoft.com/en-us/azure/virtual-machines/run-command-overview)

### [[T1677]] - Poisoned Pipeline Execution — Pipeline change followed by deployment execution

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0002-t1677-pipeline-change-then-deploy
> tactic_id:: TA0002
> tactic:: Execution
> technique_id:: T1677
> technique_name:: Poisoned Pipeline Execution
> query_name:: Pipeline change followed by deployment execution
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: AzureDevOpsAuditing
> asim_schemas:: None
> data_connectors:: Azure DevOps audit stream to Azure Monitor Logs
> required_columns:: TimeGenerated, OperationName, ActorUPN, ActorDisplayName, ActorClientId, AuthenticationMechanism, IpAddress, ProjectId, ProjectName, Data, Details, CorrelationId, ActivityId, UserAgent
> platforms:: Azure DevOps Services, SaaS
> entity_mapping:: Account=ChangeActor; IP=ChangeIpAddress; CloudApplication=ProjectName/PipelineName
> lookback:: 7d
> schedule:: 1h
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, execution, T1677, azure-devops, cicd, pipeline, hunting

- **Detection hypothesis:** A pipeline created or modified and then deployed shortly afterward—especially by an unusual actor or source—can indicate execution of attacker-injected CI/CD logic.
- **ATT&CK mapping rationale:** The sequence joins a pipeline mutation to its deployment execution, the defining change-and-run behavior in T1677.
- **Telemetry requirements:** Azure DevOps Services auditing enabled and streamed to Azure Monitor Logs, with pipeline and release audit events present in `AzureDevOpsAuditing`.
- **Surface note:** Azure DevOps auditing is public preview, disabled by default, limited to Entra-backed cloud organizations, and streamed in batches; repository commit telemetry is still required to confirm malicious YAML or indirect pipeline code changes.

#### KQL hunting starter:

```kql
let Lookback = 7d;
let ExecutionWindow = 2h;
let PipelineChanges = AzureDevOpsAuditing
    | where TimeGenerated >= ago(Lookback)
    | where OperationName in~ ("Pipelines.PipelineCreated", "Pipelines.PipelineModified")
    | extend PipelineName = extract(@"pipeline ""([^""]+)""", 1, Details)
    | where isnotempty(ProjectId) and isnotempty(PipelineName)
    | extend ChangeActor = coalesce(ActorUPN, ActorDisplayName, ActorClientId)
    | project ChangeTime=TimeGenerated, ProjectId, ProjectName, PipelineName,
        ChangeOperation=OperationName, ChangeActor, ChangeActorUPN=ActorUPN,
        ChangeActorDisplayName=ActorDisplayName, ChangeActorClientId=ActorClientId,
        ChangeAuthentication=AuthenticationMechanism, ChangeIpAddress=IpAddress,
        ChangeData=Data, ChangeDetails=Details, ChangeCorrelationId=CorrelationId,
        ChangeActivityId=ActivityId, ChangeUserAgent=UserAgent;
let PipelineRuns = AzureDevOpsAuditing
    | where TimeGenerated >= ago(Lookback)
    | where OperationName in~
        ("Pipelines.DeploymentJobCompleted", "Release.DeploymentCompleted")
    | extend PipelineName = extract(@"pipeline ""([^""]+)""", 1, Details)
    | where isnotempty(ProjectId) and isnotempty(PipelineName)
    | project RunTime=TimeGenerated, ProjectId, PipelineName,
        RunProjectName=ProjectName, RunOperation=OperationName,
        RunActorUPN=ActorUPN, RunActorDisplayName=ActorDisplayName,
        RunActorClientId=ActorClientId, RunAuthentication=AuthenticationMechanism,
        RunIpAddress=IpAddress, RunData=Data, RunDetails=Details,
        RunCorrelationId=CorrelationId, RunActivityId=ActivityId,
        RunUserAgent=UserAgent;
PipelineChanges
| join kind=inner PipelineRuns on ProjectId, PipelineName
| where RunTime between (ChangeTime .. ChangeTime + ExecutionWindow)
| project TimeGenerated=RunTime, ChangeTime, ProjectId, ProjectName, PipelineName,
    ChangeOperation, RunOperation, ChangeActor, ChangeIpAddress,
    ChangeAuthentication, ChangeDetails, RunDetails, ChangeData, RunData,
    ChangeCorrelationId, RunCorrelationId, ChangeActivityId, RunActivityId,
    ChangeActorUPN, ChangeActorDisplayName, ChangeActorClientId,
    RunActorUPN, RunActorDisplayName, RunActorClientId,
    RunAuthentication, RunIpAddress, ChangeUserAgent, RunUserAgent
| order by TimeGenerated desc
```

#### How it works:

- Builds one set of pipeline creation/modification events and another of completed deployment events.
- Extracts the documented pipeline name from audit details and joins within the same project and pipeline.
- Restricts results to deployments completed within two hours of the configuration change while retaining both actors and audit records.

#### Operationalization:

- **Entity mappings:** Map change actor, source IP, Azure DevOps project, and pipeline.
- **Triage:** Review the exact pipeline/YAML diff, commits and pull request, runtime variables, service connections, secret access, runner type, artifacts, and whether the deployment actor differs from the change actor.
- **Tuning and false positives:** Baseline normal release engineering and generated-pipeline workflows by project, pipeline, actor, branch protection, and deployment cadence; shorten the execution window for high-volume projects.
- **Validation:** Modify and deploy a test pipeline, verify operation names and `Details` formatting, and measure audit-stream delay before scheduling this correlation.

#### Sources:

- [MITRE ATT&CK T1677 - Poisoned Pipeline Execution](https://attack.mitre.org/techniques/T1677/)
- [Azure Monitor AzureDevOpsAuditing table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azuredevopsauditing)
- [Microsoft Azure DevOps auditing events](https://learn.microsoft.com/en-us/azure/devops/organizations/audit/auditing-events?view=azure-devops)
- [Microsoft Azure DevOps audit streaming](https://learn.microsoft.com/en-us/azure/devops/organizations/audit/auditing-streaming?view=azure-devops)

### [[T1059.004]] - Unix Shell — Unix shell launched by a network-facing service

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0002-t1059-004-unix-shell-network-service
> tactic_id:: TA0002
> tactic:: Execution
> technique_id:: T1059.004
> technique_name:: Unix Shell
> query_name:: Unix shell launched by a network-facing service
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceProcessEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, AccountUpn, FileName, FolderPath, ProcessCommandLine, ProcessId, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessId
> platforms:: Linux, macOS
> entity_mapping:: Host=DeviceName; Account=PrimaryAccount; Process=ProcessId
> lookback:: 1d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium-High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, execution, T1059.004, defender-xdr, unix-shell, network-service, hunting

- **Detection hypothesis:** A Unix shell spawned directly by a network-facing service is more likely to represent command execution through an exploited application or abused service than ordinary interactive shell use.
- **ATT&CK mapping rationale:** The child process is a Unix shell interpreter, directly matching T1059.004; the service ancestry supplies prioritization context rather than changing the mapping.
- **Telemetry requirements:** Defender for Endpoint process creation on supported Linux or macOS hosts with target and initiating process fields populated.
- **Surface note:** This is Defender Advanced Hunting KQL and uses `Timestamp`; process names vary by distribution and application packaging.

#### KQL hunting starter:

```kql
let Lookback = 1d;
let NetworkFacingParents = dynamic([
    "apache2", "httpd", "nginx", "lighttpd", "caddy",
    "gunicorn", "uwsgi", "php-cgi"
]);
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName in~
    ("sh", "ash", "bash", "dash", "ksh", "zsh", "csh", "tcsh", "fish")
| where InitiatingProcessFileName in~ (NetworkFacingParents)
    or InitiatingProcessFileName startswith "php-fpm"
| extend PrimaryAccount = iff(isnotempty(AccountUpn), AccountUpn,
    iff(isnotempty(AccountDomain), strcat(AccountDomain, "\\", AccountName), AccountName))
| project Timestamp, DeviceId, DeviceName, PrimaryAccount,
    AccountDomain, AccountName, AccountUpn,
    FileName, FolderPath, ProcessCommandLine, ProcessId,
    InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessId
| order by Timestamp desc
```

#### How it works:

- Filters to common Unix shell executable names before testing ancestry.
- Requires a direct parent associated with a network-facing web or application service.
- Preserves the shell command, account, host, and parent command line for process-tree reconstruction.

#### Operationalization:

- **Entity mappings:** Map `DeviceName` to Host, `PrimaryAccount` to Account, and `ProcessId` to Process.
- **Triage:** Inspect the parent service request and logs, complete process tree, shell command, effective user, child processes, files written, and network activity around the same time.
- **Tuning and false positives:** Baseline health checks, CGI applications, deployment hooks, and support tooling by immutable service path and command pattern; extend the parent list only from observed tenant software.
- **Validation:** Trigger a benign test application that spawns a shell on an onboarded nonproduction host and confirm process names, account attribution, and parent-child fidelity.

#### Sources:

- [MITRE ATT&CK T1059.004 - Unix Shell](https://attack.mitre.org/techniques/T1059/004/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### [[T1609]] - Container Administration Command — Successful Kubernetes pod exec request

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0002-t1609-successful-kubernetes-pod-exec
> tactic_id:: TA0002
> tactic:: Execution
> technique_id:: T1609
> technique_name:: Container Administration Command
> query_name:: Successful Kubernetes pod exec request
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: AKSAuditAdmin
> asim_schemas:: None
> data_connectors:: Azure Kubernetes Service diagnostic settings with resource-specific audit tables
> required_columns:: TimeGenerated, _ResourceId, AuditId, Stage, Verb, ObjectRef, RequestUri, ResponseStatus, SourceIps, User, UserAgent
> platforms:: Containers, Azure Kubernetes Service
> entity_mapping:: Account=Username; IP=SourceIp; AzureResource=ClusterResourceId
> lookback:: 30m
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium-High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, execution, T1609, aks, kubernetes, pods-exec, hunting

- **Detection hypothesis:** A successful Kubernetes API request to the `pods/exec` subresource can represent command execution through the cluster administration plane, particularly when the user, source, namespace, or pod is unusual.
- **ATT&CK mapping rationale:** Kubernetes `pods/exec` invokes a command inside an existing container through an administration service, directly matching T1609.
- **Telemetry requirements:** AKS API server audit diagnostics sent to the resource-specific `AKSAuditAdmin` table at a level that retains request URI, user, object, source, stage, and response data.
- **Surface note:** `AKSAuditAdmin` excludes `get` and `list` events but includes modifying API requests; the URI may expose command parameters and should be handled as sensitive log content.

#### KQL hunting starter:

```kql
let Lookback = 30m;
AKSAuditAdmin
| where TimeGenerated >= ago(Lookback)
| where Stage =~ "ResponseComplete"
| extend Resource = tostring(ObjectRef.resource),
    Subresource = tostring(ObjectRef.subresource),
    Namespace = tostring(ObjectRef.namespace),
    PodName = tostring(ObjectRef.name),
    Username = tostring(User.username),
    SourceIp = tostring(SourceIps[0]),
    ResponseCode = toint(ResponseStatus.code)
| where Resource =~ "pods" and Subresource =~ "exec"
| where Verb =~ "create"
| where ResponseCode between (200 .. 299)
| extend Interactive = RequestUri contains "stdin=true"
    or RequestUri contains "tty=true",
    ClusterResourceId = _ResourceId
| project TimeGenerated, ClusterResourceId, Namespace, PodName, Username,
    SourceIp, Verb, ResponseCode, Interactive, RequestUri, UserAgent, AuditId
| order by TimeGenerated desc
```

#### How it works:

- Selects completed Kubernetes audit records and converts nested object, user, source, and response fields into scalars.
- Requires a successful `create` request against the pod `exec` subresource.
- Flags requests carrying standard-input or TTY parameters while retaining the full request URI for command recovery.

#### Operationalization:

- **Entity mappings:** Map `Username` to Account, `SourceIp` to IP, and `ClusterResourceId` to AzureResource.
- **Triage:** Identify the caller and credential, recover command and container parameters from `RequestUri`, inspect RBAC grants, pod privileges, namespace sensitivity, subsequent process activity, and related audit records by `AuditId`.
- **Tuning and false positives:** Baseline support, break-glass, deployment, and troubleshooting access by immutable identity, source range, namespace, user agent, and approved time window; interactive execution in production should remain tightly controlled.
- **Validation:** Run `kubectl exec` against a nonproduction pod, confirm `Verb`, `ObjectRef` paths, response code, and source-array ordering, then measure audit ingestion delay before scheduling.

#### Sources:

- [MITRE ATT&CK T1609 - Container Administration Command](https://attack.mitre.org/techniques/T1609/)
- [Azure Monitor AKSAuditAdmin table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aksauditadmin)
- [Microsoft AKS resource log reference](https://learn.microsoft.com/en-us/azure/aks/monitor-aks-reference#resource-logs)

### [[T1204.002]] - Malicious File — Delivered email attachment executed on an endpoint

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0002-t1204-002-delivered-attachment-executed
> tactic_id:: TA0002
> tactic:: Execution
> technique_id:: T1204.002
> technique_name:: Malicious File
> query_name:: Delivered email attachment executed on an endpoint
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender tables `EmailAttachmentInfo`, `DeviceProcessEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Office 365; Microsoft Defender for Endpoint
> required_columns:: Timestamp, NetworkMessageId, RecipientEmailAddress, FileName, FileType, SHA256, ThreatTypes, ThreatNames, DetectionMethods, DeviceId, DeviceName, AccountDomain, AccountName, AccountUpn, FolderPath, ProcessCommandLine, ProcessId, InitiatingProcessFileName, InitiatingProcessCommandLine
> platforms:: Windows, Linux, macOS, Microsoft 365
> entity_mapping:: Host=DeviceName; Account=RecipientEmailAddress; FileHash=FileHash; Process=ProcessId
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, execution, T1204.002, defender-xdr, email-attachment, process, hunting

- **Detection hypothesis:** Execution of the exact SHA-256 delivered to the executing user's mailbox is strong evidence that an email attachment reached an endpoint and was opened as executable content.
- **ATT&CK mapping rationale:** The sequence correlates delivery of a file to its execution under the recipient's account, matching user execution of a malicious file under T1204.002.
- **Telemetry requirements:** Defender for Office 365 attachment telemetry and Defender for Endpoint process telemetry with the same SHA-256 populated and an endpoint `AccountUpn` matching the recipient address.
- **Surface note:** Both schemas note that SHA-256 can be empty; archives, document-to-child execution, renamed files, and cross-device account mismatches require separate correlations.

#### KQL hunting starter:

```kql
let Lookback = 7d;
let ExecutionWindow = 2d;
let DeliveredAttachments = EmailAttachmentInfo
    | where Timestamp >= ago(Lookback)
    | where isnotempty(SHA256) and isnotempty(RecipientEmailAddress)
    | extend RecipientKey = tolower(RecipientEmailAddress),
        FileHash = tolower(SHA256)
    | project DeliveryTime = Timestamp, RecipientKey, RecipientEmailAddress,
        FileHash, NetworkMessageId, AttachmentFileName = FileName,
        AttachmentFileType = FileType, ThreatTypes, ThreatNames, DetectionMethods;
let ExecutedFiles = DeviceProcessEvents
    | where Timestamp >= ago(Lookback)
    | where isnotempty(SHA256) and isnotempty(AccountUpn)
    | extend RecipientKey = tolower(AccountUpn),
        FileHash = tolower(SHA256)
    | project ExecutionTime = Timestamp, RecipientKey, FileHash,
        DeviceId, DeviceName, AccountDomain, AccountName, AccountUpn,
        ExecutedFileName = FileName, FolderPath, ProcessCommandLine, ProcessId,
        InitiatingProcessFileName, InitiatingProcessCommandLine;
DeliveredAttachments
| join kind=inner ExecutedFiles on RecipientKey, FileHash
| where ExecutionTime between (DeliveryTime .. DeliveryTime + ExecutionWindow)
| project Timestamp = ExecutionTime, DeliveryTime, NetworkMessageId,
    RecipientEmailAddress, FileHash, AttachmentFileName, AttachmentFileType,
    ExecutedFileName, FolderPath, DeviceId, DeviceName, AccountDomain,
    AccountName, AccountUpn, ProcessCommandLine, ProcessId,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    ThreatTypes, ThreatNames, DetectionMethods
| order by Timestamp desc
```

#### How it works:

- Builds a bounded set of email attachments with recipient and SHA-256 keys.
- Builds a second set of endpoint process creations keyed by executing UPN and SHA-256.
- Requires the attachment and executable hashes and user identities to match, then restricts execution to two days after delivery.

#### Operationalization:

- **Entity mappings:** Map `DeviceName` to Host, `RecipientEmailAddress` to Account, `FileHash` to FileHash, and `ProcessId` to Process.
- **Triage:** Retrieve the message, attachment verdict and sandbox evidence, confirm the user interaction, inspect origin URLs and Mark-of-the-Web in endpoint data, and follow all child processes, files, and network connections.
- **Tuning and false positives:** Exclude approved executable-distribution mailboxes and signed internal software only after confirming stable sender, signer, recipient, and hash provenance; automated endpoint detonation or service accounts can resemble execution.
- **Validation:** Mail a benign signed test executable to a test user, execute it on an onboarded endpoint, and verify hash and account parity before adapting this correlation for custom detections.

#### Sources:

- [MITRE ATT&CK T1204.002 - Malicious File](https://attack.mitre.org/techniques/T1204/002/)
- [Microsoft Defender XDR EmailAttachmentInfo schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailattachmentinfo-table)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### [[T1574.001]] - DLL — Rare untrusted DLL loaded from a user-writable path

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0002-t1574-001-rare-untrusted-writable-dll
> tactic_id:: TA0002
> tactic:: Execution
> technique_id:: T1574.001
> technique_name:: DLL
> query_name:: Rare untrusted DLL loaded from a user-writable path
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender tables `DeviceImageLoadEvents`, `DeviceFileCertificateInfo`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, FileName, FolderPath, SHA1, InitiatingProcessAccountDomain, InitiatingProcessAccountName, InitiatingProcessAccountUpn, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine, InitiatingProcessId, IsSigned, IsTrusted, Signer, Issuer, CertificateSerialNumber
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=InitiatingProcessAccountUpn; FileHash=SHA1; Process=InitiatingProcessId
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium-High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, execution, stealth, T1574.001, defender-xdr, dll, image-load, hunting

- **Detection hypothesis:** A low-prevalence DLL loaded from a user-writable Windows path without a trusted signature is more likely to represent DLL side-loading, search-order hijacking, or phantom DLL abuse than a common application dependency.
- **ATT&CK mapping rationale:** The observed behavior is loading a DLL from a location an adversary can control, matching the DLL abuse mechanisms grouped under T1574.001.
- **Telemetry requirements:** Defender for Endpoint DLL-load events and certificate-verification records with SHA-1 and device identifiers populated.
- **Surface note:** `DeviceImageLoadEvents` can be high volume, SHA-256 is commonly absent, and absence from `DeviceFileCertificateInfo` does not prove a file is unsigned; the query therefore remains a hunting starter.

#### KQL hunting starter:

```kql
let Lookback = 7d;
let CertificateInfo = DeviceFileCertificateInfo
    | where Timestamp >= ago(Lookback)
    | where isnotempty(SHA1)
    | summarize arg_max(Timestamp, IsSigned, IsTrusted, Signer, Issuer,
        CertificateSerialNumber) by DeviceId, SHA1
    | project DeviceId, SHA1, IsSigned, IsTrusted, Signer, Issuer,
        CertificateSerialNumber;
DeviceImageLoadEvents
| where Timestamp >= ago(Lookback)
| where FileName endswith ".dll"
| where isnotempty(SHA1)
| where FolderPath contains @"\Users\"
    or FolderPath contains @"\ProgramData\"
    or FolderPath contains @"\Windows\Temp\"
| where FolderPath contains @"\AppData\"
    or FolderPath contains @"\Downloads\"
    or FolderPath contains @"\Temp\"
    or FolderPath contains @"\Users\Public\"
    or FolderPath contains @"\ProgramData\"
    or FolderPath contains @"\Windows\Temp\"
| join kind=leftouter CertificateInfo on DeviceId, SHA1
| where isempty(Signer) or IsSigned == false or IsTrusted == false
| summarize FirstSeen = min(Timestamp), LastSeen = max(Timestamp),
    LoadCount = count(), DeviceCount = dcount(DeviceId),
    arg_max(Timestamp, DeviceId, DeviceName,
        InitiatingProcessAccountDomain, InitiatingProcessAccountName,
        InitiatingProcessAccountUpn, InitiatingProcessFileName,
        InitiatingProcessFolderPath, InitiatingProcessCommandLine,
        InitiatingProcessId, IsSigned, IsTrusted, Signer, Issuer,
        CertificateSerialNumber)
    by SHA1, FileName, FolderPath
| where DeviceCount <= 3
| project LastSeen, FirstSeen, DeviceId, DeviceName,
    InitiatingProcessAccountDomain, InitiatingProcessAccountName,
    InitiatingProcessAccountUpn, InitiatingProcessFileName,
    InitiatingProcessFolderPath, InitiatingProcessCommandLine,
    InitiatingProcessId, FileName, FolderPath, SHA1, IsSigned, IsTrusted,
    Signer, Issuer, CertificateSerialNumber, LoadCount, DeviceCount
| order by LastSeen desc
```

#### How it works:

- Restricts DLL loads to common user-writable Windows directory families.
- Enriches each load with the latest certificate-verification record on the same device and SHA-1.
- Keeps unsigned, untrusted, or unenriched files and then prioritizes DLLs seen on no more than three devices during the lookback.

#### Operationalization:

- **Entity mappings:** Map `DeviceName` to Host, initiating UPN to Account, `SHA1` to FileHash, and `InitiatingProcessId` to Process.
- **Triage:** Compare the DLL location with the loader's expected search path, inspect signer and prevalence, retrieve the PE imports/exports, reconstruct file creation and process ancestry, and determine whether a trusted executable was copied beside the DLL.
- **Tuning and false positives:** Baseline approved per-user applications, updaters, portable software, and developer tools by loader path, publisher, hash prevalence, and release process; do not allowlist a writable directory globally.
- **Validation:** Place a benign unsigned test DLL beside a controlled loader in a writable directory and confirm image-load plus certificate behavior before reusing the prevalence threshold.

#### Sources:

- [MITRE ATT&CK T1574.001 - DLL](https://attack.mitre.org/techniques/T1574/001/)
- [Microsoft Defender XDR DeviceImageLoadEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceimageloadevents-table)
- [Microsoft Defender XDR DeviceFileCertificateInfo schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefilecertificateinfo-table)

### [[T1053.003]] - Cron — Cron daemon launching a command from a writable path

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0002-t1053-003-cron-writable-path-execution
> tactic_id:: TA0002
> tactic:: Execution
> technique_id:: T1053.003
> technique_name:: Cron
> query_name:: Cron daemon launching a command from a writable path
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceProcessEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, AccountUpn, FileName, FolderPath, ProcessCommandLine, ProcessId, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessId
> platforms:: Linux, macOS
> entity_mapping:: Host=DeviceName; Account=PrimaryAccount; Process=ProcessId
> lookback:: 1d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium-High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, execution, persistence, T1053.003, defender-xdr, cron, process, hunting

- **Detection hypothesis:** A process launched by `cron` or `crond` that executes content from a broadly writable transient directory is more suspicious than a scheduled command from a managed system or application path.
- **ATT&CK mapping rationale:** The initiating process is the cron scheduler and the child is the scheduled execution, directly matching T1053.003.
- **Telemetry requirements:** Defender for Endpoint process creation with cron ancestry and complete target command lines on supported Unix-like endpoints.
- **Surface note:** This execution-focused hunt observes a cron-launched process, not creation of the crontab entry; Defender for Endpoint does not provide coverage for every ATT&CK platform listed for the technique.

#### KQL hunting starter:

```kql
let Lookback = 1d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where InitiatingProcessFileName in~ ("cron", "crond")
| where FolderPath startswith "/tmp/"
    or FolderPath startswith "/var/tmp/"
    or FolderPath startswith "/dev/shm/"
    or ProcessCommandLine contains "/tmp/"
    or ProcessCommandLine contains "/var/tmp/"
    or ProcessCommandLine contains "/dev/shm/"
| extend PrimaryAccount = iff(isnotempty(AccountUpn), AccountUpn,
    iff(isnotempty(AccountDomain), strcat(AccountDomain, "\\", AccountName), AccountName))
| project Timestamp, DeviceId, DeviceName, PrimaryAccount,
    AccountDomain, AccountName, AccountUpn,
    FileName, FolderPath, ProcessCommandLine, ProcessId,
    InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessId
| order by Timestamp desc
```

#### How it works:

- Selects process creation whose direct parent is `cron` or `crond`.
- Requires the executable path or scheduled command to reference a common transient writable directory.
- Returns account, host, command, process ID, and scheduler context for validation against the job definition.

#### Operationalization:

- **Entity mappings:** Map `DeviceName` to Host, `PrimaryAccount` to Account, and `ProcessId` to Process.
- **Triage:** Locate the responsible user or system crontab, inspect file ownership and timestamps, recover the executed content, review prior file writes, and follow child processes and network activity.
- **Tuning and false positives:** Baseline approved backup, package, maintenance, and ephemeral build jobs by exact script path, owner, device role, and schedule; treat world-writable execution by privileged accounts as higher priority.
- **Validation:** Configure a benign cron entry that runs a test script from a temporary directory on an onboarded host and verify the observed parent and command-line fields.

#### Sources:

- [MITRE ATT&CK T1053.003 - Cron](https://attack.mitre.org/techniques/T1053/003/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### [[T1059.005]] - Visual Basic — Windows Script Host executes a Visual Basic script from a risky location

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0002-t1059-005-wsh-visual-basic-risky-path
> tactic_id:: TA0002
> tactic:: Execution
> technique_id:: T1059.005
> technique_name:: Visual Basic
> query_name:: Windows Script Host executes a Visual Basic script from a risky location
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceProcessEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, AccountUpn, FileName, FolderPath, ProcessCommandLine, ProcessId, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=PrimaryAccount; Process=ProcessId; FileHash=SHA1
> lookback:: 1d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium-High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, execution, T1059.005, defender-xdr, visual-basic, vbscript, hunting

- **Detection hypothesis:** Windows Script Host executing a `.vbs` or encoded `.vbe` artifact from a user-writable, temporary, remote, or web-referenced location is more suspicious than execution of a managed local script.
- **ATT&CK mapping rationale:** The command line identifies a Visual Basic script artifact passed to `wscript.exe` or `cscript.exe`, directly matching T1059.005.
- **Telemetry requirements:** Defender for Endpoint process creation with complete Windows Script Host command lines and process ancestry.
- **Surface note:** This starter does not identify VBA running inside Office or Visual Basic compiled into an arbitrary executable. Legitimate logon, inventory, and software-deployment scripts can satisfy the behavior.

#### KQL hunting starter:

```kql
let Lookback = 1d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName in~ ("wscript.exe", "cscript.exe")
| extend NormalizedCommand = tolower(ProcessCommandLine)
| where NormalizedCommand contains ".vbs" or NormalizedCommand contains ".vbe"
| where NormalizedCommand contains @"\users\public\"
    or NormalizedCommand contains @"\appdata\local\temp\"
    or NormalizedCommand contains @"\downloads\"
    or NormalizedCommand contains @"\\"
    or NormalizedCommand contains "http://"
    or NormalizedCommand contains "https://"
    or InitiatingProcessFileName in~
        ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe", "msedge.exe", "chrome.exe", "firefox.exe")
| extend ScriptArtifact = extract(@"(?i)(\S+\.(?:vbs|vbe))", 1, ProcessCommandLine),
    PrimaryAccount = iff(isnotempty(AccountUpn), AccountUpn,
        iff(isnotempty(AccountDomain), strcat(AccountDomain, "\\", AccountName), AccountName))
| project Timestamp, DeviceId, DeviceName, PrimaryAccount,
    FileName, FolderPath, ProcessCommandLine, ProcessId, SHA1,
    ScriptArtifact, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

#### How it works:

- Requires the native Windows Script Host plus an explicit `.vbs` or `.vbe` command-line artifact.
- Adds a risky location, remote/web reference, or document/browser parent rather than alerting on the interpreter name alone.
- Returns the extracted script token, actor, process hash, and parent command for recovery and ancestry analysis.

#### Operationalization:

- **Entity mappings:** Map `DeviceName` to Host, `PrimaryAccount` to Account, `ProcessId` to Process, and `SHA1` to FileHash.
- **Triage:** Recover the script, inspect its origin and signature, decode `.vbe` content safely, and follow child processes, files, registry changes, and network activity.
- **Tuning and false positives:** Baseline approved logon scripts, configuration-management agents, and packaged application scripts by exact script path, hash, parent, account, and deployment mechanism.
- **Validation:** Execute benign `.vbs` and `.vbe` tests from managed and temporary locations on an onboarded endpoint and confirm extension extraction and ancestry.

#### Sources:

- [MITRE ATT&CK T1059.005 - Visual Basic](https://attack.mitre.org/techniques/T1059/005/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### [[T1059.010]] - AutoHotKey & AutoIT — AutoHotKey or AutoIT interpreter executes a script artifact

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0002-t1059-010-autohotkey-autoit-script
> tactic_id:: TA0002
> tactic:: Execution
> technique_id:: T1059.010
> technique_name:: AutoHotKey & AutoIT
> query_name:: AutoHotKey or AutoIT interpreter executes a script artifact
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceProcessEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, AccountUpn, FileName, FolderPath, ProcessVersionInfoOriginalFileName, ProcessVersionInfoCompanyName, ProcessCommandLine, ProcessId, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=PrimaryAccount; Process=ProcessId; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium-High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, execution, T1059.010, defender-xdr, autohotkey, autoit, hunting

- **Detection hypothesis:** An AutoHotKey or AutoIT interpreter receiving an explicit script artifact is direct evidence of these interpreters being used for execution and deserves review when the workflow is not approved automation.
- **ATT&CK mapping rationale:** The executable family and `.ahk` or `.au3` artifact together identify the command interpreter behavior defined by T1059.010.
- **Telemetry requirements:** Defender for Endpoint process creation with process version identity and full command lines.
- **Surface note:** This intentionally does not claim coverage for scripts compiled into renamed standalone executables. AutoHotKey and AutoIT are legitimate automation tools, so the event establishes technique use rather than malicious intent.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName in~
    ("autohotkey.exe", "autohotkey32.exe", "autohotkey64.exe", "autohotkeyu32.exe", "autohotkeyu64.exe", "autohotkeyux.exe",
     "autoit3.exe", "autoit3_x64.exe")
    or ProcessVersionInfoOriginalFileName in~ ("AutoHotkey.exe", "AutoIt3.exe")
| extend NormalizedCommand = tolower(ProcessCommandLine)
| where NormalizedCommand contains ".ahk" or NormalizedCommand contains ".au3"
| extend ScriptType = case(NormalizedCommand contains ".ahk", "AutoHotKey", "AutoIT"),
    ScriptArtifact = extract(@"(?i)(\S+\.(?:ahk|au3))", 1, ProcessCommandLine),
    PrimaryAccount = iff(isnotempty(AccountUpn), AccountUpn,
        iff(isnotempty(AccountDomain), strcat(AccountDomain, "\\", AccountName), AccountName))
| project Timestamp, DeviceId, DeviceName, PrimaryAccount, ScriptType,
    ScriptArtifact, FileName, FolderPath, ProcessVersionInfoOriginalFileName,
    ProcessVersionInfoCompanyName, ProcessCommandLine, ProcessId, SHA1,
    InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

#### How it works:

- Identifies the interpreter by current filename or embedded original filename.
- Requires an explicit AutoHotKey or AutoIT script extension in the command line.
- Extracts the apparent script token and preserves executable identity, hash, account, and parent context.

#### Operationalization:

- **Entity mappings:** Map device, normalized account, interpreter process, and SHA-1.
- **Triage:** Recover and decompile the script where authorized, verify signer and installation path, inspect persistence changes, and follow spawned processes and network connections.
- **Tuning and false positives:** Inventory approved automation packages and tune by interpreter signer, immutable script path/hash, parent, account, and device role; do not suppress the interpreter globally.
- **Validation:** Run controlled `.ahk` and `.au3` scripts with vendor interpreters and verify original-file-name and script-path population.

#### Sources:

- [MITRE ATT&CK T1059.010 - AutoHotKey & AutoIT](https://attack.mitre.org/techniques/T1059/010/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### [[T1059.013]] - Container CLI/API — Container client executes a command inside a running container

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0002-t1059-013-container-cli-exec
> tactic_id:: TA0002
> tactic:: Execution
> technique_id:: T1059.013
> technique_name:: Container CLI/API
> query_name:: Container client executes a command inside a running container
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceProcessEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, AccountUpn, FileName, FolderPath, ProcessCommandLine, ProcessId, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine
> platforms:: Linux, Windows, macOS, Containers
> entity_mapping:: Host=DeviceName; Account=PrimaryAccount; Process=ProcessId; FileHash=SHA1
> lookback:: 1d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, execution, T1059.013, defender-xdr, docker, podman, container, hunting

- **Detection hypothesis:** A container management client issuing an explicit `exec` subcommand is direct evidence of command execution inside an existing container and should be reconciled with approved administration.
- **ATT&CK mapping rationale:** The observed Docker-compatible, CRI, or containerd CLI and `exec` operation directly match the container CLI execution behavior in T1059.013.
- **Telemetry requirements:** Defender for Endpoint process creation on the workstation or host where the container client runs, with complete command lines.
- **Surface note:** This sees local client processes, not remote API calls made without an observed CLI. Troubleshooting, deployment, and incident-response workflows use container exec legitimately, and the command line may contain sensitive values.

#### KQL hunting starter:

```kql
let Lookback = 1d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName in~
    ("docker", "docker.exe", "podman", "podman.exe", "nerdctl", "nerdctl.exe",
     "crictl", "crictl.exe", "ctr", "ctr.exe")
| extend NormalizedCommand = strcat(" ", tolower(ProcessCommandLine), " ")
| where NormalizedCommand contains " exec "
| extend ClientFamily = case(
        FileName startswith "docker", "Docker",
        FileName startswith "podman", "Podman",
        FileName startswith "nerdctl", "nerdctl",
        FileName startswith "crictl", "CRI client",
        "containerd client"),
    PrimaryAccount = iff(isnotempty(AccountUpn), AccountUpn,
        iff(isnotempty(AccountDomain), strcat(AccountDomain, "\\", AccountName), AccountName))
| project Timestamp, DeviceId, DeviceName, PrimaryAccount, ClientFamily,
    FileName, FolderPath, ProcessCommandLine, ProcessId, SHA1,
    InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

#### How it works:

- Restricts to established container management clients.
- Requires the token-delimited `exec` operation instead of relying on a client filename alone.
- Returns the complete client command and endpoint ancestry for authorization and container-target review.

#### Operationalization:

- **Entity mappings:** Map the endpoint, actor, CLI process, and executable hash.
- **Triage:** Identify the container, command, runtime socket or remote context, target namespace/workload, credential source, and all activity performed in the resulting container session.
- **Tuning and false positives:** Baseline SRE, deployment, debugging, and response access by account, endpoint, runtime context, approved container, command pattern, and change window.
- **Validation:** Execute benign `exec` tests with each deployed client and confirm token spacing, wrapper behavior, account attribution, and whether remote administration is visible on the initiating device.

#### Sources:

- [MITRE ATT&CK T1059.013 - Container CLI/API](https://attack.mitre.org/techniques/T1059/013/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### [[T1053.007]] - Container Orchestration Job — Kubernetes Job or CronJob created

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0002-t1053-007-kubernetes-job-created
> tactic_id:: TA0002
> tactic:: Execution
> technique_id:: T1053.007
> technique_name:: Container Orchestration Job
> query_name:: Kubernetes Job or CronJob created
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: AKSAudit
> asim_schemas:: None
> data_connectors:: Azure Kubernetes Service diagnostic settings with the resource-specific AKSAudit table
> required_columns:: TimeGenerated, _ResourceId, AuditId, Stage, Verb, ObjectRef, RequestObject, ResponseStatus, SourceIps, User, UserAgent, RequestUri
> platforms:: Containers, Azure Kubernetes Service
> entity_mapping:: AzureResource=_ResourceId; Account=Username; IP=SourceIp
> lookback:: 1d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, execution, persistence, T1053.007, aksaudit, kubernetes, job, cronjob, hunting

- **Detection hypothesis:** A successful Kubernetes API creation of a Job or CronJob is direct evidence that a workload has been scheduled for immediate or recurring execution and should be attributable to an approved deployment path.
- **ATT&CK mapping rationale:** Kubernetes Job and CronJob objects are the orchestration scheduling mechanisms named by T1053.007.
- **Telemetry requirements:** AKS API-server audit records at Request or RequestResponse level with complete `RequestObject`, user, object, source, and response fields routed to `AKSAudit`.
- **Surface note:** This establishes creation of a scheduling object, not that its pod ran or that its image is malicious. Oversized request bodies can be omitted, and ordinary applications and controllers create jobs frequently.

#### KQL hunting starter:

```kql
let Lookback = 1d;
let RuleFrequency = 15m;
let IngestionDelay = 5m;
AKSAudit
| where TimeGenerated >= ago(Lookback)
| where ingestion_time() between
    (ago(RuleFrequency + IngestionDelay) .. ago(IngestionDelay))
| where Stage =~ "ResponseComplete" and Verb =~ "create"
| extend Resource = tostring(ObjectRef.resource),
    Namespace = tostring(ObjectRef.namespace),
    JobName = tostring(ObjectRef.name),
    Username = tostring(User.username),
    SourceIp = tostring(SourceIps[0]),
    ResponseCode = toint(ResponseStatus.code)
| where Resource in~ ("jobs", "cronjobs")
| where ResponseCode between (200 .. 299)
| extend Schedule = tostring(RequestObject.spec.schedule),
    Suspended = tobool(RequestObject.spec.suspend),
    PodSpec = case(
        Resource =~ "cronjobs", RequestObject.spec.jobTemplate.spec.template.spec,
        RequestObject.spec.template.spec)
| mv-expand Container = PodSpec.containers limit 100
| extend ContainerName = tostring(Container.name),
    Image = tostring(Container.image),
    Command = tostring(Container.command),
    Arguments = tostring(Container.args),
    ServiceAccount = tostring(PodSpec.serviceAccountName)
| project TimeGenerated, _ResourceId, AuditId, Username, SourceIp,
    UserAgent, Verb, Namespace, Resource, JobName, Schedule, Suspended,
    ServiceAccount, ContainerName, Image, Command, Arguments, RequestUri,
    ResponseCode
| order by TimeGenerated desc
```

#### How it works:

- Restricts scheduled results to records ingested during the current rule cadence, then requires a completed, successful API `create` for the exact `jobs` or `cronjobs` resource.
- Resolves the different pod-template paths and expands each scheduled container.
- Exposes schedule, service account, image, command, arguments, actor, source, and cluster for review.

#### Operationalization:

- **Entity mappings:** Map cluster resource, authenticated actor, and source IP.
- **Triage:** Retrieve the full manifest, image digest, admission result, RBAC grants, secrets and volumes, controller owner references, created pods, and resulting process and network activity.
- **Tuning and false positives:** Baseline approved controllers and batch workloads by immutable deployment identity, namespace, service account, image digest, owner reference, and schedule; avoid suppressing all jobs in a system namespace.
- **Validation:** Create benign Job and CronJob objects in a test cluster and verify request-body shape, object names, response codes, and ingestion delay.

#### Sources:

- [MITRE ATT&CK T1053.007 - Container Orchestration Job](https://attack.mitre.org/techniques/T1053/007/)
- [Azure Monitor AKSAudit table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aksaudit)
- [Microsoft AKS resource log reference](https://learn.microsoft.com/en-us/azure/aks/monitor-aks-reference#resource-logs)

### [[T1648]] - Serverless Execution — AWS Lambda function invoked through an API call

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0002-t1648-aws-lambda-invoke
> tactic_id:: TA0002
> tactic:: Execution
> technique_id:: T1648
> technique_name:: Serverless Execution
> query_name:: AWS Lambda function invoked through an API call
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: AWSCloudTrail
> asim_schemas:: None
> data_connectors:: Amazon Web Services S3 connector with CloudTrail Lambda data events enabled
> required_columns:: TimeGenerated, EventSource, EventName, ErrorCode, AWSRegion, UserIdentityArn, UserIdentityType, SessionIssuerArn, SourceIpAddress, UserAgent, RequestParameters, Resources, AwsEventId, RecipientAccountId
> platforms:: AWS, IaaS, SaaS
> entity_mapping:: Account=UserIdentityArn; IP=SourceIpAddress
> lookback:: 1d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, execution, T1648, awscloudtrail, lambda, serverless, hunting

- **Detection hypothesis:** A successful Lambda `Invoke` API event is direct control-plane evidence that code in a serverless function was requested to execute and should match an expected caller-to-function path.
- **ATT&CK mapping rationale:** Invoking a serverless function through the provider API directly matches T1648.
- **Telemetry requirements:** CloudTrail must record Lambda data events for the relevant functions and accounts, deliver them to S3, and ingest them through the Microsoft Sentinel AWS connector.
- **Surface note:** Lambda `Invoke` is a CloudTrail data event and is not available unless explicitly enabled. The audit record proves invocation, not that the function code was malicious or completed successfully; service-triggered functions are common.

#### KQL hunting starter:

```kql
let Lookback = 1d;
let RuleFrequency = 15m;
let IngestionDelay = 5m;
AWSCloudTrail
| where TimeGenerated >= ago(Lookback)
| where ingestion_time() between
    (ago(RuleFrequency + IngestionDelay) .. ago(IngestionDelay))
| where EventSource =~ "lambda.amazonaws.com"
| where EventName in~ ("Invoke", "InvokeAsync")
| where isempty(ErrorCode)
| extend FunctionName = coalesce(
        tostring(parse_json(RequestParameters).functionName),
        tostring(parse_json(RequestParameters).FunctionName)),
    InvocationType = coalesce(
        tostring(parse_json(RequestParameters).invocationType),
        tostring(parse_json(RequestParameters).InvocationType))
| project TimeGenerated, AwsEventId, RecipientAccountId, AWSRegion,
    UserIdentityArn, UserIdentityType, SessionIssuerArn, SourceIpAddress,
    UserAgent, EventSource, EventName, FunctionName, InvocationType,
    RequestParameters, Resources
| order by TimeGenerated desc
```

#### How it works:

- Restricts scheduled results to records ingested during the current rule cadence, then selects successful Lambda function invocation API events.
- Extracts function and invocation-type fields while retaining the original request and resource records.
- Returns caller, session issuer, source, user agent, account, and region for authorization review.

#### Operationalization:

- **Entity mappings:** Map `UserIdentityArn` to Account and `SourceIpAddress` to IP; retain function, account, and region as cloud-resource context.
- **Triage:** Resolve the function ARN and version, caller credential chain, payload visibility, execution logs, role permissions, recent code/configuration changes, and downstream cloud API actions.
- **Tuning and false positives:** Baseline event-source mappings, deployment automation, SDKs, and operators by exact caller role, function ARN, source service/IP, user agent, account, region, and invocation type.
- **Validation:** Enable Lambda data events on a test trail, invoke a benign function through SDK and service triggers, and confirm field shape, connector coverage, and ingestion latency.

#### Sources:

- [MITRE ATT&CK T1648 - Serverless Execution](https://attack.mitre.org/techniques/T1648/)
- [Azure Monitor AWSCloudTrail table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/awscloudtrail)
- [Microsoft Sentinel Amazon Web Services S3 connector](https://learn.microsoft.com/en-us/azure/sentinel/connect-aws)
