# TA0005 - Stealth

[[00_Master_KQL_Index|Back to the master KQL index]]

ATT&CK v19 renamed `TA0005` from Defense Evasion to **Stealth** and introduced `TA0112` for Defense Impairment. This page follows the v19.2 matrix: it covers concealment, masquerading, obfuscation, evasive execution, delayed behavior, and social-engineering techniques assigned to Stealth. It intentionally does not place disabled logging, cleared Windows logs, or firewall impairment here; those behaviors belong on the Defense Impairment page under the new taxonomy. See MITRE's [Defense Evasion split crosswalk](https://attack.mitre.org/docs/subtechniques/de-split-crosswalk.json) when migrating older rule metadata.

Every example is a **Hunting starter** with status **Syntax reviewed; tenant validation required**. None is production-ready. Validate platform and connector coverage, action-type availability, signer context, process baselines, thresholds, and benign administrative tooling before operational use.

### [[T1027.010]] - Command Obfuscation — Encoded or fragmented interpreter command lines

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0005-t1027-010-obfuscated-interpreter-command
> tactic_id:: TA0005
> tactic:: Stealth
> technique_id:: T1027.010
> technique_name:: Command Obfuscation
> query_name:: Encoded or fragmented interpreter command lines
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Defender XDR endpoint
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: TimeGenerated, DeviceId, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, SHA1, SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine
> platforms:: Windows; macOS; Linux
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA256
> lookback:: 7 days
> schedule:: Every 1 hour over 7 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, Stealth, command obfuscation, endpoint

**Detection hypothesis:** Interpreters launched with encoded payload switches, in-memory decoding, invocation aliases, or shell metacharacter fragmentation may be concealing command intent from users and simple controls.

**ATT&CK mapping rationale:** These command-line transformations directly implement T1027.010. Encoding is not malicious by itself; process ancestry and decoded content determine intent.

**Telemetry requirements:** Defender for Endpoint must capture full process command lines and initiating-process context without ingestion-time truncation.

**Surface note:** The starter emphasizes Windows shell patterns. Extend it with platform-specific shell escaping only after building a benign baseline.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where TimeGenerated >= ago(7d)
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "bash", "sh", "zsh", "python", "python3")
| extend NormalizedCommand = tolower(ProcessCommandLine)
| where NormalizedCommand contains " -encodedcommand"
    or NormalizedCommand contains " -enc "
    or NormalizedCommand contains "frombase64string"
    or NormalizedCommand contains "invoke-expression"
    or NormalizedCommand contains "iex("
    or NormalizedCommand contains "${::-"
    or NormalizedCommand contains "%comspec%"
    or NormalizedCommand matches regex @"(?i)(\^.{0,3}){4,}"
| summarize FirstSeen=min(TimeGenerated),
            LastSeen=max(TimeGenerated),
            Executions=count(),
            Commands=make_set(ProcessCommandLine, 20),
            Parents=make_set(InitiatingProcessFileName, 10),
            ParentCommands=make_set(InitiatingProcessCommandLine, 10),
            SHA1Values=make_set(SHA1, 10),
            SHA256Values=make_set(SHA256, 10)
    by DeviceId, DeviceName, AccountName, FileName, FolderPath
| extend TimeGenerated = LastSeen
| project TimeGenerated, FirstSeen, DeviceId, DeviceName, AccountName,
          FileName, FolderPath, Executions, Commands, Parents, ParentCommands,
          SHA1Values, SHA256Values
| order by Executions desc
```

#### How it works:

The query restricts processing to common interpreters, applies a small explainable set of encoding and fragmentation patterns, and groups matching executions with their parent and hash context.

#### Operationalization:

- **Entity mappings:** Map `DeviceName` to Host, `AccountName` to Account, `FileName` to Process, and hash values to FileHash.
- **Triage:** Decode content safely, reconstruct the process tree, inspect signer and file origin, review network connections, and determine whether an approved automation generated the syntax.
- **Tuning and false positives:** Software deployment, red-team tooling, and administrative scripts can encode commands. Tune verified parent processes and signed scripts rather than excluding all encoded PowerShell.
- **Validation:** Execute harmless encoded and caret-fragmented commands in an isolated device and confirm the intended pattern and process lineage are retained.

#### Sources:

- [MITRE ATT&CK: T1027.010 Command Obfuscation](https://attack.mitre.org/techniques/T1027/010/)
- [Microsoft Learn: DeviceProcessEvents table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceprocessevents)

### [[T1036.003]] - Rename Legitimate Utilities — Filename disagrees with embedded original name

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0005-t1036-003-renamed-legitimate-utility
> tactic_id:: TA0005
> tactic:: Stealth
> technique_id:: T1036.003
> technique_name:: Rename Legitimate Utilities
> query_name:: Filename disagrees with embedded original name
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Defender XDR endpoint
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: TimeGenerated, DeviceId, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, ProcessVersionInfoOriginalFileName, ProcessVersionInfoCompanyName, ProcessVersionInfoProductName, SHA1, SHA256, InitiatingProcessFileName
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA256
> lookback:: 7 days
> schedule:: Every 1 hour over 7 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, Stealth, masquerading, renamed binary, endpoint

**Detection hypothesis:** A Microsoft utility whose running filename differs from the original filename embedded in version metadata may have been renamed to disguise its function.

**ATT&CK mapping rationale:** Renaming a legitimate utility is the defining behavior of T1036.003. Metadata can be forged or absent, so verify the binary and signer before concluding.

**Telemetry requirements:** Defender process events must populate version-information and cryptographic hash fields.

**Surface note:** This hunt is Windows-specific and deliberately targets a small set of high-value utilities. It will not find stripped or fully modified metadata.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where TimeGenerated >= ago(7d)
| extend OriginalName = tolower(ProcessVersionInfoOriginalFileName),
         CurrentName = tolower(FileName)
| where OriginalName in ("powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe", "certutil.exe", "bitsadmin.exe", "msbuild.exe", "installutil.exe", "wmic.exe")
| where CurrentName != OriginalName
| summarize FirstSeen=min(TimeGenerated),
            LastSeen=max(TimeGenerated),
            Executions=count(),
            Commands=make_set(ProcessCommandLine, 20),
            Paths=make_set(FolderPath, 10),
            Parents=make_set(InitiatingProcessFileName, 10),
            Companies=make_set(ProcessVersionInfoCompanyName, 10),
            Products=make_set(ProcessVersionInfoProductName, 10),
            SHA1Values=make_set(SHA1, 10),
            SHA256Values=make_set(SHA256, 10)
    by DeviceId, DeviceName, AccountName, CurrentName, OriginalName
| extend TimeGenerated = LastSeen
| project TimeGenerated, FirstSeen, DeviceId, DeviceName, AccountName,
          CurrentName, OriginalName, Executions, Commands, Paths, Parents,
          Companies, Products, SHA1Values, SHA256Values
| order by Executions desc
```

#### How it works:

The query compares the observed process filename with version metadata for selected signed utilities, then aggregates mismatches by device, account, and name pair.

#### Operationalization:

- **Entity mappings:** Map `DeviceName` to Host, `AccountName` to Account, `CurrentName` to Process, and hashes to FileHash.
- **Triage:** Verify Authenticode signature, compare hash prevalence, inspect file path and parent, retrieve version resources, and review subsequent child processes and network activity.
- **Tuning and false positives:** Compatibility packaging and application shims can rename tools. Allowlist only verified hashes, signers, deployment paths, and business owners.
- **Validation:** Copy a legitimate utility under a harmless alternate name in a lab and verify that original-name metadata remains visible.

#### Sources:

- [MITRE ATT&CK: T1036.003 Rename Legitimate Utilities](https://attack.mitre.org/techniques/T1036/003/)
- [Microsoft Learn: DeviceProcessEvents table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceprocessevents)

### [[T1036.007]] - Double File Extension — Executable content disguised behind a document suffix

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0005-t1036-007-double-file-extension
> tactic_id:: TA0005
> tactic:: Stealth
> technique_id:: T1036.007
> technique_name:: Double File Extension
> query_name:: Executable content disguised behind a document suffix
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Defender XDR endpoint
> sentinel_tables:: DeviceFileEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: TimeGenerated, DeviceId, DeviceName, ActionType, FileName, FolderPath, SHA256, FileOriginUrl, FileOriginReferrerUrl, FileOriginIP, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Windows; macOS; Linux
> entity_mapping:: Host=DeviceName; Account=InitiatingProcessAccountName; File=FileName; FileHash=SHA256; URL=FileOriginUrl; IP=FileOriginIP
> lookback:: 7 days
> schedule:: Every 1 hour over 7 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, Stealth, masquerading, double extension, endpoint

**Detection hypothesis:** A newly created or renamed file ending in an executable extension but immediately preceded by a common document or image extension may be disguising its true type.

**ATT&CK mapping rationale:** The filename construction directly represents T1036.007. It does not prove that the file is executable or malicious; inspect actual type and content.

**Telemetry requirements:** Defender file events must capture file creation or rename, complete filenames, origin fields, and preferably SHA-256.

**Surface note:** Right-to-left override characters and icon masquerading are separate sub-techniques and need additional hunts.

#### KQL hunting starter:

```kql
DeviceFileEvents
| where TimeGenerated >= ago(7d)
| where ActionType in~ ("FileCreated", "FileRenamed")
| where FileName matches regex @"(?i)\.(pdf|doc|docx|xls|xlsx|ppt|pptx|txt|jpg|jpeg|png|gif)\s*\.(exe|scr|com|bat|cmd|ps1|js|jse|vbs|vbe|hta|lnk)$"
| summarize FirstSeen=min(TimeGenerated),
            LastSeen=max(TimeGenerated),
            Events=count(),
            Paths=make_set(FolderPath, 10),
            SHA256Values=make_set(SHA256, 10),
            OriginUrls=make_set(FileOriginUrl, 10),
            Referrers=make_set(FileOriginReferrerUrl, 10),
            OriginIPs=make_set(FileOriginIP, 10),
            Parents=make_set(InitiatingProcessFileName, 10),
            ParentCommands=make_set(InitiatingProcessCommandLine, 10)
    by DeviceId, DeviceName, InitiatingProcessAccountName, FileName
| extend TimeGenerated = LastSeen
| project TimeGenerated, FirstSeen, DeviceId, DeviceName,
          InitiatingProcessAccountName, FileName, Events, Paths, SHA256Values,
          OriginUrls, Referrers, OriginIPs, Parents, ParentCommands
| order by Events desc
```

#### How it works:

The query filters recent create and rename events with a regex that requires a decoy document/image extension followed by an active-content extension, then preserves origin and parent-process evidence.

#### Operationalization:

- **Entity mappings:** Map device to Host, initiating account to Account, filename to File, hashes to FileHash, and origins to URL/IP.
- **Triage:** Inspect real file type, icon, Unicode characters, signature, origin, parent process, prevalence, and whether the file was subsequently executed.
- **Tuning and false positives:** Software packages and test samples may intentionally use compound names. Tune known paths and hashes rather than weakening the suffix logic.
- **Validation:** Create a harmless double-extension test file on a lab endpoint and verify create and rename coverage.

#### Sources:

- [MITRE ATT&CK: T1036.007 Double File Extension](https://attack.mitre.org/techniques/T1036/007/)
- [Microsoft Learn: DeviceFileEvents table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/devicefileevents)

### [[T1055]] - Process Injection — Remote-thread and process-manipulation telemetry

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0005-t1055-process-injection-api
> tactic_id:: TA0005
> tactic:: Stealth
> technique_id:: T1055
> technique_name:: Process Injection
> query_name:: Remote-thread and process-manipulation telemetry
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Defender XDR endpoint
> sentinel_tables:: DeviceEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: TimeGenerated, DeviceId, DeviceName, ActionType, AccountName, FileName, FolderPath, ProcessCommandLine, ProcessId, SHA1, SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessId, AdditionalFields
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA256
> lookback:: 7 days
> schedule:: Every 1 hour over 7 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, Stealth, process injection, Defender XDR

**Detection hypothesis:** Defender endpoint events for remote-thread, APC, or remote thread-context manipulation can expose attempts to execute code inside another process.

**ATT&CK mapping rationale:** The selected action families are behavioral primitives associated with T1055. The top-level mapping is intentional because the starter does not reliably distinguish every injection sub-technique.

**Telemetry requirements:** The Defender sensor and licensing tier must emit the selected `DeviceEvents` action types. Availability varies by platform, sensor version, and prevention configuration.

**Surface note:** Absence of these events does not mean injection did not occur. Correlate memory, alert, and process telemetry where available.

#### KQL hunting starter:

```kql
DeviceEvents
| where TimeGenerated >= ago(7d)
| where ActionType in~ ("CreateRemoteThreadApiCall", "QueueUserApcRemoteApiCall", "SetThreadContextRemoteApiCall")
| summarize FirstSeen=min(TimeGenerated),
            LastSeen=max(TimeGenerated),
            Events=count(),
            ActionTypes=make_set(ActionType, 10),
            TargetCommands=make_set(ProcessCommandLine, 10),
            TargetProcessIds=make_set(ProcessId, 10),
            Initiators=make_set(InitiatingProcessFileName, 10),
            InitiatorCommands=make_set(InitiatingProcessCommandLine, 10),
            InitiatorProcessIds=make_set(InitiatingProcessId, 10),
            SHA1Values=make_set(SHA1, 10),
            SHA256Values=make_set(SHA256, 10),
            EventDetails=make_set(tostring(AdditionalFields), 10)
    by DeviceId, DeviceName, AccountName, FileName, FolderPath
| extend TimeGenerated = LastSeen
| project TimeGenerated, FirstSeen, DeviceId, DeviceName, AccountName,
          FileName, FolderPath, Events, ActionTypes, TargetCommands,
          TargetProcessIds, Initiators, InitiatorCommands, InitiatorProcessIds,
          SHA1Values, SHA256Values, EventDetails
| order by Events desc
```

#### How it works:

The query selects recent process-manipulation action types and groups them by target process while preserving initiator, process ID, hash, and vendor-detail context.

#### Operationalization:

- **Entity mappings:** Map device to Host, account to Account, target and initiator names to Process, and hashes to FileHash.
- **Triage:** Decode `AdditionalFields`, reconstruct source and target process trees, inspect signer and integrity, review alerts and memory evidence, and identify security software that may perform injection legitimately.
- **Tuning and false positives:** EDR, accessibility, application compatibility, debuggers, and anti-cheat software may inject code. Tune verified signers and stable source/target pairs.
- **Validation:** Use a safe adversary-emulation test for a supported injection primitive and confirm the tenant emits the expected action type before scheduling.

#### Sources:

- [MITRE ATT&CK: T1055 Process Injection](https://attack.mitre.org/techniques/T1055/)
- [Microsoft Learn: DeviceEvents table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceevents)

### [[T1070.004]] - File Deletion — Burst deletion by one process across directories

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0005-t1070-004-burst-file-deletion
> tactic_id:: TA0005
> tactic:: Stealth
> technique_id:: T1070.004
> technique_name:: File Deletion
> query_name:: Burst deletion by one process across directories
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Defender XDR endpoint
> sentinel_tables:: DeviceFileEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: TimeGenerated, DeviceId, DeviceName, ActionType, FileName, FolderPath, SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName, InitiatingProcessSHA256
> platforms:: Windows; macOS; Linux
> entity_mapping:: Host=DeviceName; Account=InitiatingProcessAccountName; Process=InitiatingProcessFileName; File=FileName; FileHash=InitiatingProcessSHA256
> lookback:: 7 days
> schedule:: Every 1 hour over 1 day
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, Stealth, file deletion, indicator removal

**Detection hypothesis:** One process deleting many files across numerous directories in a short window may be removing tooling, output, or other evidence.

**ATT&CK mapping rationale:** Deleting artifacts to reduce evidence directly aligns with T1070.004. The behavior can also represent cleanup, software maintenance, or destructive impact.

**Telemetry requirements:** Defender file events must include delete events and initiating-process context across relevant endpoints.

**Surface note:** This threshold-based hunt favors bulk cleanup. Single-file evidence removal needs higher-context file and process rules.

#### KQL hunting starter:

```kql
DeviceFileEvents
| where TimeGenerated >= ago(7d)
| where ActionType =~ "FileDeleted"
| where isnotempty(InitiatingProcessFileName)
| summarize Deletes=count(),
            Directories=dcount(FolderPath),
            FileSamples=make_set(FileName, 20),
            FolderSamples=make_set(FolderPath, 20),
            DeletedHashes=make_set(SHA256, 10),
            Commands=make_set(InitiatingProcessCommandLine, 10),
            InitiatorHashes=make_set(InitiatingProcessSHA256, 10)
    by DeviceId, DeviceName, InitiatingProcessAccountName,
       InitiatingProcessFileName, bin(TimeGenerated, 15m)
| where Deletes >= 100 or (Deletes >= 30 and Directories >= 10)
| order by Deletes desc, Directories desc
```

#### How it works:

The query groups delete events into 15-minute device/process windows and keeps either very large deletion bursts or moderately large bursts spread across many directories.

#### Operationalization:

- **Entity mappings:** Map device to Host, initiating account to Account, initiating filename to Process, and initiator hashes to FileHash.
- **Triage:** Review deleted paths and file types, process signer and ancestry, user activity, preceding collection or execution, and whether backups or quarantine contain the files.
- **Tuning and false positives:** Browsers, package managers, installers, cleanup tools, endpoint security, and build systems delete heavily. Baseline by signed process and directory pattern.
- **Validation:** Delete a controlled directory tree with a test script and verify threshold, process, account, and folder diversity fields.

#### Sources:

- [MITRE ATT&CK: T1070.004 File Deletion](https://attack.mitre.org/techniques/T1070/004/)
- [Microsoft Learn: DeviceFileEvents table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/devicefileevents)

### [[T1218.005]] - Mshta — Remote or inline HTML application execution

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0005-t1218-005-mshta-remote-inline
> tactic_id:: TA0005
> tactic:: Stealth
> technique_id:: T1218.005
> technique_name:: Mshta
> query_name:: Remote or inline HTML application execution
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Defender XDR endpoint
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: TimeGenerated, DeviceId, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, ProcessId, SHA1, SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessId
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA256
> lookback:: 7 days
> schedule:: Every 1 hour over 7 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, Stealth, system binary proxy execution, mshta

**Detection hypothesis:** `mshta.exe` executing a remote URL or inline JavaScript/VBScript can proxy adversary code through a trusted Windows binary.

**ATT&CK mapping rationale:** Use of MSHTA for remote or inline active content directly aligns with T1218.005 and can obscure the true payload behind a signed system utility.

**Telemetry requirements:** Defender process telemetry must capture complete command lines and process ancestry.

**Surface note:** Local enterprise HTA applications are possible. The query prioritizes remote and inline execution rather than every MSHTA launch.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where TimeGenerated >= ago(7d)
| where FileName =~ "mshta.exe"
| extend NormalizedCommand = tolower(ProcessCommandLine)
| where NormalizedCommand contains "http://"
    or NormalizedCommand contains "https://"
    or NormalizedCommand contains "javascript:"
    or NormalizedCommand contains "vbscript:"
    or NormalizedCommand contains "about:"
| project TimeGenerated, DeviceId, DeviceName, AccountName, FileName,
          FolderPath, ProcessCommandLine, ProcessId, SHA1, SHA256,
          InitiatingProcessFileName, InitiatingProcessCommandLine,
          InitiatingProcessId
| order by TimeGenerated desc
```

#### How it works:

The query restricts process events to MSHTA and requires a remote protocol or inline scripting scheme, then returns the process and parent details needed to reconstruct execution.

#### Operationalization:

- **Entity mappings:** Map device to Host, account to Account, MSHTA to Process, and hashes to FileHash.
- **Triage:** Extract and safely inspect the URL or inline script, review the parent process, resolve subsequent children and network connections, and confirm binary path and signature.
- **Tuning and false positives:** Approved legacy HTA applications may use remote content. Tune exact signed application workflows and URLs with an owner and expiry.
- **Validation:** Invoke a harmless local test HTA containing a controlled remote reference and confirm process and command-line coverage.

#### Sources:

- [MITRE ATT&CK: T1218.005 Mshta](https://attack.mitre.org/techniques/T1218/005/)
- [Microsoft Learn: DeviceProcessEvents table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceprocessevents)

### [[T1564.004]] - NTFS File Attributes — Alternate data stream command activity

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0005-t1564-004-ntfs-alternate-data-stream
> tactic_id:: TA0005
> tactic:: Stealth
> technique_id:: T1564.004
> technique_name:: NTFS File Attributes
> query_name:: Alternate data stream command activity
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Defender XDR endpoint
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: TimeGenerated, DeviceId, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA256
> lookback:: 7 days
> schedule:: Every 1 hour over 7 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, Stealth, hide artifacts, alternate data stream

**Detection hypothesis:** Shell or PowerShell commands that enumerate, write, or reference named NTFS streams may be hiding payloads or data outside the default file stream.

**ATT&CK mapping rationale:** Named streams and the `:$DATA` notation are direct mechanisms covered by T1564.004. Administrators and forensic tools also inspect streams legitimately.

**Telemetry requirements:** Defender process events must record command lines for PowerShell, command shell, and stream utilities.

**Surface note:** This covers command-visible ADS activity. Direct API use without an observable command line needs file, EDR, or forensic telemetry.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where TimeGenerated >= ago(7d)
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "streams.exe")
| extend NormalizedCommand = tolower(ProcessCommandLine)
| where NormalizedCommand contains ":$data"
    or NormalizedCommand contains "get-item -stream"
    or NormalizedCommand contains "set-content -stream"
    or NormalizedCommand contains "add-content -stream"
    or NormalizedCommand contains "remove-item -stream"
    or (FileName =~ "streams.exe" and NormalizedCommand contains " -s")
| project TimeGenerated, DeviceId, DeviceName, AccountName, FileName,
          FolderPath, ProcessCommandLine, SHA256, InitiatingProcessFileName,
          InitiatingProcessCommandLine
| order by TimeGenerated desc
```

#### How it works:

The query limits processing to tools capable of manipulating streams and selects explicit stream parameters or ADS syntax while retaining full parent context.

#### Operationalization:

- **Entity mappings:** Map device to Host, account to Account, tool name to Process, and SHA-256 to FileHash.
- **Triage:** Identify the base file and stream name, extract content safely, inspect creation and execution events, review parent process and user intent, and check for persistence references.
- **Tuning and false positives:** Forensic tools, download-security checks, and administrators may enumerate streams. Tune known scripts and paths while retaining write operations.
- **Validation:** Create and enumerate a harmless named stream on a test NTFS volume and verify command capture.

#### Sources:

- [MITRE ATT&CK: T1564.004 NTFS File Attributes](https://attack.mitre.org/techniques/T1564/004/)
- [Microsoft Learn: DeviceProcessEvents table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceprocessevents)

### [[T1678]] - Delay Execution — Long shell sleep or timeout command

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0005-t1678-long-shell-delay
> tactic_id:: TA0005
> tactic:: Stealth
> technique_id:: T1678
> technique_name:: Delay Execution
> query_name:: Long shell sleep or timeout command
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Defender XDR endpoint
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: TimeGenerated, DeviceId, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, ProcessId, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessId
> platforms:: Windows; macOS; Linux
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName
> lookback:: 7 days
> schedule:: Every 1 hour over 7 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Low
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, Stealth, delay execution, sandbox evasion

**Detection hypothesis:** A shell command explicitly delaying execution for at least 30 seconds may be attempting to outwait automated analysis or sequence later activity.

**ATT&CK mapping rationale:** Deliberate sleep and timeout behavior aligns with T1678 in the v19 Stealth taxonomy. Scheduled maintenance and automation commonly use the same constructs.

**Telemetry requirements:** Defender process events must preserve command lines for shell and interpreter processes.

**Surface note:** API-level sleeps inside compiled code are not visible to this command-line hunt.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where TimeGenerated >= ago(7d)
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "timeout.exe", "ping.exe", "sleep", "bash", "sh", "zsh", "python", "python3")
| extend NormalizedCommand = tolower(ProcessCommandLine)
| where NormalizedCommand matches regex @"(?i)(start-sleep\s+(?:-seconds\s+)?(?:[3-9][0-9]|[1-9][0-9]{2,})|timeout(?:\.exe)?\s+/t\s+(?:[3-9][0-9]|[1-9][0-9]{2,})|\bsleep\s+(?:[3-9][0-9]|[1-9][0-9]{2,})|ping(?:\.exe)?\s+.*\s-n\s+(?:[3-9][0-9]|[1-9][0-9]{2,}))"
| project TimeGenerated, DeviceId, DeviceName, AccountName, FileName,
          FolderPath, ProcessCommandLine, ProcessId, InitiatingProcessFileName,
          InitiatingProcessCommandLine, InitiatingProcessId
| order by TimeGenerated desc
```

#### How it works:

The query selects common delay-capable processes and matches numeric command forms representing at least 30 seconds, including PowerShell, shell sleep, Windows timeout, and ping-loop delays.

#### Operationalization:

- **Entity mappings:** Map device to Host, account to Account, and filename to Process.
- **Triage:** Reconstruct the parent and subsequent child processes, inspect script content, determine actual delay, and correlate network or file activity after the wait.
- **Tuning and false positives:** Deployment scripts, retry loops, installers, and health checks delay routinely. Baseline signed scripts and stable automation parents.
- **Validation:** Run harmless 30- and 60-second delay commands on lab platforms and confirm regex and parent context.

#### Sources:

- [MITRE ATT&CK: T1678 Delay Execution](https://attack.mitre.org/techniques/T1678/)
- [Microsoft Learn: DeviceProcessEvents table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceprocessevents)

### [[T1497.001]] - System Checks — Virtual-machine and sandbox artifact discovery

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0005-t1497-001-virtualization-system-check
> tactic_id:: TA0005
> tactic:: Stealth
> technique_id:: T1497.001
> technique_name:: System Checks
> query_name:: Virtual-machine and sandbox artifact discovery
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Defender XDR endpoint
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: TimeGenerated, DeviceId, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA256
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA256
> lookback:: 7 days
> schedule:: Every 1 hour over 7 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, Stealth, sandbox evasion, virtualization checks

**Detection hypothesis:** A process querying several virtualization vendor, sandbox, low-resource, or analysis artifacts may be deciding whether to suppress malicious behavior.

**ATT&CK mapping rationale:** Environment checks for VM and analysis artifacts directly support T1497.001. Inventory and support tooling performs similar checks, so sequence and parent matter.

**Telemetry requirements:** Defender process telemetry needs full command lines and initiating-process information.

**Surface note:** Compiled code using APIs or direct registry access may not expose these strings in a child-process command line.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where TimeGenerated >= ago(7d)
| where FileName in~ ("wmic.exe", "systeminfo.exe", "powershell.exe", "pwsh.exe", "reg.exe", "sc.exe", "cmd.exe")
| extend NormalizedCommand = tolower(ProcessCommandLine)
| where NormalizedCommand has_any ("virtualbox", "vmware", "qemu", "xen", "hyper-v", "sandboxie", "vboxservice", "vboxguest", "vmtoolsd", "wireshark", "procmon", "process explorer")
    or NormalizedCommand contains "win32_computersystem"
    or NormalizedCommand contains "win32_bios"
| summarize FirstSeen=min(TimeGenerated),
            LastSeen=max(TimeGenerated),
            Checks=count(),
            Commands=make_set(ProcessCommandLine, 20),
            Tools=make_set(FileName, 10),
            Parents=make_set(InitiatingProcessFileName, 10),
            ParentCommands=make_set(InitiatingProcessCommandLine, 10),
            Hashes=make_set(SHA256, 10)
    by DeviceId, DeviceName, AccountName
| extend TimeGenerated = LastSeen
| project TimeGenerated, FirstSeen, DeviceId, DeviceName, AccountName,
          Checks, Commands, Tools, Parents, ParentCommands, Hashes
| order by Checks desc
```

#### How it works:

The query selects inventory-capable utilities, matches virtualization and analysis artifacts or WMI classes, and groups the resulting checks by device and account.

#### Operationalization:

- **Entity mappings:** Map device to Host, account to Account, tools to Process, and hashes to FileHash.
- **Triage:** Inspect parent and script origin, count the distinct checks, review subsequent behavior suppression or delay, and determine whether support, inventory, or virtualization tooling explains the activity.
- **Tuning and false positives:** IT inventory, installers, drivers, and troubleshooting tools commonly inspect virtualization. Tune signed parent applications and managed script hashes.
- **Validation:** Run a harmless VM-identification script on a lab endpoint and confirm the intended classes and vendor strings are recorded.

#### Sources:

- [MITRE ATT&CK: T1497.001 System Checks](https://attack.mitre.org/techniques/T1497/001/)
- [Microsoft Learn: DeviceProcessEvents table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceprocessevents)

### [[T1684.002]] - Email Spoofing — Inbound sender-domain mismatch or failed authentication

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0005-t1684-002-email-spoofing-authentication
> tactic_id:: TA0005
> tactic:: Stealth
> technique_id:: T1684.002
> technique_name:: Email Spoofing
> query_name:: Inbound sender-domain mismatch or failed authentication
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Defender XDR email
> sentinel_tables:: EmailEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: TimeGenerated, NetworkMessageId, EmailDirection, SenderDisplayName, SenderFromAddress, SenderFromDomain, SenderMailFromAddress, SenderMailFromDomain, SenderIPv4, RecipientEmailAddress, Subject, AuthenticationDetails, DeliveryAction, ThreatTypes
> platforms:: Office Suite; SaaS
> entity_mapping:: Account=SenderFromAddress; Account=SenderMailFromAddress; Mailbox=RecipientEmailAddress; IP=SenderIPv4
> lookback:: 7 days
> schedule:: Every 1 hour over 7 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, Stealth, social engineering, email spoofing

**Detection hypothesis:** An inbound message with a visible From domain differing from the envelope sender or with failed SPF, DKIM, DMARC, or composite authentication may be disguising its origin.

**ATT&CK mapping rationale:** Manipulating sender identity to appear trusted directly supports T1684.002, which ATT&CK v19 places under Stealth. Forwarders and legitimate mailing systems can produce similar authentication patterns.

**Telemetry requirements:** Defender email events must populate header and envelope sender domains plus `AuthenticationDetails`.

**Surface note:** Display-name impersonation without a domain mismatch is adjacent behavior and may require Defender impersonation verdicts or organization-specific identity matching.

#### KQL hunting starter:

```kql
EmailEvents
| where TimeGenerated >= ago(7d)
| where EmailDirection =~ "Inbound"
| extend HeaderDomain = tolower(SenderFromDomain),
         EnvelopeDomain = tolower(SenderMailFromDomain),
         Auth = tolower(AuthenticationDetails)
| where (isnotempty(HeaderDomain) and isnotempty(EnvelopeDomain) and HeaderDomain != EnvelopeDomain)
    or Auth contains "spf=fail"
    or Auth contains "dkim=fail"
    or Auth contains "dmarc=fail"
    or Auth contains "compauth=fail"
| summarize FirstSeen=min(TimeGenerated),
            LastSeen=max(TimeGenerated),
            Messages=dcount(NetworkMessageId),
            Recipients=dcount(RecipientEmailAddress),
            RecipientSamples=make_set(RecipientEmailAddress, 20),
            DisplayNames=make_set(SenderDisplayName, 10),
            Subjects=make_set(Subject, 10),
            SenderIPs=make_set(SenderIPv4, 10),
            Authentication=make_set(AuthenticationDetails, 10),
            DeliveryActions=make_set(DeliveryAction, 10),
            ThreatVerdicts=make_set(ThreatTypes, 10)
    by SenderFromAddress, SenderMailFromAddress, HeaderDomain, EnvelopeDomain
| extend TimeGenerated = LastSeen
| project TimeGenerated, FirstSeen, SenderFromAddress, SenderMailFromAddress,
          HeaderDomain, EnvelopeDomain, Messages, Recipients, RecipientSamples,
          DisplayNames, Subjects, SenderIPs, Authentication, DeliveryActions,
          ThreatVerdicts
| order by Recipients desc, Messages desc
```

#### How it works:

The query compares header and envelope sender domains and searches standardized authentication detail for failure verdicts, then summarizes related messages and recipients.

#### Operationalization:

- **Entity mappings:** Map sender addresses and recipients to Account or Mailbox and sender IPs to IP.
- **Triage:** Inspect full headers, forwarding path, ARC results, display-name targets, lookalike domains, message content, URLs, attachments, and delivery/remediation state.
- **Tuning and false positives:** Mailing lists, CRM platforms, forwarding, and misconfigured vendors can fail or realign authentication. Tune verified services with documented sender paths.
- **Validation:** Send authorized messages from a test domain with controlled SPF or DMARC failure and confirm header/envelope and authentication fields.

#### Sources:

- [MITRE ATT&CK: T1684.002 Email Spoofing](https://attack.mitre.org/techniques/T1684/002/)
- [Microsoft Learn: EmailEvents table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/emailevents)

### [[T1070.006]] - Timestomp — Sysmon file creation-time change

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0005-t1070-006-sysmon-file-time-change
> tactic_id:: TA0005
> tactic:: Stealth
> technique_id:: T1070.006
> technique_name:: Timestomp
> query_name:: Sysmon file creation-time change
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: WindowsEvent
> asim_schemas:: None
> data_connectors:: Windows Event Logs via Azure Monitor Agent data collection rule; Sysmon Operational channel
> required_columns:: TimeGenerated, Provider, EventID, Computer, EventData, EventRecordId
> platforms:: Windows
> entity_mapping:: Host=Computer; Account=User; Process=Image; File=TargetFilename
> lookback:: 1d
> schedule:: 30m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, stealth, T1070.006, sysmon, timestomp, windows-event, hunting

- **Detection hypothesis:** A process explicitly changing a file's creation timestamp may be making a newly introduced artifact resemble older trusted content.
- **ATT&CK mapping rationale:** Sysmon Event ID 2 records an explicit file creation-time change, the core filesystem behavior of T1070.006.
- **Telemetry requirements:** Sysmon must be installed and configured to emit FileCreateTime events, and the `Microsoft-Windows-Sysmon/Operational` channel must be collected into `WindowsEvent`.
- **Surface note:** Event ID 2 reports a timestamp modification, not malicious intent, and legitimate software can generate it. This hunt does not cover other timestamp fields or filesystems that Sysmon does not observe.

#### KQL hunting starter:

```kql
let Lookback = 1d;
WindowsEvent
| where TimeGenerated >= ago(Lookback)
| where Provider =~ "Microsoft-Windows-Sysmon" and EventID == 2
| extend RuleName = tostring(EventData.RuleName),
    UtcTime = todatetime(EventData.UtcTime),
    ProcessGuid = tostring(EventData.ProcessGuid),
    ProcessId = tostring(EventData.ProcessId),
    Image = tostring(EventData.Image),
    TargetFilename = tostring(EventData.TargetFilename),
    NewCreationUtcTime = todatetime(EventData.CreationUtcTime),
    PreviousCreationUtcTime = todatetime(EventData.PreviousCreationUtcTime),
    User = tostring(EventData.User)
| extend ShiftHours = abs(datetime_diff("hour", NewCreationUtcTime, PreviousCreationUtcTime))
| where isnotempty(TargetFilename)
| project TimeGenerated, Computer, User, Image, ProcessId, ProcessGuid,
    TargetFilename, PreviousCreationUtcTime, NewCreationUtcTime, ShiftHours,
    RuleName, EventRecordId
| order by ShiftHours desc, TimeGenerated desc
```

#### How it works:

- Selects the dedicated Sysmon event rather than inferring timestomping from a tool name.
- Parses the responsible process, target file, and old/new creation times from structured event data.
- Calculates the shift magnitude for prioritization while retaining small changes for tenant-specific analysis.

#### Operationalization:

- **Entity mappings:** Map computer, user, process image, and target file.
- **Triage:** Verify the file's current timestamps and hash, reconstruct process ancestry, inspect file creation/download evidence, compare compile/signature dates, and identify follow-on execution.
- **Tuning and false positives:** Baseline installers, backup/restore tools, archive extractors, synchronization clients, and software updaters by signer, image, target path, and expected shift pattern.
- **Validation:** Change a harmless file's creation time on a Sysmon-instrumented test host and confirm Event ID 2 field names and data-collection-rule coverage.

#### Sources:

- [MITRE ATT&CK T1070.006 - Timestomp](https://attack.mitre.org/techniques/T1070/006/)
- [Microsoft Sysmon event reference](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Azure Monitor WindowsEvent table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/windowsevent)

### [[T1036.001]] - Invalid Code Signature — Executed signed file fails trust validation

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0005-t1036-001-executed-untrusted-signature
> tactic_id:: TA0005
> tactic:: Stealth
> technique_id:: T1036.001
> technique_name:: Invalid Code Signature
> query_name:: Executed signed file fails trust validation
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender tables `DeviceProcessEvents`, `DeviceFileCertificateInfo`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, SHA1, InitiatingProcessFileName, IsSigned, IsTrusted, SignatureType, Signer, Issuer, CertificateSerialNumber, CertificateExpirationTime
> platforms:: Windows
> entity_mapping:: Device=DeviceId/DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 14d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, stealth, T1036.001, defender-xdr, code-signing, masquerading, hunting

- **Detection hypothesis:** Execution of a file that contains a signature but fails Windows trust validation can indicate a forged, damaged, revoked, or otherwise deceptive signature intended to make the file appear legitimate.
- **ATT&CK mapping rationale:** T1036.001 specifically covers invalid code signatures; the hunt joins observed execution to Defender's certificate verification result instead of relying on filename or publisher text.
- **Telemetry requirements:** Defender for Endpoint must populate both process hashes and `DeviceFileCertificateInfo`; certificate verification coverage is opportunistic and not guaranteed for every file.
- **Surface note:** `IsTrusted == false` includes unknown roots, invalid signatures, revoked certificates, and other questionable attributes. It does not by itself establish adversary intent, and unsigned files are deliberately excluded.

#### KQL hunting starter:

```kql
let Lookback = 14d;
let UntrustedSignatures = DeviceFileCertificateInfo
| where Timestamp >= ago(Lookback)
| where IsSigned == true and IsTrusted == false
| summarize arg_max(Timestamp, SignatureType, Signer, Issuer,
                    CertificateSerialNumber, CertificateExpirationTime)
    by DeviceId, SHA1
| project DeviceId, SHA1, CertificateTimestamp = Timestamp, IsSigned = true,
    IsTrusted = false, SignatureType, Signer, Issuer,
    CertificateSerialNumber, CertificateExpirationTime;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where isnotempty(SHA1)
| join kind=inner UntrustedSignatures on DeviceId, SHA1
| project Timestamp, DeviceId, DeviceName, AccountName, FileName, FolderPath,
    ProcessCommandLine, SHA1, IsSigned, IsTrusted, SignatureType, Signer, Issuer,
    CertificateSerialNumber, CertificateExpirationTime, CertificateTimestamp,
    InitiatingProcessFileName
| order by Timestamp desc
```

#### How it works:

- Reduces certificate observations to the latest signed-but-untrusted state per device and SHA-1.
- Joins that structural trust verdict to files that actually executed during the same bounded window.
- Preserves signer, issuer, serial number, expiry, process path, account, and parent for validation.

#### Operationalization:

- **Entity mappings:** Map device, account, process, and SHA-1.
- **Triage:** Revalidate the signature with trusted tooling, inspect certificate chain and revocation state, compare signer claims with file version metadata, check prevalence, and reconstruct delivery and execution ancestry.
- **Tuning and false positives:** Internal PKI, newly deployed roots, offline revocation checks, expired legacy software, and incomplete trust stores can produce benign results. Tune verified signer/hash combinations with an expiration date.
- **Validation:** Execute controlled files signed by a trusted certificate, an untrusted test root, and a deliberately invalid signature to confirm table population and join keys in the tenant.

#### Sources:

- [MITRE ATT&CK T1036.001 - Invalid Code Signature](https://attack.mitre.org/techniques/T1036/001/)
- [Microsoft Defender XDR DeviceFileCertificateInfo schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefilecertificateinfo-table)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### [[T1564.008]] - Email Hiding Rules — Inbox rule configured to conceal messages

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0005-t1564-008-inbox-rule-conceals-messages
> tactic_id:: TA0005
> tactic:: Stealth
> technique_id:: T1564.008
> technique_name:: Email Hiding Rules
> query_name:: Inbox rule configured to conceal messages
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: OfficeActivity
> asim_schemas:: None
> data_connectors:: Microsoft 365
> required_columns:: TimeGenerated, OfficeWorkload, Operation, UserId, ClientIP, MailboxOwnerUPN, Parameters, ResultStatus, UserAgent, OfficeId
> platforms:: Microsoft 365
> entity_mapping:: Account=UserId/MailboxOwnerUPN; IP=ClientIP
> lookback:: 7d
> schedule:: 1h
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, stealth, T1564.008, exchange-online, inbox-rule, email-hiding, hunting

- **Detection hypothesis:** A successful inbox-rule change that deletes, marks as read, or moves matching messages can conceal security notices or other evidence from the mailbox owner.
- **ATT&CK mapping rationale:** T1564.008 describes email rules used to hide messages; the hunt requires an Exchange rule-management operation and an explicit concealment action parameter.
- **Telemetry requirements:** Exchange Online auditing must be collected in `OfficeActivity`, and `Parameters` must contain the cmdlet parameter array with `Name` and `Value` members.
- **Surface note:** Parameter serialization and operation names vary by client and audit record type. This structured parser can miss non-JSON records; retain a separately tested raw-string fallback only if the tenant demonstrates that format.

#### KQL hunting starter:

```kql
let Lookback = 7d;
OfficeActivity
| where TimeGenerated >= ago(Lookback)
| where OfficeWorkload =~ "Exchange"
| where Operation in~ ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules")
| where ResultStatus in~ ("True", "Succeeded", "Success") or isempty(ResultStatus)
| extend ParsedParameters = parse_json(Parameters)
| mv-expand Parameter = ParsedParameters
| extend ParameterName = tostring(Parameter.Name),
    ParameterValue = tostring(Parameter.Value)
| where ParameterName in~ ("DeleteMessage", "MarkAsRead", "MoveToFolder")
| where ParameterValue !in~ ("", "False", "None")
| summarize HidingActions = make_set(strcat(ParameterName, "=", ParameterValue), 20),
    RawParameters = take_any(Parameters)
    by TimeGenerated, UserId, ClientIP, MailboxOwnerUPN, Operation,
       ResultStatus, UserAgent, OfficeId
| project TimeGenerated, UserId, ClientIP, MailboxOwnerUPN, Operation,
    HidingActions, ResultStatus, UserAgent, OfficeId, RawParameters
| order by TimeGenerated desc
```

#### How it works:

- Restricts activity to Exchange inbox-rule creation or modification.
- Expands the structured parameter array and requires an enabled delete, mark-read, or move action.
- Reassembles all matched concealment actions while retaining the original parameter payload for conditions, folders, and rule names.

#### Operationalization:

- **Entity mappings:** Map actor and mailbox-owner accounts plus client IP.
- **Triage:** Extract rule conditions, destination folder, name, enabled state, and actor; compare recent sign-ins, OAuth grants, mailbox audit activity, and the messages affected by the rule.
- **Tuning and false positives:** Users legitimately organize mail. Prioritize security-notification senders or subjects, hidden/deleted destinations, actor/owner mismatch, unusual client IP, and rules created shortly after suspicious authentication.
- **Validation:** Create, modify, and remove benign move, mark-read, and delete rules in a test mailbox and verify operation names, success values, and exact `Parameters` serialization before scheduling.

#### Sources:

- [MITRE ATT&CK T1564.008 - Email Hiding Rules](https://attack.mitre.org/techniques/T1564/008/)
- [Azure Monitor OfficeActivity table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity)
- [Exchange Online New-InboxRule reference](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/new-inboxrule)

### [[T1218.010]] - Regsvr32 — Remote scriptlet executed through Regsvr32

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0005-t1218-010-regsvr32-remote-scriptlet
> tactic_id:: TA0005
> tactic:: Stealth
> technique_id:: T1218.010
> technique_name:: Regsvr32
> query_name:: Remote scriptlet executed through Regsvr32
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceProcessEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Windows
> entity_mapping:: Device=DeviceId/DeviceName; Account=AccountName/AccountSid; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, stealth, T1218.010, defender-xdr, regsvr32, scriptlet, hunting

- **Detection hypothesis:** `regsvr32.exe` loading `scrobj.dll` with an HTTP(S) `/i:` scriptlet location can proxy execution through a trusted Windows binary while avoiding normal application launch controls.
- **ATT&CK mapping rationale:** The executable, scriptlet library, and remote-install argument combination is the high-specificity Regsvr32 proxy-execution pattern covered by T1218.010.
- **Telemetry requirements:** Defender for Endpoint process creation with complete Regsvr32 command lines and parent context.
- **Surface note:** The query identifies an attempted remote scriptlet invocation; it does not prove retrieval or successful script execution. Local scriptlets and other Regsvr32 abuse forms require separately validated logic.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName =~ "regsvr32.exe"
| extend NormalizedCommand = tolower(ProcessCommandLine)
| where NormalizedCommand contains "scrobj.dll"
| where NormalizedCommand contains "/i:http://"
    or NormalizedCommand contains "/i:https://"
| extend ScriptletUrl = extract(@"(?i)/i:(https?://[^\s]+)", 1, ProcessCommandLine)
| project Timestamp, DeviceId, DeviceName, AccountName, AccountSid,
    FileName, FolderPath, ProcessCommandLine, ScriptletUrl, SHA1,
    InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Requires the native Regsvr32 filename, `scrobj.dll`, and an HTTP(S) `/i:` argument in the same process event.
- Extracts the scriptlet URL for domain, certificate, proxy, and network correlation.
- Retains actor, binary hash, and full initiating-process lineage for provenance review.

#### Operationalization:

- **Entity mappings:** Map device, account, process, process hash, and the extracted URL as a triage artifact.
- **Triage:** Correlate the URL with `DeviceNetworkEvents`, inspect child processes and loaded content, validate the Regsvr32 image path and signer, and reconstruct the parent document, browser, or script chain.
- **Tuning and false positives:** Remote scriptlet registration is uncommon. Tune only documented deployment workflows by exact signer, parent, URL/domain, and command template.
- **Validation:** Serve a harmless signed test scriptlet in an isolated lab, confirm command-line and network telemetry, and compare successful, blocked, and unreachable retrieval behavior.

#### Sources:

- [MITRE ATT&CK T1218.010 - Regsvr32](https://attack.mitre.org/techniques/T1218/010/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### [[T1036.002]] - Right-to-Left Override — File created with a right-to-left override character

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0005-t1036-002-right-to-left-override-file
> tactic_id:: TA0005
> tactic:: Stealth
> technique_id:: T1036.002
> technique_name:: Right-to-Left Override
> query_name:: File created with a right-to-left override character
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table DeviceFileEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, FileName, FolderPath, FileSize, SHA1, FileOriginUrl, FileOriginReferrerUrl, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessSHA1
> platforms:: Windows, macOS, Linux
> entity_mapping:: Host=DeviceName; Account=InitiatingProcessAccountName; Process=InitiatingProcessFileName; File=SafeFileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, stealth, T1036.002, defender-xdr, unicode, masquerading, hunting

- **Detection hypothesis:** A newly created or renamed file containing U+202E can reverse the displayed suffix and disguise executable or script content as a benign document.
- **ATT&CK mapping rationale:** Presence of the right-to-left override character in the filesystem name is the masquerading mechanism defined by T1036.002.
- **Telemetry requirements:** Defender for Endpoint file creation or rename events that preserve the Unicode filename exactly.
- **Surface note:** Some pipelines normalize or sanitize bidirectional characters. Legitimate bidirectional-language content exists, so validate the true suffix and subsequent execution.

#### KQL hunting starter:

```kql
let Lookback = 7d;
let RloCharacter = url_decode("%E2%80%AE");
DeviceFileEvents
| where Timestamp >= ago(Lookback)
| where ActionType in~ ("FileCreated", "FileRenamed")
| where FileName contains RloCharacter or FolderPath contains RloCharacter
| extend SafeFileName = replace_string(FileName, RloCharacter, "[U+202E]"),
    SafeFolderPath = replace_string(FolderPath, RloCharacter, "[U+202E]"),
    ActualSuffix = tolower(extract(@"(?i)\.([a-z0-9]{1,10})$", 1, FileName))
| extend ExecutableSuffix = ActualSuffix in
    ("exe", "scr", "com", "bat", "cmd", "ps1", "js", "jse", "vbs", "vbe", "hta", "lnk", "dll")
| project Timestamp, DeviceId, DeviceName, ActionType, SafeFolderPath,
    SafeFileName, ActualSuffix, ExecutableSuffix, FileSize, SHA1,
    FileOriginUrl, FileOriginReferrerUrl, InitiatingProcessAccountName,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessSHA1
| order by ExecutableSuffix desc, Timestamp desc
```

#### How it works:

- Constructs U+202E without placing an invisible control character in the query source.
- Requires an actual file create or rename event and renders the path safely for analysts.
- Separately identifies the real terminal suffix and flags common executable or script types.

#### Operationalization:

- **Entity mappings:** Map device, initiating account/process, file, and file hash.
- **Triage:** Inspect the filename as code points, recover its true type and signer, identify download provenance, and correlate process execution or user interaction.
- **Tuning and false positives:** Baseline legitimate bidirectional-language filenames. Suppress only verified hashes, publishers, paths, and deployment workflows rather than the character globally.
- **Validation:** Create and rename a harmless laboratory file containing U+202E and confirm character preservation, safe rendering, suffix extraction, and file-event coverage.

#### Sources:

- [MITRE ATT&CK T1036.002 - Right-to-Left Override](https://attack.mitre.org/techniques/T1036/002/)
- [Microsoft Defender XDR DeviceFileEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table)
- [Microsoft Learn - Bidirectional text character formatting](https://learn.microsoft.com/en-us/globalization/fonts-layout/text-directionality)

### [[T1070.003]] - Clear Command History — Shell history artifact deleted or truncated

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0005-t1070-003-shell-history-deleted-truncated
> tactic_id:: TA0005
> tactic:: Stealth
> technique_id:: T1070.003
> technique_name:: Clear Command History
> query_name:: Shell history artifact deleted or truncated
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table DeviceFileEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, FileName, FolderPath, FileSize, SHA1, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessSHA1, InitiatingProcessParentFileName
> platforms:: Windows, macOS, Linux
> entity_mapping:: Host=DeviceName; Account=InitiatingProcessAccountName; Process=InitiatingProcessFileName; File=FileName; FileHash=InitiatingProcessSHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, stealth, T1070.003, defender-xdr, shell-history, file-deletion, hunting

- **Detection hypothesis:** Deleting a known shell history file, or modifying it to a zero-byte file, can remove evidence of interactive commands.
- **ATT&CK mapping rationale:** The file operation is direct filesystem evidence of the command-history clearing behavior in T1070.003.
- **Telemetry requirements:** Defender for Endpoint file events for user-profile history artifacts with post-operation size and initiating-process context.
- **Surface note:** The hunt does not cover in-memory history clearing, custom history paths, disabled logging, or truncation events where file size is unavailable.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceFileEvents
| where Timestamp >= ago(Lookback)
| where ActionType =~ "FileDeleted"
    or (ActionType =~ "FileModified" and FileSize == 0)
| where FileName in~ (
    "ConsoleHost_history.txt", ".bash_history", ".zsh_history",
    ".sh_history", ".python_history", ".mysql_history",
    ".psql_history", ".sqlite_history")
| extend HistoryAction = iff(ActionType =~ "FileDeleted", "Deleted", "Truncated to zero bytes")
| project Timestamp, DeviceId, DeviceName, HistoryAction, ActionType,
    FolderPath, FileName, FileSize, SHA1,
    InitiatingProcessAccountName, InitiatingProcessFileName,
    InitiatingProcessCommandLine, InitiatingProcessSHA1,
    InitiatingProcessParentFileName
| order by Timestamp desc
```

#### How it works:

- Selects file deletion or observed zero-byte modification, rather than merely searching commands for history-related words.
- Restricts matches to canonical PowerShell, POSIX shell, interpreter, and database-client history filenames.
- Retains the responsible process, command, parent, account, and hash for provenance.

#### Operationalization:

- **Entity mappings:** Map device, initiating account/process/hash, and affected file.
- **Triage:** Determine whether the file was recreated, recover off-host or backup copies, inspect process ancestry and login source, and review adjacent shell or privilege activity.
- **Tuning and false positives:** Baseline privacy scripts, profile resets, account deletion, shell migration, and endpoint-management cleanup by exact process, signer, account, and schedule.
- **Validation:** Delete and truncate disposable history files on monitored lab systems and confirm action types, post-operation size semantics, and supported operating-system coverage.

#### Sources:

- [MITRE ATT&CK T1070.003 - Clear Command History](https://attack.mitre.org/techniques/T1070/003/)
- [Microsoft Defender XDR DeviceFileEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table)

### [[T1070.008]] - Clear Mailbox Data — Burst of audited mailbox-item deletion

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0005-t1070-008-mailbox-deletion-burst
> tactic_id:: TA0005
> tactic:: Stealth
> technique_id:: T1070.008
> technique_name:: Clear Mailbox Data
> query_name:: Burst of audited mailbox-item deletion
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: OfficeActivity
> asim_schemas:: None
> data_connectors:: Microsoft 365
> required_columns:: TimeGenerated, OfficeWorkload, Operation, ResultStatus, UserId, ClientIP, MailboxOwnerUPN, MailboxGuid, ClientInfoString, Logon_Type, ItemName, OfficeId
> platforms:: Microsoft 365
> entity_mapping:: Account=MailboxOwnerUPN; IP=ClientIP
> lookback:: 30m
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, stealth, T1070.008, exchange-online, mailbox, deletion, hunting

- **Detection hypothesis:** A concentrated sequence of soft, hard, or Deleted Items moves by one actor against a mailbox may represent evidence removal after mailbox access.
- **ATT&CK mapping rationale:** Exchange audit operations record the mailbox-item removal behavior described by T1070.008; volume and permanent-delete weighting reduce routine single-item noise.
- **Telemetry requirements:** Exchange Online mailbox auditing routed to OfficeActivity with operation, actor, owner, client, result, and audit-record identifiers.
- **Surface note:** Audit records do not always represent one item per row, move operations may require explicit audit configuration, and retention, migration, delegates, applications, or system actors can delete mail legitimately.

#### KQL hunting starter:

```kql
let Lookback = 30m;
OfficeActivity
| where TimeGenerated >= ago(Lookback)
| where OfficeWorkload =~ "Exchange"
| where Operation in~ ("HardDelete", "SoftDelete", "MoveToDeletedItems")
| where ResultStatus in~ ("Succeeded", "Success", "True") or isempty(ResultStatus)
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    DeleteEvents=count(),
    HardDeleteEvents=countif(Operation =~ "HardDelete"),
    Operations=make_set(Operation, 3),
    SampleItems=make_set(ItemName, 10),
    AuditRecordIds=make_set(OfficeId, 20)
    by TimeBucket=bin(TimeGenerated, 15m), UserId, MailboxOwnerUPN,
        MailboxGuid, ClientIP, ClientInfoString, Logon_Type
| where DeleteEvents >= 20 or HardDeleteEvents >= 5
| project TimeGenerated=LastSeen, FirstSeen, TimeBucket, UserId,
    MailboxOwnerUPN, MailboxGuid, ClientIP, ClientInfoString, Logon_Type,
    DeleteEvents, HardDeleteEvents,
    Operations, SampleItems, AuditRecordIds
| order by TimeGenerated desc
```

#### How it works:

- Selects Microsoft's documented mailbox deletion operations and successful or unspecified results.
- Aggregates by actor, mailbox, IP, client, logon type, and 15-minute window.
- Requires a deletion burst or a smaller permanent-deletion burst while preserving sample items and record IDs.

#### Operationalization:

- **Entity mappings:** Map actor and mailbox owner as accounts and client IP as IP.
- **Triage:** Resolve delegate or application context, inspect sign-ins and inbox rules, determine deleted-item scope and recoverability, and preserve audit evidence before retention expires.
- **Tuning and false positives:** Baseline retention assistants, migration tools, journaling, eDiscovery, sanctioned applications, shared-mailbox delegates, and normal cleanup volume per mailbox.
- **Validation:** Delete and permanently delete controlled messages from owner and delegate sessions; verify operation names, result values, record cardinality, and threshold behavior.

#### Sources:

- [MITRE ATT&CK T1070.008 - Clear Mailbox Data](https://attack.mitre.org/techniques/T1070/008/)
- [Azure Monitor OfficeActivity table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity)
- [Microsoft Purview - Search the audit log for deleted mailbox items](https://learn.microsoft.com/en-us/purview/audit-log-search-deleted-mailbox-items)

### [[T1218.011]] - Rundll32 — Rundll32 invokes inline script or a remote DLL

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0005-t1218-011-rundll32-script-remote-dll
> tactic_id:: TA0005
> tactic:: Stealth
> technique_id:: T1218.011
> technique_name:: Rundll32
> query_name:: Rundll32 invokes inline script or a remote DLL
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel, ProcessTokenElevation, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, stealth, T1218.011, defender-xdr, rundll32, proxy-execution, hunting

- **Detection hypothesis:** Rundll32 executing the mshtml JavaScript handler or loading a DLL from HTTP(S) or a UNC path can proxy attacker-controlled code through a trusted Windows binary.
- **ATT&CK mapping rationale:** The executable and explicit script/remote-library invocation are behavior-specific Rundll32 proxy execution under T1218.011.
- **Telemetry requirements:** Defender for Endpoint process creation with complete Rundll32 command lines, image path, token, hash, actor, and parent context.
- **Surface note:** The command shows an invocation attempt, not successful retrieval or DLL execution. Local malicious DLL exports and renamed copies need complementary image-load, signer, and behavior analytics.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName =~ "rundll32.exe"
| extend NormalizedCommand = tolower(ProcessCommandLine)
| extend InlineScript = NormalizedCommand contains "javascript:"
        and NormalizedCommand contains "mshtml"
        and NormalizedCommand contains "runhtmlapplication",
    UncDll = ProcessCommandLine contains @"\\" and NormalizedCommand contains ".dll,",
    HttpDll = ProcessCommandLine matches regex @"(?i)https?://[^,\s]+\.dll\s*,"
| where InlineScript or UncDll or HttpDll
| extend InvocationType = case(
        InlineScript, "mshtml JavaScript",
        HttpDll, "HTTP(S) DLL",
        "UNC DLL"),
    RemoteDll = coalesce(
        extract(@"(?i)(https?://[^,\s]+\.dll)", 1, ProcessCommandLine),
        extract(@"(?i)(\\\\[^,\s]+\.dll)", 1, ProcessCommandLine))
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    AccountSid, FileName, FolderPath, ProcessCommandLine, InvocationType,
    RemoteDll, ProcessId, ProcessIntegrityLevel, ProcessTokenElevation,
    SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Requires the native Rundll32 filename and one of three explicit proxy-execution forms.
- Separates inline mshtml JavaScript, HTTP(S) DLL, and UNC DLL invocations.
- Extracts the remote DLL when present and preserves actor, token, parent, path, and hash evidence.

#### Operationalization:

- **Entity mappings:** Map device, account, Rundll32 process/hash, and retain the extracted remote path as an investigation artifact.
- **Triage:** Correlate network and image-load events, validate the Rundll32 path and signer, recover the DLL or script, inspect child behavior, and reconstruct the initiating document, browser, or shell chain.
- **Tuning and false positives:** Remote control-panel and administrative workflows can use Rundll32. Tune only verified signer, parent, destination, export, and command templates.
- **Validation:** Invoke harmless test exports from local, UNC, and laboratory HTTP paths and exercise a benign mshtml pattern in isolation; compare successful, blocked, and unreachable telemetry.

#### Sources:

- [MITRE ATT&CK T1218.011 - Rundll32](https://attack.mitre.org/techniques/T1218/011/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft Learn - Rundll32 command](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/rundll32)

### [[T1218.001]] - Compiled HTML File — HH.exe opens a remote compiled HTML file

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0005-t1218-001-hh-remote-chm
> tactic_id:: TA0005
> tactic:: Stealth
> technique_id:: T1218.001
> technique_name:: Compiled HTML File
> query_name:: HH.exe opens a remote compiled HTML file
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, ProcessId, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, stealth, T1218.001, defender-xdr, hh, chm, proxy-execution, hunting

- **Detection hypothesis:** Microsoft HTML Help opening a CHM directly from HTTP(S) or a UNC share can proxy script or executable content through the trusted HH.exe binary.
- **ATT&CK mapping rationale:** Requiring HH.exe, an explicit `.chm` artifact, and a remote path identifies the Compiled HTML File mechanism in T1218.001 rather than generic help-file use.
- **Telemetry requirements:** Defender for Endpoint process creation with complete command lines, actor, image path, hash, and initiating-process context.
- **Surface note:** The command records an open attempt, not successful retrieval or payload execution. Local CHM abuse, renamed HH.exe, and CHM files copied locally before execution require complementary file, network, and child-process analytics.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName =~ "hh.exe"
| extend NormalizedCommand = tolower(ProcessCommandLine)
| where NormalizedCommand contains ".chm"
| extend RemoteChm = NormalizedCommand contains "http://"
        or NormalizedCommand contains "https://"
        or ProcessCommandLine contains @"\\"
| where RemoteChm
| extend ChmTarget = extract(@"(?i)((?:https?://|\\\\)[^\s]+\.chm)", 1, ProcessCommandLine)
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    AccountSid, FileName, FolderPath, ProcessCommandLine, ChmTarget,
    ProcessId, SHA1, InitiatingProcessFileName,
    InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Requires the native HTML Help executable and an explicit CHM suffix.
- Retains only HTTP(S) or UNC targets and extracts the remote CHM when command formatting permits.
- Preserves actor, image, hash, process ID, and parent evidence for validation and scoping.

#### Operationalization:

- **Entity mappings:** Map device, actor, HH.exe process, and process hash; retain `ChmTarget` as an investigation artifact.
- **Triage:** Retrieve the CHM safely, inspect embedded objects and scripts, correlate network and child-process events, validate image path and signer, and reconstruct the browser, message, archive, or shell that launched it.
- **Tuning and false positives:** Legacy administration and help systems can open remote CHM files. Tune only verified publisher, server, path, parent, account, and command templates.
- **Validation:** Open a harmless laboratory CHM from controlled HTTPS and SMB locations and compare open-attempt, retrieval, child-process, and blocked-request telemetry.

#### Sources:

- [MITRE ATT&CK T1218.001 - Compiled HTML File](https://attack.mitre.org/techniques/T1218/001/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft Learn - HTML Help executable program](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/htmlhelp/about-the-html-help-executable-program)

### [[T1218.003]] - CMSTP — CMSTP installs an INF in unattended mode

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0005-t1218-003-cmstp-unattended-inf
> tactic_id:: TA0005
> tactic:: Stealth
> technique_id:: T1218.003
> technique_name:: CMSTP
> query_name:: CMSTP installs an INF in unattended mode
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel, ProcessTokenElevation, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, stealth, T1218.003, defender-xdr, cmstp, inf, proxy-execution, hunting

- **Detection hypothesis:** CMSTP invoked with an explicit INF and silent or no-interface switch can execute INF-defined commands through a signed Windows binary with little user interaction.
- **ATT&CK mapping rationale:** The native CMSTP image, INF artifact, and unattended switch directly identify the CMSTP proxy-execution mechanism in T1218.003.
- **Telemetry requirements:** Defender process events with unsanitized command lines, token/elevation fields, image hash, actor, and parent process.
- **Surface note:** Invocation does not establish that INF sections ran successfully. Interactive profile installation, renamed binaries, COM invocation, and INF contents are outside this starter's visibility.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName =~ "cmstp.exe"
| extend NormalizedCommand = tolower(ProcessCommandLine)
| where NormalizedCommand contains ".inf"
| extend SilentSwitch = NormalizedCommand matches regex @"(^|\s)/(s|ni)(\s|$)"
| where SilentSwitch
| extend InfTarget = extract(@"(?i)([^\s]+\.inf)", 1, ProcessCommandLine)
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    AccountSid, FileName, FolderPath, ProcessCommandLine, InfTarget,
    ProcessId, ProcessIntegrityLevel, ProcessTokenElevation, SHA1,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Selects only CMSTP and requires a named INF artifact.
- Requires `/s` or `/ni` as a standalone argument rather than a loose substring.
- Extracts the INF target and retains privilege, hash, actor, and parent context.

#### Operationalization:

- **Entity mappings:** Map the device, actor, CMSTP process, and process hash.
- **Triage:** Recover the INF, inspect `RunPreSetupCommandsSection` and referenced binaries, confirm exit state, inspect child and network activity, and trace the parent workflow and file origin.
- **Tuning and false positives:** Enterprise connection-profile deployments can use CMSTP silently. Tune approved INF hashes, signed deployment parents, managed paths, device groups, and maintenance windows.
- **Validation:** Install and remove a benign laboratory profile with silent and interactive forms; verify switch parsing, INF capture, elevation, child activity, and failure cases.

#### Sources:

- [MITRE ATT&CK T1218.003 - CMSTP](https://attack.mitre.org/techniques/T1218/003/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft Learn - CMSTP command](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmstp)

### [[T1218.004]] - InstallUtil — InstallUtil invokes an assembly with logging suppression

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0005-t1218-004-installutil-suppressed-logging
> tactic_id:: TA0005
> tactic:: Stealth
> technique_id:: T1218.004
> technique_name:: InstallUtil
> query_name:: InstallUtil invokes an assembly with logging suppression
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, stealth, T1218.004, defender-xdr, installutil, dotnet, proxy-execution, hunting

- **Detection hypothesis:** InstallUtil executing an EXE or DLL while suppressing its normal log and console output is a characteristic signed-binary proxy-execution pattern.
- **ATT&CK mapping rationale:** Requiring InstallUtil, a managed assembly artifact, and explicit logging suppression isolates the InstallUtil mechanism in T1218.004.
- **Telemetry requirements:** Defender process telemetry with the full InstallUtil argument string, actor, image path/hash, integrity level, and parent process.
- **Surface note:** The command indicates an invocation attempt; it does not prove the assembly contained an installer class or executed successfully. Legitimate installer automation can use the same switches.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName in~ ("installutil.exe", "installutil")
| extend NormalizedCommand = tolower(ProcessCommandLine)
| where NormalizedCommand contains ".exe" or NormalizedCommand contains ".dll"
| where NormalizedCommand contains "/logfile="
    and NormalizedCommand contains "/logtoconsole=false"
| extend UninstallMode = NormalizedCommand matches regex @"(^|\s)/(u|uninstall)(\s|$)"
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    AccountSid, FileName, FolderPath, ProcessCommandLine, UninstallMode,
    ProcessId, ProcessIntegrityLevel, SHA1, InitiatingProcessFileName,
    InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Selects InstallUtil and requires an executable or library artifact.
- Requires both empty/redirected logfile syntax and disabled console logging.
- Labels uninstall mode and preserves actor, integrity, hash, and ancestry evidence.

#### Operationalization:

- **Entity mappings:** Map the device, actor, InstallUtil process, and hash.
- **Triage:** Recover and inspect the target assembly, verify managed metadata and installer classes, correlate module loads and children, inspect destination activity, and validate the parent deployment chain.
- **Tuning and false positives:** Software installers, development builds, and packaging systems may suppress InstallUtil output. Tune verified assembly hash, signer, path, parent, service account, and deployment window.
- **Validation:** Run a harmless signed test installer assembly with and without suppression switches in an isolated device and compare successful, failed, and uninstall telemetry.

#### Sources:

- [MITRE ATT&CK T1218.004 - InstallUtil](https://attack.mitre.org/techniques/T1218/004/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft Learn - Installer Tool](https://learn.microsoft.com/en-us/dotnet/framework/tools/installutil-exe-installer-tool)

### [[T1218.007]] - Msiexec — Msiexec installs a package from a remote location

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0005-t1218-007-msiexec-remote-package
> tactic_id:: TA0005
> tactic:: Stealth
> technique_id:: T1218.007
> technique_name:: Msiexec
> query_name:: Msiexec installs a package from a remote location
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel, ProcessTokenElevation, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, stealth, T1218.007, defender-xdr, msiexec, msi, remote-package, hunting

- **Detection hypothesis:** Msiexec installing an MSI directly from HTTP(S) or a UNC share can retrieve and execute attacker-controlled installer actions through a trusted Windows service path.
- **ATT&CK mapping rationale:** The Msiexec image, install switch, MSI artifact, and remote source are direct evidence of the Msiexec proxy-execution mechanism in T1218.007.
- **Telemetry requirements:** Defender process creation with complete case-preserved command lines, token/elevation context, actor, hash, and initiating process.
- **Surface note:** Invocation does not prove download, installation, or custom-action execution. Managed software distribution frequently installs packages from internal shares and must be baselined.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName =~ "msiexec.exe"
| extend NormalizedCommand = tolower(ProcessCommandLine)
| where NormalizedCommand contains ".msi"
| where NormalizedCommand matches regex @"(^|\s)/(i|package)(\s|$)"
| extend RemotePackage = NormalizedCommand contains "http://"
        or NormalizedCommand contains "https://"
        or ProcessCommandLine contains @"\\"
| where RemotePackage
| extend PackageTarget = extract(@"(?i)((?:https?://|\\\\)[^\s]+\.msi)", 1, ProcessCommandLine)
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    AccountSid, FileName, FolderPath, ProcessCommandLine, PackageTarget,
    ProcessId, ProcessIntegrityLevel, ProcessTokenElevation, SHA1,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Restricts events to Msiexec with an explicit installation verb and MSI suffix.
- Requires an HTTP(S) or UNC source and extracts the package location where possible.
- Preserves identity, privilege, token, image, hash, and parent context.

#### Operationalization:

- **Entity mappings:** Map device, actor, Msiexec process, and process hash; retain the package URL or share path as evidence.
- **Triage:** Retrieve the MSI, inspect tables and custom actions, validate publisher and source ownership, correlate network/file/child events, and reconstruct the initiating browser, shell, document, or management agent.
- **Tuning and false positives:** Endpoint-management and line-of-business deployments commonly use internal UNC packages. Tune verified server, signer, MSI hash, parent agent, service account, and maintenance window; scrutinize public URLs separately.
- **Validation:** Install a harmless signed lab MSI from controlled HTTPS and SMB sources and compare success, rollback, blocked-download, and custom-action telemetry.

#### Sources:

- [MITRE ATT&CK T1218.007 - Msiexec](https://attack.mitre.org/techniques/T1218/007/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft Learn - Msiexec command-line options](https://learn.microsoft.com/en-us/windows/win32/msi/command-line-options)

### [[T1218.008]] - Odbcconf — Odbcconf registers an explicit DLL

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0005-t1218-008-odbcconf-regsvr-dll
> tactic_id:: TA0005
> tactic:: Stealth
> technique_id:: T1218.008
> technique_name:: Odbcconf
> query_name:: Odbcconf registers an explicit DLL
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, stealth, T1218.008, defender-xdr, odbcconf, regsvr, dll, hunting

- **Detection hypothesis:** Odbcconf using its REGSVR action to load a specified DLL can proxy attacker-controlled library execution through a signed Windows utility.
- **ATT&CK mapping rationale:** Requiring Odbcconf, the `/A` action form, `REGSVR`, and a DLL artifact directly identifies T1218.008.
- **Telemetry requirements:** Defender process telemetry with complete Odbcconf command lines, actor, image/hash, integrity, and parent process.
- **Surface note:** The process event shows a registration attempt, not a successful DLL load or exported-function outcome. Other Odbcconf actions and renamed copies are not covered.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName =~ "odbcconf.exe"
| extend NormalizedCommand = tolower(ProcessCommandLine)
| where NormalizedCommand matches regex @"(^|\s)/a(\s|$)"
| where NormalizedCommand contains "regsvr"
    and NormalizedCommand contains ".dll"
| extend DllTarget = extract(@"(?i)([^{}\s]+\.dll)", 1, ProcessCommandLine)
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    AccountSid, FileName, FolderPath, ProcessCommandLine, DllTarget,
    ProcessId, ProcessIntegrityLevel, SHA1, InitiatingProcessFileName,
    InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Selects only Odbcconf with the standalone `/A` action switch.
- Requires both the REGSVR action and a DLL target.
- Extracts the target library and retains actor, integrity, hash, and parent evidence.

#### Operationalization:

- **Entity mappings:** Map device, actor, Odbcconf process, and hash; retain `DllTarget` as a file lead.
- **Triage:** Recover and hash the DLL, validate path and signer, correlate image-load and child events, inspect registry effects, and reconstruct the source process and file-delivery chain.
- **Tuning and false positives:** Legacy ODBC driver deployment can register libraries. Tune verified vendor DLLs, deployment parent, package identity, destination path, operator, and maintenance window.
- **Validation:** Register and remove a harmless test driver library in an isolated Windows lab and compare process, image-load, registry, and failure telemetry.

#### Sources:

- [MITRE ATT&CK T1218.008 - Odbcconf](https://attack.mitre.org/techniques/T1218/008/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft Learn - Odbcconf command-line options](https://learn.microsoft.com/en-us/sql/odbc/odbcconf-exe)

### [[T1216.001]] - PubPrn — PubPrn requests a remote scriptlet

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0005-t1216-001-pubprn-remote-scriptlet
> tactic_id:: TA0005
> tactic:: Stealth
> technique_id:: T1216.001
> technique_name:: PubPrn
> query_name:: PubPrn requests a remote scriptlet
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, ProcessId, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, stealth, T1216.001, defender-xdr, pubprn, scriptlet, proxy-execution, hunting

- **Detection hypothesis:** Cscript or Wscript executing PubPrn.vbs with a remote `script:` target can retrieve and run scriptlet content through a signed Windows script.
- **ATT&CK mapping rationale:** The script host, exact PubPrn artifact, `script:` moniker, and remote URI directly identify the PubPrn mechanism in T1216.001.
- **Telemetry requirements:** Defender process events with complete script-host commands, actor, hash, and parent context.
- **Surface note:** The command is evidence of an attempted remote scriptlet invocation, not successful retrieval or execution. Local scriptlets, modified copies of PubPrn, and indirect COM activation require other analytics.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName in~ ("cscript.exe", "wscript.exe")
| extend NormalizedCommand = tolower(ProcessCommandLine)
| where NormalizedCommand contains "pubprn.vbs"
    and NormalizedCommand contains "script:"
| extend RemoteScriptlet = NormalizedCommand contains "script:http://"
        or NormalizedCommand contains "script:https://"
        or ProcessCommandLine contains @"script:\\"
| where RemoteScriptlet
| extend ScriptletTarget = extract(@"(?i)(script:(?:https?://|\\\\)[^\s]+)", 1, ProcessCommandLine)
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    AccountSid, FileName, FolderPath, ProcessCommandLine, ScriptletTarget,
    ProcessId, SHA1, InitiatingProcessFileName,
    InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Requires a Windows script host and the exact PubPrn script name.
- Requires the `script:` moniker with an HTTP(S) or UNC target.
- Extracts the remote target and preserves process, identity, hash, and ancestry fields.

#### Operationalization:

- **Entity mappings:** Map device, actor, script-host process, and hash; retain the scriptlet target as evidence.
- **Triage:** Retrieve the scriptlet safely, inspect COM/script content, correlate network and child processes, validate the PubPrn path and script integrity, and reconstruct the launcher and content origin.
- **Tuning and false positives:** Legitimate print administration should not normally require a remote scriptlet. Investigate before tuning; if necessary, constrain exceptions to an exact signed workflow, server, operator, and change window.
- **Validation:** Invoke a harmless controlled scriptlet with a laboratory PubPrn copy and compare allowed, blocked, unreachable, and local-scriptlet telemetry.

#### Sources:

- [MITRE ATT&CK T1216.001 - PubPrn](https://attack.mitre.org/techniques/T1216/001/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft Learn - Cscript command](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cscript)

### [[T1220]] - XSL Script Processing — Signed utility processes a remote XSL stylesheet

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0005-t1220-remote-xsl-processing
> tactic_id:: TA0005
> tactic:: Stealth
> technique_id:: T1220
> technique_name:: XSL Script Processing
> query_name:: Signed utility processes a remote XSL stylesheet
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, ProcessId, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, stealth, T1220, defender-xdr, wmic, msxsl, xsl, hunting

- **Detection hypothesis:** WMIC's `/format:` capability or Msxsl processing a stylesheet from HTTP(S) or a UNC share can execute embedded script through a trusted or expected binary.
- **ATT&CK mapping rationale:** Requiring a capable processor, remote path, and explicit XSL artifact directly identifies XSL Script Processing in T1220.
- **Telemetry requirements:** Defender process creation with complete WMIC or Msxsl commands, actor, image path/hash, and initiating-process context.
- **Surface note:** The event shows processing intent, not successful retrieval or script execution. Local XSL abuse, renamed processors, COM-based transformations, and newer systems without WMIC require complementary telemetry.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName in~ ("wmic.exe", "msxsl.exe")
| extend NormalizedCommand = tolower(ProcessCommandLine)
| where NormalizedCommand contains ".xsl"
| extend WmicFormat = FileName =~ "wmic.exe"
        and NormalizedCommand contains "/format:",
    MsxslTransform = FileName =~ "msxsl.exe",
    RemoteStylesheet = NormalizedCommand contains "http://"
        or NormalizedCommand contains "https://"
        or ProcessCommandLine contains @"\\"
| where RemoteStylesheet and (WmicFormat or MsxslTransform)
| extend StylesheetTarget = extract(@"(?i)((?:https?://|\\\\)[^\s]+\.xsl)", 1, ProcessCommandLine)
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    AccountSid, FileName, FolderPath, ProcessCommandLine, StylesheetTarget,
    WmicFormat, MsxslTransform, ProcessId, SHA1,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Selects WMIC or Msxsl and requires an explicit XSL artifact.
- Requires WMIC's `/format:` form or Msxsl plus a remote HTTP(S)/UNC stylesheet.
- Extracts the remote stylesheet and retains actor, process, hash, and parent evidence.

#### Operationalization:

- **Entity mappings:** Map device, actor, transformation process, and process hash; retain the stylesheet target as an artifact.
- **Triage:** Retrieve and inspect the XSL safely, identify embedded script and extension objects, correlate network and child events, validate binary provenance, and trace the initiating document or shell.
- **Tuning and false positives:** Legacy inventory, management, and XML transformation workflows can process remote stylesheets. Tune exact server, signed stylesheet, binary path/hash, parent, account, and schedule.
- **Validation:** Process harmless local and remote laboratory stylesheets with WMIC and Msxsl where available and compare retrieval, child-process, and failure telemetry.

#### Sources:

- [MITRE ATT&CK T1220 - XSL Script Processing](https://attack.mitre.org/techniques/T1220/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft Learn - WMIC command](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wmic)
