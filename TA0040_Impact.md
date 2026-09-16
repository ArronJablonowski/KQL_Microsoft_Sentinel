# TA0040 - Impact

[[00_Master_KQL_Index|← Master KQL Index]]

> Purpose: Behavior-based hunting starters for destructive, disruptive, or resource-abusing activity that affects availability, integrity, or access, mapped to ATT&CK Enterprise v19.2. Coverage is selective. Every example is syntax reviewed, requires its declared telemetry, and must be tenant validated before use as a custom detection or Sentinel scheduled rule.

---

### [[T1486]] - Data Encrypted for Impact — High-rate file modification across many folders

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0040-t1486-file-modification-burst
> tactic_id:: TA0040
> tactic:: Impact
> technique_id:: T1486
> technique_name:: Data Encrypted for Impact
> query_name:: High-rate file modification across many folders
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceFileEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, ActionType, DeviceId, DeviceName, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName, InitiatingProcessSHA1
> platforms:: Windows, Linux, macOS
> entity_mapping:: Host=DeviceName; Account=InitiatingProcessAccountName; Process=InitiatingProcessFileName; FileHash=InitiatingProcessSHA1
> lookback:: 24h
> schedule:: Manual hunt; 5m custom-detection candidate after validation
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Defender_XDR, MITRE/Impact, Ransomware

* Detection hypothesis: One process modifying or renaming a large number of files across many folders in minutes may be encrypting data for impact.
* ATT&CK mapping rationale: T1486 is defined by adversary encryption of files or data to interrupt availability; endpoint file churn is the primary behavior.
* Telemetry requirements: Defender for Endpoint file events with initiating-process context on protected storage.
* Surface note: This is a Defender XDR Advanced Hunting query using `Timestamp`; adapt only to schemas that preserve comparable process and file context.

#### KQL hunting starter:

```kql
DeviceFileEvents
| where Timestamp >= ago(24h)
| where ActionType in ("FileModified", "FileRenamed")
| summarize
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp),
    FileEventCount = count(),
    DistinctFileCount = dcount(strcat(FolderPath, "\\", FileName)),
    FolderCount = dcount(FolderPath),
    FileSamples = make_set(strcat(FolderPath, "\\", FileName), 30),
    CommandLines = make_set(InitiatingProcessCommandLine, 10)
    by DeviceId, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessSHA1, TimeBucket = bin(Timestamp, 5m)
| where FileEventCount >= 100 and FolderCount >= 5
| project Timestamp = LastSeen, FirstSeen, TimeBucket, DeviceId, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessSHA1, FileEventCount, DistinctFileCount, FolderCount, FileSamples, CommandLines
| order by Timestamp desc
```

#### How it works:

The hunt groups modification and rename events by initiating process and five-minute window, then requires both high event volume and traversal across several folders.

#### Operationalization:

* Entity mappings: Map device, account, initiating process, and initiating-process SHA1 to Host, Account, Process, and FileHash.
* Triage: Isolate the endpoint if activity is unauthorized, inspect process ancestry and signer, identify extensions and affected shares, preserve samples, and check peer hosts.
* Tuning and false positives: Baseline software builds, sync clients, backup restoration, bulk media conversion, indexing, and sanctioned encryption; tune by device role and process signer.
* Validation: Use a safe ransomware simulator or scripted benign file rewrites in an isolated lab and confirm event-rate behavior without touching production data.

#### Sources:

* [MITRE ATT&CK T1486 — Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/)
* [Microsoft Learn — DeviceFileEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table)

---

### [[T1490]] - Inhibit System Recovery — Recovery, backup, or shadow-copy deletion command

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0040-t1490-recovery-inhibition-command
> tactic_id:: TA0040
> tactic:: Impact
> technique_id:: T1490
> technique_name:: Inhibit System Recovery
> query_name:: Recovery, backup, or shadow-copy deletion command
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, FileName, ProcessCommandLine, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Manual hunt; 15m custom-detection candidate after validation
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: KQL, Defender_XDR, MITRE/Impact, Recovery

* Detection hypothesis: Commands that delete shadow copies, backup catalogs, restore points, or boot recovery settings can precede ransomware or destructive impact.
* ATT&CK mapping rationale: T1490 explicitly covers deletion or disabling of recovery mechanisms to prevent restoration.
* Telemetry requirements: Defender for Endpoint process creation telemetry with complete command lines.
* Surface note: This Defender XDR query uses `Timestamp`; administrative disaster-recovery changes must be validated against change records.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where
    (FileName =~ "vssadmin.exe" and ProcessCommandLine has_all ("delete", "shadows"))
    or (FileName =~ "wmic.exe" and ProcessCommandLine has_all ("shadowcopy", "delete"))
    or (FileName =~ "wbadmin.exe" and ProcessCommandLine has_any ("delete catalog", "delete systemstatebackup"))
    or (FileName =~ "bcdedit.exe" and ProcessCommandLine has_any ("recoveryenabled no", "bootstatuspolicy ignoreallfailures"))
    or (FileName =~ "reagentc.exe" and ProcessCommandLine has "/disable")
    or (FileName in~ ("powershell.exe", "pwsh.exe") and ProcessCommandLine has "Win32_ShadowCopy" and ProcessCommandLine has_any ("Delete", "Remove-WmiObject", "Invoke-CimMethod"))
| project Timestamp, DeviceId, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
| order by Timestamp desc
```

#### How it works:

The query uses executable-specific combinations so generic mentions of backup or recovery do not match without a destructive switch or verb.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `AccountName` to Account, `FileName` to Process, and `SHA1` to FileHash.
* Triage: Confirm command success, actor privilege, change approval, backup state, preceding malware or credential activity, and file-encryption indicators.
* Tuning and false positives: Allowlist tightly controlled imaging, recovery testing, backup maintenance, and golden-image build processes by exact command and operator.
* Validation: Run only reversible approved recovery-setting tests on disposable lab systems and confirm command-line capture.

#### Sources:

* [MITRE ATT&CK T1490 — Inhibit System Recovery](https://attack.mitre.org/techniques/T1490/)
* [Microsoft Learn — DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

---

### [[T1489]] - Service Stop — Burst of service-stop or disable commands

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0040-t1489-service-stop-burst
> tactic_id:: TA0040
> tactic:: Impact
> technique_id:: T1489
> technique_name:: Service Stop
> query_name:: Burst of service-stop or disable commands
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, FileName, ProcessCommandLine, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
> platforms:: Windows, Linux
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 24h
> schedule:: Manual hunt; 15m custom-detection candidate after validation
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Defender_XDR, MITRE/Impact, Service_Stop

* Detection hypothesis: One account or parent process stopping or disabling several services quickly may be disrupting security, backup, database, or business operations.
* ATT&CK mapping rationale: T1489 covers stopping services to render systems or dependencies unavailable or to facilitate another impact technique.
* Telemetry requirements: Process telemetry with service-management utilities and command lines on Windows and Linux systems.
* Surface note: This Defender XDR query uses `Timestamp`; service names are retained in command samples and should be evaluated against critical-service inventory.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where Timestamp >= ago(24h)
| where
    (FileName =~ "sc.exe" and ProcessCommandLine matches regex @"(?i)\s(stop|delete|config)\s+")
    or (FileName =~ "net.exe" and ProcessCommandLine has " stop ")
    or (FileName in~ ("powershell.exe", "pwsh.exe") and ProcessCommandLine has_any ("Stop-Service", "Set-Service") and ProcessCommandLine has_any ("-Force", "-StartupType Disabled"))
    or (FileName =~ "systemctl" and ProcessCommandLine matches regex @"(?i)\s(stop|disable|mask)\s+")
    or (FileName =~ "service" and ProcessCommandLine matches regex @"(?i)\s(stop|disable)\s*$")
| summarize
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp),
    CommandCount = count(),
    Commands = make_set(ProcessCommandLine, 20),
    Utilities = make_set(FileName, 10),
    ParentProcesses = make_set(InitiatingProcessFileName, 10)
    by DeviceId, DeviceName, AccountName, TimeBucket = bin(Timestamp, 15m)
| where CommandCount >= 3
| project Timestamp = LastSeen, FirstSeen, TimeBucket, DeviceId, DeviceName, AccountName, CommandCount, Utilities, ParentProcesses, Commands
| order by Timestamp desc
```

#### How it works:

The hunt selects explicit stop, disable, delete, or mask operations and flags three or more service-control commands by account and host in fifteen minutes.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `AccountName` to Account, and utility names to Process during investigation.
* Triage: Extract affected service names, check whether commands succeeded, identify the initiating session and parent, and assess business and security-control impact.
* Tuning and false positives: Baseline patching, maintenance, failover, software removal, and cluster orchestration; prioritize security, backup, storage, and database services.
* Validation: Stop and restart several benign lab services under an approved test and verify aggregation and command preservation.

#### Sources:

* [MITRE ATT&CK T1489 — Service Stop](https://attack.mitre.org/techniques/T1489/)
* [Microsoft Learn — DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

---

### [[T1485]] - Data Destruction — Recursive deletion or secure-wipe command

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0040-t1485-recursive-data-destruction
> tactic_id:: TA0040
> tactic:: Impact
> technique_id:: T1485
> technique_name:: Data Destruction
> query_name:: Recursive deletion or secure-wipe command
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, FileName, ProcessCommandLine, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
> platforms:: Windows, Linux, macOS
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Manual hunt; 15m custom-detection candidate after validation
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: KQL, Defender_XDR, MITRE/Impact, Destruction

* Detection hypothesis: Recursive deletion, secure overwrite, or broad filesystem deletion commands may be intentionally destroying local or mounted data.
* ATT&CK mapping rationale: T1485 covers deletion or corruption intended to make data unavailable, distinct from encryption for impact.
* Telemetry requirements: Process creation events with untruncated command-line arguments.
* Surface note: This Defender XDR query uses `Timestamp`; command-line intent must be correlated with target paths and resulting file events.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where
    (FileName in~ ("sdelete.exe", "sdelete64.exe") and ProcessCommandLine has_any (" -s ", " -p ", " -z "))
    or (FileName =~ "cipher.exe" and ProcessCommandLine has "/w:")
    or (FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe") and ProcessCommandLine has_any ("del /s /q", "erase /s /q", "Remove-Item -Recurse -Force"))
    or (FileName =~ "rm" and ProcessCommandLine matches regex @"(^|\s)-[a-zA-Z]*r[a-zA-Z]*f|(^|\s)-[a-zA-Z]*f[a-zA-Z]*r")
    or (FileName =~ "shred" and ProcessCommandLine has_any (" -n ", " -z ", " -u "))
    or (FileName =~ "find" and ProcessCommandLine has "-delete")
| project Timestamp, DeviceId, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
| order by Timestamp desc
```

#### How it works:

The query requires destructive combinations of utility and switch rather than matching common file-management processes by name alone.

#### Operationalization:

* Entity mappings: Map device, account, process, and hash fields to Host, Account, Process, and FileHash.
* Triage: Resolve target paths, execution privilege, file-deletion results, parent and remote session, affected shares, and whether recovery remains possible.
* Tuning and false positives: Exclude approved decommissioning, media sanitization, build cleanup, privacy, and retention workflows using exact paths, tools, operators, and tickets.
* Validation: Test against disposable files in an isolated lab and confirm command matching without running destructive commands on production assets.

#### Sources:

* [MITRE ATT&CK T1485 — Data Destruction](https://attack.mitre.org/techniques/T1485/)
* [Microsoft Learn — DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

---

### [[T1561.002]] - Disk Structure Wipe — Raw-disk or partition-table wipe command

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0040-t1561-002-disk-structure-wipe
> tactic_id:: TA0040
> tactic:: Impact
> technique_id:: T1561.002
> technique_name:: Disk Structure Wipe
> query_name:: Raw-disk or partition-table wipe command
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, FileName, ProcessCommandLine, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
> platforms:: Windows, Linux
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Manual hunt; 15m custom-detection candidate after validation
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: KQL, Defender_XDR, MITRE/Impact, Disk_Wipe

* Detection hypothesis: Commands that clean partition tables, zero raw block devices, remove filesystem signatures, or clear disks can destroy disk structure and prevent boot or recovery.
* ATT&CK mapping rationale: T1561.002 specifically covers wiping disk structures rather than selected user files.
* Telemetry requirements: Privileged process creation telemetry with raw command lines on endpoints and servers.
* Surface note: This Defender XDR query uses `Timestamp`; treat any unexplained match as urgent but verify command success and target device.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where
    (FileName =~ "diskpart.exe" and ProcessCommandLine has_any (" clean", "clean all"))
    or (FileName in~ ("powershell.exe", "pwsh.exe") and ProcessCommandLine has_any ("Clear-Disk", "Remove-Partition") and ProcessCommandLine has_any ("-RemoveData", "-Confirm:$false", "-RemoveOEM"))
    or (FileName =~ "dd" and ProcessCommandLine matches regex @"(?i)if=/dev/(zero|urandom).*of=/dev/(sd|nvme|vd)")
    or (FileName =~ "wipefs" and ProcessCommandLine has_any (" -a ", "--all"))
    or (FileName =~ "sgdisk" and ProcessCommandLine has_any ("--zap-all", " -Z "))
| project Timestamp, DeviceId, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
| order by Timestamp desc
```

#### How it works:

The hunt uses tool-specific combinations that identify partition removal, signature wipe, or raw writes to disk-device paths.

#### Operationalization:

* Entity mappings: Map device, account, process, and SHA1 to Host, Account, Process, and FileHash.
* Triage: Isolate the system, determine the raw device targeted and whether execution succeeded, identify remote or deployment context, and preserve volatile evidence where safe.
* Tuning and false positives: Allowlist only tightly controlled imaging, decommissioning, storage provisioning, and disaster-recovery workflows on dedicated systems.
* Validation: Do not run destructive validation on production; use disposable virtual disks in an isolated lab and verify telemetry before executing a reversible dry run where supported.

#### Sources:

* [MITRE ATT&CK T1561.002 — Disk Structure Wipe](https://attack.mitre.org/techniques/T1561/002/)
* [Microsoft Learn — DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

---

### [[T1529]] - System Shutdown/Reboot — Forced or remote shutdown command

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0040-t1529-forced-remote-shutdown
> tactic_id:: TA0040
> tactic:: Impact
> technique_id:: T1529
> technique_name:: System Shutdown/Reboot
> query_name:: Forced or remote shutdown command
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, FileName, ProcessCommandLine, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
> platforms:: Windows, Linux, macOS
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Manual hunt; 15m custom-detection candidate after validation
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Defender_XDR, MITRE/Impact, Shutdown

* Detection hypothesis: Forced, immediate, or remote shutdown commands outside maintenance windows may be intended to interrupt availability or conceal activity.
* ATT&CK mapping rationale: T1529 covers adversary-triggered shutdown or reboot used to disrupt systems or complete another impact action.
* Telemetry requirements: Process creation telemetry with shutdown utility arguments.
* Surface note: This Defender XDR query uses `Timestamp`; correlate results with actual shutdown events because commands can fail or be canceled.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where
    (FileName =~ "shutdown.exe" and ProcessCommandLine has_any ("/s", "/r", "/p", "/m ", "/f"))
    or (FileName in~ ("powershell.exe", "pwsh.exe") and ProcessCommandLine has_any ("Stop-Computer", "Restart-Computer"))
    or (FileName =~ "systemctl" and ProcessCommandLine has_any ("poweroff", "reboot", "halt"))
    or (FileName =~ "shutdown" and ProcessCommandLine has_any (" -h ", " -r ", " now"))
    or (FileName =~ "reboot")
| project Timestamp, DeviceId, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
| order by Timestamp desc
```

#### How it works:

The query matches platform shutdown tools only when their command lines request shutdown, restart, halt, poweroff, force, or remote targeting.

#### Operationalization:

* Entity mappings: Map device, account, process, and hash fields to their respective entities.
* Triage: Verify execution success, source session, target host if remote, maintenance approval, preceding destructive activity, and impact on clustered services.
* Tuning and false positives: Baseline patching, autoscaling, cloud lifecycle, cluster maintenance, UPS software, and remote administration by account and schedule.
* Validation: Perform an approved restart of a disposable lab system and confirm process telemetry and downstream shutdown evidence.

#### Sources:

* [MITRE ATT&CK T1529 — System Shutdown/Reboot](https://attack.mitre.org/techniques/T1529/)
* [Microsoft Learn — DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

---

### [[T1531]] - Account Access Removal — User deletion or account disabling in Microsoft Entra ID

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0040-t1531-entra-account-removal
> tactic_id:: TA0040
> tactic:: Impact
> technique_id:: T1531
> technique_name:: Account Access Removal
> query_name:: User deletion or account disabling in Microsoft Entra ID
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data)
> sentinel_tables:: AuditLogs
> asim_schemas:: None
> data_connectors:: Microsoft Entra ID
> required_columns:: TimeGenerated, Category, OperationName, Result, ResultReason, InitiatedBy, TargetResources, CorrelationId
> platforms:: Microsoft Entra ID
> entity_mapping:: Account=Initiator; Account=TargetUser
> lookback:: 7d
> schedule:: 1h
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Impact, Entra_ID

* Detection hypothesis: Deleting a user or changing account-enabled properties to block access can be used to disrupt responders, administrators, or business users.
* ATT&CK mapping rationale: T1531 covers adversary actions that prevent legitimate users from accessing accounts.
* Telemetry requirements: Microsoft Entra audit logs with initiated-by and target-resource details.
* Surface note: `Update user` is included only when modified properties mention account-enabled or block-credential state; property serialization should be validated locally.

#### KQL hunting starter:

```kql
AuditLogs
| where TimeGenerated >= ago(7d)
| where Category =~ "UserManagement"
| where OperationName in~ ("Delete user", "Disable account", "Update user")
| extend Initiator = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName), tostring(InitiatedBy.user.id), tostring(InitiatedBy.app.servicePrincipalId))
| mv-expand TargetResource = TargetResources
| extend
    TargetUser = coalesce(tostring(TargetResource.userPrincipalName), tostring(TargetResource.displayName), tostring(TargetResource.id)),
    ModifiedProperties = tostring(TargetResource.modifiedProperties)
| where OperationName !~ "Update user" or ModifiedProperties has_any ("AccountEnabled", "accountEnabled", "BlockCredential", "blockCredential")
| project TimeGenerated, OperationName, Result, ResultReason, Initiator, TargetUser, ModifiedProperties, CorrelationId
| order by TimeGenerated desc
```

#### How it works:

The workspace query filters user-management operations, extracts the actor and target from dynamic fields, and narrows generic updates to access-control properties.

#### Operationalization:

* Entity mappings: Map `Initiator` and `TargetUser` to Account entities with actor and target roles.
* Triage: Confirm change approval, actor authentication and role, target criticality, related account changes, source IP in adjacent sign-in logs, and whether access should be restored.
* Tuning and false positives: Exclude documented offboarding, lifecycle automation, emergency access procedures, and test tenants using initiator, target population, and correlation IDs.
* Validation: Disable and re-enable a disposable lab account through an approved workflow and verify the operation and modified-property representation.

#### Sources:

* [MITRE ATT&CK T1531 — Account Access Removal](https://attack.mitre.org/techniques/T1531/)
* [Microsoft Learn — AuditLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs)

---

### [[T1496.001]] - Compute Hijacking — Cryptocurrency miner process or pool argument

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0040-t1496-001-miner-process
> tactic_id:: TA0040
> tactic:: Impact
> technique_id:: T1496.001
> technique_name:: Compute Hijacking
> query_name:: Cryptocurrency miner process or pool argument
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, FileName, FolderPath, ProcessCommandLine, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1, ProcessVersionInfoCompanyName
> platforms:: Windows, Linux, macOS
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Manual hunt; 1h custom-detection candidate after validation
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: KQL, Defender_XDR, MITRE/Impact, Cryptomining

* Detection hypothesis: Miner binaries or command lines containing pool protocols, wallet options, or miner-specific flags can reveal unauthorized compute consumption.
* ATT&CK mapping rationale: T1496.001 covers use of victim CPU or GPU resources for cryptocurrency mining.
* Telemetry requirements: Defender for Endpoint process events with file metadata and command lines.
* Surface note: This Defender XDR query uses `Timestamp`; authorized research or mining must be explicitly inventoried rather than broadly assumed.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where FileName in~ ("xmrig.exe", "xmrig", "minerd.exe", "minerd", "cpuminer.exe", "cpuminer", "ethminer.exe", "ethminer", "nbminer.exe", "phoenixminer.exe")
    or ProcessCommandLine has_any ("stratum+tcp://", "stratum+ssl://", "--donate-level", "--coin monero", "--algo rx/", "--wallet", "pool.minexmr", "supportxmr")
| project Timestamp, DeviceId, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, ProcessVersionInfoCompanyName, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
| order by Timestamp desc
```

#### How it works:

The query combines recognizable miner filenames with mining-pool schemes and common wallet, algorithm, and donation flags.

#### Operationalization:

* Entity mappings: Map device, account, process, and SHA1 to Host, Account, Process, and FileHash.
* Triage: Inspect binary provenance and signer, pool and wallet, persistence, initial access, resource usage in host telemetry, and whether other systems share the destination.
* Tuning and false positives: Allowlist only explicitly approved research, benchmarking, or test systems by device group, signed binary, owner, and time window.
* Validation: Run a non-mining benign process with a controlled test command line or approved simulator; do not connect production systems to mining pools.

#### Sources:

* [MITRE ATT&CK T1496.001 — Compute Hijacking](https://attack.mitre.org/techniques/T1496/001/)
* [Microsoft Learn — DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

---

### [[T1498.001]] - Direct Network Flood — Extreme packet or session volume to one destination

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0040-t1498-001-direct-network-flood
> tactic_id:: TA0040
> tactic:: Impact
> technique_id:: T1498.001
> technique_name:: Direct Network Flood
> query_name:: Extreme packet or session volume to one destination
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data)
> sentinel_tables:: Source-dependent through _Im_NetworkSession
> asim_schemas:: Network Session
> data_connectors:: Microsoft Sentinel ASIM Network Session-compatible firewall, flow, IDS, or endpoint source
> required_columns:: TimeGenerated, SrcIpAddr, DstIpAddr, DstPortNumber, NetworkProtocol, SrcPackets, NetworkPackets, EventCount, EventVendor, EventProduct
> platforms:: Network
> entity_mapping:: IP=SourceIPs; IP=DstIpAddr
> lookback:: 1h
> schedule:: 5m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Impact, ASIM, Network_Flood

* Detection hypothesis: Extreme packet or connection volume from one or more directly observed sources to one destination and port can indicate a direct network flood.
* ATT&CK mapping rationale: T1498.001 covers denial of service in which adversary-controlled systems send traffic directly to the victim.
* Telemetry requirements: Flow, firewall, IDS, or endpoint sessions normalized by ASIM with packet counts or event counts that preserve aggregation semantics.
* Surface note: Thresholds are illustrative and must be replaced with service-specific baselines, capacity, sampling rate, and parser behavior.

#### KQL hunting starter:

```kql
_Im_NetworkSession(starttime=ago(1h))
| extend ObservedPackets = coalesce(tolong(NetworkPackets), tolong(SrcPackets), tolong(EventCount), tolong(1))
| summarize
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    TotalObservedPackets = sum(ObservedPackets),
    SessionRecords = count(),
    SourceCount = dcount(SrcIpAddr),
    SourceIPs = make_set(SrcIpAddr, 50),
    Protocols = make_set(NetworkProtocol, 10),
    Products = make_set(strcat(EventVendor, "/", EventProduct), 10)
    by DstIpAddr, DstPortNumber, TimeBucket = bin(TimeGenerated, 5m)
| where TotalObservedPackets >= 1000000 or SessionRecords >= 100000
| project TimeGenerated = LastSeen, FirstSeen, TimeBucket, DstIpAddr, DstPortNumber, TotalObservedPackets, SessionRecords, SourceCount, SourceIPs, Protocols, Products
| order by TimeGenerated desc
```

#### How it works:

The query coalesces normalized packet or event counts and aggregates direct traffic to each destination and port in five-minute windows.

#### Operationalization:

* Entity mappings: Map destination and source values to IP entities with their respective roles.
* Triage: Confirm actual service degradation, packet direction and flags, source ownership, protocol distribution, upstream mitigation state, and whether the traffic is reflected or direct.
* Tuning and false positives: Baseline load tests, flash crowds, vulnerability scans, backups, service discovery, CDN health checks, and autoscaling events per protected service.
* Validation: Replay or generate only rate-limited traffic in an isolated performance lab and verify count semantics for every contributing ASIM parser.

#### Sources:

* [MITRE ATT&CK T1498.001 — Direct Network Flood](https://attack.mitre.org/techniques/T1498/001/)
* [Microsoft Learn — ASIM Network Session schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-network)

---

### [[T1485.001]] - Lifecycle-Triggered Deletion — New caller changes an Azure Storage lifecycle policy

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0040-t1485-001-storage-lifecycle-policy-change
> tactic_id:: TA0040
> tactic:: Impact
> technique_id:: T1485.001
> technique_name:: Lifecycle-Triggered Deletion
> query_name:: New caller changes an Azure Storage lifecycle policy
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: AzureActivity
> asim_schemas:: None
> data_connectors:: Azure Activity
> required_columns:: TimeGenerated, OperationNameValue, ActivityStatusValue, CategoryValue, Caller, CallerIpAddress, ResourceId, ResourceGroup, SubscriptionId, Authorization_d, Properties_d, CorrelationId
> platforms:: Azure
> entity_mapping:: Account=Caller; IP=PrimarySourceIp; CloudResource=PrimaryResource
> lookback:: 14d
> schedule:: 1h
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Impact, Lifecycle_Deletion, Azure_Storage

* Detection hypothesis: A caller with no recent history of changing Azure Storage lifecycle management policies may be introducing a rule that automatically deletes current blobs, versions, snapshots, or log data.
* ATT&CK mapping rationale: T1485.001 is destruction through cloud-storage lifecycle policy; a successful `managementPolicies/write` operation is the control-plane behavior that creates or replaces those rules, although the event must be followed by policy-content review to confirm a delete action.
* Telemetry requirements: Azure Activity logs must be connected for all subscriptions containing relevant storage accounts and preserve caller, operation, authorization, resource, result, and correlation fields.
* Surface note: This workspace query uses `TimeGenerated`. Azure Activity usually proves that the policy changed but may not preserve the complete policy body; retrieve the resulting resource configuration during triage before declaring destructive intent.

#### KQL hunting starter:

```kql
let PolicyChanges =
    AzureActivity
    | where TimeGenerated >= ago(14d)
    | where CategoryValue =~ "Administrative"
    | where ActivityStatusValue in~ ("Success", "Succeeded")
    | where tolower(OperationNameValue) contains "microsoft.storage/storageaccounts/managementpolicies/write"
        or tolower(tostring(Authorization_d.action)) contains "microsoft.storage/storageaccounts/managementpolicies/write"
    | project TimeGenerated, Caller, CallerIpAddress, ResourceId, ResourceGroup,
        SubscriptionId, OperationNameValue, CorrelationId, Properties_d;
let Baseline =
    PolicyChanges
    | where TimeGenerated between (ago(14d) .. ago(1d))
    | summarize PriorPolicyChanges=count(),
        PriorResources=dcount(ResourceId)
        by Caller;
PolicyChanges
| where TimeGenerated >= ago(1d)
| extend PolicyDetails=tostring(Properties_d),
    ContainsDeleteMarker=tostring(Properties_d) matches regex @"(?i)\bdelete\b"
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    ChangeCount=count(), ResourceCount=dcount(ResourceId),
    PrimaryResource=take_any(ResourceId), PrimarySourceIp=take_any(CallerIpAddress),
    Resources=make_set(ResourceId, 30), ResourceGroups=make_set(ResourceGroup, 20),
    Subscriptions=make_set(SubscriptionId, 20), SourceIps=make_set(CallerIpAddress, 20),
    Operations=make_set(OperationNameValue, 10),
    CorrelationIds=make_set(CorrelationId, 20),
    DeleteMarkerObserved=max(toint(ContainsDeleteMarker)),
    PropertyExamples=make_set(PolicyDetails, 5)
    by Caller
| join kind=leftouter Baseline on Caller
| extend PriorPolicyChanges=coalesce(PriorPolicyChanges, 0),
    PriorResources=coalesce(PriorResources, 0)
| where PriorPolicyChanges == 0 or DeleteMarkerObserved == 1
| project TimeGenerated=LastSeen, FirstSeen, Caller, PrimarySourceIp,
    PrimaryResource, SourceIps, ChangeCount, ResourceCount, Resources,
    ResourceGroups, Subscriptions, Operations,
    CorrelationIds, DeleteMarkerObserved, PriorPolicyChanges, PriorResources, PropertyExamples
| order by TimeGenerated desc
```

#### How it works:

The query identifies successful lifecycle-policy write operations, establishes each caller's thirteen-day history, and reports new policy writers or records whose available operation properties contain a delete marker.

#### Operationalization:

* Entity mappings: Map `Caller` to Account, `PrimarySourceIp` to IP, and `PrimaryResource` to CloudResource; retain the arrays as investigation context.
* Triage: Retrieve the current and previous lifecycle policy, inspect delete actions and day thresholds for base blobs, versions, and snapshots, verify caller authentication and role assignment, check soft delete and immutability, and preserve the correlation ID.
* Tuning and false positives: Baseline infrastructure-as-code identities, storage administrators, deployment pipelines, and approved change windows; alert on destructive rule deltas, unusually short retention, disabled protections, or scope expansion.
* Validation: In a disposable storage account, apply and remove a non-destructive lifecycle tiering rule through an approved identity, confirm the exact operation string and properties, and test policy-diff enrichment outside production.

#### Sources:

* [MITRE ATT&CK T1485.001 — Lifecycle-Triggered Deletion](https://attack.mitre.org/techniques/T1485/001/)
* [Microsoft Learn — AzureActivity table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azureactivity)
* [Microsoft Learn — Azure Blob Storage lifecycle management policy structure](https://learn.microsoft.com/en-us/azure/storage/blobs/lifecycle-management-policy-structure)

---

### [[T1496.004]] - Cloud Service Hijacking — Azure OpenAI usage metric spike above resource baseline

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0040-t1496-004-azure-openai-usage-spike
> tactic_id:: TA0040
> tactic:: Impact
> technique_id:: T1496.004
> technique_name:: Cloud Service Hijacking
> query_name:: Azure OpenAI usage metric spike above resource baseline
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: AzureMetrics
> asim_schemas:: None
> data_connectors:: Azure Monitor diagnostic settings exporting Microsoft.CognitiveServices account metrics to the workspace
> required_columns:: TimeGenerated, MetricName, Total, Count, UnitName, Resource, ResourceGroup, ResourceProvider, _ResourceId, SubscriptionId
> platforms:: Azure, SaaS
> entity_mapping:: CloudResource=_ResourceId
> lookback:: 14d
> schedule:: 1h
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Impact, Cloud_Service_Hijacking, Azure_OpenAI

* Detection hypothesis: A sudden many-fold increase in Azure OpenAI request or token consumption can indicate that a stolen key, token, workload identity, or exposed endpoint is being used for resource-intensive model access.
* ATT&CK mapping rationale: T1496.004 includes LLM resource hijacking in cloud services; anomalous request and inference-token consumption measures the cost and capacity impact without relying on a known abusive client.
* Telemetry requirements: Azure OpenAI platform metrics must be exported to `AzureMetrics`; metric availability, names, dimensions, and aggregation must be confirmed for each account and deployment.
* Surface note: This workspace query uses `TimeGenerated`. Resource metrics establish an impact anomaly but do not identify the caller; correlate with Azure OpenAI request logs, network controls, key rotation, and workload identity telemetry.

#### KQL hunting starter:

```kql
let LastCompleteHour = bin(now(), 1h) - 1h;
let HourlyUsage = materialize(
    AzureMetrics
    | where TimeGenerated >= ago(14d)
    | where tolower(ResourceProvider) startswith "microsoft.cognitiveservices"
    | where MetricName in~ ("AzureOpenAIRequests", "Azure OpenAI Requests",
        "ProcessedPromptTokens", "Processed Prompt Tokens",
        "GeneratedTokens", "Generated Completion Tokens",
        "TokenTransaction", "Processed Inference Tokens")
    | summarize HourlyTotal=sum(Total), SampleCount=sum(Count),
        LastSample=max(TimeGenerated)
        by _ResourceId, Resource, ResourceGroup, SubscriptionId,
            MetricName, UnitName, Hour=bin(TimeGenerated, 1h));
let Baseline =
    HourlyUsage
    | where Hour < LastCompleteHour
    | summarize BaselineAverage=avg(HourlyTotal),
        BaselineP95=percentile(HourlyTotal, 95), BaselineHours=dcount(Hour)
        by _ResourceId, Resource, ResourceGroup, SubscriptionId, MetricName, UnitName;
HourlyUsage
| where Hour == LastCompleteHour
| join kind=inner Baseline
    on _ResourceId, Resource, ResourceGroup, SubscriptionId, MetricName, UnitName
| extend MinimumSignal=iff(MetricName contains "Request", 1000.0, 100000.0)
| where BaselineHours >= 24
| where HourlyTotal >= max_of(BaselineP95 * 5.0, MinimumSignal)
| extend IncreaseOverAverage=HourlyTotal / max_of(BaselineAverage, 1.0)
| project TimeGenerated=LastSample, _ResourceId, Resource, ResourceGroup,
    SubscriptionId, MetricName, UnitName, HourlyTotal, SampleCount,
    BaselineAverage, BaselineP95, BaselineHours, IncreaseOverAverage
| order by TimeGenerated desc
```

#### How it works:

The query builds hourly request and token totals for each cognitive-services resource, compares the latest fully completed hour with earlier complete baseline hours, and reports usage at least five times baseline and above a minimum absolute signal. The alert time remains the latest source sample rather than a future bin boundary.

#### Operationalization:

* Entity mappings: Map `_ResourceId` to CloudResource.
* Triage: Confirm service health and planned load, inspect request logs for caller IP, deployment, model, status, and identity, review key and token use, check newly enabled deployments, estimate cost, and rotate exposed credentials when warranted.
* Tuning and false positives: Separate batch, evaluation, fine-tuning, production, and development resources; use deployment dimensions where exported; model known launches and periodic jobs; set cost-aware thresholds per pricing tier.
* Validation: Run an approved bounded load test against a non-production deployment, confirm metric names and totals in `AzureMetrics`, and verify the baseline and absolute thresholds without incurring material cost.

#### Sources:

* [MITRE ATT&CK T1496.004 — Cloud Service Hijacking](https://attack.mitre.org/techniques/T1496/004/)
* [Microsoft Learn — AzureMetrics table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azuremetrics)
* [Microsoft Learn — Azure OpenAI monitoring data reference](https://learn.microsoft.com/en-us/azure/foundry/openai/monitor-openai-reference)

---

### [[T1565.001]] - Stored Data Manipulation — High-impact DML burst in Azure SQL audit records

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0040-t1565-001-azure-sql-dml-burst
> tactic_id:: TA0040
> tactic:: Impact
> technique_id:: T1565.001
> technique_name:: Stored Data Manipulation
> query_name:: High-impact DML burst in Azure SQL audit records
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: AzureDiagnostics
> asim_schemas:: None
> data_connectors:: Azure SQL diagnostic settings with SQL auditing
> required_columns:: TimeGenerated, Category, _ResourceId, statement_s, affected_rows_d, object_name_s, database_name_s, database_principal_name_s, server_principal_name_s, client_ip_s, application_name_s, succeeded_s
> platforms:: Azure SQL, IaaS
> entity_mapping:: Account=Principal; IP=ClientIp; CloudResource=Resources
> lookback:: 24h
> schedule:: 1h
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Impact, Stored_Data_Manipulation, Azure_SQL

* Detection hypothesis: A principal or client rapidly changing many rows, statements, database objects, or databases can indicate manipulation of stored business data to disrupt operations or alter outcomes.
* ATT&CK mapping rationale: T1565.001 covers insertion, deletion, or modification of data at rest; DML statement text plus positive affected-row evidence directly represents stored database changes, while statement-count and breadth alone represent authorized attempts that still require completion validation.
* Telemetry requirements: Azure SQL auditing must send `SQLSecurityAuditEvents` with batch or statement text and affected-row context to the workspace.
* Surface note: This workspace query uses `TimeGenerated` and `column_ifexists()` for tenant-variable Azure Diagnostics fields. For most SQL audit events, `succeeded_s` is the permission-check result rather than proof the statement completed; threshold branches without positive affected rows must be triaged as authorized attempts.

#### KQL hunting starter:

```kql
AzureDiagnostics
| where TimeGenerated >= ago(24h)
| where Category == "SQLSecurityAuditEvents"
| extend Statement=tostring(column_ifexists("statement_s", "")),
    Succeeded=tostring(column_ifexists("succeeded_s", "")),
    AffectedRows=tolong(column_ifexists("affected_rows_d", 0.0)),
    ObjectName=tostring(column_ifexists("object_name_s", "")),
    DatabaseName=tostring(column_ifexists("database_name_s", "")),
    DatabasePrincipal=tostring(column_ifexists("database_principal_name_s", "")),
    ServerPrincipal=tostring(column_ifexists("server_principal_name_s", "")),
    ClientIp=tostring(column_ifexists("client_ip_s", "")),
    ClientApplication=tostring(column_ifexists("application_name_s", ""))
| extend Principal=coalesce(DatabasePrincipal, ServerPrincipal)
| where Succeeded in~ ("1", "true")
| where Statement matches regex @"(?i)^\s*(update|delete|insert|merge|truncate)\b"
    or Statement matches regex @"(?i)^\s*with\b[\s\S]{0,2000}\b(update|delete|insert|merge)\b"
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    StatementCount=count(), TotalAffectedRows=sum(AffectedRows),
    DatabaseCount=dcount(DatabaseName), Databases=make_set(DatabaseName, 20),
    ObjectCount=dcount(ObjectName), Objects=make_set(ObjectName, 30),
    Resources=make_set(_ResourceId, 20),
    StatementExamples=make_set(substring(Statement, 0, 300), 20)
    by Principal, ClientIp, ClientApplication, TimeBucket=bin(TimeGenerated, 15m)
| where StatementCount >= 20 or TotalAffectedRows >= 10000
    or DatabaseCount >= 3 or ObjectCount >= 10
| project TimeGenerated=LastSeen, FirstSeen, TimeBucket, Principal, ClientIp,
    ClientApplication, StatementCount, TotalAffectedRows, DatabaseCount,
    Databases, ObjectCount, Objects, Resources, StatementExamples
| order by TimeGenerated desc
```

#### How it works:

After safely projecting SQL audit fields, the query selects permission-authorized mutating statements, including DML preceded by a common table expression, and measures attempted statements plus affected-row, object, and database evidence in fifteen-minute windows.

#### Operationalization:

* Entity mappings: Map `Principal` to Account, `ClientIp` to IP, and values in `Resources` to CloudResource.
* Triage: Review complete statements and transaction context, affected tables and rows, actor role and sign-in, application ownership, backups and point-in-time recovery, downstream business effects, and related schema or permission changes.
* Tuning and false positives: Baseline ETL, maintenance, data correction, retention, application batch, migration, and test workflows by principal, app, database, object, row volume, and change window.
* Validation: Execute approved bounded insert, update, and delete operations in a non-production database, verify statement and affected-row fields, and confirm rollback and recovery evidence before production use.

#### Sources:

* [MITRE ATT&CK T1565.001 — Stored Data Manipulation](https://attack.mitre.org/techniques/T1565/001/)
* [Microsoft Learn — AzureDiagnostics table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azurediagnostics)
* [Microsoft Learn — SQL Database audit log format](https://learn.microsoft.com/en-us/azure/azure-sql/database/audit-log-format?view=azuresql)

---

### [[T1667]] - Email Bombing — Extreme inbound message and sender diversity at one mailbox

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0040-t1667-inbound-mailbox-flood
> tactic_id:: TA0040
> tactic:: Impact
> technique_id:: T1667
> technique_name:: Email Bombing
> query_name:: Extreme inbound message and sender diversity at one mailbox
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: EmailEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: TimeGenerated, NetworkMessageId, EmailDirection, RecipientEmailAddress, SenderFromAddress, SenderFromDomain, SenderIPv4, Subject, EmailClusterId, DeliveryAction, DeliveryLocation, ThreatTypes, BulkComplaintLevel, EmailSize
> platforms:: Office Suite, SaaS
> entity_mapping:: Mailbox=RecipientEmailAddress; Account=PrimarySender; IP=PrimarySenderIp
> lookback:: 24h
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Impact, Email_Bombing, Mailbox_Flood

* Detection hypothesis: Hundreds of inbound messages from many unrelated senders, domains, and content clusters reaching one mailbox in minutes can overwhelm the target and conceal legitimate security or business mail.
* ATT&CK mapping rationale: T1667 is flooding targeted addresses with high message volume; recipient concentration plus sender/domain/content diversity directly measures the email-bombing outcome instead of matching a campaign IOC.
* Telemetry requirements: Defender email processing records must be ingested with recipient, direction, sender, cluster, delivery, and verdict context.
* Surface note: This workspace query uses `TimeGenerated`. Distribution-list expansion, bulk announcements, ticket storms, and service incidents can resemble a flood; confirm actual mailbox impact and message uniqueness.

#### KQL hunting starter:

```kql
EmailEvents
| where TimeGenerated >= ago(24h)
| where EmailDirection =~ "Inbound"
| where DeliveryAction in~ ("Delivered", "Junked")
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    MessageCount=dcount(NetworkMessageId), SenderCount=dcount(SenderFromAddress),
    SenderDomainCount=dcount(SenderFromDomain), SenderIpCount=dcount(SenderIPv4),
    EmailClusterCount=dcount(EmailClusterId), TotalEmailBytes=sum(EmailSize),
    PrimarySender=take_any(SenderFromAddress), PrimarySenderIp=take_any(SenderIPv4),
    Senders=make_set(SenderFromAddress, 50), SenderDomains=make_set(SenderFromDomain, 50),
    SenderIps=make_set(SenderIPv4, 50), Subjects=make_set(Subject, 30),
    DeliveryActions=make_set(DeliveryAction, 10),
    DeliveryLocations=make_set(DeliveryLocation, 10),
    ThreatVerdicts=make_set(ThreatTypes, 10), MaxBulkComplaintLevel=max(BulkComplaintLevel)
    by RecipientEmailAddress, TimeBucket=bin(TimeGenerated, 5m)
| where MessageCount >= 200
| where SenderDomainCount >= 20 or SenderCount >= 50 or EmailClusterCount >= 50
| project TimeGenerated=LastSeen, FirstSeen, TimeBucket, RecipientEmailAddress,
    PrimarySender, PrimarySenderIp, MessageCount, SenderCount, SenderDomainCount, SenderIpCount,
    EmailClusterCount, TotalEmailBytes, MaxBulkComplaintLevel,
    Senders, SenderDomains, SenderIps, Subjects, DeliveryActions,
    DeliveryLocations, ThreatVerdicts
| order by TimeGenerated desc
```

#### How it works:

The hunt restricts the population to messages delivered to the mailbox or junk folder, aggregates by recipient and five-minute interval, requires at least two hundred unique messages, and then requires substantial sender, domain, or content-cluster diversity.

#### Operationalization:

* Entity mappings: Map `RecipientEmailAddress` to Mailbox, `PrimarySender` to Account, and `PrimarySenderIp` to IP; retain sender arrays as investigation context.
* Triage: Confirm mailbox and service impact, identify the onset and campaign clusters, preserve legitimate alerts buried during the window, check for follow-on voice phishing, and review concurrent identity, purchase, password-reset, or financial activity.
* Tuning and false positives: Exclude approved bulk mail and high-volume shared mailboxes only with sender/domain/cluster and schedule context; create separate thresholds for executives, help desks, public addresses, and automated intake systems.
* Validation: Replay only a small, rate-limited set of benign test messages into a dedicated lab mailbox, verify recipient-level aggregation, and lower thresholds temporarily rather than generating a disruptive volume.

#### Sources:

* [MITRE ATT&CK T1667 — Email Bombing](https://attack.mitre.org/techniques/T1667/)
* [Microsoft Learn — EmailEvents table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/emailevents)

---

### [[T1496.003]] - SMS Pumping — High-rate successful Azure Communication Services SMS sends

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0040-t1496-003-acs-sms-send-burst
> tactic_id:: TA0040
> tactic:: Impact
> technique_id:: T1496.003
> technique_name:: SMS Pumping
> query_name:: High-rate successful Azure Communication Services SMS sends
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data)
> sentinel_tables:: ACSSMSIncomingOperations
> asim_schemas:: None
> data_connectors:: Azure Communication Services diagnostic settings with SMS operational logs
> required_columns:: TimeGenerated, OperationName, ResultType, Method, CallerIpAddress, MessageId, PhoneNumber, Country, OutgoingMessageLength, SdkType, PlatformType, CorrelationId, _ResourceId
> platforms:: SaaS
> entity_mapping:: IP=CallerIpAddress; AzureResource=_ResourceId
> lookback:: 24h
> schedule:: Interactive hunt only; create a frequency-bounded scheduled variant after validating log latency, campaign patterns, and thresholds
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Impact, SMS_Pumping, Azure_Communication_Services

* Detection hypothesis: A caller rapidly submitting many successfully processed SMS send operations, especially across several recipient countries, can indicate automated abuse of a messaging workflow for SMS pumping.
* ATT&CK mapping rationale: T1496.003 covers abuse of messaging infrastructure to generate large SMS volume and related cost or availability impact; successful `SMSMessagesSent` API operations are direct evidence of messages accepted for processing, but not proof of attacker-controlled recipients or realized revenue.
* Telemetry requirements: Azure Communication Services SMS operational logs must be exported to `ACSSMSIncomingOperations` and retain caller IP, sender number, recipient country, message ID, and result fields.
* Surface note: This workspace query uses `TimeGenerated`. The table exposes the sending number and recipient country, but not the recipient number, delivery outcome, tariff, or charge; correlate `MessageId` with delivery reports and application request logs before declaring fraud.

#### KQL hunting starter:

```kql
ACSSMSIncomingOperations
| where TimeGenerated >= ago(24h)
| where OperationName =~ "SMSMessagesSent"
| where ResultType =~ "Succeeded" and Method =~ "POST"
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    RequestCount=count(), MessageCount=dcount(MessageId),
    RecipientCountryCount=dcount(Country), RecipientCountries=make_set(Country, 30),
    TotalOutgoingCharacters=sum(OutgoingMessageLength),
    SdkTypes=make_set(SdkType, 10), Platforms=make_set(PlatformType, 10),
    CorrelationIds=make_set(CorrelationId, 30)
    by _ResourceId, CallerIpAddress, PhoneNumber, TimeBucket=bin(TimeGenerated, 5m)
| where MessageCount >= 100
    or (MessageCount >= 50 and RecipientCountryCount >= 3)
| project TimeGenerated=LastSeen, FirstSeen, TimeBucket, _ResourceId,
    CallerIpAddress, PhoneNumber, RequestCount, MessageCount,
    RecipientCountryCount, RecipientCountries, TotalOutgoingCharacters,
    SdkTypes, Platforms, CorrelationIds
| order by TimeGenerated desc
```

#### How it works:

The hunt limits the population to successful SMS send API operations and measures unique processed messages, request volume, country breadth, and message characters for each resource, caller IP, sender number, and five-minute interval.

#### Operationalization:

* Entity mappings: Map `CallerIpAddress` to IP and `_ResourceId` to AzureResource; retain `PhoneNumber`, country, and correlation arrays as custom investigation details.
* Triage: Inspect the originating application route and user/session, correlate message IDs with delivery reports, compare countries with the intended customer population, review CAPTCHA and OTP rate controls, and estimate cost with billing data.
* Tuning and false positives: Baseline notification campaigns, incident communications, enrollment waves, marketing sends, and integration tests by resource, sender, caller, country, and time of day; replace the illustrative counts with product and cost-aware limits.
* Validation: Use a mocked or vendor-approved non-billable test path where possible; otherwise send only a small bounded set to owned test numbers and temporarily lower thresholds rather than generating costly volume.

#### Sources:

* [MITRE ATT&CK T1496.003 — SMS Pumping](https://attack.mitre.org/techniques/T1496/003/)
* [Microsoft Learn — ACSSMSIncomingOperations table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/acssmsincomingoperations)
* [Microsoft Learn — Azure Communication Services SMS logs](https://learn.microsoft.com/en-us/azure/communication-services/concepts/analytics/logs/sms-logs)

---

### [[T1498.002]] - Reflection Amplification — Azure DDoS mitigation report classifies UDP reflection

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0040-t1498-002-azure-ddos-udp-reflection
> tactic_id:: TA0040
> tactic:: Impact
> technique_id:: T1498.002
> technique_name:: Reflection Amplification
> query_name:: Azure DDoS mitigation report classifies UDP reflection
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data)
> sentinel_tables:: AzureDiagnostics
> asim_schemas:: None
> data_connectors:: Azure DDoS Protection diagnostic settings with mitigation reports
> required_columns:: TimeGenerated, Category, Resource, ResourceGroup, SubscriptionId, _ResourceId, ReportType_s, MitigationPeriodStart_t, MitigationPeriodEnd_t, IPAddress_s, AttackVectors_s, TrafficOverview_s, Protocols_s, DropReasons_s, TopSourceCountries_s, TopSourceASNs_s
> platforms:: Azure, Network
> entity_mapping:: IP=ProtectedIp; AzureResource=_ResourceId
> lookback:: 24h
> schedule:: Interactive hunt only; create a frequency-bounded scheduled variant after confirming diagnostic-log latency and incident deduplication
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Impact, DDoS, Reflection_Amplification, Azure_DDoS_Protection

* Detection hypothesis: An Azure DDoS mitigation report whose attack-vector or drop-reason breakdown includes UDP reflection indicates that a protected public IP received traffic classified by the mitigation service as a reflection attack.
* ATT&CK mapping rationale: T1498.002 covers reflected traffic, often amplified by third-party services, directed at a victim; the Azure DDoS report's explicit `UDP reflection` classification is stronger evidence than inferring the technique from UDP source ports alone.
* Telemetry requirements: Azure DDoS Protection must be enabled and `DDoSMitigationReports` diagnostic logs must be routed to the workspace for every protected public IP.
* Surface note: This workspace query uses `TimeGenerated` and safely projects Azure Diagnostics service-specific fields. Reports are produced only after Azure DDoS mitigation starts and are not continuous packet telemetry; retain flow logs or packet evidence for protocol-level confirmation.

#### KQL hunting starter:

```kql
AzureDiagnostics
| where TimeGenerated >= ago(24h)
| where Category == "DDoSMitigationReports"
| extend ReportType=tostring(column_ifexists("ReportType_s", "")),
    MitigationStart=tostring(column_ifexists("MitigationPeriodStart_t", datetime(null))),
    MitigationEnd=tostring(column_ifexists("MitigationPeriodEnd_t", datetime(null))),
    ProtectedIp=tostring(column_ifexists("IPAddress_s", "")),
    AttackVectors=tostring(column_ifexists("AttackVectors_s", "")),
    TrafficOverview=tostring(column_ifexists("TrafficOverview_s", "")),
    Protocols=tostring(column_ifexists("Protocols_s", "")),
    DropReasons=tostring(column_ifexists("DropReasons_s", "")),
    TopSourceCountries=tostring(column_ifexists("TopSourceCountries_s", "")),
    TopSourceASNs=tostring(column_ifexists("TopSourceASNs_s", ""))
| where tolower(AttackVectors) contains "udp reflection"
    or tolower(DropReasons) contains "udp reflection"
| summarize arg_max(TimeGenerated, *)
    by _ResourceId, ProtectedIp, MitigationStart, ReportType
| project TimeGenerated, MitigationStart, MitigationEnd, ReportType,
    ProtectedIp, Resource, ResourceGroup, SubscriptionId, _ResourceId,
    AttackVectors, Protocols, DropReasons, TrafficOverview,
    TopSourceCountries, TopSourceASNs
| order by TimeGenerated desc
```

#### How it works:

The query selects DDoS mitigation reports, safely extracts their service-specific fields, requires the provider's explicit UDP-reflection classification, and retains the latest report for each protected resource, mitigation start, and report type.

#### Operationalization:

* Entity mappings: Map `ProtectedIp` to IP and `_ResourceId` to AzureResource.
* Triage: Confirm service degradation and mitigation state, review attack-vector and traffic summaries, inspect mitigation flow logs for source and destination ports, identify exposed UDP services, and preserve the post-mitigation report.
* Tuning and false positives: This is provider-classified attack telemetry rather than a general anomaly; tune notification and deduplication by protected IP and mitigation start instead of suppressing known reflector ports.
* Validation: Use only an approved Azure DDoS simulation partner against a designated test public IP, confirm report-field suffixes in the tenant, and never generate uncoordinated reflection traffic.

#### Sources:

* [MITRE ATT&CK T1498.002 — Reflection Amplification](https://attack.mitre.org/techniques/T1498/002/)
* [Microsoft Learn — View Azure DDoS Protection logs in Log Analytics](https://learn.microsoft.com/en-us/azure/ddos-protection/ddos-view-diagnostic-logs)
* [Microsoft Learn — AzureDiagnostics table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azurediagnostics)

---

### [[T1491.001]] - Internal Defacement — Web-content change on a tagged internal web server

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0040-t1491-001-internal-web-content-change
> tactic_id:: TA0040
> tactic:: Impact
> technique_id:: T1491.001
> technique_name:: Internal Defacement
> query_name:: Web-content change on a tagged internal web server
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceInfo, DeviceFileEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, DeviceManualTags, IsInternetFacing, ActionType, FileName, FolderPath, SHA1, InitiatingProcessAccountDomain, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessSHA1
> platforms:: Windows, Linux
> entity_mapping:: Host=DeviceName; Account=InitiatingAccount; Process=InitiatingProcessFileName; File=ChangedFile; FileHash=SHA1
> lookback:: 24h events; 7d device inventory
> schedule:: Interactive hunt only; create a frequency-bounded custom-detection variant after deployment allowlisting and tag validation
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Defender_XDR, MITRE/Impact, Internal_Defacement, Web_Content

* Detection hypothesis: Creation, modification, or rename of renderable web content beneath a web root on a tenant-tagged internal web server can indicate unauthorized alteration of an intranet or internal application interface.
* ATT&CK mapping rationale: T1491.001 includes modification of internal websites and user-facing system content; the file event establishes a content change on an explicitly inventoried internal server, but does not reveal the resulting page content or prove malicious intent.
* Telemetry requirements: Defender for Endpoint must cover the web server, file-event visibility must include its content roots, and the current `DeviceInfo` record must contain the exact tenant-managed tag `InternalWebServer`.
* Surface note: This Defender XDR query uses `Timestamp`. Web roots and extensions are illustrative; add CMS, application-bundle, datastore, and platform-specific content locations used by the organization.

#### KQL hunting starter:

```kql
let InternalWebServers =
    DeviceInfo
    | where Timestamp >= ago(7d)
    | summarize arg_max(Timestamp, *) by DeviceId
    | where DeviceManualTags has_cs "InternalWebServer"
    | project DeviceId, InventoryDeviceName=DeviceName,
        InventoryTags=DeviceManualTags, InventoryIsInternetFacing=IsInternetFacing;
DeviceFileEvents
| where Timestamp >= ago(24h)
| where ActionType in~ ("FileCreated", "FileModified", "FileRenamed")
| extend LowerFolder=tolower(FolderPath)
| where LowerFolder contains @"\inetpub\wwwroot"
    or LowerFolder contains "/var/www/"
    or LowerFolder contains "/srv/www/"
| where FileName matches regex @"(?i)\.(html?|aspx?|php|jsp|js|css|svg)$"
| join kind=inner InternalWebServers on DeviceId
| extend InitiatingAccount=iff(isempty(InitiatingProcessAccountDomain),
        InitiatingProcessAccountName,
        strcat(InitiatingProcessAccountDomain, "\\", InitiatingProcessAccountName)),
    ChangedFile=strcat(FolderPath, "/", FileName)
| project Timestamp, DeviceId, DeviceName, InventoryDeviceName,
    InventoryTags, InventoryIsInternetFacing, ActionType, ChangedFile,
    FileName, FolderPath, SHA1, InitiatingAccount,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessSHA1
| order by Timestamp desc
```

#### How it works:

The hunt builds a latest-state inventory from an explicit internal-web-server tag, then joins it to file create, modify, and rename events for common web roots and renderable content extensions.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `InitiatingAccount` to Account, `InitiatingProcessFileName` to Process, `ChangedFile` to File, and `SHA1` to FileHash.
* Triage: Compare the file with the approved deployment artifact and prior version, inspect process ancestry and remote session context, render content only in a safe environment, check adjacent web-shell activity, and identify affected internal users.
* Tuning and false positives: Allowlist signed deployment agents, configuration management, package upgrades, content publishing, and maintenance windows by exact account, process, path, hash, and change record; do not broadly exclude all administrator activity.
* Validation: Tag a lab web server, modify a benign test page through both an approved deployment and an unapproved lab process, and verify that the tag join and path inventory behave as intended.

#### Sources:

* [MITRE ATT&CK T1491.001 — Internal Defacement](https://attack.mitre.org/techniques/T1491/001/)
* [Microsoft Learn — DeviceInfo table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceinfo-table)
* [Microsoft Learn — DeviceFileEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table)

---

### [[T1491.002]] - External Defacement — Web-content change on an internet-facing web server

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0040-t1491-002-external-web-content-change
> tactic_id:: TA0040
> tactic:: Impact
> technique_id:: T1491.002
> technique_name:: External Defacement
> query_name:: Web-content change on an internet-facing web server
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceInfo, DeviceFileEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, DeviceManualTags, IsInternetFacing, ActionType, FileName, FolderPath, SHA1, InitiatingProcessAccountDomain, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessSHA1
> platforms:: Windows, Linux, IaaS
> entity_mapping:: Host=DeviceName; Account=InitiatingAccount; Process=InitiatingProcessFileName; File=ChangedFile; FileHash=SHA1
> lookback:: 24h events; 7d device inventory
> schedule:: Interactive hunt only; create a frequency-bounded custom-detection variant after deployment allowlisting and inventory validation
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Defender_XDR, MITRE/Impact, External_Defacement, Web_Content

* Detection hypothesis: Creation, modification, or rename of renderable content beneath a web root on a public web server can indicate unauthorized alteration of an internet-visible site.
* ATT&CK mapping rationale: T1491.002 is adversary modification of externally available visual content; the endpoint and inventory evidence establishes a change on an identified public web server, while external page retrieval and content comparison are still required to confirm defacement.
* Telemetry requirements: Defender for Endpoint file events must cover the server and content root. Inventory must use either the exact tag `ExternalWebServer`, or the exact tag `WebServer` together with `IsInternetFacing == true`.
* Surface note: This Defender XDR query uses `Timestamp` and covers host-resident content. Add provider audit logs for sites published from object storage, CDNs, SaaS CMS platforms, or deployment services.

#### KQL hunting starter:

```kql
let ExternalWebServers =
    DeviceInfo
    | where Timestamp >= ago(7d)
    | summarize arg_max(Timestamp, *) by DeviceId
    | where DeviceManualTags has_cs "ExternalWebServer"
        or (IsInternetFacing == true and DeviceManualTags has_cs "WebServer")
    | project DeviceId, InventoryDeviceName=DeviceName,
        InventoryTags=DeviceManualTags, InventoryIsInternetFacing=IsInternetFacing;
DeviceFileEvents
| where Timestamp >= ago(24h)
| where ActionType in~ ("FileCreated", "FileModified", "FileRenamed")
| extend LowerFolder=tolower(FolderPath)
| where LowerFolder contains @"\inetpub\wwwroot"
    or LowerFolder contains "/var/www/"
    or LowerFolder contains "/srv/www/"
| where FileName matches regex @"(?i)\.(html?|aspx?|php|jsp|js|css|svg)$"
| join kind=inner ExternalWebServers on DeviceId
| extend InitiatingAccount=iff(isempty(InitiatingProcessAccountDomain),
        InitiatingProcessAccountName,
        strcat(InitiatingProcessAccountDomain, "\\", InitiatingProcessAccountName)),
    ChangedFile=strcat(FolderPath, "/", FileName)
| project Timestamp, DeviceId, DeviceName, InventoryDeviceName,
    InventoryTags, InventoryIsInternetFacing, ActionType, ChangedFile,
    FileName, FolderPath, SHA1, InitiatingAccount,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessSHA1
| order by Timestamp desc
```

#### How it works:

The query selects latest-state devices explicitly tagged as external web servers, or tagged web servers assessed as internet-facing, and joins them to file changes in common web-content roots.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `InitiatingAccount` to Account, `InitiatingProcessFileName` to Process, `ChangedFile` to File, and `SHA1` to FileHash.
* Triage: Compare the changed artifact and deployed page with known-good versions, inspect the initiating process and access path, review web-server and WAF logs, search for web shells or stolen deployment credentials, and assess cache or CDN propagation.
* Tuning and false positives: Allowlist approved pipelines, CMS publishers, package upgrades, blue-green releases, and emergency content changes with exact identity, signer, path, hash, repository, and change-window context.
* Validation: On a designated non-production site, change a harmless test page through approved and unapproved lab paths, verify inventory classification, and confirm external content only from an authorized test client.

#### Sources:

* [MITRE ATT&CK T1491.002 — External Defacement](https://attack.mitre.org/techniques/T1491/002/)
* [Microsoft Learn — DeviceInfo table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceinfo-table)
* [Microsoft Learn — DeviceFileEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table)

---

### [[T1496.002]] - Bandwidth Hijacking — Sustained extreme outbound bandwidth from one source

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0040-t1496-002-sustained-outbound-bandwidth
> tactic_id:: TA0040
> tactic:: Impact
> technique_id:: T1496.002
> technique_name:: Bandwidth Hijacking
> query_name:: Sustained extreme outbound bandwidth from one source
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data)
> sentinel_tables:: Source-dependent through _Im_NetworkSession
> asim_schemas:: Network Session
> data_connectors:: Microsoft Sentinel ASIM Network Session-compatible firewall, flow, proxy, or endpoint source with byte counts
> required_columns:: TimeGenerated, EventResult, EventCount, NetworkDirection, SrcIpAddr, SrcHostname, SrcUsername, SrcProcessName, DstIpAddr, DstFQDN, DstPortNumber, NetworkProtocol, SrcBytes, EventVendor, EventProduct
> platforms:: Containers, IaaS, Windows, Linux, macOS, Network
> entity_mapping:: Host=SrcHostname; Account=PrimaryAccount; Process=PrimaryProcess; IP=SrcIpAddr; IP=PrimaryDestinationIp
> lookback:: 24h
> schedule:: Interactive hunt only; create a frequency-bounded scheduled variant after byte-semantics and workload baselines are validated
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Low
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Impact, ASIM, Bandwidth_Hijacking, Resource_Hijacking

* Detection hypothesis: A source sustaining at least ten GiB of successful outbound traffic in three or more fifteen-minute intervals within an hour may be lending its bandwidth to proxyware, a botnet, torrent seeding, or broad scanning.
* ATT&CK mapping rationale: T1496.002 is adversary use of a compromised system's bandwidth for another workload; sustained source-to-destination byte volume measures resource consumption but cannot, by itself, distinguish hijacking from authorized transfer or exfiltration.
* Telemetry requirements: Contributing ASIM Network Session parsers must populate trustworthy source-relative direction and `SrcBytes` as periodic intervalized flow records; parsers without byte counts, endpoint identity, or validated aggregation semantics should be excluded from this hunt.
* Surface note: This workspace query uses `TimeGenerated`. A long-lived session reported only once at close cannot satisfy the three-bin condition and is an expected false negative. The illustrative ten-GiB and three-bin limits are deliberately high starting points, not universal thresholds; baseline by link capacity, workload, geography, parser sampling, and billing model.

#### KQL hunting starter:

```kql
_Im_NetworkSession(starttime=ago(24h), eventresult="Success")
| where NetworkDirection =~ "Outbound"
| where isnotempty(SrcIpAddr) or isnotempty(SrcHostname)
| extend ObservedOutboundBytes=tolong(SrcBytes),
    ObservedEvents=tolong(EventCount)
| where ObservedOutboundBytes > 0
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    BinOutboundBytes=sum(ObservedOutboundBytes),
    BinEventCount=sum(ObservedEvents), DestinationCount=dcount(DstIpAddr),
    PrimaryDestinationIp=take_any(DstIpAddr),
    PrimaryDestinationFqdn=take_any(DstFQDN),
    PrimaryAccount=take_any(SrcUsername), PrimaryProcess=take_any(SrcProcessName),
    DestinationPorts=make_set(DstPortNumber, 20),
    Protocols=make_set(NetworkProtocol, 10),
    Products=make_set(strcat(EventVendor, "/", EventProduct), 10)
    by SrcIpAddr, SrcHostname, TrafficBin=bin(TimeGenerated, 15m)
| where BinOutboundBytes >= 10737418240
| summarize FirstSeen=min(FirstSeen), LastSeen=max(LastSeen),
    HighVolumeBins=count(), TotalOutboundBytes=sum(BinOutboundBytes),
    EventCount=sum(BinEventCount), MaxDestinationsPerBin=max(DestinationCount),
    PrimaryDestinationIp=take_any(PrimaryDestinationIp),
    PrimaryDestinationFqdn=take_any(PrimaryDestinationFqdn),
    PrimaryAccount=take_any(PrimaryAccount), PrimaryProcess=take_any(PrimaryProcess),
    DestinationIps=make_set(PrimaryDestinationIp, 20),
    DestinationFqdns=make_set(PrimaryDestinationFqdn, 20),
    PortSamples=make_set(DestinationPorts, 10),
    ProtocolSamples=make_set(Protocols, 10), ProductSamples=make_set(Products, 10)
    by SrcIpAddr, SrcHostname, HourBucket=bin(TrafficBin, 1h)
| where HighVolumeBins >= 3 and TotalOutboundBytes >= 32212254720
| project TimeGenerated=LastSeen, FirstSeen, HourBucket, SrcIpAddr, SrcHostname,
    PrimaryAccount, PrimaryProcess, PrimaryDestinationIp,
    PrimaryDestinationFqdn, HighVolumeBins, TotalOutboundBytes, EventCount,
    MaxDestinationsPerBin, DestinationIps, DestinationFqdns,
    PortSamples, ProtocolSamples, ProductSamples
| order by TimeGenerated desc
```

#### How it works:

The hunt requires successful outbound sessions with observed source bytes, identifies fifteen-minute intervals above ten GiB, and reports sources that sustain that volume in at least three intervals during an hour.

#### Operationalization:

* Entity mappings: Map `SrcHostname` to Host, `PrimaryAccount` to Account, `PrimaryProcess` to Process, and `SrcIpAddr` plus `PrimaryDestinationIp` to IP entities with source and destination roles.
* Triage: Attribute the source to a workload and owner, inspect destination ownership and reputation, identify the generating process or container, compare with scheduled jobs and billing, and separate proxying, scanning, botnet, torrent, exfiltration, and backup explanations.
* Tuning and false positives: Baseline backups, replication, CDN origins, media delivery, software distribution, data science, disaster recovery, vulnerability scanning, and sanctioned proxies; use per-role percentiles and process or container identity where available.
* Validation: Replay bounded synthetic flow records or perform a rate-limited transfer in an isolated performance lab, verify each parser's `SrcBytes` and `NetworkDirection` semantics, and temporarily lower thresholds instead of consuming production bandwidth.

#### Sources:

* [MITRE ATT&CK T1496.002 — Bandwidth Hijacking](https://attack.mitre.org/techniques/T1496/002/)
* [Microsoft Learn — ASIM Network Session schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-network)

---

### [[T1499.001]] - OS Exhaustion Flood — Repeated Windows TCP/IP ephemeral-port exhaustion events

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0040-t1499-001-windows-port-exhaustion
> tactic_id:: TA0040
> tactic:: Impact
> technique_id:: T1499.001
> technique_name:: OS Exhaustion Flood
> query_name:: Repeated Windows TCP/IP ephemeral-port exhaustion events
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data)
> sentinel_tables:: Event
> asim_schemas:: None
> data_connectors:: Azure Monitor Agent data collection rule for Windows System events
> required_columns:: TimeGenerated, Computer, EventLog, EventID, Source, EventLevelName, RenderedDescription, Message, EventData, _ResourceId
> platforms:: Windows
> entity_mapping:: Host=Computer; AzureResource=_ResourceId
> lookback:: 24h
> schedule:: Interactive hunt only; create a frequency-bounded scheduled variant after confirming event collection and host-specific thresholds
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Impact, Endpoint_DoS, OS_Exhaustion, Windows_TCPIP

* Detection hypothesis: Repeated Windows System events 4227 or 4231 from the TCP/IP provider indicate that a host is exhausting locally available connection endpoints and may be losing the ability to establish new network connections.
* ATT&CK mapping rationale: T1499.001 covers denial of service through exhaustion of OS-managed finite resources, including TCP state; these Windows events establish an exhaustion condition, but do not establish whether an adversarial flood, a connection leak, or legitimate load caused it.
* Telemetry requirements: The Windows System channel, including TCP/IP provider event IDs 4227 and 4231, must be collected into the `Event` table through an applicable Azure Monitor data collection rule.
* Surface note: This workspace query uses `TimeGenerated` and detects Windows outbound ephemeral-port exhaustion rather than inbound SYN/ACK packet patterns. Correlate firewall or flow telemetry, socket state, process ownership, and service availability before assigning a flood cause.

#### KQL hunting starter:

```kql
Event
| where TimeGenerated >= ago(24h)
| where EventLog =~ "System"
| where EventID in (4227, 4231)
| where Source in~ ("Tcpip", "Microsoft-Windows-TCPIP")
    or tolower(Source) contains "tcpip"
| extend EventText=coalesce(RenderedDescription, Message, EventData)
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    ExhaustionEventCount=count(), EventIds=make_set(EventID, 2),
    EventLevels=make_set(EventLevelName, 5), Sources=make_set(Source, 5),
    EventExamples=make_set(substring(EventText, 0, 500), 10)
    by Computer, _ResourceId, TimeBucket=bin(TimeGenerated, 15m)
| where ExhaustionEventCount >= 2
| project TimeGenerated=LastSeen, FirstSeen, TimeBucket, Computer, _ResourceId,
    ExhaustionEventCount, EventIds, EventLevels, Sources, EventExamples
| order by TimeGenerated desc
```

#### How it works:

The hunt selects the two Windows System event IDs Microsoft identifies as clear indicators of port exhaustion and elevates hosts that record the condition at least twice in fifteen minutes.

#### Operationalization:

* Entity mappings: Map `Computer` to Host and `_ResourceId` to AzureResource.
* Triage: Confirm connection failures and service impact, collect `netstat -anobq` or `Get-NetTCPConnection` evidence, identify the process holding the most sockets, inspect TIME_WAIT and BOUND states, and correlate inbound floods, outbound scanning, proxying, malware, and application errors.
* Tuning and false positives: Baseline high-connection web tiers, proxies, scanners, load generators, NAT-heavy services, faulty retry loops, and known port leaks; tune by device role and maintenance window without suppressing repeated unexplained exhaustion.
* Validation: In an isolated lab, generate a bounded connection workload under performance-test controls or replay synthetic event records; do not intentionally exhaust production hosts.

#### Sources:

* [MITRE ATT&CK T1499.001 — OS Exhaustion Flood](https://attack.mitre.org/techniques/T1499/001/)
* [Microsoft Learn — Troubleshoot TCP/IP port exhaustion](https://learn.microsoft.com/en-us/troubleshoot/windows-client/networking/tcp-ip-port-exhaustion-troubleshooting)
* [Microsoft Learn — Event table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/event)

---

### [[T1561.001]] - Disk Content Wipe — Explicit whole-disk or volume wipe command

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0040-t1561-001-explicit-disk-wipe-command
> tactic_id:: TA0040
> tactic:: Impact
> technique_id:: T1561.001
> technique_name:: Disk Content Wipe
> query_name:: Explicit whole-disk or volume wipe command
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel, ProcessTokenElevation, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName, ReportId
> platforms:: Windows, Linux, macOS
> entity_mapping:: Host=DeviceName; Account=ImpactAccount; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt only; create a short event-time-bounded rule after approved provisioning and maintenance workflows are modeled
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Impact, Disk_Wipe, Clear_Disk, Wipefs, Block_Device, Destructive_Command

* Detection hypothesis: A process launched with a utility-and-argument combination that performs a full volume format, secure device erase, destructive write test, or whole-device sector discard may represent destructive disk content wiping.
* ATT&CK mapping rationale: T1561.001 covers overwriting arbitrary disk content rather than deleting individual files or only removing disk structures. Each selected form requires a content-erasing option together with a volume or block-device target; Clear-Disk, DiskPart clean, wipefs, and partition-table zap forms covered by T1561.002 are deliberately excluded.
* Telemetry requirements: Defender process creation must preserve full command lines for PowerShell Format-Volume, Windows format, blkdiscard, NVMe or ATA secure erase, badblocks, or macOS diskutil, plus actor, elevation, hash, and parent context.
* Surface note: The event proves a destructive command was attempted, not that it completed or targeted a production disk. Provisioning, reimaging, media sanitization, lab automation, and decommissioning can be authorized.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| extend NormalizedCommand=tolower(ProcessCommandLine)
| extend WipeMethod=case(
    FileName in~ ("powershell.exe", "pwsh.exe", "powershell", "pwsh")
        and NormalizedCommand contains "format-volume"
        and NormalizedCommand matches regex @"(?i)(?:^|\s)-full(?:\s|$)"
        and NormalizedCommand !contains "-whatif",
        "PowerShell full volume format",
    FileName in~ ("format.com", "format.exe")
        and NormalizedCommand matches regex @"(?i)(?:^|\s)[a-z]:(?:\s|$)"
        and NormalizedCommand contains "/p:"
        and NormalizedCommand matches regex @"(?i)/p:\d+(?:\s|$)",
        "Windows sector-overwrite format",
    FileName =~ "blkdiscard"
        and NormalizedCommand !contains "--dry-run"
        and NormalizedCommand matches regex
            @"(?i)(?:^|\s)/dev/(?:sd[a-z]|vd[a-z]|xvd[a-z]|nvme\d+n\d+)(?:p\d+)?(?:\s|$)",
        "Whole-device sector discard",
    FileName =~ "nvme"
        and NormalizedCommand matches regex @"(?i)(?:^|\s)format(?:\s|$)"
        and NormalizedCommand matches regex
            @"(?i)(?:--ses(?:=|\s+)[12]|(?:^|\s)-s\s+[12])"
        and NormalizedCommand matches regex
            @"(?i)(?:^|\s)/dev/nvme\d+n\d+(?:\s|$)",
        "NVMe secure or cryptographic erase",
    FileName =~ "hdparm"
        and NormalizedCommand has_any ("--security-erase", "--security-erase-enhanced")
        and NormalizedCommand matches regex
            @"(?i)(?:^|\s)/dev/(?:sd[a-z]|vd[a-z]|xvd[a-z])(?:\s|$)",
        "ATA security erase",
    FileName =~ "badblocks"
        and NormalizedCommand matches regex @"(?i)(?:^|\s)-[a-z]*w[a-z]*(?:\s|$)"
        and NormalizedCommand matches regex
            @"(?i)(?:^|\s)/dev/(?:sd[a-z]|vd[a-z]|xvd[a-z]|nvme\d+n\d+)(?:p\d+)?(?:\s|$)",
        "Destructive block-device write test",
    FileName =~ "diskutil"
        and NormalizedCommand matches regex @"(?i)\bsecureerase\b",
        "macOS secure disk erase",
    "")
| where isnotempty(WipeMethod)
| extend WipeTarget=case(
    FileName in~ ("format.com", "format.exe"),
        extract(@"(?i)(?:^|\s)([a-z]:)(?:\s|$)", 1, ProcessCommandLine),
    extract(@"(?i)(/dev/[^\s]+)", 1, ProcessCommandLine))
| extend ImpactAccount=iff(isnotempty(AccountDomain),
    strcat(AccountDomain, "\\", AccountName), AccountName)
| project Timestamp, DeviceId, DeviceName, ImpactAccount, AccountSid,
    FileName, FolderPath, ProcessCommandLine, WipeMethod, WipeTarget,
    ProcessId, ProcessIntegrityLevel, ProcessTokenElevation, SHA1,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessAccountName, ReportId
| order by Timestamp desc
```

#### How it works:

The hunt binds known storage utilities to content-erasing switches and concrete volume or whole-device syntax, labels the wipe mechanism, excludes PowerShell WhatIf and blkdiscard dry runs, and avoids the structure-only forms already covered by T1561.002.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `ImpactAccount` to Account, utility name to Process, and SHA1 to FileHash; retain `WipeTarget` as a custom disk or volume detail.
* Triage: Isolate the host when appropriate, preserve volatile evidence, confirm the exact target and command result, inspect elevation and ancestry, review storage and management logs, identify concurrent destructive activity, and engage recovery procedures.
* Tuning and false positives: Model provisioning, deployment, reimaging, decommissioning, secure erasure, storage support, lab automation, and incident-response workflows by signed hash, parent, account, host role, target, ticket, and maintenance window.
* Validation: Use only disposable virtual disks on isolated test systems, verify one non-destructive simulation or approved wipe form per platform, and never exercise the query against production storage.

#### Sources:

* [MITRE ATT&CK T1561.001 — Disk Content Wipe](https://attack.mitre.org/techniques/T1561/001/)
* [Microsoft Learn — DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
* [Microsoft Learn — Format-Volume](https://learn.microsoft.com/en-us/powershell/module/storage/format-volume)
* [Microsoft Learn — format command](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/format)

---

### [[T1499.002]] - Service Exhaustion Flood — Burst of IIS concurrency or request-queue exhaustion responses

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0040-t1499-002-iis-service-exhaustion-responses
> tactic_id:: TA0040
> tactic:: Impact
> technique_id:: T1499.002
> technique_name:: Service Exhaustion Flood
> query_name:: Burst of IIS concurrency or request-queue exhaustion responses
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data)
> sentinel_tables:: W3CIISLog
> asim_schemas:: None
> data_connectors:: Azure Monitor Agent data collection rule for IIS logs
> required_columns:: TimeGenerated, Computer, cIP, csHost, csMethod, csUriStem, csUserAgent, csUserName, scStatus, scSubStatus, TimeTaken, sIP, sPort, sSiteName, _ResourceId
> platforms:: Windows, IIS
> entity_mapping:: Host=Computer; IP=PrimaryClientIp; AzureResource=_ResourceId
> lookback:: 24h
> schedule:: Interactive hunt only; derive per-site thresholds and add a cadence-plus-ingestion-delay final filter before scheduled-rule conversion
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Impact, Endpoint_DoS, Service_Exhaustion, IIS, HTTP_503

* Detection hypothesis: A short burst of IIS 503.2, 503.3, or 503.4 responses establishes that concurrent-request, ASP.NET queue, or FastCGI queue capacity was exhausted and may reflect a service-exhaustion flood.
* ATT&CK mapping rationale: T1499.002 exhausts a target service with requests. These IIS substatus codes identify service-level concurrency or queue exhaustion, while the frequency threshold identifies a burst rather than treating an isolated rejection as a flood.
* Telemetry requirements: IIS W3C logs must include status and substatus fields and be collected by an Azure Monitor Agent data collection rule into `W3CIISLog` with client, host, site, URI, method, user-agent, and resource context.
* Surface note: The query proves an IIS exhaustion condition but not adversarial causation or total outage. Legitimate flash traffic, low configured limits, slow dependencies, application defects, load tests, and capacity incidents can generate identical responses.

#### KQL hunting starter:

```kql
let Lookback = 24h;
let MinimumExhaustionResponses = 20;
W3CIISLog
| where TimeGenerated >= ago(Lookback)
| where scStatus == "503" and scSubStatus in ("2", "3", "4")
| extend ExhaustionReason=case(
    scSubStatus == "2", "Concurrent request limit exceeded",
    scSubStatus == "3", "ASP.NET queue full",
    "FastCGI queue full")
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    ExhaustionResponseCount=count(), ClientIpCount=dcount(cIP),
    PrimaryClientIp=take_any(cIP), ClientIps=make_set(cIP, 100),
    UriCount=dcount(csUriStem), Uris=make_set(csUriStem, 100),
    Methods=make_set(csMethod, 10), UserAgents=make_set(csUserAgent, 30),
    AuthenticatedUsers=make_set(csUserName, 30),
    ExhaustionReasons=make_set(ExhaustionReason, 3),
    SubstatusCodes=make_set(scSubStatus, 3),
    ServerIps=make_set(sIP, 10), ServerPorts=make_set(sPort, 10),
    MaximumTimeTaken=max(TimeTaken)
    by Computer, _ResourceId, csHost, sSiteName,
        TimeBucket=bin(TimeGenerated, 5m)
| where ExhaustionResponseCount >= MinimumExhaustionResponses
| project TimeGenerated=LastSeen, FirstSeen, TimeBucket, Computer,
    _ResourceId, csHost, sSiteName, PrimaryClientIp, ClientIpCount,
    ClientIps, ExhaustionResponseCount, ExhaustionReasons, SubstatusCodes,
    UriCount, Uris, Methods, UserAgents, AuthenticatedUsers,
    ServerIps, ServerPorts, MaximumTimeTaken
| order by TimeGenerated desc
```

#### How it works:

The hunt selects only IIS substatuses that explicitly represent concurrency or request-queue exhaustion, aggregates them into five-minute site windows, requires at least twenty exhaustion responses, and preserves source diversity, targets, methods, agents, users, latency, and Azure resource context.

#### Operationalization:

* Entity mappings: Map `Computer` to Host, scalar `PrimaryClientIp` to IP, and `_ResourceId` to AzureResource; retain all source IPs and requested URIs for investigation.
* Triage: Confirm user-visible service impact and configured queue limits, inspect source concentration and distribution, request paths and methods, reverse-proxy and WAF telemetry, application-pool health, dependency latency, autoscale state, and whether traffic was load testing or an approved event.
* Tuning and false positives: Establish per-site and per-application baselines for expected bursts, health probes, crawlers, load tests, promotions, small queue limits, slow backends, and deployment windows; tune response and source-diversity thresholds without suppressing unexplained exhaustion.
* Validation: In an isolated IIS performance environment, replay bounded synthetic requests under load-test controls until a documented queue threshold is reached, verify 503 substatus collection and aggregation, and do not intentionally exhaust production services.

#### Sources:

* [MITRE ATT&CK T1499.002 — Service Exhaustion Flood](https://attack.mitre.org/techniques/T1499/002/)
* [Microsoft Learn — W3CIISLog table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/w3ciislog)
* [Microsoft Learn — IIS HTTP status code overview](https://learn.microsoft.com/en-us/troubleshoot/developer/webapps/iis/health-diagnostic-performance/http-status-code)
* [Microsoft Learn — Collect IIS logs with Azure Monitor](https://learn.microsoft.com/en-us/azure/azure-monitor/vm/data-collection-iis)
