# TA0009 - Collection

[[00_Master_KQL_Index|← Master KQL Index]]

> Purpose: Behavior-based Microsoft Sentinel hunting starters for data acquisition and staging before exfiltration or impact, mapped to ATT&CK Enterprise v19.2. Coverage is selective; every example is a hunting starter, is syntax reviewed, and requires the stated connector, local thresholds, and tenant validation.

---

### [[T1560.001]] - Archive via Utility — Archive utility collecting user or business data

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0009-t1560-001-archive-utility-collection
> tactic_id:: TA0009
> tactic:: Collection
> technique_id:: T1560.001
> technique_name:: Archive via Utility
> query_name:: Archive utility collecting user or business data
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: Timestamp, DeviceId, DeviceName, FileName, ProcessCommandLine, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
> platforms:: Windows, Linux, macOS
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Manual hunt; 1h custom-detection candidate after validation
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Collection, Archive

* Detection hypothesis: Archive utilities targeting profile, mail, document, source-code, or shared-data paths can indicate adversary preparation of collected data.
* ATT&CK mapping rationale: T1560.001 specifically covers compression or packaging with an archive utility before data transfer.
* Telemetry requirements: Defender for Endpoint process creation events with complete command lines across relevant operating systems.
* Surface note: This query runs in Defender XDR Advanced Hunting and uses `Timestamp`; its value comes from sensitive path arguments, unusual parentage, and user or host rarity.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where FileName in~ ("7z.exe", "7za.exe", "rar.exe", "winrar.exe", "tar.exe", "zip", "tar", "gzip", "ditto")
    or (FileName in~ ("powershell.exe", "pwsh.exe") and ProcessCommandLine has "Compress-Archive")
| where ProcessCommandLine has_any ("\\Users\\", "/Users/", "/home/", "Documents", "Desktop", "Downloads", "AppData", "Mail", "OneDrive", "SharePoint", "wwwroot", "source", "repos")
| project Timestamp, DeviceId, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
| order by Timestamp desc
```

#### How it works:

The query selects native and third-party archive tools, then requires command-line evidence that a user or business-data location was supplied.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `AccountName` to Account, `FileName` to Process, and `SHA1` to FileHash.
* Triage: Recover the archive path and contents, inspect parent and sibling processes, identify data owners, and correlate with subsequent network or removable-media activity.
* Tuning and false positives: Baseline backup, build, packaging, log-rotation, and help-desk workflows; add high-value paths and remove routine archive commands by exact signer and parent.
* Validation: Create a benign archive from test documents on each supported platform and confirm the expected utility and command line are captured.

#### Sources:

* [MITRE ATT&CK T1560.001 — Archive via Utility](https://attack.mitre.org/techniques/T1560/001/)
* [Microsoft Learn — DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

---

### [[T1074.001]] - Local Data Staging — Staging-file burst in shared or temporary paths

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0009-t1074-001-local-staging-file-burst
> tactic_id:: TA0009
> tactic:: Collection
> technique_id:: T1074.001
> technique_name:: Local Data Staging
> query_name:: Staging-file burst in shared or temporary paths
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceFileEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: Timestamp, ActionType, DeviceId, DeviceName, FileName, FolderPath, FileSize, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName, SHA1
> platforms:: Windows, Linux, macOS
> entity_mapping:: Host=DeviceName; Account=InitiatingProcessAccountName; Process=InitiatingProcessFileName; File=Files
> lookback:: 24h
> schedule:: Manual hunt; 15m custom-detection candidate after validation
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Collection, Staging

* Detection hypothesis: A process rapidly creating several archives, database copies, or dump files in broadly writable staging paths may be consolidating collected data.
* ATT&CK mapping rationale: T1074.001 covers placement of collected data in a local staging location before another operation.
* Telemetry requirements: Defender for Endpoint file events with file sizes and initiating-process context.
* Surface note: This Defender XDR query uses `Timestamp`; the path and extension lists are cross-platform starting points that need tenant-specific formats.

#### KQL hunting starter:

```kql
DeviceFileEvents
| where Timestamp >= ago(24h)
| where ActionType == "FileCreated"
| where FileName matches regex @"(?i)\.(zip|7z|rar|tar|gz|tgz|cab|pst|ost|db|sqlite|bak|dump)$"
| where FolderPath has_any ("\\Windows\\Temp", "\\Users\\Public", "\\ProgramData", "\\AppData\\Local\\Temp", "/tmp/", "/var/tmp/", "/Users/Shared/")
| summarize
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp),
    FileCount = dcount(strcat(FolderPath, "\\", FileName)),
    TotalBytes = sum(FileSize),
    Files = make_set(strcat(FolderPath, "\\", FileName), 30),
    CommandLines = make_set(InitiatingProcessCommandLine, 10)
    by DeviceId, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, TimeBucket = bin(Timestamp, 15m)
| where FileCount >= 5 or TotalBytes >= 52428800
| project Timestamp = LastSeen, FirstSeen, TimeBucket, DeviceId, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, FileCount, TotalBytes, Files, CommandLines
| order by Timestamp desc
```

#### How it works:

The hunt filters file creation to likely staging formats and writable locations, then flags a burst of at least five distinct files or fifty megabytes per process and device.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, the initiating account to Account, the initiating file to Process, and values in `Files` to File.
* Triage: Inspect file contents and ownership, parent process, source files, compression activity, destination permissions, and any subsequent upload or deletion.
* Tuning and false positives: Exclude approved backup, browser, installer, database-maintenance, software-build, and support bundles by process, path, signer, and schedule.
* Validation: Generate multiple benign archives or database exports into a lab temporary directory and confirm size and initiating-process fields are populated.

#### Sources:

* [MITRE ATT&CK T1074.001 — Local Data Staging](https://attack.mitre.org/techniques/T1074/001/)
* [Microsoft Learn — DeviceFileEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table)

---

### [[T1113]] - Screen Capture — Screen-capture utility or scripted capture

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0009-t1113-screen-capture-process
> tactic_id:: TA0009
> tactic:: Collection
> technique_id:: T1113
> technique_name:: Screen Capture
> query_name:: Screen-capture utility or scripted capture
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: Timestamp, DeviceId, DeviceName, FileName, ProcessCommandLine, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
> platforms:: Windows, Linux, macOS
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Manual hunt; 1h custom-detection candidate after validation
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Collection, Screen_Capture

* Detection hypothesis: Native screenshot tools or scriptable graphics APIs launched from shells, interpreters, or unusual parents may be collecting screen content.
* ATT&CK mapping rationale: Capturing a desktop or application image is the behavior defined by T1113.
* Telemetry requirements: Cross-platform process creation telemetry and command-line capture from Defender for Endpoint.
* Surface note: This Defender XDR query uses `Timestamp`; prioritize command-line capture, headless execution, automation, and suspicious parent processes.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where
    FileName in~ ("snippingtool.exe", "psr.exe", "screencapture", "gnome-screenshot", "scrot", "import")
    or ProcessCommandLine has_any ("CopyFromScreen", "Graphics.CopyFromScreen", "ImageGrab.grab", "screencapture -x", "gnome-screenshot", "scrot ")
| project Timestamp, DeviceId, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
| order by Timestamp desc
```

#### How it works:

The query combines well-known screenshot executable names with script and API strings that commonly appear in command lines for automated screen capture.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `AccountName` to Account, `FileName` to Process, and `SHA1` to FileHash.
* Triage: Determine whether a human was present, locate the output image, inspect the parent process and script, and correlate with archive or network-transfer activity.
* Tuning and false positives: Baseline accessibility, user-support, testing, documentation, and collaboration workflows; increase priority for service accounts, servers, and noninteractive parents.
* Validation: Capture a screenshot through an approved native tool and a benign lab script and verify both detection paths.

#### Sources:

* [MITRE ATT&CK T1113 — Screen Capture](https://attack.mitre.org/techniques/T1113/)
* [Microsoft Learn — DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

---

### [[T1114.003]] - Email Forwarding Rule — Mailbox rule forwarding or redirecting messages

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0009-t1114-003-mail-forwarding-rule
> tactic_id:: TA0009
> tactic:: Collection
> technique_id:: T1114.003
> technique_name:: Email Forwarding Rule
> query_name:: Mailbox rule forwarding or redirecting messages
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data)
> sentinel_tables:: OfficeActivity
> asim_schemas:: None
> data_connectors:: Microsoft 365
> required_columns:: TimeGenerated, OfficeWorkload, Operation, UserId, ClientIP, Parameters, ResultStatus, UserAgent
> platforms:: Microsoft 365
> entity_mapping:: Account=UserId; IP=ClientIP
> lookback:: 7d
> schedule:: 1h
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Collection, Exchange

* Detection hypothesis: Creation or modification of an inbox rule that forwards, redirects, or forwards messages as attachments can provide persistent collection of mailbox content.
* ATT&CK mapping rationale: T1114.003 explicitly covers adversary-created email forwarding rules.
* Telemetry requirements: Exchange Online audit records collected in `OfficeActivity`, including operation parameters.
* Surface note: `Parameters` formatting can vary with audit record type; retain the raw value and validate key names observed in the tenant.

#### KQL hunting starter:

```kql
OfficeActivity
| where TimeGenerated >= ago(7d)
| where OfficeWorkload =~ "Exchange"
| where Operation in~ ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules")
| where Parameters has_any ("ForwardTo", "RedirectTo", "ForwardAsAttachmentTo")
| project TimeGenerated, UserId, ClientIP, Operation, ResultStatus, Parameters, UserAgent, OfficeWorkload
| order by TimeGenerated desc
```

#### How it works:

The query filters Exchange rule-management operations and requires forwarding-related parameter names, preserving the full parameter payload for recipient review.

#### Operationalization:

* Entity mappings: Map `UserId` to Account and `ClientIP` to IP.
* Triage: Extract forwarding recipients, check whether they are external, validate the actor and source IP, review sign-ins and OAuth grants, and inspect affected mailbox messages.
* Tuning and false positives: Exclude approved shared-mailbox, ticketing, journaling, and migration rules only when the exact mailbox, recipient, and change process are documented.
* Validation: Create and remove a benign forwarding rule in a test mailbox and verify the operation name and parameter serialization.

#### Sources:

* [MITRE ATT&CK T1114.003 — Email Forwarding Rule](https://attack.mitre.org/techniques/T1114/003/)
* [Microsoft Learn — OfficeActivity table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity)

---

### [[T1530]] - Data from Cloud Storage — High-volume SharePoint or OneDrive downloads

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0009-t1530-cloud-storage-download-volume
> tactic_id:: TA0009
> tactic:: Collection
> technique_id:: T1530
> technique_name:: Data from Cloud Storage
> query_name:: High-volume SharePoint or OneDrive downloads
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data)
> sentinel_tables:: OfficeActivity
> asim_schemas:: None
> data_connectors:: Microsoft 365
> required_columns:: TimeGenerated, OfficeWorkload, Operation, UserId, ClientIP, Site_Url, SourceFileName, SourceRelativeUrl, UserAgent
> platforms:: Microsoft 365
> entity_mapping:: Account=UserId; IP=ClientIP; File=Files
> lookback:: 24h
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Collection, SharePoint, OneDrive

* Detection hypothesis: A user and IP downloading many distinct files from SharePoint or OneDrive in a short window can indicate bulk cloud-data collection.
* ATT&CK mapping rationale: T1530 covers access to data stored in cloud services, including object and collaboration storage.
* Telemetry requirements: SharePoint and OneDrive unified audit events in `OfficeActivity`.
* Surface note: Audit records do not consistently include byte counts, so this hunt uses distinct file and site counts as volume proxies.

#### KQL hunting starter:

```kql
OfficeActivity
| where TimeGenerated >= ago(24h)
| where OfficeWorkload in~ ("SharePoint", "OneDrive")
| where Operation in~ ("FileDownloaded", "FileSyncDownloadedFull")
| extend FilePath = strcat(SourceRelativeUrl, "/", SourceFileName)
| summarize
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    FileCount = dcount(FilePath),
    SiteCount = dcount(Site_Url),
    Files = make_set(FilePath, 40),
    Sites = make_set(Site_Url, 15),
    UserAgents = make_set(UserAgent, 10)
    by UserId, ClientIP, TimeBucket = bin(TimeGenerated, 15m)
| where FileCount >= 50 or SiteCount >= 5
| project TimeGenerated = LastSeen, FirstSeen, TimeBucket, UserId, ClientIP, FileCount, SiteCount, Files, Sites, UserAgents
| order by TimeGenerated desc
```

#### How it works:

The query groups cloud-file download events by user, client IP, and fifteen-minute window, then surfaces high file volume or traversal across several sites.

#### Operationalization:

* Entity mappings: Map `UserId` to Account, `ClientIP` to IP, and values in `Files` to File.
* Triage: Review device and sign-in risk, source geography, file sensitivity, sharing state, OAuth applications, sync-client behavior, and subsequent external transfer.
* Tuning and false positives: Baseline OneDrive sync, migration, eDiscovery, backup, legal, and data-science workflows by account, client, and time window.
* Validation: Download a controlled test set from a lab SharePoint site and confirm operations, paths, and identity fields are represented as expected.

#### Sources:

* [MITRE ATT&CK T1530 — Data from Cloud Storage](https://attack.mitre.org/techniques/T1530/)
* [Microsoft Learn — OfficeActivity table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity)

---

### [[T1115]] - Clipboard Data — Script or utility reading clipboard contents

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0009-t1115-clipboard-command
> tactic_id:: TA0009
> tactic:: Collection
> technique_id:: T1115
> technique_name:: Clipboard Data
> query_name:: Script or utility reading clipboard contents
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: Timestamp, DeviceId, DeviceName, FileName, ProcessCommandLine, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
> platforms:: Windows, Linux, macOS
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Manual hunt; 1h custom-detection candidate after validation
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Collection, Clipboard

* Detection hypothesis: Command-line access to clipboard APIs or utilities from a script interpreter can indicate collection of passwords, tokens, or copied business data.
* ATT&CK mapping rationale: Reading clipboard content is the behavior described by T1115.
* Telemetry requirements: Defender for Endpoint process events with command-line visibility across desktops and servers.
* Surface note: This Defender XDR query uses `Timestamp`; GUI applications can read the clipboard without exposing an informative command line, so this covers explicit utility and script use only.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where
    FileName in~ ("xclip", "xsel", "pbpaste")
    or ProcessCommandLine has_any ("Get-Clipboard", "System.Windows.Forms.Clipboard", "Windows.ApplicationModel.DataTransfer.Clipboard", "pyperclip.paste", "xclip -selection clipboard", "xsel --clipboard", "pbpaste")
| project Timestamp, DeviceId, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
| order by Timestamp desc
```

#### How it works:

The hunt combines platform clipboard utilities with common PowerShell, .NET, Python, X11, and macOS clipboard-read strings.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `AccountName` to Account, `FileName` to Process, and `SHA1` to FileHash.
* Triage: Inspect the full script and output destination, interactive-user context, parent process, nearby credential access, and any archive or upload operation.
* Tuning and false positives: Exclude approved automation, password-manager integration, desktop utilities, CI test tooling, and accessibility software using exact scripts and signers.
* Validation: Run a benign clipboard read on each supported platform and confirm the utility or script string is visible in process telemetry.

#### Sources:

* [MITRE ATT&CK T1115 — Clipboard Data](https://attack.mitre.org/techniques/T1115/)
* [Microsoft Learn — DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

---

### [[T1005]] - Data from Local System — Command-line access to sensitive local data

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0009-t1005-sensitive-local-data-command
> tactic_id:: TA0009
> tactic:: Collection
> technique_id:: T1005
> technique_name:: Data from Local System
> query_name:: Command-line access to sensitive local data
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: Timestamp, DeviceId, DeviceName, FileName, ProcessCommandLine, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
> platforms:: Windows, Linux, macOS
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Manual hunt; 1h custom-detection candidate after validation
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Low
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Collection, Local_Data

* Detection hypothesis: Shell and file-copy utilities explicitly targeting browser data, mail stores, SSH material, cloud credentials, or local databases may reveal local collection.
* ATT&CK mapping rationale: T1005 covers adversary collection of files and other data already present on a compromised system.
* Telemetry requirements: Defender for Endpoint process events with full command lines.
* Surface note: This Defender XDR query uses `Timestamp`; path strings indicate access intent rather than proof of a successful read.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "robocopy.exe", "xcopy.exe", "cp", "rsync", "tar", "find")
| where ProcessCommandLine has_any ("Login Data", "Cookies", "History", "Local State", ".ssh", "id_rsa", ".aws", "credentials", ".azure", "TokenCache", ".kube", "config", ".pst", ".ost", ".sqlite", ".db")
| project Timestamp, DeviceId, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
| order by Timestamp desc
```

#### How it works:

The query requires both a general-purpose shell or file utility and a command-line reference to a locally stored high-value data category.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `AccountName` to Account, `FileName` to Process, and `SHA1` to FileHash.
* Triage: Resolve the exact file paths, access success, process ancestry, user authorization, output location, and follow-on compression or transfer.
* Tuning and false positives: Tune known backup, migration, browser support, developer, and security tools; prioritize service accounts, servers, and unexpected parent processes.
* Validation: Copy a benign test browser database or SSH test file in a lab and verify the command line is retained without collecting real secrets.

#### Sources:

* [MITRE ATT&CK T1005 — Data from Local System](https://attack.mitre.org/techniques/T1005/)
* [Microsoft Learn — DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

---

### [[T1039]] - Data from Network Shared Drive — Sensitive-file access across network shares

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0009-t1039-sensitive-share-access
> tactic_id:: TA0009
> tactic:: Collection
> technique_id:: T1039
> technique_name:: Data from Network Shared Drive
> query_name:: Sensitive-file access across network shares
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data)
> sentinel_tables:: SecurityEvent
> asim_schemas:: None
> data_connectors:: Windows Security Events via AMA
> required_columns:: TimeGenerated, EventID, Computer, Account, IpAddress, ShareName, RelativeTargetName, AccessMask
> platforms:: Windows
> entity_mapping:: Host=Computer; Account=Account; IP=IpAddress; File=Files
> lookback:: 24h
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Collection, Network_Share

* Detection hypothesis: One account and source enumerating or accessing many document, database, archive, or mail files across a network share can indicate collection from shared storage.
* ATT&CK mapping rationale: T1039 covers data obtained from network shared drives; event 5145 provides share and relative-file access evidence.
* Telemetry requirements: Detailed File Share auditing and Security event 5145 on file servers.
* Surface note: Event 5145 records access checks and can be high volume; deploy initially as a hunt and scope to sensitive shares or file extensions.

#### KQL hunting starter:

```kql
SecurityEvent
| where TimeGenerated >= ago(24h)
| where EventID == 5145
| where RelativeTargetName matches regex @"(?i)\.(docx?|xlsx?|pptx?|pdf|csv|pst|ost|sql|db|sqlite|bak|zip|7z|rar)$"
| summarize
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    FileCount = dcount(RelativeTargetName),
    ShareCount = dcount(ShareName),
    Files = make_set(RelativeTargetName, 40),
    Shares = make_set(ShareName, 15),
    TargetHosts = make_set(Computer, 10)
    by Account, IpAddress, TimeBucket = bin(TimeGenerated, 15m)
| where FileCount >= 40 or ShareCount >= 4
| project TimeGenerated = LastSeen, FirstSeen, TimeBucket, Account, IpAddress, FileCount, ShareCount, Shares, Files, TargetHosts
| order by TimeGenerated desc
```

#### How it works:

The hunt filters share-access events to commonly valuable file formats and measures distinct files and shares accessed by an account and source address.

#### Operationalization:

* Entity mappings: Map `Account` to Account, `IpAddress` to IP, target values to Host, and `Files` values to File.
* Triage: Verify access rights and business need, inspect the source host and process, determine whether reads succeeded, and correlate with local staging or exfiltration.
* Tuning and false positives: Scope to sensitive file servers and shares; baseline search indexing, backup, antivirus, migration, eDiscovery, and document-management accounts.
* Validation: Access a controlled set of test documents over SMB and verify event 5145 fields, thresholds, and source attribution.

#### Sources:

* [MITRE ATT&CK T1039 — Data from Network Shared Drive](https://attack.mitre.org/techniques/T1039/)
* [Microsoft Learn — SecurityEvent table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent)

---

### [[T1074.002]] - Remote Data Staging — Remote source writes a high-volume file set to one shared destination

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0009-t1074-002-remote-share-staging-burst
> tactic_id:: TA0009
> tactic:: Collection
> technique_id:: T1074.002
> technique_name:: Remote Data Staging
> query_name:: Remote source writes a high-volume file set to one shared destination
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceFileEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, FileName, FolderPath, FileSize, RequestProtocol, RequestSourceIP, RequestAccountName, RequestAccountDomain, ShareName, InitiatingProcessFileName
> platforms:: Windows, Linux
> entity_mapping:: Host=DeviceName; IP=RequestSourceIP; Account=RequestAccountName; File=Files
> lookback:: 7d
> schedule:: Interactive hunt only; bound the active window before custom-detection conversion
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Collection, Remote_Staging, SMB, NFS

* Detection hypothesis: One remote system writing a large, diverse set of files into a central share in a short period can indicate collection from multiple systems being staged before exfiltration.
* ATT&CK mapping rationale: T1074.002 describes centralizing collected data on a remote system; `RequestProtocol`, `RequestSourceIP`, and `ShareName` establish that the destination file activity was remotely initiated rather than merely local staging.
* Telemetry requirements: Defender for Endpoint file telemetry on the destination file server must populate remote-request fields and file size for SMB or NFS activity.
* Surface note: This Defender XDR query uses `Timestamp`. Remote-request attribution and `FileSize` completeness vary by operating system, protocol, sensor version, and file operation.

#### KQL hunting starter:

```kql
DeviceFileEvents
| where Timestamp >= ago(7d)
| where ActionType in~ ("FileCreated", "FileModified", "FileRenamed")
| where RequestProtocol in~ ("SMB", "NFS")
| where isnotempty(RequestSourceIP) and isnotempty(ShareName)
| extend TimeBucket=bin(Timestamp, 15m), FilePath=strcat(FolderPath, "/", FileName)
| summarize FileFirstSeen=min(Timestamp), FileLastSeen=max(Timestamp),
    FileEventCount=count(), FileBytes=max(FileSize),
    InitiatingProcess=take_any(InitiatingProcessFileName)
    by DeviceId, DeviceName, RequestSourceIP, RequestAccountDomain,
        RequestAccountName, ShareName, RequestProtocol, TimeBucket,
        FilePath, FolderPath, FileName
| summarize FirstSeen=min(FileFirstSeen), LastSeen=max(FileLastSeen),
    SourceFileEventCount=sum(FileEventCount), DistinctFileCount=count(),
    TotalFileBytes=sum(FileBytes), Files=make_set(FileName, 50),
    Paths=make_set(FolderPath, 30), InitiatingProcesses=make_set(InitiatingProcess, 20)
    by DeviceId, DeviceName, RequestSourceIP, RequestAccountDomain,
        RequestAccountName, ShareName, RequestProtocol, TimeBucket
| where DistinctFileCount >= 50 or TotalFileBytes >= 524288000
| project Timestamp=LastSeen, FirstSeen, TimeBucket, DeviceId, DeviceName,
    RequestSourceIP, RequestAccountDomain, RequestAccountName, ShareName,
    RequestProtocol, SourceFileEventCount, DistinctFileCount, TotalFileBytes,
    Files, Paths, InitiatingProcesses
| order by Timestamp desc
```

#### How it works:

The hunt restricts events to remotely attributed SMB or NFS writes, first collapses repeated create/modify/rename events to the maximum observed size of each unique path, and only then totals unique files by source, account, share, and fifteen-minute window.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `RequestSourceIP` to IP, `RequestAccountName` to Account, and values in `Files` to File.
* Triage: Inspect source-host processes and logons, file sensitivity and extensions, the destination share's purpose, archive creation, and subsequent outbound transfers from the staging server.
* Tuning and false positives: Allowlist backup, migration, synchronization, build, media-processing, and deployment workflows by source, account, share, and schedule; tune byte and file-count thresholds independently.
* Validation: Copy a controlled set of benign files from a lab source into a test SMB or NFS share and confirm remote-request fields, file sizes, and the destination-side identity are populated.

#### Sources:

* [MITRE ATT&CK T1074.002 — Remote Data Staging](https://attack.mitre.org/techniques/T1074/002/)
* [Microsoft Learn — DeviceFileEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table)

---

### [[T1114.002]] - Remote Email Collection — Unmanaged or external MailItemsAccessed activity

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0009-t1114-002-mailitemsaccessed-burst
> tactic_id:: TA0009
> tactic:: Collection
> technique_id:: T1114.002
> technique_name:: Remote Email Collection
> query_name:: Unmanaged or external MailItemsAccessed activity
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); interactive investigation
> sentinel_tables:: OfficeActivity
> asim_schemas:: None
> data_connectors:: Microsoft 365
> required_columns:: TimeGenerated, OfficeWorkload, Operation, ResultStatus, UserId, ClientIP, ClientInfoString, MailboxOwnerUPN, OperationCount, OperationProperties, IsManagedDevice, ExternalAccess
> platforms:: Office Suite, SaaS
> entity_mapping:: Account=UserId; Mailbox=PrimaryMailbox; IP=ClientIP
> lookback:: 24h
> schedule:: 1h
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Collection, Email_Collection, MailItemsAccessed

* Detection hypothesis: Concentrated mailbox-item access from an unmanaged, external, or unusual client context can indicate remote collection through Exchange Online protocols or APIs.
* ATT&CK mapping rationale: T1114.002 covers acquiring mail directly from remote email services; Exchange `MailItemsAccessed` audit records specifically represent bind or synchronization access to mailbox data.
* Telemetry requirements: Microsoft 365 unified audit records for `MailItemsAccessed` must be licensed, enabled, retained, and ingested into `OfficeActivity` with operation properties and folder/item payloads.
* Surface note: This workspace query uses `TimeGenerated`. Exchange aggregates bind operations into two-minute records and reports their actual count in `OperationCount`; sync is folder-scoped, so one sync record can represent many items. `OperationCount` is accessed conditionally because connector projection must be verified locally.

#### KQL hunting starter:

```kql
OfficeActivity
| where TimeGenerated >= ago(24h)
| where OfficeWorkload =~ "Exchange" and Operation =~ "MailItemsAccessed"
| where ResultStatus in~ ("Succeeded", "Success", "True")
| extend ProjectedOperationCount=tolong(column_ifexists("OperationCount", 0))
| mv-apply OperationProperty = OperationProperties on (
    summarize MailAccessType=take_anyif(tostring(OperationProperty.Value),
                                       tostring(OperationProperty.Name) =~ "MailAccessType")
)
| where MailAccessType in~ ("Bind", "Sync")
| where IsManagedDevice == false or tolower(tostring(ExternalAccess)) in ("true", "1", "yes")
| extend EffectiveOperationCount=iff(MailAccessType =~ "Bind" and ProjectedOperationCount > 0,
                                     ProjectedOperationCount, 1)
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    AuditEventCount=count(), AccessOperations=sum(EffectiveOperationCount),
    BindOperations=sumif(EffectiveOperationCount, MailAccessType =~ "Bind"),
    SyncRecords=countif(MailAccessType =~ "Sync"),
    MailboxCount=dcount(MailboxOwnerUPN), PrimaryMailbox=take_any(MailboxOwnerUPN),
    Mailboxes=make_set(MailboxOwnerUPN, 30),
    ManagedStates=make_set(IsManagedDevice, 5), ExternalStates=make_set(ExternalAccess, 5),
    ClientExamples=make_set(ClientInfoString, 20)
    by UserId, ClientIP, ClientInfoString, MailAccessType, TimeBucket=bin(TimeGenerated, 15m)
| where BindOperations >= 100 or SyncRecords >= 1 or MailboxCount >= 3
| project TimeGenerated=LastSeen, FirstSeen, TimeBucket, UserId, ClientIP,
    ClientInfoString, MailAccessType, AuditEventCount, AccessOperations,
    BindOperations, SyncRecords, MailboxCount, PrimaryMailbox, Mailboxes,
    ManagedStates, ExternalStates, ClientExamples
| order by TimeGenerated desc
```

#### How it works:

The query extracts `MailAccessType` from the documented operation-property pair, limits results to unmanaged or externally marked contexts, uses `OperationCount` for bind volume, and treats any folder-level sync in that context as investigation-worthy.

#### Operationalization:

* Entity mappings: Map `UserId` to Account, `PrimaryMailbox` to Mailbox, and `ClientIP` to IP; expand `Mailboxes` during productionization if every mailbox must become an entity.
* Triage: Compare the IP, client, device-management state, and access type with sign-ins; inspect delegated or application access, consent grants, OAuth activity, and the folders or message IDs recorded in the raw audit event.
* Tuning and false positives: Baseline approved Outlook synchronization, eDiscovery, backup, migration, journaling, security, and compliance applications by app/client identity and service account. Avoid suppressing solely by IP.
* Validation: Access a controlled mailbox through approved bind and sync clients, confirm `MailItemsAccessed` ingestion and aggregation behavior, and tune thresholds from actual operation-property and folder payload formats.

#### Sources:

* [MITRE ATT&CK T1114.002 — Remote Email Collection](https://attack.mitre.org/techniques/T1114/002/)
* [Microsoft Learn — OfficeActivity table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity)
* [Microsoft Learn — Use MailItemsAccessed to investigate compromised accounts](https://learn.microsoft.com/en-us/purview/audit-log-investigate-accounts)

---

### [[T1213.006]] - Databases — High-volume read activity in Azure SQL audit records

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0009-t1213-006-azure-sql-read-burst
> tactic_id:: TA0009
> tactic:: Collection
> technique_id:: T1213.006
> technique_name:: Databases
> query_name:: High-volume read activity in Azure SQL audit records
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: AzureDiagnostics
> asim_schemas:: None
> data_connectors:: Azure SQL diagnostic settings with SQL auditing
> required_columns:: TimeGenerated, Category, _ResourceId, statement_s, response_rows_d, database_name_s, database_principal_name_s, server_principal_name_s, client_ip_s, application_name_s, succeeded_s
> platforms:: Azure SQL, IaaS
> entity_mapping:: Account=Principal; IP=ClientIp; CloudResource=_ResourceId
> lookback:: 24h
> schedule:: 1h
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Collection, Database, Azure_SQL

* Detection hypothesis: A principal or source address suddenly issuing many permission-authorized read statements, retrieving a large positive row count, or reaching several Azure SQL databases may be mining a data repository.
* ATT&CK mapping rationale: T1213.006 explicitly covers collecting information from databases; SQL audit statement, principal, source, database, object, and response-row context tie the observed behavior to database access rather than generic network volume.
* Telemetry requirements: Azure SQL auditing must send `SQLSecurityAuditEvents` to the workspace. Service-specific columns can fall into `AdditionalFields` after the `AzureDiagnostics` column limit and must be verified locally.
* Surface note: This workspace query uses `TimeGenerated` and `column_ifexists()` for optional audit columns. For most SQL audit events, `succeeded_s` records the permission check rather than proof that the statement completed; treat statement-count and database-breadth branches as authorized attempts unless positive response rows or another completion signal corroborates execution.

#### KQL hunting starter:

```kql
AzureDiagnostics
| where TimeGenerated >= ago(24h)
| where Category == "SQLSecurityAuditEvents"
| extend Statement=tostring(column_ifexists("statement_s", "")),
    Succeeded=tostring(column_ifexists("succeeded_s", "")),
    DatabaseName=tostring(column_ifexists("database_name_s", "")),
    DatabasePrincipal=tostring(column_ifexists("database_principal_name_s", "")),
    ServerPrincipal=tostring(column_ifexists("server_principal_name_s", "")),
    ClientIp=tostring(column_ifexists("client_ip_s", "")),
    ClientApplication=tostring(column_ifexists("application_name_s", "")),
    ResponseRows=tolong(column_ifexists("response_rows_d", 0.0))
| extend Principal=coalesce(DatabasePrincipal, ServerPrincipal)
| where Succeeded in~ ("1", "true")
| where Statement matches regex @"(?i)^\s*(select|with)\b"
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    QueryCount=count(), ReturnedRows=sum(ResponseRows),
    DatabaseCount=dcount(DatabaseName), Databases=make_set(DatabaseName, 30),
    ResourceCount=dcount(_ResourceId), Resources=make_set(_ResourceId, 20),
    StatementExamples=make_set(substring(Statement, 0, 300), 20)
    by Principal, ClientIp, ClientApplication, TimeBucket=bin(TimeGenerated, 15m)
| where QueryCount >= 50 or ReturnedRows >= 100000 or DatabaseCount >= 3
| project TimeGenerated=LastSeen, FirstSeen, TimeBucket, Principal, ClientIp,
    ClientApplication, QueryCount, ReturnedRows, DatabaseCount, Databases,
    ResourceCount, Resources, StatementExamples
| order by TimeGenerated desc
```

#### How it works:

After projecting tenant-variable Azure SQL audit fields safely, the query restricts activity to permission-authorized `SELECT` or common-table-expression statements and measures attempted query count, positive returned-row evidence, and database/resource reach for each principal and client in fifteen minutes.

#### Operationalization:

* Entity mappings: Map `Principal` to Account, `ClientIp` to IP, and values in `Resources` to CloudResource.
* Triage: Review full statements and classified-column context, application identity, authentication records, database role, row counts, maintenance windows, and any export or outbound transfer following the read burst.
* Tuning and false positives: Baseline reporting, ETL, analytics, backup, ORM, health-check, and data-science clients by principal, source, application, database, and schedule; do not suppress a shared principal without preserving source and app context.
* Validation: Run approved bounded read tests against a non-production database, verify all optional columns and success encodings, and measure the audit records and response-row semantics before alert conversion.

#### Sources:

* [MITRE ATT&CK T1213.006 — Databases](https://attack.mitre.org/techniques/T1213/006/)
* [Microsoft Learn — AzureDiagnostics table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azurediagnostics)
* [Microsoft Learn — SQL Database audit log format](https://learn.microsoft.com/en-us/azure/azure-sql/database/audit-log-format?view=azuresql)

---

### [[T1602.002]] - Network Device Configuration Dump — Configuration-read command accounting across network devices

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0009-t1602-002-network-config-read-accounting
> tactic_id:: TA0009
> tactic:: Collection
> technique_id:: T1602.002
> technique_name:: Network Device Configuration Dump
> query_name:: Configuration-read command accounting across network devices
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: Syslog
> asim_schemas:: None
> data_connectors:: Syslog via AMA with network-device or AAA command accounting
> required_columns:: TimeGenerated, HostName, HostIP, ProcessName, SeverityLevel, SyslogMessage
> platforms:: Network Devices
> entity_mapping:: Host=PrimaryDevice; IP=SourceIp; Account=Actor
> lookback:: 7d
> schedule:: 1h
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Collection, Network_Device, Configuration

* Detection hypothesis: An interactive identity successfully reading configuration on one or several network devices can indicate collection of topology, credentials, access rules, and other sensitive device state.
* ATT&CK mapping rationale: T1602.002 is the retrieval of network-device configuration; the query looks for successful command-accounting records containing configuration-display operations, then retains repeated or multi-device use.
* Telemetry requirements: Network devices or TACACS+/RADIUS command-accounting infrastructure must forward successful command records through Syslog with device, actor, source, and command text. Vendor formats require local parsing validation.
* Surface note: This workspace query uses `TimeGenerated`. It is intentionally conditional: ordinary operating-system Syslog without network CLI/NETCONF command accounting cannot observe this behavior.

#### KQL hunting starter:

```kql
Syslog
| where TimeGenerated >= ago(7d)
| where SyslogMessage matches regex @"(?i)\b(show\s+(running-config|startup-config|configuration)|display\s+current-configuration|get-config)\b"
| where SyslogMessage has_any ("command", "cmd=", "accounting", "authorization", "executed")
| where SyslogMessage matches regex @"(?i)(\b(result|status|outcome)[=: ]+(success|succeeded|pass|passed)\b|\b(command|authorization)\s+(completed\s+)?successfully\b)"
| extend Actor=coalesce(
    extract(@"(?i)\buser(?:name)?[=: ]+([^ ,;]+)", 1, SyslogMessage),
    extract(@"(?i)\baccount[=: ]+([^ ,;]+)", 1, SyslogMessage)),
    SourceIp=extract(@"\b((?:\d{1,3}\.){3}\d{1,3})\b", 1, SyslogMessage),
    Command=extract(@"(?i)\b(show\s+(?:running-config|startup-config|configuration)|display\s+current-configuration|get-config)", 1, SyslogMessage)
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    CommandEventCount=count(), DeviceCount=dcount(HostName),
    PrimaryDevice=take_any(HostName),
    Devices=make_set(HostName, 30), Commands=make_set(Command, 20),
    Products=make_set(ProcessName, 10), RawExamples=make_set(SyslogMessage, 10)
    by Actor, SourceIp, TimeBucket=bin(TimeGenerated, 30m)
| where CommandEventCount >= 2 or DeviceCount >= 2
| project TimeGenerated=LastSeen, FirstSeen, TimeBucket, Actor, SourceIp,
    PrimaryDevice, CommandEventCount, DeviceCount, Devices, Commands, Products, RawExamples
| order by TimeGenerated desc
```

#### How it works:

The query requires a configuration-display command, command-accounting context, and an explicit vendor success marker; it extracts likely actor and source fields and highlights repeated reads or access spanning multiple network devices.

#### Operationalization:

* Entity mappings: Map `PrimaryDevice` to Host, `SourceIp` to IP, and `Actor` to Account; expand `Devices` during productionization if every device must become an entity.
* Triage: Inspect the raw vendor record, command result, source management station, authentication method, change ticket, neighboring commands, and any subsequent configuration copy or outbound connection.
* Tuning and false positives: Replace generic extraction with vendor-specific parsing, require success status where available, and allowlist approved backup, compliance, orchestration, and network-engineering workflows by account, source, device group, and time.
* Validation: Execute read-only configuration display and export commands on a lab network device, confirm command-accounting delivery and source/actor extraction, and verify denied commands do not satisfy the locally tuned success filter.

#### Sources:

* [MITRE ATT&CK T1602.002 — Network Device Configuration Dump](https://attack.mitre.org/techniques/T1602/002/)
* [Microsoft Learn — Syslog table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/syslog)
* [Microsoft Learn — Collect Syslog with Azure Monitor Agent](https://learn.microsoft.com/en-us/azure/azure-monitor/vm/data-collection-syslog)

---

### [[T1213.005]] - Messaging Applications — Burst of Microsoft Graph chat and message retrieval

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0009-t1213-005-teams-graph-message-retrieval-burst
> tactic_id:: TA0009
> tactic:: Collection
> technique_id:: T1213.005
> technique_name:: Messaging Applications
> query_name:: Burst of Microsoft Graph chat and message retrieval
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: OfficeActivity
> asim_schemas:: None
> data_connectors:: Microsoft 365 with Microsoft Teams audit events
> required_columns:: TimeGenerated, Operation, OfficeWorkload, UserId, ClientIP, UserAgent, AppId, ClientAppId, AzureADAppId, ChatThreadId, MessageId, TeamGuid, TeamName, ChannelGuid, ChannelName, CommunicationType, OfficeId, ResultStatus
> platforms:: Office Suite, SaaS
> entity_mapping:: Account=UserId; IP=ClientIP; CloudApplication=PrimaryApplicationId
> lookback:: 24h
> schedule:: Interactive hunt only; measure Teams audit delay and bound the active window before scheduling
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium-High
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Collection, Messaging_Applications, Microsoft_Teams, Microsoft_Graph

* Detection hypothesis: A user or application retrieving many Microsoft Teams chats, messages, or hosted message objects through Microsoft Graph in one hour can indicate mining a messaging repository for sensitive information.
* ATT&CK mapping rationale: T1213.005 covers collecting data from messaging applications; the selected Microsoft 365 audit operations specifically record Graph retrieval of chats and message content.
* Telemetry requirements: Microsoft 365 Teams audit data must be ingested with Graph-only `ChatRetrieved`, `MessageRead`, `MessageHostedContentRead`, or `MessageHostedContentsListed` operations and conversation, actor, client, and application fields preserved.
* Surface note: This workspace query uses `TimeGenerated`. Microsoft documents these operations only for Microsoft Graph access, not ordinary Teams-client reading; licensing and workload behavior can leave substantial blind spots. High-volume security, compliance, eDiscovery, backup, and bot applications are expected.

#### KQL hunting starter:

```kql
OfficeActivity
| where TimeGenerated >= ago(24h)
| where OfficeWorkload =~ "MicrosoftTeams"
| where Operation in~
    ("ChatRetrieved", "MessageRead", "MessageHostedContentRead",
     "MessageHostedContentsListed")
| extend ConversationId=coalesce(ChatThreadId, ChannelGuid, TeamGuid),
    ApplicationId=coalesce(AppId, ClientAppId, AzureADAppId)
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    RetrievalCount=count(), MessageCount=dcount(MessageId),
    ConversationCount=dcount(ConversationId),
    PrimaryConversationId=take_any(ConversationId),
    PrimaryApplicationId=take_any(ApplicationId),
    Conversations=make_set(ConversationId, 50), Messages=make_set(MessageId, 50),
    Teams=make_set(TeamName, 30), Channels=make_set(ChannelName, 30),
    CommunicationTypes=make_set(CommunicationType, 10),
    Operations=make_set(Operation, 10), ApplicationIds=make_set(ApplicationId, 20),
    UserAgents=make_set(UserAgent, 20), ResultStatuses=make_set(ResultStatus, 10),
    AuditRecordIds=make_set(OfficeId, 50)
    by UserId, ClientIP, TimeBucket=bin(TimeGenerated, 1h)
| where RetrievalCount >= 50 or MessageCount >= 50 or ConversationCount >= 10
| project TimeGenerated=LastSeen, FirstSeen, TimeBucket, UserId, ClientIP,
    PrimaryApplicationId, PrimaryConversationId, RetrievalCount, MessageCount,
    ConversationCount, Operations, Conversations, Messages, Teams, Channels,
    CommunicationTypes, ApplicationIds, UserAgents, ResultStatuses, AuditRecordIds
| order by TimeGenerated desc
```

#### How it works:

The hunt limits the data to documented Graph retrieval operations, normalizes a scalar conversation and application identifier, and measures request, message, and conversation breadth by actor and client in completed investigation windows.

#### Operationalization:

* Entity mappings: Map `UserId` to Account, `ClientIP` to IP, and `PrimaryApplicationId` to CloudApplication; retain `PrimaryConversationId` as a custom detail.
* Triage: Resolve application ownership and permissions, verify the user's sign-in and device, inspect targeted chats or teams, review consent and token activity, and correlate file, transcript, mailbox, and outbound transfer access.
* Tuning and false positives: Baseline sanctioned compliance, eDiscovery, backup, security, migration, search, bot, and archival applications by immutable app ID, account, client network, conversation scope, and schedule.
* Validation: Use an approved Graph test application to retrieve benign chats and messages, confirm operation names and field population, then measure audit latency and normal request fan-out before alert conversion.

#### Sources:

* [MITRE ATT&CK T1213.005 — Messaging Applications](https://attack.mitre.org/techniques/T1213/005/)
* [Microsoft Learn — OfficeActivity table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity)
* [Microsoft Learn — Microsoft 365 audit log activities](https://learn.microsoft.com/en-us/purview/audit-log-activities)

---

### [[T1602.001]] - SNMP (MIB Dump) — Repeated SNMP MIB traversal requests in device audit logs

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0009-t1602-001-snmp-mib-traversal-requests
> tactic_id:: TA0009
> tactic:: Collection
> technique_id:: T1602.001
> technique_name:: SNMP (MIB Dump)
> query_name:: Repeated SNMP MIB traversal requests in device audit logs
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable only after vendor-specific parsing
> sentinel_tables:: Syslog
> asim_schemas:: None
> data_connectors:: Syslog via AMA from SNMP agents, managers, or network security devices that log PDU operation and OID
> required_columns:: TimeGenerated, HostName, HostIP, ProcessName, Facility, SeverityLevel, SyslogMessage
> platforms:: Network Devices
> entity_mapping:: Host=PrimaryTargetDevice; IP=SourceIp; Account=Actor
> lookback:: 24h
> schedule:: Interactive hunt until vendor message formats, source extraction, and response semantics are validated
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Collection, SNMP, MIB, Syslog

* Detection hypothesis: Many SNMP GETNEXT or GETBULK operations traversing multiple OIDs from one management source in a short window can indicate an attempted MIB dump.
* ATT&CK mapping rationale: T1602.001 is collection of MIB data through SNMP; GETNEXT and GETBULK are traversal operations, and repeated distinct OIDs provide behavioral evidence beyond observing the SNMP protocol or port.
* Telemetry requirements: A network device, SNMP manager, or inspection product must forward Syslog records that explicitly preserve the PDU operation, queried OID, target device, actor or community context, and source address.
* Surface note: This workspace query uses `TimeGenerated` and is intentionally conditional. Ordinary flow logs or UDP/161 observations cannot establish a MIB dump. Generic Syslog does not guarantee successful responses, and vendor wording and privacy treatment of community names vary.

#### KQL hunting starter:

```kql
Syslog
| where TimeGenerated >= ago(24h)
| where SyslogMessage matches regex @"(?i)\b(getbulk|get-next|getnext)\b"
| where SyslogMessage matches regex
    @"(?i)(\boid\b|\b(?:\d+\.){4,}\d+\b|\b(?:iso|ccitt|joint-iso-itu-t)(?:\.[a-z0-9_-]+){2,})"
| extend SnmpOperation=toupper(extract(@"(?i)\b(getbulk|get-next|getnext)\b", 1, SyslogMessage)),
    Oid=coalesce(
        extract(@"(?i)\b((?:\d+\.){4,}\d+)\b", 1, SyslogMessage),
        extract(@"(?i)\b((?:iso|ccitt|joint-iso-itu-t)(?:\.[a-z0-9_-]+){2,})", 1, SyslogMessage)),
    SourceIp=extract(@"(?i)\b(?:src|source|manager|client)(?:ip)?[=: ]+((?:\d{1,3}\.){3}\d{1,3})", 1, SyslogMessage),
    Actor=coalesce(
        extract(@"(?i)\buser(?:name)?[=: ]+([^ ,;]+)", 1, SyslogMessage),
        extract(@"(?i)\bsecurityname[=: ]+([^ ,;]+)", 1, SyslogMessage))
| where isnotempty(SourceIp) or isnotempty(Actor)
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    RequestCount=count(), OidCount=dcount(Oid), DeviceCount=dcount(HostName),
    PrimaryTargetDevice=take_any(HostName), TargetDevices=make_set(HostName, 30),
    TargetDeviceIps=make_set(HostIP, 30), Operations=make_set(SnmpOperation, 5),
    OidSamples=make_set(Oid, 50), Products=make_set(ProcessName, 10),
    Facilities=make_set(Facility, 10), Severities=make_set(SeverityLevel, 10),
    RawExamples=make_set(SyslogMessage, 10)
    by SourceIp, Actor, TimeBucket=bin(TimeGenerated, 15m)
| where RequestCount >= 25 or OidCount >= 10 or DeviceCount >= 5
| project TimeGenerated=LastSeen, FirstSeen, TimeBucket, SourceIp, Actor,
    PrimaryTargetDevice, RequestCount, OidCount, DeviceCount, TargetDevices,
    TargetDeviceIps, Operations, OidSamples, Products, Facilities,
    Severities, RawExamples
| order by TimeGenerated desc
```

#### How it works:

The query requires an explicit traversal PDU and OID-like value, extracts likely vendor fields, and highlights request, OID, or device breadth by source and actor without inferring collection from a network port.

#### Operationalization:

* Entity mappings: Map `PrimaryTargetDevice` to Host, `SourceIp` to IP, and `Actor` to Account; preserve target arrays as context.
* Triage: Verify the raw PDU record and response, SNMP version, authenticated principal, source management station, queried OID tree, device inventory, maintenance ticket, and subsequent configuration or routing-table access.
* Tuning and false positives: Replace generic extraction with vendor parsers and baseline approved monitoring, discovery, inventory, compliance, and network-management systems by source, principal, OID subtree, target group, and cadence.
* Validation: Issue bounded GET, GETNEXT, and GETBULK requests to a lab agent, confirm only traversal operations satisfy the query, and document whether the source records responses or requests before scheduling.

#### Sources:

* [MITRE ATT&CK T1602.001 — SNMP (MIB Dump)](https://attack.mitre.org/techniques/T1602/001/)
* [Microsoft Learn — Syslog table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/syslog)
* [Microsoft Learn — Collect Syslog with Azure Monitor Agent](https://learn.microsoft.com/en-us/azure/azure-monitor/vm/data-collection-syslog)

---

### [[T1185]] - Browser Session Hijacking — Browser launched with remote-debugging control enabled

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0009-t1185-browser-remote-debugging-enabled
> tactic_id:: TA0009
> tactic:: Collection
> technique_id:: T1185
> technique_name:: Browser Session Hijacking
> query_name:: Browser launched with remote-debugging control enabled
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId
> platforms:: Windows, Linux, macOS
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium-High
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Collection, Browser_Session_Hijacking, Remote_Debugging

* Detection hypothesis: Launching a browser with a remote-debugging endpoint or pipe can expose the authenticated browser context to another process and enable collection through session hijacking.
* ATT&CK mapping rationale: T1185 includes controlling an existing browser session; the selected command-line switches explicitly enable browser debugging/control rather than identifying the behavior from a listening port alone.
* Telemetry requirements: Defender process creation must capture the complete browser command line and initiating-process lineage on each covered platform.
* Surface note: This Defender XDR query uses `Timestamp`. The launch flag establishes remote-debugging capability, not unauthorized control. Developers, test automation, accessibility tooling, WebDriver, and managed browser inspection use it legitimately.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where FileName in~
    ("msedge.exe", "msedge", "chrome.exe", "chrome", "chromium.exe", "chromium",
     "brave.exe", "brave", "firefox.exe", "firefox")
| where ProcessCommandLine contains "--remote-debugging-port"
    or ProcessCommandLine contains "--remote-debugging-pipe"
    or ProcessCommandLine contains "--start-debugger-server"
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel,
    SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId
| order by Timestamp desc
```

#### How it works:

The hunt restricts activity to common browser executables and requires a Chromium or Firefox remote-debugging launch switch while preserving parent, integrity, path, and hash context.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `AccountName` to Account, `FileName` to Process, and `SHA1` to FileHash with platform-aware account normalization.
* Triage: Inspect the parent process, user-data directory, debugger bind address, active listener, child processes, browser profile owner, extensions, recent downloads, and cloud activity performed by the session.
* Tuning and false positives: Baseline signed development tools, Selenium or Playwright workers, approved DevTools integration, test hosts, and exact parent-command-path combinations. Treat remote exposure or an unexpected profile as higher risk.
* Validation: Launch Microsoft Edge with a benign remote-debugging port on an isolated test profile, confirm switch capture, then test approved automation to build narrow exclusions.

#### Sources:

* [MITRE ATT&CK T1185 — Browser Session Hijacking](https://attack.mitre.org/techniques/T1185/)
* [Microsoft Learn — DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
* [Microsoft Edge Developer documentation — remote debugging flag](https://learn.microsoft.com/en-us/microsoft-edge/web-platform/devtools-mcp-server)

---

### [[T1056.001]] - Keylogging — Script-visible keyboard hook or raw input capture primitives

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0009-t1056-001-script-keyboard-capture-primitives
> tactic_id:: TA0009
> tactic:: Collection
> technique_id:: T1056.001
> technique_name:: Keylogging
> query_name:: Script-visible keyboard hook or raw input capture primitives
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId
> platforms:: Windows, Linux
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Collection, Keylogging, Keyboard_Hook, Raw_Input

* Detection hypothesis: A script interpreter launched with explicit keyboard polling, low-level hook, keyboard-listener, or raw Linux input-device primitives can indicate keylogging logic.
* ATT&CK mapping rationale: T1056.001 covers interception of keystrokes; the selected strings name keyboard APIs, listener libraries, or raw input devices used to capture those events.
* Telemetry requirements: Defender must capture complete process command lines, including inline script content or module arguments, on Windows and Linux endpoints.
* Surface note: This Defender XDR query uses `Timestamp` and covers only primitives visible at process launch. Compiled malware, injected code, kernel drivers, scripts loaded solely from disk, macOS event taps, and obfuscated API resolution are outside this view; API names alone do not prove captured data was stored.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where (
        FileName in~ ("powershell.exe", "pwsh.exe", "powershell", "pwsh")
        and ProcessCommandLine has_any
            ("GetAsyncKeyState", "GetKeyboardState", "SetWindowsHookEx",
             "WH_KEYBOARD_LL")
        and ProcessCommandLine has_any ("user32.dll", "DllImport", "Add-Type")
    )
    or (
        FileName in~ ("python.exe", "python3.exe", "python", "python3")
        and (ProcessCommandLine contains "pynput.keyboard"
            or ProcessCommandLine contains "keyboard.Listener"
            or ProcessCommandLine contains "pyHook"
            or ProcessCommandLine contains "GetAsyncKeyState")
    )
    or (
        FileName in~ ("python.exe", "python3.exe", "python", "python3", "cat", "dd")
        and ProcessCommandLine contains "/dev/input/event"
    )
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel,
    SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId
| order by Timestamp desc
```

#### How it works:

The query requires interpreter-specific combinations: Windows keyboard APIs plus interop, Python keyboard listener modules, or direct access to Linux event devices. It does not match generic script execution.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `AccountName` to Account, `FileName` to Process, and `SHA1` to FileHash with account domain retained as context.
* Triage: Recover the complete script safely, inspect imports and output files, review process ancestry and duration, determine the active desktop user, check persistence and outbound connections, and search for credential use after capture.
* Tuning and false positives: Baseline accessibility, hotkey, automation, gaming, kiosk, input-testing, and device-diagnostics tooling by signed parent, path, script hash, account, and endpoint role.
* Validation: Run minimal benign keyboard-state and raw-input tests on isolated systems without recording sensitive input, confirm command-line visibility, and remove generated artifacts immediately.

#### Sources:

* [MITRE ATT&CK T1056.001 — Keylogging](https://attack.mitre.org/techniques/T1056/001/)
* [Microsoft Learn — DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
* [Microsoft Learn — SetWindowsHookEx function](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setwindowshookexa)

---

### [[T1025]] - Data from Removable Media — Explicit copy from a recently mounted USB volume

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0009-t1025-usb-source-copy-command
> tactic_id:: TA0009
> tactic:: Collection
> technique_id:: T1025
> technique_name:: Data from Removable Media
> query_name:: Explicit copy from a recently mounted USB volume
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender tables DeviceEvents, DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, AdditionalFields, ReportId, AccountDomain, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=CopyAccount; Process=FileName; FileHash=SHA1
> lookback:: 24h
> schedule:: Interactive hunt only; validate USB field population and command parsing before building a cadence-bounded rule
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Collection, Removable_Media, USB, Copy_Command, Mount_Correlation

* Detection hypothesis: A native copy command whose parsed source volume matches a USB drive mounted on the same endpoint shortly beforehand can indicate collection of data from removable media.
* ATT&CK mapping rationale: T1025 is collection from removable media. This hunt identifies the source operand of an explicit copy operation and matches it to mounted-media telemetry; it deliberately does not label writes to USB as this technique.
* Telemetry requirements: Defender must emit `UsbDriveMounted` events with `DriveLetter` in `AdditionalFields` and preserve complete command lines for robocopy, xcopy, cmd copy, or PowerShell Copy-Item.
* Surface note: The process event proves a copy attempt, not successful bytes transferred, and positional parsing covers only the listed native forms. User backups, media import, support, and evidence acquisition can be legitimate.

#### KQL hunting starter:

```kql
let Lookback = 24h;
let MountToCopyWindow = 2h;
let UsbMounts = materialize(
    DeviceEvents
    | where Timestamp >= ago(Lookback)
    | where ActionType == "UsbDriveMounted"
    | extend UsbFields=parse_json(AdditionalFields)
    | extend SourceDrive=toupper(tostring(UsbFields.DriveLetter)),
        UsbProduct=tostring(UsbFields.ProductName),
        UsbSerialNumber=tostring(UsbFields.SerialNumber),
        UsbManufacturer=tostring(UsbFields.Manufacturer)
    | where SourceDrive matches regex @"^[A-Z]:$"
    | project DeviceId, MountTime=Timestamp, SourceDrive, UsbProduct,
        UsbSerialNumber, UsbManufacturer, MountReportId=ReportId);
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName in~
    ("robocopy.exe", "robocopy", "xcopy.exe", "xcopy", "cmd.exe", "cmd",
     "powershell.exe", "pwsh.exe", "powershell", "pwsh")
| extend SourceDrive=case(
    FileName in~ ("robocopy.exe", "robocopy", "xcopy.exe", "xcopy"),
        toupper(extract(@"(?i)\b(?:robocopy|xcopy)(?:\.exe)?\s+[""']?([a-z]:)\\",
            1, ProcessCommandLine)),
    FileName in~ ("cmd.exe", "cmd"),
        toupper(extract(@"(?i)\bcopy\b(?:\s+/[a-z]+)*\s+[""']?([a-z]:)\\",
            1, ProcessCommandLine)),
    FileName in~ ("powershell.exe", "pwsh.exe", "powershell", "pwsh"),
        toupper(extract(@"(?i)\bcopy-item\b(?:\s+-(?:path|literalpath))?\s+[""']?([a-z]:)\\",
            1, ProcessCommandLine)),
    "")
| where isnotempty(SourceDrive)
| extend CopyTime=Timestamp, ProcessReportId=ReportId,
    CopyAccount=iff(isnotempty(AccountDomain),
        strcat(AccountDomain, "\\", AccountName), AccountName)
| join kind=inner UsbMounts on DeviceId, SourceDrive
| where CopyTime between (MountTime .. MountTime + MountToCopyWindow)
| summarize arg_max(MountTime, *) by DeviceId, ProcessReportId
| project Timestamp=CopyTime, MountTime, DeviceId, DeviceName, CopyAccount,
    AccountSid, SourceDrive, UsbProduct, UsbSerialNumber, UsbManufacturer,
    FileName, FolderPath, ProcessCommandLine, ProcessId,
    ProcessIntegrityLevel, SHA1, InitiatingProcessFileName,
    InitiatingProcessCommandLine, ProcessReportId, MountReportId
| order by Timestamp desc
```

#### How it works:

The query parses the USB volume from a mount event, independently extracts the first source operand from four copy-command families, joins on device and drive, enforces mount-before-copy ordering, and retains only the most recent qualifying mount for each process event.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `CopyAccount` to Account, the copy utility to Process, and its SHA1 to FileHash; retain the USB serial, product, and source drive as investigation details.
* Triage: Confirm device ownership and mount history, inspect the full source and destination, recover shell or PowerShell history where authorized, review files created on the destination, and determine whether the media and collection activity were approved.
* Tuning and false positives: Baseline evidence collection, photo and media import, approved backup, software installation, field-support, and data-transfer workflows by serial number, product, account, endpoint role, parent, and destination.
* Validation: Mount a labeled test drive in an isolated endpoint and copy benign files from it with each supported syntax; verify source parsing, serial attribution, temporal ordering, and non-detection when the USB is the destination.

#### Sources:

* [MITRE ATT&CK T1025 — Data from Removable Media](https://attack.mitre.org/techniques/T1025/)
* [Microsoft Learn — DeviceEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceevents-table)
* [Microsoft Learn — DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
* [Microsoft Learn — View Defender device-control events](https://learn.microsoft.com/en-us/defender-endpoint/device-control-report)

---

### [[T1114.001]] - Local Email Collection — Outlook data file staged outside standard mail-store paths

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0009-t1114-001-outlook-data-file-staging
> tactic_id:: TA0009
> tactic:: Collection
> technique_id:: T1114.001
> technique_name:: Local Email Collection
> query_name:: Outlook data file staged outside standard mail-store paths
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table DeviceFileEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, FileName, FolderPath, PreviousFileName, PreviousFolderPath, FileSize, SHA1, InitiatingProcessAccountDomain, InitiatingProcessAccountName, InitiatingProcessAccountSid, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine, InitiatingProcessId, InitiatingProcessSHA1, ReportId
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=CollectionAccount; Process=InitiatingProcessFileName; File=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt only; establish organization-specific Outlook store paths and backup exclusions before scheduling
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Collection, Local_Email_Collection, Outlook, PST, OST, Staging

* Detection hypothesis: A non-Outlook process creating or renaming a substantial PST or OST outside common Outlook data locations may be staging locally stored email for later access or exfiltration.
* ATT&CK mapping rationale: PST and OST files are local email stores; a newly materialized copy outside the normal mail-store directories is a concrete collection artifact consistent with T1114.001.
* Telemetry requirements: Defender file telemetry must capture create or rename operations, file size, destination path, hash when available, and the responsible process and account.
* Surface note: This hunt is Windows Outlook-specific and does not cover API collection, server mailboxes, compiled raw-file reads, alternate configured mail-store paths, or a PST held open without a new artifact. Export, migration, backup, eDiscovery, and repair are common benign causes.

#### KQL hunting starter:

```kql
let Lookback = 7d;
let MinimumMailStoreBytes = 1048576;
DeviceFileEvents
| where Timestamp >= ago(Lookback)
| where ActionType in~ ("FileCreated", "FileRenamed")
| where FileName matches regex @"(?i)\.(?:pst|ost)$"
| where FileSize >= MinimumMailStoreBytes
| extend NormalizedFolderPath=tolower(FolderPath)
| where NormalizedFolderPath !contains @"\appdata\local\microsoft\outlook"
    and NormalizedFolderPath !contains @"\documents\outlook files"
| where InitiatingProcessFileName !in~
    ("outlook.exe", "olk.exe", "hxoutlook.exe", "searchprotocolhost.exe")
| extend CollectionAccount=iff(isnotempty(InitiatingProcessAccountDomain),
    strcat(InitiatingProcessAccountDomain, "\\", InitiatingProcessAccountName),
    InitiatingProcessAccountName)
| extend MailStoreType=iff(tolower(FileName) endswith ".ost",
    "Outlook offline store", "Outlook personal store")
| project Timestamp, DeviceId, DeviceName, ActionType, CollectionAccount,
    InitiatingProcessAccountSid, FileName, FolderPath, PreviousFileName,
    PreviousFolderPath, FileSize, SHA1, MailStoreType,
    InitiatingProcessFileName, InitiatingProcessFolderPath,
    InitiatingProcessCommandLine, InitiatingProcessId,
    InitiatingProcessSHA1, ReportId
| order by Timestamp desc
```

#### How it works:

The hunt selects new or renamed PST/OST artifacts of at least one MiB, removes the two common Outlook store trees and expected Outlook/search writers, and returns the responsible process, account, prior path, size, and hashes.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `CollectionAccount` to Account, the initiating process to Process, the staged name to File, and available content SHA1 to FileHash.
* Triage: Inspect the previous and destination paths, file provenance and contents under approved procedures, process ancestry and command line, user session, nearby archive creation, and subsequent network or removable-media activity.
* Tuning and false positives: Add documented custom Outlook locations and baseline backup, migration, eDiscovery, mail repair, profile recovery, indexing, and endpoint-management tools by signer/hash, destination, account, endpoint role, and maintenance window.
* Validation: Copy a benign synthetic PST from a standard store to a test staging directory and verify the file event, size filter, actor attribution, previous path where available, and hash behavior.

#### Sources:

* [MITRE ATT&CK T1114.001 — Local Email Collection](https://attack.mitre.org/techniques/T1114/001/)
* [Microsoft Learn — DeviceFileEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table)
* [Microsoft Support — Outlook Data Files](https://support.microsoft.com/en-us/office/introduction-to-outlook-data-files-pst-and-ost-222eaf92-a995-45d9-bde2-f331f60e2790)

---

### [[T1213.003]] - Code Repositories — Burst of GitHub repository retrieval events

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0009-t1213-003-github-repository-retrieval-burst
> tactic_id:: TA0009
> tactic:: Collection
> technique_id:: T1213.003
> technique_name:: Code Repositories
> query_name:: Burst of GitHub repository retrieval events
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data)
> sentinel_tables:: GitHubAuditLogsV2_CL
> asim_schemas:: None
> data_connectors:: GitHub Enterprise Audit Log via Codeless Connector Framework
> required_columns:: TimeGenerated, Action, Actor, ActorIp, ActorId, Org, Repo, RepoId, PublicRepo, UserAgent, TransportProtocolName, ProgrammaticAccessType, HashedToken, RequestId, DocumentId
> platforms:: SaaS, GitHub Enterprise Cloud
> entity_mapping:: Account=Actor; IP=ActorIp
> lookback:: 24h
> schedule:: Interactive hunt only; validate Git-event availability, connector schema, actor baselines, and repository thresholds before scheduling
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Collection, Code_Repositories, GitHub, Clone, Fetch, Download_Zip

* Detection hypothesis: One GitHub actor retrieving several repositories or repeatedly cloning, fetching, or downloading source archives in a short interval may be collecting code and embedded organizational information.
* ATT&CK mapping rationale: GitHub documents `git.clone`, `git.fetch`, and `repo.download_zip` as repository retrieval events. Requiring those provider-native audit actions directly observes collection from a code repository, the behavior described by T1213.003.
* Telemetry requirements: The GA `GitHubAuditLogsV2_CL` connector table and its PascalCase columns must be present. Git clone and fetch events must reach the connector through an audit-log access path that includes Git events.
* Surface note: Retrieval is established, but adversarial intent is not. GitHub Enterprise Cloud Git events have special access and seven-day retention constraints, and ordinary development, CI, backup, mirroring, and onboarding can be voluminous.

#### KQL hunting starter:

```kql
let Lookback = 24h;
GitHubAuditLogsV2_CL
| where TimeGenerated >= ago(Lookback)
| extend RetrievalAction=tolower(Action)
| where RetrievalAction in ("git.clone", "git.fetch", "repo.download_zip")
| where isnotempty(Actor) and isnotempty(Repo)
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    RetrievalEventCount=count(), RepositoryCount=dcount(Repo),
    CloneCount=countif(RetrievalAction == "git.clone"),
    FetchCount=countif(RetrievalAction == "git.fetch"),
    ZipDownloadCount=countif(RetrievalAction == "repo.download_zip"),
    Repositories=make_set(Repo, 100), RepositoryIds=make_set(RepoId, 100),
    Actions=make_set(RetrievalAction, 3),
    PublicStates=make_set(PublicRepo, 3),
    UserAgents=make_set(UserAgent, 20),
    Transports=make_set(TransportProtocolName, 10),
    AccessTypes=make_set(ProgrammaticAccessType, 10),
    ActorIds=make_set(ActorId, 5), TokenHashes=make_set(HashedToken, 10),
    RequestIds=make_set(RequestId, 50), DocumentIds=make_set(DocumentId, 50)
    by Actor, ActorIp, Org, TimeBucket=bin(TimeGenerated, 15m)
| where RepositoryCount >= 5 or CloneCount >= 3
    or ZipDownloadCount >= 3 or RetrievalEventCount >= 20
| extend PrimaryRepository=tostring(Repositories[0])
| project TimeGenerated=LastSeen, FirstSeen, TimeBucket, Actor, ActorIp, Org,
    PrimaryRepository, Repositories, RepositoryIds, RepositoryCount,
    RetrievalEventCount, CloneCount, FetchCount, ZipDownloadCount, Actions,
    PublicStates, UserAgents, Transports, AccessTypes, ActorIds,
    TokenHashes, RequestIds, DocumentIds
| order by TimeGenerated desc
```

#### How it works:

The query filters the connector's documented repository-retrieval actions, groups activity by actor, source address, organization, and fifteen-minute window, and elevates multi-repository or repeated clone, fetch, and ZIP-download bursts while retaining provider audit identifiers.

#### Operationalization:

* Entity mappings: Map scalar `Actor` to Account and `ActorIp` to IP; retain `PrimaryRepository`, repository arrays, token hash, request IDs, and access method as custom GitHub context.
* Triage: Verify actor and token ownership, repository sensitivity and visibility, source geography and network, user agent and transport, SSO and authorization context, nearby permission changes, and subsequent external transfer or token abuse.
* Tuning and false positives: Baseline CI/CD, mirrors, backup, developer onboarding, dependency tooling, migrations, security scanners, and automation by actor, hashed token, source range, user agent, repository set, organization, and schedule.
* Validation: Use a controlled GitHub Enterprise test organization to clone, fetch, and download synthetic repositories through the connector-supported audit path; confirm action names, PascalCase mapping, event completeness, and thresholds.

#### Sources:

* [MITRE ATT&CK T1213.003 — Code Repositories](https://attack.mitre.org/techniques/T1213/003/)
* [Microsoft Learn — Microsoft Sentinel data connector reference](https://learn.microsoft.com/en-us/azure/sentinel/data-connectors-reference)
* [Microsoft Azure Sentinel repository — GitHubAuditLogsV2_CL table schema](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/GitHub/Data%20Connectors/GitHubAuditLogs_CCF/GitHubAuditLogs_Table.json)
* [GitHub Docs — Audit log events for your organization](https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/audit-log-events-for-your-organization)
