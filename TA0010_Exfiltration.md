# TA0010 - Exfiltration

[[00_Master_KQL_Index|← Master KQL Index]]

> Purpose: Behavior-based Microsoft Sentinel hunting starters for moving data outside its intended security boundary, mapped to ATT&CK Enterprise v19.2. These examples use normalized transfer telemetry where possible and endpoint evidence where necessary. Coverage is selective; all queries are syntax reviewed, require local thresholds and connector coverage, and need tenant validation.

---

### [[T1567.002]] - Exfiltration to Cloud Storage — Large upload to a cloud-storage service

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0010-t1567-002-cloud-storage-large-upload
> tactic_id:: TA0010
> tactic:: Exfiltration
> technique_id:: T1567.002
> technique_name:: Exfiltration to Cloud Storage
> query_name:: Large upload to a cloud-storage service
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data)
> sentinel_tables:: Source-dependent through _Im_WebSession
> asim_schemas:: Web Session
> data_connectors:: Microsoft Sentinel ASIM Web Session-compatible web proxy, firewall, or endpoint source
> required_columns:: TimeGenerated, Url, HttpHost, DstFQDN, DstHostname, HttpRequestMethod, SrcIpAddr, SrcUsername, FileSize, SrcBytes, HttpUserAgent, EventResult
> platforms:: Windows, Linux, macOS, network
> entity_mapping:: IP=SrcIpAddr; Account=SrcUsername; Host=DestinationHost
> lookback:: 24h
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Exfiltration, ASIM, Cloud_Storage

* Detection hypothesis: A source uploading a large volume to consumer or public cloud-storage endpoints can represent data exfiltration outside managed repositories.
* ATT&CK mapping rationale: T1567.002 specifically covers transferring data to cloud-storage services over web APIs or applications.
* Telemetry requirements: ASIM-normalized web sessions with URL, method, source identity or IP, and file or source-byte counts.
* Surface note: `FileSize` and `SrcBytes` are optional ASIM fields; this hunt is effective only for parsers that populate at least one transfer-size field.

#### KQL hunting starter:

```kql
_Im_WebSession(starttime=ago(24h))
| extend ParsedUrlHost = tostring(parse_url(Url).Host)
| extend DestinationHost = tolower(coalesce(ParsedUrlHost, tostring(HttpHost), tostring(DstFQDN), tostring(DstHostname)))
| where DestinationHost =~ "dropbox.com" or DestinationHost endswith ".dropbox.com"
    or DestinationHost =~ "box.com" or DestinationHost endswith ".box.com"
    or DestinationHost =~ "drive.google.com" or DestinationHost endswith ".drive.google.com"
    or DestinationHost =~ "onedrive.live.com" or DestinationHost endswith ".onedrive.live.com"
    or DestinationHost =~ "mega.nz" or DestinationHost endswith ".mega.nz"
    or DestinationHost =~ "blob.core.windows.net" or DestinationHost endswith ".blob.core.windows.net"
    or DestinationHost =~ "amazonaws.com" or DestinationHost endswith ".amazonaws.com"
| where HttpRequestMethod in~ ("POST", "PUT", "PATCH")
| extend UploadBytes = coalesce(tolong(FileSize), tolong(SrcBytes), tolong(0))
| summarize
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    TotalUploadBytes = sum(UploadBytes),
    UploadRequests = count(),
    UrlSamples = make_set(Url, 15),
    UserAgents = make_set(HttpUserAgent, 10),
    Results = make_set(EventResult, 5)
    by SrcIpAddr, SrcUsername, DestinationHost, TimeBucket = bin(TimeGenerated, 15m)
| where TotalUploadBytes >= 52428800
| project TimeGenerated = LastSeen, FirstSeen, TimeBucket, SrcIpAddr, SrcUsername, DestinationHost, TotalUploadBytes, UploadRequests, UserAgents, Results, UrlSamples
| order by TimeGenerated desc
```

#### How it works:

The hunt resolves the destination from an absolute URL or ASIM host fields, applies label-boundary-safe cloud-service matching, selects upload methods, and flags fifty megabytes or more per source and service in fifteen minutes.

#### Operationalization:

* Entity mappings: Map `SrcIpAddr` to IP, `SrcUsername` to Account, and `DestinationHost` to Host or DNS depending on local entity conventions.
* Triage: Identify the process or browser, destination tenant or account, file names and sensitivity, user authorization, endpoint staging, and sign-in risk.
* Tuning and false positives: Maintain sanctioned cloud-service, corporate tenant, backup, sync, migration, and developer workflows; set thresholds by role and data classification.
* Validation: Upload a benign controlled file to an approved test account and confirm the parser records URL, method, identity, and byte counts.

#### Sources:

* [MITRE ATT&CK T1567.002 — Exfiltration to Cloud Storage](https://attack.mitre.org/techniques/T1567/002/)
* [Microsoft Learn — ASIM Web Session schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-web)

---

### [[T1011.001]] - Exfiltration Over Bluetooth — Staged archive followed by a Bluetooth transfer utility

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0010-t1011-001-staged-archive-bluetooth-transfer-tool
> tactic_id:: TA0010
> tactic:: Exfiltration
> technique_id:: T1011.001
> technique_name:: Exfiltration Over Bluetooth
> query_name:: Staged archive followed by a Bluetooth transfer utility
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceFileEvents, DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, FileName, FolderPath, FileSize, SHA1, InitiatingProcessAccountDomain, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, AccountDomain, AccountName, ProcessCommandLine, ProcessId, ReportId
> platforms:: Windows, Linux
> entity_mapping:: Host=DeviceName; Account=TransferAccount; Process=TransferTool; File=PrimaryStagedFile
> lookback:: 7d
> schedule:: Interactive hunt only; validate utility names, direction, and file-size coverage before scheduling
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Exfiltration, Bluetooth, File_Transfer, Staging

* Detection hypothesis: Creation of a nontrivial archive followed shortly by a Bluetooth Object Exchange or File Transfer utility on the same endpoint can indicate data staged and moved over Bluetooth.
* ATT&CK mapping rationale: T1011.001 is exfiltration over Bluetooth. Archive staging plus `obexftp` upload, `bluetooth-sendto`, or the Windows Bluetooth File Transfer Wizard is stronger evidence than adapter presence alone, but only vendor transfer telemetry can prove direction and completion.
* Telemetry requirements: Defender must record archive creation with size and process launches with complete arguments. Platform inventory must confirm that the named utility actually mediates Bluetooth transfer on the endpoint.
* Surface note: This Defender XDR query uses `Timestamp`. `fsquirt.exe` supports both send and receive workflows, and `bluetooth-sendto` invocation does not prove completion. Custom RFCOMM applications, macOS transfers, low-level APIs, renamed tools, and transfers without a recently staged archive remain outside this starter.

#### KQL hunting starter:

```kql
let StagedArchives = DeviceFileEvents
    | where Timestamp >= ago(7d)
    | where ActionType in~ ("FileCreated", "FileRenamed", "FileModified")
    | where FileSize >= 1048576
    | where FileName endswith ".zip" or FileName endswith ".7z"
        or FileName endswith ".rar" or FileName endswith ".tar"
        or FileName endswith ".tgz" or FileName endswith ".tar.gz"
    | extend StagingAccount=iff(isnotempty(InitiatingProcessAccountDomain),
        strcat(InitiatingProcessAccountDomain, "\\",
            InitiatingProcessAccountName), InitiatingProcessAccountName),
        StagedFile=strcat(FolderPath, "\\", FileName)
    | project DeviceId, DeviceName, StageTime=Timestamp, StagedFile,
        StagedFileName=FileName, StagedFolderPath=FolderPath,
        StagedFileSize=FileSize, StagedFileHash=SHA1, StagingAccount,
        StagingProcess=InitiatingProcessFileName,
        StagingCommandLine=InitiatingProcessCommandLine
    // Collapse repeated create/modify telemetry so contextual byte totals are not inflated.
    | summarize arg_max(StageTime, *) by DeviceId, StagedFile;
let BluetoothTools = DeviceProcessEvents
    | where Timestamp >= ago(7d)
    | where FileName in~ ("fsquirt.exe", "bluetooth-sendto")
        or (FileName in~ ("obexftp", "obexftp.exe")
            and (ProcessCommandLine contains " --put "
                or ProcessCommandLine contains " -p "))
    | extend TransferAccount=iff(isnotempty(AccountDomain),
        strcat(AccountDomain, "\\", AccountName), AccountName)
    | project DeviceId, ToolTime=Timestamp, TransferTool=FileName,
        TransferCommandLine=ProcessCommandLine, TransferProcessId=ProcessId,
        TransferAccount, TransferParent=InitiatingProcessFileName,
        TransferParentCommandLine=InitiatingProcessCommandLine,
        TransferReportId=ReportId;
StagedArchives
| join kind=inner BluetoothTools on DeviceId
| where ToolTime between (StageTime .. StageTime + 30m)
| summarize FirstStageTime=min(StageTime), LastToolTime=max(ToolTime),
    StagedFileCount=dcount(StagedFile), TotalStagedBytes=sum(StagedFileSize),
    PrimaryStagedFile=take_any(StagedFile), StagedFiles=make_set(StagedFile, 30),
    StagedHashes=make_set(StagedFileHash, 30),
    StagingProcesses=make_set(StagingProcess, 10),
    StagingCommands=make_set(StagingCommandLine, 10),
    PrimaryTransferCommand=take_any(TransferCommandLine),
    TransferCommands=make_set(TransferCommandLine, 10),
    TransferParents=make_set(TransferParent, 10),
    TransferReportIds=make_set(TransferReportId, 30)
    by DeviceId, DeviceName, TransferTool, TransferAccount
| project Timestamp=LastToolTime, FirstStageTime, DeviceId, DeviceName,
    TransferTool, TransferAccount, PrimaryStagedFile, StagedFileCount,
    TotalStagedBytes, StagedFiles, StagedHashes, StagingProcesses,
    StagingCommands, PrimaryTransferCommand, TransferCommands,
    TransferParents, TransferReportIds
| order by Timestamp desc
```

#### How it works:

The query builds a set of archives at least 1 MB in size, builds a set of Bluetooth transfer-capable utility launches, joins them by device, and keeps tools started within thirty minutes after staging.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `TransferAccount` to Account, `TransferTool` to Process, and `PrimaryStagedFile` to File.
* Triage: Confirm transfer direction and completion, paired-device identity, Bluetooth profile and adapter state, archive contents and sensitivity, staging process, interactive session, nearby-device ownership, and any network exfiltration fallback.
* Tuning and false positives: Baseline approved field, manufacturing, medical, accessibility, support, and air-gapped transfer workflows by device role, operator, paired device, utility, archive path, size, and time window.
* Validation: Create a benign archive and send it to an owned lab device using each approved platform workflow, confirm utility and file telemetry, then test a receive operation to document false-positive behavior.

#### Sources:

* [MITRE ATT&CK T1011.001 — Exfiltration Over Bluetooth](https://attack.mitre.org/techniques/T1011/001/)
* [Microsoft Learn — DeviceFileEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table)
* [Microsoft Learn — DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
* [Microsoft Learn — Bluetooth user interface and File Transfer Wizard](https://learn.microsoft.com/en-us/windows-hardware/drivers/bluetooth/bluetooth-user-interface)
* [Microsoft Learn — Bluetooth RFCOMM file transfer](https://learn.microsoft.com/en-us/windows/apps/develop/devices-sensors/send-or-receive-files-with-rfcomm)

---

### [[T1048.002]] - Exfiltration Over Asymmetric Encrypted Non-C2 Protocol — Command-line file upload over HTTPS or SCP

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0010-t1048-002-https-scp-command-upload
> tactic_id:: TA0010
> tactic:: Exfiltration
> technique_id:: T1048.002
> technique_name:: Exfiltration Over Asymmetric Encrypted Non-C2 Protocol
> query_name:: Command-line file upload over HTTPS or SCP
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
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Exfiltration, HTTPS, SCP, Asymmetric_Encryption

* Detection hypothesis: An explicit command-line file upload through HTTPS or an SCP remote destination can move staged data over a protocol whose authentication or key establishment uses asymmetric cryptography.
* ATT&CK mapping rationale: T1048.002 includes HTTPS/TLS and secure file-transfer protocols used separately from the existing C2 channel. The query requires upload-oriented syntax, not merely an encrypted connection.
* Telemetry requirements: Defender process creation must preserve complete curl, SCP, or PowerShell upload arguments and parent/account context.
* Surface note: This Defender XDR query uses `Timestamp`. Command lines can expose secrets and must be handled carefully. The query cannot confirm transfer success, bytes, data sensitivity, cryptographic negotiation, or that the destination differs from C2; those are mandatory investigation steps.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where (
        FileName in~ ("curl.exe", "curl")
        and ProcessCommandLine contains "https://"
        and (ProcessCommandLine contains " --upload-file "
            or ProcessCommandLine matches regex @"(?i)(^|\s)-T(\s|$)")
    )
    or (
        FileName in~ ("scp.exe", "scp")
        and ProcessCommandLine matches regex
            @"(?i)\s+[^\s]+@[a-z0-9._-]+:[^\s]+\s*$"
    )
    or (
        FileName in~ ("powershell.exe", "pwsh.exe", "powershell", "pwsh")
        and ProcessCommandLine has_any ("Invoke-WebRequest", "Invoke-RestMethod")
        and ProcessCommandLine contains "https://"
        and (ProcessCommandLine contains " -InFile "
            or ProcessCommandLine contains " -Body ")
        and ProcessCommandLine has_any (" -Method Put", " -Method Post")
    )
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel,
    SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId
| order by Timestamp desc
```

#### How it works:

The hunt requires protocol-appropriate upload semantics: curl upload-file options to HTTPS, an SCP remote target in the final operand, or PowerShell HTTPS PUT/POST with an input file or body.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `AccountName` to Account, `FileName` to Process, and `SHA1` to the transfer-tool FileHash.
* Triage: Recover the local source and remote destination, inspect file sensitivity and staging, resolve destination ownership and certificate, confirm connection and byte telemetry, review credentials or keys, and establish whether this channel differs from C2.
* Tuning and false positives: Baseline software publishing, backup, deployment, diagnostics, support, build, and administrative copy workflows by signed tool, parent, account, source path, destination, certificate, and schedule.
* Validation: Upload a benign test file to an approved HTTPS and SCP endpoint, confirm exact argument capture, correlate network completion, and test download syntax to ensure it is excluded.

#### Sources:

* [MITRE ATT&CK T1048.002 — Exfiltration Over Asymmetric Encrypted Non-C2 Protocol](https://attack.mitre.org/techniques/T1048/002/)
* [Microsoft Learn — DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

---

### [[T1048.001]] - Exfiltration Over Symmetric Encrypted Non-C2 Protocol — Inline symmetric encryption combined with a transfer primitive

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0010-t1048-001-inline-symmetric-encryption-transfer
> tactic_id:: TA0010
> tactic:: Exfiltration
> technique_id:: T1048.001
> technique_name:: Exfiltration Over Symmetric Encrypted Non-C2 Protocol
> query_name:: Inline symmetric encryption combined with a transfer primitive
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
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Exfiltration, Symmetric_Encryption, AES, Transfer

* Detection hypothesis: An inline shell or script command that both applies explicit symmetric encryption and invokes an outbound upload or socket primitive can indicate encrypted exfiltration over a separate protocol.
* ATT&CK mapping rationale: T1048.001 covers data protected with a shared-key algorithm before or during transfer outside the C2 channel; the hunt requires both symmetric cryptography and transfer behavior in the same visible command.
* Telemetry requirements: Defender process telemetry must capture full inline PowerShell, Python, or shell content and its initiating process.
* Surface note: This Defender XDR query uses `Timestamp` and is deliberately narrow. It cannot see compiled or file-based logic, split encryption and transfer processes, payload contents, transfer success, or whether the channel is distinct from C2. Encryption libraries are common in legitimate applications.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where (
        FileName in~ ("powershell.exe", "pwsh.exe", "powershell", "pwsh")
        and (ProcessCommandLine contains "AesManaged"
            or ProcessCommandLine contains "AesGcm"
            or ProcessCommandLine contains "CreateEncryptor(")
        and (ProcessCommandLine contains "Invoke-WebRequest"
            or ProcessCommandLine contains "Invoke-RestMethod"
            or ProcessCommandLine contains "UploadFile("
            or ProcessCommandLine contains "FtpWebRequest")
    )
    or (
        FileName in~ ("python.exe", "python3.exe", "python", "python3")
        and (ProcessCommandLine contains "Crypto.Cipher.AES"
            or ProcessCommandLine contains "cryptography.fernet"
            or ProcessCommandLine contains "AESGCM")
        and (ProcessCommandLine contains "requests.post"
            or ProcessCommandLine contains "requests.put"
            or ProcessCommandLine contains "urllib.request"
            or ProcessCommandLine contains "ftplib.FTP")
    )
    or (
        FileName in~ ("cmd.exe", "bash", "sh", "zsh")
        and ProcessCommandLine contains "openssl enc"
        and (ProcessCommandLine contains "-aes-"
            or ProcessCommandLine contains "-chacha20")
        and ProcessCommandLine has_any ("curl", "scp", "ftp", "nc")
    )
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel,
    SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId
| order by Timestamp desc
```

#### How it works:

The query uses interpreter-specific combinations: .NET AES plus PowerShell transfer APIs, Python symmetric-crypto modules plus network upload libraries, or OpenSSL symmetric encryption plus a command-line transfer tool.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `AccountName` to Account, `FileName` to Process, and `SHA1` to the interpreter or shell FileHash.
* Triage: Recover the command safely, identify source data and output artifact, protect exposed keys or secrets, resolve the destination, correlate network bytes and process descendants, and determine whether the same channel serves C2.
* Tuning and false positives: Baseline approved backup, deployment, data-protection, development, integration, and support scripts by signed parent, script hash, account, key-management path, destination, and execution schedule.
* Validation: Encrypt and upload only synthetic data from an isolated test endpoint, confirm command visibility and correlation, then split the two stages to document this starter's expected false negative.

#### Sources:

* [MITRE ATT&CK T1048.001 — Exfiltration Over Symmetric Encrypted Non-C2 Protocol](https://attack.mitre.org/techniques/T1048/001/)
* [Microsoft Learn — DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
* [Microsoft Learn — .NET AES cryptography](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.aes)

---

### [[T1567.001]] - Exfiltration to Code Repository — Upload to a code-hosting repository or API

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0010-t1567-001-code-repository-upload
> tactic_id:: TA0010
> tactic:: Exfiltration
> technique_id:: T1567.001
> technique_name:: Exfiltration to Code Repository
> query_name:: Upload to a code-hosting repository or API
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data)
> sentinel_tables:: Source-dependent through _Im_WebSession
> asim_schemas:: Web Session
> data_connectors:: Microsoft Sentinel ASIM Web Session-compatible web proxy, firewall, or endpoint source
> required_columns:: TimeGenerated, Url, HttpHost, DstFQDN, DstHostname, HttpRequestMethod, SrcIpAddr, SrcUsername, FileSize, SrcBytes, HttpUserAgent, EventResult
> platforms:: Windows, Linux, macOS, network
> entity_mapping:: IP=SrcIpAddr; Account=SrcUsername; Host=DestinationHost
> lookback:: 24h
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Exfiltration, ASIM, Code_Repository

* Detection hypothesis: Web uploads to public code-hosting APIs or repository endpoints from unusual users, systems, or processes may move proprietary data outside controlled repositories.
* ATT&CK mapping rationale: T1567.001 covers exfiltration through code repositories such as public source-control and snippet services.
* Telemetry requirements: ASIM web-session data with URL, upload method, source identity, and preferably byte counts.
* Surface note: Normal developer traffic can be high volume; repository ownership, source process, and managed organization boundaries are required for useful triage.

#### KQL hunting starter:

```kql
_Im_WebSession(starttime=ago(24h))
| extend ParsedUrlHost = tostring(parse_url(Url).Host)
| extend DestinationHost = tolower(coalesce(ParsedUrlHost, tostring(HttpHost), tostring(DstFQDN), tostring(DstHostname)))
| where DestinationHost =~ "github.com" or DestinationHost endswith ".github.com"
    or DestinationHost =~ "githubusercontent.com" or DestinationHost endswith ".githubusercontent.com"
    or DestinationHost =~ "gitlab.com" or DestinationHost endswith ".gitlab.com"
    or DestinationHost =~ "bitbucket.org" or DestinationHost endswith ".bitbucket.org"
| where HttpRequestMethod in~ ("POST", "PUT", "PATCH")
| extend UploadBytes = coalesce(tolong(FileSize), tolong(SrcBytes), tolong(0))
| summarize
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    TotalUploadBytes = sum(UploadBytes),
    UploadRequests = count(),
    UrlSamples = make_set(Url, 20),
    UserAgents = make_set(HttpUserAgent, 10),
    Results = make_set(EventResult, 5)
    by SrcIpAddr, SrcUsername, DestinationHost, TimeBucket = bin(TimeGenerated, 15m)
| where UploadRequests >= 10 or TotalUploadBytes >= 10485760
| project TimeGenerated = LastSeen, FirstSeen, TimeBucket, SrcIpAddr, SrcUsername, DestinationHost, TotalUploadBytes, UploadRequests, UserAgents, Results, UrlSamples
| order by TimeGenerated desc
```

#### How it works:

The query resolves the destination from absolute or relative-URL ASIM records, applies label-boundary-safe code-host matching, and surfaces write-oriented request or byte volume per source and fifteen-minute period.

#### Operationalization:

* Entity mappings: Map source IP, source account, and destination host to the corresponding entities.
* Triage: Resolve repository and organization ownership, source application and token, uploaded object paths, developer role, endpoint staging, and data classification.
* Tuning and false positives: Allowlist approved enterprise organizations, CI/CD runners, package publication, mirrors, and developer hosts using identity-aware controls rather than domain-only exclusions.
* Validation: Push benign content to an approved test repository and verify proxy or firewall visibility of the method, path, identity, and byte fields.

#### Sources:

* [MITRE ATT&CK T1567.001 — Exfiltration to Code Repository](https://attack.mitre.org/techniques/T1567/001/)
* [Microsoft Learn — ASIM Web Session schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-web)

---

### [[T1567.004]] - Exfiltration Over Webhook — Repeated posts to public webhook services

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0010-t1567-004-public-webhook-posts
> tactic_id:: TA0010
> tactic:: Exfiltration
> technique_id:: T1567.004
> technique_name:: Exfiltration Over Webhook
> query_name:: Repeated posts to public webhook services
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data)
> sentinel_tables:: Source-dependent through _Im_WebSession
> asim_schemas:: Web Session
> data_connectors:: Microsoft Sentinel ASIM Web Session-compatible web proxy, firewall, or endpoint source
> required_columns:: TimeGenerated, Url, HttpHost, DstFQDN, DstHostname, HttpRequestMethod, SrcIpAddr, SrcUsername, HttpUserAgent, FileSize, SrcBytes, EventResult
> platforms:: Windows, Linux, macOS, network
> entity_mapping:: IP=SrcIpAddr; Account=SrcUsername; URL=UrlSamples
> lookback:: 24h
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Exfiltration, ASIM, Webhook

* Detection hypothesis: Automated POST requests to public webhook endpoints can transmit collected data through services commonly allowed by web controls.
* ATT&CK mapping rationale: T1567.004 specifically covers exfiltration through webhook endpoints.
* Telemetry requirements: Web-session telemetry with URL path and method; byte counts and source identity materially improve prioritization.
* Surface note: Collaboration and automation products legitimately use webhooks; tokenized URL paths are sensitive and should be handled carefully.

#### KQL hunting starter:

```kql
_Im_WebSession(starttime=ago(24h))
| extend ParsedUrlHost = tostring(parse_url(Url).Host), NormalizedUrl = tolower(Url)
| extend DestinationHost = tolower(coalesce(ParsedUrlHost, tostring(HttpHost), tostring(DstFQDN), tostring(DstHostname)))
| where HttpRequestMethod =~ "POST"
| where ((DestinationHost in~ ("discord.com", "discordapp.com")
          or DestinationHost endswith ".discord.com"
          or DestinationHost endswith ".discordapp.com")
         and NormalizedUrl contains "/api/webhooks/")
    or ((DestinationHost =~ "hooks.slack.com" or DestinationHost endswith ".hooks.slack.com")
        and NormalizedUrl contains "/services/")
    or DestinationHost =~ "webhook.site" or DestinationHost endswith ".webhook.site"
    or ((DestinationHost =~ "api.telegram.org" or DestinationHost endswith ".api.telegram.org")
        and NormalizedUrl contains "/bot")
| extend UploadBytes = coalesce(tolong(FileSize), tolong(SrcBytes), tolong(0))
| summarize
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    RequestCount = count(),
    TotalUploadBytes = sum(UploadBytes),
    UrlSamples = make_set(Url, 10),
    UserAgents = make_set(HttpUserAgent, 10),
    Results = make_set(EventResult, 5)
    by SrcIpAddr, SrcUsername, DestinationHost, TimeBucket = bin(TimeGenerated, 15m)
| where RequestCount >= 5 or TotalUploadBytes >= 1048576
| project TimeGenerated = LastSeen, FirstSeen, TimeBucket, SrcIpAddr, SrcUsername, DestinationHost, RequestCount, TotalUploadBytes, UserAgents, Results, UrlSamples
| order by TimeGenerated desc
```

#### How it works:

The hunt resolves the destination from absolute or relative-URL ASIM records, requires POST requests to recognizable webhook hosts and paths, and aggregates request and byte volume by source.

#### Operationalization:

* Entity mappings: Map `SrcIpAddr` to IP, `SrcUsername` to Account, and URL samples to URL entities while protecting embedded tokens.
* Triage: Identify the source process or script, webhook owner and workspace, payload size and content type, endpoint staging, and whether credentials or secrets were exposed in the URL.
* Tuning and false positives: Inventory approved automation, incident-response, CI/CD, and notification webhooks by source, destination organization, and managed secret.
* Validation: Send non-sensitive test messages to an approved webhook and confirm URL, method, source identity, and size visibility.

#### Sources:

* [MITRE ATT&CK T1567.004 — Exfiltration Over Webhook](https://attack.mitre.org/techniques/T1567/004/)
* [Microsoft Learn — ASIM Web Session schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-web)

---

### [[T1048.003]] - Exfiltration Over Unencrypted Non-C2 Protocol — Large outbound transfer over a cleartext protocol

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0010-t1048-003-cleartext-large-transfer
> tactic_id:: TA0010
> tactic:: Exfiltration
> technique_id:: T1048.003
> technique_name:: Exfiltration Over Unencrypted Non-C2 Protocol
> query_name:: Large outbound transfer over a cleartext protocol
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data)
> sentinel_tables:: Source-dependent through _Im_NetworkSession
> asim_schemas:: Network Session
> data_connectors:: Microsoft Sentinel ASIM Network Session-compatible firewall, flow, proxy, or endpoint source
> required_columns:: TimeGenerated, EventResult, NetworkDirection, NetworkApplicationProtocol, SrcIpAddr, DstIpAddr, DstHostname, DstPortNumber, SrcBytes, EventVendor, EventProduct
> platforms:: Network
> entity_mapping:: IP=SrcIpAddr; IP=DstIpAddr; Host=DstHostname
> lookback:: 24h
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Exfiltration, ASIM, Cleartext

* Detection hypothesis: A large outbound byte volume over FTP, TFTP, HTTP, or SMTP to an external destination can represent data exfiltration through a cleartext non-C2 channel.
* ATT&CK mapping rationale: T1048.003 covers unencrypted transfer over an alternative protocol that is not the established C2 channel.
* Telemetry requirements: ASIM network sessions with inspected application protocol, direction, and source-byte counts.
* Surface note: Port-only protocol inference is insufficient; use parsers backed by application-aware firewall, proxy, IDS, or endpoint telemetry.

#### KQL hunting starter:

```kql
_Im_NetworkSession(starttime=ago(24h), eventresult="Success")
| where NetworkDirection =~ "Outbound"
| where NetworkApplicationProtocol in~ ("FTP", "TFTP", "HTTP", "SMTP")
| where SrcBytes >= 52428800
| summarize
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    TotalBytesSent = sum(SrcBytes),
    SessionCount = count(),
    DestinationHosts = make_set(DstHostname, 10),
    DestinationPorts = make_set(DstPortNumber, 10),
    Products = make_set(strcat(EventVendor, "/", EventProduct), 10)
    by SrcIpAddr, DstIpAddr, NetworkApplicationProtocol, TimeBucket = bin(TimeGenerated, 15m)
| project TimeGenerated = LastSeen, FirstSeen, TimeBucket, SrcIpAddr, DstIpAddr, DestinationHosts, NetworkApplicationProtocol, DestinationPorts, TotalBytesSent, SessionCount, Products
| order by TimeGenerated desc
```

#### How it works:

The query limits successful ASIM-normalized outbound sessions to selected cleartext application protocols and at least fifty megabytes sent per session before aggregation.

#### Operationalization:

* Entity mappings: Map source and destination addresses to IP and populated destination hostnames to Host.
* Triage: Identify the source process and user, transferred object, destination owner, protocol authentication, content inspection, and whether the route was approved.
* Tuning and false positives: Baseline sanctioned mail relays, software distribution, public web publishing, data feeds, and file-transfer gateways; adjust size by protocol and business unit.
* Validation: Transfer a benign large file through a controlled cleartext test service and confirm direction, application protocol, and source bytes are normalized correctly.

#### Sources:

* [MITRE ATT&CK T1048.003 — Exfiltration Over Unencrypted Non-C2 Protocol](https://attack.mitre.org/techniques/T1048/003/)
* [Microsoft Learn — ASIM Network Session schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-network)

---

### [[T1029]] - Scheduled Transfer — Recurring large transfer at a narrow hour range

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0010-t1029-recurring-transfer-hour
> tactic_id:: TA0010
> tactic:: Exfiltration
> technique_id:: T1029
> technique_name:: Scheduled Transfer
> query_name:: Recurring large transfer at a narrow hour range
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data)
> sentinel_tables:: Source-dependent through _Im_NetworkSession
> asim_schemas:: Network Session
> data_connectors:: Microsoft Sentinel ASIM Network Session-compatible firewall, flow, or endpoint source
> required_columns:: TimeGenerated, EventResult, NetworkDirection, SrcIpAddr, DstIpAddr, DstHostname, DstPortNumber, NetworkApplicationProtocol, SrcBytes
> platforms:: Network
> entity_mapping:: IP=SrcIpAddr; IP=DstIpAddr; Host=DestinationHosts
> lookback:: 7d
> schedule:: 1h
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Low
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Exfiltration, ASIM, Scheduled

* Detection hypothesis: Large transfers recurring on several days within one or two UTC hours to the same destination can indicate scheduled exfiltration.
* ATT&CK mapping rationale: T1029 covers transfers performed at particular times or intervals to blend with traffic or avoid observation.
* Telemetry requirements: Seven days of normalized network sessions with direction, source-byte counts, and stable source and destination addressing.
* Surface note: The hour calculation is UTC and should be converted or interpreted for the tenant's operating regions and maintenance windows. External classification relies on the ASIM parser's normalized `NetworkDirection`; validate direction semantics for every enabled source.

#### KQL hunting starter:

```kql
_Im_NetworkSession(starttime=ago(7d), eventresult="Success")
| where NetworkDirection =~ "Outbound"
| where isnotempty(DstIpAddr)
| where SrcBytes >= 10485760
| extend HourOfDayUtc = datetime_part("Hour", TimeGenerated)
| summarize
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    ActiveDays = dcount(startofday(TimeGenerated)),
    TransferEvents = count(),
    TotalBytesSent = sum(SrcBytes),
    ActiveHoursUtc = make_set(HourOfDayUtc, 24),
    DestinationHosts = make_set(DstHostname, 10),
    DestinationPorts = make_set(DstPortNumber, 10),
    Protocols = make_set(NetworkApplicationProtocol, 10)
    by SrcIpAddr, DstIpAddr
| where ActiveDays >= 3 and TransferEvents >= 3 and array_length(ActiveHoursUtc) <= 2
| project TimeGenerated = LastSeen, FirstSeen, SrcIpAddr, DstIpAddr, DestinationHosts, ActiveDays, TransferEvents, TotalBytesSent, ActiveHoursUtc, DestinationPorts, Protocols
| order by TimeGenerated desc
```

#### How it works:

The hunt keeps successful outbound transfers of at least ten megabytes to external IPv4 destinations and finds source-destination pairs active on three or more days but confined to no more than two UTC hours.

#### Operationalization:

* Entity mappings: Map source and destination addresses to IP and destination-host values to Host.
* Triage: Inspect exact intervals, source process or job scheduler, destination ownership, transferred content, user context, and whether the timing aligns with backups or reporting.
* Tuning and false positives: Exclude approved backups, replication, telemetry exports, batch interfaces, patching, and business data exchanges by identity, destination, and schedule.
* Validation: Schedule controlled lab transfers over several days or temporarily lower `ActiveDays` for test data and verify hour and byte aggregation.

#### Sources:

* [MITRE ATT&CK T1029 — Scheduled Transfer](https://attack.mitre.org/techniques/T1029/)
* [Microsoft Learn — ASIM Network Session schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-network)

---

### [[T1030]] - Data Transfer Size Limits — Repeated nearly uniform outbound transfer sizes

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0010-t1030-uniform-transfer-chunks
> tactic_id:: TA0010
> tactic:: Exfiltration
> technique_id:: T1030
> technique_name:: Data Transfer Size Limits
> query_name:: Repeated nearly uniform outbound transfer sizes
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data)
> sentinel_tables:: Source-dependent through _Im_NetworkSession
> asim_schemas:: Network Session
> data_connectors:: Microsoft Sentinel ASIM Network Session-compatible firewall, flow, or endpoint source
> required_columns:: TimeGenerated, EventResult, NetworkDirection, SrcIpAddr, DstIpAddr, DstHostname, DstPortNumber, NetworkApplicationProtocol, SrcBytes
> platforms:: Network
> entity_mapping:: IP=SrcIpAddr; IP=DstIpAddr; Host=DestinationHosts
> lookback:: 24h
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Low
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Exfiltration, ASIM, Chunking

* Detection hypothesis: Many outbound sessions with nearly identical nontrivial byte counts to one destination may reflect data divided into fixed-size chunks.
* ATT&CK mapping rationale: T1030 covers limiting or segmenting transfer size to avoid thresholds or make exfiltration less conspicuous.
* Telemetry requirements: ASIM network sessions with accurate per-session source-byte counts and direction.
* Surface note: Chunked application protocols, replication, backups, and streaming frequently produce uniform sizes; this is a low-confidence statistical hunt.

#### KQL hunting starter:

```kql
_Im_NetworkSession(starttime=ago(24h), eventresult="Success")
| where NetworkDirection =~ "Outbound"
| where SrcBytes >= 102400
| summarize
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    TransferCount = count(),
    AverageBytes = avg(todouble(SrcBytes)),
    StandardDeviationBytes = stdev(todouble(SrcBytes)),
    TotalBytesSent = sum(SrcBytes),
    SizeSamples = make_set(SrcBytes, 20),
    DestinationHosts = make_set(DstHostname, 10),
    DestinationPorts = make_set(DstPortNumber, 10),
    Protocols = make_set(NetworkApplicationProtocol, 10)
    by SrcIpAddr, DstIpAddr, TimeBucket = bin(TimeGenerated, 15m)
| where TransferCount >= 20 and StandardDeviationBytes <= AverageBytes * 0.10
| project TimeGenerated = LastSeen, FirstSeen, TimeBucket, SrcIpAddr, DstIpAddr, DestinationHosts, TransferCount, AverageBytes, StandardDeviationBytes, TotalBytesSent, SizeSamples, DestinationPorts, Protocols
| order by TimeGenerated desc
```

#### How it works:

The query measures count, mean, and standard deviation of source bytes and flags twenty or more transfers whose size varies by no more than ten percent of the mean.

#### Operationalization:

* Entity mappings: Map source and destination addresses to IP and destination hosts to Host.
* Triage: Plot session timing, inspect application protocol and process, identify transferred content, compare peer behavior, and validate destination ownership.
* Tuning and false positives: Baseline streaming, backups, synchronization, message queues, health telemetry, and fixed-record business integrations; tune by application and source class.
* Validation: Send fixed-size benign chunks to a controlled test endpoint and verify source-byte measurements and variance calculation.

#### Sources:

* [MITRE ATT&CK T1030 — Data Transfer Size Limits](https://attack.mitre.org/techniques/T1030/)
* [Microsoft Learn — ASIM Network Session schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-network)

---

### [[T1052.001]] - Exfiltration over USB — Archive or document files created after USB mount

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0010-t1052-001-usb-file-write
> tactic_id:: TA0010
> tactic:: Exfiltration
> technique_id:: T1052.001
> technique_name:: Exfiltration over USB
> query_name:: Archive or document files created after USB mount
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceEvents, DeviceFileEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: Timestamp, ActionType, DeviceId, DeviceName, AdditionalFields, FolderPath, FileName, FileSize, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=InitiatingProcessAccountName; File=Files
> lookback:: 24h
> schedule:: Manual hunt; 15m custom-detection candidate after validation
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Exfiltration, USB

* Detection hypothesis: Creation of archives or business documents on a removable drive shortly after it is mounted can indicate physical-media exfiltration.
* ATT&CK mapping rationale: T1052.001 specifically covers copying data to USB media for physical removal.
* Telemetry requirements: Defender for Endpoint USB mount events and file creation events with consistent `DeviceId` and drive-letter paths.
* Surface note: This Defender XDR query uses `Timestamp`; USB metadata in `AdditionalFields` can vary, so validate property names and drive-letter format.

#### KQL hunting starter:

```kql
let UsbMounts =
    DeviceEvents
    | where Timestamp >= ago(24h)
    | where ActionType == "UsbDriveMounted"
    | extend MountDetails = parse_json(AdditionalFields)
    | extend DriveLetter = tostring(MountDetails.DriveLetter), UsbProduct = tostring(MountDetails.ProductName), UsbSerial = tostring(MountDetails.SerialNumber)
    | where isnotempty(DriveLetter)
    | project DeviceId, DeviceName, MountTime = Timestamp, DriveLetter, UsbProduct, UsbSerial;
DeviceFileEvents
| where Timestamp >= ago(24h)
| where ActionType == "FileCreated"
| where FileName matches regex @"(?i)\.(zip|7z|rar|tar|gz|docx?|xlsx?|pptx?|pdf|csv|pst|ost|bak|db)$"
| join kind=inner UsbMounts on DeviceId, DeviceName
| where Timestamp between (MountTime .. MountTime + 6h)
| where FolderPath startswith DriveLetter
| summarize
    FirstWrite = min(Timestamp),
    LastWrite = max(Timestamp),
    FileCount = dcount(strcat(FolderPath, "\\", FileName)),
    TotalBytes = sum(FileSize),
    Files = make_set(strcat(FolderPath, "\\", FileName), 30),
    Processes = make_set(InitiatingProcessFileName, 10),
    CommandLines = make_set(InitiatingProcessCommandLine, 10)
    by DeviceId, DeviceName, InitiatingProcessAccountName, DriveLetter, UsbProduct, UsbSerial, MountTime
| project Timestamp = LastWrite, FirstWrite, MountTime, DeviceId, DeviceName, InitiatingProcessAccountName, DriveLetter, UsbProduct, UsbSerial, FileCount, TotalBytes, Files, Processes, CommandLines
| order by Timestamp desc
```

#### How it works:

The hunt parses mounted-drive metadata, joins later file creation on the same endpoint, limits paths to the mounted drive, and summarizes likely collected file types.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, the initiating account to Account, and file samples to File.
* Triage: Validate media ownership and policy, inspect file sensitivity and source paths, identify the writing process, determine whether encryption was used, and preserve device serial information.
* Tuning and false positives: Exclude approved encrypted media, imaging, field-service, evidence collection, media production, and backup workflows by device serial, user, and endpoint group.
* Validation: Mount an authorized test USB device and copy benign documents, then confirm drive parsing and path matching before operational use.

#### Sources:

* [MITRE ATT&CK T1052.001 — Exfiltration over USB](https://attack.mitre.org/techniques/T1052/001/)
* [Microsoft Learn — DeviceEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceevents-table)
* [Microsoft Learn — DeviceFileEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table)

---

### [[T1020]] - Automated Exfiltration — Command-line bulk upload or synchronization

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0010-t1020-bulk-upload-command
> tactic_id:: TA0010
> tactic:: Exfiltration
> technique_id:: T1020
> technique_name:: Automated Exfiltration
> query_name:: Command-line bulk upload or synchronization
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: Timestamp, DeviceId, DeviceName, FileName, FolderPath, ProcessCommandLine, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
> platforms:: Windows, Linux, macOS
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Manual hunt; 1h custom-detection candidate after validation
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Exfiltration, Automation

* Detection hypothesis: Command-line synchronization or recursive upload tools pointed at cloud, object-storage, or web destinations can automate exfiltration of directory trees.
* ATT&CK mapping rationale: T1020 covers automated collection-and-transfer mechanisms rather than one-off manual file movement.
* Telemetry requirements: Defender for Endpoint process creation telemetry with complete command-line arguments.
* Surface note: This Defender XDR query uses `Timestamp`; cloud administration and backup use the same tools, so source, destination, operator, and schedule determine risk.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where
    (FileName in~ ("rclone.exe", "rclone") and ProcessCommandLine has_any (" copy ", " sync ", " move "))
    or (FileName in~ ("azcopy.exe", "azcopy") and ProcessCommandLine has_any (" copy ", " sync ", "--recursive"))
    or (FileName in~ ("aws.exe", "aws") and ProcessCommandLine has "s3" and ProcessCommandLine has_any (" sync ", " cp ", "--recursive"))
    or (FileName in~ ("gsutil.exe", "gsutil") and ProcessCommandLine has_any (" -m cp ", " rsync "))
    or (FileName in~ ("curl.exe", "curl") and ProcessCommandLine has_any ("--upload-file", " -T "))
    or (FileName in~ ("powershell.exe", "pwsh.exe") and ProcessCommandLine has "Invoke-WebRequest" and ProcessCommandLine has_any ("-Method Put", "-Method Post", "-InFile"))
| project Timestamp, DeviceId, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
| order by Timestamp desc
```

#### How it works:

The query selects cross-platform upload and synchronization tools only when their command line includes recursive, copy, sync, move, or file-upload behavior.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `AccountName` to Account, `FileName` to Process, and `SHA1` to FileHash.
* Triage: Extract source and destination paths, cloud account and token, process ancestry, scheduled-task or service context, transfer logs, and data classification.
* Tuning and false positives: Allowlist approved backup, deployment, data engineering, and cloud migration commands by exact destination, account, signer, parent, and schedule.
* Validation: Upload a benign lab directory to an approved test destination and verify the full command line and process ancestry.

#### Sources:

* [MITRE ATT&CK T1020 — Automated Exfiltration](https://attack.mitre.org/techniques/T1020/)
* [Microsoft Learn — DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

---

### [[T1020.001]] - Traffic Duplication — Concurrent flow pairs with near-identical byte and packet counts

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0010-t1020-001-near-duplicate-flow-pairs
> tactic_id:: TA0010
> tactic:: Exfiltration
> technique_id:: T1020.001
> technique_name:: Traffic Duplication
> query_name:: Concurrent flow pairs with near-identical byte and packet counts
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: Source-dependent through _Im_NetworkSession
> asim_schemas:: Network Session
> data_connectors:: ASIM Network Session-compatible NetFlow, network-tap, firewall, or cloud-flow source with byte and packet counts
> required_columns:: TimeGenerated, EventResult, EventType, NetworkDirection, NetworkProtocol, SrcIpAddr, DstIpAddr, DstPortNumber, SrcBytes, SrcPackets, EventCount, EventProduct
> platforms:: IaaS, Network Devices
> entity_mapping:: IP=SrcIpAddr; IP=OriginalDstIp; IP=MirrorDstIp
> lookback:: 1h
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Exfiltration, Traffic_Duplication, ASIM

* Detection hypothesis: Two large flows from the same source during the same minute with nearly identical byte and packet counts but different destinations can indicate traffic mirroring to an adversary-controlled collector.
* ATT&CK mapping rationale: T1020.001 is automated exfiltration through traffic duplication; near-equal concurrent flow measurements are a network-level consequence of mirroring and avoid dependence on a specific network-device command.
* Telemetry requirements: A network-centric ASIM parser must populate reliable source byte and packet counts for individual or consistently aggregated flows and preserve post-NAT destinations.
* Surface note: This workspace query uses `TimeGenerated`. It is conditional on packet-and-byte telemetry and is a heuristic: multicast, replication, load balancing, monitoring, backup, and retransmission can create similar flow pairs.

#### KQL hunting starter:

```kql
let CandidateFlows = materialize(
    _Im_NetworkSession(starttime=ago(1h), eventresult="Success")
    | where EventType in~ ("NetworkSession", "Flow")
    | where NetworkDirection =~ "Outbound"
    | where isnotempty(SrcIpAddr) and isnotempty(DstIpAddr)
    | where SrcBytes >= 1048576 and SrcPackets >= 100
    | summarize FlowBytes=sum(SrcBytes), FlowPackets=sum(SrcPackets),
        SessionCount=sum(EventCount), Products=make_set(EventProduct, 10)
        by SrcIpAddr, DstIpAddr, DstPortNumber, NetworkProtocol,
            TimeBucket=bin(TimeGenerated, 1m));
CandidateFlows
| project SrcIpAddr, OriginalDstIp=DstIpAddr, OriginalDstPort=DstPortNumber,
    NetworkProtocol, TimeBucket, OriginalBytes=FlowBytes,
    OriginalPackets=FlowPackets, OriginalSessions=SessionCount, OriginalProducts=Products
| join kind=inner (
    CandidateFlows
    | project SrcIpAddr, MirrorDstIp=DstIpAddr, MirrorDstPort=DstPortNumber,
        NetworkProtocol, TimeBucket, MirrorBytes=FlowBytes,
        MirrorPackets=FlowPackets, MirrorSessions=SessionCount, MirrorProducts=Products)
    on SrcIpAddr, NetworkProtocol, TimeBucket
| where strcmp(OriginalDstIp, MirrorDstIp) < 0
| extend ByteDifferenceRatio=abs(OriginalBytes - MirrorBytes) / todouble(max_of(OriginalBytes, MirrorBytes)),
    PacketDifferenceRatio=abs(OriginalPackets - MirrorPackets) / todouble(max_of(OriginalPackets, MirrorPackets))
| where ByteDifferenceRatio <= 0.05 and PacketDifferenceRatio <= 0.05
| project TimeGenerated=TimeBucket + 1m, SrcIpAddr, NetworkProtocol,
    OriginalDstIp, OriginalDstPort, MirrorDstIp, MirrorDstPort,
    OriginalBytes, MirrorBytes, OriginalPackets, MirrorPackets,
    ByteDifferenceRatio, PacketDifferenceRatio, OriginalSessions, MirrorSessions,
    OriginalProducts, MirrorProducts
| order by TimeGenerated desc
```

#### How it works:

The query aggregates sufficiently large ASIM-normalized outbound flow records per minute, self-joins them by source, protocol, and time, removes duplicate pair ordering, and retains byte and packet measurements within five percent.

#### Operationalization:

* Entity mappings: Map `SrcIpAddr`, `OriginalDstIp`, and `MirrorDstIp` to IP.
* Triage: Confirm whether either destination is an approved collector, packet broker, IDS, backup target, or replication peer; review network-device changes, cloud mirroring configuration, routes, NAT, and traffic volume before and after the pair.
* Tuning and false positives: Scope to assets capable of mirroring, compare destination ports and duration where available, exclude documented monitoring and replication pairs, and tune ratio/volume thresholds per flow exporter.
* Validation: Mirror a controlled lab flow to an authorized collector, confirm the exporter represents both legs with comparable counters, and document how sampling and aggregation affect the similarity ratios.

#### Sources:

* [MITRE ATT&CK T1020.001 — Traffic Duplication](https://attack.mitre.org/techniques/T1020/001/)
* [Microsoft Learn — ASIM Network Session schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-network)

---

### [[T1041]] - Exfiltration Over C2 Channel — Established low-volume channel followed by an outbound byte surge

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0010-t1041-channel-followed-by-upload-surge
> tactic_id:: TA0010
> tactic:: Exfiltration
> technique_id:: T1041
> technique_name:: Exfiltration Over C2 Channel
> query_name:: Established low-volume channel followed by an outbound byte surge
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: Source-dependent through _Im_NetworkSession
> asim_schemas:: Network Session
> data_connectors:: ASIM Network Session-compatible firewall, flow, proxy, or endpoint source with byte counts
> required_columns:: TimeGenerated, EventResult, NetworkDirection, NetworkApplicationProtocol, SrcIpAddr, SrcHostname, DstIpAddr, DstHostname, DstPortNumber, SrcBytes, DstBytes, EventCount
> platforms:: Windows, Linux, macOS, Network Devices
> entity_mapping:: IP=SrcIpAddr; IP=DstIpAddr; Host=PrimarySourceHost; DNS=DstHostname
> lookback:: 24h
> schedule:: 1h
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Exfiltration, C2_Channel, ASIM

* Detection hypothesis: A source-destination pair that maintains recurring low-volume communications and then sends a large outbound payload may be reusing its command channel to exfiltrate collected data.
* ATT&CK mapping rationale: T1041 requires data transfer over an existing C2 channel; the historical recurrence plus current byte surge expresses both the established-channel and exfiltration phases without relying on a known-bad endpoint.
* Telemetry requirements: A normalized network source must provide outbound direction and source-byte counts consistently over the full correlation window.
* Surface note: This workspace query uses `TimeGenerated`. Recurrence does not prove C2, and byte direction can be inverted by some parsers; validate parser semantics and investigate the process or identity behind the flow.

#### KQL hunting starter:

```kql
let ChannelHistory =
    _Im_NetworkSession(starttime=ago(24h), endtime=ago(1h))
    | where EventResult =~ "Success" and NetworkDirection =~ "Outbound"
    | where isnotempty(SrcIpAddr) and isnotempty(DstIpAddr)
    | summarize WindowBytes=sum(SrcBytes), WindowSessions=sum(EventCount)
        by SrcIpAddr, DstIpAddr, DstHostname, DstPortNumber,
            NetworkApplicationProtocol, Window=bin(TimeGenerated, 15m)
    | summarize ActiveWindows=dcount(Window), HistoricalSessions=sum(WindowSessions),
        MedianWindowBytes=percentile(WindowBytes, 50),
        HistoricalMaxBytes=max(WindowBytes)
        by SrcIpAddr, DstIpAddr, DstHostname, DstPortNumber, NetworkApplicationProtocol
    | where ActiveWindows >= 4 and MedianWindowBytes <= 1048576;
_Im_NetworkSession(starttime=ago(1h), eventresult="Success")
| where NetworkDirection =~ "Outbound"
| where isnotempty(SrcIpAddr) and isnotempty(DstIpAddr)
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    CurrentBytes=sum(SrcBytes), CurrentReceivedBytes=sum(DstBytes),
    CurrentSessions=sum(EventCount), PrimarySourceHost=take_any(SrcHostname),
    SourceHosts=make_set(SrcHostname, 20)
    by SrcIpAddr, DstIpAddr, DstHostname, DstPortNumber,
        NetworkApplicationProtocol, TimeBucket=bin(TimeGenerated, 15m)
| where CurrentBytes >= 104857600
| join kind=inner ChannelHistory
    on SrcIpAddr, DstIpAddr, DstHostname, DstPortNumber, NetworkApplicationProtocol
| where CurrentBytes >= max_of(HistoricalMaxBytes * 5, 104857600)
| project TimeGenerated=LastSeen, FirstSeen, TimeBucket, SrcIpAddr,
    PrimarySourceHost, SourceHosts,
    DstIpAddr, DstHostname, DstPortNumber, NetworkApplicationProtocol,
    CurrentBytes, CurrentReceivedBytes, CurrentSessions, ActiveWindows,
    HistoricalSessions, MedianWindowBytes, HistoricalMaxBytes
| order by TimeGenerated desc
```

#### How it works:

The historical branch finds ASIM-normalized outbound source-destination channels active in at least four low-volume windows. Current traffic is retained when outbound bytes exceed 100 MB and are at least five times the largest prior fifteen-minute window.

#### Operationalization:

* Entity mappings: Map `SrcIpAddr` and `DstIpAddr` to IP, `PrimarySourceHost` to Host, and `DstHostname` to DNS; retain `SourceHosts` as investigation context.
* Triage: Identify the initiating process or workload, destination ownership, DNS and certificate history, cadence before the surge, data staging on the source, byte direction, protocol, and any endpoint or identity alerts.
* Tuning and false positives: Baseline backup, synchronization, telemetry upload, software distribution, remote administration, and business APIs by source-destination pair and schedule. Adjust ratios and absolute bytes by asset role.
* Validation: Generate periodic low-volume lab traffic followed by an authorized larger upload through the same destination and confirm parser direction, byte accounting, and aggregation behavior.

#### Sources:

* [MITRE ATT&CK T1041 — Exfiltration Over C2 Channel](https://attack.mitre.org/techniques/T1041/)
* [Microsoft Learn — ASIM Network Session schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-network)

---

### [[T1537]] - Transfer Data to Cloud Account — Burst of anonymous or external cloud-sharing grants

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0010-t1537-external-cloud-sharing-burst
> tactic_id:: TA0010
> tactic:: Exfiltration
> technique_id:: T1537
> technique_name:: Transfer Data to Cloud Account
> query_name:: Burst of anonymous or external cloud-sharing grants
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: OfficeActivity
> asim_schemas:: None
> data_connectors:: Microsoft 365
> required_columns:: TimeGenerated, OfficeWorkload, Operation, ResultStatus, UserId, UserDomain, ClientIP, OfficeObjectId, Site_Url, SourceFileName, SharingType, UserSharedWith, TargetUserOrGroupName, TargetUserOrGroupType, UniqueSharingId
> platforms:: Office Suite, SaaS
> entity_mapping:: Account=UserId; Account=PrimaryExternalTarget; IP=ClientIP; URL=PrimarySharedObject
> lookback:: 7d
> schedule:: 1h
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Exfiltration, Cloud_Account, External_Sharing

* Detection hypothesis: A user rapidly granting anonymous, guest, partner, or outside-domain access to many SharePoint or OneDrive objects can move data to an adversary-controlled account without a conventional external network transfer.
* ATT&CK mapping rationale: T1537 explicitly includes cloud-native sharing and synchronization to another account on the same service; sharing-operation, target-type, target-domain, and object fan-out evidence directly represent that mechanism.
* Telemetry requirements: Microsoft 365 unified audit sharing events must be ingested with target, sharing type, object, actor, source IP, and result fields.
* Surface note: This workspace query uses `TimeGenerated`. Audit operation names and target-field population vary by sharing workflow; anonymous links have no target account and must be triaged from the raw event.

#### KQL hunting starter:

```kql
OfficeActivity
| where TimeGenerated >= ago(7d)
| where OfficeWorkload in~ ("SharePoint", "OneDrive")
| where Operation in~ ("AnonymousLinkCreated", "SecureLinkCreated", "AddedToSecureLink",
    "SharingInvitationCreated", "SharingSet", "CompanyLinkCreated")
| where ResultStatus in~ ("Succeeded", "Success", "True")
| extend ExternalTarget=coalesce(UserSharedWith, TargetUserOrGroupName),
    ActorDomain=tolower(UserDomain)
| extend TargetDomain=tolower(extract(@"@([^@]+)$", 1, ExternalTarget)),
    IsAnonymous=Operation =~ "AnonymousLinkCreated" or SharingType contains "Anonymous"
| where IsAnonymous
    or TargetUserOrGroupType in~ ("Guest", "Partner", "External")
    or (isnotempty(TargetDomain) and isnotempty(ActorDomain) and TargetDomain != ActorDomain)
| extend SharedObject=coalesce(OfficeObjectId, strcat(Site_Url, "/", SourceFileName))
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    SharingEventCount=count(), SharedObjectCount=dcount(SharedObject),
    ExternalTargetCount=dcount(ExternalTarget),
    PrimaryExternalTarget=take_any(ExternalTarget),
    PrimarySharedObject=take_any(SharedObject),
    ExternalTargets=make_set(ExternalTarget, 50),
    SharedObjects=make_set(SharedObject, 50), Sites=make_set(Site_Url, 20),
    SharingTypes=make_set(SharingType, 10), Operations=make_set(Operation, 10),
    SharingIds=make_set(UniqueSharingId, 30)
    by UserId, ClientIP, TimeBucket=bin(TimeGenerated, 15m)
| where SharedObjectCount >= 10 or ExternalTargetCount >= 3 or SharingEventCount >= 15
| project TimeGenerated=LastSeen, FirstSeen, TimeBucket, UserId, ClientIP,
    PrimaryExternalTarget, PrimarySharedObject, SharingEventCount,
    SharedObjectCount, ExternalTargetCount,
    ExternalTargets, SharedObjects, Sites, SharingTypes, Operations, SharingIds
| order by TimeGenerated desc
```

#### How it works:

The hunt selects successful cloud-sharing operations, classifies anonymous, guest, partner, and outside-domain targets, and highlights actors who expose many objects or grant access to several external accounts within fifteen minutes.

#### Operationalization:

* Entity mappings: Map `UserId` and `PrimaryExternalTarget` to Account, `ClientIP` to IP, and `PrimarySharedObject` to URL or CloudResource as appropriate; retain arrays as investigation context.
* Triage: Resolve recipient tenant and account ownership, inspect file sensitivity and labels, link type and expiration, actor sign-ins and device, sharing history, download activity, and whether access remains active.
* Tuning and false positives: Baseline partner collaboration, legal exchange, customer portals, HR recruiting, support, and public publishing by site, actor group, approved external domain, link type, and data classification.
* Validation: Share benign files from a test site with an approved guest and an expiring anonymous link, then confirm operation names, target fields, object identity, result values, and revocation workflow.

#### Sources:

* [MITRE ATT&CK T1537 — Transfer Data to Cloud Account](https://attack.mitre.org/techniques/T1537/)
* [Microsoft Learn — OfficeActivity table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity)
* [Microsoft Learn — Audit log activities](https://learn.microsoft.com/en-us/purview/audit-log-activities)

---

### [[T1567.003]] - Exfiltration to Text Storage Sites — Categorized text-storage upload burst

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0010-t1567-003-text-storage-upload-burst
> tactic_id:: TA0010
> tactic:: Exfiltration
> technique_id:: T1567.003
> technique_name:: Exfiltration to Text Storage Sites
> query_name:: Categorized text-storage upload burst
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: Source-dependent through _Im_WebSession
> asim_schemas:: Web Session
> data_connectors:: ASIM Web Session-compatible proxy or web-security gateway with URL category and request-body bytes
> required_columns:: TimeGenerated, EventResult, NetworkDirection, SrcIpAddr, SrcUsername, SrcProcessName, Url, UrlCategory, DstFQDN, HttpRequestMethod, HttpRequestBodyBytes, FileSize, HttpUserAgent
> platforms:: Windows, Linux, macOS, Network Devices
> entity_mapping:: IP=SrcIpAddr; Account=SrcUsername; Process=PrimaryProcess; DNS=DstFQDN; URL=PrimaryUrl
> lookback:: 24h
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Exfiltration, Text_Storage, ASIM

* Detection hypothesis: Repeated POST, PUT, or PATCH requests carrying nontrivial content to sites classified by the organization's web gateway as paste, text-storage, or code-snippet services can indicate data exfiltration.
* ATT&CK mapping rationale: T1567.003 specifically covers moving data to text-storage sites; web method, request-body size, service category, and source identity provide behavioral evidence without embedding a static site or IOC list.
* Telemetry requirements: The ASIM Web Session parser must populate normalized URL category and either request-body or uploaded-file size from a layer-seven proxy or security gateway.
* Surface note: This workspace query uses `TimeGenerated` and schema 0.2.7 request-body fields. It is intentionally conditional; parsers that omit category or body size cannot support this source-agnostic hunt.

#### KQL hunting starter:

```kql
_Im_WebSession(starttime=ago(24h), eventresult="Success")
| where NetworkDirection =~ "Outbound"
| where HttpRequestMethod in~ ("POST", "PUT", "PATCH")
| where UrlCategory has_any ("paste", "text storage", "text-storage", "code snippet", "code sharing")
| extend UploadBytes=coalesce(tolong(HttpRequestBodyBytes), tolong(FileSize), 0)
| where UploadBytes >= 4096
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    RequestCount=count(), TotalUploadBytes=sum(UploadBytes),
    UrlSamples=make_set(Url, 20), Categories=make_set(UrlCategory, 10),
    UserAgents=make_set(HttpUserAgent, 10),
    PrimaryProcess=take_any(SrcProcessName), Processes=make_set(SrcProcessName, 10),
    PrimaryUrl=take_any(Url)
    by SrcIpAddr, SrcUsername, DstFQDN, TimeBucket=bin(TimeGenerated, 15m)
| where RequestCount >= 5 or TotalUploadBytes >= 102400
| project TimeGenerated=LastSeen, FirstSeen, TimeBucket, SrcIpAddr,
    SrcUsername, PrimaryProcess, Processes, DstFQDN, PrimaryUrl,
    RequestCount, TotalUploadBytes, Categories, UserAgents, UrlSamples
| order by TimeGenerated desc
```

#### How it works:

The query uses the web gateway's content category instead of hard-coded domains, requires a write-oriented HTTP method and at least 4 KB per request, then aggregates request and upload volume by source and destination.

#### Operationalization:

* Entity mappings: Map `SrcIpAddr` to IP, `SrcUsername` to Account, `PrimaryProcess` to Process, `DstFQDN` to DNS, and `PrimaryUrl` to URL while protecting embedded secrets; retain arrays as investigation context.
* Triage: Identify the source process and user, inspect URL path and service account ownership, request timing and body metadata, endpoint staging, data sensitivity, and related authentication or browser events.
* Tuning and false positives: Allowlist sanctioned developer, support, incident-response, and collaboration workflows by managed account, destination organization, process, and device rather than disabling the entire category.
* Validation: Post controlled non-sensitive text to an approved test service through the monitored gateway and confirm category, method, request-body bytes, source identity, process, and result fields.

#### Sources:

* [MITRE ATT&CK T1567.003 — Exfiltration to Text Storage Sites](https://attack.mitre.org/techniques/T1567/003/)
* [Microsoft Learn — ASIM Web Session schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-web)
