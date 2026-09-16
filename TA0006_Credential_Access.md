# TA0006 - Credential Access

[[00_Master_KQL_Index|← Master KQL index]]

These behavior-based hunting starters cover selected ATT&CK v19.2 Credential Access techniques across identity, Active Directory, endpoint, and network telemetry. Every example is a **Hunting starter** with **Syntax reviewed; tenant validation required** status; none is production-ready without local authentication-error semantics, audit-policy checks, service-account baselines, and controlled validation.

### [[T1110.003]] - Password Spraying — One source failing across many Entra users

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0006-t1110-003-entra-password-spray
> tactic_id:: TA0006
> tactic:: Credential Access
> technique_id:: T1110.003
> technique_name:: Password Spraying
> query_name:: One source failing across many Entra users
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: SigninLogs
> asim_schemas:: Authentication concept; raw table used
> data_connectors:: Microsoft Entra ID
> required_columns:: TimeGenerated, UserPrincipalName, IPAddress, ResultType, ResultDescription, AppDisplayName, ClientAppUsed, Location
> platforms:: Identity Provider, SaaS
> entity_mapping:: Account=UserPrincipalName; IP=IPAddress; CloudApplication=AppDisplayName
> lookback:: 1d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, credential-access, T1110.003, signinlogs, password-spray, hunting

- **Detection hypothesis:** A single IP producing invalid-credential failures for many distinct users within a short window can indicate password spraying.
- **ATT&CK mapping rationale:** Reusing a small password set across multiple accounts is the behavior described by T1110.003.
- **Telemetry requirements:** Interactive Entra sign-in logs with user, IP, result code, application, and client fields.
- **Surface note:** Result code `50126` represents invalid username or password; confirm tenant error-code handling and include other sign-in tables if needed.

#### KQL hunting starter:

```kql
let Lookback = 1d;
SigninLogs
| where TimeGenerated >= ago(Lookback)
| where ResultType == "50126"
| where isnotempty(IPAddress) and isnotempty(UserPrincipalName)
| summarize FailureCount=count(),
    DistinctUsers=dcount(UserPrincipalName),
    Users=make_set(UserPrincipalName, 50),
    Applications=make_set(AppDisplayName, 20),
    FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated)
  by IPAddress, bin(TimeGenerated, 15m)
| where FailureCount >= 20 and DistinctUsers >= 10
| project TimeGenerated, IPAddress, FailureCount, DistinctUsers,
    Users, Applications, FirstSeen, LastSeen
| order by TimeGenerated desc
```

#### How it works:

- Filters early to a specific invalid-credential result.
- Aggregates failures by source IP and 15-minute window.
- Requires both volume and account breadth, then returns sampled users and applications.

#### Operationalization:

- **Entity mappings:** Map sampled UPNs as Account entities, source IP, and applications.
- **Triage:** Review IP reputation/ASN, targeted users, client/app pattern, legacy authentication, successful follow-on sign-ins, and MFA outcomes.
- **Tuning and false positives:** Exclude known identity proxies only after retaining the real client IP; baseline corporate egress, scanners, and misconfigured applications.
- **Validation:** Generate controlled failures against test accounts from one source and confirm thresholds, error code, and ingestion delay.

#### Sources:

- [MITRE ATT&CK T1110.003 - Password Spraying](https://attack.mitre.org/techniques/T1110/003/)
- [Azure Monitor SigninLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs)

### [[T1110.001]] - Password Guessing — Repeated authentication failures for one account

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0006-t1110-001-auth-password-guessing
> tactic_id:: TA0006
> tactic:: Credential Access
> technique_id:: T1110.001
> technique_name:: Password Guessing
> query_name:: Repeated authentication failures for one account
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: ASIM `_Im_Authentication`
> asim_schemas:: Authentication
> data_connectors:: Any enabled connector with an ASIM Authentication parser
> required_columns:: TimeGenerated, EventResult, EventResultDetails, TargetUsername, TargetAppName, SrcIpAddr, SrcHostname, Dvc, EventProduct
> platforms:: Windows, Linux, Network, SaaS, Identity Provider
> entity_mapping:: Account=TargetUsername; IP=SrcIpAddr; Host=SrcHostname/Dvc; CloudApplication=TargetAppName
> lookback:: 1d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, credential-access, T1110.001, asim, authentication, password-guessing, hunting

- **Detection hypothesis:** Many failed authentication attempts against one account from a source in a short interval can indicate password guessing.
- **ATT&CK mapping rationale:** Repeated candidate-password attempts against a selected account map to T1110.001.
- **Telemetry requirements:** One or more enabled ASIM Authentication parsers with normalized result, username, and source fields.
- **Surface note:** Failure semantics differ by source; inspect `EventResultDetails` before converting the aggregate to a detection.

#### KQL hunting starter:

```kql
let Lookback = 1d;
_Im_Authentication(starttime=ago(Lookback), eventresult="Failure")
| where isnotempty(TargetUsername)
| summarize FailureCount=count(),
    FailureReasons=make_set(EventResultDetails, 20),
    TargetApps=make_set(TargetAppName, 20),
    FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated)
  by TargetUsername, SrcIpAddr, SrcHostname, Dvc, EventProduct,
    bin(TimeGenerated, 15m)
| where FailureCount >= 15
| project TimeGenerated, TargetUsername, SrcIpAddr, SrcHostname, Dvc,
    EventProduct, FailureCount, FailureReasons, TargetApps, FirstSeen, LastSeen
| order by TimeGenerated desc
```

#### How it works:

- Pushes time and failed-result filters into the unifying parser.
- Aggregates by account and source within a short window.
- Retains failure reasons, target applications, and reporting product for source-aware triage.

#### Operationalization:

- **Entity mappings:** Map target account, source IP/host, and reporting device/application.
- **Triage:** Review source reputation, failure reason, account sensitivity, successful follow-on login, lockout, MFA, and activity across other authentication sources.
- **Tuning and false positives:** Separate stale-service credentials, password changes, scanners, and user mistakes by source product, app, host, and stable cadence.
- **Validation:** Produce controlled failures in each connected source and confirm parser result normalization and username format.

#### Sources:

- [MITRE ATT&CK T1110.001 - Password Guessing](https://attack.mitre.org/techniques/T1110/001/)
- [Microsoft Sentinel ASIM Authentication schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-authentication)

### [[T1003.001]] - LSASS Memory — Command line targeting an LSASS memory dump

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0006-t1003-001-lsass-dump-command
> tactic_id:: TA0006
> tactic:: Credential Access
> technique_id:: T1003.001
> technique_name:: LSASS Memory
> query_name:: Command line targeting an LSASS memory dump
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceProcessEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, FileName, FolderPath, ProcessCommandLine, SHA1, ProcessIntegrityLevel, InitiatingProcessFileName, InitiatingProcessCommandLine
> platforms:: Windows
> entity_mapping:: Device=DeviceId/DeviceName; Account=AccountDomain/AccountName; File=SHA1/FolderPath/FileName
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, credential-access, T1003.001, defender-xdr, lsass, hunting

- **Detection hypothesis:** A process command line referencing LSASS together with a memory-dump primitive is likely credential-dumping activity unless tied to an approved diagnostic workflow.
- **ATT&CK mapping rationale:** Extracting credential material from LSASS memory maps directly to T1003.001.
- **Telemetry requirements:** Defender process creation with full command lines and parent context.
- **Surface note:** Defender behavioral alerts and memory-access events should be correlated when available; this starter uses documented process fields only.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where ProcessCommandLine has "lsass"
| where ProcessCommandLine has_any ("MiniDump", "procdump", "comsvcs", "rundll32", "sekurlsa")
    or ProcessCommandLine contains " -ma "
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    FileName, FolderPath, ProcessCommandLine, SHA1, ProcessIntegrityLevel,
    InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

#### How it works:

- Requires an explicit LSASS reference.
- Adds a dump API, utility, option, or credential-tool primitive to reduce generic LSASS references.
- Returns hash, integrity, and parent command line for rapid process-tree analysis.

#### Operationalization:

- **Entity mappings:** Use device, account, and file/hash entities.
- **Triage:** Isolate the device as appropriate, locate dump files, inspect signer/hash, parent ancestry, privilege, outbound transfer, and related Defender alerts.
- **Tuning and false positives:** Permit only documented crash-dump or support tools with fixed signer, path, operator, and change evidence.
- **Validation:** Use a safe credential-dumping simulation in a lab-onboarded endpoint and verify command-line and alert correlation.

#### Sources:

- [MITRE ATT&CK T1003.001 - LSASS Memory](https://attack.mitre.org/techniques/T1003/001/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### [[T1003.006]] - DCSync — Directory replication rights requested by a non-machine account

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0006-t1003-006-dcsync-replication-rights
> tactic_id:: TA0006
> tactic:: Credential Access
> technique_id:: T1003.006
> technique_name:: DCSync
> query_name:: Directory replication rights requested by a non-machine account
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: SecurityEvent
> asim_schemas:: None
> data_connectors:: Windows Security Events via Azure Monitor Agent
> required_columns:: TimeGenerated, EventID, Computer, SubjectAccount, SubjectUserName, SubjectUserSid, ObjectName, ObjectType, Properties
> platforms:: Active Directory, Windows
> entity_mapping:: Host=Computer; Account=SubjectAccount/SubjectUserSid; DirectoryObject=ObjectName
> lookback:: 7d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, credential-access, T1003.006, securityevent, dcsync, hunting

- **Detection hypothesis:** A non-machine identity exercising directory replication extended rights can indicate DCSync credential theft.
- **ATT&CK mapping rationale:** Requesting replication changes from a domain controller to obtain credential data is T1003.006.
- **Telemetry requirements:** Directory Service Access auditing and event 4662 from domain controllers, including accessed properties.
- **Surface note:** Domain-controller machine accounts normally end in `$`; build an explicit allowlist for legitimate replication and identity-management services.

#### KQL hunting starter:

```kql
let Lookback = 7d;
SecurityEvent
| where TimeGenerated >= ago(Lookback)
| where EventID == 4662
| where Properties contains "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
    or Properties contains "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
    or Properties contains "89e95b76-444d-4c62-991a-0facbeda640c"
| where SubjectUserName !endswith "$"
| project TimeGenerated, Computer, SubjectAccount, SubjectUserName,
    SubjectUserSid, ObjectName, ObjectType, Properties
| order by TimeGenerated desc
```

#### How it works:

- Filters to directory object access events.
- Matches GUIDs for replication changes, all changes, and filtered-set changes rights.
- Removes ordinary machine-account subjects while retaining identity and object context.

#### Operationalization:

- **Entity mappings:** Map domain controller host, subject account/SID, and directory object.
- **Triage:** Confirm source host/logon session, account privilege, replication tooling, preceding privilege changes, and subsequent credential use.
- **Tuning and false positives:** Allowlist domain controllers and authorized synchronization products by SID and source host, not display name alone.
- **Validation:** Use approved directory replication testing in a lab domain and confirm 4662 audit-policy prerequisites before deployment.

#### Sources:

- [MITRE ATT&CK T1003.006 - DCSync](https://attack.mitre.org/techniques/T1003/006/)
- [Azure Monitor SecurityEvent table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent)

### [[T1558.003]] - Kerberoasting — Burst of RC4 service-ticket requests

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0006-t1558-003-rc4-ticket-burst
> tactic_id:: TA0006
> tactic:: Credential Access
> technique_id:: T1558.003
> technique_name:: Kerberoasting
> query_name:: Burst of RC4 service-ticket requests
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: SecurityEvent
> asim_schemas:: None
> data_connectors:: Windows Security Events via Azure Monitor Agent
> required_columns:: TimeGenerated, EventID, Computer, TargetUserName, ServiceName, IpAddress, EventData
> platforms:: Active Directory, Windows
> entity_mapping:: Host=Computer; Account=TargetUserName; IP=IpAddress; Service=Services
> lookback:: 1d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, credential-access, T1558.003, securityevent, kerberos, hunting

- **Detection hypothesis:** A client requesting RC4-encrypted tickets for many non-machine services in a short period can indicate Kerberoasting enumeration.
- **ATT&CK mapping rationale:** Obtaining service tickets for offline cracking is the T1558.003 behavior.
- **Telemetry requirements:** Kerberos service-ticket event 4769 from domain controllers with flattened requester, service, and client-address fields plus the raw `EventData` XML string.
- **Surface note:** RC4 can remain legitimate for legacy services; the service-count threshold and encryption baseline must be tenant-specific.

#### KQL hunting starter:

```kql
let Lookback = 1d;
SecurityEvent
| where TimeGenerated >= ago(Lookback)
| where EventID == 4769
| extend ParsedEventData = parse_xml(EventData)
| mv-apply EventField = ParsedEventData.EventData.Data on (
    extend FieldName = tostring(EventField["@Name"]),
        FieldValue = tostring(EventField["#text"])
    | summarize TicketEncryptionType =
        take_anyif(FieldValue, FieldName == "TicketEncryptionType")
  )
| where TicketEncryptionType =~ "0x17"
| where ServiceName !endswith "$" and ServiceName !in~ ("krbtgt", "")
| summarize RequestCount=count(), DistinctServices=dcount(ServiceName),
    Services=make_set(ServiceName, 50), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated)
  by TargetUserName, IpAddress, Computer, bin(TimeGenerated, 15m)
| where RequestCount >= 10 and DistinctServices >= 5
| project TimeGenerated, TargetUserName, IpAddress, Computer,
    RequestCount, DistinctServices, Services, FirstSeen, LastSeen
| order by TimeGenerated desc
```

#### How it works:

- Uses the flattened requester, service, and client-address columns, then parses only `TicketEncryptionType` from the named XML element in the `EventData` string.
- Selects RC4 service tickets for non-machine service principals.
- Aggregates by requester and source, requiring a burst across multiple services.

#### Operationalization:

- **Entity mappings:** Map requester account, source IP, domain controller host, and affected services.
- **Triage:** Identify the requesting host/process, service-account sensitivity, prior LDAP discovery, later authentication, and whether RC4 is expected for each SPN.
- **Tuning and false positives:** Baseline service scanners, application servers, and legacy RC4 dependencies; prefer modernization over permanent broad exclusions.
- **Validation:** Generate controlled service-ticket requests in a test domain; verify the flattened identity, service, and address columns and the named `TicketEncryptionType` XML element.

#### Sources:

- [MITRE ATT&CK T1558.003 - Kerberoasting](https://attack.mitre.org/techniques/T1558/003/)
- [Microsoft Windows security auditing event 4769](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769)
- [Azure Monitor SecurityEvent table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent)

### [[T1552.001]] - Credentials In Files — Command-line search for credential material

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0006-t1552-001-credential-file-search
> tactic_id:: TA0006
> tactic:: Credential Access
> technique_id:: T1552.001
> technique_name:: Credentials In Files
> query_name:: Command-line search for credential material
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceProcessEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, FileName, FolderPath, ProcessCommandLine, ProcessId, InitiatingProcessFileName, InitiatingProcessCommandLine
> platforms:: Windows, Linux, macOS
> entity_mapping:: Device=DeviceId/DeviceName; Account=AccountDomain/AccountName; Process=FileName/ProcessId
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, credential-access, T1552.001, defender-xdr, files, hunting

- **Detection hypothesis:** Shell or search utilities looking for password/secret tokens in configuration, history, key, or environment files can indicate credential discovery.
- **ATT&CK mapping rationale:** Searching local files for exposed credentials maps to T1552.001.
- **Telemetry requirements:** Defender process creation and command-line telemetry.
- **Surface note:** This observes search commands, not file reads; correlate with file events and shell telemetry when available.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName in~ ("findstr.exe", "grep", "rg", "strings.exe", "strings", "powershell.exe", "pwsh.exe", "cmd.exe")
| where ProcessCommandLine has_any ("password", "passwd", "credential", "secret", "apikey", "connectionstring")
    or ProcessCommandLine contains "api_key"
| where ProcessCommandLine contains ".env"
    or ProcessCommandLine contains "web.config"
    or ProcessCommandLine contains "unattend.xml"
    or ProcessCommandLine contains "id_rsa"
    or ProcessCommandLine contains ".git-credentials"
    or ProcessCommandLine contains "history"
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    FileName, FolderPath, ProcessCommandLine, ProcessId,
    InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

#### How it works:

- Selects utilities capable of searching file content or invoking shell searches.
- Requires a credential-related token and a configuration/history/key-related path token.
- Preserves parent process and account to distinguish developers, administrators, and unexpected users.

#### Operationalization:

- **Entity mappings:** Use device, account, and process fields; derive file leads from the command.
- **Triage:** Inspect exact files, process ancestry, user role, accessed secrets, later authentication, and outbound transfer.
- **Tuning and false positives:** Baseline CI secret scanning, developer searches, support scripts, and security tools by host role and exact command pattern.
- **Validation:** Run benign searches against synthetic files on each platform and confirm quoted paths and command arguments are captured.

#### Sources:

- [MITRE ATT&CK T1552.001 - Credentials In Files](https://attack.mitre.org/techniques/T1552/001/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### [[T1555.003]] - Credentials from Web Browsers — Browser credential-store targeting utility

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0006-t1555-003-browser-credential-store
> tactic_id:: TA0006
> tactic:: Credential Access
> technique_id:: T1555.003
> technique_name:: Credentials from Web Browsers
> query_name:: Browser credential-store targeting utility
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceProcessEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, FileName, FolderPath, ProcessCommandLine, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine
> platforms:: Windows, Linux, macOS
> entity_mapping:: Device=DeviceId/DeviceName; Account=AccountDomain/AccountName; File=SHA1/FolderPath/FileName
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, credential-access, T1555.003, defender-xdr, browser, hunting

- **Detection hypothesis:** A known credential utility or command-line database tool targeting browser login/cookie stores can indicate theft of saved credentials or sessions.
- **ATT&CK mapping rationale:** Accessing browser credential databases maps directly to T1555.003.
- **Telemetry requirements:** Defender process telemetry with full commands and file hashes.
- **Surface note:** Process evidence is strongest for non-browser tools; normal browser access to its own databases should not be included.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName in~ ("mimikatz.exe", "lazagne.exe", "sharpchrome.exe", "webbrowserpassview.exe")
    or (
        FileName in~ ("powershell.exe", "pwsh.exe", "python.exe", "python3", "sqlite3.exe", "sqlite3", "esentutl.exe")
        and (
            ProcessCommandLine contains "Login Data"
            or ProcessCommandLine contains "logins.json"
            or ProcessCommandLine contains "key4.db"
            or ProcessCommandLine contains "Local State"
            or ProcessCommandLine contains "Cookies"
        )
    )
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    FileName, FolderPath, ProcessCommandLine, SHA1,
    InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

#### How it works:

- Includes named browser-credential tools.
- Also captures interpreters/database utilities explicitly referencing common Chromium or Firefox credential-store artifacts.
- Returns file hash and ancestry for tool provenance.

#### Operationalization:

- **Entity mappings:** Use device, account, and process file/hash entities.
- **Triage:** Identify targeted profile, recovered artifacts, tool origin, privilege, archive creation, outbound transfer, and suspicious browser/session use.
- **Tuning and false positives:** Validate password-migration and digital-forensics tools by signer, operator, case/ticket, and execution host.
- **Validation:** Use synthetic browser profiles and approved test utilities; confirm store names and quoting survive telemetry collection.

#### Sources:

- [MITRE ATT&CK T1555.003 - Credentials from Web Browsers](https://attack.mitre.org/techniques/T1555/003/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### [[T1552.005]] - Cloud Instance Metadata API — Workload access to the link-local metadata endpoint

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0006-t1552-005-cloud-metadata-access
> tactic_id:: TA0006
> tactic:: Credential Access
> technique_id:: T1552.005
> technique_name:: Cloud Instance Metadata API
> query_name:: Workload access to the link-local metadata endpoint
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: ASIM `_Im_NetworkSession`
> asim_schemas:: NetworkSession
> data_connectors:: Any enabled connector with an ASIM NetworkSession parser
> required_columns:: TimeGenerated, Dvc, SrcIpAddr, SrcHostname, DstIpAddr, DstPortNumber, NetworkApplicationProtocol, NetworkDirection, DvcAction, EventResult, EventProduct
> platforms:: IaaS, Containers, Linux, Windows
> entity_mapping:: Host=SrcHostname/Dvc; IP=SrcIpAddr/DstIpAddr
> lookback:: 1d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Low
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, credential-access, T1552.005, asim, network, cloud-metadata, hunting

- **Detection hypothesis:** Unexpected workload traffic to `169.254.169.254` may indicate an attempt to retrieve instance identity or temporary cloud credentials.
- **ATT&CK mapping rationale:** Querying a cloud instance metadata service for credential material maps to T1552.005.
- **Telemetry requirements:** Network telemetry that sees workload-to-metadata traffic and normalizes source/destination fields through ASIM.
- **Surface note:** Many cloud agents legitimately use metadata; this hunt becomes useful only with workload, process, path, or frequency context.

#### KQL hunting starter:

```kql
let Lookback = 1d;
_Im_NetworkSession(starttime=ago(Lookback), dstportnumber=80)
| where DstIpAddr == "169.254.169.254"
| where EventResult =~ "Success" or DvcAction =~ "Allow"
| project TimeGenerated, Dvc, SrcIpAddr, SrcHostname, DstIpAddr,
    DstPortNumber, NetworkApplicationProtocol, NetworkDirection,
    DvcAction, EventResult, EventProduct
| order by TimeGenerated desc
```

#### How it works:

- Pushes time and destination-port filtering into the network parser.
- Selects the common link-local cloud metadata address.
- Keeps only allowed/successful sessions and returns source workload context.

#### Operationalization:

- **Entity mappings:** Map source host/device and both IP addresses.
- **Triage:** Identify workload, container/pod, initiating process, requested metadata path, token use, cloud identity permissions, and follow-on API activity.
- **Tuning and false positives:** Baseline cloud agents and platform components by image, host role, request cadence, and metadata path where available.
- **Validation:** Generate an authorized metadata request from a test workload and confirm the network sensor can observe link-local traffic.

#### Sources:

- [MITRE ATT&CK T1552.005 - Cloud Instance Metadata API](https://attack.mitre.org/techniques/T1552/005/)
- [Microsoft Sentinel ASIM Network Session schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-network)

### [[T1558.004]] - AS-REP Roasting — Kerberos TGT issued without pre-authentication

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0006-t1558-004-tgt-without-preauthentication
> tactic_id:: TA0006
> tactic:: Credential Access
> technique_id:: T1558.004
> technique_name:: AS-REP Roasting
> query_name:: Kerberos TGT issued without pre-authentication
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: WindowsEvent
> asim_schemas:: None
> data_connectors:: Windows Security Events via Azure Monitor Agent data collection rule
> required_columns:: TimeGenerated, Provider, EventID, Computer, EventData, EventRecordId
> platforms:: Windows, Active Directory
> entity_mapping:: Host=Computer; Account=TargetUserName; IP=IpAddress
> lookback:: 1d
> schedule:: 30m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, credential-access, T1558.004, kerberos, as-rep-roasting, windows-event, hunting

- **Detection hypothesis:** A successful Kerberos TGT request with pre-authentication type 0 exposes an AS-REP that can be captured for offline password cracking, especially when requested from an unusual source.
- **ATT&CK mapping rationale:** Requesting an AS-REP for an account configured without Kerberos pre-authentication is the behavior defined by T1558.004.
- **Telemetry requirements:** Security event 4768 must be audited and collected from domain controllers, with event-specific fields retained in `WindowsEvent.EventData`.
- **Surface note:** Event 4768 is generated only on domain controllers. Pre-authentication type 0 identifies an exposed account/request but does not prove cracking, and event fields differ before and after the January 2025 Windows update.

#### KQL hunting starter:

```kql
let Lookback = 1d;
WindowsEvent
| where TimeGenerated >= ago(Lookback)
| where Provider =~ "Microsoft-Windows-Security-Auditing" and EventID == 4768
| extend TargetUserName = tostring(EventData.TargetUserName),
    TargetDomainName = tostring(EventData.TargetDomainName),
    TargetSid = tostring(EventData.TargetSid),
    ServiceName = tostring(EventData.ServiceName),
    Status = tostring(EventData.Status),
    TicketEncryptionType = tostring(EventData.TicketEncryptionType),
    PreAuthType = tostring(EventData.PreAuthType),
    IpAddress = tostring(EventData.IpAddress),
    IpPort = tostring(EventData.IpPort),
    ClientAdvertizedEncryptionTypes = tostring(EventData.ClientAdvertizedEncryptionTypes)
| where Status in~ ("0x0", "0") and PreAuthType == "0"
| where isnotempty(TargetUserName) and TargetUserName !endswith "$"
| project TimeGenerated, Computer, TargetUserName, TargetDomainName, TargetSid,
    ServiceName, IpAddress, IpPort, PreAuthType, TicketEncryptionType,
    ClientAdvertizedEncryptionTypes, Status, EventRecordId
| order by TimeGenerated desc
```

#### How it works:

- Selects the domain-controller TGT-request event and parses Kerberos-specific fields from structured event data.
- Requires a successful request with `PreAuthType` 0 and removes computer-account names.
- Retains source address and encryption negotiation fields for baseline and protocol review without assuming that RC4 is required for AS-REP roasting.

#### Operationalization:

- **Entity mappings:** Map domain controller, target account, and requester IP.
- **Triage:** Confirm the account's pre-authentication setting, source host/process and user, request frequency, account privilege, password age/strength, and subsequent successful logons or ticket use.
- **Tuning and false positives:** Treat every account without pre-authentication as remediation debt. If an exception is unavoidable, baseline expected source hosts and alert on new source/account pairs rather than suppressing the account globally.
- **Validation:** Use a disposable lab account with pre-authentication temporarily disabled, request a TGT, restore the setting immediately, and confirm the tenant's pre/post-update EventData field names.

#### Sources:

- [MITRE ATT&CK T1558.004 - AS-REP Roasting](https://attack.mitre.org/techniques/T1558/004/)
- [Microsoft Windows event 4768 reference](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
- [Azure Monitor WindowsEvent table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/windowsevent)

### [[T1621]] - Multi-Factor Authentication Request Generation — Burst of failed authenticator challenges

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0006-t1621-authenticator-challenge-burst
> tactic_id:: TA0006
> tactic:: Credential Access
> technique_id:: T1621
> technique_name:: Multi-Factor Authentication Request Generation
> query_name:: Burst of failed authenticator challenges
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: SigninLogs
> asim_schemas:: None
> data_connectors:: Microsoft Entra ID
> required_columns:: TimeGenerated, UserPrincipalName, Identity, IPAddress, AppDisplayName, AuthenticationRequirement, AuthenticationDetails, AuthenticationMethodsUsed, ResultType, ResultDescription, CorrelationId, DeviceDetail, IsInteractive
> platforms:: Microsoft Entra ID, SaaS
> entity_mapping:: Account=UserPrincipalName; IP=IPAddress; CloudApplication=AppDisplayName
> lookback:: 1d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, credential-access, T1621, entra-id, mfa-fatigue, authenticator, hunting

- **Detection hypothesis:** Multiple unsuccessful push-capable authenticator steps for one identity and source in a short window can represent deliberate MFA request generation intended to obtain an accidental or fatigue-driven approval.
- **ATT&CK mapping rationale:** Repeated generation of MFA challenges to coerce user approval is the behavior described by T1621; the hunt uses parsed authentication-step method and success state rather than generic sign-in failures.
- **Telemetry requirements:** Entra interactive sign-in logs with `AuthenticationDetails` retained as its JSON step array and with method/result information populated by the authentication provider.
- **Surface note:** A sign-in record does not prove that a notification reached the device. Method labels and step details vary by tenant and authentication system, and non-Entra MFA providers require their own telemetry.

#### KQL hunting starter:

```kql
let Lookback = 1d;
SigninLogs
| where TimeGenerated >= ago(Lookback)
| where IsInteractive == true
| where AuthenticationRequirement =~ "multiFactorAuthentication"
| where ResultType != "0"
| extend AuthenticationSteps = parse_json(AuthenticationDetails)
| mv-expand AuthenticationStep = AuthenticationSteps
| extend AuthenticationMethod = tostring(AuthenticationStep.authenticationMethod),
    AuthenticationStepResultDetail = tostring(AuthenticationStep.authenticationStepResultDetail),
    AuthenticationStepSucceeded = tobool(AuthenticationStep.succeeded)
| where AuthenticationMethod in~ (
    "Mobile app notification", "Companion mobile app notification",
    "Phone app notification", "Microsoft Authenticator", "Authenticator App")
| where AuthenticationStepSucceeded == false
| summarize PromptAttempts = count(),
    Applications = make_set(AppDisplayName, 10),
    ResultTypes = make_set(ResultType, 10),
    ResultDescriptions = make_set(ResultDescription, 10),
    StepResults = make_set(AuthenticationStepResultDetail, 10),
    CorrelationIds = make_set(CorrelationId, 20),
    DeviceSamples = make_set(tostring(DeviceDetail), 10)
    by TimeGenerated = bin(TimeGenerated, 10m), UserPrincipalName, Identity, IPAddress
| where PromptAttempts >= 5
| order by PromptAttempts desc, TimeGenerated desc
```

#### How it works:

- Restricts input to interactive sign-ins that require MFA and expands each structured authentication step.
- Selects known push-capable authenticator methods and counts unsuccessful steps per account and source over ten minutes.
- Preserves application, result, correlation, and device context for distinguishing one broken flow from repeated challenge generation.

#### Operationalization:

- **Entity mappings:** Map user account, requester IP, applications, and device details where populated.
- **Triage:** Contact the user through a trusted channel, inspect step-result detail, determine whether any later challenge succeeded, review password sign-in evidence, revoke sessions when warranted, and investigate the source IP/device.
- **Tuning and false positives:** Poor connectivity, authenticator migration, user confusion, and testing can generate retries. Baseline help-desk flows and tune threshold/window by observed step cardinality, not by blanket user exclusions.
- **Validation:** Generate several declined or timed-out challenges for a controlled account, then one successful flow, and verify method strings, step schema, binning behavior, and notification-provider coverage.

#### Sources:

- [MITRE ATT&CK T1621 - Multi-Factor Authentication Request Generation](https://attack.mitre.org/techniques/T1621/)
- [Azure Monitor SigninLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs)

### [[T1555.006]] - Cloud Secrets Management Stores — Burst of successful Azure Key Vault secret reads

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0006-t1555-006-key-vault-secret-read-burst
> tactic_id:: TA0006
> tactic:: Credential Access
> technique_id:: T1555.006
> technique_name:: Cloud Secrets Management Stores
> query_name:: Burst of successful Azure Key Vault secret reads
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: AZKVAuditLogs
> asim_schemas:: None
> data_connectors:: Azure Key Vault diagnostic settings with the resource-specific AZKVAuditLogs table
> required_columns:: TimeGenerated, OperationName, RequestUri, CallerIpAddress, HttpStatusCode, ResultType, ResultSignature, Identity, ClientInfo, IsRbacAuthorized, AppliedAssignmentId, CorrelationId, _ResourceId
> platforms:: Microsoft Azure
> entity_mapping:: Account=IdentityKey; IP=CallerIpAddress; CloudResource=Vaults
> lookback:: 1d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, credential-access, T1555.006, azure-key-vault, secrets, cloud, hunting

- **Detection hypothesis:** A short burst retrieving many distinct Key Vault secrets, especially after a list operation, can indicate credential harvesting from a cloud secrets-management store.
- **ATT&CK mapping rationale:** Successful `SecretGet` data-plane operations retrieve secret values from the cloud store described by T1555.006; list operations are retained only as sequence context.
- **Telemetry requirements:** Key Vault data-plane auditing must be enabled to `AZKVAuditLogs` for every in-scope vault, with identity, requester IP, authorization, URI, and result fields.
- **Surface note:** Diagnostic settings are per resource and can leave coverage gaps. The thresholds are hunting defaults, and legitimate applications, deployment systems, and rotation jobs routinely read secrets.

#### KQL hunting starter:

```kql
let Lookback = 1d;
AZKVAuditLogs
| where TimeGenerated >= ago(Lookback)
| where OperationName in~ ("SecretGet", "SecretList", "SecretListVersions")
| where HttpStatusCode between (200 .. 299)
| extend IdentityKey = tostring(Identity),
    SecretName = extract(@"(?i)/secrets/([^/?]+)", 1, RequestUri)
| summarize Requests = count(),
    SecretReads = countif(OperationName =~ "SecretGet"),
    DistinctSecrets = dcountif(SecretName, isnotempty(SecretName)),
    ListOperations = countif(OperationName in~ ("SecretList", "SecretListVersions")),
    SecretSamples = make_set(SecretName, 20),
    Vaults = make_set(_ResourceId, 20),
    Operations = make_set(OperationName, 10),
    Clients = make_set(ClientInfo, 10),
    ResultTypes = make_set(ResultType, 10),
    AssignmentIds = make_set(AppliedAssignmentId, 10),
    CorrelationIds = make_set(CorrelationId, 20),
    RbacAuthorizedValues = make_set(IsRbacAuthorized, 3)
    by TimeGenerated = bin(TimeGenerated, 15m), IdentityKey, CallerIpAddress
| where SecretReads >= 5 or (SecretReads >= 1 and ListOperations >= 1)
| order by DistinctSecrets desc, SecretReads desc, TimeGenerated desc
```

#### How it works:

- Selects exact secret read and list operations and requires a successful HTTP result.
- Extracts the secret name from the structured request URI and aggregates activity by identity and requester IP over fifteen minutes.
- Requires either a retrieval burst or a list-then-retrieve sequence while retaining vault, client, authorization, and correlation context.

#### Operationalization:

- **Entity mappings:** Map the serialized identity, requester IP, and affected vault resource IDs; parse tenant-observed `Identity` claims into user/application entities during productionization.
- **Triage:** Resolve the identity and assignment, verify expected vault/secret scope and workload, inspect source network and client, compare baseline cadence, and review subsequent use of retrieved credentials.
- **Tuning and false positives:** Build per-application and per-vault baselines for deployment, rotation, and runtime retrieval. Prefer thresholds on new secret/vault fan-out and unusual source identity rather than static global counts.
- **Validation:** Read and list synthetic secrets from a test vault using user and workload identities, then verify operation names, HTTP results, identity schema, diagnostic coverage, and expected threshold behavior.

#### Sources:

- [MITRE ATT&CK T1555.006 - Cloud Secrets Management Stores](https://attack.mitre.org/techniques/T1555/006/)
- [Azure Monitor AZKVAuditLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azkvauditlogs)
- [Azure Key Vault logging operation names](https://learn.microsoft.com/en-us/azure/key-vault/general/logging)

### [[T1003.003]] - NTDS — Native NTDS database extraction workflow

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0006-t1003-003-native-ntds-extraction
> tactic_id:: TA0006
> tactic:: Credential Access
> technique_id:: T1003.003
> technique_name:: NTDS
> query_name:: Native NTDS database extraction workflow
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceProcessEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, ProcessIntegrityLevel, ProcessTokenElevation, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Windows, Active Directory
> entity_mapping:: Device=DeviceId/DeviceName; Account=AccountDomain/AccountName/AccountSid; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, credential-access, T1003.003, defender-xdr, ntds, domain-controller, hunting

- **Detection hypothesis:** `ntdsutil` creating installation media or `esentutl` copying `ntds.dit` is a high-specificity attempt to extract the Active Directory credential database.
- **ATT&CK mapping rationale:** Native utility access to and export of the NTDS database is the credential-dumping behavior described by T1003.003.
- **Telemetry requirements:** Defender for Endpoint process telemetry on domain controllers or systems where an NTDS copy is staged, with full command lines and process ancestry.
- **Surface note:** The process command shows an extraction attempt, not successful creation or exfiltration. Direct volume access, offline disk access, renamed tools, and remote snapshot workflows need complementary file, image, and cloud telemetry.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where (FileName =~ "ntdsutil.exe"
        and ProcessCommandLine has_all ("ifm", "create", "full"))
    or (FileName =~ "esentutl.exe"
        and ProcessCommandLine contains "ntds.dit")
| extend ExtractionMethod = case(
    FileName =~ "ntdsutil.exe", "NTDSUtil IFM creation",
    "ESENT database copy")
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    AccountSid, FileName, FolderPath, ProcessCommandLine, ExtractionMethod,
    ProcessIntegrityLevel, ProcessTokenElevation, SHA1,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Requires the exact `ntdsutil` IFM/create/full argument set or `esentutl` with an explicit `ntds.dit` target.
- Labels the native extraction method and preserves privilege and token context.
- Avoids generic matches on backup, shadow-copy, or directory-service terms that do not demonstrate NTDS access.

#### Operationalization:

- **Entity mappings:** Map device, account, process, and process hash.
- **Triage:** Confirm host role and change authorization, recover the destination path from the command, inspect created NTDS/SYSTEM artifacts, reconstruct ancestry and logon source, and review compression, network transfer, and credential use.
- **Tuning and false positives:** Domain-controller installation-media creation, backup, disaster recovery, and forensics can be legitimate but should be rare and ticketed. Tune exact operator, host, window, destination, and parent workflow.
- **Validation:** Run an authorized IFM creation in an isolated lab domain and verify exact command tokenization, endpoint coverage on the controller, output-file evidence, and cleanup.

#### Sources:

- [MITRE ATT&CK T1003.003 - NTDS](https://attack.mitre.org/techniques/T1003/003/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### [[T1003.002]] - Security Account Manager — SAM and SYSTEM registry hives saved by one workflow

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0006-t1003-002-sam-system-hive-save
> tactic_id:: TA0006
> tactic:: Credential Access
> technique_id:: T1003.002
> technique_name:: Security Account Manager
> query_name:: SAM and SYSTEM registry hives saved by one workflow
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel, ProcessTokenElevation, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessId, InitiatingProcessAccountName
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=PrimaryAccount; Process=RepresentativeProcess; FileHash=RepresentativeSHA1
> lookback:: 1d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, credential-access, T1003.002, defender-xdr, sam, registry-hive, hunting

- **Detection hypothesis:** Saving both the SAM and SYSTEM registry hives through Reg.exe under the same parent workflow can stage local password hashes and the boot-key material required to decrypt them.
- **ATT&CK mapping rationale:** The explicit native hive-export sequence is behavior-specific credential-dumping preparation for the SAM mechanism in T1003.002.
- **Telemetry requirements:** Defender process creation with complete Reg.exe command lines, target account, elevation, hash, and initiating-process identity.
- **Surface note:** Commands show attempted hive saves, not successful output or hash extraction. Backup, forensics, recovery, and authorized assessment workflows can perform the same sequence.

#### KQL hunting starter:

```kql
let Lookback = 1d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName =~ "reg.exe"
| where ProcessCommandLine matches regex @"(?i)\bsave\b"
| extend Hive = toupper(extract(
    @"(?i)(?:hklm|hkey_local_machine)\\(sam|system|security)\b",
    1, ProcessCommandLine))
| where Hive in ("SAM", "SYSTEM", "SECURITY")
| extend TimeBucket = bin(Timestamp, 30m),
    PrimaryAccount = iff(isnotempty(AccountDomain),
        strcat(AccountDomain, "\\", AccountName), AccountName)
| summarize FirstSeen=min(Timestamp), LastSeen=max(Timestamp),
    Hives=make_set(Hive, 3), Commands=make_set(ProcessCommandLine, 10),
    ProcessIds=make_set(ProcessId, 10),
    RepresentativeProcess=take_any(FileName),
    RepresentativeSHA1=take_any(SHA1),
    IntegrityLevels=make_set(ProcessIntegrityLevel, 5),
    TokenElevations=make_set(ProcessTokenElevation, 5)
    by TimeBucket, DeviceId, DeviceName, PrimaryAccount, AccountSid,
        InitiatingProcessFileName,
        InitiatingProcessCommandLine, InitiatingProcessId,
        InitiatingProcessAccountName
| where array_index_of(Hives, "SAM") >= 0
    and array_index_of(Hives, "SYSTEM") >= 0
| project Timestamp=LastSeen, FirstSeen, TimeBucket, DeviceId, DeviceName,
    PrimaryAccount, AccountSid, RepresentativeProcess,
    RepresentativeSHA1, Hives, Commands, ProcessIds, IntegrityLevels,
    TokenElevations, InitiatingProcessFileName,
    InitiatingProcessCommandLine, InitiatingProcessId,
    InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Requires Reg.exe with the save verb and an exact SAM, SYSTEM, or SECURITY hive path.
- Groups related exports by device, account, parent process, and 30-minute window.
- Returns only workflows containing both SAM and SYSTEM while retaining commands, privilege context, process IDs, and hash.

#### Operationalization:

- **Entity mappings:** Map device, target account/SID, representative process, and Reg.exe hash.
- **Triage:** Recover destination paths from commands, confirm output files and access success, inspect parent and source logon, and review compression, transfer, credential parsing, or later local-account use.
- **Tuning and false positives:** Baseline approved backup, bare-metal recovery, forensics, imaging, and red-team workflows by operator, host, parent, destination, signer/hash, and maintenance window.
- **Validation:** Save disposable SAM and SYSTEM hive copies in an isolated Windows lab and verify command parsing, parent grouping, elevation fields, file evidence, and cleanup.

#### Sources:

- [MITRE ATT&CK T1003.002 - Security Account Manager](https://attack.mitre.org/techniques/T1003/002/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft Learn - Reg save](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/reg-save)

### [[T1555.004]] - Windows Credential Manager — Non-broker process reads a Credential Manager vault artifact

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0006-t1555-004-credential-vault-file-read
> tactic_id:: TA0006
> tactic:: Credential Access
> technique_id:: T1555.004
> technique_name:: Windows Credential Manager
> query_name:: Non-broker process reads a Credential Manager vault artifact
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: SecurityEvent
> asim_schemas:: FileEvent concept; raw table used
> data_connectors:: Windows Security Events via Azure Monitor Agent with Audit File System and targeted SACLs
> required_columns:: TimeGenerated, EventID, Computer, SubjectAccount, SubjectUserSid, SubjectLogonId, ObjectType, ObjectName, AccessMask, ProcessName, ProcessId, HandleId
> platforms:: Windows
> entity_mapping:: Host=Computer; Account=SubjectAccount; Process=ProcessName; File=ObjectName
> lookback:: 1h
> schedule:: 1h
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, credential-access, T1555.004, securityevent, credential-manager, object-access, hunting

- **Detection hypothesis:** A process outside the normal Windows credential brokers directly reading files beneath Microsoft Credential or Vault storage can indicate offline collection of protected credential material.
- **ATT&CK mapping rationale:** Event 4663 with the FILE_READ_DATA bit against a Credential Manager artifact is direct file-access evidence supporting T1555.004, although it does not prove DPAPI decryption.
- **Telemetry requirements:** Audit File System plus targeted SACLs on user and system Credential/Vault directories, with event 4663 fields collected from relevant endpoints.
- **Surface note:** These SACLs are not enabled by default and can be noisy. API-based CredRead access can be brokered by Windows and may not appear as the caller directly reading a file.

#### KQL hunting starter:

```kql
let Lookback = 1h;
SecurityEvent
| where TimeGenerated >= ago(Lookback)
| where EventID == 4663
| where ObjectType =~ "File"
| extend NormalizedObject = tolower(ObjectName),
    NormalizedProcess = tolower(ProcessName)
| where NormalizedObject contains @"\microsoft\credentials\"
    or NormalizedObject contains @"\microsoft\vault\"
| where AccessMask matches regex @"(?i)[13579bdf]$"
| where NormalizedProcess !endswith @"\lsass.exe"
    and NormalizedProcess !endswith @"\svchost.exe"
    and NormalizedProcess !endswith @"\winlogon.exe"
| project TimeGenerated, Computer, SubjectAccount, SubjectUserSid,
    SubjectLogonId, ObjectType, ObjectName, AccessMask, ProcessName,
    ProcessId, HandleId
| order by TimeGenerated desc
```

#### How it works:

- Requires a completed Windows object-access event on canonical Credential or Vault directory paths.
- Tests the low AccessMask bit for FILE_READ_DATA and excludes three core credential-broker processes.
- Returns scalar host, actor, logon, process, object, access-mask, and handle fields for correlation.

#### Operationalization:

- **Entity mappings:** Map computer, subject account/SID, accessing process, and vault file.
- **Triage:** Validate the process signer and path, correlate handle and process creation, identify the owning user profile, inspect DPAPI master-key access, and review later credential use.
- **Tuning and false positives:** Baseline browsers, password managers, backup, profile migration, endpoint security, and support tools by signer, path, account, object path, and schedule. Do not allowlist on filename alone.
- **Validation:** Apply a narrow test SACL to disposable vault artifacts, perform approved API and direct file reads, and verify event generation, process attribution, access-mask format, and noise.

#### Sources:

- [MITRE ATT&CK T1555.004 - Windows Credential Manager](https://attack.mitre.org/techniques/T1555/004/)
- [Azure Monitor SecurityEvent table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent)
- [Microsoft Learn - Windows security event 4663](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663)

### [[T1187]] - Forced Authentication — Successful SMB connection to a public address

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0006-t1187-public-smb-connection
> tactic_id:: TA0006
> tactic:: Credential Access
> technique_id:: T1187
> technique_name:: Forced Authentication
> query_name:: Successful SMB connection to a public address
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table DeviceNetworkEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, RemoteIP, RemoteIPType, RemotePort, RemoteUrl, LocalIP, Protocol, InitiatingProcessAccountDomain, InitiatingProcessAccountName, InitiatingProcessAccountSid, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessId, InitiatingProcessSHA1, InitiatingProcessParentFileName
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=InitiatingAccount; Process=InitiatingProcessFileName; IP=RemoteIP; FileHash=InitiatingProcessSHA1
> lookback:: 1d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Low
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, credential-access, T1187, defender-xdr, smb, ntlm, forced-authentication, hunting

- **Detection hypothesis:** A Windows endpoint successfully opening SMB to a public destination is an external-SMB investigation lead that can follow a malicious UNC reference or other forced-authentication primitive.
- **ATT&CK mapping rationale:** The public SMB connection is network evidence consistent with T1187, but it cannot prove that authentication was coerced, that NTLM was used, or that a responder captured credentials.
- **Telemetry requirements:** Defender network events with connection result, public/private IP classification, remote port, initiating process/account, command, hash, and ancestry.
- **Surface note:** Internet SMB may be blocked before authentication and successful TCP connection does not prove credential transmission. Public storage, legacy partners, VPN routing, and classification errors can be benign.

#### KQL hunting starter:

```kql
let Lookback = 1d;
DeviceNetworkEvents
| where Timestamp >= ago(Lookback)
| where ActionType =~ "ConnectionSuccess"
| where RemotePort in (139, 445)
| where RemoteIPType =~ "Public"
| extend InitiatingAccount = iff(isnotempty(InitiatingProcessAccountDomain),
    strcat(InitiatingProcessAccountDomain, "\\",
        InitiatingProcessAccountName), InitiatingProcessAccountName)
| project Timestamp, DeviceId, DeviceName, ActionType, RemoteIP,
    RemoteIPType, RemotePort, RemoteUrl, LocalIP, Protocol,
    InitiatingAccount, InitiatingProcessAccountSid,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessId, InitiatingProcessSHA1,
    InitiatingProcessParentFileName
| order by Timestamp desc
```

#### How it works:

- Requires Defender's successful connection action, SMB ports, and a public remote-IP classification.
- Avoids interpreting ordinary web traffic or private file-server access as forced authentication.
- Returns scalar endpoint, remote address, account, process, command, parent, and hash fields.

#### Operationalization:

- **Entity mappings:** Map device, initiating account/SID/process/hash, and remote IP.
- **Triage:** Confirm routing and destination ownership, inspect the triggering document, shortcut, URL, or UNC path, review NTLM and proxy telemetry, and determine whether credentials were accepted, relayed, or later reused.
- **Tuning and false positives:** Baseline approved public SMB services, partner endpoints, VPN address-classification behavior, scanners, backup, and storage tools by destination, signer, process, and account.
- **Validation:** Reference a controlled SMB listener from a harmless laboratory document or shortcut and compare allowed, blocked, and no-auth connection telemetry without collecting reusable credentials.

#### Sources:

- [MITRE ATT&CK T1187 - Forced Authentication](https://attack.mitre.org/techniques/T1187/)
- [Microsoft Defender XDR DeviceNetworkEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table)
- [Microsoft Learn - SMB security hardening](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening)

### [[T1552.006]] - Group Policy Preferences — Process explicitly searches SYSVOL for cpassword

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0006-t1552-006-sysvol-cpassword-search
> tactic_id:: TA0006
> tactic:: Credential Access
> technique_id:: T1552.006
> technique_name:: Group Policy Preferences
> query_name:: Process explicitly searches SYSVOL for cpassword
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Windows, Active Directory
> entity_mapping:: Host=DeviceName; Account=PrimaryAccount; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, credential-access, T1552.006, defender-xdr, group-policy-preferences, sysvol, cpassword, hunting

- **Detection hypothesis:** A process explicitly searching SYSVOL content for the cpassword attribute is attempting to locate reversibly encrypted legacy Group Policy Preferences credentials.
- **ATT&CK mapping rationale:** Requiring both the Group Policy distribution path and the credential-bearing XML attribute is behavior-specific discovery of GPP passwords under T1552.006.
- **Telemetry requirements:** Defender process creation with full shell, PowerShell, and search-utility command lines plus actor, hash, privilege, and parent context.
- **Surface note:** The command demonstrates a search attempt, not that any matching preference file exists or that a password was decrypted. Remote APIs, renamed tools, scripts without visible arguments, and direct file reads can evade it.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| extend NormalizedCommand = tolower(ProcessCommandLine)
| where (NormalizedCommand contains "sysvol"
        and NormalizedCommand contains "cpassword")
    or NormalizedCommand contains "get-gpppassword"
    or NormalizedCommand contains "find-gpopassword"
| where FileName in~ (
    "powershell.exe", "pwsh.exe", "powershell", "pwsh",
    "cmd.exe", "findstr.exe", "find.exe", "grep.exe",
    "rg.exe", "adfind.exe", "cscript.exe", "wscript.exe")
    or NormalizedCommand contains "get-gpppassword"
    or NormalizedCommand contains "find-gpopassword"
| extend PrimaryAccount = iff(isnotempty(AccountDomain),
    strcat(AccountDomain, "\\", AccountName), AccountName)
| extend SearchMethod = case(
        NormalizedCommand contains "get-gpppassword", "Get-GPPPassword",
        NormalizedCommand contains "find-gpopassword", "Find-GPOPassword",
        FileName in~ ("powershell.exe", "pwsh.exe", "powershell", "pwsh"), "PowerShell search",
        FileName in~ ("findstr.exe", "find.exe", "grep.exe", "rg.exe"), "Text-search utility",
        "Shell or script search")
| project Timestamp, DeviceId, DeviceName, PrimaryAccount,
    AccountSid, FileName, FolderPath, ProcessCommandLine, SearchMethod,
    ProcessId, ProcessIntegrityLevel, SHA1, InitiatingProcessFileName,
    InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Requires an explicit SYSVOL/cpassword search or the purpose-built Get-GPPPassword or Find-GPOPassword name.
- Restricts ordinary cpassword matches to shells, script hosts, directory utilities, and text-search tools.
- Labels the search method and preserves scalar account, process, privilege, parent, command, and hash fields.

#### Operationalization:

- **Entity mappings:** Map device, actor account/SID, searching process, and process hash.
- **Triage:** Identify the domain and policy path, determine whether credential-bearing XML exists, inspect parent and source login, recover accessed files, and review decryption, lateral movement, or account use.
- **Tuning and false positives:** Authorized vulnerability scanners, domain audits, incident response, and migration assessments may search for cpassword. Tune by signed tool, hash, operator, jump host, ticket, and window.
- **Validation:** Place a non-secret test marker in disposable lab SYSVOL XML and run approved search commands; verify capture and method labeling without introducing real credentials.

#### Sources:

- [MITRE ATT&CK T1552.006 - Group Policy Preferences](https://attack.mitre.org/techniques/T1552/006/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft Support - Group Policy Preferences cpassword behavior](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gppref/2c15cbf0-f086-4c74-8b70-1f2fa45dd4be)

### [[T1003.004]] - LSA Secrets — SECURITY and SYSTEM registry hives saved by one workflow

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0006-t1003-004-security-system-hive-save
> tactic_id:: TA0006
> tactic:: Credential Access
> technique_id:: T1003.004
> technique_name:: LSA Secrets
> query_name:: SECURITY and SYSTEM registry hives saved by one workflow
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel, ProcessTokenElevation, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessId, InitiatingProcessAccountName
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=PrimaryAccount; Process=RepresentativeProcess; FileHash=RepresentativeSHA1
> lookback:: 1d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, credential-access, T1003.004, defender-xdr, lsa-secrets, registry-hive, hunting

- **Detection hypothesis:** Saving both the SECURITY and SYSTEM registry hives with Reg.exe under one parent workflow can stage encrypted LSA secret material and the boot-key data required to decrypt it.
- **ATT&CK mapping rationale:** The paired export of the SECURITY and SYSTEM hives is behavior-specific preparation for extracting LSA Secrets under T1003.004.
- **Telemetry requirements:** Defender process creation with complete Reg.exe commands, actor/SID, token and integrity state, image hash, destination arguments, and parent identity.
- **Surface note:** Commands show attempted hive saves, not successful file creation or secret decryption. Backup, recovery, forensics, and authorized assessments can perform the same sequence; raw registry or volume access can bypass it.

#### KQL hunting starter:

```kql
let Lookback = 1d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName =~ "reg.exe"
| where ProcessCommandLine matches regex @"(?i)\bsave\b"
| extend Hive = toupper(extract(
    @"(?i)(?:hklm|hkey_local_machine)\\(sam|system|security)\b",
    1, ProcessCommandLine))
| where Hive in ("SECURITY", "SYSTEM")
| extend TimeBucket = bin(Timestamp, 30m),
    PrimaryAccount = iff(isnotempty(AccountDomain),
        strcat(AccountDomain, "\\", AccountName), AccountName)
| summarize FirstSeen=min(Timestamp), LastSeen=max(Timestamp),
    Hives=make_set(Hive, 2), Commands=make_set(ProcessCommandLine, 10),
    ProcessIds=make_set(ProcessId, 10),
    RepresentativeProcess=take_any(FileName),
    RepresentativeSHA1=take_any(SHA1),
    IntegrityLevels=make_set(ProcessIntegrityLevel, 5),
    TokenElevations=make_set(ProcessTokenElevation, 5)
    by TimeBucket, DeviceId, DeviceName, PrimaryAccount, AccountSid,
        InitiatingProcessFileName, InitiatingProcessCommandLine,
        InitiatingProcessId, InitiatingProcessAccountName
| where array_index_of(Hives, "SECURITY") >= 0
    and array_index_of(Hives, "SYSTEM") >= 0
| project Timestamp=LastSeen, FirstSeen, TimeBucket, DeviceId, DeviceName,
    PrimaryAccount, AccountSid, RepresentativeProcess,
    RepresentativeSHA1, Hives, Commands, ProcessIds, IntegrityLevels,
    TokenElevations, InitiatingProcessFileName,
    InitiatingProcessCommandLine, InitiatingProcessId,
    InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Requires Reg.exe with the save verb and an exact SECURITY or SYSTEM hive path.
- Groups related exports by device, actor, parent process, and thirty-minute window.
- Returns only workflows containing both hives while preserving commands, process IDs, privilege state, and representative hash.

#### Operationalization:

- **Entity mappings:** Map device, actor account/SID, representative Reg.exe process, and hash.
- **Triage:** Recover destination paths and output files, validate export success, inspect parent and source login, preserve hive copies securely, and review decryption tools, archives, transfer, and subsequent credential use.
- **Tuning and false positives:** Baseline approved backup, bare-metal recovery, imaging, forensics, and red-team workflows by operator, device role, parent, destination, signer/hash, ticket, and window.
- **Validation:** Save disposable SECURITY and SYSTEM hive copies in an isolated Windows lab and verify command parsing, workflow grouping, elevation fields, file evidence, and cleanup.

#### Sources:

- [MITRE ATT&CK T1003.004 - LSA Secrets](https://attack.mitre.org/techniques/T1003/004/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft Learn - Reg save](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/reg-save)

### [[T1003.008]] - /etc/passwd and /etc/shadow — Process reads or stages the shadow password file

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0006-t1003-008-shadow-password-file-access
> tactic_id:: TA0006
> tactic:: Credential Access
> technique_id:: T1003.008
> technique_name:: /etc/passwd and /etc/shadow
> query_name:: Process reads or stages the shadow password file
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Linux
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, credential-access, T1003.008, defender-xdr, passwd, shadow, credential-dumping, hunting

- **Detection hypothesis:** A read, copy, archive, or merge utility explicitly targeting `/etc/shadow` can stage password hashes for offline cracking.
- **ATT&CK mapping rationale:** The selected file-capable utilities and exact shadow/password-database paths directly identify the `/etc/passwd and /etc/shadow` mechanism in T1003.008.
- **Telemetry requirements:** Defender process telemetry on Linux with full command lines, actor identity, integrity context, binary hash, and parent process.
- **Surface note:** Process arguments demonstrate access intent, not read success, output creation, or cracking. Direct syscalls, renamed tools, scripts that hide paths, namespace/container boundaries, and legitimate identity-management workflows need complementary audit and file telemetry.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName in~ (
    "cat", "cp", "dd", "grep", "awk", "sed", "cut",
    "tar", "zip", "7z", "openssl", "unshadow")
| extend NormalizedCommand = tolower(ProcessCommandLine)
| extend ShadowTarget = NormalizedCommand contains "/etc/shadow",
    UnshadowPair = FileName =~ "unshadow"
        and NormalizedCommand contains "/etc/passwd"
        and NormalizedCommand contains "/etc/shadow"
| where ShadowTarget or UnshadowPair
| extend AccessMethod = case(
    UnshadowPair, "unshadow merge",
    FileName in~ ("cp", "dd"), "copy",
    FileName in~ ("tar", "zip", "7z"), "archive",
    "read or transform")
| project Timestamp, DeviceId, DeviceName, AccountName, AccountSid,
    FileName, FolderPath, ProcessCommandLine, AccessMethod, ProcessId,
    ProcessIntegrityLevel, SHA1, InitiatingProcessFileName,
    InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Restricts events to utilities able to read, copy, transform, archive, or merge account databases.
- Requires an exact `/etc/shadow` target and separately identifies an Unshadow command containing both password database paths.
- Labels the access method and preserves identity, integrity, hash, and parent evidence.

#### Operationalization:

- **Entity mappings:** Map device, actor, accessing process, and process hash.
- **Triage:** Confirm account privilege and command success, recover output and shell artifacts, inspect parent/login source and container context, and review archive creation, cracking tools, outbound transfer, or reuse of recovered credentials.
- **Tuning and false positives:** Backup, migration, identity management, compliance, forensics, and password-audit workflows legitimately access these files. Tune exact binary hash/package, operator, parent, output path, host role, ticket, and window.
- **Validation:** Read and copy synthetic account databases in an isolated Linux device and verify exact path capture, utility classification, permission-denied behavior, output artifacts, and cleanup.

#### Sources:

- [MITRE ATT&CK T1003.008 - /etc/passwd and /etc/shadow](https://attack.mitre.org/techniques/T1003/008/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### [[T1552.002]] - Credentials in Registry — Command queries a credential-bearing registry value

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0006-t1552-002-credential-registry-query
> tactic_id:: TA0006
> tactic:: Credential Access
> technique_id:: T1552.002
> technique_name:: Credentials in Registry
> query_name:: Command queries a credential-bearing registry value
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
> tags:: mitre-attack, credential-access, T1552.002, defender-xdr, registry, defaultpassword, putty, hunting

- **Detection hypothesis:** Reg.exe or PowerShell querying a registry path and value known to store a logon, proxy, or remote-access password can expose reusable credentials.
- **ATT&CK mapping rationale:** Requiring a registry-capable utility plus an exact credential-bearing path/value pair is direct discovery intent for Credentials in Registry under T1552.002.
- **Telemetry requirements:** Defender process creation with full command strings, actor, integrity, image/hash, and parent context.
- **Surface note:** A command match does not prove the value exists, was returned, or contains a valid password. API access, renamed tools, remote-registry access, scripts with hidden strings, and other vendor-specific keys require complementary registry and script telemetry.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName in~ (
    "reg.exe", "powershell.exe", "pwsh.exe", "powershell", "pwsh")
| extend NormalizedCommand = tolower(ProcessCommandLine)
| extend ReadVerb = (FileName =~ "reg.exe"
            and NormalizedCommand matches regex @"\bquery\b")
        or (FileName in~ (
                "powershell.exe", "pwsh.exe", "powershell", "pwsh")
            and (NormalizedCommand contains "get-itemproperty"
                or NormalizedCommand contains "get-childitem")),
    WinlogonPassword = NormalizedCommand contains "winlogon"
        and NormalizedCommand contains "defaultpassword",
    PuttyProxyPassword = NormalizedCommand contains "simontatham"
        and NormalizedCommand contains "putty"
        and NormalizedCommand contains "proxypassword",
    VncPassword = (NormalizedCommand contains "winvnc"
            or NormalizedCommand contains "realvnc")
        and NormalizedCommand contains "password"
| where ReadVerb
    and (WinlogonPassword or PuttyProxyPassword or VncPassword)
| extend CredentialLocation = case(
    WinlogonPassword, "Winlogon DefaultPassword",
    PuttyProxyPassword, "PuTTY ProxyPassword",
    "VNC password value")
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    AccountSid, FileName, FolderPath, ProcessCommandLine,
    CredentialLocation, ProcessId, ProcessIntegrityLevel, SHA1,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Selects native registry and PowerShell query-capable processes.
- Requires one of three exact path/value combinations associated with stored credentials.
- Labels the credential location and preserves actor, integrity, hash, and ancestry evidence.

#### Operationalization:

- **Entity mappings:** Map device, actor, querying process, and process hash.
- **Triage:** Verify the queried key/value and access result, protect any exposed value, inspect parent and source login, determine why the credential existed, rotate it, and review subsequent authentication and movement.
- **Tuning and false positives:** Inventory, migration, support, hardening audits, and remote-access configuration tools can query these values. Tune signed tool/hash, approved script, operator, device role, ticket, and window.
- **Validation:** Populate synthetic non-secret values in disposable test keys and query them with each supported form; verify path/value matching, case normalization, permission failures, and cleanup.

#### Sources:

- [MITRE ATT&CK T1552.002 - Credentials in Registry](https://attack.mitre.org/techniques/T1552/002/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft Learn - Reg query](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/reg-query)

### [[T1552.003]] - Shell History — Utility reads or stages a shell-history artifact

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0006-t1552-003-shell-history-access
> tactic_id:: TA0006
> tactic:: Credential Access
> technique_id:: T1552.003
> technique_name:: Shell History
> query_name:: Utility reads or stages a shell-history artifact
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, ProcessId, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Windows; Linux; macOS
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, credential-access, T1552.003, defender-xdr, shell-history, powershell-history, hunting

- **Detection hypothesis:** A read, search, copy, or archive utility explicitly targeting Bash, Zsh, Fish, or PowerShell history can expose passwords, tokens, connection strings, and privileged commands retained there.
- **ATT&CK mapping rationale:** The selected artifact-capable utilities and exact history filenames are direct access intent for Shell History under T1552.003.
- **Telemetry requirements:** Defender process creation on each platform with full commands, actor, image/hash, and parent process.
- **Surface note:** This sees command-line intent, not file-open success, content sensitivity, or ownership. A shell reading its own history, API/file access without visible arguments, renamed tools, and cleared history require other telemetry.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName in~ (
    "cat", "grep", "rg", "strings", "cp", "scp", "rsync",
    "tar", "zip", "7z", "type.exe", "powershell.exe", "pwsh.exe",
    "powershell", "pwsh")
| extend NormalizedCommand = tolower(ProcessCommandLine)
| extend HistoryArtifact = case(
    NormalizedCommand contains ".bash_history", ".bash_history",
    NormalizedCommand contains ".zsh_history", ".zsh_history",
    NormalizedCommand contains "fish_history", "fish_history",
    NormalizedCommand contains "consolehost_history.txt", "ConsoleHost_history.txt",
    NormalizedCommand contains ".sh_history", ".sh_history",
    "")
| where isnotempty(HistoryArtifact)
| extend AccessMethod = case(
    FileName in~ ("cp", "scp", "rsync"), "copy or transfer",
    FileName in~ ("tar", "zip", "7z"), "archive",
    FileName in~ ("grep", "rg", "strings"), "search",
    "read")
| project Timestamp, DeviceId, DeviceName, AccountName, AccountSid,
    FileName, FolderPath, ProcessCommandLine, HistoryArtifact,
    AccessMethod, ProcessId, SHA1, InitiatingProcessFileName,
    InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Restricts activity to utilities able to read, search, copy, transfer, or archive files.
- Requires an exact cross-platform shell-history filename.
- Labels the artifact and access method while retaining identity, hash, and parent evidence.

#### Operationalization:

- **Entity mappings:** Map device, actor, accessing process, and process hash.
- **Triage:** Resolve the target user/profile and access result, preserve the history safely, identify exposed secrets and sensitive commands, inspect parent/login source, rotate affected credentials, and review subsequent authentication or transfer.
- **Tuning and false positives:** Users, support staff, shell migration, backup, forensics, and dotfile synchronization can access history. Tune by self-versus-other profile, signed utility, exact workflow, operator, host role, ticket, and destination.
- **Validation:** Read, search, copy, and archive synthetic histories on isolated Windows, Linux, and macOS devices; verify quoting, profile-path variation, access-denied behavior, and cleanup.

#### Sources:

- [MITRE ATT&CK T1552.003 - Shell History](https://attack.mitre.org/techniques/T1552/003/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft Learn - about_PSReadLine](https://learn.microsoft.com/en-us/powershell/module/psreadline/about/about_psreadline)

### [[T1552.004]] - Private Keys — Commands export or stage private-key material

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0006-t1552-004-private-key-export-stage
> tactic_id:: TA0006
> tactic:: Credential Access
> technique_id:: T1552.004
> technique_name:: Private Keys
> query_name:: Commands export or stage private-key material
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Windows; Linux; macOS
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, credential-access, T1552.004, defender-xdr, private-key, pfx, ssh, hunting

- **Detection hypothesis:** Exporting a certificate with its private key or copying/archiving a named SSH private-key artifact can stage authentication material for reuse.
- **ATT&CK mapping rationale:** Exact private-key export verbs or staging utilities paired with known private-key artifacts directly support Private Keys under T1552.004.
- **Telemetry requirements:** Defender process telemetry with complete commands, actor, integrity, image/hash, and parent process across the declared platforms.
- **Surface note:** The command does not prove export success, that a file contains a private key, or that the key was usable. Application APIs, keychain access, cloud KMS exports, browser stores, renamed tools, and encrypted-key handling need complementary telemetry.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| extend NormalizedCommand = tolower(ProcessCommandLine)
| extend WindowsPfxExport = FileName =~ "certutil.exe"
        and NormalizedCommand contains "-exportpfx",
    PowerShellPfxExport = FileName in~ (
            "powershell.exe", "pwsh.exe", "powershell", "pwsh")
        and NormalizedCommand contains "export-pfxcertificate",
    OpenSslKeyExport = FileName =~ "openssl"
        and NormalizedCommand contains "pkcs12"
        and NormalizedCommand contains "-in"
        and (NormalizedCommand contains ".pfx"
            or NormalizedCommand contains ".p12")
        and NormalizedCommand contains "-nocerts"
        and (NormalizedCommand contains "-nodes"
            or NormalizedCommand contains "-noenc"),
    SshKeyStaging = FileName in~ (
            "cp", "scp", "rsync", "tar", "zip", "7z")
        and (NormalizedCommand contains "id_rsa"
            or NormalizedCommand contains "id_ed25519"
            or NormalizedCommand contains "id_ecdsa"
            or NormalizedCommand contains "id_dsa")
| where WindowsPfxExport or PowerShellPfxExport
    or OpenSslKeyExport or SshKeyStaging
| extend KeyAction = case(
    WindowsPfxExport, "Certutil PFX export",
    PowerShellPfxExport, "PowerShell PFX export",
    OpenSslKeyExport, "OpenSSL PKCS12 processing",
    "SSH key staging")
| project Timestamp, DeviceId, DeviceName, AccountName, AccountSid,
    FileName, FolderPath, ProcessCommandLine, KeyAction, ProcessId,
    ProcessIntegrityLevel, SHA1, InitiatingProcessFileName,
    InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Detects native Windows and PowerShell PFX export verbs and an explicit OpenSSL PKCS12 input workflow.
- Separately requires copy/archive utilities paired with named SSH key artifacts.
- Labels the key action and preserves actor, integrity, hash, and ancestry evidence.

#### Operationalization:

- **Entity mappings:** Map device, actor, export/staging process, and process hash; derive key and output paths from the command during triage.
- **Triage:** Confirm access and export result, identify certificate/key owner and allowed usages, recover output safely, inspect parent and source login, revoke or rotate exposed keys, and review archive, transfer, and authentication activity.
- **Tuning and false positives:** Certificate backup, migration, deployment, SSH profile synchronization, and disaster recovery can export or copy keys. Tune exact key identifier, approved tool/hash, operator, destination, parent, ticket, and window.
- **Validation:** Export a disposable certificate and stage synthetic SSH keys in isolated devices; verify each command form, access-denied and encrypted-key behavior, output artifacts, and cleanup.

#### Sources:

- [MITRE ATT&CK T1552.004 - Private Keys](https://attack.mitre.org/techniques/T1552/004/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft Learn - Certutil](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/certutil)

### [[T1556.005]] - Reversible Encryption — PowerShell enables reversible password storage

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0006-t1556-005-enable-reversible-encryption
> tactic_id:: TA0006
> tactic:: Credential Access
> technique_id:: T1556.005
> technique_name:: Reversible Encryption
> query_name:: PowerShell enables reversible password storage
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel, ProcessTokenElevation, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Windows; Active Directory
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, credential-access, T1556.005, defender-xdr, active-directory, reversible-encryption, hunting

- **Detection hypothesis:** An Active Directory PowerShell cmdlet explicitly enabling reversible password encryption for an account or domain policy can cause future password changes to be stored in a recoverable form.
- **ATT&CK mapping rationale:** The exact AD setter, reversible-encryption property, and true value directly express the authentication-process change in T1556.005.
- **Telemetry requirements:** Defender process creation on administrative endpoints with complete PowerShell commands, actor/SID, token/elevation state, image/hash, and parent context.
- **Surface note:** The command is intent evidence, not confirmation that AD accepted the change or that any password has since been stored reversibly. Encoded scripts, remote PowerShell, LDAP/API changes, GPO application, and account-change semantics require PowerShell, directory-service, and security-audit correlation.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName in~ (
    "powershell.exe", "pwsh.exe", "powershell", "pwsh")
| extend NormalizedCommand = tolower(ProcessCommandLine)
| extend AccountSetting = NormalizedCommand contains "set-aduser"
        or NormalizedCommand contains "set-adaccountcontrol",
    DomainSetting = NormalizedCommand contains "set-addefaultdomainpasswordpolicy",
    ReversibleProperty = NormalizedCommand contains "allowreversiblepasswordencryption"
        or NormalizedCommand contains "reversibleencryptionenabled",
    EnabledValue = NormalizedCommand contains "$true"
        or NormalizedCommand contains ":true"
        or NormalizedCommand matches regex @"\strue(\s|$)"
| where (AccountSetting or DomainSetting)
    and ReversibleProperty and EnabledValue
| extend ChangeScope = iff(DomainSetting, "domain policy", "account")
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    AccountSid, FileName, FolderPath, ProcessCommandLine, ChangeScope,
    ProcessId, ProcessIntegrityLevel, ProcessTokenElevation, SHA1,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Restricts activity to PowerShell and recognized Active Directory setter cmdlets.
- Requires a reversible-encryption property and an explicit true value.
- Labels account versus domain scope and preserves actor, privilege, token, hash, and parent evidence.

#### Operationalization:

- **Entity mappings:** Map administrative device, actor, PowerShell process, and process hash; resolve the target account or domain from the command and directory audit records.
- **Triage:** Confirm directory write success and old/new value, identify target scope, validate approval and source login, force appropriate password changes after restoring policy, and review replication, credential dumping, and later authentication.
- **Tuning and false positives:** Legacy protocol testing or compatibility work may enable reversible storage, but should be rare, controlled, and temporary. Tune exact lab scope, operator, ticket, parent script/hash, and expiry window.
- **Validation:** Enable and disable the setting for a disposable lab account and test domain policy; verify process capture, directory-event correlation, state transition, password-change dependency, and remediation.

#### Sources:

- [MITRE ATT&CK T1556.005 - Reversible Encryption](https://attack.mitre.org/techniques/T1556/005/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft Learn - Set-ADUser](https://learn.microsoft.com/en-us/powershell/module/activedirectory/set-aduser)
