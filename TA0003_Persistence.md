# TA0003 - Persistence

[[00_Master_KQL_Index|← Master KQL index]]

These behavior-based hunting starters cover selected ATT&CK v19.2 Persistence techniques across endpoint, identity, cloud, and Microsoft 365 telemetry. Every example is a **Hunting starter** with **Syntax reviewed; tenant validation required** status; no query is production-ready until its connector coverage, payload shape, baselines, and expected administration paths have been tested locally.

### [[T1547.001]] - Registry Run Keys / Startup Folder — Run-key value creation or modification

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0003-t1547-001-run-key-modification
> tactic_id:: TA0003
> tactic:: Persistence
> technique_id:: T1547.001
> technique_name:: Registry Run Keys / Startup Folder
> query_name:: Run-key value creation or modification
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: ASIM `_Im_RegistryEvent`
> asim_schemas:: RegistryEvent
> data_connectors:: Any enabled connector with an ASIM RegistryEvent parser
> required_columns:: TimeGenerated, EventType, Dvc, ActorUsername, ActingProcessName, RegistryKey, RegistryValue, RegistryValueData
> platforms:: Windows
> entity_mapping:: Host=Dvc; Account=ActorUsername; Process=ActingProcessName; RegistryKey=RegistryKey
> lookback:: 1d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, persistence, T1547.001, asim, registry, hunting

- **Detection hypothesis:** A process setting a value under Windows Run, RunOnce, or user-shell startup locations may establish execution at logon.
- **ATT&CK mapping rationale:** The affected registry paths are autostart extensibility points described by T1547.001.
- **Telemetry requirements:** Registry-event telemetry normalized through an enabled ASIM parser.
- **Surface note:** ASIM field coverage is source-dependent; confirm `RegistryValueData` is populated before using path or command-line tuning.

#### KQL hunting starter:

```kql
let Lookback = 1d;
_Im_RegistryEvent(
    starttime=ago(Lookback),
    eventtype_in=dynamic(["RegistryValueSet"])
)
| where RegistryKey contains @"\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
    or RegistryKey contains @"\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
    or RegistryKey contains @"\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
| project TimeGenerated, Dvc, ActorUsername, ActingProcessName,
    EventType, RegistryKey, RegistryValue, RegistryValueData
| order by TimeGenerated desc
```

#### How it works:

- Pushes time and event-type filters into the ASIM parser.
- Selects common machine and per-user registry autostart locations.
- Retains the writing process, user, value name, and configured data for investigation.

#### Operationalization:

- **Entity mappings:** Map host, actor account, writing process, and registry key/value.
- **Triage:** Inspect the referenced executable or script, file signature/hash, first-seen time, creating process ancestry, and subsequent logon execution.
- **Tuning and false positives:** Baseline sanctioned installers, security agents, and user applications by publisher, exact value, and target path.
- **Validation:** Create and remove a benign Run value on a monitored endpoint; verify normalized key roots and value data from every parser.

#### Sources:

- [MITRE ATT&CK T1547.001 - Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/)
- [Microsoft Sentinel ASIM Registry Event schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-registry-event)

### [[T1543.003]] - Windows Service — Auto-start service from a user-writable or remote path

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0003-t1543-003-autostart-service-path
> tactic_id:: TA0003
> tactic:: Persistence
> technique_id:: T1543.003
> technique_name:: Windows Service
> query_name:: Auto-start service from a user-writable or remote path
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
> tags:: mitre-attack, persistence, privilege-escalation, T1543.003, securityevent, service, hunting

- **Detection hypothesis:** A new auto-start service loading from a user-writable directory or UNC path can provide durable execution and possibly elevated context.
- **ATT&CK mapping rationale:** Creating a Windows service for recurring execution maps directly to T1543.003, which also belongs to Privilege Escalation.
- **Telemetry requirements:** Security event 4697 with service path, start type, and account.
- **Surface note:** This query returns `TimeGenerated` and can be adapted to a scheduled rule only after service-install baselining.

#### KQL hunting starter:

```kql
let Lookback = 1d;
SecurityEvent
| where TimeGenerated >= ago(Lookback)
| where EventID == 4697
| where ServiceStartType == 2
| where ServiceFileName contains @"\Users\Public\"
    or ServiceFileName contains @"\AppData\"
    or ServiceFileName contains @"\Temp\"
    or ServiceFileName startswith @"\\"
| project TimeGenerated, Computer, SubjectAccount, ServiceName,
    ServiceFileName, ServiceAccount, ServiceStartType
| order by TimeGenerated desc
```

#### How it works:

- Selects newly installed services configured for automatic start.
- Focuses on paths writable by ordinary users or loaded from a network share.
- Returns the creator and service account to expose elevation and persistence context.

#### Operationalization:

- **Entity mappings:** Map host, creating account, and service image path.
- **Triage:** Validate the binary, ACLs, signer, source host, service start, process descendants, and whether the service account is privileged.
- **Tuning and false positives:** Allow known enterprise installers only by stable service name, signer, image path, and deployment identity.
- **Validation:** Install a controlled auto-start service from a test path and confirm start-type values in the tenant’s `SecurityEvent` records.

#### Sources:

- [MITRE ATT&CK T1543.003 - Windows Service](https://attack.mitre.org/techniques/T1543/003/)
- [Azure Monitor SecurityEvent table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent)

### [[T1053.005]] - Scheduled Task — Boot, logon, or hidden scheduled task registration

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0003-t1053-005-boot-logon-hidden-task
> tactic_id:: TA0003
> tactic:: Persistence
> technique_id:: T1053.005
> technique_name:: Scheduled Task
> query_name:: Boot, logon, or hidden scheduled task registration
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
> tags:: mitre-attack, persistence, execution, privilege-escalation, T1053.005, scheduled-task, hunting

- **Detection hypothesis:** A newly created task triggered at boot or logon, especially when hidden, is a useful persistence lead.
- **ATT&CK mapping rationale:** Task Scheduler supplies recurring or trigger-based execution under T1053.005.
- **Telemetry requirements:** Security event 4698 with the named `TaskName` and `TaskContent` elements retained in the `EventData` XML string.
- **Surface note:** Event payload shape and auditing must be validated before rule conversion.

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
| where TaskContent contains "<BootTrigger>"
    or TaskContent contains "<LogonTrigger>"
    or TaskContent contains "<Hidden>true</Hidden>"
| project TimeGenerated, Computer, SubjectAccount, TaskName, TaskContent
| order by TimeGenerated desc
```

#### How it works:

- Parses the `EventData` string as XML and extracts task name and content by each `<Data Name="...">` attribute.
- Selects boot-triggered, logon-triggered, and hidden tasks.
- Keeps the full XML so an analyst can inspect principal, action, trigger, and settings together.

#### Operationalization:

- **Entity mappings:** Map host and creator account; derive process/file entities from the task action.
- **Triage:** Review task author, principal, action path, arguments, run level, creation source, and first execution.
- **Tuning and false positives:** Baseline operating-system, updater, and management tasks by exact task path and signed action—not trigger type alone.
- **Validation:** Create controlled boot, logon, and hidden tasks and verify that each marker is present in collected task XML.

#### Sources:

- [MITRE ATT&CK T1053.005 - Scheduled Task](https://attack.mitre.org/techniques/T1053/005/)
- [Microsoft Windows security auditing event 4698](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698)
- [Azure Monitor SecurityEvent table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent)

### [[T1136.003]] - Cloud Account — Microsoft Entra user creation

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0003-t1136-003-entra-user-creation
> tactic_id:: TA0003
> tactic:: Persistence
> technique_id:: T1136.003
> technique_name:: Cloud Account
> query_name:: Microsoft Entra user creation
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: AuditLogs
> asim_schemas:: AuditEvent concept; raw table used
> data_connectors:: Microsoft Entra ID
> required_columns:: TimeGenerated, ActivityDisplayName, Result, InitiatedBy, TargetResources, CorrelationId
> platforms:: Identity Provider
> entity_mapping:: Account=Initiator/TargetUser; CloudApplication=InitiatorApp
> lookback:: 7d
> schedule:: 1h
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, persistence, T1136.003, entra-id, auditlogs, cloud-account, hunting

- **Detection hypothesis:** Creation of a new cloud identity by an unusual user, service principal, source, or workflow can establish persistence.
- **ATT&CK mapping rationale:** Creating an account in a cloud identity provider matches T1136.003.
- **Telemetry requirements:** Entra audit logs with `InitiatedBy` and `TargetResources` dynamic objects.
- **Surface note:** The query identifies all successful user creation; risk comes from local baseline and initiator context.

#### KQL hunting starter:

```kql
let Lookback = 7d;
AuditLogs
| where TimeGenerated >= ago(Lookback)
| where ActivityDisplayName in~ ("Add user", "Create user")
| where Result =~ "success"
| extend InitiatorUser = tostring(InitiatedBy.user.userPrincipalName),
    InitiatorApp = tostring(InitiatedBy.app.displayName),
    InitiatorIp = tostring(InitiatedBy.user.ipAddress)
| mv-expand TargetResource = TargetResources
| extend TargetUser = tostring(TargetResource.userPrincipalName),
    TargetId = tostring(TargetResource.id)
| project TimeGenerated, ActivityDisplayName, InitiatorUser, InitiatorApp,
    InitiatorIp, TargetUser, TargetId, CorrelationId
| order by TimeGenerated desc
```

#### How it works:

- Filters early to successful user-creation operations.
- Normalizes human and application initiators from the dynamic audit record.
- Expands target resources to expose the created identity.

#### Operationalization:

- **Entity mappings:** Map initiator and target as Account entities and the initiating application as CloudApplication.
- **Triage:** Confirm ticket/workflow, creator privilege, target properties, credentials, role/group assignments, sign-ins, and whether the account was later modified.
- **Tuning and false positives:** Establish approved HR/provisioning applications and administrators; alert on deviation from those identities and expected time windows.
- **Validation:** Create a controlled test user through each sanctioned workflow and verify operation names and dynamic paths.

#### Sources:

- [MITRE ATT&CK T1136.003 - Cloud Account](https://attack.mitre.org/techniques/T1136/003/)
- [Azure Monitor AuditLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs)

### [[T1098.001]] - Additional Cloud Credentials — Credential added to an application or service principal

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0003-t1098-001-cloud-credential-added
> tactic_id:: TA0003
> tactic:: Persistence
> technique_id:: T1098.001
> technique_name:: Additional Cloud Credentials
> query_name:: Credential added to an application or service principal
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: AuditLogs
> asim_schemas:: AuditEvent concept; raw table used
> data_connectors:: Microsoft Entra ID
> required_columns:: TimeGenerated, Category, ActivityDisplayName, Result, InitiatedBy, TargetResources, CorrelationId
> platforms:: Identity Provider, SaaS
> entity_mapping:: Account=Initiator; CloudApplication=TargetDisplayName/TargetId
> lookback:: 7d
> schedule:: 1h
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, persistence, privilege-escalation, T1098.001, entra-id, credentials, hunting

- **Detection hypothesis:** Adding a password, key, certificate, or other credential to an existing cloud application can give an actor durable access without changing the primary owner.
- **ATT&CK mapping rationale:** The added credential is an additional cloud authentication mechanism under T1098.001.
- **Telemetry requirements:** Entra application-management audit logs with target and initiator details.
- **Surface note:** Operation display names evolve; validate local values and retain a broad hunting view before narrowing for detection.

#### KQL hunting starter:

```kql
let Lookback = 7d;
AuditLogs
| where TimeGenerated >= ago(Lookback)
| where Category =~ "ApplicationManagement"
| where Result =~ "success"
| where ActivityDisplayName has_any ("credential", "password", "certificate", "secret")
| where ActivityDisplayName startswith "Add"
    or ActivityDisplayName startswith "Update"
| extend InitiatorUser = tostring(InitiatedBy.user.userPrincipalName),
    InitiatorApp = tostring(InitiatedBy.app.displayName),
    InitiatorIp = tostring(InitiatedBy.user.ipAddress)
| mv-expand TargetResource = TargetResources
| extend TargetDisplayName = tostring(TargetResource.displayName),
    TargetId = tostring(TargetResource.id)
| project TimeGenerated, ActivityDisplayName, InitiatorUser, InitiatorApp,
    InitiatorIp, TargetDisplayName, TargetId, CorrelationId
| order by TimeGenerated desc
```

#### How it works:

- Restricts the hunt to successful application-management operations.
- Selects add/update activity involving credential material.
- Extracts the initiator and each target application or service principal.

#### Operationalization:

- **Entity mappings:** Map the initiator to Account and target ID/display name to CloudApplication.
- **Triage:** Identify credential type, validity, owner, consent, recent sign-ins, affected permissions, and whether the credential is present in deployment records.
- **Tuning and false positives:** Baseline certificate rotation and CI/CD identities by app, initiator, timing, and credential lifecycle.
- **Validation:** Add and remove a controlled app credential; confirm local operation names and that target IDs are extracted correctly.

#### Sources:

- [MITRE ATT&CK T1098.001 - Additional Cloud Credentials](https://attack.mitre.org/techniques/T1098/001/)
- [Azure Monitor AuditLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs)

### [[T1098.002]] - Additional Email Delegate Permissions — Mailbox delegation granted

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0003-t1098-002-mailbox-delegation
> tactic_id:: TA0003
> tactic:: Persistence
> technique_id:: T1098.002
> technique_name:: Additional Email Delegate Permissions
> query_name:: Mailbox delegation granted
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: OfficeActivity
> asim_schemas:: AuditEvent concept; raw table used
> data_connectors:: Microsoft 365
> required_columns:: TimeGenerated, OfficeWorkload, Operation, ResultStatus, UserId, ClientIP, OfficeObjectId, Parameters, ExternalAccess
> platforms:: Microsoft 365
> entity_mapping:: Account=UserId; IP=ClientIP; Mailbox=OfficeObjectId
> lookback:: 7d
> schedule:: 1h
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, persistence, privilege-escalation, T1098.002, officeactivity, exchange, hunting

- **Detection hypothesis:** Granting FullAccess, SendAs, or related mailbox permission can preserve access to a victim’s mail without using the victim’s password.
- **ATT&CK mapping rationale:** Added mailbox delegate rights are the persistence mechanism described by T1098.002.
- **Telemetry requirements:** Exchange administrative audit events in `OfficeActivity`.
- **Surface note:** `Parameters` is a string in the documented table; retain it intact until local formatting is understood.

#### KQL hunting starter:

```kql
let Lookback = 7d;
OfficeActivity
| where TimeGenerated >= ago(Lookback)
| where OfficeWorkload =~ "Exchange"
| where Operation in~ ("Add-MailboxPermission", "Add-RecipientPermission")
| where ResultStatus in~ ("Succeeded", "Success", "True")
| project TimeGenerated, UserId, ClientIP, Operation, OfficeObjectId,
    Parameters, ExternalAccess, ResultStatus
| order by TimeGenerated desc
```

#### How it works:

- Narrows to Exchange permission-granting cmdlets.
- Keeps only successful outcomes while tolerating common result strings.
- Returns the actor, source IP, mailbox object, and full parameter set.

#### Operationalization:

- **Entity mappings:** Map `UserId`, `ClientIP`, and the mailbox object.
- **Triage:** Determine trustee, access right, inheritance, target mailbox sensitivity, change ticket, subsequent mailbox access, and whether the grant remains active.
- **Tuning and false positives:** Baseline help-desk and migration workflows; suppress only approved actor-target-right combinations with time-bounded change evidence.
- **Validation:** Grant and revoke a test delegate permission, then confirm operation and result strings for the tenant.

#### Sources:

- [MITRE ATT&CK T1098.002 - Additional Email Delegate Permissions](https://attack.mitre.org/techniques/T1098/002/)
- [Azure Monitor OfficeActivity table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity)

### [[T1505.003]] - Web Shell — Script created or modified in a web server root

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0003-t1505-003-web-root-script-change
> tactic_id:: TA0003
> tactic:: Persistence
> technique_id:: T1505.003
> technique_name:: Web Shell
> query_name:: Script created or modified in a web server root
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceFileEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, FileName, FolderPath, SHA1, InitiatingProcessAccountDomain, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine
> platforms:: Windows, Linux
> entity_mapping:: Device=DeviceId/DeviceName; Account=InitiatingProcessAccountDomain/InitiatingProcessAccountName; File=FolderPath/FileName/SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, persistence, T1505.003, defender-xdr, file, web-shell, hunting

- **Detection hypothesis:** Creation or modification of executable server-side script content inside a web root can indicate a web shell.
- **ATT&CK mapping rationale:** A server-side script placed for remote command execution maps directly to T1505.003.
- **Telemetry requirements:** Defender file events on web servers with initiating-process context.
- **Surface note:** Web-root paths are intentionally broad hunting seeds and must be adapted to local IIS, Apache, Tomcat, and application layouts.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceFileEvents
| where Timestamp >= ago(Lookback)
| where ActionType in~ ("FileCreated", "FileModified", "FileRenamed")
| where FolderPath contains @"\inetpub\wwwroot\"
    or FolderPath contains "/var/www/"
    or FolderPath contains "/webapps/"
| where FileName endswith ".aspx"
    or FileName endswith ".ashx"
    or FileName endswith ".php"
    or FileName endswith ".jsp"
| project Timestamp, DeviceId, DeviceName, ActionType, FolderPath, FileName, SHA1,
    InitiatingProcessAccountDomain, InitiatingProcessAccountName,
    InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

#### How it works:

- Filters to file changes before checking common web roots and executable script extensions.
- Captures create, modify, and rename operations that can introduce a shell.
- Preserves hash and writer-process details for provenance analysis.

#### Operationalization:

- **Entity mappings:** Use device, initiating account, and file/hash entities.
- **Triage:** Retrieve the file safely, inspect code and signer/repository history, identify the writer process, and review inbound requests and child processes.
- **Tuning and false positives:** Baseline deployment agents and application release paths; prioritize files written by web-worker, shell, archive, or script processes.
- **Validation:** Deploy a benign test script through approved and unapproved paths and confirm file-event coverage on each web-server platform.

#### Sources:

- [MITRE ATT&CK T1505.003 - Web Shell](https://attack.mitre.org/techniques/T1505/003/)
- [Microsoft Defender XDR DeviceFileEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table)

### [[T1546.003]] - Windows Management Instrumentation Event Subscription — Permanent WMI subscription creation

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0003-t1546-003-wmi-subscription-creation
> tactic_id:: TA0003
> tactic:: Persistence
> technique_id:: T1546.003
> technique_name:: Windows Management Instrumentation Event Subscription
> query_name:: Permanent WMI subscription creation
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceProcessEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, FileName, ProcessCommandLine, ProcessId, InitiatingProcessFileName, InitiatingProcessCommandLine
> platforms:: Windows
> entity_mapping:: Device=DeviceId/DeviceName; Account=AccountDomain/AccountName; Process=FileName/ProcessId
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, persistence, privilege-escalation, T1546.003, defender-xdr, wmi, hunting

- **Detection hypothesis:** A command that creates WMI event filters, consumers, or bindings in `root\subscription` can establish trigger-based persistence.
- **ATT&CK mapping rationale:** Permanent WMI event subscriptions are the mechanism defined by T1546.003.
- **Telemetry requirements:** Defender process telemetry with complete PowerShell or WMIC command lines.
- **Surface note:** This command-line hunt complements, but does not replace, direct WMI repository or endpoint event telemetry.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName in~ ("wmic.exe", "powershell.exe", "pwsh.exe")
| where ProcessCommandLine contains @"root\subscription"
| where ProcessCommandLine has_any
    ("__EventFilter", "CommandLineEventConsumer", "ActiveScriptEventConsumer", "__FilterToConsumerBinding")
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    FileName, ProcessCommandLine, ProcessId,
    InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

#### How it works:

- Limits input to common tools used to create WMI subscriptions.
- Requires the permanent-subscription namespace plus a filter, consumer, or binding class.
- Returns ancestry and account context for attribution.

#### Operationalization:

- **Entity mappings:** Use device, account, and process identifiers.
- **Triage:** Enumerate the resulting filter, consumer, and binding; recover payloads; review repository changes, parent process, and execution after trigger conditions.
- **Tuning and false positives:** Baseline configuration-management and monitoring products that legitimately register permanent consumers by exact namespace objects and publisher.
- **Validation:** Create and remove an approved test subscription and confirm both creation commands and resulting objects are observable.

#### Sources:

- [MITRE ATT&CK T1546.003 - Windows Management Instrumentation Event Subscription](https://attack.mitre.org/techniques/T1546/003/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### [[T1136.001]] - Local Account — Local user account creation on an endpoint

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0003-t1136-001-local-account-creation
> tactic_id:: TA0003
> tactic:: Persistence
> technique_id:: T1136.001
> technique_name:: Local Account
> query_name:: Local user account creation on an endpoint
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: SecurityEvent
> asim_schemas:: None
> data_connectors:: Windows Security Events via AMA
> required_columns:: TimeGenerated, EventID, Computer, SubjectAccount, SubjectUserName, SubjectDomainName, SubjectUserSid, TargetAccount, TargetUserName, TargetDomainName, TargetSid
> platforms:: Windows
> entity_mapping:: Host=Computer; Account=TargetAccount/TargetSid; Account=SubjectAccount/SubjectUserSid
> lookback:: 1d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, persistence, T1136.001, securityevent, local-account, windows, hunting

- **Detection hypothesis:** A Windows Security event 4720 whose target domain is the reporting computer identifies creation of a local user account that could provide persistent access.
- **ATT&CK mapping rationale:** The event records creation of an operating-system account local to the endpoint, matching T1136.001.
- **Telemetry requirements:** Windows Security auditing for User Account Management collected from member servers and workstations into the `SecurityEvent` table.
- **Surface note:** This starter identifies local accounts by comparing `TargetDomainName` with the short computer name. Domain controllers and environments that rewrite either value require a tenant-specific host-role or identity inventory check.

#### KQL hunting starter:

```kql
let Lookback = 1d;
SecurityEvent
| where TimeGenerated >= ago(Lookback)
| where EventID == 4720
| extend HostShortName = tostring(split(Computer, ".")[0])
| where TargetDomainName =~ HostShortName
| project TimeGenerated, Computer, EventID,
    SubjectAccount, SubjectUserName, SubjectDomainName, SubjectUserSid,
    TargetAccount, TargetUserName, TargetDomainName, TargetSid
| order by TimeGenerated desc
```

#### How it works:

- Selects the Windows account-creation audit event rather than inferring account creation from generic identity activity.
- Derives the endpoint's short name and requires it to match the target account domain, separating local from domain account creation.
- Returns the subject and target names and SIDs for actor attribution and durable identity correlation.

#### Operationalization:

- **Entity mappings:** Map the reporting host, newly created target account, and creating subject account.
- **Triage:** Verify the creator's logon session and change record, inspect group additions and first logon, and review processes, services, scheduled tasks, and remote access associated with the new SID.
- **Tuning and false positives:** Baseline imaging, break-glass, application-installation, and endpoint-management workflows by creator SID, host role, target naming convention, and deployment window; retain visibility into exceptions.
- **Validation:** Create and remove a benign local account on a monitored workstation and member server, confirm event 4720 collection, and validate `TargetDomainName` against each system's short name before scheduling.

#### Sources:

- [MITRE ATT&CK T1136.001 - Local Account](https://attack.mitre.org/techniques/T1136/001/)
- [Microsoft Windows security event 4720](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4720)
- [Azure Monitor SecurityEvent table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent)

### [[T1176.001]] - Browser Extensions — Edge force-installed extension policy change

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0003-t1176-001-edge-force-installed-extension
> tactic_id:: TA0003
> tactic:: Persistence
> technique_id:: T1176.001
> technique_name:: Browser Extensions
> query_name:: Edge force-installed extension policy change
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceRegistryEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, PreviousRegistryValueData, InitiatingProcessAccountDomain, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId
> platforms:: Windows
> entity_mapping:: Device=DeviceId/DeviceName; Account=InitiatingProcessAccountDomain/InitiatingProcessAccountName; Registry=RegistryKey/RegistryValueName
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, persistence, T1176.001, defender-xdr, edge, browser-extension, registry, hunting

- **Detection hypothesis:** A process that writes a syntactically valid extension identifier to Microsoft Edge's force-install policy can introduce browser code that users cannot remove and may provide persistent access.
- **ATT&CK mapping rationale:** The policy write installs and retains a browser extension, the persistence mechanism defined by T1176.001.
- **Telemetry requirements:** Defender for Endpoint registry events with value data and initiating-process context on Windows endpoints.
- **Surface note:** This starter covers the Windows Microsoft Edge `ExtensionInstallForcelist` policy only. Chrome, other Chromium browsers, macOS policy files, Linux policy files, and unpacked extensions require separate platform-specific variants.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceRegistryEvents
| where Timestamp >= ago(Lookback)
| where ActionType =~ "RegistryValueSet"
| where RegistryKey endswith @"\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist"
| extend ExtensionId = extract(@"(?i)^([a-p]{32})", 1, tostring(RegistryValueData)),
    UpdateUrl = extract(@";(.+)$", 1, tostring(RegistryValueData))
| where isnotempty(ExtensionId)
| project Timestamp, DeviceId, DeviceName, ActionType, RegistryKey,
    RegistryValueName, RegistryValueData, PreviousRegistryValueData,
    ExtensionId, UpdateUrl, InitiatingProcessAccountDomain,
    InitiatingProcessAccountName, InitiatingProcessFileName,
    InitiatingProcessCommandLine, ReportId
| order by Timestamp desc
```

#### How it works:

- Selects registry value writes to the documented Edge force-install policy path.
- Parses the 32-character Chromium extension identifier and optional custom update URL from the policy value.
- Preserves the previous value and initiating process so analysts can distinguish additions and replacements from unchanged policy enforcement.

#### Operationalization:

- **Entity mappings:** Map device, initiating account, registry value, extension identifier, and update URL.
- **Triage:** Resolve the extension in enterprise policy and browser inventory, obtain its package and publisher, review requested permissions and update source, and trace the writer process and management channel.
- **Tuning and false positives:** Compare against the approved extension catalog and expected GPO or MDM process lineage; investigate unapproved IDs, custom update URLs, new writers, and changes outside managed rollout windows.
- **Validation:** Push a benign test extension through approved Edge policy, then perform a controlled local value change and confirm value-data and previous-value visibility before adapting this hunt.

#### Sources:

- [MITRE ATT&CK T1176.001 - Browser Extensions](https://attack.mitre.org/techniques/T1176/001/)
- [Microsoft Defender XDR DeviceRegistryEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceregistryevents-table)
- [Microsoft Edge ExtensionInstallForcelist policy](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies/ExtensionInstallForcelist)

### [[T1505.004]] - IIS Components — IIS module registration from a process command line

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0003-t1505-004-iis-module-registration
> tactic_id:: TA0003
> tactic:: Persistence
> technique_id:: T1505.004
> technique_name:: IIS Components
> query_name:: IIS module registration from a process command line
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceProcessEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId
> platforms:: Windows, IIS
> entity_mapping:: Device=DeviceId/DeviceName; Account=AccountDomain/AccountName; Process=FileName/ProcessId; File=FolderPath/FileName/SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, persistence, T1505.004, defender-xdr, iis, module, hunting

- **Detection hypothesis:** A process command that installs an IIS native module or adds a module to IIS configuration can register code that runs in web-worker processes and persists across requests and service restarts.
- **ATT&CK mapping rationale:** The command registers an IIS component for server-side execution, matching T1505.004.
- **Telemetry requirements:** Defender for Endpoint process creation and complete command-line telemetry on IIS servers.
- **Surface note:** This starter covers documented AppCmd and PowerShell registration paths. IIS Manager, direct `ApplicationHost.config` edits, installer APIs, and preexisting malicious modules require complementary configuration and file telemetry.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where (
        FileName =~ "appcmd.exe"
        and (
            ProcessCommandLine matches regex @"(?i)(^|\s)install\s+module(\s|$)"
            or (
                ProcessCommandLine has_all ("set", "config")
                and ProcessCommandLine has_any
                    ("system.webServer/globalModules", "system.webServer/modules")
            )
        )
    )
    or (
        FileName in~ ("powershell.exe", "pwsh.exe")
        and (
            ProcessCommandLine has "New-WebGlobalModule"
            or (
                ProcessCommandLine has "Add-WebConfigurationProperty"
                and ProcessCommandLine contains "system.webServer/globalModules"
            )
        )
    )
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel,
    SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId
| order by Timestamp desc
```

#### How it works:

- Requires AppCmd's module-install verb or an IIS module-configuration section, avoiding a process-name-only match.
- Also covers the specific PowerShell cmdlet and configuration primitive used to add global IIS modules.
- Returns execution integrity, process ancestry, and image hash for server-change attribution.

#### Operationalization:

- **Entity mappings:** Map IIS server, account, registration process, and process image hash.
- **Triage:** Recover the module name and image path, hash and sign the module binary, inspect IIS global and site configuration, identify affected application pools, and review web-worker loads and network activity.
- **Tuning and false positives:** Baseline approved IIS role installation, application deployment, monitoring, and security modules by change window, signer, binary path, parent deployment tool, and account.
- **Validation:** Register and remove a benign test module with AppCmd and PowerShell on a monitored IIS test server, then confirm full argument capture before adapting this hunt.

#### Sources:

- [MITRE ATT&CK T1505.004 - IIS Components](https://attack.mitre.org/techniques/T1505/004/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft IIS globalModules configuration reference](https://learn.microsoft.com/en-us/iis/configuration/system.webserver/globalmodules/)

### [[T1671]] - Cloud Application Integration — OAuth application consent or permission grant

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0003-t1671-oauth-application-permission-grant
> tactic_id:: TA0003
> tactic:: Persistence
> technique_id:: T1671
> technique_name:: Cloud Application Integration
> query_name:: OAuth application consent or permission grant
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: AuditLogs
> asim_schemas:: None
> data_connectors:: Microsoft Entra ID
> required_columns:: TimeGenerated, ActivityDisplayName, OperationName, Category, Result, ResultType, LoggedByService, Identity, InitiatedBy, TargetResources, AdditionalDetails, CorrelationId, Id
> platforms:: Microsoft Entra ID, Microsoft 365, SaaS
> entity_mapping:: Account=Initiator; CloudApplication=TargetName/TargetId
> lookback:: 1d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium-High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, persistence, T1671, auditlogs, entra-id, oauth, application-consent, hunting

- **Detection hypothesis:** A successful application consent, delegated permission grant, or app-role assignment can establish durable third-party access to cloud data and services through an application integration.
- **ATT&CK mapping rationale:** The successful grant creates or expands an authorized cloud application integration, the persistence mechanism defined by T1671.
- **Telemetry requirements:** Microsoft Entra audit logs exported to the Sentinel workspace with initiated-by, target-resource, modified-property, and additional-detail payloads retained.
- **Surface note:** These events include legitimate administrator and user consent. Dynamic target-resource shapes and permission encodings differ across operations, so sensitive-scope scoring must be engineered and validated separately in each tenant.

#### KQL hunting starter:

```kql
let Lookback = 1d;
AuditLogs
| where TimeGenerated >= ago(Lookback)
| where ActivityDisplayName in~
    ("Consent to application",
     "Add delegated permission grant",
     "Add app role assignment to service principal")
    or OperationName in~
    ("Consent to application",
     "Add delegated permission grant",
     "Add app role assignment to service principal")
| where Result =~ "success"
| extend InitiatingUser = tostring(InitiatedBy.user.userPrincipalName),
    InitiatingUserId = tostring(InitiatedBy.user.id),
    InitiatingApp = tostring(InitiatedBy.app.displayName),
    InitiatingServicePrincipalId = tostring(InitiatedBy.app.servicePrincipalId),
    Initiator = coalesce(InitiatingUser, InitiatingApp, Identity)
| mv-expand TargetResource = TargetResources
| extend TargetId = tostring(TargetResource.id),
    TargetName = tostring(TargetResource.displayName),
    TargetType = tostring(TargetResource["type"]),
    ModifiedProperties = tostring(TargetResource.modifiedProperties),
    AdditionalDetailsText = tostring(AdditionalDetails)
| project TimeGenerated, ActivityDisplayName, OperationName, Category,
    Result, ResultType, LoggedByService, Identity, Initiator,
    InitiatingUser, InitiatingUserId, InitiatingApp,
    InitiatingServicePrincipalId, TargetId, TargetName, TargetType,
    ModifiedProperties, AdditionalDetailsText, CorrelationId, Id
| order by TimeGenerated desc
```

#### How it works:

- Selects successful Entra audit operations that create application consent or grant delegated or application permissions.
- Resolves the initiating user or application and expands each affected target resource.
- Preserves modified-property and additional-detail content so analysts can recover resource, permission, and consent context without relying on application display-name indicators.

#### Operationalization:

- **Entity mappings:** Map initiating identity and target service principal or application.
- **Triage:** Resolve application and service-principal owners, publisher verification, tenant-wide versus user consent, granted resources and scopes, credential changes, first token use, and subsequent Microsoft 365 activity.
- **Tuning and false positives:** Compare with approved SaaS onboarding and consent workflows; prioritize unfamiliar publishers, low-prevalence applications, privileged scopes, user consent outside policy, new initiators, and grants without a matching change record.
- **Validation:** Consent to a benign test application and create controlled delegated and app-role grants, then confirm exact activity names and dynamic property paths before building tenant-specific scope parsing or a scheduled rule.

#### Sources:

- [MITRE ATT&CK T1671 - Cloud Application Integration](https://attack.mitre.org/techniques/T1671/)
- [Azure Monitor AuditLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs)
- [Microsoft Entra audit activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [Audit application permission grants in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/app-perms-audit-logs)

### [[T1098.004]] - SSH Authorized Keys — SSH authorized-keys file created or modified

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0003-t1098-004-ssh-authorized-keys-change
> tactic_id:: TA0003
> tactic:: Persistence
> technique_id:: T1098.004
> technique_name:: SSH Authorized Keys
> query_name:: SSH authorized-keys file created or modified
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceFileEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, FileName, FolderPath, SHA1, InitiatingProcessAccountDomain, InitiatingProcessAccountName, InitiatingProcessAccountUpn, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine, InitiatingProcessId
> platforms:: Linux, macOS
> entity_mapping:: Host=DeviceName; Account=InitiatingProcessAccountName; File=FilePath
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, persistence, privilege-escalation, T1098.004, defender-xdr, ssh, authorized-keys, hunting

- **Detection hypothesis:** Creation or modification of an SSH `authorized_keys` file can add a durable public-key login mechanism to a local account and should be attributable to an approved provisioning or administrative workflow.
- **ATT&CK mapping rationale:** The affected file is the SSH authorization file used to grant key-based account access, directly matching T1098.004.
- **Telemetry requirements:** Defender for Endpoint file events on supported Linux or macOS hosts with the initiating process and account fields populated.
- **Surface note:** This hunt covers endpoint file changes; network devices, ESXi, unmanaged IaaS hosts, and file modifications not observed by the sensor require native audit or file-integrity telemetry.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceFileEvents
| where Timestamp >= ago(Lookback)
| where ActionType in~ ("FileCreated", "FileModified", "FileRenamed")
| where FileName =~ "authorized_keys"
| where FolderPath endswith "/.ssh"
    or FolderPath contains "/.ssh/"
| extend FilePath = strcat(FolderPath, "/", FileName)
| project Timestamp, DeviceId, DeviceName, ActionType, FilePath, FileName,
    FolderPath, SHA1, InitiatingProcessAccountDomain,
    InitiatingProcessAccountName, InitiatingProcessAccountUpn,
    InitiatingProcessFileName, InitiatingProcessFolderPath,
    InitiatingProcessCommandLine, InitiatingProcessId
| order by Timestamp desc
```

#### How it works:

- Filters to create, modify, or rename actions against a file named `authorized_keys`.
- Requires the containing path to be an SSH configuration directory.
- Returns the modifying process, account, file hash, and device as scalar investigation fields.

#### Operationalization:

- **Entity mappings:** Map `DeviceName` to Host, initiating account name to Account, and `FilePath` to File.
- **Triage:** Diff the key set, calculate fingerprints, identify the owning account, inspect file ownership and permissions, trace the modifying process, and correlate subsequent SSH logons using the added key where server audit data permits.
- **Tuning and false positives:** Baseline configuration management, image provisioning, authorized key rotation, and break-glass workflows by exact process path, service account, repository, and maintenance window.
- **Validation:** Add and remove a benign test key through both an approved automation workflow and an interactive editor, then confirm action types and initiating-account fidelity.

#### Sources:

- [MITRE ATT&CK T1098.004 - SSH Authorized Keys](https://attack.mitre.org/techniques/T1098/004/)
- [Microsoft Defender XDR DeviceFileEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table)

### [[T1098.005]] - Device Registration — Successful Microsoft Entra device registration or addition

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0003-t1098-005-entra-device-registration
> tactic_id:: TA0003
> tactic:: Persistence
> technique_id:: T1098.005
> technique_name:: Device Registration
> query_name:: Successful Microsoft Entra device registration or addition
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: AuditLogs
> asim_schemas:: AuditEvent concept; raw table used
> data_connectors:: Microsoft Entra ID
> required_columns:: TimeGenerated, ActivityDisplayName, OperationName, Result, Identity, InitiatedBy, TargetResources, AdditionalDetails, CorrelationId, Id
> platforms:: Identity Provider, Windows
> entity_mapping:: Account=InitiatorUser; IP=InitiatorIp; Host=TargetDeviceName; CloudApplication=InitiatorApp
> lookback:: 30m
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, persistence, privilege-escalation, T1098.005, entra-id, auditlogs, device-registration, hunting

- **Detection hypothesis:** A successful device registration or directory device addition by an unexpected identity, application, source, or workflow can associate an adversary-controlled device with the tenant and provide durable access context.
- **ATT&CK mapping rationale:** The audited operation creates or registers a device identity in Microsoft Entra, matching T1098.005.
- **Telemetry requirements:** Entra audit logs exported to the Sentinel workspace with initiated-by, target-resource, additional-detail, and correlation fields retained.
- **Surface note:** Device onboarding, Autopilot, Intune, hybrid join, and Device Registration Service activity are common; intent depends on tenant baselines and follow-on sign-ins.

#### KQL hunting starter:

```kql
let Lookback = 30m;
AuditLogs
| where TimeGenerated >= ago(Lookback)
| where ActivityDisplayName in~ ("Register device", "Add device")
    or OperationName in~ ("Register device", "Add device")
| where Result =~ "success"
| extend InitiatorUser = tostring(InitiatedBy.user.userPrincipalName),
    InitiatorUserId = tostring(InitiatedBy.user.id),
    InitiatorIp = tostring(InitiatedBy.user.ipAddress),
    InitiatorApp = tostring(InitiatedBy.app.displayName),
    InitiatorServicePrincipalId = tostring(InitiatedBy.app.servicePrincipalId)
| mv-expand TargetResource = TargetResources limit 10
| extend TargetDeviceId = tostring(TargetResource.id),
    TargetDeviceName = tostring(TargetResource.displayName),
    TargetType = tostring(TargetResource["type"]),
    ModifiedProperties = tostring(TargetResource.modifiedProperties),
    AdditionalDetailsText = tostring(AdditionalDetails)
| where TargetType =~ "Device" or isempty(TargetType)
| project TimeGenerated, ActivityDisplayName, OperationName, Identity,
    InitiatorUser, InitiatorUserId, InitiatorIp, InitiatorApp,
    InitiatorServicePrincipalId, TargetDeviceId, TargetDeviceName, TargetType,
    ModifiedProperties, AdditionalDetailsText, CorrelationId, Id
| order by TimeGenerated desc
```

#### How it works:

- Selects successful documented device registration and device-addition activity names.
- Extracts human and application initiators and expands no more than ten target resources per audit event.
- Retains device identity, modified properties, additional details, and correlation identifiers for attribution.

#### Operationalization:

- **Entity mappings:** Map `InitiatorUser` to Account, `InitiatorIp` to IP, `TargetDeviceName` to Host, and `InitiatorApp` to CloudApplication.
- **Triage:** Validate the join or registration workflow, device ownership, trust type, compliance and management state, initiator authentication, source geography, subsequent sign-ins, and any owner or credential additions.
- **Tuning and false positives:** Baseline Device Registration Service, Intune, Autopilot, hybrid-join, and help-desk activity by immutable application ID, user role, source network, target naming convention, and expected volume.
- **Validation:** Register and add controlled test devices through each sanctioned workflow and confirm local activity names, target ordering, initiator fields, and ingestion latency before scheduling.

#### Sources:

- [MITRE ATT&CK T1098.005 - Device Registration](https://attack.mitre.org/techniques/T1098/005/)
- [Azure Monitor AuditLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs)
- [Microsoft Entra audit activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [Manage Microsoft Entra device identities](https://learn.microsoft.com/en-us/entra/identity/devices/manage-device-identities)

### [[T1136.002]] - Domain Account — Active Directory domain account creation

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0003-t1136-002-domain-account-creation
> tactic_id:: TA0003
> tactic:: Persistence
> technique_id:: T1136.002
> technique_name:: Domain Account
> query_name:: Active Directory domain account creation
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: SecurityEvent
> asim_schemas:: AuditEvent concept; raw table used
> data_connectors:: Windows Security Events via Azure Monitor Agent
> required_columns:: TimeGenerated, EventID, Computer, Activity, EventRecordId, SubjectDomainName, SubjectUserName, SubjectUserSid, SubjectLogonId, TargetDomainName, TargetUserName, TargetSid, UserPrincipalName, DisplayName
> platforms:: Windows, Active Directory Domain Services
> entity_mapping:: Account=TargetAccount; Host=Computer
> lookback:: 30m
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, persistence, T1136.002, securityevent, active-directory, account-creation, hunting

- **Detection hypothesis:** Windows security event 4720 on a system where the target domain differs from the local computer identifies domain-account creation that should map to an approved identity lifecycle or administrative action.
- **ATT&CK mapping rationale:** Event 4720 records creation of the target user, and filtering out computer-local domains isolates the domain-account behavior in T1136.002.
- **Telemetry requirements:** Security event 4720 collected from Active Directory domain controllers with event-specific subject and target fields parsed into `SecurityEvent`.
- **Surface note:** The domain-versus-local test compares the target NetBIOS domain with the computer short name; validate naming edge cases and restrict the connector to authoritative domain controllers where possible.

#### KQL hunting starter:

```kql
let Lookback = 30m;
SecurityEvent
| where TimeGenerated >= ago(Lookback)
| where EventID == 4720
| extend ComputerShortName = tostring(split(Computer, ".")[0])
| where isnotempty(TargetDomainName) and isnotempty(TargetUserName)
| where tolower(TargetDomainName) != tolower(ComputerShortName)
| extend TargetAccount = strcat(TargetDomainName, "\\", TargetUserName)
| project TimeGenerated, Computer, ComputerShortName, Activity, EventID,
    SubjectDomainName, SubjectUserName, SubjectUserSid, SubjectLogonId,
    TargetAccount, TargetDomainName, TargetUserName, TargetSid, UserPrincipalName,
    DisplayName, EventRecordId
| order by TimeGenerated desc
```

#### How it works:

- Selects the documented Windows user-account-creation event ID.
- Derives the reporting host's short name and removes records whose target domain is that local computer.
- Returns the creating subject, created target account, domain, SID, UPN, host, and event identifier as scalar fields.

#### Operationalization:

- **Entity mappings:** Map `TargetAccount` to Account and `Computer` to Host; retain subject fields as the creating identity.
- **Triage:** Confirm the creator's logon session and change record, inspect target account attributes and password state, and review immediate group membership, delegation, service use, and logons by the new account.
- **Tuning and false positives:** Baseline approved identity-management systems, service-account workflows, administrators, domain controllers, naming conventions, and business hours; prioritize creators or targets outside those controls.
- **Validation:** Create a controlled domain user and a local user, verify that both events are collected, and confirm the target-domain comparison retains only the domain account in the local environment.

#### Sources:

- [MITRE ATT&CK T1136.002 - Domain Account](https://attack.mitre.org/techniques/T1136/002/)
- [Azure Monitor SecurityEvent table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent)
- [Microsoft Windows security event 4720](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4720)

### [[T1556.006]] - Multi-Factor Authentication — MFA security-information or policy change

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0003-t1556-006-mfa-security-policy-change
> tactic_id:: TA0003
> tactic:: Persistence
> technique_id:: T1556.006
> technique_name:: Multi-Factor Authentication
> query_name:: MFA security-information or policy change
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: AuditLogs
> asim_schemas:: AuditEvent concept; raw table used
> data_connectors:: Microsoft Entra ID
> required_columns:: TimeGenerated, ActivityDisplayName, OperationName, Category, Result, Identity, InitiatedBy, TargetResources, AdditionalDetails, CorrelationId, Id
> platforms:: Identity Provider, Microsoft 365, SaaS
> entity_mapping:: Account=TargetAccount; IP=InitiatorIp; CloudApplication=InitiatorApp
> lookback:: 30m
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium-High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, persistence, credential-access, defense-impairment, T1556.006, entra-id, mfa, hunting

- **Detection hypothesis:** Successful registration, update, deletion, default-method, per-user MFA-state, or authentication-method-policy changes can let an actor replace, weaken, or disable MFA for persistent account access.
- **ATT&CK mapping rationale:** The operations directly modify user MFA security information or tenant authentication-method controls, matching T1556.006.
- **Telemetry requirements:** Entra audit logs with activity name, result, initiated-by, target-resource, modified-property, and additional-detail content exported to Sentinel.
- **Surface note:** Legitimate enrollment and recovery are frequent, and the audit payload identifies a change rather than malicious intent; registration method details vary by operation and tenant.

#### KQL hunting starter:

```kql
let Lookback = 30m;
let MfaChangeActivities = dynamic([
    "Admin deleted security info",
    "Admin registered security info",
    "Admin updated security info",
    "User changed default security info",
    "User deleted security info",
    "User registered security info",
    "User updated security info",
    "Update per-user multifactor authentication state",
    "Authentication Methods Policy Reset",
    "Authentication Methods Policy Update"
]);
AuditLogs
| where TimeGenerated >= ago(Lookback)
| where ActivityDisplayName in~ (MfaChangeActivities)
    or OperationName in~ (MfaChangeActivities)
| where Result =~ "success"
| extend InitiatorUser = tostring(InitiatedBy.user.userPrincipalName),
    InitiatorUserId = tostring(InitiatedBy.user.id),
    InitiatorIp = tostring(InitiatedBy.user.ipAddress),
    InitiatorApp = tostring(InitiatedBy.app.displayName),
    InitiatorServicePrincipalId = tostring(InitiatedBy.app.servicePrincipalId)
| mv-expand TargetResource = TargetResources limit 10
| extend TargetId = tostring(TargetResource.id),
    TargetName = coalesce(tostring(TargetResource.userPrincipalName),
        tostring(TargetResource.displayName)),
    TargetType = tostring(TargetResource["type"]),
    ModifiedProperties = tostring(TargetResource.modifiedProperties),
    AdditionalDetailsText = tostring(AdditionalDetails)
| extend TargetAccount = iff(TargetType =~ "User" or TargetName contains "@", TargetName, "")
| project TimeGenerated, ActivityDisplayName, OperationName, Category, Result,
    Identity, InitiatorUser, InitiatorUserId, InitiatorIp, InitiatorApp,
    InitiatorServicePrincipalId, TargetAccount, TargetName, TargetId,
    TargetType, ModifiedProperties, AdditionalDetailsText, CorrelationId, Id
| order by TimeGenerated desc
```

#### How it works:

- Matches documented Entra audit activity names that add, remove, update, reset, or change MFA security information and policy.
- Extracts human or application initiator context and expands no more than ten affected resources per event.
- Separates a scalar user account from non-user policy targets while preserving modified properties and additional details.

#### Operationalization:

- **Entity mappings:** Map `TargetAccount` to Account, `InitiatorIp` to IP, and `InitiatorApp` to CloudApplication; retain `TargetId` for Graph and audit pivots.
- **Triage:** Determine the exact method or policy changed, whether the initiator and target differ, validate the recovery or enrollment workflow, review initiator authentication and risk, and inspect subsequent sign-ins using the changed factor.
- **Tuning and false positives:** Baseline self-service registration, help-desk recovery, authentication-method administration, and policy deployment by operation, role, application ID, source, target population, and approved ticket.
- **Validation:** Register, update, delete, and change a benign test authentication method and modify a test policy, then confirm exact activity names and target-resource shapes before scheduling.

#### Sources:

- [MITRE ATT&CK T1556.006 - Multi-Factor Authentication](https://attack.mitre.org/techniques/T1556/006/)
- [Azure Monitor AuditLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs)
- [Microsoft Entra audit activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [Microsoft Entra authentication methods activity](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-methods-activity)

### [[T1543.002]] - Systemd Service — Systemd unit written and then enabled or started

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0003-t1543-002-systemd-unit-activated
> tactic_id:: TA0003
> tactic:: Persistence
> technique_id:: T1543.002
> technique_name:: Systemd Service
> query_name:: Systemd unit written and then enabled or started
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender tables `DeviceFileEvents`, `DeviceProcessEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, FileName, FolderPath, SHA1, InitiatingProcessAccountDomain, InitiatingProcessAccountName, InitiatingProcessAccountUpn, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine, AccountDomain, AccountName, AccountUpn, ProcessCommandLine, ProcessId
> platforms:: Linux
> entity_mapping:: Host=DeviceName; Account=WriterAccount; File=UnitPath; Process=ActivationProcessId
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, persistence, privilege-escalation, T1543.002, defender-xdr, systemd, service, hunting

- **Detection hypothesis:** A systemd service unit created or modified and then explicitly enabled or started shortly afterward is a stronger persistence signal than either a unit-file write or routine `systemctl` execution alone.
- **ATT&CK mapping rationale:** The sequence creates or changes a systemd service definition and activates that same unit, directly matching T1543.002.
- **Telemetry requirements:** Defender for Endpoint file and process telemetry on Linux with unit paths, filenames, process commands, accounts, and device identifiers populated.
- **Surface note:** This correlation covers common system and per-user unit directories; generator output, transient units, symlink-only enablement, and changes outside observed paths require additional telemetry.

#### KQL hunting starter:

```kql
let Lookback = 7d;
let ActivationWindow = 1h;
let UnitWrites = DeviceFileEvents
    | where Timestamp >= ago(Lookback)
    | where ActionType in~ ("FileCreated", "FileModified", "FileRenamed")
    | where FileName endswith ".service"
    | where FolderPath startswith "/etc/systemd/system"
        or FolderPath startswith "/usr/lib/systemd/system"
        or FolderPath startswith "/lib/systemd/system"
        or FolderPath contains "/.config/systemd/user"
    | extend UnitStem = trim_end(@"\.service$", FileName),
        UnitPath = strcat(FolderPath, "/", FileName),
        WriterAccount = iff(isnotempty(InitiatingProcessAccountUpn),
            InitiatingProcessAccountUpn,
            iff(isnotempty(InitiatingProcessAccountDomain),
                strcat(InitiatingProcessAccountDomain, "\\", InitiatingProcessAccountName),
                InitiatingProcessAccountName))
    | project WriteTime = Timestamp, DeviceId, DeviceName,
        UnitName = FileName, UnitStem, UnitPath, UnitSHA1 = SHA1,
        WriterAccount, WriterAccountDomain = InitiatingProcessAccountDomain,
        WriterAccountName = InitiatingProcessAccountName,
        WriterAccountUpn = InitiatingProcessAccountUpn,
        WriterProcess = InitiatingProcessFileName,
        WriterProcessPath = InitiatingProcessFolderPath,
        WriterCommandLine = InitiatingProcessCommandLine;
let UnitActivations = DeviceProcessEvents
    | where Timestamp >= ago(Lookback)
    | where FileName =~ "systemctl"
    | where ProcessCommandLine contains " enable "
        or ProcessCommandLine contains " start "
        or ProcessCommandLine contains " restart "
    | project ActivationTime = Timestamp, DeviceId,
        ActivationAccountDomain = AccountDomain,
        ActivationAccountName = AccountName,
        ActivationAccountUpn = AccountUpn,
        ActivationProcess = FileName,
        ActivationCommandLine = ProcessCommandLine,
        ActivationProcessId = ProcessId;
UnitWrites
| join kind=inner UnitActivations on DeviceId
| where ActivationTime between (WriteTime .. WriteTime + ActivationWindow)
| where indexof(tolower(ActivationCommandLine), tolower(UnitName)) >= 0
    or indexof(tolower(ActivationCommandLine), tolower(UnitStem)) >= 0
| project Timestamp = ActivationTime, WriteTime, DeviceId, DeviceName,
    UnitName, UnitPath, UnitSHA1, WriterAccount, WriterAccountDomain, WriterAccountName,
    WriterAccountUpn, WriterProcess, WriterProcessPath, WriterCommandLine,
    ActivationAccountDomain, ActivationAccountName, ActivationAccountUpn,
    ActivationProcess, ActivationCommandLine, ActivationProcessId
| order by Timestamp desc
```

#### How it works:

- Builds a bounded set of service-unit writes in common system and user systemd directories.
- Builds a second set of `systemctl` enable, start, or restart process executions.
- Joins on device, restricts activation to one hour after the write, and requires the command to reference the written unit name or stem.

#### Operationalization:

- **Entity mappings:** Map `DeviceName` to Host, `WriterAccount` to Account, `UnitPath` to File, and `ActivationProcessId` to Process.
- **Triage:** Recover the complete unit file and referenced executable, inspect ownership and enablement symlinks, validate both writer and activator accounts, and review service process, child, file, and network activity.
- **Tuning and false positives:** Baseline package installation, image building, configuration management, and approved service deployment by unit, package, signer or hash, automation identity, device role, and change window.
- **Validation:** Create a benign test service and enable or start it on an onboarded Linux host, confirming the file action, directory, `systemctl` command form, account fields, and correlation window.

#### Sources:

- [MITRE ATT&CK T1543.002 - Systemd Service](https://attack.mitre.org/techniques/T1543/002/)
- [Microsoft Defender XDR DeviceFileEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### [[T1546.013]] - PowerShell Profile — PowerShell profile script created or modified

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0003-t1546-013-powershell-profile-write
> tactic_id:: TA0003
> tactic:: Persistence
> technique_id:: T1546.013
> technique_name:: PowerShell Profile
> query_name:: PowerShell profile script created or modified
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceFileEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, FileName, FolderPath, SHA1, InitiatingProcessAccountDomain, InitiatingProcessAccountName, InitiatingProcessAccountUpn, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessSHA1
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=WriterAccount; File=ProfilePath; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, persistence, privilege-escalation, T1546.013, defender-xdr, powershell-profile, file, hunting

- **Detection hypothesis:** Creation or modification of a recognized PowerShell profile file can cause attacker-selected commands to run automatically in later PowerShell sessions.
- **ATT&CK mapping rationale:** The changed artifact is a PowerShell host profile, the event-triggered script mechanism defined by T1546.013.
- **Telemetry requirements:** Defender for Endpoint file events on profile locations with initiating-process and account context.
- **Surface note:** A file write establishes profile configuration but not later execution. Users, administrators, VS Code, and management tooling legitimately customize profiles, and endpoint sensors may not observe every in-place write pattern.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceFileEvents
| where Timestamp >= ago(Lookback)
| where ActionType in~ ("FileCreated", "FileModified", "FileRenamed")
| where FileName endswith "profile.ps1"
| extend NormalizedFolder = tolower(FolderPath)
| where NormalizedFolder contains @"\documents\windowspowershell"
    or NormalizedFolder contains @"\documents\powershell"
    or NormalizedFolder contains @"\windows\system32\windowspowershell\v1.0"
    or NormalizedFolder contains @"\program files\powershell"
| extend WriterAccount = iff(isnotempty(InitiatingProcessAccountUpn), InitiatingProcessAccountUpn,
        iff(isnotempty(InitiatingProcessAccountDomain),
            strcat(InitiatingProcessAccountDomain, "\\", InitiatingProcessAccountName),
            InitiatingProcessAccountName)),
    ProfilePath = strcat(FolderPath, "\\", FileName)
| project Timestamp, DeviceId, DeviceName, WriterAccount, ActionType,
    ProfilePath, FileName, FolderPath, SHA1,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessSHA1
| order by Timestamp desc
```

#### How it works:

- Requires a creation, modification, or rename event for a filename ending in `profile.ps1`.
- Constrains the event to documented Windows PowerShell, PowerShell, and VS Code-compatible Windows profile directory families.
- Returns the writer, initiating command, profile path, and resulting file hash.

#### Operationalization:

- **Entity mappings:** Map device, `WriterAccount`, `ProfilePath`, and `SHA1`.
- **Triage:** Retrieve the current and previous profile content, inspect referenced modules and payloads, identify the writer process, and correlate later PowerShell starts without `-NoProfile`.
- **Tuning and false positives:** Baseline approved developer profiles and enterprise profile deployment by exact path, hash, signer, writer, account, and management mechanism; avoid excluding all profile activity.
- **Validation:** Create and update benign user and all-host profiles on representative onboarded systems and confirm event action, path casing, writer attribution, and hash availability.

#### Sources:

- [MITRE ATT&CK T1546.013 - PowerShell Profile](https://attack.mitre.org/techniques/T1546/013/)
- [Microsoft Defender XDR DeviceFileEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table)
- [Microsoft PowerShell about Profiles](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_profiles)

### [[T1547.004]] - Winlogon Helper DLL — Winlogon autostart value changed

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0003-t1547-004-winlogon-autostart-value
> tactic_id:: TA0003
> tactic:: Persistence
> technique_id:: T1547.004
> technique_name:: Winlogon Helper DLL
> query_name:: Winlogon autostart value changed
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceRegistryEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, PreviousRegistryValueData, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessSHA1
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=InitiatingProcessAccountName; Process=InitiatingProcessFileName
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, persistence, privilege-escalation, T1547.004, defender-xdr, winlogon, registry, hunting

- **Detection hypothesis:** A value write to Winlogon's `Shell`, `Userinit`, or notification-package configuration can introduce code that executes at user logon.
- **ATT&CK mapping rationale:** These exact Winlogon registry locations and values are the helper execution mechanisms described by T1547.004.
- **Telemetry requirements:** Defender for Endpoint registry value-set events with old/new values and responsible-process context.
- **Surface note:** The write proves configuration change, not that a logon subsequently invoked it. Imaging, shell replacement, accessibility software, and enterprise configuration can make legitimate changes.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceRegistryEvents
| where Timestamp >= ago(Lookback)
| where ActionType =~ "RegistryValueSet"
| extend NormalizedKey = tolower(RegistryKey),
    NormalizedValueName = tolower(RegistryValueName)
| where NormalizedKey contains @"\software\microsoft\windows nt\currentversion\winlogon"
    or NormalizedKey contains @"\software\wow6432node\microsoft\windows nt\currentversion\winlogon"
| where NormalizedValueName in ("shell", "userinit")
    or NormalizedKey contains @"\winlogon\notify\"
| extend WinlogonMechanism = case(
        NormalizedValueName == "shell", "Shell",
        NormalizedValueName == "userinit", "Userinit",
        "Notify package")
| project Timestamp, DeviceId, DeviceName, ActionType, WinlogonMechanism,
    RegistryKey, RegistryValueName, RegistryValueData,
    PreviousRegistryValueData, InitiatingProcessAccountName,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessSHA1
| order by Timestamp desc
```

#### How it works:

- Selects actual value writes under the machine or user Winlogon hierarchy.
- Restricts evidence to `Shell`, `Userinit`, and legacy notification-package configuration.
- Preserves previous and new data plus the writer process for change reconstruction.

#### Operationalization:

- **Entity mappings:** Map device, writer account, and writer process; retain the registry key and configured command as evidence.
- **Triage:** Compare the value with a known-good baseline, resolve every executable or DLL, inspect signer and file creation, identify the change origin, and correlate later logons and Winlogon child or image-load activity.
- **Tuning and false positives:** Allowlist verified shell replacement and managed configuration by exact key, old/new value, signer, deployment process, and device group; do not suppress all changes from a management agent.
- **Validation:** Set and restore benign test values in an isolated lab and verify old/new data, hive visibility, and responsible-process fields.

#### Sources:

- [MITRE ATT&CK T1547.004 - Winlogon Helper DLL](https://attack.mitre.org/techniques/T1547/004/)
- [Microsoft Defender XDR DeviceRegistryEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceregistryevents-table)

### [[T1547.010]] - Port Monitors — Print port monitor Driver value changed

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0003-t1547-010-port-monitor-driver
> tactic_id:: TA0003
> tactic:: Persistence
> technique_id:: T1547.010
> technique_name:: Port Monitors
> query_name:: Print port monitor Driver value changed
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceRegistryEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, PreviousRegistryValueData, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessSHA1
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=InitiatingProcessAccountName; Process=InitiatingProcessFileName; File=DriverPath
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, persistence, privilege-escalation, T1547.010, defender-xdr, port-monitor, spooler, registry, hunting

- **Detection hypothesis:** Writing the `Driver` value of a print port monitor registers a DLL that the print spooler can load with SYSTEM privilege during service startup.
- **ATT&CK mapping rationale:** The registry artifact is the explicit port-monitor registration mechanism in T1547.010.
- **Telemetry requirements:** Defender for Endpoint registry value writes under the print monitor hierarchy.
- **Surface note:** The event proves registration data changed, not that `spoolsv.exe` loaded the DLL. Printer drivers and print-management software make legitimate changes, and the value may contain only a DLL filename.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceRegistryEvents
| where Timestamp >= ago(Lookback)
| where ActionType =~ "RegistryValueSet"
| extend NormalizedKey = tolower(RegistryKey),
    NormalizedValueName = tolower(RegistryValueName)
| where NormalizedKey contains @"\system\currentcontrolset\control\print\monitors\"
| where NormalizedValueName == "driver" and isnotempty(RegistryValueData)
| extend MonitorName = extract(@"(?i)\\print\\monitors\\([^\\]+)", 1, RegistryKey),
    DriverPath = RegistryValueData
| project Timestamp, DeviceId, DeviceName, ActionType, MonitorName,
    DriverPath, RegistryKey, RegistryValueName, PreviousRegistryValueData,
    InitiatingProcessAccountName, InitiatingProcessFileName,
    InitiatingProcessCommandLine, InitiatingProcessSHA1
| order by Timestamp desc
```

#### How it works:

- Requires an actual value set beneath `Control\Print\Monitors`.
- Restricts the result to the decisive `Driver` value and extracts the monitor name.
- Returns configured DLL data, prior value, actor, and writer process.

#### Operationalization:

- **Entity mappings:** Map device, writer account/process, and `DriverPath` as File when it resolves to a path.
- **Triage:** Resolve the DLL through the print environment, inspect signer/hash and creation time, compare the monitor with approved inventory, and correlate subsequent `spoolsv.exe` image loads and service restarts.
- **Tuning and false positives:** Baseline operating-system and approved vendor monitors by monitor name, DLL hash/signer, deployment process, device role, and change ticket.
- **Validation:** Install and remove a benign lab port monitor and verify registry path, value formatting, actor attribution, and downstream spooler load telemetry.

#### Sources:

- [MITRE ATT&CK T1547.010 - Port Monitors](https://attack.mitre.org/techniques/T1547/010/)
- [Microsoft Defender XDR DeviceRegistryEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceregistryevents-table)
- [Microsoft Windows port monitor overview](https://learn.microsoft.com/en-us/windows-hardware/drivers/print/port-monitors)

### [[T1547.012]] - Print Processors — Print processor Driver value changed

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0003-t1547-012-print-processor-driver
> tactic_id:: TA0003
> tactic:: Persistence
> technique_id:: T1547.012
> technique_name:: Print Processors
> query_name:: Print processor Driver value changed
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceRegistryEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, PreviousRegistryValueData, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessSHA1
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=InitiatingProcessAccountName; Process=InitiatingProcessFileName; File=DriverPath
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, persistence, privilege-escalation, T1547.012, defender-xdr, print-processor, spooler, registry, hunting

- **Detection hypothesis:** Writing a print processor's `Driver` value registers a DLL for loading by the print spooler and can provide boot-persistent SYSTEM execution.
- **ATT&CK mapping rationale:** The registry key and value directly represent print processor registration under T1547.012.
- **Telemetry requirements:** Defender for Endpoint registry value-set events beneath the print environment hierarchy.
- **Surface note:** This configuration event does not prove the DLL loaded. Print-server provisioning and vendor driver installation are expected sources, and the configured data may be a filename rather than a full path.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceRegistryEvents
| where Timestamp >= ago(Lookback)
| where ActionType =~ "RegistryValueSet"
| extend NormalizedKey = tolower(RegistryKey),
    NormalizedValueName = tolower(RegistryValueName)
| where (NormalizedKey contains @"\system\currentcontrolset\control\print\environments\"
        or NormalizedKey matches regex @"\\system\\controlset[0-9]+\\control\\print\\environments\\")
    and NormalizedKey contains @"\print processors\"
| where NormalizedValueName == "driver" and isnotempty(RegistryValueData)
| extend ProcessorName = extract(@"(?i)\\print processors\\([^\\]+)", 1, RegistryKey),
    DriverPath = RegistryValueData
| project Timestamp, DeviceId, DeviceName, ActionType, ProcessorName,
    DriverPath, RegistryKey, RegistryValueName, PreviousRegistryValueData,
    InitiatingProcessAccountName, InitiatingProcessFileName,
    InitiatingProcessCommandLine, InitiatingProcessSHA1
| order by Timestamp desc
```

#### How it works:

- Selects actual `Driver` value writes within a print environment's `Print Processors` branch.
- Extracts the registered processor name and DLL data.
- Preserves old/new value and responsible-process evidence for installation review.

#### Operationalization:

- **Entity mappings:** Map host, writer account/process, and resolved driver file.
- **Triage:** Validate architecture and processor registration, inspect the DLL signer/hash, compare with print inventory, and correlate spooler restart plus image-load events.
- **Tuning and false positives:** Baseline approved print-server builds and signed vendor packages by exact processor, DLL, architecture, deployment identity, and maintenance window.
- **Validation:** Register and remove a benign test print processor in an isolated print server and verify value, architecture path, and spooler telemetry.

#### Sources:

- [MITRE ATT&CK T1547.012 - Print Processors](https://attack.mitre.org/techniques/T1547/012/)
- [Microsoft Defender XDR DeviceRegistryEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceregistryevents-table)
- [Microsoft introduction to print processors](https://learn.microsoft.com/en-us/windows-hardware/drivers/print/introduction-to-print-processors)

### [[T1546.009]] - AppCert DLLs — AppCertDlls registration value set

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0003-t1546-009-appcertdlls-registration
> tactic_id:: TA0003
> tactic:: Persistence
> technique_id:: T1546.009
> technique_name:: AppCert DLLs
> query_name:: AppCertDlls registration value set
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceRegistryEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, PreviousRegistryValueData, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessSHA1
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=InitiatingProcessAccountName; Process=InitiatingProcessFileName; File=DllPath
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, persistence, privilege-escalation, T1546.009, defender-xdr, appcertdlls, registry, hunting

- **Detection hypothesis:** A nonempty value registered under `Session Manager\AppCertDlls` can cause the referenced DLL to load into processes that call common process-creation APIs.
- **ATT&CK mapping rationale:** The exact registry branch is the AppCert DLL event-triggered execution mechanism defined by T1546.009.
- **Telemetry requirements:** Defender for Endpoint registry value-set events with configured data and writer context.
- **Surface note:** The write establishes registration but not a subsequent DLL load. Application compatibility or specialized enterprise software can make legitimate entries, though changes should be rare.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceRegistryEvents
| where Timestamp >= ago(Lookback)
| where ActionType =~ "RegistryValueSet"
| extend NormalizedKey = tolower(RegistryKey)
| where NormalizedKey contains @"\system\currentcontrolset\control\session manager\appcertdlls"
| where isnotempty(RegistryValueData)
| extend DllPath = RegistryValueData
| project Timestamp, DeviceId, DeviceName, ActionType, DllPath,
    RegistryKey, RegistryValueName, PreviousRegistryValueData,
    InitiatingProcessAccountName, InitiatingProcessFileName,
    InitiatingProcessCommandLine, InitiatingProcessSHA1
| order by Timestamp desc
```

#### How it works:

- Requires a registry value write under the canonical AppCert DLL branch.
- Keeps only values with configured data and exposes it as the candidate DLL path.
- Returns prior data and responsible-process fields for provenance analysis.

#### Operationalization:

- **Entity mappings:** Map device, writer account/process, and `DllPath` when it is a resolvable file.
- **Triage:** Retrieve the DLL, inspect signer/hash and file origin, determine the intended application, review writer privilege and change authorization, and correlate later image loads.
- **Tuning and false positives:** Maintain an explicit inventory of approved AppCert DLL entries by exact value name, path, signer/hash, installer, and device group.
- **Validation:** Add and remove a benign lab AppCert value and confirm data normalization, old/new values, and subsequent image-load visibility.

#### Sources:

- [MITRE ATT&CK T1546.009 - AppCert DLLs](https://attack.mitre.org/techniques/T1546/009/)
- [Microsoft Defender XDR DeviceRegistryEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceregistryevents-table)

### [[T1546.010]] - AppInit DLLs — AppInit DLL configured or enabled

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0003-t1546-010-appinit-dll-configuration
> tactic_id:: TA0003
> tactic:: Persistence
> technique_id:: T1546.010
> technique_name:: AppInit DLLs
> query_name:: AppInit DLL configured or enabled
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceRegistryEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, PreviousRegistryValueData, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessSHA1
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=InitiatingProcessAccountName; Process=InitiatingProcessFileName
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, persistence, privilege-escalation, T1546.010, defender-xdr, appinit, registry, hunting

- **Detection hypothesis:** Populating `AppInit_DLLs`, enabling `LoadAppInit_DLLs`, or disabling its signed-DLL requirement can configure widespread DLL loading into processes that load `user32.dll`.
- **ATT&CK mapping rationale:** These exact values control the AppInit DLL mechanism described by T1546.010.
- **Telemetry requirements:** Defender for Endpoint registry value writes in native and WOW6432Node Windows configuration branches.
- **Surface note:** Individual events do not show the complete effective state across all three values or prove a DLL loaded. Legacy applications and compatibility products can use AppInit legitimately.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceRegistryEvents
| where Timestamp >= ago(Lookback)
| where ActionType =~ "RegistryValueSet"
| extend NormalizedKey = tolower(RegistryKey),
    NormalizedValueName = tolower(RegistryValueName),
    NormalizedData = tolower(RegistryValueData)
| where NormalizedKey contains @"\software\microsoft\windows nt\currentversion\windows"
    or NormalizedKey contains @"\software\wow6432node\microsoft\windows nt\currentversion\windows"
| where (NormalizedValueName == "appinit_dlls" and isnotempty(RegistryValueData))
    or (NormalizedValueName == "loadappinit_dlls" and NormalizedData in ("1", "0x1", "0x00000001"))
    or (NormalizedValueName == "requiresignedappinit_dlls" and NormalizedData in ("0", "0x0", "0x00000000"))
| extend ConfigurationAction = case(
        NormalizedValueName == "appinit_dlls", "DLL list configured",
        NormalizedValueName == "loadappinit_dlls", "AppInit loading enabled",
        "Signed-DLL requirement disabled")
| project Timestamp, DeviceId, DeviceName, ActionType, ConfigurationAction,
    RegistryKey, RegistryValueName, RegistryValueData,
    PreviousRegistryValueData, InitiatingProcessAccountName,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessSHA1
| order by Timestamp desc
```

#### How it works:

- Constrains writes to native and 32-bit AppInit configuration branches.
- Selects a nonempty DLL list, explicit enablement, or explicit disabling of signature enforcement.
- Classifies the decisive configuration action and returns old/new value plus writer evidence.

#### Operationalization:

- **Entity mappings:** Map device, writer account, and writer process; treat configured DLL text as evidence requiring path resolution.
- **Triage:** Reconstruct the effective values in both registry views, split and resolve every DLL, inspect signer/hash, identify the writer, and correlate later image loads into GUI processes.
- **Tuning and false positives:** Baseline approved legacy applications by exact registry view, value tuple, DLL signer/hash, installer, and device role; flag any unexpected change to the signature requirement.
- **Validation:** Configure and restore benign AppInit values in an isolated Windows lab and verify DWORD formatting, registry-view coverage, and image-load correlation.

#### Sources:

- [MITRE ATT&CK T1546.010 - AppInit DLLs](https://attack.mitre.org/techniques/T1546/010/)
- [Microsoft Defender XDR DeviceRegistryEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceregistryevents-table)
- [Microsoft AppInit DLLs and Secure Boot](https://learn.microsoft.com/en-us/windows/win32/dlls/secure-boot-and-appinit-dlls)

### [[T1547.014]] - Active Setup — Active Setup StubPath value set

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0003-t1547-014-active-setup-stubpath
> tactic_id:: TA0003
> tactic:: Persistence
> technique_id:: T1547.014
> technique_name:: Active Setup
> query_name:: Active Setup StubPath value set
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceRegistryEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, PreviousRegistryValueData, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessSHA1
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=InitiatingProcessAccountName; Process=InitiatingProcessFileName
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, persistence, T1547.014, defender-xdr, active-setup, stubpath, registry, hunting

- **Detection hypothesis:** A `StubPath` value written beneath an Active Setup component can execute its command once for each user who subsequently logs on.
- **ATT&CK mapping rationale:** The exact `Installed Components\{component}\StubPath` artifact is the logon autostart mechanism in T1547.014.
- **Telemetry requirements:** Defender for Endpoint registry value-set events with configured command and writer context.
- **Surface note:** This event proves an Active Setup command was configured, not that a user logged on or the command completed. Software installers commonly use Active Setup.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceRegistryEvents
| where Timestamp >= ago(Lookback)
| where ActionType =~ "RegistryValueSet"
| extend NormalizedKey = tolower(RegistryKey),
    NormalizedValueName = tolower(RegistryValueName)
| where NormalizedKey contains @"\software\microsoft\active setup\installed components\"
    or NormalizedKey contains @"\software\wow6432node\microsoft\active setup\installed components\"
| where NormalizedValueName == "stubpath" and isnotempty(RegistryValueData)
| extend ComponentId = extract(@"(?i)\\installed components\\([^\\]+)", 1, RegistryKey),
    StubCommand = RegistryValueData
| project Timestamp, DeviceId, DeviceName, ActionType, ComponentId,
    StubCommand, RegistryKey, RegistryValueName, PreviousRegistryValueData,
    InitiatingProcessAccountName, InitiatingProcessFileName,
    InitiatingProcessCommandLine, InitiatingProcessSHA1
| order by Timestamp desc
```

#### How it works:

- Selects value writes in native and WOW6432Node Active Setup component branches.
- Requires the decisive nonempty `StubPath` command and extracts the component identifier.
- Preserves previous command and responsible-process evidence for installation review.

#### Operationalization:

- **Entity mappings:** Map device, writer account, and writer process; retain `ComponentId` and `StubCommand` as registry evidence.
- **Triage:** Resolve binaries and scripts in the command, inspect signer/hash and creation provenance, validate the installer, enumerate users lacking the component marker, and correlate later logons and process starts.
- **Tuning and false positives:** Inventory approved software components by exact component ID, command, signer/hash, installer identity, package version, and change window.
- **Validation:** Create and remove a benign Active Setup component in a lab, log on with a test user, and verify both the registry event and resulting process execution.

#### Sources:

- [MITRE ATT&CK T1547.014 - Active Setup](https://attack.mitre.org/techniques/T1547/014/)
- [Microsoft Defender XDR DeviceRegistryEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceregistryevents-table)
