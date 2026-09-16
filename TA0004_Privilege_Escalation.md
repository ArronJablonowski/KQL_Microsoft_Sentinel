# TA0004 - Privilege Escalation

[[00_Master_KQL_Index|← Master KQL index]]

These behavior-based hunting starters cover selected ATT&CK v19.2 Privilege Escalation techniques in Windows, Microsoft Entra, and cloud administration telemetry. Every example is a **Hunting starter** with **Syntax reviewed; tenant validation required** status; none is production-ready without local privilege models, administrative baselines, connector verification, and safe adversary emulation.

### [[T1098.007]] - Additional Local or Domain Groups — Account added to a privileged Windows group

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0004-t1098-007-privileged-group-member
> tactic_id:: TA0004
> tactic:: Privilege Escalation
> technique_id:: T1098.007
> technique_name:: Additional Local or Domain Groups
> query_name:: Account added to a privileged Windows group
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: SecurityEvent
> asim_schemas:: UserManagement concept; raw table used
> data_connectors:: Windows Security Events via Azure Monitor Agent
> required_columns:: TimeGenerated, EventID, Computer, SubjectAccount, TargetAccount, MemberName, MemberSid
> platforms:: Windows, Active Directory
> entity_mapping:: Host=Computer; Account=SubjectAccount/MemberName; SecurityGroup=TargetAccount
> lookback:: 7d
> schedule:: 1h
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, privilege-escalation, persistence, T1098.007, securityevent, group-membership, hunting

- **Detection hypothesis:** Adding an identity to a privileged local, global, or universal group can immediately expand access and provide durable privilege.
- **ATT&CK mapping rationale:** The group-membership change is the account-manipulation behavior defined by T1098.007.
- **Telemetry requirements:** Security events 4728, 4732, and 4756 from relevant domain controllers and endpoints.
- **Surface note:** Group display names can be localized or renamed; supplement names with known group SIDs during tenant engineering.

#### KQL hunting starter:

```kql
let Lookback = 7d;
SecurityEvent
| where TimeGenerated >= ago(Lookback)
| where EventID in (4728, 4732, 4756)
| where TargetAccount in~
    ("Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators", "Account Operators", "Backup Operators")
| project TimeGenerated, Computer, EventID, SubjectAccount,
    TargetAccount, MemberName, MemberSid
| order by TimeGenerated desc
```

#### How it works:

- Selects audited member-add events across common Windows group scopes.
- Focuses on well-known privileged group names.
- Returns the actor, added member, target group, and member SID for identity pivots.

#### Operationalization:

- **Entity mappings:** Map actor and member as Account entities, host, and target security group.
- **Triage:** Validate change approval, actor logon source, member age, prior privilege, subsequent logons, and whether membership was removed.
- **Tuning and false positives:** Maintain a tenant-specific privileged group SID watchlist and approved identity-management workflows; do not rely on English names alone.
- **Validation:** Add and remove a controlled account in local, domain-global, and universal test groups and verify each event ID.

#### Sources:

- [MITRE ATT&CK T1098.007 - Additional Local or Domain Groups](https://attack.mitre.org/techniques/T1098/007/)
- [Azure Monitor SecurityEvent table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent)

### [[T1098.003]] - Additional Cloud Roles — Microsoft Entra directory role membership added

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0004-t1098-003-entra-role-membership
> tactic_id:: TA0004
> tactic:: Privilege Escalation
> technique_id:: T1098.003
> technique_name:: Additional Cloud Roles
> query_name:: Microsoft Entra directory role membership added
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: AuditLogs
> asim_schemas:: AuditEvent concept; raw table used
> data_connectors:: Microsoft Entra ID
> required_columns:: TimeGenerated, ActivityDisplayName, Result, InitiatedBy, TargetResources, CorrelationId
> platforms:: Identity Provider, SaaS
> entity_mapping:: Account=Initiator/Target; SecurityGroup=TargetRole
> lookback:: 7d
> schedule:: 1h
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, privilege-escalation, persistence, T1098.003, entra-id, role, hunting

- **Detection hypothesis:** A successful directory-role assignment can grant cloud control-plane privileges to a user or service principal.
- **ATT&CK mapping rationale:** Adding an identity to a cloud role is the privilege and persistence mechanism in T1098.003.
- **Telemetry requirements:** Entra audit logs retaining initiator and target-resource details.
- **Surface note:** The broad operation-name match is intentional for hunting; validate exact tenant values before making it a detection.

#### KQL hunting starter:

```kql
let Lookback = 7d;
AuditLogs
| where TimeGenerated >= ago(Lookback)
| where Result =~ "success"
| where ActivityDisplayName contains "member to role"
    or ActivityDisplayName contains "role assignment"
| extend InitiatorUser = tostring(InitiatedBy.user.userPrincipalName),
    InitiatorApp = tostring(InitiatedBy.app.displayName),
    InitiatorIp = tostring(InitiatedBy.user.ipAddress)
| mv-expand TargetResource = TargetResources
| extend TargetDisplayName = tostring(TargetResource.displayName),
    TargetId = tostring(TargetResource.id),
    TargetType = tostring(TargetResource.type)
| project TimeGenerated, ActivityDisplayName, InitiatorUser, InitiatorApp,
    InitiatorIp, TargetDisplayName, TargetId, TargetType, CorrelationId
| order by TimeGenerated desc
```

#### How it works:

- Selects successful role membership or assignment operations.
- Extracts human/application initiators and source IP.
- Expands the dynamic targets to reveal affected identities and role objects.

#### Operationalization:

- **Entity mappings:** Map initiator and affected identity as Account; retain the role target as a security-group/role entity.
- **Triage:** Determine assigned role, scope, assignment type, approval, initiator privilege, target sign-ins, and whether the grant remains active.
- **Tuning and false positives:** Baseline approved PIM, entitlement-management, and identity-governance workflows by initiator application and role.
- **Validation:** Perform controlled direct and governed role assignments and confirm the corresponding operation and target records.

#### Sources:

- [MITRE ATT&CK T1098.003 - Additional Cloud Roles](https://attack.mitre.org/techniques/T1098/003/)
- [Azure Monitor AuditLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs)

### [[T1548.005]] - Temporary Elevated Cloud Access — Privileged Identity Management role activation

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0004-t1548-005-pim-role-activation
> tactic_id:: TA0004
> tactic:: Privilege Escalation
> technique_id:: T1548.005
> technique_name:: Temporary Elevated Cloud Access
> query_name:: Privileged Identity Management role activation
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: AuditLogs
> asim_schemas:: AuditEvent concept; raw table used
> data_connectors:: Microsoft Entra ID
> required_columns:: TimeGenerated, ActivityDisplayName, Result, ResultReason, InitiatedBy, TargetResources, CorrelationId
> platforms:: Identity Provider, SaaS
> entity_mapping:: Account=Initiator/Target; IP=InitiatorIp
> lookback:: 7d
> schedule:: 1h
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, privilege-escalation, T1548.005, entra-id, pim, hunting

- **Detection hypothesis:** An unusual PIM activation can provide a compromised or malicious identity temporary privileged access while blending into legitimate just-in-time administration.
- **ATT&CK mapping rationale:** Activating eligible cloud privilege is the elevation-control abuse described by T1548.005.
- **Telemetry requirements:** Entra audit records for PIM activation workflows.
- **Surface note:** Activation is expected in mature tenants; this starter supplies evidence for behavioral baselining, not a standalone alert condition.

#### KQL hunting starter:

```kql
let Lookback = 7d;
AuditLogs
| where TimeGenerated >= ago(Lookback)
| where Result =~ "success"
| where ActivityDisplayName contains "PIM activation"
    or ActivityDisplayName contains "Activate eligible assignment"
| extend InitiatorUser = tostring(InitiatedBy.user.userPrincipalName),
    InitiatorIp = tostring(InitiatedBy.user.ipAddress),
    InitiatorApp = tostring(InitiatedBy.app.displayName)
| mv-expand TargetResource = TargetResources
| extend TargetDisplayName = tostring(TargetResource.displayName),
    TargetId = tostring(TargetResource.id)
| project TimeGenerated, ActivityDisplayName, InitiatorUser, InitiatorIp,
    InitiatorApp, TargetDisplayName, TargetId, ResultReason, CorrelationId
| order by TimeGenerated desc
```

#### How it works:

- Filters successful PIM or eligible-assignment activation operations.
- Extracts the requesting identity, application, IP, and affected target.
- Preserves result reason and correlation ID for workflow reconstruction.

#### Operationalization:

- **Entity mappings:** Map initiator/target accounts and source IP.
- **Triage:** Review role, duration, approval, justification, authentication strength, source location/device, preceding sign-ins, and actions performed during elevation.
- **Tuning and false positives:** Build per-user and per-role activation baselines; prioritize first-time, off-hours, weak-authentication, or unusual-source activations.
- **Validation:** Activate a controlled eligible role and verify operation names and initiator IP availability in the tenant.

#### Sources:

- [MITRE ATT&CK T1548.005 - Temporary Elevated Cloud Access](https://attack.mitre.org/techniques/T1548/005/)
- [Azure Monitor AuditLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs)

### [[T1548.002]] - Bypass User Account Control — Auto-elevating binary with unusual parent

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0004-t1548-002-autoelevating-binary
> tactic_id:: TA0004
> tactic:: Privilege Escalation
> technique_id:: T1548.002
> technique_name:: Bypass User Account Control
> query_name:: Auto-elevating binary with unusual parent
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceProcessEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, FileName, FolderPath, ProcessCommandLine, ProcessIntegrityLevel, ProcessTokenElevation, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessIntegrityLevel
> platforms:: Windows
> entity_mapping:: Device=DeviceId/DeviceName; Account=AccountDomain/AccountName; Process=FileName
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, privilege-escalation, T1548.002, defender-xdr, uac, hunting

- **Detection hypothesis:** A known auto-elevating Windows binary started by an uncommon process may indicate UAC bypass activity.
- **ATT&CK mapping rationale:** Abuse of auto-elevation to gain a higher-integrity token maps to T1548.002.
- **Telemetry requirements:** Defender process telemetry including parent and integrity/token fields.
- **Surface note:** Process launch alone does not prove bypass; registry and child-process evidence should be correlated during triage.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName in~ ("fodhelper.exe", "computerdefaults.exe", "eventvwr.exe", "sdclt.exe", "slui.exe")
| where InitiatingProcessFileName !in~ ("explorer.exe", "svchost.exe", "control.exe")
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    FileName, FolderPath, ProcessCommandLine, ProcessIntegrityLevel, ProcessTokenElevation,
    InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessIntegrityLevel
| order by Timestamp desc
```

#### How it works:

- Selects Windows binaries associated with auto-elevation paths.
- Removes a small set of common system/shell parents while preserving unusual ancestry.
- Returns both child and parent integrity information for elevation assessment.

#### Operationalization:

- **Entity mappings:** Use device, account, and process fields.
- **Triage:** Review preceding registry changes, parent ancestry, token/integrity transition, elevated child processes, and file/network activity.
- **Tuning and false positives:** Baseline accessibility, support, and control-panel workflows; tune exact parent-child-command combinations.
- **Validation:** Execute sanctioned UAC-bypass simulations and ordinary control-panel actions on monitored test endpoints to measure separation.

#### Sources:

- [MITRE ATT&CK T1548.002 - Bypass User Account Control](https://attack.mitre.org/techniques/T1548/002/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### [[T1548.003]] - Sudo and Sudo Caching — High-impact command launched through sudo

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0004-t1548-003-sudo-high-impact-command
> tactic_id:: TA0004
> tactic:: Privilege Escalation
> technique_id:: T1548.003
> technique_name:: Sudo and Sudo Caching
> query_name:: High-impact command launched through sudo
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: ASIM `_Im_ProcessCreate`
> asim_schemas:: ProcessEvent
> data_connectors:: Any enabled connector with an ASIM ProcessEvent parser
> required_columns:: TimeGenerated, Dvc, ActorUsername, TargetUsername, ActingProcessName, TargetProcessName, TargetProcessCommandLine, TargetProcessId
> platforms:: Linux, macOS
> entity_mapping:: Host=Dvc; Account=ActorUsername/TargetUsername; Process=TargetProcessName
> lookback:: 1d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Low
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, privilege-escalation, T1548.003, asim, sudo, hunting

- **Detection hypothesis:** `sudo` used to launch shells, modify permissions, alter accounts, or write protected configuration is worth reviewing outside established administration patterns.
- **ATT&CK mapping rationale:** The command relies on `sudo` elevation and possibly cached authorization, matching T1548.003.
- **Telemetry requirements:** ASIM-normalized process creation on Unix-like systems with complete commands and user context.
- **Surface note:** This is deliberately broad and low-confidence until privileged automation and administrator patterns are baselined.

#### KQL hunting starter:

```kql
let Lookback = 1d;
_Im_ProcessCreate(starttime=ago(Lookback))
| where TargetProcessName endswith "/sudo" or TargetProcessName =~ "sudo"
| where TargetProcessCommandLine has_any
    ("/bin/sh", "/bin/bash", "chmod", "chown", "useradd", "usermod", "visudo", "/etc/sudoers", "systemctl")
| project TimeGenerated, Dvc, ActorUsername, TargetUsername,
    ActingProcessName, TargetProcessName, TargetProcessCommandLine, TargetProcessId
| order by TimeGenerated desc
```

#### How it works:

- Restricts input to `sudo` process execution.
- Selects commands capable of launching a root shell or changing accounts, permissions, sudo policy, or services.
- Keeps actor and target-user identities for privilege-transition review.

#### Operationalization:

- **Entity mappings:** Map device, actor/target accounts, and process.
- **Triage:** Confirm interactive session, source login, exact command, target files, subsequent root processes, and approved change context.
- **Tuning and false positives:** Baseline orchestration agents, package management, maintenance accounts, and administrator command families per host role.
- **Validation:** Run approved sudo commands through each telemetry source and verify both actor and target identity fields.

#### Sources:

- [MITRE ATT&CK T1548.003 - Sudo and Sudo Caching](https://attack.mitre.org/techniques/T1548/003/)
- [Microsoft Sentinel ASIM Process Event schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-process-event)

### [[T1053.005]] - Scheduled Task — Task configured for SYSTEM or highest privileges

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0004-t1053-005-elevated-scheduled-task
> tactic_id:: TA0004
> tactic:: Privilege Escalation
> technique_id:: T1053.005
> technique_name:: Scheduled Task
> query_name:: Task configured for SYSTEM or highest privileges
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
> tags:: mitre-attack, privilege-escalation, execution, persistence, T1053.005, scheduled-task, hunting

- **Detection hypothesis:** A task registered to run as SYSTEM or with the highest available privilege can convert task-creation rights into elevated execution.
- **ATT&CK mapping rationale:** T1053.005 includes scheduled-task execution for Privilege Escalation as well as Execution and Persistence.
- **Telemetry requirements:** Security event 4698 with the raw `EventData` XML string retaining the `TaskName` and `TaskContent` values.
- **Surface note:** An elevated principal is not inherently malicious; actor, action, and task path determine risk.

#### KQL hunting starter:

```kql
let Lookback = 1d;
SecurityEvent
| where TimeGenerated >= ago(Lookback)
| where EventID == 4698
| extend TaskName = extract(@"<Data Name=""TaskName"">([^<]*)</Data>", 1, EventData),
    TaskContent = extract(@"<Data Name=""TaskContent"">([\s\S]*?)</Data>", 1, EventData)
| where (TaskContent has "UserId" and TaskContent has "SYSTEM")
    or (TaskContent has "RunLevel" and TaskContent has "HighestAvailable")
| project TimeGenerated, Computer, SubjectAccount, TaskName, TaskContent
| order by TimeGenerated desc
```

#### How it works:

- Extracts task XML from new-task audit records.
- Selects SYSTEM principals and highest-available run levels.
- Retains full task content for action, argument, trigger, and principal analysis.

#### Operationalization:

- **Entity mappings:** Map host and creator account; derive process/file entities from task XML.
- **Triage:** Verify creator privilege, action path, binary signer, run level, trigger, remote logon evidence, and actual task execution.
- **Tuning and false positives:** Baseline operating-system, software deployment, and management tasks by exact task path and signed action.
- **Validation:** Create approved SYSTEM and highest-run-level tasks and confirm XML markers on supported Windows versions.

#### Sources:

- [MITRE ATT&CK T1053.005 - Scheduled Task](https://attack.mitre.org/techniques/T1053/005/)
- [Azure Monitor SecurityEvent table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent)
- [Microsoft Learn Windows security event 4698 - A scheduled task was created](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698)

### [[T1543.003]] - Windows Service — LocalSystem service from a user-writable path

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0004-t1543-003-localsystem-writable-path
> tactic_id:: TA0004
> tactic:: Privilege Escalation
> technique_id:: T1543.003
> technique_name:: Windows Service
> query_name:: LocalSystem service from a user-writable path
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: SecurityEvent
> asim_schemas:: None
> data_connectors:: Windows Security Events via Azure Monitor Agent
> required_columns:: TimeGenerated, EventID, Computer, SubjectAccount, ServiceName, ServiceFileName, ServiceAccount, ServiceStartType
> platforms:: Windows
> entity_mapping:: Host=Computer; Account=SubjectAccount/ServiceAccount; Process=ServiceFileName
> lookback:: 1d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, privilege-escalation, persistence, T1543.003, service, hunting

- **Detection hypothesis:** A service configured as LocalSystem but loading an image from a user-writable path creates an elevated execution opportunity.
- **ATT&CK mapping rationale:** The Windows service supplies privileged execution under T1543.003.
- **Telemetry requirements:** Security event 4697 with service account and image path.
- **Surface note:** Investigate directory ACLs before concluding that the configured image is user-writable.

#### KQL hunting starter:

```kql
let Lookback = 1d;
SecurityEvent
| where TimeGenerated >= ago(Lookback)
| where EventID == 4697
| where ServiceAccount in~ ("LocalSystem", "NT AUTHORITY\\SYSTEM", "SYSTEM")
| where ServiceFileName contains @"\Users\"
    or ServiceFileName contains @"\ProgramData\"
    or ServiceFileName contains @"\Temp\"
    or ServiceFileName startswith @"\\"
| project TimeGenerated, Computer, SubjectAccount, ServiceName,
    ServiceFileName, ServiceAccount, ServiceStartType
| order by TimeGenerated desc
```

#### How it works:

- Filters to new services running in a SYSTEM-equivalent context.
- Selects image paths frequently writable or replaceable outside protected system directories.
- Returns creator and service configuration for access-control validation.

#### Operationalization:

- **Entity mappings:** Map host, creating/service accounts, and image path.
- **Triage:** Check path ACLs, binary signer/hash, creator logon source, service start, child processes, and whether the image was later replaced.
- **Tuning and false positives:** Verify vendor installers and ProgramData-based agents by publisher and ACL; do not suppress all ProgramData services.
- **Validation:** Install a controlled LocalSystem service from a test directory and verify field values and path escaping.

#### Sources:

- [MITRE ATT&CK T1543.003 - Windows Service](https://attack.mitre.org/techniques/T1543/003/)
- [Azure Monitor SecurityEvent table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent)

### [[T1484.002]] - Trust Modification — Federated-domain or trust configuration changed

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0004-t1484-002-trust-configuration-change
> tactic_id:: TA0004
> tactic:: Privilege Escalation
> technique_id:: T1484.002
> technique_name:: Trust Modification
> query_name:: Federated-domain or trust configuration changed
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: AuditLogs
> asim_schemas:: AuditEvent concept; raw table used
> data_connectors:: Microsoft Entra ID
> required_columns:: TimeGenerated, Category, ActivityDisplayName, Result, InitiatedBy, TargetResources, CorrelationId
> platforms:: Identity Provider
> entity_mapping:: Account=Initiator; CloudApplication=InitiatorApp; Domain=TargetDisplayName
> lookback:: 1d
> schedule:: 1h
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, privilege-escalation, defense-impairment, T1484.002, entra-id, trust, hunting

- **Detection hypothesis:** An unexpected change to federation or domain authentication trust can redirect or weaken authentication and expand effective privilege.
- **ATT&CK mapping rationale:** T1484.002 covers trust modification; ATT&CK v19.2 maps it to Privilege Escalation and the new Defense Impairment tactic rather than the former Defense Evasion label.
- **Telemetry requirements:** Entra directory-management audit events with initiator and target details.
- **Surface note:** Operation names differ by federation workflow and API; start broad, then tune to locally observed values.

#### KQL hunting starter:

```kql
let Lookback = 1d;
AuditLogs
| where TimeGenerated >= ago(Lookback)
| where Category =~ "DirectoryManagement"
| where Result =~ "success"
| where ActivityDisplayName has_any ("federation", "federated", "trust")
    or ActivityDisplayName contains "domain authentication"
| extend InitiatorUser = tostring(InitiatedBy.user.userPrincipalName),
    InitiatorApp = tostring(InitiatedBy.app.displayName),
    InitiatorIp = tostring(InitiatedBy.user.ipAddress)
| mv-expand TargetResource = TargetResources
| extend TargetDisplayName = tostring(TargetResource.displayName),
    TargetId = tostring(TargetResource.id),
    ModifiedProperties = TargetResource.modifiedProperties
| project TimeGenerated, ActivityDisplayName, InitiatorUser, InitiatorApp,
    InitiatorIp, TargetDisplayName, TargetId, ModifiedProperties, CorrelationId
| order by TimeGenerated desc
```

#### How it works:

- Restricts the hunt to successful directory-management changes.
- Selects federation, trust, and domain-authentication activity.
- Exposes initiator, affected domain/object, and modified properties.

#### Operationalization:

- **Entity mappings:** Map initiator account/application and affected domain object.
- **Triage:** Compare old/new issuer, endpoints, signing certificates, authentication type, change authorization, initiator sign-ins, and subsequent token activity.
- **Tuning and false positives:** Maintain an explicit list of approved federation administrators, change windows, and expected issuer/certificate values.
- **Validation:** Perform a documented nonproduction federation change and verify operation names and modified-property structure before rule conversion.

#### Sources:

- [MITRE ATT&CK T1484.002 - Trust Modification](https://attack.mitre.org/techniques/T1484/002/)
- [Azure Monitor AuditLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs)

### [[T1611]] - Escape to Host — Escape-capable Kubernetes workload admitted

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0004-t1611-escape-capable-kubernetes-workload
> tactic_id:: TA0004
> tactic:: Privilege Escalation
> technique_id:: T1611
> technique_name:: Escape to Host
> query_name:: Escape-capable Kubernetes workload admitted
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: AKSAudit
> asim_schemas:: None
> data_connectors:: Azure Kubernetes Service diagnostic settings with the resource-specific AKSAudit table
> required_columns:: TimeGenerated, Stage, Verb, RequestObject, ObjectRef, ResponseStatus, User, SourceIps, UserAgent, RequestUri, AuditId, _ResourceId
> platforms:: Containers
> entity_mapping:: CloudResource=_ResourceId; Account=Actor; IP=SourceIP
> lookback:: 1d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, privilege-escalation, T1611, aks, kubernetes, container-escape, hunting

- **Detection hypothesis:** A newly admitted workload that requests host namespaces, a privileged container, or a sensitive host mount has the primitives commonly used to escape a container and act with host-level privilege.
- **ATT&CK mapping rationale:** T1611 covers adversary escape from an isolated container to the underlying host; this hunt identifies API objects that explicitly request escape-enabling host access.
- **Telemetry requirements:** AKS API-server audit records must retain full object-shaped `RequestObject` values at Request or RequestResponse audit level and include successful create or update operations.
- **Surface note:** This hunt detects an escape-capable workload specification, not proof that an escape succeeded. `RequestObject` can be omitted or replaced by `skipped-too-big-size-object`, and managed Kubernetes platforms other than AKS need equivalent audit telemetry.

#### KQL hunting starter:

```kql
let Lookback = 1d;
let WorkloadAudit = materialize(
    AKSAudit
    | where TimeGenerated >= ago(Lookback)
    | where Stage =~ "ResponseComplete"
    | where Verb in~ ("create", "update")
    | where toint(ResponseStatus.code) between (200 .. 299)
    | where isnotempty(tostring(RequestObject.spec))
    | extend PodSpec = iif(
        isnotempty(tostring(RequestObject.spec.template.spec)),
        RequestObject.spec.template.spec,
        RequestObject.spec)
    | extend Actor = tostring(User.username), SourceIP = tostring(SourceIps[0]),
        ResourceKind = tostring(ObjectRef.resource), Namespace = tostring(ObjectRef.namespace),
        ResourceName = tostring(ObjectRef.name)
);
let HostNamespace = WorkloadAudit
| where tobool(PodSpec.hostPID) or tobool(PodSpec.hostIPC) or tobool(PodSpec.hostNetwork)
| extend EscapeSignal = strcat(
    "host namespace: pid=", tostring(PodSpec.hostPID),
    ", ipc=", tostring(PodSpec.hostIPC),
    ", network=", tostring(PodSpec.hostNetwork));
let PrivilegedContainer = WorkloadAudit
| mv-expand Container = PodSpec.containers
| where tobool(Container.securityContext.privileged)
| extend EscapeSignal = strcat("privileged container: ", tostring(Container.name));
let SensitiveHostMount = WorkloadAudit
| mv-expand Volume = PodSpec.volumes
| extend HostPath = tostring(Volume.hostPath.path)
| where HostPath in ("/", "/proc", "/sys", "/dev", "/var/run/docker.sock", "/run/containerd/containerd.sock")
| extend EscapeSignal = strcat("hostPath mount: ", HostPath);
union HostNamespace, PrivilegedContainer, SensitiveHostMount
| summarize EscapeSignals = make_set(EscapeSignal, 20)
    by TimeGenerated, _ResourceId, Actor, SourceIP, UserAgent, Verb,
       ResourceKind, Namespace, ResourceName, RequestUri, AuditId
| order by TimeGenerated desc
```

#### How it works:

- Materializes successful create or update operations and resolves either a direct pod spec or a controller pod template. JSON Patch arrays are outside this starter's scope.
- Tests structured Kubernetes fields for host namespaces, privileged containers, and host paths that expose the host root, kernel interfaces, devices, or container runtime sockets.
- Consolidates multiple escape primitives from the same audited request without relying on free-text command keywords.

#### Operationalization:

- **Entity mappings:** Map the AKS resource, authenticated Kubernetes actor, and source IP.
- **Triage:** Retrieve the complete manifest, admission-controller decision, pod identity, image digest, node placement, runtime events, and subsequent host activity. Confirm whether the workload actually started.
- **Tuning and false positives:** Allowlist tightly scoped infrastructure workloads by immutable image digest, namespace, service account, and approved host-access fields; avoid suppressing an entire system namespace.
- **Validation:** Submit controlled manifests for each signal in a nonproduction cluster and confirm audit level, dynamic-field paths, response-code type, and admission behavior before rule conversion.

#### Sources:

- [MITRE ATT&CK T1611 - Escape to Host](https://attack.mitre.org/techniques/T1611/)
- [Azure Monitor AKSAudit table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aksaudit)

### [[T1548.001]] - Setuid and Setgid — Set-user-ID or set-group-ID permission assigned

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0004-t1548-001-setid-permission-assigned
> tactic_id:: TA0004
> tactic:: Privilege Escalation
> technique_id:: T1548.001
> technique_name:: Setuid and Setgid
> query_name:: Set-user-ID or set-group-ID permission assigned
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceProcessEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Linux, macOS
> entity_mapping:: Device=DeviceId/DeviceName; Account=AccountName/AccountSid; Process=FileName
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, privilege-escalation, T1548.001, defender-xdr, setuid, setgid, hunting

- **Detection hypothesis:** A user or process assigning a set-user-ID or set-group-ID mode to a file can create a durable path for execution with the file owner's or group's privilege.
- **ATT&CK mapping rationale:** Applying symbolic `u+s` or `g+s`, or a numeric mode with set-ID bits, is the permission change described by T1548.001.
- **Telemetry requirements:** Defender for Endpoint process creation on Linux or macOS with untruncated command lines and initiating-process identity.
- **Surface note:** Process telemetry shows the attempted `chmod` invocation, not whether the target accepted the mode or is executable. Package installation and legitimate administration produce expected matches.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName =~ "chmod"
| extend NormalizedCommand = tolower(ProcessCommandLine)
| where NormalizedCommand matches regex @"(^|\s)([uga]*\+s|[2467][0-7]{3})(\s|$)"
| extend SetIdMode = extract(@"(^|\s)([uga]*\+s|[2467][0-7]{3})(\s|$)", 2, NormalizedCommand),
    TargetPath = extract(@"([uga]*\+s|[2467][0-7]{3})\s+(--\s+)?([^\s]+)", 3, ProcessCommandLine)
| project Timestamp, DeviceId, DeviceName, AccountName, AccountSid,
    FileName, FolderPath, ProcessCommandLine, SetIdMode, TargetPath, SHA1,
    InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Restricts the hunt to `chmod` and recognizes explicit symbolic or four-digit numeric set-ID modes.
- Extracts the mode and first target argument to speed permission and ownership validation.
- Preserves actor and parent-process context so interactive changes can be separated from software-management workflows.

#### Operationalization:

- **Entity mappings:** Map device, acting account, and `chmod` process; treat `TargetPath` as an investigative file artifact.
- **Triage:** Verify the resulting mode and owner with endpoint evidence, inspect the target hash and signer, reconstruct the parent/session, and look for later execution by a lower-privileged account.
- **Tuning and false positives:** Baseline package managers, installers, build systems, and known set-ID binaries by device role. Prioritize user-writable or temporary target paths and first-seen hashes.
- **Validation:** Apply and remove setuid/setgid modes on a harmless test binary and confirm command-line, account, and parent fields on each supported operating system.

#### Sources:

- [MITRE ATT&CK T1548.001 - Setuid and Setgid](https://attack.mitre.org/techniques/T1548/001/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### [[T1548.004]] - Elevated Execution with Prompt — Explicit administrator-prompt execution

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0004-t1548-004-explicit-administrator-prompt
> tactic_id:: TA0004
> tactic:: Privilege Escalation
> technique_id:: T1548.004
> technique_name:: Elevated Execution with Prompt
> query_name:: Explicit administrator-prompt execution
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceProcessEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, ProcessIntegrityLevel, ProcessTokenElevation, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Windows, macOS
> entity_mapping:: Device=DeviceId/DeviceName; Account=AccountName/AccountSid; Process=FileName
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, privilege-escalation, T1548.004, defender-xdr, runas, applescript, hunting

- **Detection hypothesis:** An explicit PowerShell `RunAs` request or AppleScript administrator-privilege clause can induce a user-facing elevation prompt and launch attacker-selected content with greater privilege.
- **ATT&CK mapping rationale:** These are native prompt-mediated elevation mechanisms covered by T1548.004, selected through exact executable and argument combinations.
- **Telemetry requirements:** Defender for Endpoint process creation with full PowerShell or AppleScript command lines; Windows token fields are supplemental and may be empty on macOS.
- **Surface note:** The event proves that prompt-capable syntax was launched, not that the user approved the prompt or that elevated execution completed. Script contents hidden in files are outside this command-line-only view.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where (FileName =~ "osascript"
        and ProcessCommandLine contains "do shell script"
        and ProcessCommandLine contains "with administrator privileges")
    or (FileName in~ ("powershell.exe", "pwsh.exe", "powershell", "pwsh")
        and ProcessCommandLine contains "Start-Process"
        and ProcessCommandLine contains "-Verb"
        and ProcessCommandLine contains "RunAs")
| extend ElevationMechanism = case(
    FileName =~ "osascript", "AppleScript administrator prompt",
    "PowerShell Start-Process RunAs")
| project Timestamp, DeviceId, DeviceName, AccountName, AccountSid,
    FileName, FolderPath, ProcessCommandLine, ElevationMechanism,
    ProcessIntegrityLevel, ProcessTokenElevation, InitiatingProcessFileName,
    InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Requires the native executable together with the complete prompt-elevation grammar for either supported platform.
- Labels the mechanism and retains parent lineage and Windows token context.
- Avoids matching generic mentions of administrator, elevation, or `RunAs` in unrelated process commands.

#### Operationalization:

- **Entity mappings:** Map device, account, and prompt-launching process.
- **Triage:** Determine the payload passed to `do shell script` or `Start-Process`, identify the interactive session, inspect resulting elevated children, and verify user/change authorization.
- **Tuning and false positives:** Baseline signed management scripts, installers, help-desk tools, and approved application updaters by path, hash, parent, and command template.
- **Validation:** Trigger both prompt mechanisms with harmless commands on monitored test endpoints; confirm platform-specific field population and correlate accepted versus canceled prompts before any alert logic.

#### Sources:

- [MITRE ATT&CK T1548.004 - Elevated Execution with Prompt](https://attack.mitre.org/techniques/T1548/004/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### [[T1548.006]] - TCC Manipulation — Direct modification of the macOS TCC database

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0004-t1548-006-tcc-database-modification
> tactic_id:: TA0004
> tactic:: Privilege Escalation
> technique_id:: T1548.006
> technique_name:: TCC Manipulation
> query_name:: Direct modification of the macOS TCC database
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceProcessEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: macOS
> entity_mapping:: Device=DeviceId/DeviceName; Account=AccountName/AccountSid; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, privilege-escalation, T1548.006, defender-xdr, macos, tcc, hunting

- **Detection hypothesis:** Direct SQL writes to a macOS `TCC.db` access table may grant or alter privacy permissions outside the expected consent workflow.
- **ATT&CK mapping rationale:** Modification of the Transparency, Consent, and Control database to change protected-resource authorization is the behavior defined by T1548.006.
- **Telemetry requirements:** Defender for Endpoint process events on macOS with command lines containing both the database path and SQL statement.
- **Surface note:** This high-specificity starter sees command-line `sqlite3` modification only. API-based, offline, injected, or command-obfuscated TCC changes require file, endpoint, or unified-log correlation.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName =~ "sqlite3"
| extend NormalizedCommand = tolower(ProcessCommandLine)
| where NormalizedCommand contains "/library/application support/com.apple.tcc/tcc.db"
| where NormalizedCommand contains "insert into access"
    or NormalizedCommand contains "update access"
    or NormalizedCommand contains "delete from access"
    or NormalizedCommand contains "replace into access"
| extend SqlOperation = case(
    NormalizedCommand contains "insert into access", "INSERT",
    NormalizedCommand contains "update access", "UPDATE",
    NormalizedCommand contains "delete from access", "DELETE",
    "REPLACE")
| project Timestamp, DeviceId, DeviceName, AccountName, AccountSid,
    FileName, FolderPath, ProcessCommandLine, SqlOperation, SHA1,
    InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Requires `sqlite3`, a canonical system or per-user TCC database suffix, and a write statement against the `access` table.
- Identifies the SQL operation without searching unrelated process text for privacy-service keywords.
- Returns account, parent, path, and hash context for reconstructing how database access was obtained.

#### Operationalization:

- **Entity mappings:** Map device, account, process, and process hash.
- **Triage:** Capture the complete SQL statement, identify affected service/client rows, compare the database with a known-good copy, verify System Integrity Protection context, and inspect subsequent protected-resource access.
- **Tuning and false positives:** Legitimate direct TCC database writes should be rare. Allowlist only repeatable, authorized workflows by signed binary, hash, parent, and exact command form.
- **Validation:** In an isolated test Mac where policy permits controlled testing, attempt a reversible database update and confirm path casing, command capture, and resulting TCC evidence; do not modify production privacy databases.

#### Sources:

- [MITRE ATT&CK T1548.006 - TCC Manipulation](https://attack.mitre.org/techniques/T1548/006/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### [[T1098.006]] - Additional Container Cluster Roles — Kubernetes role binding grants a principal cluster access

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0004-t1098-006-kubernetes-role-binding-grant
> tactic_id:: TA0004
> tactic:: Privilege Escalation
> technique_id:: T1098.006
> technique_name:: Additional Container Cluster Roles
> query_name:: Kubernetes role binding grants a principal cluster access
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: AKSAudit
> asim_schemas:: None
> data_connectors:: Azure Kubernetes Service diagnostic settings with the resource-specific AKSAudit table
> required_columns:: TimeGenerated, Stage, Verb, ObjectRef, RequestObject, ResponseStatus, User, SourceIps, UserAgent, AuditId, _ResourceId
> platforms:: Containers
> entity_mapping:: AzureResource=_ResourceId; Account=SubjectName; IP=SourceIP
> lookback:: 30m
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, privilege-escalation, persistence, T1098.006, aks, kubernetes, rbac, hunting

- **Detection hypothesis:** A successful role-binding or cluster-role-binding write can grant a user, group, or service account additional Kubernetes permissions.
- **ATT&CK mapping rationale:** Creating or changing a binding between a principal and a Kubernetes role is the container-role account manipulation defined by T1098.006.
- **Telemetry requirements:** Full AKS API-server auditing in the resource-specific `AKSAudit` table, including request bodies and completed responses.
- **Surface note:** Admission controllers, GitOps systems, and cluster operators legitimately write bindings. Oversized request bodies can be omitted, and custom-role privilege must be evaluated separately.

#### KQL hunting starter:

```kql
let Lookback = 30m;
AKSAudit
| where TimeGenerated >= ago(Lookback)
| where Stage =~ "ResponseComplete"
| where Verb in~ ("create", "update", "patch")
| where tostring(ObjectRef.resource) in~ ("rolebindings", "clusterrolebindings")
| where toint(ResponseStatus.code) between (200 .. 299)
| extend Actor = tostring(User.username),
    SourceIP = tostring(SourceIps[0]),
    BindingKind = tostring(RequestObject.kind),
    BindingName = tostring(ObjectRef.name),
    BindingNamespace = tostring(ObjectRef.namespace),
    RoleKind = tostring(RequestObject.roleRef.kind),
    RoleName = tostring(RequestObject.roleRef.name),
    Subjects = RequestObject.subjects
| where isnotempty(RoleName) and array_length(Subjects) > 0
| mv-expand Subject = Subjects limit 100
| extend SubjectKind = tostring(Subject.kind),
    SubjectName = tostring(Subject.name),
    SubjectNamespace = tostring(Subject.namespace)
| project TimeGenerated, _ResourceId, Actor, SourceIP, Verb, BindingKind,
    BindingName, BindingNamespace, RoleKind, RoleName, SubjectKind,
    SubjectName, SubjectNamespace, UserAgent, AuditId
| order by TimeGenerated desc
```

#### How it works:

- Requires a completed, successful write to a Kubernetes binding resource.
- Parses the bound role and expands each subject into scalar identity fields.
- Preserves actor, source, cluster, namespace, user agent, and audit ID for authorization review.

#### Operationalization:

- **Entity mappings:** Map cluster resource, actor and subject accounts, and source IP.
- **Triage:** Resolve the role rules, compare old and new subjects, identify the actor credential and source workload, and review subsequent API calls by the added principal.
- **Tuning and false positives:** Baseline GitOps controllers, operators, CI/CD identities, and approved RBAC workflows. Maintain a separate high-risk list for `cluster-admin` and privileged custom roles.
- **Validation:** Create, patch, and remove a harmless test binding in a nonproduction cluster; confirm request-body retention, response codes, subject parsing, and controller attribution.

#### Sources:

- [MITRE ATT&CK T1098.006 - Additional Container Cluster Roles](https://attack.mitre.org/techniques/T1098/006/)
- [Azure Monitor AKSAudit table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aksaudit)
- [Kubernetes role-based access control](https://learn.microsoft.com/en-us/azure/aks/azure-ad-rbac)

### [[T1546.012]] - Image File Execution Options Injection — IFEO debugger or SilentProcessExit monitor configured

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0004-t1546-012-ifeo-debugger-monitor
> tactic_id:: TA0004
> tactic:: Privilege Escalation
> technique_id:: T1546.012
> technique_name:: Image File Execution Options Injection
> query_name:: IFEO debugger or SilentProcessExit monitor configured
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceRegistryEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, PreviousRegistryValueData, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessSHA1
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=InitiatingProcessAccountName; Process=InitiatingProcessFileName; RegistryKey=RegistryKey; FileHash=InitiatingProcessSHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, privilege-escalation, persistence, T1546.012, defender-xdr, ifeo, registry, hunting

- **Detection hypothesis:** Setting an IFEO debugger or SilentProcessExit monitor can cause an attacker-selected program to run when a targeted image starts or exits.
- **ATT&CK mapping rationale:** Writes to the documented IFEO execution redirection values are direct configuration evidence for T1546.012.
- **Telemetry requirements:** Defender for Endpoint registry events containing value writes under the machine Image File Execution Options hierarchy.
- **Surface note:** The write establishes a trigger but does not prove that the target image ran. Debuggers, application-compatibility tooling, crash handlers, and security products can create legitimate values.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceRegistryEvents
| where Timestamp >= ago(Lookback)
| where ActionType =~ "RegistryValueSet"
| extend NormalizedKey = tolower(RegistryKey),
    NormalizedValueName = tolower(RegistryValueName)
| where (NormalizedKey contains @"\software\microsoft\windows nt\currentversion\image file execution options\"
        and NormalizedValueName in ("debugger", "globalflag"))
    or (NormalizedKey contains @"\software\microsoft\windows nt\currentversion\silentprocessexit\"
        and NormalizedValueName == "monitorprocess")
| extend TargetImage = extract(
    @"(?i)\\(?:image file execution options|silentprocessexit)\\([^\\]+)", 1, RegistryKey),
    ModificationType = case(
        NormalizedValueName == "debugger", "IFEO debugger",
        NormalizedValueName == "globalflag", "IFEO GlobalFlag",
        "SilentProcessExit monitor")
| project Timestamp, DeviceId, DeviceName, ActionType, TargetImage,
    ModificationType, RegistryKey, RegistryValueName, RegistryValueData,
    PreviousRegistryValueData, InitiatingProcessAccountName,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessSHA1
| order by Timestamp desc
```

#### How it works:

- Selects actual registry value writes beneath the machine IFEO hierarchy.
- Restricts evidence to the debugger, GlobalFlag, and correctly nested SilentProcessExit monitor values.
- Extracts the target image and retains old/new value and responsible-process context.

#### Operationalization:

- **Entity mappings:** Map device, initiating account/process/hash, and registry key.
- **Triage:** Validate the configured executable, inspect its signer and path, identify the targeted image, correlate later launches, and determine whether the value was removed.
- **Tuning and false positives:** Allowlist only documented debugger, crash-reporting, compatibility, and endpoint-security workflows by exact key, value, signer, parent, and deployment mechanism.
- **Validation:** Set and remove benign IFEO values in an isolated Windows lab and verify action type, previous value, target extraction, and downstream process telemetry.

#### Sources:

- [MITRE ATT&CK T1546.012 - Image File Execution Options Injection](https://attack.mitre.org/techniques/T1546/012/)
- [Microsoft Defender XDR DeviceRegistryEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceregistryevents-table)
- [Microsoft Learn - GFlags and Image File Execution Options](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/gflags-details)

### [[T1055.012]] - Process Hollowing — Newly created process receives remote thread-context manipulation

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0004-t1055-012-new-process-thread-context
> tactic_id:: TA0004
> tactic:: Privilege Escalation
> technique_id:: T1055.012
> technique_name:: Process Hollowing
> query_name:: Newly created process receives remote thread-context manipulation
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender tables `DeviceEvents`, `DeviceProcessEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, FileName, FolderPath, ProcessId, ProcessCommandLine, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessId, InitiatingProcessAccountName, AdditionalFields
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=SourceAccount; Process=TargetProcess; FileHash=TargetSHA1
> lookback:: 1d
> schedule:: Interactive hunt; validate ActionType availability before custom-detection conversion
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, privilege-escalation, stealth, T1055.012, defender-xdr, process-hollowing, hunting

- **Detection hypothesis:** Remote thread-context manipulation against a process created only minutes earlier is consistent with the suspended-process replacement stage of process hollowing.
- **ATT&CK mapping rationale:** The correlation narrows a process-injection primitive to the newly created target pattern central to T1055.012, but it cannot prove that the original image was unmapped and replaced.
- **Telemetry requirements:** Defender for Endpoint must emit `SetThreadContextRemoteApiCall` in `DeviceEvents` and matching process creation identifiers in `DeviceProcessEvents`.
- **Surface note:** Action-type availability varies by sensor and portal schema. Debuggers, compatibility software, anti-cheat, and EDR can manipulate thread context legitimately.

#### KQL hunting starter:

```kql
let Lookback = 1d;
let ContextChanges =
    DeviceEvents
    | where Timestamp >= ago(Lookback)
    | where ActionType =~ "SetThreadContextRemoteApiCall"
    | where ProcessId != InitiatingProcessId
    | project ApiTimestamp=Timestamp, DeviceId,
        ApiDeviceName=DeviceName, TargetProcessId=ProcessId,
        TargetProcess=FileName, TargetCommandLine=ProcessCommandLine,
        SourceProcess=InitiatingProcessFileName,
        SourceCommandLine=InitiatingProcessCommandLine,
        SourceProcessId=InitiatingProcessId,
        SourceAccount=InitiatingProcessAccountName,
        ApiDetails=tostring(AdditionalFields);
let ProcessCreations =
    DeviceProcessEvents
    | where Timestamp >= ago(Lookback)
    | project TargetCreated=Timestamp, DeviceId, TargetProcessId=ProcessId,
        CreatedProcess=FileName, CreatedFolder=FolderPath,
        CreatedCommandLine=ProcessCommandLine, TargetSHA1=SHA1;
ContextChanges
| join kind=inner ProcessCreations on DeviceId, TargetProcessId
| where TargetCreated between (ApiTimestamp - 5m .. ApiTimestamp + 1m)
| project Timestamp=ApiTimestamp, DeviceId, DeviceName=ApiDeviceName,
    TargetCreated, TargetProcessId,
    TargetProcess=coalesce(TargetProcess, CreatedProcess),
    TargetFolder=CreatedFolder,
    TargetCommandLine=coalesce(TargetCommandLine, CreatedCommandLine),
    TargetSHA1, SourceAccount, SourceProcess, SourceProcessId,
    SourceCommandLine, ApiDetails
| order by Timestamp desc
```

#### How it works:

- Requires Defender's remote thread-context action against a different process.
- Joins the target PID to a creation event on the same device and keeps only newly created targets.
- Returns scalar source and target process fields plus vendor-specific API detail.

#### Operationalization:

- **Entity mappings:** Map device, source account, source/target processes, and target hash.
- **Triage:** Reconstruct the complete process tree, inspect target memory and image provenance, decode `ApiDetails`, and look for allocation/write/resume events or Defender alerts.
- **Tuning and false positives:** Baseline signed debuggers, EDR, accessibility, anti-cheat, and compatibility tools by stable source/target pair and signer. Do not label the event confirmed hollowing without memory or alert corroboration.
- **Validation:** Run an approved hollowing emulation and a benign debugger in an isolated lab; verify action-type population, PID correlation, timing, and false-positive behavior.

#### Sources:

- [MITRE ATT&CK T1055.012 - Process Hollowing](https://attack.mitre.org/techniques/T1055/012/)
- [Microsoft Defender XDR DeviceEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceevents-table)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### [[T1134.001]] - Token Impersonation/Theft — Process crosses an unexpected parent security-principal boundary

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0004-t1134-001-unexpected-token-boundary
> tactic_id:: TA0004
> tactic:: Privilege Escalation
> technique_id:: T1134.001
> technique_name:: Token Impersonation/Theft
> query_name:: Process crosses an unexpected parent security-principal boundary
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceProcessEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, AccountSid, LogonId, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessTokenElevation, SHA1, InitiatingProcessAccountDomain, InitiatingProcessAccountName, InitiatingProcessAccountSid, InitiatingProcessLogonId, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessId
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=TargetAccount; Process=TargetProcess; FileHash=SHA1
> lookback:: 1d
> schedule:: Interactive hunt; baseline legitimate token brokers before custom-detection conversion
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, privilege-escalation, stealth, T1134.001, defender-xdr, access-token, hunting

- **Detection hypothesis:** A process created under a security principal different from its non-broker parent may indicate that the parent duplicated, impersonated, or assigned another account's access token.
- **ATT&CK mapping rationale:** The observed parent-to-child token identity boundary is consistent with T1134.001, but process telemetry alone cannot distinguish stolen-token use from every legitimate token-broker API.
- **Telemetry requirements:** Defender process creation with target and initiating-process account SIDs, logon IDs, token elevation, command lines, and ancestry.
- **Surface note:** Windows services, scheduled tasks, UAC, RunAs, WMI, management agents, and application brokers legitimately create processes under other principals; the explicit broker exclusions are only a starting point.

#### KQL hunting starter:

```kql
let Lookback = 1d;
let ExpectedTokenBrokers = dynamic([
    "services.exe", "svchost.exe", "winlogon.exe", "userinit.exe",
    "lsass.exe", "consent.exe", "runas.exe", "taskeng.exe",
    "taskhostw.exe", "wmiprvse.exe", "wsmprovhost.exe"
]);
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where isnotempty(AccountSid) and isnotempty(InitiatingProcessAccountSid)
| where AccountSid != InitiatingProcessAccountSid
| where InitiatingProcessFileName !in~ (ExpectedTokenBrokers)
| where FileName !in~ ("conhost.exe", "werfault.exe")
| extend SourceAccount = strcat(
        InitiatingProcessAccountDomain, "\\", InitiatingProcessAccountName),
    TargetAccount = strcat(AccountDomain, "\\", AccountName),
    TokenBoundary = strcat(InitiatingProcessAccountSid, " -> ", AccountSid)
| project Timestamp, DeviceId, DeviceName, SourceAccount,
    SourceAccountSid=InitiatingProcessAccountSid,
    SourceLogonId=InitiatingProcessLogonId,
    SourceProcess=InitiatingProcessFileName,
    SourceProcessId=InitiatingProcessId,
    SourceCommandLine=InitiatingProcessCommandLine,
    TargetAccount, TargetAccountSid=AccountSid, TargetLogonId=LogonId,
    TargetProcess=FileName, TargetProcessId=ProcessId, FolderPath,
    ProcessCommandLine, ProcessTokenElevation, SHA1, TokenBoundary
| order by Timestamp desc
```

#### How it works:

- Requires a concrete SID change between the initiating and newly created process.
- Removes common Windows token-broker parents and low-value console/crash-helper targets.
- Emits scalar source and target account, logon, process, command, elevation, and hash fields.

#### Operationalization:

- **Entity mappings:** Map device, target account/SID, target process, and hash; retain source account and process as related evidence.
- **Triage:** Confirm whether the source process called an approved broker, inspect logon-session creation, privileges, signer, ancestry, source login, and actions performed by the target token.
- **Tuning and false positives:** Build allowlists from verified source/target SID pairs, signed broker binaries, service-management workflows, and stable parent-child chains. Never suppress solely by filename.
- **Validation:** Exercise an approved RunAs/service workflow and a controlled token-impersonation emulation in a lab; compare SID, logon-ID, parent, and elevation fields.

#### Sources:

- [MITRE ATT&CK T1134.001 - Token Impersonation/Theft](https://attack.mitre.org/techniques/T1134/001/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft Learn - Access tokens](https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens)

### [[T1546.008]] - Accessibility Features — Accessibility executable IFEO debugger configured

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0004-t1546-008-accessibility-ifeo-debugger
> tactic_id:: TA0004
> tactic:: Privilege Escalation
> technique_id:: T1546.008
> technique_name:: Accessibility Features
> query_name:: Accessibility executable IFEO debugger configured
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
> tags:: mitre-attack, privilege-escalation, persistence, T1546.008, defender-xdr, accessibility, ifeo, registry, hunting

- **Detection hypothesis:** Setting an Image File Execution Options `Debugger` for a pre-logon accessibility executable can redirect its launch to attacker-selected code with SYSTEM privilege.
- **ATT&CK mapping rationale:** The target executable set and IFEO `Debugger` value are the documented accessibility-feature redirection mechanism in T1546.008.
- **Telemetry requirements:** Defender for Endpoint registry value writes with complete target key, configured command, and writer context.
- **Surface note:** This detects the IFEO method, not direct replacement of accessibility binaries. Debuggers, compatibility tooling, and security products can create IFEO values legitimately; the event does not prove a feature was invoked.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceRegistryEvents
| where Timestamp >= ago(Lookback)
| where ActionType =~ "RegistryValueSet"
| extend NormalizedKey = tolower(RegistryKey),
    NormalizedValueName = tolower(RegistryValueName)
| where NormalizedKey contains
    @"\software\microsoft\windows nt\currentversion\image file execution options\"
| where NormalizedValueName == "debugger" and isnotempty(RegistryValueData)
| extend TargetImage = extract(
    @"(?i)\\image file execution options\\([^\\]+)", 1, RegistryKey)
| where TargetImage in~
    ("sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe",
     "displayswitch.exe", "atbroker.exe")
| extend DebuggerCommand = RegistryValueData
| project Timestamp, DeviceId, DeviceName, ActionType, TargetImage,
    DebuggerCommand, RegistryKey, RegistryValueName,
    PreviousRegistryValueData, InitiatingProcessAccountName,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessSHA1
| order by Timestamp desc
```

#### How it works:

- Requires an actual `Debugger` value set in the IFEO hierarchy.
- Extracts the targeted executable and restricts it to accessibility and pre-logon helper binaries.
- Returns the redirected command, prior value, actor, and writer process.

#### Operationalization:

- **Entity mappings:** Map device, writer account, and writer process; retain `TargetImage` and `DebuggerCommand` as registry evidence.
- **Triage:** Resolve and inspect the debugger executable, validate the target and writer, review RDP/logon activity, and correlate subsequent accessibility-process launches and SYSTEM children.
- **Tuning and false positives:** Allowlist only verified debugger, accessibility, compatibility, and endpoint-security workflows by exact target, command, signer/hash, deployment process, and device group.
- **Validation:** Configure and remove a benign IFEO debugger for a test accessibility binary in an isolated lab and confirm target extraction, old/new value, and later launch telemetry.

#### Sources:

- [MITRE ATT&CK T1546.008 - Accessibility Features](https://attack.mitre.org/techniques/T1546/008/)
- [Microsoft Defender XDR DeviceRegistryEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceregistryevents-table)
- [Microsoft Learn - GFlags and Image File Execution Options](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/gflags-details)

### [[T1053.006]] - Systemd Timers — System-scope systemd timer unit created or modified

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0004-t1053-006-system-scope-timer-write
> tactic_id:: TA0004
> tactic:: Privilege Escalation
> technique_id:: T1053.006
> technique_name:: Systemd Timers
> query_name:: System-scope systemd timer unit created or modified
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceFileEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, FileName, FolderPath, SHA1, InitiatingProcessAccountDomain, InitiatingProcessAccountName, InitiatingProcessAccountUpn, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessSHA1
> platforms:: Linux
> entity_mapping:: Host=DeviceName; Account=WriterAccount; File=TimerPath; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, execution, persistence, privilege-escalation, T1053.006, defender-xdr, systemd, timer, hunting

- **Detection hypothesis:** Creation or modification of a `.timer` unit in a system-scope systemd directory can schedule repeated execution under a privileged service context.
- **ATT&CK mapping rationale:** The changed artifact is a system-level systemd timer unit, directly matching T1053.006; its placement makes privileged execution possible but does not prove the paired service runs as root.
- **Telemetry requirements:** Defender for Endpoint file events on systemd unit directories with writer process and account context.
- **Surface note:** Package installation, image building, and configuration management legitimately maintain timer units. This file event does not prove enablement, a paired `.service` unit, or later execution.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceFileEvents
| where Timestamp >= ago(Lookback)
| where ActionType in~ ("FileCreated", "FileModified", "FileRenamed")
| where FileName endswith ".timer"
| where FolderPath == "/etc/systemd/system"
    or FolderPath startswith "/etc/systemd/system/"
    or FolderPath == "/usr/lib/systemd/system"
    or FolderPath startswith "/usr/lib/systemd/system/"
    or FolderPath == "/lib/systemd/system"
    or FolderPath startswith "/lib/systemd/system/"
| extend WriterAccount = iff(isnotempty(InitiatingProcessAccountUpn), InitiatingProcessAccountUpn,
        iff(isnotempty(InitiatingProcessAccountDomain),
            strcat(InitiatingProcessAccountDomain, "\\", InitiatingProcessAccountName),
            InitiatingProcessAccountName)),
    TimerPath = strcat(FolderPath, "/", FileName)
| project Timestamp, DeviceId, DeviceName, WriterAccount, ActionType,
    TimerPath, SHA1, InitiatingProcessFileName,
    InitiatingProcessCommandLine, InitiatingProcessSHA1
| order by Timestamp desc
```

#### How it works:

- Requires a concrete file write or rename for a `.timer` unit.
- Restricts the artifact to system-level unit directories rather than per-user timers.
- Returns the writer, initiating command, timer path, and resulting hash.

#### Operationalization:

- **Entity mappings:** Map device, `WriterAccount`, `TimerPath`, and timer SHA-1.
- **Triage:** Recover the timer and paired service, inspect `OnCalendar` or monotonic triggers, execution user, referenced command, ownership, enablement symlinks, and later `systemd` process activity.
- **Tuning and false positives:** Baseline package managers, configuration management, image pipelines, and approved services by exact unit/hash, package provenance, writer, device role, and change window.
- **Validation:** Create, enable, trigger, disable, and remove a benign system timer on an onboarded lab host and confirm file action, account attribution, and execution correlation.

#### Sources:

- [MITRE ATT&CK T1053.006 - Systemd Timers](https://attack.mitre.org/techniques/T1053/006/)
- [Microsoft Defender XDR DeviceFileEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table)

### [[T1134.005]] - SID-History Injection — SID history added to an Active Directory account

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0004-t1134-005-sid-history-added
> tactic_id:: TA0004
> tactic:: Privilege Escalation
> technique_id:: T1134.005
> technique_name:: SID-History Injection
> query_name:: SID history added to an Active Directory account
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: SecurityEvent
> asim_schemas:: None
> data_connectors:: Windows Security Events via Azure Monitor Agent from domain controllers
> required_columns:: TimeGenerated, EventID, Computer, SubjectAccount, SubjectDomainName, SubjectUserName, SubjectUserSid, SubjectLogonId, TargetAccount, TargetDomainName, TargetUserName, TargetSid, SidHistory, PrivilegeList, EventRecordId
> platforms:: Windows, Active Directory
> entity_mapping:: Host=Computer; Account=AffectedAccount
> lookback:: 1d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, privilege-escalation, stealth, T1134.005, securityevent, active-directory, sid-history, hunting

- **Detection hypothesis:** Windows Security event 4765 is direct audit evidence that one or more historical SIDs were added to an Active Directory account and can expand that account's effective group access.
- **ATT&CK mapping rationale:** Adding privileged or harvested SIDs to the `SIDHistory` attribute is the manipulation defined by T1134.005.
- **Telemetry requirements:** Success auditing for User Account Management on every domain controller and collection of event 4765 through AMA.
- **Surface note:** Event 4765 proves a SID-history addition, not that it was unauthorized or privileged. Legitimate domain migrations use SID history; the `SidHistory` field can contain a serialized list that requires local validation.

#### KQL hunting starter:

```kql
let Lookback = 1d;
let RuleFrequency = 15m;
let IngestionDelay = 5m;
SecurityEvent
| where TimeGenerated >= ago(Lookback)
| where ingestion_time() between
    (ago(RuleFrequency + IngestionDelay) .. ago(IngestionDelay))
| where EventID == 4765
| extend ActorAccount = iff(isnotempty(SubjectAccount), SubjectAccount,
        strcat(SubjectDomainName, "\\", SubjectUserName)),
    AffectedAccount = iff(isnotempty(TargetAccount), TargetAccount,
        strcat(TargetDomainName, "\\", TargetUserName)),
    AddedSidHistory = SidHistory
| project TimeGenerated, Computer, EventID, EventRecordId,
    ActorAccount, SubjectUserSid, SubjectLogonId, AffectedAccount,
    TargetSid, AddedSidHistory, PrivilegeList
| order by TimeGenerated desc
```

#### How it works:

- Uses nonoverlapping ingestion-time windows for a 15-minute scheduled cadence with a five-minute processing delay.
- Selects the dedicated successful SID-history addition event rather than inferring the behavior from generic account changes.
- Normalizes actor and affected account while retaining target, added SID list, privileges, host, and record ID.

#### Operationalization:

- **Entity mappings:** Map the domain controller and scalar `AffectedAccount`; retain actor and the serialized added-SID list as related evidence until each SID is resolved.
- **Triage:** Resolve every added SID, determine its source domain and group privilege, validate migration authorization, inspect actor logon source, and review subsequent authentication and resource access by the affected account.
- **Tuning and false positives:** Maintain migration windows, approved tooling accounts, source/target domain pairs, and expected SID ranges; do not suppress all activity from a migration service account.
- **Validation:** Add a benign test SID history value through an approved lab migration workflow and confirm event collection, field mapping, list formatting, and ingestion delay.

#### Sources:

- [MITRE ATT&CK T1134.005 - SID-History Injection](https://attack.mitre.org/techniques/T1134/005/)
- [Azure Monitor SecurityEvent table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent)
- [Microsoft Windows Security event 4765](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4765)

### [[T1547.008]] - LSASS Driver — New LSA package followed by a matching LSASS DLL load

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0004-t1547-008-new-lsa-package-loaded
> tactic_id:: TA0004
> tactic:: Privilege Escalation
> technique_id:: T1547.008
> technique_name:: LSASS Driver
> query_name:: New LSA package followed by a matching LSASS DLL load
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender tables `DeviceRegistryEvents`, `DeviceImageLoadEvents`, `DeviceFileCertificateInfo`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, PreviousRegistryValueData, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessSHA1, FileName, FolderPath, SHA1, InitiatingProcessFolderPath, InitiatingProcessId, IsSigned, IsTrusted, IsRootSignerMicrosoft, Signer, Issuer
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=RegistryActor; File=LoadedPath; FileHash=LoadedSHA1; Process=LoadingProcessId
> lookback:: 14d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium-High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, privilege-escalation, persistence, T1547.008, defender-xdr, lsass, lsa-package, image-load, hunting

- **Detection hypothesis:** A newly added LSA authentication or security package whose DLL is later loaded by `lsass.exe` is strong mechanism evidence for persistent code loading inside the Local Security Authority.
- **ATT&CK mapping rationale:** The registry-to-image-load sequence represents adding an LSASS plug-in or driver under T1547.008. ATT&CK taxonomy overlaps with T1547.002 Authentication Package and T1547.005 Security Support Provider, so the exact package type must remain explicit during triage.
- **Telemetry requirements:** Defender registry events, LSASS image-load events, and certificate verification records keyed by device and SHA-1. Endpoints must restart or otherwise load the newly registered package within the correlation window.
- **Surface note:** `RegistryValueData` serializes a multi-string and delimiter representation varies; basename matching can collide on short names. Missing certificate enrichment does not prove a DLL is unsigned, and legitimate smart-card, identity, and security products install LSA packages.

#### KQL hunting starter:

```kql
let Lookback = 14d;
let MaxLoadDelay = 7d;
let CertificateInfo =
    DeviceFileCertificateInfo
    | where Timestamp >= ago(Lookback)
    | where isnotempty(SHA1)
    | summarize arg_max(Timestamp, IsSigned, IsTrusted,
        IsRootSignerMicrosoft, Signer, Issuer) by DeviceId, SHA1
    | project DeviceId, LoadedSHA1 = SHA1, IsSigned, IsTrusted,
        IsRootSignerMicrosoft, Signer, Issuer;
let LsaPackageChanges =
    DeviceRegistryEvents
    | where Timestamp >= ago(Lookback)
    | where ActionType =~ "RegistryValueSet"
    | extend NormalizedKey = tolower(RegistryKey),
        NormalizedValueName = tolower(RegistryValueName),
        NewPackages = tolower(RegistryValueData),
        PreviousPackages = tolower(PreviousRegistryValueData)
    | where
        (NormalizedKey endswith @"\system\currentcontrolset\control\lsa"
            and NormalizedValueName in
                ("authentication packages", "security packages"))
        or
        (NormalizedKey endswith @"\system\currentcontrolset\control\lsa\osconfig"
            and NormalizedValueName == "security packages")
    | where isnotempty(NewPackages)
    | project RegistryTimestamp = Timestamp, DeviceId,
        RegistryDeviceName = DeviceName, RegistryKey, RegistryValueName,
        NewPackages, PreviousPackages,
        RegistryActor = InitiatingProcessAccountName,
        RegistryProcess = InitiatingProcessFileName,
        RegistryCommand = InitiatingProcessCommandLine,
        RegistryProcessSHA1 = InitiatingProcessSHA1;
let LsassLoads =
    DeviceImageLoadEvents
    | where Timestamp >= ago(Lookback)
    | where InitiatingProcessFileName =~ "lsass.exe"
    | where FileName endswith ".dll" and isnotempty(SHA1)
    | extend PackageStem = replace_regex(tolower(FileName), @"\.dll$", ""),
        LoadedPath = strcat(FolderPath, @"\", FileName),
        NormalizedLoadedFolder = tolower(FolderPath)
    | project LoadTimestamp = Timestamp, DeviceId,
        LoadDeviceName = DeviceName, LoadedDll = FileName,
        LoadedFolder = FolderPath, LoadedPath, LoadedSHA1 = SHA1,
        PackageStem, NormalizedLoadedFolder,
        LoadingProcess = InitiatingProcessFileName,
        LoadingProcessPath = InitiatingProcessFolderPath,
        LoadingProcessId = InitiatingProcessId
    | join kind=leftouter CertificateInfo on DeviceId, LoadedSHA1;
LsaPackageChanges
| join kind=inner LsassLoads on DeviceId
| where LoadTimestamp between
    (RegistryTimestamp .. RegistryTimestamp + MaxLoadDelay)
| where NewPackages contains PackageStem
| where isempty(PreviousPackages) or PreviousPackages !contains PackageStem
| extend RiskReason = case(
    IsSigned == false, "Unsigned loaded DLL",
    IsTrusted == false, "Untrusted loaded DLL",
    IsRootSignerMicrosoft == false, "Non-Microsoft root signer",
    NormalizedLoadedFolder !contains @"\windows\system32",
        "Loaded outside Windows System32",
    "New LSA package followed by matching LSASS load")
| project Timestamp = LoadTimestamp, DeviceId,
    DeviceName = coalesce(RegistryDeviceName, LoadDeviceName),
    RegistryTimestamp, RegistryKey, RegistryValueName,
    RegistryActor, RegistryProcess, RegistryCommand,
    RegistryProcessSHA1, PreviousPackages, NewPackages,
    LoadedDll, LoadedFolder, LoadedPath, LoadedSHA1, PackageStem,
    LoadingProcess, LoadingProcessPath, LoadingProcessId,
    IsSigned, IsTrusted, IsRootSignerMicrosoft, Signer, Issuer,
    RiskReason
| order by Timestamp desc
```

#### How it works:

- Captures additions to documented LSA authentication/security package values, including the unsupported `OSConfig` security-package path.
- Correlates a newly named package with a later DLL image load by `lsass.exe` on the same device, allowing for reboot-delayed loading.
- Enriches the loaded DLL with certificate verification and classifies trust, Microsoft-root, and path concerns without treating absent enrichment as proof of unsigned code.

#### Operationalization:

- **Entity mappings:** Map device, registry actor, loaded file/path and hash, and the LSASS process identifier.
- **Triage:** Reconstruct the multi-string change, verify package basename resolution, retrieve and inspect the loaded DLL, validate signer and installer, review reboot timing, and investigate credential access plus subsequent privileged activity.
- **Tuning and false positives:** Inventory approved LSA plug-ins by exact registry value, package basename, file hash, signer, installer identity, device group, and rollout window; keep the unsupported `OSConfig` path separately visible.
- **Validation:** Register a signed benign test package in an isolated lab, reboot within the window, and confirm registry serialization, matching load, certificate join, and expected overlap with authentication-package or SSP classifications.

#### Sources:

- [MITRE ATT&CK T1547.008 - LSASS Driver](https://attack.mitre.org/techniques/T1547/008/)
- [Microsoft Defender XDR DeviceRegistryEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceregistryevents-table)
- [Microsoft Defender XDR DeviceImageLoadEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceimageloadevents-table)
- [Microsoft Defender XDR DeviceFileCertificateInfo schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefilecertificateinfo-table)
- [Microsoft registering SSP/AP DLLs](https://learn.microsoft.com/en-us/windows/win32/secauthn/registering-ssp-ap-dlls)
- [Microsoft security package registration restrictions](https://learn.microsoft.com/en-us/windows/win32/secauthn/restrictions-around-registering-and-installing-a-security-package)
