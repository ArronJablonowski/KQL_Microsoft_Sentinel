# TA0112 - Defense Impairment

[[00_Master_KQL_Index|Back to the master KQL index]]

ATT&CK v19 introduced **TA0112 Defense Impairment** and moved or replaced behaviors formerly grouped under Defense Evasion. This v19.2 page uses the current taxonomy, including `T1685` for disabling or modifying tools, `T1686` for firewall impairment, `T1688` for safe-mode boot, and `T1690` for preventing command-history logging. Use MITRE's [Defense Evasion split crosswalk](https://attack.mitre.org/docs/subtechniques/de-split-crosswalk.json) instead of carrying old `DefenseEvasion` labels or retired `T1562` mappings forward.

Every example is a **Hunting starter** with status **Syntax reviewed; tenant validation required**. None is production-ready. Validate audit policy, connector coverage, cloud operation names, endpoint action visibility, administrative baselines, and recovery logging before operational use. Workspace `Device*` examples use the Microsoft Sentinel `TimeGenerated` schema; equivalent Microsoft Defender portal Advanced Hunting (Defender XDR data) queries use the parallel `Timestamp` schema.

### [[T1685.001]] - Disable or Modify Windows Event Log — Commands that stop or suppress Windows logging

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0112-t1685-001-disable-windows-event-log
> tactic_id:: TA0112
> tactic:: Defense Impairment
> technique_id:: T1685.001
> technique_name:: Disable or Modify Windows Event Log
> query_name:: Commands that stop or suppress Windows logging
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Defender XDR endpoint
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: TimeGenerated, DeviceId, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, ProcessIntegrityLevel, SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA256
> lookback:: 7 days
> schedule:: Every 1 hour over 7 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, Defense Impairment, Windows Event Log, logging

**Detection hypothesis:** Commands that disable event channels, stop the Event Log service, or turn off audit policy can impair Windows telemetry before or during adversary activity.

**ATT&CK mapping rationale:** The selected commands directly modify or disable Windows logging and align with the new T1685.001 mapping. Clearing existing log content is separately covered by T1685.005.

**Telemetry requirements:** Defender process events must capture elevated command lines. Windows Security auditing alone may stop after a successful impairment, so endpoint telemetry provides an independent surface.

**Surface note:** Direct API, registry, WMI, or kernel manipulation may not create these command lines. Correlate service, registry, and sensor-health telemetry where available.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where TimeGenerated >= ago(7d)
| where FileName in~ ("wevtutil.exe", "sc.exe", "net.exe", "auditpol.exe", "powershell.exe", "pwsh.exe", "reg.exe")
| extend NormalizedCommand = tolower(ProcessCommandLine)
| where (FileName =~ "wevtutil.exe" and NormalizedCommand contains " sl " and NormalizedCommand contains "/e:false")
    or (FileName =~ "sc.exe" and NormalizedCommand contains " stop eventlog")
    or (FileName =~ "net.exe" and NormalizedCommand contains " stop eventlog")
    or (FileName =~ "auditpol.exe" and NormalizedCommand contains "/set" and NormalizedCommand contains "disable")
    or NormalizedCommand contains "set-service eventlog"
    or NormalizedCommand contains "stop-service eventlog"
    or (FileName =~ "reg.exe" and NormalizedCommand contains "\\system\\currentcontrolset\\services\\eventlog")
| project TimeGenerated, DeviceId, DeviceName, AccountName, FileName,
          FolderPath, ProcessCommandLine, ProcessIntegrityLevel, SHA256,
          InitiatingProcessFileName, InitiatingProcessCommandLine
| order by TimeGenerated desc
```

#### How it works:

The query restricts process events to Windows logging and service-management tools, then selects explicit channel disable, service stop, audit disable, or Event Log service registry commands.

#### Operationalization:

- **Entity mappings:** Map device to Host, account to Account, filename to Process, and SHA-256 to FileHash.
- **Triage:** Verify elevation, reconstruct the parent process, identify affected channels or policy categories, inspect subsequent telemetry gaps, and determine whether approved troubleshooting or policy deployment explains it.
- **Tuning and false positives:** Administrators, imaging, security baselines, and incident responders may change logging. Allowlist narrowly by signed script, deployment parent, device group, and change window.
- **Validation:** Disable a noncritical test channel through an approved lab workflow, restore it immediately, and confirm independent endpoint telemetry remains visible.

#### Sources:

- [MITRE ATT&CK: T1685.001 Disable or Modify Windows Event Log](https://attack.mitre.org/techniques/T1685/001/)
- [Microsoft Learn: DeviceProcessEvents table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceprocessevents)

### [[T1685.005]] - Clear Windows Event Logs — Security audit log was cleared

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0112-t1685-005-clear-windows-event-log
> tactic_id:: TA0112
> tactic:: Defense Impairment
> technique_id:: T1685.005
> technique_name:: Clear Windows Event Logs
> query_name:: Security audit log was cleared
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Windows Security logs
> sentinel_tables:: SecurityEvent
> asim_schemas:: None
> data_connectors:: Windows Security Events via AMA
> required_columns:: TimeGenerated, EventID, Computer, Account, SubjectAccount, Activity, EventData
> platforms:: Windows
> entity_mapping:: Host=Computer; Account=SubjectAccount
> lookback:: 1 day
> schedule:: Every 15 minutes over 1 day
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, Defense Impairment, clear event log, Windows event 1102

**Detection hypothesis:** Windows Security event 1102 indicates that the audit log was cleared and should be reviewed unless tied to a documented administrative action.

**ATT&CK mapping rationale:** Clearing accumulated Windows log records is the defining behavior of T1685.005 in the v19 taxonomy.

**Telemetry requirements:** Event 1102 must be included in the Windows Security Events collection policy and forwarded before or immediately after the clear operation.

**Surface note:** Other channel clears can produce provider event 104 in their respective channels and need `WindowsEvent` collection or channel-specific variants.

#### KQL hunting starter:

```kql
SecurityEvent
| where TimeGenerated >= ago(1d)
| where EventID == 1102
| project TimeGenerated, Computer, Account, SubjectAccount, Activity, EventData
| order by TimeGenerated desc
```

#### How it works:

The query filters Windows Security telemetry to the authoritative audit-log-cleared event and returns host, account, and raw event context without adding a noisy heuristic.

#### Operationalization:

- **Entity mappings:** Map `Computer` to Host and `SubjectAccount` or `Account` to Account.
- **Triage:** Confirm the actor and change ticket, review preceding privilege and process events, identify other channels cleared, inspect endpoint sensor continuity, and preserve remaining evidence.
- **Tuning and false positives:** Legitimate clears should be rare. Document and suppress only tightly controlled imaging, test, or incident-response workflows.
- **Validation:** Clear the Security log on an isolated authorized test host, verify event 1102 ingestion, and confirm the collection path recovers.

#### Sources:

- [MITRE ATT&CK: T1685.005 Clear Windows Event Logs](https://attack.mitre.org/techniques/T1685/005/)
- [Microsoft Learn: SecurityEvent table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent)

### [[T1685.002]] - Disable or Modify Cloud Log — Azure diagnostic or activity-log configuration changed

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0112-t1685-002-cloud-log-configuration-change
> tactic_id:: TA0112
> tactic:: Defense Impairment
> technique_id:: T1685.002
> technique_name:: Disable or Modify Cloud Log
> query_name:: Azure diagnostic or activity-log configuration changed
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Azure control plane
> sentinel_tables:: AzureActivity
> asim_schemas:: None
> data_connectors:: Azure Activity
> required_columns:: TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceId, ResourceGroup, SubscriptionId, CorrelationId, Properties_d, Authorization_d
> platforms:: IaaS
> entity_mapping:: Account=Caller; IP=CallerIpAddress; AzureResource=ResourceId
> lookback:: 1 day
> schedule:: Every 15 minutes over 1 day
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, Defense Impairment, Azure logging, diagnostic settings

**Detection hypothesis:** Successful writes or deletes to Azure diagnostic settings or Activity Log profiles can stop, redirect, or reduce cloud telemetry.

**ATT&CK mapping rationale:** These control-plane operations directly modify cloud logging and align with T1685.002. A write may enable or strengthen logging, so inspect the old and new configuration.

**Telemetry requirements:** The Azure Activity connector must cover all subscriptions and management groups. Retain independent export or tenant-level evidence because deleting a destination can create future blind spots.

**Surface note:** Data-plane log settings and non-Azure cloud platforms require service-specific audit sources.

#### KQL hunting starter:

```kql
AzureActivity
| where TimeGenerated >= ago(1d)
| extend NormalizedOperation = tolower(OperationNameValue)
| where NormalizedOperation contains "microsoft.insights/diagnosticsettings/"
    or NormalizedOperation contains "microsoft.insights/logprofiles/"
    or NormalizedOperation contains "microsoft.operationalinsights/workspaces/delete"
| where NormalizedOperation endswith "/write"
    or NormalizedOperation endswith "/delete"
| where ActivityStatusValue =~ "Succeeded"
| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller,
          CallerIpAddress, ResourceId, ResourceGroup, SubscriptionId,
          CorrelationId, Properties_d, Authorization_d
| order by TimeGenerated desc
```

#### How it works:

The query selects recent logging-related control-plane operations, restricts them to write or delete actions, and retains successful changes with actor, source, resource, correlation, property, and RBAC context.

#### Operationalization:

- **Entity mappings:** Map `Caller` to Account, `CallerIpAddress` to IP, and `ResourceId` to AzureResource.
- **Triage:** Compare before and after settings, confirm export destinations and categories, review RBAC role and token claims, inspect related operations by correlation ID, and restore required logging.
- **Tuning and false positives:** Infrastructure-as-code and platform teams modify diagnostic settings legitimately. Correlate with approved deployments and flag unexpected actors, deletions, or category reductions.
- **Validation:** Change a lab diagnostic setting through approved IaC, verify the exact operation string and properties, then restore the configuration.

#### Sources:

- [MITRE ATT&CK: T1685.002 Disable or Modify Cloud Log](https://attack.mitre.org/techniques/T1685/002/)
- [Microsoft Learn: AzureActivity table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azureactivity)

### [[T1685.004]] - Disable or Modify Linux Audit System Log — Audit daemon or rule suppression commands

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0112-t1685-004-linux-audit-impairment
> tactic_id:: TA0112
> tactic:: Defense Impairment
> technique_id:: T1685.004
> technique_name:: Disable or Modify Linux Audit System Log
> query_name:: Audit daemon or rule suppression commands
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Linux syslog
> sentinel_tables:: Syslog
> asim_schemas:: None
> data_connectors:: Syslog via AMA
> required_columns:: TimeGenerated, Computer, HostName, HostIP, ProcessName, ProcessID, SeverityLevel, SyslogMessage
> platforms:: Linux
> entity_mapping:: Host=Computer; IP=HostIP; Process=ProcessName
> lookback:: 7 days
> schedule:: Every 1 hour over 7 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, Defense Impairment, Linux auditd, conditional telemetry

**Detection hypothesis:** Logged commands or service messages that disable auditing, delete audit rules, or stop `auditd` may indicate intentional telemetry impairment.

**ATT&CK mapping rationale:** Disabling the audit subsystem or removing its rules directly aligns with T1685.004. The query sees only command text or service messages that reach syslog.

**Telemetry requirements:** Syslog collection must preserve command-audit or service-manager messages. Many default syslog configurations do not record shell commands, making this explicitly conditional.

**Surface note:** Forward logs off-host and consider auditd EXECVE telemetry; local-only logs may disappear when impairment succeeds.

#### KQL hunting starter:

```kql
Syslog
| where TimeGenerated >= ago(7d)
| extend NormalizedMessage = tolower(SyslogMessage)
| where NormalizedMessage contains "auditctl -e 0"
    or NormalizedMessage contains "auditctl -d"
    or NormalizedMessage contains "auditctl -d"
    or NormalizedMessage contains "auditctl -d "
    or NormalizedMessage contains "auditctl -D"
    or NormalizedMessage contains "systemctl stop auditd"
    or NormalizedMessage contains "systemctl disable auditd"
    or NormalizedMessage contains "service auditd stop"
    or NormalizedMessage contains "killall auditd"
    or NormalizedMessage contains "pkill auditd"
| project TimeGenerated, Computer, HostName, HostIP, ProcessName,
          ProcessID, SeverityLevel, SyslogMessage
| order by TimeGenerated desc
```

#### How it works:

The query searches recent Linux syslog messages for explicit audit disable, rule deletion, service stop/disable, or daemon termination activity and returns host and process context.

#### Operationalization:

- **Entity mappings:** Map `Computer` or `HostName` to Host, `HostIP` to IP, and `ProcessName` to Process.
- **Triage:** Identify the user through companion audit/auth logs, inspect rule and service state, check package or configuration management, review telemetry gaps, and preserve off-host evidence.
- **Tuning and false positives:** Imaging, audit-policy deployment, and troubleshooting can modify rules. Tune approved automation and change windows, not the commands globally.
- **Validation:** Run a non-destructive rule-list or temporary lab-only audit change and verify the chosen syslog source captures command text before relying on this hunt.

#### Sources:

- [MITRE ATT&CK: T1685.004 Disable or Modify Linux Audit System Log](https://attack.mitre.org/techniques/T1685/004/)
- [Microsoft Learn: Syslog table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/syslog)

### [[T1686.003]] - Windows Host Firewall — Commands that disable Windows Firewall profiles

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0112-t1686-003-disable-windows-host-firewall
> tactic_id:: TA0112
> tactic:: Defense Impairment
> technique_id:: T1686.003
> technique_name:: Windows Host Firewall
> query_name:: Commands that disable Windows Firewall profiles
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Defender XDR endpoint
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: TimeGenerated, DeviceId, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, ProcessIntegrityLevel, SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA256
> lookback:: 7 days
> schedule:: Every 1 hour over 7 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, Defense Impairment, Windows Firewall, host firewall

**Detection hypothesis:** Commands disabling firewall profiles or stopping the Windows Firewall service can remove local traffic controls and weaken defenses.

**ATT&CK mapping rationale:** Disabling the Windows host firewall directly maps to new sub-technique T1686.003. Individual allow-rule creation may require a separate, more context-specific hunt.

**Telemetry requirements:** Defender process events must record elevated `netsh`, PowerShell, service-control, and registry commands.

**Surface note:** Group Policy, WMI, API, or registry changes without these tools may require registry or policy telemetry.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where TimeGenerated >= ago(7d)
| where FileName in~ ("netsh.exe", "powershell.exe", "pwsh.exe", "sc.exe", "net.exe", "reg.exe")
| extend NormalizedCommand = tolower(ProcessCommandLine)
| where NormalizedCommand contains "advfirewall set allprofiles state off"
    or NormalizedCommand contains "advfirewall set domainprofile state off"
    or NormalizedCommand contains "advfirewall set privateprofile state off"
    or NormalizedCommand contains "advfirewall set publicprofile state off"
    or (NormalizedCommand contains "set-netfirewallprofile" and NormalizedCommand contains "enabled false")
    or NormalizedCommand contains "stop-service mpssvc"
    or NormalizedCommand contains "sc stop mpssvc"
    or NormalizedCommand contains "net stop mpssvc"
| project TimeGenerated, DeviceId, DeviceName, AccountName, FileName,
          FolderPath, ProcessCommandLine, ProcessIntegrityLevel, SHA256,
          InitiatingProcessFileName, InitiatingProcessCommandLine
| order by TimeGenerated desc
```

#### How it works:

The query selects firewall-capable Windows tools and requires explicit profile-off or service-stop syntax, retaining elevation and parent-process context.

#### Operationalization:

- **Entity mappings:** Map device to Host, account to Account, filename to Process, and SHA-256 to FileHash.
- **Triage:** Confirm profile state, actor and elevation, parent script, nearby rule changes, subsequent inbound connections, and whether security policy automatically restored the firewall.
- **Tuning and false positives:** Troubleshooting and managed security changes can disable profiles briefly. Tune signed automation, approved device groups, and controlled time windows.
- **Validation:** Disable and immediately restore one firewall profile on an isolated lab endpoint and confirm command capture plus control-state recovery.

#### Sources:

- [MITRE ATT&CK: T1686.003 Windows Host Firewall](https://attack.mitre.org/techniques/T1686/003/)
- [Microsoft Learn: DeviceProcessEvents table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceprocessevents)

### [[T1686.001]] - Cloud Firewall — Azure network security or firewall policy changed

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0112-t1686-001-cloud-firewall-change
> tactic_id:: TA0112
> tactic:: Defense Impairment
> technique_id:: T1686.001
> technique_name:: Cloud Firewall
> query_name:: Azure network security or firewall policy changed
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Azure control plane
> sentinel_tables:: AzureActivity
> asim_schemas:: None
> data_connectors:: Azure Activity
> required_columns:: TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceId, ResourceGroup, SubscriptionId, CorrelationId, Properties_d, Authorization_d
> platforms:: IaaS
> entity_mapping:: Account=Caller; IP=CallerIpAddress; AzureResource=ResourceId
> lookback:: 1 day
> schedule:: Every 15 minutes over 1 day
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, Defense Impairment, cloud firewall, NSG, Azure Firewall

**Detection hypothesis:** Successful writes or deletes affecting NSG security rules, Azure Firewalls, or firewall policies may weaken a cloud boundary.

**ATT&CK mapping rationale:** Cloud firewall configuration changes directly support T1686.001 when they reduce enforcement. The operation name alone cannot determine whether a change strengthened or weakened controls.

**Telemetry requirements:** Azure Activity logs must cover all relevant subscriptions and retain operation properties and RBAC context.

**Surface note:** Determine the semantic effect by comparing rule priority, direction, protocol, address, port, and action before and after the change.

#### KQL hunting starter:

```kql
AzureActivity
| where TimeGenerated >= ago(1d)
| extend NormalizedOperation = tolower(OperationNameValue)
| where NormalizedOperation contains "microsoft.network/networksecuritygroups/securityrules/"
    or NormalizedOperation contains "microsoft.network/azurefirewalls/"
    or NormalizedOperation contains "microsoft.network/firewallpolicies/"
| where NormalizedOperation endswith "/write"
    or NormalizedOperation endswith "/delete"
| where ActivityStatusValue =~ "Succeeded"
| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller,
          CallerIpAddress, ResourceId, ResourceGroup, SubscriptionId,
          CorrelationId, Properties_d, Authorization_d
| order by TimeGenerated desc
```

#### How it works:

The query selects successful network-security control-plane writes and deletes and returns the actor, source, resource, correlation, operation properties, and authorization context.

#### Operationalization:

- **Entity mappings:** Map `Caller` to Account, `CallerIpAddress` to IP, and `ResourceId` to AzureResource.
- **Triage:** Compare old and new rule semantics, review change history and IaC deployment, check actor privileges and token claims, and identify exposure or traffic after the change.
- **Tuning and false positives:** Network teams and automation make frequent legitimate changes. Baseline deployment identities and alert on out-of-band callers, broad allows, logging reduction, or deletions.
- **Validation:** Apply and revert a harmless lab NSG rule through approved IaC and confirm operation strings and property detail.

#### Sources:

- [MITRE ATT&CK: T1686.001 Cloud Firewall](https://attack.mitre.org/techniques/T1686/001/)
- [Microsoft Learn: AzureActivity table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azureactivity)

### [[T1556.009]] - Conditional Access Policies — Conditional Access policy changed

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0112-t1556-009-conditional-access-change
> tactic_id:: TA0112
> tactic:: Defense Impairment
> technique_id:: T1556.009
> technique_name:: Conditional Access Policies
> query_name:: Conditional Access policy changed
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Entra ID
> sentinel_tables:: AuditLogs
> asim_schemas:: None
> data_connectors:: Microsoft Entra ID
> required_columns:: TimeGenerated, ActivityDisplayName, OperationName, Result, ResultDescription, Identity, InitiatedBy, TargetResources, AdditionalDetails, LoggedByService, CorrelationId
> platforms:: Identity Provider; SaaS
> entity_mapping:: Account=Identity
> lookback:: 1 day
> schedule:: Every 15 minutes over 1 day
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, Defense Impairment, Conditional Access, authentication policy

**Detection hypothesis:** Creating, updating, or deleting a Conditional Access policy can weaken authentication enforcement, exclude targets, or create bypass conditions.

**ATT&CK mapping rationale:** Modifying Conditional Access is the defining behavior of T1556.009. A policy event is not inherently harmful; evaluate the policy delta and actor.

**Telemetry requirements:** Entra audit logs must be connected and retain dynamic initiator, target, and additional-detail fields.

**Surface note:** Policy evaluation effects appear in sign-in logs and should be correlated with audit changes and newly successful sessions.

#### KQL hunting starter:

```kql
AuditLogs
| where TimeGenerated >= ago(1d)
| extend NormalizedOperation = tolower(strcat(ActivityDisplayName, " ", OperationName))
| where NormalizedOperation contains "conditional access"
| where NormalizedOperation contains "add"
    or NormalizedOperation contains "update"
    or NormalizedOperation contains "delete"
| project TimeGenerated, ActivityDisplayName, OperationName, Result,
          ResultDescription, Identity, InitiatedBy, TargetResources,
          AdditionalDetails, LoggedByService, CorrelationId
| order by TimeGenerated desc
```

#### How it works:

The query searches both audit operation-name fields for Conditional Access and restricts results to create, update, or delete semantics while preserving dynamic change context.

#### Operationalization:

- **Entity mappings:** Map `Identity` to Account and extract the user or service principal from `InitiatedBy` when creating a scheduled rule.
- **Triage:** Compare old and new conditions, exclusions, grant controls, policy state, and target scope; confirm PIM activation and change approval; review sign-ins after the change.
- **Tuning and false positives:** Identity teams and deployment service principals make legitimate updates. Baseline approved identities and repositories while retaining unexpected manual changes.
- **Validation:** Modify and restore a disabled lab policy, then confirm audit naming and dynamic target-resource structure in the tenant.

#### Sources:

- [MITRE ATT&CK: T1556.009 Conditional Access Policies](https://attack.mitre.org/techniques/T1556/009/)
- [Microsoft Learn: AuditLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs)

### [[T1484.001]] - Group Policy Modification — Group Policy object or attribute changed

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0112-t1484-001-group-policy-object-change
> tactic_id:: TA0112
> tactic:: Defense Impairment
> technique_id:: T1484.001
> technique_name:: Group Policy Modification
> query_name:: Group Policy object or attribute changed
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Windows Security logs
> sentinel_tables:: SecurityEvent
> asim_schemas:: None
> data_connectors:: Windows Security Events via AMA
> required_columns:: TimeGenerated, EventID, Computer, SubjectAccount, SubjectUserName, SubjectDomainName, EventData, OperationType, Activity
> platforms:: Windows
> entity_mapping:: Host=Computer; Account=SubjectAccount
> lookback:: 1 day
> schedule:: Every 15 minutes over 1 day
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, Defense Impairment, Group Policy, Active Directory

**Detection hypothesis:** Directory-service changes to Group Policy containers can deploy settings that weaken security controls or alter authentication across many systems.

**ATT&CK mapping rationale:** Creating, modifying, or deleting GPO objects and attributes directly supports T1484.001. The event must be interpreted with the corresponding policy files and configuration delta.

**Telemetry requirements:** Domain controllers must enable Directory Service Changes auditing, collect relevant 5136, 5137, and 5141 events, and retain the event-specific XML in the string-valued `EventData` column.

**Surface note:** GPO file changes under SYSVOL and client-side application evidence require companion file, SMB, or endpoint telemetry.

#### KQL hunting starter:

```kql
SecurityEvent
| where TimeGenerated >= ago(1d)
| where EventID in (5136, 5137, 5141)
| extend ObjectDN = extract(@"<Data Name=""ObjectDN"">([\s\S]*?)</Data>", 1, EventData),
         ObjectClass = extract(@"<Data Name=""ObjectClass"">([\s\S]*?)</Data>", 1, EventData),
         AttributeLDAPDisplayName = extract(@"<Data Name=""AttributeLDAPDisplayName"">([\s\S]*?)</Data>", 1, EventData),
         AttributeValue = extract(@"<Data Name=""AttributeValue"">([\s\S]*?)</Data>", 1, EventData)
| where ObjectDN contains "CN=Policies,CN=System"
    or ObjectClass =~ "groupPolicyContainer"
| project TimeGenerated, EventID, Computer, SubjectAccount,
          SubjectUserName, SubjectDomainName, ObjectDN, ObjectClass,
          AttributeLDAPDisplayName, AttributeValue, OperationType, Activity
| order by TimeGenerated desc
```

#### How it works:

The query selects directory change events, extracts the object and attribute values from the string-valued event XML, and restricts the results to the Group Policy container path or class.

#### Operationalization:

- **Entity mappings:** Map `Computer` to Host and `SubjectAccount` to Account.
- **Triage:** Resolve the GPO GUID and display name, compare policy and SYSVOL versions, inspect modified settings, identify linked organizational units, validate the actor's change path, and review client application.
- **Tuning and false positives:** Policy administration is expected. Baseline deployment accounts and change windows, and prioritize security-sensitive attributes or unexpected manual actors.
- **Validation:** Change and revert a harmless setting in a lab GPO and confirm DC audit policy and field population.

#### Sources:

- [MITRE ATT&CK: T1484.001 Group Policy Modification](https://attack.mitre.org/techniques/T1484/001/)
- [Microsoft Learn: SecurityEvent table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent)
- [Microsoft Learn Windows security event 5136 - A directory service object was modified](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5136)
- [Microsoft Learn Windows security event 5137 - A directory service object was created](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5137)
- [Microsoft Learn Windows security event 5141 - A directory service object was deleted](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5141)

### [[T1688]] - Safe Mode Boot — Boot configuration changed to Safe Mode

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0112-t1688-safe-mode-boot-configuration
> tactic_id:: TA0112
> tactic:: Defense Impairment
> technique_id:: T1688
> technique_name:: Safe Mode Boot
> query_name:: Boot configuration changed to Safe Mode
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Defender XDR endpoint
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: TimeGenerated, DeviceId, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, ProcessIntegrityLevel, SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA256
> lookback:: 1 day
> schedule:: Every 1 hour over 1 day
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, Defense Impairment, Safe Mode, boot configuration

**Detection hypothesis:** Setting the Windows boot configuration to `safeboot` may prepare a restart into an environment where security tools and services do not load.

**ATT&CK mapping rationale:** Deliberately configuring Safe Mode boot to impair defenses directly aligns with T1688.

**Telemetry requirements:** Defender process events must capture elevated `bcdedit` commands before the restart.

**Surface note:** Sensor visibility may be reduced after reboot. Alerting and response should occur before the system leaves normal mode.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where TimeGenerated >= ago(1d)
| where FileName in~ ("bcdedit.exe", "cmd.exe", "powershell.exe", "pwsh.exe")
| extend NormalizedCommand = tolower(ProcessCommandLine)
| where NormalizedCommand contains "bcdedit"
    and NormalizedCommand contains "safeboot"
| project TimeGenerated, DeviceId, DeviceName, AccountName, FileName,
          FolderPath, ProcessCommandLine, ProcessIntegrityLevel, SHA256,
          InitiatingProcessFileName, InitiatingProcessCommandLine
| order by TimeGenerated desc
```

#### How it works:

The query selects direct or shell-hosted `bcdedit` execution and requires explicit Safe Mode syntax while preserving elevation and parent-process context.

#### Operationalization:

- **Entity mappings:** Map device to Host, account to Account, filename to Process, and SHA-256 to FileHash.
- **Triage:** Confirm current BCD and recovery configuration, actor and parent process, imminent reboot actions, maintenance context, and endpoint-control health; isolate if malicious intent is plausible.
- **Tuning and false positives:** Repair, imaging, recovery, and security testing can use these commands. Tune only controlled workflows with ticket and device scope.
- **Validation:** In an isolated disposable VM, test query matching without completing a reboot or persistently changing recovery settings.

#### Sources:

- [MITRE ATT&CK: T1688 Safe Mode Boot](https://attack.mitre.org/techniques/T1688/)
- [Microsoft Learn: DeviceProcessEvents table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceprocessevents)

### [[T1690]] - Prevent Command History Logging — Shell history disabled or redirected

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0112-t1690-prevent-shell-history
> tactic_id:: TA0112
> tactic:: Defense Impairment
> technique_id:: T1690
> technique_name:: Prevent Command History Logging
> query_name:: Shell history disabled or redirected
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Linux and macOS command logging
> sentinel_tables:: Syslog
> asim_schemas:: None
> data_connectors:: Syslog via AMA with command-audit source
> required_columns:: TimeGenerated, Computer, HostName, HostIP, ProcessName, ProcessID, SeverityLevel, SyslogMessage
> platforms:: Linux; macOS
> entity_mapping:: Host=Computer; IP=HostIP; Process=ProcessName
> lookback:: 7 days
> schedule:: Every 1 hour over 7 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, Defense Impairment, command history, conditional telemetry

**Detection hypothesis:** Commands that unset the history file, redirect it to `/dev/null`, disable shell history, or suppress command recording may intentionally prevent later review.

**ATT&CK mapping rationale:** Preventing command history from being recorded is the defining behavior of new technique T1690. Deleting existing histories is a distinct indicator-removal behavior.

**Telemetry requirements:** A command-audit source must forward shell commands into `Syslog`. Default syslog generally does not capture interactive shell commands, so this hunt is explicitly conditional.

**Surface note:** Off-host auditd, endpoint, or session-recording telemetry is preferred because local shell history is the control being impaired.

#### KQL hunting starter:

```kql
Syslog
| where TimeGenerated >= ago(7d)
| extend NormalizedMessage = tolower(SyslogMessage)
| where NormalizedMessage contains "unset histfile"
    or NormalizedMessage contains "histfile=/dev/null"
    or NormalizedMessage contains "histfile= /dev/null"
    or NormalizedMessage contains "set +o history"
    or NormalizedMessage contains "setopt no_hist_save"
    or NormalizedMessage contains "histsize=0"
    or NormalizedMessage contains "histfilesize=0"
    or (NormalizedMessage contains "set-psreadlineoption" and NormalizedMessage contains "historysavestyle savenothing")
    or NormalizedMessage contains "histcontrol=ignorespace"
    or (NormalizedMessage contains "ln -sf /dev/null" and NormalizedMessage contains "history")
| project TimeGenerated, Computer, HostName, HostIP, ProcessName,
          ProcessID, SeverityLevel, SyslogMessage
| order by TimeGenerated desc
```

#### How it works:

The query searches forwarded command or service messages for explicit environment, shell-option, and redirection patterns that prevent future history recording.

#### Operationalization:

- **Entity mappings:** Map `Computer` or `HostName` to Host, `HostIP` to IP, and `ProcessName` to Process.
- **Triage:** Identify the user and session, inspect parent login source and privilege changes, review commands from independent audit telemetry, confirm current shell configuration, and preserve session evidence.
- **Tuning and false positives:** Privacy-sensitive environments, ephemeral automation, and administrative scripts may disable history by policy. Document approved cases and monitor for deviations.
- **Validation:** Emit a harmless test command string through the configured command-audit source and verify the Syslog pipeline before relying on this hunt.

#### Sources:

- [MITRE ATT&CK: T1690 Prevent Command History Logging](https://attack.mitre.org/techniques/T1690/)
- [Microsoft Learn: Syslog table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/syslog)

### [[T1222.001]] - Windows Permissions — Windows object permissions changed

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0112-t1222-001-windows-object-permissions-changed
> tactic_id:: TA0112
> tactic:: Defense Impairment
> technique_id:: T1222.001
> technique_name:: Windows Permissions
> query_name:: Windows object permissions changed
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: WindowsEvent
> asim_schemas:: None
> data_connectors:: Windows Security Events via Azure Monitor Agent data collection rule
> required_columns:: TimeGenerated, Provider, EventID, Computer, EventData, EventRecordId
> platforms:: Windows
> entity_mapping:: Host=Computer; Account=SubjectAccount; Process=ProcessName; File=ObjectName
> lookback:: 1d
> schedule:: 30m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, defense-impairment, T1222.001, windows-event, permissions, acl, hunting

- **Detection hypothesis:** An unexpected discretionary access-control change on a file, directory, registry key, or token can deny defenders access or weaken protection around security controls and evidence.
- **ATT&CK mapping rationale:** Windows Security event 4670 records an object's permission change, the behavior covered by T1222.001 and placed in Defense Impairment in ATT&CK v19.2.
- **Telemetry requirements:** Event 4670 must be audited and collected from relevant hosts. Windows object auditing and appropriate SACL entries are prerequisites for file and registry coverage.
- **Surface note:** Event 4670 is conditional and does not fire for SACL-only changes. The event proves a permissions change but does not determine whether the new SDDL is weaker; old/new descriptor interpretation and object criticality are triage requirements.

#### KQL hunting starter:

```kql
let Lookback = 1d;
WindowsEvent
| where TimeGenerated >= ago(Lookback)
| where Provider =~ "Microsoft-Windows-Security-Auditing" and EventID == 4670
| extend SubjectUserSid = tostring(EventData.SubjectUserSid),
    SubjectUserName = tostring(EventData.SubjectUserName),
    SubjectDomainName = tostring(EventData.SubjectDomainName),
    SubjectLogonId = tostring(EventData.SubjectLogonId),
    ObjectServer = tostring(EventData.ObjectServer),
    ObjectType = tostring(EventData.ObjectType),
    ObjectName = tostring(EventData.ObjectName),
    HandleId = tostring(EventData.HandleId),
    ProcessId = tostring(EventData.ProcessId),
    ProcessName = tostring(EventData.ProcessName),
    OldSd = tostring(EventData.OldSd),
    NewSd = tostring(EventData.NewSd)
| where isnotempty(ObjectName) and isnotempty(NewSd) and OldSd != NewSd
| extend SubjectAccount = strcat(SubjectDomainName, "\\", SubjectUserName),
    AddedEveryoneAce = NewSd contains ";;;WD)" and OldSd !contains ";;;WD)",
    AddedAnonymousAce = NewSd contains ";;;AN)" and OldSd !contains ";;;AN)"
| project TimeGenerated, Computer, SubjectAccount, SubjectUserSid,
    SubjectLogonId, ObjectServer, ObjectType, ObjectName, ProcessName, ProcessId,
    HandleId, AddedEveryoneAce, AddedAnonymousAce, OldSd, NewSd, EventRecordId
| order by AddedEveryoneAce desc, AddedAnonymousAce desc, TimeGenerated desc
```

#### How it works:

- Selects the dedicated Windows permission-change event and parses actor, object, process, and old/new SDDL from dynamic event data.
- Retains every observed descriptor change while adding prioritization flags when Everyone or Anonymous ACEs newly appear.
- Avoids claiming that a string-level ACE observation proves effective access; the complete descriptors remain available for proper SDDL analysis.

#### Operationalization:

- **Entity mappings:** Map host, subject account, process, and affected file or registry object.
- **Triage:** Decode both SDDL values, identify added/removed allow and deny ACEs, correlate process ID and logon ID with process/logon events, and verify the object's security relevance and authorized change context.
- **Tuning and false positives:** Baseline installers, policy deployment, backup agents, and administrator workflows by object path, process signer, actor, and approved window. Prioritize EDR, logging, policy, credential, and evidence locations.
- **Validation:** Change and restore a test file ACL with auditing enabled, verify the tenant's exact `EventData` keys, and confirm that SACL-only changes behave as documented.

#### Sources:

- [MITRE ATT&CK T1222.001 - Windows Permissions](https://attack.mitre.org/techniques/T1222/001/)
- [Microsoft Windows event 4670 reference](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4670)
- [Azure Monitor WindowsEvent table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/windowsevent)

### [[T1553.004]] - Install Root Certificate — Root certificate trust-store key created or modified

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0112-t1553-004-root-certificate-store-modified
> tactic_id:: TA0112
> tactic:: Defense Impairment
> technique_id:: T1553.004
> technique_name:: Install Root Certificate
> query_name:: Root certificate trust-store key created or modified
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceRegistryEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, PreviousRegistryValueName, PreviousRegistryValueData, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessSHA1
> platforms:: Windows
> entity_mapping:: Device=DeviceId/DeviceName; Account=InitiatingProcessAccountName; Process=InitiatingProcessFileName; RegistryKey=RegistryKey; FileHash=InitiatingProcessSHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, defense-impairment, T1553.004, defender-xdr, root-certificate, trust-store, hunting

- **Detection hypothesis:** Creation or modification beneath a Windows Root certificate-store registry path can establish a new trust anchor for malicious code or interception certificates.
- **ATT&CK mapping rationale:** Adding a root certificate to alter system trust is the behavior described by T1553.004; this hunt observes the backing Root-store registry mutation directly.
- **Telemetry requirements:** Defender for Endpoint registry events with initiating-process details and coverage of both machine and per-user SystemCertificates stores.
- **Surface note:** Registry telemetry identifies a Root-store mutation, not the certificate's trustworthiness or whether installation completed. Group Policy, enterprise PKI, security products, and application installers legitimately manage this path.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceRegistryEvents
| where Timestamp >= ago(Lookback)
| where ActionType in~ ("RegistryKeyCreated", "RegistryValueSet")
| extend NormalizedKey = tolower(RegistryKey)
| where NormalizedKey contains @"\software\microsoft\systemcertificates\root\certificates\"
| extend CertificateThumbprint = extract(@"(?i)\\certificates\\([^\\]+)", 1, RegistryKey)
| project Timestamp, DeviceId, DeviceName, ActionType, RegistryKey,
    CertificateThumbprint, RegistryValueName, RegistryValueData,
    PreviousRegistryValueName, PreviousRegistryValueData,
    InitiatingProcessAccountName, InitiatingProcessFileName,
    InitiatingProcessCommandLine, InitiatingProcessSHA1
| order by Timestamp desc
```

#### How it works:

- Requires a key-creation or value-set action below the Windows Root certificate store rather than matching certificate-tool command text.
- Extracts the store subkey, normally a certificate thumbprint, for inventory and certificate correlation.
- Preserves old/new registry values and the responsible process, account, command, and hash.

#### Operationalization:

- **Entity mappings:** Map device, initiating account/process/hash, and registry key; enrich the extracted thumbprint as a certificate artifact.
- **Triage:** Export and inspect the certificate, validate subject, issuer, thumbprint, validity, key usage, deployment source, and scope; review process ancestry and network/TLS activity after installation.
- **Tuning and false positives:** Baseline enterprise PKI deployment, Group Policy, browser/security agents, and approved installers by thumbprint, signer, management parent, and rollout window. Never allowlist the entire Root path.
- **Validation:** Install and remove a controlled test root in a lab device and confirm action types, registry path normalization, thumbprint extraction, and user-versus-machine store coverage.

#### Sources:

- [MITRE ATT&CK T1553.004 - Install Root Certificate](https://attack.mitre.org/techniques/T1553/004/)
- [Microsoft Defender XDR DeviceRegistryEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceregistryevents-table)

### [[T1578.003]] - Delete Cloud Instance — Successful Azure compute instance deletion

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0112-t1578-003-azure-compute-instance-deletion
> tactic_id:: TA0112
> tactic:: Defense Impairment
> technique_id:: T1578.003
> technique_name:: Delete Cloud Instance
> query_name:: Successful Azure compute instance deletion
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: AzureActivity
> asim_schemas:: None
> data_connectors:: Azure Activity
> required_columns:: TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceId, ResourceGroup, SubscriptionId, CorrelationId, Claims_d, Authorization_d, Properties_d
> platforms:: Microsoft Azure
> entity_mapping:: Account=Caller; IP=CallerIpAddress; CloudResource=ResourceId
> lookback:: 1d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, defense-impairment, T1578.003, azure-activity, virtual-machine, deletion, hunting

- **Detection hypothesis:** An unexpected successful deletion of an Azure virtual machine or virtual-machine-scale-set instance can remove defensive infrastructure, evidence, or protected workloads.
- **ATT&CK mapping rationale:** The Azure Resource Manager delete operation is direct control-plane evidence of the cloud-instance deletion described by T1578.003.
- **Telemetry requirements:** Subscription Activity Logs must be available in `AzureActivity` with administrative operation status, caller, claims, authorization, and resource identifiers.
- **Surface note:** This Azure-specific hunt does not cover deletes in other cloud providers, resource types such as container instances, or data-plane destruction. Authorized autoscaling and infrastructure-as-code teardown are common benign causes.

#### KQL hunting starter:

```kql
let Lookback = 1d;
AzureActivity
| where TimeGenerated >= ago(Lookback)
| where OperationNameValue in~ (
    "MICROSOFT.COMPUTE/VIRTUALMACHINES/DELETE",
    "MICROSOFT.COMPUTE/VIRTUALMACHINESCALESETS/VIRTUALMACHINES/DELETE")
| where ActivityStatusValue in~ ("Success", "Succeeded")
| extend AuthorizationAction = tostring(Authorization_d.action),
    AuthorizationScope = tostring(Authorization_d.scope),
    CallerObjectId = tostring(Claims_d.oid),
    CallerAppId = tostring(Claims_d.appid)
| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller,
    CallerObjectId, CallerAppId, CallerIpAddress, ResourceId, ResourceGroup,
    SubscriptionId, AuthorizationAction, AuthorizationScope, CorrelationId,
    Properties_d
| order by TimeGenerated desc
```

#### How it works:

- Filters to the exact Azure Resource Manager operations for deleting standalone VM and scale-set VM instances.
- Requires a terminal success state and extracts caller object/application IDs plus authorization action and scope.
- Returns immutable resource and correlation identifiers for linking the delete to initiating and follow-up Activity Log records.

#### Operationalization:

- **Entity mappings:** Map caller account/application, source IP, and deleted cloud resource.
- **Triage:** Confirm change authorization, resolve caller and role assignment, inspect correlated operations and sign-ins, determine whether snapshots or backups survive, and assess whether monitoring or evidence resided on the instance.
- **Tuning and false positives:** Baseline autoscale, ephemeral build environments, disaster-recovery tests, and infrastructure-as-code service principals by resource scope and approved window; prioritize deletions by human or first-seen identities.
- **Validation:** Delete a disposable test VM through an approved workflow and verify the exact operation/status values, claims population, event latency, and correlation ID before scheduling.

#### Sources:

- [MITRE ATT&CK T1578.003 - Delete Cloud Instance](https://attack.mitre.org/techniques/T1578/003/)
- [Azure Monitor AzureActivity table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azureactivity)

### [[T1685.006]] - Clear Linux or Mac System Logs — Linux or macOS system log files deleted

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0112-t1685-006-unix-system-log-files-deleted
> tactic_id:: TA0112
> tactic:: Defense Impairment
> technique_id:: T1685.006
> technique_name:: Clear Linux or Mac System Logs
> query_name:: Linux or macOS system log files deleted
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceFileEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, FileName, FolderPath, SHA1, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessSHA1, InitiatingProcessParentFileName
> platforms:: Linux, macOS
> entity_mapping:: Device=DeviceId/DeviceName; Account=InitiatingProcessAccountName; Process=InitiatingProcessFileName; File=FolderPath/FileName; FileHash=InitiatingProcessSHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, defense-impairment, T1685.006, defender-xdr, linux, macos, log-deletion, hunting

- **Detection hypothesis:** Deletion of files beneath Linux system-log or macOS legacy/unified-log locations by an unexpected process can impair investigation and monitoring.
- **ATT&CK mapping rationale:** A `FileDeleted` event on an operating-system log artifact is direct filesystem evidence of the log-clearing behavior defined by T1685.006.
- **Telemetry requirements:** Defender for Endpoint file-event coverage on Linux or macOS, including delete actions and initiating-process context for protected log paths.
- **Surface note:** The hunt sees file deletions only. Truncation, journal APIs, in-memory clearing, retention changes, and unsupported filesystem activity need complementary process, auditd, or unified-log telemetry.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceFileEvents
| where Timestamp >= ago(Lookback)
| where ActionType =~ "FileDeleted"
| where FolderPath == "/var/log" or FolderPath startswith "/var/log/"
    or FolderPath == "/private/var/log" or FolderPath startswith "/private/var/log/"
    or FolderPath == "/var/db/diagnostics" or FolderPath startswith "/var/db/diagnostics/"
    or FolderPath == "/private/var/db/diagnostics" or FolderPath startswith "/private/var/db/diagnostics/"
    or FolderPath == "/var/db/uuidtext" or FolderPath startswith "/var/db/uuidtext/"
    or FolderPath == "/private/var/db/uuidtext" or FolderPath startswith "/private/var/db/uuidtext/"
| project Timestamp, DeviceId, DeviceName, ActionType, FolderPath, FileName,
    SHA1, InitiatingProcessAccountName, InitiatingProcessFileName,
    InitiatingProcessCommandLine, InitiatingProcessSHA1,
    InitiatingProcessParentFileName
| order by Timestamp desc
```

#### How it works:

- Requires Defender's file-deletion action and canonical Linux or macOS system-log directory prefixes.
- Includes macOS unified-log data and UUID-text stores in addition to traditional `/var/log` files.
- Returns the responsible account, process, command, parent, and hash without inferring deletion from shell keywords.

#### Operationalization:

- **Entity mappings:** Map device, initiating account/process/hash, and deleted file.
- **Triage:** Determine file purpose and retention state, inspect the process tree and login source, recover off-host copies, review nearby service stops or logging-policy changes, and assess gaps in dependent detections.
- **Tuning and false positives:** Baseline `logrotate`, journald, unified-log maintenance, package operations, and endpoint-management agents by signed executable, path, schedule, and expected file pattern. Prioritize nonstandard tools and bulk deletions.
- **Validation:** Delete a disposable test log file through both expected rotation and an interactive process, then confirm ActionType and path coverage on each supported operating system.

#### Sources:

- [MITRE ATT&CK T1685.006 - Clear Linux or Mac System Logs](https://attack.mitre.org/techniques/T1685/006/)
- [Microsoft Defender XDR DeviceFileEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table)

### [[T1556.007]] - Hybrid Identity — Federated domain authentication settings changed

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0112-t1556-007-federated-domain-settings
> tactic_id:: TA0112
> tactic:: Defense Impairment
> technique_id:: T1556.007
> technique_name:: Hybrid Identity
> query_name:: Federated domain authentication settings changed
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: AuditLogs
> asim_schemas:: AuditEvent concept; raw table used
> data_connectors:: Microsoft Entra ID
> required_columns:: TimeGenerated, ActivityDisplayName, Result, InitiatedBy, TargetResources, CorrelationId, LoggedByService
> platforms:: Microsoft Entra ID, Identity Provider
> entity_mapping:: Account=InitiatorUser; IP=InitiatorIP; CloudApplication=InitiatorApp
> lookback:: 2h
> schedule:: 1h
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, defense-impairment, persistence, T1556.007, entra-id, federation, hybrid-identity, hunting

- **Detection hypothesis:** A successful change to domain federation or authentication settings can redirect or weaken trust in a hybrid identity environment.
- **ATT&CK mapping rationale:** Microsoft's federation-setting and domain-authentication audit operations are direct configuration evidence for the hybrid authentication-process modification in T1556.007.
- **Telemetry requirements:** Entra audit logs with successful operation names, initiator details, target resources, modified properties, and correlation identifiers.
- **Surface note:** Entra Connect, federation migration, signing-certificate rollover, and emergency repair are legitimate. Audit evidence proves a configuration change, not a malicious federation backdoor.

#### KQL hunting starter:

```kql
let Lookback = 2h;
AuditLogs
| where TimeGenerated >= ago(Lookback)
| where Result =~ "success"
| where ActivityDisplayName in~ (
    "Set federation settings on domain",
    "Set domain authentication")
| extend InitiatorUser = tostring(InitiatedBy.user.userPrincipalName),
    InitiatorApp = tostring(InitiatedBy.app.displayName),
    InitiatorIP = coalesce(
        tostring(InitiatedBy.user.ipAddress),
        tostring(InitiatedBy.app.ipAddress))
| mv-expand TargetResource = TargetResources limit 100
| mv-expand ModifiedProperty = TargetResource.modifiedProperties limit 100
| extend TargetName = tostring(TargetResource.displayName),
    TargetId = tostring(TargetResource.id),
    TargetType = tostring(TargetResource.type),
    PropertyName = tostring(ModifiedProperty.displayName),
    OldValue = tostring(ModifiedProperty.oldValue),
    NewValue = tostring(ModifiedProperty.newValue)
| project TimeGenerated, ActivityDisplayName, InitiatorUser, InitiatorApp,
    InitiatorIP, TargetName, TargetId, TargetType, PropertyName,
    OldValue, NewValue, LoggedByService, CorrelationId
| order by TimeGenerated desc
```

#### How it works:

- Uses Microsoft's exact Entra federation and domain-authentication audit operation names.
- Expands target resources and modified properties into scalar old/new configuration fields.
- Preserves user/application initiator, source IP, service, target, and correlation ID.

#### Operationalization:

- **Entity mappings:** Map initiator user/application and source IP; retain target domain identifiers.
- **Triage:** Validate change control, compare issuer URI, signing certificate, passive/active authentication endpoints and protocol, inspect initiator sign-ins, and review subsequent token use.
- **Tuning and false positives:** Baseline Entra Connect, approved federation administrators, certificate rollover automation, migration windows, and emergency recovery procedures.
- **Validation:** Change and restore a federation setting in an isolated test tenant and confirm exact activity names, success values, modified-property serialization, and initiator attribution.

#### Sources:

- [MITRE ATT&CK T1556.007 - Hybrid Identity](https://attack.mitre.org/techniques/T1556/007/)
- [Azure Monitor AuditLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs)
- [Microsoft Entra - Monitor changes to federation configuration](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-monitor-federation-changes)

### [[T1556.002]] - Password Filter DLL — LSA notification package change followed by an LSASS DLL load

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0112-t1556-002-password-filter-lsass-load
> tactic_id:: TA0112
> tactic:: Defense Impairment
> technique_id:: T1556.002
> technique_name:: Password Filter DLL
> query_name:: LSA notification package change followed by an LSASS DLL load
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender tables DeviceRegistryEvents, DeviceImageLoadEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, PreviousRegistryValueData, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessSHA1, FileName, FolderPath, SHA1, InitiatingProcessId
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=RegistryActor; Process=LoadingProcess; File=LoadedDll; FileHash=LoadedSHA1
> lookback:: 14d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, defense-impairment, persistence, credential-access, T1556.002, defender-xdr, lsass, password-filter, hunting

- **Detection hypothesis:** Adding an LSA Notification Packages value and subsequently loading the named DLL into LSASS can install a password filter capable of observing password changes.
- **ATT&CK mapping rationale:** The registry configuration plus LSASS module load is direct, correlated evidence of the password-filter mechanism described by T1556.002.
- **Telemetry requirements:** Defender registry value events and image-load coverage for LSASS with filenames, paths, hashes, process identity, and matching device IDs.
- **Surface note:** LSASS image-load coverage can vary with sensor and protected-process configuration. Notification Packages is a multi-string, package names may omit the .dll suffix, and loading may wait for restart.

#### KQL hunting starter:

```kql
let Lookback = 14d;
let NotificationPackageChanges =
    DeviceRegistryEvents
    | where Timestamp >= ago(Lookback)
    | where ActionType =~ "RegistryValueSet"
    | where RegistryKey endswith @"\SYSTEM\CurrentControlSet\Control\Lsa"
    | where RegistryValueName =~ "Notification Packages"
    | project RegistryTimestamp=Timestamp, DeviceId,
        RegistryDeviceName=DeviceName, NewPackages=tolower(RegistryValueData),
        PreviousPackages=PreviousRegistryValueData,
        RegistryActor=InitiatingProcessAccountName,
        RegistryProcess=InitiatingProcessFileName,
        RegistryCommand=InitiatingProcessCommandLine,
        RegistryProcessSHA1=InitiatingProcessSHA1;
let LsassLoads =
    DeviceImageLoadEvents
    | where Timestamp >= ago(Lookback)
    | where InitiatingProcessFileName =~ "lsass.exe"
    | extend PackageName = tolower(replace_regex(FileName, @"(?i)\.dll$", ""))
    | where isnotempty(PackageName)
    | project LoadTimestamp=Timestamp, DeviceId,
        LoadDeviceName=DeviceName, LoadedDll=FileName,
        LoadedFolder=FolderPath, LoadedSHA1=SHA1, PackageName,
        LoadingProcess=InitiatingProcessFileName,
        LoadingProcessId=InitiatingProcessId;
NotificationPackageChanges
| join kind=inner LsassLoads on DeviceId
| where LoadTimestamp between (RegistryTimestamp .. RegistryTimestamp + 7d)
| where NewPackages contains PackageName
| project Timestamp=LoadTimestamp, DeviceId,
    DeviceName=coalesce(RegistryDeviceName, LoadDeviceName),
    RegistryTimestamp, RegistryActor, RegistryProcess, RegistryCommand,
    RegistryProcessSHA1, PreviousPackages, NewPackages, PackageName,
    LoadedDll, LoadedFolder, LoadedSHA1, LoadingProcess, LoadingProcessId
| order by Timestamp desc
```

#### How it works:

- Requires an actual write to the LSA Notification Packages value.
- Normalizes loaded DLL names by removing .dll and joins later LSASS image loads on device.
- Keeps only loads whose package basename appears in the newly written multi-string value.

#### Operationalization:

- **Entity mappings:** Map device, registry actor/process/hash, LSASS process, loaded file, and loaded hash.
- **Triage:** Compare old/new package lists, validate the DLL signer and installation source, retrieve the binary, inspect service/reboot timing, and review password changes and credential use after loading.
- **Tuning and false positives:** Password-policy, identity, and endpoint-security products legitimately install filters. Allowlist only verified publisher, hash, package, path, deployment source, and change window.
- **Validation:** Install and remove a benign password-filter package in an isolated domain lab, restart as required, and verify registry serialization, DLL basename matching, and LSASS image-load coverage.

#### Sources:

- [MITRE ATT&CK T1556.002 - Password Filter DLL](https://attack.mitre.org/techniques/T1556/002/)
- [Microsoft Defender XDR DeviceRegistryEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceregistryevents-table)
- [Microsoft Defender XDR DeviceImageLoadEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceimageloadevents-table)
- [Microsoft Learn - Password filter programming considerations](https://learn.microsoft.com/en-us/windows/win32/secmgmt/password-filter-programming-considerations)

### [[T1666]] - Modify Cloud Resource Hierarchy — Azure resource or subscription hierarchy changed

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0112-t1666-azure-resource-hierarchy-change
> tactic_id:: TA0112
> tactic:: Defense Impairment
> technique_id:: T1666
> technique_name:: Modify Cloud Resource Hierarchy
> query_name:: Azure resource or subscription hierarchy changed
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: AzureActivity
> asim_schemas:: AuditEvent concept; raw table used
> data_connectors:: Azure Activity
> required_columns:: TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceId, ResourceGroup, SubscriptionId, CorrelationId, Properties_d, Authorization_d
> platforms:: Microsoft Azure
> entity_mapping:: Account=Caller; IP=CallerIpAddress; AzureResource=ResourceId
> lookback:: 30m
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, defense-impairment, T1666, azure-activity, management-group, resource-move, hunting

- **Detection hypothesis:** Moving resources or attaching/removing subscriptions in the management-group hierarchy can change inherited policy, logging, access, and defensive control scope.
- **ATT&CK mapping rationale:** The selected Azure Resource Manager operations directly modify resource or subscription hierarchy, the cloud control-plane behavior defined by T1666.
- **Telemetry requirements:** Subscription Activity Logs in AzureActivity with canonical operation name, final status, caller, source IP, resource identifiers, authorization, properties, and correlation ID.
- **Surface note:** Reorganizations, migrations, landing-zone automation, and infrastructure-as-code routinely perform hierarchy changes. Properties_d must be retained to resolve source and destination scope.

#### KQL hunting starter:

```kql
let Lookback = 30m;
AzureActivity
| where TimeGenerated >= ago(Lookback)
| where OperationNameValue in~ (
    "MICROSOFT.RESOURCES/SUBSCRIPTIONS/RESOURCEGROUPS/MOVERESOURCES/ACTION",
    "MICROSOFT.MANAGEMENT/MANAGEMENTGROUPS/SUBSCRIPTIONS/WRITE",
    "MICROSOFT.MANAGEMENT/MANAGEMENTGROUPS/SUBSCRIPTIONS/DELETE")
| where ActivityStatusValue in~ ("Success", "Succeeded")
| extend HierarchyAction = case(
        OperationNameValue endswith "/MOVERESOURCES/ACTION", "Move resources",
        OperationNameValue endswith "/SUBSCRIPTIONS/WRITE", "Attach subscription",
        "Remove subscription"),
    OperationProperties = tostring(Properties_d),
    Authorization = tostring(Authorization_d)
| project TimeGenerated, HierarchyAction, OperationNameValue,
    ActivityStatusValue, Caller, CallerIpAddress, ResourceId,
    ResourceGroup, SubscriptionId, OperationProperties, Authorization,
    CorrelationId
| order by TimeGenerated desc
```

#### How it works:

- Uses exact Azure provider-operation identifiers for resource moves and management-group subscription attachment/removal.
- Requires a successful final status and labels the hierarchy action.
- Returns caller, IP, subscription, resource, property payload, authorization, and correlation ID as scalar investigation fields.

#### Operationalization:

- **Entity mappings:** Map caller account, source IP, and affected cloud resource.
- **Triage:** Parse source/destination scopes from properties, compare inherited policy and RBAC before/after, validate approval, inspect caller authentication, and identify monitoring gaps introduced by the move.
- **Tuning and false positives:** Baseline landing-zone deployment identities, approved migration tooling, maintenance windows, and known source/destination management groups.
- **Validation:** Move a disposable lab resource and attach/remove a test subscription through approved workflows; confirm exact operation names, status values, payload shape, and Activity Log latency.

#### Sources:

- [MITRE ATT&CK T1666 - Modify Cloud Resource Hierarchy](https://attack.mitre.org/techniques/T1666/)
- [Azure Monitor AzureActivity table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azureactivity)
- [Microsoft Learn - Azure resource provider operations](https://learn.microsoft.com/en-us/azure/role-based-access-control/resource-provider-operations)

### [[T1553.005]] - Mark-of-the-Web Bypass — Zone.Identifier stream removed from a file

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0112-t1553-005-zone-identifier-removal
> tactic_id:: TA0112
> tactic:: Defense Impairment
> technique_id:: T1553.005
> technique_name:: Mark-of-the-Web Bypass
> query_name:: Zone.Identifier stream removed from a file
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender tables DeviceFileEvents, DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, FileName, FolderPath, ProcessCommandLine, ProcessId, AccountName, SHA1, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessSHA1, InitiatingProcessParentFileName
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=Actor; Process=ProcessName; File=TargetArtifact; FileHash=ProcessSHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, defense-impairment, T1553.005, defender-xdr, motw, zone-identifier, hunting

- **Detection hypothesis:** Deleting a file's Zone.Identifier alternate data stream, or invoking an exact utility form that removes it, can prevent Windows reputation and attachment controls from treating the file as internet-originated.
- **ATT&CK mapping rationale:** Direct alternate-data-stream deletion and explicit Unblock-File, stream deletion, or Streams removal commands implement the Mark-of-the-Web bypass in T1553.005.
- **Telemetry requirements:** Defender file events that preserve alternate-stream names and process events with complete command lines and initiating-process context.
- **Surface note:** Alternate data stream deletion is not emitted consistently across sensors and filesystems; command evidence shows intent, not successful removal. Trusted deployment and developer workflows commonly unblock files.

#### KQL hunting starter:

```kql
let Lookback = 7d;
let StreamDeletionEvidence =
    DeviceFileEvents
    | where Timestamp >= ago(Lookback)
    | where ActionType =~ "FileDeleted"
    | where FileName endswith ":Zone.Identifier"
        or FolderPath endswith ":Zone.Identifier"
    | project Timestamp, DeviceId, DeviceName,
        EvidenceType="Zone.Identifier stream deletion",
        Actor=InitiatingProcessAccountName,
        ProcessName=InitiatingProcessFileName,
        ProcessCommandLine=InitiatingProcessCommandLine,
        ProcessId=InitiatingProcessId,
        ProcessSHA1=InitiatingProcessSHA1,
        TargetArtifact=iff(
            FileName endswith ":Zone.Identifier",
            strcat(FolderPath, "\\", FileName),
            FolderPath),
        ParentProcess=InitiatingProcessParentFileName;
let ExplicitRemovalCommands =
    DeviceProcessEvents
    | where Timestamp >= ago(Lookback)
    | extend NormalizedCommand = tolower(ProcessCommandLine)
    | where (FileName in~ ("powershell.exe", "pwsh.exe", "powershell", "pwsh")
            and (NormalizedCommand contains "unblock-file"
                or (NormalizedCommand contains "zone.identifier"
                    and NormalizedCommand contains "-stream")))
        or (FileName =~ "streams.exe"
            and NormalizedCommand matches regex @"(?i)(^|\s)-d(\s|$)")
        or (FileName =~ "cmd.exe"
            and NormalizedCommand contains ":zone.identifier"
            and NormalizedCommand matches regex @"(?i)\bdel\b")
    | project Timestamp, DeviceId, DeviceName,
        EvidenceType="Explicit MOTW-removal command", Actor=AccountName,
        ProcessName=FileName, ProcessCommandLine, ProcessId,
        ProcessSHA1=SHA1, TargetArtifact=ProcessCommandLine,
        ParentProcess=InitiatingProcessFileName;
union StreamDeletionEvidence, ExplicitRemovalCommands
| project Timestamp, DeviceId, DeviceName, EvidenceType, Actor,
    ProcessName, ProcessCommandLine, ProcessId, ProcessSHA1,
    TargetArtifact, ParentProcess
| order by Timestamp desc
```

#### How it works:

- First captures direct deletion of the Zone.Identifier alternate data stream when the sensor emits it.
- Adds exact PowerShell, Streams, and Cmd command forms that remove or unblock the stream.
- Normalizes both sources into scalar actor, process, target, hash, parent, and evidence-type fields.

#### Operationalization:

- **Entity mappings:** Map device, actor, removal process/hash, and target artifact.
- **Triage:** Verify whether the stream existed and was removed, identify file origin and signer, inspect the parent process and user action, and correlate subsequent execution and reputation-control decisions.
- **Tuning and false positives:** Baseline software packaging, developer builds, administrative unblock workflows, archive extraction, and trusted deployment tools by signer, path, parent, account, and target publisher.
- **Validation:** Download a harmless marked test file, remove its stream with each supported method in a lab, and compare file-event evidence, command capture, stream state, and subsequent execution.

#### Sources:

- [MITRE ATT&CK T1553.005 - Mark-of-the-Web Bypass](https://attack.mitre.org/techniques/T1553/005/)
- [Microsoft Defender XDR DeviceFileEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft Learn - Unblock-File](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/unblock-file)

### [[T1222.002]] - Linux and Mac Permissions — Chmod grants world-write or set-ID permissions

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0112-t1222-002-chmod-risky-permissions
> tactic_id:: TA0112
> tactic:: Defense Impairment
> technique_id:: T1222.002
> technique_name:: Linux and Mac Permissions
> query_name:: Chmod grants world-write or set-ID permissions
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Linux; macOS
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, defense-impairment, T1222.002, defender-xdr, chmod, permissions, setuid, hunting

- **Detection hypothesis:** Chmod commands that make an object world-writable or add set-user-ID/set-group-ID bits can weaken filesystem controls or make a staged executable run with another identity.
- **ATT&CK mapping rationale:** The exact permission-changing utility and explicit risky modes are direct command evidence for Linux and Mac Permissions under T1222.002.
- **Telemetry requirements:** Defender for Endpoint process creation on Linux and macOS with complete command lines, actor identity, binary hash, and parent process.
- **Surface note:** The command shows intent, not the pre-change mode, target ownership, filesystem result, or later execution. Symbolic links, APIs, language runtimes, ACL tools, and chown-only changes require complementary file and audit telemetry.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName in~ ("chmod", "chmod.bin")
| extend NormalizedCommand = tolower(ProcessCommandLine)
| extend WorldWritable = NormalizedCommand matches regex @"(^|\s)(0?666|0?777)(\s|$)"
        or NormalizedCommand contains "a+w"
        or NormalizedCommand contains "o+w",
    SetId = NormalizedCommand contains "u+s"
        or NormalizedCommand contains "g+s"
        or NormalizedCommand matches regex @"(^|\s)[2467][0-7]{3}(\s|$)"
| where WorldWritable or SetId
| extend PermissionSignal = case(
    WorldWritable and SetId, "world-write and set-ID",
    WorldWritable, "world-write",
    "set-ID")
| project Timestamp, DeviceId, DeviceName, AccountName, AccountSid,
    FileName, FolderPath, ProcessCommandLine, PermissionSignal,
    ProcessId, ProcessIntegrityLevel, SHA1, InitiatingProcessFileName,
    InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Selects Chmod and recognizes explicit 666/777 world-write modes and symbolic `a+w` or `o+w` changes.
- Separately recognizes symbolic set-ID additions and numeric modes carrying setuid/setgid bits.
- Labels the permission signal and preserves actor, integrity, hash, and ancestry evidence.

#### Operationalization:

- **Entity mappings:** Map device, actor, Chmod process, and process hash; parse the command for target-path leads during triage.
- **Triage:** Resolve every target safely, compare current and previous mode/owner where available, inspect file signer/content and mount semantics, reconstruct parent and login source, and review later execution or replacement.
- **Tuning and false positives:** Package installers, build systems, containers, shared directories, and administrative scripts can set these modes. Tune exact path, package/signature, parent, account, host role, and deployment window.
- **Validation:** Apply and restore risky modes on harmless files in isolated Linux and macOS devices; verify command capture, mode parsing, symlink behavior, and any companion file/audit events.

#### Sources:

- [MITRE ATT&CK T1222.002 - Linux and Mac Permissions](https://attack.mitre.org/techniques/T1222/002/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### [[T1553.006]] - Code Signing Policy Modification — Commands disable code-signing enforcement

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0112-t1553-006-disable-code-signing-policy
> tactic_id:: TA0112
> tactic:: Defense Impairment
> technique_id:: T1553.006
> technique_name:: Code Signing Policy Modification
> query_name:: Commands disable code-signing enforcement
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel, ProcessTokenElevation, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Windows; macOS
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, defense-impairment, T1553.006, defender-xdr, code-integrity, gatekeeper, bcdedit, hunting

- **Detection hypothesis:** Commands that enable Windows test signing, disable Windows integrity checks, or globally disable macOS assessment can allow unsigned or untrusted code to run.
- **ATT&CK mapping rationale:** The selected utilities and exact enforcement-disabling arguments directly implement Code Signing Policy Modification in T1553.006.
- **Telemetry requirements:** Defender process events with full command lines, platform coverage, actor, privilege/token, image hash, and parent process.
- **Surface note:** Command evidence does not prove the setting changed, persisted across restart, or affected a later execution. MDM profiles, registry/API changes, recovery-mode operations, and per-file trust changes need separate telemetry.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| extend NormalizedCommand = tolower(ProcessCommandLine)
| extend WindowsTestSigning = FileName =~ "bcdedit.exe"
        and NormalizedCommand contains "testsigning"
        and NormalizedCommand matches regex @"\s(on|yes)(\s|$)",
    WindowsIntegrityOff = FileName =~ "bcdedit.exe"
        and NormalizedCommand contains "nointegritychecks"
        and NormalizedCommand matches regex @"\s(on|yes)(\s|$)",
    MacAssessmentOff = FileName =~ "spctl"
        and (NormalizedCommand contains "--master-disable"
            or NormalizedCommand contains "--global-disable")
| where WindowsTestSigning or WindowsIntegrityOff or MacAssessmentOff
| extend PolicyChange = case(
    WindowsTestSigning, "Windows test signing enabled",
    WindowsIntegrityOff, "Windows integrity checks disabled",
    "macOS assessment disabled")
| project Timestamp, DeviceId, DeviceName, AccountName, AccountSid,
    FileName, FolderPath, ProcessCommandLine, PolicyChange, ProcessId,
    ProcessIntegrityLevel, ProcessTokenElevation, SHA1,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Requires Bcdedit with a specific code-integrity setting and an enabling value, or Spctl with a global-disable switch.
- Labels the affected enforcement path without relying on generic words such as policy or signature.
- Retains actor, privilege, token, image/hash, and parent fields for validation.

#### Operationalization:

- **Entity mappings:** Map device, actor, policy utility, and process hash.
- **Triage:** Verify current boot or assessment state with trusted tooling, inspect restart and subsequent execution, validate actor/change approval, review parent and source login, and hunt for unsigned drivers, kernels, applications, or persistence.
- **Tuning and false positives:** Driver development, laboratory signing, troubleshooting, and sanctioned security testing can modify these settings. Tune tightly by dedicated device group, operator, parent, ticket, and expiry window.
- **Validation:** Change and immediately restore each setting on isolated Windows and macOS test devices; compare attempted, denied, successful, restart-dependent, and subsequent execution telemetry.

#### Sources:

- [MITRE ATT&CK T1553.006 - Code Signing Policy Modification](https://attack.mitre.org/techniques/T1553/006/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft Learn - BCDEdit options reference](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/bcdedit--set)

### [[T1686.002]] - Network Device Firewall — Network-device CLI removes or disables firewall policy

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0112-t1686-002-network-device-firewall-disable
> tactic_id:: TA0112
> tactic:: Defense Impairment
> technique_id:: T1686.002
> technique_name:: Network Device Firewall
> query_name:: Network-device CLI removes or disables firewall policy
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); network-device command audit
> sentinel_tables:: Syslog
> asim_schemas:: None
> data_connectors:: Syslog via Azure Monitor Agent
> required_columns:: TimeGenerated, Computer, HostName, HostIP, ProcessName, ProcessID, Facility, SeverityLevel, SyslogMessage
> platforms:: Network Devices
> entity_mapping:: Host=Computer; IP=HostIP; Process=ProcessName
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, defense-impairment, T1686.002, sentinel, syslog, network-device, firewall, hunting

- **Detection hypothesis:** A command-accounting event containing a vendor CLI form that removes an access list, deletes a security policy, or disables a firewall can indicate deliberate impairment of a network enforcement device.
- **ATT&CK mapping rationale:** The hunt requires explicit firewall-policy removal or disable syntax, which is direct command evidence for Network Device Firewall under T1686.002.
- **Telemetry requirements:** Network appliances must export administrator command-accounting or configuration audit messages into `Syslog` with the complete command text and stable device identity.
- **Surface note:** Vendor grammars and syslog formats differ; a text match does not prove commit, semantic effect, or traffic exposure. This is intentionally interactive until each enabled vendor's event IDs, command serialization, and rollback behavior are validated.

#### KQL hunting starter:

```kql
let Lookback = 7d;
Syslog
| where TimeGenerated >= ago(Lookback)
| extend NormalizedMessage = tolower(SyslogMessage)
| extend RemoveAccessList = NormalizedMessage contains "no ip access-list"
        or NormalizedMessage contains "no access-list",
    DeleteSecurityPolicy = NormalizedMessage contains "delete security policies"
        or NormalizedMessage contains "delete firewall policy",
    DisableFirewall = NormalizedMessage contains "set firewall disable"
        or NormalizedMessage contains "disable firewall"
        or NormalizedMessage contains "firewall policy disable"
| where RemoveAccessList or DeleteSecurityPolicy or DisableFirewall
| extend CommandSignal = case(
    RemoveAccessList, "access-list removal",
    DeleteSecurityPolicy, "security-policy deletion",
    "firewall disable")
| project TimeGenerated, Computer, HostName, HostIP, ProcessName,
    ProcessID, Facility, SeverityLevel, CommandSignal, SyslogMessage
| order by TimeGenerated desc
```

#### How it works:

- Searches only bounded recent Syslog data for explicit access-list removal, security-policy deletion, or firewall-disable command forms.
- Labels the command family while retaining the original message intact.
- Preserves device, IP, process, facility, severity, and process ID for vendor-specific follow-up.

#### Operationalization:

- **Entity mappings:** Map the network device host/IP and emitting process; derive the administrator identity from vendor-specific message fields during productionization.
- **Triage:** Parse the actor, session, command mode, target policy, and commit result; compare running/startup configuration and centralized change records; inspect subsequent allowed traffic and restore controls if unauthorized.
- **Tuning and false positives:** Network engineers and automation legitimately remove obsolete rules. Tune exact vendor event ID, approved identity, controller, ticket, target policy, semantic diff, commit result, and maintenance window rather than suppressing a command globally.
- **Validation:** On a lab appliance, issue, abort, commit, and roll back harmless test-policy changes; verify full command capture, administrator attribution, event order, and device-time normalization before building a scheduled variant.

#### Sources:

- [MITRE ATT&CK T1686.002 - Network Device Firewall](https://attack.mitre.org/techniques/T1686/002/)
- [Microsoft Learn - Syslog table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/syslog)
- [Microsoft Learn - Collect Syslog events with Azure Monitor Agent](https://learn.microsoft.com/en-us/azure/azure-monitor/vm/data-collection-syslog)

### [[T1578.004]] - Revert Cloud Instance — Successful Azure VM recovery-point restore

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0112-t1578-004-azure-vm-restore
> tactic_id:: TA0112
> tactic:: Defense Impairment
> technique_id:: T1578.004
> technique_name:: Revert Cloud Instance
> query_name:: Successful Azure VM recovery-point restore
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Azure control plane
> sentinel_tables:: AzureActivity
> asim_schemas:: None
> data_connectors:: Azure Activity
> required_columns:: TimeGenerated, OperationNameValue, ActivityStatusValue, ActivitySubstatusValue, Caller, CallerIpAddress, ResourceId, ResourceGroup, SubscriptionId, CorrelationId, Properties_d, Authorization_d
> platforms:: IaaS
> entity_mapping:: Account=Caller; IP=CallerIpAddress
> lookback:: 14d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, defense-impairment, T1578.004, sentinel, azure-activity, virtual-machine, restore, hunting

- **Detection hypothesis:** A successful Azure Recovery Services operation that restores a protected item's recovery point can return a virtual machine or its disks to an earlier state and remove evidence or defensive changes.
- **ATT&CK mapping rationale:** The exact recovery-point restore action is direct control-plane evidence of the Revert Cloud Instance behavior in T1578.004.
- **Telemetry requirements:** Azure Activity collection across every Recovery Services subscription with caller, source IP, resource, status, authorization, properties, and correlation context retained.
- **Surface note:** The operation can restore disks or alternate locations and does not by itself prove an in-place VM rollback, attacker intent, boot completion, or loss of evidence. Resolve the protected item and restore configuration from correlated Recovery Services records before escalation.

#### KQL hunting starter:

```kql
let Lookback = 14d;
AzureActivity
| where TimeGenerated >= ago(Lookback)
| extend NormalizedOperation = tolower(OperationNameValue)
| where NormalizedOperation == "microsoft.recoveryservices/vaults/backupfabrics/protectioncontainers/protecteditems/recoverypoints/restore/action"
| where ActivityStatusValue in~ ("Succeeded", "Success")
| project TimeGenerated, OperationNameValue, ActivityStatusValue,
    ActivitySubstatusValue, Caller, CallerIpAddress, ResourceId,
    ResourceGroup, SubscriptionId, CorrelationId, Properties_d,
    Authorization_d
| order by TimeGenerated desc
```

#### How it works:

- Selects the exact Recovery Services recovery-point restore action rather than broad backup or compute operations.
- Requires a successful activity status.
- Returns caller, source IP, protected-resource path, subscription, authorization, properties, and correlation evidence.

#### Operationalization:

- **Entity mappings:** Map caller and source IP; parse `ResourceId` and properties into the vault, protected item, recovery point, target VM/disks, and restore mode during triage.
- **Triage:** Validate approval and caller authentication, resolve the original and target instance, inspect restore options and completion logs, compare pre/post disk and agent state, preserve off-instance evidence, and review subsequent sign-ins and control-plane actions.
- **Tuning and false positives:** Disaster recovery, ransomware response, testing, and repair workflows legitimately restore VMs. Tune approved vault automation, operator, recovery plan, ticket, source network, target scope, and window while keeping out-of-band restores visible.
- **Validation:** Restore a disposable protected VM or disk in an isolated subscription and verify operation value, success transitions, caller/IP attribution, resource parsing, correlation, and alternate-location behavior.

#### Sources:

- [MITRE ATT&CK T1578.004 - Revert Cloud Instance](https://attack.mitre.org/techniques/T1578/004/)
- [Microsoft Learn - AzureActivity table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azureactivity)
- [Microsoft Learn - Azure resource provider operations](https://learn.microsoft.com/en-us/azure/role-based-access-control/resource-provider-operations)
