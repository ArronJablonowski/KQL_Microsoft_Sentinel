# TA0007 - Discovery

[[00_Master_KQL_Index|← Master KQL index]]

These behavior-based hunting starters cover selected ATT&CK v19.2 Discovery techniques using endpoint process, ASIM network/process, and Azure control-plane telemetry. Every example is a **Hunting starter** with **Syntax reviewed; tenant validation required** status; none is production-ready until ordinary administration, inventory, monitoring, and automation behavior has been baselined in the target tenant.

### [[T1087.002]] - Domain Account — Domain account enumeration command

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0007-t1087-002-domain-account-enumeration
> tactic_id:: TA0007
> tactic:: Discovery
> technique_id:: T1087.002
> technique_name:: Domain Account
> query_name:: Domain account enumeration command
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: ASIM `_Im_ProcessCreate`
> asim_schemas:: ProcessEvent
> data_connectors:: Any enabled connector with an ASIM ProcessEvent parser
> required_columns:: TimeGenerated, Dvc, ActorUsername, ActingProcessName, TargetProcessName, TargetProcessCommandLine, TargetProcessId
> platforms:: Windows, Active Directory
> entity_mapping:: Host=Dvc; Account=ActorUsername; Process=TargetProcessName
> lookback:: 1d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, discovery, T1087.002, asim, process, domain-account, hunting

- **Detection hypothesis:** Command-line enumeration of domain users can reveal candidate targets and privilege relationships before credential access or lateral movement.
- **ATT&CK mapping rationale:** Enumerating accounts in a Windows domain maps directly to T1087.002.
- **Telemetry requirements:** ASIM-normalized process creation with full command-line visibility.
- **Surface note:** Administrative scripts and inventory tools commonly enumerate users; ancestry and actor baselines are essential.

#### KQL hunting starter:

```kql
let Lookback = 1d;
_Im_ProcessCreate(starttime=ago(Lookback))
| where TargetProcessName endswith @"\net.exe"
    or TargetProcessName endswith @"\net1.exe"
    or TargetProcessName endswith @"\dsquery.exe"
    or TargetProcessName endswith @"\powershell.exe"
    or TargetProcessName endswith @"\pwsh.exe"
| where TargetProcessCommandLine has_all ("user", "domain")
    or TargetProcessCommandLine has_all ("dsquery", "user")
    or TargetProcessCommandLine contains "Get-ADUser"
| project TimeGenerated, Dvc, ActorUsername, ActingProcessName,
    TargetProcessName, TargetProcessCommandLine, TargetProcessId
| order by TimeGenerated desc
```

#### How it works:

- Limits the hunt to utilities and interpreters commonly used for domain account enumeration.
- Requires command terms specific to domain-user queries.
- Preserves actor and parent process context for distinguishing interactive, scripted, and tool-driven discovery.

#### Operationalization:

- **Entity mappings:** Map host, actor account, and process.
- **Triage:** Review process ancestry, initiating logon, command scope/output, follow-on group/service queries, and later authentication attempts.
- **Tuning and false positives:** Baseline directory administration, identity governance, support tooling, and asset inventory by account, device, parent, and command.
- **Validation:** Execute approved `net user /domain`, `dsquery user`, and `Get-ADUser` tests and confirm normalized commands.

#### Sources:

- [MITRE ATT&CK T1087.002 - Domain Account](https://attack.mitre.org/techniques/T1087/002/)
- [Microsoft Sentinel ASIM Process Event schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-process-event)

### [[T1069.002]] - Domain Groups — Domain group and membership enumeration

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0007-t1069-002-domain-group-enumeration
> tactic_id:: TA0007
> tactic:: Discovery
> technique_id:: T1069.002
> technique_name:: Domain Groups
> query_name:: Domain group and membership enumeration
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceProcessEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, FileName, FolderPath, ProcessCommandLine, ProcessId, InitiatingProcessFileName, InitiatingProcessCommandLine
> platforms:: Windows, Active Directory
> entity_mapping:: Device=DeviceId/DeviceName; Account=AccountDomain/AccountName; Process=FileName/ProcessId
> lookback:: 1d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, discovery, T1069.002, defender-xdr, domain-groups, hunting

- **Detection hypothesis:** Command-line group and membership enumeration can identify privileged identities and administrative pathways.
- **ATT&CK mapping rationale:** Querying domain groups maps to T1069.002.
- **Telemetry requirements:** Defender process events with full command lines and parent context.
- **Surface note:** This is Defender Advanced Hunting syntax and uses `Timestamp` rather than workspace `TimeGenerated`.

#### KQL hunting starter:

```kql
let Lookback = 1d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName in~ ("net.exe", "net1.exe", "dsquery.exe", "powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_all ("group", "domain")
    or ProcessCommandLine has_all ("dsquery", "group")
    or ProcessCommandLine contains "Get-ADGroup"
    or ProcessCommandLine contains "Get-ADGroupMember"
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    FileName, FolderPath, ProcessCommandLine, ProcessId,
    InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

#### How it works:

- Selects common native and PowerShell directory-query tools.
- Requires domain-group or group-membership query syntax.
- Returns account, device, process ID, and ancestry for user/session pivots.

#### Operationalization:

- **Entity mappings:** Use device, account, and process identifiers.
- **Triage:** Determine queried groups, command origin, user role, related account discovery, and subsequent privileged logons or remote execution.
- **Tuning and false positives:** Baseline help-desk, identity-management, and audit scripts; tune stable parent-command-account combinations.
- **Validation:** Run approved domain group queries from administrative and ordinary endpoints and compare process ancestry.

#### Sources:

- [MITRE ATT&CK T1069.002 - Domain Groups](https://attack.mitre.org/techniques/T1069/002/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### [[T1016]] - System Network Configuration Discovery — Network configuration command execution

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0007-t1016-network-configuration-discovery
> tactic_id:: TA0007
> tactic:: Discovery
> technique_id:: T1016
> technique_name:: System Network Configuration Discovery
> query_name:: Network configuration command execution
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: ASIM `_Im_ProcessCreate`
> asim_schemas:: ProcessEvent
> data_connectors:: Any enabled connector with an ASIM ProcessEvent parser
> required_columns:: TimeGenerated, Dvc, ActorUsername, ActingProcessName, TargetProcessName, TargetProcessCommandLine, TargetProcessId
> platforms:: Windows, Linux, macOS
> entity_mapping:: Host=Dvc; Account=ActorUsername; Process=TargetProcessName
> lookback:: 1d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Low
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, discovery, T1016, asim, process, network-configuration, hunting

- **Detection hypothesis:** Network configuration commands launched by an unusual user, parent, or workload can indicate environment reconnaissance.
- **ATT&CK mapping rationale:** Reading local addresses, interfaces, routes, or DNS configuration maps to T1016.
- **Telemetry requirements:** Cross-platform ASIM ProcessEvent data with command lines.
- **Surface note:** These commands are common; use this starter primarily in sequence with suspicious execution, identity, or lateral-movement activity.

#### KQL hunting starter:

```kql
let Lookback = 1d;
_Im_ProcessCreate(starttime=ago(Lookback))
| where TargetProcessName endswith @"\ipconfig.exe"
    or TargetProcessName endswith "/ifconfig"
    or TargetProcessName endswith "/ip"
    or TargetProcessName endswith @"\route.exe"
    or TargetProcessName endswith "/nmcli"
    or TargetProcessName endswith "/networksetup"
    or TargetProcessName endswith @"\powershell.exe"
    or TargetProcessName endswith @"\pwsh.exe"
| where TargetProcessCommandLine has_any
    ("ipconfig", "ifconfig", "addr", "route", "nmcli", "networksetup", "Get-NetIPConfiguration", "Get-NetRoute")
| project TimeGenerated, Dvc, ActorUsername, ActingProcessName,
    TargetProcessName, TargetProcessCommandLine, TargetProcessId
| order by TimeGenerated desc
```

#### How it works:

- Selects common network-configuration utilities and PowerShell.
- Requires a command token tied to interface, address, or route discovery.
- Preserves the parent and actor for sequence and rarity analysis.

#### Operationalization:

- **Entity mappings:** Map host, actor account, and process.
- **Triage:** Review preceding process ancestry, interactive session, adjacent discovery commands, network connections, and follow-on remote access.
- **Tuning and false positives:** Baseline network troubleshooting, startup scripts, monitoring agents, VPN software, and configuration management per device role.
- **Validation:** Execute representative Windows, Linux, and macOS commands and confirm parser name/path normalization.

#### Sources:

- [MITRE ATT&CK T1016 - System Network Configuration Discovery](https://attack.mitre.org/techniques/T1016/)
- [Microsoft Sentinel ASIM Process Event schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-process-event)

### [[T1057]] - Process Discovery — Native process-listing utility execution

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0007-t1057-process-listing-utility
> tactic_id:: TA0007
> tactic:: Discovery
> technique_id:: T1057
> technique_name:: Process Discovery
> query_name:: Native process-listing utility execution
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
> confidence_level:: Low
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, discovery, T1057, defender-xdr, process-listing, hunting

- **Detection hypothesis:** Process listing from unusual ancestry or on a rarely administered endpoint can reveal security tools, privileged sessions, and target applications.
- **ATT&CK mapping rationale:** Enumerating running processes is T1057.
- **Telemetry requirements:** Defender process telemetry on supported endpoints.
- **Surface note:** Process-listing commands are common; prioritize rare parent-child, user-device, or post-compromise sequences.

#### KQL hunting starter:

```kql
let Lookback = 1d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName in~ ("tasklist.exe", "ps", "wmic.exe", "powershell.exe", "pwsh.exe")
| where FileName in~ ("tasklist.exe", "ps")
    or ProcessCommandLine has_all ("wmic", "process")
    or ProcessCommandLine contains "Get-Process"
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    FileName, FolderPath, ProcessCommandLine, ProcessId,
    InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

#### How it works:

- Selects direct process-listing binaries and interpreter commands.
- Requires process-specific syntax for WMIC and PowerShell.
- Returns full ancestry for correlation with suspicious shells, documents, services, or remote sessions.

#### Operationalization:

- **Entity mappings:** Use device, account, and process fields.
- **Triage:** Inspect parent process, logon type, adjacent commands, discovered security processes, and follow-on targeting.
- **Tuning and false positives:** Baseline monitoring, support, software inventory, and administrator workflows; use prevalence and sequence rather than binary name alone.
- **Validation:** Exercise each utility on representative platforms and verify parent/process command visibility.

#### Sources:

- [MITRE ATT&CK T1057 - Process Discovery](https://attack.mitre.org/techniques/T1057/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### [[T1082]] - System Information Discovery — Host and operating-system inventory command

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0007-t1082-system-information-command
> tactic_id:: TA0007
> tactic:: Discovery
> technique_id:: T1082
> technique_name:: System Information Discovery
> query_name:: Host and operating-system inventory command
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
> confidence_level:: Low
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, discovery, T1082, defender-xdr, system-information, hunting

- **Detection hypothesis:** Commands that collect host, OS, domain, memory, or architecture information can identify execution constraints and target value.
- **ATT&CK mapping rationale:** Collecting local system characteristics maps to T1082.
- **Telemetry requirements:** Defender endpoint process telemetry with commands and parent ancestry.
- **Surface note:** Inventory and support tools routinely perform this behavior; correlate it with an unusual process tree or discovery burst.

#### KQL hunting starter:

```kql
let Lookback = 1d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName in~ ("systeminfo.exe", "hostname.exe", "hostname", "uname", "wmic.exe", "powershell.exe", "pwsh.exe")
| where FileName in~ ("systeminfo.exe", "hostname.exe", "hostname", "uname")
    or ProcessCommandLine has_all ("wmic", "computersystem")
    or ProcessCommandLine has_all ("wmic", "os")
    or ProcessCommandLine contains "Get-ComputerInfo"
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    FileName, FolderPath, ProcessCommandLine, ProcessId,
    InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

#### How it works:

- Selects direct host/OS inventory utilities plus WMIC and PowerShell.
- Requires system-information-specific syntax for general interpreters.
- Preserves parent and account context to support prevalence and sequence scoring.

#### Operationalization:

- **Entity mappings:** Use device, account, and process identifiers.
- **Triage:** Review initiating process, source session, adjacent account/network/security-tool discovery, and subsequent payload selection.
- **Tuning and false positives:** Baseline logon scripts, inventory agents, support tooling, and build/installation workflows.
- **Validation:** Run the supported commands on each platform and compare common versus suspicious parent processes.

#### Sources:

- [MITRE ATT&CK T1082 - System Information Discovery](https://attack.mitre.org/techniques/T1082/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### [[T1018]] - Remote System Discovery — Domain host enumeration command

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0007-t1018-domain-host-enumeration
> tactic_id:: TA0007
> tactic:: Discovery
> technique_id:: T1018
> technique_name:: Remote System Discovery
> query_name:: Domain host enumeration command
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: ASIM `_Im_ProcessCreate`
> asim_schemas:: ProcessEvent
> data_connectors:: Any enabled connector with an ASIM ProcessEvent parser
> required_columns:: TimeGenerated, Dvc, ActorUsername, ActingProcessName, TargetProcessName, TargetProcessCommandLine, TargetProcessId
> platforms:: Windows, Active Directory
> entity_mapping:: Host=Dvc; Account=ActorUsername; Process=TargetProcessName
> lookback:: 1d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, discovery, T1018, asim, process, remote-systems, hunting

- **Detection hypothesis:** Enumerating domain controllers, computers, or visible network systems can identify targets for lateral movement.
- **ATT&CK mapping rationale:** Discovering other systems in the environment is T1018.
- **Telemetry requirements:** ASIM ProcessEvent data with complete command-line and actor context.
- **Surface note:** Directory and network management legitimately perform these commands; rare ancestry and follow-on access increase confidence.

#### KQL hunting starter:

```kql
let Lookback = 1d;
_Im_ProcessCreate(starttime=ago(Lookback))
| where TargetProcessName endswith @"\net.exe"
    or TargetProcessName endswith @"\net1.exe"
    or TargetProcessName endswith @"\nltest.exe"
    or TargetProcessName endswith @"\dsquery.exe"
    or TargetProcessName endswith @"\powershell.exe"
    or TargetProcessName endswith @"\pwsh.exe"
| where TargetProcessCommandLine has_all ("net", "view")
    or TargetProcessCommandLine contains "/dclist:"
    or TargetProcessCommandLine has_all ("dsquery", "computer")
    or TargetProcessCommandLine contains "Get-ADComputer"
| project TimeGenerated, Dvc, ActorUsername, ActingProcessName,
    TargetProcessName, TargetProcessCommandLine, TargetProcessId
| order by TimeGenerated desc
```

#### How it works:

- Selects native and PowerShell tools commonly used to enumerate systems.
- Requires syntax for network views, domain-controller lists, or directory computer queries.
- Returns actor and parent context for linking discovery to an intrusion chain.

#### Operationalization:

- **Entity mappings:** Map source host, actor, and process; extract discovered hosts during deeper triage if output telemetry exists.
- **Triage:** Review command scope, logon origin, adjacent account/group discovery, DNS/LDAP traffic, and subsequent remote connections.
- **Tuning and false positives:** Baseline domain administrators, inventory systems, vulnerability scanners, and support automation by device and account.
- **Validation:** Execute approved host-enumeration commands and verify full command-line capture through each ASIM source.

#### Sources:

- [MITRE ATT&CK T1018 - Remote System Discovery](https://attack.mitre.org/techniques/T1018/)
- [Microsoft Sentinel ASIM Process Event schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-process-event)

### [[T1046]] - Network Service Discovery — Horizontal or vertical connection scan

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0007-t1046-network-service-scan
> tactic_id:: TA0007
> tactic:: Discovery
> technique_id:: T1046
> technique_name:: Network Service Discovery
> query_name:: Horizontal or vertical connection scan
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: ASIM `_Im_NetworkSession`
> asim_schemas:: NetworkSession
> data_connectors:: Any enabled connector with an ASIM NetworkSession parser
> required_columns:: TimeGenerated, SrcIpAddr, DstIpAddr, DstPortNumber, NetworkProtocol, DvcAction, EventResult, EventProduct
> platforms:: Network, Windows, Linux, macOS
> entity_mapping:: IP=SrcIpAddr/DstIpAddr
> lookback:: 1h
> schedule:: 5m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, discovery, T1046, asim, network, port-scan, hunting

- **Detection hypothesis:** One source attempting many ports or many destination hosts in a short window can indicate network service discovery.
- **ATT&CK mapping rationale:** Probing hosts and ports for reachable services maps to T1046.
- **Telemetry requirements:** ASIM-normalized network sessions with source, destination, port, action/result, and event count.
- **Surface note:** Aggregated flow records can represent multiple sessions; use `sum(EventCount)` rather than row count.

#### KQL hunting starter:

```kql
let Lookback = 1h;
_Im_NetworkSession(starttime=ago(Lookback))
| where isnotempty(SrcIpAddr) and isnotempty(DstIpAddr)
| where EventResult =~ "Success" or DvcAction in~ ("Allow", "Deny", "Drop", "Reset")
| summarize AttemptCount=sum(EventCount),
    DistinctHosts=dcount(DstIpAddr),
    DistinctPorts=dcount(DstPortNumber),
    SampleHosts=make_set(DstIpAddr, 30),
    SamplePorts=make_set(DstPortNumber, 30)
  by SrcIpAddr, NetworkProtocol, EventProduct, bin(TimeGenerated, 5m)
| where DistinctHosts >= 20 or DistinctPorts >= 20
| project TimeGenerated, SrcIpAddr, NetworkProtocol, EventProduct,
    AttemptCount, DistinctHosts, DistinctPorts, SampleHosts, SamplePorts
| order by TimeGenerated desc
```

#### How it works:

- Filters early to sessions with usable source and destination IPs.
- Aggregates normalized `EventCount` by source and five-minute window.
- Detects both horizontal scans across hosts and vertical scans across ports.

#### Operationalization:

- **Entity mappings:** Map source and sampled destination IPs.
- **Triage:** Identify source asset/owner/process, scanner authorization, targeted subnets/services, response actions, and subsequent successful sessions.
- **Tuning and false positives:** Maintain scanner, monitoring, load-balancer, and service-discovery allowlists with approved source ranges and schedules.
- **Validation:** Run bounded authorized scans against a test range and verify parser aggregation, action normalization, and thresholds.

#### Sources:

- [MITRE ATT&CK T1046 - Network Service Discovery](https://attack.mitre.org/techniques/T1046/)
- [Microsoft Sentinel ASIM Network Session schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-network)

### [[T1580]] - Cloud Infrastructure Discovery — Broad Azure resource-read burst

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0007-t1580-azure-resource-read-burst
> tactic_id:: TA0007
> tactic:: Discovery
> technique_id:: T1580
> technique_name:: Cloud Infrastructure Discovery
> query_name:: Broad Azure resource-read burst
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: AzureActivity
> asim_schemas:: AuditEvent concept; raw table used
> data_connectors:: Azure Activity
> required_columns:: TimeGenerated, CategoryValue, ActivityStatusValue, OperationNameValue, Caller, CallerIpAddress, ResourceProviderValue, ResourceId, ResourceGroup, SubscriptionId
> platforms:: IaaS, Azure
> entity_mapping:: Account=Caller; IP=CallerIpAddress; AzureResource=ResourceId
> lookback:: 1d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Low
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, discovery, T1580, azureactivity, cloud-infrastructure, hunting

- **Detection hypothesis:** A caller reading many Azure resources across multiple providers in a short interval may be inventorying cloud infrastructure.
- **ATT&CK mapping rationale:** Enumerating cloud resources and infrastructure maps to T1580.
- **Telemetry requirements:** Azure Activity records for control-plane read operations; coverage varies by resource provider.
- **Surface note:** Azure Resource Manager reads are not uniformly represented in Activity Log, so absence is not proof of no discovery.

#### KQL hunting starter:

```kql
let Lookback = 1d;
AzureActivity
| where TimeGenerated >= ago(Lookback)
| where CategoryValue =~ "Administrative"
| where ActivityStatusValue =~ "Succeeded"
| where OperationNameValue endswith "/read"
| where isnotempty(Caller)
| summarize ReadCount=count(),
    DistinctProviders=dcount(ResourceProviderValue),
    DistinctResources=dcount(ResourceId),
    Providers=make_set(ResourceProviderValue, 30),
    ResourceGroups=make_set(ResourceGroup, 30)
  by Caller, CallerIpAddress, SubscriptionId, bin(TimeGenerated, 15m)
| where ReadCount >= 50 and DistinctProviders >= 5
| project TimeGenerated, Caller, CallerIpAddress, SubscriptionId,
    ReadCount, DistinctProviders, DistinctResources, Providers, ResourceGroups
| order by TimeGenerated desc
```

#### How it works:

- Restricts input to successful administrative read operations.
- Aggregates by caller, source IP, subscription, and short time window.
- Requires both operation volume and breadth across resource providers.

#### Operationalization:

- **Entity mappings:** Map caller account, source IP, subscription, and sampled Azure resources.
- **Triage:** Identify caller type, token/app, source device/location, normal job schedule, queried providers, preceding sign-ins, and subsequent write or credential operations.
- **Tuning and false positives:** Baseline inventory, policy, security, cost-management, Terraform, and portal workflows by service principal/user, IP, subscription, and cadence.
- **Validation:** Run approved Azure inventory from user and service-principal contexts and measure which reads reach `AzureActivity`.

#### Sources:

- [MITRE ATT&CK T1580 - Cloud Infrastructure Discovery](https://attack.mitre.org/techniques/T1580/)
- [Azure Monitor AzureActivity table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azureactivity)

### [[T1613]] - Container and Resource Discovery — Kubernetes API resource-enumeration burst

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0007-t1613-kubernetes-resource-enumeration
> tactic_id:: TA0007
> tactic:: Discovery
> technique_id:: T1613
> technique_name:: Container and Resource Discovery
> query_name:: Kubernetes API resource-enumeration burst
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: AKSAudit
> asim_schemas:: None
> data_connectors:: Azure Kubernetes Service diagnostic settings with the resource-specific AKSAudit table
> required_columns:: TimeGenerated, Stage, Verb, RequestUri, ObjectRef, ResponseStatus, User, SourceIps, UserAgent, AuditId, _ResourceId
> platforms:: Containers
> entity_mapping:: CloudResource=_ResourceId; Account=Actor; IP=SourceIP
> lookback:: 1d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, discovery, T1613, aks, kubernetes, api-enumeration, hunting

- **Detection hypothesis:** A Kubernetes principal rapidly getting, listing, or watching several resource kinds—or listing sensitive identity and secret resources—may be inventorying the cluster after gaining access.
- **ATT&CK mapping rationale:** Kubernetes API enumeration of pods, nodes, workloads, configuration, secrets, and RBAC objects is the container/resource discovery behavior described by T1613.
- **Telemetry requirements:** AKS API-server auditing in the full `AKSAudit` resource-specific table; `AKSAuditAdmin` is insufficient because it omits read verbs.
- **Surface note:** Controllers, operators, dashboards, policy engines, and inventory products legitimately perform high-volume list/watch activity. `ObjectRef` can be empty for list requests, so the query also parses the structured API route.

#### KQL hunting starter:

```kql
let Lookback = 1d;
AKSAudit
| where TimeGenerated >= ago(Lookback)
| where Stage =~ "ResponseComplete"
| where Verb in~ ("get", "list", "watch")
| where toint(ResponseStatus.code) between (200 .. 299)
| extend Actor = tostring(User.username), SourceIP = tostring(SourceIps[0]),
    ObjectResource = tostring(ObjectRef.resource)
| extend ResourceKind = coalesce(
    ObjectResource,
    extract(@"(?i)/(pods|nodes|namespaces|deployments|daemonsets|statefulsets|services|configmaps|secrets|serviceaccounts|roles|rolebindings|clusterroles|clusterrolebindings)(/|\?|$)", 1, RequestUri))
| where isnotempty(ResourceKind)
| summarize Requests = count(),
    DistinctResourceKinds = dcount(ResourceKind),
    ResourceKinds = make_set(ResourceKind, 30),
    Verbs = make_set(Verb, 5),
    SensitiveLists = countif(Verb in~ ("list", "watch") and ResourceKind in~ (
        "secrets", "serviceaccounts", "roles", "rolebindings",
        "clusterroles", "clusterrolebindings")),
    RequestSamples = make_set(RequestUri, 20),
    UserAgents = make_set(UserAgent, 10),
    AuditIds = make_set(AuditId, 20)
    by TimeGenerated = bin(TimeGenerated, 10m), _ResourceId, Actor, SourceIP
| where DistinctResourceKinds >= 4 or Requests >= 20 or SensitiveLists >= 1
| order by SensitiveLists desc, DistinctResourceKinds desc, Requests desc
```

#### How it works:

- Uses successful Kubernetes read verbs and derives the target resource from `ObjectRef` or an allowlisted API-route segment.
- Aggregates by cluster, actor, and source IP over ten minutes and measures resource breadth and request volume.
- Separately elevates list/watch access to secrets, service accounts, and RBAC resources without free-text searching payloads.

#### Operationalization:

- **Entity mappings:** Map AKS resource, authenticated principal, and source IP.
- **Triage:** Resolve actor groups and service account, inspect token provenance and RBAC grants, compare normal controller behavior, review enumerated namespaces/resources, and correlate subsequent secret reads or workload creation.
- **Tuning and false positives:** Baseline controllers and operators by exact service account, user agent, source range, cluster, verbs, and resource set. Avoid excluding all `system:serviceaccount` identities because compromised workload tokens use that namespace.
- **Validation:** Run bounded `kubectl get` and watch operations with user and service-account identities in a test cluster and confirm list-request parsing, response codes, and thresholds.

#### Sources:

- [MITRE ATT&CK T1613 - Container and Resource Discovery](https://attack.mitre.org/techniques/T1613/)
- [Azure Monitor AKSAudit table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aksaudit)

### [[T1619]] - Cloud Storage Object Discovery — Azure Blob container or object enumeration

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0007-t1619-azure-blob-object-enumeration
> tactic_id:: TA0007
> tactic:: Discovery
> technique_id:: T1619
> technique_name:: Cloud Storage Object Discovery
> query_name:: Azure Blob container or object enumeration
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: StorageBlobLogs
> asim_schemas:: None
> data_connectors:: Azure Storage diagnostic settings with the resource-specific StorageBlobLogs table
> required_columns:: TimeGenerated, OperationName, StatusCode, StatusText, AccountName, ObjectKey, Uri, RequesterObjectId, RequesterAppId, RequesterUpn, CallerIpAddress, AuthenticationType, UserAgentHeader, _ResourceId
> platforms:: Microsoft Azure
> entity_mapping:: Account=IdentityKey; IP=CallerIpAddress; CloudResource=StorageAccounts
> lookback:: 1d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, discovery, T1619, azure-storage, blob, enumeration, hunting

- **Detection hypothesis:** Listing containers or repeatedly listing blobs across many containers can reveal available cloud-storage objects for later collection or exfiltration.
- **ATT&CK mapping rationale:** Successful Azure Blob `ListContainers` and `ListBlobs` operations directly implement the cloud storage object discovery described by T1619.
- **Telemetry requirements:** Blob data-plane diagnostic logs must be enabled for each storage account and sent to the resource-specific `StorageBlobLogs` table with requester identity fields.
- **Surface note:** Diagnostic settings are per storage resource. Inventory, backup, lifecycle, data-governance, and application workflows commonly enumerate objects; request success does not establish adversary intent.

#### KQL hunting starter:

```kql
let Lookback = 1d;
StorageBlobLogs
| where TimeGenerated >= ago(Lookback)
| where OperationName in~ ("ListContainers", "ListBlobs")
| where toint(StatusCode) between (200 .. 299)
| extend IdentityKey = coalesce(
    RequesterObjectId, RequesterAppId, RequesterUpn,
    strcat("authentication:", AuthenticationType)),
    ContainerName = extract(@"(?i)^https?://[^/]+/([^/?]+)", 1, Uri)
| summarize Requests = count(),
    ContainerListOperations = countif(OperationName =~ "ListContainers"),
    DistinctStorageAccounts = dcount(AccountName),
    DistinctContainers = dcountif(ContainerName, isnotempty(ContainerName)),
    StorageAccounts = make_set(AccountName, 20),
    ContainerSamples = make_set(ContainerName, 30),
    ObjectKeySamples = make_set(ObjectKey, 20),
    Operations = make_set(OperationName, 5),
    UserAgents = make_set(UserAgentHeader, 10),
    ResourceIds = make_set(_ResourceId, 20),
    StatusTexts = make_set(StatusText, 5)
    by TimeGenerated = bin(TimeGenerated, 15m), IdentityKey, CallerIpAddress, AuthenticationType
| where ContainerListOperations >= 1 or DistinctContainers >= 5 or Requests >= 20
| order by ContainerListOperations desc, DistinctContainers desc, Requests desc
```

#### How it works:

- Requires exact successful Blob REST list operations instead of inferring discovery from downloads or URI keywords.
- Normalizes the available user/application identity and extracts a container from the requested URI.
- Elevates any container-list call plus bursts spanning many containers or list requests, retaining storage and client context.

#### Operationalization:

- **Entity mappings:** Map requester identity, caller IP, and storage account resource IDs.
- **Triage:** Resolve user/application and authorization method, inspect SAS or role scope, compare normal workload cadence, review enumerated accounts/containers, and correlate subsequent blob reads or transfers.
- **Tuning and false positives:** Baseline backup, indexing, governance, inventory, and application identities per account, source network, user agent, operation, and schedule. Prefer anomaly deltas and new fan-out over broad identity exclusions.
- **Validation:** List containers and blobs in a test storage account using OAuth, SAS, and account-key authentication and verify requester-field population, operation names, URI shape, and thresholds.

#### Sources:

- [MITRE ATT&CK T1619 - Cloud Storage Object Discovery](https://attack.mitre.org/techniques/T1619/)
- [Azure Monitor StorageBlobLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/storagebloblogs)

### [[T1087.004]] - Cloud Account — Microsoft Graph cloud-account collection enumerated

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0007-t1087-004-graph-cloud-account-enumeration
> tactic_id:: TA0007
> tactic:: Discovery
> technique_id:: T1087.004
> technique_name:: Cloud Account
> query_name:: Microsoft Graph cloud-account collection enumerated
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: MicrosoftGraphActivityLogs
> asim_schemas:: None
> data_connectors:: Microsoft Graph activity logs diagnostic settings
> required_columns:: TimeGenerated, RequestMethod, RequestUri, ResponseStatusCode, ResponseSizeBytes, AppId, ServicePrincipalId, UserId, IPAddress, Roles, Scopes, UserAgent, RequestId, OperationId
> platforms:: Microsoft Entra ID, SaaS
> entity_mapping:: Account=ActorId; IP=IPAddress; CloudApplication=AppId
> lookback:: 1d
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, discovery, T1087.004, microsoft-graph, entra-id, cloud-account, hunting

- **Detection hypothesis:** Successful Microsoft Graph collection requests for all users or service principals can enumerate human and workload cloud accounts available in a tenant.
- **ATT&CK mapping rationale:** Listing Entra users or service principals is direct cloud-account discovery under T1087.004.
- **Telemetry requirements:** Microsoft Graph activity logging must be enabled and routed to `MicrosoftGraphActivityLogs` with request URI, caller identity, token claims, response, and source fields.
- **Surface note:** The log records API request metadata, not returned object bodies or object counts. Portal, administration, synchronization, governance, and security applications routinely enumerate these collections.

#### KQL hunting starter:

```kql
let Lookback = 1d;
MicrosoftGraphActivityLogs
| where TimeGenerated >= ago(Lookback)
| where RequestMethod =~ "GET"
| where ResponseStatusCode between (200 .. 299)
| where RequestUri matches regex @"(?i)/(v1\.0|beta)/(users|serviceprincipals)(\?|$)"
| extend AccountCollection = extract(
    @"(?i)/(v1\.0|beta)/(users|serviceprincipals)(\?|$)", 2, RequestUri),
    CallerId = coalesce(UserId, ServicePrincipalId, AppId),
    CallerType = iif(isnotempty(UserId), "User", "Application")
| project TimeGenerated, AccountCollection, CallerId, CallerType, UserId,
    ServicePrincipalId, AppId, IPAddress, RequestUri, ResponseStatusCode,
    ResponseSizeBytes, Roles, Scopes, UserAgent, RequestId, OperationId
| order by TimeGenerated desc
```

#### How it works:

- Requires a successful Graph GET against the root `users` or `servicePrincipals` collection for v1.0 or beta.
- Excludes individual-object paths by anchoring the route at a query delimiter or end of URI.
- Labels collection and caller type while preserving roles, scopes, client, source, and response size for authorization and baseline review.

#### Operationalization:

- **Entity mappings:** Map user/service-principal caller, application ID, and source IP.
- **Triage:** Resolve the app and consent grant, inspect delegated/application permissions, compare caller baseline, review query parameters and pagination, and correlate subsequent group, role, credential, or sign-in activity.
- **Tuning and false positives:** Baseline directory sync, governance, identity protection, security products, and administrative tools by app ID, service principal, scopes/roles, source network, and request cadence.
- **Validation:** Enumerate test users and service principals with delegated and application tokens and verify URI normalization, paging requests, identity attribution, and response fields.

#### Sources:

- [MITRE ATT&CK T1087.004 - Cloud Account](https://attack.mitre.org/techniques/T1087/004/)
- [Azure Monitor MicrosoftGraphActivityLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs)

### [[T1482]] - Domain Trust Discovery — Native domain-trust enumeration command

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0007-t1482-native-domain-trust-enumeration
> tactic_id:: TA0007
> tactic:: Discovery
> technique_id:: T1482
> technique_name:: Domain Trust Discovery
> query_name:: Native domain-trust enumeration command
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table `DeviceProcessEvents`
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Windows, Active Directory
> entity_mapping:: Device=DeviceId/DeviceName; Account=AccountDomain/AccountName/AccountSid; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, discovery, T1482, defender-xdr, active-directory, domain-trust, hunting

- **Detection hypothesis:** Execution of a native or administrative utility with explicit domain-trust enumeration syntax can reveal trust paths useful for movement between domains or forests.
- **ATT&CK mapping rationale:** The selected command forms directly query domain trust relationships, the discovery behavior defined by T1482.
- **Telemetry requirements:** Defender for Endpoint process creation on Windows endpoints with full PowerShell and utility command lines plus parent and actor context.
- **Surface note:** The command demonstrates an enumeration attempt, not whether a domain controller answered. Administrators, identity-management software, and assessment tools legitimately query trusts.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where (FileName =~ "nltest.exe"
        and (ProcessCommandLine contains "/domain_trusts"
            or ProcessCommandLine contains "/all_trusts"))
    or (FileName in~ ("powershell.exe", "pwsh.exe", "powershell", "pwsh")
        and ProcessCommandLine contains "Get-ADTrust")
    or (FileName =~ "dsquery.exe"
        and ProcessCommandLine contains "trustedDomain"
        and ProcessCommandLine contains "CN=System")
    or (FileName in~ ("adfind.exe", "adfind")
        and ProcessCommandLine contains "objectcategory=trustedDomain")
| extend DiscoveryMethod = case(
    FileName =~ "nltest.exe", "NLTest trust query",
    FileName in~ ("powershell.exe", "pwsh.exe", "powershell", "pwsh"), "Get-ADTrust",
    FileName =~ "dsquery.exe", "DSQuery trustedDomain",
    "AdFind trustedDomain")
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    AccountSid, FileName, FolderPath, ProcessCommandLine, DiscoveryMethod,
    SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Pairs each allowed executable with its explicit domain-trust query arguments.
- Covers NLTest, the Active Directory PowerShell module, DSQuery, and AdFind while avoiding generic mentions of domains or trusts.
- Labels the method and returns actor, hash, path, command, and parent lineage.

#### Operationalization:

- **Entity mappings:** Map device, account, discovery process, and process hash.
- **Triage:** Determine whether the host and account normally administer Active Directory, inspect process ancestry and session source, identify queried domain/forest, and correlate later LDAP, authentication, or remote-service activity.
- **Tuning and false positives:** Baseline identity-management, health-check, audit, and red-team workflows by signer/hash, parent, account, host role, command template, and approved schedule.
- **Validation:** Run each available command against a lab domain with and without trusts and confirm exact command-line capture and parent/account fields.

#### Sources:

- [MITRE ATT&CK T1482 - Domain Trust Discovery](https://attack.mitre.org/techniques/T1482/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### [[T1069.003]] - Cloud Groups — Microsoft Graph cloud-group collections enumerated

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0007-t1069-003-graph-cloud-group-enumeration
> tactic_id:: TA0007
> tactic:: Discovery
> technique_id:: T1069.003
> technique_name:: Cloud Groups
> query_name:: Microsoft Graph cloud-group collections enumerated
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: MicrosoftGraphActivityLogs
> asim_schemas:: None
> data_connectors:: Microsoft Graph activity logs diagnostic settings
> required_columns:: TimeGenerated, RequestMethod, RequestUri, ResponseStatusCode, ResponseSizeBytes, AppId, ServicePrincipalId, UserId, IPAddress, Roles, Scopes, UserAgent, RequestId, OperationId
> platforms:: Microsoft Entra ID, SaaS
> entity_mapping:: Account=ActorId; IP=IPAddress; CloudApplication=AppId
> lookback:: 30m
> schedule:: 30m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, discovery, T1069.003, microsoft-graph, entra-id, cloud-groups, hunting

- **Detection hypothesis:** A user or application rapidly listing cloud groups, group memberships, or group members through Microsoft Graph may be mapping authorization relationships after obtaining tenant access.
- **ATT&CK mapping rationale:** The selected Graph collection and relationship endpoints directly request Entra group information, the cloud-group discovery behavior in T1069.003.
- **Telemetry requirements:** Microsoft Graph activity logs routed to MicrosoftGraphActivityLogs with request URI/method, caller, token claims, response, source IP, user agent, and request IDs.
- **Surface note:** Graph activity logs contain request metadata, not response bodies or object counts. Portals, synchronization, governance, identity, and security applications routinely enumerate groups.

#### KQL hunting starter:

```kql
let Lookback = 30m;
MicrosoftGraphActivityLogs
| where TimeGenerated >= ago(Lookback)
| where RequestMethod =~ "GET"
| where ResponseStatusCode between (200 .. 299)
| extend RequestPath = tolower(tostring(split(RequestUri, "?")[0]))
| where RequestPath matches regex @"(?i)/(v1\.0|beta)/groups$"
    or RequestPath matches regex @"(?i)/(v1\.0|beta)/(users|serviceprincipals)/[^/]+/(memberof|transitivememberof)$"
    or RequestPath matches regex @"(?i)/(v1\.0|beta)/groups/[^/]+/(members|transitivemembers)$"
| extend ActorId = coalesce(UserId, ServicePrincipalId)
| extend EndpointClass = case(
        RequestPath matches regex @"(?i)/(v1\.0|beta)/groups$", "Group collection",
        RequestPath matches regex @"(?i)/(memberof|transitivememberof)$", "Principal memberships",
        "Group members")
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    Requests=dcount(RequestId), EndpointCount=dcount(RequestPath),
    EndpointClasses=make_set(EndpointClass, 3),
    EndpointSamples=make_set(RequestPath, 20),
    ResponseBytes=sum(ResponseSizeBytes),
    OperationIds=make_set(OperationId, 20)
    by TimeBucket=bin(TimeGenerated, 15m), ActorId, AppId, ServicePrincipalId,
        UserId, IPAddress, UserAgent, Roles, Scopes
| where Requests >= 10 or EndpointCount >= 5
| project TimeGenerated=LastSeen, FirstSeen, TimeBucket, ActorId, AppId,
    ServicePrincipalId, UserId, IPAddress, UserAgent, Roles, Scopes,
    Requests, EndpointCount, EndpointClasses, EndpointSamples,
    ResponseBytes, OperationIds
| order by TimeGenerated desc
```

#### How it works:

- Requires successful GET requests to exact group collection, membership, or member-collection routes.
- Aggregates request and endpoint breadth by scalar user/application caller, source, token claims, and 15-minute window.
- Applies a bounded burst threshold while retaining endpoint classes, paths, response volume, and operation IDs.

#### Operationalization:

- **Entity mappings:** Map user/service principal account, application ID, and source IP.
- **Triage:** Resolve delegated versus application permissions, inspect sign-in and consent history, identify enumerated relationships, compare normal caller behavior, and review subsequent role or resource access.
- **Tuning and false positives:** Baseline portals, Entra Connect, governance, access reviews, identity lifecycle, backup, security products, and approved automation by app, service principal, user, source, scope, and cadence.
- **Validation:** Enumerate groups and membership endpoints with delegated and application test tokens; verify URI normalization, paging, caller attribution, response status, and threshold behavior.

#### Sources:

- [MITRE ATT&CK T1069.003 - Cloud Groups](https://attack.mitre.org/techniques/T1069/003/)
- [Azure Monitor MicrosoftGraphActivityLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs)
- [Microsoft Graph activity logs overview](https://learn.microsoft.com/en-us/graph/microsoft-graph-activity-logs-overview)

### [[T1518.001]] - Security Software Discovery — Native security-product status queried

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0007-t1518-001-security-product-status-query
> tactic_id:: TA0007
> tactic:: Discovery
> technique_id:: T1518.001
> technique_name:: Security Software Discovery
> query_name:: Native security-product status queried
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=PrimaryAccount; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, discovery, T1518.001, defender-xdr, security-software, defender, securitycenter2, hunting

- **Detection hypothesis:** Explicit Defender status cmdlets or SecurityCenter2 product inventory queries can reveal endpoint security products and their operational state.
- **ATT&CK mapping rationale:** The selected cmdlets, namespace, and product classes directly request security-software inventory, the behavior defined by T1518.001.
- **Telemetry requirements:** Defender process creation with complete PowerShell, WMI, or CIM command lines, actor, integrity, hash, and parent context.
- **Surface note:** Management, RMM, compliance, support, and security tooling legitimately query these interfaces. Commands show an attempt, not the returned product state.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| extend NormalizedCommand = tolower(ProcessCommandLine)
| where (FileName in~ ("powershell.exe", "pwsh.exe", "powershell", "pwsh")
        and (NormalizedCommand contains "get-mpcomputerstatus"
            or NormalizedCommand contains "get-mppreference"
            or (NormalizedCommand contains "securitycenter2"
                and NormalizedCommand matches regex
                    @"(?i)\b(antivirusproduct|firewallproduct|antispywareproduct)\b")))
    or (FileName =~ "wmic.exe"
        and NormalizedCommand contains "securitycenter2"
        and NormalizedCommand matches regex
            @"(?i)\b(antivirusproduct|firewallproduct|antispywareproduct)\b")
| extend PrimaryAccount = iff(isnotempty(AccountDomain),
    strcat(AccountDomain, "\\", AccountName), AccountName)
| extend DiscoveryMethod = case(
        NormalizedCommand contains "get-mpcomputerstatus", "Get-MpComputerStatus",
        NormalizedCommand contains "get-mppreference", "Get-MpPreference",
        FileName =~ "wmic.exe", "WMIC SecurityCenter2",
        "PowerShell CIM/WMI SecurityCenter2")
| project Timestamp, DeviceId, DeviceName, PrimaryAccount,
    AccountSid, FileName, FolderPath, ProcessCommandLine,
    DiscoveryMethod, ProcessId, ProcessIntegrityLevel, SHA1,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Pairs allowed PowerShell or WMIC executables with exact Defender cmdlets or the SecurityCenter2 namespace and security-product classes.
- Labels the product-discovery method instead of matching generic antivirus words.
- Preserves scalar account, process, integrity, hash, parent, and command evidence.

#### Operationalization:

- **Entity mappings:** Map device, actor account/SID, discovery process, and process hash.
- **Triage:** Determine operator and source session, inspect process ancestry and script content, identify later defense-impairment actions, and compare the command with approved management jobs.
- **Tuning and false positives:** Baseline endpoint management, inventory, RMM, helpdesk, compliance, health checks, and security products by signer, hash, parent, account, host group, command template, and schedule.
- **Validation:** Run each documented status and WMI/CIM query on a monitored lab endpoint and confirm command-line capture and method labeling.

#### Sources:

- [MITRE ATT&CK T1518.001 - Security Software Discovery](https://attack.mitre.org/techniques/T1518/001/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft Learn - Get-MpComputerStatus](https://learn.microsoft.com/en-us/powershell/module/defender/get-mpcomputerstatus)

### [[T1135]] - Network Share Discovery — Native network-share enumeration command

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0007-t1135-network-share-enumeration
> tactic_id:: TA0007
> tactic:: Discovery
> technique_id:: T1135
> technique_name:: Network Share Discovery
> query_name:: Native network-share enumeration command
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Windows, macOS, Linux
> entity_mapping:: Host=DeviceName; Account=PrimaryAccount; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, discovery, T1135, defender-xdr, smb, nfs, network-share, hunting

- **Detection hypothesis:** Explicit native commands that list SMB or NFS shares can reveal shared storage and administrative paths available for collection or lateral movement.
- **ATT&CK mapping rationale:** Each executable is paired with its documented share-enumeration verb or cmdlet, directly expressing the T1135 discovery behavior.
- **Telemetry requirements:** Defender process creation on supported endpoints with full utility or PowerShell command lines, actor, privilege, hash, and ancestry.
- **Surface note:** The command demonstrates an enumeration attempt, not that a server responded. Logon scripts, mapped-drive repair, inventory, backup, and support workflows are common.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| extend NormalizedCommand = tolower(ProcessCommandLine)
| where (FileName in~ ("net.exe", "net1.exe")
        and NormalizedCommand matches regex @"(?i)\bview\s+\\\\[^\s]+")
    or (FileName in~ ("powershell.exe", "pwsh.exe", "powershell", "pwsh")
        and (NormalizedCommand contains "get-smbshare"
            or NormalizedCommand contains "get-smbmapping"))
    or (FileName in~ ("wmic.exe", "wmic")
        and NormalizedCommand matches regex @"(?i)\bshare\b"
        and NormalizedCommand matches regex @"(?i)\b(get|list)\b")
    or (FileName in~ ("smbclient", "smbclient.exe")
        and NormalizedCommand matches regex @"(?i)(^|\s)-l(\s|$)")
    or (FileName in~ ("showmount", "showmount.exe")
        and NormalizedCommand matches regex @"(?i)(^|\s)-e(\s|$)")
| extend PrimaryAccount = iff(isnotempty(AccountDomain),
    strcat(AccountDomain, "\\", AccountName), AccountName)
| extend DiscoveryMethod = case(
        FileName in~ ("net.exe", "net1.exe"), "Net view",
        NormalizedCommand contains "get-smbshare", "Get-SmbShare",
        NormalizedCommand contains "get-smbmapping", "Get-SmbMapping",
        FileName in~ ("wmic.exe", "wmic"), "WMIC share",
        FileName in~ ("smbclient", "smbclient.exe"), "smbclient list",
        "showmount exports")
| project Timestamp, DeviceId, DeviceName, PrimaryAccount,
    AccountSid, FileName, FolderPath, ProcessCommandLine,
    DiscoveryMethod, ProcessId, ProcessIntegrityLevel, SHA1,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Pairs Net, SMB PowerShell cmdlets, WMIC, smbclient, and showmount with explicit enumeration syntax.
- Covers Windows SMB, mapped-share, Unix SMB, and NFS export discovery without generic share keywords.
- Labels the method and returns scalar actor, process, command, privilege, hash, and parent context.

#### Operationalization:

- **Entity mappings:** Map device, actor account/SID, enumeration process, and process hash.
- **Triage:** Extract the target server, inspect source login and process ancestry, determine whether the account normally administers storage, and correlate subsequent share access, file collection, or remote execution.
- **Tuning and false positives:** Baseline logon scripts, inventory, drive mapping, backup, storage administration, support, scanners, and approved testing by signed tool, parent, account, host role, target, and schedule.
- **Validation:** Run each available enumeration form against controlled SMB and NFS servers and compare successful, denied, and unreachable command telemetry.

#### Sources:

- [MITRE ATT&CK T1135 - Network Share Discovery](https://attack.mitre.org/techniques/T1135/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft Learn - SmbShare PowerShell module](https://learn.microsoft.com/en-us/powershell/module/smbshare/)

### [[T1201]] - Password Policy Discovery — Password-policy query executed

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0007-t1201-domain-password-policy-query
> tactic_id:: TA0007
> tactic:: Discovery
> technique_id:: T1201
> technique_name:: Password Policy Discovery
> query_name:: Password-policy query executed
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
> tags:: mitre-attack, discovery, T1201, defender-xdr, password-policy, active-directory, hunting

- **Detection hypothesis:** Native account-policy commands, Active Directory cmdlets, or LDAP attribute queries can reveal password length, age, history, lockout, and fine-grained policy constraints.
- **ATT&CK mapping rationale:** The selected command forms explicitly request password or lockout policy, the discovery behavior described by T1201.
- **Telemetry requirements:** Defender process creation with complete command lines for Net, PowerShell, DSQuery, AdFind, or ldapsearch plus actor, privilege, hash, and parent context.
- **Surface note:** The command shows a policy query attempt, not whether a directory server answered. Domain administration, compliance, identity governance, and support routinely perform these queries.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| extend NormalizedCommand = tolower(ProcessCommandLine)
| where (FileName in~ ("net.exe", "net1.exe")
        and NormalizedCommand matches regex @"(?i)\baccounts\b")
    or (FileName in~ ("powershell.exe", "pwsh.exe", "powershell", "pwsh")
        and (NormalizedCommand contains "get-addefaultdomainpasswordpolicy"
            or NormalizedCommand contains "get-adfinegrainedpasswordpolicy"
            or NormalizedCommand contains "get-aduserresultantpasswordpolicy"))
    or (FileName in~ ("dsquery.exe", "adfind.exe", "adfind", "ldapsearch.exe", "ldapsearch")
        and NormalizedCommand matches regex
            @"(?i)\b(minpwdlength|maxpwdage|minpwdage|pwdhistorylength|lockoutthreshold|msds-passwordsettings)\b")
| extend PrimaryAccount = iff(isnotempty(AccountDomain),
    strcat(AccountDomain, "\\", AccountName), AccountName)
| extend DiscoveryMethod = case(
        FileName in~ ("net.exe", "net1.exe"), "Net accounts",
        NormalizedCommand contains "get-addefaultdomainpasswordpolicy", "Default domain policy",
        NormalizedCommand contains "get-adfinegrainedpasswordpolicy", "Fine-grained policy",
        NormalizedCommand contains "get-aduserresultantpasswordpolicy", "Resultant user policy",
        "LDAP password-policy attributes")
| project Timestamp, DeviceId, DeviceName, PrimaryAccount,
    AccountSid, FileName, FolderPath, ProcessCommandLine,
    DiscoveryMethod, ProcessId, ProcessIntegrityLevel, SHA1,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Requires Net accounts, exact Active Directory password-policy cmdlets, or explicit LDAP password/lockout attributes.
- Labels default, fine-grained, resultant-user, native, and LDAP discovery methods.
- Preserves scalar actor, process, command, privilege, hash, and parent evidence.

#### Operationalization:

- **Entity mappings:** Map device, actor account/SID, policy-query process, and process hash.
- **Triage:** Determine target domain and source session, inspect ancestry and script content, identify subsequent password spraying or account targeting, and compare the activity with the operator's role.
- **Tuning and false positives:** Baseline domain administration, compliance, identity management, helpdesk, health checks, vulnerability scanning, and approved assessment workflows by tool, signer/hash, account, admin host, command, and schedule.
- **Validation:** Run each available policy query in a lab domain with default and fine-grained policies and confirm command-line capture and method classification.

#### Sources:

- [MITRE ATT&CK T1201 - Password Policy Discovery](https://attack.mitre.org/techniques/T1201/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft Learn - Get-ADDefaultDomainPasswordPolicy](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-addefaultdomainpasswordpolicy)

---

### [[T1007]] - System Service Discovery — Explicit service-inventory command executed

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0007-t1007-service-inventory-command
> tactic_id:: TA0007
> tactic:: Discovery
> technique_id:: T1007
> technique_name:: System Service Discovery
> query_name:: Explicit service-inventory command executed
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Windows, Linux, macOS
> entity_mapping:: Host=DeviceName; Account=PrimaryAccount; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, discovery, T1007, defender-xdr, services, systemd, launchd, hunting

- **Detection hypothesis:** An actor can use native service-control utilities or management cmdlets to inventory installed services and their state before choosing a target for execution, persistence, or impairment.
- **ATT&CK mapping rationale:** Every selected form explicitly lists service units, service objects, or launchd jobs, which is the discovery behavior defined by T1007; generic process listing and service-start commands are excluded.
- **Telemetry requirements:** Defender process creation must preserve complete command lines for Windows service tools, PowerShell, systemd, SysV, OpenRC, or launchd utilities.
- **Surface note:** This query proves an inventory command was launched, not that it returned results or was malicious. Administration, monitoring, software deployment, and troubleshooting commonly perform the same discovery.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| extend NormalizedCommand=tolower(ProcessCommandLine)
| extend DiscoveryMethod=case(
    FileName in~ ("sc.exe", "sc")
        and NormalizedCommand matches regex @"(?i)(?:^|\s)(?:query|queryex)(?:\s|$)",
        "Service Control Manager inventory",
    FileName in~ ("wmic.exe", "wmic")
        and NormalizedCommand matches regex @"(?i)\bservice\b.*\b(?:get|list)\b",
        "WMI service inventory",
    FileName in~ ("powershell.exe", "pwsh.exe", "powershell", "pwsh")
        and (NormalizedCommand contains "get-service"
            or (NormalizedCommand has_any ("get-ciminstance", "get-wmiobject")
                and NormalizedCommand contains "win32_service")),
        "PowerShell service inventory",
    FileName in~ ("systemctl", "systemctl.exe")
        and NormalizedCommand matches regex @"(?i)\b(?:list-units|list-unit-files)\b",
        "systemd unit inventory",
    FileName =~ "service"
        and NormalizedCommand matches regex @"(?i)--status-all(?:\s|$)",
        "SysV service inventory",
    FileName =~ "rc-status",
        "OpenRC service inventory",
    FileName =~ "launchctl"
        and NormalizedCommand matches regex @"(?i)(?:^|\s)list(?:\s|$)",
        "launchd job inventory",
    "")
| where isnotempty(DiscoveryMethod)
| extend PrimaryAccount=iff(isnotempty(AccountDomain),
    strcat(AccountDomain, "\\", AccountName), AccountName)
| project Timestamp, DeviceId, DeviceName, PrimaryAccount, AccountSid,
    FileName, FolderPath, ProcessCommandLine, DiscoveryMethod,
    ProcessId, ProcessIntegrityLevel, SHA1, InitiatingProcessFileName,
    InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Restricts each executable to explicit inventory syntax rather than matching a service-tool name by itself.
- Covers Service Control Manager, WMI, PowerShell, systemd, SysV, OpenRC, and launchd inventory paths.
- Labels the discovery method and preserves scalar actor, process, privilege, hash, and parent evidence.

#### Operationalization:

- **Entity mappings:** Map device, actor account/SID, inventory process, and process hash.
- **Triage:** Inspect the exact command and ancestry, identify the interactive or remote session, compare the account with the endpoint role, and correlate later service modification, remote execution, or defense impairment.
- **Tuning and false positives:** Baseline administrators, configuration management, monitoring agents, package installers, health checks, support scripts, and approved assessment tools by signer/hash, parent, account, device role, and schedule.
- **Validation:** Execute one supported inventory form per lab platform and confirm that command-line capture and method classification do not match service-start or service-stop operations.

#### Sources:

- [MITRE ATT&CK T1007 - System Service Discovery](https://attack.mitre.org/techniques/T1007/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft Learn - Get-Service](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-service)

---

### [[T1016.001]] - Internet Connection Discovery — External-address discovery command executed

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0007-t1016-001-external-address-discovery
> tactic_id:: TA0007
> tactic:: Discovery
> technique_id:: T1016.001
> technique_name:: Internet Connection Discovery
> query_name:: External-address discovery command executed
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Windows, Linux, macOS
> entity_mapping:: Host=DeviceName; Account=PrimaryAccount; Process=FileName; FileHash=SHA1; DNS=ExternalLookupDomain
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, discovery, T1016.001, defender-xdr, public-ip, internet-connection, hunting

- **Detection hypothesis:** A process querying a public address-reflection endpoint or OpenDNS's special `myip` record may be determining whether the host can reach the Internet and which public address represents it.
- **ATT&CK mapping rationale:** The required utility-and-destination pairs explicitly request the host's Internet-facing address, a direct implementation of T1016.001 rather than generic DNS or web access.
- **Telemetry requirements:** Defender process events must contain the complete command line, including the destination supplied to curl, wget, PowerShell, nslookup, or dig.
- **Surface note:** The event establishes the discovery attempt, not a successful response. Installers, VPN clients, network diagnostics, inventory scripts, and developers legitimately query these services.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| extend NormalizedCommand=tolower(ProcessCommandLine)
| where (
        FileName in~ ("curl.exe", "curl", "wget.exe", "wget")
        and NormalizedCommand has_any
            ("api.ipify.org", "ifconfig.me", "ipinfo.io/ip", "checkip.amazonaws.com")
    )
    or (
        FileName in~ ("powershell.exe", "pwsh.exe", "powershell", "pwsh")
        and NormalizedCommand has_any
            ("invoke-restmethod", "invoke-webrequest", "irm ", "iwr ")
        and NormalizedCommand has_any
            ("api.ipify.org", "ifconfig.me", "ipinfo.io/ip", "checkip.amazonaws.com")
    )
    or (
        FileName in~ ("nslookup.exe", "nslookup")
        and NormalizedCommand contains "myip.opendns.com"
        and NormalizedCommand contains "resolver1.opendns.com"
    )
    or (
        FileName =~ "dig"
        and NormalizedCommand contains "myip.opendns.com"
        and NormalizedCommand contains "resolver1.opendns.com"
    )
| extend ExternalLookupDomain=case(
    NormalizedCommand contains "api.ipify.org", "api.ipify.org",
    NormalizedCommand contains "ifconfig.me", "ifconfig.me",
    NormalizedCommand contains "ipinfo.io/ip", "ipinfo.io",
    NormalizedCommand contains "checkip.amazonaws.com", "checkip.amazonaws.com",
    "resolver1.opendns.com")
| extend DiscoveryMethod=case(
    FileName in~ ("nslookup.exe", "nslookup"), "OpenDNS nslookup",
    FileName =~ "dig", "OpenDNS dig",
    FileName in~ ("powershell.exe", "pwsh.exe", "powershell", "pwsh"),
        "PowerShell web request",
    "Command-line web request")
| extend PrimaryAccount=iff(isnotempty(AccountDomain),
    strcat(AccountDomain, "\\", AccountName), AccountName)
| project Timestamp, DeviceId, DeviceName, PrimaryAccount, AccountSid,
    FileName, FolderPath, ProcessCommandLine, ExternalLookupDomain,
    DiscoveryMethod, ProcessId, ProcessIntegrityLevel, SHA1,
    InitiatingProcessFileName, InitiatingProcessCommandLine,
    InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Requires a known address-reflection destination together with a capable command-line client.
- Treats the OpenDNS pattern as valid only when both the special hostname and designated resolver are present.
- Returns the lookup domain as a scalar DNS entity while retaining process, account, hash, and parent context.

#### Operationalization:

- **Entity mappings:** Map device, actor account/SID, process, process hash, and external lookup domain.
- **Triage:** Determine the initiating application or script, review nearby network events and proxy responses, check whether the endpoint is newly compromised, and correlate later infrastructure selection or command-and-control traffic.
- **Tuning and false positives:** Baseline VPN and zero-trust clients, installers, asset inventory, network diagnostics, automation, monitoring, and approved red-team tools by signer/hash, parent, account, endpoint role, service, and cadence.
- **Validation:** Run each available lookup from an isolated test host with and without Internet access and verify both command visibility and destination classification.

#### Sources:

- [MITRE ATT&CK T1016.001 - Internet Connection Discovery](https://attack.mitre.org/techniques/T1016/001/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft Learn - Invoke-RestMethod](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/invoke-restmethod)

---

### [[T1518.002]] - Backup Software Discovery — Backup-provider or recovery inventory command executed

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0007-t1518-002-backup-inventory-command
> tactic_id:: TA0007
> tactic:: Discovery
> technique_id:: T1518.002
> technique_name:: Backup Software Discovery
> query_name:: Backup-provider or recovery inventory command executed
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=PrimaryAccount; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, discovery, T1518.002, defender-xdr, backup, vss, wbadmin, hunting

- **Detection hypothesis:** An actor can enumerate backup versions, status, policies, Volume Shadow Copy providers, writers, or snapshots before attempting recovery inhibition or destructive impact.
- **ATT&CK mapping rationale:** The selected native commands explicitly request backup-system or shadow-copy inventory, the software and capability discovery described by T1518.002.
- **Telemetry requirements:** Defender process creation must capture complete command lines for wbadmin, vssadmin, WMIC, and PowerShell backup or CIM cmdlets.
- **Surface note:** This query proves an inventory command was launched, not that its output was available or later acted upon. Backup operators, support, monitoring, and incident responders frequently run these commands.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| extend NormalizedCommand=tolower(ProcessCommandLine)
| extend DiscoveryMethod=case(
    FileName =~ "wbadmin.exe"
        and NormalizedCommand matches regex @"(?i)\bget\s+(?:versions|items|status|disks)\b",
        "Windows Backup inventory",
    FileName =~ "vssadmin.exe"
        and NormalizedCommand matches regex @"(?i)\blist\s+(?:providers|writers|shadows)\b",
        "Volume Shadow Copy inventory",
    FileName in~ ("wmic.exe", "wmic")
        and NormalizedCommand matches regex @"(?i)\bshadowcopy\b.*\b(?:get|list)\b",
        "WMI shadow-copy inventory",
    FileName in~ ("powershell.exe", "pwsh.exe", "powershell", "pwsh")
        and NormalizedCommand has_any ("get-wbpolicy", "get-wbsummary", "get-wbjob"),
        "PowerShell Windows Backup inventory",
    FileName in~ ("powershell.exe", "pwsh.exe", "powershell", "pwsh")
        and NormalizedCommand has_any ("get-ciminstance", "get-wmiobject")
        and NormalizedCommand has_any ("win32_shadowprovider", "win32_shadowcopy"),
        "PowerShell VSS inventory",
    "")
| where isnotempty(DiscoveryMethod)
| extend PrimaryAccount=iff(isnotempty(AccountDomain),
    strcat(AccountDomain, "\\", AccountName), AccountName)
| project Timestamp, DeviceId, DeviceName, PrimaryAccount, AccountSid,
    FileName, FolderPath, ProcessCommandLine, DiscoveryMethod,
    ProcessId, ProcessIntegrityLevel, SHA1, InitiatingProcessFileName,
    InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Couples each native binary or interpreter with a command that returns backup, VSS provider, writer, policy, version, or snapshot inventory.
- Excludes destructive backup and shadow-copy verbs, keeping the semantic focus on discovery.
- Labels the inventory path and returns scalar device, actor, process, privilege, hash, and parent evidence.

#### Operationalization:

- **Entity mappings:** Map device, actor account/SID, inventory process, and process hash.
- **Triage:** Inspect the exact target and ancestry, identify the session and account role, review subsequent shadow-copy deletion or backup-policy changes, and compare the device with approved backup infrastructure.
- **Tuning and false positives:** Baseline backup agents and operators, monitoring, disaster-recovery testing, support, forensic response, vulnerability assessment, and health checks by signer/hash, parent, account, host role, command, and schedule.
- **Validation:** Run one benign inventory command from each available family in a lab, verify classification, and confirm destructive verbs are not selected by the hunt.

#### Sources:

- [MITRE ATT&CK T1518.002 - Backup Software Discovery](https://attack.mitre.org/techniques/T1518/002/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft Learn - wbadmin get versions](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wbadmin-get-versions)
- [Microsoft Learn - vssadmin list providers](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/vssadmin-list-providers)

---

### [[T1654]] - Log Enumeration — Explicit event-log or log-directory enumeration

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0007-t1654-log-enumeration-command
> tactic_id:: TA0007
> tactic:: Discovery
> technique_id:: T1654
> technique_name:: Log Enumeration
> query_name:: Explicit event-log or log-directory enumeration
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, AccountSid, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Windows, Linux
> entity_mapping:: Host=DeviceName; Account=PrimaryAccount; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: mitre-attack, discovery, T1654, defender-xdr, event-logs, journalctl, hunting

- **Detection hypothesis:** An actor can list available Windows channels, journal metadata, or files under the system log directory to identify evidence sources before collection or deletion.
- **ATT&CK mapping rationale:** The required forms enumerate log containers or log storage directly, matching T1654; broad file listing and ordinary event viewing elsewhere are not selected.
- **Telemetry requirements:** Defender process creation must retain complete command lines for Windows event utilities, PowerShell, journalctl, and Linux directory-listing tools.
- **Surface note:** The event establishes an enumeration attempt but not readable results or malicious intent. Administration, monitoring, troubleshooting, forensics, and compliance routinely enumerate logs.

#### KQL hunting starter:

```kql
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| extend NormalizedCommand=tolower(ProcessCommandLine)
| extend EnumerationMethod=case(
    FileName =~ "wevtutil.exe"
        and NormalizedCommand matches regex @"(?i)(?:^|\s)(?:el|enum-logs)(?:\s|$)",
        "Windows event channel inventory",
    FileName in~ ("powershell.exe", "pwsh.exe", "powershell", "pwsh")
        and ((NormalizedCommand contains "get-winevent"
                and NormalizedCommand contains "-listlog")
            or (NormalizedCommand contains "get-eventlog"
                and NormalizedCommand matches regex @"(?i)(?:^|\s)-list(?:\s|$)")),
        "PowerShell event-log inventory",
    FileName =~ "journalctl"
        and NormalizedCommand has_any ("--list-boots", "--list-catalog", "--disk-usage"),
        "systemd journal inventory",
    FileName =~ "ls"
        and NormalizedCommand matches regex @"(?i)(?:^|\s)/var/log(?:/|\s|$)",
        "Linux log-directory listing",
    FileName =~ "find"
        and NormalizedCommand matches regex @"(?i)(?:^|\s)/var/log(?:/|\s|$)",
        "Linux recursive log enumeration",
    "")
| where isnotempty(EnumerationMethod)
| where not(FileName =~ "find"
    and NormalizedCommand has_any ("-delete", "-exec rm", "-exec shred"))
| extend PrimaryAccount=iff(isnotempty(AccountDomain),
    strcat(AccountDomain, "\\", AccountName), AccountName)
| project Timestamp, DeviceId, DeviceName, PrimaryAccount, AccountSid,
    FileName, FolderPath, ProcessCommandLine, EnumerationMethod,
    ProcessId, ProcessIntegrityLevel, SHA1, InitiatingProcessFileName,
    InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp desc
```

#### How it works:

- Requires list-oriented syntax for Windows channels and journal metadata or an explicit `/var/log` directory target.
- Separates Windows, PowerShell, journal, and filesystem enumeration paths for triage.
- Preserves scalar account, device, process, hash, integrity, and parent evidence.

#### Operationalization:

- **Entity mappings:** Map device, actor account/SID, enumeration process, and process hash.
- **Triage:** Inspect command scope and ancestry, determine the session and operator role, review access to specific log files or channels, and correlate later log collection, clearing, timestomping, or defense impairment.
- **Tuning and false positives:** Baseline observability agents, support scripts, compliance, forensic response, log rotation, troubleshooting, administrators, and approved assessments by signer/hash, parent, account, device role, command, and schedule.
- **Validation:** Enumerate channels or log directories on isolated Windows and Linux hosts and confirm the hunt classifies only the intended list forms.

#### Sources:

- [MITRE ATT&CK T1654 - Log Enumeration](https://attack.mitre.org/techniques/T1654/)
- [Microsoft Defender XDR DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft Learn - wevtutil](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil)
- [Microsoft Learn - Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent)
