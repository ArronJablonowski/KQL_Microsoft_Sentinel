# TA0042 - Resource Development

[[00_Master_KQL_Index|Back to the master KQL index]]

Resource Development describes infrastructure, accounts, access, and capabilities prepared before operations. These activities normally occur on adversary-controlled or third-party systems, beyond Microsoft Sentinel's direct visibility. The hunts below therefore use threat intelligence or the first victim-side appearance of a prepared resource. They are explicitly **conditional/contextual** and must not be presented as proof that Sentinel observed the external acquisition, compromise, or development step.

Every example is a **Hunting starter** with status **Syntax reviewed; tenant validation required**. None is production-ready. Validate connectors, retention, field coverage, baselines, external-user semantics, threat-intelligence quality, and campaign context before operational use.

### [[T1583.001]] - Domains — Recently supplied suspicious domain infrastructure

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0042-t1583-001-suspicious-domains
> tactic_id:: TA0042
> tactic:: Resource Development
> technique_id:: T1583.001
> technique_name:: Domains
> query_name:: Recently supplied suspicious domain infrastructure
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); threat intelligence
> sentinel_tables:: ThreatIntelIndicators
> asim_schemas:: None
> data_connectors:: Microsoft Sentinel Threat Intelligence Platforms or TAXII
> required_columns:: TimeGenerated, ObservableKey, ObservableValue, IsActive, IsDeleted, Revoked, ValidUntil, Confidence, Tags, Data, Id
> platforms:: PRE
> entity_mapping:: DNS=ObservableValue
> lookback:: 14 days
> schedule:: Daily over 14 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Low
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, PRE, threat intelligence, domain infrastructure, conditional

**Detection hypothesis:** A provider-supplied active domain indicator tagged as newly registered, lookalike, typosquatted, or phishing infrastructure may represent an adversary-acquired domain.

**ATT&CK mapping rationale:** The contextual intelligence can support T1583.001, but Sentinel sees the published indicator—not the purchase or registration event. Provider assessment and registration evidence remain necessary.

**Telemetry requirements:** The current `ThreatIntelIndicators` STIX table must be populated, and the feed must preserve useful tags or descriptions in `Tags` or `Data`.

**Surface note:** This is intelligence review, not a traffic match. Correlate the resulting domains with DNS, email, proxy, and endpoint telemetry before escalating.

#### KQL hunting starter:

```kql
ThreatIntelIndicators
| where TimeGenerated >= ago(14d)
| summarize arg_max(TimeGenerated, *) by Id
| where IsActive == true and IsDeleted == false and Revoked == false
| where isnull(ValidUntil) or ValidUntil > now()
| where ObservableKey contains "domain-name"
| extend IntelContext = tolower(strcat(Tags, " ", tostring(Data)))
| where IntelContext has_any ("newly registered", "new domain", "lookalike", "typosquat", "phishing infrastructure")
| summarize TimeGenerated=max(TimeGenerated),
            Confidence=max(Confidence),
            ValidUntil=max(ValidUntil),
            Tags=make_set(Tags, 10),
            IndicatorIds=make_set(Id, 10)
    by Domain=tolower(ObservableValue), ObservableKey
| order by Confidence desc, TimeGenerated desc
```

#### How it works:

The query first selects the newest lifecycle row for each indicator ID, then keeps current, active, nonrevoked domain indicators whose provider context explicitly describes suspicious domain preparation. The final aggregation combines current indicators for the same observable.

#### Operationalization:

- **Entity mappings:** Map `Domain` to a DNS entity.
- **Triage:** Read the complete STIX object, identify the provider, confirm registration timing and similarity evidence, and search tenant DNS, email, URL, and network records for sightings.
- **Tuning and false positives:** Tune to feed-specific vocabulary and confidence conventions. Do not treat a keyword in an untrusted description as a verdict.
- **Validation:** Ingest a benign test STIX indicator carrying one approved tag and confirm lifecycle and observable fields behave as expected.

#### Sources:

- [MITRE ATT&CK: T1583.001 Domains](https://attack.mitre.org/techniques/T1583/001/)
- [Microsoft Learn: ThreatIntelIndicators table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/threatintelindicators)
- [Microsoft Learn: Threat intelligence lifecycle](https://learn.microsoft.com/en-us/azure/sentinel/understand-threat-intelligence#threat-intelligence-lifecycle)

### [[T1583.006]] - Web Services — First-seen low-prevalence remote services

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0042-t1583-006-first-seen-web-service
> tactic_id:: TA0042
> tactic:: Resource Development
> technique_id:: T1583.006
> technique_name:: Web Services
> query_name:: First-seen low-prevalence remote services
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Defender XDR endpoint
> sentinel_tables:: DeviceNetworkEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: TimeGenerated, DeviceId, DeviceName, RemoteUrl, RemoteIP, RemotePort, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Windows; macOS; Linux
> entity_mapping:: Host=DeviceName; DNS=RemoteUrl; IP=RemoteIP; Account=InitiatingProcessAccountName
> lookback:: 14 days baseline plus 1 day active
> schedule:: Daily over 14 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Low
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, web services, first seen, endpoint, contextual

**Detection hypothesis:** A remote service not observed during the prior two weeks, contacted repeatedly by only a few devices or processes, can expose newly introduced operational infrastructure.

**ATT&CK mapping rationale:** Victim-side contact may reveal a web service acquired under T1583.006, but it cannot show whether the adversary registered or controls that service. Treat this as infrastructure discovery for correlation.

**Telemetry requirements:** Defender for Endpoint network events need at least 14 days of searchable retention and populated `RemoteUrl` values.

**Surface note:** CDNs, software updates, and rapidly changing SaaS domains create substantial novelty. The first-seen condition is a prioritization device, not a maliciousness signal.

#### KQL hunting starter:

```kql
let historical_domains =
    DeviceNetworkEvents
    | where TimeGenerated between (ago(14d) .. ago(1d))
    | where isnotempty(RemoteUrl)
    | extend RemoteDomain = tolower(RemoteUrl)
    | distinct RemoteDomain;
DeviceNetworkEvents
| where TimeGenerated >= ago(1d)
| where isnotempty(RemoteUrl)
| extend RemoteDomain = tolower(RemoteUrl)
| join kind=leftanti historical_domains on RemoteDomain
| summarize FirstSeen=min(TimeGenerated),
            LastSeen=max(TimeGenerated),
            Connections=count(),
            Devices=dcount(DeviceId),
            DeviceSamples=make_set(DeviceName, 10),
            RemoteIPs=make_set(RemoteIP, 10),
            RemotePorts=make_set(RemotePort, 10),
            Processes=make_set(InitiatingProcessFileName, 10),
            CommandLines=make_set(InitiatingProcessCommandLine, 10),
            Accounts=make_set(InitiatingProcessAccountName, 10)
    by RemoteDomain
| where Connections >= 3 and Devices <= 3
| extend TimeGenerated = LastSeen
| project TimeGenerated, FirstSeen, RemoteDomain, Connections, Devices,
          DeviceSamples, RemoteIPs, RemotePorts, Processes, CommandLines, Accounts
| order by Connections desc
```

#### How it works:

The query builds a 13-day historical domain set, removes it from the most recent day, and summarizes the remaining novel destinations with device, process, and account context.

#### Operationalization:

- **Entity mappings:** Map `RemoteDomain` to DNS, `RemoteIPs` to IP, `DeviceSamples` to Host, and `Accounts` to Account.
- **Triage:** Review domain ownership and age, initiating process lineage, signer and hash, downloaded content, proxy category, and threat-intelligence matches.
- **Tuning and false positives:** Exclude trusted update ecosystems and domain-fronted enterprise services only after inspecting process context. Adjust baseline duration to retention.
- **Validation:** Contact a controlled test domain from a monitored device and verify it appears as novel with the expected process and URL fields.

#### Sources:

- [MITRE ATT&CK: T1583.006 Web Services](https://attack.mitre.org/techniques/T1583/006/)
- [Microsoft Learn: DeviceNetworkEvents table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/devicenetworkevents)

### [[T1584.008]] - Network Devices — Intelligence tagged as compromised network infrastructure

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0042-t1584-008-compromised-network-device-intel
> tactic_id:: TA0042
> tactic:: Resource Development
> technique_id:: T1584.008
> technique_name:: Network Devices
> query_name:: Intelligence tagged as compromised network infrastructure
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); threat intelligence
> sentinel_tables:: ThreatIntelIndicators
> asim_schemas:: None
> data_connectors:: Microsoft Sentinel Threat Intelligence Platforms or TAXII
> required_columns:: TimeGenerated, ObservableKey, ObservableValue, IsActive, IsDeleted, Revoked, ValidUntil, Confidence, Tags, Data, Id
> platforms:: PRE; Network Devices
> entity_mapping:: IP=ObservableValue; DNS=ObservableValue
> lookback:: 14 days
> schedule:: Daily over 14 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Low
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, PRE, compromised infrastructure, network device, conditional

**Detection hypothesis:** Active IP or domain intelligence explicitly describing compromised routers, VPN appliances, gateways, or firewalls may identify infrastructure appropriated for adversary operations.

**ATT&CK mapping rationale:** Provider context can support T1584.008, but the Sentinel row is a third-party assertion rather than observation of the compromise itself.

**Telemetry requirements:** A trusted intelligence feed must preserve descriptive text or tags and expose IP or domain STIX observables in `ThreatIntelIndicators`.

**Surface note:** Require corroboration such as scanning, authentication, email, or network sightings. Shared hosting or reassigned IP space can rapidly stale an infrastructure label.

#### KQL hunting starter:

```kql
ThreatIntelIndicators
| where TimeGenerated >= ago(14d)
| summarize arg_max(TimeGenerated, *) by Id
| where IsActive == true and IsDeleted == false and Revoked == false
| where isnull(ValidUntil) or ValidUntil > now()
| where ObservableKey contains "ipv4-addr"
    or ObservableKey contains "ipv6-addr"
    or ObservableKey contains "domain-name"
| extend IntelContext = tolower(strcat(Tags, " ", tostring(Data)))
| where IntelContext contains "compromised router"
    or IntelContext contains "compromised firewall"
    or IntelContext contains "compromised vpn"
    or IntelContext contains "compromised gateway"
    or IntelContext contains "network device botnet"
| summarize TimeGenerated=max(TimeGenerated),
            Confidence=max(Confidence),
            ValidUntil=max(ValidUntil),
            Tags=make_set(Tags, 10),
            IndicatorIds=make_set(Id, 10)
    by ObservableValue, ObservableKey
| order by Confidence desc, TimeGenerated desc
```

#### How it works:

The query selects the newest lifecycle row for each indicator ID before applying current-state controls, restricts observables to network-relevant types, and searches provider context for explicit compromised-device assessments.

#### Operationalization:

- **Entity mappings:** Map IP observables to IP and domain observables to DNS based on `ObservableKey`.
- **Triage:** Validate provider confidence and timestamps, inspect passive DNS and ASN history, and search all tenant telemetry for the observable.
- **Tuning and false positives:** Maintain provider-specific trust and expiry policies. Avoid permanent blocks based only on this contextual result.
- **Validation:** Import a test indicator carrying a network-device tag and verify type-aware entity mapping and expiration handling.

#### Sources:

- [MITRE ATT&CK: T1584.008 Network Devices](https://attack.mitre.org/techniques/T1584/008/)
- [Microsoft Learn: ThreatIntelIndicators table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/threatintelindicators)
- [Microsoft Learn: Threat intelligence lifecycle](https://learn.microsoft.com/en-us/azure/sentinel/understand-threat-intelligence#threat-intelligence-lifecycle)

### [[T1585.002]] - Email Accounts — First-contact public-mail sender reaches many recipients

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0042-t1585-002-first-contact-public-mail
> tactic_id:: TA0042
> tactic:: Resource Development
> technique_id:: T1585.002
> technique_name:: Email Accounts
> query_name:: First-contact public-mail sender reaches many recipients
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Defender XDR email
> sentinel_tables:: EmailEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: TimeGenerated, EmailDirection, IsFirstContact, SenderFromAddress, SenderFromDomain, SenderIPv4, RecipientEmailAddress, Subject, DeliveryAction, ThreatTypes, AuthenticationDetails
> platforms:: PRE; Office Suite; SaaS
> entity_mapping:: Account=SenderFromAddress; IP=SenderIPv4; Mailbox=RecipientEmailAddress
> lookback:: 7 days
> schedule:: Every 1 hour over 7 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Low
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, email account, first contact, contextual, Defender XDR

**Detection hypothesis:** A previously unseen sender using a public email provider to contact many employees at once may be a newly established operational account.

**ATT&CK mapping rationale:** This is victim-side evidence of account use that can contextualize T1585.002. It does not observe the adversary creating the account and can also describe ordinary outreach.

**Telemetry requirements:** Defender email events must populate `IsFirstContact`, sender domain, authentication detail, and per-recipient delivery records.

**Surface note:** Public-mail providers are legitimate and high volume. Campaign content and sender authentication are required to assess risk.

#### KQL hunting starter:

```kql
EmailEvents
| where TimeGenerated >= ago(7d)
| where EmailDirection =~ "Inbound" and IsFirstContact == true
| where SenderFromDomain in~ ("gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "proton.me", "protonmail.com", "icloud.com")
| summarize FirstSeen=min(TimeGenerated),
            LastSeen=max(TimeGenerated),
            Messages=dcount(NetworkMessageId),
            Recipients=dcount(RecipientEmailAddress),
            RecipientSamples=make_set(RecipientEmailAddress, 20),
            Subjects=make_set(Subject, 10),
            SenderIPs=make_set(SenderIPv4, 10),
            DeliveryActions=make_set(DeliveryAction, 10),
            ThreatVerdicts=make_set(ThreatTypes, 10),
            Authentication=make_set(AuthenticationDetails, 10)
    by SenderFromAddress, SenderFromDomain
| where Recipients >= 5
| extend TimeGenerated = LastSeen
| project TimeGenerated, FirstSeen, SenderFromAddress, SenderFromDomain, Messages,
          Recipients, RecipientSamples, Subjects, SenderIPs, DeliveryActions,
          ThreatVerdicts, Authentication
| order by Recipients desc
```

#### How it works:

The query uses Defender's first-contact signal, restricts results to common public-mail domains, and identifies one sender reaching a broad recipient set during the review period.

#### Operationalization:

- **Entity mappings:** Map `SenderFromAddress` and recipients to Account or Mailbox and populated `SenderIPs` to IP.
- **Triage:** Review full message content, reply-to and envelope sender, authentication results, recipient roles, URL and attachment telemetry, and prior sender reputation.
- **Tuning and false positives:** Expect recruiting, sales, customer support, and community outreach. Tune recipient threshold and allowlist verified workflows, not an entire public provider.
- **Validation:** Send a sanctioned campaign from a new test account to disposable recipients and verify first-contact semantics.

#### Sources:

- [MITRE ATT&CK: T1585.002 Email Accounts](https://attack.mitre.org/techniques/T1585/002/)
- [Microsoft Learn: EmailEvents table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/emailevents)

### [[T1586.003]] - Cloud Accounts — Successful high-risk cloud sign-ins from new sources

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0042-t1586-003-risky-cloud-account
> tactic_id:: TA0042
> tactic:: Resource Development
> technique_id:: T1586.003
> technique_name:: Cloud Accounts
> query_name:: Successful high-risk cloud sign-ins from new sources
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Entra ID
> sentinel_tables:: SigninLogs
> asim_schemas:: Authentication when normalized as an alternative
> data_connectors:: Microsoft Entra ID; Microsoft Entra ID Protection recommended
> required_columns:: TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, ResultType, RiskLevelDuringSignIn, RiskState, ConditionalAccessStatus, Location, DeviceDetail
> platforms:: PRE; Identity Provider; SaaS
> entity_mapping:: Account=UserPrincipalName; IP=IPAddress
> lookback:: 14 days baseline plus 1 day active
> schedule:: Every 1 hour over 14 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Low
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, compromised cloud account, risky sign-in, contextual

**Detection hypothesis:** A successful medium- or high-risk sign-in from an IP not used by that account during the previous two weeks can surface the victim-side use of a compromised cloud identity.

**ATT&CK mapping rationale:** The behavior may contextualize T1586.003 but often maps operationally to Valid Accounts once used against the victim. It does not show when or how the account was compromised.

**Telemetry requirements:** Entra sign-in data must include risk enrichment and at least 14 days of searchable history.

**Surface note:** This hunt can find compromised tenant accounts as well as adversary-controlled external identities. Determine account ownership before assigning Resource Development.

#### KQL hunting starter:

```kql
let historical_sources =
    SigninLogs
    | where TimeGenerated between (ago(14d) .. ago(1d))
    | where ResultType == "0"
    | where isnotempty(UserPrincipalName) and isnotempty(IPAddress)
    | distinct UserPrincipalName, IPAddress;
SigninLogs
| where TimeGenerated >= ago(1d)
| where ResultType == "0"
| where RiskLevelDuringSignIn in~ ("medium", "high")
| where isnotempty(UserPrincipalName) and isnotempty(IPAddress)
| join kind=leftanti historical_sources on UserPrincipalName, IPAddress
| summarize FirstSeen=min(TimeGenerated),
            LastSeen=max(TimeGenerated),
            SignIns=count(),
            Applications=make_set(AppDisplayName, 10),
            RiskLevels=make_set(RiskLevelDuringSignIn, 5),
            RiskStates=make_set(RiskState, 5),
            ConditionalAccess=make_set(ConditionalAccessStatus, 5),
            Locations=make_set(Location, 10),
            Devices=make_set(tostring(DeviceDetail), 10)
    by UserPrincipalName, IPAddress
| extend TimeGenerated = LastSeen
| project TimeGenerated, FirstSeen, UserPrincipalName, IPAddress, SignIns,
          Applications, RiskLevels, RiskStates, ConditionalAccess, Locations, Devices
| order by SignIns desc
```

#### How it works:

The query learns successful account/IP pairs from the historical period, removes them from recent successful high-risk events, and preserves sign-in context for the remaining novel sources.

#### Operationalization:

- **Entity mappings:** Map `UserPrincipalName` to Account and `IPAddress` to IP.
- **Triage:** Confirm whether the identity is internal, guest, partner, or service-owned; review risk detections, MFA, device, session activity, and audit actions after the sign-in.
- **Tuning and false positives:** Account for mobile carriers, VPNs, travel, and proxy rotation. Do not globally suppress high-risk results because an IP is common.
- **Validation:** Use a permitted test identity and risk-simulation process or replay representative rows in a lab workspace.

#### Sources:

- [MITRE ATT&CK: T1586.003 Cloud Accounts](https://attack.mitre.org/techniques/T1586/003/)
- [Microsoft Learn: SigninLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs)

### [[T1587.001]] - Malware — First-seen low-prevalence executable content

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0042-t1587-001-first-seen-executable
> tactic_id:: TA0042
> tactic:: Resource Development
> technique_id:: T1587.001
> technique_name:: Malware
> query_name:: First-seen low-prevalence executable content
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Defender XDR endpoint
> sentinel_tables:: DeviceFileEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: TimeGenerated, DeviceId, DeviceName, ActionType, FileName, FolderPath, SHA256, FileOriginUrl, FileOriginIP, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Windows; macOS; Linux
> entity_mapping:: Host=DeviceName; File=FileName; FileHash=SHA256; URL=FileOriginUrl; IP=FileOriginIP; Account=InitiatingProcessAccountName
> lookback:: 14 days baseline plus 1 day active
> schedule:: Daily over 14 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Low
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, malware development, first seen, contextual, endpoint

**Detection hypothesis:** An executable or script hash not seen in the prior two weeks and created on only a few devices may be a newly introduced capability worth reverse-engineering.

**ATT&CK mapping rationale:** Victim-side file creation cannot observe malware development. It is contextual evidence of a capability's first appearance and should be mapped to T1587.001 only when external research supports adversary development.

**Telemetry requirements:** Defender file-event retention must cover the baseline, and SHA-256 collection must be sufficiently complete for the selected file types.

**Surface note:** This same hunt is often more appropriately mapped to delivery, execution, or ingress transfer. Preserve the distinction in analytic metadata.

#### KQL hunting starter:

```kql
let historical_hashes =
    DeviceFileEvents
    | where TimeGenerated between (ago(14d) .. ago(1d))
    | where isnotempty(SHA256)
    | distinct SHA256;
DeviceFileEvents
| where TimeGenerated >= ago(1d)
| where ActionType in~ ("FileCreated", "FileRenamed")
| where isnotempty(SHA256)
| where FileName matches regex @"(?i)\.(exe|dll|sys|ps1|js|vbs|hta|sh|py)$"
| join kind=leftanti historical_hashes on SHA256
| summarize FirstSeen=min(TimeGenerated),
            LastSeen=max(TimeGenerated),
            Events=count(),
            Devices=dcount(DeviceId),
            DeviceSamples=make_set(DeviceName, 10),
            Paths=make_set(FolderPath, 10),
            Origins=make_set(FileOriginUrl, 10),
            OriginIPs=make_set(FileOriginIP, 10),
            ParentProcesses=make_set(InitiatingProcessFileName, 10),
            ParentCommands=make_set(InitiatingProcessCommandLine, 10),
            Accounts=make_set(InitiatingProcessAccountName, 10)
    by SHA256, FileName
| where Devices <= 3
| extend TimeGenerated = LastSeen
| project TimeGenerated, FirstSeen, SHA256, FileName, Events, Devices,
          DeviceSamples, Paths, Origins, OriginIPs, ParentProcesses,
          ParentCommands, Accounts
| order by Events desc
```

#### How it works:

The query removes hashes seen in the historical period, then summarizes recent executable and script creation with origin, device, parent-process, and account context.

#### Operationalization:

- **Entity mappings:** Map SHA-256 to FileHash, file name to File, devices to Host, origins to URL/IP, and accounts to Account.
- **Triage:** Check signer, prevalence across Defender, file origin, parent lineage, sandbox behavior, network activity, and related alerts.
- **Tuning and false positives:** Expect internally built software, developer output, installers, and freshly updated applications. Suppress by trusted signer and deployment path only after validation.
- **Validation:** Place a harmless uniquely hashed executable in a monitored lab device and verify the baseline exclusion and file metadata.

#### Sources:

- [MITRE ATT&CK: T1587.001 Malware](https://attack.mitre.org/techniques/T1587/001/)
- [Microsoft Learn: DeviceFileEvents table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/devicefileevents)

### [[T1608.001]] - Upload Malware — External cloud user uploads executable or archive content

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0042-t1608-001-external-cloud-upload
> tactic_id:: TA0042
> tactic:: Resource Development
> technique_id:: T1608.001
> technique_name:: Upload Malware
> query_name:: External cloud user uploads executable or archive content
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Defender for Cloud Apps
> sentinel_tables:: CloudAppEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR; Microsoft Defender for Cloud Apps
> required_columns:: TimeGenerated, ActionType, ActivityType, Application, AccountDisplayName, AccountId, IPAddress, IsExternalUser, IsAnonymousProxy, ObjectName, ObjectType, RawEventData
> platforms:: PRE; SaaS
> entity_mapping:: Account=AccountId; IP=IPAddress; File=ObjectName
> lookback:: 7 days
> schedule:: Every 1 hour over 7 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Low
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, staging, cloud upload, external user, conditional

**Detection hypothesis:** An external user or anonymous-proxy session uploading executable, script, archive, or disk-image content to a connected cloud application may be staging an operational capability.

**ATT&CK mapping rationale:** The upload behavior is consistent with T1608.001 only when investigation confirms malicious content and operational staging. A risky extension alone is not malware.

**Telemetry requirements:** Defender for Cloud Apps must cover the relevant service and emit file names plus external-user or proxy context.

**Surface note:** The query observes uploads into cloud apps visible to the organization. Staging on unrelated attacker-controlled services remains invisible.

#### KQL hunting starter:

```kql
CloudAppEvents
| where TimeGenerated >= ago(7d)
| extend NormalizedAction = tolower(strcat(ActionType, " ", ActivityType)),
         NormalizedObject = tolower(ObjectName)
| where NormalizedAction contains "upload"
| where NormalizedObject matches regex @"(?i)\.(exe|dll|sys|ps1|js|vbs|hta|sh|iso|img|zip|rar|7z)$"
| where IsExternalUser == true or IsAnonymousProxy == true
| summarize FirstSeen=min(TimeGenerated),
            LastSeen=max(TimeGenerated),
            Events=count(),
            Objects=make_set(ObjectName, 20),
            ObjectTypes=make_set(ObjectType, 10),
            Applications=make_set(Application, 10),
            Actions=make_set(ActionType, 10),
            RawSamples=make_set(tostring(RawEventData), 5)
    by AccountId, AccountDisplayName, IPAddress, IsExternalUser, IsAnonymousProxy
| extend TimeGenerated = LastSeen
| project TimeGenerated, FirstSeen, AccountId, AccountDisplayName, IPAddress,
          IsExternalUser, IsAnonymousProxy, Events, Objects, ObjectTypes,
          Applications, Actions, RawSamples
| order by Events desc
```

#### How it works:

The hunt identifies upload actions, filters file-like object names to potentially active or packaged content, and prioritizes sessions marked external or anonymous-proxy before summarizing the actor and objects.

#### Operationalization:

- **Entity mappings:** Map `AccountId` to Account, `IPAddress` to IP, and values in `Objects` to File.
- **Triage:** Retrieve the file safely, check hash and signer, review sharing permissions, determine intended audience, and inspect the actor's other cloud actions.
- **Tuning and false positives:** Expect software distribution, support exchanges, and developer collaboration. Tailor extensions and trusted applications by business process.
- **Validation:** Upload a harmless test archive through an external lab identity and confirm action, object, and external-user semantics.

#### Sources:

- [MITRE ATT&CK: T1608.001 Upload Malware](https://attack.mitre.org/techniques/T1608/001/)
- [Microsoft Learn: CloudAppEvents table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/cloudappevents)

### [[T1608.005]] - Link Target — Newly observed domains embedded in inbound mail

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0042-t1608-005-new-email-link-domain
> tactic_id:: TA0042
> tactic:: Resource Development
> technique_id:: T1608.005
> technique_name:: Link Target
> query_name:: Newly observed domains embedded in inbound mail
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Defender XDR email
> sentinel_tables:: EmailUrlInfo, EmailEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: TimeGenerated, NetworkMessageId, Url, UrlDomain, EmailDirection, SenderFromAddress, SenderFromDomain, RecipientEmailAddress, Subject, DeliveryAction, ThreatTypes
> platforms:: PRE; Office Suite; SaaS
> entity_mapping:: DNS=UrlDomain; URL=Url; Account=SenderFromAddress; Mailbox=RecipientEmailAddress
> lookback:: 14 days baseline plus 2 days active
> schedule:: Every 1 hour over 14 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Low
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, link target, first seen, email, contextual

**Detection hypothesis:** A domain absent from the prior two weeks of email telemetry and suddenly embedded across inbound messages may be a newly staged link target.

**ATT&CK mapping rationale:** First victim-side delivery can contextualize T1608.005, but it does not show the adversary creating the landing page. Confirm hosting and content before applying the Resource Development mapping.

**Telemetry requirements:** Defender email URL and event tables need at least 14 days of retention and consistent message IDs.

**Surface note:** Legitimate new marketing and SaaS domains are common. Novelty must be combined with sender, content, reputation, and recipient targeting.

#### KQL hunting starter:

```kql
let historical_domains =
    EmailUrlInfo
    | where TimeGenerated between (ago(14d) .. ago(2d))
    | where isnotempty(UrlDomain)
    | extend Domain = tolower(UrlDomain)
    | distinct Domain;
let recent_urls =
    EmailUrlInfo
    | where TimeGenerated >= ago(2d)
    | where isnotempty(UrlDomain) and isnotempty(Url)
    | extend Domain = tolower(UrlDomain), UrlTime=TimeGenerated
    | join kind=leftanti historical_domains on Domain
    | project NetworkMessageId, Domain, Url, UrlTime;
recent_urls
| join kind=inner (
    EmailEvents
    | where TimeGenerated >= ago(2d)
    | where EmailDirection =~ "Inbound"
    | project NetworkMessageId, SenderFromAddress, SenderFromDomain,
              RecipientEmailAddress, Subject, DeliveryAction, ThreatTypes
) on NetworkMessageId
| summarize FirstSeen=min(UrlTime),
            LastSeen=max(UrlTime),
            Messages=dcount(NetworkMessageId),
            Recipients=dcount(RecipientEmailAddress),
            RecipientSamples=make_set(RecipientEmailAddress, 20),
            UrlSamples=make_set(Url, 10),
            Subjects=make_set(Subject, 10),
            DeliveryActions=make_set(DeliveryAction, 10),
            ThreatVerdicts=make_set(ThreatTypes, 10)
    by Domain, SenderFromAddress, SenderFromDomain
| where Messages >= 2 or Recipients >= 3
| extend TimeGenerated = LastSeen
| project TimeGenerated, FirstSeen, Domain, SenderFromAddress, SenderFromDomain,
          Messages, Recipients, RecipientSamples, UrlSamples, Subjects,
          DeliveryActions, ThreatVerdicts
| order by Recipients desc, Messages desc
```

#### How it works:

The query removes domains observed in the historical email baseline, joins recent novel URLs to inbound message context, and retains domains delivered more than once or to several recipients.

#### Operationalization:

- **Entity mappings:** Map `Domain` to DNS, URL samples to URL, sender to Account, and recipients to Mailbox.
- **Triage:** Inspect redirect chains and landing content safely, domain registration and certificate history, sender authentication, campaign clustering, and click telemetry.
- **Tuning and false positives:** Exclude trusted service domains only after considering subdomain and redirect behavior. Tune baseline around retention and seasonal mail campaigns.
- **Validation:** Send a safe URL on a newly created test subdomain and confirm its absence from baseline and correlation to the test message.

#### Sources:

- [MITRE ATT&CK: T1608.005 Link Target](https://attack.mitre.org/techniques/T1608/005/)
- [Microsoft Learn: EmailUrlInfo table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/emailurlinfo)
- [Microsoft Learn: EmailEvents table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/emailevents)

### [[T1587.002]] - Code Signing Certificates — First-seen signer on newly created executable content

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0042-t1587-002-first-seen-signer
> tactic_id:: TA0042
> tactic:: Resource Development
> technique_id:: T1587.002
> technique_name:: Code Signing Certificates
> query_name:: First-seen signer on newly created executable content
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Defender XDR endpoint
> sentinel_tables:: DeviceFileCertificateInfo, DeviceFileEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: TimeGenerated, DeviceId, DeviceName, SHA1, IsSigned, IsTrusted, Signer, SignerHash, Issuer, CertificateCreationTime, CertificateExpirationTime, ActionType, FileName, FolderPath, FileOriginUrl, InitiatingProcessFileName, InitiatingProcessAccountName
> platforms:: PRE; Windows
> entity_mapping:: Host=DeviceSamples; File=FileName; FileHash=SHA1; URL=OriginUrls; Account=Accounts
> lookback:: 30 days baseline plus 1 day active
> schedule:: Interactive hunt; reduce the baseline to 14d or externalize it before scheduled-rule use
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Low
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, code signing, signer novelty, endpoint, contextual

**Detection hypothesis:** A signer certificate absent from the prior month and attached to newly created executable content on only a few endpoints may represent a newly operationalized signing capability.

**ATT&CK mapping rationale:** The endpoint observes use of a certificate, not adversary acquisition or development of it. Apply T1587.002 only when signer provenance and external research support adversary-controlled code signing; otherwise delivery or execution mappings are more appropriate.

**Telemetry requirements:** Defender file-certificate verification and file-creation events must be available with a stable `SHA1` and enough retention to build signer prevalence.

**Surface note:** Unsigned files never enter this hunt, catalog signatures can behave differently from embedded signatures, and trusted newly issued enterprise certificates are common. Certificate novelty is triage context, not a malicious verdict.

#### KQL hunting starter:

```kql
let historical_signers =
    DeviceFileCertificateInfo
    | where TimeGenerated between (ago(30d) .. ago(1d))
    | where IsSigned == true and isnotempty(SignerHash)
    | distinct SignerHash;
let recent_certificates =
    DeviceFileCertificateInfo
    | where TimeGenerated >= ago(1d)
    | where IsSigned == true and isnotempty(SignerHash) and isnotempty(SHA1)
    | join kind=leftanti historical_signers on SignerHash
    | where IsTrusted == false
        or CertificateCreationTime >= ago(45d)
        or CertificateExpirationTime <= now() + 30d
    | project DeviceId, SHA1, CertificateTime=TimeGenerated, IsTrusted,
              Signer, SignerHash, Issuer, CertificateCreationTime,
              CertificateExpirationTime;
DeviceFileEvents
| where TimeGenerated >= ago(1d)
| where ActionType in~ ("FileCreated", "FileRenamed")
| where isnotempty(SHA1)
| where FileName matches regex @"(?i)\.(exe|dll|sys|msi|ps1|js|vbs|hta)$"
| project DeviceId, DeviceName, SHA1, FileTime=TimeGenerated, FileName,
          FolderPath, FileOriginUrl, InitiatingProcessFileName,
          InitiatingProcessAccountName
| join kind=inner recent_certificates on DeviceId, SHA1
| summarize FirstSeen=min(FileTime),
            LastSeen=max(FileTime),
            Events=count(),
            Devices=dcount(DeviceId),
            DeviceSamples=make_set(DeviceName, 10),
            Paths=make_set(FolderPath, 10),
            OriginUrls=make_set(FileOriginUrl, 10),
            ParentProcesses=make_set(InitiatingProcessFileName, 10),
            Accounts=make_set(InitiatingProcessAccountName, 10),
            TrustStates=make_set(IsTrusted, 5),
            CertificateCreated=make_set(CertificateCreationTime, 5),
            CertificateExpires=make_set(CertificateExpirationTime, 5)
    by SignerHash, Signer, Issuer, SHA1, FileName
| where Devices <= 3
| extend TimeGenerated = LastSeen
| project TimeGenerated, FirstSeen, SignerHash, Signer, Issuer, SHA1,
          FileName, Events, Devices, DeviceSamples, Paths, OriginUrls,
          ParentProcesses, Accounts, TrustStates, CertificateCreated,
          CertificateExpires
| order by Events desc
```

#### How it works:

The query removes signer hashes seen during the historical period, restricts recent certificate records to suspicious trust or lifetime context, joins them to newly created active content, and retains low device prevalence.

#### Operationalization:

- **Entity mappings:** Map devices to Host, `FileName` to File, `SHA1` to FileHash, origin values to URL, and accounts to Account.
- **Triage:** Validate the full certificate chain, revocation state, signer organization, timestamp, global and tenant file prevalence, source URL, parent process, and related execution or network behavior.
- **Tuning and false positives:** Expect internal software, freshly renewed certificates, vendor updates, development builds, and short-lived signing services. Suppress by verified signer and deployment workflow, not signer display name alone.
- **Validation:** Sign and deploy a harmless uniquely hashed test binary with a lab certificate, confirming certificate-to-file joining and the historical signer exclusion.

#### Sources:

- [MITRE ATT&CK: T1587.002 Code Signing Certificates](https://attack.mitre.org/techniques/T1587/002/)
- [Microsoft Learn: DeviceFileCertificateInfo table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/devicefilecertificateinfo)
- [Microsoft Learn: DeviceFileEvents table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/devicefileevents)

### [[T1608.002]] - Upload Tool — Novel script or package uploaded by an external cloud identity

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0042-t1608-002-external-tool-upload
> tactic_id:: TA0042
> tactic:: Resource Development
> technique_id:: T1608.002
> technique_name:: Upload Tool
> query_name:: Novel script or package uploaded by an external cloud identity
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Defender for Cloud Apps
> sentinel_tables:: CloudAppEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR; Microsoft Defender for Cloud Apps
> required_columns:: TimeGenerated, ActionType, ActivityType, Application, AccountDisplayName, AccountId, IPAddress, IsExternalUser, IsAnonymousProxy, ObjectName, ObjectType, ActivityObjects, UncommonForUser, RawEventData
> platforms:: PRE; SaaS
> entity_mapping:: Account=AccountId; IP=IPAddress; File=ObjectSamples
> lookback:: 14 days baseline plus 1 day active
> schedule:: Every 1 hour over 14 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Low
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, tool staging, cloud upload, external identity, contextual

**Detection hypothesis:** An external or anonymous-proxy cloud identity uploading a script, package, or administrative artifact not seen in the previous two weeks may be staging a tool for later operations.

**ATT&CK mapping rationale:** The query directly observes an upload but cannot determine whether the object is a benign utility, malware, or adversary tooling. T1608.002 requires confirmation that the destination and content are being staged for adversary use.

**Telemetry requirements:** Defender for Cloud Apps must cover the destination service and normalize upload activity, object name, account, and external-user or proxy context.

**Surface note:** The hunt sees only cloud applications connected to the organization. It cannot observe staging in unrelated attacker infrastructure, and some services place the file name only in `ActivityObjects` or `RawEventData`.

#### KQL hunting starter:

```kql
let historical_objects =
    CloudAppEvents
    | where TimeGenerated between (ago(14d) .. ago(1d))
    | extend ActionText=tolower(strcat(ActionType, " ", ActivityType)),
             ObjectKey=strcat(Application, "|", tolower(ObjectName))
    | where ActionText contains "upload" and isnotempty(ObjectName)
    | distinct ObjectKey;
CloudAppEvents
| where TimeGenerated >= ago(1d)
| extend ActionText=tolower(strcat(ActionType, " ", ActivityType)),
         ObjectKey=strcat(Application, "|", tolower(ObjectName)),
         NormalizedObject=tolower(ObjectName)
| where ActionText contains "upload"
| where NormalizedObject matches regex @"(?i)\.(ps1|psm1|js|jse|vbs|py|sh|jar|war|nupkg|whl|deb|rpm|pkg|dmg)$"
| where IsExternalUser == true or IsAnonymousProxy == true
| join kind=leftanti historical_objects on ObjectKey
| summarize FirstSeen=min(TimeGenerated),
            LastSeen=max(TimeGenerated),
            Events=count(),
            ObjectSamples=make_set(ObjectName, 20),
            ObjectTypes=make_set(ObjectType, 10),
            Applications=make_set(Application, 10),
            Actions=make_set(strcat(ActionType, "/", ActivityType), 10),
            ActivityObjectSamples=make_set(tostring(ActivityObjects), 5),
            UncommonFeatures=make_set(tostring(UncommonForUser), 5),
            RawSamples=make_set(tostring(RawEventData), 5)
    by AccountId, AccountDisplayName, IPAddress, IsExternalUser, IsAnonymousProxy
| extend TimeGenerated = LastSeen
| project TimeGenerated, FirstSeen, AccountId, AccountDisplayName, IPAddress,
          IsExternalUser, IsAnonymousProxy, Events, ObjectSamples, ObjectTypes,
          Applications, Actions, ActivityObjectSamples, UncommonFeatures, RawSamples
| order by Events desc
```

#### How it works:

The hunt removes application/object pairs previously uploaded, selects current upload actions for tool-like script and package formats, and requires an external identity or anonymous-proxy session before summarizing actor context.

#### Operationalization:

- **Entity mappings:** Map `AccountId` to Account, `IPAddress` to IP, and values in `ObjectSamples` to File.
- **Triage:** Retrieve the object safely, calculate hashes, inspect code and signer, check sharing or publishing actions, identify the intended audience, and review other activity by the account.
- **Tuning and false positives:** Developer collaboration, support exchanges, build artifacts, and partner software delivery are common. Baseline approved application, account, package type, and repository combinations.
- **Validation:** Upload a harmless uniquely named script or package through an approved external test identity and verify activity normalization and baseline removal.

#### Sources:

- [MITRE ATT&CK: T1608.002 Upload Tool](https://attack.mitre.org/techniques/T1608/002/)
- [Microsoft Learn: CloudAppEvents table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/cloudappevents)

### [[T1585.003]] - Cloud Accounts — First-seen external cloud identity with broad activity

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0042-t1585-003-first-seen-cloud-identity
> tactic_id:: TA0042
> tactic:: Resource Development
> technique_id:: T1585.003
> technique_name:: Cloud Accounts
> query_name:: First-seen external cloud identity with broad activity
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Defender for Cloud Apps
> sentinel_tables:: CloudAppEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR; Microsoft Defender for Cloud Apps
> required_columns:: TimeGenerated, AccountId, AccountDisplayName, AccountType, IsExternalUser, Application, ActionType, ActivityType, ObjectId, ObjectName, ObjectType, IPAddress, IsAnonymousProxy, UncommonForUser, LastSeenForUser
> platforms:: PRE; SaaS
> entity_mapping:: Account=AccountId; IP=PrimaryIPAddress; CloudApplication=ApplicationSamples
> lookback:: 14 days baseline plus 1 day active
> schedule:: Every 1 hour over 14 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Low
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, cloud accounts, first seen, external identity, contextual

**Detection hypothesis:** An external cloud identity with no prior tenant-visible activity that immediately acts across several applications or objects may be an operational account introduced for a campaign.

**ATT&CK mapping rationale:** Victim telemetry observes first use, not establishment of the cloud account. Map to T1585.003 only after identity provenance, ownership, and campaign context support adversary-created infrastructure.

**Telemetry requirements:** Defender for Cloud Apps must retain at least two weeks of activity and consistently populate account ID and external-user classification across the connected services.

**Surface note:** New guests, consultants, acquired-company users, service identities, and partner accounts are frequent legitimate matches. `IsExternalUser` semantics and account IDs are application dependent.

#### KQL hunting starter:

```kql
let historical_accounts =
    CloudAppEvents
    | where TimeGenerated between (ago(14d) .. ago(1d))
    | where IsExternalUser == true and isnotempty(AccountId)
    | distinct AccountId;
CloudAppEvents
| where TimeGenerated >= ago(1d)
| where IsExternalUser == true and isnotempty(AccountId)
| join kind=leftanti historical_accounts on AccountId
| summarize FirstSeen=min(TimeGenerated),
            LastSeen=max(TimeGenerated),
            Events=count(),
            ApplicationCount=dcount(Application),
            ObjectCount=dcount(ObjectId),
            AnonymousProxyEvents=countif(IsAnonymousProxy == true),
            ApplicationSamples=make_set(Application, 10),
            ActionSamples=make_set(strcat(ActionType, "/", ActivityType), 20),
            ObjectSamples=make_set(strcat(ObjectType, ":", ObjectName), 20),
            PrimaryIPAddress=take_any(IPAddress),
            IPAddresses=make_set(IPAddress, 20),
            IPAddressCount=dcount(IPAddress),
            UncommonFeatures=make_set(tostring(UncommonForUser), 10),
            LastSeenFeatures=make_set(tostring(LastSeenForUser), 10)
    by AccountId, AccountDisplayName, AccountType
| where Events >= 3
    and (ApplicationCount >= 2 or ObjectCount >= 3 or AnonymousProxyEvents >= 1)
| extend TimeGenerated = LastSeen
| project TimeGenerated, FirstSeen, AccountId, AccountDisplayName, AccountType,
          PrimaryIPAddress, IPAddresses, IPAddressCount, Events,
          ApplicationCount, ObjectCount, AnonymousProxyEvents,
          ApplicationSamples, ActionSamples, ObjectSamples, UncommonFeatures,
          LastSeenFeatures
| order by ApplicationCount desc, ObjectCount desc, Events desc
```

#### How it works:

The query builds a 13-day external-account baseline, removes those identities from the current day, and requires immediate breadth across applications, objects, or an anonymous-proxy signal.

#### Operationalization:

- **Entity mappings:** Map `AccountId` to Account and `PrimaryIPAddress` to IP; retain `IPAddresses` for investigation or expand it during productionization. Map application samples to the tenant's cloud-application entity convention.
- **Triage:** Determine home tenant, invitation and sponsor, account creation history, publisher or organization, accessed objects, consent, sharing, sign-ins, and whether the business owner recognizes the identity.
- **Tuning and false positives:** Correlate approved onboarding, partner rosters, service accounts, and mergers before suppressing. Prefer stable account or tenant IDs over display names.
- **Validation:** Introduce a permitted external lab identity, perform controlled activity in several connected apps, and confirm the historical baseline and external-user semantics.

#### Sources:

- [MITRE ATT&CK: T1585.003 Cloud Accounts](https://attack.mitre.org/techniques/T1585/003/)
- [Microsoft Learn: CloudAppEvents table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/cloudappevents)

### [[T1608.003]] - Install Digital Certificate — New actor imports or creates a Key Vault certificate

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0042-t1608-003-key-vault-certificate-install
> tactic_id:: TA0042
> tactic:: Resource Development
> technique_id:: T1608.003
> technique_name:: Install Digital Certificate
> query_name:: New actor imports or creates a Key Vault certificate
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Azure Key Vault resource logs
> sentinel_tables:: AZKVAuditLogs
> asim_schemas:: None
> data_connectors:: Azure Key Vault diagnostic settings to resource-specific tables
> required_columns:: TimeGenerated, OperationName, HttpStatusCode, CallerIpAddress, Identity, RequestUri, ClientInfo, CertificateProperties, CertificatePolicyProperties, CorrelationId, _ResourceId
> platforms:: PRE; IaaS; SaaS
> entity_mapping:: Account=ActorKey; IP=CallerIpAddress; AzureResource=_ResourceId
> lookback:: 14 days baseline plus 1 day active
> schedule:: Every 1 hour over 14 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Low
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, certificate staging, Key Vault, first seen, conditional telemetry

**Detection hypothesis:** A principal not previously observed managing certificates in a monitored Key Vault that imports, creates, or merges a certificate may be preparing TLS infrastructure for later operations.

**ATT&CK mapping rationale:** `CertificateImport`, `CertificateCreate`, and pending-certificate merge operations directly record certificate placement in the monitored vault. T1608.003 applies only when investigation establishes adversary staging, not ordinary certificate lifecycle management.

**Telemetry requirements:** Key Vault audit logging must be enabled and routed to the resource-specific `AZKVAuditLogs` table with identity, caller IP, request, status, and certificate properties.

**Surface note:** This conditional hunt sees only Key Vaults controlled or monitored by the organization. It cannot observe certificates installed on unrelated attacker infrastructure and may be better treated as a compromised-cloud-resource signal until ownership is established.

#### KQL hunting starter:

```kql
let historical_actors =
    AZKVAuditLogs
    | where TimeGenerated between (ago(14d) .. ago(1d))
    | where OperationName in~ ("CertificateImport", "CertificateCreate", "CertificatePendingMerge")
    | where HttpStatusCode between (200 .. 299)
    | extend ActorObjectId=tostring(Identity.claim["http://schemas.microsoft.com/identity/claims/objectidentifier"]),
             ActorAppId=tostring(Identity.claim.appid),
             ActorUpn=tolower(tostring(Identity.claim["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"]))
    | extend ActorKey=coalesce(ActorObjectId, ActorAppId, ActorUpn)
    | where isnotempty(ActorKey)
    | distinct ActorKey, _ResourceId;
AZKVAuditLogs
| where TimeGenerated >= ago(1d)
| where OperationName in~ ("CertificateImport", "CertificateCreate", "CertificatePendingMerge")
| where HttpStatusCode between (200 .. 299)
| extend ActorObjectId=tostring(Identity.claim["http://schemas.microsoft.com/identity/claims/objectidentifier"]),
         ActorAppId=tostring(Identity.claim.appid),
         ActorUpn=tolower(tostring(Identity.claim["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"]))
| extend ActorKey=coalesce(ActorObjectId, ActorAppId, ActorUpn),
         RawIdentity=tostring(Identity)
| where isnotempty(ActorKey)
| join kind=leftanti historical_actors on ActorKey, _ResourceId
| summarize FirstSeen=min(TimeGenerated),
            LastSeen=max(TimeGenerated),
            Operations=count(),
            OperationSamples=make_set(OperationName, 10),
            RequestUris=make_set(RequestUri, 10),
            ClientSamples=make_set(ClientInfo, 10),
            CertificateSamples=make_set(tostring(CertificateProperties), 10),
            PolicySamples=make_set(tostring(CertificatePolicyProperties), 10),
            CorrelationIds=make_set(CorrelationId, 10),
            RawIdentitySamples=make_set(RawIdentity, 5)
    by ActorKey, CallerIpAddress, _ResourceId
| extend TimeGenerated = LastSeen
| project TimeGenerated, FirstSeen, ActorKey, CallerIpAddress, _ResourceId,
          Operations, OperationSamples, RequestUris, ClientSamples,
          CertificateSamples, PolicySamples, CorrelationIds, RawIdentitySamples
| order by Operations desc
```

#### How it works:

The hunt derives a stable actor key from the documented object-ID, application-ID, or UPN claims, learns actor/vault pairs that previously performed certificate-management operations, and preserves successful import, create, or merge evidence for new pairs.

#### Operationalization:

- **Entity mappings:** Map `ActorKey` to Account, `CallerIpAddress` to IP, and `_ResourceId` to AzureResource after validating the tenant's identity claim paths.
- **Triage:** Inspect certificate subject, SANs, issuer, private-key handling, requesting principal, role assignment, caller IP, linked application or endpoint, and subsequent certificate use.
- **Tuning and false positives:** Certificate rotation, deployment automation, ACME workflows, and platform engineering are common. Baseline principal, vault, certificate policy, issuer, and deployment pipeline together.
- **Validation:** Import a harmless lab certificate with a new approved test principal and verify the exact operation name, status, identity shape, and first-seen logic.

#### Sources:

- [MITRE ATT&CK: T1608.003 Install Digital Certificate](https://attack.mitre.org/techniques/T1608/003/)
- [Microsoft Learn: AZKVAuditLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azkvauditlogs)
- [Microsoft Learn: Azure Key Vault logging operation names](https://learn.microsoft.com/en-us/azure/key-vault/general/logging)

### [[T1586.002]] - Email Accounts — Novel mailbox sign-in followed by outbound fan-out

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0042-t1586-002-compromised-mailbox-use
> tactic_id:: TA0042
> tactic:: Resource Development
> technique_id:: T1586.002
> technique_name:: Email Accounts
> query_name:: Novel mailbox sign-in followed by outbound fan-out
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Entra ID; Microsoft Defender XDR email
> sentinel_tables:: SigninLogs, EmailEvents
> asim_schemas:: None
> data_connectors:: Microsoft Entra ID and Microsoft Defender XDR
> required_columns:: SigninLogs.TimeGenerated, SigninLogs.UserId, SigninLogs.UserPrincipalName, SigninLogs.IPAddress, SigninLogs.ResultType, SigninLogs.IsInteractive, SigninLogs.AppDisplayName, SigninLogs.ClientAppUsed, SigninLogs.RiskLevelDuringSignIn, SigninLogs.ConditionalAccessStatus, EmailEvents.TimeGenerated, EmailEvents.EmailDirection, EmailEvents.SenderObjectId, EmailEvents.SenderFromAddress, EmailEvents.SenderMailFromAddress, EmailEvents.RecipientEmailAddress, EmailEvents.NetworkMessageId, EmailEvents.Subject, EmailEvents.DeliveryAction
> platforms:: PRE; Office Suite; SaaS
> entity_mapping:: Account=UserPrincipalName; IP=IPAddress; Mailbox=SenderMailbox
> lookback:: 14 days baseline plus 1 day active
> schedule:: Daily over 14 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, compromised email account, novel sign-in, outbound mail, conditional telemetry

**Detection hypothesis:** A mailbox account signing in successfully from a source not observed for that identity and then sending to many recipients can indicate a compromised email account being prepared or used for later targeting.

**ATT&CK mapping rationale:** The query requires evidence of control over an existing mailbox plus immediate outbound use, which supports T1586.002 more specifically than inbound sender reputation. It observes use after compromise, not the original theft of the account.

**Telemetry requirements:** Entra interactive sign-ins and Defender email events must cover the same tenant, preserve user and sender object IDs plus normalized mailbox addresses, and represent outbound messages individually.

**Surface note:** This conditional hunt covers only monitored tenant mailboxes. Compromised accounts at unrelated providers are invisible, and travel, VPN changes, delegated sending, and legitimate campaigns can create the same sequence.

#### KQL hunting starter:

```kql
let Baseline = 14d;
let ActiveWindow = 1d;
let historical_sources =
    SigninLogs
    | where TimeGenerated between (ago(Baseline) .. ago(ActiveWindow))
    | where ResultType == "0" and IsInteractive == true
    | where isnotempty(UserPrincipalName) and isnotempty(IPAddress)
    | extend UserObjectId = tolower(UserId),
        AccountKey = tolower(UserPrincipalName)
    | extend BaselineIdentity = iff(isnotempty(UserObjectId),
        strcat("id:", UserObjectId), strcat("mail:", AccountKey))
    | distinct BaselineIdentity, IPAddress;
let novel_signins =
    SigninLogs
    | where TimeGenerated >= ago(ActiveWindow)
    | where ResultType == "0" and IsInteractive == true
    | where isnotempty(UserPrincipalName) and isnotempty(IPAddress)
    | extend UserObjectId = tolower(UserId),
        AccountKey = tolower(UserPrincipalName)
    | extend BaselineIdentity = iff(isnotempty(UserObjectId),
        strcat("id:", UserObjectId), strcat("mail:", AccountKey))
    | join kind=leftanti historical_sources on BaselineIdentity, IPAddress
    | project UserObjectId, AccountKey, UserPrincipalName, IPAddress,
        SignInTime=TimeGenerated, AppDisplayName, ClientAppUsed,
        RiskLevelDuringSignIn, ConditionalAccessStatus;
let signin_keys =
    union
        (novel_signins
        | where isnotempty(UserObjectId)
        | extend IdentityKey = strcat("id:", UserObjectId)),
        (novel_signins
        | where isnotempty(AccountKey)
        | extend IdentityKey = strcat("mail:", AccountKey));
let outbound_mail =
    EmailEvents
    | where TimeGenerated >= ago(ActiveWindow)
    | where EmailDirection =~ "Outbound"
    | extend SenderObjectKey = tolower(SenderObjectId),
        SenderMailbox = tolower(coalesce(SenderFromAddress, SenderMailFromAddress))
    | where isnotempty(SenderObjectKey) or isnotempty(SenderMailbox)
    | where isnotempty(RecipientEmailAddress) and isnotempty(NetworkMessageId)
    | project SenderObjectKey, SenderMailbox, MailTime=TimeGenerated,
        NetworkMessageId, RecipientEmailAddress, Subject, DeliveryAction;
let outbound_keys =
    union
        (outbound_mail
        | where isnotempty(SenderObjectKey)
        | extend IdentityKey = strcat("id:", SenderObjectKey)),
        (outbound_mail
        | where isnotempty(SenderMailbox)
        | extend IdentityKey = strcat("mail:", SenderMailbox));
signin_keys
| join kind=inner outbound_keys on IdentityKey
| where MailTime >= SignInTime and MailTime <= SignInTime + 2h
| extend SecondsAfterSignIn=datetime_diff("second", MailTime, SignInTime)
// Prefer the nearest preceding sign-in and collapse duplicate ID/address matches.
| summarize arg_min(SecondsAfterSignIn, *) by NetworkMessageId,
    RecipientEmailAddress
| summarize FirstMail=min(MailTime), LastMail=max(MailTime),
    Messages=dcount(NetworkMessageId), Recipients=dcount(RecipientEmailAddress),
    RecipientSamples=make_set(RecipientEmailAddress, 30),
    SubjectSamples=make_set(Subject, 20),
    DeliveryActions=make_set(DeliveryAction, 10)
    by UserObjectId, UserPrincipalName, SenderMailbox, IPAddress, SignInTime,
        AppDisplayName, ClientAppUsed, RiskLevelDuringSignIn,
        ConditionalAccessStatus
| where Messages >= 5 and Recipients >= 5
| project TimeGenerated=LastMail, SignInTime, FirstMail, UserObjectId,
    UserPrincipalName, SenderMailbox, IPAddress, Messages, Recipients,
    AppDisplayName, ClientAppUsed, RiskLevelDuringSignIn,
    ConditionalAccessStatus, RecipientSamples, SubjectSamples,
    DeliveryActions
| order by Recipients desc, Messages desc
```

#### How it works:

The query removes identity/IP pairs seen during the historical baseline, expands stable object-ID and address correlation keys, associates each outbound message with its nearest preceding novel interactive sign-in, and requires recipient fan-out within two hours.

#### Operationalization:

- **Entity mappings:** Map the scalar user principal name, sign-in IP, and sender mailbox; retain bounded recipient and subject samples for investigation.
- **Triage:** Review authentication methods and device details, source reputation, mailbox audit activity, sent content, rules, delegates, OAuth grants, replies, and subsequent sign-ins or token use.
- **Tuning and false positives:** Baseline approved marketing, recruiting, customer-support, travel, mobile carrier, VPN, and delegated-mail workflows by identity, device, sender, and schedule.
- **Validation:** Sign in to a lab mailbox from a new approved egress and send a small controlled message set after temporarily lowering thresholds; confirm account normalization and sequence timing.

#### Sources:

- [MITRE ATT&CK: T1586.002 Email Accounts](https://attack.mitre.org/techniques/T1586/002/)
- [Microsoft Learn: SigninLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs)
- [Microsoft Learn: EmailEvents table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/emailevents)

### [[T1588.003]] - Code Signing Certificates — New actor retrieves an exportable code-signing certificate secret

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0042-t1588-003-code-signing-certificate-secret-read
> tactic_id:: TA0042
> tactic:: Resource Development
> technique_id:: T1588.003
> technique_name:: Code Signing Certificates
> query_name:: New actor retrieves an exportable code-signing certificate secret
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Azure Key Vault resource logs
> sentinel_tables:: AZKVAuditLogs, Watchlist
> asim_schemas:: None
> data_connectors:: Azure Key Vault diagnostic settings to resource-specific tables; Microsoft Sentinel watchlists
> required_columns:: AZKVAuditLogs.TimeGenerated, AZKVAuditLogs.OperationName, AZKVAuditLogs.HttpStatusCode, AZKVAuditLogs.CallerIpAddress, AZKVAuditLogs.Identity, AZKVAuditLogs.RequestUri, AZKVAuditLogs.ClientInfo, AZKVAuditLogs.CorrelationId, AZKVAuditLogs._ResourceId, CodeSigningCertificates.VaultResourceId, CodeSigningCertificates.CodeSigningObjectName
> platforms:: PRE; IaaS; SaaS
> entity_mapping:: Account=ActorKey; IP=CallerIpAddress; AzureResource=VaultResourceId
> lookback:: 14 days baseline plus 1 day active
> schedule:: Daily over 14 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, code signing certificate, Key Vault, secret retrieval, watchlist, conditional telemetry

**Detection hypothesis:** A principal not previously observed retrieving a Key Vault secret that represents an exportable code-signing certificate may be stealing signing material for later operations.

**ATT&CK mapping rationale:** A successful `SecretGet` for a specifically inventoried code-signing certificate can return the certificate and private key when the Key Vault certificate is exportable, directly supporting T1588.003. Generic secret reads remain credential-access behavior and are excluded.

**Telemetry requirements:** Every relevant vault must route data-plane auditing to `AZKVAuditLogs`. A `CodeSigningCertificates` watchlist must identify the exact vault resource ID and certificate-backed secret object name; investigation must verify the certificate's export policy.

**Surface note:** This conditional hunt sees only monitored Key Vault material. It cannot observe purchased certificates or theft from outside the tenant, and `SecretGet` is routine for some approved build and release systems.

#### KQL hunting starter:

```kql
let Baseline = 14d;
let ActiveWindow = 1d;
let code_signing_inventory =
    _GetWatchlist("CodeSigningCertificates")
    | extend VaultKey = tolower(tostring(VaultResourceId)),
        CertificateObjectName = tolower(tostring(CodeSigningObjectName))
    | where isnotempty(VaultKey) and isnotempty(CertificateObjectName)
    | distinct VaultKey, CertificateObjectName;
let historical_access =
    AZKVAuditLogs
    | where TimeGenerated between (ago(Baseline) .. ago(ActiveWindow))
    | where OperationName =~ "SecretGet" and HttpStatusCode between (200 .. 299)
    | extend VaultKey = tolower(_ResourceId),
        CertificateObjectName = tolower(extract(@"(?i)/secrets/([^/?]+)", 1, RequestUri)),
        ActorObjectId = tostring(Identity.claim["http://schemas.microsoft.com/identity/claims/objectidentifier"]),
        ActorAppId = tostring(Identity.claim.appid),
        ActorUpn = tolower(tostring(Identity.claim["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"]))
    | extend ActorKey = coalesce(ActorObjectId, ActorAppId, ActorUpn)
    | where isnotempty(ActorKey)
    | join kind=inner code_signing_inventory on VaultKey, CertificateObjectName
    | distinct ActorKey, VaultKey, CertificateObjectName;
AZKVAuditLogs
| where TimeGenerated >= ago(ActiveWindow)
| where OperationName =~ "SecretGet" and HttpStatusCode between (200 .. 299)
| extend VaultResourceId = _ResourceId,
    VaultKey = tolower(_ResourceId),
    CertificateObjectName = tolower(extract(@"(?i)/secrets/([^/?]+)", 1, RequestUri)),
    ActorObjectId = tostring(Identity.claim["http://schemas.microsoft.com/identity/claims/objectidentifier"]),
    ActorAppId = tostring(Identity.claim.appid),
    ActorUpn = tolower(tostring(Identity.claim["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"]))
| extend ActorKey = coalesce(ActorObjectId, ActorAppId, ActorUpn)
| where isnotempty(ActorKey)
| join kind=inner code_signing_inventory on VaultKey, CertificateObjectName
| join kind=leftanti historical_access on ActorKey, VaultKey, CertificateObjectName
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    Reads=count(), RepresentativeRequestUri=take_any(RequestUri),
    ClientSamples=make_set(ClientInfo, 10),
    CorrelationIds=make_set(CorrelationId, 20)
    by ActorKey, CallerIpAddress, VaultResourceId, VaultKey, CertificateObjectName
| project TimeGenerated=LastSeen, FirstSeen, ActorKey, CallerIpAddress,
    VaultResourceId, CertificateObjectName, RepresentativeRequestUri,
    Reads, ClientSamples, CorrelationIds
| order by Reads desc
```

#### How it works:

The query joins exact vault/object pairs to a maintained code-signing inventory, extracts a stable actor identity from Key Vault claims, and removes actor/object combinations observed during the historical baseline.

#### Operationalization:

- **Entity mappings:** Map `ActorKey` to Account, `CallerIpAddress` to IP, and the scalar `VaultResourceId` to AzureResource; retain the exact certificate object and request URI.
- **Triage:** Verify exportability, actor role and source, expected build pipeline, secret version, certificate serial and signer use, subsequent signing activity, and whether the certificate should be revoked.
- **Tuning and false positives:** Baseline release automation by managed identity, vault, object, network, and schedule. Do not classify public `CertificateGet` metadata reads as private-key acquisition.
- **Validation:** Retrieve an exportable synthetic certificate secret from a lab vault with an approved new test identity and confirm operation, URI extraction, identity claims, watchlist matching, and HTTP status.

#### Sources:

- [MITRE ATT&CK: T1588.003 Code Signing Certificates](https://attack.mitre.org/techniques/T1588/003/)
- [Microsoft Learn: AZKVAuditLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azkvauditlogs)
- [Microsoft Learn: Azure Key Vault certificate private-key export](https://learn.microsoft.com/en-us/azure/key-vault/certificates/how-to-export-certificate)
- [Microsoft Learn: Use watchlists in Microsoft Sentinel queries](https://learn.microsoft.com/en-us/azure/sentinel/watchlists-queries)

### [[T1608.004]] - Drive-by Target — Newly staged web artifacts requested from a public IIS site

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0042-t1608-004-staged-drive-by-artifacts
> tactic_id:: TA0042
> tactic:: Resource Development
> technique_id:: T1608.004
> technique_name:: Drive-by Target
> query_name:: Newly staged web artifacts requested from a public IIS site
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR + Microsoft Sentinel workspace data); IIS request logs
> sentinel_tables:: DeviceFileEvents, W3CIISLog, Watchlist
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR; IIS logs collected to Log Analytics; Microsoft Sentinel watchlists
> required_columns:: DeviceFileEvents.Timestamp, DeviceFileEvents.DeviceId, DeviceFileEvents.DeviceName, DeviceFileEvents.ActionType, DeviceFileEvents.FileName, DeviceFileEvents.FolderPath, DeviceFileEvents.SHA1, DeviceFileEvents.InitiatingProcessAccountDomain, DeviceFileEvents.InitiatingProcessAccountName, DeviceFileEvents.InitiatingProcessAccountUpn, DeviceFileEvents.InitiatingProcessFileName, DeviceFileEvents.InitiatingProcessCommandLine, W3CIISLog.TimeGenerated, W3CIISLog.Computer, W3CIISLog.sSiteName, W3CIISLog.cIP, W3CIISLog.csUriStem, W3CIISLog.csMethod, W3CIISLog.csUserAgent, W3CIISLog.scStatus, IISPublicSiteRoots.SearchKey, IISPublicSiteRoots.SiteName, IISPublicSiteRoots.PhysicalRoot, IISPublicSiteRoots.UriPrefix
> platforms:: PRE; Windows; IaaS
> entity_mapping:: Host=DeviceName; Account=ActorKey; IP=RepresentativeClientIp; FileHash=RepresentativeSHA1; URL=RepresentativeUri
> lookback:: 2 days
> schedule:: Daily over 2 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, drive-by target, IIS, staged content, file-to-request correlation, conditional telemetry

**Detection hypothesis:** An unusual process writing multiple browser-executable or client-delivery artifacts into a public IIS web root shortly before external clients request them may indicate preparation of a drive-by target.

**ATT&CK mapping rationale:** The query correlates content staging with subsequent delivery from a monitored public site, supporting T1608.004 more directly than a generic web-root change. It does not prove the staged content is malicious.

**Telemetry requirements:** Defender for Endpoint must monitor the IIS host and IIS W3C logs must retain original client IP, site name, URI stem, method, status, user agent, and a server name that normalizes to the endpoint name. An IISPublicSiteRoots watchlist must map each endpoint in SearchKey to its exact IIS SiteName, PhysicalRoot, and public UriPrefix.

**Surface note:** This conditional IPv4 hunt covers inventoried Windows IIS sites and assumes the W3C cIP field has already been restored to the original client rather than a trusted reverse proxy. IPv6 clients, adversary-controlled external sites, CDN-only changes, in-memory response injection, and modified content with no matching request remain invisible.

#### KQL hunting starter:

```kql
let FileLookback = 2d;
let RequestLookback = 1d;
let NonGlobalIPv4 = dynamic([
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
    "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4",
    "240.0.0.0/4"
]);
let iis_site_roots =
    _GetWatchlist("IISPublicSiteRoots")
    | extend HostKey = tolower(tostring(split(SearchKey, ".")[0])),
        SiteKey = tolower(tostring(SiteName)),
        PhysicalRootKey = trim_end(@"[\\/]+",
            replace_string(tolower(tostring(PhysicalRoot)), "/", "\\")),
        UriPrefixRaw = replace_string(tolower(tostring(UriPrefix)), "\\", "/")
    | extend UriPrefixTrimmed = trim(@"/+", UriPrefixRaw)
    | extend UriPrefixKey = iff(isempty(UriPrefixTrimmed), "/",
        strcat("/", UriPrefixTrimmed, "/"))
    | where isnotempty(HostKey) and isnotempty(SiteKey)
        and isnotempty(PhysicalRootKey)
    | distinct HostKey, SiteKey, PhysicalRootKey, UriPrefixKey;
let staged_files =
    DeviceFileEvents
    | where Timestamp >= ago(FileLookback)
    | where ActionType in~ ("FileCreated", "FileModified", "FileRenamed")
    | extend FileExtension = tolower(extract(@"\.([^.]+)$", 1, FileName))
    | where FileExtension in~ ("html", "htm", "js", "wasm", "hta", "application", "jar", "swf")
    | extend HostKey = tolower(tostring(split(DeviceName, ".")[0])),
        LowerFolder = replace_string(tolower(FolderPath), "/", "\\")
    | join kind=inner iis_site_roots on HostKey
    | where LowerFolder == PhysicalRootKey
        or LowerFolder startswith strcat(PhysicalRootKey, "\\")
    | extend RelativeFolder = trim_start(@"\\+",
            substring(LowerFolder, strlen(PhysicalRootKey)))
    | extend RelativePath = replace_string(
        strcat(RelativeFolder, iff(isempty(RelativeFolder), "", "\\"),
            tolower(FileName)), "\\", "/")
    | extend UriKey = strcat(UriPrefixKey, RelativePath),
        ActorKey = coalesce(InitiatingProcessAccountUpn,
            iff(isnotempty(InitiatingProcessAccountDomain),
                strcat(InitiatingProcessAccountDomain, "\\",
                    InitiatingProcessAccountName),
                InitiatingProcessAccountName))
    | project DeviceId, DeviceName, HostKey, SiteKey, UriKey, FileExtension,
        ChangeTime=Timestamp, FolderPath, SHA1, ActorKey,
        InitiatingProcessFileName, InitiatingProcessCommandLine
    // One physical artifact must contribute at most one row to request counts.
    | summarize arg_max(ChangeTime, *) by DeviceId, HostKey, SiteKey, UriKey;
let public_requests =
    W3CIISLog
    | where TimeGenerated >= ago(RequestLookback)
    | where csMethod =~ "GET"
    | where scStatus startswith "2" or scStatus startswith "3"
    | where isnotempty(cIP) and isnotempty(csUriStem) and isnotempty(sSiteName)
    | where ipv4_is_in_any_range(cIP, NonGlobalIPv4) == false
    | extend HostKey = tolower(tostring(split(Computer, ".")[0])),
        SiteKey = tolower(sSiteName),
        RequestPath = tolower(csUriStem)
    | extend UriKey = iff(RequestPath startswith "/", RequestPath,
        strcat("/", RequestPath))
    | project HostKey, SiteKey, UriKey, RequestTime=TimeGenerated, cIP,
        csUriStem, csMethod, csUserAgent, scStatus;
staged_files
| join kind=inner public_requests on HostKey, SiteKey, UriKey
| where RequestTime >= ChangeTime and RequestTime <= ChangeTime + 24h
| summarize FirstChange=min(ChangeTime), FirstRequest=min(RequestTime),
    LastRequest=max(RequestTime), Requests=count(),
    Artifacts=dcount(UriKey), Hashes=dcount(SHA1),
    HighRiskArtifacts=dcountif(UriKey,
        FileExtension in~ ("hta", "application", "jar", "swf", "wasm")),
    RepresentativeClientIp=take_any(cIP),
    RepresentativeSHA1=take_any(SHA1), RepresentativeUri=take_any(UriKey),
    ArtifactSamples=make_set(UriKey, 20),
    PathSamples=make_set(FolderPath, 20),
    ClientIps=make_set(cIP, 20), UserAgents=make_set(csUserAgent, 10),
    StatusCodes=make_set(scStatus, 10)
    by DeviceId, DeviceName, SiteKey, ActorKey, InitiatingProcessFileName,
        InitiatingProcessCommandLine
| where Artifacts >= 2 or (HighRiskArtifacts >= 1 and Requests >= 3)
| project TimeGenerated=LastRequest, FirstChange, FirstRequest, DeviceId,
    DeviceName, ActorKey, InitiatingProcessFileName,
    InitiatingProcessCommandLine, RepresentativeClientIp,
    RepresentativeSHA1, RepresentativeUri, Requests, Artifacts, Hashes,
    HighRiskArtifacts, ArtifactSamples, PathSamples, ClientIps,
    UserAgents, StatusCodes
| order by HighRiskArtifacts desc, Artifacts desc, Requests desc
```

#### How it works:

The query maps each endpoint file to an inventoried IIS site and full relative URI, keeps only the latest change for each physical artifact, matches that site/URI to successful GET requests from globally routable IPv4 clients, and requires artifact or request breadth.

#### Operationalization:

- **Entity mappings:** Map the scalar endpoint, actor, representative client IP, file hash, and URI; retain bounded artifact, path, IP, user-agent, and status samples.
- **Triage:** Inspect file content and provenance, writer process tree, deployment history, code-signing and reputation, requested response, referring pages, client impact, and later endpoint alerts.
- **Tuning and false positives:** Keep physical-root, URI-prefix, site-name, and proxy client-IP mappings current. Baseline approved web deployments, content-management systems, build agents, documentation generators, and release windows by actor, process, path, and artifact type.
- **Validation:** Place harmless synthetic HTML and JavaScript fixtures in a lab IIS root using a test writer, request them externally, and confirm host and filename normalization before scheduling.

#### Sources:

- [MITRE ATT&CK: T1608.004 Drive-by Target](https://attack.mitre.org/techniques/T1608/004/)
- [Microsoft Learn: DeviceFileEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table)
- [Microsoft Learn: W3CIISLog table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/w3ciislog)
- [Microsoft Learn: Use watchlists in Microsoft Sentinel queries](https://learn.microsoft.com/en-us/azure/sentinel/watchlists-queries)
