# Microsoft Sentinel Data Sources and Query Surfaces

[[00_Master_KQL_Index|← Master KQL Index]]

> Purpose: Choose the correct query surface, time column, table or ASIM parser, connector, and result contract before writing detection logic. A valid KQL statement can still be wrong for the place where it runs.

## Defender portal compatibility first

Microsoft Sentinel workspace tables, saved queries, and workspace functions are
available from **Advanced Hunting** after the workspace is onboarded to the
Microsoft Defender portal. The query language is still KQL; compatibility is
primarily a question of selecting the correct data plane and schema, not
translating the language.

This project labels every hunt as one of these contracts:

| Contract | Time column | What it means |
|---|---|---|
| Defender XDR data | `Timestamp` | The query uses the native Advanced Hunting schema (`Device*`, native `Email*`, `Identity*`, and similar tables) |
| Microsoft Sentinel workspace data | `TimeGenerated` | The query uses a Log Analytics table exposed in Defender portal Advanced Hunting |
| Defender XDR + Sentinel workspace data | Both, inside their respective legs | The query correlates native Defender telemetry with a connected workspace table |

Do not globally replace `TimeGenerated` with `Timestamp`. Some names, including
core Defender tables, can exist in both data planes with different time-column
contracts. Confirm the table in the schema pane and preserve the form declared
by the hunt metadata.

Defender portal Advanced Hunting does not expose Auxiliary-plan tables after
Sentinel data-lake onboarding. Query those through the data-lake exploration
surface instead. Cross-workspace querying is supported, but custom detections
and API operations use the primary workspace in a multi-workspace setup.

Sources: [Advanced Hunting with Sentinel data](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-microsoft-defender), [transition Sentinel to the Defender portal](https://learn.microsoft.com/en-us/azure/sentinel/move-to-defender), [workspaces in the Defender portal](https://learn.microsoft.com/en-us/azure/sentinel/workspaces-defender-portal).

## Execution surfaces are different products

### Surface compatibility map

| Surface | Time and query model | Important limits |
|---|---|---|
| Sentinel Logs / Log Analytics | Usually `TimeGenerated`; Azure Monitor KQL subset | Best interactive surface for workspace tables and ASIM; no arbitrary ADX cluster/database functions |
| Scheduled analytics rule | `TimeGenerated` should be returned | Query length 1–10,000; no `search *`, `union *`, or ADX functions; 5m–14d schedule/lookback |
| NRT analytics rule | Workspace telemetry; one-minute cadence | Two-minute built-in delay, restricted design, up to 50 NRT rules and 30 alerts per run |
| Defender portal Advanced Hunting | `Timestamp` for native Defender data; `TimeGenerated` for workspace data | Connected Sentinel tables and functions are available, but schemas remain data-plane-specific |
| Defender custom detection | Advanced Hunting plus rule contract | Platform adds time scoping/deduplication; continuous NRT supports a restricted subset |
| Basic/Auxiliary direct query | Single-table-oriented | No `join`, `find`, `search`, `externaldata`, UDF, cross-resource, or cross-service query; limited lookup/union |
| Sentinel data-lake synchronous KQL | Long-retained lake data | No built-in/custom workspace functions, `externaldata`, `adx()`, or `ingestion_time()`; roughly 15-minute readiness |
| Sentinel KQL job | Asynchronous historical processing | Output table ends `_KQL_CL`; preserve original event time because output `TimeGenerated` can be rewritten |

Sources: [Advanced Hunting query language](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-query-language), [Azure Monitor log queries](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/log-query-overview), [scheduled rules](https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview), [NRT rules](https://learn.microsoft.com/en-us/azure/sentinel/near-real-time-rules), [Basic/Auxiliary restrictions](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/basic-logs-query), [data-lake KQL](https://learn.microsoft.com/en-us/azure/sentinel/datalake/kql-queries), [KQL jobs](https://learn.microsoft.com/en-us/azure/sentinel/datalake/kql-jobs).

### Discover which workspace tables are active

`Usage` gives ingestion context; it does not guarantee every table supports every operator or has uniform retention.

```kql
Usage
| where TimeGenerated >= ago(1d)
| where IsBillable == true
| summarize
    IngestedGB = sum(Quantity) / 1000.0,
    LastSeen = max(TimeGenerated)
  by DataType
| top 50 by IngestedGB desc
```

Then inspect a candidate source directly:

```kql
SecurityEvent
| where TimeGenerated >= ago(1h)
| summarize Rows = count(), LastSeen = max(TimeGenerated)
```

Source: [`Usage` table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/usage), [Manage table plans](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/manage-logs-tables).

### `TimeGenerated`, `Timestamp`, and `ingestion_time()`

Workspace tables exposed in Advanced Hunting normally retain `TimeGenerated`;
native Defender tables normally expose `Timestamp`. For a workspace table
streamed from Defender, the actual event time can be `Timestamp` even when an
ingestion-oriented `TimeGenerated` is also present, so inspect that table's
schema before correlating events. `ingestion_time()` is a service estimate
available only when ingestion-time policy applies, and it is unavailable in the
Sentinel data lake.

```kql
SecurityEvent
| where TimeGenerated >= ago(1h)
| extend IngestedAt = ingestion_time()
| extend IngestionDelay = IngestedAt - TimeGenerated
| summarize
    P50 = percentile(IngestionDelay, 50),
    P95 = percentile(IngestionDelay, 95),
    P99 = percentile(IngestionDelay, 99)
  by bin(TimeGenerated, 15m)
```

Measure delay per connector/table. Do not mechanically rename `Timestamp` to `TimeGenerated`; first confirm the destination surface and data path.

Sources: [`ingestion_time`](https://learn.microsoft.com/en-us/kusto/query/ingestion-time-function), [handle Sentinel ingestion delay](https://learn.microsoft.com/en-us/azure/sentinel/ingestion-delay), [Advanced Hunting schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables), [Advanced Hunting with Sentinel data](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-microsoft-defender).

### Current Advanced Hunting schema names

Repository and API queries are not automatically updated when Microsoft renames
an Advanced Hunting table or column. Use these current names:

| Retired name | Current name |
|---|---|
| `AADSignInEventsBeta` | `EntraIdSignInEvents` |
| `AADSpnSignInEventsBeta` | `EntraIdSpnSignInEvents` |
| `AIAgentsInfo` | `AgentsInfo` |
| `AadDeviceId` | `EntraIdDeviceId` |
| `SourceProvider` | `IdentityEnvironment` (with `SourceProviders` available where documented) |

The builder rejects these retired identifiers if they appear in a hunt query.
Queries saved in the portal may be migrated automatically; source-controlled
queries still need an explicit update.

Source: [Advanced Hunting schema naming changes](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-changes).

## Prefer normalization when portability matters

### ASIM unifying parsers

Advanced Security Information Model (ASIM) maps source-specific telemetry into consistent schemas. Current unifying parser families include:

| Activity | Preferred parser family |
|---|---|
| Alert | `_Im_AlertEvent` |
| Audit | `_Im_AuditEvent` |
| Authentication | `_Im_Authentication` |
| DHCP | `_Im_DhcpEvent` |
| DNS | `_Im_Dns` |
| File | `_Im_FileEvent` |
| Network session | `_Im_NetworkSession` |
| Process create / terminate | `_Im_ProcessCreate`, `_Im_ProcessTerminate` |
| Registry | `_Im_RegistryEvent` |
| User management | `_Im_UserManagement` |
| Web session | `_Im_WebSession` |

Pass supported named filters so source-specific parsers can reduce data before normalization:

```kql
_Im_Authentication(
    starttime = ago(1h),
    eventresult = "Failure"
)
| summarize
    Failures = count(),
    SourceIps = dcount(SrcIpAddr)
  by TargetUsername, bin(TimeGenerated, 15m)
| where Failures >= 10
```

Use `_Im_<Schema>` for current built-in unifying parsers. `_ASim_<Schema>` names are older compatibility variants, while workspace-deployed custom unifiers often use `im<Schema>`.

Sources: [ASIM overview](https://learn.microsoft.com/en-us/azure/sentinel/normalization), [use ASIM parsers](https://learn.microsoft.com/en-us/azure/sentinel/normalization-about-parsers), [workspace parsers](https://learn.microsoft.com/en-us/azure/sentinel/normalization-about-workspace-parsers).

### ASIM parser development and testing

Custom parser logic follows **Filter → Parse → Prepare**. A source parser should not hardcode a time range; its caller supplies time filtering.

```kql
MyCustomProcessParser
| limit 1000
| invoke ASimDataTester("ProcessEvent")
```

```kql
MyCustomProcessParser
| getschema
| invoke ASimSchemaTester("ProcessEvent")
```

Map mandatory fields, normalize enumerated values, preserve useful original fields, use `column_ifexists()` for schema evolution, and remove only known temporary/type-suffix fields.

Source: [Develop ASIM parsers](https://learn.microsoft.com/en-us/azure/sentinel/normalization-develop-parsers), [ASIM schemas](https://learn.microsoft.com/en-us/azure/sentinel/normalization-about-schemas).

## Endpoint and operating-system telemetry

### Windows security and event sources

Common workspace sources:

- `SecurityEvent`: Windows Security events collected by Microsoft Sentinel / Azure Monitor.
- `WindowsEvent`: Windows events collected through Data Collection Rules.
- `Event`: legacy/general Windows event data in some configurations.
- `Syslog`: Linux/Unix syslog.
- ASIM Process, Authentication, File, Registry, Audit, and User Management parsers.

```kql
SecurityEvent
| where TimeGenerated >= ago(1h)
| where EventID in (4624, 4625, 4688, 4697, 4720, 4728, 4732, 4756)
| summarize Events = count(), Accounts = dcount(Account)
    by EventID, Activity, Computer
| top 50 by Events desc
```

Windows audit policy, Sysmon configuration, AMA/DCR settings, and event forwarding determine what exists. Event IDs alone are not behavioral detections; use their fields and context.

Sources: [`SecurityEvent`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent), [`WindowsEvent`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/windowsevent), [`Syslog`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/syslog).

### Defender for Endpoint Advanced Hunting

Common tables include `DeviceProcessEvents`, `DeviceNetworkEvents`, `DeviceFileEvents`, `DeviceRegistryEvents`, `DeviceLogonEvents`, `DeviceImageLoadEvents`, `DeviceEvents`, `DeviceInfo`, `AlertInfo`, and `AlertEvidence`.

```kql
DeviceProcessEvents
| where Timestamp >= ago(1h)
| summarize
    Processes = count(),
    Devices = dcount(DeviceId)
  by ActionType, FileName
| top 30 by Processes desc
```

These tables are populated only by the corresponding Defender services. Some tables shown in the Sentinel schema—especially Defender Vulnerability Management tables—are not ingested into Sentinel workspaces. Run advanced-hunting examples in the declared Defender portal surface unless you have verified workspace integration.

Current Azure Monitor documentation also defines Sentinel workspace variants of core MDE tables such as `DeviceProcessEvents`, `DeviceNetworkEvents`, and `DeviceFileEvents`. Those variants use `TimeGenerated` and are available only when the connector/data path populates them:

```kql
DeviceProcessEvents
| where TimeGenerated >= ago(1h)
| summarize Processes = count(), Devices = dcount(DeviceId)
    by ActionType, FileName
| top 30 by Processes desc
```

Treat the workspace and Advanced Hunting schemas as parallel contracts. Do not paste a `Timestamp` query into Logs or a `TimeGenerated` query into Advanced Hunting without selecting the matching documented schema.

Sources: [Advanced Hunting tables](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables), [Advanced Hunting `DeviceProcessEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table), [workspace `DeviceProcessEvents`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceprocessevents), [workspace `DeviceNetworkEvents`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/devicenetworkevents), [Sentinel integration limitations](https://learn.microsoft.com/en-us/defender-xdr/microsoft-365-defender-integration-with-azure-sentinel).

## Identity and access telemetry

### Microsoft Entra ID tables

Common tables include:

- `SigninLogs` — interactive user sign-ins.
- `AADNonInteractiveUserSignInLogs` — non-interactive user sign-ins.
- `AADServicePrincipalSignInLogs` — service principal sign-ins.
- `AADManagedIdentitySignInLogs` — managed identity sign-ins.
- `AuditLogs` — directory and application audit operations.
- `IdentityInfo` — identity profile enrichment.

In Defender portal Advanced Hunting, the unified `IdentityInfo` schema uses
`Timestamp`, `ReportId`, and `AccountUpn`; `CriticalityLevel` is an integer.
The Log Analytics workspace version uses `TimeGenerated` and `AccountUPN` and
contains additional workspace-oriented fields. Because identifiers are
case-sensitive, choose one schema contract explicitly rather than mixing them.

```kql
union withsource=SigninSource
    (SigninLogs
        | where TimeGenerated >= ago(1h)
        | project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, ResultType),
    (AADNonInteractiveUserSignInLogs
        | where TimeGenerated >= ago(1h)
        | project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, ResultType)
| summarize Attempts = count(), Failures = countif(ResultType != 0)
    by SigninSource, UserPrincipalName, bin(TimeGenerated, 15m)
```

Conditional Access, risk fields, authentication details, device details, and location fields can be dynamic or absent based on license and event type.

Sources: [`SigninLogs`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs), [`AuditLogs`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs), [Advanced Hunting `IdentityInfo`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-identityinfo-table), [Log Analytics `IdentityInfo`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/identityinfo).

## Network, DNS, web, and appliance telemetry

### ASIM network families and `CommonSecurityLog`

Prefer `_Im_NetworkSession`, `_Im_Dns`, and `_Im_WebSession` for portable content. Use `CommonSecurityLog` for direct CEF queries and `Syslog` for device-specific parsing.

```kql
_Im_NetworkSession(starttime = ago(1h))
| where EventResult =~ "Success"
| summarize
    Sessions = count(),
    Destinations = dcount(DstIpAddr),
    BytesSent = sum(SrcBytes)
  by SrcIpAddr, DstPortNumber, bin(TimeGenerated, 15m)
| where Destinations >= 25
```

CEF standard fields map into `CommonSecurityLog`, but vendor custom strings/numbers keep product-specific meaning. Verify `DeviceVendor`, `DeviceProduct`, and action/result semantics before writing a generic rule.

Sources: [ASIM Network Session schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-network), [ASIM DNS schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-dns), [ASIM Web schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-web), [CEF mapping](https://learn.microsoft.com/en-us/azure/sentinel/cef-name-mapping), [`CommonSecurityLog`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/commonsecuritylog).

## Cloud and SaaS control planes

### Azure, Microsoft 365, and cloud application audit

Common sources:

- `AzureActivity` — Azure Resource Manager control-plane events.
- `AzureDiagnostics` — legacy shared diagnostics table; prefer resource-specific tables when available.
- `OfficeActivity` — Microsoft 365 unified audit content.
- `CloudAppEvents` — Defender for Cloud Apps and supported SaaS activity in Advanced Hunting.
- `EmailEvents`, `EmailAttachmentInfo`, `EmailUrlInfo`, `UrlClickEvents` — Defender for Office 365 Advanced Hunting.
- AWS/GCP/Kubernetes solution-specific tables and ASIM Audit/Web/Network parsers.

```kql
AzureActivity
| where TimeGenerated >= ago(1d)
| where ActivityStatusValue =~ "Success"
| summarize
    Operations = count(),
    Resources = dcount(ResourceId)
  by Caller, OperationNameValue, bin(TimeGenerated, 1h)
| top 50 by Operations desc
```

Cloud APIs are control-plane evidence, not endpoint evidence. Record the tenant/subscription/resource scope and actor identity in every operational result.

Sources: [`AzureActivity`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azureactivity), [`OfficeActivity`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity), [`CloudAppEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-cloudappevents-table), [Defender email tables](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailevents-table).

## Enrichment is context, not raw evidence

### Watchlists and `SearchKey`

Use `_GetWatchlist("alias")` and join/filter on the configured `SearchKey` for best performance.

```kql
let ApprovedAdminIps =
    _GetWatchlist("approved-admin-ips")
    | project SearchKey;
SigninLogs
| where TimeGenerated >= ago(1d)
| where UserPrincipalName in~ ("admin1@contoso.com", "admin2@contoso.com")
| where IPAddress !in (ApprovedAdminIps)
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, ResultType
```

Watchlist queries ignore the Logs UI time picker and scheduled-rule time range. Watchlists are republished periodically, so their `TimeGenerated` is not a business-data freshness signal.

Source: [Build queries with watchlists](https://learn.microsoft.com/en-us/azure/sentinel/watchlists-queries).

### Current threat-intelligence tables

Use `ThreatIntelIndicators` and `ThreatIntelObjects`. Legacy `ThreatIntelligenceIndicator` stopped receiving new ingestion after 2025-07-31.

```kql
let CurrentIpIndicators =
    ThreatIntelIndicators
    | summarize arg_max(TimeGenerated, *) by Id
    | where IsDeleted == false and IsActive == true and Revoked == false
    | where isnull(ValidUntil) or ValidUntil > now()
    | where ObservableKey =~ "ipv4-addr:value"
    | project Indicator = ObservableValue, IndicatorId = Id, Confidence;
CommonSecurityLog
| where TimeGenerated >= ago(1d)
| join kind=inner (CurrentIpIndicators)
    on $left.DestinationIP == $right.Indicator
| project TimeGenerated, SourceIP, DestinationIP, DestinationPort,
    DeviceVendor, DeviceProduct, IndicatorId, Confidence
```

Indicators are versioned and republished. Select current logical objects with `arg_max`, then remove deleted, inactive, revoked, and expired rows. An IOC match is a lead requiring validation, not an ATT&CK technique by itself.

Sources: [Work with STIX objects and indicators](https://learn.microsoft.com/en-us/azure/sentinel/work-with-stix-objects-indicators), [`ThreatIntelIndicators`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/threatintelindicators), [`ThreatIntelObjects`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/threatintelobjects).

### UEBA and identity context

Workspace sources include `BehaviorAnalytics`, `IdentityInfo`, `UserPeerAnalytics`, `SentinelBehaviorInfo`, and `SentinelBehaviorEntities`. Defender Advanced Hunting uses different `BehaviorInfo` / `BehaviorEntities` names. The next example intentionally uses the **Log Analytics workspace** version of `IdentityInfo`, so its `TimeGenerated` and `AccountUPN` fields are correct for that contract.

```kql
let CurrentIdentity =
    IdentityInfo
    | summarize arg_max(TimeGenerated, *) by AccountObjectId
    | project AccountObjectId, AccountUPN, Department, CriticalityLevel;
BehaviorAnalytics
| where TimeGenerated >= ago(7d)
| where InvestigationPriority > 0
| lookup kind=leftouter CurrentIdentity on AccountObjectId
| project TimeGenerated, ActivityType, UserPrincipalName, SourceIPAddress,
    InvestigationPriority, Department, CriticalityLevel
```

Behavior scores prioritize investigation; they do not replace a behavioral hypothesis or raw evidence.

Sources: [UEBA in Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/identify-threats-with-entity-behavior-analytics), [`BehaviorAnalytics`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/behavioranalytics), [entity behavior layer](https://learn.microsoft.com/en-us/azure/sentinel/entity-behaviors-layer).

## Sentinel operational telemetry

### Alerts, incidents, bookmarks, health, and audit

`SecurityIncident` records state history. Select the latest row per incident number before reporting current state.

```kql
SecurityIncident
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| summarize Incidents = count() by Severity, Status
| sort by Severity asc, Status asc
```

Useful operational sources:

- `SecurityAlert` — alert metadata, tactics/techniques, entities, and extended properties.
- `SecurityIncident` — incident state history.
- `HuntingBookmark` — bookmarked hunt results and query context.
- `SentinelHealth` and `_SentinelHealth()` — connector/rule/automation health.
- `SentinelAudit` and `_SentinelAudit()` — Sentinel resource changes.

These tables measure and correlate operations; they are usually not the raw behavioral telemetry for a new analytic.

Sources: [`SecurityAlert`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityalert), [`SecurityIncident`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityincident), [`HuntingBookmark`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/huntingbookmark), [Monitor rule health and audit](https://learn.microsoft.com/en-us/azure/sentinel/monitor-analytics-rule-integrity).

## Write a table contract before KQL

### Minimum telemetry contract

For each hunt, record:

| Contract field | Question to answer |
|---|---|
| Surface | Where will this exact query run? |
| Connector / product | What produces and licenses the event? |
| Table or parser | What is the authoritative tabular source? |
| Time column | `TimeGenerated`, `Timestamp`, or another event time? |
| Event grain | One process, sign-in, session, API operation, alert version, or aggregate? |
| Required fields | Which fields are mandatory, optional, dynamic, or version-sensitive? |
| Entity keys | Which account, host, IP, URL, process, cloud resource, or application IDs remain stable? |
| Latency and retention | When is the row queryable and for how long? |
| Volume/tier | Is direct correlation supported at this table plan and cost? |
| Test event | Which authorized action creates a known positive row? |

```kql
// A bounded field-completeness check before writing detection logic.
SecurityEvent
| where TimeGenerated >= ago(1d)
| summarize
    Rows = count(),
    WithAccount = countif(isnotempty(Account)),
    WithComputer = countif(isnotempty(Computer)),
    WithActivity = countif(isnotempty(Activity)),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated)
  by EventID
| extend
    AccountCoverage = todouble(WithAccount) / Rows,
    ComputerCoverage = todouble(WithComputer) / Rows
```

If the contract is unknown, the hunt is conditional. Resolve data quality before increasing query complexity.
