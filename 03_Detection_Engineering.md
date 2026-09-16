# Detection Engineering with Microsoft Sentinel KQL

[[00_Master_KQL_Index|← Master KQL Index]]

> Purpose: Turn a threat-informed hypothesis into a measured hunt, then into a maintainable analytics rule only when telemetry, logic, tuning, and operational behavior have been validated.

## Start with behavior, not syntax

### Write the hypothesis contract

A useful hypothesis names the actor behavior, observable evidence, scope, and expected benign alternatives before selecting an operator.

```text
If an account that normally uses a small set of countries successfully signs in
from a new country shortly after repeated failures, then identity compromise is
plausible. Evidence requires sign-in result, user, IP, country, application, and
event time. Travel, VPN egress, mobile networks, and administrative testing are
expected alternatives.
```

Record:

- behavior and ATT&CK mapping rationale;
- required event grain and fields;
- surface, table/parser, connector, license, platform, and retention;
- lookback, schedule, latency, and deduplication plan;
- result entities and investigation pivots;
- expected false positives and tuning controls;
- a known-positive and non-match test;
- owner, validation state, and last review.

Source: [Create scheduled analytics rules](https://learn.microsoft.com/en-us/azure/sentinel/create-analytics-rules), [MITRE ATT&CK resources](https://attack.mitre.org/resources/).

### Map ATT&CK at the most specific defensible level

ATT&CK mappings describe the behavior represented by evidence, not a vendor, file name, tool, IOC, or detection product.

Use these rules:

1. Prefer a sub-technique when the event proves the specific implementation.
2. Use a parent only when evidence supports the broader behavior but not a child.
3. Do not highlight every child because one parent-level query exists.
4. Document which procedure variants and platforms the query can observe.
5. Keep telemetry visibility, hunt content, deployed analytics, validated analytics, and mitigation coverage separate.
6. Mark external/pre-compromise behaviors **conditional** or **reference-only** when Sentinel lacks reliable evidence.
7. Re-evaluate mappings when ATT&CK changes names, tactics, revocation, deprecation, or relationships.

ATT&CK v19 split the old Defense Evasion tactic into **Stealth (TA0005)** and **Defense Impairment (TA0112)**. Use MITRE's crosswalk rather than carrying forward old tactic metadata.

Sources: [Enterprise matrix](https://attack.mitre.org/matrices/enterprise/), [Defense Evasion split crosswalk](https://attack.mitre.org/docs/subtechniques/de-split-crosswalk.json), [ATT&CK FAQ](https://attack.mitre.org/resources/faq/).

## Build and inspect incrementally

### Raw row → field check → logic → result contract

```kql
// 1. Bound and inspect raw rows.
SigninLogs
| where TimeGenerated >= ago(30m)
| take 10
```

```kql
// 2. Measure field completeness before depending on it.
SigninLogs
| where TimeGenerated >= ago(1d)
| summarize
    Rows = count(),
    WithUser = countif(isnotempty(UserPrincipalName)),
    WithIp = countif(isnotempty(IPAddress)),
    WithLocation = countif(isnotempty(LocationDetails)),
    WithDevice = countif(isnotempty(DeviceDetail))
```

```kql
// 3. Add one behavioral condition at a time.
SigninLogs
| where TimeGenerated >= ago(1d)
| where ResultType != 0
| summarize Failures = count(), SourceIps = dcount(IPAddress)
    by UserPrincipalName, bin(TimeGenerated, 15m)
| where Failures >= 10 and SourceIps >= 3
```

At every stage, inspect what was removed. A fast query that filters out the true positive is still wrong.

Source: [Common KQL tasks for Sentinel](https://learn.microsoft.com/en-us/kusto/query/tutorials/common-tasks-microsoft-sentinel?view=microsoft-sentinel), [KQL best practices](https://learn.microsoft.com/en-us/kusto/query/best-practices?view=microsoft-sentinel).

### Keep event grain explicit

Before `summarize`, one row might be a sign-in. Afterward, one row might be an account-hour. Put the new grain in names and results.

```kql
SigninLogs
| where TimeGenerated >= ago(1h)
| where ResultType != 0
| summarize
    FailureCount = count(),
    FirstFailure = min(TimeGenerated),
    LastFailure = max(TimeGenerated),
    SourceIps = make_set(IPAddress, 25)
  by UserPrincipalName, AppDisplayName
| project
    TimeGenerated = LastFailure,
    UserPrincipalName,
    AppDisplayName,
    FailureCount,
    FirstFailure,
    LastFailure,
    SourceIps
```

Do not map an entity to an opaque array when a stable scalar identifier is available. Keep first/last event time for investigation.

## Engineer time correctly

### Schedule, lookback, and overlap

In this cheat sheet, a hunt section's `schedule` metadata is exploratory cadence/source-window guidance—not a ready-made analytics-rule configuration. Queries with day-scale baselines or active windows will repeat historical matches if scheduled unchanged. Split baseline state from the current detection window, gate newly available evidence where appropriate, and define deduplication or suppression before deployment.

Scheduled analytics rules allow intervals and lookbacks from 5 minutes to 14 days. Interval must not exceed lookback. Overlap can catch late data but can also duplicate results.

```text
Example design
Run every: 15 minutes
Look back: 30 minutes
Expected ingestion P95: 8 minutes
Deduplication key: Account + SourceIp + 15-minute event-time bucket
```

Microsoft Sentinel runs scheduled rules with a built-in five-minute execution delay. Measure connector-specific delay anyway; source timestamps and availability differ.

Source: [Scheduled analytics rules](https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview), [Handle ingestion delay](https://learn.microsoft.com/en-us/azure/sentinel/ingestion-delay).

### Delay-safe event-time pattern

Expand event-time coverage for delay, then use ingestion time to select rows newly available to the current run.

```kql
let IngestionDelay = 10m;
let RuleFrequency = 15m;
SecurityEvent
| where TimeGenerated >= ago(IngestionDelay + RuleFrequency)
| where ingestion_time() > ago(RuleFrequency)
| where EventID == 4688
| project TimeGenerated, Computer, Account, NewProcessName, CommandLine
```

This pattern is for Log Analytics/scheduled-rule surfaces with ingestion-time policy. `ingestion_time()` is unavailable in Sentinel data-lake synchronous KQL. Validate boundaries with simulated rule runs.

Source: [Handle ingestion delay](https://learn.microsoft.com/en-us/azure/sentinel/ingestion-delay), [`ingestion_time`](https://learn.microsoft.com/en-us/kusto/query/ingestion-time-function).

### Preserve event time through KQL jobs

KQL jobs can rewrite output `TimeGenerated` for older promoted data. Preserve the original time explicitly.

```kql
SourceTable
| where TimeGenerated between (datetime(2026-07-01) .. datetime(2026-08-01))
| extend OriginalTimeGenerated = TimeGenerated
| summarize Events = count(), FirstEvent = min(OriginalTimeGenerated),
    LastEvent = max(OriginalTimeGenerated)
  by EntityId, bin(OriginalTimeGenerated, 1h)
```

Source: [Sentinel KQL jobs](https://learn.microsoft.com/en-us/azure/sentinel/datalake/kql-jobs).

## Design the analytics-rule result

### Scheduled-rule constraints

Current scheduled-rule query requirements include:

- length between 1 and 10,000 characters;
- no `search *` or `union *`;
- no ADX functions embedded in Log Analytics;
- guard optional `bag_unpack` fields with `column_ifexists()`;
- return a meaningful `TimeGenerated` after aggregation;
- expose every field needed for entity mapping, custom details, and dynamic alert content.

```kql
SecurityEvent
| where TimeGenerated >= ago(1h)
| where EventID == 4720
| project
    TimeGenerated,
    HostCustomEntity = Computer,
    AccountCustomEntity = TargetAccount,
    ActorAccount = SubjectAccount,
    EventID,
    Activity
```

Source: [Scheduled analytics rules](https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview), [Create analytics rules for solutions](https://learn.microsoft.com/en-us/azure/sentinel/isv/sentinel-analytic-rules-creation).

### Defender portal custom-detection contract

The repository queries remain hunting starters. Before promoting one through
**Advanced Hunting → Create detection rule**, preserve the original event row
needed by Defender:

- return `Timestamp` or `TimeGenerated` as the alert time;
- for Microsoft Defender for Endpoint data, also return the event's `DeviceId`
  and `ReportId`;
- for other native Defender tables, return `Timestamp` and `ReportId` from the
  same event;
- return at least one strong affected-asset identifier, such as `DeviceId`,
  `AccountObjectId`, `AccountUpn`, or a supported mailbox identifier;
- if Sentinel scoping is configured, project `SentinelScope_CF` so scoped
  analysts can see the alert.

Aggregations can preserve these values with `arg_max(Timestamp, *)` or an
equivalent explicit projection. A custom detection can generate at most 150
alerts each run, so make the output grain intentional.

Continuous (NRT) eligibility is stricter than ordinary Advanced Hunting: one
supported table, supported operators, and no joins, unions, `externaldata`, or
comments. Sentinel-table eligibility and preview availability can vary by
tenant; validate the rule in the portal rather than inferring eligibility from
valid KQL alone. Sentinel workspace functions can be used interactively in
Advanced Hunting but are not supported in custom detection rules.

Source: [Defender custom detections](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules), [Advanced Hunting custom functions](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-custom-functions).

### Entity mapping and custom details

Entities connect alerts into incidents and investigation graphs. Prefer stable identifiers:

| Entity | Strong fields |
|---|---|
| Account | Entra object ID; SID; UPN plus tenant; cloud account ID |
| Host | Device ID; Azure resource ID; FQDN plus domain; hostname as fallback |
| IP | Normalized source/destination address |
| Process | Device ID + process ID + creation time; process command/hash context |
| URL / DNS | Canonical URL or normalized domain |
| Cloud resource | Full resource ID, subscription/account, provider scope |
| Application | App/service principal ID; display name as context only |

Return scalar mapping fields directly. Put arrays and narrative context into custom details, bounded to operationally useful sizes.

Source: [Map data fields to entities](https://learn.microsoft.com/en-us/azure/sentinel/map-data-fields-to-entities), [Customize alert details](https://learn.microsoft.com/en-us/azure/sentinel/customize-alert-details).

### Alert and incident grouping

Scheduled rules can group all results or create an alert per event. Per-event mode is capped at 150 alerts per run; the last alert summarizes excess results. Incident grouping can use matching entities and details.

Before enabling:

- simulate result volume over representative periods;
- decide whether result grain equals desired alert grain;
- prevent one noisy entity from hiding unrelated entities;
- confirm grouping/reopening behavior in the Defender portal;
- keep mapped entities stable across query revisions.

Source: [Scheduled analytics rule event and incident grouping](https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview).

## Tune with evidence

### Baseline before setting a threshold

Use distributions across entities and time rather than choosing a round number without context.

```kql
SigninLogs
| where TimeGenerated between (ago(30d) .. ago(1d))
| where ResultType != 0
| summarize Failures = count()
    by UserPrincipalName, bin(TimeGenerated, 15m)
| summarize
    P50 = percentile(Failures, 50),
    P95 = percentile(Failures, 95),
    P99 = percentile(Failures, 99),
    Max = max(Failures)
  by UserPrincipalName
```

Choose a threshold based on business risk, baseline stability, desired recall, and analyst capacity. Sparse entities may need a global or peer baseline.

### Separate allowlists from detection logic

Use a maintained watchlist with owner, reason, scope, and expiry instead of burying exceptions inside KQL.

```kql
let ApprovedAutomation =
    _GetWatchlist("approved-automation")
    | project SearchKey, ExpiresOn = todatetime(ExpiresOn), Reason, Owner
    | where isnull(ExpiresOn) or ExpiresOn > now();
AuditLogs
| where TimeGenerated >= ago(1h)
| extend Actor = tostring(InitiatedBy.app.servicePrincipalId)
| lookup kind=leftouter ApprovedAutomation
    on $left.Actor == $right.SearchKey
| where isempty(Reason)
| project TimeGenerated, OperationName, Actor, Result, TargetResources
```

Review allowlist matches separately so attackers cannot hide behind a stale broad exception.

Source: [Sentinel watchlist queries](https://learn.microsoft.com/en-us/azure/sentinel/watchlists-queries).

### Use enrichment to prioritize, not to replace evidence

Threat intelligence, UEBA, asset criticality, and identity risk can raise confidence but should not be the only event.

```kql
let PrioritizedUsers =
    IdentityInfo
    | summarize arg_max(Timestamp, *) by AccountUpn
    | where isnotnull(CriticalityLevel)
    | project AccountUpn, CriticalityLevel;
SigninLogs
| where TimeGenerated >= ago(1h)
| where ResultType != 0
| lookup kind=leftouter PrioritizedUsers
    on $left.UserPrincipalName == $right.AccountUpn
| extend Priority = iff(isnotempty(CriticalityLevel), "Elevated", "Normal")
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName,
    ResultType, CriticalityLevel, Priority
```

An IOC match or behavior score without corroborating activity is a lead, not proof of an ATT&CK technique.

This Defender portal example intentionally mixes the unified Advanced Hunting
`IdentityInfo` schema (`Timestamp`, `AccountUpn`, integer
`CriticalityLevel`) with the Sentinel workspace `SigninLogs` schema
(`TimeGenerated`, `UserPrincipalName`). Do not substitute the Log Analytics
`IdentityInfo` fields without selecting that workspace contract.

Source: [Advanced Hunting `IdentityInfo`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-identityinfo-table), [Log Analytics `IdentityInfo`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/identityinfo).

## Validate deliberately

### Validation levels

| Level | Evidence required | Label |
|---|---|---|
| 0 | Idea only; no schema review | Conceptual |
| 1 | Table/field/function documentation reviewed | Syntax reviewed |
| 2 | Query executed over representative tenant data | Tenant executed |
| 3 | Authorized known-positive and negative controls run | Behavior validated |
| 4 | Scheduled/custom rule simulation, entity and grouping behavior verified | Rule validated |
| 5 | Production monitored with owner, SLO, tuning, regression tests, and review cycle | Operational |

Every hunt in this vault starts at **Level 1: Syntax reviewed; tenant validation required**. Do not silently relabel it after copying.

### Known-positive and non-match controls

For each query, define:

- an authorized action expected to produce the exact behavior;
- a closely related benign action expected not to match;
- expected table, event/action type, entity values, and latency;
- cleanup and rollback steps;
- evidence captured from query output and product alert behavior.

Use `datatable` to unit-test pure transformations, but only real connector events validate collection and field semantics.

```kql
datatable(CommandLine:string)
[
    "powershell.exe -NoProfile -EncodedCommand SQBFAFgA",
    "powershell.exe -NoProfile Get-Process"
]
| extend Encoded = CommandLine matches regex @"(?i)(?:^|\s)-(?:enc|encodedcommand)\s+"
| project CommandLine, Encoded
```

### Regression checks after change

Track at least:

- query compile success in the target surface;
- input row count and field completeness;
- output volume and top contributing entities;
- true-positive test result;
- non-match control result;
- median/P95 runtime and scanned data when available;
- changes in connector/parser/schema version;
- ATT&CK mapping status and version;
- alert/entity/grouping output.

Schema drift can make a query compile but silently lose coverage. Validate both result presence and expected values.

## Operate the lifecycle

### Promotion checklist: hunt to analytics rule

- [ ] Hypothesis and ATT&CK rationale peer-reviewed.
- [ ] Surface and telemetry contract verified.
- [ ] Time, field, parsing, correlation, and aggregation semantics reviewed.
- [ ] Known-positive and non-match controls completed.
- [ ] Baseline and threshold documented.
- [ ] Allowlists have owner, reason, scope, and expiry.
- [ ] Required scalar entity fields returned and mapped.
- [ ] Ingestion delay, schedule, lookback, and deduplication tested.
- [ ] Result simulation and alert volume accepted.
- [ ] Event grouping, incident grouping, severity, suppression, and reopening reviewed.
- [ ] Triage steps and investigation pivots tested by an analyst.
- [ ] Owner, monitoring metric, review date, rollback, and change history recorded.

### Monitor detection integrity

Use Sentinel health/audit functions and the latest state of incidents/rules to catch operational failures.

```kql
_SentinelHealth()
| where TimeGenerated >= ago(1d)
| where Status !~ "Success"
| summarize Failures = count(), LastFailure = max(TimeGenerated)
    by SentinelResourceType, SentinelResourceName, Status
| sort by LastFailure desc
```

Content health is part of detection coverage. A correct rule over a broken connector has zero current visibility.

Source: [Monitor analytics rule integrity](https://learn.microsoft.com/en-us/azure/sentinel/monitor-analytics-rule-integrity).

### Review and retirement triggers

Review a detection when:

- ATT&CK changes a mapped object;
- Microsoft changes a table, parser, portal, rule engine, or connector;
- the source product changes logging behavior;
- false positives, alert volume, runtime, or ingestion cost exceed objectives;
- a new data source permits a more direct behavior signal;
- tests stop creating expected rows;
- the owner, business process, allowlist, or response path changes;
- the analytic has not produced a useful signal within its review window.

Retirement should preserve rationale, last validation evidence, replacement coverage, and rollback history. “No alerts” is not proof that the adversary behavior is absent.
