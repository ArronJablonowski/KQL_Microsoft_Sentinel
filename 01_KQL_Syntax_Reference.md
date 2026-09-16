# KQL Syntax Reference

[[00_Master_KQL_Index|← Master KQL Index]]

> Purpose: A compact but deep reference for the Kusto Query Language used in Microsoft Sentinel, Azure Monitor Logs, and Microsoft Defender Advanced Hunting. Examples are bounded and security-oriented. Confirm the execution surface before reusing one.

## Read a KQL pipeline

KQL is read-only and case-sensitive. A tabular expression starts the query; each `|` passes the current table into the next operator. Think **source → reduce → shape → correlate → aggregate → present**. Operator order changes both meaning and cost.

### Pipeline anatomy

Filter the time range and selective predicates before parsing, expanding, joining, or aggregating.

```kql
SecurityEvent
| where TimeGenerated >= ago(1h)
| where EventID == 4688
| where NewProcessName endswith_cs @"\powershell.exe"
| extend CommandLength = strlen(CommandLine)
| summarize Runs = count(), Hosts = dcount(Computer)
    by Account, bin(TimeGenerated, 15m)
| where Runs >= 5
| sort by Runs desc
```

- `SecurityEvent` is the tabular source.
- `where` reduces rows; predicates normally keep only rows that evaluate `true`.
- `extend` adds or replaces calculated columns.
- `summarize` changes row grain.
- `sort` is expensive; use it after reduction.

Sources: [KQL overview](https://learn.microsoft.com/en-us/kusto/query/), [where](https://learn.microsoft.com/en-us/kusto/query/where-operator), [KQL best practices](https://learn.microsoft.com/en-us/kusto/query/best-practices?view=microsoft-sentinel).

### Statements, comments, and names

`let` statements end in semicolons. `//` comments continue to end of line. Bracketed names escape unusual columns, but simple names are easier to maintain.

```kql
// Semicolons terminate statements, not pipeline stages.
let Lookback = 24h;
let SuspiciousBins = dynamic(["powershell.exe", "pwsh.exe", "mshta.exe"]);
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where FileName in~ (SuspiciousBins)
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine
```

`let` binds an expression, which can be recalculated when referenced. Use `toscalar()` for one scalar evaluation or `materialize()` for a reused tabular result when benchmarking shows a benefit.

Source: [`let` statement](https://learn.microsoft.com/en-us/kusto/query/let-statement).

### Scalar literals and types

Common scalar types are `bool`, `datetime`, `decimal`, `dynamic`, `guid`, `int`, `long`, `real`, `string`, and `timespan`. Use explicit constructors when ambiguity matters.

```kql
print
    Text = "sentinel",
    When = datetime(2026-08-05T12:00:00Z),
    Window = 15m,
    Count = long(42),
    Ratio = real(0.75),
    Enabled = true,
    Values = dynamic(["one", "two"])
```

Raw strings prefixed with `@` reduce escaping for Windows paths. Dynamic property access still produces `dynamic`; cast it with `tostring()`, `toint()`, `todatetime()`, or another type function.

Sources: [Scalar data types](https://learn.microsoft.com/en-us/kusto/query/scalar-data-types/), [dynamic type](https://learn.microsoft.com/en-us/kusto/query/scalar-data-types/dynamic).

## Explore before you hunt

### Sample safely

Use a small result while learning a schema. `take` and `limit` are synonyms and do not promise stable order.

```kql
SigninLogs
| where TimeGenerated >= ago(30m)
| take 10
```

For deterministic latest rows, sort or use `top`:

```kql
SigninLogs
| where TimeGenerated >= ago(30m)
| top 10 by TimeGenerated desc
```

Source: [`take`](https://learn.microsoft.com/en-us/kusto/query/take-operator), [`top`](https://learn.microsoft.com/en-us/kusto/query/top-operator).

### Inspect schema and value shape

`getschema` describes columns. A small `summarize` reveals common values without exporting raw records.

```kql
SecurityEvent
| getschema
```

```kql
SecurityEvent
| where TimeGenerated >= ago(1h)
| summarize Rows = count() by EventID
| top 20 by Rows desc
```

Table and column identifiers are case-sensitive. A table visible in the editor may still be empty because its connector, license, collection policy, or Defender integration is absent.

Source: [`getschema`](https://learn.microsoft.com/en-us/kusto/query/getschema-operator), [Azure Monitor table reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables-index).

### Build a reproducible test table

`datatable` is ideal for explaining or unit-testing pure query logic without tenant telemetry.

```kql
datatable(TimeGenerated:datetime, Account:string, Result:string)
[
    datetime(2026-08-05T12:00:00Z), "alice", "Failure",
    datetime(2026-08-05T12:01:00Z), "alice", "Failure",
    datetime(2026-08-05T12:02:00Z), "alice", "Success"
]
| summarize Failures = countif(Result == "Failure") by Account
```

Source: [`datatable`](https://learn.microsoft.com/en-us/kusto/query/datatable-operator).

## Filter precisely

### Boolean, numeric, and datetime predicates

Use parentheses to make mixed `and` / `or` intent explicit. Prefer column-to-constant predicates and a real datetime column.

```kql
SigninLogs
| where TimeGenerated between (ago(1d) .. now())
| where ResultType != 0
| where RiskLevelDuringSignIn in ("medium", "high")
| where IsInteractive == true
| project TimeGenerated, UserPrincipalName, IPAddress, ResultType, RiskLevelDuringSignIn
```

`between` is inclusive. For half-open scheduled windows, use explicit `>=` and `<` boundaries.

Source: [`where`](https://learn.microsoft.com/en-us/kusto/query/where-operator), [`between`](https://learn.microsoft.com/en-us/kusto/query/between-operator).

### String operators: token versus substring

Use `has` for a complete indexed term and `contains` for a substring. Case-sensitive variants ending `_cs` are generally faster when semantics allow.

```kql
DeviceProcessEvents
| where Timestamp >= ago(1d)
| where ProcessCommandLine has "DownloadString"
    or ProcessCommandLine contains_cs "-enc"
    or ProcessCommandLine startswith_cs "powershell "
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine
```

Key pairs:

| Token-aware | Substring-aware | Meaning |
|---|---|---|
| `has`, `has_cs` | `contains`, `contains_cs` | term versus arbitrary substring |
| `hasprefix` | `startswith` | token prefix versus string prefix |
| `hassuffix` | `endswith` | token suffix versus string suffix |
| `!has` | `!contains` | negated forms |

Source: [String operators](https://learn.microsoft.com/en-us/kusto/query/datatypes-string-operators).

### Equality, case, and membership

Use case-sensitive `==` and `in` when data normalization permits. `=~` and `in~` are convenient but costlier; `in~` case folding is ASCII-oriented.

```kql
SecurityEvent
| where TimeGenerated >= ago(1d)
| where EventID == 4688
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe")
| where Account !in~ ("NT AUTHORITY\\SYSTEM", "NT AUTHORITY\\LOCAL SERVICE")
| project TimeGenerated, Computer, Account, FileName, CommandLine
```

Large literal lists can disable text-index optimization. Move maintained lists to a watchlist or small dimension table.

Source: [`in` operator](https://learn.microsoft.com/en-us/kusto/query/in-operator).

### Regex only when structure demands it

Regex is powerful but usually slower and harder to review than indexed terms or `parse`.

```kql
DeviceProcessEvents
| where Timestamp >= ago(1d)
| where ProcessCommandLine matches regex @"(?i)(?:^|\s)-(?:enc|encodedcommand)\s+[A-Za-z0-9+/]{20,}={0,2}(?:\s|$)"
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine
```

Anchor patterns and bound repeated tokens. Never assume regex alone proves malicious intent.

Source: [`matches regex`](https://learn.microsoft.com/en-us/kusto/query/matches-regex-operator), [Kusto regular expressions](https://learn.microsoft.com/en-us/kusto/query/regex).

### Null, empty, and default values

Null comparisons do not behave like ordinary values. Use null/empty predicates and cast dynamic values deliberately.

```kql
SigninLogs
| where TimeGenerated >= ago(1d)
| extend Country = tostring(LocationDetails.countryOrRegion)
| where isnotempty(UserPrincipalName)
| extend Country = coalesce(Country, "unknown")
| extend HasDevice = isnotnull(DeviceDetail) and bag_length(DeviceDetail) > 0
| project TimeGenerated, UserPrincipalName, IPAddress, Country, HasDevice
```

`isempty()` treats both null and empty strings as empty. `coalesce()` returns the first non-null value; for strings it also skips empty values.

Sources: [Null values](https://learn.microsoft.com/en-us/kusto/query/scalar-data-types/null-values), [`isempty`](https://learn.microsoft.com/en-us/kusto/query/isempty-function), [`coalesce`](https://learn.microsoft.com/en-us/kusto/query/coalesce-function).

## Shape and calculate

### `project`, `extend`, and rename variants

`project` keeps only listed expressions. `extend` retains existing columns. Use `project-rename` for a pure rename and `project-away` to remove known noise.

```kql
SigninLogs
| where TimeGenerated >= ago(1h)
| extend NormalizedUser = tolower(UserPrincipalName)
| project-rename SourceIp = IPAddress
| project TimeGenerated, NormalizedUser, SourceIp, AppDisplayName, ResultType
| project-away ResultType
```

Avoid calculating a new field merely to filter it when the predicate can target the original indexed column first.

Sources: [`project`](https://learn.microsoft.com/en-us/kusto/query/project-operator), [`extend`](https://learn.microsoft.com/en-us/kusto/query/extend-operator), [`project-away`](https://learn.microsoft.com/en-us/kusto/query/project-away-operator), [`project-rename`](https://learn.microsoft.com/en-us/kusto/query/project-rename-operator).

### Conditional values

Use `iff()` for two branches and `case()` for ordered alternatives.

```kql
SigninLogs
| where TimeGenerated >= ago(1d)
| extend RiskBand = case(
    RiskLevelDuringSignIn == "high", "High",
    RiskLevelDuringSignIn == "medium", "Medium",
    ResultType != 0, "Failed",
    "Normal"
)
| summarize Signins = count() by RiskBand
```

The first true `case` predicate wins. Branch expressions must resolve to compatible types.

Sources: [`iff`](https://learn.microsoft.com/en-us/kusto/query/iff-function), [`case`](https://learn.microsoft.com/en-us/kusto/query/case-function).

### Time arithmetic and bucketing

`ago()` is relative to one query-start clock. Use `bin()` explicitly for aggregation; automatic hourly bins are no longer supported.

```kql
let Window = 24h;
SigninLogs
| where TimeGenerated >= ago(Window)
| extend Hour = hourofday(TimeGenerated), Day = startofday(TimeGenerated)
| summarize Attempts = count(), Users = dcount(UserPrincipalName)
    by bin(TimeGenerated, 15m), AppDisplayName
| extend Age = now() - TimeGenerated
| sort by TimeGenerated desc
```

Other useful functions include `datetime_diff()`, `startofweek()`, `endofday()`, `format_datetime()`, and `make_datetime()`.

Sources: [`ago`](https://learn.microsoft.com/en-us/kusto/query/ago-function), [`bin`](https://learn.microsoft.com/en-us/kusto/query/bin-function), [Date/time functions](https://learn.microsoft.com/en-us/kusto/query/scalar-functions?view=microsoft-sentinel#date-and-time-functions).

## Aggregate without losing meaning

### `summarize` and conditional aggregations

Every `by` column defines result grain. Name aggregations so downstream rule fields are clear.

```kql
SigninLogs
| where TimeGenerated >= ago(1d)
| summarize
    Attempts = count(),
    Failures = countif(ResultType != 0),
    Successful = countif(ResultType == 0),
    SourceIpCount = dcount(IPAddress),
    SourceIps = make_set(IPAddress, 50),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated)
  by UserPrincipalName, bin(TimeGenerated, 1h)
| where Failures >= 10 and Successful > 0
| project TimeGenerated = LastSeen, UserPrincipalName, Attempts,
    Failures, Successful, SourceIpCount, SourceIps, FirstSeen, LastSeen
```

`dcount()` is approximate; use `count_distinct()` only when exactness justifies extra cost. Cap `make_set()` and `make_list()` arrays.

Sources: [`summarize`](https://learn.microsoft.com/en-us/kusto/query/summarize-operator), [Aggregation functions](https://learn.microsoft.com/en-us/kusto/query/aggregation-functions).

### Preserve the row at the maximum or minimum

`arg_max()` returns columns from the row associated with the maximum expression. It is the usual way to select the latest version of an entity.

```kql
SecurityIncident
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| project TimeGenerated, IncidentNumber, Title, Severity, Status, Owner
| sort by TimeGenerated desc
```

This matters because `SecurityIncident`, `IdentityInfo`, threat intelligence, and other versioned tables can contain multiple historical rows per logical object.

Source: [`arg_max`](https://learn.microsoft.com/en-us/kusto/query/arg-max-aggregation-function), [`SecurityIncident`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityincident).

### Top, distinct, and top nested

Use `distinct` for unique combinations, `top` for a globally ordered slice, and `top-nested` for hierarchical rankings.

```kql
SigninLogs
| where TimeGenerated >= ago(7d)
| summarize Attempts = count() by UserPrincipalName, AppDisplayName
| top 25 by Attempts desc
```

```kql
SigninLogs
| where TimeGenerated >= ago(7d)
| distinct UserPrincipalName, AppDisplayName
```

`distinct *` on a wide, high-volume table can be very expensive. Project the required keys first.

Sources: [`distinct`](https://learn.microsoft.com/en-us/kusto/query/distinct-operator), [`top`](https://learn.microsoft.com/en-us/kusto/query/top-operator), [`top-nested`](https://learn.microsoft.com/en-us/kusto/query/top-nested-operator).

## Correlate and enrich

### `join`: always consider the kind

The default is `kind=innerunique`: Kusto deduplicates the left side by join key before matching. Use `kind=inner` when every duplicate event matters.

```kql
let PrivilegedUsers =
    IdentityInfo
    | summarize arg_max(Timestamp, *) by AccountUpn
    | where isnotnull(CriticalityLevel)
    | project AccountUpn;
SigninLogs
| where TimeGenerated >= ago(1d)
| where ResultType == 0
| join kind=inner (PrivilegedUsers)
    on $left.UserPrincipalName == $right.AccountUpn
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, Location
```

Useful kinds: `inner`, `innerunique`, `leftouter`, `fullouter`, `leftsemi`, `leftanti`, `rightsemi`, and `rightanti`. Place the smaller input on the left for a normal join when practical; use shuffle hints only after measuring.

Source: [`join`](https://learn.microsoft.com/en-us/kusto/query/join-operator), [join best practices](https://learn.microsoft.com/en-us/kusto/query/best-practices?view=microsoft-sentinel).

### `lookup`: enrich from a small dimension

`lookup` assumes the right side is small and broadcasts it. It supports `leftouter` and `inner`.

```kql
let CriticalAssets =
    _GetWatchlist("critical-assets")
    | project SearchKey, AssetOwner, Criticality;
SecurityEvent
| where TimeGenerated >= ago(1h)
| lookup kind=leftouter CriticalAssets
    on $left.Computer == $right.SearchKey
| where Criticality == "Critical"
| project TimeGenerated, Computer, Account, EventID, Activity, AssetOwner, Criticality
```

If the right side grows beyond several tens of megabytes, `lookup` can fail. Watchlist `SearchKey` is optimized for matching.

Sources: [`lookup`](https://learn.microsoft.com/en-us/kusto/query/lookup-operator), [Sentinel watchlist queries](https://learn.microsoft.com/en-us/azure/sentinel/watchlists-queries).

### `union`: combine known tables deliberately

Default `kind=outer` preserves every column. If a shared name has different types, type-suffixed columns can appear. `withsource` records origin.

```kql
union withsource=SourceTable
    (SecurityEvent
        | where TimeGenerated >= ago(1h)
        | project TimeGenerated, Actor = Account, Host = Computer, Activity),
    (SigninLogs
        | where TimeGenerated >= ago(1h)
        | project TimeGenerated, Actor = UserPrincipalName, Host = tostring(DeviceDetail.displayName), Activity = AppDisplayName)
| summarize Events = count() by SourceTable, Actor, bin(TimeGenerated, 15m)
```

Filter and project inside each leg. Scheduled analytics rules forbid `union *`; Basic/Auxiliary and other surfaces impose additional limits.

Source: [`union`](https://learn.microsoft.com/en-us/kusto/query/union-operator), [Scheduled-rule constraints](https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview).

### Set-based filtering without a join

Use `in` for one-column membership instead of a left-semi join.

```kql
let DisabledAccounts =
    IdentityInfo
    | summarize arg_max(Timestamp, *) by AccountUpn
    | where IsAccountEnabled == false
    | project AccountUpn;
SigninLogs
| where TimeGenerated >= ago(1d)
| where UserPrincipalName in (DisabledAccounts)
| project TimeGenerated, UserPrincipalName, IPAddress, ResultType, AppDisplayName
```

Source: [KQL best practices](https://learn.microsoft.com/en-us/kusto/query/best-practices?view=microsoft-sentinel), [`in`](https://learn.microsoft.com/en-us/kusto/query/in-operator).

## Parse semi-structured data

### Dynamic JSON with explicit casts

`parse_json()` returns a dynamic representation. If parsing fails, the original string can remain as a dynamic string, so validate required properties.

```kql
AuditLogs
| where TimeGenerated >= ago(1d)
| extend Initiator = parse_json(tostring(InitiatedBy))
| extend
    InitiatorUpn = tostring(Initiator.user.userPrincipalName),
    InitiatorApp = tostring(Initiator.app.displayName),
    InitiatorIp = tostring(Initiator.user.ipAddress)
| where isnotempty(InitiatorUpn) or isnotempty(InitiatorApp)
| project TimeGenerated, OperationName, Result, InitiatorUpn, InitiatorApp, InitiatorIp
```

For JSON nested as an escaped string, call `tostring()` before a second `parse_json()`.

Source: [`parse_json`](https://learn.microsoft.com/en-us/kusto/query/parse-json-function), [dynamic type](https://learn.microsoft.com/en-us/kusto/query/scalar-data-types/dynamic).

### Expand arrays with a row budget

`mv-expand` creates one output row per array or bag element. Filter before expansion and set a practical limit.

```kql
SecurityAlert
| where TimeGenerated >= ago(1d)
| extend AlertEntities = parse_json(Entities)
| mv-expand with_itemindex=EntityIndex Entity = AlertEntities limit 100
| extend
    EntityType = tostring(Entity.Type),
    EntityName = tostring(Entity.Name)
| where isnotempty(EntityType)
| project TimeGenerated, AlertName, ProviderName, EntityIndex, EntityType, EntityName
```

Use `mv-apply` when each expanded subset needs its own subquery. Row multiplication can dominate query cost.

Sources: [`mv-expand`](https://learn.microsoft.com/en-us/kusto/query/mv-expand-operator), [`mv-apply`](https://learn.microsoft.com/en-us/kusto/query/mv-apply-operator).

### Parse stable text formats

Use one `parse` for consistently structured text. `parse` keeps failed rows with null extracted fields; `parse-where` drops non-matches.

```kql
Syslog
| where TimeGenerated >= ago(1h)
| where SyslogMessage startswith_cs "user="
| parse-where SyslogMessage with
    "user=" User:string " src=" SourceIp:string " action=" Action:string
| project TimeGenerated, Computer, User, SourceIp, Action
```

Use `extract()` for one value in variable text and `extract_all()` when multiple regex captures are required. Prefer parsing operators over many repeated regex calls.

Sources: [`parse`](https://learn.microsoft.com/en-us/kusto/query/parse-operator), [`parse-where`](https://learn.microsoft.com/en-us/kusto/query/parse-where-operator), [`extract`](https://learn.microsoft.com/en-us/kusto/query/extract-function).

### Unpack property bags only with known output

Provide `bag_unpack` with an output schema when possible. It avoids expensive schema discovery and stabilizes downstream columns.

```kql
datatable(TimeGenerated:datetime, Details:dynamic)
[
    datetime(2026-09-16T12:00:00Z), dynamic({"Account":"alice","SourceIp":"198.51.100.10","Score":72})
]
| evaluate bag_unpack(Details) : (*, Account:string, SourceIp:string, Score:long)
| project TimeGenerated, Account, SourceIp, Score
```

For a scheduled rule over variable schemas, guard a projected unpacked field with `column_ifexists("Field", "")`.

Sources: [`bag_unpack`](https://learn.microsoft.com/en-us/kusto/query/bag-unpack-plugin), [`column_ifexists`](https://learn.microsoft.com/en-us/kusto/query/column-ifexists-function), [scheduled-rule guidance](https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview).

## Reuse and control evaluation

### Tabular functions and `materialize`

Define a query-local function when the same parameterized logic is reused. Materialize a shared reduced dataset—not the unfiltered source—and benchmark it.

```kql
let Window = 1d;
let RelevantSignins = materialize(
    SigninLogs
    | where TimeGenerated >= ago(Window)
    | project TimeGenerated, UserPrincipalName, IPAddress, ResultType, AppDisplayName
);
let Failures = (User:string) {
    RelevantSignins
    | where UserPrincipalName == User and ResultType != 0
};
Failures("alice@contoso.com")
| summarize Attempts = count(), SourceIps = make_set(IPAddress, 25)
```

The materialization cache is shared and limited. Reuse is not automatically faster; reduction inside the cached expression is essential.

Sources: [User-defined functions](https://learn.microsoft.com/en-us/kusto/query/functions/user-defined-functions), [`materialize`](https://learn.microsoft.com/en-us/kusto/query/materialize-function).

### Convert a tabular calculation to a scalar

`toscalar()` evaluates a tabular expression to one constant usable elsewhere in the query.

```kql
let Total = toscalar(
    SigninLogs
    | where TimeGenerated >= ago(1d)
    | count
);
SigninLogs
| where TimeGenerated >= ago(1d)
| summarize UserEvents = count() by UserPrincipalName
| extend PercentOfAll = 100.0 * UserEvents / Total
| top 20 by PercentOfAll desc
```

Do not call `toscalar()` per row with row-varying inputs; restructure as a join or aggregate.

Source: [`toscalar`](https://learn.microsoft.com/en-us/kusto/query/toscalar-function).

## Sequences, baselines, and anomalies

### Adjacent-event sequence with window functions

Window functions require a serialized order. Reduce first, then sort and use `prev()` or `next()`.

```kql
SigninLogs
| where TimeGenerated >= ago(1d)
| project TimeGenerated, UserPrincipalName, IPAddress, ResultType
| sort by UserPrincipalName asc, TimeGenerated asc
| serialize
| extend
    PreviousUser = prev(UserPrincipalName),
    PreviousResult = prev(ResultType),
    PreviousTime = prev(TimeGenerated)
| where UserPrincipalName == PreviousUser
| where PreviousResult != 0 and ResultType == 0
| where TimeGenerated - PreviousTime <= 5m
| project TimeGenerated, UserPrincipalName, IPAddress, PreviousTime, PreviousResult, ResultType
```

Serialization reduces parallelism. For complex per-entity state machines, investigate `partition` and `scan` after bounding volume.

Sources: [Window functions](https://learn.microsoft.com/en-us/kusto/query/window-functions), [`serialize`](https://learn.microsoft.com/en-us/kusto/query/serialize-operator), [`scan`](https://learn.microsoft.com/en-us/kusto/query/scan-operator).

### Time-series anomaly detection

`make-series` creates arrays; its end boundary is non-inclusive. Decompose, expand, and cast the results back to tabular values.

```kql
let Start = ago(14d);
let End = now();
SigninLogs
| where TimeGenerated between (Start .. End)
| make-series Events = count() default=0
    on TimeGenerated from Start to End step 1h
    by UserPrincipalName
| extend (Anomaly, Score, Baseline) =
    series_decompose_anomalies(Events, 1.5, -1, "linefit")
| mv-expand TimeGenerated, Events, Anomaly, Score, Baseline
| where toint(Anomaly) != 0
| project
    TimeGenerated = todatetime(TimeGenerated),
    UserPrincipalName,
    Events = tolong(Events),
    Score = todouble(Score),
    Baseline = todouble(Baseline)
```

Array length is bounded; choose a step appropriate to the lookback. Validate seasonality and threshold against known business cycles.

Sources: [`make-series`](https://learn.microsoft.com/en-us/kusto/query/make-series-operator), [`series_decompose_anomalies`](https://learn.microsoft.com/en-us/kusto/query/series-decompose-anomalies-function).

### Build an entity baseline, then compare recent activity

Keep baseline and detection windows separate so the current event does not teach its own normality.

```kql
let Baseline =
    SigninLogs
    | where TimeGenerated between (ago(30d) .. ago(1d))
    | where ResultType == 0
    | summarize KnownCountries = make_set(tostring(LocationDetails.countryOrRegion), 100)
        by UserPrincipalName;
SigninLogs
| where TimeGenerated >= ago(1d)
| where ResultType == 0
| extend Country = tostring(LocationDetails.countryOrRegion)
| lookup kind=leftouter Baseline on UserPrincipalName
| where isnotempty(Country) and Country !in (KnownCountries)
| project TimeGenerated, UserPrincipalName, IPAddress, Country, KnownCountries, AppDisplayName
```

Dynamic-array membership may need adaptation for complex values. Treat “new” as a prioritization signal, not proof of compromise.

## Security-specific helpers

### IP address and CIDR functions

Kusto provides IPv4/IPv6 parsing, range, comparison, and private-address functions.

```kql
CommonSecurityLog
| where TimeGenerated >= ago(1h)
| where isnotempty(SourceIP)
| extend IsPrivate = ipv4_is_private(SourceIP)
| where IsPrivate == false
| where ipv4_is_in_range(SourceIP, "198.51.100.0/24")
| summarize Connections = count(), Destinations = dcount(DestinationIP)
    by SourceIP, bin(TimeGenerated, 15m)
```

Documentation ranges such as `198.51.100.0/24` are safe for examples but should not be treated as threat intelligence.

Source: [IPv4/IPv6 functions](https://learn.microsoft.com/en-us/kusto/query/scalar-functions?view=microsoft-sentinel#ip-address-functions).

### URL, Base64, and hash helpers

Parsing or decoding shows content; it does not establish intent. Bound input size and preserve the original value.

```kql
DeviceProcessEvents
| where Timestamp >= ago(1d)
| where ProcessCommandLine has_any ("http://", "https://")
| extend Url = extract(@"https?://[^\s""']+", 0, ProcessCommandLine)
| extend ParsedUrl = parse_url(Url)
| extend Host = tostring(ParsedUrl.Host)
| where isnotempty(Host)
| project Timestamp, DeviceName, AccountName, FileName, Url, Host, ProcessCommandLine
```

Useful helpers include `url_decode()`, `base64_decode_tostring()`, `hash_sha256()`, `parse_url()`, and `parse_path()`.

Source: [Scalar function library](https://learn.microsoft.com/en-us/kusto/query/scalar-functions).

### Cross-workspace queries

Use explicit workspace identifiers and keep resource count low. Cross-resource references cannot be freely parameterized.

```kql
union withsource=WorkspaceSource
    (SecurityEvent | where TimeGenerated >= ago(1h)),
    (workspace("00000000-0000-0000-0000-000000000001").SecurityEvent
        | where TimeGenerated >= ago(1h))
| summarize Events = count() by WorkspaceSource, EventID
```

Cross-resource features are unavailable in several restricted surfaces, including Basic/Auxiliary direct query and Sentinel data-lake synchronous KQL.

Source: [Cross-workspace queries](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/cross-workspace-query).

## Performance and correctness checklist

### Reduce, then enrich

```kql
let SmallRightSide =
    IdentityInfo
    | summarize arg_max(Timestamp, *) by AccountUpn
    | project AccountUpn, Department, CriticalityLevel;
SigninLogs
| where TimeGenerated >= ago(1h)                  // reduce time first
| where ResultType != 0                           // selective predicate
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName
| lookup kind=leftouter SmallRightSide             // enrich a reduced stream
    on $left.UserPrincipalName == $right.AccountUpn
| project TimeGenerated, UserPrincipalName, IPAddress,
    AppDisplayName, Department, CriticalityLevel
```

Apply these defaults:

1. Filter `TimeGenerated` / `Timestamp` first.
2. Prefer `has` to `contains` for complete terms.
3. Prefer case-sensitive operators when semantics permit.
4. Target named columns; avoid `search *` and `union *`.
5. Filter dynamic text for a rare token before parsing properties.
6. Project required columns before correlation and expansion.
7. Use `in` for single-column membership.
8. Put the smaller input on the left of a normal join; use `lookup` only with a small right side.
9. Bound `mv-expand`, arrays, result rows, and exploratory windows.
10. Benchmark `materialize`, shuffle, serialization, and regex rather than assuming they help.

Source: [KQL best practices](https://learn.microsoft.com/en-us/kusto/query/best-practices?view=microsoft-sentinel).

These mixed-surface examples deliberately use `Timestamp` and `AccountUpn`
for the unified Advanced Hunting `IdentityInfo` table, while `SigninLogs`
retains the connected-workspace `TimeGenerated` and `UserPrincipalName`
contract. The Log Analytics version of `IdentityInfo` instead uses
`TimeGenerated` and `AccountUPN`; KQL identifiers are case-sensitive.

Source: [Advanced Hunting `IdentityInfo`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-identityinfo-table), [Log Analytics `IdentityInfo`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/identityinfo).

### Scheduled-rule result contract

An aggregated scheduled-rule query should restore one meaningful `TimeGenerated` and expose stable entity fields.

```kql
SigninLogs
| where TimeGenerated >= ago(1h)
| where ResultType != 0
| summarize
    FailureCount = count(),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    SourceIps = make_set(IPAddress, 25)
  by UserPrincipalName, AppDisplayName
| where FailureCount >= 10
| project
    TimeGenerated = LastSeen,
    UserPrincipalName,
    AppDisplayName,
    FailureCount,
    FirstSeen,
    LastSeen,
    SourceIps
```

Scheduled analytics rules accept 1–10,000 query characters, reject `search *` and `union *`, and apply their own schedule/lookback. They run with a built-in delay and can generate duplicates when windows overlap. See [[03_Detection_Engineering|Detection Engineering]] before promotion.

Source: [Scheduled analytics rules](https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview).

## Execution-surface warning

Valid KQL is not universally portable. Log Analytics, scheduled/NRT rules, Defender Advanced Hunting/custom detections, Basic/Auxiliary tables, Sentinel data-lake synchronous queries, and KQL jobs support different operators, functions, time columns, and scheduling semantics. See [[02_Sentinel_Data_Sources|Sentinel Data Sources]] and retain the surface metadata on every hunt card.
