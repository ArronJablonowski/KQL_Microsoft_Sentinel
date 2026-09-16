# Research source ledger

Research cutoff: **2026-09-16**. This ledger records the primary sources used to ground the Markdown and HTML cheat sheet. Descriptions are paraphrased; follow the live source when product behavior changes.

## MITRE ATT&CK Enterprise

- [ATT&CK v19.2 STIX 2.1 release](https://github.com/mitre-attack/attack-stix-data/releases/tag/v19.2) — authoritative versioned release used by the builder.
- [Versioned v19.2 Enterprise bundle](https://github.com/mitre-attack/attack-stix-data/releases/download/v19.2/enterprise-attack.json) — pinned input, SHA-256 `e85510f424a4b7c968c966aa3345bf09a3885f910dbdb93718ec999d30189b85`.
- [Enterprise matrix](https://attack.mitre.org/matrices/enterprise/) — human-readable current matrix.
- [ATT&CK data and tools](https://attack.mitre.org/resources/attack-data-and-tools/) — official download/tooling guidance.
- [ATT&CK FAQ](https://attack.mitre.org/resources/faq/) — tactics are goals, not a mandatory chronology.
- [Detection architecture](https://mitre-attack.github.io/attack-data-model/docs/principles/attack-detections/) — Detection Strategy → Analytic → Data Component model.
- [Detection Strategy schema](https://mitre-attack.github.io/attack-data-model/schemas/sdo/detection-strategy.schema/) and [Analytic schema](https://mitre-attack.github.io/attack-data-model/schemas/sdo/analytic.schema/) — current detection objects.
- [Data Component schema](https://mitre-attack.github.io/attack-data-model/schemas/sdo/data-component.schema/) — current telemetry abstraction; legacy Data Source objects are deprecated.
- [Defense Evasion split crosswalk](https://attack.mitre.org/docs/subtechniques/de-split-crosswalk.json) — migration to Stealth and Defense Impairment in v19.
- [ATT&CK terms of use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/) and [legal/branding guidance](https://attack.mitre.org/resources/legal-and-branding/) — attribution and trademark requirements.

Pinned v19.2 active Enterprise counts used for validation:

| Object | Active count |
|---|---:|
| Tactics | 15 |
| Top-level techniques | 222 |
| Sub-techniques | 475 |
| Techniques and sub-techniques | 697 |
| Detection strategies | 697 |
| Analytics | 1,758 |
| Data components | 106 |

## Kusto Query Language

- [KQL overview](https://learn.microsoft.com/en-us/kusto/query/) and [quick reference](https://learn.microsoft.com/en-us/kusto/query/kql-quick-reference?view=microsoft-sentinel) — query pipeline and core operator catalog.
- [KQL best practices](https://learn.microsoft.com/en-us/kusto/query/best-practices?view=microsoft-sentinel) — early reduction, indexed string operations, dynamic parsing, join sizing, shuffle, and bounded development.
- [where](https://learn.microsoft.com/en-us/kusto/query/where-operator), [project](https://learn.microsoft.com/en-us/kusto/query/project-operator), [extend](https://learn.microsoft.com/en-us/kusto/query/extend-operator), [summarize](https://learn.microsoft.com/en-us/kusto/query/summarize-operator), [top](https://learn.microsoft.com/en-us/kusto/query/top-operator), and [distinct](https://learn.microsoft.com/en-us/kusto/query/distinct-operator) — core pipeline operators.
- [String operators](https://learn.microsoft.com/en-us/kusto/query/datatypes-string-operators) and [`in`](https://learn.microsoft.com/en-us/kusto/query/in-operator) — token versus substring behavior and membership semantics.
- [join](https://learn.microsoft.com/en-us/kusto/query/join-operator), [lookup](https://learn.microsoft.com/en-us/kusto/query/lookup-operator), and [union](https://learn.microsoft.com/en-us/kusto/query/union-operator) — correlation and enrichment semantics.
- [Dynamic data](https://learn.microsoft.com/en-us/kusto/query/scalar-data-types/dynamic), [parse_json](https://learn.microsoft.com/en-us/kusto/query/parse-json-function), [bag_unpack](https://learn.microsoft.com/en-us/kusto/query/bag-unpack-plugin), [mv-expand](https://learn.microsoft.com/en-us/kusto/query/mv-expand-operator), and [mv-apply](https://learn.microsoft.com/en-us/kusto/query/mv-apply-operator) — JSON/property bags and multivalue fields.
- [parse](https://learn.microsoft.com/en-us/kusto/query/parse-operator), [parse-where](https://learn.microsoft.com/en-us/kusto/query/parse-where-operator), and [extract](https://learn.microsoft.com/en-us/kusto/query/extract-function) — structured and regex extraction.
- [let](https://learn.microsoft.com/en-us/kusto/query/let-statement), [user-defined functions](https://learn.microsoft.com/en-us/kusto/query/functions/user-defined-functions), [materialize](https://learn.microsoft.com/en-us/kusto/query/materialize-function), and [toscalar](https://learn.microsoft.com/en-us/kusto/query/toscalar-function) — reuse and evaluation control.
- [make-series](https://learn.microsoft.com/en-us/kusto/query/make-series-operator), [series_decompose_anomalies](https://learn.microsoft.com/en-us/kusto/query/series-decompose-anomalies-function), [window functions](https://learn.microsoft.com/en-us/kusto/query/window-functions), [partition](https://learn.microsoft.com/en-us/kusto/query/partition-operator), and [scan](https://learn.microsoft.com/en-us/kusto/query/scan-operator) — time series and sequences.

## Microsoft Sentinel and Defender

- [Common KQL tasks for Microsoft Sentinel](https://learn.microsoft.com/en-us/kusto/query/tutorials/common-tasks-microsoft-sentinel?view=microsoft-sentinel) — security-oriented KQL pipeline examples.
- [Microsoft Sentinel in the Defender portal](https://learn.microsoft.com/en-us/azure/sentinel/microsoft-sentinel-defender-portal) — portal support timeline and execution-surface transition.
- [Transition Sentinel to the Defender portal](https://learn.microsoft.com/en-us/azure/sentinel/move-to-defender) — migration behavior, retained workspace KQL, and product-surface guidance.
- [Advanced Hunting with Sentinel data](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-microsoft-defender) — connected workspace tables/functions, Auxiliary-table limitation, mixed-data behavior, and known limitations.
- [Advanced Hunting query language](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-query-language) and [best practices](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-best-practices) — Defender portal KQL syntax, time semantics, joins, scoping, and performance.
- [Advanced Hunting schema naming changes](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-changes) — current replacements for retired tables and columns used by the build guard.
- [Advanced Hunting `IdentityInfo`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-identityinfo-table) and [Log Analytics `IdentityInfo`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/identityinfo) — data-plane-specific time, casing, and type differences.
- [Defender portal workspaces](https://learn.microsoft.com/en-us/azure/sentinel/workspaces-defender-portal) — workspace selection, cross-workspace, primary-workspace, and API constraints.
- [Advanced Hunting custom functions](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-custom-functions) — use of Sentinel workspace functions and the custom-detection limitation.
- [Sentinel hunting](https://learn.microsoft.com/en-us/azure/sentinel/hunting) — hunting workflow and operator guidance.
- [Scheduled analytics rules](https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview) — query, scheduling, entity, grouping, and alert limits.
- [Near-real-time rules](https://learn.microsoft.com/en-us/azure/sentinel/near-real-time-rules) — NRT behavior and constraints.
- [Ingestion delay](https://learn.microsoft.com/en-us/azure/sentinel/ingestion-delay) — delay-aware scheduling pattern.
- [Defender custom detections](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules) — advanced hunting promotion and continuous NRT restrictions.
- [Log query overview and Azure Monitor differences](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/log-query-overview) — execution-surface differences.
- [Basic and Auxiliary query limits](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/basic-logs-query) — restricted operator surface.
- [Sentinel data lake KQL](https://learn.microsoft.com/en-us/azure/sentinel/datalake/kql-queries) and [KQL jobs](https://learn.microsoft.com/en-us/azure/sentinel/datalake/kql-jobs) — historical query/job surfaces.
- [ASIM overview](https://learn.microsoft.com/en-us/azure/sentinel/normalization), [use parsers](https://learn.microsoft.com/en-us/azure/sentinel/normalization-about-parsers), and [develop parsers](https://learn.microsoft.com/en-us/azure/sentinel/normalization-develop-parsers) — normalized schemas and Filter → Parse → Prepare guidance.
- [Watchlist queries](https://learn.microsoft.com/en-us/azure/sentinel/watchlists-queries) — `_GetWatchlist()` and `SearchKey`.
- [Threat intelligence STIX migration](https://learn.microsoft.com/en-us/azure/sentinel/work-with-stix-objects-indicators), [`ThreatIntelIndicators`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/threatintelindicators), and [`ThreatIntelObjects`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/threatintelobjects) — current TI tables.
- [UEBA](https://learn.microsoft.com/en-us/azure/sentinel/identify-threats-with-entity-behavior-analytics), [`BehaviorAnalytics`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/behavioranalytics), and [`IdentityInfo`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/identityinfo) — behavioral and identity enrichment.
- [`SecurityIncident`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityincident), [`SecurityAlert`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityalert), and [Sentinel health/audit](https://learn.microsoft.com/en-us/azure/sentinel/monitor-analytics-rule-integrity) — operational data.
- [Advanced Hunting schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables), [`DeviceProcessEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table), [`DeviceFileEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table), [`DeviceRegistryEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceregistryevents-table), [`DeviceImageLoadEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceimageloadevents-table), [`DeviceNetworkEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table), and [`DeviceEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceevents-table) — Defender portal process, file, registry, module, network, and device telemetry with `Timestamp` semantics.
- [`AKSAudit`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aksaudit), [`AWSCloudTrail`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/awscloudtrail), [`AzureActivity`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azureactivity), and [`SecurityEvent`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent) — container, multi-cloud control-plane, Azure control-plane, and Windows audit evidence used by the expanded hunts.
- [`W3CIISLog`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/w3ciislog), [`Syslog`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/syslog), and [IIS collection with Azure Monitor](https://learn.microsoft.com/en-us/azure/azure-monitor/vm/data-collection-iis) — service-exhaustion and network-device command-audit telemetry.
- [Microsoft Sentinel connector reference](https://learn.microsoft.com/en-us/azure/sentinel/data-connectors-reference) and the Microsoft-maintained [`GitHubAuditLogsV2_CL` schema](https://github.com/Azure/Azure-Sentinel/blob/master/Solutions/GitHub/Data%20Connectors/GitHubAuditLogs_CCF/GitHubAuditLogs_Table.json) — GitHub Enterprise audit ingestion and repository-retrieval fields.
- [Defender XDR integration limits](https://learn.microsoft.com/en-us/defender-xdr/microsoft-365-defender-integration-with-azure-sentinel) — tables that appear but are not ingested to a Sentinel workspace.
- [CEF to CommonSecurityLog mapping](https://learn.microsoft.com/en-us/azure/sentinel/cef-name-mapping) — normalized CEF fields.

## Reference project

- [CrowdStrike CQL mapped to MITRE](https://github.com/ArronJablonowski/CQL_Mapped_to_Mitre) — structural and interaction reference requested for this project.

The Sentinel counterpart retains the reference project's strongest ideas—tactic Markdown, a full matrix, portable HTML, search, copy controls, and a checklist—while adding per-hunt search units, current ATT&CK pinning, checksum verification, scheme-aware external links, generated metrics, source validation, accessible controls, and no absolute build-path leakage.
