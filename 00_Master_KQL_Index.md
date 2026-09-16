# Microsoft Sentinel KQL × MITRE ATT&CK Mapping Vault

> Purpose: A practical, source-linked KQL field manual for Microsoft Sentinel and the Microsoft Defender portal, organized across the current MITRE ATT&CK Enterprise matrix. Every query is a hunting starter that must be adapted and tested against local telemetry.

## Start here

1. Use [[01_KQL_Syntax_Reference|KQL Syntax Reference]] to choose the smallest correct operator pipeline.
2. Use [[02_Sentinel_Data_Sources|Sentinel Data Sources]] to confirm the execution surface, table, parser, connector, and time column.
3. Use [[03_Detection_Engineering|Detection Engineering]] to turn a hunt into a measured, testable analytics rule.
4. Choose a tactic below, then map observed behavior to the most specific defensible ATT&CK technique or sub-technique.
5. Treat the full matrix as a navigation aid—not a scorecard.

## Version grounding

| Component | Pinned or reviewed state |
|---|---|
| MITRE ATT&CK Enterprise | v19.2, released 2026-08-05 |
| Active Enterprise objects | 15 tactics, 222 techniques, 475 sub-techniques |
| Local KQL coverage | 291 hunt sections across 288 distinct active techniques and sub-techniques; at least 15 hunts per tactic |
| ATT&CK data source | Official STIX 2.1 release bundle, checksum verified |
| KQL / Microsoft Defender portal compatibility review | 2026-09-16 |
| Query status | Hunting starter; syntax reviewed; tenant validation required |
| Default mapping philosophy | Behavior first, most-specific technique, explicit telemetry assumptions |

> ATT&CK v19 split the former Defense Evasion tactic into **TA0005 – Stealth** and **TA0112 – Defense Impairment**. This vault uses the new taxonomy and does not silently reuse pre-v19 mappings.

## Coverage semantics

The HTML matrix always renders every active Enterprise technique and sub-technique from the pinned STIX bundle. A green **KQL** label means a local section maps a hunting hypothesis to that ATT&CK object. It does not establish:

- visibility across every platform or connector;
- coverage of every procedure that implements the technique;
- alerting, prevention, or mitigation coverage;
- successful execution in a tenant;
- an acceptable false-positive rate;
- complete adversary or data-source coverage.

Use four distinct statements when reporting coverage: **telemetry visible**, **hunt available**, **analytic deployed**, and **analytic validated**.

## Field guides

| Guide | Use it for |
|---|---|
| [[01_KQL_Syntax_Reference|KQL Syntax Reference]] | Operators, functions, joins, parsing, dynamic data, time series, sequences, and performance |
| [[02_Sentinel_Data_Sources|Sentinel Data Sources]] | ASIM, native tables, Defender tables, watchlists, threat intelligence, UEBA, and execution-surface limits |
| [[03_Detection_Engineering|Detection Engineering]] | Hypotheses, scheduling, ingestion delay, entity mapping, tuning, testing, and promotion |

## Enterprise tactic index

| Order | Tactic | ATT&CK ID | Typical Sentinel visibility |
|---:|---|---|---|
| 1 | [[TA0043_Reconnaissance|Reconnaissance]] | TA0043 | External telemetry, DNS, web, identity, threat intelligence; frequently conditional |
| 2 | [[TA0042_Resource_Development|Resource Development]] | TA0042 | Cloud/SaaS audit, application registration, TI; frequently conditional |
| 3 | [[TA0001_Initial_Access|Initial Access]] | TA0001 | Email, web, identity, endpoint, remote access |
| 4 | [[TA0002_Execution|Execution]] | TA0002 | Process, script, audit, endpoint and cloud workload activity |
| 5 | [[TA0003_Persistence|Persistence]] | TA0003 | Registry, service, task, identity and cloud control-plane changes |
| 6 | [[TA0004_Privilege_Escalation|Privilege Escalation]] | TA0004 | Process, authentication, role/group membership and control-plane changes |
| 7 | [[TA0005_Stealth|Stealth]] | TA0005 | Process/file/registry manipulation, masquerading, concealment, and artifact removal |
| 8 | [[TA0112_Defense_Impairment|Defense Impairment]] | TA0112 | Security control changes, telemetry disruption, tool disabling and policy tampering |
| 9 | [[TA0006_Credential_Access|Credential Access]] | TA0006 | Authentication, process access, directory, secret store and identity telemetry |
| 10 | [[TA0007_Discovery|Discovery]] | TA0007 | Process, directory, identity, network and cloud enumeration |
| 11 | [[TA0008_Lateral_Movement|Lateral Movement]] | TA0008 | Authentication, remote service, network and endpoint telemetry |
| 12 | [[TA0009_Collection|Collection]] | TA0009 | File, email, SaaS, endpoint, database and staging activity |
| 13 | [[TA0011_Command_and_Control|Command and Control]] | TA0011 | DNS, proxy, firewall, network session and endpoint connections |
| 14 | [[TA0010_Exfiltration|Exfiltration]] | TA0010 | Network, DNS, proxy, email, cloud storage and removable media |
| 15 | [[TA0040_Impact|Impact]] | TA0040 | File, process, recovery, service, resource and account changes |

## Global hunt-readiness checklist

- [ ] The behavioral hypothesis is written before the KQL.
- [ ] The mapping uses the most specific ATT&CK v19.2 technique supported by evidence.
- [ ] Required connector, table or ASIM parser, fields, platform, retention tier, and license are present.
- [ ] The query is assigned to the correct Defender portal data plane: native Defender XDR, connected Sentinel workspace, or an explicit mixed query.
- [ ] If promoted from a hunt, the target contract is chosen: custom detection, scheduled rule, NRT, Basic/Auxiliary, or data lake/KQL job.
- [ ] `TimeGenerated` or `Timestamp` is correct for that surface and filtered early.
- [ ] Joins have an explicit kind when default `innerunique` deduplication would change meaning.
- [ ] Dynamic fields are cast after parsing and row expansion is bounded.
- [ ] The result contains stable entities and a meaningful event time.
- [ ] Ingestion delay, schedule, and lookback are measured rather than assumed.
- [ ] The production current window is bounded to cadence plus measured delay; longer baselines are separated, and repeated historical matches cannot create duplicate alerts.
- [ ] Thresholds and allowlists are derived from a representative baseline.
- [ ] Expected administrative activity and other false positives are documented.
- [ ] A benign or adversary-emulation test produces the expected evidence.
- [ ] A non-match control test stays quiet.
- [ ] Alert grouping, incident grouping, suppression, severity, and custom details are reviewed.
- [ ] Query cost, result volume, privacy, and data-handling requirements are acceptable.
- [ ] Validation evidence, owner, review date, and rollback path are recorded before deployment.

## Source hierarchy

This project resolves conflicts in this order:

1. Versioned MITRE ATT&CK STIX 2.1 release data for tactic, technique, status, and relationship facts.
2. Current Microsoft Learn documentation for KQL syntax, product limits, schemas, and execution surfaces.
3. Microsoft-authored Sentinel and Defender content for practical query patterns.
4. Local hunting hypotheses, clearly labeled with their assumptions and validation state.

Community examples can inspire a hunt, but a title, tool name, keyword, or IOC alone is not enough to justify an ATT&CK mapping.

## Disclaimer

This is not a drop-in analytics-rule pack. Schema availability, event semantics, licenses, connectors, ingestion paths, parser versions, platform behavior, and normal administrative activity differ between tenants. Run bounded tests, inspect raw rows, and peer-review every adapted query before alerting or response automation.
