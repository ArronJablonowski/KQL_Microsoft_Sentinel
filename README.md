# Microsoft Sentinel KQL mapped to MITRE ATT&CK® Enterprise

A source-linked, portable field reference for writing Microsoft Sentinel Kusto Query Language (KQL) hunts and relating observed behavior to the current MITRE ATT&CK Enterprise matrix.

The project follows the practical structure of [ArronJablonowski/CQL_Mapped_to_Mitre](https://github.com/ArronJablonowski/CQL_Mapped_to_Mitre), while tightening its content model, link handling, search granularity, ATT&CK version pinning, and build validation.

## What is included

- A single-file, responsive HTML cheat sheet that works offline
- The complete active Enterprise ATT&CK v19.2 matrix: 15 tactics, 222 top-level techniques, and 475 sub-techniques
- 291 searchable, copyable KQL hunting starters mapped to 288 distinct active ATT&CK techniques and sub-techniques
- Defender portal execution metadata on every hunt, distinguishing native Defender XDR, Sentinel workspace, and mixed-data queries
- At least 15 hunting starters in every Enterprise tactic, with explicit conditional-telemetry notes where direct visibility is unavailable
- Separate field guides for KQL syntax, Sentinel telemetry, and detection engineering
- Obsidian-friendly Markdown, organized by tactic
- A dependency-free Python builder
- A pinned official ATT&CK STIX 2.1 cache with checksum validation
- Dark/light themes, tactic navigation, persistent checklists, print styles, and per-hunt search

The full matrix is a reference catalog. Green **KQL** markers mean this project contains at least one local hunting starter for that technique. They do **not** mean every procedure, platform, or data source for that technique is detected.

## Open the cheat sheet

Open this file directly in a browser:

```text
Microsoft_Sentinel_KQL_MITRE_Cheat_Sheet.html
```

Or serve the directory locally:

```bash
python3 -m http.server 8765 --bind 127.0.0.1
```

Then browse to:

```text
http://127.0.0.1:8765/Microsoft_Sentinel_KQL_MITRE_Cheat_Sheet.html
```

## Rebuild

The builder uses only the Python standard library and requires Python 3.10 or newer:

```bash
python3 build_portable_html.py --offline
```

Useful options:

```bash
# Validate all source files and render in memory without changing the HTML
python3 build_portable_html.py --offline --check

# Re-download the pinned v19.2 bundle and verify its SHA-256 checksum
python3 build_portable_html.py --refresh-attack

# Write to another location
python3 build_portable_html.py --offline --output /tmp/sentinel-kql.html
```

`--offline` and `--refresh-attack` are mutually exclusive. An explicit refresh fails closed if the pinned bundle cannot be downloaded or its checksum does not match; it never silently substitutes the cache.

The pinned Enterprise bundle is MITRE ATT&CK v19.2, released 2026-08-05. Its expected SHA-256 is:

```text
e85510f424a4b7c968c966aa3345bf09a3885f910dbdb93718ec999d30189b85
```

## Markdown layout

```text
00_Master_KQL_Index.md
01_KQL_Syntax_Reference.md
02_Sentinel_Data_Sources.md
03_Detection_Engineering.md
TA0043_Reconnaissance.md
TA0042_Resource_Development.md
TA0001_Initial_Access.md
TA0002_Execution.md
TA0003_Persistence.md
TA0004_Privilege_Escalation.md
TA0005_Stealth.md
TA0112_Defense_Impairment.md
TA0006_Credential_Access.md
TA0007_Discovery.md
TA0008_Lateral_Movement.md
TA0009_Collection.md
TA0011_Command_and_Control.md
TA0010_Exfiltration.md
TA0040_Impact.md
```

Each hunt section declares its ATT&CK mapping, execution surface, tables/parsers, connector assumptions, required fields, entities, lookback, schedule guidance, confidence, validation state, tuning considerations, and primary sources.

## Microsoft Defender portal compatibility

- Microsoft Sentinel tables, queries, and workspace functions remain available in Advanced Hunting after workspace onboarding; the KQL language is not replaced. The data-plane schema still matters.
- Every hunt now names Microsoft Defender portal Advanced Hunting and declares native Defender XDR data, connected Sentinel workspace data, or both.
- Treat each `schedule` value as hunt-cadence/source-window guidance, not a drop-in analytics-rule configuration. Fixed baseline and active windows often overlap by design; before alert conversion, narrow the current branch to cadence plus measured ingestion delay and configure a stable deduplication key, alert grouping, or suppression.
- Native Defender Advanced Hunting tables normally use `Timestamp`; connected Log Analytics tables normally retain `TimeGenerated`. Do not swap them without selecting the matching table schema.
- The builder rejects retired Advanced Hunting identifiers (`AADSignInEventsBeta`, `AADSpnSignInEventsBeta`, `AIAgentsInfo`, `AadDeviceId`, and `SourceProvider`) and unscoped `search *` / `union *` queries.
- These are hunting starters. A Defender custom detection should additionally preserve the recommended event columns (`Timestamp` or `TimeGenerated`, `ReportId`, and `DeviceId` for endpoint data), a strong asset identifier, and `SentinelScope_CF` when scoping is configured.
- Auxiliary-plan tables are not exposed through Advanced Hunting after Sentinel data-lake onboarding; use the data-lake exploration surface for those tables.
- `ThreatIntelIndicators` and `ThreatIntelObjects` are current. The legacy `ThreatIntelligenceIndicator` table stopped receiving new ingestion after 2025-07-31.
- ATT&CK v19 split the former Defense Evasion tactic into **Stealth (TA0005)** and **Defense Impairment (TA0112)**. Older IDs and tactic labels should be migrated through MITRE's official crosswalk.
- [Microsoft Sentinel support in the Azure portal ends after 2027-03-31](https://learn.microsoft.com/en-us/azure/sentinel/microsoft-sentinel-defender-portal); the Microsoft Defender portal is the primary forward path.

## Validation model

These queries are hunting starters, not universal production detections. “Syntax reviewed” means the query was reviewed against current table/function documentation; it does not mean it was executed in your tenant. Before operational use:

1. Verify the connector, table, parser, fields, and retention tier.
2. Run the query interactively over a bounded window.
3. Exercise an authorized benign or adversary-emulation test.
4. Tune allowlists and thresholds against a representative baseline.
5. Validate entity mappings, scheduling, ingestion delay, alert grouping, and incident behavior.
6. Record evidence and promote only after peer review.

## Primary sources

- [Kusto Query Language documentation](https://learn.microsoft.com/en-us/kusto/query/)
- [KQL quick reference](https://learn.microsoft.com/en-us/kusto/query/kql-quick-reference?view=microsoft-sentinel)
- [Microsoft Sentinel documentation](https://learn.microsoft.com/en-us/azure/sentinel/)
- [Advanced Hunting with Microsoft Sentinel data](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-microsoft-defender)
- [Defender custom detection rules](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules)
- [Microsoft Sentinel ASIM](https://learn.microsoft.com/en-us/azure/sentinel/normalization)
- [Microsoft Sentinel GitHub repository](https://github.com/Azure/Azure-Sentinel)
- [MITRE ATT&CK Enterprise matrix](https://attack.mitre.org/matrices/enterprise/)
- [MITRE ATT&CK STIX data v19.2](https://github.com/mitre-attack/attack-stix-data/releases/tag/v19.2)
- [Research source ledger](RESEARCH_SOURCES.md)

## Legal and safety notice

© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

MITRE ATT&CK® is a registered trademark of The MITRE Corporation. This independent project is not affiliated with or endorsed by Microsoft or MITRE.

Query examples are defensive references. Validate syntax, schema availability, licensing, retention, cost, expected administrative activity, and privacy requirements in your own environment. ATT&CK mappings express a behavioral hypothesis; they do not prove comprehensive detection coverage.

## Author

Created and curated by [Arron Jablonowski](https://www.linkedin.com/in/arronjablonowski/).
