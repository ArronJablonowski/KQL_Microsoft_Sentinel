# TA0011 - Command and Control

[[00_Master_KQL_Index|← Master KQL Index]]

> Purpose: Behavior-based Microsoft Sentinel hunting starters for adversary communication channels and tooling, mapped to ATT&CK Enterprise v19.2. The examples emphasize portable ASIM network, web, and DNS telemetry plus high-fidelity endpoint behaviors. Coverage is selective, syntax reviewed, and requires local baselining and tenant validation.

---

### [[T1071.001]] - Web Protocols — Repeated HTTP requests to an IP-literal URL

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0011-t1071-001-ip-literal-web-requests
> tactic_id:: TA0011
> tactic:: Command and Control
> technique_id:: T1071.001
> technique_name:: Web Protocols
> query_name:: Repeated HTTP requests to an IP-literal URL
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data)
> sentinel_tables:: Source-dependent through _Im_WebSession
> asim_schemas:: Web Session
> data_connectors:: Microsoft Sentinel ASIM Web Session-compatible web proxy, firewall, or endpoint source
> required_columns:: TimeGenerated, Url, HttpHost, DstFQDN, DstHostname, SrcIpAddr, HttpUserAgent, HttpRequestMethod, EventResult
> platforms:: Windows, Linux, macOS, network
> entity_mapping:: IP=SrcIpAddr; IP=UrlHost
> lookback:: 24h
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Command_and_Control, ASIM, HTTP

* Detection hypothesis: Repeated web requests that address a server directly by IPv4 literal can indicate simple HTTP-based command and control that avoids DNS.
* ATT&CK mapping rationale: HTTP and HTTPS are web protocols used for application-layer C2 under T1071.001; an IP-literal URL is a useful but nonexclusive signal.
* Telemetry requirements: At least one enabled source behind the `_Im_WebSession` parser with URL and source-address visibility.
* Surface note: ASIM parser availability and optional fields vary by connected product; verify that local parsers populate `Url`, `SrcIpAddr`, and at least one of `HttpHost`, `DstFQDN`, or `DstHostname` when `Url` is relative.

#### KQL hunting starter:

```kql
_Im_WebSession(starttime=ago(24h))
| extend ParsedUrlHost = tostring(parse_url(Url).Host)
| extend UrlHost = tolower(coalesce(ParsedUrlHost, tostring(HttpHost), tostring(DstFQDN), tostring(DstHostname)))
| extend UrlHost = tostring(split(UrlHost, ":")[0])
| where isnotnull(parse_ipv4(UrlHost))
| summarize
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    RequestCount = count(),
    Methods = make_set(HttpRequestMethod, 10),
    UrlSamples = make_set(Url, 15),
    DestinationHosts = make_set(DstHostname, 10),
    Results = make_set(EventResult, 5)
    by SrcIpAddr, HttpUserAgent, UrlHost, TimeBucket = bin(TimeGenerated, 15m)
| where RequestCount >= 10
| project TimeGenerated = LastSeen, FirstSeen, TimeBucket, SrcIpAddr, HttpUserAgent, UrlHost, DestinationHosts, RequestCount, Methods, Results, UrlSamples
| order by TimeGenerated desc
```

#### How it works:

The query resolves the requested host from an absolute URL or ASIM host fields, validates it with `parse_ipv4()`, and groups repeated IP-literal requests by source, user agent, destination, and fifteen-minute window.

#### Operationalization:

* Entity mappings: Map `SrcIpAddr` and the validated `UrlHost` to IP entities.
* Triage: Inspect the full URLs, user agent, initiating process if supplied, response codes, destination ownership, TLS state, and request periodicity.
* Tuning and false positives: Exclude approved appliances, internal APIs, captive portals, health checks, and infrastructure that legitimately uses IP-literal URLs.
* Validation: Send benign test requests to a controlled HTTP server by IP and confirm the ASIM parser preserves the URL and source fields.

#### Sources:

* [MITRE ATT&CK T1071.001 — Web Protocols](https://attack.mitre.org/techniques/T1071/001/)
* [Microsoft Learn — ASIM Web Session schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-web)
* [Microsoft Learn — `parse_url()`](https://learn.microsoft.com/en-us/kusto/query/parse-url-function)

---

### [[T1071.004]] - DNS — High-volume long DNS subdomains from one client

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0011-t1071-004-long-subdomain-volume
> tactic_id:: TA0011
> tactic:: Command and Control
> technique_id:: T1071.004
> technique_name:: DNS
> query_name:: High-volume long DNS subdomains from one client
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data)
> sentinel_tables:: Source-dependent through _Im_Dns
> asim_schemas:: DNS
> data_connectors:: Microsoft Sentinel ASIM DNS-compatible resolver, firewall, or endpoint source
> required_columns:: TimeGenerated, SrcIpAddr, DnsQuery, DnsQueryTypeName, DnsResponseCodeName
> platforms:: Windows, Linux, macOS, network
> entity_mapping:: IP=SrcIpAddr; DNS=QuerySamples
> lookback:: 24h
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Command_and_Control, ASIM, DNS

* Detection hypothesis: Numerous unique queries with unusually long first labels from one client can indicate commands or data encoded into DNS requests.
* ATT&CK mapping rationale: T1071.004 covers C2 communication over DNS; long, varied subdomains are a common tunneling or beacon encoding pattern.
* Telemetry requirements: DNS query telemetry normalized by `_Im_Dns` with client IP and query text.
* Surface note: Content-delivery, tracking, security, and cloud services also generate long labels; domain reputation and client process context are essential.

#### KQL hunting starter:

```kql
_Im_Dns(starttime=ago(24h))
| extend NormalizedQuery = trim_end(@"\.$", tolower(DnsQuery))
| extend FirstLabel = extract(@"^([^.]+)", 1, NormalizedQuery)
| where isnotempty(SrcIpAddr) and isnotempty(NormalizedQuery) and strlen(FirstLabel) >= 20
| summarize
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    UniqueQueries = dcount(NormalizedQuery),
    AverageFirstLabelLength = avg(strlen(FirstLabel)),
    QueryTypes = make_set(DnsQueryTypeName, 10),
    ResponseCodes = make_set(DnsResponseCodeName, 10),
    QuerySamples = make_set(NormalizedQuery, 20)
    by SrcIpAddr, TimeBucket = bin(TimeGenerated, 15m)
| where UniqueQueries >= 50 and AverageFirstLabelLength >= 20
| project TimeGenerated = LastSeen, FirstSeen, TimeBucket, SrcIpAddr, UniqueQueries, AverageFirstLabelLength, QueryTypes, ResponseCodes, QuerySamples
| order by TimeGenerated desc
```

#### How it works:

The hunt normalizes each full query name, extracts its first label, and measures long-label query diversity by client without guessing a registered domain from the final two labels.

#### Operationalization:

* Entity mappings: Map `SrcIpAddr` to IP and the full names in `QuerySamples` to DNS.
* Triage: Identify the source host and process, inspect label character sets and entropy, review responses, resolve domain ownership, and compare timing for beacon regularity.
* Tuning and false positives: Baseline CDN, antimalware, telemetry, browser tracking, and content-filtering domains; maintain full-domain and process allowlists. If per-registered-domain grouping is required, derive it from a tenant-maintained public-suffix mapping rather than a last-two-label regex.
* Validation: Generate controlled long-label queries under a test domain and confirm normalization, full-query aggregation, and threshold behavior.

#### Sources:

* [MITRE ATT&CK T1071.004 — DNS](https://attack.mitre.org/techniques/T1071/004/)
* [Microsoft Learn — ASIM DNS schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-dns)

---

### [[T1568.002]] - Domain Generation Algorithms — Many failed algorithmic-looking domains

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0011-t1568-002-dga-nxdomain-burst
> tactic_id:: TA0011
> tactic:: Command and Control
> technique_id:: T1568.002
> technique_name:: Domain Generation Algorithms
> query_name:: Many failed algorithmic-looking domains
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data)
> sentinel_tables:: Source-dependent through _Im_Dns
> asim_schemas:: DNS
> data_connectors:: Microsoft Sentinel ASIM DNS-compatible resolver, firewall, or endpoint source
> required_columns:: TimeGenerated, SrcIpAddr, DnsQuery, DnsResponseCodeName
> platforms:: Windows, Linux, macOS, network
> entity_mapping:: IP=SrcIpAddr; DNS=DomainSamples
> lookback:: 24h
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Command_and_Control, ASIM, DGA

* Detection hypothesis: A client producing many unique NXDOMAIN results for long second-level labels can be cycling through domains generated to locate active C2 infrastructure.
* ATT&CK mapping rationale: Programmatic generation and resolution of candidate domains is the behavior defined by T1568.002.
* Telemetry requirements: ASIM-normalized DNS response data with reliable NXDOMAIN results and client addresses.
* Surface note: The heuristic does not calculate formal entropy and may match typo-heavy applications or service-discovery failures.

#### KQL hunting starter:

```kql
_Im_Dns(starttime=ago(24h), responsecodename='NXDOMAIN')
| extend NormalizedQuery = trim_end(@"\.$", tolower(DnsQuery))
| extend CandidateLabel = extract(@"([^.]+)\.[^.]+$", 1, NormalizedQuery)
| where isnotempty(SrcIpAddr) and strlen(CandidateLabel) >= 12
| summarize
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    UniqueFailedDomains = dcount(NormalizedQuery),
    AverageCandidateLength = avg(strlen(CandidateLabel)),
    DomainSamples = make_set(NormalizedQuery, 25)
    by SrcIpAddr, TimeBucket = bin(TimeGenerated, 15m)
| where UniqueFailedDomains >= 50 and AverageCandidateLength >= 12
| project TimeGenerated = LastSeen, FirstSeen, TimeBucket, SrcIpAddr, UniqueFailedDomains, AverageCandidateLength, DomainSamples
| order by TimeGenerated desc
```

#### How it works:

The query pushes the NXDOMAIN filter into the ASIM parser, extracts the candidate second-level label, and measures unique failures and average label length by source.

#### Operationalization:

* Entity mappings: Map `SrcIpAddr` to IP and sample query names to DNS entities during investigation.
* Triage: Resolve the responsible device and process, inspect label patterns, compare peers, review any successful sibling resolutions, and check domain registration age and reputation.
* Tuning and false positives: Exclude known service-discovery suffixes, browser search behavior, telemetry bugs, and development domains after confirming their ownership.
* Validation: Query randomized names beneath a controlled nonresolving test suffix and verify NXDOMAIN normalization and client attribution.

#### Sources:

* [MITRE ATT&CK T1568.002 — Domain Generation Algorithms](https://attack.mitre.org/techniques/T1568/002/)
* [Microsoft Learn — ASIM DNS schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-dns)

---

### [[T1571]] - Non-Standard Port — Script or transfer client connecting on an unusual port

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0011-t1571-script-client-unusual-port
> tactic_id:: TA0011
> tactic:: Command and Control
> technique_id:: T1571
> technique_name:: Non-Standard Port
> query_name:: Script or transfer client connecting on an unusual port
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceNetworkEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: Timestamp, ActionType, DeviceId, DeviceName, RemoteIP, RemoteUrl, RemotePort, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Windows, Linux, macOS
> entity_mapping:: Host=DeviceName; Account=InitiatingProcessAccountName; Process=InitiatingProcessFileName; IP=RemoteIP; URL=RemoteUrl
> lookback:: 24h
> schedule:: Manual hunt; 15m custom-detection candidate after validation
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Command_and_Control, Port

* Detection hypothesis: A shell, interpreter, or transfer client connecting successfully to a high, uncommon destination port can indicate C2 moved away from its protocol's expected port.
* ATT&CK mapping rationale: T1571 describes using a protocol on a nonstandard port to bypass filtering or blend traffic.
* Telemetry requirements: Defender for Endpoint network telemetry with initiating-process and destination-port fields.
* Surface note: This Defender XDR query uses `Timestamp` and does not assume an application protocol; validate the service through packet, proxy, or firewall telemetry.

#### KQL hunting starter:

```kql
DeviceNetworkEvents
| where Timestamp >= ago(24h)
| where ActionType == "ConnectionSuccess"
| where RemotePort between (1025 .. 65535)
| where RemotePort !in (1433, 1521, 3306, 3389, 5432, 5985, 5986, 6379, 8080, 8443, 9200, 9443)
| where InitiatingProcessFileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "python.exe", "python3", "curl.exe", "curl", "wget", "bash", "sh")
| project Timestamp, DeviceId, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteIP, RemoteUrl, RemotePort
| order by Timestamp desc
```

#### How it works:

The hunt keeps successful high-port connections from command, script, and transfer clients while removing a small set of common enterprise application ports.

#### Operationalization:

* Entity mappings: Map device, account, process, remote IP, and remote URL fields to their corresponding entities.
* Triage: Identify the protocol, destination owner, binary or script provenance, connection duration and frequency, and any downloaded or uploaded content.
* Tuning and false positives: Build a tenant-specific list of approved application ports and automation tools; avoid globally suppressing an interpreter without destination and command constraints.
* Validation: Connect a benign lab script to a controlled service on a high port and confirm the initiating process and port are recorded.

#### Sources:

* [MITRE ATT&CK T1571 — Non-Standard Port](https://attack.mitre.org/techniques/T1571/)
* [Microsoft Learn — DeviceNetworkEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table)

---

### [[T1219.001]] - IDE Tunneling — Visual Studio Code remote tunnel started from the CLI

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0011-t1219-001-vscode-cli-tunnel-start
> tactic_id:: TA0011
> tactic:: Command and Control
> technique_id:: T1219.001
> technique_name:: IDE Tunneling
> query_name:: Visual Studio Code remote tunnel started from the CLI
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId
> platforms:: Windows, Linux, macOS
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Command_and_Control, IDE_Tunneling, Visual_Studio_Code

* Detection hypothesis: Starting the documented Visual Studio Code `tunnel` CLI command on a system that is not approved for remote development can establish an interactive remote-access channel.
* ATT&CK mapping rationale: T1219.001 covers IDE remote-development tunnels, and the query requires the exact VS Code executable and tunnel subcommand rather than matching a generic IDE process.
* Telemetry requirements: Defender process events must capture complete VS Code CLI arguments and initiating-process context across covered platforms.
* Surface note: This Defender XDR query uses `Timestamp`. The command proves tunnel startup was requested, not that authentication or a remote session succeeded. Developers, Dev Box users, support engineers, and managed remote-development systems can use it legitimately.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where FileName in~ ("code.exe", "code")
| where ProcessCommandLine matches regex @"(?i)(^|\s)tunnel(\s|$)"
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel,
    SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId
| order by Timestamp desc
```

#### How it works:

The hunt selects Visual Studio Code CLI process creation and requires `tunnel` as a discrete subcommand, retaining process path, hash, integrity, account, and parent context.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `AccountName` to Account, `FileName` to Process, and `SHA1` to FileHash.
* Triage: Confirm tunnel ownership and approval, recover the generated tunnel name and authentication account, inspect parent and persistence mechanisms, review VS Code Server files and extensions, and correlate outbound tunnel traffic and remote shell activity.
* Tuning and false positives: Allowlist approved developer and support workflows by device group, user, signed path, parent, tunnel-account tenant, and change record. Investigate first use on servers and non-development endpoints.
* Validation: Start and stop a benign VS Code remote tunnel on an isolated test system, confirm exact command capture, and verify approved UI-started tunnels separately because they may not expose the same CLI lineage.

#### Sources:

* [MITRE ATT&CK T1219.001 — IDE Tunneling](https://attack.mitre.org/techniques/T1219/001/)
* [Microsoft Learn — DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
* [Visual Studio Code documentation — Developing with Remote Tunnels](https://code.visualstudio.com/docs/remote/tunnels)

---

### [[T1090.004]] - Domain Fronting — TLS-inspected firewall FQDN differs from target URL host

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0011-t1090-004-azure-firewall-fqdn-url-mismatch
> tactic_id:: TA0011
> tactic:: Command and Control
> technique_id:: T1090.004
> technique_name:: Domain Fronting
> query_name:: TLS-inspected firewall FQDN differs from target URL host
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); interactive investigation
> sentinel_tables:: AZFWApplicationRule
> asim_schemas:: None
> data_connectors:: Azure Firewall Premium application-rule resource logs with TLS inspection
> required_columns:: TimeGenerated, Action, SourceIp, SourcePort, DestinationPort, Protocol, Fqdn, TargetUrl, IsTlsInspected, IsExplicitProxyRequest, Rule, RuleCollection, RuleCollectionGroup, Policy, WebCategory, _ResourceId
> platforms:: Network Devices, Windows, Linux, macOS
> entity_mapping:: IP=SourceIp; DNS=FrontDomain; URL=PrimaryUrl; AzureResource=_ResourceId
> lookback:: 24h
> schedule:: Interactive hunt only; validate Fqdn provenance and expected proxy rewrites before scheduling
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Command_and_Control, Domain_Fronting, Azure_Firewall, TLS_Inspection

* Detection hypothesis: Repeated allowed TLS-inspected HTTPS requests where Azure Firewall's recorded FQDN differs from the hostname in the decoded target URL can be compatible with an SNI-to-Host mismatch used for domain fronting.
* ATT&CK mapping rationale: T1090.004 uses different TLS SNI and HTTP Host destinations. This query measures the closest two structured Azure Firewall values, but mapping depends on local confirmation that `Fqdn` represents the connection or SNI name while `TargetUrl` reflects the decrypted HTTP request host.
* Telemetry requirements: Azure Firewall Premium must perform TLS inspection and emit resource-specific `AZFWApplicationRule` records with both `Fqdn` and `TargetUrl` populated.
* Surface note: This workspace query uses `TimeGenerated` and is explicitly inferential. Microsoft describes `Fqdn` as the request target, not specifically as SNI; proxy normalization, redirects, aliases, inspection behavior, and product changes can create mismatches. Do not operationalize it until packet-level or product-specific validation proves field provenance.

#### KQL hunting starter:

```kql
AZFWApplicationRule
| where TimeGenerated >= ago(24h)
| where Action =~ "Allow" and Protocol =~ "HTTPS" and IsTlsInspected == true
| where isnotempty(Fqdn) and isnotempty(TargetUrl)
| extend FrontDomain=tolower(trim_end(@"\.$", Fqdn)),
    HttpHostDomain=tolower(trim_end(@"\.$",
        extract(@"(?i)^(?:https?://)?([^/:?#]+)", 1, TargetUrl)))
| where isnotempty(HttpHostDomain) and FrontDomain != HttpHostDomain
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    RequestCount=count(), PrimaryUrl=take_any(TargetUrl),
    UrlSamples=make_set(TargetUrl, 20), SourcePorts=make_set(SourcePort, 20),
    DestinationPorts=make_set(DestinationPort, 10),
    ProxyModes=make_set(IsExplicitProxyRequest, 5), Rules=make_set(Rule, 20),
    RuleCollections=make_set(RuleCollection, 20),
    RuleCollectionGroups=make_set(RuleCollectionGroup, 20),
    Policies=make_set(Policy, 10), WebCategories=make_set(WebCategory, 10)
    by SourceIp, FrontDomain, HttpHostDomain, _ResourceId,
        TimeBucket=bin(TimeGenerated, 15m)
| where RequestCount >= 5
| project TimeGenerated=LastSeen, FirstSeen, TimeBucket, SourceIp,
    FrontDomain, HttpHostDomain, PrimaryUrl, RequestCount, UrlSamples,
    SourcePorts, DestinationPorts, ProxyModes, Rules, RuleCollections,
    RuleCollectionGroups, Policies, WebCategories, _ResourceId
| order by TimeGenerated desc
```

#### How it works:

The query limits input to allowed, decrypted HTTPS application-rule events, extracts a normalized URL host, compares it with the firewall FQDN, and retains repeated source/domain pairs with policy context.

#### Operationalization:

* Entity mappings: Map `SourceIp` to IP, `FrontDomain` to DNS, `PrimaryUrl` to URL, and `_ResourceId` to AzureResource; retain `HttpHostDomain` as contextual DNS evidence.
* Triage: Confirm raw firewall semantics and packet evidence, inspect certificate and SNI, identify the source host and process, resolve CDN ownership, compare proxy behavior, and review cadence, bytes, path patterns, and related endpoint connections.
* Tuning and false positives: Baseline approved CDNs, reverse proxies, explicit proxy traffic, URL-rewriting services, SaaS aliases, and inspection exceptions by exact domain pair, rule, source application, and policy.
* Validation: Use a controlled TLS-inspection lab and approved domains to generate matching and intentionally mismatched SNI/Host requests, then confirm how `Fqdn` and `TargetUrl` are populated before any scheduled use.

#### Sources:

* [MITRE ATT&CK T1090.004 — Domain Fronting](https://attack.mitre.org/techniques/T1090/004/)
* [Microsoft Learn — AZFWApplicationRule table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azfwapplicationrule)

---

### [[T1071.005]] - Publish/Subscribe Protocols — Command-line MQTT client connects to a public broker

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0011-t1071-005-mqtt-cli-public-broker
> tactic_id:: TA0011
> tactic:: Command and Control
> technique_id:: T1071.005
> technique_name:: Publish/Subscribe Protocols
> query_name:: Command-line MQTT client connects to a public broker
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceNetworkEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, RemoteIP, RemotePort, RemoteUrl, RemoteIPType, Protocol, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessId, InitiatingProcessSHA1, InitiatingProcessAccountDomain, InitiatingProcessAccountName, ReportId
> platforms:: Windows, Linux, macOS
> entity_mapping:: Host=DeviceName; IP=RemoteIP; URL=RemoteUrl; Process=InitiatingProcessFileName; FileHash=InitiatingProcessSHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium-High
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Command_and_Control, Publish_Subscribe, MQTT

* Detection hypothesis: A command-line MQTT publisher or subscriber establishing a successful connection to a public broker from an endpoint outside approved IoT or messaging workflows can provide a broker-mediated C2 channel.
* ATT&CK mapping rationale: T1071.005 covers C2 over publish/subscribe protocols. The query requires an MQTT CLI, a publish/subscribe invocation with a topic option, and a successful public connection rather than relying on a broker port alone.
* Telemetry requirements: Defender network events must preserve successful connection action, public-address classification, process name, command line, account, and remote destination.
* Surface note: This Defender XDR query uses `Timestamp` and covers visible Mosquitto or MQTT.js CLI use only. It does not inspect message payloads or prove the topic carries commands, and custom libraries, encrypted brokers, XMPP, AMQP, and STOMP require other telemetry.

#### KQL hunting starter:

```kql
DeviceNetworkEvents
| where Timestamp >= ago(7d)
| where ActionType == "ConnectionSuccess" and RemoteIPType =~ "Public"
| where (
        InitiatingProcessFileName in~
            ("mosquitto_pub", "mosquitto_pub.exe", "mosquitto_sub", "mosquitto_sub.exe")
        and (InitiatingProcessCommandLine contains " -t "
            or InitiatingProcessCommandLine contains " --topic ")
    )
    or (
        InitiatingProcessFileName in~ ("mqtt", "mqtt.exe")
        and InitiatingProcessCommandLine matches regex
            @"(?i)(^|\s)mqtt(?:\.exe)?\s+(pub|sub)(\s|$)"
        and (InitiatingProcessCommandLine contains " -t "
            or InitiatingProcessCommandLine contains " --topic ")
    )
| extend TopicArgument=extract(
    @"(?i)(?:^|\s)(?:-t|--topic)(?:=|\s+)([^ ]+)", 1,
    InitiatingProcessCommandLine)
| project Timestamp, DeviceId, DeviceName, RemoteIP, RemotePort, RemoteUrl,
    RemoteIPType, Protocol, TopicArgument, InitiatingProcessFileName,
    InitiatingProcessCommandLine, InitiatingProcessId, InitiatingProcessSHA1,
    InitiatingProcessAccountDomain, InitiatingProcessAccountName, ReportId
| order by Timestamp desc
```

#### How it works:

The hunt begins with successful public network connections, requires a recognized MQTT command-line publisher or subscriber and explicit topic syntax, and extracts the topic argument for triage.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `RemoteIP` to IP, `RemoteUrl` to URL when populated, `InitiatingProcessFileName` to Process, and `InitiatingProcessSHA1` to FileHash.
* Triage: Resolve broker ownership and certificate, inspect topic and client identifier, recover publish payload options safely, review process ancestry and installation origin, and analyze connection duration, recurrence, and related commands.
* Tuning and false positives: Baseline sanctioned IoT, telemetry, build, testing, and message-bus clients by signed binary, device role, broker, account, topic namespace, certificate, and schedule.
* Validation: Publish and subscribe to a benign test topic on an approved broker, confirm command and connection correlation, and verify TLS and alternate-port behavior without transmitting sensitive data.

#### Sources:

* [MITRE ATT&CK T1071.005 — Publish/Subscribe Protocols](https://attack.mitre.org/techniques/T1071/005/)
* [Microsoft Learn — DeviceNetworkEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table)
* [Microsoft Learn — Communicate with Azure IoT Hub using MQTT](https://learn.microsoft.com/en-us/azure/iot/iot-mqtt-connect-to-iot-hub)

---

### [[T1095]] - Non-Application Layer Protocol — ICMP tunnel or custom-payload utility execution

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0011-t1095-icmp-tunnel-payload-tool
> tactic_id:: TA0011
> tactic:: Command and Control
> technique_id:: T1095
> technique_name:: Non-Application Layer Protocol
> query_name:: ICMP tunnel or custom-payload utility execution
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, AccountDomain, AccountName, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId
> platforms:: Windows, Linux, macOS
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Interactive hunt
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium-High
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Command_and_Control, ICMP, Tunnel, Raw_Protocol

* Detection hypothesis: Execution of a named ICMP tunnel utility, or a packet-crafting tool configured for ICMP with custom payload or signature data, can establish a non-application-layer communication channel.
* ATT&CK mapping rationale: T1095 covers C2 through protocols such as ICMP. This hunt requires explicit tunneling tooling or an ICMP-plus-payload command combination and does not label ordinary ICMP traffic as C2.
* Telemetry requirements: Defender process creation must capture executable names, full arguments, hashes, accounts, and parent lineage.
* Surface note: This Defender XDR query uses `Timestamp`. It detects capability invocation, not a successful C2 exchange. Renamed or compiled implants, raw sockets without visible arguments, UDP/TCP custom protocols, SOCKS, VMCI, and network-device channels are outside this starter.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where FileName in~
        ("ptunnel", "ptunnel.exe", "ptunnel-ng", "ptunnel-ng.exe",
         "icmpsh-client", "icmpsh-client.exe", "icmpsh-server",
         "icmpsh-server.exe")
    or (
        FileName in~ ("nping", "nping.exe")
        and ProcessCommandLine contains "--icmp"
        and (ProcessCommandLine contains "--data"
            or ProcessCommandLine contains "--data-string"
            or ProcessCommandLine contains "--data-length")
    )
    or (
        FileName in~ ("hping3", "hping3.exe", "hping", "hping.exe")
        and (ProcessCommandLine contains "--icmp"
            or ProcessCommandLine contains " -1 ")
        and (ProcessCommandLine contains "--file"
            or ProcessCommandLine contains "--data"
            or ProcessCommandLine contains "--sign")
    )
| project Timestamp, DeviceId, DeviceName, AccountDomain, AccountName,
    FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessIntegrityLevel,
    SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId
| order by Timestamp desc
```

#### How it works:

The query matches known ICMP tunnel executables directly and otherwise requires packet-crafting utilities to combine ICMP mode with explicit custom data, file, length, or signature options.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `AccountName` to Account, `FileName` to Process, and `SHA1` to FileHash.
* Triage: Verify binary provenance and signer, decode arguments safely, identify destination and listener configuration, inspect raw-socket permissions, correlate ICMP network telemetry and process duration, and review persistence and follow-on execution.
* Tuning and false positives: Baseline authorized network diagnostics, penetration testing, resilience testing, and research tooling by device group, signed hash, operator, ticket, destination, payload options, and time window.
* Validation: Run a bounded non-tunneling ICMP payload test on an isolated lab network, confirm argument capture and network correlation, and avoid generating sustained or production-crossing traffic.

#### Sources:

* [MITRE ATT&CK T1095 — Non-Application Layer Protocol](https://attack.mitre.org/techniques/T1095/)
* [Microsoft Learn — DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

---

### [[T1219.002]] - Remote Desktop Software — Remote-access software execution from user-writable paths

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0011-t1219-002-remote-desktop-software-user-path
> tactic_id:: TA0011
> tactic:: Command and Control
> technique_id:: T1219.002
> technique_name:: Remote Desktop Software
> query_name:: Remote-access software execution from user-writable paths
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: Timestamp, DeviceId, DeviceName, FileName, FolderPath, ProcessCommandLine, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1, ProcessVersionInfoCompanyName
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Manual hunt; 1h custom-detection candidate after validation
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Command_and_Control, Remote_Access

* Detection hypothesis: Commercial remote-desktop software running from downloads, temporary, public, or AppData paths may represent portable or unauthorized remote access.
* ATT&CK mapping rationale: T1219.002 covers abuse of remote desktop software for adversary command and control.
* Telemetry requirements: Defender for Endpoint process events with file path, signer/company, hash, and command line.
* Surface note: This Defender XDR query uses `Timestamp`; augment the product and path list with sanctioned inventory and certificate information.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where FileName in~ ("anydesk.exe", "teamviewer.exe", "teamviewer_service.exe", "screenconnect.clientservice.exe", "rustdesk.exe", "splashtop-streamer.exe", "dwagent.exe", "aeroadmin.exe", "meshagent.exe")
| where FolderPath has_any ("\\Users\\Public", "\\Downloads\\", "\\AppData\\", "\\Temp\\")
| project Timestamp, DeviceId, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, ProcessVersionInfoCompanyName, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
| order by Timestamp desc
```

#### How it works:

The query identifies a focused set of remote-access products and requires execution from a user-writable location rather than a normal managed installation directory.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `AccountName` to Account, `FileName` to Process, and `SHA1` to FileHash.
* Triage: Validate software approval, signer, installer source, service creation, remote peer, session owner, command-line arguments, and persistence.
* Tuning and false positives: Maintain approved product, version, path, signer, and device-group lists; add products used by local support teams.
* Validation: Run an approved portable remote-support client in a lab user directory and confirm path and process metadata.

#### Sources:

* [MITRE ATT&CK T1219.002 — Remote Desktop Software](https://attack.mitre.org/techniques/T1219/002/)
* [Microsoft Learn — DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

---

### [[T1105]] - Ingress Tool Transfer — Native utility downloading executable content

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0011-t1105-native-download-utility
> tactic_id:: TA0011
> tactic:: Command and Control
> technique_id:: T1105
> technique_name:: Ingress Tool Transfer
> query_name:: Native utility downloading executable content
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: Timestamp, DeviceId, DeviceName, FileName, ProcessCommandLine, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
> platforms:: Windows, Linux, macOS
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Manual hunt; 1h custom-detection candidate after validation
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Command_and_Control, Download

* Detection hypothesis: Native transfer utilities or script interpreters retrieving executable, library, script, or archive content from a URL may be bringing adversary tooling into the environment.
* ATT&CK mapping rationale: T1105 covers transfer of tools or files from an external system into a compromised environment.
* Telemetry requirements: Endpoint process telemetry with full command lines and URL arguments.
* Surface note: This Defender XDR query uses `Timestamp`; development and administration often download files, so correlate destination path, signer, reputation, and follow-on execution.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where
    FileName in~ ("certutil.exe", "bitsadmin.exe", "curl.exe", "curl", "wget", "azcopy.exe")
    or (FileName in~ ("powershell.exe", "pwsh.exe") and ProcessCommandLine has_any ("Invoke-WebRequest", "iwr ", "Start-BitsTransfer", "DownloadFile", "DownloadString"))
| where ProcessCommandLine matches regex @"(?i)https?://\S+\.(exe|dll|ps1|bat|cmd|vbs|js|msi|zip|7z|rar)(\?|\s|$)"
| project Timestamp, DeviceId, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
| order by Timestamp desc
```

#### How it works:

The hunt requires both a transfer-capable process pattern and a URL ending in a commonly executable or packaged payload extension.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `AccountName` to Account, `FileName` to Process, and `SHA1` to FileHash.
* Triage: Extract and safely investigate the URL and output file, verify hash and signer, inspect the parent process, and identify subsequent execution or persistence.
* Tuning and false positives: Suppress approved software repositories, package managers, deployment agents, and scripted update commands using exact URLs and parents.
* Validation: Download a benign test payload from a controlled server and verify URL, process ancestry, and resulting file telemetry.

#### Sources:

* [MITRE ATT&CK T1105 — Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/)
* [Microsoft Learn — DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

---

### [[T1572]] - Protocol Tunneling — Tunnel or reverse-proxy utility command line

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0011-t1572-tunnel-utility
> tactic_id:: TA0011
> tactic:: Command and Control
> technique_id:: T1572
> technique_name:: Protocol Tunneling
> query_name:: Tunnel or reverse-proxy utility command line
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: Timestamp, DeviceId, DeviceName, FileName, FolderPath, ProcessCommandLine, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
> platforms:: Windows, Linux, macOS
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Manual hunt; 1h custom-detection candidate after validation
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Command_and_Control, Tunnel

* Detection hypothesis: Reverse-tunnel, proxy, and port-forward commands can encapsulate C2 or pivot traffic through an allowed protocol.
* ATT&CK mapping rationale: T1572 is defined by tunneling one protocol inside another; the selected utilities and switches directly create tunnels or port forwards.
* Telemetry requirements: Defender for Endpoint process creation data with command lines on endpoints and servers.
* Surface note: This Defender XDR query uses `Timestamp`; SSH forwarding and development tunnels can be legitimate, so identify approved binaries, accounts, destinations, and windows.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where
    FileName in~ ("ngrok.exe", "ngrok", "cloudflared.exe", "cloudflared", "chisel.exe", "chisel", "frpc.exe", "frpc", "ligolo-agent.exe", "socat.exe", "socat")
    or (FileName in~ ("ssh.exe", "ssh") and ProcessCommandLine matches regex @"(?i)\s(-R|-L|-D)\s*\d*")
| where ProcessCommandLine has_any ("tunnel", "tcp", "http", "socks", "proxy", "-R", "-L", "-D", "client", "connect")
| project Timestamp, DeviceId, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
| order by Timestamp desc
```

#### How it works:

The query matches common tunneling binaries or SSH forwarding switches and requires an additional command-line term associated with tunnel creation.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `AccountName` to Account, `FileName` to Process, and `SHA1` to FileHash.
* Triage: Identify tunnel endpoints, listening and forwarded ports, binary provenance, account authorization, persistence, and the processes communicating through the tunnel.
* Tuning and false positives: Allowlist approved developer tunnels, zero-trust connectors, support platforms, and exact SSH automation patterns; prioritize binaries in temporary paths.
* Validation: Create a controlled local or reverse tunnel in a lab and confirm the expected utility, switches, and parent process.

#### Sources:

* [MITRE ATT&CK T1572 — Protocol Tunneling](https://attack.mitre.org/techniques/T1572/)
* [Microsoft Learn — DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

---

### [[T1205.001]] - Port Knocking — Failed port sequence followed by a successful connection

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0011-t1205-001-port-knock-sequence
> tactic_id:: TA0011
> tactic:: Command and Control
> technique_id:: T1205.001
> technique_name:: Port Knocking
> query_name:: Failed port sequence followed by a successful connection
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data)
> sentinel_tables:: Source-dependent through _Im_NetworkSession
> asim_schemas:: Network Session
> data_connectors:: Microsoft Sentinel ASIM Network Session-compatible firewall, flow, or endpoint source
> required_columns:: TimeGenerated, EventResult, SrcIpAddr, DstIpAddr, DstPortNumber, NetworkProtocol
> platforms:: Network
> entity_mapping:: IP=SrcIpAddr; IP=DstIpAddr
> lookback:: 24h
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Command_and_Control, ASIM, Port_Knocking

* Detection hypothesis: A short series of failed connections to several destination ports followed by a successful connection from the same source to the same host may represent port knocking.
* ATT&CK mapping rationale: T1205.001 uses a sequence of packets or connection attempts to signal a listening service to open or respond.
* Telemetry requirements: ASIM-normalized network sessions that preserve both failed and successful results, source/destination addresses, and destination ports.
* Surface note: Load balancers, scanners, retries, and firewall policy transitions can mimic this sequence. This session-level hunt preserves event order but cannot replace packet-level confirmation of a knock protocol.

#### KQL hunting starter:

```kql
let FailedSequences =
    _Im_NetworkSession(starttime=ago(24h), eventresult="Failure")
    | where isnotempty(SrcIpAddr) and isnotempty(DstIpAddr) and isnotnull(DstPortNumber)
    | project SrcIpAddr, DstIpAddr, DstPortNumber, KnockTime = TimeGenerated
    | sort by SrcIpAddr asc, DstIpAddr asc, KnockTime asc
    | serialize
    | extend StartNewSequence = isnull(prev(KnockTime))
        or SrcIpAddr != prev(SrcIpAddr)
        or DstIpAddr != prev(DstIpAddr)
        or KnockTime - prev(KnockTime) > 5m
    | extend SequenceId = row_cumsum(toint(StartNewSequence))
    | sort by SrcIpAddr asc, DstIpAddr asc, SequenceId asc, KnockTime asc
    | summarize
        FirstKnock = min(KnockTime),
        LastKnock = max(KnockTime),
        KnockPortCount = dcount(DstPortNumber),
        KnockPorts = make_list(DstPortNumber, 20),
        KnockSequence = make_list(pack("TimeGenerated", KnockTime, "Port", DstPortNumber), 20)
        by SrcIpAddr, DstIpAddr, SequenceId
    | where KnockPortCount between (3 .. 10) and LastKnock - FirstKnock <= 5m;
let SuccessfulConnections =
    _Im_NetworkSession(starttime=ago(24h), eventresult="Success")
    | where isnotempty(SrcIpAddr) and isnotempty(DstIpAddr) and isnotnull(DstPortNumber)
    | project SrcIpAddr, DstIpAddr, SuccessTime = TimeGenerated,
        OpenedPort = DstPortNumber, NetworkProtocol;
FailedSequences
| join kind=inner SuccessfulConnections on SrcIpAddr, DstIpAddr
| where SuccessTime > LastKnock and SuccessTime <= LastKnock + 5m
| summarize arg_min(SuccessTime, *) by SrcIpAddr, DstIpAddr, SequenceId
| project TimeGenerated = SuccessTime, SrcIpAddr, DstIpAddr, FirstKnock, LastKnock,
    KnockPortCount, KnockPorts, KnockSequence, OpenedPort, NetworkProtocol
| order by TimeGenerated desc
```

#### How it works:

The hunt sorts failed sessions, assigns contiguous source/destination sequences separated by no more than five minutes, preserves their port order, and then finds the first success after the final knock within the next five minutes.

#### Operationalization:

* Entity mappings: Map `SrcIpAddr` and `DstIpAddr` to IP entities with source and destination roles.
* Triage: Inspect exact timestamp ordering, TCP flags or packets, firewall action, destination service state, source reputation, and subsequent sessions.
* Tuning and false positives: Exclude authorized scanners, monitoring, service meshes, load balancers, and expected retry behavior; require ordered packet data where available.
* Validation: Generate a benign knock sequence against an isolated lab service and verify failure/success result normalization before relying on the hunt.

#### Sources:

* [MITRE ATT&CK T1205.001 — Port Knocking](https://attack.mitre.org/techniques/T1205/001/)
* [Microsoft Learn — ASIM Network Session schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-network)

---

### [[T1008]] - Fallback Channels — Repeated connection failure followed by an alternate public channel

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0011-t1008-failed-primary-alternate-channel
> tactic_id:: TA0011
> tactic:: Command and Control
> technique_id:: T1008
> technique_name:: Fallback Channels
> query_name:: Repeated connection failure followed by an alternate public channel
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table DeviceNetworkEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, LocalIP, LocalPort, RemoteIP, RemoteIPType, RemotePort, RemoteUrl, Protocol, InitiatingProcessAccountDomain, InitiatingProcessAccountName, InitiatingProcessAccountSid, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine, InitiatingProcessId, InitiatingProcessCreationTime, InitiatingProcessSHA1, InitiatingProcessParentFileName, ReportId
> platforms:: Windows, Linux, macOS
> entity_mapping:: Host=DeviceName; Account=PrimaryAccount; IP=RemoteIP; Process=InitiatingProcessFileName; FileHash=InitiatingProcessSHA1
> lookback:: 24h
> schedule:: Interactive hunt only; establish application baselines and a cadence-plus-ingestion-delay filter before scheduled-rule conversion
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Command_and_Control, Fallback_Channels, Connection_Failure, Alternate_Channel, Correlation

* Detection hypothesis: A non-browser process that repeatedly fails against one public endpoint and then quickly succeeds against a different endpoint, port, or protocol may be switching to a fallback command-and-control channel.
* ATT&CK mapping rationale: T1008 describes alternate communication paths used when a primary channel is unavailable. This hunt models that ordered failover sequence on one process instance; it is a behavioral candidate because endpoint telemetry cannot identify an adversary's configured primary and fallback channels.
* Telemetry requirements: Defender network events must preserve failed and successful action types, public address classification, destination URL, IP, port and protocol, and stable initiating process ID and creation time.
* Surface note: The sequence is inferential and does not prove command and control. DNS failover, load balancing, dual-stack fallback, application retry, proxy negotiation, and service resilience commonly exhibit similar behavior.

#### KQL hunting starter:

```kql
let Lookback = 24h;
let FailureWindow = 10m;
let Failures = materialize(
    DeviceNetworkEvents
    | where Timestamp >= ago(Lookback)
    | where ActionType == "ConnectionFailed"
    | where RemoteIPType =~ "Public"
    | where InitiatingProcessId > 0 and isnotnull(InitiatingProcessCreationTime)
    | where InitiatingProcessFileName !in~
        ("msedge.exe", "chrome.exe", "firefox.exe", "brave.exe",
         "iexplore.exe", "opera.exe", "safari")
    | extend FailedEndpoint=tolower(iff(isnotempty(RemoteUrl), RemoteUrl, RemoteIP)),
        FailureBucket=bin(Timestamp, FailureWindow)
    | where isnotempty(FailedEndpoint)
    | summarize FirstFailure=min(Timestamp), LastFailure=max(Timestamp),
        FailureCount=count(), FailedReportIds=make_set(ReportId, 50)
        by DeviceId, DeviceName, InitiatingProcessId,
            InitiatingProcessCreationTime, InitiatingProcessSHA1,
            InitiatingProcessFileName, InitiatingProcessFolderPath,
            InitiatingProcessCommandLine, InitiatingProcessParentFileName,
            InitiatingProcessAccountDomain, InitiatingProcessAccountName,
            InitiatingProcessAccountSid, FailedEndpoint,
            FailedRemoteIP=RemoteIP, FailedRemoteUrl=RemoteUrl,
            FailedRemotePort=RemotePort, FailedProtocol=Protocol, FailureBucket
    | where FailureCount >= 3);
DeviceNetworkEvents
| where Timestamp >= ago(Lookback)
| where ActionType == "ConnectionSuccess"
| where RemoteIPType =~ "Public"
| where InitiatingProcessId > 0 and isnotnull(InitiatingProcessCreationTime)
| extend SuccessTime=Timestamp,
    SuccessEndpoint=tolower(iff(isnotempty(RemoteUrl), RemoteUrl, RemoteIP))
| join kind=inner Failures
    on DeviceId, InitiatingProcessId, InitiatingProcessCreationTime
| where SuccessTime between (LastFailure .. LastFailure + FailureWindow)
| where SuccessEndpoint != FailedEndpoint
    or RemotePort != FailedRemotePort or Protocol != FailedProtocol
| extend PrimaryAccount=iff(isnotempty(InitiatingProcessAccountDomain),
    strcat(InitiatingProcessAccountDomain, "\\", InitiatingProcessAccountName),
    InitiatingProcessAccountName)
| project Timestamp=SuccessTime, FirstFailure, LastFailure, FailureBucket,
    DeviceId, DeviceName, PrimaryAccount, InitiatingProcessAccountSid,
    InitiatingProcessFileName, InitiatingProcessFolderPath,
    InitiatingProcessCommandLine, InitiatingProcessId,
    InitiatingProcessCreationTime, InitiatingProcessSHA1,
    InitiatingProcessParentFileName, FailureCount, FailedEndpoint,
    FailedRemoteIP, FailedRemoteUrl, FailedRemotePort, FailedProtocol,
    SuccessEndpoint, RemoteIP, RemoteUrl, RemotePort, Protocol,
    LocalIP, LocalPort, FailedReportIds, SuccessReportId=ReportId
| order by Timestamp desc
```

#### How it works:

The query aggregates at least three failures to one public destination within ten minutes for a single process instance, then joins a subsequent success from that instance and requires the successful endpoint, port, or protocol to differ. Common interactive browsers are removed before correlation.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `PrimaryAccount` to Account, successful `RemoteIP` to IP, initiating file name to Process, and initiating SHA1 to FileHash; retain both failed and successful channel details.
* Triage: Validate action semantics in raw events, inspect process ancestry and reputation, compare failed and successful infrastructure ownership, review cadence and bytes, check proxy and DNS behavior, and correlate endpoint alerts, persistence, and beacon-like follow-on traffic.
* Tuning and false positives: Baseline updaters, agents, VPN and proxy clients, high-availability services, cloud SDKs, dual-stack applications, security tooling, and documented failover endpoints by signed hash, parent, domain family, port transition, account, and device role.
* Validation: In an isolated lab, run a benign client configured with an unreachable primary endpoint and controlled alternate endpoint; confirm process-instance binding, three-failure threshold, ordering, and destination-change logic.

#### Sources:

* [MITRE ATT&CK T1008 — Fallback Channels](https://attack.mitre.org/techniques/T1008/)
* [Microsoft Learn — DeviceNetworkEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table)

---

### [[T1573]] - Encrypted Channel — TLS or HTTPS observed on unusual destination ports

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0011-t1573-encrypted-unusual-port
> tactic_id:: TA0011
> tactic:: Command and Control
> technique_id:: T1573
> technique_name:: Encrypted Channel
> query_name:: TLS or HTTPS observed on unusual destination ports
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data)
> sentinel_tables:: Source-dependent through _Im_NetworkSession
> asim_schemas:: Network Session
> data_connectors:: Microsoft Sentinel ASIM Network Session-compatible firewall, flow, proxy, or endpoint source
> required_columns:: TimeGenerated, EventResult, SrcIpAddr, DstIpAddr, DstHostname, DstPortNumber, NetworkApplicationProtocol, NetworkDirection, EventVendor, EventProduct
> platforms:: Windows, Linux, macOS, network
> entity_mapping:: IP=SrcIpAddr; IP=DstIpAddr; Host=DstHostname
> lookback:: 24h
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Low
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Command_and_Control, ASIM, TLS

* Detection hypothesis: Successful TLS, SSL, or HTTPS sessions on ports outside common web and secure-management ranges may be encrypted C2 hidden on an unusual service port.
* ATT&CK mapping rationale: T1573 covers encryption applied to a C2 channel; the normalized application protocol supplies evidence that encrypted transport was observed.
* Telemetry requirements: A network product and ASIM parser that identify the application protocol rather than inferring it only from port number.
* Surface note: Encryption is ubiquitous and the query is intentionally low confidence; destination reputation, certificates, process, volume, and periodicity determine value.

#### KQL hunting starter:

```kql
_Im_NetworkSession(starttime=ago(24h), eventresult="Success")
| where NetworkApplicationProtocol in~ ("TLS", "SSL", "HTTPS")
| where DstPortNumber !in (443, 4443, 6443, 7443, 8443, 9443)
| summarize
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    SessionCount = count(),
    SourceCount = dcount(SrcIpAddr),
    SourceIPs = make_set(SrcIpAddr, 20),
    DestinationHosts = make_set(DstHostname, 10),
    Products = make_set(strcat(EventVendor, "/", EventProduct), 10),
    Directions = make_set(NetworkDirection, 5)
    by DstIpAddr, DstPortNumber, NetworkApplicationProtocol, TimeBucket = bin(TimeGenerated, 15m)
| where SessionCount >= 5
| project TimeGenerated = LastSeen, FirstSeen, TimeBucket, DstIpAddr, DstPortNumber, NetworkApplicationProtocol, SessionCount, SourceCount, SourceIPs, DestinationHosts, Directions, Products
| order by TimeGenerated desc
```

#### How it works:

The query requires the reporting product to identify an encrypted application protocol, removes common secure ports, and aggregates recurring sessions by destination and port.

#### Operationalization:

* Entity mappings: Map source and destination addresses to IP and populated `DestinationHosts` values to Host.
* Triage: Inspect certificate identity and age, SNI or hostname, source processes, destination ownership, byte ratios, timing, and related DNS or web activity.
* Tuning and false positives: Add sanctioned alternate TLS ports for internal platforms, appliances, databases, agents, and development services; retain product-specific visibility requirements.
* Validation: Establish TLS to a controlled service on an uncommon port and confirm the connected product reports `NetworkApplicationProtocol` independently of the port.

#### Sources:

* [MITRE ATT&CK T1573 — Encrypted Channel](https://attack.mitre.org/techniques/T1573/)
* [Microsoft Learn — ASIM Network Session schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-network)

---

### [[T1071.002]] - File Transfer Protocols — Rare external file-transfer channel with repeated sessions

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0011-t1071-002-rare-file-transfer-channel
> tactic_id:: TA0011
> tactic:: Command and Control
> technique_id:: T1071.002
> technique_name:: File Transfer Protocols
> query_name:: Rare external file-transfer channel with repeated sessions
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: Source-dependent through _Im_NetworkSession
> asim_schemas:: Network Session
> data_connectors:: Any enabled connector with an ASIM Network Session parser that identifies application protocols
> required_columns:: TimeGenerated, EventResult, NetworkDirection, NetworkApplicationProtocol, NetworkProtocol, SrcIpAddr, SrcHostname, DstIpAddr, DstHostname, DstPortNumber, SrcBytes, DstBytes, EventCount
> platforms:: Windows, Linux, macOS, Network Devices
> entity_mapping:: IP=SrcIpAddr; IP=DstIpAddr; Host=PrimarySourceHost; DNS=DstHostname
> lookback:: 14d
> schedule:: 1h
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Command_and_Control, File_Transfer, ASIM

* Detection hypothesis: Repeated file-transfer protocol sessions from an internal source to a previously rare external destination can represent a command channel concealed in otherwise legitimate transfer traffic.
* ATT&CK mapping rationale: T1071.002 covers C2 over file-transfer application protocols; normalized protocol identification, external direction, recurrence, and destination novelty provide behavior beyond a port-only match.
* Telemetry requirements: An ASIM Network Session parser must populate application protocol and preferably byte fields for allowed firewall, flow, proxy, or endpoint sessions.
* Surface note: This workspace query uses `TimeGenerated`. Protocol inference and byte completeness are parser-dependent, and the hunt cannot distinguish command content from an authorized transfer without investigation.

#### KQL hunting starter:

```kql
let Baseline =
    _Im_NetworkSession(starttime=ago(14d), endtime=ago(1d))
    | where EventResult =~ "Success" and NetworkDirection =~ "Outbound"
    | where NetworkApplicationProtocol in~ ("FTP", "FTPS", "TFTP", "SFTP")
    | summarize BaselineSessions=sum(coalesce(EventCount, 1))
        by DstIpAddr, DstHostname, DstPortNumber;
_Im_NetworkSession(starttime=ago(1d), eventresult="Success")
| where NetworkDirection =~ "Outbound"
| where NetworkApplicationProtocol in~ ("FTP", "FTPS", "TFTP", "SFTP")
| where isnotempty(DstIpAddr)
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    SessionCount=sum(coalesce(EventCount, 1)),
    BytesSent=sum(SrcBytes), BytesReceived=sum(DstBytes),
    Protocols=make_set(NetworkApplicationProtocol, 10),
    PrimarySourceHost=take_any(SrcHostname), SourceHosts=make_set(SrcHostname, 20)
    by SrcIpAddr, DstIpAddr, DstHostname, DstPortNumber, TimeBucket=bin(TimeGenerated, 15m)
| where SessionCount >= 6
| join kind=leftouter Baseline on DstIpAddr, DstHostname, DstPortNumber
| extend BaselineSessions=coalesce(BaselineSessions, 0)
| where BaselineSessions < 5
| project TimeGenerated=LastSeen, FirstSeen, TimeBucket, SrcIpAddr,
    PrimarySourceHost, SourceHosts, DstIpAddr, DstHostname, DstPortNumber, Protocols,
    SessionCount, BytesSent, BytesReceived, BaselineSessions
| order by TimeGenerated desc
```

#### How it works:

A thirteen-day destination baseline is compared with current recurring outbound sessions whose parser explicitly identifies FTP, FTPS, TFTP, or SFTP. ASIM-normalized outbound destinations with little prior activity are retained; port-only inference is deliberately excluded.

#### Operationalization:

* Entity mappings: Map `SrcIpAddr` and `DstIpAddr` to IP, `PrimarySourceHost` to Host, and `DstHostname` to DNS; retain `SourceHosts` as investigation context.
* Triage: Identify the initiating workload or process, destination ownership, authentication, transferred filenames where available, byte direction, cadence, DNS history, and whether the source is authorized to use that protocol externally.
* Tuning and false positives: Allowlist managed file gateways, partner endpoints, backup services, software repositories, and sanctioned SFTP workflows by source-destination pair and protocol rather than by port alone.
* Validation: Establish repeated benign transfers from a lab source to an approved external test endpoint and confirm protocol, direction, event-count, byte, and destination fields produced by each enabled parser.

#### Sources:

* [MITRE ATT&CK T1071.002 — File Transfer Protocols](https://attack.mitre.org/techniques/T1071/002/)
* [Microsoft Learn — ASIM Network Session schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-network)

---

### [[T1071.003]] - Mail Protocols — New process-to-destination mail-protocol channel

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0011-t1071-003-new-mail-protocol-channel
> tactic_id:: TA0011
> tactic:: Command and Control
> technique_id:: T1071.003
> technique_name:: Mail Protocols
> query_name:: New process-to-destination mail-protocol channel
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceNetworkEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, RemoteIP, RemoteIPType, RemoteUrl, RemotePort, Protocol, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName, InitiatingProcessSHA1
> platforms:: Windows, Linux, macOS
> entity_mapping:: Host=DeviceName; IP=RemoteIP; DNS=PrimaryRemoteUrl; Account=PrimaryAccount; Process=InitiatingProcessFileName
> lookback:: 14d
> schedule:: Interactive hunt only; externalize baseline/state and bound the active window before custom-detection conversion
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Command_and_Control, Mail_Protocol, Endpoint

* Detection hypothesis: A process that has little or no history contacting a public mail service suddenly establishing repeated SMTP, POP, or IMAP sessions can be using mail protocols for command exchange.
* ATT&CK mapping rationale: T1071.003 covers C2 embedded in mail delivery or retrieval protocols; process attribution, destination novelty, repeated success, and well-known mail ports provide a protocol-specific behavioral lead without relying on a malicious-domain list.
* Telemetry requirements: Defender for Endpoint network events with process identity, successful connection action, remote type, port, and URL or IP.
* Surface note: This Defender XDR query uses `Timestamp`. Port inference cannot prove application-layer protocol and misses mail traffic relayed through generic HTTPS APIs.

#### KQL hunting starter:

```kql
let Baseline =
    DeviceNetworkEvents
    | where Timestamp between (ago(14d) .. ago(1d))
    | where ActionType == "ConnectionSuccess"
    | where RemotePort in (25, 110, 143, 465, 587, 993, 995)
    | summarize BaselineConnections=count()
        by DeviceId, InitiatingProcessFileName, RemoteIP, RemotePort;
DeviceNetworkEvents
| where Timestamp >= ago(1d)
| where ActionType == "ConnectionSuccess"
| where RemotePort in (25, 110, 143, 465, 587, 993, 995)
| where RemoteIPType =~ "Public"
| summarize FirstSeen=min(Timestamp), LastSeen=max(Timestamp),
    ConnectionCount=count(), RemoteUrls=make_set(RemoteUrl, 20),
    CommandLines=make_set(InitiatingProcessCommandLine, 10),
    PrimaryRemoteUrl=take_any(RemoteUrl),
    PrimaryAccount=take_any(InitiatingProcessAccountName),
    Accounts=make_set(InitiatingProcessAccountName, 10),
    ProcessHashes=make_set(InitiatingProcessSHA1, 10)
    by DeviceId, DeviceName, InitiatingProcessFileName, RemoteIP,
        RemotePort, Protocol, TimeBucket=bin(Timestamp, 15m)
| where ConnectionCount >= 6
| join kind=leftouter Baseline on DeviceId, InitiatingProcessFileName, RemoteIP, RemotePort
| extend BaselineConnections=coalesce(BaselineConnections, 0)
| where BaselineConnections < 3
| project Timestamp=LastSeen, FirstSeen, TimeBucket, DeviceId, DeviceName,
    InitiatingProcessFileName, Accounts, CommandLines, ProcessHashes,
    PrimaryAccount, RemoteIP, PrimaryRemoteUrl, RemoteUrls, RemotePort,
    Protocol, ConnectionCount, BaselineConnections
| order by Timestamp desc
```

#### How it works:

The query builds a process-to-destination history for mail-service ports, aggregates current successful public connections in fifteen-minute windows, and highlights recurring combinations with fewer than three prior connections.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `RemoteIP` to IP, `PrimaryRemoteUrl` to DNS, `PrimaryAccount` to Account, and `InitiatingProcessFileName` to Process; retain arrays as investigation context.
* Triage: Verify executable signature and path, command line, user, installed mail software, destination ownership, TLS metadata, connection cadence, and follow-on file or process activity.
* Tuning and false positives: Baseline mail clients, relays, monitoring systems, scanners, ticketing software, multifunction devices, and automation by signed process, device role, destination, and service port.
* Validation: Use an approved lab mail client to make repeated SMTP and IMAP test connections and confirm the local `ActionType`, remote classification, URL, port, and process fields.

#### Sources:

* [MITRE ATT&CK T1071.003 — Mail Protocols](https://attack.mitre.org/techniques/T1071/003/)
* [Microsoft Learn — DeviceNetworkEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table)

---

### [[T1090.001]] - Internal Proxy — Windows PortProxy registry configuration created or changed

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0011-t1090-001-windows-portproxy-change
> tactic_id:: TA0011
> tactic:: Command and Control
> technique_id:: T1090.001
> technique_name:: Internal Proxy
> query_name:: Windows PortProxy registry configuration created or changed
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceRegistryEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, PreviousRegistryValueData, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName, InitiatingProcessSHA1
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=PrimaryAccount; Process=PrimaryProcess
> lookback:: 7d
> schedule:: Interactive hunt only; bound the active window before custom-detection conversion
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Command_and_Control, Internal_Proxy, PortProxy

* Detection hypothesis: Creating or changing a Windows TCP/IP PortProxy listener can turn a compromised internal host into a traffic relay that conceals or concentrates C2 communications.
* ATT&CK mapping rationale: T1090.001 is proxying traffic between compromised internal systems; a new value beneath the Windows `PortProxy` service configuration directly establishes native port-forwarding behavior.
* Telemetry requirements: Defender for Endpoint registry telemetry must cover the system PortProxy key and retain initiating process and account context.
* Surface note: This Defender XDR query uses `Timestamp` and covers Windows PortProxy only. It does not observe user-mode, SSH, VPN, container, or network-appliance proxy implementations.

#### KQL hunting starter:

```kql
DeviceRegistryEvents
| where Timestamp >= ago(7d)
| where RegistryKey contains @"\SYSTEM\CurrentControlSet\Services\PortProxy\"
| where ActionType in~ ("RegistryValueSet", "RegistryKeyCreated")
| where isnotempty(RegistryValueName) or isnotempty(RegistryValueData)
| summarize FirstSeen=min(Timestamp), LastSeen=max(Timestamp),
    ChangeCount=count(), RegistryPaths=make_set(RegistryKey, 20),
    ListenerValues=make_set(RegistryValueName, 20),
    ConnectTargets=make_set(RegistryValueData, 20),
    PreviousTargets=make_set(PreviousRegistryValueData, 20),
    PrimaryProcess=take_any(InitiatingProcessFileName),
    PrimaryAccount=take_any(InitiatingProcessAccountName),
    InitiatingProcesses=make_set(InitiatingProcessFileName, 10),
    CommandLines=make_set(InitiatingProcessCommandLine, 10),
    Accounts=make_set(InitiatingProcessAccountName, 10),
    ProcessHashes=make_set(InitiatingProcessSHA1, 10)
    by DeviceId, DeviceName
| project Timestamp=LastSeen, FirstSeen, DeviceId, DeviceName, ChangeCount,
    RegistryPaths, ListenerValues, ConnectTargets, PreviousTargets,
    PrimaryProcess, InitiatingProcesses, CommandLines, PrimaryAccount,
    Accounts, ProcessHashes
| order by Timestamp desc
```

#### How it works:

The hunt scopes registry creation and value changes to the Windows PortProxy service hierarchy, then preserves listener, target, previous value, process, command, account, and hash context for each affected device.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `PrimaryAccount` to Account, and `PrimaryProcess` to Process; retain arrays as investigation context.
* Triage: Decode listener and destination values, inspect listening sockets and current PortProxy rules, identify the changing process and account, review inbound and outbound connections, and determine whether the relay remains active.
* Tuning and false positives: Allowlist documented compatibility, migration, developer, service-mesh, and administrative forwarding rules by exact listener/target pair and change owner. Alert on drift from the approved rule set.
* Validation: Add and remove a benign loopback PortProxy rule on an isolated Windows lab endpoint and confirm the emitted action types, registry path, listener, destination, and initiating identity.

#### Sources:

* [MITRE ATT&CK T1090.001 — Internal Proxy](https://attack.mitre.org/techniques/T1090/001/)
* [Microsoft Learn — DeviceRegistryEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceregistryevents-table)

---

### [[T1568.001]] - Fast Flux DNS — Rapid domain-to-IP replacement across adjacent windows

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0011-t1568-001-domain-ip-churn
> tactic_id:: TA0011
> tactic:: Command and Control
> technique_id:: T1568.001
> technique_name:: Fast Flux DNS
> query_name:: Rapid domain-to-IP replacement across adjacent windows
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceNetworkEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, RemoteUrl, RemoteIP, RemoteIPType, RemotePort, InitiatingProcessFileName
> platforms:: Windows, Linux, macOS
> entity_mapping:: DNS=RemoteDomain; IP=PrimaryCurrentIp; Host=PrimaryDevice; Process=PrimaryProcess
> lookback:: 24h
> schedule:: Interactive hunt only; evaluate completed bins and bound the active window before custom-detection conversion
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Command_and_Control, Fast_Flux, DNS

* Detection hypothesis: A domain whose public destination set rapidly replaces several addresses between adjacent short windows may be using fast-flux infrastructure to hide a C2 channel.
* ATT&CK mapping rationale: T1568.001 is frequent rotation of many IP addresses behind a domain; this hunt measures actual endpoint-observed domain-to-IP set replacement rather than matching a domain reputation list.
* Telemetry requirements: Defender for Endpoint network events must populate both `RemoteUrl` and the connected `RemoteIP` across enough endpoints to measure churn.
* Surface note: This Defender XDR query uses `Timestamp`. It observes successful connections rather than authoritative DNS TTL and will also surface CDNs, global load balancers, security gateways, and other legitimate rapidly changing services.

#### KQL hunting starter:

```kql
let LastCompleteWindow = bin(now(), 30m) - 30m;
let DomainWindows = materialize(
    DeviceNetworkEvents
    | where Timestamp >= ago(24h)
    | where ActionType == "ConnectionSuccess"
    | where isnotempty(RemoteUrl) and isnotempty(RemoteIP)
    | where RemoteIPType =~ "Public"
    | extend RemoteDomain=tolower(trim_end(@"\.$",
        extract(@"(?i)^(?:[a-z][a-z0-9+.-]*://)?([^/:?#]+)", 1, RemoteUrl)))
    | where isnotempty(RemoteDomain)
    | summarize ResolvedIps=make_set(RemoteIP, 200), IpCount=dcount(RemoteIP),
        DeviceCount=dcount(DeviceId), Devices=make_set(DeviceName, 30),
        Processes=make_set(InitiatingProcessFileName, 20), Ports=make_set(RemotePort, 20),
        LastObserved=max(Timestamp)
        by RemoteDomain, Window=bin(Timestamp, 30m)
    | where Window <= LastCompleteWindow
    | where IpCount >= 8);
DomainWindows
| project RemoteDomain, CurrentWindow=Window, CurrentIps=ResolvedIps,
    CurrentIpCount=IpCount, CurrentLastObserved=LastObserved,
    DeviceCount, Devices, Processes, Ports
| join kind=inner (
    DomainWindows
    | project RemoteDomain, PreviousWindow=Window, PreviousIps=ResolvedIps,
        PreviousIpCount=IpCount) on RemoteDomain
| where CurrentWindow == PreviousWindow + 30m
| extend NewIps=set_difference(CurrentIps, PreviousIps),
    RetiredIps=set_difference(PreviousIps, CurrentIps)
| extend NewIpCount=array_length(NewIps), RetiredIpCount=array_length(RetiredIps)
| where NewIpCount >= 5 and RetiredIpCount >= 5
| extend PrimaryCurrentIp=tostring(CurrentIps[0]),
    PrimaryDevice=tostring(Devices[0]), PrimaryProcess=tostring(Processes[0])
| project Timestamp=CurrentLastObserved, RemoteDomain, PreviousWindow, CurrentWindow,
    PreviousIpCount, CurrentIpCount, NewIpCount, RetiredIpCount,
    NewIps, RetiredIps, PrimaryCurrentIp, CurrentIps, DeviceCount,
    PrimaryDevice, Devices, PrimaryProcess, Processes, Ports
| order by Timestamp desc
```

#### How it works:

The query normalizes a hostname from each URL, materializes completed thirty-minute domain-to-public-IP sets, joins each domain to its immediately preceding window, and reports only windows where at least five addresses appeared while at least five prior addresses disappeared. Output time is the latest observed source event.

#### Operationalization:

* Entity mappings: Map `RemoteDomain` to DNS, `PrimaryCurrentIp` to IP, `PrimaryDevice` to Host, and `PrimaryProcess` to Process; retain the arrays for investigation or expand them during productionization.
* Triage: Review domain age and ownership, passive DNS, certificates, ASN and geography diversity, endpoint processes, bytes and cadence, proxy categorization, and whether the domain is a documented CDN or SaaS endpoint.
* Tuning and false positives: Maintain an allowlist of approved CDNs, cloud front doors, software distribution, security, and traffic-management domains; increase churn and device thresholds for internet-heavy fleets.
* Validation: Use a controlled test domain with intentionally rotated A records, connect from lab endpoints across adjacent windows, and verify URL-to-IP attribution and expected set changes.

#### Sources:

* [MITRE ATT&CK T1568.001 — Fast Flux DNS](https://attack.mitre.org/techniques/T1568/001/)
* [Microsoft Learn — DeviceNetworkEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table)
