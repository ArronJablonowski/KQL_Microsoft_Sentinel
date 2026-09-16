# TA0043 - Reconnaissance

[[00_Master_KQL_Index|Back to the master KQL index]]

Reconnaissance covers adversary information gathering before or during target selection. Much of it occurs outside the victim environment, so this page deliberately limits itself to behaviors that can leave evidence in perimeter, DNS, identity, email, or Defender telemetry. A match is contextual evidence of targeting, not proof that the adversary completed the ATT&CK activity and not complete tactic coverage.

Every example is a **Hunting starter** with status **Syntax reviewed; tenant validation required**. None is production-ready. Confirm connector coverage, field population, public-address ranges, thresholds, and benign scanners before adapting a hunt into a scheduled analytics rule.

### [[T1595.001]] - Scanning IP Blocks — External source fans out across protected addresses

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0043-t1595-001-ip-block-fanout
> tactic_id:: TA0043
> tactic:: Reconnaissance
> technique_id:: T1595.001
> technique_name:: Scanning IP Blocks
> query_name:: External source fans out across protected addresses
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); network perimeter
> sentinel_tables:: CommonSecurityLog
> asim_schemas:: Network Session (source-normalized CEF alternative)
> data_connectors:: CEF via AMA from firewall, WAF, IDS, or IPS
> required_columns:: TimeGenerated, SourceIP, DestinationIP, DestinationPort, DeviceAction, Activity
> platforms:: Network Devices; IaaS
> entity_mapping:: IP=SourceIP; IP=DestinationIP
> lookback:: 1 day
> schedule:: Every 1 hour over 1 day
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, perimeter, scanning, conditional telemetry

**Detection hypothesis:** One public source contacting many protected destination addresses and ports in a short interval may be enumerating an address block.

**ATT&CK mapping rationale:** The hunt observes systematic target fan-out consistent with T1595.001. It does not establish who owns the source or whether later exploitation occurred.

**Telemetry requirements:** CEF events must preserve the original source and destination IPs and ports. Exclude traffic logged after NAT if it collapses distinct protected addresses.

**Surface note:** This is visible only where a perimeter control records denied or permitted probes. Cloud-native and on-premises estates may require multiple normalized sources.

#### KQL hunting starter:

```kql
let scan_window = 1h;
CommonSecurityLog
| where TimeGenerated >= ago(1d)
| where isnotempty(SourceIP) and isnotempty(DestinationIP)
| where ipv4_is_private(SourceIP) == false
| summarize Connections=count(),
            TargetIPs=dcount(DestinationIP),
            TargetPorts=dcount(DestinationPort),
            Destinations=make_set(DestinationIP, 20),
            Ports=make_set(DestinationPort, 20),
            Actions=make_set(DeviceAction, 10),
            Activities=make_set(Activity, 10)
    by SourceIP, bin(TimeGenerated, scan_window)
| where Connections >= 100 and TargetIPs >= 20 and TargetPorts >= 3
| order by TargetIPs desc, Connections desc
```

#### How it works:

The query filters to recent public-source traffic, groups one-hour activity by source, and retains sources that touch both many protected IPs and several ports. Samples preserve enough context to distinguish a scanner from one noisy application flow.

#### Operationalization:

- **Entity mappings:** Map `SourceIP` as the primary IP entity and expand `Destinations` during investigation.
- **Triage:** Check threat intelligence, ASN ownership, action disposition, targeted ports, and whether the source later produced authentication or exploit events.
- **Tuning and false positives:** Allowlist approved vulnerability scanners, penetration testers, uptime services, and known partner ranges. Tune thresholds separately for small and large address spaces.
- **Validation:** Replay an authorized scan against a test range and verify that pre-NAT destination IPs and ports survive CEF normalization.

#### Sources:

- [MITRE ATT&CK: T1595.001 Scanning IP Blocks](https://attack.mitre.org/techniques/T1595/001/)
- [Microsoft Learn: CommonSecurityLog table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/commonsecuritylog)

### [[T1595.002]] - Vulnerability Scanning — High-rate URI and method enumeration

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0043-t1595-002-uri-enumeration
> tactic_id:: TA0043
> tactic:: Reconnaissance
> technique_id:: T1595.002
> technique_name:: Vulnerability Scanning
> query_name:: High-rate URI and method enumeration
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); web perimeter
> sentinel_tables:: CommonSecurityLog
> asim_schemas:: Web Session when available
> data_connectors:: CEF via AMA from WAF, reverse proxy, IDS, or secure web gateway
> required_columns:: TimeGenerated, SourceIP, DestinationHostName, DestinationIP, RequestURL, RequestMethod, DeviceAction
> platforms:: Network Devices; IaaS; SaaS
> entity_mapping:: IP=SourceIP; Host=DestinationHostName
> lookback:: 1 day
> schedule:: Every 30 minutes over 1 day
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, vulnerability scanning, WAF, conditional telemetry

**Detection hypothesis:** Automated vulnerability scanners commonly request many distinct paths and methods against one public application within a compact window.

**ATT&CK mapping rationale:** Request breadth and rate are behavioral evidence of T1595.002. The hunt does not depend on a single exploit signature and does not claim that a vulnerability was found.

**Telemetry requirements:** The web security product must map the original URL and HTTP method into CEF `RequestURL` and `RequestMethod`.

**Surface note:** A generic firewall that records only IP and port cannot support this hunt; use it only where layer-seven fields are populated.

#### KQL hunting starter:

```kql
let scan_window = 15m;
CommonSecurityLog
| where TimeGenerated >= ago(1d)
| where isnotempty(SourceIP) and isnotempty(RequestURL)
| where ipv4_is_private(SourceIP) == false
| extend Target = iff(isnotempty(DestinationHostName), DestinationHostName, DestinationIP)
| summarize Requests=count(),
            DistinctPaths=dcount(RequestURL),
            Methods=make_set(RequestMethod, 10),
            PathSamples=make_set(RequestURL, 20),
            Actions=make_set(DeviceAction, 10)
    by SourceIP, Target, bin(TimeGenerated, scan_window)
| where Requests >= 80 and DistinctPaths >= 40
| order by DistinctPaths desc, Requests desc
```

#### How it works:

The hunt reduces one day of web security events into 15-minute source/target windows, then finds request volume coupled with high path diversity. This favors automated enumeration over repeated access to one resource.

#### Operationalization:

- **Entity mappings:** Map `SourceIP` to IP and `Target` to Host when it contains a hostname.
- **Triage:** Review path samples, methods, WAF signatures, response outcomes in vendor-specific extensions, and follow-on requests from the same source.
- **Tuning and false positives:** Suppress approved scanners, search crawlers, monitoring providers, and load-test systems. Baseline high-traffic APIs separately.
- **Validation:** Run an approved web scanner against a nonproduction endpoint and confirm URL and method normalization before setting thresholds.

#### Sources:

- [MITRE ATT&CK: T1595.002 Vulnerability Scanning](https://attack.mitre.org/techniques/T1595/002/)
- [Microsoft Learn: CommonSecurityLog table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/commonsecuritylog)

### [[T1595.003]] - Wordlist Scanning — Sensitive path dictionary probes

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0043-t1595-003-wordlist-path-probes
> tactic_id:: TA0043
> tactic:: Reconnaissance
> technique_id:: T1595.003
> technique_name:: Wordlist Scanning
> query_name:: Sensitive path dictionary probes
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); web perimeter
> sentinel_tables:: CommonSecurityLog
> asim_schemas:: Web Session when available
> data_connectors:: CEF via AMA from WAF, reverse proxy, IDS, or secure web gateway
> required_columns:: TimeGenerated, SourceIP, DestinationHostName, DestinationIP, RequestURL, RequestMethod, DeviceAction
> platforms:: Network Devices; IaaS; SaaS
> entity_mapping:: IP=SourceIP; Host=DestinationHostName
> lookback:: 1 day
> schedule:: Every 30 minutes over 1 day
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, wordlist, content discovery, WAF, conditional telemetry

**Detection hypothesis:** Repeated requests for unrelated administrative, backup, repository, and configuration paths indicate a dictionary-driven content discovery tool.

**ATT&CK mapping rationale:** The clustered path vocabulary and request count directly represent wordlist-based active scanning under T1595.003.

**Telemetry requirements:** Layer-seven request paths must be present. Vendor URL decoding behavior should be understood because encoded traversal and case changes can evade literal matching.

**Surface note:** The path list is intentionally narrow and explainable. Extend it with paths actually relevant to hosted technologies rather than importing an opaque signature dump.

#### KQL hunting starter:

```kql
CommonSecurityLog
| where TimeGenerated >= ago(1d)
| where isnotempty(SourceIP) and isnotempty(RequestURL)
| where ipv4_is_private(SourceIP) == false
| extend NormalizedUrl = tolower(RequestURL),
         Target = iff(isnotempty(DestinationHostName), DestinationHostName, DestinationIP)
| where NormalizedUrl contains "/.env"
    or NormalizedUrl contains "/.git/"
    or NormalizedUrl contains "/wp-admin"
    or NormalizedUrl contains "/phpmyadmin"
    or NormalizedUrl contains "/server-status"
    or NormalizedUrl contains "/actuator"
    or NormalizedUrl contains "/swagger"
    or NormalizedUrl contains "/backup"
| summarize Requests=count(),
            Paths=dcount(NormalizedUrl),
            PathSamples=make_set(NormalizedUrl, 20),
            Methods=make_set(RequestMethod, 10),
            Actions=make_set(DeviceAction, 10)
    by SourceIP, Target, bin(TimeGenerated, 30m)
| where Requests >= 8 and Paths >= 4
| order by Paths desc, Requests desc
```

#### How it works:

The query selects a small set of high-signal discovery paths, then requires several distinct targets in the dictionary to be requested from the same source against the same application.

#### Operationalization:

- **Entity mappings:** Map `SourceIP` to IP and a hostname-valued `Target` to Host.
- **Triage:** Inspect complete request order, response status from vendor extensions, user agent, ASN, and whether any requested resource returned content.
- **Tuning and false positives:** Add application-specific exclusions for legitimate health checks and administrators. Retain the distinct-path requirement to reduce one-off internet noise.
- **Validation:** Send approved requests for several listed paths to a test listener and verify URL case, decoding, and truncation behavior.

#### Sources:

- [MITRE ATT&CK: T1595.003 Wordlist Scanning](https://attack.mitre.org/techniques/T1595/003/)
- [Microsoft Learn: CommonSecurityLog table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/commonsecuritylog)

### [[T1590.002]] - DNS — Zone-transfer and broad-record reconnaissance

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0043-t1590-002-dns-broad-queries
> tactic_id:: TA0043
> tactic:: Reconnaissance
> technique_id:: T1590.002
> technique_name:: DNS
> query_name:: Zone-transfer and broad-record reconnaissance
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); ASIM DNS normalization
> sentinel_tables:: Source-dependent through _Im_Dns
> asim_schemas:: DNS Activity
> data_connectors:: DNS source supported by an ASIM DNS parser
> required_columns:: TimeGenerated, SrcIpAddr, DnsQuery, DnsQueryTypeName, DnsResponseCodeName, EventResult
> platforms:: Network Devices; IaaS
> entity_mapping:: IP=SrcIpAddr; DNS=DnsQuery
> lookback:: 1 day
> schedule:: Every 1 hour over 1 day
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, ASIM, DNS, zone transfer, conditional telemetry

**Detection hypothesis:** External requests for AXFR, IXFR, or unusually broad ANY records can expose victim DNS structure and warrant review.

**ATT&CK mapping rationale:** These query types seek DNS information about the victim network and align with T1590.002. They are not inherently malicious, and many public resolvers block them.

**Telemetry requirements:** An ASIM DNS source must capture inbound authoritative-server queries or resolver telemetry that preserves the original source. Client-only endpoint DNS may not see external reconnaissance.

**Surface note:** This is a conditional perimeter hunt. A silent result may mean the DNS surface is not logged rather than that the behavior did not occur.

#### KQL hunting starter:

```kql
_Im_Dns(starttime=ago(1d))
| where TimeGenerated >= ago(1d)
| where DnsQueryTypeName in~ ("AXFR", "IXFR", "ANY")
| where isnotempty(SrcIpAddr) and isnotempty(DnsQuery)
| summarize Requests=count(),
            Queries=make_set(DnsQuery, 20),
            QueryTypes=make_set(DnsQueryTypeName, 10),
            ResponseCodes=make_set(DnsResponseCodeName, 10),
            Results=make_set(EventResult, 10)
    by SrcIpAddr, bin(TimeGenerated, 1h)
| where Requests >= 3
| order by Requests desc
```

#### How it works:

The source-agnostic ASIM parser constrains ingestion to one day. The hunt groups broad or transfer-oriented queries by source and retains repeated attempts, including unsuccessful ones.

#### Operationalization:

- **Entity mappings:** Map `SrcIpAddr` to IP and expand `Queries` as DNS entities during triage.
- **Triage:** Determine whether the source is an approved secondary DNS server, inspect response codes, and verify whether any transfer succeeded.
- **Tuning and false positives:** Allowlist secondary name servers, monitoring services, and sanctioned DNS security tools. Treat ANY queries separately if they are common in the environment.
- **Validation:** Issue denied AXFR and ANY requests from an authorized test host and confirm the authoritative source is represented by `_Im_Dns`.

#### Sources:

- [MITRE ATT&CK: T1590.002 DNS](https://attack.mitre.org/techniques/T1590/002/)
- [Microsoft Learn: Microsoft Sentinel DNS normalization schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-dns)

### [[T1594]] - Search Victim-Owned Websites — Site-map and index enumeration

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0043-t1594-site-map-enumeration
> tactic_id:: TA0043
> tactic:: Reconnaissance
> technique_id:: T1594
> technique_name:: Search Victim-Owned Websites
> query_name:: Site-map and index enumeration
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); public web applications
> sentinel_tables:: CommonSecurityLog
> asim_schemas:: Web Session when available
> data_connectors:: CEF via AMA from WAF, reverse proxy, or secure web gateway
> required_columns:: TimeGenerated, SourceIP, DestinationHostName, DestinationIP, RequestURL, RequestMethod, DeviceAction
> platforms:: SaaS; IaaS; Network Devices
> entity_mapping:: IP=SourceIP; Host=DestinationHostName
> lookback:: 7 days
> schedule:: Daily over 7 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Low
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, website reconnaissance, contextual, conditional telemetry

**Detection hypothesis:** A source repeatedly collecting site maps, robots directives, feeds, search endpoints, and directory indexes may be systematically learning a victim-owned site.

**ATT&CK mapping rationale:** The selected resources expose site structure and content and therefore provide contextual evidence for T1594. Ordinary crawlers perform the same actions, so this is a triage lead rather than a detection verdict.

**Telemetry requirements:** Public web request telemetry must retain URL paths and original client IPs. User-agent and response-status fields in vendor extensions materially improve triage.

**Surface note:** Searching cached copies, third-party indexes, or pages without touching the victim site remains invisible here.

#### KQL hunting starter:

```kql
CommonSecurityLog
| where TimeGenerated >= ago(7d)
| where isnotempty(SourceIP) and isnotempty(RequestURL)
| where ipv4_is_private(SourceIP) == false
| extend NormalizedUrl = tolower(RequestURL),
         Target = iff(isnotempty(DestinationHostName), DestinationHostName, DestinationIP)
| where NormalizedUrl contains "/robots.txt"
    or NormalizedUrl contains "/sitemap"
    or NormalizedUrl contains "/feed"
    or NormalizedUrl contains "/search?"
    or NormalizedUrl contains "?s="
    or NormalizedUrl contains "/index-of/"
| summarize Requests=count(),
            Resources=dcount(NormalizedUrl),
            ResourceSamples=make_set(NormalizedUrl, 20),
            Actions=make_set(DeviceAction, 10)
    by SourceIP, Target, bin(TimeGenerated, 1h)
| where Requests >= 10 and Resources >= 4
| order by Resources desc, Requests desc
```

#### How it works:

The hunt looks for multiple structural resources rather than one `robots.txt` request, then groups the behavior by source and site to expose systematic collection.

#### Operationalization:

- **Entity mappings:** Map `SourceIP` to IP and hostname-valued `Target` to Host.
- **Triage:** Review user agent, reverse DNS, ASN, request sequence, response status, and subsequent probing or authentication attempts.
- **Tuning and false positives:** Allowlist approved search engines, archive services, uptime monitoring, SEO tooling, and internal quality-assurance systems.
- **Validation:** Generate a controlled crawl against a staging site and confirm each structural URL is present after WAF normalization.

#### Sources:

- [MITRE ATT&CK: T1594 Search Victim-Owned Websites](https://attack.mitre.org/techniques/T1594/)
- [Microsoft Learn: CommonSecurityLog table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/commonsecuritylog)

### [[T1589.002]] - Email Addresses — Broad account-name validation failures

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0043-t1589-002-account-validation
> tactic_id:: TA0043
> tactic:: Reconnaissance
> technique_id:: T1589.002
> technique_name:: Email Addresses
> query_name:: Broad account-name validation failures
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Entra ID
> sentinel_tables:: SigninLogs
> asim_schemas:: Authentication when normalized as an alternative
> data_connectors:: Microsoft Entra ID
> required_columns:: TimeGenerated, IPAddress, UserPrincipalName, ResultType, ResultDescription, AppDisplayName
> platforms:: Identity Provider; SaaS
> entity_mapping:: IP=IPAddress; Account=UserPrincipalName
> lookback:: 1 day
> schedule:: Every 1 hour over 1 day
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Low
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, identity, account enumeration, contextual

**Detection hypothesis:** One public source generating failures for many user principal names may be validating previously gathered email addresses or enumerating account existence.

**ATT&CK mapping rationale:** Sentinel cannot observe the external collection of addresses itself. This hunt is adjacent, contextual evidence that a collected list may be tested and must not be represented as complete T1589.002 coverage.

**Telemetry requirements:** Entra sign-in logs must include failed attempts and the original client IP. Identity-protection enrichment is helpful but not required.

**Surface note:** Password spray, user error behind a shared proxy, and account validation can look alike. Correlate with authentication result detail before assigning intent.

#### KQL hunting starter:

```kql
SigninLogs
| where TimeGenerated >= ago(1d)
| where ResultType != "0"
| where isnotempty(IPAddress) and isnotempty(UserPrincipalName)
| summarize Attempts=count(),
            Accounts=dcount(UserPrincipalName),
            AccountSamples=make_set(UserPrincipalName, 20),
            ResultTypes=make_set(ResultType, 10),
            ResultDescriptions=make_set(ResultDescription, 10),
            Applications=make_set(AppDisplayName, 10)
    by IPAddress, bin(TimeGenerated, 30m)
| where Attempts >= 25 and Accounts >= 10
| order by Accounts desc, Attempts desc
```

#### How it works:

The query reduces failed sign-ins into 30-minute source-IP windows and requires both repeated attempts and breadth across distinct account names.

#### Operationalization:

- **Entity mappings:** Map `IPAddress` to IP and expand `AccountSamples` to Account entities during triage.
- **Triage:** Inspect result codes, targeted naming patterns, application, ASN, geolocation, successful follow-on sign-ins, and related password-spray alerts.
- **Tuning and false positives:** Exclude trusted egress, identity testing, broken applications, and known federation infrastructure. Segment thresholds for consumer-facing tenants.
- **Validation:** Use a sanctioned test source to submit failures against disposable accounts and confirm result-code and IP preservation.

#### Sources:

- [MITRE ATT&CK: T1589.002 Email Addresses](https://attack.mitre.org/techniques/T1589/002/)
- [Microsoft Learn: SigninLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs)

### [[T1598.003]] - Spearphishing Link — Information-requesting messages with embedded links

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0043-t1598-003-information-link
> tactic_id:: TA0043
> tactic:: Reconnaissance
> technique_id:: T1598.003
> technique_name:: Spearphishing Link
> query_name:: Information-requesting messages with embedded links
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Defender XDR email
> sentinel_tables:: EmailEvents, EmailUrlInfo
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: TimeGenerated, NetworkMessageId, EmailDirection, Subject, SenderFromAddress, SenderFromDomain, RecipientEmailAddress, DeliveryAction, ThreatTypes, Url, UrlDomain
> platforms:: Office Suite; SaaS
> entity_mapping:: Mailbox=RecipientEmailAddress; Account=SenderFromAddress; URL=Url; DNS=UrlDomain
> lookback:: 7 days
> schedule:: Every 1 hour over 7 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, phishing for information, link, Defender XDR

**Detection hypothesis:** Inbound messages that ask recipients to verify identity, complete a survey, or review benefits through an embedded link may be soliciting information rather than delivering malware.

**ATT&CK mapping rationale:** The combination of information-seeking language and an external link aligns with T1598.003. Subject text alone is insufficient, so message and URL context are retained for analyst review.

**Telemetry requirements:** Defender for Office 365 email event and URL telemetry must be available through the Microsoft Defender XDR connector.

**Surface note:** Message-body content is not queried here. Campaigns with neutral subjects or links hidden only in attachments will not be found.

#### KQL hunting starter:

```kql
let message_context =
    EmailEvents
    | where TimeGenerated >= ago(7d)
    | where EmailDirection =~ "Inbound"
    | where Subject has_any ("verify", "verification", "survey", "questionnaire", "benefits", "identity", "MFA", "password", "account review")
    | project NetworkMessageId, MailTime=TimeGenerated, Subject, SenderFromAddress,
              SenderFromDomain, RecipientEmailAddress, DeliveryAction, ThreatTypes;
EmailUrlInfo
| where TimeGenerated >= ago(7d)
| where isnotempty(Url) and isnotempty(UrlDomain)
| join kind=inner message_context on NetworkMessageId
| summarize FirstSeen=min(MailTime),
            LastSeen=max(MailTime),
            Messages=dcount(NetworkMessageId),
            Recipients=dcount(RecipientEmailAddress),
            RecipientSamples=make_set(RecipientEmailAddress, 20),
            UrlSamples=make_set(Url, 10),
            DeliveryActions=make_set(DeliveryAction, 10),
            ThreatVerdicts=make_set(ThreatTypes, 10)
    by SenderFromAddress, SenderFromDomain, UrlDomain, Subject
| extend TimeGenerated = LastSeen
| project TimeGenerated, FirstSeen, SenderFromAddress, SenderFromDomain, UrlDomain,
          Subject, Messages, Recipients, RecipientSamples, UrlSamples,
          DeliveryActions, ThreatVerdicts
| order by Recipients desc, Messages desc
```

#### How it works:

The query first narrows inbound messages by information-seeking subject language, then joins message IDs to extracted URL telemetry and summarizes campaign breadth by sender, destination domain, and subject.

#### Operationalization:

- **Entity mappings:** Map sender and recipients to Account or Mailbox, `UrlDomain` to DNS, and values in `UrlSamples` to URL.
- **Triage:** Inspect message body and headers in Defender, detonate URLs safely, check domain age and redirects, and review recipient interaction.
- **Tuning and false positives:** Suppress approved HR, benefits, identity-governance, survey, and security-awareness senders. Do not suppress solely by subject.
- **Validation:** Send a benign simulation with an information request and test URL, then confirm both email tables join on `NetworkMessageId`.

#### Sources:

- [MITRE ATT&CK: T1598.003 Spearphishing Link](https://attack.mitre.org/techniques/T1598/003/)
- [Microsoft Learn: EmailEvents table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/emailevents)
- [Microsoft Learn: EmailUrlInfo table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/emailurlinfo)

### [[T1598.002]] - Spearphishing Attachment — Information-requesting messages with risky attachments

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0043-t1598-002-information-attachment
> tactic_id:: TA0043
> tactic:: Reconnaissance
> technique_id:: T1598.002
> technique_name:: Spearphishing Attachment
> query_name:: Information-requesting messages with risky attachments
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Defender XDR email
> sentinel_tables:: EmailEvents, EmailAttachmentInfo
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: TimeGenerated, NetworkMessageId, EmailDirection, Subject, SenderFromAddress, SenderFromDomain, RecipientEmailAddress, DeliveryAction, ThreatTypes, FileName, FileExtension, SHA256
> platforms:: Office Suite; SaaS
> entity_mapping:: Mailbox=RecipientEmailAddress; Account=SenderFromAddress; File=FileName; FileHash=SHA256
> lookback:: 7 days
> schedule:: Every 1 hour over 7 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, phishing for information, attachment, Defender XDR

**Detection hypothesis:** An inbound message asking for completed forms, identity details, invoices, or account information and carrying an archive, script, document, or disk image may be an information-gathering spearphish.

**ATT&CK mapping rationale:** The attachment supplies the response mechanism or lure for T1598.002. The hunt uses campaign and file context rather than declaring every form-bearing message malicious.

**Telemetry requirements:** Defender for Office 365 email and attachment telemetry must be connected. File extension and hash population varies with attachment processing.

**Surface note:** Encrypted archives and cloud-hosted attachments may have limited hash or type visibility and require separate URL review.

#### KQL hunting starter:

```kql
let message_context =
    EmailEvents
    | where TimeGenerated >= ago(7d)
    | where EmailDirection =~ "Inbound"
    | where Subject has_any ("complete", "review", "questionnaire", "survey", "invoice", "identity", "account", "employee", "vendor form")
    | project NetworkMessageId, MailTime=TimeGenerated, Subject, SenderFromAddress,
              SenderFromDomain, RecipientEmailAddress, DeliveryAction, ThreatTypes;
EmailAttachmentInfo
| where TimeGenerated >= ago(7d)
| extend NormalizedExtension = tolower(FileExtension)
| where NormalizedExtension in ("zip", "rar", "7z", "iso", "img", "doc", "docm", "xls", "xlsm", "pdf", "html", "htm", "js", "vbs")
| join kind=inner message_context on NetworkMessageId
| summarize FirstSeen=min(MailTime),
            LastSeen=max(MailTime),
            Messages=dcount(NetworkMessageId),
            Recipients=dcount(RecipientEmailAddress),
            RecipientSamples=make_set(RecipientEmailAddress, 20),
            FileNames=make_set(FileName, 20),
            Hashes=make_set(SHA256, 20),
            DeliveryActions=make_set(DeliveryAction, 10),
            ThreatVerdicts=make_set(ThreatTypes, 10)
    by SenderFromAddress, SenderFromDomain, Subject, NormalizedExtension
| extend TimeGenerated = LastSeen
| project TimeGenerated, FirstSeen, SenderFromAddress, SenderFromDomain, Subject,
          NormalizedExtension, Messages, Recipients, RecipientSamples,
          FileNames, Hashes, DeliveryActions, ThreatVerdicts
| order by Recipients desc, Messages desc
```

#### How it works:

The hunt narrows inbound mail by information-request language, selects attachment types commonly used for forms or active content, joins on message ID, and groups related delivery evidence.

#### Operationalization:

- **Entity mappings:** Map sender and recipients to Account or Mailbox, file names to File, and populated SHA-256 values to FileHash.
- **Triage:** Review the complete message, attachment sandbox result, signer, macro or script content, sender history, and whether recipients replied or opened it.
- **Tuning and false positives:** Allowlist trusted business workflows only after validating sender authentication and expected file types. Expect legitimate HR, procurement, and finance forms.
- **Validation:** Deliver a safe test attachment through the simulation platform and verify `NetworkMessageId`, extension, and hash correlation.

#### Sources:

- [MITRE ATT&CK: T1598.002 Spearphishing Attachment](https://attack.mitre.org/techniques/T1598/002/)
- [Microsoft Learn: EmailEvents table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/emailevents)
- [Microsoft Learn: EmailAttachmentInfo table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/emailattachmentinfo)

### [[T1598.004]] - Spearphishing Voice — Burst of user-reported Teams calls

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0043-t1598-004-reported-teams-calls
> tactic_id:: TA0043
> tactic:: Reconnaissance
> technique_id:: T1598.004
> technique_name:: Spearphishing Voice
> query_name:: Burst of user-reported Teams calls
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Teams audit
> sentinel_tables:: OfficeActivity
> asim_schemas:: None
> data_connectors:: Microsoft 365; Office 365 Teams
> required_columns:: TimeGenerated, Operation, OfficeWorkload, OfficeTenantId, RecordType, UserId, ClientIP, ExtraProperties
> platforms:: PRE; Office Suite; SaaS
> entity_mapping:: Account=ReporterSamples; IP=ClientIPs
> lookback:: 14 days
> schedule:: Every 1 hour over 14 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, phishing for information, voice, Teams, conditional telemetry

**Detection hypothesis:** A short burst of structured Teams call reports, especially from several tenant users, can indicate a voice campaign attempting to gather victim information.

**ATT&CK mapping rationale:** The `CallReported` audit operation is victim-side evidence relevant to T1598.004 when the call sought information. It does not reveal the caller's objective or prove that information was disclosed.

**Telemetry requirements:** Microsoft 365 auditing and the Teams workload must be enabled and connected to `OfficeActivity`. The connector must preserve the user-concern schema's required `SubmissionId` and JSON-encoded `ReportMetadata` values as `ExtraProperties` key/value elements; confirm that packing in local records.

**Surface note:** Microsoft documents `CallReported` under record type 462, but does not publish a key-level contract inside `ReportMetadata`. This portable starter therefore detects a tenant-level time burst and does not claim that the reports concern the same call. User-generated reports are conditional telemetry, so unreported calls remain invisible.

#### KQL hunting starter:

```kql
OfficeActivity
| where TimeGenerated >= ago(14d)
| where Operation =~ "CallReported"
| mv-apply ExtraProperty = ExtraProperties on (
    summarize SubmissionId=take_anyif(tostring(ExtraProperty.Value),
                                      tostring(ExtraProperty.Key) =~ "SubmissionId"),
              ReportMetadataText=take_anyif(tostring(ExtraProperty.Value),
                                            tostring(ExtraProperty.Key) =~ "ReportMetadata")
)
| where isnotempty(UserId) and isnotempty(ReportMetadataText)
| extend ReportMetadataHash=hash_sha256(ReportMetadataText)
| summarize FirstReported=min(TimeGenerated),
            LastReported=max(TimeGenerated),
            Reports=count(),
            Reporters=dcount(UserId),
            ReporterSamples=make_set(UserId, 20),
            ClientIPs=make_set(ClientIP, 10),
            SubmissionIds=make_set(SubmissionId, 20),
            MetadataFingerprints=make_set(ReportMetadataHash, 20),
            RecordTypes=make_set(RecordType, 5)
    by OfficeTenantId, OfficeWorkload, TimeBucket=bin(TimeGenerated, 1h)
| where Reports >= 3 or Reporters >= 2
| extend TimeGenerated = LastReported
| project TimeGenerated, FirstReported, TimeBucket, OfficeTenantId, OfficeWorkload,
          Reports, Reporters, ReporterSamples, ClientIPs, SubmissionIds,
          MetadataFingerprints, RecordTypes
| order by Reporters desc, Reports desc
```

#### How it works:

The query extracts the two documented user-concern fields from the connector's dynamic extra-property list, requires retained report metadata, and measures call-report bursts per tenant and hour.

#### Operationalization:

- **Entity mappings:** Expand `ReporterSamples` to Account entities and populated `ClientIPs` to IP entities.
- **Triage:** Use the submission IDs to inspect the complete audit payload, call participants, federation type, report reason, targeted users, and any later replies, sign-ins, or disclosure reported by the users.
- **Tuning and false positives:** Test calls, harassment, wrong-number calls, and policy violations can all be reported without information gathering. Suppress only after validating the participant and business context.
- **Validation:** Place and report a permitted Teams test call, then confirm record type, operation name, and `ExtraProperties` packing for `SubmissionId` and `ReportMetadata` before operational use.

#### Sources:

- [MITRE ATT&CK: T1598.004 Spearphishing Voice](https://attack.mitre.org/techniques/T1598/004/)
- [Microsoft Learn: Microsoft 365 audit log activities for Teams](https://learn.microsoft.com/en-us/purview/audit-log-activities#teams-activities)
- [Microsoft Learn: OfficeActivity table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity)
- [Microsoft Learn: Office 365 Management Activity API user-concern schema](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema#microsoft-teams-user-concern-schema)

### [[T1598.001]] - Spearphishing Service — Accepted chat whose thread appears in a later user report

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0043-t1598-001-accepted-chat-reported
> tactic_id:: TA0043
> tactic:: Reconnaissance
> technique_id:: T1598.001
> technique_name:: Spearphishing Service
> query_name:: Accepted chat whose thread appears in a later user report
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Teams audit
> sentinel_tables:: OfficeActivity
> asim_schemas:: None
> data_connectors:: Microsoft 365; Office 365 Teams
> required_columns:: TimeGenerated, Operation, OfficeWorkload, UserId, ChatThreadId, CommunicationType, ClientIP, ExtraProperties
> platforms:: PRE; Office Suite; SaaS
> entity_mapping:: Account=UserId; IP=ClientIPs
> lookback:: 14 days
> schedule:: Every 1 hour over 14 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, phishing for information, service, Teams, conditional telemetry

**Detection hypothesis:** A tenant user accepting a new Teams chat and later reporting a message or user in that same thread can expose a social-engineering conversation delivered through a third-party communication service.

**ATT&CK mapping rationale:** The acceptance-to-report sequence supports T1598.001 when the service conversation solicited information. Audit events alone do not distinguish information gathering from malware delivery, fraud, spam, or harassment.

**Telemetry requirements:** Teams audit records must include `UserAccepted` with `ChatThreadId`. For the later concern event, the connector must preserve `SubmissionId` and JSON-encoded `ReportMetadata` as `ExtraProperties` key/value elements, and the opaque metadata must contain the accepted thread identifier.

**Surface note:** `MessageReported` and `UserReported` depend on user action. Microsoft does not publish the internal JSON keys in `ReportMetadata`, so this starter tests for the exact accepted thread identifier as an opaque substring instead of inventing a property path; absence of that identifier produces a false negative.

#### KQL hunting starter:

```kql
let accepted_chats =
    OfficeActivity
    | where TimeGenerated >= ago(14d)
    | where Operation =~ "UserAccepted"
    | extend ThreadKey = ChatThreadId,
             UserKey = tolower(UserId)
    | where isnotempty(ThreadKey) and isnotempty(UserKey)
    | project UserKey, ThreadKey, AcceptTime=TimeGenerated,
              AcceptCommunicationType=CommunicationType,
              AcceptClientIP=ClientIP;
let concern_reports =
    OfficeActivity
    | where TimeGenerated >= ago(14d)
    | where Operation in~ ("MessageReported", "UserReported")
    | mv-apply ExtraProperty = ExtraProperties on (
        summarize SubmissionId=take_anyif(tostring(ExtraProperty.Value),
                                          tostring(ExtraProperty.Key) =~ "SubmissionId"),
                  ReportMetadataText=take_anyif(tostring(ExtraProperty.Value),
                                                tostring(ExtraProperty.Key) =~ "ReportMetadata")
    )
    | extend UserKey=tolower(UserId)
    | where isnotempty(UserKey) and isnotempty(ReportMetadataText)
    | project UserKey, ReportTime=TimeGenerated, ReportOperation=Operation,
              SubmissionId, ReportMetadataText,
              ReportMetadataHash=hash_sha256(ReportMetadataText),
              ReportClientIP=ClientIP, OfficeWorkload;
concern_reports
| join kind=inner accepted_chats on UserKey
| where ReportTime >= AcceptTime and ReportTime <= AcceptTime + 7d
| where indexof(tolower(ReportMetadataText), tolower(ThreadKey)) >= 0
| summarize FirstAccepted=min(AcceptTime),
            LastReported=max(ReportTime),
            Reports=count(),
            ReportOperations=make_set(ReportOperation, 5),
            CommunicationTypes=make_set(AcceptCommunicationType, 5),
            SubmissionIds=make_set(SubmissionId, 10),
            MetadataFingerprints=make_set(ReportMetadataHash, 10),
            ClientIPs=make_set(ReportClientIP, 10),
            AcceptClientIPs=make_set(AcceptClientIP, 10)
    by UserId=UserKey, ThreadKey, OfficeWorkload
| extend TimeGenerated = LastReported
| project TimeGenerated, FirstAccepted, UserId, ThreadKey, OfficeWorkload,
          Reports, ReportOperations, CommunicationTypes, SubmissionIds,
          MetadataFingerprints, ClientIPs, AcceptClientIPs
| order by TimeGenerated desc
```

#### How it works:

The hunt builds accepted Teams conversations, extracts the two documented concern fields from `ExtraProperties`, joins reports by account and time, and then requires the opaque report metadata to contain the exact accepted thread identifier.

#### Operationalization:

- **Entity mappings:** Map `UserId` to Account and populated values in `ClientIPs` to IP.
- **Triage:** Review the reported conversation in Microsoft 365, identify external or federated participants, determine what was requested, and check for links, files, replies, or related campaigns.
- **Tuning and false positives:** Legitimate first-contact partner conversations, spam, and conduct reports are expected. Baseline trusted partner tenants, but do not suppress a report solely because the domain is known.
- **Validation:** Use an approved external test tenant to initiate, accept, and report a benign chat. Confirm `ChatThreadId`, `ExtraProperties` packing, and exact appearance of that identifier inside `ReportMetadata` before scheduling.

#### Sources:

- [MITRE ATT&CK: T1598.001 Spearphishing Service](https://attack.mitre.org/techniques/T1598/001/)
- [Microsoft Learn: Microsoft 365 audit log activities for Teams](https://learn.microsoft.com/en-us/purview/audit-log-activities#teams-activities)
- [Microsoft Learn: Microsoft Sentinel and Microsoft Teams](https://learn.microsoft.com/en-us/microsoftteams/teams-sentinel-guide)
- [Microsoft Learn: Office 365 Management Activity API user-concern schema](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema#microsoft-teams-user-concern-schema)
- [Microsoft Learn: OfficeActivity table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity)

### [[T1590.001]] - Domain Properties — External broad-record queries against owned zones

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0043-t1590-001-domain-record-enumeration
> tactic_id:: TA0043
> tactic:: Reconnaissance
> technique_id:: T1590.001
> technique_name:: Domain Properties
> query_name:: External broad-record queries against owned zones
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); ASIM DNS normalization
> sentinel_tables:: Source-dependent through _Im_Dns; Microsoft Sentinel watchlist ProtectedDNSZones
> asim_schemas:: DNS Activity
> data_connectors:: Authoritative DNS or perimeter source supported by an ASIM DNS parser; Microsoft Sentinel watchlist
> required_columns:: TimeGenerated, SrcIpAddr, DnsQuery, DnsQueryTypeName, DnsResponseCodeName, EventResult, EventVendor, EventProduct; SearchKey in the ProtectedDNSZones watchlist
> platforms:: PRE; Network Devices; IaaS
> entity_mapping:: IP=SrcIpAddr; DNS=ProtectedZone
> lookback:: 1 day
> schedule:: Every 1 hour over 1 day
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, ASIM, DNS, domain properties, conditional telemetry

**Detection hypothesis:** One public source requesting several administrative or descriptive DNS record types across a victim-owned zone can indicate enumeration of domain properties before targeting.

**ATT&CK mapping rationale:** Queries for SOA, NS, MX, TXT, and CAA records directly seek properties of a victim domain and support T1590.001. Routine resolver behavior and security research can produce the same records.

**Telemetry requirements:** An authoritative DNS, DDoS, firewall, or other perimeter source must preserve the original external client, query name, record type, and response. A `ProtectedDNSZones` Sentinel watchlist must contain normalized owned zone names in `SearchKey`. Recursive endpoint DNS usually cannot see public reconnaissance of the organization.

**Surface note:** The watchlist intentionally limits the hunt to exact protected-zone apex queries, where administrative record enumeration normally occurs. The IPv4 public-source filter needs an IPv6-aware tenant variant, and silent results may indicate that authoritative query telemetry is not connected.

#### KQL hunting starter:

```kql
let ProtectedZones = toscalar(
    _GetWatchlist("ProtectedDNSZones")
    | project Zone = tolower(trim_end(@"\.$", tostring(SearchKey)))
    | where isnotempty(Zone)
    | summarize make_set(Zone, 1000));
_Im_Dns(starttime=ago(1d))
| where TimeGenerated >= ago(1d)
| where isnotempty(SrcIpAddr) and isnotempty(DnsQuery)
| where ipv4_is_private(SrcIpAddr) == false
| extend RecordType = toupper(DnsQueryTypeName),
         NormalizedQuery = tolower(trim_end(@"\.$", DnsQuery))
| where NormalizedQuery in (ProtectedZones)
| where RecordType in ("SOA", "NS", "MX", "TXT", "CAA")
| summarize Requests=count(),
            Names=dcount(NormalizedQuery),
            RecordTypes=dcount(RecordType),
            QuerySamples=make_set(NormalizedQuery, 20),
            TypeSamples=make_set(RecordType, 10),
            ResponseCodes=make_set(DnsResponseCodeName, 10),
            Results=make_set(EventResult, 10),
            Products=make_set(strcat(EventVendor, "/", EventProduct), 10)
    by SrcIpAddr, ProtectedZone=NormalizedQuery, bin(TimeGenerated, 30m)
| where Requests >= 6 and RecordTypes >= 3
| order by RecordTypes desc, Requests desc
```

#### How it works:

The source-agnostic DNS parser selects public-source requests for owned zone apexes from the watchlist, focuses on domain-property record types, and then requires repeated requests and diversity across record classes in a 30-minute window.

#### Operationalization:

- **Entity mappings:** Map `SrcIpAddr` to IP and values in `QuerySamples` to DNS.
- **Triage:** Confirm that the queried names belong to protected zones, review response success, ASN and ownership, request ordering, prior scanning, and later phishing or exploit traffic.
- **Tuning and false positives:** Allowlist approved secondary DNS, monitoring, brand-protection, research, and penetration-testing systems. Set separate thresholds for public resolvers that mask end-client identity.
- **Validation:** Add a test zone to `ProtectedDNSZones`, send approved SOA, NS, MX, TXT, and CAA requests to its authoritative service, and verify watchlist matching plus original-source and record-type normalization.

#### Sources:

- [MITRE ATT&CK: T1590.001 Domain Properties](https://attack.mitre.org/techniques/T1590/001/)
- [Microsoft Learn: ASIM DNS normalization schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-dns)
- [Microsoft Learn: Use watchlists in Microsoft Sentinel queries](https://learn.microsoft.com/en-us/azure/sentinel/watchlists-queries)

### [[T1592.002]] - Software — Version and product metadata endpoint enumeration

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0043-t1592-002-software-metadata-probes
> tactic_id:: TA0043
> tactic:: Reconnaissance
> technique_id:: T1592.002
> technique_name:: Software
> query_name:: Version and product metadata endpoint enumeration
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); ASIM Web Session normalization
> sentinel_tables:: Source-dependent through _Im_WebSession
> asim_schemas:: Web Session
> data_connectors:: WAF, reverse proxy, web server, or secure web gateway supported by an ASIM Web Session parser
> required_columns:: TimeGenerated, SrcIpAddr, Url, HttpHost, DstFQDN, DstHostname, HttpRequestMethod, EventResultDetails, HttpUserAgent
> platforms:: PRE; Network Devices; IaaS; SaaS
> entity_mapping:: IP=SrcIpAddr; Host=DestinationHost; URL=UrlSamples
> lookback:: 1 day
> schedule:: Every 1 hour over 1 day
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, ASIM, software discovery, web metadata, conditional telemetry

**Detection hypothesis:** A public client probing several classes of version, manifest, and diagnostic metadata endpoints against an exposed application may be determining hosted software and versions.

**ATT&CK mapping rationale:** Structured requests for product metadata are victim-side evidence of T1592.002. They reveal the probe, not whether the adversary successfully identified or later selected a vulnerable product.

**Telemetry requirements:** A layer-seven source behind `_Im_WebSession` must preserve the original source address, URL or path, destination host, method, and preferably HTTP status.

**Surface note:** The path classes are transparent starting points, not exhaustive signatures. HTTPS sources that expose only IP and port cannot support this hunt, and application-specific metadata paths require local extension.

#### KQL hunting starter:

```kql
_Im_WebSession(starttime=ago(1d))
| where TimeGenerated >= ago(1d)
| where isnotempty(SrcIpAddr) and isnotempty(Url)
| where ipv4_is_private(SrcIpAddr) == false
| extend ParsedUrl=parse_url(Url),
         DestinationHost=tolower(coalesce(tostring(HttpHost), tostring(DstFQDN), tostring(DstHostname)))
| where isnotempty(DestinationHost)
| extend UrlPath=tolower(iff(isnotempty(tostring(ParsedUrl.Path)), tostring(ParsedUrl.Path), tostring(split(Url, "?")[0])))
| extend ProbeClass = case(
    UrlPath endswith "/version" or UrlPath contains "/api/version", "version",
    UrlPath endswith "/manifest.json" or UrlPath endswith "/package.json" or UrlPath endswith "/composer.json", "manifest",
    UrlPath contains "/actuator/info" or UrlPath contains "/server-info" or UrlPath contains "/phpinfo", "diagnostic",
    UrlPath contains "/swagger" or UrlPath contains "/openapi", "api-metadata",
    "")
| where isnotempty(ProbeClass)
| summarize FirstSeen=min(TimeGenerated),
            LastSeen=max(TimeGenerated),
            Requests=count(),
            ProbeClasses=dcount(ProbeClass),
            Paths=dcount(UrlPath),
            ProbeClassSamples=make_set(ProbeClass, 10),
            UrlSamples=make_set(Url, 20),
            Methods=make_set(HttpRequestMethod, 10),
            StatusCodes=make_set(EventResultDetails, 10),
            UserAgents=make_set(HttpUserAgent, 10)
    by SrcIpAddr, DestinationHost, bin(TimeGenerated, 30m)
| where Requests >= 6 and ProbeClasses >= 2 and Paths >= 3
| project TimeGenerated=LastSeen, FirstSeen, SrcIpAddr, DestinationHost,
          Requests, ProbeClasses, Paths, ProbeClassSamples, UrlSamples,
          Methods, StatusCodes, UserAgents
| order by ProbeClasses desc, Requests desc
```

#### How it works:

The query classifies transparent metadata paths into version, manifest, diagnostic, and API-documentation groups, then requires one source to probe multiple classes and paths against the same host.

#### Operationalization:

- **Entity mappings:** Map `SrcIpAddr` to IP, `DestinationHost` to Host, and values in `UrlSamples` to URL.
- **Triage:** Review response codes and bodies if retained, targeted products, source ownership, request sequence, user agent, later vulnerability probes, and whether exposed metadata should be restricted.
- **Tuning and false positives:** Allowlist approved scanners, uptime and asset-inventory systems, search crawlers, and developer integration tests. Tailor path classes to the deployed application stack.
- **Validation:** Issue approved requests to several metadata classes on a staging application and confirm URL parsing, host fields, and status-code population.

#### Sources:

- [MITRE ATT&CK: T1592.002 Software](https://attack.mitre.org/techniques/T1592/002/)
- [Microsoft Learn: ASIM Web Session normalization schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-web)

### [[T1589.003]] - Employee Names — Public employee-profile enumeration

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0043-t1589-003-employee-profile-enumeration
> tactic_id:: TA0043
> tactic:: Reconnaissance
> technique_id:: T1589.003
> technique_name:: Employee Names
> query_name:: Public employee-profile enumeration
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); ASIM Web Session normalization
> sentinel_tables:: Source-dependent through _Im_WebSession
> asim_schemas:: Web Session
> data_connectors:: WAF, reverse proxy, or web server supported by an ASIM Web Session parser
> required_columns:: TimeGenerated, SrcIpAddr, Url, HttpHost, DstFQDN, DstHostname, HttpRequestMethod, EventResultDetails, HttpUserAgent
> platforms:: PRE; Network Devices; IaaS; SaaS
> entity_mapping:: IP=SrcIpAddr; Host=DestinationHost; URL=RepresentativeUrl
> lookback:: 1 day
> schedule:: Daily over 1 day
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, employee names, public profiles, ASIM, conditional telemetry

**Detection hypothesis:** A public source requesting many distinct employee-profile pages from an organization-owned directory in a short period may be collecting employee names for targeting.

**ATT&CK mapping rationale:** Distinct profile slugs beneath explicit staff, people, leadership, or employee directory paths are victim-side evidence of collecting employee identities as described by T1589.003. The requests do not establish adversary intent.

**Telemetry requirements:** A Web Session parser must preserve original client IP, URL, destination host, method, response detail, and user agent for the public site.

**Surface note:** This conditional hunt sees only profile collection that touches a monitored victim-owned site. Search engines, social networks, cached pages, and third-party data brokers remain invisible, while approved crawlers can produce the same pattern.

#### KQL hunting starter:

```kql
let Lookback = 1d;
_Im_WebSession(starttime=ago(Lookback))
| where TimeGenerated >= ago(Lookback)
| where isnotempty(SrcIpAddr) and isnotempty(Url)
| where HttpRequestMethod in~ ("GET", "HEAD")
| where ipv4_is_private(SrcIpAddr) == false
| extend ParsedUrl = parse_url(Url),
    DestinationHost = tolower(coalesce(tostring(HttpHost), tostring(DstFQDN), tostring(DstHostname)))
| where isnotempty(DestinationHost)
| extend UrlPath = tolower(iff(isnotempty(tostring(ParsedUrl.Path)),
    tostring(ParsedUrl.Path), tostring(split(Url, "?")[0])))
| extend ProfileSlug = tolower(extract(@"(?i)/(?:people|staff|team|employees|directory|leadership|our-team)/([^/?#]+)", 1, UrlPath))
| where isnotempty(ProfileSlug)
| where ProfileSlug !in~ ("index", "index.html", "default", "default.html", "search", "all")
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    Requests=count(), DistinctProfiles=dcount(ProfileSlug),
    RepresentativeUrl=take_any(Url),
    ProfileSamples=make_set(ProfileSlug, 30),
    UrlSamples=make_set(Url, 30),
    Methods=make_set(HttpRequestMethod, 10),
    ResultDetails=make_set(EventResultDetails, 10),
    UserAgents=make_set(HttpUserAgent, 10)
    by SrcIpAddr, DestinationHost, TimeBucket=bin(TimeGenerated, 30m)
| where Requests >= 12 and DistinctProfiles >= 8
| project TimeGenerated=LastSeen, FirstSeen, TimeBucket, SrcIpAddr,
    DestinationHost, RepresentativeUrl, Requests, DistinctProfiles,
    ProfileSamples, UrlSamples, Methods, ResultDetails, UserAgents
| order by DistinctProfiles desc, Requests desc
```

#### How it works:

The query extracts only individual profile slugs beneath explicit employee-directory path families, then requires one public source to collect many distinct profiles from the same site within thirty minutes.

#### Operationalization:

- **Entity mappings:** Map `SrcIpAddr` to IP, `DestinationHost` to Host, and `RepresentativeUrl` to URL; retain bounded URL and profile samples as evidence.
- **Triage:** Review response outcomes, crawl order, user agent, source ASN and reverse DNS, approved indexing schedules, requested roles, and later phishing or authentication activity.
- **Tuning and false positives:** Allowlist verified search crawlers and approved recruiting, archival, accessibility, and site-quality tools by validated source and user-agent context. Tailor directory path families to the site.
- **Validation:** Crawl a controlled set of staging profile pages from an approved external source and confirm URL parsing, original client attribution, thresholds, and response fields.

#### Sources:

- [MITRE ATT&CK: T1589.003 Employee Names](https://attack.mitre.org/techniques/T1589/003/)
- [Microsoft Learn: ASIM Web Session normalization schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-web)

### [[T1592.004]] - Client Configurations — Public client-configuration endpoint collection

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0043-t1592-004-client-configuration-collection
> tactic_id:: TA0043
> tactic:: Reconnaissance
> technique_id:: T1592.004
> technique_name:: Client Configurations
> query_name:: Public client-configuration endpoint collection
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); ASIM Web Session normalization
> sentinel_tables:: Source-dependent through _Im_WebSession
> asim_schemas:: Web Session
> data_connectors:: WAF, reverse proxy, or web server supported by an ASIM Web Session parser
> required_columns:: TimeGenerated, SrcIpAddr, Url, HttpHost, DstFQDN, DstHostname, HttpRequestMethod, EventResultDetails, HttpUserAgent
> platforms:: PRE; Network Devices; IaaS; SaaS
> entity_mapping:: IP=SrcIpAddr; Host=DestinationHost; URL=RepresentativeUrl
> lookback:: 1 day
> schedule:: Daily over 1 day
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, client configuration, PAC, Autodiscover, MDM, VPN, conditional telemetry

**Detection hypothesis:** A public source retrieving several classes of proxy, mail, mobile-device, enrollment, or VPN configuration resources may be learning how victim clients are configured.

**ATT&CK mapping rationale:** Requests are restricted to resources that deliver or disclose client configuration, directly supporting T1592.004 when they span multiple configuration classes or paths. A single legitimate configuration retrieval is not sufficient.

**Telemetry requirements:** Layer-seven request telemetry must preserve the original source IP, complete URL or path, destination host, method, response detail, and user agent.

**Surface note:** This is conditional victim-side visibility. Configuration copied from third parties or public caches is unseen, and many of these endpoints are intentionally public for legitimate onboarding and automatic discovery.

#### KQL hunting starter:

```kql
let Lookback = 1d;
_Im_WebSession(starttime=ago(Lookback))
| where TimeGenerated >= ago(Lookback)
| where isnotempty(SrcIpAddr) and isnotempty(Url)
| where HttpRequestMethod in~ ("GET", "HEAD")
| where ipv4_is_private(SrcIpAddr) == false
| extend ParsedUrl = parse_url(Url),
    DestinationHost = tolower(coalesce(tostring(HttpHost), tostring(DstFQDN), tostring(DstHostname)))
| where isnotempty(DestinationHost)
| extend UrlPath = tolower(iff(isnotempty(tostring(ParsedUrl.Path)),
    tostring(ParsedUrl.Path), tostring(split(Url, "?")[0])))
| extend ConfigClass = case(
    UrlPath endswith "/wpad.dat" or UrlPath endswith "/proxy.pac" or UrlPath endswith ".pac", "proxy-auto-config",
    UrlPath contains "/autodiscover/autodiscover.xml" or UrlPath contains "/autodiscover/autodiscover.json", "mail-autodiscover",
    UrlPath endswith ".mobileconfig" or UrlPath contains "/.well-known/com.apple.remotemanagement", "apple-device-profile",
    UrlPath endswith ".ovpn" or UrlPath contains "/vpn/config" or UrlPath contains "/vpn/profile", "vpn-profile",
    UrlPath contains "/enrollmentserver/discovery.svc" or UrlPath contains "/enterpriseenrollment", "device-enrollment",
    "")
| where isnotempty(ConfigClass)
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    Requests=count(), ConfigClasses=dcount(ConfigClass), Paths=dcount(UrlPath),
    RepresentativeUrl=take_any(Url),
    ClassSamples=make_set(ConfigClass, 10),
    UrlSamples=make_set(Url, 30),
    Methods=make_set(HttpRequestMethod, 10),
    ResultDetails=make_set(EventResultDetails, 10),
    UserAgents=make_set(HttpUserAgent, 10)
    by SrcIpAddr, DestinationHost, TimeBucket=bin(TimeGenerated, 30m)
| where Requests >= 6 and (ConfigClasses >= 2 or Paths >= 4)
| project TimeGenerated=LastSeen, FirstSeen, TimeBucket, SrcIpAddr,
    DestinationHost, RepresentativeUrl, Requests, ConfigClasses, Paths,
    ClassSamples, UrlSamples, Methods, ResultDetails, UserAgents
| order by ConfigClasses desc, Paths desc, Requests desc
```

#### How it works:

The query assigns transparent endpoint patterns to five configuration classes and requires collection breadth from one source against one destination rather than alerting on ordinary single-profile retrieval.

#### Operationalization:

- **Entity mappings:** Map the scalar source IP, destination host, and representative URL; retain the bounded class and URL samples for investigation.
- **Triage:** Determine which resources returned useful content, whether the source subsequently attempted authentication, and whether exposed configuration reveals internal names, proxies, mail routing, enrollment services, or VPN settings.
- **Tuning and false positives:** Baseline managed-device enrollment, mail clients, VPN installers, proxy discovery, vulnerability assessment, and vendor support. Customize exact paths to deployed services.
- **Validation:** Retrieve harmless test PAC, Autodiscover, enrollment, and VPN profiles from a staging service and confirm source attribution and class thresholds.

#### Sources:

- [MITRE ATT&CK: T1592.004 Client Configurations](https://attack.mitre.org/techniques/T1592/004/)
- [Microsoft Learn: ASIM Web Session normalization schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-web)

### [[T1590.006]] - Network Security Appliances — Appliance-specific endpoint enumeration

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0043-t1590-006-security-appliance-enumeration
> tactic_id:: TA0043
> tactic:: Reconnaissance
> technique_id:: T1590.006
> technique_name:: Network Security Appliances
> query_name:: Appliance-specific endpoint enumeration
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); ASIM Web Session normalization
> sentinel_tables:: Source-dependent through _Im_WebSession
> asim_schemas:: Web Session
> data_connectors:: WAF, reverse proxy, secure web gateway, or appliance telemetry supported by an ASIM Web Session parser
> required_columns:: TimeGenerated, SrcIpAddr, Url, HttpHost, DstFQDN, DstHostname, HttpRequestMethod, EventResultDetails, HttpUserAgent
> platforms:: PRE; Network Devices
> entity_mapping:: IP=SrcIpAddr; Host=DestinationHost; URL=RepresentativeUrl
> lookback:: 1 day
> schedule:: Daily over 1 day
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, VPN, firewall, security appliance, ASIM, conditional telemetry

**Detection hypothesis:** A public source probing multiple vendor-specific login, status, asset, or API paths on an exposed VPN or security gateway may be identifying the organization's network security appliances.

**ATT&CK mapping rationale:** The path classes identify network security products rather than generic software, supporting T1590.006 when one source probes multiple appliance-specific resources. Exploitation attempts should be mapped separately.

**Telemetry requirements:** A Web Session parser must retain the original source, URL path, destination hostname, method, response detail, and user agent before any reverse proxy rewrites remove vendor-specific paths.

**Surface note:** This conditional hunt observes only direct contact with monitored appliances. It overlaps active scanning unless triage confirms appliance-discovery semantics, and it cannot see identification through third-party scan databases or certificate records.

#### KQL hunting starter:

```kql
let Lookback = 1d;
_Im_WebSession(starttime=ago(Lookback))
| where TimeGenerated >= ago(Lookback)
| where isnotempty(SrcIpAddr) and isnotempty(Url)
| where HttpRequestMethod in~ ("GET", "HEAD")
| where ipv4_is_private(SrcIpAddr) == false
| extend ParsedUrl = parse_url(Url),
    DestinationHost = tolower(coalesce(tostring(HttpHost), tostring(DstFQDN), tostring(DstHostname)))
| where isnotempty(DestinationHost)
| extend UrlPath = tolower(iff(isnotempty(tostring(ParsedUrl.Path)),
    tostring(ParsedUrl.Path), tostring(split(Url, "?")[0])))
| extend ProbeClass = case(
    UrlPath contains "/remote/login" or UrlPath contains "/remote/fgt_lang", "fortinet-login",
    UrlPath contains "/api/v2/monitor/system/status", "fortinet-status-api",
    UrlPath contains "/dana-na/auth/", "ivanti-login",
    UrlPath contains "/dana-cached/", "ivanti-static-assets",
    UrlPath contains "/vpn/index.html" or UrlPath contains "/logon/logonpoint/", "citrix-gateway-login",
    UrlPath contains "/global-protect/login.esp" or UrlPath contains "/ssl-vpn/login.esp", "palo-alto-vpn-login",
    UrlPath contains "/sonicui/7/login" or UrlPath endswith "/auth.html", "sonicwall-login",
    UrlPath contains "/api/sonicos/", "sonicwall-api",
    UrlPath contains "/+cscoe+/logon.html" or UrlPath contains "/+webvpn+/index.html", "cisco-webvpn-login",
    "")
| where isnotempty(ProbeClass)
| extend ApplianceFamily = tostring(split(ProbeClass, "-")[0])
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    Requests=count(), ProbeClasses=dcount(ProbeClass), Paths=dcount(UrlPath),
    RepresentativeUrl=take_any(Url),
    Families=make_set(ApplianceFamily, 10),
    ProbeSamples=make_set(ProbeClass, 15),
    UrlSamples=make_set(Url, 30),
    Methods=make_set(HttpRequestMethod, 10),
    ResultDetails=make_set(EventResultDetails, 10),
    UserAgents=make_set(HttpUserAgent, 10)
    by SrcIpAddr, DestinationHost, TimeBucket=bin(TimeGenerated, 30m)
| where Requests >= 5 and ProbeClasses >= 2 and Paths >= 2
| project TimeGenerated=LastSeen, FirstSeen, TimeBucket, SrcIpAddr,
    DestinationHost, RepresentativeUrl, Requests, ProbeClasses, Paths,
    Families, ProbeSamples, UrlSamples, Methods, ResultDetails, UserAgents
| order by ProbeClasses desc, Paths desc, Requests desc
```

#### How it works:

The query classifies a bounded set of transparent vendor-specific gateway resources, then requires multiple probe classes and paths from one external source against one host in thirty minutes.

#### Operationalization:

- **Entity mappings:** Map `SrcIpAddr` to IP, `DestinationHost` to Host, and `RepresentativeUrl` to URL; use family, path, status, and user-agent samples as context.
- **Triage:** Verify targeted product and version, source reputation, response outcomes, approved scanner ownership, adjacent TLS or port reconnaissance, and any later authentication or exploit attempts.
- **Tuning and false positives:** Tailor paths to actual appliances and firmware, allowlist health monitoring and sanctioned assessment tools by stable identity, and avoid suppressing all traffic to a vendor login path.
- **Validation:** Request several harmless login and status resources from an approved external scanner against a lab appliance or reverse-proxy fixture and verify normalized paths.

#### Sources:

- [MITRE ATT&CK: T1590.006 Network Security Appliances](https://attack.mitre.org/techniques/T1590/006/)
- [Microsoft Learn: ASIM Web Session normalization schema](https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-web)
