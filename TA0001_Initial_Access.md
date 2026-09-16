# TA0001 - Initial Access

[[00_Master_KQL_Index|Back to the master KQL index]]

Initial Access covers behaviors used to gain an initial foothold in an enterprise environment. The hunts below focus on email delivery, exposed services, public-application exploitation, successful use of cloud or domain identities, and browser-originated execution. They provide procedure-level visibility only where the named connector and fields are present; no single query represents complete technique coverage.

Every example is a **Hunting starter** with status **Syntax reviewed; tenant validation required**. None is production-ready. Validate field population, identity baselines, mail flow, NAT behavior, approved remote access, thresholds, and entity mappings before converting a hunt into an analytics rule.

### [[T1566.001]] - Spearphishing Attachment — Inbound active-content attachment campaign

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0001-t1566-001-active-attachment-campaign
> tactic_id:: TA0001
> tactic:: Initial Access
> technique_id:: T1566.001
> technique_name:: Spearphishing Attachment
> query_name:: Inbound active-content attachment campaign
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Defender XDR email
> sentinel_tables:: EmailAttachmentInfo, EmailEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: TimeGenerated, NetworkMessageId, FileName, FileExtension, SHA256, DetectionMethods, EmailDirection, SenderFromAddress, SenderFromDomain, SenderIPv4, RecipientEmailAddress, Subject, DeliveryAction, ThreatTypes, IsFirstContact, AuthenticationDetails
> platforms:: Office Suite; SaaS
> entity_mapping:: Account=SenderFromAddress; Mailbox=RecipientEmailAddress; IP=SenderIPv4; File=FileName; FileHash=SHA256
> lookback:: 7 days
> schedule:: Every 1 hour over 7 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, phishing, attachment, Defender XDR

**Detection hypothesis:** An inbound message carrying script-capable, macro-capable, archive, shortcut, or disk-image content—especially from a first-contact sender or with a threat verdict—may be an initial-access spearphish.

**ATT&CK mapping rationale:** The message and attached file are direct delivery evidence for T1566.001. Execution or compromise must be established separately with endpoint and identity telemetry.

**Telemetry requirements:** Defender for Office 365 attachment and message records must be connected and joinable by `NetworkMessageId`.

**Surface note:** Password-protected archives and files hosted behind links can reduce attachment inspection and require URL or sandbox follow-up.

#### KQL hunting starter:

```kql
let mail_context =
    EmailEvents
    | where TimeGenerated >= ago(7d)
    | where EmailDirection =~ "Inbound"
    | project NetworkMessageId, MailTime=TimeGenerated, SenderFromAddress,
              SenderFromDomain, SenderIPv4, RecipientEmailAddress, Subject,
              DeliveryAction, MailThreatTypes=ThreatTypes, IsFirstContact,
              AuthenticationDetails;
EmailAttachmentInfo
| where TimeGenerated >= ago(7d)
| extend NormalizedExtension = tolower(FileExtension)
| where NormalizedExtension in ("docm", "xlsm", "pptm", "one", "lnk", "iso", "img", "vhd", "vhdx", "js", "jse", "vbs", "vbe", "hta", "chm", "zip", "rar", "7z")
| project NetworkMessageId, AttachmentTime=TimeGenerated, FileName,
          NormalizedExtension, SHA256, AttachmentThreatTypes=ThreatTypes,
          AttachmentDetections=DetectionMethods
| join kind=inner mail_context on NetworkMessageId
| where IsFirstContact == true
    or isnotempty(MailThreatTypes)
    or isnotempty(AttachmentThreatTypes)
| summarize FirstSeen=min(MailTime),
            LastSeen=max(MailTime),
            Messages=dcount(NetworkMessageId),
            Recipients=dcount(RecipientEmailAddress),
            RecipientSamples=make_set(RecipientEmailAddress, 20),
            Subjects=make_set(Subject, 10),
            SenderIPs=make_set(SenderIPv4, 10),
            FileNames=make_set(FileName, 20),
            Hashes=make_set(SHA256, 20),
            DeliveryActions=make_set(DeliveryAction, 10),
            ThreatVerdicts=make_set(strcat(MailThreatTypes, " ", AttachmentThreatTypes), 10),
            DetectionMethods=make_set(AttachmentDetections, 10),
            Authentication=make_set(AuthenticationDetails, 10)
    by SenderFromAddress, SenderFromDomain, NormalizedExtension
| extend TimeGenerated = LastSeen
| project TimeGenerated, FirstSeen, SenderFromAddress, SenderFromDomain,
          NormalizedExtension, Messages, Recipients, RecipientSamples,
          Subjects, SenderIPs, FileNames, Hashes, DeliveryActions,
          ThreatVerdicts, DetectionMethods, Authentication
| order by Recipients desc, Messages desc
```

#### How it works:

The hunt selects higher-risk attachment types, joins them to inbound message context, requires first-contact or threat evidence, and clusters related deliveries by sender and extension.

#### Operationalization:

- **Entity mappings:** Map sender and recipients to Account or Mailbox, sender IPs to IP, filenames to File, and SHA-256 values to FileHash.
- **Triage:** Inspect the complete message, attachment sandbox and signer results, macro or shortcut target, recipient interaction, and endpoint creation or execution events.
- **Tuning and false positives:** Expect legitimate archives, OneNote files, and macro-enabled business documents. Tune trusted senders with authentication and business context, not domain alone.
- **Validation:** Use a safe phishing simulation attachment and verify both tables correlate and preserve the delivery action.

#### Sources:

- [MITRE ATT&CK: T1566.001 Spearphishing Attachment](https://attack.mitre.org/techniques/T1566/001/)
- [Microsoft Learn: EmailAttachmentInfo table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/emailattachmentinfo)
- [Microsoft Learn: EmailEvents table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/emailevents)

### [[T1566.002]] - Spearphishing Link — First-contact or authentication-failing link campaign

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0001-t1566-002-first-contact-link-campaign
> tactic_id:: TA0001
> tactic:: Initial Access
> technique_id:: T1566.002
> technique_name:: Spearphishing Link
> query_name:: First-contact or authentication-failing link campaign
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Defender XDR email
> sentinel_tables:: EmailUrlInfo, EmailEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: TimeGenerated, NetworkMessageId, Url, UrlDomain, EmailDirection, SenderFromAddress, SenderFromDomain, SenderIPv4, RecipientEmailAddress, Subject, DeliveryAction, ThreatTypes, IsFirstContact, AuthenticationDetails
> platforms:: Office Suite; SaaS
> entity_mapping:: Account=SenderFromAddress; Mailbox=RecipientEmailAddress; IP=SenderIPv4; URL=Url; DNS=UrlDomain
> lookback:: 7 days
> schedule:: Every 1 hour over 7 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, phishing, URL, Defender XDR

**Detection hypothesis:** Inbound messages from a first-contact sender, with failed mail authentication or an existing threat verdict, and carrying the same URL domain to several recipients may be a spearphishing-link campaign.

**ATT&CK mapping rationale:** The email-to-URL relationship is direct delivery evidence for T1566.002. A click, credential capture, or code execution is a separate behavior.

**Telemetry requirements:** Defender email event and URL extraction tables must share populated `NetworkMessageId` values.

**Surface note:** Link rewriting, redirects, QR codes, and attachment-contained links may require Safe Links, image analysis, or downstream web telemetry.

#### KQL hunting starter:

```kql
let mail_context =
    EmailEvents
    | where TimeGenerated >= ago(7d)
    | where EmailDirection =~ "Inbound" and UrlCount > 0
    | where IsFirstContact == true
        or isnotempty(ThreatTypes)
        or AuthenticationDetails contains "fail"
    | project NetworkMessageId, MailTime=TimeGenerated, SenderFromAddress,
              SenderFromDomain, SenderIPv4, RecipientEmailAddress, Subject,
              DeliveryAction, ThreatTypes, IsFirstContact, AuthenticationDetails;
EmailUrlInfo
| where TimeGenerated >= ago(7d)
| where isnotempty(Url) and isnotempty(UrlDomain)
| project NetworkMessageId, UrlTime=TimeGenerated, Url, UrlDomain=tolower(UrlDomain)
| join kind=inner mail_context on NetworkMessageId
| summarize FirstSeen=min(MailTime),
            LastSeen=max(MailTime),
            Messages=dcount(NetworkMessageId),
            Recipients=dcount(RecipientEmailAddress),
            RecipientSamples=make_set(RecipientEmailAddress, 20),
            UrlSamples=make_set(Url, 10),
            Subjects=make_set(Subject, 10),
            SenderIPs=make_set(SenderIPv4, 10),
            DeliveryActions=make_set(DeliveryAction, 10),
            ThreatVerdicts=make_set(ThreatTypes, 10),
            Authentication=make_set(AuthenticationDetails, 10)
    by SenderFromAddress, SenderFromDomain, UrlDomain
| where Recipients >= 3 or Messages >= 3
| extend TimeGenerated = LastSeen
| project TimeGenerated, FirstSeen, SenderFromAddress, SenderFromDomain,
          UrlDomain, Messages, Recipients, RecipientSamples, UrlSamples,
          Subjects, SenderIPs, DeliveryActions, ThreatVerdicts, Authentication
| order by Recipients desc, Messages desc
```

#### How it works:

The query narrows inbound link-bearing mail to first-contact, threat-tagged, or authentication-failing messages, joins extracted URLs, and summarizes campaign breadth by sender and destination domain.

#### Operationalization:

- **Entity mappings:** Map sender and recipients to Account or Mailbox, sender IPs to IP, `UrlDomain` to DNS, and URL samples to URL.
- **Triage:** Inspect redirect chains and landing pages safely, domain age, sender authentication, lookalike branding, delivery state, and click or sign-in activity.
- **Tuning and false positives:** Expect legitimate new senders and bulk campaigns. Suppress authenticated business senders narrowly and retain URL-domain review.
- **Validation:** Deliver a benign simulated link campaign to test recipients and verify URL extraction, authentication details, and message joins.

#### Sources:

- [MITRE ATT&CK: T1566.002 Spearphishing Link](https://attack.mitre.org/techniques/T1566/002/)
- [Microsoft Learn: EmailUrlInfo table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/emailurlinfo)
- [Microsoft Learn: EmailEvents table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/emailevents)

### [[T1566.003]] - Spearphishing via Service — New public-mail sender targets a role cluster

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0001-t1566-003-public-mail-role-targeting
> tactic_id:: TA0001
> tactic:: Initial Access
> technique_id:: T1566.003
> technique_name:: Spearphishing via Service
> query_name:: New public-mail sender targets a role cluster
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Defender XDR email
> sentinel_tables:: EmailEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: TimeGenerated, NetworkMessageId, EmailDirection, IsFirstContact, SenderFromAddress, SenderFromDomain, SenderIPv4, RecipientEmailAddress, Subject, UrlCount, AttachmentCount, DeliveryAction, ThreatTypes, AuthenticationDetails
> platforms:: Office Suite; SaaS
> entity_mapping:: Account=SenderFromAddress; Mailbox=RecipientEmailAddress; IP=SenderIPv4
> lookback:: 7 days
> schedule:: Every 1 hour over 7 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Low
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, phishing via service, public mail, contextual

**Detection hypothesis:** A first-contact account on a public email service reaching several employees with repeated subjects and links or attachments may represent spearphishing delivered through a third-party service.

**ATT&CK mapping rationale:** The public service and targeted delivery can support T1566.003, but email service use is common and the message content must establish the social-engineering intent.

**Telemetry requirements:** Defender email events must preserve first-contact status, sender domain, subject, recipient, and content counts.

**Surface note:** Messaging platforms outside connected email and cloud-app telemetry remain unseen. This hunt covers only service-delivered mail represented in `EmailEvents`.

#### KQL hunting starter:

```kql
EmailEvents
| where TimeGenerated >= ago(7d)
| where EmailDirection =~ "Inbound" and IsFirstContact == true
| where SenderFromDomain in~ ("gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "proton.me", "protonmail.com", "icloud.com")
| where UrlCount > 0 or AttachmentCount > 0 or isnotempty(ThreatTypes)
| summarize FirstSeen=min(TimeGenerated),
            LastSeen=max(TimeGenerated),
            Messages=dcount(NetworkMessageId),
            Recipients=dcount(RecipientEmailAddress),
            RecipientSamples=make_set(RecipientEmailAddress, 20),
            Subjects=make_set(Subject, 10),
            SenderIPs=make_set(SenderIPv4, 10),
            TotalUrls=sum(UrlCount),
            TotalAttachments=sum(AttachmentCount),
            DeliveryActions=make_set(DeliveryAction, 10),
            ThreatVerdicts=make_set(ThreatTypes, 10),
            Authentication=make_set(AuthenticationDetails, 10)
    by SenderFromAddress, SenderFromDomain
| where Recipients >= 4 and Messages >= 2
| extend TimeGenerated = LastSeen
| project TimeGenerated, FirstSeen, SenderFromAddress, SenderFromDomain,
          Messages, Recipients, RecipientSamples, Subjects, SenderIPs,
          TotalUrls, TotalAttachments, DeliveryActions, ThreatVerdicts, Authentication
| order by Recipients desc, Messages desc
```

#### How it works:

The query selects first-contact messages from common public-mail domains with payload-like content, then groups sender activity to expose repeated delivery across several recipients.

#### Operationalization:

- **Entity mappings:** Map `SenderFromAddress` and recipients to Account or Mailbox and sender IPs to IP.
- **Triage:** Read message content, validate sender identity and reply-to, inspect links and attachments, assess recipient role targeting, and review authentication results.
- **Tuning and false positives:** Recruiting, customer, vendor, and community messages are expected. Tune recurring verified senders rather than excluding whole providers.
- **Validation:** Send a safe multi-recipient simulation from a new public-mail test account and confirm first-contact behavior.

#### Sources:

- [MITRE ATT&CK: T1566.003 Spearphishing via Service](https://attack.mitre.org/techniques/T1566/003/)
- [Microsoft Learn: EmailEvents table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/emailevents)

### [[T1190]] - Exploit Public-Facing Application — Exploit-shaped web requests at the perimeter

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0001-t1190-exploit-shaped-web-request
> tactic_id:: TA0001
> tactic:: Initial Access
> technique_id:: T1190
> technique_name:: Exploit Public-Facing Application
> query_name:: Exploit-shaped web requests at the perimeter
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); public web perimeter
> sentinel_tables:: CommonSecurityLog
> asim_schemas:: Web Session when available
> data_connectors:: CEF via AMA from WAF, reverse proxy, IDS, or IPS
> required_columns:: TimeGenerated, SourceIP, DestinationIP, DestinationHostName, DestinationPort, RequestURL, RequestMethod, DeviceAction, Activity, Message
> platforms:: IaaS; SaaS; Network Devices
> entity_mapping:: IP=SourceIP; IP=DestinationIP; Host=DestinationHostName; URL=RequestURL
> lookback:: 1 day
> schedule:: Every 15 minutes over 1 hour
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, public-facing application, exploit, WAF

**Detection hypothesis:** Requests carrying traversal, command-injection, JNDI, shell, or suspicious interpreter strings may represent attempts to exploit an internet-facing application.

**ATT&CK mapping rationale:** The request payload is procedure-level evidence for T1190. It does not establish successful exploitation; server, endpoint, and application evidence must confirm impact.

**Telemetry requirements:** A WAF or proxy must map the original URL and method to CEF and preserve relevant detection detail in `Activity` or `Message`.

**Surface note:** URL decoding and request-body visibility vary by product. Encoded, body-only, and encrypted payloads can evade this generic hunt.

#### KQL hunting starter:

```kql
CommonSecurityLog
| where TimeGenerated >= ago(1d)
| where isnotempty(SourceIP) and isnotempty(RequestURL)
| extend RequestEvidence = tolower(strcat(RequestURL, " ", Activity, " ", Message)),
         Target = iff(isnotempty(DestinationHostName), DestinationHostName, DestinationIP)
| where RequestEvidence contains "../"
    or RequestEvidence contains "%2e%2e"
    or RequestEvidence contains "jndi:ldap"
    or RequestEvidence contains "/bin/sh"
    or RequestEvidence contains "cmd.exe"
    or RequestEvidence contains "powershell"
    or RequestEvidence contains "${jndi"
    or RequestEvidence contains "wget%20"
    or RequestEvidence contains "curl%20"
| summarize Requests=count(),
            FirstSeen=min(TimeGenerated),
            LastSeen=max(TimeGenerated),
            UrlSamples=make_set(RequestURL, 20),
            Methods=make_set(RequestMethod, 10),
            Actions=make_set(DeviceAction, 10),
            Activities=make_set(Activity, 10)
    by SourceIP, DestinationIP, Target, DestinationPort
| extend TimeGenerated = LastSeen
| project TimeGenerated, FirstSeen, SourceIP, DestinationIP, Target,
          DestinationPort, Requests, UrlSamples, Methods, Actions, Activities
| order by Requests desc
```

#### How it works:

The query creates a normalized evidence string from request, activity, and message fields, matches a short explainable set of exploit-shaped patterns, and groups activity by source and public target.

#### Operationalization:

- **Entity mappings:** Map source and destination to IP, hostname-valued `Target` to Host, and URL samples to URL.
- **Triage:** Inspect the full decoded request and response, WAF disposition, application logs, process creation, file changes, and outbound network activity after the request.
- **Tuning and false positives:** Security testing and strings embedded in benign parameters can match. Allowlist sanctioned scanners and tune patterns to hosted technologies.
- **Validation:** Exercise safe test payloads against a nonproduction WAF target and verify decoding, field mapping, and source attribution.

#### Sources:

- [MITRE ATT&CK: T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
- [Microsoft Learn: CommonSecurityLog table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/commonsecuritylog)

### [[T1133]] - External Remote Services — First-seen public source reaches an allowed remote service

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0001-t1133-first-seen-remote-service
> tactic_id:: TA0001
> tactic:: Initial Access
> technique_id:: T1133
> technique_name:: External Remote Services
> query_name:: First-seen public source reaches an allowed remote service
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); remote-access perimeter
> sentinel_tables:: CommonSecurityLog
> asim_schemas:: Network Session
> data_connectors:: CEF via AMA from VPN, firewall, secure access gateway, or remote-access appliance
> required_columns:: TimeGenerated, SourceIP, SourceUserName, DestinationIP, DestinationHostName, DestinationPort, ApplicationProtocol, DeviceAction, Activity
> platforms:: Network Devices; Windows; Linux; macOS
> entity_mapping:: IP=SourceIP; Account=SourceUserName; IP=DestinationIP; Host=DestinationHostName
> lookback:: 14 days baseline plus 1 day active
> schedule:: Every 1 hour over 14 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, remote services, first seen, perimeter

**Detection hypothesis:** An allowed connection from a public source not seen with the same target service during the previous two weeks may represent initial access through VPN, SSH, RDP, or another remote service.

**ATT&CK mapping rationale:** A permitted session to an externally reachable management or remote-access service is direct evidence relevant to T1133, but legitimacy depends on identity and business context.

**Telemetry requirements:** The gateway must preserve original source IP, action, destination, port, and ideally authenticated user. Normalize vendor-specific allow values before scheduling.

**Surface note:** Port 443 hosts many unrelated services. `ApplicationProtocol`, `Activity`, and appliance identity should be used to restrict this hunt to actual remote-access surfaces.

#### KQL hunting starter:

```kql
let historical_sessions =
    CommonSecurityLog
    | where TimeGenerated between (ago(14d) .. ago(1d))
    | where DeviceAction in~ ("allow", "allowed", "accept", "accepted", "success")
    | where DestinationPort in (22, 443, 1194, 3389, 8443)
    | where isnotempty(SourceIP) and ipv4_is_private(SourceIP) == false
    | distinct SourceIP, DestinationIP, DestinationPort;
CommonSecurityLog
| where TimeGenerated >= ago(1d)
| where DeviceAction in~ ("allow", "allowed", "accept", "accepted", "success")
| where DestinationPort in (22, 443, 1194, 3389, 8443)
| where isnotempty(SourceIP) and ipv4_is_private(SourceIP) == false
| join kind=leftanti historical_sessions on SourceIP, DestinationIP, DestinationPort
| summarize FirstSeen=min(TimeGenerated),
            LastSeen=max(TimeGenerated),
            Sessions=count(),
            Users=make_set(SourceUserName, 10),
            TargetHosts=make_set(DestinationHostName, 10),
            Protocols=make_set(ApplicationProtocol, 10),
            Activities=make_set(Activity, 10)
    by SourceIP, DestinationIP, DestinationPort, DeviceAction
| extend TimeGenerated = LastSeen
| project TimeGenerated, FirstSeen, SourceIP, DestinationIP, DestinationPort,
          DeviceAction, Sessions, Users, TargetHosts, Protocols, Activities
| order by Sessions desc
```

#### How it works:

The query learns allowed source/target/port combinations from a 13-day baseline, removes them from the latest day, and summarizes new public-source sessions with user and protocol context.

#### Operationalization:

- **Entity mappings:** Map `SourceIP` and `DestinationIP` to IP, user samples to Account, and target hosts to Host.
- **Triage:** Confirm authentication, MFA, device posture, VPN assignment, session duration, commands or child processes, and source reputation.
- **Tuning and false positives:** Mobile workers, travel, ISP rotation, and disaster-recovery tests are expected. Separate each remote-access product and normalize action values.
- **Validation:** Establish an approved session from a new test egress IP and verify the exact allow action, user, and destination fields.

#### Sources:

- [MITRE ATT&CK: T1133 External Remote Services](https://attack.mitre.org/techniques/T1133/)
- [Microsoft Learn: CommonSecurityLog table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/commonsecuritylog)

### [[T1078.004]] - Cloud Accounts — Novel source for a risky successful cloud sign-in

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0001-t1078-004-novel-risky-cloud-signin
> tactic_id:: TA0001
> tactic:: Initial Access
> technique_id:: T1078.004
> technique_name:: Cloud Accounts
> query_name:: Novel source for a risky successful cloud sign-in
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Entra ID
> sentinel_tables:: SigninLogs
> asim_schemas:: Authentication when normalized as an alternative
> data_connectors:: Microsoft Entra ID; Microsoft Entra ID Protection recommended
> required_columns:: TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, ClientAppUsed, ResultType, RiskLevelDuringSignIn, RiskState, ConditionalAccessStatus, AuthenticationRequirement, Location, LocationDetails, DeviceDetail
> platforms:: Identity Provider; SaaS; IaaS
> entity_mapping:: Account=UserPrincipalName; IP=IPAddress
> lookback:: 14 days baseline plus 1 day active
> schedule:: Every 1 hour over 14 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, valid accounts, cloud account, Entra ID

**Detection hypothesis:** A successful medium- or high-risk sign-in from a source not used by that account in the previous two weeks can indicate initial access with stolen cloud credentials.

**ATT&CK mapping rationale:** Successful authentication with a valid cloud identity directly supports T1078.004. Risk and novelty prioritize review but do not prove credential theft.

**Telemetry requirements:** Entra sign-in logs require adequate history and risk enrichment. Workload identity and noninteractive sign-ins need companion tables if they are in scope.

**Surface note:** This query covers interactive `SigninLogs`; service principals, managed identities, and noninteractive user sessions require separate schema-aware hunts.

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
            Clients=make_set(ClientAppUsed, 10),
            RiskLevels=make_set(RiskLevelDuringSignIn, 5),
            RiskStates=make_set(RiskState, 5),
            ConditionalAccess=make_set(ConditionalAccessStatus, 5),
            AuthRequirements=make_set(AuthenticationRequirement, 5),
            Locations=make_set(Location, 10),
            LocationDetail=make_set(tostring(LocationDetails), 5),
            Devices=make_set(tostring(DeviceDetail), 5)
    by UserPrincipalName, IPAddress
| extend TimeGenerated = LastSeen
| project TimeGenerated, FirstSeen, UserPrincipalName, IPAddress, SignIns,
          Applications, Clients, RiskLevels, RiskStates, ConditionalAccess,
          AuthRequirements, Locations, LocationDetail, Devices
| order by SignIns desc
```

#### How it works:

The query removes account/IP pairs seen in the historical period from recent successful sign-ins and retains only medium- or high-risk novel sources with application, authentication, and device context.

#### Operationalization:

- **Entity mappings:** Map `UserPrincipalName` to Account and `IPAddress` to IP.
- **Triage:** Review risk detections, MFA claims, device registration, session activity, mailbox and audit actions, IP reputation, and whether the user confirms the sign-in.
- **Tuning and false positives:** Travel, mobile carriers, VPNs, and proxy changes are common. Prefer device and session correlation over broad IP allowlists.
- **Validation:** Exercise a permitted test account from a novel egress in a lab tenant or validate against known historical risky sign-ins.

#### Sources:

- [MITRE ATT&CK: T1078.004 Cloud Accounts](https://attack.mitre.org/techniques/T1078/004/)
- [Microsoft Learn: SigninLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs)

### [[T1078.002]] - Domain Accounts — New source performs remote domain logon

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0001-t1078-002-new-remote-domain-logon
> tactic_id:: TA0001
> tactic:: Initial Access
> technique_id:: T1078.002
> technique_name:: Domain Accounts
> query_name:: New source performs remote domain logon
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Windows Security logs
> sentinel_tables:: SecurityEvent
> asim_schemas:: Authentication when normalized as an alternative
> data_connectors:: Windows Security Events via AMA
> required_columns:: TimeGenerated, EventID, Computer, TargetUserName, IpAddress, LogonType, AuthenticationPackageName, WorkstationName
> platforms:: Windows
> entity_mapping:: Account=TargetUserName; IP=IpAddress; Host=Computer; Host=WorkstationName
> lookback:: 14 days baseline plus 1 day active
> schedule:: Every 1 hour over 14 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, valid accounts, domain account, Windows logon

**Detection hypothesis:** A domain user authenticating successfully through a remote-interactive or network logon from a source never seen for that account may indicate initial access with valid credentials.

**ATT&CK mapping rationale:** Windows event 4624 shows successful use of a domain identity, which directly supports T1078.002. Initial Access depends on the target's exposure and session context.

**Telemetry requirements:** Domain controllers and relevant servers must collect successful logon events with source IP and logon type through AMA.

**Surface note:** Network logon type 3 is broad. Remote-interactive type 10 is usually more specific, but both require service and host context.

#### KQL hunting starter:

```kql
let historical_sources =
    SecurityEvent
    | where TimeGenerated between (ago(14d) .. ago(1d))
    | where EventID == 4624 and LogonType in (3, 10)
    | where isnotempty(TargetUserName) and isnotempty(IpAddress)
    | where TargetUserName !endswith "$"
    | distinct TargetUserName, IpAddress;
SecurityEvent
| where TimeGenerated >= ago(1d)
| where EventID == 4624 and LogonType in (3, 10)
| where isnotempty(TargetUserName) and isnotempty(IpAddress)
| where TargetUserName !endswith "$"
| join kind=leftanti historical_sources on TargetUserName, IpAddress
| summarize FirstSeen=min(TimeGenerated),
            LastSeen=max(TimeGenerated),
            Logons=count(),
            Targets=make_set(Computer, 20),
            Workstations=make_set(WorkstationName, 10),
            LogonTypes=make_set(LogonType, 5),
            AuthPackages=make_set(AuthenticationPackageName, 10)
    by TargetUserName, IpAddress
| extend TimeGenerated = LastSeen
| project TimeGenerated, FirstSeen, TargetUserName, IpAddress, Logons,
          Targets, Workstations, LogonTypes, AuthPackages
| order by Logons desc
```

#### How it works:

The hunt learns historical account/source pairs for successful remote-capable logon types, removes them from recent events, and summarizes the new source's targets and authentication packages.

#### Operationalization:

- **Entity mappings:** Map `TargetUserName` to Account, `IpAddress` to IP, and target/workstation values to Host.
- **Triage:** Identify the exposed service, confirm user activity, review preceding failures, source ownership, Kerberos or NTLM behavior, process creation, and lateral movement.
- **Tuning and false positives:** VPN address changes, jump hosts, help-desk access, and load-balanced services are expected. Baseline service accounts separately.
- **Validation:** Perform an authorized remote logon from a new test source and confirm the event arrives with the intended account and IP fields.

#### Sources:

- [MITRE ATT&CK: T1078.002 Domain Accounts](https://attack.mitre.org/techniques/T1078/002/)
- [Microsoft Learn: SecurityEvent table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent)

### [[T1189]] - Drive-by Compromise — Browser spawns an execution proxy or script host

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0001-t1189-browser-execution-proxy
> tactic_id:: TA0001
> tactic:: Initial Access
> technique_id:: T1189
> technique_name:: Drive-by Compromise
> query_name:: Browser spawns an execution proxy or script host
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Defender XDR endpoint
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: TimeGenerated, DeviceId, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, ProcessId, SHA1, SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessId
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA256
> lookback:: 7 days
> schedule:: Every 1 hour over 7 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, drive-by compromise, browser child process, endpoint

**Detection hypothesis:** A browser directly creating a script host, command interpreter, or system-binary execution proxy may indicate code execution after malicious web content or a browser exploit.

**ATT&CK mapping rationale:** Browser-originated execution is useful evidence for T1189 when correlated to a visited site or exploit. Downloads intentionally opened by the user can produce similar process trees.

**Telemetry requirements:** Defender for Endpoint must record process creation, initiating process, command line, account, and hash fields.

**Surface note:** This hunt focuses on Windows browsers and immediate child processes. Browser subprocess indirection or macOS/Linux drive-by behavior requires platform-specific variants.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where TimeGenerated >= ago(7d)
| where InitiatingProcessFileName in~ ("chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe", "brave.exe", "opera.exe")
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "msiexec.exe")
| summarize FirstSeen=min(TimeGenerated),
            LastSeen=max(TimeGenerated),
            Executions=count(),
            Commands=make_set(ProcessCommandLine, 20),
            ProcessIds=make_set(ProcessId, 20),
            ParentCommands=make_set(InitiatingProcessCommandLine, 10),
            ParentProcessIds=make_set(InitiatingProcessId, 10),
            SHA1Values=make_set(SHA1, 10),
            SHA256Values=make_set(SHA256, 10)
    by DeviceId, DeviceName, AccountName, InitiatingProcessFileName, FileName, FolderPath
| extend TimeGenerated = LastSeen
| project TimeGenerated, FirstSeen, DeviceId, DeviceName, AccountName,
          InitiatingProcessFileName, FileName, FolderPath, Executions,
          Commands, ProcessIds, ParentCommands, ParentProcessIds,
          SHA1Values, SHA256Values
| order by Executions desc
```

#### How it works:

The query filters recent process events to browser parents and a focused set of script hosts, interpreters, installers, and signed execution proxies, then preserves command and hash context.

#### Operationalization:

- **Entity mappings:** Map `DeviceName` to Host, `AccountName` to Account, `FileName` to Process, and hashes to FileHash.
- **Triage:** Reconstruct the full process tree, identify browser URL and download history, check file origin and signer, inspect network connections, and determine whether the user initiated the action.
- **Tuning and false positives:** Browser-installed enterprise applications, helper tools, and user-triggered downloads can match. Tune by verified command line, signer, and parent chain.
- **Validation:** Launch a harmless test script through a browser-mediated workflow in a lab and confirm parent/child telemetry and timing.

#### Sources:

- [MITRE ATT&CK: T1189 Drive-by Compromise](https://attack.mitre.org/techniques/T1189/)
- [Microsoft Learn: DeviceProcessEvents table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceprocessevents)

### [[T1199]] - Trusted Relationship — First-seen successful cross-tenant application access

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0001-t1199-first-cross-tenant-access
> tactic_id:: TA0001
> tactic:: Initial Access
> technique_id:: T1199
> technique_name:: Trusted Relationship
> query_name:: First-seen successful cross-tenant application access
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Entra ID
> sentinel_tables:: SigninLogs
> asim_schemas:: Authentication when normalized as an alternative
> data_connectors:: Microsoft Entra ID
> required_columns:: TimeGenerated, UserPrincipalName, IPAddress, ResultType, AppId, AppDisplayName, HomeTenantId, ResourceTenantId, CrossTenantAccessType, UserType, ConditionalAccessStatus, AuthenticationRequirement, RiskLevelDuringSignIn, DeviceDetail
> platforms:: Identity Provider; SaaS; IaaS
> entity_mapping:: Account=UserPrincipalName; IP=IPAddress; CloudApplication=ApplicationSamples
> lookback:: 14 days baseline plus 1 day active
> schedule:: Every 1 hour over 14 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, trusted relationship, cross tenant, Entra ID, conditional

**Detection hypothesis:** A successful cross-tenant identity accessing an application through a home-tenant, user, and application relationship not observed in the previous two weeks may represent initial access through a compromised partner or service-provider trust.

**ATT&CK mapping rationale:** Cross-tenant authentication demonstrates use of an established identity trust and supports T1199 when the partner relationship enabled access. It does not establish that the home tenant, partner account, or relationship was compromised.

**Telemetry requirements:** Entra interactive sign-in logs must preserve home and resource tenant IDs, cross-tenant access type, result, account, source, and application context.

**Surface note:** This query does not cover noninteractive user, service-principal, or managed-identity tables. New guests and legitimate partner onboarding are expected and require sponsor and entitlement context.

#### KQL hunting starter:

```kql
let historical_relationships =
    SigninLogs
    | where TimeGenerated between (ago(14d) .. ago(1d))
    | where ResultType == "0"
    | where (isnotempty(HomeTenantId) and isnotempty(ResourceTenantId) and HomeTenantId != ResourceTenantId)
        or (isnotempty(CrossTenantAccessType) and tolower(CrossTenantAccessType) != "none")
    | where isnotempty(UserPrincipalName) and isnotempty(AppId)
    | distinct HomeTenantId, ResourceTenantId, UserPrincipalName, AppId;
SigninLogs
| where TimeGenerated >= ago(1d)
| where ResultType == "0"
| where (isnotempty(HomeTenantId) and isnotempty(ResourceTenantId) and HomeTenantId != ResourceTenantId)
    or (isnotempty(CrossTenantAccessType) and tolower(CrossTenantAccessType) != "none")
| where isnotempty(UserPrincipalName) and isnotempty(AppId)
| join kind=leftanti historical_relationships on HomeTenantId, ResourceTenantId, UserPrincipalName, AppId
| summarize FirstSeen=min(TimeGenerated),
            LastSeen=max(TimeGenerated),
            SignIns=count(),
            ApplicationCount=dcount(AppId),
            ApplicationSamples=make_set(strcat(AppDisplayName, " [", AppId, "]"), 10),
            CrossTenantTypes=make_set(CrossTenantAccessType, 10),
            UserTypes=make_set(UserType, 5),
            ConditionalAccess=make_set(ConditionalAccessStatus, 5),
            AuthRequirements=make_set(AuthenticationRequirement, 5),
            RiskLevels=make_set(RiskLevelDuringSignIn, 5),
            Devices=make_set(tostring(DeviceDetail), 5)
    by UserPrincipalName, IPAddress, HomeTenantId, ResourceTenantId
| extend TimeGenerated = LastSeen
| project TimeGenerated, FirstSeen, UserPrincipalName, IPAddress, HomeTenantId,
          ResourceTenantId, SignIns, ApplicationCount, ApplicationSamples,
          CrossTenantTypes, UserTypes, ConditionalAccess, AuthRequirements,
          RiskLevels, Devices
| order by ApplicationCount desc, SignIns desc
```

#### How it works:

The query learns successful home-tenant, user, and application triples from the historical period, removes them from recent cross-tenant sign-ins, and preserves trust, policy, risk, and device context.

#### Operationalization:

- **Entity mappings:** Map `UserPrincipalName` to Account, `IPAddress` to IP, and application samples to the tenant's cloud-application entity convention.
- **Triage:** Validate the home tenant, sponsor and entitlement, cross-tenant access policy, MFA and Conditional Access claims, source IP, device, application sensitivity, and post-authentication actions.
- **Tuning and false positives:** Approved partners, consultants, support providers, mergers, and newly assigned applications are common. Baseline stable tenant and application IDs rather than display names or IP alone.
- **Validation:** Use a permitted partner test identity to access a newly assigned lab application and verify home/resource tenant and cross-tenant fields before scheduling.

#### Sources:

- [MITRE ATT&CK: T1199 Trusted Relationship](https://attack.mitre.org/techniques/T1199/)
- [Microsoft Learn: SigninLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs)

### [[T1200]] - Hardware Additions — First-seen plug-and-play hardware on an endpoint

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0001-t1200-first-seen-pnp-hardware
> tactic_id:: TA0001
> tactic:: Initial Access
> technique_id:: T1200
> technique_name:: Hardware Additions
> query_name:: First-seen plug-and-play hardware on an endpoint
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, AdditionalFields, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=Accounts
> lookback:: 30 days baseline plus 1 day active
> schedule:: Interactive hunt only; externalize baseline/state and bound the active window before custom-detection conversion
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, hardware addition, plug and play, Defender XDR, conditional telemetry

**Detection hypothesis:** Plug-and-play hardware whose instance identifier has not appeared on the endpoint in the prior month may represent an unauthorized network, input, storage, or emulation device used to establish access.

**ATT&CK mapping rationale:** A `PnpDeviceConnected` event directly records hardware attachment and supports T1200 when investigation confirms that the device enabled initial access. Attachment by itself does not establish malicious purpose.

**Telemetry requirements:** Defender for Endpoint must emit `PnpDeviceConnected` events and the tenant-specific `AdditionalFields` payload must expose a stable device instance, class, and description.

**Surface note:** This Advanced Hunting query uses native `Timestamp`. Additional-field property names and supported hardware classes vary by Windows and Defender version; the parsing must be tested against local rows.

#### KQL hunting starter:

```kql
let historical_hardware =
    DeviceEvents
    | where Timestamp between (ago(30d) .. ago(1d))
    | where ActionType == "PnpDeviceConnected"
    | extend Details=parse_json(AdditionalFields)
    | extend InstanceId=tostring(Details.DeviceInstanceId),
             ReportedDeviceId=tostring(Details.DeviceId),
             SerialNumber=tostring(Details.SerialNumber)
    | extend HardwareKey=iff(isnotempty(InstanceId), InstanceId,
                         iff(isnotempty(ReportedDeviceId), ReportedDeviceId, SerialNumber))
    | where isnotempty(HardwareKey)
    | distinct DeviceId, HardwareKey;
DeviceEvents
| where Timestamp >= ago(1d)
| where ActionType == "PnpDeviceConnected"
| extend Details=parse_json(AdditionalFields)
| extend InstanceId=tostring(Details.DeviceInstanceId),
         ReportedDeviceId=tostring(Details.DeviceId),
         SerialNumber=tostring(Details.SerialNumber),
         DeviceClass=tostring(Details.ClassName),
         DeviceDescription=tostring(Details.DeviceDescription),
         VendorIds=tostring(Details.VendorIds),
         ProductName=tostring(Details.ProductName)
| extend HardwareKey=iff(isnotempty(InstanceId), InstanceId,
                     iff(isnotempty(ReportedDeviceId), ReportedDeviceId, SerialNumber))
| where isnotempty(HardwareKey)
| join kind=leftanti historical_hardware on DeviceId, HardwareKey
| summarize FirstSeen=min(Timestamp),
            LastSeen=max(Timestamp),
            Connections=count(),
            HardwareClasses=make_set(DeviceClass, 10),
            Descriptions=make_set(DeviceDescription, 10),
            Vendors=make_set(VendorIds, 10),
            Products=make_set(ProductName, 10),
            Accounts=make_set(InitiatingProcessAccountName, 10),
            InitiatingProcesses=make_set(InitiatingProcessFileName, 10),
            InitiatingCommands=make_set(InitiatingProcessCommandLine, 10),
            ReportIds=make_set(ReportId, 20)
    by DeviceId, DeviceName, HardwareKey
| project Timestamp=LastSeen, FirstSeen, DeviceId, DeviceName, HardwareKey,
          Connections, HardwareClasses, Descriptions, Vendors, Products,
          Accounts, InitiatingProcesses, InitiatingCommands, ReportIds
| order by Timestamp desc
```

#### How it works:

The hunt derives the best available stable hardware key from Defender's dynamic payload, removes device/hardware pairs seen in the previous month, and summarizes newly connected hardware with class and process context.

#### Operationalization:

- **Entity mappings:** Map `DeviceName` to Host and populated values in `Accounts` to Account; preserve `HardwareKey` as an investigation identifier.
- **Triage:** Identify physical custody, USB and PnP class, vendor/product/serial, approved inventory, new network interfaces, file or process activity, and authentication after attachment.
- **Tuning and false positives:** Docks, headsets, keyboards, phones, smart cards, driver updates, and field-service devices are common. Baseline by hardware class and managed inventory rather than globally suppressing one device description.
- **Validation:** Attach an approved test device to a monitored lab endpoint and confirm the action type, dynamic property names, stable key, and 30-day baseline behavior.

#### Sources:

- [MITRE ATT&CK: T1200 Hardware Additions](https://attack.mitre.org/techniques/T1200/)
- [Microsoft Learn: DeviceEvents advanced hunting table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceevents-table)
- [Microsoft Learn: Device control walkthroughs and PnpDeviceConnected fields](https://learn.microsoft.com/en-us/defender-endpoint/device-control-walkthroughs)

### [[T1669]] - Wi-Fi Networks — First-seen manual or weakly protected wireless network

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0001-t1669-new-weak-wifi-network
> tactic_id:: TA0001
> tactic:: Initial Access
> technique_id:: T1669
> technique_name:: Wi-Fi Networks
> query_name:: First-seen manual or weakly protected wireless network
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Windows WLAN event logs
> sentinel_tables:: WindowsEvent
> asim_schemas:: None
> data_connectors:: Azure Monitor Agent data collection rule for Microsoft-Windows-WLAN-AutoConfig/Operational
> required_columns:: TimeGenerated, Provider, Channel, EventID, Computer, EventData, RawEventData, SystemUserId
> platforms:: Windows
> entity_mapping:: Host=Computer
> lookback:: 30 days baseline plus 1 day active
> schedule:: Interactive hunt; reduce the baseline to 14d or externalize it before scheduled-rule use
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, Wi-Fi, WLAN AutoConfig, WindowsEvent, conditional telemetry

**Detection hypothesis:** A managed endpoint successfully connecting to a previously unseen wireless network through a manual or weakly protected profile can indicate initial access through an unauthorized or adversary-controlled access point.

**ATT&CK mapping rationale:** A successful WLAN connection is direct evidence of network attachment relevant to T1669. It does not prove that the network was malicious or that initial access succeeded beyond connectivity.

**Telemetry requirements:** A Windows-event DCR must collect the `Microsoft-Windows-WLAN-AutoConfig/Operational` channel into `WindowsEvent`, including successful connection event 8001 and parsed event data.

**Surface note:** WLAN event data names and authentication strings vary by Windows build and driver. Evil twins reusing an approved SSID may require BSSID or certificate telemetry that event 8001 does not always expose.

#### KQL hunting starter:

```kql
let historical_networks =
    WindowsEvent
    | where TimeGenerated between (ago(30d) .. ago(1d))
    | where Provider =~ "Microsoft-Windows-WLAN-AutoConfig" and EventID == 8001
    | extend SSID=coalesce(tostring(EventData.SSID), tostring(EventData.ProfileName))
    | where isnotempty(SSID)
    | distinct Computer, SSID;
WindowsEvent
| where TimeGenerated >= ago(1d)
| where Provider =~ "Microsoft-Windows-WLAN-AutoConfig" and EventID == 8001
| extend SSID=coalesce(tostring(EventData.SSID), tostring(EventData.ProfileName)),
         ProfileName=tostring(EventData.ProfileName),
         AuthenticationAlgorithm=tostring(EventData.AuthenticationAlgorithm),
         CipherAlgorithm=tostring(EventData.CipherAlgorithm),
         ConnectionMode=tostring(EventData.ConnectionMode),
         InterfaceDescription=tostring(EventData.InterfaceDescription)
| where isnotempty(SSID)
| where AuthenticationAlgorithm in~ ("Open", "None", "Shared Key", "WEP")
    or CipherAlgorithm in~ ("None", "WEP")
    or tolower(ConnectionMode) contains "manual"
| join kind=leftanti historical_networks on Computer, SSID
| summarize FirstSeen=min(TimeGenerated),
            LastSeen=max(TimeGenerated),
            Connections=count(),
            Profiles=make_set(ProfileName, 10),
            Authentication=make_set(AuthenticationAlgorithm, 10),
            Ciphers=make_set(CipherAlgorithm, 10),
            Modes=make_set(ConnectionMode, 10),
            Interfaces=make_set(InterfaceDescription, 10),
            Users=make_set(SystemUserId, 10),
            RawSamples=make_set(RawEventData, 5)
    by Computer, SSID
| extend TimeGenerated = LastSeen
| project TimeGenerated, FirstSeen, Computer, SSID, Connections, Profiles,
          Authentication, Ciphers, Modes, Interfaces, Users, RawSamples
| order by TimeGenerated desc
```

#### How it works:

The query learns endpoint/SSID pairs from the historical period, selects recent successful connections with manual or weak authentication/cipher context, and removes previously observed pairs.

#### Operationalization:

- **Entity mappings:** Map `Computer` to Host and retain `SSID`, profile, interface, and user values for investigation.
- **Triage:** Confirm endpoint location and custody, approved wireless inventory, authentication and cipher, interface, profile creation time, BSSID or access-point certificate if available, and activity following connection.
- **Tuning and false positives:** Guest Wi-Fi, travel, captive portals, labs, field work, and manually configured corporate networks are common. Maintain an approved SSID/authentication inventory while accounting for SSID spoofing.
- **Validation:** Connect a lab endpoint to an approved test WLAN, verify provider, channel, event ID, event-data names, and weak/manual string values before using the hunt operationally.

#### Sources:

- [MITRE ATT&CK: T1669 Wi-Fi Networks](https://attack.mitre.org/techniques/T1669/)
- [Microsoft Learn: WindowsEvent table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/windowsevent)
- [Microsoft Learn: Collect Windows events with Azure Monitor Agent](https://learn.microsoft.com/en-us/azure/azure-monitor/vm/data-collection-windows-events)

### [[T1566.004]] - Spearphishing Voice — Reported Teams call followed by a novel successful sign-in

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0001-t1566-004-reported-call-novel-signin
> tactic_id:: TA0001
> tactic:: Initial Access
> technique_id:: T1566.004
> technique_name:: Spearphishing Voice
> query_name:: Reported Teams call followed by a novel successful sign-in
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Microsoft Teams audit; Microsoft Entra ID
> sentinel_tables:: OfficeActivity, SigninLogs
> asim_schemas:: None
> data_connectors:: Microsoft 365; Office 365 Teams; Microsoft Entra ID
> required_columns:: TimeGenerated, Operation, UserId, ExtraProperties, UserPrincipalName, IPAddress, ResultType, AppDisplayName, ClientAppUsed, RiskLevelDuringSignIn, ConditionalAccessStatus, AuthenticationRequirement, DeviceDetail
> platforms:: Office Suite; Identity Provider; SaaS
> entity_mapping:: Account=UserPrincipalName; IP=IPAddress
> lookback:: 14 days baseline plus 1 day active
> schedule:: Every 1 hour over 14 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, vishing, Teams, novel sign-in, conditional telemetry

**Detection hypothesis:** A user-reported Teams call temporally associated with a successful sign-in from an IP not previously used by that account can indicate voice phishing that obtained credentials or induced an authentication action.

**ATT&CK mapping rationale:** The combination of a structured call report and novel successful authentication supports T1566.004 as an initial-access chain. Neither event alone establishes that the call was spearphishing or caused the sign-in.

**Telemetry requirements:** Teams user-concern audit events and Entra interactive sign-ins must be connected, and `OfficeActivity.UserId` must normalize to the same user principal name as `SigninLogs.UserPrincipalName`. The connector must preserve the documented `SubmissionId` and JSON-encoded `ReportMetadata` fields as `ExtraProperties` key/value elements.

**Surface note:** Only reported Teams calls and interactive sign-ins are covered. PSTN/mobile calls, unreported vishing, noninteractive authentication, and delayed user reporting require other sources or wider tenant-specific timing.

#### KQL hunting starter:

```kql
let reported_calls =
    OfficeActivity
    | where TimeGenerated >= ago(1d)
    | where Operation =~ "CallReported"
    | mv-apply ExtraProperty = ExtraProperties on (
        summarize SubmissionId=take_anyif(tostring(ExtraProperty.Value),
                                          tostring(ExtraProperty.Key) =~ "SubmissionId"),
                  ReportMetadataText=take_anyif(tostring(ExtraProperty.Value),
                                                tostring(ExtraProperty.Key) =~ "ReportMetadata")
    )
    | where isnotempty(UserId) and isnotempty(ReportMetadataText)
    | extend AccountKey=tolower(UserId),
             ReportMetadataHash=hash_sha256(ReportMetadataText)
    | project AccountKey, ReportTime=TimeGenerated, SubmissionId,
              ReportMetadataHash;
let historical_sources =
    SigninLogs
    | where TimeGenerated between (ago(14d) .. ago(1d))
    | where ResultType == "0"
    | where isnotempty(UserPrincipalName) and isnotempty(IPAddress)
    | extend AccountKey=tolower(UserPrincipalName)
    | distinct AccountKey, IPAddress;
let novel_signins =
    SigninLogs
    | where TimeGenerated >= ago(1d)
    | where ResultType == "0"
    | where isnotempty(UserPrincipalName) and isnotempty(IPAddress)
    | extend AccountKey=tolower(UserPrincipalName)
    | join kind=leftanti historical_sources on AccountKey, IPAddress
    | project AccountKey, UserPrincipalName, SignInTime=TimeGenerated, IPAddress,
              AppDisplayName, ClientAppUsed, RiskLevelDuringSignIn,
              ConditionalAccessStatus, AuthenticationRequirement,
              DeviceDetail=tostring(DeviceDetail);
reported_calls
| join kind=inner novel_signins on AccountKey
| where SignInTime >= ReportTime - 2h and SignInTime <= ReportTime + 12h
| summarize FirstReported=min(ReportTime),
            LastSignIn=max(SignInTime),
            SubmissionIds=make_set(SubmissionId, 10),
            MetadataFingerprints=make_set(ReportMetadataHash, 10),
            Applications=make_set(AppDisplayName, 10),
            Clients=make_set(ClientAppUsed, 10),
            RiskLevels=make_set(RiskLevelDuringSignIn, 5),
            ConditionalAccess=make_set(ConditionalAccessStatus, 5),
            AuthRequirements=make_set(AuthenticationRequirement, 5),
            Devices=make_set(DeviceDetail, 5)
    by UserPrincipalName, IPAddress
| extend TimeGenerated = LastSignIn
| project TimeGenerated, FirstReported, UserPrincipalName, IPAddress,
          SubmissionIds, MetadataFingerprints, Applications, Clients,
          RiskLevels, ConditionalAccess,
          AuthRequirements, Devices
| order by TimeGenerated desc
```

#### How it works:

The query extracts the documented concern fields from the connector's dynamic extra-property list, removes account/IP pairs seen in the historical sign-in baseline, and correlates novel successful sign-ins with the reporting account in a bounded window.

#### Operationalization:

- **Entity mappings:** Map `UserPrincipalName` to Account and `IPAddress` to IP.
- **Triage:** Contact the user out of band, review call participants and content, authentication details and MFA prompts, IP and device reputation, session activity, mailbox and cloud changes, and any disclosed information.
- **Tuning and false positives:** Help-desk calls, legitimate travel, VPN changes, mobile carriers, and reports unrelated to authentication can match. Tune by verified support channels, device identity, and call context rather than broad IP allowlists.
- **Validation:** Report a benign test call and perform an approved sign-in from a new lab egress, confirming `ExtraProperties` packing, identity normalization, timing, and historical source exclusion.

#### Sources:

- [MITRE ATT&CK: T1566.004 Spearphishing Voice](https://attack.mitre.org/techniques/T1566/004/)
- [Microsoft Learn: Microsoft 365 audit log activities for Teams](https://learn.microsoft.com/en-us/purview/audit-log-activities#teams-activities)
- [Microsoft Learn: OfficeActivity table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity)
- [Microsoft Learn: SigninLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs)
- [Microsoft Learn: Office 365 Management Activity API user-concern schema](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema#microsoft-teams-user-concern-schema)

### [[T1078.003]] - Local Accounts — New source performs a remote local-account logon

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0001-t1078-003-new-remote-local-logon
> tactic_id:: TA0001
> tactic:: Initial Access
> technique_id:: T1078.003
> technique_name:: Local Accounts
> query_name:: New source performs a remote local-account logon
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Windows Security logs; Microsoft Sentinel watchlists
> sentinel_tables:: SecurityEvent, Watchlist
> asim_schemas:: Authentication when normalized as an alternative
> data_connectors:: Windows Security Events via AMA; Microsoft Sentinel watchlists
> required_columns:: SecurityEvent.TimeGenerated, SecurityEvent.EventID, SecurityEvent.Computer, SecurityEvent.TargetAccount, SecurityEvent.TargetUserName, SecurityEvent.TargetDomainName, SecurityEvent.TargetSid, SecurityEvent.IpAddress, SecurityEvent.LogonType, SecurityEvent.AuthenticationPackageName, SecurityEvent.WorkstationName, InternetFacingWindowsHosts.SearchKey, InternetFacingWindowsHosts.ExposedService, InternetFacingWindowsHosts.PublicEndpoint
> platforms:: Windows
> entity_mapping:: Account=TargetAccount; IP=IpAddress; Host=PrimaryComputer
> lookback:: 14 days baseline plus 90 minutes active
> schedule:: Every 1 hour; 14-day baseline with a 90-minute active window
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, valid accounts, local account, initial access, internet-facing host, public IPv4, Windows

**Detection hypothesis:** A successful network or remote-interactive logon from a globally routable IPv4 source to an explicitly inventoried internet-facing Windows host, using an account local to that host from a source not previously observed for the account and host, may indicate initial access with local credentials.

**ATT&CK mapping rationale:** Windows event 4624 records successful account use, and matching `TargetDomainName` to the reporting computer's short name distinguishes a local account for T1078.003. Exact membership in the internet-facing-host inventory plus a globally routable source supplies the Initial Access context that an internal remote logon alone would not establish.

**Telemetry requirements:** Relevant servers must collect successful logon events with target domain, source IP, logon type, and authentication package through AMA. The `InternetFacingWindowsHosts` watchlist must store the exact lowercased `SecurityEvent.Computer` value in `SearchKey`, with the exposed service and public endpoint recorded for triage.

**Surface note:** Local/domain discrimination depends on Windows naming semantics. The public-source test is IPv4-only and explicitly removes non-global ranges; IPv6 and access relayed through VPN, RD Gateway, reverse proxy, or NAT require the corresponding edge authentication or network logs rather than direct `IpAddress` interpretation.

#### KQL hunting starter:

```kql
let Baseline = 14d;
let ActiveWindow = 90m;
let NonPublicIPv4Ranges = dynamic([
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
    "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"
]);
let internet_facing_hosts =
    _GetWatchlist("InternetFacingWindowsHosts")
    | extend ComputerKey = tolower(tostring(SearchKey)),
        ExposedService = tostring(ExposedService),
        PublicEndpoint = tostring(PublicEndpoint)
    | where isnotempty(ComputerKey)
    | summarize ExposedService=take_any(ExposedService),
        PublicEndpoint=take_any(PublicEndpoint) by ComputerKey;
let historical_sources =
    SecurityEvent
    | where TimeGenerated between (ago(Baseline) .. ago(ActiveWindow))
    | where EventID == 4624 and LogonType in (3, 10)
    | extend HostShortName = tostring(split(Computer, ".")[0]),
        ComputerKey = tolower(Computer),
        TargetAccount = coalesce(TargetAccount,
            strcat(TargetDomainName, "\\", TargetUserName))
    | where TargetDomainName =~ HostShortName
    | where isnotempty(TargetUserName) and isnotempty(IpAddress)
    | where isnotnull(parse_ipv4(IpAddress))
    | where ipv4_is_in_any_range(IpAddress, NonPublicIPv4Ranges) == false
    | join kind=inner internet_facing_hosts on ComputerKey
    | extend AccountKey = tolower(TargetAccount)
    | distinct AccountKey, Computer, IpAddress;
SecurityEvent
| where TimeGenerated >= ago(ActiveWindow)
| where EventID == 4624 and LogonType in (3, 10)
| extend HostShortName = tostring(split(Computer, ".")[0]),
    ComputerKey = tolower(Computer),
    TargetAccount = coalesce(TargetAccount,
        strcat(TargetDomainName, "\\", TargetUserName))
| where TargetDomainName =~ HostShortName
| where isnotempty(TargetUserName) and isnotempty(IpAddress)
| where isnotnull(parse_ipv4(IpAddress))
| where ipv4_is_in_any_range(IpAddress, NonPublicIPv4Ranges) == false
| join kind=inner internet_facing_hosts on ComputerKey
| extend AccountKey = tolower(TargetAccount)
| join kind=leftanti historical_sources on AccountKey, Computer, IpAddress
| extend RepresentativeHostContext = pack(
    "Computer", Computer,
    "ExposedService", ExposedService,
    "PublicEndpoint", PublicEndpoint)
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    Logons=count(), TargetCount=dcount(Computer),
    RepresentativeHostContext=take_any(RepresentativeHostContext),
    ComputerSamples=make_set(Computer, 20),
    WorkstationSamples=make_set(WorkstationName, 10),
    LogonTypes=make_set(LogonType, 5),
    AuthPackages=make_set(AuthenticationPackageName, 10),
    TargetSids=make_set(TargetSid, 10)
    by TargetAccount, TargetUserName, TargetDomainName, IpAddress
| extend PrimaryComputer=tostring(RepresentativeHostContext.Computer),
    ExposedService=tostring(RepresentativeHostContext.ExposedService),
    PublicEndpoint=tostring(RepresentativeHostContext.PublicEndpoint)
| project TimeGenerated=LastSeen, FirstSeen, TargetAccount, TargetUserName,
    TargetDomainName, IpAddress, PrimaryComputer, ExposedService,
    PublicEndpoint, Logons, TargetCount, ComputerSamples, WorkstationSamples,
    LogonTypes, AuthPackages, TargetSids
| order by TargetCount desc, Logons desc
```

#### How it works:

The query identifies local accounts from the target-domain/host relationship, restricts both baseline and active events to exact internet-facing inventory matches and globally routable IPv4 sources, removes historical account/host/source triples, and summarizes new public sources during the ninety-minute active window.

#### Operationalization:

- **Entity mappings:** Map the scalar `TargetAccount`, public `IpAddress`, and coherent representative `PrimaryComputer`; retain exposed-service, public-endpoint, workstation, authentication-package, and SID context.
- **Triage:** Confirm that the public endpoint and event source describe the same connection path, validate account ownership and password management, inspect preceding failures, source ownership, logon-session processes, privilege, persistence, and later movement.
- **Tuning and false positives:** Maintain the internet-facing inventory exactly, including decommissioning and hostname changes. Baseline approved public administration, managed support, break-glass, deployment, and shared local-administrator workflows by account, source, service, and maintenance window.
- **Validation:** Add an exact lab host to the watchlist, perform an approved network or RDP logon with a lab local account from a globally routable test source, and verify host, public-source, local-account, and historical-exclusion logic.

#### Sources:

- [MITRE ATT&CK: T1078.003 Local Accounts](https://attack.mitre.org/techniques/T1078/003/)
- [Microsoft Learn: Windows security event 4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)
- [Microsoft Learn: SecurityEvent table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent)
- [Microsoft Learn: Use watchlists in Microsoft Sentinel queries](https://learn.microsoft.com/en-us/azure/sentinel/watchlists-queries)
- [Microsoft Learn: ipv4_is_in_any_range()](https://learn.microsoft.com/en-us/kusto/query/ipv4-is-in-any-range-function)

### [[T1078.001]] - Default Accounts — New remote source uses an inventoried default account

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0001-t1078-001-default-account-remote-logon
> tactic_id:: TA0001
> tactic:: Initial Access
> technique_id:: T1078.001
> technique_name:: Default Accounts
> query_name:: New remote source uses an inventoried default account
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); Windows Security logs; Microsoft Sentinel watchlists
> sentinel_tables:: SecurityEvent, Watchlist
> asim_schemas:: Authentication when normalized as an alternative
> data_connectors:: Windows Security Events via AMA; Microsoft Sentinel watchlists
> required_columns:: SecurityEvent.TimeGenerated, SecurityEvent.EventID, SecurityEvent.Computer, SecurityEvent.TargetAccount, SecurityEvent.TargetUserName, SecurityEvent.TargetDomainName, SecurityEvent.TargetSid, SecurityEvent.IpAddress, SecurityEvent.LogonType, SecurityEvent.AuthenticationPackageName, InternetFacingWindowsHosts.SearchKey, InternetFacingWindowsHosts.ExposedService, InternetFacingWindowsHosts.PublicEndpoint, DefaultAccounts.AssetComputer, DefaultAccounts.AccountName, DefaultAccounts.ProductName, DefaultAccounts.ExpectedService
> platforms:: Windows
> entity_mapping:: Account=TargetAccount; IP=IpAddress; Host=PrimaryComputer
> lookback:: 14 days baseline plus 90 minutes active
> schedule:: Every 1 hour; 14-day baseline with a 90-minute active window
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, valid accounts, default account, initial access, exact asset inventory, public IPv4, watchlist, remote logon

**Detection hypothesis:** A successful remote-capable logon from a globally routable IPv4 source to an exact internet-facing Windows asset/account pair inventoried as vendor-, product-, or organization-default may indicate initial access using credentials for that default account.

**ATT&CK mapping rationale:** The asset-scoped watchlist supplies the defining default-account property, while Windows event 4624 proves successful use on that exact host. Independent exact membership in the internet-facing-host inventory plus a globally routable source supplies the Initial Access context, avoiding generic-name matches and internal lateral-logon ambiguity.

**Telemetry requirements:** The `DefaultAccounts` watchlist must contain the exact `SecurityEvent.Computer` value in `AssetComputer` and exact target username in `AccountName`, with product and expected service context. `InternetFacingWindowsHosts.SearchKey` must independently contain the exact lowercased computer value. Successful Windows logons must include account, target, source IPv4, and logon type.

**Surface note:** This hunt establishes use of an account that is default for the exact inventoried asset; it does not establish that the current password is factory-default. IPv6 and connections relayed through VPN, RD Gateway, reverse proxy, or NAT require edge telemetry rather than direct source-IP interpretation.

#### KQL hunting starter:

```kql
let Baseline = 14d;
let ActiveWindow = 90m;
let NonPublicIPv4Ranges = dynamic([
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
    "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"
]);
let internet_facing_hosts =
    _GetWatchlist("InternetFacingWindowsHosts")
    | extend ComputerKey = tolower(tostring(SearchKey)),
        InventoryExposedService = tostring(ExposedService),
        PublicEndpoint = tostring(PublicEndpoint)
    | where isnotempty(ComputerKey)
    | summarize InventoryExposedService=take_any(InventoryExposedService),
        PublicEndpoint=take_any(PublicEndpoint) by ComputerKey;
let default_accounts =
    _GetWatchlist("DefaultAccounts")
    | extend ComputerKey = tolower(tostring(AssetComputer)),
        DefaultAccountName = tolower(tostring(AccountName)),
        ProductName = tostring(ProductName),
        ExpectedService = tostring(ExpectedService)
    | where isnotempty(ComputerKey) and isnotempty(DefaultAccountName)
    | summarize ProductName=take_any(ProductName),
        ExpectedService=take_any(ExpectedService)
        by ComputerKey, DefaultAccountName;
let historical_sources =
    SecurityEvent
    | where TimeGenerated between (ago(Baseline) .. ago(ActiveWindow))
    | where EventID == 4624 and LogonType in (3, 10)
    | where isnotempty(TargetUserName) and isnotempty(IpAddress)
    | where isnotnull(parse_ipv4(IpAddress))
    | where ipv4_is_in_any_range(IpAddress, NonPublicIPv4Ranges) == false
    | extend ComputerKey = tolower(Computer),
        DefaultAccountName = tolower(TargetUserName),
        TargetAccount = coalesce(TargetAccount,
            strcat(TargetDomainName, "\\", TargetUserName))
    | join kind=inner internet_facing_hosts on ComputerKey
    | join kind=inner default_accounts on ComputerKey, DefaultAccountName
    | distinct TargetAccount, Computer, IpAddress;
SecurityEvent
| where TimeGenerated >= ago(ActiveWindow)
| where EventID == 4624 and LogonType in (3, 10)
| where isnotempty(TargetUserName) and isnotempty(IpAddress)
| where isnotnull(parse_ipv4(IpAddress))
| where ipv4_is_in_any_range(IpAddress, NonPublicIPv4Ranges) == false
| extend ComputerKey = tolower(Computer),
    DefaultAccountName = tolower(TargetUserName),
    TargetAccount = coalesce(TargetAccount,
        strcat(TargetDomainName, "\\", TargetUserName))
| join kind=inner internet_facing_hosts on ComputerKey
| join kind=inner default_accounts on ComputerKey, DefaultAccountName
| join kind=leftanti historical_sources on TargetAccount, Computer, IpAddress
| extend RepresentativeHostContext = pack(
    "Computer", Computer,
    "InventoryExposedService", InventoryExposedService,
    "PublicEndpoint", PublicEndpoint,
    "ProductName", ProductName,
    "ExpectedService", ExpectedService)
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    Logons=count(), TargetCount=dcount(Computer),
    RepresentativeHostContext=take_any(RepresentativeHostContext),
    ComputerSamples=make_set(Computer, 20),
    LogonTypes=make_set(LogonType, 5),
    AuthPackages=make_set(AuthenticationPackageName, 10),
    TargetSids=make_set(TargetSid, 10)
    by TargetAccount, TargetUserName, TargetDomainName, IpAddress
| extend PrimaryComputer=tostring(RepresentativeHostContext.Computer),
    InventoryExposedService=tostring(RepresentativeHostContext.InventoryExposedService),
    PublicEndpoint=tostring(RepresentativeHostContext.PublicEndpoint),
    ProductName=tostring(RepresentativeHostContext.ProductName),
    ExpectedService=tostring(RepresentativeHostContext.ExpectedService)
| project TimeGenerated=LastSeen, FirstSeen, TargetAccount, TargetUserName,
    TargetDomainName, IpAddress, PrimaryComputer, ProductName,
    ExpectedService, InventoryExposedService, PublicEndpoint, Logons,
    TargetCount, ComputerSamples, LogonTypes, AuthPackages, TargetSids
| order by TargetCount desc, Logons desc
```

#### How it works:

The query requires exact host membership in the internet-facing inventory, an exact asset/account pair in the default-account inventory, and a globally routable IPv4 source. It then removes account/host/source combinations seen during the historical baseline and preserves product, service, endpoint, and authentication context for recent novel use.

#### Operationalization:

- **Entity mappings:** Map the scalar account, public source IP, and coherent representative host; retain exact product, expected service, public endpoint, logon-type, authentication-package, and SID context.
- **Triage:** Confirm inventory accuracy, account enablement and password-management state, public endpoint and connection path, source ownership, session processes, privilege, and other assets exposing the same product or credential pattern.
- **Tuning and false positives:** Scope every row to an exact asset/account pair and remove renamed, disabled, decommissioned, or no-longer-exposed entries promptly. Baseline vendor support, public administration, health checks, recovery, and maintenance workflows by source and schedule.
- **Validation:** Add an exact lab host/account pair to both watchlists, perform an approved remote logon from a globally routable test source, and confirm asset/account, public-source, and historical-exclusion logic.

#### Sources:

- [MITRE ATT&CK: T1078.001 Default Accounts](https://attack.mitre.org/techniques/T1078/001/)
- [Microsoft Learn: Windows security event 4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)
- [Microsoft Learn: SecurityEvent table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent)
- [Microsoft Learn: Use watchlists in Microsoft Sentinel queries](https://learn.microsoft.com/en-us/azure/sentinel/watchlists-queries)
- [Microsoft Learn: ipv4_is_in_any_range()](https://learn.microsoft.com/en-us/kusto/query/ipv4-is-in-any-range-function)

### [[T1091]] - Replication Through Removable Media — Same executable runs from one USB drive on multiple devices

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0001-t1091-usb-executable-cross-device
> tactic_id:: TA0001
> tactic:: Initial Access
> technique_id:: T1091
> technique_name:: Replication Through Removable Media
> query_name:: Same executable runs from one USB drive on multiple devices
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceEvents, DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: DeviceEvents.Timestamp, DeviceEvents.DeviceId, DeviceEvents.DeviceName, DeviceEvents.ActionType, DeviceEvents.AdditionalFields, DeviceProcessEvents.Timestamp, DeviceProcessEvents.DeviceId, DeviceProcessEvents.DeviceName, DeviceProcessEvents.ProcessUniqueId, DeviceProcessEvents.FileName, DeviceProcessEvents.FolderPath, DeviceProcessEvents.SHA1, DeviceProcessEvents.ProcessCommandLine, DeviceProcessEvents.AccountDomain, DeviceProcessEvents.AccountName
> platforms:: Windows
> entity_mapping:: Host=PrimaryDeviceName; Account=PrimaryAccount; FileHash=SHA1
> lookback:: 7 days
> schedule:: Daily over 7 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, removable media, USB, cross-device execution, MDE

**Detection hypothesis:** The same executable hash running directly from the most recently mounted instance of a removable drive with the same reported serial number on multiple endpoints may represent malware delivered or propagated through removable media.

**ATT&CK mapping rationale:** Correlating the reported drive identity, mounted drive letter, executable hash, and cross-device execution provides strong supporting evidence for T1091 beyond generic USB use. Execution alone does not prove that malware copied itself to the media, so the hunt remains Medium confidence unless file-write, autorun, shortcut, or other propagation evidence is added during triage.

**Telemetry requirements:** Defender for Endpoint must emit `UsbDriveMounted` events with `DriveLetter` and `SerialNumber` in `AdditionalFields`, and process events must preserve executable folder and SHA-1.

**Surface note:** USB metadata population varies by hardware, driver, and sensor version. Empty serials and processes without a unique process identifier are excluded, but generic, cloned, or reused serials are not automatically distinguishable and require tenant tuning. Execution after copying the file to a fixed disk requires separate file-provenance correlation.

#### KQL hunting starter:

```kql
let Lookback = 7d;
let usb_mounts =
    DeviceEvents
    | where Timestamp >= ago(Lookback)
    | where ActionType == "UsbDriveMounted"
    | extend UsbProperties = parse_json(AdditionalFields)
    | extend DriveLetter = toupper(tostring(UsbProperties.DriveLetter)),
        SerialNumber = tostring(UsbProperties.SerialNumber),
        ProductName = tostring(UsbProperties.ProductName),
        Manufacturer = tostring(UsbProperties.Manufacturer)
    | where isnotempty(DriveLetter) and isnotempty(SerialNumber)
    | project DeviceId, DeviceName, MountTime=Timestamp, DriveLetter,
        SerialNumber, ProductName, Manufacturer;
let removable_executions =
    DeviceProcessEvents
    | where Timestamp >= ago(Lookback)
    | where isnotempty(ProcessUniqueId) and isnotempty(FolderPath)
        and isnotempty(SHA1)
    | extend ProcessDrive = toupper(substring(FolderPath, 0, 2)),
        Account = iff(isnotempty(AccountDomain),
            strcat(AccountDomain, "\\", AccountName), AccountName)
    | project DeviceId, ProcessUniqueId, ProcessTime=Timestamp, ProcessDrive,
        FileName, FolderPath, SHA1, ProcessCommandLine, Account;
usb_mounts
| join kind=inner removable_executions on DeviceId
| where ProcessTime >= MountTime and ProcessTime <= MountTime + 12h
| where ProcessDrive == DriveLetter
| summarize arg_max(MountTime, *) by DeviceId, ProcessUniqueId
| extend RepresentativeContext = pack(
    "DeviceId", DeviceId,
    "DeviceName", DeviceName,
    "Account", Account)
| summarize FirstExecution=min(ProcessTime), LastExecution=max(ProcessTime),
    DeviceCount=dcount(DeviceId), Executions=count(),
    RepresentativeContext=take_any(RepresentativeContext),
    DeviceSamples=make_set(DeviceName, 20),
    PathSamples=make_set(FolderPath, 20),
    CommandSamples=make_set(ProcessCommandLine, 20),
    AccountSamples=make_set(Account, 20),
    ProductSamples=make_set(ProductName, 10),
    ManufacturerSamples=make_set(Manufacturer, 10)
    by SerialNumber, SHA1, FileName
| where DeviceCount >= 2
| extend PrimaryDeviceId=tostring(RepresentativeContext.DeviceId),
    PrimaryDeviceName=tostring(RepresentativeContext.DeviceName),
    PrimaryAccount=tostring(RepresentativeContext.Account)
| project Timestamp=LastExecution, FirstExecution, SerialNumber, SHA1,
    FileName, PrimaryDeviceId, PrimaryDeviceName, PrimaryAccount,
    DeviceCount, Executions, DeviceSamples, PathSamples, CommandSamples,
    AccountSamples, ProductSamples, ManufacturerSamples
| order by DeviceCount desc, Executions desc
```

#### How it works:

The query parses the documented USB mount payload, forms candidate same-device and same-drive associations, and retains only the latest preceding mount for each unique process. It then requires the same reported drive serial and executable hash to appear on at least two devices.

#### Operationalization:

- **Entity mappings:** Map the scalar representative host, account, and SHA-1 from one packed source row; retain `PrimaryDeviceId` and bounded device, path, command, product, manufacturer, and account samples as custom details.
- **Triage:** Quarantine the media, validate serial uniqueness, inspect the file and signer, reconstruct media writes and execution on each host, identify autorun, LNK, or lure behavior, and look for fixed-disk copies and persistence.
- **Tuning and false positives:** Software installation media, incident-response kits, portable administration tools, and approved field-service drives can match. Maintain known generic or cloned serials and allowlist by immutable hash, signer, controlled serial, owner, and workflow.
- **Validation:** Execute a harmless signed test binary from one labeled lab USB device on two isolated test endpoints, include a second same-letter mount during testing, and confirm that each process is attributed only to its latest preceding mount.

#### Sources:

- [MITRE ATT&CK: T1091 Replication Through Removable Media](https://attack.mitre.org/techniques/T1091/)
- [Microsoft Learn: DeviceEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceevents-table)
- [Microsoft Learn: DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### [[T1195.002]] - Compromise Software Supply Chain — Novel suspicious child written by an exact inventoried updater and executed across devices

> [!metadata]+ Detection metadata
> query_id:: sentinel-ta0001-t1195-002-updater-signer-mismatch-fanout
> tactic_id:: TA0001
> tactic:: Initial Access
> technique_id:: T1195.002
> technique_name:: Compromise Software Supply Chain
> query_name:: Novel suspicious child written by an exact inventoried updater and executed across devices
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data); Microsoft Sentinel watchlist enrichment
> sentinel_tables:: DeviceFileEvents, DeviceProcessEvents, DeviceFileCertificateInfo, Watchlist
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR; Microsoft Sentinel watchlists
> required_columns:: DeviceFileEvents.Timestamp, DeviceFileEvents.DeviceId, DeviceFileEvents.DeviceName, DeviceFileEvents.ActionType, DeviceFileEvents.FileName, DeviceFileEvents.FolderPath, DeviceFileEvents.SHA1, DeviceFileEvents.InitiatingProcessSHA1, DeviceFileEvents.InitiatingProcessFolderPath, DeviceFileEvents.InitiatingProcessFileName, DeviceFileEvents.InitiatingProcessCommandLine, DeviceProcessEvents.Timestamp, DeviceProcessEvents.DeviceId, DeviceProcessEvents.DeviceName, DeviceProcessEvents.ProcessUniqueId, DeviceProcessEvents.FileName, DeviceProcessEvents.FolderPath, DeviceProcessEvents.SHA1, DeviceProcessEvents.ProcessCommandLine, DeviceProcessEvents.AccountUpn, DeviceFileCertificateInfo.Timestamp, DeviceFileCertificateInfo.DeviceId, DeviceFileCertificateInfo.SHA1, DeviceFileCertificateInfo.IsSigned, DeviceFileCertificateInfo.IsTrusted, DeviceFileCertificateInfo.Signer, DeviceFileCertificateInfo.SignerHash, DeviceFileCertificateInfo.Issuer, DeviceFileCertificateInfo.CertificateSerialNumber, TrustedSoftwareUpdaters.SearchKey, TrustedSoftwareUpdaters.ParentFolderPath, TrustedSoftwareUpdaters.AllowedChildSignerHash, TrustedSoftwareUpdaters.ProductName
> platforms:: Windows
> entity_mapping:: Host=PrimaryDeviceName; Account=PrimaryAccountUpn; FileHash=SHA1
> lookback:: 14 days baseline plus 1 day active
> schedule:: Daily over 14 days
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: Hunting starter, ATT&CK v19.2, software supply chain, exact updater identity, updater file write, first execution, signer hash mismatch, fan-out, watchlist, conditional telemetry

**Detection hypothesis:** An updater matched by exact parent SHA-1 and folder path that writes a previously unseen child hash which then executes on several devices with confirmed untrusted signing state or an exact signer-hash mismatch may indicate tampering in a software update or distribution chain.

**ATT&CK mapping rationale:** The query requires an exact inventoried updater identity, an updater-attributed file write or rename, subsequent execution of that same child hash on the same device, cross-device fan-out, and confirmed signature or trust-policy deviation. This chain is substantially more specific to T1195.002 than a generic updater parent/child relationship, but it remains conditional: local updater abuse or a faulty release can produce the same evidence, and upstream compromise is not proven by endpoint telemetry alone.

**Telemetry requirements:** Defender file, process, and file-certificate tables must cover the deployment population. Each `TrustedSoftwareUpdaters` row must store an exact parent SHA-1 in `SearchKey`, exact normalized parent folder in `ParentFolderPath`, and one exact allowed `DeviceFileCertificateInfo.SignerHash` in `AllowedChildSignerHash`; multiple rows may define signer rotation for the same parent identity.

**Surface note:** Missing certificate verification is classified separately and is not a trigger. First-party releases, approved signer rotations, catalog-signature behavior, updater self-updates, path changes, and deployment orchestration remain common alternatives. Hardware and dependency-only supply-chain paths are outside this hunt.

#### KQL hunting starter:

```kql
let Baseline = 14d;
let ActiveWindow = 1d;
let updater_inventory =
    _GetWatchlist("TrustedSoftwareUpdaters")
    | extend ParentSHA1 = tolower(tostring(SearchKey)),
        ParentFolderKey = tolower(tostring(ParentFolderPath)),
        AllowedChildSignerHash = tolower(tostring(AllowedChildSignerHash)),
        ProductName = tostring(ProductName)
    | where ParentSHA1 matches regex @"^[a-f0-9]{40}$"
        and isnotempty(ParentFolderKey)
        and isnotempty(AllowedChildSignerHash)
    | summarize AllowedChildSignerHashes=make_set(AllowedChildSignerHash, 50),
        ProductNames=make_set(ProductName, 20)
        by ParentSHA1, ParentFolderKey;
let known_children =
    DeviceFileEvents
    | where Timestamp between (ago(Baseline) .. ago(ActiveWindow))
    | where ActionType in~ ("FileCreated", "FileModified", "FileRenamed")
    | extend ParentSHA1 = tolower(InitiatingProcessSHA1),
        ParentFolderKey = tolower(InitiatingProcessFolderPath)
    | where isnotempty(SHA1)
    | join kind=inner updater_inventory on ParentSHA1, ParentFolderKey
    | distinct ParentSHA1, ParentFolderKey, SHA1;
let certificate_status =
    DeviceFileCertificateInfo
    | where Timestamp >= ago(Baseline)
    | where isnotempty(SHA1)
    | summarize arg_max(Timestamp, IsSigned, IsTrusted, Signer, SignerHash,
        Issuer, CertificateSerialNumber) by DeviceId, SHA1
    | project DeviceId, SHA1, CertificateObservedTime=Timestamp, IsSigned,
        IsTrusted, Signer, SignerHash, Issuer, CertificateSerialNumber;
let updater_writes =
    DeviceFileEvents
    | where Timestamp >= ago(ActiveWindow)
    | where ActionType in~ ("FileCreated", "FileModified", "FileRenamed")
    | extend ParentSHA1 = tolower(InitiatingProcessSHA1),
        ParentFolderKey = tolower(InitiatingProcessFolderPath)
    | where isnotempty(SHA1)
    | join kind=inner updater_inventory on ParentSHA1, ParentFolderKey
    | join kind=leftanti known_children on ParentSHA1, ParentFolderKey, SHA1
    | summarize arg_max(Timestamp, *)
        by DeviceId, SHA1, ParentSHA1, ParentFolderKey
    | project DeviceId, SHA1, WriteTime=Timestamp, DeviceName,
        WrittenFileName=FileName, WrittenFolderPath=FolderPath,
        UpdaterFileName=InitiatingProcessFileName,
        UpdaterCommandLine=InitiatingProcessCommandLine,
        ParentSHA1, ParentFolderKey, AllowedChildSignerHashes, ProductNames;
let child_executions =
    DeviceProcessEvents
    | where Timestamp >= ago(ActiveWindow)
    | where isnotempty(ProcessUniqueId) and isnotempty(SHA1)
    | project DeviceId, SHA1, ProcessUniqueId, ExecutionTime=Timestamp,
        ExecutionDeviceName=DeviceName, ExecutedFileName=FileName,
        ExecutedFolderPath=FolderPath, ProcessCommandLine, AccountUpn;
updater_writes
| join kind=inner child_executions on DeviceId, SHA1
| where ExecutionTime >= WriteTime and ExecutionTime <= WriteTime + 6h
| summarize arg_min(ExecutionTime, *)
    by DeviceId, ProcessUniqueId, SHA1, ParentSHA1, ParentFolderKey
| join kind=leftouter certificate_status on DeviceId, SHA1
| extend CertificateRecordPresent = isnotnull(CertificateObservedTime),
    SignerHashKey = tolower(SignerHash)
| extend ConfirmedUntrusted = CertificateRecordPresent
        and (IsSigned == false or IsTrusted == false),
    SignerMismatch = CertificateRecordPresent and IsSigned == true
        and isnotempty(SignerHashKey)
        and set_has_element(AllowedChildSignerHashes, SignerHashKey) == false,
    CertificateAssessment = case(
        CertificateRecordPresent == false, "MissingVerification",
        IsSigned == false, "ConfirmedUnsigned",
        IsTrusted == false, "ConfirmedUntrusted",
        isnotempty(SignerHashKey)
            and set_has_element(AllowedChildSignerHashes, SignerHashKey) == false,
            "UnexpectedSignerHash",
        IsSigned == true and IsTrusted == true,
            "ExpectedSignerAndTrust",
        "IndeterminateVerification")
| where ConfirmedUntrusted or SignerMismatch
| extend RepresentativeContext = pack(
    "DeviceId", DeviceId,
    "DeviceName", ExecutionDeviceName,
    "AccountUpn", AccountUpn)
| summarize FirstWrite=min(WriteTime), FirstExecution=min(ExecutionTime),
    LastExecution=max(ExecutionTime), DeviceCount=dcount(DeviceId),
    Executions=dcount(ProcessUniqueId),
    RepresentativeContext=take_any(RepresentativeContext),
    ProductNames=take_any(ProductNames),
    AllowedChildSignerHashes=take_any(AllowedChildSignerHashes),
    DeviceSamples=make_set(ExecutionDeviceName, 30),
    WrittenPathSamples=make_set(strcat(WrittenFolderPath, "\\", WrittenFileName), 20),
    ExecutedPathSamples=make_set(strcat(ExecutedFolderPath, "\\", ExecutedFileName), 20),
    CommandSamples=make_set(ProcessCommandLine, 20),
    UpdaterCommandSamples=make_set(UpdaterCommandLine, 20),
    UpdaterFileSamples=make_set(UpdaterFileName, 10)
    by SHA1, ParentSHA1, ParentFolderKey, CertificateAssessment,
        CertificateRecordPresent, ConfirmedUntrusted, SignerMismatch,
        IsSigned, IsTrusted, Signer, SignerHashKey, Issuer,
        CertificateSerialNumber
| where DeviceCount >= 3
| extend PrimaryDeviceId=tostring(RepresentativeContext.DeviceId),
    PrimaryDeviceName=tostring(RepresentativeContext.DeviceName),
    PrimaryAccountUpn=tostring(RepresentativeContext.AccountUpn)
| project Timestamp=LastExecution, FirstSeen=FirstWrite, FirstExecution,
    PrimaryDeviceId, PrimaryDeviceName, PrimaryAccountUpn, ParentSHA1,
    ParentFolderKey, SHA1, DeviceCount, Executions, ProductNames,
    AllowedChildSignerHashes, CertificateAssessment,
    CertificateRecordPresent, ConfirmedUntrusted, SignerMismatch, IsSigned,
    IsTrusted, Signer, SignerHash=SignerHashKey, Issuer, CertificateSerialNumber,
    DeviceSamples, WrittenPathSamples, ExecutedPathSamples, CommandSamples,
    UpdaterCommandSamples, UpdaterFileSamples
| order by DeviceCount desc, Executions desc
```

#### How it works:

The query aggregates exact allowed child-signer hashes for each exact updater SHA-1 and folder, avoiding one-row-per-signer duplication. It removes updater-written child hashes seen during the baseline, requires the same hash to execute on the writing device within six hours, evaluates the latest certificate state separately per device and hash, excludes missing-verification-only cases, and requires confirmed suspicious provenance on at least three devices.

#### Operationalization:

- **Entity mappings:** Map the representative host, account, and child SHA-1 from one packed execution row; retain `PrimaryDeviceId`, exact updater hash/path, allowed signer hashes, certificate assessment, written and executed paths, and command context as custom details.
- **Triage:** Verify release notes and package hashes with the publisher, confirm the updater hash and installation path, inspect package acquisition and network source, compare signer hashes and chains, identify the first write and execution, preserve artifacts, and review subsequent behavior and alerts.
- **Tuning and false positives:** Maintain immutable updater hashes, exact paths, and signer hashes through every approved release and signer rotation. Tune device fan-out by deployment ring. Treat `MissingVerification` as telemetry debt, not unsigned evidence; this starter deliberately excludes missing-only rows.
- **Validation:** On at least three isolated lab endpoints, run an exact inventoried updater fixture that writes and launches a new correctly signed child, then an unexpected-signer or unsigned fixture. Confirm exact parent matching, signer-set behavior, per-device certificate assessment, write-to-execution sequence, history, and thresholding.

#### Sources:

- [MITRE ATT&CK: T1195.002 Compromise Software Supply Chain](https://attack.mitre.org/techniques/T1195/002/)
- [Microsoft Learn: DeviceFileEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table)
- [Microsoft Learn: DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [Microsoft Learn: DeviceFileCertificateInfo table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefilecertificateinfo-table)
- [Microsoft Learn: Use watchlists in Microsoft Sentinel queries](https://learn.microsoft.com/en-us/azure/sentinel/watchlists-queries)
