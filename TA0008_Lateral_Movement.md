# TA0008 - Lateral Movement

[[00_Master_KQL_Index|← Master KQL Index]]

> Purpose: Behavior-based Microsoft Sentinel hunting starters for movement between systems and sessions, mapped to ATT&CK Enterprise v19.2. Coverage is selective rather than exhaustive; every query is syntax reviewed, requires the declared telemetry, and must be thresholded and validated in the target tenant before alerting use.

---

### [[T1021.001]] - Remote Desktop Protocol — One source reaching several hosts by RDP

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0008-t1021-001-rdp-source-fanout
> tactic_id:: TA0008
> tactic:: Lateral Movement
> technique_id:: T1021.001
> technique_name:: Remote Desktop Protocol
> query_name:: One source reaching several hosts by RDP
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data)
> sentinel_tables:: SecurityEvent
> asim_schemas:: None
> data_connectors:: Windows Security Events via AMA
> required_columns:: TimeGenerated, EventID, LogonType, IpAddress, Computer, Account
> platforms:: Windows
> entity_mapping:: IP=IpAddress; Host=TargetHosts; Account=Accounts
> lookback:: 24h
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Lateral_Movement, RDP

* Detection hypothesis: A source address opening successful Remote Desktop sessions on several endpoints within a short interval can indicate lateral movement, especially when the source is not a jump host or management service.
* ATT&CK mapping rationale: Windows logon type 10 records a RemoteInteractive session, directly representing use of RDP under T1021.001.
* Telemetry requirements: Successful Security event 4624 with populated logon type and source IP fields on destination systems.
* Surface note: This workspace query depends on Windows Security Events ingestion and does not infer whether the account was authorized to administer each target.

#### KQL hunting starter:

```kql
SecurityEvent
| where TimeGenerated >= ago(24h)
| where EventID == 4624 and LogonType == 10
| where isnotempty(IpAddress) and IpAddress !in ("-", "127.0.0.1", "::1")
| summarize
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    TargetHostCount = dcount(Computer),
    TargetHosts = make_set(Computer, 20),
    Accounts = make_set(Account, 20),
    LogonCount = count()
    by IpAddress, TimeBucket = bin(TimeGenerated, 15m)
| where TargetHostCount >= 3
| project TimeGenerated = LastSeen, FirstSeen, TimeBucket, IpAddress, TargetHostCount, TargetHosts, Accounts, LogonCount
| order by TimeGenerated desc
```

#### How it works:

The query filters successful RemoteInteractive logons before aggregation, then identifies a source IP that reached at least three distinct computers in fifteen minutes.

#### Operationalization:

* Entity mappings: Map `IpAddress` to IP, values in `TargetHosts` to Host during investigation, and values in `Accounts` to Account.
* Triage: Confirm the source asset, MFA and sign-in context, account ownership, RDP client process, and whether the target sequence matches an approved support workflow.
* Tuning and false positives: Allowlist jump servers, virtual desktop brokers, vulnerability scanners, and remote-support infrastructure; tune the host-count threshold to normal administrative fan-out.
* Validation: Generate approved test RDP sessions from a lab source to several lab hosts and confirm event 4624 includes `LogonType == 10` and the expected source address.

#### Sources:

* [MITRE ATT&CK T1021.001 — Remote Desktop Protocol](https://attack.mitre.org/techniques/T1021/001/)
* [Microsoft Learn — SecurityEvent table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent)

---

### [[T1021.002]] - SMB/Windows Admin Shares — SMB connection fan-out from one process

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0008-t1021-002-smb-process-fanout
> tactic_id:: TA0008
> tactic:: Lateral Movement
> technique_id:: T1021.002
> technique_name:: SMB/Windows Admin Shares
> query_name:: SMB connection fan-out from one process
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceNetworkEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: Timestamp, ActionType, DeviceId, DeviceName, RemoteIP, RemotePort, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Windows
> entity_mapping:: Host=DeviceName; IP=RemoteIP; Account=InitiatingProcessAccountName; Process=InitiatingProcessFileName
> lookback:: 24h
> schedule:: Manual hunt; 15m custom-detection candidate after validation
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Lateral_Movement, SMB

* Detection hypothesis: A process establishing successful SMB sessions to many remote systems in a short window may be enumerating or using Windows administrative shares for lateral movement.
* ATT&CK mapping rationale: TCP 445 is the primary transport for SMB and Windows admin-share access described by T1021.002.
* Telemetry requirements: Microsoft Defender for Endpoint network events forwarded to the Sentinel workspace through the Microsoft Defender XDR connector.
* Surface note: This query runs in Defender XDR Advanced Hunting and uses its native `Timestamp` column; do not paste it into a Sentinel scheduled rule without adapting it to an ingested workspace schema.

#### KQL hunting starter:

```kql
DeviceNetworkEvents
| where Timestamp >= ago(24h)
| where ActionType == "ConnectionSuccess" and RemotePort == 445
| where isnotempty(RemoteIP)
| summarize
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp),
    RemoteHostCount = dcount(RemoteIP),
    RemoteIPs = make_set(RemoteIP, 30),
    ConnectionCount = count(),
    CommandLines = make_set(InitiatingProcessCommandLine, 10)
    by DeviceId, DeviceName, InitiatingProcessFileName, InitiatingProcessAccountName, TimeBucket = bin(Timestamp, 15m)
| where RemoteHostCount >= 5
| project Timestamp = LastSeen, FirstSeen, TimeBucket, DeviceId, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, RemoteHostCount, RemoteIPs, ConnectionCount, CommandLines
| order by Timestamp desc
```

#### How it works:

The hunt isolates successful outbound connections to SMB and groups them by originating device, process, account, and fifteen-minute window to expose lateral fan-out.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, each `RemoteIPs` value to IP, the initiating account to Account, and the initiating file to Process.
* Triage: Inspect the process tree, signer and hash, accessed shares, file-write activity, authentication events, and whether targets were subsequently executed on.
* Tuning and false positives: Suppress approved software distribution, backup, discovery, inventory, and file-server processes; establish process-specific fan-out thresholds.
* Validation: Use an authorized lab tool to enumerate or access shares on multiple hosts and verify matching successful `DeviceNetworkEvents` records.

#### Sources:

* [MITRE ATT&CK T1021.002 — SMB/Windows Admin Shares](https://attack.mitre.org/techniques/T1021/002/)
* [Microsoft Learn — DeviceNetworkEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table)

---

### [[T1021.006]] - Windows Remote Management — WinRM provider or remote command activity

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0008-t1021-006-winrm-remote-command
> tactic_id:: TA0008
> tactic:: Lateral Movement
> technique_id:: T1021.006
> technique_name:: Windows Remote Management
> query_name:: WinRM provider or remote command activity
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: Timestamp, DeviceId, DeviceName, FileName, ProcessCommandLine, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 24h
> schedule:: Manual hunt; 15m custom-detection candidate after validation
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Lateral_Movement, WinRM

* Detection hypothesis: Creation of a WinRM provider host, `winrs`, or a PowerShell remoting command outside expected administration can reveal remote execution between systems.
* ATT&CK mapping rationale: The selected processes and command-line switches implement Windows Remote Management behavior described by T1021.006.
* Telemetry requirements: Defender for Endpoint process creation telemetry with command-line capture.
* Surface note: This Defender XDR query uses `Timestamp` and finds both client-side commands and destination-side provider activity; treat either as a pivot rather than proof of compromise.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where Timestamp >= ago(24h)
| where
    FileName in~ ("wsmprovhost.exe", "winrs.exe")
    or (FileName in~ ("powershell.exe", "pwsh.exe") and ProcessCommandLine has_any ("Invoke-Command", "Enter-PSSession", "New-PSSession", "-ComputerName"))
| project Timestamp, DeviceId, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
| order by Timestamp desc
```

#### How it works:

The query selects native WinRM executables and explicit PowerShell remoting verbs or parameters, while preserving parent-process context for investigation.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `AccountName` to Account, `FileName` to Process, and `SHA1` to FileHash.
* Triage: Determine the remote peer from nearby network and authentication events, validate the initiating account, inspect the transmitted command, and examine children of `wsmprovhost.exe`.
* Tuning and false positives: Baseline configuration-management, endpoint-management, and administrator remoting accounts and restrict detections to unusual parent processes or destinations.
* Validation: Run a benign `Invoke-Command` against a lab endpoint and confirm the client and provider-host records appear with complete process ancestry.

#### Sources:

* [MITRE ATT&CK T1021.006 — Windows Remote Management](https://attack.mitre.org/techniques/T1021/006/)
* [Microsoft Learn — DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

---

### [[T1021.004]] - SSH — Successful SSH access from one source to several hosts

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0008-t1021-004-ssh-source-fanout
> tactic_id:: TA0008
> tactic:: Lateral Movement
> technique_id:: T1021.004
> technique_name:: SSH
> query_name:: Successful SSH access from one source to several hosts
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data)
> sentinel_tables:: Syslog
> asim_schemas:: None
> data_connectors:: Syslog via AMA
> required_columns:: TimeGenerated, Computer, ProcessName, SyslogMessage
> platforms:: Linux, macOS, network appliances
> entity_mapping:: IP=SrcIpAddr; Host=TargetHosts; Account=Accounts
> lookback:: 24h
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Lateral_Movement, SSH

* Detection hypothesis: One address successfully authenticating to several SSH servers over a short interval can indicate automated lateral movement or credential reuse.
* ATT&CK mapping rationale: Successful `sshd` authentication is direct evidence of the remote service behavior covered by T1021.004.
* Telemetry requirements: Authentication messages from OpenSSH-compatible servers collected in Syslog with the original message intact.
* Surface note: Message formats vary by operating system and appliance; validate the extraction expressions against local `sshd` output.

#### KQL hunting starter:

```kql
Syslog
| where TimeGenerated >= ago(24h)
| where ProcessName =~ "sshd"
| where SyslogMessage has_any ("Accepted password", "Accepted publickey", "Accepted keyboard-interactive")
| extend
    Account = extract(@"Accepted\s+\S+\s+for\s+(?:invalid user\s+)?(\S+)", 1, SyslogMessage),
    SrcIpAddr = extract(@"\sfrom\s+([0-9A-Fa-f:.]+)\s+port\s+", 1, SyslogMessage)
| where isnotempty(SrcIpAddr) and isnotempty(Account)
| summarize
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    TargetHostCount = dcount(Computer),
    TargetHosts = make_set(Computer, 20),
    Accounts = make_set(Account, 20),
    SessionCount = count()
    by SrcIpAddr, TimeBucket = bin(TimeGenerated, 15m)
| where TargetHostCount >= 3
| project TimeGenerated = LastSeen, FirstSeen, TimeBucket, SrcIpAddr, TargetHostCount, TargetHosts, Accounts, SessionCount
| order by TimeGenerated desc
```

#### How it works:

The hunt extracts the authenticated account and source address from successful `sshd` messages, then measures how many target hosts the address reached per fifteen-minute window.

#### Operationalization:

* Entity mappings: Map `SrcIpAddr` to IP, `TargetHosts` values to Host, and `Accounts` values to Account.
* Triage: Check the source host, keys used, command history, session duration, destination sequence, and subsequent privilege escalation or file transfer.
* Tuning and false positives: Allowlist bastion hosts, automation runners, monitoring systems, and configuration-management nodes; adjust the host threshold for clustered infrastructure.
* Validation: Open approved SSH sessions from a lab source to multiple test systems and verify the local Syslog message grammar is parsed correctly.

#### Sources:

* [MITRE ATT&CK T1021.004 — SSH](https://attack.mitre.org/techniques/T1021/004/)
* [Microsoft Learn — Syslog table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/syslog)

---

### [[T1550.002]] - Pass the Hash — NTLM network-logon fan-out

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0008-t1550-002-ntlm-network-logon-fanout
> tactic_id:: TA0008
> tactic:: Lateral Movement
> technique_id:: T1550.002
> technique_name:: Pass the Hash
> query_name:: NTLM network-logon fan-out
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data)
> sentinel_tables:: SecurityEvent
> asim_schemas:: None
> data_connectors:: Windows Security Events via AMA
> required_columns:: TimeGenerated, EventID, LogonType, AuthenticationPackageName, IpAddress, Computer, Account, LogonProcessName
> platforms:: Windows
> entity_mapping:: IP=IpAddress; Host=TargetHosts; Account=Account
> lookback:: 24h
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Low
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Lateral_Movement, NTLM

* Detection hypothesis: A single account using NTLM network logons from one address across several destination hosts can be consistent with hash reuse.
* ATT&CK mapping rationale: Pass-the-hash commonly authenticates through NTLM without knowledge of the plaintext password, while event 4624 logon type 3 records the resulting network logon.
* Telemetry requirements: Successful Security event 4624 on destination systems with authentication package, account, and source address populated.
* Surface note: NTLM network logons alone do not prove pass-the-hash; this is a low-confidence behavioral hunt that needs process, credential, and host context.

#### KQL hunting starter:

```kql
SecurityEvent
| where TimeGenerated >= ago(24h)
| where EventID == 4624 and LogonType == 3
| where AuthenticationPackageName =~ "NTLM"
| where isnotempty(IpAddress) and IpAddress !in ("-", "127.0.0.1", "::1")
| summarize
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    TargetHostCount = dcount(Computer),
    TargetHosts = make_set(Computer, 30),
    LogonProcesses = make_set(LogonProcessName, 10),
    LogonCount = count()
    by Account, IpAddress, TimeBucket = bin(TimeGenerated, 15m)
| where TargetHostCount >= 4
| project TimeGenerated = LastSeen, FirstSeen, TimeBucket, Account, IpAddress, TargetHostCount, TargetHosts, LogonProcesses, LogonCount
| order by TimeGenerated desc
```

#### How it works:

The query narrows successful network logons to NTLM, then surfaces an account-and-source pair that touches several destination systems rapidly.

#### Operationalization:

* Entity mappings: Map `IpAddress` to IP, `Account` to Account, and each target in `TargetHosts` to Host during investigation.
* Triage: Correlate with source process telemetry, 4672 privileged-logon events, admin-share access, service creation, account logon history, and whether Kerberos should have been used.
* Tuning and false positives: Exclude legacy applications, scanners, backup systems, service accounts, and workgroup systems with documented NTLM fan-out.
* Validation: Reproduce only in an isolated authorized lab; first validate the analytic with ordinary NTLM network logons and ensure the result is treated as a hypothesis rather than a verdict.

#### Sources:

* [MITRE ATT&CK T1550.002 — Pass the Hash](https://attack.mitre.org/techniques/T1550/002/)
* [Microsoft Learn — SecurityEvent table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent)

---

### [[T1570]] - Lateral Tool Transfer — Executable or script access through an admin share

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0008-t1570-admin-share-tool-transfer
> tactic_id:: TA0008
> tactic:: Lateral Movement
> technique_id:: T1570
> technique_name:: Lateral Tool Transfer
> query_name:: Executable or script access through an admin share
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data)
> sentinel_tables:: SecurityEvent
> asim_schemas:: None
> data_connectors:: Windows Security Events via AMA
> required_columns:: TimeGenerated, EventID, Computer, Account, IpAddress, ShareName, RelativeTargetName, AccessMask
> platforms:: Windows
> entity_mapping:: Host=Computer; Account=Account; IP=IpAddress; File=RelativeTargetName
> lookback:: 24h
> schedule:: 15m
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Lateral_Movement, Admin_Share

* Detection hypothesis: Write access requested for executable, script, or archive content through `ADMIN$` or drive administrative shares may represent tooling copied to a remote host before execution.
* ATT&CK mapping rationale: Moving an operator tool between compromised systems is the defining behavior of T1570; event 5145 supplies destination-side share and relative-path evidence.
* Telemetry requirements: Detailed File Share auditing and Security event 5145 on destination systems.
* Surface note: Event 5145 reports an access check. This hunt requires the `WriteData`/`AddFile` bit, but it still does not prove that the write completed; correlate with file creation and process execution.

#### KQL hunting starter:

```kql
SecurityEvent
| where TimeGenerated >= ago(24h)
| where EventID == 5145
| where ShareName endswith @"\ADMIN$" or ShareName matches regex @"(?i)\\[A-Z]\$$"
| where RelativeTargetName matches regex @"(?i)\.(exe|dll|ps1|bat|cmd|vbs|js|zip|7z|rar)$"
| where AccessMask matches regex @"(?i)[2367abef]$" // FILE_WRITE_DATA / FILE_ADD_FILE (0x2) bit is set
| summarize
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    FileCount = dcount(RelativeTargetName),
    Files = make_set(RelativeTargetName, 30),
    Shares = make_set(ShareName, 10),
    AccessMasks = make_set(AccessMask, 10)
    by Computer, Account, IpAddress, TimeBucket = bin(TimeGenerated, 15m)
| project TimeGenerated = LastSeen, FirstSeen, TimeBucket, Computer, Account, IpAddress, FileCount, Files, Shares, AccessMasks
| order by TimeGenerated desc
```

#### How it works:

The hunt limits detailed-share events to administrative shares, file types commonly transferred for execution, and access masks whose low nibble includes the `WriteData`/`AddFile` bit, then groups related activity by destination, account, and source IP.

#### Operationalization:

* Entity mappings: Map `Computer` to Host, `Account` to Account, `IpAddress` to IP, and values in `Files` to File.
* Triage: Confirm requested access rights, locate matching file-creation events and hashes, inspect remote-service creation or scheduled tasks, and determine whether the source is an approved deployment host.
* Tuning and false positives: Allowlist software distribution, patching, backup, and support platforms and known package paths; validate the hexadecimal `AccessMask` format produced by the local collection path.
* Validation: Copy a benign executable to an administrative share in a lab and verify event 5145 carries the expected `ShareName`, `RelativeTargetName`, source fields, and an access mask with the `0x2` bit set.

#### Sources:

* [MITRE ATT&CK T1570 — Lateral Tool Transfer](https://attack.mitre.org/techniques/T1570/)
* [Microsoft Learn — SecurityEvent table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent)
* [Microsoft Learn Windows security event 5145 — A network share object was checked for desired access](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5145)

---

### [[T1072]] - Software Deployment Tools — Deployment agent spawning an interactive shell

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0008-t1072-deployment-agent-shell
> tactic_id:: TA0008
> tactic:: Lateral Movement
> technique_id:: T1072
> technique_name:: Software Deployment Tools
> query_name:: Deployment agent spawning an interactive shell
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: Timestamp, DeviceId, DeviceName, FileName, ProcessCommandLine, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Manual hunt; 1h custom-detection candidate after validation
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Lateral_Movement, Deployment_Tools

* Detection hypothesis: An enterprise deployment or management agent launching a shell or script interpreter outside a known package may indicate abuse of centrally trusted software to move laterally.
* ATT&CK mapping rationale: T1072 covers adversary use of software deployment infrastructure to execute across managed systems; the parent-child relationship is the observable endpoint behavior.
* Telemetry requirements: Defender for Endpoint process telemetry on managed endpoints, including parent file and command line.
* Surface note: This Defender XDR query uses `Timestamp`; the parent list is deliberately limited and must be extended to deployment agents present in the tenant.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where InitiatingProcessFileName in~ ("ccmexec.exe", "intunemanagementextension.exe", "psexesvc.exe", "taniumclient.exe", "pdqdeployrunner-1.exe", "salt-minion.exe")
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe")
| project Timestamp, DeviceId, DeviceName, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, FileName, ProcessCommandLine, SHA1
| order by Timestamp desc
```

#### How it works:

The query identifies high-trust deployment-agent parents and preserves only shell, script-host, and LOLBin children for review.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `AccountName` to Account, `FileName` to Process, and `SHA1` to FileHash.
* Triage: Validate the deployment job, package ID and operator, compare the command with peer endpoints, and inspect follow-on network connections and credential use.
* Tuning and false positives: Maintain approved command-line patterns per product, account, and change window; remove products not deployed and add tenant-specific agent names.
* Validation: Push an approved test package that starts a shell on a lab endpoint and confirm process ancestry and command-line fidelity.

#### Sources:

* [MITRE ATT&CK T1072 — Software Deployment Tools](https://attack.mitre.org/techniques/T1072/)
* [Microsoft Learn — DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

---

### [[T1563.002]] - RDP Hijacking — Terminal Services session reassignment with tscon

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0008-t1563-002-tscon-session-hijack
> tactic_id:: TA0008
> tactic:: Lateral Movement
> technique_id:: T1563.002
> technique_name:: RDP Hijacking
> query_name:: Terminal Services session reassignment with tscon
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: Timestamp, DeviceId, DeviceName, FileName, ProcessCommandLine, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=AccountName; Process=FileName; FileHash=SHA1
> lookback:: 7d
> schedule:: Manual hunt; 1h custom-detection candidate after validation
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Lateral_Movement, RDP_Hijacking

* Detection hypothesis: `tscon.exe` used with a session identifier or destination switch can attach an operator to another Terminal Services session and bypass a new interactive authentication prompt.
* ATT&CK mapping rationale: Reassigning an existing RDP session with `tscon` is a documented implementation of T1563.002.
* Telemetry requirements: Defender for Endpoint process creation telemetry with full command lines.
* Surface note: This Defender XDR query uses `Timestamp`; `tscon` has legitimate help-desk and kiosk uses, so execution context and the target session must be investigated.

#### KQL hunting starter:

```kql
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where FileName =~ "tscon.exe"
| where ProcessCommandLine matches regex @"(?i)\btscon(?:\.exe)?\s+(\d+|rdp-tcp#\d+)" or ProcessCommandLine has "/dest:"
| project Timestamp, DeviceId, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA1
| order by Timestamp desc
```

#### How it works:

The hunt restricts `tscon` executions to command lines that identify a session or destination rather than merely displaying help.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `AccountName` to Account, `FileName` to Process, and `SHA1` to FileHash.
* Triage: Identify the source and destination session owners, initiating privilege level, preceding RDP logon, remote administration context, and activity after reassignment.
* Tuning and false positives: Allowlist documented kiosk, terminal-server, and help-desk automation with exact command patterns and operator accounts.
* Validation: Reassign a disposable lab session under an approved test plan and confirm the command line and initiating process are recorded.

#### Sources:

* [MITRE ATT&CK T1563.002 — RDP Hijacking](https://attack.mitre.org/techniques/T1563/002/)
* [Microsoft Learn — DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

---

### [[T1021.003]] - Distributed Component Object Model — Inbound RPC followed by a DCOM service-host shell child

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0008-t1021-003-dcom-rpc-shell-child
> tactic_id:: TA0008
> tactic:: Lateral Movement
> technique_id:: T1021.003
> technique_name:: Distributed Component Object Model
> query_name:: Inbound RPC followed by a DCOM service-host shell child
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceNetworkEvents, DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, LocalPort, RemoteIP, RemoteIPType, FileName, ProcessCommandLine, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
> platforms:: Windows
> entity_mapping:: Host=DeviceName; IP=RemoteIP; Account=PrimaryAccount; Process=PrimaryShell
> lookback:: 7d
> schedule:: Interactive hunt only; bound the active window before custom-detection conversion
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Lateral_Movement, DCOM, RPC

* Detection hypothesis: An internal RPC connection to the endpoint mapper immediately followed by a shell or script host launched from the DCOM service-host context can indicate remote DCOM activation for lateral execution.
* ATT&CK mapping rationale: T1021.003 describes remote interaction through DCOM; the combination of inbound TCP 135 and a child of the `DcomLaunch` service host captures the transport and destination-side activation behavior rather than an attacker-tool name.
* Telemetry requirements: Defender for Endpoint must report inbound network events and full process ancestry on the destination. Confirm the locally emitted `ActionType` for accepted inbound connections before operationalizing.
* Surface note: This Defender XDR query uses `Timestamp`. RPC uses dynamic high ports after endpoint negotiation, so TCP 135 is a correlation seed rather than proof that the child was created by the same connection.

#### KQL hunting starter:

```kql
let Lookback = 7d;
let RpcInbound =
    DeviceNetworkEvents
    | where Timestamp >= ago(Lookback)
    | where ActionType == "InboundConnectionAccepted" and LocalPort == 135
    | where RemoteIPType =~ "Private" or ipv4_is_private(RemoteIP) == true
    | project DeviceId, DeviceName, RemoteIP, RpcTime=Timestamp;
let DcomShellChildren =
    DeviceProcessEvents
    | where Timestamp >= ago(Lookback)
    | where InitiatingProcessFileName =~ "svchost.exe"
    | where InitiatingProcessCommandLine has "DcomLaunch"
    | where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "sh.exe", "bash.exe")
    | project DeviceId, DcomTime=Timestamp, AccountName, FileName, ProcessCommandLine,
        InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName;
RpcInbound
| join kind=inner DcomShellChildren on DeviceId
| where DcomTime between (RpcTime .. RpcTime + 2m)
| summarize FirstRpc=min(RpcTime), LastSeen=max(DcomTime),
    ShellCount=count(), Shells=make_set(FileName, 10),
    PrimaryShell=take_any(FileName), PrimaryAccount=take_any(AccountName),
    Commands=make_set(ProcessCommandLine, 20), Accounts=make_set(AccountName, 10)
    by DeviceId, DeviceName, RemoteIP
| project Timestamp=LastSeen, FirstRpc, DeviceId, DeviceName, RemoteIP,
    PrimaryAccount, PrimaryShell, ShellCount, Shells, Commands, Accounts
| order by Timestamp desc
```

#### How it works:

The first branch records internal inbound RPC endpoint-mapper activity. The second isolates shell-like children of the Windows `DcomLaunch` service host, and the time-bounded join retains activations occurring within two minutes of a connection to the same device.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `RemoteIP` to IP, `PrimaryAccount` to Account, and `PrimaryShell` to Process; retain the arrays as investigation context.
* Triage: Resolve the source IP to a managed host, inspect the complete process tree and RPC high-port traffic, identify the account used for remote activation, and compare the command with approved administration activity.
* Tuning and false positives: Allowlist management servers and exact DCOM automation workflows; tune the interval only after measuring endpoint event latency. Software inventory and help-desk automation can produce legitimate DCOM launches.
* Validation: From an isolated administrative lab host, invoke an approved remote DCOM test that starts a benign shell command and confirm both the accepted inbound event value and destination process ancestry.

#### Sources:

* [MITRE ATT&CK T1021.003 — Distributed Component Object Model](https://attack.mitre.org/techniques/T1021/003/)
* [Microsoft Learn — DeviceNetworkEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table)
* [Microsoft Learn — DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

---

### [[T1210]] - Exploitation of Remote Services — Unexpected application-service shell after an internal inbound connection

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0008-t1210-service-child-after-inbound
> tactic_id:: TA0008
> tactic:: Lateral Movement
> technique_id:: T1210
> technique_name:: Exploitation of Remote Services
> query_name:: Unexpected application-service shell after an internal inbound connection
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceNetworkEvents, DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, LocalPort, RemoteIP, RemoteIPType, FileName, ProcessCommandLine, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine
> platforms:: Windows, Linux
> entity_mapping:: Host=DeviceName; IP=RemoteIP; Account=AccountName; Process=FileName
> lookback:: 7d
> schedule:: Interactive hunt only; bound the active window before custom-detection conversion
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Lateral_Movement, Remote_Service, Exploitation

* Detection hypothesis: A network-facing application or database service unexpectedly spawning a suspicious command shell or script interpreter shortly after an internal connection can represent successful exploitation used to move to the server.
* ATT&CK mapping rationale: T1210 covers vulnerability exploitation against internal remote services; the post-connection application-service-to-suspicious-interpreter transition is a behavioral consequence of remote code execution, although the query cannot identify the exploited vulnerability by itself.
* Telemetry requirements: Defender for Endpoint network and process telemetry on servers, including accepted inbound events and parent process names.
* Surface note: This Defender XDR query uses `Timestamp`. Native remote-administration workflows such as SSH and WinRM are deliberately excluded because they normally spawn interpreters and more directly represent Remote Services (T1021). Align the remaining application-service parents and suspicious command patterns to the tenant.

#### KQL hunting starter:

```kql
let Lookback = 7d;
let InboundToService =
    DeviceNetworkEvents
    | where Timestamp >= ago(Lookback)
    | where ActionType == "InboundConnectionAccepted"
    | where RemoteIPType =~ "Private" or ipv4_is_private(RemoteIP) == true
    | where LocalPort in (80, 443, 1433, 3306, 5432, 8080, 8443)
    | project DeviceId, DeviceName, RemoteIP, LocalPort, ConnectionTime=Timestamp;
let ServiceShells =
    DeviceProcessEvents
    | where Timestamp >= ago(Lookback)
    | where InitiatingProcessFileName in~ ("w3wp.exe", "httpd.exe", "apache2", "nginx", "mysqld", "postgres", "java.exe", "java")
    | where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "sh", "bash", "dash", "zsh", "python", "python3", "perl")
    | where ProcessCommandLine has_any
        (" -enc ", "EncodedCommand", "DownloadString", "Invoke-WebRequest", "curl ",
         "wget ", "/dev/tcp/", "nc ", "ncat ", "bash -c", "sh -c",
         "python -c", "perl -e", "whoami", "uname -a")
    | project DeviceId, ProcessTime=Timestamp, AccountName, FileName, ProcessCommandLine,
        InitiatingProcessFileName, InitiatingProcessCommandLine;
InboundToService
| join kind=inner ServiceShells on DeviceId
| where ProcessTime between (ConnectionTime .. ConnectionTime + 90s)
| project Timestamp=ProcessTime, DeviceId, DeviceName, RemoteIP, LocalPort, AccountName,
    InitiatingProcessFileName, InitiatingProcessCommandLine, FileName, ProcessCommandLine
| order by Timestamp desc
```

#### How it works:

The query limits inbound events to application and database ports, excludes native remote-shell workflows, and correlates them by device with a suspicious interpreter child of the service during the following ninety seconds.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `RemoteIP` to IP, `AccountName` to Account, and `FileName` to Process.
* Triage: Inspect the inbound request and source host, patch state, listening service version, child process tree, command line, and subsequent credential or network activity; preserve volatile evidence when exploitation is plausible.
* Tuning and false positives: Build per-service allowlists for health checks, deployment hooks, CGI handlers, database jobs, and support tooling. A service intentionally invoking a shell is not automatically exploitation.
* Validation: Exercise an authorized test endpoint that causes a benign service-side shell child, confirm both telemetry branches, and measure their timestamp skew before choosing a production correlation window.

#### Sources:

* [MITRE ATT&CK T1210 — Exploitation of Remote Services](https://attack.mitre.org/techniques/T1210/)
* [Microsoft Learn — DeviceNetworkEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table)
* [Microsoft Learn — DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

---

### [[T1534]] - Internal Spearphishing — Low-baseline internal sender delivers a content-bearing recipient burst

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0008-t1534-internal-mail-recipient-burst
> tactic_id:: TA0008
> tactic:: Lateral Movement
> technique_id:: T1534
> technique_name:: Internal Spearphishing
> query_name:: Low-baseline internal sender delivers a content-bearing recipient burst
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: EmailEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender XDR
> required_columns:: TimeGenerated, NetworkMessageId, EmailDirection, SenderObjectId, SenderFromAddress, RecipientEmailAddress, Subject, EmailClusterId, UrlCount, AttachmentCount, DeliveryAction, ThreatTypes
> platforms:: Office Suite, SaaS
> entity_mapping:: Account=SenderFromAddress; Mailbox=Recipients
> lookback:: 14d
> schedule:: 1h
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Lateral_Movement, Internal_Spearphishing, Email

* Detection hypothesis: A normally low-volume internal mailbox suddenly delivering the same URL- or attachment-bearing message to many coworkers may be a compromised account attempting to expand access through trusted internal mail.
* ATT&CK mapping rationale: T1534 specifically covers spearphishing sent after compromise from within the environment; `EmailDirection == "Intra-org"`, sender baseline, content presence, and recipient fan-out jointly represent that behavior.
* Telemetry requirements: Defender email events must be ingested into the Sentinel workspace with internal direction, sender identity, content counts, delivery action, and recipient information.
* Surface note: This workspace query uses `TimeGenerated`. It observes Microsoft 365 email, not Teams or other internal messaging, and it does not inspect message bodies.

#### KQL hunting starter:

```kql
let Baseline =
    EmailEvents
    | where TimeGenerated between (ago(14d) .. ago(1d))
    | where EmailDirection =~ "Intra-org"
    | summarize BaselineMessages=dcount(NetworkMessageId),
        BaselineRecipients=dcount(RecipientEmailAddress)
        by SenderFromAddress;
EmailEvents
| where TimeGenerated >= ago(1d)
| where EmailDirection =~ "Intra-org"
| where DeliveryAction =~ "Delivered"
| where UrlCount > 0 or AttachmentCount > 0
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    MessageCount=dcount(NetworkMessageId), RecipientCount=dcount(RecipientEmailAddress),
    Recipients=make_set(RecipientEmailAddress, 100), MaxUrlCount=max(UrlCount),
    MaxAttachmentCount=max(AttachmentCount), ThreatVerdicts=make_set(ThreatTypes, 10)
    by SenderFromAddress, SenderObjectId, Subject, EmailClusterId, TimeBucket=bin(TimeGenerated, 15m)
| where RecipientCount >= 8
| join kind=leftouter Baseline on SenderFromAddress
| extend BaselineMessages=coalesce(BaselineMessages, 0), BaselineRecipients=coalesce(BaselineRecipients, 0)
| where BaselineRecipients < 25 or RecipientCount > BaselineRecipients * 2
| project TimeGenerated=LastSeen, FirstSeen, TimeBucket, SenderFromAddress, SenderObjectId,
    Subject, EmailClusterId, MessageCount, RecipientCount, Recipients,
    MaxUrlCount, MaxAttachmentCount, ThreatVerdicts, BaselineMessages, BaselineRecipients
| order by TimeGenerated desc
```

#### How it works:

A thirteen-day baseline measures each internal sender's historical reach. Current delivered messages are grouped by sender and message characteristics, and only content-bearing bursts that materially exceed a low recipient baseline are retained.

#### Operationalization:

* Entity mappings: Map `SenderFromAddress` to Account and expand values in `Recipients` as Mailbox entities during investigation.
* Triage: Check recent identity risk and sign-ins for the sender, inspect URLs and attachments by `NetworkMessageId`, contact the account owner, and identify clicks or endpoint activity among recipients.
* Tuning and false positives: Exclude newsletters, emergency notifications, shared mailboxes, ticketing systems, and approved campaigns using sender identity plus stable subject or cluster patterns. Tune recipient counts by department size.
* Validation: Send an approved inert attachment or safe internal URL from a lab mailbox to a controlled recipient group and confirm intra-organization direction, content counts, clustering, and delivery values.

#### Sources:

* [MITRE ATT&CK T1534 — Internal Spearphishing](https://attack.mitre.org/techniques/T1534/)
* [Microsoft Learn — EmailEvents table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/emailevents)

---

### [[T1550.003]] - Pass the Ticket — Kerberos service-ticket activity without a recent TGT request

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0008-t1550-003-service-ticket-without-tgt
> tactic_id:: TA0008
> tactic:: Lateral Movement
> technique_id:: T1550.003
> technique_name:: Pass the Ticket
> query_name:: Kerberos service-ticket activity without a recent TGT request
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); scheduled-rule-capable after tenant validation
> sentinel_tables:: SecurityEvent
> asim_schemas:: None
> data_connectors:: Windows Security Events via AMA
> required_columns:: TimeGenerated, EventID, Computer, Account, TargetAccount, TargetDomainName, IpAddress, ErrorCode, ServiceName, TicketEncryptionType
> platforms:: Windows
> entity_mapping:: Account=AccountName; IP=IpAddress; Host=DomainControllers
> lookback:: 12h
> schedule:: 1h
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Lateral_Movement, Kerberos, Pass_the_Ticket

* Detection hypothesis: A user requesting Kerberos service tickets from an address that has no corresponding TGT request during the normal ticket lifetime can indicate use of an injected or forged ticket.
* ATT&CK mapping rationale: T1550.003 is authentication with previously obtained Kerberos tickets; event 4769 activity without event 4768 for the same account and source is a direct, if imperfect, behavioral gap consistent with pass-the-ticket use.
* Telemetry requirements: Security events 4768 and 4769 from every relevant domain controller must reach the same workspace with account and source-IP fields preserved.
* Surface note: This workspace query uses `TimeGenerated`. Missing domain-controller logs, cross-domain referrals, renewals, NAT, service accounts, and ticket lifetimes that differ from ten hours can all create false positives.

#### KQL hunting starter:

```kql
let TgtRequests =
    SecurityEvent
    | where TimeGenerated >= ago(12h)
    | where EventID == 4768
    | where ErrorCode == 0
    | extend RawAccount=tolower(coalesce(TargetAccount, Account)),
             NormalizedIp=replace_regex(IpAddress, @"(?i)^::ffff:", "")
    | extend AccountName=extract(@"(?i)(?:^|\\)([^\\@]+)(?:@[^@]+)?$", 1, RawAccount),
             AccountRealm=coalesce(tolower(TargetDomainName),
                 extract(@"(?i)@([^@]+)$", 1, RawAccount),
                 extract(@"(?i)^([^\\]+)\\", 1, RawAccount), "<unknown>")
    | where isnotempty(AccountName) and isnotempty(NormalizedIp)
    | project AccountName, AccountRealm, NormalizedIp, TgtRequestTime=TimeGenerated,
        TgtDomainController=Computer;
let ServiceTickets =
    SecurityEvent
    | where TimeGenerated >= ago(1h)
    | where EventID == 4769
    | where ErrorCode == 0
    | extend RawAccount=tolower(coalesce(TargetAccount, Account)),
             NormalizedIp=replace_regex(IpAddress, @"(?i)^::ffff:", "")
    | extend AccountName=extract(@"(?i)(?:^|\\)([^\\@]+)(?:@[^@]+)?$", 1, RawAccount),
             AccountRealm=coalesce(tolower(TargetDomainName),
                 extract(@"(?i)@([^@]+)$", 1, RawAccount),
                 extract(@"(?i)^([^\\]+)\\", 1, RawAccount), "<unknown>")
    | where isnotempty(AccountName) and isnotempty(NormalizedIp)
    | where not(AccountName endswith "$" or NormalizedIp in ("-", "127.0.0.1", "::1"))
    | summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
        ServiceTicketCount=count(), ServiceCount=dcount(ServiceName),
        Services=make_set(ServiceName, 30), EncryptionTypes=make_set(TicketEncryptionType, 10),
        DomainControllers=make_set(Computer, 20), ErrorCodes=make_set(ErrorCode, 5)
        by AccountName, AccountRealm, NormalizedIp;
ServiceTickets
| join kind=leftouter TgtRequests on AccountName, AccountRealm, NormalizedIp
| extend AntecedentTgtTime=iff(TgtRequestTime <= FirstSeen,
                               TgtRequestTime, datetime(null))
| summarize LastTgtRequest=max(AntecedentTgtTime),
    TgtDomainControllers=make_set_if(TgtDomainController,
                                     isnotnull(AntecedentTgtTime), 20),
    FirstSeen=take_any(FirstSeen), LastSeen=take_any(LastSeen),
    ServiceTicketCount=take_any(ServiceTicketCount),
    ServiceCount=take_any(ServiceCount), Services=take_any(Services),
    EncryptionTypes=take_any(EncryptionTypes), ErrorCodes=take_any(ErrorCodes),
    DomainControllers=take_any(DomainControllers)
    by AccountName, AccountRealm, NormalizedIp
| where isnull(LastTgtRequest) or LastTgtRequest < FirstSeen - 10h
| project TimeGenerated=LastSeen, FirstSeen, AccountName, AccountRealm,
    IpAddress=NormalizedIp,
    ServiceTicketCount, ServiceCount, Services, EncryptionTypes,
    ErrorCodes, DomainControllers, LastTgtRequest, TgtDomainControllers
| order by TimeGenerated desc
```

#### How it works:

The baseline records only successful TGT requests for a normalized account and source address. Current successful service-ticket requests use the same normalization and are retained when no TGT was observed or the latest one predates the default ten-hour correlation window.

#### Operationalization:

* Entity mappings: Map `AccountName` to Account, `IpAddress` to IP, and values in `DomainControllers` to Host.
* Triage: Verify domain-controller ingestion health first, then inspect the source host, account logons, ticket encryption, targeted SPNs, privilege level, and evidence of credential dumping or ticket injection.
* Tuning and false positives: Exclude documented service-account, delegation, trust, VPN/NAT, and ticket-renewal patterns only after confirming their Kerberos flow. Align ten hours with the domain's effective TGT lifetime.
* Validation: In a lab domain, generate ordinary Kerberos access and confirm a 4768 precedes 4769, then exercise an authorized ticket-injection simulation and confirm the expected correlation gap without using production credentials.

#### Sources:

* [MITRE ATT&CK T1550.003 — Pass the Ticket](https://attack.mitre.org/techniques/T1550/003/)
* [Microsoft Learn — SecurityEvent table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent)
* [Microsoft Learn Windows security event 4768 — A Kerberos authentication ticket was requested](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4768)
* [Microsoft Learn Windows security event 4769 — A Kerberos service ticket was requested](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4769)

---

### [[T1550.001]] - Application Access Token — One application token identifier used from multiple client contexts

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0008-t1550-001-token-multiple-client-contexts
> tactic_id:: TA0008
> tactic:: Lateral Movement
> technique_id:: T1550.001
> technique_name:: Application Access Token
> query_name:: One application token identifier used from multiple client contexts
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); interactive investigation
> sentinel_tables:: AADNonInteractiveUserSignInLogs
> asim_schemas:: None
> data_connectors:: Microsoft Entra ID non-interactive user sign-in logs
> required_columns:: TimeGenerated, ResultType, UserPrincipalName, UserId, AppDisplayName, AppId, ResourceDisplayName, ResourceServicePrincipalId, UniqueTokenIdentifier, IPAddress, UserAgent, Location, ClientAppUsed, AuthenticationProtocol, IncomingTokenType, TokenProtectionStatusDetails, CorrelationId
> platforms:: Identity Provider, Office Suite, SaaS
> entity_mapping:: Account=UserPrincipalName; IP=PrimaryIpAddress; CloudApplication=PrimaryApplication
> lookback:: 24h
> schedule:: Interactive hunt only; establish token-identifier population and proxy behavior before scheduling
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Lateral_Movement, Application_Access_Token, OAuth

* Detection hypothesis: The same Entra application token identifier redeemed from multiple public client addresses and user agents within a short window can indicate reuse of a stolen application access token.
* ATT&CK mapping rationale: T1550.001 is use of an application access token instead of normal authentication; `UniqueTokenIdentifier` supplies token-level continuity while changed client contexts provide reuse evidence.
* Telemetry requirements: Entra non-interactive user sign-ins must be exported with `UniqueTokenIdentifier`, client IP, user agent, application, resource, and result fields populated.
* Surface note: This workspace query uses `TimeGenerated`. The record shows token redemption, not token theft. Secure web gateways, mobile networks, distributed applications, token brokers, and sparse identifier population can create false positives or blind spots.

#### KQL hunting starter:

```kql
AADNonInteractiveUserSignInLogs
| where TimeGenerated >= ago(24h)
| where ResultType in~ ("0", "Success")
| where isnotempty(UniqueTokenIdentifier) and isnotempty(UserPrincipalName)
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    RedemptionCount=count(), IpAddressCount=dcount(IPAddress),
    UserAgentCount=dcount(UserAgent), LocationCount=dcount(Location),
    PrimaryIpAddress=take_any(IPAddress), IpAddresses=make_set(IPAddress, 20),
    UserAgents=make_set(UserAgent, 20), Locations=make_set(Location, 20),
    ClientApps=make_set(ClientAppUsed, 10),
    AuthenticationProtocols=make_set(AuthenticationProtocol, 10),
    IncomingTokenTypes=make_set(IncomingTokenType, 10),
    TokenProtectionStates=make_set(TokenProtectionStatusDetails, 10),
    CorrelationIds=make_set(CorrelationId, 30)
    by UserPrincipalName, UserId, AppDisplayName, AppId,
        ResourceDisplayName, ResourceServicePrincipalId, UniqueTokenIdentifier,
        TimeBucket=bin(TimeGenerated, 30m)
| where IpAddressCount >= 2 and UserAgentCount >= 2
| project TimeGenerated=LastSeen, FirstSeen, TimeBucket, UserPrincipalName,
    UserId, AppDisplayName, AppId, ResourceDisplayName,
    ResourceServicePrincipalId, UniqueTokenIdentifier, PrimaryIpAddress,
    RedemptionCount, IpAddressCount, UserAgentCount, LocationCount,
    IpAddresses, UserAgents, Locations, ClientApps, AuthenticationProtocols,
    IncomingTokenTypes, TokenProtectionStates, CorrelationIds
| order by TimeGenerated desc
```

#### How it works:

The query retains successful non-interactive redemptions with a token identifier, groups the same token, identity, application, and resource into thirty-minute windows, and requires both address and user-agent diversity.

#### Operationalization:

* Entity mappings: Map `UserPrincipalName` to Account, `PrimaryIpAddress` to IP, and `AppDisplayName` to CloudApplication; retain arrays as investigation context.
* Triage: Compare addresses, autonomous systems, devices, user agents, token-protection state, application permissions, resource operations, interactive sign-ins, and token revocation history.
* Tuning and false positives: Baseline sanctioned distributed clients, VPN and proxy egress, mobile transitions, automation, and token brokers by exact app, resource, user agent, and network. Do not allowlist an identity alone.
* Validation: Redeem a benign test token through approved client paths, confirm whether its identifier remains stable, and test controlled context changes before interpreting cross-client reuse.

#### Sources:

* [MITRE ATT&CK T1550.001 — Application Access Token](https://attack.mitre.org/techniques/T1550/001/)
* [Microsoft Learn — AADNonInteractiveUserSignInLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadnoninteractiveusersigninlogs)

---

### [[T1550.004]] - Web Session Cookie — Browser session identifier reused across client contexts

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0008-t1550-004-browser-session-context-reuse
> tactic_id:: TA0008
> tactic:: Lateral Movement
> technique_id:: T1550.004
> technique_name:: Web Session Cookie
> query_name:: Browser session identifier reused across client contexts
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Microsoft Sentinel workspace data); interactive investigation
> sentinel_tables:: SigninLogs
> asim_schemas:: None
> data_connectors:: Microsoft Entra ID interactive user sign-in logs
> required_columns:: TimeGenerated, ResultType, UserPrincipalName, UserId, SessionId, IPAddress, UserAgent, Location, DeviceDetail, ClientAppUsed, AppDisplayName, AppId, ResourceDisplayName, ConditionalAccessStatus, AuthenticationRequirement, CorrelationId
> platforms:: Identity Provider, Office Suite, SaaS
> entity_mapping:: Account=UserPrincipalName; IP=PrimaryIpAddress; CloudApplication=AppDisplayName
> lookback:: 24h
> schedule:: Interactive hunt only; validate session semantics, proxy egress, and device-detail coverage before scheduling
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Lateral_Movement, Web_Session_Cookie, Browser

* Detection hypothesis: A successful browser session identifier appearing from multiple addresses and materially different browser or device fingerprints in one hour can indicate reuse of a stolen web session cookie.
* ATT&CK mapping rationale: T1550.004 is authentication through an existing web session cookie; stable `SessionId` plus changed client context is indirect evidence of that session being reused elsewhere.
* Telemetry requirements: Entra sign-in logs must preserve session ID, browser user agent, device details, application, source address, and result.
* Surface note: This workspace query uses `TimeGenerated`. Entra sign-in telemetry does not expose cookie contents or every HTTP request, so the result cannot prove cookie theft. VPNs, proxy farms, roaming, browser upgrades, shared kiosks, and session continuation can resemble reuse.

#### KQL hunting starter:

```kql
SigninLogs
| where TimeGenerated >= ago(24h)
| where ResultType == "0" and ClientAppUsed =~ "Browser"
| where isnotempty(SessionId) and isnotempty(UserPrincipalName)
| extend DeviceId=tostring(DeviceDetail.deviceId),
    DeviceBrowser=tostring(DeviceDetail.browser),
    DeviceOperatingSystem=tostring(DeviceDetail.operatingSystem)
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated),
    SignInCount=count(), IpAddressCount=dcount(IPAddress),
    UserAgentCount=dcount(UserAgent), DeviceIdCount=dcountif(DeviceId, isnotempty(DeviceId)),
    BrowserCount=dcountif(DeviceBrowser, isnotempty(DeviceBrowser)),
    PrimaryIpAddress=take_any(IPAddress), IpAddresses=make_set(IPAddress, 20),
    UserAgents=make_set(UserAgent, 20), Locations=make_set(Location, 20),
    DeviceIds=make_set(DeviceId, 20), Browsers=make_set(DeviceBrowser, 10),
    OperatingSystems=make_set(DeviceOperatingSystem, 10),
    PrimaryApplication=take_any(AppDisplayName),
    Applications=make_set(AppDisplayName, 20), AppIds=make_set(AppId, 20),
    Resources=make_set(ResourceDisplayName, 20),
    ConditionalAccessStates=make_set(ConditionalAccessStatus, 10),
    AuthenticationRequirements=make_set(AuthenticationRequirement, 10),
    CorrelationIds=make_set(CorrelationId, 30)
    by UserPrincipalName, UserId, SessionId, TimeBucket=bin(TimeGenerated, 1h)
| where IpAddressCount >= 2
| where UserAgentCount >= 2 or DeviceIdCount >= 2 or BrowserCount >= 2
| project TimeGenerated=LastSeen, FirstSeen, TimeBucket, UserPrincipalName,
    UserId, SessionId, PrimaryIpAddress, SignInCount, IpAddressCount,
    UserAgentCount, DeviceIdCount, BrowserCount, IpAddresses, UserAgents,
    Locations, DeviceIds, Browsers, OperatingSystems, PrimaryApplication,
    Applications, AppIds,
    Resources, ConditionalAccessStates, AuthenticationRequirements, CorrelationIds
| order by TimeGenerated desc
```

#### How it works:

The hunt extracts documented browser and device properties, groups successful browser sign-ins by user and session, and requires address diversity plus a second changed client characteristic.

#### Operationalization:

* Entity mappings: Map `UserPrincipalName` to Account, `PrimaryIpAddress` to IP, and `PrimaryApplication` to CloudApplication; retain application arrays as investigation context.
* Triage: Compare devices, browser versions, networks, geography, authentication chronology, Conditional Access results, endpoint cookie-theft evidence, application actions, and session revocation.
* Tuning and false positives: Baseline corporate proxies, Global Secure Access, VPNs, mobile roaming, shared devices, and browser update patterns. Tune by session and stable device/network combinations, not by user alone.
* Validation: Reuse only a disposable lab session through controlled browser and network changes, confirm `SessionId` continuity and sign-in generation, and revoke the session immediately afterward.

#### Sources:

* [MITRE ATT&CK T1550.004 — Web Session Cookie](https://attack.mitre.org/techniques/T1550/004/)
* [Microsoft Learn — SigninLogs table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs)

---

### [[T1021.008]] - Direct Cloud VM Connections — Public inbound remote service accepted by a cloud VM

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0008-t1021-008-public-inbound-cloud-vm-remote-service
> tactic_id:: TA0008
> tactic:: Lateral Movement
> technique_id:: T1021.008
> technique_name:: Direct Cloud VM Connections
> query_name:: Public inbound remote service accepted by a cloud VM
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: DeviceNetworkEvents, DeviceInfo
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint or Defender for Servers on cloud virtual machines
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, LocalIP, LocalPort, RemoteIP, RemotePort, RemoteIPType, Protocol, InitiatingProcessFileName, InitiatingProcessAccountDomain, InitiatingProcessAccountName, ReportId, CloudPlatforms, AzureResourceId, AwsResourceName, GcpFullResourceName, IsInternetFacing
> platforms:: Azure IaaS, AWS, Google Cloud Platform, Windows, Linux
> entity_mapping:: Host=DeviceName; IP=PrimaryRemoteIp; Process=RemoteServiceProcess
> lookback:: 24h
> schedule:: Interactive hunt only; validate inbound action types and cloud inventory before scheduling
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Lateral_Movement, Cloud_VM, SSH, RDP

* Detection hypothesis: A cloud-identified VM accepting SSH or RDP directly from a public address through the corresponding service process may represent an adversary bypassing normal bastion, VPN, or management paths.
* ATT&CK mapping rationale: T1021.008 covers direct connection to cloud virtual machines. The hunt combines cloud-resource inventory with an accepted inbound event and protocol-specific service process rather than treating destination port alone as proof.
* Telemetry requirements: Defender must onboard the VM, populate its cloud resource identifiers in `DeviceInfo`, and emit `InboundConnectionAccepted` network events with address, port, protocol, and initiating process.
* Surface note: This Defender XDR query uses `Timestamp`. It does not prove which credential or cloud-native connection feature was used, and it cannot distinguish an approved direct administration path without local bastion, VPN, just-in-time, and source-range inventories.

#### KQL hunting starter:

```kql
let CloudDevices = DeviceInfo
    | where Timestamp >= ago(7d)
    | summarize arg_max(Timestamp, *) by DeviceId
    | where isnotempty(AzureResourceId)
        or isnotempty(AwsResourceName)
        or isnotempty(GcpFullResourceName)
    | extend CloudResourceIdentifier=coalesce(
        AzureResourceId, AwsResourceName, GcpFullResourceName)
    | project DeviceId, InventoryDeviceName=DeviceName, CloudPlatforms,
        CloudResourceIdentifier, AzureResourceId, AwsResourceName,
        GcpFullResourceName, IsInternetFacing;
DeviceNetworkEvents
| where Timestamp >= ago(24h)
| where ActionType == "InboundConnectionAccepted"
| where RemoteIPType =~ "Public"
| where (LocalPort == 22 and InitiatingProcessFileName in~ ("sshd", "sshd.exe"))
    or (LocalPort == 3389 and InitiatingProcessFileName =~ "svchost.exe")
| join kind=inner CloudDevices on DeviceId
| summarize FirstSeen=min(Timestamp), LastSeen=max(Timestamp),
    ConnectionCount=count(), RemoteIpCount=dcount(RemoteIP),
    PrimaryRemoteIp=take_any(RemoteIP), RemoteIps=make_set(RemoteIP, 30),
    LocalAddresses=make_set(LocalIP, 10), LocalPorts=make_set(LocalPort, 5),
    RemotePorts=make_set(RemotePort, 20), Protocols=make_set(Protocol, 5),
    RemoteServiceProcess=take_any(InitiatingProcessFileName),
    ServiceProcesses=make_set(InitiatingProcessFileName, 5),
    ServiceAccounts=make_set(strcat(InitiatingProcessAccountDomain, "\\",
        InitiatingProcessAccountName), 10), ReportIds=make_set(ReportId, 50)
    by DeviceId, DeviceName, CloudPlatforms, CloudResourceIdentifier,
        AzureResourceId, AwsResourceName, GcpFullResourceName, IsInternetFacing
| project Timestamp=LastSeen, FirstSeen, DeviceId, DeviceName, CloudPlatforms,
    CloudResourceIdentifier, AzureResourceId, AwsResourceName,
    GcpFullResourceName, IsInternetFacing, PrimaryRemoteIp, RemoteIpCount,
    RemoteIps, ConnectionCount, LocalAddresses, LocalPorts, RemotePorts,
    Protocols, RemoteServiceProcess, ServiceProcesses, ServiceAccounts, ReportIds
| order by Timestamp desc
```

#### How it works:

The query resolves the latest Defender inventory for devices carrying an Azure, AWS, or GCP resource identifier, joins successful inbound endpoint connections, and requires the expected SSH or RDP service process together with its local port and a public peer.

#### Operationalization:

* Entity mappings: Map `DeviceName` to Host, `PrimaryRemoteIp` to IP, and `RemoteServiceProcess` to Process; retain the multi-cloud `CloudResourceIdentifier` as a custom detail.
* Triage: Confirm the resource's public exposure, NSG or firewall rule, JIT state, bastion and VPN logs, source ownership, login event and account, process ancestry, cloud control-plane operations, and subsequent movement.
* Tuning and false positives: Maintain approved source ranges and management paths by cloud resource, port, service process, owner, and change window. Validate RDP service-host identity locally because `svchost.exe` hosts multiple Windows services.
* Validation: Connect to an isolated test VM through an approved direct SSH and RDP path, confirm cloud inventory and inbound action/process fields, then repeat through the sanctioned bastion or VPN to build exclusions.

#### Sources:

* [MITRE ATT&CK T1021.008 — Direct Cloud VM Connections](https://attack.mitre.org/techniques/T1021/008/)
* [Microsoft Learn — DeviceNetworkEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table)
* [Microsoft Learn — DeviceInfo table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceinfo-table)

---

### [[T1080]] - Taint Shared Content — Executable staged on a designated shared-content server then run elsewhere

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0008-t1080-shared-content-hash-propagation
> tactic_id:: TA0008
> tactic:: Lateral Movement
> technique_id:: T1080
> technique_name:: Taint Shared Content
> query_name:: Executable staged on a designated shared-content server then run elsewhere
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender tables DeviceInfo, DeviceFileEvents, DeviceProcessEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, DeviceManualTags, ActionType, FileName, FolderPath, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountDomain, InitiatingProcessAccountName, AccountDomain, AccountName, ProcessCommandLine, ProcessId, ReportId
> platforms:: Windows
> entity_mapping:: Host=DeviceName; Account=ExecutionAccount; Process=FileName; FileHash=ExecutedSHA1
> lookback:: 24h for file and process events; 7d for current device inventory
> schedule:: Interactive hunt only; use a deployment-aware time window and final event-time filter before scheduled-rule conversion
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: High
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Lateral_Movement, Taint_Shared_Content, Shared_Content, Hash_Correlation

* Detection hypothesis: An executable created, modified, or renamed on a server deliberately tagged as hosting shared content and then executed with the same hash on a second device may represent content tainting used to obtain lateral execution.
* ATT&CK mapping rationale: T1080 requires adversary-modified shared content that is later executed by a user; this hunt requires both a staged executable artifact and same-hash execution on a different device in temporal order.
* Telemetry requirements: Defender must onboard the shared-content server and consumer endpoints, populate SHA1 for both file and process events, and apply the exact manual device tag `SharedContentServer` only to servers whose monitored paths host user-consumed shared content.
* Surface note: The correlation establishes cross-device propagation and execution, but does not prove the file arrived over SMB or was maliciously altered. Approved software distribution and administrative shares can produce the same sequence.

#### KQL hunting starter:

```kql
let InventoryLookback = 7d;
let EventLookback = 24h;
let PropagationWindow = 4h;
let SharedContentDevices = materialize(
    DeviceInfo
    | where Timestamp >= ago(InventoryLookback)
    | summarize arg_max(Timestamp, *) by DeviceId
    | where DeviceManualTags has "SharedContentServer"
    | project SharedDeviceId=DeviceId, SharedDeviceName=DeviceName,
        SharedDeviceTags=DeviceManualTags);
let SharedExecutables = materialize(
    DeviceFileEvents
    | where Timestamp >= ago(EventLookback)
    | where ActionType in~ ("FileCreated", "FileModified", "FileRenamed")
    | where FileName matches regex @"(?i)\.(?:exe|com|scr)$"
    | where isnotempty(SHA1)
    | join kind=inner SharedContentDevices
        on $left.DeviceId == $right.SharedDeviceId
    | extend StagingAccount=iff(isnotempty(InitiatingProcessAccountDomain),
        strcat(InitiatingProcessAccountDomain, "\\", InitiatingProcessAccountName),
        InitiatingProcessAccountName)
    | project StageTime=Timestamp, SharedDeviceId, SharedDeviceName,
        SharedDeviceTags, StagedAction=ActionType, StagedFileName=FileName,
        StagedFolderPath=FolderPath, StagedSHA1=SHA1, StagingAccount,
        StagingProcess=InitiatingProcessFileName,
        StagingCommand=InitiatingProcessCommandLine,
        StagingReportId=ReportId);
DeviceProcessEvents
| where Timestamp >= ago(EventLookback)
| where FileName matches regex @"(?i)\.(?:exe|com|scr)$"
| where isnotempty(SHA1)
| extend ExecutionTime=Timestamp, ExecutedSHA1=SHA1,
    ExecutionAccount=iff(isnotempty(AccountDomain),
        strcat(AccountDomain, "\\", AccountName), AccountName)
| join kind=inner SharedExecutables
    on $left.ExecutedSHA1 == $right.StagedSHA1
| where DeviceId != SharedDeviceId
| where ExecutionTime between (StageTime .. StageTime + PropagationWindow)
| project Timestamp=ExecutionTime, StageTime, DeviceId, DeviceName,
    ExecutionAccount, FileName, FolderPath, ProcessCommandLine, ProcessId,
    ExecutedSHA1, SharedDeviceId, SharedDeviceName, SharedDeviceTags,
    StagedAction, StagedFileName, StagedFolderPath, StagingAccount,
    StagingProcess, StagingCommand, StagingReportId, ReportId
| order by Timestamp desc
```

#### How it works:

The query resolves current inventory for explicitly tagged shared-content servers, captures executable file changes on those devices, and joins them by SHA1 to execution on a different endpoint within four hours. A process name or port alone is insufficient.

#### Operationalization:

* Entity mappings: Map the consuming `DeviceName` to Host, `ExecutionAccount` to Account, executed `FileName` to Process, and `ExecutedSHA1` to FileHash; retain the staging server, path, process, and account as custom evidence.
* Triage: Confirm that `StagedFolderPath` is actually published, retrieve and analyze the hash, identify who changed it, review ACL and share audit events, inspect the consumer's session and ancestry, and search for additional executions.
* Tuning and false positives: Tag only true shared-content servers; maintain approved package, patch, logon-script, and software-deployment hashes and publishers; tune by staging path, deployment account, consumer population, and change window.
* Validation: Tag an isolated lab share server, place a harmless unique executable in a test share, execute that exact artifact on a second onboarded endpoint, and verify device inequality, hash equality, and temporal ordering.

#### Sources:

* [MITRE ATT&CK T1080 — Taint Shared Content](https://attack.mitre.org/techniques/T1080/)
* [Microsoft Learn — DeviceFileEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table)
* [Microsoft Learn — DeviceProcessEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
* [Microsoft Learn — DeviceInfo table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceinfo-table)

---

### [[T1021.005]] - VNC — Successful internal VNC client connection

> [!metadata]+ Detection Metadata
> query_id:: sentinel-ta0008-t1021-005-internal-vnc-client-connection
> tactic_id:: TA0008
> tactic:: Lateral Movement
> technique_id:: T1021.005
> technique_name:: VNC
> query_name:: Successful internal VNC client connection
> query_kind:: Hunting starter
> surfaces:: Microsoft Defender portal Advanced Hunting (Defender XDR data)
> sentinel_tables:: None; Defender table DeviceNetworkEvents
> asim_schemas:: None
> data_connectors:: Microsoft Defender for Endpoint
> required_columns:: Timestamp, DeviceId, DeviceName, ActionType, LocalIP, LocalPort, RemoteIP, RemoteIPType, RemotePort, RemoteUrl, Protocol, InitiatingProcessAccountDomain, InitiatingProcessAccountName, InitiatingProcessAccountSid, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine, InitiatingProcessId, InitiatingProcessSHA1, InitiatingProcessParentFileName, ReportId
> platforms:: Windows, Linux
> entity_mapping:: Host=DeviceName; Account=PrimaryAccount; IP=RemoteIP; Process=InitiatingProcessFileName; FileHash=InitiatingProcessSHA1
> lookback:: 24h
> schedule:: Interactive hunt only; convert only after approved remote-support inventory and site-specific address handling are validated
> validation_status:: Syntax reviewed; tenant validation required
> confidence_level:: Medium
> last_reviewed:: 2026-09-16
> tags:: KQL, Sentinel, MITRE/Lateral_Movement, VNC, Remote_Services, Internal_Connection

* Detection hypothesis: A recognized VNC viewer successfully connecting to a private endpoint on a VNC display or web-client port may represent remote-service lateral movement.
* ATT&CK mapping rationale: T1021.005 covers VNC use for remote access; this hunt requires a successful connection, an internal destination, a VNC-associated port, and a known viewer process instead of inferring the protocol from one field.
* Telemetry requirements: Defender network telemetry must expose successful connection action types, destination classification and port, and the initiating VNC client process with account and hash context.
* Surface note: This query observes the client-side network connection, not authentication success, interactive control, or the identity used on the remote host. Sanctioned helpdesk and administration are common.

#### KQL hunting starter:

```kql
let Lookback = 24h;
DeviceNetworkEvents
| where Timestamp >= ago(Lookback)
| where ActionType == "ConnectionSuccess"
| where RemoteIPType =~ "Private" or ipv4_is_private(RemoteIP) == true
| where RemotePort == 5800 or RemotePort between (5900 .. 5999)
| where InitiatingProcessFileName in~
    ("vncviewer.exe", "vncviewer", "tvnviewer.exe", "tvnviewer",
     "ultravncviewer.exe", "ultravncviewer", "vinagre", "remmina")
| extend PrimaryAccount=iff(isnotempty(InitiatingProcessAccountDomain),
    strcat(InitiatingProcessAccountDomain, "\\", InitiatingProcessAccountName),
    InitiatingProcessAccountName)
| extend VncTransport=iff(RemotePort == 5800,
    "VNC browser transport", "VNC display transport")
| project Timestamp, DeviceId, DeviceName, PrimaryAccount,
    InitiatingProcessAccountSid, LocalIP, LocalPort, RemoteIP, RemoteIPType,
    RemotePort, RemoteUrl, Protocol, VncTransport, InitiatingProcessFileName,
    InitiatingProcessFolderPath, InitiatingProcessCommandLine,
    InitiatingProcessId, InitiatingProcessSHA1,
    InitiatingProcessParentFileName, ReportId
| order by Timestamp desc
```

#### How it works:

The hunt intersects four independent signals: successful client egress, an internal address, a conventional VNC display or browser port, and a recognized VNC viewer executable. It retains the actual endpoint and initiating identity rather than treating an installed viewer as use.

#### Operationalization:

* Entity mappings: Map source `DeviceName` to Host, `PrimaryAccount` to Account, `RemoteIP` to IP, viewer name to Process, and viewer SHA1 to FileHash.
* Triage: Identify the destination host from DHCP, DNS, and endpoint inventory; confirm remote-side authentication and session logs; review viewer ancestry and command line; and correlate credential use, file transfer, and later execution.
* Tuning and false positives: Maintain approved VNC products, support accounts, jump hosts, destination groups, service windows, and viewer hashes. Add tenant-specific viewer names only after validating their network attribution.
* Validation: Establish an approved VNC session between isolated onboarded hosts and verify success action, internal-address classification, process attribution, port handling, and account fields.

#### Sources:

* [MITRE ATT&CK T1021.005 — VNC](https://attack.mitre.org/techniques/T1021/005/)
* [Microsoft Learn — DeviceNetworkEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table)
