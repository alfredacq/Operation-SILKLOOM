# Operation SILKLOOM

## Larkfield Consulting | Threat Hunting Investigation

**Tools:** Microsoft Defender Advanced Hunting (KQL), CyberChef, CVE records

**Investigation window:** 22 October 2026, 21:00 UTC – 23 October 2026, 04:00 UTC

**Baseline:** 18–25 October 2026; follow-up through 25 October

## Contents

- [Executive summary](#executive-summary)
- [Environment and approach](#environment-and-approach)
- [1. Alert triage and validation](#1-alert-triage-and-validation)
- [2. Initial access and exploitation](#2-initial-access-and-exploitation)
- [3. Post-exploitation](#3-post-exploitation)
- [4. Privilege escalation and credential access](#4-privilege-escalation-and-credential-access)
- [5. SSH access and lateral movement](#5-ssh-access-and-lateral-movement)
- [6. Command and control and persistence](#6-command-and-control-and-persistence)
- [7. Data collection and unauthorized cloud access](#7-data-collection-and-unauthorized-cloud-access)
- [8. Detection gaps and operator assessment](#8-detection-gaps-and-operator-assessment)
- [Consolidated timeline](#consolidated-timeline)
- [Indicators of compromise](#indicators-of-compromise)
- [MITRE ATT&CK mapping](#mitre-attck-mapping)
- [Recommendations](#recommendations)
- [Conclusion](#conclusion)

## Executive summary

I investigated an intrusion in a simulated consulting environment by correlating application, endpoint, authentication, database and cloud logs. The evidence traced activity from Flowise to the PostgreSQL server and Azure Blob Storage, including shell execution, elevated commands, SSH lateral movement, implant communications and cron-based persistence activity.

The most significant confirmed impact was 55 successful downloads of 55 distinct blobs from the client-documents container using storage account key1. PostgreSQL also recorded a client table COPY statement alongside creation of a local CSV file. Alert validation distinguished routine administration from malicious activity and identified weaknesses in process-lineage and file-event detection.

## Environment and approach

| Asset | Role |
| --- | --- |
| lk-flow01 (10.8.0.10) | Flowise 3.0.4 application server |
| lk-pg01 (10.8.0.20) | PostgreSQL 16 database server |
| caldermoordocs | Azure Storage account |

I used Sysmon process, network and file events, Linux syslog (including nginx and SSH), PostgreSQL logs, Azure Activity, Blob Storage logs and security alerts. I compared suspicious events with baseline activity, correlated process IDs within the same host and used OriginalTime rather than ingestion time. All times in this report are UTC; screenshots display local time (CDT, UTC−5).

## 1. Alert triage and validation

### Administrative activity

Azure Run Command records showed two administrative sessions beginning at 21:17:01 and 21:17:33 on 22 October, from 51.140.214.67. The displayed caller begins with **it.admin@larkfield**. The activity preceded the intrusion.

**KQL Query Used**

```kusto
LarkfieldAzureActivity_CL
| where OriginalTime between (datetime(2026-10-22 21:15) .. datetime(2026-10-22 21:20))
| where OperationNameValue has "RUNCOMMAND"
| summarize rows = count(), first_seen = min(OriginalTime) by Caller, CallerIpAddress, ResourceId
```

![Investigation evidence 1](images/evidence-01.png)

### Log deletion alert

PW-LARK-0009 (log file deleted) was a benign positive: routine Sysstat maintenance (/usr/lib/sysstat/sa2) ran at 00:07:04 on 23 October and accounted for the deletion of /var/log/sysstat/sa14.

**KQL Query Used**

```kusto
LarkfieldSysmonProcess_CL
| where Computer == "lk-pg01" and EventID == 1
| where OriginalTime between (datetime(2026-10-23 00:07:00) .. datetime(2026-10-23 00:07:10))
| project OriginalTime, User, Image, CommandLine, ParentCommandLine
| order by OriginalTime asc
```

![Investigation evidence 2](images/evidence-02.png)

### SSH key alert

At 02:14:01 on 23 October, the SSH client (/usr/bin/ssh) wrote to /home/deploy/.ssh/known_hosts on lk-pg01, rather than the authorized_keys file named by the alert.

**KQL Query Used**

```kusto
LarkfieldSysmonFile_CL
| where Computer == "lk-pg01" and EventID == 11
| where OriginalTime between (datetime(2026-10-23 02:14:01) .. datetime(2026-10-23 02:14:02))
| where TargetFilename contains "/.ssh/"
| project OriginalTime, Image, TargetFilename
```

![Investigation evidence 3](images/evidence-03.png)

*Evidence 1.3 — query result*

## 2. Initial access and exploitation

At 22:33:10 on 22 October, **45.207.216.55** accessed the password-reset and login routes in rapid succession with successful HTTP responses. **CVE-2025-58434** (See Evidence 2.2) documents a password-reset token disclosure vulnerability in Flowise (https://www.cve.org/CVERecord?id=CVE-2025-58434).

**KQL Query Used**

```kusto
LarkfieldSyslog_CL
| where Computer == "lk-flow01"
| where OriginalTime between (datetime(2026-10-18) .. datetime(2026-10-26))
| where SyslogMessage startswith "nginx:"
| parse SyslogMessage with "nginx: " ClientIP " " * '"' Method " " Path " HTTP/" * '"' " " Status:int " " *
| where Path has_any ("forgot-password", "reset-password", "login")
| where not(ClientIP startswith "10.")
| where Status between (200 .. 299)
| summarize Routes = make_set(Path), Timeline = make_list(pack("Time", OriginalTime, "Path", Path, "Status", Status)) by ClientIP
| where tostring(Routes) contains "forgot-password"
    and tostring(Routes) contains "reset-password"
    and tostring(Routes) contains "login"
| project ClientIP, Timeline
```

![Investigation evidence 4](images/evidence-04.png)

*Evidence 2.1 — query result*

**Supporting reference — 2.2**

CVE record lookup (no KQL).

![Investigation evidence 5](images/evidence-05.png)

*Evidence 2.2*

### Exploit response code & execution CVE

At 22:52:39 on 22 October, process telemetry recorded a shell spawned by Flowise. At 22:52:49, nginx logged HTTP 499 for a CustomMCP request from **45.207.216.55**. The shell execution demonstrates why a client-closed HTTP response alone is insufficient to rule out exploitation. **CVE-2025-59528** documents unsafe CustomMCP code evaluation.

**KQL Query Used**

```kusto
LarkfieldSyslog_CL
| where Computer == "lk-flow01"
| where OriginalTime between (datetime(2026-10-22 22:52:39) .. datetime(2026-10-22 22:53:39))
| where SyslogMessage startswith "nginx:"
| where SyslogMessage contains "45.207.216.55"
| parse SyslogMessage with "nginx: " ClientIP " " * '"' Method " " Path " HTTP/" * '"' " " Status:int " " *
| project OriginalTime, ClientIP, Method, Path, Status
| order by OriginalTime asc
```

![Investigation evidence 6](images/evidence-06.png)

*Evidence 2.3 — query result*

## 3. Post-exploitation

### Second callback

At **01:20:55 on 23 October**, /usr/bin/nc.openbsd made a second connection to 193.29.13.179:9001 from lk-flow01.

Network telemetry provided independent evidence of the second callback.

**KQL Query Used**

```kusto
LarkfieldSysmonNetwork_CL
| where Computer == "lk-flow01" and EventID == 3
| where OriginalTime between (datetime(2026-10-22 22:52:39) .. datetime(2026-10-23 04:00:00))
| where DestinationIp endswith "193.29.13.179" and DestinationPort == 9001
| project OriginalTime, Image, DestinationIp, DestinationPort
| order by OriginalTime asc
| serialize
| where row_number() == 2
```

![Investigation evidence 7](images/evidence-07.png)

*Evidence 3.1 — query result*

### Upgrade payload

At 22:52:44 on 22 October, Sysmon recorded execution of an encoded Python payload. I decoded it offline using CyberChef and identified /usr/bin/bash as the interactive shell specified in the payload.

**KQL Query Used**

```kusto
LarkfieldSysmonProcess_CL
| where Computer == "lk-flow01" and EventID == 1
| where OriginalTime between (datetime(2026-10-22 22:52:44) .. datetime(2026-10-22 22:52:45))
| where Image contains "python"
| project OriginalTime, Image, CommandLine
```

![Investigation evidence 8](images/evidence-08.png)

*Evidence 3.2.1 — query result*

**Supporting reference — 3.2.2**

CyberChef recipe: From Base64 → Zlib Inflate (no KQL).

![Investigation evidence 9](images/evidence-09.png)

*Evidence 3.2.2*

### Environment dump

At 22:58:03 on 22 October, the attacker executed cat /proc/513067/environ. I extracted the PID and correlated it with process creation records, identifying Flowise as the target.

**KQL Query Used**

```kusto
LarkfieldSysmonProcess_CL
| where Computer == "lk-flow01" and EventID == 1
| where OriginalTime between (datetime(2026-10-22 21:00:00) .. datetime(2026-10-23 04:00:00))
| where CommandLine contains "/proc/" and CommandLine contains "/environ"
| extend TargetPID = extract(@"/proc/(\d+)/environ", 1, CommandLine)
| where isnotempty(TargetPID)
| join kind=inner (
    LarkfieldSysmonProcess_CL
    | where Computer == "lk-flow01" and EventID == 1
    | project TargetPID = tostring(ProcessId), TargetProcess = CommandLine, ProcessStart = OriginalTime
) on TargetPID
| where ProcessStart <= OriginalTime
| project OriginalTime, CommandLine, TargetPID, TargetProcess
| top 1 by OriginalTime asc
```

![Investigation evidence 10](images/evidence-10.png)

*Evidence 3.3 — query result*

## 4. Privilege escalation and credential access

The attacker enumerated sudo permissions and invoked **sudo node /tmp/decrypt.js** at 23:06:48 on 22 October. Subsequent commands included a NODE_PATH argument, a search for the **pg** **Node.js** (See Evidence 4.2) library and a retry of the script.

**KQL Query Used**

```kusto
LarkfieldSysmonProcess_CL
| where Computer == "lk-flow01" and EventID == 1
| where OriginalTime between (datetime(2026-10-22 22:52:39) .. datetime(2026-10-23 04:00:00))
| where Image endswith "/sudo"
| project OriginalTime, User, ParentImage, CommandLine
| order by OriginalTime asc
```

![Investigation evidence 11](images/evidence-11.png)

*Evidence 4.1 — query result*

**KQL Query Used**

```kusto
LarkfieldSysmonProcess_CL
| where Computer == "lk-flow01" and EventID == 1
| where OriginalTime between (datetime(2026-10-22 23:07:17) .. datetime(2026-10-22 23:09:08))
| where User == "lkadmin"
| project OriginalTime, Image, CommandLine
| order by OriginalTime asc
```

![Investigation evidence 12](images/evidence-12.png)

*Evidence 4.2 — query result*

### Credential store query

At 23:09:08 on 22 October, PostgreSQL logged **SELECT name, "encryptedData" FROM credential** under flowise_app, coinciding with a sudo invocation of /tmp/decrypt.js.

**KQL Query Used**

```kusto
LarkfieldPostgres_CL
| where Computer == "lk-pg01"
| where OriginalTime between (datetime(2026-10-22 23:09:08) .. datetime(2026-10-22 23:09:09))
| where DbUser == "flowise_app"
| where Statement !contains "execute"
| where Statement contains "SELECT"
| project OriginalTime, DbUser, DbName, Statement
```

![Investigation evidence 13](images/evidence-13.png)

*Evidence 4.3 — query result*

### Storage credential file

At 01:56:20 on 23 October, the attacker invoked sudo to read **/opt/larkfield/caldermoor.env**. Section 8 correlates this command with subsequent public storage account key usage.

**KQL Query Used**

```kusto
LarkfieldSysmonProcess_CL
| where Computer == "lk-flow01" and EventID == 1
| where OriginalTime between (datetime(2026-10-22 23:09:08) .. datetime(2026-10-23 04:00:00))
| where Image endswith "/sudo"
| where CommandLine contains "readFileSync"
| project OriginalTime, User, CommandLine
| order by OriginalTime asc
```

![Investigation evidence 14](images/evidence-14.png)

*Evidence 4.4 — query result*

## 5. SSH access and lateral movement

Successful **SSH public-key** authentication as lkadmin on lk-flow01 was associated with the fingerprint shown below.

**KQL Query Used**

```kusto
LarkfieldSyslog_CL
| where Computer == "lk-flow01"
| where OriginalTime between (datetime(2026-10-23 01:23:00) .. datetime(2026-10-23 04:00:00))
| where SyslogMessage contains "Accepted publickey"
| where SyslogMessage contains "lkadmin"
| extend Fingerprint = extract(@"SHA256:[A-Za-z0-9+/=]+", 0, SyslogMessage)
| distinct Fingerprint
```

![Investigation evidence 15](images/evidence-15.png)

*Evidence 5.1 — query result*

### Implant delivery

At 01:26:55 on 23 October, **/usr/lib/openssh/sftp-server** created /tmp/flowise-healthcheck on lk-flow01. Subsequent network telemetry recorded connections from this executable.

**KQL Query Used**

```kusto
LarkfieldSysmonFile_CL
| where Computer == "lk-flow01" and EventID == 11
| where OriginalTime between (datetime(2026-10-22 21:00:00) .. datetime(2026-10-23 04:00:00))
| where TargetFilename == "/tmp/flowise-healthcheck"
| project OriginalTime, Image, ProcessId, TargetFilename
| order by OriginalTime asc
```

![Investigation evidence 16](images/evidence-16.png)

*Evidence 5.2 — query and result*

### Database host account

At 01:35:46 on 23 October, lk-pg01 accepted **SSH** **public-key** authentication as deploy from lk-flow01 (10.8.0.10), establishing lateral movement between the hosts.

**KQL Query Used**

```kusto
LarkfieldSyslog_CL
| where Computer == "lk-pg01"
| where OriginalTime between (datetime(2026-10-23 01:30:00) .. datetime(2026-10-23 04:00:00))
| where SyslogMessage contains "Accepted "
| parse SyslogMessage with * "Accepted " Method " for " Account " from " SourceIP " port " *
| where SourceIP == "10.8.0.10"
| project OriginalTime, Computer, Account, Method, SourceIP
| top 1 by OriginalTime asc
```

![Investigation evidence 17](images/evidence-17.png)

*Evidence 5.3 — query result*

## 6. Command and control and persistence

The implant **/tmp/flowise-healthcheck** communicated with 193.29.13.179:4443. PID 522978 generated 214 connections, compared with 27 from **PID 521597**.

**KQL Query Used**

```kusto
LarkfieldSysmonNetwork_CL
| where Computer == "lk-flow01" and EventID == 3
| where OriginalTime between (datetime(2026-10-22 21:00:00) .. datetime(2026-10-23 04:00:00))
| where Image == "/tmp/flowise-healthcheck"
| summarize Connections = count(),
    FirstSeen = min(OriginalTime),
    LastSeen = max(OriginalTime)
    by ProcessId, DestinationIp, DestinationPort
| order by Connections desc
```

![Investigation evidence 18](images/evidence-18.png)

*Evidence 6.1 — query result*

### Beacon interval

The 213 intervals for PID 522978 averaged **30.34 seconds** (median 24.14 seconds), with substantial variation rather than a fixed 30-second beacon.

**KQL Query Used**

```kusto
LarkfieldSysmonNetwork_CL
| where Computer == "lk-flow01" and EventID == 3
| where OriginalTime between (datetime(2026-10-22 21:00:00) .. datetime(2026-10-23 04:00:00))
| where Image == "/tmp/flowise-healthcheck" and ProcessId == 522978
| where DestinationIp == "193.29.13.179" and DestinationPort == 4443
| order by OriginalTime asc
| serialize
| extend GapSeconds = (OriginalTime - prev(OriginalTime)) / 1s
| where isnotnull(GapSeconds)
| summarize Intervals = count(),
    AverageSeconds = round(avg(GapSeconds), 2),
    MedianSeconds = percentile(GapSeconds, 50),
    MinSeconds = min(GapSeconds),
    MaxSeconds = max(GapSeconds),
    StdDev = round(stdev(GapSeconds), 2)
```

![Investigation evidence 19](images/evidence-19.png)

*Evidence 6.2 — query result*

### Internal pivot

On lk-pg01, /tmp/PGWORKER2 and /tmp/.pg-maintenance generated six network events targeting **10.8.0.10:1234**.

**KQL Query Used**

```kusto
LarkfieldSysmonNetwork_CL
| where Computer == "lk-pg01" and EventID == 3
| where OriginalTime between (datetime(2026-10-23 01:30:00) .. datetime(2026-10-23 04:00:00))
| where Image startswith "/tmp/"
| summarize Connections = count(),
    FirstSeen = min(OriginalTime),
    LastSeen = max(OriginalTime)
    by Image, DestinationIp, DestinationPort
| order by Connections desc
```

![Investigation evidence 20](images/evidence-20.png)

*Evidence 6.3 — query result*

### First launch on lk-pg01

The first observed execution among the investigated database implants was /tmp/.pg-maintenance on 2026-10-23 at **01:53:31**, under deploy, before the later agentless malware alert.
**KQL query** **used**

**KQL Query Used**

```kusto
LarkfieldSysmonProcess_CL
| where Computer == "lk-pg01" and EventID == 1
| where OriginalTime between (datetime(2026-10-22 21:00:00) .. datetime(2026-10-24 01:55:00))
| where Image in ("/tmp/.pg-maintenance", "/tmp/PGWORKER", "/tmp/PGWORKER2")
| project OriginalTime, User, ProcessId, ParentImage, Image, CommandLine
| top 1 by OriginalTime asc
```

![Investigation evidence 21](images/evidence-21.png)

*Evidence 6.4 — query result*

### Reboot survival

At 02:11:54 on 23 October, crontab commands ran under lkadmin. On 25 October at 02:49:20, a cron session for lkadmin and a shell command targeting /tmp/flowise-healthcheck were recorded at the same second, providing evidence of **cron-based** persistence activity.

**KQL Query Used**

Query reconstructed from the visible portion and investigation notes; verify against the original editor.

```kusto
union
(
    LarkfieldSysmonProcess_CL
    | where Computer == "lk-flow01" and EventID == 1
    | where User == "lkadmin"
    | where (
        OriginalTime between (datetime(2026-10-23) .. datetime(2026-10-24))
        and Image endswith "/crontab"
    ) or (
        OriginalTime between (datetime(2026-10-25 02:48:00) .. datetime(2026-10-25 03:00:00))
        and CommandLine contains "/tmp/flowise-healthcheck"
    )
    | project OriginalTime, Computer, Evidence = CommandLine
),
(
    LarkfieldSyslog_CL
    | where Computer == "lk-flow01"
    | where OriginalTime between (datetime(2026-10-25 02:49:20) .. datetime(2026-10-25 02:49:21))
    | where SyslogMessage contains "cron:session"
    | where SyslogMessage contains "session opened for user lkadmin"
    | project OriginalTime, Computer, Evidence = SyslogMessage
)
| order by OriginalTime asc
```

![Investigation evidence 22](images/evidence-22.png)

*Evidence 6.5 — query result*

## 7. Data collection and unauthorized cloud access

At 01:33:46 on 23 October, PostgreSQL logged COPY client_projects TO STDOUT WITH CSV HEADER under app_reader, while Sysmon recorded creation of **/tmp/.pg_cache.csv** on lk-flow01. These correlated events establish local data staging.

**KQL Query Used**

```kusto
union
(
    LarkfieldPostgres_CL
    | where Computer == "lk-pg01"
    | where OriginalTime between (datetime(2026-10-23 01:33:00) .. datetime(2026-10-23 01:34:00))
    | where DbUser == "app_reader"
    | where Statement contains "COPY client_projects"
    | project OriginalTime, Computer, Evidence = Statement
),
(
    LarkfieldSysmonFile_CL
    | where Computer == "lk-flow01" and EventID == 11
    | where OriginalTime between (datetime(2026-10-23 01:33:00) .. datetime(2026-10-23 01:34:00))
    | where TargetFilename contains "pg_cache"
    | project OriginalTime, Computer, Evidence = TargetFilename
)
| order by OriginalTime asc
```

![Investigation evidence 23](images/evidence-23.png)

*Evidence 7.1 — query result*

### Reporting role first success

At **01:24:37** on 23 October, app_reader successfully authenticated PostgreSQL from lk-flow01 (10.8.0.10) using MD5 authentication.

**KQL Query Used**

```kusto
let Connections = LarkfieldPostgres_CL
| where Computer == "lk-pg01"
| where OriginalTime between (datetime(2026-10-22 21:00:00) .. datetime(2026-10-23 04:00:00));
Connections
| where DbUser == "app_reader"
| where Message contains "connection authenticated"
| join kind=inner (
    Connections
    | where Message contains "connection received"
    | extend SourceIP = extract(@"host=(\S+)", 1, Message)
    | where SourceIP == "10.8.0.10"
    | project Pid, SourceIP, ConnectionTime = OriginalTime
) on Pid
| where abs(datetime_diff("second", OriginalTime, ConnectionTime)) <= 5
| extend AuthMethod = extract(@"method=(\S+)", 1, Message)
| project OriginalTime, Computer, DbUser, SourceIP, AuthMethod, Pid
| top 1 by OriginalTime asc
```

![Investigation evidence 24](images/evidence-24.png)

*Evidence 7.2 — query result*

### Blob download count

Storage logs showed 55 successful GetBlob requests for **55 distinct blobs in** **client-documents** **from** **45.207.216.55**, authenticated using AccountKey.

**KQL Query Used**

```kusto
LarkfieldStorageBlob_CL
| where OriginalTime between (datetime(2026-10-18) .. datetime(2026-10-26))
| where OperationName == "GetBlob"
| where toint(StatusCode) between (200 .. 299)
| where CallerIpAddress has "45.207.216.55"
| extend Container = extract(@"https?://[^/]+/([^/?]+)", 1, Uri)
| extend SourceIP = tostring(split(CallerIpAddress, ":")[0])
| summarize Downloads = count(),
    UniqueBlobs = count_distinct(tostring(split(Uri, "?")[0]))
    by SourceIP, AuthenticationType, Container
```

![Investigation evidence 25](images/evidence-25.png)

*Evidence 7.3 — query result*

### Signing key and blast radius

The attacker and the legitimate SAS-based fetcher both used key1. The fetcher generated 903 successful GetBlob requests. Regenerate key1 immediately and replace affected SAS credentials as part of the same containment action. Review /opt/larkfield/caldermoor.env for other exposed credentials.

**KQL Query Used**

```kusto
LarkfieldStorageBlob_CL
| where OriginalTime between (datetime(2026-10-18) .. datetime(2026-10-26))
| where OperationName == "GetBlob"
| where toint(StatusCode) between (200 .. 299)
| where CallerIpAddress has "45.207.216.55"
    or CallerIpAddress has "10.8.0.10"
| extend SourceIP = tostring(split(CallerIpAddress, ":")[0])
| extend SigningKey = extract(@"(key[12])\(", 1, AuthenticationHash)
| extend KeyHash = extract(@"key[12]\(([^)]+)\)", 1, AuthenticationHash)
| summarize Downloads = count()
    by SourceIP, AuthenticationType, SigningKey, KeyHash
```

![Investigation evidence 26](images/evidence-26.png)

*Evidence 7.4 — query result*

## 8. Detection gaps and operator assessment

The legitimate root-owned document fetcher discarded response bodies in **/dev/null**. Its baseline activity and 901 matching curl process events supported a **benign assessment**.

**KQL Query Used**

```kusto
LarkfieldSysmonProcess_CL
| where Computer == "lk-flow01" and EventID == 1
| where OriginalTime between (datetime(2026-10-18) .. datetime(2026-10-26))
| where User == "root" and Image endswith "/curl"
| where CommandLine contains "caldermoordocs.blob.core.windows.net"
| where CommandLine !contains "comp=list"
| extend OutputPath = extract(@"-o\s+(\S+)", 1, CommandLine)
| summarize Requests = count(),
    FirstSeen = min(OriginalTime),
    LastSeen = max(OriginalTime)
    by User, ParentImage, OutputPath
```

![Investigation evidence 27](images/evidence-27.png)

*Evidence 8.1 — query result*

### Key to first use

At 01:57:42 on 23 October, the first observed public AccountKey request (ListBlobs) occurred **82 seconds** after the elevated credential-file read.

**KQL Query Used**

```kusto
let CredentialRead = toscalar(
    LarkfieldSysmonProcess_CL
    | where Computer == "lk-flow01" and EventID == 1
    | where OriginalTime between (datetime(2026-10-23 01:00:00) .. datetime(2026-10-23 04:00:00))
    | where User == "root"
    | where CommandLine contains "/opt/larkfield/caldermoor.env"
    | where CommandLine contains "readFileSync"
    | summarize min(OriginalTime)
);
LarkfieldStorageBlob_CL
| where OriginalTime between (datetime(2026-10-23 01:00:00) .. datetime(2026-10-23 04:00:00))
| where AuthenticationType == "AccountKey"
| extend SourceIP = tostring(split(CallerIpAddress, ":")[0])
| where ipv4_is_private(SourceIP) == false
| top 1 by OriginalTime asc
| extend CredentialReadTime = CredentialRead
| extend ElapsedSeconds = datetime_diff("second", OriginalTime, CredentialReadTime)
| project CredentialReadTime, FirstKeyUse = OriginalTime,
    SourceIP, AuthenticationType, OperationName, ElapsedSeconds
```

![Investigation evidence 28](images/evidence-28.png)

*Evidence 8.2 — query result*

### Rule misattribution

Of three PW-LARK-0001 alerts, only **one** had the genuine Flowise Node.js process as its parent. The other two were spawned by /tmp/flowise-healthcheck. The alerts still represented suspicious activity, but the broad parent-name matching misattributed their origin.

**KQL Query Used**

```kusto
LarkfieldSysmonProcess_CL
| where Computer == "lk-flow01" and EventID == 1
| where OriginalTime between (datetime(2026-10-22 21:00:00) .. datetime(2026-10-23 04:00:00))
| where ProcessId in (513995, 521754, 524254)
| join kind=inner (
    LarkfieldSysmonProcess_CL
    | where Computer == "lk-flow01" and EventID == 1
    | project ParentProcessId = ProcessId, ActualParent = CommandLine,
        ParentStart = OriginalTime
) on ParentProcessId
| where ParentStart <= OriginalTime
| summarize arg_max(ParentStart, *) by ProcessId
| project OriginalTime, ProcessId, ParentProcessId, ActualParent
| order by OriginalTime asc
```

![Investigation evidence 29](images/evidence-29.png)

*Evidence 8.3.1 — query result*

**KQL Query Used**

```kusto
LarkfieldSysmonProcess_CL
| where Computer == "lk-flow01" and EventID == 1
| where OriginalTime between (datetime(2026-10-22 21:00:00) .. datetime(2026-10-23 04:00:00))
| where ProcessId in (513995, 521754, 524254)
| join kind=inner (
    LarkfieldSysmonProcess_CL
    | where Computer == "lk-flow01" and EventID == 1
    | project ParentProcessId = ProcessId, ActualParent = CommandLine,
        ParentStart = OriginalTime
) on ParentProcessId
| where ParentStart <= OriginalTime
| summarize arg_max(ParentStart, *) by ProcessId
| project OriginalTime, ProcessId, ParentProcessId, ActualParent
| order by OriginalTime asc
| summarize Answer = countif(ActualParent == "node /usr/bin/flowise start")
```

![Investigation evidence 30](images/evidence-30.png)

*Evidence 8.3.2 — query result*

### History wipe

At 02:30:24 on 23 October, Bash targeted /home/deploy/.bash_history for writing. Sysmon recorded FileCreate rather than FileDelete, highlighting a gap in deletion-only monitoring.

**KQL Query Used**

```kusto
LarkfieldSysmonFile_CL
| where Computer == "lk-pg01" and EventID == 11
| where OriginalTime between (datetime(2026-10-23 01:30:00) .. datetime(2026-10-23 04:00:00))
| where Image endswith "/bash"
| where TargetFilename startswith "/home/"
| where TargetFilename contains "history"
| project OriginalTime, Image, TargetFilename
| order by OriginalTime asc
```

![Investigation evidence 31](images/evidence-31.png)

*Evidence 8.4 — query result*

### Human-Driven Intrusion

At 02:19:51 on 23 October, a malformed bracketed-paste sequence ([200~) attached to chmod triggered the command-not-found handler on lk-pg01. This records interactive terminal input.

**KQL Query Used**

```kusto
LarkfieldSysmonProcess_CL
| where Computer == "lk-pg01" and EventID == 1
| where OriginalTime between (datetime(2026-10-22 21:00:00) .. datetime(2026-10-23 04:00:00))
| where CommandLine contains "[200~" or CommandLine contains "[201~"
| project OriginalTime, User, CommandLine
| top 1 by OriginalTime asc
```

![Investigation evidence 32](images/evidence-32.png)

*Evidence 8.5 — query result*

## Consolidated timeline

| Date (October 2026) | UTC | Event |
| --- | --- | --- |
| 22 | 21:17 | Legitimate administrative sessions |
| 22 | 22:33:10 | Password reset and login sequence |
| 22 | 22:52:39 | Initial reverse shell |
| 22 | 22:58:03 | Flowise environment read command |
| 22 | 23:06:48 | Sudo script invocation |
| 22 | 23:09:08 | Credential-store query |
| 23 | 01:20:55 | Second reverse-shell callback |
| 23 | 01:24:37 | Reporting-role authentication |
| 23 | 01:26:55 | Flowise implant delivered |
| 23 | 01:33:46 | COPY statement and CSV creation |
| 23 | 01:35:46 | SSH lateral movement |
| 23 | 01:53:31 | Database implant execution |
| 23 | 01:56:20 | Elevated credential-file read command |
| 23 | 01:57:42 | First public AccountKey request |
| 23 | 02:11:54 | Crontab commands |
| 23 | 02:19:51 | Terminal paste artefact |
| 23 | 02:30:24 | Bash history file write |
| 25 | 02:49:20 | Cron session and implant shell command |

## Indicators of compromise

| Indicator | Context |
| --- | --- |
| 45.207.216.55 | Initial access, SSH and cloud access |
| 193.29.13.179:9001 | Reverse-shell endpoint |
| 193.29.13.179:4443 | Implant C2 endpoint |
| /tmp/flowise-healthcheck | Flowise implant |
| /tmp/.pg-maintenance, /tmp/PGWORKER2 | Database implant paths |
| /tmp/decrypt.js | Credential-access script |
| /tmp/.pg_cache.csv | Database staging file |
| SHA256:KNsnXLJP+193vGL87PsMFWG5lJ4eO1qEFJgfJcHMtrA | Attacker-associated SSH key fingerprint |

## MITRE ATT&CK mapping

| Technique | Observed or assessed behavior |
| --- | --- |
| T1190 – Exploit Public-Facing Application | Flowise exploitation |
| T1059.004 – Unix Shell; T1059.006 – Python | Shell and Python execution |
| T1548.003 – Sudo and Sudo Caching | Elevated Node.js execution |
| T1552.001 – Credentials In Files | Environment and credential-file access |
| T1078 – Valid Accounts; T1021.004 – SSH | Compromised accounts and lateral movement |
| T1105 – Ingress Tool Transfer | SFTP implant delivery |
| T1053.003 – Cron | Scheduled persistence |
| T1213 – Data from Information Repositories; T1074.001 – Local Data Staging | Database collection and CSV staging |
| T1530 – Data from Cloud Storage | Unauthorized blob downloads |

## Recommendations

1. Isolate affected hosts, preserve forensic evidence and rebuild compromised systems from trusted images.

2. Patch Flowise to a supported, fixed release and restrict access to administrative and code-execution routes.

3. Revoke unauthorized SSH access and immediately regenerate key1. Replace affected SAS credentials during containment and prefer managed identities where supported. Rotate affected application and database credentials.

4. Restrict sudo privileges, particularly general-purpose interpreters, and segment application, database and management networks.

5. Improve detections for unusual process lineage, temporary-directory executables, cron changes, shell-history writes and anomalous storage key usage.

6. Assess the exposure of the 55 client documents and investigate whether the staged database data left the environment.

## Conclusion

I correlated telemetry across Flowise, PostgreSQL and Azure Blob Storage to reconstruct the intrusion and validate security alerts. The investigation established shell execution, elevated commands, SSH lateral movement, implant communications, cron-related activity, local database staging and 55 successful downloads of distinct client blobs using key1. Immediate priorities are containment, credential rotation, patching and improved detection coverage. The investigation demonstrates the value of validating alerts against raw telemetry rather than relying on alert names or HTTP response codes alone.
