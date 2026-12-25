# Microsoft Sentinel SIEM Lab

A home lab built on Azure. I sent logs from a Windows Server virtual machine, Active Directory and Microsoft Entra ID into Microsoft Sentinel. I ran security tests, wrote detection rules mapped to MITRE ATT&CK, and triaged the incidents they raised.

The incident report for the main test is in [INCIDENT_REPORT.md](INCIDENT_REPORT.md).

## Objective

* To learn how a SIEM (Security Information and Event Management) tool works in the industry.
* To understand KQL (Kusto Query Language), the language used to search logs in Sentinel.
* To create a virtual machine on Azure. This was my first time building a machine on a cloud platform. Before this I had only used VMware.
* To use Microsoft Sentinel and get familiar with the interface.
* To analyse log data and draw proper conclusions from it.
* To detect suspicious activity with my own rules and handle the incidents like a SOC (Security Operations Centre) analyst.

## Lab Setup

* Resource group `rg-sentinel-lab` in UK South. This holds the whole lab in one place.
* Log Analytics workspace `law-sentinel-lab`. This is where the logs are stored.
* Microsoft Sentinel, switched on over that workspace. This is the SIEM tool that searches and analyses the logs.
* Virtual machine `vm-win-lab` in UK West, running Windows Server 2025 Datacenter, with auto shutdown every evening.
* Azure Monitor Agent on the machine. This collects the logs and sends them out.
* Data collection rule `dcr-win-security` for the Windows Security log.
* Data collection rule `dcr-win-defender` for the Microsoft Defender log.
* Microsoft Entra ID audit logs, connected with the Microsoft Entra ID data connector.
* Active Directory domain `lab.local`, with `vm-win-lab` as the domain controller.

The logs travel from the machine, through the Azure Monitor Agent and the data collection rules, into the Log Analytics workspace, where Sentinel reads them. The Entra ID logs travel straight from Microsoft's cloud into the same workspace.

## Work Carried Out

1. Created an Azure free account and confirmed the free credit was active before building anything.
2. Created a resource group, a Log Analytics workspace and switched on Microsoft Sentinel.
3. Created a Windows Server 2025 virtual machine with auto shutdown.
4. Restricted remote desktop access to my own IP address using the network security group.
5. Connected the Windows Security log and the Defender log to Sentinel with two data collection rules.
6. Ran five tests on the machine. These were EICAR, AMSI, Controlled Folder Access, PUA and failed logins.
7. Connected Microsoft Entra ID audit logs, then created a test user, a group and an admin role assignment.
8. Turned the machine into an Active Directory domain controller and created an organizational unit, two users and a group.
9. Added a test user to the Domain Admins group, as an attacker would.
10. Wrote two detection rules and mapped each one to MITRE ATT&CK.
11. Wrote a correlation query that finds failed logins followed by a successful logon.
12. Triaged and closed the incidents the rules raised, and wrote an incident report.
13. Deleted the lab when it was finished.

## Tests and Findings

### 1. EICAR test file

I created the harmless EICAR antivirus test file with PowerShell. Defender detected it straight away and the file was gone when I checked with `Test-Path`. In Sentinel I found event 1116, which means a threat was detected, and event 1117, which showed the action was Quarantine and that it completed successfully.

### 2. AMSI test

AMSI (Antimalware Scan Interface) lets Defender scan a script before it runs. I typed the harmless Microsoft test text into PowerShell and Defender blocked it before it ran. Nothing was written to disk. In Sentinel the detection appears under event 1116 with the name `Virus:Win32/MpTest!amsi`.

### 3. Controlled Folder Access

I tried to write a file into the Documents folder from PowerShell. Defender did not allow it and PowerShell returned an error. Sentinel recorded one event 1123, which is the event for a Controlled Folder Access block.

### 4. PUA test

I downloaded a harmless PUA (Potentially Unwanted Application) test file from the internet. Defender gave a warning but the file stayed on the disk. I removed it by hand and checked again. In Sentinel event 1117 showed the action was Block and not Quarantine. Defender stopped the file from being used but did not move it away, which matches what I saw on the machine.

### 5. Entra ID role assignment

I gave a test user the User Administrator role in Entra ID. In Sentinel the `AuditLogs` table recorded the operation "Add member to role". My query showed who made the change and which user received the role.

### 6. Active Directory changes

After making the machine a domain controller, I created users and a group and added a user to Domain Admins. Sentinel recorded each action with its own event ID.

* 4720, a user account was created, for alice and bob.
* 4727, a security group was created, for IT Support.
* 4728, a member was added to a security group, once for IT Support and once for Domain Admins.

The same query also showed Active Directory creating its own built in accounts and groups during setup. Those rows show ANONYMOUS LOGON as the actor. Learning to tell that background activity apart from real changes was part of the exercise.

### 7. Failed logins followed by a success

I made 13 remote desktop login attempts with wrong passwords and then signed in with the correct one. My correlation query linked the two. It showed 13 failures for the account, the last one at 12:22:50, and a successful logon at 12:23:07 from the same IP address, 17 seconds later.

A second query showed that 7 of the 13 attempts used the user name `LAB/labadmin`, typed with the wrong slash. Windows did not read that as the labadmin account in the LAB domain. It treated it as a separate user name that does not exist.

## Detection Rules

| Rule | Severity | MITRE ATT&CK | Logic |
|---|---|---|---|
| Multiple failed logins for one account | Medium | Credential Access, T1110 Brute Force | Five or more events 4625 for the same account from the same IP address |
| User added to Domain Admins | High | Persistence, T1098 Account Manipulation | Event 4728 where the group is Domain Admins |

Both rules run every 5 minutes and look back 15 minutes. Both raised incidents during my tests. I triaged all of them and closed them as planned security testing.

## KQL Queries Used

Count the Defender events by event ID.

```
Event
| summarize count() by EventID
```

Find who gave an Entra ID role to whom.

```
AuditLogs
| where OperationName == "Add member to role"
| extend Actor = tostring(InitiatedBy.user.userPrincipalName)
| extend Target = tostring(TargetResources[0].userPrincipalName)
| project TimeGenerated, OperationName, Actor, Target, Result
```

Find Active Directory account and group changes.

```
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID in (4720, 4727, 4728)
| project TimeGenerated, EventID, Activity, SubjectUserName, TargetUserName, MemberName
```

Detection rule 1, repeated failed logins.

```
SecurityEvent
| where EventID == 4625
| summarize FailedAttempts = count() by TargetUserName, IpAddress, Computer
| where FailedAttempts >= 5
```

Detection rule 2, user added to Domain Admins.

```
SecurityEvent
| where EventID == 4728
| where TargetUserName == "Domain Admins"
| project TimeGenerated, Computer, SubjectUserName, TargetUserName, MemberName
```

Correlation, failed logins followed by a successful logon from the same IP address.

```
let failed = SecurityEvent
    | where TimeGenerated > ago(2h) and EventID == 4625
    | summarize FailedAttempts = count(), LastFailure = max(TimeGenerated) by IpAddress;
SecurityEvent
| where TimeGenerated > ago(2h) and EventID == 4624
| join kind=inner failed on IpAddress
| where TimeGenerated > LastFailure
| summarize FirstSuccess = min(TimeGenerated) by Account, FailedAttempts, LastFailure
| where FailedAttempts >= 5
```

## Problems and Lessons Learnt

1. The machine size I wanted was not available to my subscription in UK South. I moved the machine to UK West and chose a size that was available there.
2. I nearly chose the Server Core image. Server Core has no desktop, only a command line, so I changed to Windows Server 2025 Datacenter.
3. Remote desktop stopped connecting several times. My home IP address had changed, so the firewall rule was still allowing my old address. I refreshed the rule to my current IP address each time.
4. The PUA file was detected but was still on the disk. We need to check every time that a threat is completely gone instead of believing the antivirus will do everything for us. The logs explained why. The action for this file was Block, which is not the same as Quarantine.
5. My first query for event 4625 returned nothing. I had searched the `Event` table, but failed logins are stored in the `SecurityEvent` table.
6. My queries returned nothing straight after I made failed logins, so I thought the test had not worked. The logs were about five minutes behind. This is called ingestion delay, the time between an event happening and the SIEM being able to see it. It is also why my detection rules look back 15 minutes and not 5.
7. The first three changes I made in Entra ID never appeared in Sentinel. I had made them a few minutes after connecting the logs, before the connection was active. A log source only records from the moment it is switched on. It cannot look backwards.
8. A PowerShell command for installing Active Directory was "not recognized". I had opened the 32 bit version of PowerShell, which does not include the server management commands. The correct version ran it first time.
9. On the review page of a detection rule I noticed it was set to run every 5 hours and not every 5 minutes. Reading the summary before saving caught the mistake.
10. I typed a user name with the wrong slash and the logs recorded it as a different user name. When I was unsure what I had typed, I queried the logs to find out and did not guess.

## Evidence

![Lab resources in the resource group](screenshots/01_resource_group.png)

![Defender events counted by event ID](screenshots/02_defender_event_counts.png)

![Threat detections in Sentinel](screenshots/03_threat_detections_1116.png)

![Quarantine action in Sentinel](screenshots/04_quarantine_action_1117.png)

![Failed logins counted by account](screenshots/05_failed_logins_by_account.png)

![Entra ID audit log entries](screenshots/06_entra_audit_logs.png)

![Active Directory account and group changes](screenshots/07_active_directory_events.png)

![Correlation of failed logins and a successful logon](screenshots/08_correlation_query.png)

![Failed logins by user name](screenshots/09_failed_logins_by_username.png)

![Incidents raised by my detection rules](screenshots/10_incidents_new.png)

![Incidents after triage](screenshots/11_incidents_closed.png)

IP addresses, subscription details and my email address have been removed from the screenshots.

## Status

The lab is complete. All Azure resources were deleted on 25 December 2026.
