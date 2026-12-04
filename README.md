# Microsoft Sentinel SIEM Lab

A home lab built on Azure. I sent logs from a Windows Server virtual machine into Microsoft Sentinel, ran five security tests on the machine and searched for the results with KQL.

## Objective

* To learn how a SIEM (Security Information and Event Management) tool works in the industry.
* To understand KQL (Kusto Query Language), the language used to search logs in Sentinel.
* To create a virtual machine on Azure. This was my first time building a machine on a cloud platform. Before this I had only used VMware.
* To use Microsoft Sentinel and get familiar with the interface.
* To analyse log data and draw proper conclusions from it.

## Lab Setup

* Resource group `rg-sentinel-lab` in UK South. This holds the whole lab in one place.
* Log Analytics workspace `law-sentinel-lab`. This is where the logs are stored.
* Microsoft Sentinel, switched on over that workspace. This is the SIEM tool that searches and analyses the logs.
* Virtual machine `vm-win-lab` in UK West, running Windows Server 2025 Datacenter, with auto shutdown every evening.
* Azure Monitor Agent on the machine. This collects the logs and sends them out.
* Data collection rule `dcr-win-security` for the Windows Security log.
* Data collection rule `dcr-win-defender` for the Microsoft Defender log.

The logs travel from the machine, through the Azure Monitor Agent and the data collection rules, into the Log Analytics workspace, where Sentinel reads them.

## Work Carried Out

1. Created an Azure free account and confirmed the free credit was active before building anything.
2. Created a resource group, `rg-sentinel-lab`, to hold the whole lab.
3. Created a Log Analytics workspace, `law-sentinel-lab`, to store the logs.
4. Switched on Microsoft Sentinel on top of that workspace.
5. Created a Windows Server 2025 virtual machine, `vm-win-lab`, with auto shutdown.
6. Restricted remote desktop access to my own IP address using the network security group.
7. Connected the Windows Security log to Sentinel with a data collection rule.
8. Connected the Defender log to Sentinel with a second data collection rule.
9. Switched on PUA (Potentially Unwanted Application) protection and Controlled Folder Access in Defender.
10. Ran five tests on the machine. These were EICAR, AMSI, Controlled Folder Access, PUA and failed logins.
11. Searched for the results in Sentinel using KQL.

## Tests and Findings

### 1. EICAR test file

I created the harmless EICAR antivirus test file with PowerShell. Defender detected it straight away and the file was gone when I checked with `Test-Path`. In Sentinel I found event 1116, which means a threat was detected, and event 1117, which showed the action was Quarantine and that it completed successfully.

### 2. AMSI test

AMSI (Antimalware Scan Interface) lets Defender scan a script before it runs. I typed the harmless Microsoft test text into PowerShell and Defender blocked it before it ran. Nothing was written to disk. In Sentinel the detection appears under event 1116 with the name `Virus:Win32/MpTest!amsi`.

### 3. Controlled Folder Access

I tried to write a file into the Documents folder from PowerShell. Defender did not allow it and PowerShell returned an error. Sentinel recorded one event 1123, which is the event for a Controlled Folder Access block.

### 4. PUA test

I downloaded a harmless PUA test file from the internet. Defender gave a warning but the file stayed on the disk. `Remove-MpThreat` did not clear it, and `Get-MpThreat` reported the threat as not active while the file was still there. I removed it by hand with `Remove-Item` and checked again. In Sentinel the detection appears under event 1116 with the name `PUA:Win32/EICAR_Test_File`, severity Low and category Potentially Unwanted Software. Event 1117 showed the action was Block and not Quarantine. This matches what I saw on the machine. Defender stopped the file from being used but did not move it away, so it was still on the disk. The EICAR file was quarantined within 10 seconds, while the action for the PUA file was logged almost 4 minutes after the detection.

### 5. Failed logins

I made several remote desktop login attempts with a wrong password and with a user name that does not exist. Sentinel recorded 7 failed logins (event 4625) within about 25 seconds. 5 were for the account labadmin and 2 were for the account hacker. All 7 came from one IP address and all had logon type 3, which is a network logon.

## KQL Queries Used

Check that logs are arriving.

```
SecurityEvent
| take 10
```

Count the Defender events by event ID.

```
Event
| summarize count() by EventID
```

Find threats that Defender detected.

```
Event
| where EventID == 1116
```

Find the action Defender took.

```
Event
| where EventID == 1117
```

List the failed logins with only the useful columns.

```
SecurityEvent
| where EventID == 4625
| project TimeGenerated, Account, IpAddress, LogonType
```

Count the failed logins for each account.

```
SecurityEvent
| where EventID == 4625
| summarize count() by Account
```

## Problems and Lessons Learnt

1. The machine size I wanted was not available to my subscription in UK South. I moved the machine to UK West and chose a size that was available there.
2. I nearly chose the Server Core image. Server Core has no desktop, only a command line, so I changed to Windows Server 2025 Datacenter.
3. Remote desktop stopped connecting a week later. My home IP address had changed, so the firewall rule was still allowing my old address. I refreshed the rule to my current IP address and it connected again.
4. The PUA file was detected but was still on the disk. We need to check every time that a threat is completely gone instead of believing the antivirus will do everything for us. The logs explained why. The action for this file was Block, which is not the same as Quarantine.
5. My first query for event 4625 returned nothing. I had searched the `Event` table, but failed logins are stored in the `SecurityEvent` table.

## Evidence

![Lab resources in the resource group](screenshots/01_resource_group.png)

![Defender events counted by event ID](screenshots/02_defender_event_counts.png)

![Threat detections in Sentinel](screenshots/03_threat_detections_1116.png)

![Quarantine action in Sentinel](screenshots/04_quarantine_action_1117.png)

![Failed logins counted by account](screenshots/05_failed_logins_by_account.png)

IP addresses, subscription details and my email address have been removed from the screenshots.

## Still To Do

* Open event 1123 and read the details of the Controlled Folder Access block.
* Connect Microsoft Entra ID audit logs to Sentinel and search them.
* Build an alert rule for repeated failed logins and investigate the incident it raises.
* Delete the resource group when the lab is finished.
