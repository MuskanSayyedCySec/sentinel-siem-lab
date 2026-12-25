# Incident Report

## Summary

On 25 December 2026 Microsoft Sentinel raised incidents for repeated failed logins against the account `labadmin` on the domain controller `vm-win-lab`. The failed logins were followed 17 seconds later by a successful logon from the same IP address. In the same hour a user was added to the Domain Admins group. Both activities were planned tests carried out by the lab owner. The incidents were closed as expected security testing.

## Incident Details

| Field | Value |
|---|---|
| Date | 25 December 2026 |
| Detected by | Microsoft Sentinel scheduled detection rules |
| Rules | Multiple failed logins for one account, User added to Domain Admins |
| Severity | Medium for the failed logins, High for Domain Admins |
| Affected host | vm-win-lab, domain controller for lab.local |
| Affected accounts | labadmin, bob |
| MITRE ATT&CK | T1110 Brute Force, T1098 Account Manipulation |
| Analyst | Muskan Sayyed |
| Status | Closed |
| Classification | Informational, expected activity, security testing |

## Timeline

All times are UTC.

| Time | Event |
|---|---|
| 12:17:36 | labadmin added the user Bob Intern to the Domain Admins group. Event 4728 |
| Up to 12:22:50 | 13 failed logins from one IP address. Event 4625. 6 were for labadmin and 7 were for LAB/labadmin |
| 12:23:07 | Successful logon for LAB\labadmin from the same IP address. Event 4624 |
| 12:34:39 | Sentinel raised the Domain Admins alert |
| 12:35 | Bob Intern was removed from Domain Admins and added again, which raised a second alert |
| 12:56 | All incidents triaged and closed |

## Investigation

**Failed logins.** I counted event 4625 by user name. 13 attempts came from a single IP address in a short period. 7 of them used the name `LAB/labadmin`, which Windows treated as a user name that does not exist. A burst of failures against one real account and one nearly correct name is a typical sign of password guessing.

**Was the attack successful.** A count of failures does not answer this, so I wrote a correlation query. It joined event 4625 to event 4624 on the IP address and kept only successful logons that came after the last failure. It returned one row. The account LAB\labadmin logged on successfully 17 seconds after the last failed attempt, from the same address. In a real environment this would mean the password had probably been guessed.

**Domain Admins.** Event 4728 showed that labadmin added Bob Intern to Domain Admins. Sentinel attached the account labadmin to the incident as an affected asset. Defender grouped the two alerts into one incident where they shared the same rule and the same account.

## Conclusion

The activity was real, so it was not a false positive. It was carried out on purpose by the lab owner to test the detection rules, so it was not a true attack. I classified the incidents as informational, expected activity, security testing.

If the same pattern appeared in a real organisation with no planned test, I would treat it as a likely account compromise followed by privilege escalation, and escalate it straight away.

## Recommendations

These are the actions I would recommend if this had been a real incident.

1. Reset the password of the affected account and sign out its active sessions.
2. Remove the unexpected user from Domain Admins and review what that account did while it had the access.
3. Do not expose remote desktop to the internet. Use a VPN or a bastion host.
4. Require multi factor authentication for administrator accounts.
5. Set an account lockout policy so repeated wrong passwords lock the account for a period.
6. Turn the correlation query into a detection rule, so a success after many failures raises a high severity incident by itself.

## Evidence

* `screenshots/08_correlation_query.png` shows the failed logins and the successful logon that followed.
* `screenshots/09_failed_logins_by_username.png` shows the two user names that were tried.
* `screenshots/07_active_directory_events.png` shows the Domain Admins change.
* `screenshots/10_incidents_new.png` and `screenshots/11_incidents_closed.png` show the incidents before and after triage.
