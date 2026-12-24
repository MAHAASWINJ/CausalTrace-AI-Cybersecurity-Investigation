---
title: MITRE ATT&CK T1068 Exploitation for Privilege Escalation and T1098 Account Manipulation
source_type: mitre
source_url: https://attack.mitre.org/techniques/T1068/
tags: [privilege-escalation, persistence, T1068, T1098]
---
# T1068 Exploitation for Privilege Escalation

Adversaries may exploit software vulnerabilities to elevate privileges, for example to move from a standard
user to administrator or SYSTEM.

# T1098 Account Manipulation

Adversaries may manipulate accounts to keep or extend access: adding an account to a privileged group such as
local Administrators, changing credentials, or modifying permissions. Adding a user to the local
administrators group from the command line is a common example on Windows.

## Detection
Audit group-membership changes (for example Windows event IDs 4728, 4732 and 4756) and correlate them with the
actor's normal administrative behaviour and change tickets. A change made by an account with no history of
administrative work, outside business hours, or shortly after a suspicious logon deserves investigation.

## Mitigation
Patch privilege-escalation vulnerabilities promptly, restrict who can modify privileged groups, and require
change management for privileged changes.
