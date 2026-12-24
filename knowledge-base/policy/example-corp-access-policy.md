---
title: Example Corp Access Control and Incident Escalation Policy (fictional)
source_type: policy
tags: [policy, access-control, incident-response]
---
# Example Corp access control and escalation policy

This fictional policy is part of the CausalTrace demonstration data.

## Privileged access
Only members of the IT operations team (accounts prefixed "it.") may change group memberships. Every privileged
change must reference an approved change ticket (CHG number) and be performed from an administration
workstation (adm- hosts) during business hours, 07:00 to 19:00 on weekdays.

## Remote access
VPN access requires MFA. Five consecutive failed VPN logons lock the account for 30 minutes. Logons from outside
the approved countries must be reviewed by the security operations centre within one business day.

## Data handling
Finance, HR and legal shares contain confidential data. Bulk transfers of confidential data to external services
are prohibited; approved backups go only to srv-backup01.

## Escalation
Suspected credential compromise, unauthorised privilege changes or data exfiltration must be escalated to the
incident-response lead immediately. Analysts should preserve evidence, disable affected accounts after
consultation with the account owner's manager, and document every action in the investigation record.
