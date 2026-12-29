---
title: ATT&CK T1136 / T1098 Create account and account manipulation
source_type: mitre
source_url: https://attack.mitre.org/techniques/T1136/
tags: [persistence, account, T1136, T1098]
---
# Create Account (T1136) and Account Manipulation (T1098)

Attackers create local, domain or cloud accounts, or change existing ones, to keep access after their first
entry point is closed. A created account is often added to a privileged group and used soon afterwards.

## Detection
Alert on account creation (Windows event 4720) followed by group changes (4728, 4732) and by a first logon of
the new account, above all outside working hours, without a change ticket, or by an account that does not
normally administer users. New credentials or keys added to an existing account are equivalent.

## Benign look-alikes
Onboarding, service deployments and help-desk work create accounts too; they carry tickets and are done by
administrators or provisioning systems.

## Response
Disable the created account, review everything it did, and verify with the directory team whether it was
requested. Look for further accounts created by the same actor.
