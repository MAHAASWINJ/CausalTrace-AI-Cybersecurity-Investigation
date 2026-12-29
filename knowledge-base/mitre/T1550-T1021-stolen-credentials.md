---
title: ATT&CK T1550 Use of stolen credentials and alternate authentication material
source_type: mitre
source_url: https://attack.mitre.org/techniques/T1550/
tags: [lateral-movement, credentials, pass-the-hash, T1550, T1078]
---
# Use Alternate Authentication Material (T1550) with Valid Accounts (T1078)

With password hashes, Kerberos tickets or tokens taken from one computer, an attacker logs on as several users
without knowing any password. No failed logons need to appear.

## Detection
The characteristic sign is one source computer from which several accounts that never used it before log on to
computers those accounts never used either. NTLM network logons where Kerberos is normal are a further hint
(pass the hash).

## Benign look-alikes
Jump hosts, terminal servers, vulnerability scanners and shared kiosks are used by many accounts, but they do so
every day. An administrator's new workstation shows the pattern for one account only.

## Response
Isolate the source computer and look for credential dumping on it. Reset the credentials of every account that
appeared there and revoke their sessions and tickets.
