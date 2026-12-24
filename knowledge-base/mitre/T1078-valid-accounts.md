---
title: MITRE ATT&CK T1078 Valid Accounts
source_type: mitre
source_url: https://attack.mitre.org/techniques/T1078/
tags: [initial-access, persistence, privilege-escalation, defense-evasion, T1078]
---
# T1078 Valid Accounts

Adversaries may obtain and abuse credentials of existing accounts to gain initial access, persist, escalate
privileges or evade defences. Activity performed with valid credentials blends in with legitimate use, so
detection relies on behaviour: logons from unfamiliar locations or devices, logons at unusual times, and use of
accounts on systems they normally do not access. Sub-techniques cover default, domain, local (T1078.003) and
cloud accounts.

## Detection
Baseline normal account behaviour (devices, source addresses, hours) and investigate deviations. Look for the
same account authenticating from several hosts in a short period, and for dormant accounts becoming active.

## Mitigation
Apply least privilege, audit privileged group membership regularly, require MFA, and disable unused accounts.
