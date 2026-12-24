---
title: MITRE ATT&CK T1110 Brute Force
source_type: mitre
source_url: https://attack.mitre.org/techniques/T1110/
tags: [credential-access, authentication, T1110]
---
# T1110 Brute Force (Credential Access)

Adversaries may try many passwords against one or more accounts to gain access when credentials are unknown.
Sub-techniques include password guessing (T1110.001), password cracking (T1110.002), password spraying
(T1110.003: one or a few common passwords tried against many accounts to avoid lockouts) and credential
stuffing (T1110.004: reusing credentials leaked from other services).

## Detection
Monitor authentication logs for many failed logons for one account, or failures across many accounts from a
single source address. A burst of failures followed by a successful logon from the same source is a strong
indicator that guessing succeeded. Correlate VPN, identity-provider and directory logs, because attackers often
target externally exposed services.

## Mitigation
Enforce multi-factor authentication, account-lockout or progressive-delay policies, and strong password
policies. Restrict exposed authentication services and alert on spraying patterns. After a suspected success,
reset the credentials and revoke active sessions and tokens.
