---
title: MITRE ATT&CK T1021 Remote Services (Lateral Movement)
source_type: mitre
source_url: https://attack.mitre.org/techniques/T1021/
tags: [lateral-movement, T1021]
---
# T1021 Remote Services

Adversaries may use valid accounts to log on to services that accept remote connections, such as RDP
(T1021.001), SMB/Windows admin shares (T1021.002) and SSH (T1021.004), and then act as the logged-on user.

## Detection
Correlate logons across hosts: one account authenticating to several hosts it does not normally use within a
short window, especially from a workstation rather than an administration jump host, suggests lateral movement.
Network logons followed by file or process activity on the destination host strengthen the signal.

## Mitigation
Limit remote logon rights, use dedicated administration workstations, segment networks, and require MFA for
remote access.
