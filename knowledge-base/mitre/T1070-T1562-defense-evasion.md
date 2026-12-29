---
title: ATT&CK T1070 / T1562 Indicator removal and impaired defenses
source_type: mitre
source_url: https://attack.mitre.org/techniques/T1070/
tags: [defense-evasion, logs, T1070, T1562]
---
# Indicator Removal (T1070) and Impair Defenses (T1562)

To hide their activity, attackers clear event logs, delete files and command history, stop logging, or switch
off security software such as antivirus and endpoint agents.

## Detection
Windows event 1102 (audit log cleared) and 104, commands such as `wevtutil cl Security` or
`Set-MpPreference -DisableRealtimeMonitoring $true`, stopped security services, and a sudden gap in the records
of a host that normally reports steadily.

## Benign look-alikes
Log rotation, agent upgrades and approved maintenance also stop or clear logs, usually on many hosts at once
and under a change ticket.

## Response
Treat the local logs of the host as incomplete. Collect the forwarded copies from the central log store, turn
protection back on, and examine what happened shortly before the logs were cleared.
