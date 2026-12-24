---
title: MITRE ATT&CK T1048 Exfiltration Over Alternative Protocol, T1041 and T1039
source_type: mitre
source_url: https://attack.mitre.org/techniques/T1048/
tags: [exfiltration, collection, T1048, T1041, T1039]
---
# T1039 Data from Network Shared Drive (Collection)

Adversaries may search network shares for files of interest and collect them before exfiltration. Bulk reads of
sensitive folders (finance, HR, legal) in a short period are a common precursor.

# T1048 Exfiltration Over Alternative Protocol and T1041 Exfiltration Over C2 Channel

Adversaries may steal data over a protocol or port different from the command-and-control channel, or over the
C2 channel itself. Tools such as rclone are frequently used to copy data to cloud storage.

## Detection
Alert on large outbound transfers to external addresses, connections on unusual ports, and archive or sync tools
running on servers. Compare byte counts with historical baselines for the host. Firewall "blocked" records for
the same connection indicate an attempt that may not have succeeded and should be reconciled with endpoint data.

## Mitigation
Apply egress filtering and data-loss-prevention controls, restrict which hosts may reach the internet, and
monitor cloud-storage tooling.
