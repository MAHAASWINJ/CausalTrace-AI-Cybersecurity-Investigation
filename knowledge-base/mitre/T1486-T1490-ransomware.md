---
title: ATT&CK T1486 / T1490 Data encrypted for impact and inhibited recovery
source_type: mitre
source_url: https://attack.mitre.org/techniques/T1486/
tags: [impact, ransomware, encryption, T1486, T1490]
---
# Data Encrypted for Impact (T1486) and Inhibit System Recovery (T1490)

Ransomware encrypts files on hosts and shared drives so that they can no longer be used, usually to demand
payment. Shortly before or during encryption, attackers often remove the means of recovery: they delete volume
shadow copies, backup catalogues and snapshots, or disable automatic repair.

## Detection
Look for one account or process changing, renaming or overwriting an unusually large number of files in a short
time, for new file extensions and ransom notes, and for recovery-inhibiting commands such as
`vssadmin delete shadows`, `wbadmin delete catalog` or `bcdedit /set {default} recoveryenabled no`.

## Benign look-alikes
Backup jobs, file migrations, bulk renames and full-disk encryption rollouts also change many files, but they
run from known service accounts on a schedule and do not delete shadow copies.

## Response
Isolate affected hosts and file shares from the network at once, but do not power them off, because memory may
hold keys. Disable the account in use. Check that offline backups are intact before restoring anything.
