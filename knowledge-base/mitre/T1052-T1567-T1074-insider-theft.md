---
title: ATT&CK T1074 / T1052 / T1567 Collection and removal of data by insiders
source_type: mitre
source_url: https://attack.mitre.org/techniques/T1052/
tags: [insider, exfiltration, usb, T1074, T1052, T1567]
---
# Data Staged (T1074), Exfiltration Over Physical Medium (T1052) and Over Web Service (T1567)

An insider uses their own valid account, so there is no break-in to detect. Typical is a user who reads far
more files than usual, often from areas outside their duties, collects them in one place and then removes them
on a USB drive, by private e-mail or through a personal cloud storage account.

## Detection
Compare the number and location of files a user reads with that user's own history, and combine this with
removable-media events, archive creation and uploads to personal web services. Working at unusual hours or
shortly before leaving the company adds weight but proves nothing.

## Benign look-alikes
Project handovers, audits and laptop replacements also lead to bulk copying. Ask for the business reason through
the proper channel.

## Response
Involve HR and legal before contacting the user. Preserve device-control, proxy and file-server logs, and suspend
external transfer rights while the case is reviewed.
