---
title: NIST SP 800-92 Guide to Computer Security Log Management (summary)
source_type: nist
source_url: https://csrc.nist.gov/pubs/sp/800/92/final
tags: [logging, nist, evidence]
---
# Log management (summary)

Logs are a primary source of evidence. Their value depends on integrity, completeness and time accuracy.
Organisations should synchronise clocks (for example with NTP), protect logs from tampering, centralise
collection and define retention.

## Common log-quality problems
Inconsistent timestamp formats and time zones, clock drift between sources, duplicate records introduced by
multiple forwarders, missing fields, and gaps when an agent or collector is offline. Analysts should treat
records with these problems as lower-confidence evidence and corroborate them with independent sources before
drawing conclusions.
