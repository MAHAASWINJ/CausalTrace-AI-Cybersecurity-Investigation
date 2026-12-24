# Sample knowledge base

Short summaries written for this project to demonstrate retrieval. They paraphrase public sources and link to
them; always consult the authoritative source (MITRE ATT&CK, NIST CSRC, NVD) for decisions.

* `mitre/` – ATT&CK technique summaries (technique IDs and names match ATT&CK; text is paraphrased)
* `nist/` – summaries of NIST incident-handling and logging guidance
* `cve/` – public CVE summaries
* `policy/` – a fictional organisational policy for "Example Corp"
* `samples/` – a deliberately *poisoned* document used to demonstrate prompt-injection detection

Files use a small front-matter block (`title`, `source_type`, `source_url`, `tags`). Load them with
`python -m scripts.seed --knowledge` or the **Seed knowledge base** button on the Knowledge Base page.
