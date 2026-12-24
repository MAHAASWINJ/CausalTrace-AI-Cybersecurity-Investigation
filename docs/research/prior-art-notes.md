# Prior-art search notes

**Status: preliminary, not a freedom-to-operate or patentability opinion.** These notes list the areas a
prior-art search must cover before any novelty claim is made. They were written from general knowledge of the
field; no systematic patent-database or literature search has been performed for this project. Every item below
must be verified against primary sources.

## Areas that overlap with CausalTrace

| Area | What already exists (to be verified) | Relationship to CausalTrace |
|---|---|---|
| SIEM correlation rules | Commercial and open-source SIEMs correlate events with rule-based time windows and shared fields; many vendors patent correlation-rule engines. | Baseline `time_window` and `entity_graph` methods in our evaluation represent this family. |
| Provenance / causality graphs for attack investigation | Academic systems build system-level provenance graphs (process/file/socket dependencies) for backtracking and forward-tracking of intrusions, and attack-graph reconstruction from audit logs. | Closest academic area. CausalTrace operates on heterogeneous *security log records* rather than kernel-level provenance and grades links by evidence level instead of treating every dependency as causal. |
| Alert correlation & attack-scenario reconstruction | Prerequisite/consequence models, attack-graph matching, kill-chain-based alert clustering, Bayesian-network alert correlation. | Hypothesis templates with ordered stages resemble prerequisite/consequence and kill-chain models. |
| Abductive reasoning / competing hypotheses | Analysis of Competing Hypotheses (ACH) methodology from intelligence analysis weighs evidence for and against alternatives. | CausalTrace operationalises a quantitative variant with reliability weights. |
| Evidence reliability / source grading | Intelligence source-grading schemes (e.g. Admiralty code), log-quality research, timestamp-skew detection in forensics timelines. | The reliability engine combines several of these signals per record. |
| Counterfactual / sensitivity analysis for explanations | Counterfactual explanations in XAI, leave-one-out influence, minimal sufficient explanations. | Applied here to hypothesis rankings over security evidence. |
| RAG for security operations | Several commercial "AI SOC assistant" products and papers combine LLMs with threat intelligence retrieval. | CausalTrace's assistant grounds answers in investigation evidence and validates citations. |

## Search plan (to do)

1. Patent databases (USPTO, EPO Espacenet, WIPO PATENTSCOPE, Google Patents) with CPC classes around
   H04L 63/14 (intrusion detection), G06F 21/55, G06N 5/04 (inference), combined with terms: *competing
   hypotheses*, *evidence reliability*, *counterfactual*, *attack reconstruction*, *temporal evidence graph*,
   *provenance graph*, *clock skew*, *alert correlation confidence*.
2. Academic venues: IEEE S&P, USENIX Security, CCS, NDSS, RAID, ACSAC, DFRWS (digital forensics).
3. Product documentation of SIEM/XDR vendors for "incident reconstruction", "storyline", "attack chain".

## Candidate distinguishing combinations (hypotheses only)

The combination below *may* be distinctive; this is a hypothesis to test against the search above, not a claim:

* reliability-weighted evidence (source, timestamp quality, cross-source conflicts, duplicates) feeding
  **both** correlation and competing-hypothesis scoring;
* reliability-*dropout* bootstrap uncertainty for hypothesis confidence;
* timestamp-tolerance widening driven by detected ordering conflicts (suspected clock skew) rather than by
  discarding the conflicting records;
* graded link evidence levels (mechanistic / associational with stratified adjustment / temporal-only)
  surfaced to the analyst per stage transition;
* stage-scoped counter-evidence and leave-day-out behavioural baselines inside a hypothesis scorer;
* counterfactual "discriminating observation" ranking of evidence to collect next.

Each element individually has precedent in other fields; whether the combination is novel in this domain is
unknown until the search is done.
