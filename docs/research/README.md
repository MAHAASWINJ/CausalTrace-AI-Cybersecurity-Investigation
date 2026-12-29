# CausalTrace — research documentation

This folder documents the research question, the mechanism implemented in `backend/app/engine/`, how it was
evaluated, what was found, and what is not known. All numbers below are copied from files produced by
`python -m scripts.run_evaluation` (see [`results/`](results/)); none were estimated or adjusted by hand.

* [methodology.md](methodology.md) — data, seed discipline, baselines, metrics, methodological limitations
* [prior-art-notes.md](prior-art-notes.md) — areas a prior-art search must cover; candidate combinations
* [results/](results/) — `evaluation_v1_*` (first held-out run), `evaluation_v2_*` (after validation-set fixes),
  `evaluation_v4_*` (current: learned weights, 16 templates, 10 scenarios), `lanl_v2_*` (real logs), `answers_v1_*` (assistant)

## 1. Research problem

Security telemetry arrives from many sources (identity provider, endpoint agent, firewall, cloud audit) with
different clocks, formats and failure modes. Alert-centric tools flag individual anomalies, but an analyst has to
answer different questions: *which records belong to the same incident, what sequence of activity do they
support, which alternative (including benign) explanations fit, how much should I trust each record, and which
records does my conclusion depend on?* Records may be duplicated, time-skewed, incomplete or contradictory.

**Research question.** Can incident reconstruction be made *evidence-aware* — combining correlation,
competing-hypothesis scoring, per-record reliability and counterfactual sensitivity — so that it selects the
incident's records more precisely than conventional correlation, ranks the right explanation first, stays robust
to missing and contradictory telemetry, and exposes the reasoning (including uncertainty) to the analyst?

## 2. Existing approaches (summary)

| Family | Idea | Typical limitation addressed here |
|---|---|---|
| Independent anomaly detection | Score each event's unusualness | Many false positives; no notion of an incident or sequence |
| Time-window correlation (SIEM rules) | Group events close in time | Pulls in unrelated concurrent activity; misses slow incidents |
| Entity / provenance graphs | Link events sharing users, hosts, processes, files | Hub entities connect everything; every link treated alike |
| Alert-correlation / attack-scenario models | Prerequisite–consequence or kill-chain matching | Usually a single best scenario, no explicit benign alternatives or reliability |
| Analysis of Competing Hypotheses (intelligence analysis) | Weigh evidence for/against alternatives | Manual, qualitative |
| XAI counterfactuals | Minimal changes that alter a model output | Rarely applied to investigative conclusions |

See [prior-art-notes.md](prior-art-notes.md) for the (pending) systematic search.

## 3. Proposed mechanism

```mermaid
flowchart LR
  E[Normalized events + provenance] --> R[Evidence reliability engine]
  E --> A[Anomaly detector]
  R --> X[Reliability-weighted expansion]
  A --> X
  X --> G[Temporal evidence graph]
  R --> G
  G --> H[Causal hypothesis engine]
  R --> H
  H --> C[Counterfactual engine]
  H --> Q[Evidence-aware RAG]
  G --> Q
  C --> Q
```

1. **Evidence reliability** (`reliability.py`): R(e) = weighted combination of source prior, timestamp quality,
   completeness, entity-match confidence, cross-source consistency and corroboration. Four conflict rules
   (outcome, attribute, ordering/clock-skew, identity) record the counterpart record. Duplicates keep R but have
   zero independent weight.
2. **Temporal evidence graph** (`graph.py`): events and entities as nodes; structural edges recorded in the data
   and scored event–event links `corr = 0.40·entity + 0.25·time + 0.20·anomaly + 0.15·progression`, multiplied by
   the lower reliability of the pair. Each link is graded **mechanistic** (shared session, process lineage),
   **associational** (risk ratio ≥ 2 within account and time of day, interval above 1, stronger than the backward-in-time placebo) or **temporal-only**; temporal
   order alone is never reported as causation. Expansion from seed events follows high-confidence links and
   ignores hub entities for candidate generation.
3. **Causal hypothesis engine** (`hypotheses.py`): sixteen templates, malicious and benign / data-quality, whose weights are learned from labelled synthetic cases,
   with ordered stages, stage predicates, reinterpreting and counter-evidence predicates, and ATT&CK mappings.
   Instances are split into *entity threads*. Score:
   `σ(β0 + prior + βcov·coverage + βsup·support + βtmp·temporal + βent·entity + βano·anomaly + βexp·explanatory
   power − βcon·contradiction − βmis·missing)`. Distinctive elements: leave-day-out behavioural baselines,
   stage-scoped counter-evidence, timestamp tolerance widened for records implicated in clock-skew conflicts,
   strength-weighted explanatory power, abductive *subsumption* ranking, and a reliability-dropout bootstrap
   interval (each record kept with probability R(e)).
4. **Counterfactual engine** (`counterfactual.py`): exclusion of records/entities, leave-one-out and stage
   ablation importance with a greedy minimal flip set, Monte-Carlo timestamp jitter, and ranking of currently
   missing observations by how much they would separate two hypotheses. All outputs are labelled simulations.
5. **Evidence-aware RAG** (`rag_service.py`): labelled context blocks (observations, predictions, correlations,
   hypotheses, simulations, documents), untrusted-text quoting and injection flagging, citation validation, and
   question-routed query expansion.

## 4. Novelty hypotheses (to be tested, not claimed)

* **H1** Reliability-weighted correlation selects incident evidence with higher precision than time-window or
  entity-graph correlation at comparable recall.
* **H2** Scoring competing malicious *and* benign explanations with contradiction and explanatory-power terms
  ranks the true explanation higher than counting matched patterns.
* **H3** Reliability-aware temporal reasoning keeps reconstructions stable when telemetry is incomplete or
  contradictory.
* **H4** Counterfactual importance identifies the records a conclusion actually depends on.
* **H5** Grounding retrieval in the reconstructed hypothesis improves retrieval for context-dependent questions.

## 5. Results (test seeds 101–110, 10 runs per scenario)

Full tables: [v1](results/evaluation_v1_test_seeds_101-110.md) · [v2](results/evaluation_v2_test_seeds_101-110.md).

**Evidence selection (malicious scenarios, mean over 40 runs, v2)**

| Method | Event precision | Event recall | Event F1 | Pair precision | Pair recall | Benign events selected |
|---|---|---|---|---|---|---|
| Independent anomaly | 0.400 | 0.940 | 0.559 | — | — | 5.8 % |
| Time window ±10 min | 0.632 | 0.599 | 0.578 | 0.701 | 0.400 | 2.1 % |
| Entity graph (2 hops) | 0.600 | 1.000 | 0.709 | 0.693 | 0.926 | 4.9 % |
| **CausalTrace** | **0.846** | 0.979 | **0.900** | **0.961** | 0.861 | **0.9 %** |

On normal-only data CausalTrace selected 3.8 % of benign events vs 10.0 % (time window) and 13.4 % (entity graph).
→ Supports H1 on this data.

**Hypothesis ranking**

| | v1 top-1 | v1 MRR | v2 top-1 | v2 MRR | v2 normal: top hypothesis benign |
|---|---|---|---|---|---|
| CausalTrace | 0.725 | 0.863 | **1.000** | **1.000** | 1.000 |
| no reliability | 0.775 | 0.887 | 1.000 | 1.000 | 1.000 |
| no contradictions | 0.875 | 0.938 | 1.000 | 1.000 | 0.900 |
| no temporal | 0.725 | 0.863 | 1.000 | 1.000 | 1.000 |
| stage-count baseline | 0.550 | 0.771 | 0.550 | 0.771 | 1.000 |

v2 top-hypothesis evidence coverage 0.949, support precision 0.997, false-incident rate on normal data 0.000.
→ Supports H2 against the naive baseline. **H3 is not shown:** after the v2 fixes all ablations reach the
same ceiling on these scenarios, so the contribution of individual components cannot be separated here. In v1 the
contradiction term *hurt* ranking (the ablation without it scored higher); validation-set analysis traced this
to nested hypotheses and to periodicity ignoring connection destinations (see §6).

**Calibration (v2):** Brier 0.107, ECE 0.180 over 410 hypothesis instances. Confidences in the 0.3–0.7 range are
*under-confident* (observed accuracy 0.69–1.00) and the lowest bins are over-confident. Confidence is a ranking
score, not a calibrated probability.

**Counterfactual faithfulness (v2):** removing the 5 most influential supporting records lowered the top
hypothesis by 0.165 on average vs +0.004 for 5 unrelated records; influential removal had the larger effect in
50/50 runs, and 100 % of records ranked influential in malicious scenarios were truly malicious. → Supports H4.

**Retrieval (v2):** appending the hypothesis context to every query *reduced* MRR from 0.914 to 0.597 (it dilutes
specific questions) while improving context-dependent questions (P@3 0.417 → 0.596). Reciprocal-rank fusion did
not help (MRR 0.862). A question-routing rule reached P@3 0.399 / MRR 0.928, but it was designed after seeing
these results and is **not** an independent validation. → H5 holds only for context-dependent questions.

**Retrieval (v3, [results](results/evaluation_v3_test_seeds_101-110.md)):** live testing showed that the offline
hashing embedder produced near-random similarities for short free-form questions (a Log4Shell question did not
retrieve the Log4Shell document). The lexical component was replaced by saturated BM25 with light stemming and
weighted 0.7 (embedding 0.3) when the hashing embedder is active. Specific questions asked as-is: MRR 1.000
(P@3 0.333); context-dependent questions with expansion: P@3 0.750, MRR 1.000; routed overall: P@3 0.438,
MRR 1.000. Both the retrieval change and the routing rule were designed after inspecting these queries, so v3
retrieval figures are development results, not held-out evidence. Other v3 metrics are identical to v2.

**Latency:** expansion + reconstruction (including bootstrap) mean 171 ms, p95 244 ms per investigation
(single process; timings vary with machine load — an earlier identical run measured 229 / 370 ms).

### Current results (v4, test seeds 401–410, 10 scenarios, 100 runs)

[Full tables](results/evaluation_v4_test_seeds_401-410.md). The design was frozen before this single run.

* **Ranking:** top-1 0.922 with learned weights, 0.867 with hand-set ones, 0.500 for counting patterns. The gain comes
  from account persistence (0.30 → 0.80). The price is one normal case in ten with a malicious explanation ranked first
  (hand-set: none). Removing the contradiction term (0.933) or the reliability weighting (0.922) does not hurt, so
  their benefit for ranking remains unproven; removing temporal consistency costs 0.044.
* **Calibration:** ECE 0.038 and Brier 0.043 for the calibrated probability (0.243 and 0.146 with hand-set weights).
* **Selection:** event F1 0.712 against 0.512 (time window) and 0.492 (entity graph).
* **Counterfactuals:** removing the 5 most influential records lowers confidence by 0.276, 5 unrelated ones change it by
  +0.003; the former matters more in 97 of 100 runs.
* **Retrieval:** the semantic model raises MRR on paraphrased questions from 0.614 to 0.713, on specific ones from 0.917
  to 1.000.

**A mistake found on the way.** The first set of learned weights ranked an attack first on normal data with confidence 0.95.
Only 12 of the 120 training cases were normal, so false alarms hardly counted. Normal and attack cases now have equal
total weight.

### Real logs (LANL)

Numbers and caveats are in the main [README](../../README.md#real-data-lanl-authentication-logs). In short: relationship
novelty raises precision on held-out users from 1.0 % to 12.7 % at 98 % recall; explanations of attack groups are right,
those of hard false alarms often are not; the synthetic calibration does not transfer (ECE 0.40) but a curve refitted on
other users of the same site does (0.10).

## 6. Changes between v1 and v2 (from the validation set, seeds 201–210)

| Failure on validation seeds | Root cause | Change |
|---|---|---|
| Credential compromise ranked above the multi-stage intrusion it is part of | nested hypotheses scored independently | abductive subsumption: a same-polarity hypothesis using ≥ 80 % of another's evidence and explaining more anomalies ranks first; confidences unchanged |
| Exfiltration at 02:xx reinterpreted as the nightly backup | periodicity keyed on host and event type only | periodicity for connections also keyed by destination |
| First admin change with a change ticket flagged as escalation | change-management evidence ignored without history | ticket-referenced business-hours changes support the benign-admin explanation |
| Run-to-run variation; rare very slow expansions | set iteration order (hash seed) and hub entities | deterministic ordering, time-indexed candidate search, hub capping |

The v2 test run was executed once after these changes. v3 changed only retrieval (BM25 lexical scoring) and the
deterministic answer composer (question-aware answers); see §5.

## 7. Limitations

See the main [README](../../README.md#limitations) and the [methodology](methodology.md#limitations-of-the-methodology).
Specific to the research questions:

* H1 and H2 are supported on synthetic data; H2 also, weakly, on one real campaign.
* H3 is still not shown: the reliability ablation reaches the same ranking accuracy.
* The templates and the generator share authors, including the scenarios added for v4.

## 8. Future work

Real data sets with several campaigns (DARPA TC/OpTC); overlapping incidents; an analyst user study of explanation
usefulness; human grading of AI answers; independent validation of the retrieval routing rule; prior-art search.
