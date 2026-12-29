# Evaluation methodology

## Data

All experiments use the reproducible synthetic generator `backend/app/research/synthetic.py`. Each run
generates three days of activity for 20 users, two administrators and a nightly backup job (≈1,300 background
events) plus, depending on the scenario, one injected incident with ground-truth labels:

| Scenario | Incident | Data defects |
|---|---|---|
| `normal` | none (benign decoys only: admin changes, travel logins, typos, 2 GB nightly backup) | — |
| `suspicious_auth` | password guessing/spraying → VPN logon → file access | — |
| `multi_stage` | credential attack → RDP access → encoded PowerShell + C2 → local admin → lateral logons → bulk collection → rclone exfiltration | — |
| `incomplete` | as multi_stage | privilege-escalation telemetry and VPN log removed; 40 % of endpoint events lack the user; 50 % lack time zones |
| `contradictory` | as multi_stage | endpoint clock 9 min slow; 30 % of auth records duplicated by a second forwarder; firewall reports exfiltration "blocked" while EDR reports "established"; device-IP mapping conflict |

| `stolen_credentials` | several accounts used from one computer to reach many hosts, no failed logons | — |
| `ransomware` | recovery disabled, then mass file changes | — |
| `persistence` | account created, privileged and used later | — |
| `insider` | bulk reading and removal of files by a legitimate user | — |
| `evasive` | slow multi-stage intrusion that clears logs | — |

Labels (`gt_malicious`, `gt_incident`, `gt_stage`) are stored with each event and **never read by any engine**
(enforced structurally: the engine's `Evidence` type has no label fields, see `tests/test_engine.py`).

The anomaly detector used by every run is trained on a separate normal-only dataset (seed 1000).

## Seed discipline

| Seeds | Use |
|---|---|
| 7–9 | development: used while designing templates and scoring rules |
| 201–210 | validation: used to diagnose failures after the first held-out run |
| 101–110 | test for v1–v3 (v1 before validation fixes, v2 after) |
| 301–312 | learning: scoring weights and probability calibration |
| 401–410 | test for v4, run once after the design was frozen |
| 500 / 501 | assistant answers: development / test |

LANL users are split in two by a hash of their name: the novelty detector and the site calibration used the *tuning*
half, results are reported for the *held-out* half.

## Investigation protocol

For every scenario × seed: take the 10 highest anomaly-scored events as seeds; each method selects
additional evidence; the CausalTrace selection is reconstructed (graph, reliability, hypotheses).

## Baselines and metrics

| Question | Methods compared | Metric |
|---|---|---|
| Which events belong to the incident? | independent anomaly detection, ±10 min time window, entity-graph expansion (2 hops, ±2 h), CausalTrace reliability-weighted expansion | event precision / recall / F1; fraction of benign events selected (FPR) |
| Which events are related to each other? | time window, shared entity, CausalTrace scored pairs | pair precision / recall against same-incident malicious pairs |
| Which explanation is right? | CausalTrace, the same model with hand-set weights, three ablations (no reliability, no contradictions, no temporal consistency), naive stage-count ranker | MRR and top-1 of the true template; rate at which the top hypothesis on normal data is benign |
| Is confidence meaningful? | calibrated probability, confidence with learned and hand-set weights | Brier score, expected calibration error (10 bins) |
| Does the evidence explain the conclusion? | CausalTrace | coverage of true incident events by the top hypothesis; precision of its support |
| Do counterfactuals identify what matters? | CausalTrace | confidence change when removing the 5 most influential records vs 5 unrelated records |
| Does evidence-grounded retrieval help? | question only vs incident context, hashing vs semantic embeddings, specific / paraphrased / incident questions | Precision@3, MRR on labelled queries, split into generic vs specific questions |
| Is it fast enough? | CausalTrace | wall-clock latency of expansion + reconstruction |

## Limitations of the methodology

* **Circularity.** The same authors wrote the generator and the templates; the scenarios embody the attack
  patterns the templates look for. Scores therefore measure internal consistency and robustness to the injected
  data defects, not real-world detection performance.
* **Small scale.** ≈1,300 events per run and one incident per dataset.
* **Ceiling effects.** Several metrics saturate on easy scenarios, which hides differences between ablations.
* **Calibration definition.** "Correct" is defined via the majority label of a hypothesis's supporting events;
  other definitions would give different numbers.
* **Retrieval.** A 19-document knowledge base with hand-made relevance labels; 12 paraphrased questions are few.
* **Answers.** 19 questions on synthetic incidents, scored automatically for facts; no human grading.
* **Real data.** LANL covers logons only, and all attacks on the test day come from one computer.
* **Fairness of the LANL sample.** It keeps all red-team users but 5 % of the others; `lanl.py` therefore also reports
  five draws in which red-team users are sampled at the same rate.
