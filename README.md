# CausalTrace AI

**Evidence-aware cyberattack reconstruction and investigation platform.**

CausalTrace ingests heterogeneous security events, detects anomalies, builds a temporal evidence graph, weighs
competing malicious *and* benign explanations against supporting, contradicting and missing evidence, measures how
much each conclusion depends on individual records, and answers questions with citations to the evidence. Every
finding links back to the original records.

> Hypotheses are unconfirmed explanations ranked by a documented scoring model. Correlation and temporal order are
> never presented as causation. Counterfactual results are labelled simulations. This is a defensive research
> platform; it contains no offensive functionality.

![Dashboard](docs/screenshots/02-dashboard.png)

## Contents
[Problem](#problem-statement) · [Solution](#proposed-solution) · [Features](#features) · [Architecture](#system-architecture) ·
[Data model](#database-design) · [ML](#ml-pipeline) · [Reconstruction engine](#reconstruction-engine) · [RAG](#rag-architecture) ·
[API](#api) · [Install & run](#installation) · [Configuration](#configuration) · [Testing](#testing) ·
[Evaluation](#evaluation) · [Screenshots](#screenshots) · [Limitations](#limitations) · [Future scope](#future-scope)

## Problem statement

Security telemetry from identity providers, endpoints, firewalls and cloud services is disconnected, duplicated,
time-skewed and sometimes contradictory. Alert-centric tools flag individual anomalies but leave the analyst to work
out which records belong together, what sequence they support, which benign explanations fit, how trustworthy each
record is, and which records the conclusion actually rests on.

## Proposed solution

A pipeline that keeps *evidence* (what was recorded), *predictions* (model scores), *correlations* (scored links with
an evidence level) and *hypotheses* (competing explanations) separate at every step:

1. normalise and de-duplicate events while preserving the original record and every transformation;
2. score unusualness (relationship novelty for logons, an Isolation Forest and volume checks for the rest) and explain each score;
3. grade each record's reliability (source, timestamp quality, completeness, cross-source conflicts, corroboration);
4. expand from suspicious seeds through reliability-weighted correlations into a temporal evidence graph;
5. score sixteen competing hypothesis templates with learned weights, a calibrated probability and a reliability-dropout interval, and list suspicious activity that none of them explains;
6. run counterfactual experiments (exclusions, importance, timestamp jitter, discriminating observations);
7. answer questions with semantic, evidence-aware retrieval, validated citations and checked facts, using a free local AI model (Ollama) or a built-in rule engine that needs no model;
8. produce a PDF report with uncertainty and limitations.

Innovation hypotheses and their measured status are in [docs/research](docs/research/README.md).

## Features

| Area | What it does |
|---|---|
| Authentication | Registration, login, logout with token revocation, profile/password change, Argon2id, JWT, roles `viewer` / `analyst` / `admin` |
| Executive dashboard | Events, anomalies, critical alerts, active investigations, critical incidents, correlations, trends, risk, suspicious IPs, confidence and evidence-level distributions — all from the API |
| Data ingestion | CSV / JSON / JSONL upload with field aliasing (incl. Windows event IDs), validation report, duplicate detection, timestamp-quality grading, synthetic scenario generator |
| Event explorer | Search, filters, sorting, pagination, detail drawer with normalized entities, model explanation and verbatim original record |
| Anomaly detection | Train/activate model versions, detection (sync or background job), occlusion-based feature attributions, evaluation (accuracy, balanced accuracy, precision, recall, F1, ROC-AUC, PR-AUC, FPR, confusion matrix), configuration comparison |
| Investigation workspace | Create from selected events, related-evidence expansion, reconstruction, status/priority/notes, evidence table |
| Temporal evidence graph | React Flow graph with time-ordered event lane and entity lanes, search, type and evidence-level filters, confidence threshold, node/edge inspection with provenance |
| Hypothesis explorer | Ranked malicious and benign hypotheses, score decomposition, stages, supporting / contradicting / missing evidence, graded stage transitions, ATT&CK techniques, reasoning trace, analyst assessment, side-by-side comparison |
| Counterfactual lab | Exclude records or entities, evidence importance + minimal flip set, timestamp-reliability simulation, discriminating-observation ranking — all clearly marked as simulations and stored |
| Incident timeline | Chronological view with severity, source, reliability, conflicts, hypothesis stages and related links |
| RAG assistant | Evidence-aware answers with document [D#], event [E#] and hypothesis [H#] citations, cross-case comparison ("is case 1 similar to case 2?", "how does this differ from previous cases?") cited as [C#], citation validation, fact checking of AI-written sentences, injection flagging; local open-source model via Ollama (free, no key), built-in rule engine, or Anthropic / OpenAI-compatible APIs |
| Reports | 11-section PDF (executive summary … limitations) with SHA-256 integrity hash |
| Administration | Users and roles, audit log, model versions, knowledge-base and system status |

## System architecture

```mermaid
flowchart LR
  subgraph Client
    UI[React + TypeScript SPA<br/>Tailwind · Radix/shadcn-style · Recharts · React Flow]
  end
  subgraph Edge
    NG[nginx<br/>static files + /api proxy + CSP]
  end
  subgraph API[FastAPI backend]
    MW[Middleware<br/>rate limit · security headers · CORS]
    AUTH[Auth & RBAC]
    ING[Ingestion & preprocessing]
    ML[Anomaly service<br/>novelty · Isolation Forest]
    ENG[CausalTrace engine<br/>reliability · graph · hypotheses · counterfactuals]
    RAG[RAG service<br/>embeddings · retrieval · LLM providers]
    REP[Report service<br/>ReportLab PDF]
  end
  WK[Worker processes<br/>python -m app.worker]
  PG[(PostgreSQL + pgvector<br/>+ job queue)]
  RD[(Redis<br/>rate limits · token revocation)]
  FS[(Model & report volumes)]
  LLM{{Optional LLM API<br/>Anthropic / OpenAI-compatible}}
  UI --> NG --> MW --> AUTH
  MW --> ING & ML & ENG & RAG & REP
  ING & ML & ENG & RAG & REP --> PG
  WK <--> PG
  MW --> RD
  ML & REP --> FS
  RAG -.-> LLM
```

| Layer | Technology |
|---|---|
| Frontend | React 19, TypeScript 5.8, Vite 7, Tailwind CSS 4, Radix primitives (shadcn/ui pattern), Lucide, Recharts 3, React Flow 12, Framer Motion, Axios, React Router 7, Sonner, react-markdown |
| Backend | Python 3.12, FastAPI, SQLAlchemy 2, Pydantic 2, Alembic, PyJWT, argon2-cffi, ReportLab, pypdf |
| Data | PostgreSQL 16 + pgvector (HNSW cosine index), Redis 7; SQLite fallback for tests/quick start |
| ML / analytics | relationship-novelty detector, scikit-learn (Isolation Forest), pandas, NumPy, SciPy, NetworkX; custom within-entity Mantel–Haenszel association model |
| RAG | LangChain text splitters, all-MiniLM-L6-v2 through ONNX Runtime (no PyTorch), hashing fallback or Sentence Transformers, Anthropic SDK (`claude-opus-5-5` default) or OpenAI-compatible API |
| Testing | Pytest (99 tests), Vitest + React Testing Library (13), Playwright (browser E2E) |
| Background jobs | queue in the database with leases, retries and any number of worker processes |
| Delivery | Docker, Docker Compose, GitHub Actions |

Repository layout:

```
backend/            FastAPI app (app/api, core, models, schemas, services, engine, ml, rag, research), tests, migrations, scripts
frontend/           React SPA (src/pages, components, lib), Vitest tests, Playwright e2e
knowledge-base/     sample ATT&CK / NIST / CVE / policy documents (+ one poisoned sample)
datasets/samples/   reproducible synthetic datasets (CSV + JSON) with ground truth manifest
ml-models/          trained model artifacts (gitignored)
docs/               research documentation, evaluation results, screenshots
scripts/            convenience scripts (dev servers, full test run)
.github/workflows/  CI pipeline
```

## Database design

22 tables, created by Alembic migrations (foreign keys with cascade rules, check constraints on
statuses/severities/scores, composite indexes on time-series access paths, pgvector HNSW index).

```mermaid
erDiagram
  ROLES ||--o{ USERS : grants
  USERS ||--o{ DATASETS : uploads
  DATASETS ||--o{ SECURITY_EVENTS : contains
  SECURITY_EVENTS ||--o{ EXTRACTED_ENTITIES : yields
  SECURITY_EVENTS ||--o{ ANOMALIES : scored_by
  MODEL_VERSIONS ||--o{ ANOMALIES : produces
  MODEL_VERSIONS ||--o{ MODEL_EVALUATIONS : evaluated_in
  USERS ||--o{ INVESTIGATIONS : owns
  INVESTIGATIONS ||--o{ INVESTIGATION_EVENTS : includes
  SECURITY_EVENTS ||--o{ INVESTIGATION_EVENTS : referenced_by
  INVESTIGATIONS ||--o{ EVIDENCE_NODES : graph
  EVIDENCE_NODES ||--o{ EVIDENCE_RELATIONSHIPS : source_target
  INVESTIGATIONS ||--o{ EVIDENCE_RELIABILITY : grades
  SECURITY_EVENTS ||--o{ EVIDENCE_RELIABILITY : graded
  INVESTIGATIONS ||--o{ HYPOTHESES : explains
  HYPOTHESES ||--o{ HYPOTHESIS_EVIDENCE : cites
  SECURITY_EVENTS ||--o{ HYPOTHESIS_EVIDENCE : cited_as
  INVESTIGATIONS ||--o{ COUNTERFACTUAL_EXPERIMENTS : simulates
  INVESTIGATIONS ||--o{ INVESTIGATION_REPORTS : reported_in
  KNOWLEDGE_DOCUMENTS ||--o{ DOCUMENT_CHUNKS : split_into
  USERS ||--o{ AUDIT_LOGS : performs
  USERS ||--o{ ANALYSIS_JOBS : starts
  SECURITY_EVENTS {
    int id PK
    int dataset_id FK
    string event_uid
    timestamptz timestamp
    string timestamp_quality
    string event_type
    string severity
    string user_name
    string src_ip
    string device
    json raw
    string content_hash
    bool is_duplicate
    bool gt_malicious
  }
  HYPOTHESES {
    int id PK
    int investigation_id FK
    string template_key
    float confidence
    float ci_low
    float ci_high
    int rank
    json stage_assignments
    json causal_assessment
    string status
  }
  EVIDENCE_RELATIONSHIPS {
    int id PK
    int source_node_id FK
    int target_node_id FK
    string relation_type
    float confidence
    string causal_level
    json supporting_event_ids
  }
  DOCUMENT_CHUNKS {
    int id PK
    int document_id FK
    text content
    vector embedding
    string embedding_model
    bool injection_suspected
  }
```

Provenance chain: every `evidence_relationships`, `hypothesis_evidence` and `evidence_reliability` row references
`security_events.id`; every event keeps `raw.original` (verbatim record), `raw.transformations`, `dataset_id`, row
number and a content hash. Ground-truth columns (`gt_*`) exist only for evaluation and are never read by the engines.

## Event ingestion pipeline

```mermaid
flowchart LR
  F[CSV / JSON / JSONL upload<br/>size limit · UTF-8 only · no execution] --> P[Parse<br/>csv / json stdlib]
  P --> A[Field aliasing<br/>@timestamp, src_ip, host, 4625 …]
  A --> V{Validate<br/>entity present? type?}
  V -- reject --> RJ[Validation report]
  V --> N[Normalize<br/>UTC time + quality · DOMAIN-prefixed user → user · FQDN → host · IP canonical]
  N --> S[Rule-based severity]
  S --> D[Content hash → duplicate flag]
  D --> E[Entity extraction<br/>match confidence + normalization label]
  E --> DB[(security_events + extracted_entities<br/>raw original preserved)]
```

## ML pipeline

```mermaid
flowchart LR
  E[Events] --> F[Feature extraction<br/>behavioural · categorical · novelty · volume]
  F --> NV[Novelty model for logons<br/>new account-computer relationships, using only the past]
  NV --> S
  F --> T[Pipeline: median impute → scale · one-hot]
  T --> IF[Isolation Forest<br/>n_estimators, contamination]
  IF --> S[Score → normalized 0-1<br/>alert limit from the training data]
  S --> X[Occlusion attribution<br/>feature → training median]
  S --> R[Risk level]
  X & R --> DB[(anomalies)]
  DB --> EV[Evaluation with labels<br/>precision · recall · F1 · ROC-AUC · PR-AUC · FPR · confusion]
```

Features include failed logons per user and per source IP (1 h), successful logons (24 h), distinct IPs and devices
per user (24 h), connections and process starts per device (1 h), per-entity event rate, deviation from the user's
typical hour, off-hours, privilege indicators, destination-port rarity, unusual port, log bytes out, external
address, rarity of user–IP and user–device pairs, living-off-the-land command lines and missing timestamps.
Artifacts are stored with SHA-256 and verified before loading (joblib uses pickle; only service-created artifacts
are ever loaded).

## Reconstruction engine

```mermaid
flowchart TB
  S[Seed events<br/>analyst selection / top anomalies] --> X[Reliability-weighted expansion<br/>bisect time index · hub-entity cap]
  R[Reliability engine<br/>source · timestamp · completeness · entity match<br/>consistency conflicts · corroboration · duplicates] --> X
  X --> G[Temporal evidence graph<br/>structural edges + scored correlations]
  G --> L[Link grading<br/>mechanistic · associational within entity and time of day · temporal-only]
  G --> H[Hypothesis engine<br/>16 templates · entity threads · stage predicates]
  P[Leave-day-out behavioural profile] --> H
  H --> SC[Score: coverage · support · temporal · entity · anomaly · explanatory power<br/>− contradiction − missing · subsumption · reliability-dropout bootstrap]
  SC --> CF[Counterfactual engine<br/>exclusion · importance · timestamp jitter · discriminating observation]
```

* **Correlation score** `corr(i,j) = 0.40·E + 0.25·T + 0.20·A + 0.15·P`, confidence = corr × min(reliability).
  E = weighted entity overlap, T = exp(−Δt/900 s) with timestamp-quality tolerance, A = √(aᵢaⱼ), P = progression prior.
* **Reliability** `R = 0.25·source + 0.20·timestamp + 0.15·completeness + 0.10·entity_match + 0.20·consistency + 0.10·corroboration`; duplicates get weight 0.
* **Hypothesis confidence** `σ(β₀ + prior + β·(coverage, support, temporal, entity, anomaly, explanatory) − β·(contradiction, missing, max(0, min_stages − matched)))`. The weights are learned from 120 labelled synthetic cases (`python -m app.research.learn`, result in `backend/app/engine/learned_weights.json`); setting weights by hand in the investigation switches back to the expert values.
* **Calibrated probability** a logistic curve per kind of explanation: how often explanations with this score read their evidence correctly. Fitted on synthetic cases; pass `{"hypotheses": {"calibration": {"malicious": [slope, offset]}}}` to use a curve fitted on your own judged cases.
* **Associational links** need a risk ratio ≥ 2 within the same account and time of day, a 95 % interval above 1 across at least three accounts, and a stronger effect forwards than backwards in time; the case itself is excluded. The E-value is reported.

All weights are configurable per investigation (`investigations.config`) and documented in the module docstrings
(`backend/app/engine/*.py`).

## RAG architecture

```mermaid
flowchart LR
  U[Upload .md .txt .pdf .json] --> C[Extract · clean · injection scan]
  C --> K[Chunk 900/120] --> EM[Embed<br/>MiniLM semantic model, or hashing] --> V[(pgvector)]
  Q[Question + investigation] --> RT{Context-dependent question?}
  RT -- yes --> QE[Expand with top hypothesis techniques]
  RT -- no --> QQ[Question as asked]
  QE & QQ --> RET[Hybrid retrieval: embedding cosine + saturated BM25<br/>flagged chunks ×0.5 · metadata filters]
  V --> RET
  I[(Investigation:<br/>events · anomalies · correlations · hypotheses · simulations)] --> CTX
  RET --> CTX[Labelled, quoted context blocks]
  CTX --> GEN{Provider}
  GEN -- builtin --> DET[Built-in rule engine]
  GEN -- ollama / anthropic / openai --> LLM[AI model with data-not-instructions system prompt]
  DET & LLM --> VAL[Citation validation<br/>unknown ids removed · grounding ratio]
  LLM --> CL[Fact check<br/>addresses, accounts, hosts, ids must occur in the evidence]
  CL --> VAL
  VAL --> A[Answer: observations · predictions · correlations · hypotheses · recommendations]
```

Questions are matched to topics by keywords and, with the semantic model, by similarity to example questions, so that
"was anything smuggled out?" is understood as a question about exfiltration. Sentences of an AI model that contain
an address, account, host, program or CVE/ATT&CK id found nowhere in the supplied evidence are removed and reported.

With no relevant passage and no investigation evidence the assistant returns **"Insufficient evidence"** without
calling a model. Answers from the built-in rule engine are labelled as such, never as AI-generated.

## API

Interactive documentation: **Swagger UI `/docs`**, ReDoc `/redoc`, schema `/openapi.json` (55 paths). All routes
are under `/api/v1`; every route except register/login/health requires a bearer token.

| Area | Endpoints |
|---|---|
| Auth | `POST /auth/register` · `POST /auth/login` · `POST /auth/logout` · `GET/PATCH /auth/me` |
| Dashboard | `GET /dashboard/summary` |
| Datasets | `POST /datasets/upload` · `POST /datasets/generate` · `GET /datasets` · `GET/DELETE /datasets/{id}` |
| Events | `GET /events` (q, dataset_id, severity, event_type, source, user, ip, device, start, end, anomalous, sort, order, page) · `GET /events/facets` · `GET /events/{id}` |
| Anomaly | `POST /anomaly/train` · `POST /anomaly/detect` · `POST /anomaly/compare` · `GET /anomaly/results` · `GET /anomaly/summary` · `GET /anomaly/models` · `POST /anomaly/models/{id}/activate` · `POST /anomaly/models/{id}/evaluate` · `GET /anomaly/evaluations` · `GET /anomaly/jobs/{id}` |
| Investigations | `POST/GET /investigations` · `GET/PATCH/DELETE /investigations/{id}` · `GET/POST /investigations/{id}/events` · `DELETE /investigations/{id}/events/{eid}` · `POST /investigations/{id}/expand` · `POST /investigations/{id}/reconstruct` |
| Evidence | `GET /investigations/{id}/graph` · `/timeline` · `/reliability` · `/hypotheses` · `PATCH /investigations/{id}/hypotheses/{hid}` |
| Counterfactual | `POST /investigations/{id}/counterfactual/exclusion` · `/importance` · `/timestamps` · `/discriminate` · `GET /investigations/{id}/counterfactual` |
| RAG / knowledge | `POST /rag/query` · `GET /rag/status` · `GET /knowledge/documents[/{id}]` · `POST /knowledge/upload` · `DELETE /knowledge/documents/{id}` · `POST /knowledge/search` · `POST /knowledge/reindex` · `POST /knowledge/seed` |
| Reports | `POST /investigations/{id}/reports` · `GET /reports` · `GET /reports/{id}/download` |
| Admin | `GET /admin/users` · `PATCH /admin/users/{id}` · `GET /admin/audit-logs` · `GET /admin/system` |
| Health | `GET /health` · `GET /ready` |

## Installation

### Option A — Docker Compose (PostgreSQL + pgvector + Redis + API + worker + web)

```bash
cp .env.example .env
# set SECRET_KEY (≥ 32 chars) and POSTGRES_PASSWORD in .env
docker compose up -d --build
docker compose exec backend python -m scripts.seed --all     # optional sample data (+ admin if ADMIN_* set)
```

Open <http://localhost:8080> (API docs at <http://localhost:8080/docs>). The backend container runs
`alembic upgrade head` on start; a separate `worker` container takes background jobs from the queue. For more capacity
run `docker compose up -d --scale worker=3`, or start workers on other machines that reach the same database, Redis
and volumes. `python deploy/smoke_test.py http://localhost:8080` checks a running stack.

### Option B — local development (no Docker; SQLite)

Requirements: Python 3.12, Node 20+.

```bash
# backend
cd backend
python -m venv .venv && .venv/Scripts/activate        # Windows  (Linux/macOS: source .venv/bin/activate)
pip install -r requirements-dev.txt
python -m scripts.fetch_models                         # semantic embedding model, 23 MB (optional, recommended)
python -m scripts.seed --all                           # roles, admin (from .env), knowledge base, sample data
uvicorn app.main:app --reload --port 8000

# frontend (second terminal)
cd frontend
npm install
npm run dev                                            # http://localhost:5173 (proxies /api to :8000)
```

Database migrations for PostgreSQL: `cd backend && alembic upgrade head`; new revisions with
`alembic revision --autogenerate -m "..."`. Synthetic datasets: `python -m scripts.generate_datasets`.

## Configuration

All settings are environment variables (see [.env.example](.env.example)); secrets are never hard-coded.

| Variable | Default | Purpose |
|---|---|---|
| `SECRET_KEY` | — (required in production) | JWT signing key; an ephemeral key is generated in development |
| `DATABASE_URL` | SQLite file | `postgresql+psycopg://…` for PostgreSQL/pgvector |
| `REDIS_URL` | empty (in-process store) | rate limiting and token revocation |
| `DEFAULT_REGISTRATION_ROLE` | `analyst` | use `viewer` for shared deployments |
| `LLM_PROVIDER` | `builtin` | `builtin` (rules, no model) · `ollama` (local model, free) · `anthropic` · `openai` |
| `OLLAMA_BASE_URL` / `OLLAMA_MODEL` | `http://127.0.0.1:11434` / `qwen2.5:1.5b` | local Ollama server and model |
| `LLM_MODEL` / `LLM_EFFORT` | `claude-opus-5-5` / `medium` | model and effort for the Anthropic provider |
| `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` / `OPENAI_BASE_URL` | empty | provider credentials |
| `EMBEDDING_BACKEND` | `auto` | `auto`: semantic model if downloaded, else `hashing` (keywords) · `onnx` · `hashing` · `sentence-transformers`. After a switch, documents are re-embedded in the background |
| `JOB_EMBEDDED_WORKER` | `true` | the API process also runs background jobs; `false` with separate `python -m app.worker` processes |
| `JOB_LEASE_SECONDS` / `JOB_MAX_ATTEMPTS` | 60 / 3 | when a crashed worker's job is taken over, and how often it is tried |
| `MAX_UPLOAD_MB`, `RATE_LIMIT_PER_MINUTE`, `AUTH_RATE_LIMIT_PER_MINUTE` | 25, 240, 20 | abuse limits |
| `CORS_ORIGINS` | localhost dev origins | allowed browser origins |

With `LLM_PROVIDER=anthropic`, requests use the official SDK with server-side refusal fallbacks enabled
(`fallbacks: "default"`); if the model is unavailable, the assistant answers with the built-in rule engine and says so.

### Free local AI model (Ollama)

The assistant can use an open-source model running on your own machine: free, unlimited, private, no API key.

```bash
# 1. install Ollama (https://ollama.com/download) or unzip the portable build, then:
ollama serve                      # keep running (Windows: set OLLAMA_MODELS to a drive with space)
ollama pull qwen2.5:1.5b          # ~1 GB, Apache-2.0; qwen2.5:3b is more accurate but ~2x slower
# 2. in .env
LLM_PROVIDER=ollama
OLLAMA_MODEL=qwen2.5:1.5b
# 3. restart the backend; the assistant shows "AI model · ollama · qwen2.5:1.5b"
```

On a laptop CPU expect roughly one minute per grounded answer. If Ollama is not running, answers fall back to
the built-in rule engine with a visible notice.

## Security

Argon2id password hashing with timing-equalised login · JWT with issuer, expiry and `jti` revocation on logout ·
role-based authorization on every route · per-IP rate limiting (strict on auth) · strict CORS · security headers
and CSP · Pydantic validation and parameterised SQL (search input escaped for `LIKE`) · upload type, size and
encoding checks; files parsed as data, never executed · model artifacts hash-verified · report download path guard ·
append-only audit log of security-relevant actions · prompt-injection defences (detection, down-weighting, quoting,
citation validation, fact checking) · generic error responses without internals · non-root containers.

## Testing

```bash
cd backend && pytest -q                 # 99 tests: auth, RBAC, ingestion, job queue, ML, novelty, engine, RAG, answer checks, reports, API workflow
cd frontend && npm test                 # 13 Vitest + RTL tests: components, login, registration, dashboard, upload, filtering, investigation creation, API errors
cd frontend && npx playwright test workflow   # browser E2E against running servers (register → … → PDF)
```

`scripts/test-all.sh` runs the backend and frontend suites. CI (`.github/workflows/ci.yml`) runs lint + pytest,
typecheck + Vitest + build, a Playwright E2E against PostgreSQL/pgvector, and starts the full Docker Compose stack and
runs `deploy/smoke_test.py` against it.

## Evaluation

`cd backend && python -m scripts.run_evaluation` regenerates [docs/research/results](docs/research/results) (≈2 min).
Test seeds 401–410, never used for design or learning, 10 scenarios (100 runs); details, earlier versions and
caveats in [docs/research](docs/research/README.md):

| | Event F1 | Pair precision | Benign events selected |
|---|---|---|---|
| Time-window correlation | 0.512 | 0.459 | 4.4 % |
| Entity-graph correlation | 0.492 | 0.450 | 9.6 % |
| **CausalTrace** | **0.712** | **0.742** | **1.8 %** |

| Explanation ranked first is the true one | Learned weights | Hand-set weights | Pattern count |
|---|---|---|---|
| Attacks (90 runs) | **0.92** | 0.87 | 0.50 |
| Normal activity explained as benign (10 runs) | 0.90 | **1.00** | 0.90 |

| Does a stated probability mean what it says? (lower is better) | Calibration error (ECE) | Brier score |
|---|---|---|
| **Calibrated probability** | **0.038** | **0.043** |
| Confidence score, learned weights | 0.175 | 0.121 |
| Confidence score, hand-set weights | 0.243 | 0.146 |

These figures are lower than the earlier ones (F1 0.900, top-1 1.00) because five harder scenarios were added. They
are on synthetic data written by the same authors as the templates.

### Real data: LANL authentication logs

LANL *Comprehensive, Multi-Source Cyber-Security Events* (Kent 2015, CC0): user logons of days 7–8, all 104 red-team
users plus a 5 % sample of the others (1.35 M events, 839 users), trained on day 7, tested on day 8. The novelty
detector was designed on one half of the users (split by hash); the table shows the **other half** (247,169 events,
100 attacks). Reproduce with [`backend/app/research/lanl.py`](backend/app/research/lanl.py); raw numbers in
[lanl_v2_novelty_days7-8.json](docs/research/results/lanl_v2_novelty_days7-8.json).

| Held-out users, day 8 | Attacks found | Alerts | Precision | PR-AUC | Alert groups¹ | Attacks in the top 10 groups |
|---|---|---|---|---|---|---|
| Isolation Forest (before) | 100 / 100 | 9,534 | 1.0 % | 0.027 | 1,309 | 0 |
| **Relationship novelty (now)** | 98 / 100 | **770** | **12.7 %** | **0.616** | **155** | **10** |

¹ alerts of one source computer within one hour: what an analyst opens.

The hypothesis engine was then run on those alert groups: all 15 attack groups got a malicious explanation first (11 of
them "stolen credentials"), but so did 31 of the 60 highest-scoring false alarms. The probabilities calibrated on
synthetic data were **wrong here** (ECE 0.40). After refitting the curve on the tuning half's cases, the error fell to
0.10, and with a 50 % limit 3 of 60 false alarms and 11 of 15 attack groups remained.

Two caveats: every attack on the test day comes from **one computer**, so this is one campaign, not many. And the sample
over-represents red-team users: with only 5 % of them kept (one user, five random draws) attacks are so rare that
precision falls to 0.1–0.8 %, about 1–3 attack groups among 170–210.

### Answers of the assistant

`python -m app.research.answers` asks questions with known answers about four generated incidents (19 questions; four of
them cannot be answered from the evidence). Automatic scoring of facts, not of style or reasoning.

| | Answerable questions fully right | Expected facts stated | Says so when it cannot be answered | Median time |
|---|---|---|---|---|
| Built-in rule engine | **15 of 15** | 100 % | 0 of 4 | 0.1 s |
| Local model `qwen2.5:1.5b`, its own words | 9 of 15 | 71 % | **3 of 4** | 62 s |

The rule engine shows many facts at once, which makes this test easy for it. The model invented no address, account, host
or id, but in some answers it denied facts it had been given, and it named a wrong ATT&CK technique once. AI-written
answers about a case therefore always end with the counted facts, labelled as rule-based. Larger models were not
measured; `--provider anthropic` or `openai` runs the same test for them.

## Screenshots

| | |
|---|---|
| ![Login](docs/screenshots/01-login.png) | ![Ingestion](docs/screenshots/03-ingestion.png) |
| ![Events](docs/screenshots/04-events.png) | ![Anomalies](docs/screenshots/05-anomalies.png) |
| ![Workspace](docs/screenshots/06-workspace.png) | ![Graph](docs/screenshots/07-evidence-graph.png) |
| ![Hypotheses](docs/screenshots/08-hypotheses.png) | ![Counterfactual](docs/screenshots/09-counterfactual.png) |
| ![Timeline](docs/screenshots/10-timeline.png) | ![Assistant](docs/screenshots/11-assistant.png) |
| ![Knowledge](docs/screenshots/12-knowledge.png) | ![Admin](docs/screenshots/14-admin.png) |

## Limitations

* **Real-world evidence is one campaign.** Detector, hypotheses and calibration were tested on real LANL logons, but all
  attacks there come from one computer, and the logs contain logons only. Results for the other attack types are on
  synthetic data whose generator and templates share authors (circularity).
* **Most alerts are still false.** About one alert in eight is an attack on held-out LANL users, and far fewer when
  red-team users are as rare as in reality.
* **Sixteen templates do not cover everything.** Suspicious records that none explains are listed as unexplained, not
  interpreted. Stealthy intrusions (0.70) and account persistence (0.80) are explained correctly least often.
* **Probabilities are only as good as their calibration cases.** The built-in curve comes from synthetic cases and did not
  carry over to LANL; refit it with judged cases of your own environment.
* **Associations are never proof of causation.** Stable differences between accounts and the time of day are controlled
  for, an unmeasured common cause cannot be excluded with recorded data.
* **The rule engine recognises topics, not arbitrary sentences.** In a first trial it recognised 8 of 12 freely worded
  questions (keywords alone: none). It does not say explicitly when a question cannot be answered.
* **The AI answer check covers facts, not reasoning.** Invented addresses, accounts, hosts and ids are caught; a wrong
  conclusion from correct facts is not. The small local
  model answered 6 of 15 questions wrongly or incompletely and takes about a minute per answer on a laptop CPU.
* **Compose stack:** CI builds and tests it; it was not run on the development machine, which has too little memory.
* **Several workers can share the queue; PostgreSQL and Redis are single instances.** High availability is up to the
  deployment.

## Future scope

More real data sets with several campaigns (DARPA OpTC) · calibration directly from analyst assessments · cloud
control-plane templates · streaming ingestion · human grading of AI answers · systematic prior-art search.

## License

MIT — see [LICENSE](LICENSE).
