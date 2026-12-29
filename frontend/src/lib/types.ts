export type Role = "viewer" | "analyst" | "admin";

export interface User {
  id: number;
  email: string;
  full_name: string;
  role: Role;
  is_active: boolean;
  created_at: string;
  last_login_at?: string | null;
  bio?: string | null;
}

export interface Dataset {
  id: number;
  name: string;
  description: string;
  source_type: string;
  original_filename: string | null;
  status: string;
  record_count: number;
  rejected_count: number;
  duplicate_count: number;
  validation_errors: string[];
  scenario: string | null;
  seed: number | null;
  has_ground_truth: boolean;
  created_at: string;
}

export interface SecurityEvent {
  id: number;
  dataset_id: number;
  event_uid: string;
  timestamp: string | null;
  timestamp_quality: string;
  source: string;
  event_type: string;
  severity: string;
  user: string | null;
  src_ip: string | null;
  dst_ip: string | null;
  dst_port: number | null;
  device: string | null;
  process: string | null;
  file_path: string | null;
  resource: string | null;
  outcome: string | null;
  session_id: string | null;
  bytes_out: number | null;
  message: string | null;
  is_duplicate: boolean;
  duplicate_of: number | null;
  anomaly_score: number | null;
  is_anomaly: boolean;
  risk_level: string | null;
}

export interface Contribution {
  feature: string;
  value: number | string;
  reference: number | string;
  contribution: number;
  description: string;
}

export interface EventDetail extends SecurityEvent {
  parent_process: string | null;
  action: string | null;
  source_host: string | null;
  timestamp_raw: string | null;
  content_hash: string;
  ingested_at: string;
  provenance: { dataset_id: number; row: number; original: Record<string, unknown>; transformations: string[]; warnings: string[] };
  entities: { type: string; value: string; raw_value: string; role: string; match_confidence: number; normalization: string }[];
  anomaly: { score: number; raw_score: number; risk_level: string; is_anomaly: boolean; explanation: string; contributions: Contribution[]; model_version_id: number } | null;
}

export interface Page<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}

export interface ModelVersion {
  id: number;
  name: string;
  version: string;
  params: Record<string, unknown>;
  feature_names: string[];
  training_dataset_ids: number[];
  n_training_samples: number;
  threshold: number;
  is_active: boolean;
  training_seconds: number;
  created_at: string;
}

export interface Evaluation {
  id: number;
  model_version_id: number;
  dataset_id: number | null;
  accuracy: number;
  balanced_accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  roc_auc: number | null;
  pr_auc: number | null;
  false_positive_rate: number;
  confusion_matrix: { tn: number; fp: number; fn: number; tp: number };
  n_samples: number;
  n_positive: number;
  notes: string;
  created_at: string;
}

export interface Investigation {
  id: number;
  title: string;
  description: string;
  status: "open" | "in_progress" | "closed" | "archived";
  priority: "low" | "medium" | "high" | "critical";
  summary: {
    n_events?: number;
    n_nodes?: number;
    n_relationships?: number;
    relationship_levels?: Record<string, number>;
    n_hypotheses?: number;
    unexplained?: {
      n_suspicious: number; n_unexplained: number; share: number;
      groups: { actor: string; n_events: number; event_types: string[]; event_ids: number[] }[];
    };
    top_hypothesis?: { title: string; confidence: number; is_benign: boolean; template_key: string } | null;
    mean_reliability?: number;
    n_conflicting_records?: number;
    n_duplicates?: number;
    timings_ms?: Record<string, number>;
  };
  notes: string;
  n_events: number | null;
  last_reconstructed_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface HypothesisEvidence {
  event_id: number;
  role: "supporting" | "contradicting";
  stage: string | null;
  weight: number;
  explanation: string;
}

export interface Hypothesis {
  id: number;
  template_key: string;
  title: string;
  anchor: string;
  description: string;
  is_benign_explanation: boolean;
  mitre_techniques: { id: string; name: string; tactic: string; url: string }[];
  confidence: number;
  uncertainty: number;
  ci_low: number;
  ci_high: number;
  rank: number;
  relative_plausibility: number;
  support_score: number;
  contradiction_score: number;
  temporal_consistency: number;
  entity_consistency: number;
  coverage: number;
  missing_evidence: { stage: string; description: string; required: boolean; hint: string }[];
  stage_assignments: Record<string, { description: string; required: boolean; event_ids: number[]; score: number }>;
  reasoning: string[];
  score_components: Record<string, number | string>;
  causal_assessment: {
    links?: { from_stage: string; to_stage: string; level: string; explanation: string; from_event: number | null; to_event: number | null }[];
    counts?: Record<string, number>;
    statement?: string;
  };
  status: "generated" | "analyst_supported" | "analyst_rejected";
  analyst_note: string | null;
  label: string;
  evidence: HypothesisEvidence[];
}

export interface GraphNode {
  id: number;
  key: string;
  type: string;
  label: string;
  event_id: number | null;
  attributes: Record<string, unknown>;
  first_seen: string | null;
  last_seen: string | null;
}

export interface GraphEdge {
  id: number;
  source: number;
  target: number;
  relation_type: string;
  correlation_score: number;
  confidence: number;
  causal_level: "structural" | "temporal_only" | "associational" | "mechanistic";
  explanation: string;
  supporting_event_ids: number[];
  first_ts: string | null;
  last_ts: string | null;
  score_components: Record<string, unknown>;
}

export interface TimelineEvent extends SecurityEvent {
  reliability: number | null;
  contradictions: { type: string; with_event: number; detail: string; blamed: boolean }[];
  hypothesis_stages: { hypothesis_id: number; hypothesis: string; stage: string; rank: number }[];
  related: { event_id: number; confidence: number; level: string }[];
}

export interface Citation {
  id: string;
  type: string;
  document_id: number;
  chunk_id: number;
  title: string;
  source_type: string;
  source_url: string | null;
  section: string | null;
  score: number;
  snippet: string;
  injection_flagged: boolean;
}

export interface CaseProfile {
  id: number;
  label: string;
  title: string;
  status: string;
  n_events: number;
  start: string | null;
  end: string | null;
  n_anomalies: number;
  top_hypothesis: { title: string; confidence: number; is_benign: boolean } | null;
  techniques: string[];
}

export interface RagAnswer {
  answer: string;
  mode: string;
  provider: { provider: string; model: string | null; configured: boolean; mode: string };
  citations: Citation[];
  evidence_refs: { id: string; event_id: number; event_type: string; timestamp: string | null; user: string | null; device: string | null; src_ip: string | null }[];
  hypothesis_refs: { id: string; hypothesis_id: number; title: string; confidence: number; is_benign: boolean }[];
  case_refs?: CaseProfile[];
  grounding: { citations_used: string[]; invalid_citations_removed: string[]; grounding_ratio?: number; uncited_sentences?: number;
    claims?: { facts_checked: number; unsupported: { facts: string; sentence: string }[]; miscited: { facts: string; citations: string[] }[]; overclaims: string[] } };
  warnings: string[];
}

export interface Report {
  id: number;
  investigation_id: number;
  title: string;
  file_name: string;
  sha256: string;
  size_bytes: number;
  content_summary: Record<string, unknown>;
  created_at: string;
  download_url: string;
}

export interface KnowledgeDoc {
  id: number;
  title: string;
  source_type: string;
  source_url: string | null;
  filename: string;
  tags: string[];
  status: string;
  n_chunks: number;
  injection_flags: number;
  char_count: number;
  created_at: string;
}

export interface CounterfactualRow {
  key: string;
  title: string;
  is_benign: boolean;
  confidence_before: number | null;
  confidence_after: number | null;
  rank_before: number | null;
  rank_after: number | null;
  delta: number;
  status: string;
}
