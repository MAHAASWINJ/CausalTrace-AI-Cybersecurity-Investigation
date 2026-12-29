import { Cpu, FolderPlus, Play, Radar, Scale } from "lucide-react";
import { useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { toast } from "sonner";
import { axisProps, ChartTooltip, gridProps } from "@/components/charts";
import { EventDetailDrawer } from "@/components/EventDetail";
import { PageHeader } from "@/components/layout/AppShell";
import { RequireRole } from "@/components/layout/guards";
import { Button } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/overlay";
import { Badge, Card, CardBody, CardHeader, EmptyState, ErrorState, Field, Input, Meter, Select, Spinner } from "@/components/ui/primitives";
import { Pagination, Table, Td, Th, Tr } from "@/components/ui/table";
import { api, errorMessage } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import type { Contribution, Dataset, Evaluation, ModelVersion, SecurityEvent } from "@/lib/types";
import { CHART_COLORS, fmtNum, fmtPct, fmtTime, humanize } from "@/lib/utils";
import { CreateInvestigationDialog } from "./Events";

type AnomalyRow = SecurityEvent & { explanation: string; contributions: Contribution[] };

export default function AnomaliesPage() {
  const { data: datasets } = useApi<Dataset[]>("/datasets");
  const { data: models, reload: reloadModels } = useApi<ModelVersion[]>("/anomaly/models");
  const [datasetId, setDatasetId] = useState("");
  const [risk, setRisk] = useState("");
  const [page, setPage] = useState(1);
  const q = `/anomaly/results?page=${page}&page_size=25${datasetId ? `&dataset_id=${datasetId}` : ""}${risk ? `&risk_level=${risk}` : ""}`;
  const { data: results, error, loading, reload } = useApi<{ items: AnomalyRow[]; total: number; page: number; page_size: number; model: ModelVersion | null }>(q, [q]);
  const { data: summary, reload: reloadSummary } = useApi<{ histogram: { bin: number; count: number }[]; n_scored: number; n_anomalies: number; risk_levels: Record<string, number> }>(
    `/anomaly/summary${datasetId ? `?dataset_id=${datasetId}` : ""}`, [datasetId]);
  const { data: evals, reload: reloadEvals } = useApi<Evaluation[]>("/anomaly/evaluations");
  const [detail, setDetail] = useState<number | null>(null);
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [invOpen, setInvOpen] = useState(false);
  const active = models?.find((m) => m.is_active);

  const refreshAll = () => { void reload(); void reloadSummary(); void reloadEvals(); void reloadModels(); };

  return (
    <div>
      <PageHeader eyebrow="Detection" title="Anomaly detection"
        description="Isolation Forest over behavioural features (failed-logon bursts, rare user/IP pairs, unusual ports, off-hours activity, privilege indicators…). Scores describe statistical unusualness — not maliciousness."
        actions={<RequireRole role="analyst"><Button disabled={!selected.size} onClick={() => setInvOpen(true)}><FolderPlus /> Investigate ({selected.size})</Button></RequireRole>} />

      <div className="grid gap-4 xl:grid-cols-3">
        <ModelPanel datasets={datasets ?? []} active={active} onChange={refreshAll} />
        <Card className="xl:col-span-2">
          <CardHeader title="Score distribution" description={summary ? `${fmtNum(summary.n_scored)} events scored · ${fmtNum(summary.n_anomalies)} above threshold` : "No scores yet"} icon={<Radar />} />
          <CardBody className="h-60">
            {!summary?.n_scored ? <EmptyState title="Nothing scored yet" description="Train a model and run detection on a dataset." /> : (
              <ResponsiveContainer>
                <BarChart data={summary.histogram.map((h) => ({ ...h, label: h.bin.toFixed(2) }))} margin={{ left: -12 }}>
                  <CartesianGrid {...gridProps} />
                  <XAxis dataKey="label" {...axisProps} interval={1} />
                  <YAxis {...axisProps} allowDecimals={false} scale="sqrt" />
                  <Tooltip content={<ChartTooltip labelFormatter={(l) => `Normalized score ≥ ${String(l)}`} />} cursor={{ fill: "#15233c" }} />
                  <Bar dataKey="count" name="Events" fill={CHART_COLORS[0]} radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </CardBody>
        </Card>
      </div>

      <Tabs defaultValue="results" className="mt-6">
        <TabsList>
          <TabsTrigger value="results">Detected anomalies</TabsTrigger>
          <TabsTrigger value="evaluation">Model evaluation</TabsTrigger>
          <TabsTrigger value="compare">Compare configurations</TabsTrigger>
        </TabsList>
        <TabsContent value="results" className="mt-4">
          <Card>
            <div className="flex flex-wrap items-end gap-3 border-b border-line p-4">
              <Field label="Dataset" htmlFor="a-ds">
                <Select id="a-ds" value={datasetId} onChange={(e) => { setDatasetId(e.target.value); setPage(1); }}>
                  <option value="">All datasets</option>
                  {datasets?.map((d) => <option key={d.id} value={d.id}>#{d.id} {d.name}</option>)}
                </Select>
              </Field>
              <Field label="Risk level" htmlFor="a-risk">
                <Select id="a-risk" value={risk} onChange={(e) => { setRisk(e.target.value); setPage(1); }}>
                  <option value="">Any</option>
                  {["critical", "high", "medium"].map((r) => <option key={r} value={r}>{r}</option>)}
                </Select>
              </Field>
              {results?.model && <p className="ml-auto text-xs text-muted">Model {results.model.name} {results.model.version} · threshold {results.model.threshold.toFixed(3)}</p>}
            </div>
            {loading && !results ? <Spinner /> : error ? <ErrorState message={error} onRetry={reload} /> : !results?.items.length ? (
              <EmptyState title="No anomalies" description={results?.model ? "No events above the threshold for this filter." : "Train a model to begin."} />
            ) : (
              <>
                <Table>
                  <thead><tr><Th /><Th>Score</Th><Th>Risk</Th><Th>Time</Th><Th>Type</Th><Th>Entities</Th><Th>Why it was flagged</Th></tr></thead>
                  <tbody>
                    {results.items.map((a) => (
                      <Tr key={a.id} className="cursor-pointer" onClick={() => setDetail(a.id)}>
                        <Td onClick={(e) => e.stopPropagation()}><input type="checkbox" aria-label={`Select event ${a.id}`} checked={selected.has(a.id)}
                          onChange={() => setSelected((s) => { const n = new Set(s); if (n.has(a.id)) n.delete(a.id); else n.add(a.id); return n; })} /></Td>
                        <Td className="w-28"><div className="font-mono text-xs">{a.anomaly_score?.toFixed(3)}</div><Meter value={a.anomaly_score ?? 0} color="var(--color-high)" /></Td>
                        <Td><Badge tone={(a.risk_level ?? "neutral") as "high"}>{a.risk_level}</Badge></Td>
                        <Td className="whitespace-nowrap font-mono text-[11px] text-muted">{fmtTime(a.timestamp).replace(" UTC", "")}</Td>
                        <Td className="text-xs">{humanize(a.event_type)}</Td>
                        <Td className="text-xs text-muted">{[a.user, a.device, a.src_ip].filter(Boolean).join(" · ")}</Td>
                        <Td className="max-w-md">
                          <div className="flex flex-wrap gap-1">
                            {a.contributions.filter((c) => c.contribution > 0).slice(0, 3).map((c) => (
                              <span key={c.feature} title={c.description} className="rounded border border-line bg-elevated px-1.5 py-0.5 text-[10px] text-muted">
                                {c.feature} = {String(c.value)}
                              </span>
                            ))}
                          </div>
                        </Td>
                      </Tr>
                    ))}
                  </tbody>
                </Table>
                <Pagination page={results.page} pageSize={results.page_size} total={results.total} onPage={setPage} />
              </>
            )}
          </Card>
        </TabsContent>
        <TabsContent value="evaluation" className="mt-4"><EvaluationPanel evals={evals ?? []} models={models ?? []} /></TabsContent>
        <TabsContent value="compare" className="mt-4"><ComparePanel datasets={datasets ?? []} onDone={refreshAll} /></TabsContent>
      </Tabs>
      <EventDetailDrawer eventId={detail} onClose={() => setDetail(null)} />
      <CreateInvestigationDialog open={invOpen} onOpenChange={setInvOpen} eventIds={[...selected]} onCreated={() => setSelected(new Set())} />
    </div>
  );
}

function ModelPanel({ datasets, active, onChange }: { datasets: Dataset[]; active?: ModelVersion; onChange: () => void }) {
  const [trainIds, setTrainIds] = useState<string>("");
  const [detectId, setDetectId] = useState("");
  const [params, setParams] = useState({ contamination: 0.05, n_estimators: 200, feature_set: "hybrid" });
  const [busy, setBusy] = useState<string | null>(null);

  async function train() {
    setBusy("train");
    try {
      const { data } = await api.post<ModelVersion>("/anomaly/train", { dataset_ids: [Number(trainIds)], params });
      toast.success(`Trained ${data.name} ${data.version} on ${data.n_training_samples} events`);
      onChange();
    } catch (e) { toast.error(errorMessage(e, "Training failed")); } finally { setBusy(null); }
  }
  async function detect() {
    setBusy("detect");
    try {
      const { data } = await api.post<{ n_events: number; n_anomalies: number }>("/anomaly/detect", { dataset_id: Number(detectId) },
        { timeout: 15 * 60_000 }); // tens of thousands of events take about a minute to score
      toast.success(`${data.n_anomalies} of ${data.n_events} events flagged`);
      onChange();
    } catch (e) { toast.error(errorMessage(e, "Detection failed")); } finally { setBusy(null); }
  }

  return (
    <Card>
      <CardHeader title="Model" icon={<Cpu />} description={active ? `${active.name} ${active.version} · ${active.n_training_samples} training events` : "No active model"} />
      <CardBody className="space-y-4">
        {active && (
          <div className="grid grid-cols-3 gap-2 text-xs">
            <div><p className="text-faint">Contamination</p><p className="tabular-nums">{String(active.params.contamination)}</p></div>
            <div><p className="text-faint">Trees</p><p className="tabular-nums">{String(active.params.n_estimators)}</p></div>
            <div><p className="text-faint">Features</p><p>{String(active.params.feature_set)} ({active.feature_names.length})</p></div>
          </div>
        )}
        <RequireRole role="analyst" fallback={<p className="text-xs text-muted">Training requires the analyst role.</p>}>
          <div className="space-y-2 rounded-lg border border-line p-3">
            <p className="text-xs font-medium">Train a new version</p>
            <Select aria-label="Training dataset" className="w-full" value={trainIds} onChange={(e) => setTrainIds(e.target.value)}>
              <option value="">Training dataset (ideally normal activity)…</option>
              {datasets.map((d) => <option key={d.id} value={d.id}>#{d.id} {d.name}</option>)}
            </Select>
            <div className="grid grid-cols-3 gap-2">
              <Input aria-label="Contamination" type="number" step="0.01" min="0.01" max="0.5" value={params.contamination} onChange={(e) => setParams({ ...params, contamination: Number(e.target.value) })} />
              <Input aria-label="Trees" type="number" min="10" max="1000" value={params.n_estimators} onChange={(e) => setParams({ ...params, n_estimators: Number(e.target.value) })} />
              <Select aria-label="Feature set" value={params.feature_set} onChange={(e) => setParams({ ...params, feature_set: e.target.value })}>
                <option value="hybrid">hybrid (recommended)</option><option value="full">full</option><option value="behavioral">behavioral</option><option value="basic">basic</option>
              </Select>
            </div>
            <Button size="sm" className="w-full" onClick={train} disabled={!trainIds} loading={busy === "train"}><Cpu /> Train &amp; activate</Button>
          </div>
          <div className="space-y-2 rounded-lg border border-line p-3">
            <p className="text-xs font-medium">Run detection</p>
            <Select aria-label="Detection dataset" className="w-full" value={detectId} onChange={(e) => setDetectId(e.target.value)}>
              <option value="">Dataset to score…</option>
              {datasets.map((d) => <option key={d.id} value={d.id}>#{d.id} {d.name}</option>)}
            </Select>
            <Button size="sm" variant="secondary" className="w-full" onClick={detect} disabled={!detectId || !active} loading={busy === "detect"}><Play /> Detect anomalies</Button>
            {busy === "detect" && <p role="status" className="text-[11px] text-muted">Scoring events… large datasets take about a minute. Results below are from the previous run until this finishes.</p>}
          </div>
        </RequireRole>
      </CardBody>
    </Card>
  );
}

const f3 = (v: number | null | undefined) => (v == null ? "n/a" : v.toFixed(3));

function ConfusionMatrix({ cm }: { cm: Evaluation["confusion_matrix"] }) {
  const cell = (v: number, label: string, good: boolean) => (
    <div className={`rounded-md border p-3 text-center ${good ? "border-benign/30 bg-benign/5" : "border-malicious/30 bg-malicious/5"}`}>
      <p className="text-lg font-semibold tabular-nums">{fmtNum(v)}</p><p className="text-[10px] uppercase tracking-wider text-muted">{label}</p>
    </div>
  );
  return (
    <div className="grid grid-cols-[auto_1fr_1fr] items-center gap-2 text-xs">
      <span /><span className="text-center text-faint">Predicted normal</span><span className="text-center text-faint">Predicted anomalous</span>
      <span className="text-faint">Actual benign</span>{cell(cm.tn, "true negative", true)}{cell(cm.fp, "false positive", false)}
      <span className="text-faint">Actual malicious</span>{cell(cm.fn, "false negative", false)}{cell(cm.tp, "true positive", true)}
    </div>
  );
}

function EvaluationPanel({ evals, models }: { evals: Evaluation[]; models: ModelVersion[] }) {
  if (!evals.length) return <Card><EmptyState icon={<Scale />} title="No evaluations yet" description="Evaluations are computed automatically when detection runs on a dataset carrying ground-truth labels (e.g. a synthetic scenario). Labels are never used for training." /></Card>;
  const latest = evals[0];
  const name = (id: number) => { const m = models.find((x) => x.id === id); return m ? `${m.name} ${m.version}` : `model #${id}`; };
  return (
    <div className="grid gap-4 xl:grid-cols-[1fr_1.4fr]">
      <Card>
        <CardHeader title="Latest evaluation" description={`${name(latest.model_version_id)} on dataset #${latest.dataset_id} · ${fmtNum(latest.n_samples)} events, ${fmtNum(latest.n_positive)} labelled malicious`} />
        <CardBody className="space-y-5">
          <div className="grid grid-cols-2 gap-3 text-sm sm:grid-cols-4">
            {[["Accuracy", latest.accuracy], ["Balanced accuracy", latest.balanced_accuracy], ["Precision", latest.precision], ["Recall", latest.recall], ["F1", latest.f1], ["ROC-AUC", latest.roc_auc], ["PR-AUC", latest.pr_auc], ["False-positive rate", latest.false_positive_rate]].map(([l, v]) => (
              <div key={l as string}><p className="text-[11px] text-faint">{l}</p><p className="text-lg font-semibold tabular-nums">{f3(v as number | null | undefined)}</p></div>
            ))}
          </div>
          <ConfusionMatrix cm={latest.confusion_matrix} />
          <p className="text-[11px] text-faint">Accuracy = (TP + TN) / all events. With few malicious events it stays high even for a model that flags nothing, so read it together with balanced accuracy (mean of recall and true-negative rate), precision and recall.</p>
          <p className="text-[11px] text-faint">{latest.notes} Computed on synthetic data generated by this project; results do not transfer to production telemetry.</p>
        </CardBody>
      </Card>
      <Card>
        <CardHeader title="Evaluation history" />
        <Table>
          <thead><tr><Th>Model</Th><Th>Dataset</Th><Th className="text-right">Accuracy</Th><Th className="text-right">Bal. acc.</Th><Th className="text-right">Precision</Th><Th className="text-right">Recall</Th><Th className="text-right">F1</Th><Th className="text-right">ROC-AUC</Th><Th className="text-right">FPR</Th><Th>When</Th></tr></thead>
          <tbody>{evals.map((e) => (
            <Tr key={e.id}>
              <Td className="text-xs">{name(e.model_version_id)}</Td><Td className="text-xs">#{e.dataset_id}</Td>
              <Td className="text-right tabular-nums text-xs">{f3(e.accuracy)}</Td><Td className="text-right tabular-nums text-xs">{f3(e.balanced_accuracy)}</Td>
              <Td className="text-right tabular-nums text-xs">{f3(e.precision)}</Td><Td className="text-right tabular-nums text-xs">{f3(e.recall)}</Td>
              <Td className="text-right tabular-nums text-xs">{f3(e.f1)}</Td><Td className="text-right tabular-nums text-xs">{f3(e.roc_auc)}</Td>
              <Td className="text-right tabular-nums text-xs">{fmtPct(e.false_positive_rate, 1)}</Td><Td className="text-xs text-muted">{fmtTime(e.created_at, false)}</Td>
            </Tr>))}
          </tbody>
        </Table>
      </Card>
    </div>
  );
}

function ComparePanel({ datasets, onDone }: { datasets: Dataset[]; onDone: () => void }) {
  const [trainId, setTrainId] = useState("");
  const [evalId, setEvalId] = useState("");
  const [busy, setBusy] = useState(false);
  const [rows, setRows] = useState<{ name: string; version: string; params: Record<string, unknown>; evaluation: Evaluation | null }[] | null>(null);
  const labelled = datasets.filter((d) => d.has_ground_truth);
  async function run() {
    setBusy(true);
    try {
      const { data } = await api.post("/anomaly/compare", {
        train_dataset_ids: [Number(trainId)], eval_dataset_id: Number(evalId),
        configs: [{ feature_set: "hybrid" }, { feature_set: "full" }, { feature_set: "behavioral" }, { feature_set: "basic" }, { feature_set: "full", contamination: 0.02 }],
      });
      setRows(data);
      onDone();
    } catch (e) { toast.error(errorMessage(e, "Comparison failed")); } finally { setBusy(false); }
  }
  return (
    <Card>
      <CardHeader title="Compare detector configurations" description="Trains one model per configuration on the same data and evaluates each on a labelled dataset. The active model is not changed." />
      <CardBody className="space-y-4">
        <RequireRole role="analyst" fallback={<p className="text-xs text-muted">Requires the analyst role.</p>}>
          <div className="flex flex-wrap items-end gap-3">
            <Field label="Train on" htmlFor="c-train"><Select id="c-train" value={trainId} onChange={(e) => setTrainId(e.target.value)}><option value="">Select…</option>{datasets.map((d) => <option key={d.id} value={d.id}>#{d.id} {d.name}</option>)}</Select></Field>
            <Field label="Evaluate on (labelled)" htmlFor="c-eval"><Select id="c-eval" value={evalId} onChange={(e) => setEvalId(e.target.value)}><option value="">Select…</option>{labelled.map((d) => <option key={d.id} value={d.id}>#{d.id} {d.name}</option>)}</Select></Field>
            <Button onClick={run} loading={busy} disabled={!trainId || !evalId}><Scale /> Run comparison</Button>
          </div>
        </RequireRole>
        {rows && (
          <Table>
            <thead><tr><Th>Configuration</Th><Th className="text-right">Accuracy</Th><Th className="text-right">Bal. acc.</Th><Th className="text-right">Precision</Th><Th className="text-right">Recall</Th><Th className="text-right">F1</Th><Th className="text-right">ROC-AUC</Th><Th className="text-right">FPR</Th></tr></thead>
            <tbody>{rows.map((r) => (
              <Tr key={r.version + r.name}>
                <Td className="text-xs">{r.name} {r.version} · contamination {String(r.params.contamination)}</Td>
                <Td className="text-right text-xs tabular-nums">{f3(r.evaluation?.accuracy)}</Td><Td className="text-right text-xs tabular-nums">{f3(r.evaluation?.balanced_accuracy)}</Td>
                <Td className="text-right text-xs tabular-nums">{f3(r.evaluation?.precision)}</Td><Td className="text-right text-xs tabular-nums">{f3(r.evaluation?.recall)}</Td>
                <Td className="text-right text-xs tabular-nums">{f3(r.evaluation?.f1)}</Td><Td className="text-right text-xs tabular-nums">{f3(r.evaluation?.roc_auc)}</Td>
                <Td className="text-right text-xs tabular-nums">{fmtPct(r.evaluation?.false_positive_rate, 1)}</Td>
              </Tr>))}
            </tbody>
          </Table>
        )}
      </CardBody>
    </Card>
  );
}
