import { CheckCircle2, FileUp, FlaskConical, Trash2, UploadCloud, XCircle } from "lucide-react";
import { useRef, useState, type DragEvent } from "react";
import { Link } from "react-router-dom";
import { toast } from "sonner";
import { PageHeader } from "@/components/layout/AppShell";
import { RequireRole } from "@/components/layout/guards";
import { Button } from "@/components/ui/button";
import { Badge, Card, CardBody, CardHeader, EmptyState, ErrorState, Field, Input, Select, Spinner } from "@/components/ui/primitives";
import { Table, Td, Th, Tr } from "@/components/ui/table";
import { api, errorMessage } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import type { Dataset } from "@/lib/types";
import { fmtNum, fmtTime, humanize } from "@/lib/utils";

interface IngestJob { status: "queued" | "running" | "completed" | "failed"; error: string | null; progress: { phase: string; done: number; total: number } | null; report: IngestReport | null; dataset: Dataset | null }
const PHASES: Record<string, string> = { queued: "Queued", validating: "Validating records", saving: "Saving events", entities: "Extracting entities", finishing: "Finishing" };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

interface IngestReport { accepted: number; rejected: number; duplicates: number; warnings: number; errors: string[]; timestamp_quality: Record<string, number>; event_types: Record<string, number> }

const SCENARIOS = [
  ["combined", "Combined: credential attack + multi-stage intrusion"],
  ["normal", "Normal activity only"],
  ["suspicious_auth", "Suspicious authentication"],
  ["multi_stage", "Multi-stage incident"],
  ["incomplete", "Incomplete evidence"],
  ["contradictory", "Contradictory evidence"],
  ["stolen_credentials", "Stolen credentials used from one computer"],
  ["ransomware", "Ransomware"],
  ["persistence", "New account created to keep access"],
  ["insider", "Data theft by an insider"],
  ["evasive", "Stealthy intrusion that hides its traces"],
] as const;

/** Map the phase-local count onto one 0-100 bar (validation, saving and entity extraction take similar time). */
function overallPct(p: NonNullable<IngestJob["progress"]>) {
  const order = ["queued", "validating", "saving", "entities", "finishing"];
  const i = Math.max(0, order.indexOf(p.phase));
  return Math.min(100, Math.max(2, ((i - 1 + p.done / p.total) / 3) * 100));
}

export default function IngestionPage() {
  const { data: datasets, error, loading, reload } = useApi<Dataset[]>("/datasets");
  const [file, setFile] = useState<File | null>(null);
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<IngestJob["progress"]>(null);
  const [report, setReport] = useState<{ name: string; report: IngestReport } | null>(null);
  const [drag, setDrag] = useState(false);
  const [gen, setGen] = useState({ scenario: "combined", seed: 42, days: 3 });
  const [genBusy, setGenBusy] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);

  function pick(f: File | undefined | null) {
    if (!f) return;
    if (!/\.(csv|json|jsonl|ndjson)$/i.test(f.name)) return toast.error("Only .csv, .json, .jsonl or .ndjson files are accepted");
    setFile(f);
    if (!name) setName(f.name.replace(/\.[^.]+$/, ""));
  }

  async function upload() {
    if (!file) return;
    setBusy(true);
    try {
      const fd = new FormData();
      fd.append("file", file);
      fd.append("name", name || file.name);
      fd.append("background", "true");
      const { data } = await api.post<{ dataset: Dataset; job_id: number }>("/datasets/upload", fd);
      void reload(); // the dataset appears as "processing" straight away
      let job: IngestJob;
      for (;;) { // the server stores the events in a background job; poll it for progress
        await sleep(800);
        job = (await api.get<IngestJob>(`/datasets/jobs/${data.job_id}`)).data;
        if (job.status === "completed" || job.status === "failed") break;
        setProgress(job.progress);
      }
      if (job.status === "failed" || !job.report) throw new Error(job.error || "Ingestion failed");
      setReport({ name: data.dataset.name, report: job.report });
      toast.success(`Ingested ${fmtNum(job.report.accepted)} events (${job.report.rejected} rejected)`);
      setFile(null);
      setName("");
      void reload();
    } catch (e) {
      toast.error(errorMessage(e, "Upload failed"));
      void reload();
    } finally {
      setBusy(false);
      setProgress(null);
    }
  }

  async function generate() {
    setGenBusy(true);
    try {
      const { data } = await api.post<{ dataset: Dataset; report: IngestReport }>("/datasets/generate", gen);
      setReport({ name: data.dataset.name, report: data.report });
      toast.success(`Generated ${data.report.accepted} events`);
      void reload();
    } catch (e) {
      toast.error(errorMessage(e, "Generation failed"));
    } finally {
      setGenBusy(false);
    }
  }

  async function remove(d: Dataset) {
    if (!window.confirm(`Delete dataset "${d.name}" and its ${d.record_count} events?`)) return;
    try {
      await api.delete(`/datasets/${d.id}`);
      toast.success("Dataset deleted");
      void reload();
    } catch (e) {
      toast.error(errorMessage(e, "Delete failed"));
    }
  }

  const onDrop = (e: DragEvent) => { e.preventDefault(); setDrag(false); pick(e.dataTransfer.files?.[0]); };

  return (
    <div>
      <PageHeader eyebrow="Data" title="Data ingestion" description="Upload structured security events (CSV, JSON, JSON Lines). Records are validated, normalized, de-duplicated and stored with their original content for provenance. Files are parsed as data and never executed." />
      <RequireRole role="analyst" fallback={<p className="mb-6 text-sm text-muted">Your role is read-only; uploads are disabled.</p>}>
        <div className="grid gap-4 lg:grid-cols-[1.4fr_1fr]">
          <Card>
            <CardHeader title="Upload security events" icon={<UploadCloud />} description="Max 200 MB per file. Common field aliases (e.g. @timestamp, src_ip/source_ip, host/device, Windows event IDs) are recognised." />
            <CardBody className="space-y-4">
              <div
                onDragOver={(e) => { e.preventDefault(); setDrag(true); }} onDragLeave={() => setDrag(false)} onDrop={onDrop}
                onClick={() => inputRef.current?.click()} role="button" tabIndex={0}
                onKeyDown={(e) => e.key === "Enter" && inputRef.current?.click()}
                className={`flex cursor-pointer flex-col items-center justify-center rounded-lg border border-dashed px-6 py-10 text-center transition-colors ${drag ? "border-accent bg-accent/5" : "border-line-strong hover:border-accent/60"}`}>
                <FileUp className="mb-2 size-6 text-muted" />
                <p className="text-sm">{file ? <b>{file.name}</b> : "Drop a file here or click to browse"}</p>
                <p className="mt-1 text-xs text-faint">{file ? `${(file.size / 1024).toFixed(1)} KB` : ".csv · .json · .jsonl · .ndjson"}</p>
                <input ref={inputRef} type="file" accept=".csv,.json,.jsonl,.ndjson" className="hidden" data-testid="file-input" onChange={(e) => pick(e.target.files?.[0])} />
              </div>
              <div className="flex items-end gap-3">
                <div className="flex-1"><Field label="Dataset name" htmlFor="ds-name"><Input id="ds-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. VPN logs November" /></Field></div>
                <Button onClick={upload} disabled={!file} loading={busy}><UploadCloud /> Upload &amp; ingest</Button>
              </div>
              {busy && (
                <div role="status" className="space-y-1.5">
                  <div className="flex justify-between text-xs text-muted">
                    <span>{progress ? PHASES[progress.phase] ?? humanize(progress.phase) : "Uploading file"}…</span>
                    {progress && progress.total > 0 && <span className="tabular-nums">{fmtNum(progress.done)} / {fmtNum(progress.total)}</span>}
                  </div>
                  <div className="h-1.5 overflow-hidden rounded-full bg-elevated">
                    <div className="h-full rounded-full bg-accent transition-[width] duration-500"
                      style={{ width: `${progress && progress.total ? overallPct(progress) : 2}%` }} />
                  </div>
                  <p className="text-[11px] text-faint">You can keep using the app; the dataset is stored in the background.</p>
                </div>
              )}
            </CardBody>
          </Card>
          <Card>
            <CardHeader title="Generate synthetic scenario" icon={<FlaskConical />} description="Reproducible, labelled data for testing and evaluation (documentation IP ranges only)." />
            <CardBody className="space-y-3">
              <Field label="Scenario" htmlFor="scenario">
                <Select id="scenario" className="w-full" value={gen.scenario} onChange={(e) => setGen({ ...gen, scenario: e.target.value })}>
                  {SCENARIOS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
                </Select>
              </Field>
              <div className="grid grid-cols-2 gap-3">
                <Field label="Random seed" htmlFor="seed"><Input id="seed" type="number" min={0} value={gen.seed} onChange={(e) => setGen({ ...gen, seed: Number(e.target.value) })} /></Field>
                <Field label="Days" htmlFor="days"><Input id="days" type="number" min={1} max={14} value={gen.days} onChange={(e) => setGen({ ...gen, days: Number(e.target.value) })} /></Field>
              </div>
              <Button variant="secondary" className="w-full" onClick={generate} loading={genBusy}><FlaskConical /> Generate dataset</Button>
            </CardBody>
          </Card>
        </div>
      </RequireRole>

      {report && (
        <Card className="mt-4" data-testid="ingest-report">
          <CardHeader title={`Ingestion report — ${report.name}`} icon={report.report.rejected ? <XCircle /> : <CheckCircle2 />} />
          <CardBody className="grid gap-6 md:grid-cols-3">
            <div className="space-y-1 text-sm">
              <p><b className="tabular-nums">{fmtNum(report.report.accepted)}</b> accepted</p>
              <p><b className="tabular-nums">{fmtNum(report.report.rejected)}</b> rejected</p>
              <p><b className="tabular-nums">{fmtNum(report.report.duplicates)}</b> duplicates (kept, flagged)</p>
              <p><b className="tabular-nums">{fmtNum(report.report.warnings)}</b> field warnings</p>
            </div>
            <div>
              <p className="mb-2 text-[11px] uppercase tracking-wider text-faint">Timestamp quality</p>
              <div className="flex flex-wrap gap-1.5">{Object.entries(report.report.timestamp_quality).map(([k, v]) => <Badge key={k} tone={k === "exact" ? "low" : "medium"}>{k} · {v}</Badge>)}</div>
              <p className="mb-2 mt-3 text-[11px] uppercase tracking-wider text-faint">Event types</p>
              <div className="flex flex-wrap gap-1.5">{Object.entries(report.report.event_types).map(([k, v]) => <Badge key={k}>{humanize(k)} · {v}</Badge>)}</div>
            </div>
            <div>
              <p className="mb-2 text-[11px] uppercase tracking-wider text-faint">Validation messages</p>
              {report.report.errors.length === 0 ? <p className="text-xs text-muted">None</p> : (
                <ul className="max-h-40 space-y-1 overflow-y-auto font-mono text-[11px] text-muted">{report.report.errors.slice(0, 30).map((e, i) => <li key={i}>{e}</li>)}</ul>
              )}
            </div>
          </CardBody>
        </Card>
      )}

      <Card className="mt-4">
        <CardHeader title="Upload history" description="Datasets and their ingestion status" />
        {loading ? <Spinner /> : error ? <ErrorState message={error} onRetry={reload} /> : !datasets?.length ? (
          <EmptyState title="No datasets yet" description="Upload a file or generate a synthetic scenario to begin." />
        ) : (
          <Table>
            <thead><tr><Th>ID</Th><Th>Name</Th><Th>Origin</Th><Th>Status</Th><Th className="text-right">Events</Th><Th className="text-right">Rejected</Th><Th className="text-right">Duplicates</Th><Th>Labels</Th><Th>Created</Th><Th /></tr></thead>
            <tbody>
              {datasets.map((d) => (
                <Tr key={d.id}>
                  <Td className="font-mono text-xs text-faint">#{d.id}</Td>
                  <Td><Link to={`/events?dataset_id=${d.id}`} className="font-medium hover:text-accent">{d.name}</Link></Td>
                  <Td><Badge>{humanize(d.source_type)}</Badge></Td>
                  <Td><Badge tone={d.status === "completed" ? "low" : d.status === "failed" ? "critical" : "medium"}>{d.status}</Badge></Td>
                  <Td className="text-right tabular-nums">{fmtNum(d.record_count)}</Td>
                  <Td className="text-right tabular-nums">{fmtNum(d.rejected_count)}</Td>
                  <Td className="text-right tabular-nums">{fmtNum(d.duplicate_count)}</Td>
                  <Td>{d.has_ground_truth ? <Badge tone="violet">ground truth</Badge> : <span className="text-faint">—</span>}</Td>
                  <Td className="text-xs text-muted">{fmtTime(d.created_at, false)}</Td>
                  <Td>
                    <RequireRole role="analyst">
                      <Button variant="ghost" size="icon" aria-label={`Delete dataset ${d.name}`} onClick={() => remove(d)}><Trash2 /></Button>
                    </RequireRole>
                  </Td>
                </Tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>
    </div>
  );
}
