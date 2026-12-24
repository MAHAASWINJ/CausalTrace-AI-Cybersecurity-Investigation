import { Clock3, FlaskConical, Microscope, Scale, Target } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";
import { useParams } from "react-router-dom";
import { toast } from "sonner";
import { EventDetailDrawer } from "@/components/EventDetail";
import { InvestigationNav, useInvestigation } from "@/components/InvestigationNav";
import { PageHeader } from "@/components/layout/AppShell";
import { RequireRole } from "@/components/layout/guards";
import { Button } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/overlay";
import { Badge, Card, CardBody, CardHeader, EmptyState, Field, Input, Select, Spinner } from "@/components/ui/primitives";
import { Table, Td, Th, Tr } from "@/components/ui/table";
import { api, errorMessage } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import type { CounterfactualRow, Hypothesis, TimelineEvent } from "@/lib/types";
import { cn, fmtTime, humanize } from "@/lib/utils";

interface Experiment { id: number; experiment_type: string; summary: string; created_at: string; result?: Record<string, unknown>; [k: string]: unknown }

function SimNotice() {
  return (
    <div className="simulated-stripe mb-4 flex items-start gap-3 rounded-lg border border-simulated/40 p-3 text-xs">
      <FlaskConical className="mt-0.5 size-4 shrink-0 text-simulated" />
      <p><b className="text-simulated">SIMULATION.</b> <span className="text-muted">Scores are recomputed over modified copies of the recorded evidence. Results describe how sensitive the reasoning is — they are not events that occurred, and hypothetical observations are never stored as evidence.</span></p>
    </div>
  );
}

function Delta({ v }: { v: number | null | undefined }) {
  if (v == null) return <span className="text-faint">—</span>;
  const w = Math.min(50, Math.abs(v) * 50);
  return (
    <div className="flex items-center gap-2">
      <div className="relative h-2 w-28 rounded-full bg-elevated">
        <div className="absolute inset-y-0 left-1/2 w-px bg-line-strong" />
        <div className="absolute inset-y-0 rounded-full" style={v < 0 ? { right: "50%", width: `${w}%`, background: "var(--color-malicious)" } : { left: "50%", width: `${w}%`, background: "var(--color-benign)" }} />
      </div>
      <span className={cn("w-12 text-right font-mono text-[11px]", v < 0 ? "text-malicious" : v > 0 ? "text-benign" : "text-faint")}>{v > 0 ? "+" : ""}{v.toFixed(3)}</span>
    </div>
  );
}

function Comparison({ rows }: { rows: CounterfactualRow[] }) {
  return (
    <Table>
      <thead><tr><Th>Hypothesis</Th><Th className="text-right">Before</Th><Th className="text-right">After</Th><Th>Change</Th><Th>Rank</Th></tr></thead>
      <tbody>{rows.map((r) => (
        <Tr key={r.key}>
          <Td className="text-xs"><Badge tone={r.is_benign ? "benign" : "malicious"} className="mr-1.5">{r.is_benign ? "B" : "M"}</Badge>{r.title}</Td>
          <Td className="text-right font-mono text-xs">{r.confidence_before?.toFixed(3) ?? "—"}</Td>
          <Td className="text-right font-mono text-xs">{r.confidence_after?.toFixed(3) ?? <span className="text-faint">dropped</span>}</Td>
          <Td><Delta v={r.delta} /></Td>
          <Td className="text-xs text-muted">{r.rank_before ?? "—"} → {r.rank_after ?? "—"}</Td>
        </Tr>))}
      </tbody>
    </Table>
  );
}

function ResultCard({ title, summary, children }: { title: string; summary: string; children: ReactNode }) {
  return (
    <Card className="mt-4 border-simulated/30">
      <CardHeader title={<span className="flex items-center gap-2">{title}<Badge tone="simulated">simulated</Badge></span>} description={summary} />
      <div>{children}</div>
    </Card>
  );
}

export default function CounterfactualPage() {
  const { id } = useParams();
  const { data: inv } = useInvestigation(id);
  const { data: events } = useApi<TimelineEvent[]>(id ? `/investigations/${id}/events` : null, [id]);
  const { data: hyps } = useApi<Hypothesis[]>(id ? `/investigations/${id}/hypotheses` : null, [id]);
  const { data: history, reload: reloadHistory } = useApi<Experiment[]>(id ? `/investigations/${id}/counterfactual` : null, [id]);
  const [busy, setBusy] = useState<string | null>(null);
  const [excluded, setExcluded] = useState<Set<number>>(new Set());
  const [entities, setEntities] = useState<string[]>([]);
  const [filter, setFilter] = useState("");
  const [jitter, setJitter] = useState(600);
  const [h1, setH1] = useState("");
  const [h2, setH2] = useState("");
  const [result, setResult] = useState<Record<string, Experiment | undefined>>({});
  const [detail, setDetail] = useState<number | null>(null);

  const entityOptions = useMemo(() => {
    const s = new Set<string>();
    (events ?? []).forEach((e) => { if (e.user) s.add(`user:${e.user}`); if (e.src_ip) s.add(`ip:${e.src_ip}`); if (e.device) s.add(`device:${e.device}`); });
    return [...s].sort();
  }, [events]);
  const hypKey = (h: Hypothesis) => `${h.template_key}|${h.anchor}`;

  async function run(kind: string, url: string, body: unknown) {
    setBusy(kind);
    try {
      const { data } = await api.post<Experiment>(`/investigations/${id}/counterfactual/${url}`, body);
      setResult((r) => ({ ...r, [kind]: data }));
      toast.success("Simulation complete");
      void reloadHistory();
    } catch (e) { toast.error(errorMessage(e, "Simulation failed")); } finally { setBusy(null); }
  }

  if (!inv) return <Spinner />;
  if (!inv.last_reconstructed_at) return (
    <div><PageHeader title="Counterfactual lab" /><InvestigationNav inv={inv} />
      <Card><EmptyState title="Reconstruction required" description="Run reconstruction from the workspace before running counterfactual experiments." /></Card></div>
  );

  const shown = (events ?? []).filter((e) => !filter || `${e.id} ${e.event_type} ${e.user} ${e.device} ${e.src_ip}`.toLowerCase().includes(filter.toLowerCase()));
  const ex = result.exclusion as (Experiment & { comparison: { rows: CounterfactualRow[] } }) | undefined;
  const imp = result.importance as (Experiment & { events: { event_id: number; event_type: string; role: string; stage: string | null; delta: number; top_changes: boolean }[]; stages: { stage: string; n_events: number; delta: number; top_changes: boolean }[]; flip_set: number[] | null }) | undefined;
  const ts = result.timestamps as (Experiment & { top_rank_stability: number; hypotheses: { key: string; baseline: number; mean: number; p05: number; p95: number }[]; perturbed_event_ids: number[]; mode: string }) | undefined;
  const disc = result.discriminate as (Experiment & { candidates: { for_hypothesis: string; stage: string; observation: string; collect: string; gap_change: number; confidence_h1: number; confidence_h2: number }[]; baseline_gap: number }) | undefined;
  const titleOf = (key: string) => hyps?.find((h) => hypKey(h) === key)?.title ?? key;

  return (
    <div>
      <PageHeader title="Counterfactual lab" description="Probe how the conclusion depends on individual records, entities, timestamps and evidence you do not have yet." />
      <InvestigationNav inv={inv} />
      <SimNotice />
      <RequireRole role="analyst" fallback={<p className="text-sm text-muted">Running experiments requires the analyst role.</p>}>
        <Tabs defaultValue="exclusion">
          <TabsList>
            <TabsTrigger value="exclusion"><span className="flex items-center gap-1.5"><Target className="size-3.5" />Exclude evidence</span></TabsTrigger>
            <TabsTrigger value="importance"><span className="flex items-center gap-1.5"><Microscope className="size-3.5" />Evidence importance</span></TabsTrigger>
            <TabsTrigger value="timestamps"><span className="flex items-center gap-1.5"><Clock3 className="size-3.5" />Timestamp reliability</span></TabsTrigger>
            <TabsTrigger value="discriminate"><span className="flex items-center gap-1.5"><Scale className="size-3.5" />Discriminating evidence</span></TabsTrigger>
          </TabsList>

          <TabsContent value="exclusion" className="mt-4">
            <Card>
              <CardHeader title="What changes if this evidence is excluded?" description="Select records and/or whole entities (e.g. an IP address) to remove, then recompute every hypothesis." />
              <CardBody className="grid gap-4 lg:grid-cols-[1fr_300px]">
                <div>
                  <Input aria-label="Filter events" placeholder="Filter events…" value={filter} onChange={(e) => setFilter(e.target.value)} className="mb-2" />
                  <div className="max-h-72 overflow-y-auto rounded-md border border-line">
                    {shown.map((e) => (
                      <label key={e.id} className="flex cursor-pointer items-center gap-2 border-b border-line/50 px-3 py-1.5 text-xs hover:bg-hover/40">
                        <input type="checkbox" checked={excluded.has(e.id)} onChange={() => setExcluded((s) => { const n = new Set(s); if (n.has(e.id)) n.delete(e.id); else n.add(e.id); return n; })} />
                        <span className="font-mono text-faint">#{e.id}</span><span>{humanize(e.event_type)}</span>
                        <span className="truncate text-muted">{[e.user, e.device, e.src_ip].filter(Boolean).join(" · ")}</span>
                        <span className="ml-auto font-mono text-[10px] text-faint">{fmtTime(e.timestamp).slice(13, 21)}</span>
                      </label>
                    ))}
                  </div>
                </div>
                <div className="space-y-3">
                  <Field label="Exclude entity" htmlFor="cf-entity">
                    <Select id="cf-entity" className="w-full" value="" onChange={(e) => e.target.value && setEntities((x) => [...new Set([...x, e.target.value])])}>
                      <option value="">Add an entity…</option>
                      {entityOptions.map((o) => <option key={o} value={o}>{o}</option>)}
                    </Select>
                  </Field>
                  <div className="flex flex-wrap gap-1">{entities.map((x) => (
                    <button key={x} onClick={() => setEntities((s) => s.filter((y) => y !== x))} className="rounded border border-line bg-elevated px-1.5 py-0.5 font-mono text-[10px]">{x} ×</button>))}</div>
                  <p className="text-xs text-muted">{excluded.size} record(s) and {entities.length} entit{entities.length === 1 ? "y" : "ies"} selected.</p>
                  <Button className="w-full" disabled={!excluded.size && !entities.length} loading={busy === "exclusion"}
                    onClick={() => run("exclusion", "exclusion", { event_ids: [...excluded], entities })}><FlaskConical /> Recompute without them</Button>
                </div>
              </CardBody>
            </Card>
            {ex && <ResultCard title="Exclusion result" summary={ex.summary}><Comparison rows={ex.comparison.rows} /></ResultCard>}
          </TabsContent>

          <TabsContent value="importance" className="mt-4">
            <Card>
              <CardHeader title="Which evidence is most important to the current conclusion?" description="Leave-one-out influence of each record supporting or contradicting the top hypothesis, stage ablation, and the smallest set of removals that changes the top-ranked hypothesis." />
              <CardBody><Button loading={busy === "importance"} onClick={() => run("importance", "importance", {})}><Microscope /> Run importance analysis</Button></CardBody>
            </Card>
            {imp && (
              <ResultCard title="Evidence importance" summary={imp.summary}>
                <div className="grid gap-4 p-4 lg:grid-cols-2">
                  <div>
                    <p className="mb-2 text-[11px] uppercase tracking-wider text-faint">Records (most influential first)</p>
                    <Table><thead><tr><Th>Event</Th><Th>Role / stage</Th><Th>Effect of removal</Th></tr></thead>
                      <tbody>{imp.events.slice(0, 15).map((r) => (
                        <Tr key={r.event_id}>
                          <Td className="text-xs"><button className="font-mono text-accent hover:underline" onClick={() => setDetail(r.event_id)}>#{r.event_id}</button> {humanize(r.event_type)}</Td>
                          <Td className="text-[11px] text-muted">{r.role}{r.stage ? ` · ${humanize(r.stage)}` : ""}{r.top_changes && <Badge tone="critical" className="ml-1">flips top</Badge>}</Td>
                          <Td><Delta v={r.delta} /></Td>
                        </Tr>))}</tbody></Table>
                  </div>
                  <div>
                    <p className="mb-2 text-[11px] uppercase tracking-wider text-faint">Stage ablation</p>
                    <Table><thead><tr><Th>Stage removed</Th><Th className="text-right">Events</Th><Th>Effect</Th></tr></thead>
                      <tbody>{imp.stages.map((s) => (
                        <Tr key={s.stage}><Td className="text-xs">{humanize(s.stage)}{s.top_changes && <Badge tone="critical" className="ml-1">flips top</Badge>}</Td><Td className="text-right text-xs">{s.n_events}</Td><Td><Delta v={s.delta} /></Td></Tr>))}</tbody></Table>
                    <p className="mt-3 text-xs text-muted">{imp.flip_set ? <>Minimal flip set: {imp.flip_set.map((e) => `#${e}`).join(", ")}</> : "The top hypothesis is robust to removing up to 25 of its supporting records."}</p>
                  </div>
                </div>
              </ResultCard>
            )}
          </TabsContent>

          <TabsContent value="timestamps" className="mt-4">
            <Card>
              <CardHeader title="Would the sequence remain plausible if timestamps were unreliable?" description="Monte-Carlo jitter of timestamps (selected records, or by default all records with non-exact or conflicting timestamps)." />
              <CardBody className="flex flex-wrap items-end gap-4">
                <Field label={`Jitter ± ${jitter} s`} htmlFor="cf-jitter"><input id="cf-jitter" type="range" min={30} max={3600} step={30} value={jitter} onChange={(e) => setJitter(Number(e.target.value))} className="w-64" /></Field>
                <p className="text-xs text-muted">{excluded.size ? `${excluded.size} selected record(s) from the exclusion tab will be perturbed.` : "Default target set will be used."}</p>
                <Button loading={busy === "timestamps"} onClick={() => run("timestamps", "timestamps", { event_ids: [...excluded], jitter_seconds: jitter, samples: 30 })}><Clock3 /> Run sensitivity analysis</Button>
              </CardBody>
            </Card>
            {ts && (
              <ResultCard title="Timestamp sensitivity" summary={ts.summary}>
                <div className="p-4">
                  <p className="mb-3 text-sm">Top-ranked hypothesis stability: <b className="text-lg tabular-nums">{(ts.top_rank_stability * 100).toFixed(0)}%</b> <span className="text-xs text-muted">({ts.perturbed_event_ids.length} {ts.mode})</span></p>
                  <Table><thead><tr><Th>Hypothesis</Th><Th className="text-right">Baseline</Th><Th>Range under jitter (5th–95th percentile)</Th></tr></thead>
                    <tbody>{ts.hypotheses.map((h) => (
                      <Tr key={h.key}><Td className="text-xs">{titleOf(h.key)}</Td><Td className="text-right font-mono text-xs">{h.baseline.toFixed(3)}</Td>
                        <Td><div className="relative h-2 w-64 rounded-full bg-elevated"><div className="absolute inset-y-0 rounded-full bg-simulated/60" style={{ left: `${h.p05 * 100}%`, width: `${Math.max(1, (h.p95 - h.p05) * 100)}%` }} />
                          <div className="absolute -top-0.5 h-3 w-0.5 bg-ink" style={{ left: `${h.baseline * 100}%` }} /></div>
                          <span className="font-mono text-[10px] text-faint">{h.p05.toFixed(2)}–{h.p95.toFixed(2)}</span></Td></Tr>))}</tbody></Table>
                </div>
              </ResultCard>
            )}
          </TabsContent>

          <TabsContent value="discriminate" className="mt-4">
            <Card>
              <CardHeader title="Which missing observation would best distinguish two hypotheses?" description="Each currently-unobserved stage is simulated as a hypothetical observation; candidates are ranked by how much they would move the confidence gap." />
              <CardBody className="flex flex-wrap items-end gap-3">
                <Field label="Hypothesis A" htmlFor="h1"><Select id="h1" value={h1} onChange={(e) => setH1(e.target.value)}><option value="">Top-ranked</option>{hyps?.map((h) => <option key={h.id} value={hypKey(h)}>H{h.rank} {h.title}</option>)}</Select></Field>
                <Field label="Hypothesis B" htmlFor="h2"><Select id="h2" value={h2} onChange={(e) => setH2(e.target.value)}><option value="">Strongest opposite-type</option>{hyps?.map((h) => <option key={h.id} value={hypKey(h)}>H{h.rank} {h.title}</option>)}</Select></Field>
                <Button loading={busy === "discriminate"} onClick={() => run("discriminate", "discriminate", { h1: h1 || null, h2: h2 || null })}><Scale /> Find discriminating evidence</Button>
              </CardBody>
            </Card>
            {disc && (
              <ResultCard title="Discriminating observations" summary={disc.summary}>
                {!disc.candidates.length ? <EmptyState title="No candidate observations" /> : (
                  <Table><thead><tr><Th>If we observed…</Th><Th>Collect</Th><Th className="text-right">A / B after</Th><Th>Gap change</Th></tr></thead>
                    <tbody>{disc.candidates.map((c, i) => (
                      <Tr key={i}><Td className="text-xs"><b>{c.observation}</b><span className="block text-[11px] text-faint">for {titleOf(c.for_hypothesis)}</span></Td>
                        <Td className="max-w-xs text-[11px] text-muted">{c.collect}</Td>
                        <Td className="text-right font-mono text-xs">{c.confidence_h1.toFixed(2)} / {c.confidence_h2.toFixed(2)}</Td><Td><Delta v={c.gap_change} /></Td></Tr>))}</tbody></Table>
                )}
              </ResultCard>
            )}
          </TabsContent>
        </Tabs>
      </RequireRole>

      <Card className="mt-6">
        <CardHeader title="Experiment history" description="Every simulation is stored with its parameters and baseline for reproducibility." />
        {!history?.length ? <EmptyState title="No experiments yet" /> : (
          <ul className="divide-y divide-line">{history.map((h) => (
            <li key={h.id} className="flex items-start gap-3 px-5 py-3 text-xs">
              <Badge tone="simulated">{humanize(h.experiment_type)}</Badge>
              <span className="flex-1 text-muted">{h.summary}</span>
              <span className="whitespace-nowrap text-faint">{fmtTime(h.created_at, false)}</span>
            </li>))}</ul>
        )}
      </Card>
      <EventDetailDrawer eventId={detail} onClose={() => setDetail(null)} />
    </div>
  );
}
