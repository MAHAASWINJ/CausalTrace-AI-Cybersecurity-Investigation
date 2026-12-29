import { CheckCircle2, ChevronDown, Columns2, ExternalLink, HelpCircle, XCircle } from "lucide-react";
import { useState } from "react";
import { useParams } from "react-router-dom";
import { toast } from "sonner";
import { EventDetailDrawer } from "@/components/EventDetail";
import { InvestigationNav, useInvestigation } from "@/components/InvestigationNav";
import { PageHeader } from "@/components/layout/AppShell";
import { RequireRole } from "@/components/layout/guards";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/overlay";
import { Badge, Card, EmptyState, ErrorState, Meter, Spinner, Textarea } from "@/components/ui/primitives";
import { Table, Td, Th, Tr } from "@/components/ui/table";
import { api, errorMessage } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import type { Hypothesis, Investigation } from "@/lib/types";
import { cn, fmtPct, humanize, levelColor } from "@/lib/utils";

const COMPONENTS: [string, string, boolean][] = [
  ["coverage", "Required stages observed", false], ["support", "Stage support", false], ["temporal", "Temporal consistency", false],
  ["entity", "Entity consistency", false], ["anomaly", "Anomaly support", false], ["explain", "Explanatory power", false],
  ["contradiction", "Contradiction", true], ["missing", "Missing required", true],
];

function EvidenceChip({ id, onOpen, tone }: { id: number; onOpen: (id: number) => void; tone?: "malicious" | "benign" }) {
  return <button onClick={() => onOpen(id)} className={cn("rounded border px-1.5 py-0.5 font-mono text-[10px] hover:border-accent",
    tone === "malicious" ? "border-malicious/40 text-malicious" : "border-line text-muted")}>#{id}</button>;
}

function HypothesisCard({ h, onOpen, onReview, checked, onCheck }: {
  h: Hypothesis; onOpen: (id: number) => void; onReview: (h: Hypothesis) => void; checked: boolean; onCheck: () => void;
}) {
  const [open, setOpen] = useState(h.rank <= 1);
  const color = h.is_benign_explanation ? "var(--color-benign)" : "var(--color-malicious)";
  const comps = h.score_components as Record<string, number>;
  const sup = h.evidence.filter((e) => e.role === "supporting");
  const con = h.evidence.filter((e) => e.role === "contradicting");
  return (
    <Card id={`h${h.id}`} className={cn("overflow-hidden", h.status === "analyst_rejected" && "opacity-60")}>
      <div className="flex items-start gap-4 p-4">
        <input type="checkbox" className="mt-1.5" aria-label={`Compare ${h.title}`} checked={checked} onChange={onCheck} />
        <div className="w-10 shrink-0 text-center">
          <p className="font-mono text-[10px] text-faint">RANK</p><p className="text-lg font-semibold">{h.rank}</p>
        </div>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-sm font-semibold">{h.title}</h3>
            <Badge tone={h.is_benign_explanation ? "benign" : "malicious"}>{h.is_benign_explanation ? "benign explanation" : "malicious explanation"}</Badge>
            {h.status === "analyst_supported" && <Badge tone="low"><CheckCircle2 className="size-3" />analyst supported</Badge>}
            {h.status === "analyst_rejected" && <Badge tone="neutral"><XCircle className="size-3" />analyst rejected</Badge>}
          </div>
          <p className="mt-1 text-xs text-muted">{h.description}</p>
          <div className="mt-3 grid max-w-xl grid-cols-[1fr_auto] items-center gap-x-3">
            <div className="relative h-2 rounded-full bg-elevated">
              <div className="absolute inset-y-0 rounded-full opacity-30" style={{ left: `${h.ci_low * 100}%`, width: `${Math.max(1, (h.ci_high - h.ci_low) * 100)}%`, background: color }} />
              <div className="absolute inset-y-0 left-0 rounded-full" style={{ width: `${h.confidence * 100}%`, background: color }} />
            </div>
            <span className="text-sm font-semibold tabular-nums">{h.confidence.toFixed(2)}</span>
            {typeof comps.probability === "number" && (
              <span className="col-span-2 text-xs" title="How often explanations with this score read their evidence correctly in labelled simulated cases. Real environments differ: on the LANL logs it had to be recalibrated.">
                Estimated probability that this reads its evidence correctly: <b className="tabular-nums">{fmtPct(comps.probability)}</b>
                <span className="text-faint"> (calibrated on simulated cases)</span></span>)}
            <span className="text-[10px] text-faint">confidence · 90% reliability-bootstrap interval {h.ci_low.toFixed(2)}–{h.ci_high.toFixed(2)} · relative plausibility {(h.relative_plausibility * 100).toFixed(0)}%</span>
          </div>
        </div>
        <Button variant="ghost" size="icon" aria-label={open ? "Collapse" : "Expand"} onClick={() => setOpen((o) => !o)}><ChevronDown className={cn("transition-transform", open && "rotate-180")} /></Button>
      </div>
      {open && (
        <div className="grid gap-6 border-t border-line p-5 lg:grid-cols-2">
          <section>
            <h4 className="mb-3 text-[11px] font-semibold uppercase tracking-wider text-faint">Score decomposition</h4>
            <div className="space-y-2">
              {COMPONENTS.map(([k, label, neg]) => (
                <div key={k} className="grid grid-cols-[150px_1fr_40px] items-center gap-2 text-xs">
                  <span className="text-muted">{label}</span>
                  <Meter value={Number(comps[k] ?? 0)} color={neg ? "var(--color-malicious)" : "var(--color-accent)"} label={label} />
                  <span className="text-right tabular-nums">{Number(comps[k] ?? 0).toFixed(2)}</span>
                </div>
              ))}
              <p className="pt-1 text-[10px] text-faint">logit {Number(comps.logit ?? 0).toFixed(2)} · {String(comps.matched_stages)} stages matched · completeness of optional stages {Number(comps.completeness ?? 0).toFixed(2)}</p>
            </div>
            <h4 className="mb-2 mt-5 text-[11px] font-semibold uppercase tracking-wider text-faint">Stages</h4>
            <ol className="space-y-2">
              {Object.entries(h.stage_assignments).map(([k, st]) => {
                const matched = st.score > 0.15;
                return (
                  <li key={k} className={cn("rounded-md border p-2.5 text-xs", matched ? "border-line-strong" : "border-dashed border-line")}>
                    <div className="flex items-center gap-2">
                      <span className={cn("size-2 rounded-full", matched ? "bg-accent" : "bg-line-strong")} />
                      <b>{humanize(k)}</b>{st.required && <Badge>required</Badge>}
                      <span className="ml-auto tabular-nums text-muted">{st.score.toFixed(2)}</span>
                    </div>
                    <p className="mt-1 text-muted">{st.description}</p>
                    {st.event_ids.length > 0 && <div className="mt-1.5 flex flex-wrap gap-1">{st.event_ids.slice(0, 16).map((id) => <EvidenceChip key={id} id={id} onOpen={onOpen} />)}
                      {st.event_ids.length > 16 && <span className="text-[10px] text-faint">+{st.event_ids.length - 16}</span>}</div>}
                  </li>
                );
              })}
            </ol>
          </section>
          <section className="space-y-5">
            <div>
              <h4 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-faint">Supporting evidence ({sup.length})</h4>
              <div className="flex flex-wrap gap-1">{sup.slice(0, 40).map((e) => <EvidenceChip key={e.event_id} id={e.event_id} onOpen={onOpen} />)}</div>
            </div>
            <div>
              <h4 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-faint">Contradicting evidence ({con.length})</h4>
              {con.length === 0 ? <p className="text-xs text-muted">None identified.</p> : (
                <ul className="space-y-1.5">{con.slice(0, 8).map((e) => (
                  <li key={e.event_id} className="flex gap-2 text-xs"><EvidenceChip id={e.event_id} onOpen={onOpen} tone="malicious" /><span className="text-muted">{e.explanation}</span></li>))}</ul>
              )}
            </div>
            <div>
              <h4 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-faint">Missing evidence</h4>
              {h.missing_evidence.length === 0 ? <p className="text-xs text-muted">All stages observed.</p> : (
                <ul className="space-y-1 text-xs">{h.missing_evidence.map((m) => (
                  <li key={m.stage} className="flex gap-2"><HelpCircle className="mt-0.5 size-3.5 shrink-0 text-medium" />
                    <span><b>{humanize(m.stage)}</b>{m.required ? " (required)" : ""}: <span className="text-muted">{m.hint}</span></span></li>))}</ul>
              )}
            </div>
            {h.causal_assessment.links && h.causal_assessment.links.length > 0 && (
              <div>
                <h4 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-faint">Evidence level of stage transitions</h4>
                <ul className="space-y-1.5 text-xs">{h.causal_assessment.links.map((l, i) => (
                  <li key={i} className="flex items-start gap-2"><span className="mt-1.5 h-0.5 w-4 shrink-0 rounded" style={{ background: levelColor[l.level] }} />
                    <span><b>{humanize(l.from_stage)} → {humanize(l.to_stage)}</b> · {humanize(l.level)}<span className="block text-muted">{l.explanation}</span></span></li>))}</ul>
                <p className="mt-2 text-[11px] text-faint">{h.causal_assessment.statement}</p>
              </div>
            )}
            {h.mitre_techniques.length > 0 && (
              <div>
                <h4 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-faint">Possibly relevant ATT&amp;CK techniques</h4>
                <div className="flex flex-wrap gap-1.5">{h.mitre_techniques.map((t) => (
                  <a key={t.id} href={t.url} target="_blank" rel="noreferrer noopener" className="flex items-center gap-1 rounded-md border border-line px-2 py-1 text-[11px] hover:border-accent">
                    <b className="font-mono">{t.id}</b> {t.name}<ExternalLink className="size-3 text-faint" /></a>))}</div>
              </div>
            )}
            <details>
              <summary className="cursor-pointer text-xs text-accent">Reasoning trace ({h.reasoning.length} steps)</summary>
              <ol className="mt-2 list-decimal space-y-1 pl-5 text-[11px] text-muted">{h.reasoning.map((r, i) => <li key={i}>{r}</li>)}</ol>
            </details>
            <RequireRole role="analyst"><Button size="sm" variant="secondary" onClick={() => onReview(h)}>Record analyst assessment</Button></RequireRole>
            {h.analyst_note && <p className="rounded-md border border-line bg-bg p-2 text-xs text-muted">Analyst note: {h.analyst_note}</p>}
          </section>
        </div>
      )}
    </Card>
  );
}

function UnexplainedPanel({ data, onOpen }: { data: NonNullable<Investigation["summary"]["unexplained"]>; onOpen: (id: number) => void }) {
  return (
    <Card className="mb-3 p-4" data-testid="unexplained">
      <h3 className="text-sm font-semibold">Activity no hypothesis explains</h3>
      <p className="mt-1 text-xs text-muted">{data.n_unexplained} of {data.n_suspicious} suspicious records match none of the plausible explanations below.
        The known patterns may not cover what happened here; review these records yourself.</p>
      <ul className="mt-3 space-y-2 text-xs">{data.groups.slice(0, 6).map((g) => (
        <li key={g.actor} className="flex flex-wrap items-center gap-2"><b className="font-mono">{g.actor}</b>
          <span className="text-muted">{g.n_events} records · {g.event_types.map(humanize).join(", ")}</span>
          {g.event_ids.map((id) => <EvidenceChip key={id} id={id} onOpen={onOpen} />)}</li>))}</ul>
    </Card>
  );
}

export default function HypothesesPage() {
  const { id } = useParams();
  const { data: inv } = useInvestigation(id);
  const { data, error, loading, reload, setData } = useApi<Hypothesis[]>(id ? `/investigations/${id}/hypotheses` : null, [id]);
  const [detail, setDetail] = useState<number | null>(null);
  const [cmp, setCmp] = useState<Set<number>>(new Set());
  const [showCmp, setShowCmp] = useState(false);
  const [review, setReview] = useState<Hypothesis | null>(null);
  const [note, setNote] = useState("");

  async function saveReview(status: Hypothesis["status"]) {
    if (!review) return;
    try {
      const { data: h } = await api.patch<Hypothesis>(`/investigations/${id}/hypotheses/${review.id}`, { status, note: note || null });
      setData((d) => d?.map((x) => (x.id === h.id ? h : x)) ?? null);
      setReview(null);
      toast.success("Assessment recorded");
    } catch (e) { toast.error(errorMessage(e, "Could not save")); }
  }

  if (!inv) return <Spinner />;
  const compared = (data ?? []).filter((h) => cmp.has(h.id));
  return (
    <div>
      <PageHeader title="Causal hypothesis explorer"
        description="Competing explanations scored against supporting, contradicting and missing evidence. These are hypotheses, not confirmed attacks."
        actions={<Button variant="secondary" disabled={cmp.size < 2} onClick={() => setShowCmp(true)}><Columns2 /> Compare ({cmp.size})</Button>} />
      <InvestigationNav inv={inv} />
      {loading && !data ? <Spinner /> : error ? <ErrorState message={error} onRetry={reload} /> : !data?.length ? (
        <Card><EmptyState title="No hypotheses" description="Run reconstruction from the workspace to generate competing hypotheses." /></Card>
      ) : (
        <div className="space-y-3">
          {inv.summary?.unexplained && inv.summary.unexplained.n_unexplained > 0 && <UnexplainedPanel data={inv.summary.unexplained} onOpen={setDetail} />}
          {data.map((h) => (
          <HypothesisCard key={h.id} h={h} onOpen={setDetail} onReview={(x) => { setReview(x); setNote(x.analyst_note ?? ""); }}
            checked={cmp.has(h.id)} onCheck={() => setCmp((s) => { const n = new Set(s); if (n.has(h.id)) n.delete(h.id); else if (n.size < 4) n.add(h.id); return n; })} />
        ))}</div>
      )}
      <EventDetailDrawer eventId={detail} onClose={() => setDetail(null)} />
      <Dialog open={showCmp} onOpenChange={setShowCmp} wide title="Compare hypotheses" description="Side-by-side score components; shared evidence highlights where explanations overlap.">
        <Table>
          <thead><tr><Th>Component</Th>{compared.map((h) => <Th key={h.id} className="normal-case">H{h.rank} {h.title.slice(0, 32)}</Th>)}</tr></thead>
          <tbody>
            <Tr><Td className="text-xs text-muted">Confidence (interval)</Td>{compared.map((h) => <Td key={h.id} className="text-xs tabular-nums"><b>{h.confidence.toFixed(2)}</b> ({h.ci_low.toFixed(2)}–{h.ci_high.toFixed(2)})</Td>)}</Tr>
            <Tr><Td className="text-xs text-muted">Calibrated probability</Td>{compared.map((h) => <Td key={h.id} className="text-xs tabular-nums">{typeof h.score_components.probability === "number" ? fmtPct(h.score_components.probability) : "—"}</Td>)}</Tr>
            <Tr><Td className="text-xs text-muted">Type</Td>{compared.map((h) => <Td key={h.id}><Badge tone={h.is_benign_explanation ? "benign" : "malicious"}>{h.is_benign_explanation ? "benign" : "malicious"}</Badge></Td>)}</Tr>
            {COMPONENTS.map(([k, label]) => (
              <Tr key={k}><Td className="text-xs text-muted">{label}</Td>{compared.map((h) => <Td key={h.id} className="w-40"><div className="flex items-center gap-2"><Meter value={Number((h.score_components as Record<string, number>)[k] ?? 0)} /><span className="text-xs tabular-nums">{Number((h.score_components as Record<string, number>)[k] ?? 0).toFixed(2)}</span></div></Td>)}</Tr>
            ))}
            <Tr><Td className="text-xs text-muted">Supporting / contradicting</Td>{compared.map((h) => <Td key={h.id} className="text-xs">{h.evidence.filter((e) => e.role === "supporting").length} / {h.evidence.filter((e) => e.role === "contradicting").length}</Td>)}</Tr>
            <Tr><Td className="text-xs text-muted">Missing evidence</Td>{compared.map((h) => <Td key={h.id} className="text-[11px] text-muted">{h.missing_evidence.map((m) => humanize(m.stage)).join(", ") || "none"}</Td>)}</Tr>
            <Tr><Td className="text-xs text-muted">Shared supporting events</Td>{compared.map((h) => {
              const mine = new Set(h.evidence.filter((e) => e.role === "supporting").map((e) => e.event_id));
              const others = new Set(compared.filter((o) => o.id !== h.id).flatMap((o) => o.evidence.filter((e) => e.role === "supporting").map((e) => e.event_id)));
              return <Td key={h.id} className="text-xs">{[...mine].filter((x) => others.has(x)).length} of {mine.size}</Td>;
            })}</Tr>
          </tbody>
        </Table>
      </Dialog>
      <Dialog open={!!review} onOpenChange={(o) => !o && setReview(null)} title="Analyst assessment" description={review?.title}
        footer={<>
          <Button variant="ghost" onClick={() => saveReview("generated")}>Reset</Button>
          <Button variant="secondary" onClick={() => saveReview("analyst_rejected")}><XCircle /> Reject</Button>
          <Button onClick={() => saveReview("analyst_supported")}><CheckCircle2 /> Support</Button>
        </>}>
        <Textarea rows={4} aria-label="Assessment note" placeholder="Reasoning for your assessment…" value={note} onChange={(e) => setNote(e.target.value)} />
        <p className="mt-2 text-[11px] text-faint">Assessments are kept across re-runs of the reconstruction and appear in reports.</p>
      </Dialog>
    </div>
  );
}
