import { FileDown, Layers, Save, Sparkles, Trash2, Wand2 } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { toast } from "sonner";
import { EventDetailDrawer } from "@/components/EventDetail";
import { InvestigationNav, useInvestigation } from "@/components/InvestigationNav";
import { PageHeader } from "@/components/layout/AppShell";
import { RequireRole } from "@/components/layout/guards";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/overlay";
import { Badge, Card, CardBody, CardHeader, EmptyState, ErrorState, Field, Meter, Select, SeverityBadge, Spinner, Stat, Textarea } from "@/components/ui/primitives";
import { Table, Td, Th, Tr } from "@/components/ui/table";
import { api, errorMessage } from "@/lib/api";
import { setCurrentInvestigation, useApi } from "@/lib/hooks";
import type { Hypothesis, Investigation, SecurityEvent, TimelineEvent } from "@/lib/types";
import { fmtNum, fmtTime, humanize, levelColor } from "@/lib/utils";

interface Suggestion { event: SecurityEvent; score: number; via_event: number; shared_entities: string[] }

export default function WorkspacePage() {
  const { id } = useParams();
  const nav = useNavigate();
  const { data: inv, error, loading, reload, setData } = useInvestigation(id);
  const { data: events, reload: reloadEvents } = useApi<TimelineEvent[]>(id ? `/investigations/${id}/events` : null, [id]);
  const { data: hyps, reload: reloadHyps } = useApi<Hypothesis[]>(id ? `/investigations/${id}/hypotheses` : null, [id]);
  const [busy, setBusy] = useState<string | null>(null);
  const [notes, setNotes] = useState("");
  const [detail, setDetail] = useState<number | null>(null);
  const [suggest, setSuggest] = useState<Suggestion[] | null>(null);
  const [picked, setPicked] = useState<Set<number>>(new Set());

  useEffect(() => { if (inv) setNotes(inv.notes ?? ""); }, [inv]);

  if (loading && !inv) return <Spinner />;
  if (error || !inv) return <ErrorState message={error ?? "Not found"} onRetry={reload} />;

  const refresh = () => { void reload(); void reloadEvents(); void reloadHyps(); };

  async function reconstruct() {
    setBusy("reconstruct");
    try {
      const { data } = await api.post(`/investigations/${inv!.id}/reconstruct`, {});
      toast.success(`Reconstruction complete: ${data.n_hypotheses} hypotheses, ${data.n_relationships} relationships`);
      refresh();
    } catch (e) { toast.error(errorMessage(e, "Reconstruction failed")); } finally { setBusy(null); }
  }
  async function expand() {
    setBusy("expand");
    try {
      const { data } = await api.post<{ suggestions: Suggestion[] }>(`/investigations/${inv!.id}/expand`, { apply: false });
      setSuggest(data.suggestions);
      setPicked(new Set(data.suggestions.map((s) => s.event.id)));
    } catch (e) { toast.error(errorMessage(e, "Expansion failed")); } finally { setBusy(null); }
  }
  async function addPicked() {
    try {
      const { data } = await api.post(`/investigations/${inv!.id}/events`, { event_ids: [...picked], reason: "expansion" });
      toast.success(`Added ${data.added} related events`);
      setSuggest(null);
      refresh();
    } catch (e) { toast.error(errorMessage(e, "Could not add events")); }
  }
  async function save(patch: Partial<Investigation>) {
    try {
      const { data } = await api.patch<Investigation>(`/investigations/${inv!.id}`, patch);
      setData(data);
      toast.success("Investigation saved");
    } catch (e) { toast.error(errorMessage(e, "Save failed")); }
  }
  async function removeEvent(eid: number) {
    try { await api.delete(`/investigations/${inv!.id}/events/${eid}`); void reloadEvents(); void reload(); }
    catch (e) { toast.error(errorMessage(e, "Could not remove event")); }
  }
  async function report() {
    setBusy("report");
    try {
      await api.post(`/investigations/${inv!.id}/reports`);
      toast.success("PDF report generated");
      nav("/reports");
    } catch (e) { toast.error(errorMessage(e, "Report generation failed")); } finally { setBusy(null); }
  }
  async function remove() {
    if (!window.confirm("Delete this investigation and all derived results?")) return;
    try { await api.delete(`/investigations/${inv!.id}`); setCurrentInvestigation(null); toast.success("Investigation deleted"); nav("/investigations"); }
    catch (e) { toast.error(errorMessage(e, "Delete failed")); }
  }

  const s = inv.summary ?? {};
  return (
    <div>
      <PageHeader title={inv.title} description={inv.description || "No description"}
        actions={<RequireRole role="analyst">
          <Button variant="secondary" onClick={expand} loading={busy === "expand"} disabled={!events?.length}><Layers /> Find related evidence</Button>
          <Button onClick={reconstruct} loading={busy === "reconstruct"} disabled={!events?.length}><Wand2 /> Run reconstruction</Button>
          <Button variant="secondary" onClick={report} loading={busy === "report"} disabled={!inv.last_reconstructed_at}><FileDown /> Generate report</Button>
          <Button variant="ghost" size="icon" aria-label="Delete investigation" onClick={remove}><Trash2 /></Button>
        </RequireRole>} />
      <InvestigationNav inv={inv} />

      <div className="grid gap-4 xl:grid-cols-3">
        <Card className="xl:col-span-2">
          <CardHeader title="Reconstruction summary" icon={<Sparkles />}
            description={inv.last_reconstructed_at ? `Last run ${fmtTime(inv.last_reconstructed_at)}` : "Run reconstruction to build the evidence graph, reliability scores and hypotheses."} />
          <CardBody>
            {!inv.last_reconstructed_at ? <EmptyState title="Not reconstructed yet" description="Add evidence, optionally expand it with related events, then run reconstruction." /> : (
              <div className="grid grid-cols-2 gap-5 md:grid-cols-4">
                <Stat label="Events" value={fmtNum(s.n_events)} hint={`${fmtNum(s.n_duplicates)} duplicates`} />
                <Stat label="Graph" value={`${fmtNum(s.n_nodes)} nodes`} hint={`${fmtNum(s.n_relationships)} relationships`} />
                <Stat label="Mean reliability" value={s.mean_reliability?.toFixed(2)} hint={`${fmtNum(s.n_conflicting_records)} records in conflict`} />
                <Stat label="Hypotheses" value={fmtNum(s.n_hypotheses)} hint={s.timings_ms ? `computed in ${Object.values(s.timings_ms).reduce((a, b) => a + b, 0).toFixed(0)} ms` : undefined} />
                <div className="col-span-2 md:col-span-4">
                  <p className="mb-2 text-[11px] uppercase tracking-wider text-faint">Correlation evidence levels</p>
                  <div className="flex flex-wrap gap-3 text-xs">
                    {Object.entries(s.relationship_levels ?? {}).map(([k, v]) => (
                      <span key={k} className="flex items-center gap-1.5"><span className="size-2.5 rounded-sm" style={{ background: levelColor[k] }} />{humanize(k)} <b className="tabular-nums">{fmtNum(v)}</b></span>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </CardBody>
        </Card>
        <Card>
          <CardHeader title="Case management" icon={<Save />} description="Status, priority and analyst notes are saved with the case." />
          <CardBody className="space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <Field label="Status" htmlFor="ws-status">
                <Select id="ws-status" className="w-full" value={inv.status} onChange={(e) => save({ status: e.target.value as Investigation["status"] })}>
                  {["open", "in_progress", "closed", "archived"].map((x) => <option key={x} value={x}>{x.replace("_", " ")}</option>)}
                </Select>
              </Field>
              <Field label="Priority" htmlFor="ws-prio">
                <Select id="ws-prio" className="w-full" value={inv.priority} onChange={(e) => save({ priority: e.target.value as Investigation["priority"] })}>
                  {["low", "medium", "high", "critical"].map((x) => <option key={x} value={x}>{x}</option>)}
                </Select>
              </Field>
            </div>
            <Field label="Analyst notes" htmlFor="ws-notes"><Textarea id="ws-notes" rows={5} value={notes} onChange={(e) => setNotes(e.target.value)} placeholder="Observations, decisions, next steps…" /></Field>
            <RequireRole role="analyst"><Button size="sm" variant="secondary" onClick={() => save({ notes })} disabled={notes === (inv.notes ?? "")}><Save /> Save notes</Button></RequireRole>
          </CardBody>
        </Card>
      </div>

      {hyps && hyps.length > 0 && (
        <Card className="mt-4">
          <CardHeader title="Competing hypotheses" description="Ranked by confidence. Unconfirmed explanations — review the evidence before acting."
            actions={<Button variant="ghost" size="sm" asChild><Link to={`/investigations/${inv.id}/hypotheses`}>Open explorer</Link></Button>} />
          <div className="grid gap-px bg-line md:grid-cols-2 xl:grid-cols-4">
            {hyps.slice(0, 4).map((h) => (
              <Link key={h.id} to={`/investigations/${inv.id}/hypotheses#h${h.id}`} className="bg-surface p-4 hover:bg-hover/40">
                <div className="mb-2 flex items-center gap-2"><span className="font-mono text-[11px] text-faint">H{h.rank}</span>
                  <Badge tone={h.is_benign_explanation ? "benign" : "malicious"}>{h.is_benign_explanation ? "benign" : "malicious"}</Badge></div>
                <p className="line-clamp-2 text-sm font-medium">{h.title}</p>
                <div className="mt-3 flex items-center gap-2"><Meter value={h.confidence} color={h.is_benign_explanation ? "var(--color-benign)" : "var(--color-malicious)"} />
                  <span className="text-xs tabular-nums">{h.confidence.toFixed(2)}</span></div>
                <p className="mt-1 text-[11px] text-faint">interval {h.ci_low.toFixed(2)}–{h.ci_high.toFixed(2)}</p>
              </Link>
            ))}
          </div>
        </Card>
      )}

      <Card className="mt-4">
        <CardHeader title="Evidence in this investigation" description={`${events?.length ?? 0} events · click a row for provenance and model explanation`} />
        {!events ? <Spinner /> : events.length === 0 ? (
          <EmptyState title="No evidence yet" description="Add events from the Event Explorer or Anomaly Detection page."
            action={<Button asChild variant="secondary"><Link to="/anomalies">Browse anomalies</Link></Button>} />
        ) : (
          <div className="max-h-[520px] overflow-y-auto">
            <Table>
              <thead className="sticky top-0"><tr><Th>Time</Th><Th>Severity</Th><Th>Type</Th><Th>Entities</Th><Th className="text-right">Anomaly</Th><Th className="text-right">Reliability</Th><Th>Stages</Th><Th /></tr></thead>
              <tbody>{events.map((e) => (
                <Tr key={e.id} className="cursor-pointer" onClick={() => setDetail(e.id)}>
                  <Td className="whitespace-nowrap font-mono text-[11px] text-muted">{fmtTime(e.timestamp).replace(" UTC", "")}</Td>
                  <Td><SeverityBadge severity={e.severity} /></Td>
                  <Td className="text-xs">{humanize(e.event_type)}{e.is_duplicate && <Badge tone="medium" className="ml-1">dup</Badge>}{e.contradictions.length > 0 && <Badge tone="critical" className="ml-1">conflict</Badge>}</Td>
                  <Td className="text-xs text-muted">{[e.user, e.device, e.src_ip].filter(Boolean).join(" · ")}</Td>
                  <Td className="text-right font-mono text-xs">{e.anomaly_score?.toFixed(2) ?? "—"}</Td>
                  <Td className="text-right font-mono text-xs">{e.reliability?.toFixed(2) ?? "—"}</Td>
                  <Td className="text-[11px] text-muted">{[...new Set(e.hypothesis_stages.map((h) => h.stage))].slice(0, 2).join(", ")}</Td>
                  <Td onClick={(ev) => ev.stopPropagation()}>
                    <RequireRole role="analyst"><Button variant="ghost" size="icon" aria-label={`Remove event ${e.id}`} onClick={() => removeEvent(e.id)}><Trash2 /></Button></RequireRole>
                  </Td>
                </Tr>))}
              </tbody>
            </Table>
          </div>
        )}
      </Card>

      <EventDetailDrawer eventId={detail} onClose={() => setDetail(null)} />
      <Dialog open={suggest != null} onOpenChange={(o) => !o && setSuggest(null)} wide title="Related evidence"
        description="Events linked to the current evidence by shared entities and temporal proximity, scored with the reliability-weighted correlation model."
        footer={<><Button variant="ghost" onClick={() => setSuggest(null)}>Cancel</Button><Button onClick={addPicked} disabled={!picked.size}>Add {picked.size} events</Button></>}>
        {!suggest?.length ? <EmptyState title="No related events above the threshold" /> : (
          <Table>
            <thead><tr><Th /><Th className="text-right">Score</Th><Th>Event</Th><Th>Shared entities</Th></tr></thead>
            <tbody>{suggest.map((sg) => (
              <Tr key={sg.event.id}>
                <Td><input type="checkbox" aria-label={`Include event ${sg.event.id}`} checked={picked.has(sg.event.id)}
                  onChange={() => setPicked((p) => { const n = new Set(p); if (n.has(sg.event.id)) n.delete(sg.event.id); else n.add(sg.event.id); return n; })} /></Td>
                <Td className="text-right font-mono text-xs">{sg.score.toFixed(2)}</Td>
                <Td className="text-xs">#{sg.event.id} {humanize(sg.event.event_type)} <span className="text-faint">{fmtTime(sg.event.timestamp).replace(" UTC", "")}</span></Td>
                <Td className="text-[11px] text-muted">{sg.shared_entities.join(", ")} <span className="text-faint">via #{sg.via_event}</span></Td>
              </Tr>))}
            </tbody>
          </Table>
        )}
      </Dialog>
    </div>
  );
}
