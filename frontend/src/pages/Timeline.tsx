import { AlertTriangle, Copy } from "lucide-react";
import { useMemo, useState } from "react";
import { useParams } from "react-router-dom";
import { EventDetailDrawer } from "@/components/EventDetail";
import { InvestigationNav, useInvestigation } from "@/components/InvestigationNav";
import { PageHeader } from "@/components/layout/AppShell";
import { Badge, Card, EmptyState, ErrorState, Select, SeverityBadge, Spinner } from "@/components/ui/primitives";
import { useApi } from "@/lib/hooks";
import type { TimelineEvent } from "@/lib/types";
import { cn, fmtBytes, fmtTime, humanize, levelColor, severityColor } from "@/lib/utils";

export default function TimelinePage() {
  const { id } = useParams();
  const { data: inv } = useInvestigation(id);
  const { data, error, loading, reload } = useApi<TimelineEvent[]>(id ? `/investigations/${id}/timeline` : null, [id]);
  const [detail, setDetail] = useState<number | null>(null);
  const [hyp, setHyp] = useState("");
  const [source, setSource] = useState("");

  const hypotheses = useMemo(() => {
    const m = new Map<number, string>();
    (data ?? []).forEach((e) => e.hypothesis_stages.forEach((s) => m.set(s.hypothesis_id, `H${s.rank} ${s.hypothesis}`)));
    return [...m.entries()].sort((a, b) => a[1].localeCompare(b[1]));
  }, [data]);
  const sources = useMemo(() => [...new Set((data ?? []).map((e) => e.source))].sort(), [data]);
  const rows = (data ?? []).filter((e) => (!hyp || e.hypothesis_stages.some((s) => String(s.hypothesis_id) === hyp)) && (!source || e.source === source));

  if (!inv) return <Spinner />;
  let lastDay = "";
  return (
    <div>
      <PageHeader title="Incident timeline" description="Chronological view of the evidence with severity, source, related entities, reliability and the hypothesis stages each record supports." />
      <InvestigationNav inv={inv} />
      <div className="mb-4 flex flex-wrap items-center gap-3">
        <Select aria-label="Filter by hypothesis" value={hyp} onChange={(e) => setHyp(e.target.value)}>
          <option value="">All events</option>{hypotheses.map(([hid, t]) => <option key={hid} value={hid}>Supports: {t}</option>)}
        </Select>
        <Select aria-label="Filter by source" value={source} onChange={(e) => setSource(e.target.value)}>
          <option value="">All sources</option>{sources.map((s) => <option key={s} value={s}>{s}</option>)}
        </Select>
        <span className="text-xs text-muted">{rows.length} events · times in UTC · <span className="text-medium">*</span> = non-exact timestamp</span>
      </div>
      <Card className="p-0">
        {loading && !data ? <Spinner /> : error ? <ErrorState message={error} onRetry={reload} /> : !rows.length ? <EmptyState title="No events" /> : (
          <ol className="relative px-6 py-4">
            <div className="absolute bottom-4 left-[148px] top-4 w-px bg-line" aria-hidden />
            {rows.map((e) => {
              const day = e.timestamp ? e.timestamp.slice(0, 10) : "unknown";
              const showDay = day !== lastDay;
              lastDay = day;
              return (
                <li key={e.id}>
                  {showDay && <p className="relative z-10 my-3 ml-[112px] inline-block rounded-md border border-line bg-elevated px-2 py-0.5 text-[11px] font-medium text-muted">{day}</p>}
                  <div className="group grid cursor-pointer grid-cols-[120px_24px_1fr] gap-x-2 py-1.5" onClick={() => setDetail(e.id)}>
                    <span className="pt-1 text-right font-mono text-[11px] text-muted">{fmtTime(e.timestamp).slice(13, 21)}{e.timestamp_quality !== "exact" && <span className="text-medium">*</span>}</span>
                    <span className="relative flex justify-center pt-1.5"><span className="z-10 size-2.5 rounded-full ring-4 ring-surface" style={{ background: severityColor[e.severity] }} /></span>
                    <div className={cn("rounded-md border border-transparent px-3 py-1.5 group-hover:border-line group-hover:bg-hover/40", e.is_anomaly && "border-l-2 border-l-high")}>
                      <div className="flex flex-wrap items-center gap-1.5 text-xs">
                        <b>{humanize(e.event_type)}</b><SeverityBadge severity={e.severity} /><Badge>{e.source}</Badge>
                        {e.is_anomaly && <Badge tone="high">anomaly {e.anomaly_score?.toFixed(2)}</Badge>}
                        {e.is_duplicate && <Badge tone="medium"><Copy className="size-3" />duplicate</Badge>}
                        {e.contradictions.length > 0 && <Badge tone="critical"><AlertTriangle className="size-3" />{e.contradictions.length} conflict</Badge>}
                        {e.reliability != null && <span className="ml-auto text-[10px] text-faint">reliability {e.reliability.toFixed(2)}</span>}
                      </div>
                      <p className="mt-0.5 text-xs text-muted">
                        {[e.user && `user ${e.user}`, e.device && `on ${e.device}`, e.src_ip && `from ${e.src_ip}`, e.dst_ip && `to ${e.dst_ip}:${e.dst_port}`,
                          e.process && `· ${e.process.slice(0, 70)}`, e.file_path && `· ${e.file_path}`, e.bytes_out ? `· ${fmtBytes(e.bytes_out)} out` : null, e.outcome && `· ${e.outcome}`].filter(Boolean).join(" ")}
                      </p>
                      {(e.hypothesis_stages.length > 0 || e.related.length > 0) && (
                        <div className="mt-1 flex flex-wrap items-center gap-1">
                          {e.hypothesis_stages.slice(0, 3).map((s, i) => <Badge key={i} tone={s.rank === 1 ? "accent" : "neutral"}>H{s.rank} · {humanize(s.stage)}</Badge>)}
                          {e.related.slice(0, 3).map((r) => (
                            <span key={r.event_id} className="flex items-center gap-1 text-[10px] text-faint"><span className="h-0.5 w-3 rounded" style={{ background: levelColor[r.level] }} />#{r.event_id}</span>))}
                        </div>
                      )}
                      {e.contradictions.slice(0, 1).map((c, i) => <p key={i} className="mt-1 text-[11px] text-critical/90">{c.detail}</p>)}
                    </div>
                  </div>
                </li>
              );
            })}
          </ol>
        )}
      </Card>
      <EventDetailDrawer eventId={detail} onClose={() => setDetail(null)} />
    </div>
  );
}
