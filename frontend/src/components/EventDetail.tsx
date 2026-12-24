import { useApi } from "@/lib/hooks";
import type { EventDetail } from "@/lib/types";
import { fmtBytes, fmtTime, humanize } from "@/lib/utils";
import { Drawer } from "./ui/overlay";
import { Badge, ErrorState, Meter, SeverityBadge, Spinner } from "./ui/primitives";

function Row({ k, v }: { k: string; v: React.ReactNode }) {
  return (
    <div className="grid grid-cols-[130px_1fr] gap-3 border-b border-line/50 py-1.5 text-xs">
      <span className="text-faint">{k}</span>
      <span className="break-all text-ink">{v ?? "—"}</span>
    </div>
  );
}

export function EventDetailDrawer({ eventId, onClose }: { eventId: number | null; onClose: () => void }) {
  const { data: e, error, loading } = useApi<EventDetail>(eventId ? `/events/${eventId}` : null, [eventId]);
  return (
    <Drawer open={eventId != null} onOpenChange={(o) => !o && onClose()} title={eventId ? `Event #${eventId}` : "Event"}>
      {loading && <Spinner />}
      {error && <ErrorState message={error} />}
      {e && (
        <div className="space-y-6">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={e.severity} />
            <Badge>{humanize(e.event_type)}</Badge>
            <Badge>{e.source}</Badge>
            {e.is_duplicate && <Badge tone="medium">duplicate of #{e.duplicate_of}</Badge>}
            {e.timestamp_quality !== "exact" && <Badge tone="medium">timestamp: {e.timestamp_quality}</Badge>}
          </div>
          {e.message && <p className="rounded-md border border-line bg-bg p-3 text-sm text-muted">{e.message}</p>}
          <section>
            <h4 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-faint">Normalized fields</h4>
            <Row k="Timestamp" v={fmtTime(e.timestamp)} />
            <Row k="User" v={e.user} />
            <Row k="Device" v={e.device} />
            <Row k="Source IP" v={e.src_ip} />
            <Row k="Destination" v={e.dst_ip ? `${e.dst_ip}:${e.dst_port ?? "?"}` : null} />
            <Row k="Process" v={e.process && <code className="font-mono">{e.process}</code>} />
            <Row k="Parent process" v={e.parent_process} />
            <Row k="File" v={e.file_path} />
            <Row k="Resource" v={e.resource} />
            <Row k="Outcome" v={e.outcome} />
            <Row k="Session" v={e.session_id} />
            <Row k="Bytes out" v={e.bytes_out != null ? fmtBytes(e.bytes_out) : null} />
          </section>
          {e.anomaly && (
            <section>
              <h4 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-faint">Model prediction</h4>
              <div className="rounded-lg border border-line p-3">
                <div className="flex items-center justify-between text-xs">
                  <span>Isolation Forest score <b className="tabular-nums">{e.anomaly.score.toFixed(3)}</b></span>
                  <Badge tone={e.anomaly.is_anomaly ? "high" : "neutral"}>{e.anomaly.is_anomaly ? `anomalous · ${e.anomaly.risk_level}` : "within normal range"}</Badge>
                </div>
                <Meter value={e.anomaly.score} className="mt-2" color={e.anomaly.is_anomaly ? "var(--color-high)" : "var(--color-accent)"} label="anomaly score" />
                <p className="mt-2 text-xs text-muted">{e.anomaly.explanation}</p>
                {e.anomaly.contributions.length > 0 && (
                  <ul className="mt-3 space-y-1.5">
                    {e.anomaly.contributions.map((c) => (
                      <li key={c.feature} className="text-xs">
                        <div className="flex justify-between"><span className="text-muted">{c.description}</span>
                          <span className="tabular-nums">{String(c.value)} <span className="text-faint">vs {String(c.reference)}</span></span></div>
                        <Meter value={Math.min(1, Math.abs(c.contribution) * 4)} color={c.contribution > 0 ? "var(--color-high)" : "var(--color-benign)"} />
                      </li>
                    ))}
                  </ul>
                )}
                <p className="mt-2 text-[10px] text-faint">Occlusion attribution: change in score when each feature is set to its training median. Model-local approximation, not causal.</p>
              </div>
            </section>
          )}
          <section>
            <h4 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-faint">Extracted entities</h4>
            <div className="space-y-1">
              {e.entities.map((x, i) => (
                <div key={i} className="flex items-center gap-2 text-xs">
                  <Badge tone="accent">{x.type}</Badge>
                  <span className="font-mono">{x.value}</span>
                  {x.raw_value !== x.value && <span className="text-faint">← {x.raw_value}</span>}
                  <span className="ml-auto text-faint">{x.normalization} · {x.match_confidence.toFixed(2)}</span>
                </div>
              ))}
            </div>
          </section>
          <section>
            <h4 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-faint">Provenance</h4>
            <Row k="Dataset / row" v={`#${e.provenance.dataset_id} · row ${e.provenance.row}`} />
            <Row k="Event UID" v={<span className="font-mono">{e.event_uid}</span>} />
            <Row k="Content hash" v={<span className="font-mono text-[10px]">{e.content_hash}</span>} />
            <Row k="Raw timestamp" v={e.timestamp_raw} />
            <Row k="Collector" v={e.source_host} />
            {e.provenance.transformations.length > 0 && <Row k="Transformations" v={<ul className="list-disc pl-4">{e.provenance.transformations.map((t) => <li key={t}>{t}</li>)}</ul>} />}
            {e.provenance.warnings.length > 0 && <Row k="Warnings" v={e.provenance.warnings.join("; ")} />}
            <details className="mt-2">
              <summary className="cursor-pointer text-xs text-accent">Original record (verbatim)</summary>
              <pre className="mt-2 max-h-64 overflow-auto rounded-md border border-line bg-bg p-3 font-mono text-[11px] text-muted">{JSON.stringify(e.provenance.original, null, 2)}</pre>
            </details>
          </section>
        </div>
      )}
    </Drawer>
  );
}
