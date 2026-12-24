import {
  Background, BackgroundVariant, Controls, Handle, MiniMap, Position, ReactFlow, ReactFlowProvider, useReactFlow,
  type Edge, type Node, type NodeProps,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { Activity, Cpu, FileText, Globe, KeyRound, Link2, Monitor, Search, Server, UserRound } from "lucide-react";
import { memo, useMemo, useState, type ReactNode } from "react";
import { useParams } from "react-router-dom";
import { EventDetailDrawer } from "@/components/EventDetail";
import { InvestigationNav, useInvestigation } from "@/components/InvestigationNav";
import { PageHeader } from "@/components/layout/AppShell";
import { Button } from "@/components/ui/button";
import { Badge, Card, EmptyState, ErrorState, Input, Spinner } from "@/components/ui/primitives";
import { useApi } from "@/lib/hooks";
import type { GraphEdge, GraphNode } from "@/lib/types";
import { cn, fmtTime, humanize, levelColor } from "@/lib/utils";

const TYPE_STYLE: Record<string, { color: string; icon: ReactNode; lane: number; label: string }> = {
  user: { color: "#3987e5", icon: <UserRound />, lane: 0, label: "User" },
  ip: { color: "#d95926", icon: <Globe />, lane: 1, label: "IP address" },
  device: { color: "#199e70", icon: <Monitor />, lane: 2, label: "Device" },
  process: { color: "#c98500", icon: <Cpu />, lane: 3, label: "Process" },
  event: { color: "#8a9bb8", icon: <Activity />, lane: 4, label: "Event" },
  connection: { color: "#d55181", icon: <Link2 />, lane: 5, label: "Connection" },
  file: { color: "#9085e9", icon: <FileText />, lane: 6, label: "File" },
  resource: { color: "#9085e9", icon: <Server />, lane: 6, label: "Resource" },
  session: { color: "#5b6b86", icon: <KeyRound />, lane: 7, label: "Session" },
};
const LANE_Y = [0, 85, 170, 255, 390, 590, 675, 760];
const X_STEP = 100;
const INITIAL_EVENTS = 14; // open at a readable zoom on the start of the timeline; "fit view" shows all

type NodeData = { label: string; type: string; sub?: string; severity?: string; anomaly?: number | null; dim?: boolean; hit?: boolean };

const EvidenceNode = memo(({ data, selected }: NodeProps<Node<NodeData>>) => {
  const st = TYPE_STYLE[data.type] ?? TYPE_STYLE.event;
  const isEvent = data.type === "event";
  return (
    <div className={cn("flex max-w-[180px] items-center gap-1.5 rounded-md border bg-surface px-2 py-1 text-[11px] shadow-sm transition-opacity",
      selected ? "ring-2 ring-accent" : "", data.dim ? "opacity-20" : "", data.hit ? "ring-2 ring-medium" : "")}
      style={{ borderColor: isEvent && data.anomaly != null && data.anomaly >= 0.7 ? "var(--color-high)" : st.color + "88" }}>
      <Handle type="target" position={Position.Top} className="!size-1.5 !border-0 !bg-line-strong" />
      <span className="shrink-0 [&_svg]:size-3" style={{ color: st.color }}>{st.icon}</span>
      <span className="min-w-0">
        <span className="block truncate font-medium text-ink">{data.label}</span>
        {data.sub && <span className="block truncate text-[9px] text-faint">{data.sub}</span>}
      </span>
      <Handle type="source" position={Position.Bottom} className="!size-1.5 !border-0 !bg-line-strong" />
    </div>
  );
});
EvidenceNode.displayName = "EvidenceNode";
const nodeTypes = { evidence: EvidenceNode };

function layout(nodes: GraphNode[], edges: GraphEdge[]) {
  const events = nodes.filter((n) => n.type === "event").sort((a, b) => String(a.attributes.timestamp ?? "").localeCompare(String(b.attributes.timestamp ?? "")) || a.id - b.id);
  const xOf = new Map<number, number>();
  events.forEach((n, i) => xOf.set(n.id, i * X_STEP));
  const nbrs = new Map<number, number[]>();
  for (const e of edges) {
    if (xOf.has(e.source)) nbrs.set(e.target, [...(nbrs.get(e.target) ?? []), xOf.get(e.source)!]);
    if (xOf.has(e.target)) nbrs.set(e.source, [...(nbrs.get(e.source) ?? []), xOf.get(e.target)!]);
  }
  const placed = new Map<number, { x: number; y: number }>();
  events.forEach((n, i) => placed.set(n.id, { x: xOf.get(n.id)!, y: LANE_Y[4] + (i % 3) * 48 }));
  const laneSlots = new Map<number, number[]>();
  const others = nodes.filter((n) => n.type !== "event").map((n) => {
    const xs = nbrs.get(n.id) ?? [];
    return { n, x: xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : 0 };
  }).sort((a, b) => a.x - b.x);
  for (const { n, x } of others) {
    const lane = (TYPE_STYLE[n.type] ?? TYPE_STYLE.session).lane;
    const used = laneSlots.get(lane) ?? [];
    let px = x;
    while (used.some((u) => Math.abs(u - px) < 150)) px += 150;
    used.push(px);
    laneSlots.set(lane, used);
    placed.set(n.id, { x: px, y: LANE_Y[lane] });
  }
  return placed;
}

function GraphCanvas() {
  const { id } = useParams();
  const { data: inv } = useInvestigation(id);
  const { data, error, loading, reload } = useApi<{ nodes: GraphNode[]; edges: GraphEdge[] }>(id ? `/investigations/${id}/graph` : null, [id]);
  const [hidden, setHidden] = useState<Set<string>>(new Set(["session", "file"]));
  const [levels, setLevels] = useState<Set<string>>(new Set(["mechanistic", "associational", "temporal_only", "structural"]));
  const [minConf, setMinConf] = useState(0.3);
  const [query, setQuery] = useState("");
  const [selNode, setSelNode] = useState<GraphNode | null>(null);
  const [selEdge, setSelEdge] = useState<GraphEdge | null>(null);
  const [eventDetail, setEventDetail] = useState<number | null>(null);
  const rf = useReactFlow();

  const positions = useMemo(() => (data ? layout(data.nodes, data.edges) : new Map()), [data]);
  const byId = useMemo(() => new Map((data?.nodes ?? []).map((n) => [n.id, n])), [data]);
  const initialFit = useMemo(() => {
    const evs = (data?.nodes ?? []).filter((n) => n.type === "event")
      .sort((a, b) => (positions.get(a.id)?.x ?? 0) - (positions.get(b.id)?.x ?? 0)).slice(0, INITIAL_EVENTS);
    const maxX = Math.max(0, ...evs.map((n) => positions.get(n.id)?.x ?? 0));
    const inWindow = (data?.nodes ?? []).filter((n) => (positions.get(n.id)?.x ?? 0) <= maxX + 60 && !hidden.has(n.type));
    return inWindow.map((n) => ({ id: String(n.id) }));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data, positions]);

  const { nodes, edges, hits } = useMemo(() => {
    if (!data) return { nodes: [] as Node<NodeData>[], edges: [] as Edge[], hits: [] as string[] };
    const q = query.trim().toLowerCase();
    const visible = new Set(data.nodes.filter((n) => !hidden.has(n.type)).map((n) => n.id));
    const visEdges = data.edges.filter((e) => visible.has(e.source) && visible.has(e.target) && levels.has(e.causal_level)
      && (e.relation_type !== "correlated_with" || e.confidence >= minConf));
    const hitIds: string[] = [];
    const ns: Node<NodeData>[] = data.nodes.filter((n) => visible.has(n.id)).map((n) => {
      const isEvent = n.type === "event";
      const hit = !!q && (n.label.toLowerCase().includes(q) || n.key.toLowerCase().includes(q));
      if (hit) hitIds.push(String(n.id));
      return {
        id: String(n.id), type: "evidence", position: positions.get(n.id) ?? { x: 0, y: 0 },
        data: {
          label: isEvent ? humanize(String(n.attributes.event_type)) : n.label, type: n.type,
          sub: isEvent ? `#${n.event_id} · ${fmtTime(String(n.attributes.timestamp ?? "")).slice(13, 21)}` : undefined,
          anomaly: isEvent ? (n.attributes.anomaly_score as number | null) : null, dim: !!q && !hit, hit,
        },
      };
    });
    const es: Edge[] = visEdges.map((e) => {
      const corr = e.relation_type === "correlated_with";
      return {
        id: String(e.id), source: String(e.source), target: String(e.target), animated: corr && e.causal_level === "mechanistic",
        style: { stroke: corr ? levelColor[e.causal_level] : "#22324f", strokeWidth: corr ? 1 + e.confidence * 2.5 : 1, opacity: q ? 0.25 : corr ? 0.9 : 0.55 },
        label: corr ? e.confidence.toFixed(2) : undefined,
        labelStyle: { fill: "#8a9bb8", fontSize: 9 }, labelBgStyle: { fill: "#0b1424" },
      };
    });
    return { nodes: ns, edges: es, hits: hitIds };
  }, [data, hidden, levels, minConf, query, positions]);

  if (loading && !data) return <Spinner label="Loading graph" />;
  if (error) return <ErrorState message={error} onRetry={reload} />;
  if (!inv) return null;

  const counts = (data?.nodes ?? []).reduce<Record<string, number>>((a, n) => ({ ...a, [n.type]: (a[n.type] ?? 0) + 1 }), {});
  const nodeEdges = selNode && data ? data.edges.filter((e) => e.source === selNode.id || e.target === selNode.id) : [];

  return (
    <div>
      <PageHeader title="Temporal evidence graph" description="Events (centre lane, ordered by time) connected to the users, addresses, hosts and processes they involve. Coloured edges are scored correlations; temporal order is not interpreted as causation." />
      <InvestigationNav inv={inv} />
      {!data?.nodes.length ? (
        <Card><EmptyState title="No graph yet" description="Run reconstruction from the workspace to build the temporal evidence graph." /></Card>
      ) : (
        <div className="grid gap-4 xl:grid-cols-[1fr_340px]">
          <Card className="overflow-hidden">
            <div className="flex flex-wrap items-center gap-2 border-b border-line p-3">
              <form className="relative" onSubmit={(e) => { e.preventDefault(); if (hits.length) rf.fitView({ nodes: hits.map((h) => ({ id: h })), duration: 400, padding: 0.4 }); }}>
                <Search className="pointer-events-none absolute left-2.5 top-2.5 size-4 text-faint" />
                <Input aria-label="Search graph" className="h-9 w-56 pl-8" placeholder="Search user, IP, host…" value={query} onChange={(e) => setQuery(e.target.value)} />
              </form>
              {query && <span className="text-xs text-muted">{hits.length} match(es) — press Enter to focus</span>}
              <div className="ml-auto flex flex-wrap items-center gap-1">
                {Object.entries(TYPE_STYLE).filter(([t]) => counts[t]).map(([t, st]) => (
                  <button key={t} onClick={() => setHidden((h) => { const n = new Set(h); if (n.has(t)) n.delete(t); else n.add(t); return n; })}
                    className={cn("flex items-center gap-1 rounded-md border px-2 py-1 text-[11px] [&_svg]:size-3", hidden.has(t) ? "border-line text-faint line-through" : "border-line-strong text-ink")}
                    aria-pressed={!hidden.has(t)}>
                    <span style={{ color: st.color }}>{st.icon}</span>{st.label} <span className="text-faint">{counts[t]}</span>
                  </button>
                ))}
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-4 border-b border-line px-3 py-2 text-[11px] text-muted">
              <span className="font-medium text-faint">Evidence level</span>
              {["mechanistic", "associational", "temporal_only", "structural"].map((l) => (
                <label key={l} className="flex cursor-pointer items-center gap-1.5">
                  <input type="checkbox" checked={levels.has(l)} onChange={() => setLevels((s) => { const n = new Set(s); if (n.has(l)) n.delete(l); else n.add(l); return n; })} />
                  <span className="h-0.5 w-4 rounded" style={{ background: levelColor[l] }} />{humanize(l)}
                </label>
              ))}
              <label className="ml-auto flex items-center gap-2">Min. correlation confidence
                <input type="range" min={0} max={1} step={0.05} value={minConf} onChange={(e) => setMinConf(Number(e.target.value))} aria-label="Minimum correlation confidence" />
                <span className="w-8 tabular-nums text-ink">{minConf.toFixed(2)}</span>
              </label>
            </div>
            <div className="h-[640px] bg-bg" data-testid="graph-canvas">
              <ReactFlow nodes={nodes} edges={edges} nodeTypes={nodeTypes} minZoom={0.05} maxZoom={2.5} proOptions={{ hideAttribution: true }}
                fitView fitViewOptions={{ padding: 0.15, nodes: initialFit }}
                onNodeClick={(_, n) => { setSelEdge(null); setSelNode(byId.get(Number(n.id)) ?? null); }}
                onEdgeClick={(_, e) => { setSelNode(null); setSelEdge(data.edges.find((x) => String(x.id) === e.id) ?? null); }}
                nodesConnectable={false} colorMode="dark">
                <Background variant={BackgroundVariant.Dots} gap={24} size={1} color="#1c2b46" />
                <Controls showInteractive={false} />
                <MiniMap pannable zoomable nodeColor={(n) => TYPE_STYLE[(n.data as NodeData).type]?.color ?? "#5b6b86"} maskColor="rgba(6,11,22,0.7)" />
              </ReactFlow>
            </div>
          </Card>

          <Card className="h-fit xl:sticky xl:top-20">
            {!selNode && !selEdge && <EmptyState title="Select a node or edge" description="Click any entity, event or relationship to inspect its evidence and provenance." />}
            {selNode && (
              <div className="space-y-4 p-4">
                <div>
                  <Badge tone="accent">{TYPE_STYLE[selNode.type]?.label ?? selNode.type}</Badge>
                  <p className="mt-2 break-all font-mono text-sm">{selNode.label}</p>
                  {selNode.first_seen && <p className="mt-1 text-[11px] text-muted">{fmtTime(selNode.first_seen)} → {fmtTime(selNode.last_seen)}</p>}
                </div>
                {selNode.type === "event" && selNode.event_id && (
                  <div className="space-y-1 text-xs">
                    <p>Severity <b>{String(selNode.attributes.severity)}</b> · source <b>{String(selNode.attributes.source)}</b></p>
                    <p>Anomaly score <b>{selNode.attributes.anomaly_score != null ? Number(selNode.attributes.anomaly_score).toFixed(3) : "—"}</b> · reliability <b>{Number(selNode.attributes.reliability ?? 0).toFixed(2)}</b></p>
                    <Button size="sm" variant="secondary" className="mt-2" onClick={() => setEventDetail(selNode.event_id)}>Open event &amp; provenance</Button>
                  </div>
                )}
                <div>
                  <p className="mb-2 text-[11px] uppercase tracking-wider text-faint">Relationships ({nodeEdges.length})</p>
                  <ul className="max-h-80 space-y-1.5 overflow-y-auto">
                    {nodeEdges.slice(0, 40).map((e) => {
                      const other = byId.get(e.source === selNode.id ? e.target : e.source);
                      return (
                        <li key={e.id}>
                          <button className="w-full rounded-md border border-line px-2 py-1.5 text-left text-[11px] hover:border-line-strong" onClick={() => { setSelNode(null); setSelEdge(e); }}>
                            <span className="flex items-center gap-1.5"><span className="h-0.5 w-3 rounded" style={{ background: levelColor[e.causal_level] }} />
                              <b>{humanize(e.relation_type)}</b><span className="ml-auto text-faint">{e.confidence.toFixed(2)}</span></span>
                            <span className="block truncate text-muted">{other ? (other.type === "event" ? `${humanize(String(other.attributes.event_type))} #${other.event_id}` : other.label) : ""}</span>
                          </button>
                        </li>
                      );
                    })}
                  </ul>
                </div>
              </div>
            )}
            {selEdge && (
              <div className="space-y-3 p-4 text-xs">
                <div className="flex items-center gap-2"><Badge tone="accent">{humanize(selEdge.relation_type)}</Badge>
                  <Badge tone={selEdge.causal_level === "mechanistic" ? "accent" : selEdge.causal_level === "associational" ? "violet" : "neutral"}>{humanize(selEdge.causal_level)}</Badge></div>
                <p className="text-muted">{byId.get(selEdge.source)?.label} → {byId.get(selEdge.target)?.label}</p>
                <p className="leading-relaxed">{selEdge.explanation}</p>
                <div className="grid grid-cols-2 gap-2">
                  <div><p className="text-faint">Correlation</p><p className="tabular-nums">{selEdge.correlation_score.toFixed(3)}</p></div>
                  <div><p className="text-faint">Confidence</p><p className="tabular-nums">{selEdge.confidence.toFixed(3)}</p></div>
                </div>
                {Object.keys(selEdge.score_components).length > 0 && (
                  <div><p className="mb-1 text-faint">Score components</p>
                    <ul className="space-y-0.5 font-mono text-[10px] text-muted">{Object.entries(selEdge.score_components).filter(([, v]) => typeof v !== "object").map(([k, v]) => <li key={k}>{k}: {String(v)}</li>)}</ul>
                  </div>
                )}
                <div><p className="mb-1 text-faint">Supporting events (provenance)</p>
                  <div className="flex flex-wrap gap-1">{selEdge.supporting_event_ids.slice(0, 30).map((eid) => (
                    <button key={eid} className="rounded border border-line px-1.5 py-0.5 font-mono text-[10px] hover:border-accent" onClick={() => setEventDetail(eid)}>#{eid}</button>))}</div>
                </div>
              </div>
            )}
          </Card>
        </div>
      )}
      <EventDetailDrawer eventId={eventDetail} onClose={() => setEventDetail(null)} />
    </div>
  );
}

export default function EvidenceGraphPage() {
  return <ReactFlowProvider><GraphCanvas /></ReactFlowProvider>;
}
