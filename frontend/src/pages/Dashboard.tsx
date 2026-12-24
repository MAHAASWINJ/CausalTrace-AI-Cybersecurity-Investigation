import { AlertOctagon, Database, FolderSearch, GitBranch, Link2, Radar, RefreshCw, ShieldAlert } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import { Area, Bar, BarChart, CartesianGrid, ComposedChart, Line, ResponsiveContainer, Tooltip, XAxis, YAxis, Cell } from "recharts";
import { axisProps, ChartTooltip, gridProps, Legend } from "@/components/charts";
import { PageHeader } from "@/components/layout/AppShell";
import { Button } from "@/components/ui/button";
import { Badge, Card, CardBody, CardHeader, EmptyState, ErrorState, Skeleton } from "@/components/ui/primitives";
import { useApi } from "@/lib/hooks";
import { CHART_COLORS, fmtNum, fmtPct, humanize, levelColor, SEQ_BLUE, severityColor } from "@/lib/utils";

interface Summary {
  totals: { events: number; anomalies: number; critical_alerts: number; active_investigations: number; critical_incidents: number; evidence_correlations: number; datasets: number };
  model: { id: number; name: string; version: string } | null;
  risk_distribution: Record<string, number>;
  event_types: Record<string, number>;
  severity_distribution: Record<string, number>;
  trend: { hour: string; events: number; anomalies: number }[];
  suspicious_ips: { ip: string; count: number; max_score: number }[];
  correlation_levels: Record<string, number>;
  confidence_distribution: { bin: string; count: number }[];
  threat_distribution: Record<string, number>;
  recent_investigations: { id: number; title: string; status: string; priority: string; n_events: number; updated_at: string;
    top_hypothesis: { title: string; confidence: number; is_benign: boolean } | null }[];
}

function Kpi({ label, value, icon, tone, sub }: { label: string; value: ReactNode; icon: ReactNode; tone?: string; sub?: ReactNode }) {
  return (
    <Card className="relative overflow-hidden">
      <div className="p-4">
        <div className="flex items-center justify-between">
          <p className="text-[11px] font-medium uppercase tracking-wider text-faint">{label}</p>
          <span className="text-muted [&_svg]:size-4" style={tone ? { color: tone } : undefined}>{icon}</span>
        </div>
        <p className="mt-2 text-2xl font-semibold tabular-nums tracking-tight">{value}</p>
        {sub && <p className="mt-0.5 text-[11px] text-muted">{sub}</p>}
      </div>
    </Card>
  );
}

export default function DashboardPage() {
  const { data, error, loading, reload } = useApi<Summary>("/dashboard/summary");

  if (error) return <ErrorState message={error} onRetry={reload} />;
  const t = data?.totals;
  const trend = (data?.trend ?? []).map((d) => ({ ...d, label: d.hour.slice(5, 13).replace(" ", " ") + "h" }));
  const types = Object.entries(data?.event_types ?? {}).map(([k, v]) => ({ name: humanize(k), value: v })).sort((a, b) => b.value - a.value);
  const risk = ["critical", "high", "medium", "low"].map((k) => ({ name: k, value: data?.risk_distribution[k] ?? 0 }));
  const levels = ["mechanistic", "associational", "temporal_only"].map((k) => ({ name: humanize(k), key: k, value: data?.correlation_levels[k] ?? 0 }));
  const threats = Object.entries(data?.threat_distribution ?? {}).map(([k, v]) => ({ name: humanize(k), value: v }));

  return (
    <div>
      <PageHeader eyebrow="Executive overview" title="Security posture & investigations"
        description="Live figures computed by the backend from ingested events, the active anomaly model and persisted reconstructions."
        actions={<Button variant="secondary" onClick={reload} loading={loading}><RefreshCw /> Refresh</Button>} />

      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        {loading && !data ? Array.from({ length: 6 }).map((_, i) => <Skeleton key={i} className="h-[92px]" />) : (
          <>
            <Kpi label="Events processed" value={fmtNum(t?.events)} icon={<Database />} sub={`${t?.datasets ?? 0} datasets`} />
            <Kpi label="Detected anomalies" value={fmtNum(t?.anomalies)} icon={<Radar />} tone={CHART_COLORS[0]}
              sub={data?.model ? `${data.model.name} ${data.model.version}` : "No active model"} />
            <Kpi label="Critical alerts" value={fmtNum(t?.critical_alerts)} icon={<AlertOctagon />} tone="var(--color-critical)" sub="Anomalies rated critical" />
            <Kpi label="Active investigations" value={fmtNum(t?.active_investigations)} icon={<FolderSearch />} sub="Open or in progress" />
            <Kpi label="Critical incidents" value={fmtNum(t?.critical_incidents)} icon={<ShieldAlert />} tone="var(--color-malicious)" sub="Top hypothesis malicious, ≥ 0.80" />
            <Kpi label="Evidence correlations" value={fmtNum(t?.evidence_correlations)} icon={<Link2 />} sub="Scored event links" />
          </>
        )}
      </div>

      {!loading && t?.events === 0 ? (
        <Card className="mt-6"><EmptyState title="No security events yet" description="Upload CSV/JSON logs or generate a synthetic scenario to populate the dashboard."
          action={<Button asChild><Link to="/ingestion">Go to Data Ingestion</Link></Button>} /></Card>
      ) : (
        <div className="mt-6 grid gap-4 xl:grid-cols-3">
          <Card className="xl:col-span-2">
            <CardHeader title="Incident trend" description="Events and model-flagged anomalies per hour (UTC)"
              actions={<Legend items={[{ label: "Events", color: CHART_COLORS[0] }, { label: "Anomalies", color: CHART_COLORS[1] }]} />} />
            <CardBody className="h-72">
              <ResponsiveContainer>
                <ComposedChart data={trend} margin={{ top: 8, right: 8, left: -12, bottom: 0 }}>
                  <defs>
                    <linearGradient id="evFill" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor={CHART_COLORS[0]} stopOpacity={0.28} />
                      <stop offset="100%" stopColor={CHART_COLORS[0]} stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid {...gridProps} />
                  <XAxis dataKey="label" {...axisProps} minTickGap={36} />
                  <YAxis {...axisProps} allowDecimals={false} />
                  <Tooltip content={<ChartTooltip />} cursor={{ stroke: "#2a3d5f" }} />
                  <Area type="monotone" dataKey="events" name="Events" stroke={CHART_COLORS[0]} strokeWidth={2} fill="url(#evFill)" />
                  <Line type="monotone" dataKey="anomalies" name="Anomalies" stroke={CHART_COLORS[1]} strokeWidth={2} dot={false} activeDot={{ r: 4, strokeWidth: 2, stroke: "#0b1424" }} />
                </ComposedChart>
              </ResponsiveContainer>
            </CardBody>
          </Card>

          <Card>
            <CardHeader title="Anomaly risk distribution" description="Flagged events by risk level" />
            <CardBody className="space-y-3">
              {risk.map((r) => {
                const max = Math.max(1, ...risk.map((x) => x.value));
                return (
                  <div key={r.name}>
                    <div className="mb-1 flex justify-between text-xs"><span className="capitalize text-muted">{r.name}</span><span className="tabular-nums">{fmtNum(r.value)}</span></div>
                    <div className="h-2 overflow-hidden rounded-full bg-elevated">
                      <div className="h-full rounded-full" style={{ width: `${(r.value / max) * 100}%`, background: severityColor[r.name] }} />
                    </div>
                  </div>
                );
              })}
              <div className="border-t border-line pt-3">
                <p className="mb-2 text-[11px] uppercase tracking-wider text-faint">Event severity (rule-based)</p>
                <div className="flex flex-wrap gap-1.5">
                  {["critical", "high", "medium", "low", "info"].map((s) => (
                    <Badge key={s} tone={s as "critical"}>{s} · {fmtNum(data?.severity_distribution[s] ?? 0)}</Badge>
                  ))}
                </div>
              </div>
            </CardBody>
          </Card>

          <Card>
            <CardHeader title="Event types" description="All ingested events" />
            <CardBody className="h-72">
              <ResponsiveContainer>
                <BarChart data={types} layout="vertical" margin={{ left: 24, right: 12 }}>
                  <CartesianGrid {...gridProps} horizontal={false} vertical />
                  <XAxis type="number" {...axisProps} />
                  <YAxis type="category" dataKey="name" {...axisProps} width={110} />
                  <Tooltip content={<ChartTooltip />} cursor={{ fill: "#15233c" }} />
                  <Bar dataKey="value" name="Events" fill={CHART_COLORS[0]} radius={[0, 4, 4, 0]} barSize={12} />
                </BarChart>
              </ResponsiveContainer>
            </CardBody>
          </Card>

          <Card>
            <CardHeader title="Suspicious source addresses" description="Source IPs of flagged events" />
            <CardBody className="space-y-2">
              {(data?.suspicious_ips ?? []).length === 0 ? <EmptyState title="No anomalous sources" description="Run anomaly detection to populate." /> :
                data!.suspicious_ips.map((ip) => (
                  <Link key={ip.ip} to={`/events?ip=${encodeURIComponent(ip.ip)}`} className="flex items-center gap-3 rounded-md px-2 py-1.5 hover:bg-hover">
                    <span className="w-32 shrink-0 font-mono text-xs">{ip.ip}</span>
                    <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-elevated">
                      <div className="h-full rounded-full" style={{ width: `${(ip.count / data!.suspicious_ips[0].count) * 100}%`, background: CHART_COLORS[0] }} />
                    </div>
                    <span className="w-10 text-right text-xs tabular-nums">{ip.count}</span>
                    <span className="w-12 text-right text-[11px] text-muted tabular-nums">max {ip.max_score.toFixed(2)}</span>
                  </Link>
                ))}
            </CardBody>
          </Card>

          <Card>
            <CardHeader title="Hypothesis confidence" description="Distribution across all reconstructions" icon={<GitBranch />} />
            <CardBody className="h-72">
              <ResponsiveContainer>
                <BarChart data={data?.confidence_distribution ?? []} margin={{ left: -16, right: 8 }}>
                  <CartesianGrid {...gridProps} />
                  <XAxis dataKey="bin" {...axisProps} interval={1} />
                  <YAxis {...axisProps} allowDecimals={false} />
                  <Tooltip content={<ChartTooltip />} cursor={{ fill: "#15233c" }} />
                  <Bar dataKey="count" name="Hypotheses" radius={[4, 4, 0, 0]}>
                    {(data?.confidence_distribution ?? []).map((_, i) => <Cell key={i} fill={SEQ_BLUE[i]} />)}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </CardBody>
          </Card>

          <Card>
            <CardHeader title="Evidence levels of correlations" description="How event links are supported" />
            <CardBody className="space-y-4">
              {levels.map((l) => {
                const total = Math.max(1, levels.reduce((s, x) => s + x.value, 0));
                return (
                  <div key={l.key}>
                    <div className="mb-1 flex items-center justify-between text-xs">
                      <span className="flex items-center gap-2"><span className="size-2.5 rounded-sm" style={{ background: levelColor[l.key] }} />{l.name}</span>
                      <span className="tabular-nums text-muted">{fmtNum(l.value)} · {fmtPct(l.value / total)}</span>
                    </div>
                    <div className="h-2 overflow-hidden rounded-full bg-elevated"><div className="h-full rounded-full" style={{ width: `${(l.value / total) * 100}%`, background: levelColor[l.key] }} /></div>
                  </div>
                );
              })}
              <p className="text-[11px] leading-relaxed text-faint">Mechanistic: recorded session / process lineage. Associational: adjusted observational
                association. Temporal-only: ordering and shared entities — never interpreted as causation.</p>
            </CardBody>
          </Card>

          <Card className="xl:col-span-2">
            <CardHeader title="Recent investigations" actions={<Button variant="ghost" size="sm" asChild><Link to="/investigations">View all</Link></Button>} />
            {(data?.recent_investigations ?? []).length === 0 ? (
              <EmptyState title="No investigations yet" description="Select suspicious events and open an investigation." />
            ) : (
              <ul className="divide-y divide-line">
                {data!.recent_investigations.map((i) => (
                  <li key={i.id}>
                    <Link to={`/investigations/${i.id}`} className="flex items-center gap-4 px-5 py-3 hover:bg-hover/50">
                      <span className="font-mono text-xs text-faint">#{i.id}</span>
                      <div className="min-w-0 flex-1">
                        <p className="truncate text-sm font-medium">{i.title}</p>
                        <p className="truncate text-xs text-muted">
                          {i.top_hypothesis ? <>Top hypothesis: {i.top_hypothesis.title} · {i.top_hypothesis.confidence.toFixed(2)}</> : "Not reconstructed yet"}
                        </p>
                      </div>
                      {i.top_hypothesis && <Badge tone={i.top_hypothesis.is_benign ? "benign" : "malicious"}>{i.top_hypothesis.is_benign ? "benign" : "malicious"}</Badge>}
                      <Badge tone={i.priority === "critical" ? "critical" : i.priority === "high" ? "high" : "neutral"}>{i.priority}</Badge>
                      <span className="w-20 text-right text-xs text-muted">{fmtNum(i.n_events)} events</span>
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </Card>

          <Card>
            <CardHeader title="Threat distribution" description="Top-ranked hypothesis per investigation" />
            <CardBody>
              {threats.length === 0 ? <EmptyState title="No reconstructions yet" /> : (
                <ul className="space-y-2">
                  {threats.sort((a, b) => b.value - a.value).map((th) => (
                    <li key={th.name} className="text-sm">
                      <div className="mb-1 flex justify-between"><span className="truncate">{th.name}</span><span className="tabular-nums text-muted">{th.value}</span></div>
                      <div className="h-1.5 overflow-hidden rounded-full bg-elevated">
                        <div className="h-full rounded-full" style={{ width: `${(th.value / Math.max(...threats.map((x) => x.value))) * 100}%`, background: CHART_COLORS[0] }} />
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </CardBody>
          </Card>
        </div>
      )}
    </div>
  );
}
