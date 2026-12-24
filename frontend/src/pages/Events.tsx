import { ArrowDownUp, FolderPlus, Search, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { EventDetailDrawer } from "@/components/EventDetail";
import { PageHeader } from "@/components/layout/AppShell";
import { RequireRole } from "@/components/layout/guards";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/overlay";
import { Badge, Card, EmptyState, ErrorState, Field, Input, Select, SeverityBadge, Spinner, Textarea } from "@/components/ui/primitives";
import { Pagination, Table, Td, Th, Tr } from "@/components/ui/table";
import { api, errorMessage } from "@/lib/api";
import { setCurrentInvestigation, useApi } from "@/lib/hooks";
import type { Dataset, Investigation, Page, SecurityEvent } from "@/lib/types";
import { fmtTime, humanize } from "@/lib/utils";

const FILTER_KEYS = ["q", "dataset_id", "severity", "event_type", "source", "user", "ip", "device", "anomalous"] as const;

export default function EventsPage() {
  const [params, setParams] = useSearchParams();
  const [page, setPage] = useState(1);
  const [sort, setSort] = useState<{ key: string; order: "asc" | "desc" }>({ key: "timestamp", order: "desc" });
  const [qInput, setQInput] = useState(params.get("q") ?? "");
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [detail, setDetail] = useState<number | null>(null);
  const [createOpen, setCreateOpen] = useState(false);

  const query = useMemo(() => {
    const p = new URLSearchParams();
    FILTER_KEYS.forEach((k) => { const v = params.get(k); if (v) p.set(k, v); });
    p.set("sort", sort.key);
    p.set("order", sort.order);
    p.set("page", String(page));
    p.set("page_size", "50");
    return p.toString();
  }, [params, sort, page]);

  const { data, error, loading, reload } = useApi<Page<SecurityEvent>>(`/events?${query}`, [query]);
  const { data: datasets } = useApi<Dataset[]>("/datasets");
  const { data: facets } = useApi<{ event_type: Record<string, number>; source: Record<string, number> }>(
    `/events/facets${params.get("dataset_id") ? `?dataset_id=${params.get("dataset_id")}` : ""}`, [params.get("dataset_id")]);

  useEffect(() => {
    setPage(1);
  }, [params]);

  function setFilter(k: string, v: string) {
    const next = new URLSearchParams(params);
    if (v) next.set(k, v); else next.delete(k);
    setParams(next);
  }
  const toggleSort = (key: string) => setSort((s) => ({ key, order: s.key === key && s.order === "desc" ? "asc" : "desc" }));
  const toggle = (id: number) => setSelected((s) => { const n = new Set(s); if (n.has(id)) n.delete(id); else n.add(id); return n; });
  const allOnPage = data?.items.every((e) => selected.has(e.id)) ?? false;
  const activeFilters = FILTER_KEYS.filter((k) => params.get(k));

  return (
    <div>
      <PageHeader eyebrow="Data" title="Security event explorer"
        description="Search, filter and inspect normalized events. Select events to open an investigation; every row links to its original record."
        actions={<RequireRole role="analyst">
          <Button disabled={!selected.size} onClick={() => setCreateOpen(true)}><FolderPlus /> Investigate {selected.size ? `(${selected.size})` : ""}</Button>
        </RequireRole>} />

      <Card className="mb-4 p-4">
        <form className="flex flex-wrap items-end gap-3" onSubmit={(e) => { e.preventDefault(); setFilter("q", qInput.trim()); }}>
          <div className="min-w-[240px] flex-1">
            <Field label="Search" htmlFor="q">
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-2.5 size-4 text-faint" />
                <Input id="q" className="pl-8" placeholder="User, host, IP, process, message…" value={qInput} onChange={(e) => setQInput(e.target.value)} />
              </div>
            </Field>
          </div>
          <Field label="Dataset" htmlFor="f-ds">
            <Select id="f-ds" value={params.get("dataset_id") ?? ""} onChange={(e) => setFilter("dataset_id", e.target.value)}>
              <option value="">All datasets</option>
              {datasets?.map((d) => <option key={d.id} value={d.id}>#{d.id} {d.name}</option>)}
            </Select>
          </Field>
          <Field label="Severity" htmlFor="f-sev">
            <Select id="f-sev" value={params.get("severity") ?? ""} onChange={(e) => setFilter("severity", e.target.value)}>
              <option value="">Any</option>
              {["critical", "high", "medium", "low", "info"].map((s) => <option key={s} value={s}>{s}</option>)}
            </Select>
          </Field>
          <Field label="Event type" htmlFor="f-type">
            <Select id="f-type" value={params.get("event_type") ?? ""} onChange={(e) => setFilter("event_type", e.target.value)}>
              <option value="">Any</option>
              {Object.keys(facets?.event_type ?? {}).sort().map((t) => <option key={t} value={t}>{humanize(t)}</option>)}
            </Select>
          </Field>
          <Field label="Source" htmlFor="f-src">
            <Select id="f-src" value={params.get("source") ?? ""} onChange={(e) => setFilter("source", e.target.value)}>
              <option value="">Any</option>
              {Object.keys(facets?.source ?? {}).sort().map((t) => <option key={t} value={t}>{t}</option>)}
            </Select>
          </Field>
          <Field label="Anomaly" htmlFor="f-anom">
            <Select id="f-anom" value={params.get("anomalous") ?? ""} onChange={(e) => setFilter("anomalous", e.target.value)}>
              <option value="">Any</option><option value="true">Anomalous</option><option value="false">Normal</option>
            </Select>
          </Field>
          <Field label="IP" htmlFor="f-ip"><Input id="f-ip" className="w-36" defaultValue={params.get("ip") ?? ""} onBlur={(e) => setFilter("ip", e.target.value.trim())} /></Field>
          <Field label="User" htmlFor="f-user"><Input id="f-user" className="w-36" defaultValue={params.get("user") ?? ""} onBlur={(e) => setFilter("user", e.target.value.trim())} /></Field>
          <Button type="submit" variant="secondary">Apply</Button>
        </form>
        {activeFilters.length > 0 && (
          <div className="mt-3 flex flex-wrap items-center gap-1.5">
            {activeFilters.map((k) => (
              <button key={k} onClick={() => setFilter(k, "")} className="flex items-center gap-1 rounded-md border border-line bg-elevated px-2 py-0.5 text-[11px] text-muted hover:text-ink">
                {k}: {params.get(k)} <X className="size-3" />
              </button>
            ))}
            <button className="text-[11px] text-accent hover:underline" onClick={() => { setParams(new URLSearchParams()); setQInput(""); }}>Clear all</button>
          </div>
        )}
      </Card>

      <Card>
        {loading && !data ? <Spinner /> : error ? <ErrorState message={error} onRetry={reload} /> : !data?.items.length ? (
          <EmptyState title="No events match" description="Adjust the filters or ingest data first." />
        ) : (
          <>
            <Table>
              <thead>
                <tr>
                  <Th className="w-8"><input type="checkbox" aria-label="Select all on page" checked={allOnPage}
                    onChange={() => setSelected((s) => { const n = new Set(s); data.items.forEach((e) => (allOnPage ? n.delete(e.id) : n.add(e.id))); return n; })} /></Th>
                  {[["timestamp", "Time"], ["severity", "Severity"], ["event_type", "Type"], ["source", "Source"], ["user", "User"]].map(([k, l]) => (
                    <Th key={k}><button className="flex items-center gap-1 uppercase hover:text-ink" onClick={() => toggleSort(k)}>{l}<ArrowDownUp className="size-3" />{sort.key === k && <span className="text-accent">{sort.order === "asc" ? "↑" : "↓"}</span>}</button></Th>
                  ))}
                  <Th>Device</Th><Th>Source → Destination</Th><Th>Detail</Th><Th className="text-right">Anomaly</Th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((e) => (
                  <Tr key={e.id} className="cursor-pointer" onClick={() => setDetail(e.id)} data-testid="event-row">
                    <Td onClick={(ev) => ev.stopPropagation()}><input type="checkbox" aria-label={`Select event ${e.id}`} checked={selected.has(e.id)} onChange={() => toggle(e.id)} /></Td>
                    <Td className="whitespace-nowrap font-mono text-[11px] text-muted">{fmtTime(e.timestamp).replace(" UTC", "")}{e.timestamp_quality !== "exact" && <span className="ml-1 text-medium" title={`timestamp ${e.timestamp_quality}`}>*</span>}</Td>
                    <Td><SeverityBadge severity={e.severity} /></Td>
                    <Td className="whitespace-nowrap text-xs">{humanize(e.event_type)}{e.is_duplicate && <Badge tone="medium" className="ml-1">dup</Badge>}</Td>
                    <Td className="text-xs text-muted">{e.source}</Td>
                    <Td className="text-xs">{e.user ?? <span className="text-faint">—</span>}</Td>
                    <Td className="text-xs">{e.device ?? <span className="text-faint">—</span>}</Td>
                    <Td className="whitespace-nowrap font-mono text-[11px] text-muted">{e.src_ip ?? "—"}{e.dst_ip && <> → {e.dst_ip}:{e.dst_port}</>}</Td>
                    <Td className="max-w-[260px] truncate text-xs text-muted">{e.process ?? e.file_path ?? e.message ?? ""}</Td>
                    <Td className="text-right">{e.anomaly_score != null ? (
                      <span className={`font-mono text-xs ${e.is_anomaly ? "text-high" : "text-faint"}`}>{e.anomaly_score.toFixed(2)}</span>) : <span className="text-faint">—</span>}</Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
            <Pagination page={data.page} pageSize={data.page_size} total={data.total} onPage={setPage} />
          </>
        )}
      </Card>
      <EventDetailDrawer eventId={detail} onClose={() => setDetail(null)} />
      <CreateInvestigationDialog open={createOpen} onOpenChange={setCreateOpen} eventIds={[...selected]} onCreated={() => setSelected(new Set())} />
    </div>
  );
}

export function CreateInvestigationDialog({ open, onOpenChange, eventIds, onCreated }: {
  open: boolean; onOpenChange: (o: boolean) => void; eventIds: number[]; onCreated?: (inv: Investigation) => void;
}) {
  const nav = useNavigate();
  const { data: existing } = useApi<Investigation[]>(open ? "/investigations" : null, [open]);
  const [mode, setMode] = useState<"new" | "existing">("new");
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [priority, setPriority] = useState("medium");
  const [target, setTarget] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit() {
    setBusy(true);
    try {
      let inv: Investigation;
      if (mode === "new") {
        inv = (await api.post<Investigation>("/investigations", { title, description, priority, event_ids: eventIds })).data;
        toast.success(`Investigation #${inv.id} created`);
      } else {
        await api.post(`/investigations/${target}/events`, { event_ids: eventIds });
        inv = (await api.get<Investigation>(`/investigations/${target}`)).data;
        toast.success(`Added ${eventIds.length} events to #${inv.id}`);
      }
      setCurrentInvestigation(inv.id);
      onOpenChange(false);
      onCreated?.(inv);
      nav(`/investigations/${inv.id}`);
    } catch (e) {
      toast.error(errorMessage(e, "Could not save investigation"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange} title="Investigate selected events" description={`${eventIds.length} event(s) selected`}
      footer={<>
        <Button variant="ghost" onClick={() => onOpenChange(false)}>Cancel</Button>
        <Button onClick={submit} loading={busy} disabled={mode === "new" ? title.trim().length < 3 : !target}>
          {mode === "new" ? "Create investigation" : "Add events"}
        </Button>
      </>}>
      <div className="space-y-4">
        <div className="flex gap-2">
          <Button size="sm" variant={mode === "new" ? "default" : "secondary"} onClick={() => setMode("new")}>New investigation</Button>
          <Button size="sm" variant={mode === "existing" ? "default" : "secondary"} onClick={() => setMode("existing")} disabled={!existing?.length}>Add to existing</Button>
        </div>
        {mode === "new" ? (
          <>
            <Field label="Title" htmlFor="inv-title"><Input id="inv-title" value={title} onChange={(e) => setTitle(e.target.value)} placeholder="e.g. Suspicious VPN access — bob.patel" /></Field>
            <Field label="Description" htmlFor="inv-desc"><Textarea id="inv-desc" rows={3} value={description} onChange={(e) => setDescription(e.target.value)} /></Field>
            <Field label="Priority" htmlFor="inv-prio">
              <Select id="inv-prio" value={priority} onChange={(e) => setPriority(e.target.value)} className="w-full">
                {["low", "medium", "high", "critical"].map((p) => <option key={p} value={p}>{p}</option>)}
              </Select>
            </Field>
          </>
        ) : (
          <Field label="Investigation" htmlFor="inv-target">
            <Select id="inv-target" value={target} onChange={(e) => setTarget(e.target.value)} className="w-full">
              <option value="">Select…</option>
              {existing?.map((i) => <option key={i.id} value={i.id}>#{i.id} {i.title}</option>)}
            </Select>
          </Field>
        )}
      </div>
    </Dialog>
  );
}
