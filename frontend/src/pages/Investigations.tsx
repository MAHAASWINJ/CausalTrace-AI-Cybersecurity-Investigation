import { FolderPlus, FolderSearch } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { PageHeader } from "@/components/layout/AppShell";
import { RequireRole } from "@/components/layout/guards";
import { Button } from "@/components/ui/button";
import { Badge, Card, EmptyState, ErrorState, Meter, Select, Spinner } from "@/components/ui/primitives";
import { Table, Td, Th, Tr } from "@/components/ui/table";
import { setCurrentInvestigation, useApi } from "@/lib/hooks";
import type { Investigation } from "@/lib/types";
import { fmtNum, fmtTime } from "@/lib/utils";
import { CreateInvestigationDialog } from "./Events";

export default function InvestigationsPage() {
  const [status, setStatus] = useState("");
  const { data, error, loading, reload } = useApi<Investigation[]>(`/investigations${status ? `?status=${status}` : ""}`, [status]);
  const [params] = useSearchParams();
  const select = params.get("select");
  const nav = useNavigate();
  const [open, setOpen] = useState(false);

  const openInv = (i: Investigation) => {
    setCurrentInvestigation(i.id);
    nav(`/investigations/${i.id}${select ? `/${select}` : ""}`);
  };

  return (
    <div>
      <PageHeader eyebrow="Investigate" title="Investigations"
        description={select ? "Choose the investigation to open." : "Cases group the evidence you are reconstructing. Each keeps its events, graph, hypotheses, experiments and reports."}
        actions={<>
          <Select aria-label="Filter by status" value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">All statuses</option>
            {["open", "in_progress", "closed", "archived"].map((s) => <option key={s} value={s}>{s.replace("_", " ")}</option>)}
          </Select>
          <RequireRole role="analyst"><Button onClick={() => setOpen(true)}><FolderPlus /> New investigation</Button></RequireRole>
        </>} />
      {select && <p className="mb-4 rounded-md border border-accent/30 bg-accent/5 px-3 py-2 text-sm text-muted">Select an investigation to open its <b className="text-ink">{select}</b> view.</p>}
      <Card>
        {loading && !data ? <Spinner /> : error ? <ErrorState message={error} onRetry={reload} /> : !data?.length ? (
          <EmptyState icon={<FolderSearch />} title="No investigations yet" description="Select suspicious events in the Event Explorer or Anomaly Detection pages, or create an empty case."
            action={<Button asChild variant="secondary"><Link to="/anomalies">Review anomalies</Link></Button>} />
        ) : (
          <Table>
            <thead><tr><Th>ID</Th><Th>Title</Th><Th>Status</Th><Th>Priority</Th><Th className="text-right">Events</Th><Th>Top hypothesis</Th><Th>Confidence</Th><Th>Updated</Th></tr></thead>
            <tbody>
              {data.map((i) => {
                const top = i.summary?.top_hypothesis;
                return (
                  <Tr key={i.id} className="cursor-pointer" onClick={() => openInv(i)}>
                    <Td className="font-mono text-xs text-faint">#{i.id}</Td>
                    <Td className="font-medium">{i.title}</Td>
                    <Td><Badge tone={i.status === "closed" || i.status === "archived" ? "neutral" : "accent"}>{i.status.replace("_", " ")}</Badge></Td>
                    <Td><Badge tone={i.priority === "critical" ? "critical" : i.priority === "high" ? "high" : i.priority === "medium" ? "medium" : "neutral"}>{i.priority}</Badge></Td>
                    <Td className="text-right tabular-nums">{fmtNum(i.n_events)}</Td>
                    <Td className="max-w-xs truncate text-xs">{top ? <><Badge tone={top.is_benign ? "benign" : "malicious"} className="mr-1.5">{top.is_benign ? "benign" : "malicious"}</Badge>{top.title}</> : <span className="text-faint">not reconstructed</span>}</Td>
                    <Td className="w-32">{top ? <><span className="text-xs tabular-nums">{top.confidence.toFixed(2)}</span><Meter value={top.confidence} color={top.is_benign ? "var(--color-benign)" : "var(--color-malicious)"} /></> : null}</Td>
                    <Td className="text-xs text-muted">{fmtTime(i.updated_at, false)}</Td>
                  </Tr>
                );
              })}
            </tbody>
          </Table>
        )}
      </Card>
      <CreateInvestigationDialog open={open} onOpenChange={setOpen} eventIds={[]} />
    </div>
  );
}
