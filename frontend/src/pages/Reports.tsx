import { Download, FileText, Plus } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { PageHeader } from "@/components/layout/AppShell";
import { RequireRole } from "@/components/layout/guards";
import { Button } from "@/components/ui/button";
import { Card, CardBody, CardHeader, EmptyState, ErrorState, Select, Spinner } from "@/components/ui/primitives";
import { Table, Td, Th, Tr } from "@/components/ui/table";
import { api, downloadFile, errorMessage } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import type { Investigation, Report } from "@/lib/types";
import { fmtBytes, fmtTime } from "@/lib/utils";

export default function ReportsPage() {
  const { data, error, loading, reload } = useApi<Report[]>("/reports");
  const { data: invs } = useApi<Investigation[]>("/investigations");
  const [target, setTarget] = useState("");
  const [busy, setBusy] = useState(false);
  const ready = (invs ?? []).filter((i) => i.last_reconstructed_at);

  async function generate() {
    setBusy(true);
    try {
      const { data: r } = await api.post<Report>(`/investigations/${target}/reports`);
      toast.success("Report generated");
      void reload();
      await downloadFile(r.download_url, r.file_name);
    } catch (e) { toast.error(errorMessage(e, "Report generation failed")); } finally { setBusy(false); }
  }

  return (
    <div>
      <PageHeader eyebrow="Output" title="Investigation reports"
        description="PDF reports with executive summary, evidence sources, anomaly findings, temporal reconstruction, hypothesis comparison, counterfactual results, reliability, threat intelligence, recommendations and limitations. Each file is hashed (SHA-256) for integrity." />
      <RequireRole role="analyst">
        <Card className="mb-4">
          <CardHeader title="Generate a report" icon={<FileText />} description="Only reconstructed investigations can be reported." />
          <CardBody className="flex flex-wrap items-center gap-3">
            <Select aria-label="Investigation" value={target} onChange={(e) => setTarget(e.target.value)} className="w-96">
              <option value="">Select an investigation…</option>
              {ready.map((i) => <option key={i.id} value={i.id}>#{i.id} {i.title}</option>)}
            </Select>
            <Button onClick={generate} disabled={!target} loading={busy}><Plus /> Generate PDF</Button>
          </CardBody>
        </Card>
      </RequireRole>
      <Card>
        {loading && !data ? <Spinner /> : error ? <ErrorState message={error} onRetry={reload} /> : !data?.length ? (
          <EmptyState icon={<FileText />} title="No reports yet" description="Generate a report from a reconstructed investigation." />
        ) : (
          <Table>
            <thead><tr><Th>Report</Th><Th>Investigation</Th><Th>Top hypothesis</Th><Th className="text-right">Size</Th><Th>SHA-256</Th><Th>Created</Th><Th /></tr></thead>
            <tbody>{data.map((r) => (
              <Tr key={r.id}>
                <Td className="text-sm font-medium">{r.title}</Td>
                <Td className="font-mono text-xs text-muted">#{r.investigation_id}</Td>
                <Td className="max-w-xs truncate text-xs text-muted">{String(r.content_summary.top_hypothesis ?? "—")}</Td>
                <Td className="text-right text-xs tabular-nums">{fmtBytes(r.size_bytes)}</Td>
                <Td className="font-mono text-[10px] text-faint" title={r.sha256}>{r.sha256.slice(0, 16)}…</Td>
                <Td className="text-xs text-muted">{fmtTime(r.created_at, false)}</Td>
                <Td><Button size="sm" variant="secondary" onClick={() => downloadFile(r.download_url, r.file_name).catch((e) => toast.error(errorMessage(e)))}><Download /> PDF</Button></Td>
              </Tr>))}
            </tbody>
          </Table>
        )}
      </Card>
    </div>
  );
}
