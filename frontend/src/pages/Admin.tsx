import { Activity, Cpu, Database, ScrollText, Users } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { PageHeader } from "@/components/layout/AppShell";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/overlay";
import { Badge, Card, CardBody, CardHeader, EmptyState, ErrorState, Input, Select, Spinner, Stat } from "@/components/ui/primitives";
import { Pagination, Table, Td, Th, Tr } from "@/components/ui/table";
import { api, errorMessage } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { useApi } from "@/lib/hooks";
import type { ModelVersion, User } from "@/lib/types";
import { fmtNum, fmtTime } from "@/lib/utils";

interface System {
  uptime_seconds: number; python: string; database: { dialect: string; ok: boolean }; cache: { backend: string; ok: boolean };
  counts: Record<string, number>; models: ModelVersion[];
  knowledge_base: { documents: number; chunks: number; embedding_model: string; flagged_chunks: number };
  jobs?: { waiting: number; running: number; active_workers: number; embedded_worker: boolean };
  llm: { provider: string; model: string | null; configured: boolean; mode: string; problem?: string | null };
}
interface AuditItem { id: number; user_email: string | null; action: string; resource_type: string | null; resource_id: string | null; status: string; details: Record<string, unknown>; ip_address: string | null; created_at: string }

export default function AdminPage() {
  const { user: me } = useAuth();
  const { data: sys, error: sysErr, reload: reloadSys } = useApi<System>("/admin/system");
  const { data: users, reload: reloadUsers } = useApi<User[]>("/admin/users");
  const [page, setPage] = useState(1);
  const [action, setAction] = useState("");
  const [status, setStatus] = useState("");
  const q = `/admin/audit-logs?page=${page}&page_size=25${action ? `&action=${encodeURIComponent(action)}` : ""}${status ? `&status=${status}` : ""}`;
  const { data: logs, loading: logsLoading } = useApi<{ items: AuditItem[]; total: number; page: number; page_size: number }>(q, [q]);

  async function updateUser(u: User, patch: Partial<User>) {
    try { await api.patch(`/admin/users/${u.id}`, patch); toast.success(`Updated ${u.email}`); void reloadUsers(); }
    catch (e) { toast.error(errorMessage(e, "Update failed")); }
  }

  return (
    <div>
      <PageHeader eyebrow="Administration" title="Administration" description="Users and roles, audit trail, models, knowledge base and system health." />
      {sysErr ? <ErrorState message={sysErr} onRetry={reloadSys} /> : !sys ? <Spinner /> : (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
          <Card><CardBody><Stat label="Database" value={<span className="flex items-center gap-2"><span className={`size-2 rounded-full ${sys.database.ok ? "bg-low" : "bg-critical"}`} />{sys.database.dialect}</span>} hint={`${fmtNum(sys.counts.events)} events · ${fmtNum(sys.counts.datasets)} datasets`} /></CardBody></Card>
          <Card><CardBody><Stat label="Cache / rate limiting" value={<span className="flex items-center gap-2"><span className={`size-2 rounded-full ${sys.cache.ok ? "bg-low" : "bg-critical"}`} />{sys.cache.backend}</span>} hint={`uptime ${Math.floor(sys.uptime_seconds / 3600)}h ${Math.floor((sys.uptime_seconds % 3600) / 60)}m · Python ${sys.python}`} /></CardBody></Card>
          <Card><CardBody><Stat label="Knowledge base" value={`${sys.knowledge_base.documents} docs`} hint={`${fmtNum(sys.knowledge_base.chunks)} chunks · ${sys.knowledge_base.flagged_chunks} flagged · ${sys.knowledge_base.embedding_model}`} /></CardBody></Card>
          <Card><CardBody><Stat label="Answer generator" value={sys.llm.provider === "builtin" ? "built-in rules" : sys.llm.provider} hint={sys.llm.provider === "builtin" ? "rule-based, no AI model" : `${sys.llm.model}${sys.llm.configured ? "" : ` — ${sys.llm.problem ?? "not configured"}`}`} /></CardBody></Card>
        </div>
      )}
      {sys?.jobs && <p className="mt-3 text-xs text-muted">Background jobs: {sys.jobs.waiting} waiting, {sys.jobs.running} running · {sys.jobs.embedded_worker ? "run inside the API process" : "run by separate workers"}</p>}
      <Tabs defaultValue="users" className="mt-6">
        <TabsList>
          <TabsTrigger value="users"><span className="flex items-center gap-1.5"><Users className="size-3.5" />Users</span></TabsTrigger>
          <TabsTrigger value="audit"><span className="flex items-center gap-1.5"><ScrollText className="size-3.5" />Audit log</span></TabsTrigger>
          <TabsTrigger value="models"><span className="flex items-center gap-1.5"><Cpu className="size-3.5" />Models</span></TabsTrigger>
          <TabsTrigger value="stats"><span className="flex items-center gap-1.5"><Database className="size-3.5" />Statistics</span></TabsTrigger>
        </TabsList>
        <TabsContent value="users" className="mt-4">
          <Card>
            {!users ? <Spinner /> : (
              <Table>
                <thead><tr><Th>User</Th><Th>Role</Th><Th>Status</Th><Th>Last login</Th><Th>Created</Th></tr></thead>
                <tbody>{users.map((u) => (
                  <Tr key={u.id}>
                    <Td><p className="text-sm">{u.full_name || "—"}</p><p className="text-xs text-muted">{u.email}</p></Td>
                    <Td><Select aria-label={`Role for ${u.email}`} value={u.role} disabled={u.id === me?.id} onChange={(e) => updateUser(u, { role: e.target.value as User["role"] })}>
                      <option value="viewer">viewer</option><option value="analyst">analyst</option><option value="admin">admin</option></Select></Td>
                    <Td><button disabled={u.id === me?.id} onClick={() => updateUser(u, { is_active: !u.is_active })} className="disabled:opacity-50">
                      <Badge tone={u.is_active ? "low" : "neutral"}>{u.is_active ? "active" : "disabled"}</Badge></button></Td>
                    <Td className="text-xs text-muted">{fmtTime(u.last_login_at, false)}</Td>
                    <Td className="text-xs text-muted">{fmtTime(u.created_at, false)}</Td>
                  </Tr>))}</tbody>
              </Table>
            )}
          </Card>
        </TabsContent>
        <TabsContent value="audit" className="mt-4">
          <Card>
            <div className="flex flex-wrap gap-3 border-b border-line p-3">
              <Input aria-label="Action prefix" className="w-56" placeholder="Action prefix, e.g. auth." value={action} onChange={(e) => { setAction(e.target.value); setPage(1); }} />
              <Select aria-label="Status" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }}>
                <option value="">Any status</option><option value="success">success</option><option value="failure">failure</option>
              </Select>
            </div>
            {logsLoading && !logs ? <Spinner /> : !logs?.items.length ? <EmptyState icon={<Activity />} title="No audit entries" /> : (
              <>
                <Table>
                  <thead><tr><Th>Time</Th><Th>User</Th><Th>Action</Th><Th>Resource</Th><Th>Status</Th><Th>IP</Th><Th>Details</Th></tr></thead>
                  <tbody>{logs.items.map((a) => (
                    <Tr key={a.id}>
                      <Td className="whitespace-nowrap font-mono text-[11px] text-muted">{fmtTime(a.created_at).replace(" UTC", "")}</Td>
                      <Td className="text-xs">{a.user_email ?? <span className="text-faint">anonymous</span>}</Td>
                      <Td className="font-mono text-xs">{a.action}</Td>
                      <Td className="text-xs text-muted">{a.resource_type ? `${a.resource_type}:${a.resource_id}` : "—"}</Td>
                      <Td><Badge tone={a.status === "success" ? "low" : "critical"}>{a.status}</Badge></Td>
                      <Td className="font-mono text-[11px] text-muted">{a.ip_address ?? "—"}</Td>
                      <Td className="max-w-xs truncate font-mono text-[10px] text-faint">{JSON.stringify(a.details)}</Td>
                    </Tr>))}</tbody>
                </Table>
                <Pagination page={logs.page} pageSize={logs.page_size} total={logs.total} onPage={setPage} />
              </>
            )}
          </Card>
        </TabsContent>
        <TabsContent value="models" className="mt-4">
          <Card>
            {!sys?.models.length ? <EmptyState title="No models trained" /> : (
              <Table>
                <thead><tr><Th>Model</Th><Th>Status</Th><Th>Parameters</Th><Th className="text-right">Training events</Th><Th className="text-right">Train time</Th><Th>Created</Th></tr></thead>
                <tbody>{sys.models.map((m) => (
                  <Tr key={m.id}>
                    <Td className="text-sm">{m.name} <span className="text-muted">{m.version}</span></Td>
                    <Td>{m.is_active ? <Badge tone="low">active</Badge> : <Badge>inactive</Badge>}</Td>
                    <Td className="font-mono text-[10px] text-muted">{Object.entries(m.params).map(([k, v]) => `${k}=${String(v)}`).join(" ")}</Td>
                    <Td className="text-right text-xs tabular-nums">{fmtNum(m.n_training_samples)}</Td>
                    <Td className="text-right text-xs tabular-nums">{m.training_seconds.toFixed(2)} s</Td>
                    <Td className="text-xs text-muted">{fmtTime(m.created_at, false)}</Td>
                  </Tr>))}</tbody>
              </Table>
            )}
          </Card>
        </TabsContent>
        <TabsContent value="stats" className="mt-4">
          <Card>
            <CardHeader title="Record counts" />
            <CardBody className="grid grid-cols-2 gap-6 md:grid-cols-5">
              {Object.entries(sys?.counts ?? {}).map(([k, v]) => <Stat key={k} label={k.replace("_", " ")} value={fmtNum(v)} />)}
            </CardBody>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}
