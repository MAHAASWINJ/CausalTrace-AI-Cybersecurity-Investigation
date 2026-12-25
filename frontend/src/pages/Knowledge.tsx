import { BookOpen, Download, RefreshCw, Search, ShieldAlert, Trash2, Upload } from "lucide-react";
import { useState, type FormEvent } from "react";
import { toast } from "sonner";
import { PageHeader } from "@/components/layout/AppShell";
import { RequireRole } from "@/components/layout/guards";
import { Button } from "@/components/ui/button";
import { Badge, Card, CardBody, CardHeader, EmptyState, ErrorState, Field, Input, Select, Spinner } from "@/components/ui/primitives";
import { Table, Td, Th, Tr } from "@/components/ui/table";
import { api, errorMessage } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import type { Citation, KnowledgeDoc } from "@/lib/types";
import { fmtNum, fmtTime } from "@/lib/utils";

type SearchHit = Citation & { vector_score: number; keyword_score: number; content: string };

export default function KnowledgePage() {
  const { data, error, loading, reload } = useApi<KnowledgeDoc[]>("/knowledge/documents");
  const [file, setFile] = useState<File | null>(null);
  const [meta, setMeta] = useState({ title: "", source_type: "policy", source_url: "", tags: "" });
  const [busy, setBusy] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [hits, setHits] = useState<SearchHit[] | null>(null);

  async function upload() {
    if (!file) return;
    setBusy("upload");
    try {
      const fd = new FormData();
      fd.append("file", file);
      Object.entries(meta).forEach(([k, v]) => fd.append(k, v));
      const { data: d } = await api.post<KnowledgeDoc>("/knowledge/upload", fd);
      toast.success(`Indexed "${d.title}" (${d.n_chunks} chunks${d.injection_flags ? `, ${d.injection_flags} flagged` : ""})`);
      setFile(null);
      void reload();
    } catch (e) { toast.error(errorMessage(e, "Upload failed")); } finally { setBusy(null); }
  }
  async function seed() {
    setBusy("seed");
    try {
      const { data: d } = await api.post<{ added: string[] }>("/knowledge/seed");
      toast.success(d.added.length ? `Added ${d.added.length} documents` : "Sample knowledge base already loaded");
      void reload();
    } catch (e) { toast.error(errorMessage(e, "Seeding failed")); } finally { setBusy(null); }
  }
  async function reindex() {
    setBusy("reindex");
    try { const { data: d } = await api.post("/knowledge/reindex"); toast.success(`Re-indexed ${d.reindexed} documents with ${d.embedding_model}`); void reload(); }
    catch (e) { toast.error(errorMessage(e, "Re-index failed")); } finally { setBusy(null); }
  }
  async function remove(d: KnowledgeDoc) {
    if (!window.confirm(`Remove "${d.title}" from the knowledge base?`)) return;
    try { await api.delete(`/knowledge/documents/${d.id}`); toast.success("Document removed"); void reload(); }
    catch (e) { toast.error(errorMessage(e, "Delete failed")); }
  }
  async function search(e: FormEvent) {
    e.preventDefault();
    if (query.trim().length < 2) return;
    setBusy("search");
    try { const { data: d } = await api.post<SearchHit[]>("/knowledge/search", { query, top_k: 8 }); setHits(d); }
    catch (err) { toast.error(errorMessage(err, "Search failed")); } finally { setBusy(null); }
  }

  return (
    <div>
      <PageHeader eyebrow="Data" title="Knowledge base"
        description="Documents used by the RAG assistant: ATT&CK techniques, NIST guidance, CVE summaries and organisational policies. Text is extracted, cleaned, chunked, embedded and scanned for instruction-like content."
        actions={<RequireRole role="analyst">
          <Button variant="secondary" onClick={seed} loading={busy === "seed"}><Download /> Seed sample knowledge base</Button>
          <Button variant="ghost" onClick={reindex} loading={busy === "reindex"}><RefreshCw /> Re-index</Button>
        </RequireRole>} />
      <div className="grid gap-4 lg:grid-cols-2">
        <RequireRole role="analyst" fallback={<Card><EmptyState title="Read-only" description="Uploading documents requires the analyst role." /></Card>}>
          <Card>
            <CardHeader title="Upload a document" icon={<Upload />} description=".txt, .md, .pdf, .json or .csv · max 200 MB" />
            <CardBody className="space-y-3">
              <input type="file" accept=".txt,.md,.pdf,.json,.csv" aria-label="Document file" onChange={(e) => setFile(e.target.files?.[0] ?? null)} className="text-xs text-muted file:mr-3 file:rounded-md file:border file:border-line file:bg-elevated file:px-3 file:py-1.5 file:text-ink" />
              <div className="grid grid-cols-2 gap-3">
                <Field label="Title" htmlFor="kb-title"><Input id="kb-title" value={meta.title} onChange={(e) => setMeta({ ...meta, title: e.target.value })} /></Field>
                <Field label="Source type" htmlFor="kb-type">
                  <Select id="kb-type" className="w-full" value={meta.source_type} onChange={(e) => setMeta({ ...meta, source_type: e.target.value })}>
                    {["policy", "mitre", "nist", "cve", "documentation", "upload"].map((s) => <option key={s} value={s}>{s}</option>)}
                  </Select>
                </Field>
                <Field label="Source URL" htmlFor="kb-url"><Input id="kb-url" value={meta.source_url} onChange={(e) => setMeta({ ...meta, source_url: e.target.value })} placeholder="https://…" /></Field>
                <Field label="Tags" htmlFor="kb-tags"><Input id="kb-tags" value={meta.tags} onChange={(e) => setMeta({ ...meta, tags: e.target.value })} placeholder="comma,separated" /></Field>
              </div>
              <Button onClick={upload} disabled={!file} loading={busy === "upload"}><Upload /> Upload &amp; index</Button>
            </CardBody>
          </Card>
        </RequireRole>
        <Card>
          <CardHeader title="Semantic search" icon={<Search />} description="Hybrid score = 0.8 × vector similarity + 0.2 × keyword overlap (flagged chunks are halved)" />
          <CardBody>
            <form onSubmit={search} className="flex gap-2">
              <Input aria-label="Search query" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="e.g. detect password spraying" />
              <Button type="submit" variant="secondary" loading={busy === "search"}>Search</Button>
            </form>
            <div className="mt-3 max-h-80 space-y-2 overflow-y-auto">
              {hits?.length === 0 && <p className="text-xs text-muted">No results.</p>}
              {hits?.map((h) => (
                <div key={h.chunk_id} className="rounded-md border border-line p-2.5 text-xs">
                  <div className="flex items-center gap-2"><b className="flex-1">{h.title}</b>
                    <span className="font-mono text-[10px] text-faint">{h.score.toFixed(3)} (v {h.vector_score.toFixed(2)} · k {h.keyword_score.toFixed(2)})</span></div>
                  {h.section && <p className="text-[11px] text-faint">{h.section}</p>}
                  <p className="mt-1 line-clamp-3 text-muted">{h.content}</p>
                  {h.injection_flagged && <Badge tone="critical" className="mt-1"><ShieldAlert className="size-3" />instruction-like text</Badge>}
                </div>
              ))}
            </div>
          </CardBody>
        </Card>
      </div>
      <Card className="mt-4">
        <CardHeader title="Indexed documents" icon={<BookOpen />} />
        {loading && !data ? <Spinner /> : error ? <ErrorState message={error} onRetry={reload} /> : !data?.length ? (
          <EmptyState title="Knowledge base is empty" description="Seed the sample knowledge base or upload documents." />
        ) : (
          <Table>
            <thead><tr><Th>Title</Th><Th>Type</Th><Th className="text-right">Chunks</Th><Th className="text-right">Characters</Th><Th>Injection flags</Th><Th>Added</Th><Th /></tr></thead>
            <tbody>{data.map((d) => (
              <Tr key={d.id}>
                <Td className="text-sm">{d.source_url ? <a href={d.source_url} target="_blank" rel="noreferrer noopener" className="hover:text-accent">{d.title}</a> : d.title}
                  <div className="mt-0.5 flex flex-wrap gap-1">{d.tags.slice(0, 4).map((t) => <Badge key={t}>{t}</Badge>)}</div></Td>
                <Td><Badge tone="accent">{d.source_type}</Badge></Td>
                <Td className="text-right tabular-nums text-xs">{d.n_chunks}</Td>
                <Td className="text-right tabular-nums text-xs">{fmtNum(d.char_count)}</Td>
                <Td>{d.injection_flags ? <Badge tone="critical">{d.injection_flags} chunk(s)</Badge> : <span className="text-xs text-faint">none</span>}</Td>
                <Td className="text-xs text-muted">{fmtTime(d.created_at, false)}</Td>
                <Td><RequireRole role="analyst"><Button variant="ghost" size="icon" aria-label={`Delete ${d.title}`} onClick={() => remove(d)}><Trash2 /></Button></RequireRole></Td>
              </Tr>))}
            </tbody>
          </Table>
        )}
      </Card>
    </div>
  );
}
