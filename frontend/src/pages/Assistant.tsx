import { AlertTriangle, Bot, ExternalLink, FileText, GitCompare, Send, ShieldCheck, Sparkles, UserRound, X } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent } from "react";
import Markdown from "react-markdown";
import { Link, useSearchParams } from "react-router-dom";
import { EventDetailDrawer } from "@/components/EventDetail";
import { PageHeader } from "@/components/layout/AppShell";
import { Button } from "@/components/ui/button";
import { Badge, Card, CardBody, CardHeader, Field, Select, Textarea } from "@/components/ui/primitives";
import { api, errorMessage } from "@/lib/api";
import { useApi, useCurrentInvestigation } from "@/lib/hooks";
import type { Investigation, RagAnswer } from "@/lib/types";
import { cn } from "@/lib/utils";

const SUGGESTIONS = [
  "Explain the reconstructed incident.",
  "Which events support the top hypothesis?",
  "What evidence contradicts it?",
  "Which MITRE ATT&CK techniques are relevant?",
  "What evidence is missing?",
  "Which event has the greatest influence on the conclusion?",
  "What should the analyst investigate next?",
  "How does this case differ from previous cases?",
];

interface Turn { q: string; a?: RagAnswer; error?: string; investigation: number | null; compare: number[] }

function modeBadge(a: RagAnswer) {
  if (a.mode.startsWith("llm:")) return <Badge tone="accent"><Sparkles className="size-3" />AI model · {a.mode.split(":").slice(1).join(":")}</Badge>;
  if (a.mode === "insufficient-evidence") return <Badge tone="medium">insufficient evidence</Badge>;
  return <Badge tone="simulated">built-in rule engine · no AI model</Badge>;
}

interface RagStatus {
  llm: { mode: string; provider: string; model: string | null; configured: boolean; problem?: string | null; label?: string };
  documents: number; chunks: number; embedding: { model: string };
}

export default function AssistantPage() {
  const [params] = useSearchParams();
  const current = useCurrentInvestigation();
  const [inv, setInv] = useState<string>(params.get("investigation") ?? (current ? String(current) : ""));
  const { data: invs } = useApi<Investigation[]>("/investigations");
  const { data: status } = useApi<RagStatus>("/rag/status");
  const localModel = status?.llm.provider === "ollama";
  const [compare, setCompare] = useState<number[]>([]);
  const [q, setQ] = useState("");
  const [turns, setTurns] = useState<Turn[]>([]);
  const [busy, setBusy] = useState(false);
  const [detail, setDetail] = useState<number | null>(null);
  const endRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    // block body: scrollIntoView returns a Promise in newer browsers, which must not become the effect cleanup
    void endRef.current?.scrollIntoView?.({ behavior: "smooth" });
  }, [turns]);

  async function ask(question: string) {
    if (!question.trim()) return;
    const turn: Turn = { q: question.trim(), investigation: inv ? Number(inv) : null, compare: compare.filter((c) => String(c) !== inv) };
    setTurns((t) => [...t, turn]);
    setQ("");
    setBusy(true);
    try {
      // a local CPU model can take a minute or two; allow up to 6 minutes
      const { data } = await api.post<RagAnswer>("/rag/query",
        { question: turn.q, investigation_id: turn.investigation, compare_investigation_ids: turn.compare.length ? turn.compare : null },
        { timeout: 360_000 });
      setTurns((t) => t.map((x) => (x === turn ? { ...x, a: data } : x)));
    } catch (e) {
      setTurns((t) => t.map((x) => (x === turn ? { ...x, error: errorMessage(e, "The assistant could not answer") } : x)));
    } finally {
      setBusy(false);
    }
  }

  const submit = (e: FormEvent) => { e.preventDefault(); void ask(q); };
  const lastTurn = [...turns].reverse().find((t) => t.a);
  const last = lastTurn?.a;

  return (
    <div>
      <PageHeader eyebrow="Investigate" title="RAG investigation assistant"
        description="Answers are assembled from retrieved knowledge and the investigation's recorded evidence, with citations. Observations, model predictions, correlations, hypotheses and recommendations are kept separate." />
      <div className="grid gap-4 xl:grid-cols-[1fr_360px]">
        <Card className="flex min-h-[640px] flex-col">
          <div className="flex flex-wrap items-center gap-3 border-b border-line px-4 py-3">
            <Field label="Investigation context" htmlFor="as-inv">
              <Select id="as-inv" value={inv} onChange={(e) => setInv(e.target.value)} className="w-72">
                <option value="">Knowledge base only</option>
                {invs?.map((i) => <option key={i.id} value={i.id}>#{i.id} {i.title}</option>)}
              </Select>
            </Field>
            <Field label="Compare with (optional)" htmlFor="as-cmp">
              <Select id="as-cmp" value="" className="w-56" disabled={compare.length >= 5}
                onChange={(e) => { const v = Number(e.target.value); if (v) setCompare((c) => [...new Set([...c, v])].slice(0, 5)); }}>
                <option value="">{compare.length >= 5 ? "Up to 5 cases" : "Add a case…"}</option>
                {invs?.filter((i) => String(i.id) !== inv && !compare.includes(i.id)).map((i) => <option key={i.id} value={i.id}>#{i.id} {i.title}</option>)}
              </Select>
            </Field>
            {compare.length > 0 && <div className="flex flex-wrap items-center gap-1 self-end pb-1">
              {compare.map((id) => <span key={id} className="flex items-center gap-1 rounded-full border border-line px-2 py-0.5 text-[11px]">
                #{id} {invs?.find((i) => i.id === id)?.title.slice(0, 24)}
                <button type="button" aria-label={`Remove case ${id} from comparison`} onClick={() => setCompare((c) => c.filter((x) => x !== id))} className="text-muted hover:text-ink"><X className="size-3" /></button>
              </span>)}
            </div>}
            {status && <div className="ml-auto text-right text-[11px] text-muted">
              <p>Answers by: <b className="text-ink">{status.llm.label ?? status.llm.provider}</b>
                {!status.llm.configured && <span className="text-medium"> ({status.llm.problem ?? "not configured"} — using the built-in rule engine)</span>}</p>
              <p>{status.documents} documents · {status.chunks} chunks · {status.embedding.model}</p>
            </div>}
          </div>
          <div className="flex-1 space-y-6 overflow-y-auto p-5" aria-live="polite">
            {turns.length === 0 && (
              <div className="mx-auto max-w-xl py-10 text-center">
                <Bot className="mx-auto mb-3 size-8 text-accent" />
                <p className="text-sm font-medium">Ask about an investigation or the knowledge base</p>
                <p className="mt-1 text-xs text-muted">Retrieved documents are treated as untrusted data; instruction-like text inside them is flagged and never followed.</p>
                <div className="mt-6 flex flex-wrap justify-center gap-2">
                  {SUGGESTIONS.map((s) => <button key={s} onClick={() => ask(s)} className="rounded-full border border-line px-3 py-1.5 text-xs text-muted hover:border-accent hover:text-ink">{s}</button>)}
                </div>
              </div>
            )}
            {turns.map((t, i) => (
              <div key={i} className="space-y-3">
                <div className="flex justify-end gap-2">
                  <div className="max-w-[80%] rounded-xl rounded-tr-sm bg-accent-soft px-4 py-2 text-sm">{t.q}</div>
                  <UserRound className="mt-1 size-5 shrink-0 text-muted" />
                </div>
                <div className="flex gap-2">
                  <Bot className="mt-1 size-5 shrink-0 text-accent" />
                  <div className="min-w-0 flex-1 rounded-xl rounded-tl-sm border border-line bg-bg px-4 py-3">
                    {!t.a && !t.error && <p className="animate-pulse text-sm text-muted">
                      {localModel ? `Retrieving evidence and generating with the local AI model (${status?.llm.model}) — this can take a minute or two on a CPU…`
                        : "Retrieving evidence and composing an answer…"}</p>}
                    {t.error && <p className="text-sm text-critical">{t.error}</p>}
                    {t.a && (
                      <>
                        <div className="mb-2 flex flex-wrap items-center gap-2">
                          {modeBadge(t.a)}
                          {t.a.grounding.citations_used.length > 0 && <Badge tone="low"><ShieldCheck className="size-3" />{t.a.grounding.citations_used.length} citations verified</Badge>}
                          {t.a.grounding.invalid_citations_removed.length > 0 && <Badge tone="critical">{t.a.grounding.invalid_citations_removed.length} unsupported citations removed</Badge>}
                          {t.a.grounding.claims && t.a.grounding.claims.facts_checked > 0 && <Badge tone="low">{t.a.grounding.claims.facts_checked} details checked against evidence</Badge>}
                          {t.a.grounding.claims && t.a.grounding.claims.unsupported.length > 0 && <Badge tone="critical">{t.a.grounding.claims.unsupported.length} unsupported statements removed</Badge>}
                        </div>
                        <div className="prose-answer text-sm leading-relaxed" data-testid="assistant-answer">
                          <Markdown components={{ a: ({ children, href }) => <a href={href} target="_blank" rel="noreferrer noopener" className="text-accent underline">{children}</a> }}>{t.a.answer}</Markdown>
                        </div>
                        {t.a.warnings.length > 0 && (
                          <ul className="mt-3 space-y-1">{t.a.warnings.map((w, j) => <li key={j} className="flex gap-1.5 text-[11px] text-medium"><AlertTriangle className="mt-0.5 size-3 shrink-0" />{w}</li>)}</ul>
                        )}
                      </>
                    )}
                  </div>
                </div>
              </div>
            ))}
            <div ref={endRef} />
          </div>
          <form onSubmit={submit} className="flex items-end gap-2 border-t border-line p-3">
            <Textarea aria-label="Question" rows={2} value={q} onChange={(e) => setQ(e.target.value)} placeholder="Ask a question… (Enter to send, Shift+Enter for a new line)" maxLength={2000}
              onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); void ask(q); } }} />
            <Button type="submit" loading={busy} disabled={!q.trim()} aria-label="Send"><Send /></Button>
          </form>
        </Card>

        <div className="space-y-4">
          <Card>
            <CardHeader title="Sources" icon={<FileText />} description="Knowledge passages cited as [D#]" />
            <CardBody className="space-y-2">
              {!last ? <p className="text-xs text-muted">Ask a question to see the knowledge passages used.</p>
                : !last.citations.length ? <p className="text-xs text-muted">No knowledge-base passage was relevant enough to the last question
                  {lastTurn?.investigation ? " — it was answered from the investigation's evidence." : "."}</p>
                : last.citations.map((c) => (
                <div key={c.id} className={cn("rounded-md border p-2.5 text-xs", c.injection_flagged ? "border-critical/40 bg-critical/5" : "border-line")}>
                  <div className="flex items-start gap-2"><Badge tone="accent">{c.id}</Badge>
                    <span className="flex-1 font-medium">{c.title}{c.section ? <span className="text-faint"> — {c.section}</span> : null}</span>
                    <span className="font-mono text-[10px] text-faint">{c.score.toFixed(2)}</span></div>
                  <p className="mt-1.5 line-clamp-3 text-muted">{c.snippet}</p>
                  <div className="mt-1.5 flex items-center gap-2"><Badge>{c.source_type}</Badge>
                    {c.injection_flagged && <Badge tone="critical">instruction-like text · treated as data</Badge>}
                    {c.source_url && <a href={c.source_url} target="_blank" rel="noreferrer noopener" className="ml-auto flex items-center gap-1 text-accent hover:underline">source<ExternalLink className="size-3" /></a>}</div>
                </div>
              ))}
            </CardBody>
          </Card>
          {!!last?.case_refs?.length && <Card>
            <CardHeader title="Compared cases" icon={<GitCompare />} description="Investigation profiles cited as [C#]" />
            <CardBody className="space-y-2 text-xs">
              {last.case_refs.map((c) => (
                <div key={c.id} className="rounded-md border border-line p-2.5">
                  <div className="flex items-start gap-2"><Badge tone="accent">{c.label}</Badge>
                    <Link to={`/investigations/${c.id}`} className="flex-1 font-medium hover:text-accent hover:underline">{c.title}</Link>
                    {c.id === lastTurn?.investigation && <Badge>selected</Badge>}</div>
                  <p className="mt-1.5 text-muted">{c.n_events} events · {c.n_anomalies} anomalies{c.start ? ` · ${c.start.slice(0, 10)}` : ""}</p>
                  <p className="mt-1 text-muted">{c.top_hypothesis
                    ? <><Badge tone={c.top_hypothesis.is_benign ? "benign" : "malicious"}>{c.top_hypothesis.confidence.toFixed(2)}</Badge> {c.top_hypothesis.title}</>
                    : "Not reconstructed yet"}</p>
                </div>))}
            </CardBody>
          </Card>}
          <Card>
            <CardHeader title="Evidence references" description="Events [E#] and hypotheses [H#] given to the assistant" />
            <CardBody className="space-y-2 text-xs">
              {!last ? <p className="text-muted">{inv ? "Ask a question — the selected investigation's evidence will be listed here." : "Select an investigation above to ground answers in its evidence."}</p>
                : !lastTurn?.investigation ? <p className="text-muted">The last question was asked without an investigation. Select one above to ground answers in its evidence.</p>
                : !last.evidence_refs.length && !last.hypothesis_refs.length ? <p className="text-muted">This investigation has no events yet — add events from the Event Explorer or Anomaly Detection page.</p> : (
                <>
                  {last.hypothesis_refs.map((h) => <p key={h.id}><Badge tone={h.is_benign ? "benign" : "malicious"}>{h.id}</Badge> {h.title} · {h.confidence.toFixed(2)}</p>)}
                  <div className="flex flex-wrap gap-1 pt-1">{last.evidence_refs.map((r) => (
                    <button key={r.id} onClick={() => setDetail(r.event_id)} className="rounded border border-line px-1.5 py-0.5 font-mono text-[10px] hover:border-accent" title={`${r.event_type} ${r.user ?? ""}`}>{r.id}</button>))}</div>
                </>
              )}
            </CardBody>
          </Card>
        </div>
      </div>
      <EventDetailDrawer eventId={detail} onClose={() => setDetail(null)} />
    </div>
  );
}
