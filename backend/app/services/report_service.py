"""PDF investigation reports (ReportLab).

Every section is generated from persisted investigation results. Hypotheses are
labelled as unconfirmed and counterfactual results as simulations.
"""
from __future__ import annotations

import hashlib
import re
from collections import Counter
from datetime import UTC, datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models import (
    CounterfactualExperiment,
    Dataset,
    EvidenceReliability,
    Hypothesis,
    Investigation,
    InvestigationReport,
    User,
)
from app.services.evidence_service import anomaly_map
from app.services.investigation_service import investigation_events
from app.services.rag_service import RECOMMENDATIONS, retrieve

NAVY = colors.HexColor("#0B1B33")
ACCENT = colors.HexColor("#2F6FDE")
MUTED = colors.HexColor("#5B6B82")
GRID = colors.HexColor("#C9D3E3")


def _styles():
    ss = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("t", parent=ss["Title"], textColor=NAVY, fontSize=20, leading=24, alignment=TA_LEFT),
        "h1": ParagraphStyle("h1", parent=ss["Heading1"], textColor=NAVY, fontSize=14, spaceBefore=10, spaceAfter=4),
        "h2": ParagraphStyle("h2", parent=ss["Heading2"], textColor=ACCENT, fontSize=11, spaceBefore=6, spaceAfter=2),
        "body": ParagraphStyle("b", parent=ss["BodyText"], fontSize=9, leading=12),
        "small": ParagraphStyle("s", parent=ss["BodyText"], fontSize=7.5, leading=9.5, textColor=MUTED),
        "cell": ParagraphStyle("c", parent=ss["BodyText"], fontSize=7.5, leading=9),
        "note": ParagraphStyle("n", parent=ss["BodyText"], fontSize=8, leading=10.5, textColor=colors.HexColor("#7A4B00"),
                               backColor=colors.HexColor("#FFF6E0"), borderPadding=4),
    }


def _p(text: str, style) -> Paragraph:
    return Paragraph(escape(str(text)), style)


def _table(rows: list[list], widths: list[float], st) -> Table:
    data = [[_p(c, st["cell"]) if not isinstance(c, Paragraph) else c for c in r] for r in rows]
    t = Table(data, colWidths=widths, repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.25, GRID), ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F3F6FB")]),
        ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3),
    ]))
    return t


def generate_report(db: Session, inv: Investigation, user: User) -> InvestigationReport:
    st = _styles()
    events = investigation_events(db, inv)
    amap = anomaly_map(db, [e.id for e in events])
    hyps = list(db.scalars(select(Hypothesis).where(Hypothesis.investigation_id == inv.id).order_by(Hypothesis.rank)))
    rel = list(db.scalars(select(EvidenceReliability).where(EvidenceReliability.investigation_id == inv.id)))
    cfs = list(db.scalars(select(CounterfactualExperiment).where(CounterfactualExperiment.investigation_id == inv.id)
                          .order_by(CounterfactualExperiment.id.desc()).limit(6)))
    datasets = {d.id: d for d in db.scalars(select(Dataset).where(Dataset.id.in_({e.dataset_id for e in events} or {-1})))}
    now = datetime.now(UTC)
    story: list = []
    W = 180 * mm

    story += [_p("CausalTrace AI — Investigation Report", st["title"]),
              _p(f"{inv.title}  ·  Investigation #{inv.id}  ·  Generated {now:%Y-%m-%d %H:%M} UTC by {user.email}",
                 st["small"]), Spacer(1, 4 * mm),
              _p("This report is generated from recorded evidence and model outputs. Hypotheses are unconfirmed "
                 "explanations ranked by a transparent scoring model; correlation and temporal order are not proof of "
                 "causation; counterfactual results are simulations.", st["note"]), Spacer(1, 3 * mm)]

    top = hyps[0] if hyps else None
    story.append(_p("1. Executive summary", st["h1"]))
    n_anom = sum(1 for a in amap.values() if a.is_anomaly)
    if top:
        story.append(_p(
            f"{len(events)} events from {len(datasets)} dataset(s) were reconstructed into {len(hyps)} competing "
            f"hypotheses. The highest-ranked explanation is '{top.title}' with confidence {top.confidence:.2f} "
            f"(90% reliability-bootstrap interval {top.ci_low:.2f}–{top.ci_high:.2f}); it is a "
            f"{'benign' if top.is_benign_explanation else 'malicious'} explanation. {n_anom} of the events were flagged "
            f"by the anomaly model.", st["body"]))
        alt = next((h for h in hyps[1:] if h.is_benign_explanation != top.is_benign_explanation), None)
        if alt:
            story.append(_p(f"The strongest competing {'benign' if alt.is_benign_explanation else 'malicious'} explanation is "
                            f"'{alt.title}' (confidence {alt.confidence:.2f}).", st["body"]))
    else:
        story.append(_p(f"{len(events)} events are attached; reconstruction has not been run, so no hypotheses exist.",
                        st["body"]))

    story.append(_p("2. Incident overview", st["h1"]))
    ts = [e.timestamp for e in events if e.timestamp]
    story.append(_table([
        ["Field", "Value"], ["Status / priority", f"{inv.status} / {inv.priority}"],
        ["Description", inv.description or "—"],
        ["Time span", f"{min(ts):%Y-%m-%d %H:%M:%S} — {max(ts):%Y-%m-%d %H:%M:%S} UTC" if ts else "—"],
        ["Users", ", ".join(sorted({e.user_name for e in events if e.user_name}))[:400] or "—"],
        ["Devices", ", ".join(sorted({e.device for e in events if e.device}))[:400] or "—"],
        ["Last reconstruction", f"{inv.last_reconstructed_at:%Y-%m-%d %H:%M} UTC" if inv.last_reconstructed_at else "—"],
    ], [40 * mm, W - 40 * mm], st))

    story.append(_p("3. Evidence sources", st["h1"]))
    src = Counter(e.source for e in events)
    rows = [["Dataset", "Records", "Origin", "SHA-256"]]
    for d in datasets.values():
        rows.append([f"#{d.id} {d.name}", str(d.record_count), d.source_type, (d.file_sha256 or "generated")[:20]])
    story.append(_table(rows, [60 * mm, 20 * mm, 30 * mm, 70 * mm], st))
    story.append(Spacer(1, 2 * mm))
    story.append(_p("Records by source: " + ", ".join(f"{k}: {v}" for k, v in src.most_common()), st["body"]))

    story.append(_p("4. Anomaly findings", st["h1"]))
    top_a = sorted(((e, amap[e.id]) for e in events if e.id in amap), key=lambda x: -x[1].score)[:12]
    if top_a:
        rows = [["Event", "Type", "Score", "Risk", "Explanation"]]
        for e, a in top_a:
            rows.append([f"#{e.id}", e.event_type, f"{a.score:.2f}", a.risk_level, a.explanation[:220]])
        story.append(_table(rows, [14 * mm, 28 * mm, 13 * mm, 15 * mm, W - 70 * mm], st))
        story.append(_p("Scores come from an Isolation Forest; they indicate statistical unusualness, not maliciousness.",
                        st["small"]))
    else:
        story.append(_p("No anomaly scores are available for these events (run detection first).", st["body"]))

    story.append(_p("5. Temporal reconstruction", st["h1"]))
    if top:
        ids = {x.event_id for x in top.evidence if x.role == "supporting"}
        stage_of = {eid: s for s, info in (top.stage_assignments or {}).items() for eid in info.get("event_ids", [])}
        chain = [e for e in events if e.id in ids]
        rows = [["Time (UTC)", "Event", "Stage", "Summary"]]
        for e in chain[:40]:
            rows.append([e.timestamp.strftime("%m-%d %H:%M:%S") if e.timestamp else "?", f"#{e.id} {e.event_type}",
                         stage_of.get(e.id, ""), " ".join(filter(None, [e.user_name, e.device, e.src_ip,
                                                                       (e.process or "")[:50]]))])
        story.append(_table(rows, [24 * mm, 38 * mm, 32 * mm, W - 94 * mm], st))
        if len(chain) > 40:
            story.append(_p(f"… {len(chain) - 40} further supporting events omitted.", st["small"]))
        ca = (top.causal_assessment or {}).get("statement")
        if ca:
            story.append(_p("Evidence level of stage transitions: " + ca, st["body"]))

    story.append(PageBreak())
    story.append(_p("6. Hypothesis comparison", st["h1"]))
    if hyps:
        rows = [["#", "Hypothesis", "Type", "Conf.", "Interval", "Coverage", "Contra.", "Temporal"]]
        for h in hyps[:12]:
            rows.append([str(h.rank), h.title, "benign" if h.is_benign_explanation else "malicious",
                         f"{h.confidence:.2f}", f"{h.ci_low:.2f}–{h.ci_high:.2f}", f"{h.coverage:.2f}",
                         f"{h.contradiction_score:.2f}", f"{h.temporal_consistency:.2f}"])
        story.append(_table(rows, [7 * mm, 63 * mm, 18 * mm, 13 * mm, 22 * mm, 18 * mm, 16 * mm, 18 * mm], st))
        for h in hyps[:3]:
            story.append(_p(f"[H{h.rank}] {h.title}", st["h2"]))
            for r in h.reasoning[:8]:
                story.append(_p("• " + r, st["small"]))
            if h.missing_evidence:
                story.append(_p("Missing evidence: " + "; ".join(m["hint"] for m in h.missing_evidence), st["small"]))

    story.append(_p("7. Counterfactual analysis (simulated)", st["h1"]))
    if cfs:
        for c in cfs:
            story.append(_p(f"{c.experiment_type.replace('_', ' ').title()} — {c.created_at:%Y-%m-%d %H:%M}: {c.summary}",
                            st["body"]))
    else:
        story.append(_p("No counterfactual experiments were run for this investigation.", st["body"]))

    story.append(_p("8. Evidence reliability", st["h1"]))
    if rel:
        mean = sum(r.overall for r in rel) / len(rel)
        conflicts = [r for r in rel if r.contradictions]
        story.append(_p(f"Mean reliability {mean:.2f} across {len(rel)} records (formula v{rel[0].formula_version}); "
                        f"{len(conflicts)} record(s) involved in cross-source conflicts; "
                        f"{sum(1 for r in rel if r.duplicate_factor == 0)} duplicate(s) carry no independent weight.",
                        st["body"]))
        if conflicts:
            rows = [["Event", "Reliability", "Conflict"]]
            for r in conflicts[:12]:
                rows.append([f"#{r.event_id}", f"{r.overall:.2f}",
                             "; ".join(c["detail"] for c in r.contradictions[:2])[:260]])
            story.append(_table(rows, [16 * mm, 20 * mm, W - 36 * mm], st))

    story.append(_p("9. Relevant threat intelligence", st["h1"]))
    if top:
        q = top.title + " " + " ".join(t["id"] + " " + t["name"] for t in top.mitre_techniques)
        hits = retrieve(db, q, top_k=4)
        for t in top.mitre_techniques:
            story.append(_p(f"{t['id']} {t['name']} ({t['tactic']}) — {t['url']}", st["body"]))
        for i, h in enumerate(hits, start=1):
            story.append(_p(f"[D{i}] {h.title}{' — ' + h.section if h.section else ''}: "
                            f"{re.sub(r'\\s+', ' ', h.content)[:300]}…", st["small"]))
        story.append(_p("Technique mappings are possibilities suggested by the hypothesis template, not attributions.",
                        st["small"]))

    story.append(_p("10. Recommendations", st["h1"]))
    recs = RECOMMENDATIONS.get(top.template_key, []) if top else []
    recs += [f"Collect: {m['hint']}" for m in (top.missing_evidence if top else [])][:3]
    for r in recs or ["Run reconstruction to obtain recommendations."]:
        story.append(_p("• " + r, st["body"]))

    story.append(_p("11. Limitations and uncertainty", st["h1"]))
    for lim in [
        "Confidence values are outputs of a documented scoring model with hand-set weights; they are not calibrated "
        "probabilities of compromise.",
        "Hypothesis templates encode known attack and benign patterns; activity outside these templates is not explained.",
        "Associational links come from observational statistics over the available history and do not establish causation.",
        "Missing telemetry lowers coverage; absence of evidence is reported, not interpreted as evidence of absence.",
        "Analyst review is required before any containment or disciplinary action.",
    ]:
        story.append(_p("• " + lim, st["body"]))

    settings = get_settings()
    fname = f"investigation-{inv.id}-{now:%Y%m%dT%H%M%S}.pdf"
    path = settings.report_dir / fname

    def _footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(MUTED)
        canvas.drawString(15 * mm, 10 * mm, f"CausalTrace AI · Investigation #{inv.id} · CONFIDENTIAL")
        canvas.drawRightString(195 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    SimpleDocTemplate(str(path), pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=15 * mm,
                      bottomMargin=18 * mm, title=f"CausalTrace report — {inv.title}", author="CausalTrace AI"
                      ).build(story, onFirstPage=_footer, onLaterPages=_footer)
    data = path.read_bytes()
    rep = InvestigationReport(
        investigation_id=inv.id, title=f"Investigation report — {inv.title}"[:255], file_name=fname,
        sha256=hashlib.sha256(data).hexdigest(), size_bytes=len(data), generated_by=user.id,
        content_summary={"n_events": len(events), "n_hypotheses": len(hyps), "top_hypothesis": top.title if top else None,
                         "n_counterfactuals": len(cfs), "sections": 11},
    )
    db.add(rep)
    db.commit()
    return rep
