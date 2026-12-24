"""Cross-investigation comparison for the RAG assistant.

Each compared investigation is reduced to a factual profile computed from its stored records (event
counts, time span, entities, anomaly flags, top hypothesis, matched stages, ATT&CK techniques) and
cited as [C<investigation id>]. Differences and shared indicators are derived by set comparison; no
similarity is inferred beyond what the records show.
"""
from __future__ import annotations

import re
from collections import Counter
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.engine.entities import is_private_ip
from app.models import Hypothesis, Investigation, InvestigationEvent, SecurityEvent
from app.services.evidence_service import anomaly_map

MAX_COMPARED = 5          # investigations compared besides the selected one
PROFILE_EVENT_LIMIT = 20000

_MANY = r"(cases|investigations|incidents|the others|other ones|(case|investigation|incident)\s+#?\d+)"
COMPARISON = re.compile(
    # 'previous cases', 'other recent investigations', 'all the incidents' (plural: 'all events in this case' is not)
    r"\b(previous|prior|earlier|past|other|older|recent|last|all)\s+(\w+\s+){0,2}" + _MANY + r"\b|"
    # 'differs from investigation 3', 'compare this case with the others'
    r"\b(compar\w*|differ\w*|similar\w*|in common|overlap\w*|versus|vs\.?)\b[^?]*\b" + _MANY + r"\b|"
    r"\b(cases|investigations|incidents)\b[^?]*\b(compar\w*|differ\w*|similar\w*|in common|overlap\w*)|"
    r"\b(seen|happened|occurred)\s+(this|it|that)?\s*before\b", re.I)


# 'case 1', 'investigation #4', 'cases 1, 2 and 3', 'case 1 vs 2' -> investigation ids
CASE_NUMBERS = re.compile(r"\b(?:cases?|investigations?|incidents?)\s+#?(\d{1,9})"
                          r"((?:\s*(?:,|and|&|or|vs\.?|versus|with|to)\s*(?:case\s+|investigation\s+)?#?\d{1,9}\b)*)",
                          re.I)


def referenced_ids(question: str) -> list[int]:
    ids: list[int] = []
    for m in CASE_NUMBERS.finditer(question):
        ids += [int(m.group(1))] + [int(x) for x in re.findall(r"\d{1,9}", m.group(2))]
    return list(dict.fromkeys(ids))


def is_comparison(question: str) -> bool:
    """A question that asks how cases relate, e.g. 'How does this differ from previous cases?' or
    'Is case 1 similar to case 2?'."""
    return bool(COMPARISON.search(question)) or len(referenced_ids(question)) >= 2


def _top(counter: Counter, n: int = 5) -> list[str]:
    return [k for k, _ in counter.most_common(n)]


def case_profile(db: Session, inv: Investigation) -> dict[str, Any]:
    rows = list(db.scalars(select(SecurityEvent)
                           .join(InvestigationEvent, InvestigationEvent.event_id == SecurityEvent.id)
                           .where(InvestigationEvent.investigation_id == inv.id)
                           .order_by(SecurityEvent.timestamp).limit(PROFILE_EVENT_LIMIT)))
    types, users, devices, ext_ips = Counter(), Counter(), Counter(), Counter()
    for e in rows:
        types[e.event_type] += 1
        if e.user_name:
            users[e.user_name] += 1
        if e.device:
            devices[e.device] += 1
        for ip in (e.src_ip, e.dst_ip):
            if ip and is_private_ip(ip) is False:
                ext_ips[ip] += 1
    amap = anomaly_map(db, [e.id for e in rows])
    stamps = [e.timestamp for e in rows if e.timestamp]
    hyps = list(db.scalars(select(Hypothesis).where(Hypothesis.investigation_id == inv.id)
                           .order_by(Hypothesis.rank).limit(3)))
    top = hyps[0] if hyps else None
    stages = [s for s, info in ((top.stage_assignments or {}) if top else {}).items() if info.get("score", 0) > 0.15]
    return {
        "id": inv.id, "label": f"C{inv.id}", "title": inv.title, "status": inv.status, "priority": inv.priority,
        "created_at": inv.created_at.isoformat() if inv.created_at else None,
        "n_events": len(rows),
        "start": min(stamps).isoformat(timespec="seconds") if stamps else None,
        "end": max(stamps).isoformat(timespec="seconds") if stamps else None,
        "duration_hours": round((max(stamps) - min(stamps)).total_seconds() / 3600, 1) if len(stamps) > 1 else 0.0,
        "event_types": dict(types.most_common(6)),
        "users": _top(users), "devices": _top(devices), "external_ips": _top(ext_ips),
        "all_users": set(users), "all_devices": set(devices), "all_external_ips": set(ext_ips),
        "n_anomalies": sum(1 for a in amap.values() if a.is_anomaly),
        "reconstructed": top is not None,
        "top_hypothesis": None if top is None else {
            "title": top.title, "template_key": top.template_key, "confidence": round(top.confidence, 2),
            "is_benign": top.is_benign_explanation,
            "n_contradicting": sum(1 for x in top.evidence if x.role == "contradicting")},
        "alternatives": [{"title": h.title, "confidence": round(h.confidence, 2)} for h in hyps[1:3]],
        "stages": stages,
        "techniques": sorted({f"{t['id']} {t['name']}" for h in hyps[:1] for t in h.mitre_techniques}),
    }


def resolve_cases(db: Session, selected: Investigation | None, question: str,
                  compare_ids: list[int] | None) -> tuple[Investigation | None, list[Investigation], list[int]]:
    """(base case, cases compared with it, case numbers not found).

    Case numbers named in the question ('is case 1 similar to case 2?') take precedence: the base is the
    selected investigation when it is among them (or only one number is named), else the first named case.
    Explicit ``compare_ids`` are added. With no case named or listed, a comparison question compares the base
    with the most recent other investigations (those created before it first)."""
    named = referenced_ids(question)
    wanted = list(dict.fromkeys(named + list(compare_ids or [])))
    found = {i.id: i for i in db.scalars(select(Investigation).where(Investigation.id.in_(wanted or [-1])))}
    missing = [i for i in wanted if i not in found]
    named_found = [i for i in named if i in found]
    base = selected
    if named_found and not (selected and (selected.id in named_found or len(named_found) == 1)):
        base = found[named_found[0]]
    others = [found[i] for i in wanted if i in found and (base is None or i != base.id)][:MAX_COMPARED]
    if others or (named_found and not is_comparison(question)):
        return base, others, missing
    if not is_comparison(question) and not compare_ids:
        return base, [], missing
    stmt = select(Investigation).order_by(Investigation.created_at.desc(), Investigation.id.desc())
    if base is None:
        recent = list(db.scalars(stmt.limit(MAX_COMPARED + 1)))
        return (recent[0] if recent else None), recent[1:], missing
    pool = list(db.scalars(stmt.where(Investigation.id != base.id).limit(50)))
    earlier = [i for i in pool if base.created_at and i.created_at and i.created_at <= base.created_at]
    later = [i for i in pool if i not in earlier]
    return base, (earlier + later)[:MAX_COMPARED], missing


def _hyp(p: dict[str, Any]) -> str:
    t = p["top_hypothesis"]
    if not t:
        return "not reconstructed"
    return f"{t['title']} ({t['confidence']:.2f}, {'benign' if t['is_benign'] else 'malicious'})"


def differences(base: dict[str, Any], other: dict[str, Any]) -> list[str]:
    """Factual differences between two profiles; every sentence cites both cases."""
    a, b = base["label"], other["label"]
    out: list[str] = []
    ta, tb = base["top_hypothesis"], other["top_hypothesis"]
    if not ta or not tb:
        missing = [p["label"] for p in (base, other) if not p["top_hypothesis"]]
        out.append(f"{' and '.join(f'[{m}]' for m in missing)} not reconstructed yet, so hypotheses cannot be compared.")
    elif ta["template_key"] != tb["template_key"]:
        out.append(f"Different top explanation: **{ta['title']}** in [{a}] vs **{tb['title']}** in [{b}]"
                   + (" — one benign, one malicious." if ta["is_benign"] != tb["is_benign"] else "."))
    elif ta["title"] == tb["title"]:
        out.append(f"Same top explanation (**{ta['title']}**) in [{a}] and [{b}]; confidence "
                   f"{ta['confidence']:.2f} vs {tb['confidence']:.2f}.")
    else:
        out.append(f"Same kind of top explanation, different subject: **{ta['title']}** ({ta['confidence']:.2f}) in "
                   f"[{a}] vs **{tb['title']}** ({tb['confidence']:.2f}) in [{b}].")
    sa, sb = set(base["stages"]), set(other["stages"])
    if sa - sb:
        out.append(f"Stages only in [{a}]: {', '.join(sorted(s.replace('_', ' ') for s in sa - sb))}.")
    if sb - sa:
        out.append(f"Stages only in [{b}]: {', '.join(sorted(s.replace('_', ' ') for s in sb - sa))}.")
    xa, xb = set(base["techniques"]), set(other["techniques"])
    if xa != xb and (xa or xb):
        only_a, only_b = sorted(xa - xb), sorted(xb - xa)
        parts = ([f"only in [{a}]: {', '.join(only_a)}"] if only_a else []) + \
                ([f"only in [{b}]: {', '.join(only_b)}"] if only_b else [])
        out.append("ATT&CK techniques " + "; ".join(parts) + ".")
    ea, eb = set(base["event_types"]), set(other["event_types"])
    if ea ^ eb:
        out.append(f"Event types: {', '.join(sorted(ea - eb)) or 'none'} only in [{a}]; "
                   f"{', '.join(sorted(eb - ea)) or 'none'} only in [{b}].")
    out.append(f"Scale: {base['n_events']} events over {base['duration_hours']} h with {base['n_anomalies']} anomaly "
               f"flag(s) in [{a}] vs {other['n_events']} events over {other['duration_hours']} h with "
               f"{other['n_anomalies']} in [{b}].")
    overlap = [(kind, sorted(base[key] & other[key])) for kind, key in
               (("accounts", "all_users"), ("hosts", "all_devices"), ("external IPs", "all_external_ips"))]
    shared = [(k, v) for k, v in overlap if v]
    if shared:
        not_shared = [k for k, v in overlap if not v]
        out.append("Shared indicators (same values in both — worth checking for a common actor or recurring "
                   "activity): " + "; ".join(f"{k}: {', '.join(v[:5])}" for k, v in shared) + f" [{a}] [{b}]"
                   + (f"; no shared {' or '.join(not_shared)}." if not_shared else "."))
    else:
        out.append(f"No account, host or external IP appears in both [{a}] and [{b}].")
    return out


def comparison_markdown(base: dict[str, Any] | None, others: list[dict[str, Any]]) -> list[str]:
    profiles = ([base] if base else []) + others
    lines = ["### Case comparison", "",
             "| Case | Events | Time span | Anomalies | Top hypothesis | Techniques |",
             "|---|---|---|---|---|---|"]
    for p in profiles:
        span = f"{p['start'][:16]} → {p['end'][:16]}" if p["start"] else "—"
        tech = ", ".join(t.split(" ")[0] for t in p["techniques"][:4]) or "—"
        mark = " (base)" if base and p is base else ""
        lines.append(f"| [{p['label']}] {p['title'][:40]}{mark} | {p['n_events']} | {span} | {p['n_anomalies']} | "
                     f"{_hyp(p)} | {tech} |")
    lines.append("")
    if base:
        for o in others:
            lines.append(f"**[{base['label']}] vs [{o['label']}] {o['title'][:60]}**")
            lines += [f"- {d}" for d in differences(base, o)]
            lines.append("")
    elif len(others) > 1:
        ref = others[0]
        lines.append(f"_No investigation is selected; compared against the most recent case [{ref['label']}]._")
        lines.append("")
        for o in others[1:]:
            lines.append(f"**[{ref['label']}] vs [{o['label']}] {o['title'][:60]}**")
            lines += [f"- {d}" for d in differences(ref, o)]
            lines.append("")
    lines.append("- Comparisons are computed from each case's stored records and unconfirmed hypotheses; shared "
                 "indicators show overlap, not proof that the cases are related.")
    lines.append("")
    return lines


def profile_block(p: dict[str, Any]) -> str:
    """Compact text of a profile for the AI model prompt."""
    return (f"title: {p['title']}\nstatus: {p['status']}\nevents: {p['n_events']} from {p['start']} to {p['end']}\n"
            f"event_types: {', '.join(f'{k}={v}' for k, v in p['event_types'].items())}\n"
            f"anomaly_flags: {p['n_anomalies']}\ntop_hypothesis: {_hyp(p)}\n"
            f"stages: {', '.join(p['stages']) or 'none'}\ntechniques: {', '.join(p['techniques']) or 'none'}\n"
            f"accounts: {', '.join(p['users']) or 'none'}\nhosts: {', '.join(p['devices']) or 'none'}\n"
            f"external_ips: {', '.join(p['external_ips']) or 'none'}")


def serialize_profile(p: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in p.items() if not k.startswith("all_")}
