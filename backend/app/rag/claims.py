"""Checks the concrete facts in a generated answer against the evidence the generator was given.

Citation validation only shows that a cited record exists. This module also checks what a sentence says:
addresses, accounts, hosts, programs, CVE and ATT&CK numbers must occur in the supplied material, and in the
records the sentence cites. It cannot judge reasoning or wording, only such checkable facts.
"""
from __future__ import annotations

import re
from typing import Any

from app.rag.safety import CITATION

FACTS = {
    "address": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "vulnerability": re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I),
    "technique": re.compile(r"\bT\d{4}(?:\.\d{3})?\b"),
    "program": re.compile(r"\b[\w\-]+\.(?:exe|dll|ps1|bat|vbs|sh)\b", re.I),
    "account": re.compile(r"\b[a-z][a-z\-]+\.[a-zäöüß\-]{2,}\d*\b(?!\.)"),
    "host": re.compile(r"\b(?:ws|srv|dc|adm|vpn|db|host|pc)-?[a-z]*-?\d{1,4}\b", re.I),
}
# "e.g", file names and web domains look like first.last account names
NOT_ACCOUNT = re.compile(r"^(e\.g|i\.e)$|\.(exe|dll|ps1|bat|vbs|sh|docx?|xlsx?|pdf|txt|csv|zip|com|org|net|gov|io|md|json|log)$", re.I)
CERTAINTY = re.compile(r"\b(is|was|has been|have been|we have|it is)\s+(definitely|certainly|proven|confirmed|conclusively)\b", re.I)
NEGATED = re.compile(r"\b(not|never|un)\s*-?\s*(been\s+)?(definitely|certainly|proven|confirmed|conclusively)\b", re.I)


def facts(text: str) -> list[tuple[str, str]]:
    out = []
    for kind, rx in FACTS.items():
        for m in rx.finditer(CITATION.sub(" ", text)):
            value = m.group(0)
            if kind == "account" and NOT_ACCOUNT.search(value):
                continue
            out.append((kind, value.lower()))
    return list(dict.fromkeys(out))


def _contains(material: str, value: str) -> bool:
    return re.search(rf"(?<![\w.]){re.escape(value)}(?![\w])", material) is not None


def check_claims(answer: str, sources: dict[str, str], question: str = "") -> tuple[str, dict[str, Any]]:
    """Remove sentences that state facts found nowhere in ``sources`` (citation id -> text) and report facts
    that the sentence's own citations do not contain."""
    texts = {k: v.lower() for k, v in sources.items()}
    everything = "\n".join(texts.values()) + "\n" + question.lower()
    unsupported: list[dict[str, str]] = []
    miscited: list[dict[str, Any]] = []
    checked = 0
    lines = []
    for line in answer.split("\n"):
        kept = []
        for sentence in re.split(r"(?<=[.!?])\s+(?=[A-Z*\[])", line):
            found = facts(sentence)
            checked += len(found)
            wrong = [v for _, v in found if not _contains(everything, v)]
            if wrong:
                unsupported.append({"facts": ", ".join(wrong), "sentence": sentence.strip()[:300]})
                continue
            cited = [f"{m.group(1)}{m.group(2)}" for m in CITATION.finditer(sentence)]
            if cited:
                own = "\n".join(texts.get(c, "") for c in cited)
                elsewhere = [v for _, v in found if not _contains(own, v)]
                if elsewhere:
                    miscited.append({"facts": ", ".join(elsewhere), "citations": cited})
            kept.append(sentence)
        if kept or not line.strip():
            lines.append(" ".join(kept))
    text = re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()
    overclaims = [s.strip()[:300] for s in re.split(r"(?<=[.!?])\s+|\n", text) if CERTAINTY.search(s) and not NEGATED.search(s)]
    return text, {"facts_checked": checked, "unsupported": unsupported, "miscited": miscited, "overclaims": overclaims}
