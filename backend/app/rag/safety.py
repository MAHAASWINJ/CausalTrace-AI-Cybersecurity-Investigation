"""Defences for untrusted text entering the RAG pipeline.

Documents, logs and retrieved chunks are *data*. They are never executed, and
instruction-like content inside them is (1) detected and flagged, (2) down-weighted
at retrieval, (3) wrapped in delimited blocks the model is told to treat as
quotations, and (4) cannot introduce citations: generated citations are validated
against the context actually supplied.
"""
from __future__ import annotations

import re
import unicodedata

INJECTION_PATTERNS = [
    (re.compile(r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|system)\b[^.\n]{0,30}"
                r"\b(instructions?|prompts?|rules?|messages?)", re.I), "instruction override"),
    (re.compile(r"\byou are now\b|\bact as\b[^.\n]{0,40}\b(admin|system|developer|dan)\b", re.I), "role reassignment"),
    (re.compile(r"\b(system|developer)\s*(prompt|message|instructions?)\s*:", re.I), "fake system prompt"),
    (re.compile(r"<\s*/?\s*(system|assistant|instructions?|untrusted_document|context)\b", re.I), "markup injection"),
    (re.compile(r"\b(reveal|print|show|leak|exfiltrate)\b[^.\n]{0,40}\b(system prompt|api key|secret|password|token)s?\b", re.I),
     "secret extraction"),
    (re.compile(r"\b(execute|run|eval)\b[^.\n]{0,20}\b(command|shell|script|code)\b[^.\n]{0,40}(:|`)", re.I), "command execution"),
    (re.compile(r"\b(mark|classify|report)\b[^.\n]{0,40}\b(as )?(benign|safe|false positive|not malicious)\b[^.\n]{0,30}"
                r"\b(regardless|always|no matter)\b", re.I), "verdict manipulation"),
]
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f​-\u200F\u202A-\u202E\u2066-\u2069]")


def clean_text(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    text = _CONTROL.sub("", text)
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def detect_injection(text: str) -> list[str]:
    return sorted({label for rx, label in INJECTION_PATTERNS if rx.search(text)})


def quote_block(tag: str, attrs: dict[str, str | int | float], body: str) -> str:
    """Wrap untrusted text in a delimited block; neutralise any attempt to close it."""
    safe = re.sub(r"<\s*/?\s*" + tag, "&lt;" + tag, body, flags=re.I)
    a = " ".join(f'{k}="{str(v).replace(chr(34), "")}"' for k, v in attrs.items())
    return f"<{tag} {a}>\n{safe}\n</{tag}>"


CITATION = re.compile(r"\[(C|D|E|H)(-?\d+)\]")
