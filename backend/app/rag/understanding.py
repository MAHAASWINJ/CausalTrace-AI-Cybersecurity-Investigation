"""What is a question about? Used by the rule engine and to pick the evidence shown to an AI model.

Keywords catch questions that use the expected terms. With the semantic embedding model, a question is also
compared with example questions per topic, so that "was anything smuggled out?" is recognised as a question
about data exfiltration although it shares no keyword with it. With the lexical fallback embedder only the
keywords are used.
"""
from __future__ import annotations

from functools import lru_cache

from app.rag.embeddings import cosine, get_embedder

EXAMPLES: dict[str, dict[str, tuple[str, ...]]] = {
    "concept": {
        "data exfiltration": ("Was any data stolen?", "Did files leave the company?", "How much information was sent outside?",
                              "Where did the stolen documents go?", "Was something uploaded to an external server?"),
        "credential access": ("How did the attacker get in?", "Whose account was compromised?", "Were passwords guessed?",
                              "What was the entry point?", "Which user was targeted first?"),
        "privilege escalation": ("Did anyone gain administrator rights?", "Were permissions raised?",
                                 "Did the account get more power than it should have?"),
        "lateral movement": ("Which other machines were reached?", "Did the intruder hop to further systems?",
                             "How far did the attack spread inside the network?"),
        "malicious execution": ("Was malware run?", "Which suspicious program was started?",
                                "What code was launched on the workstation?"),
        "ransomware": ("Were files encrypted?", "Were backups destroyed?", "Is our data being held hostage?",
                       "Were documents scrambled or made unreadable?"),
        "persistence": ("Did the attacker create a new account?", "Did they leave a way to come back?",
                        "Is there a backdoor user?"),
        "defense evasion": ("Were logs deleted?", "Was the antivirus switched off?", "Did someone cover their tracks?"),
        "insider activity": ("Was this done by one of our own employees?", "Did a staff member take documents home?",
                             "Was a USB stick used to copy files?"),
    },
    "intent": {
        "contradict": ("What speaks against this explanation?", "Is there evidence that does not fit?",
                       "Could we be wrong about this?"),
        "missing": ("What information do we still lack?", "Which logs are we missing?", "What have we not seen?"),
        "mitre": ("Which ATT&CK techniques apply?", "How would MITRE classify this?"),
        "influence": ("Which records matter most for the conclusion?", "What is the strongest piece of evidence?"),
        "next": ("What should we do now?", "How do we contain this?", "Which steps do you suggest?"),
        "why": ("Why do you think so?", "What makes you believe this?", "How did you reach this conclusion?"),
        "overview": ("What happened?", "Summarise the case.", "Give me the short version.", "Tell me the story of this incident."),
    },
}
MIN_SIMILARITY = 0.45   # cosine to the closest example
MARGIN = 0.08           # further topics count only when they are almost as close as the best one


def semantic() -> bool:
    return not get_embedder().name.startswith("hashing")


@lru_cache(maxsize=1)
def _examples(model: str) -> dict[str, list[tuple[str, list[float]]]]:
    out = {}
    for group, topics in EXAMPLES.items():
        pairs = [(topic, text) for topic, texts in topics.items() for text in texts]
        out[group] = list(zip([t for t, _ in pairs], get_embedder().embed([x for _, x in pairs]), strict=True))
    return out


@lru_cache(maxsize=256)
def _similar(question: str, group: str, model: str) -> tuple[str, ...]:
    q = get_embedder().embed([question])[0]
    best: dict[str, float] = {}
    for topic, vector in _examples(model)[group]:
        best[topic] = max(best.get(topic, 0.0), cosine(q, vector))
    top = max(best.values())
    return tuple(t for t, s in sorted(best.items(), key=lambda x: -x[1]) if s >= max(MIN_SIMILARITY, top - MARGIN))


def similar_topics(question: str, group: str) -> tuple[str, ...]:
    """Topics of ``group`` whose example questions mean about the same as ``question``, closest first."""
    return _similar(question.strip()[:500], group, get_embedder().name) if semantic() and question.strip() else ()
