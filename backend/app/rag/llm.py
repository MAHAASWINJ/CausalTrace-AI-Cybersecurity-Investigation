"""Configurable answer generators.

``builtin``    rule-based composer in rag_service; no AI model and no network calls. Its answers
               are labelled ``builtin-rules`` so they are never mistaken for model output.
``ollama``     a local open-source model served by Ollama (default qwen2.5:1.5b, Apache-2.0).
               Free, unlimited, private, no API key; runs on CPU (slow on small machines).
``anthropic``  Claude via the official ``anthropic`` SDK (requires ANTHROPIC_API_KEY).
``openai``     any OpenAI-compatible Chat Completions endpoint (requires OPENAI_API_KEY).

API keys come only from environment variables.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass

import httpx

from app.core.config import get_settings

logger = logging.getLogger("causaltrace.llm")

BUILTIN_MODE = "builtin-rules"


class LLMUnavailable(RuntimeError):
    pass


@dataclass
class LLMResult:
    text: str
    provider: str
    model: str
    stop_reason: str | None = None
    input_tokens: int | None = None
    output_tokens: int | None = None


def _ollama_ready() -> tuple[bool, str | None]:
    s = get_settings()
    try:
        r = httpx.get(f"{s.ollama_base_url.rstrip('/')}/api/tags", timeout=2.0)
        r.raise_for_status()
    except httpx.HTTPError:
        return False, "Ollama is not running"
    names = {m.get("name", "") for m in r.json().get("models", [])}
    if s.ollama_model not in names and f"{s.ollama_model}:latest" not in names:
        return False, f"model {s.ollama_model} is not pulled (ollama pull {s.ollama_model})"
    return True, None


def provider_status() -> dict:
    s = get_settings()
    p = s.llm_provider
    problem = None
    if p == "builtin":
        configured, model = True, None
    elif p == "ollama":
        configured, problem = _ollama_ready()
        model = s.ollama_model
    elif p == "anthropic":
        configured, model = bool(s.anthropic_api_key), s.llm_model
    else:
        configured, model = bool(s.openai_api_key), s.llm_model
    return {"provider": p, "model": model, "configured": configured, "problem": problem,
            "mode": BUILTIN_MODE if p == "builtin" else f"llm:{p}",
            "label": "Built-in rule engine (no AI model)" if p == "builtin" else f"AI model · {p} · {model}"}


def generate(system: str, user: str) -> LLMResult:
    p = get_settings().llm_provider
    if p == "ollama":
        return _ollama(system, user)
    if p == "anthropic":
        return _anthropic(system, user)
    if p == "openai":
        return _openai(system, user)
    raise LLMUnavailable("no AI model is configured (built-in rule engine)")


def _ollama(system: str, user: str) -> LLMResult:
    s = get_settings()
    try:
        r = httpx.post(
            f"{s.ollama_base_url.rstrip('/')}/api/chat",
            json={"model": s.ollama_model, "stream": False,
                  "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
                  "options": {"temperature": 0.2, "num_ctx": s.ollama_num_ctx, "num_predict": 450}},
            timeout=s.ollama_timeout_seconds,
        )
        r.raise_for_status()
    except httpx.TimeoutException as exc:
        raise LLMUnavailable("the local model took too long to answer") from exc
    except httpx.HTTPError as exc:
        raise LLMUnavailable(f"local model (Ollama) unavailable: {type(exc).__name__}") from exc
    data = r.json()
    return LLMResult((data.get("message") or {}).get("content", ""), "ollama", data.get("model", s.ollama_model),
                     data.get("done_reason"), data.get("prompt_eval_count"), data.get("eval_count"))


def _anthropic(system: str, user: str) -> LLMResult:
    s = get_settings()
    if not s.anthropic_api_key:
        raise LLMUnavailable("ANTHROPIC_API_KEY is not set")
    import anthropic

    client = anthropic.Anthropic(api_key=s.anthropic_api_key, timeout=s.llm_timeout_seconds, max_retries=2)
    try:
        resp = client.beta.messages.create(
            model=s.llm_model,
            max_tokens=s.llm_max_tokens,
            system=system,
            messages=[{"role": "user", "content": user}],
            output_config={"effort": s.llm_effort},
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
        )
    except anthropic.AuthenticationError as exc:
        raise LLMUnavailable("Anthropic authentication failed; check ANTHROPIC_API_KEY") from exc
    except anthropic.RateLimitError as exc:
        raise LLMUnavailable("Anthropic rate limit reached; retry shortly") from exc
    except anthropic.APIStatusError as exc:
        raise LLMUnavailable(f"Anthropic API error {exc.status_code}") from exc
    except anthropic.APIConnectionError as exc:
        raise LLMUnavailable("Could not reach the Anthropic API") from exc
    if resp.stop_reason == "refusal":
        raise LLMUnavailable("The model declined this request")
    text = "".join(b.text for b in resp.content if getattr(b, "type", None) == "text")
    return LLMResult(text, "anthropic", resp.model, resp.stop_reason,
                     getattr(resp.usage, "input_tokens", None), getattr(resp.usage, "output_tokens", None))


def _openai(system: str, user: str) -> LLMResult:
    s = get_settings()
    if not s.openai_api_key:
        raise LLMUnavailable("OPENAI_API_KEY is not set")
    try:
        r = httpx.post(
            f"{s.openai_base_url.rstrip('/')}/chat/completions",
            headers={"Authorization": f"Bearer {s.openai_api_key}"},
            json={"model": s.llm_model, "max_tokens": min(s.llm_max_tokens, 4096),
                  "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]},
            timeout=s.llm_timeout_seconds,
        )
        r.raise_for_status()
    except httpx.HTTPError as exc:
        raise LLMUnavailable(f"OpenAI-compatible endpoint error: {type(exc).__name__}") from exc
    data = r.json()
    choice = data["choices"][0]
    usage = data.get("usage", {})
    return LLMResult(choice["message"].get("content") or "", "openai", data.get("model", s.llm_model),
                     choice.get("finish_reason"), usage.get("prompt_tokens"), usage.get("completion_tokens"))
