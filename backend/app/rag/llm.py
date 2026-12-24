"""Configurable LLM providers.

``demo``       no external call; the RAG service composes a deterministic answer and
               labels it ``demo-deterministic``.
``anthropic``  Claude via the official ``anthropic`` SDK (default model claude-opus-5-5).
               Server-side refusal fallbacks are enabled (beta server-side-fallback-2026-07-01).
``openai``     any OpenAI-compatible Chat Completions endpoint (OPENAI_BASE_URL).

API keys come only from environment variables.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass

import httpx

from app.core.config import get_settings

logger = logging.getLogger("causaltrace.llm")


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


def provider_status() -> dict:
    s = get_settings()
    configured = s.llm_provider == "demo" or (
        (s.llm_provider == "anthropic" and bool(s.anthropic_api_key)) or
        (s.llm_provider == "openai" and bool(s.openai_api_key)))
    return {"provider": s.llm_provider, "model": None if s.llm_provider == "demo" else s.llm_model,
            "configured": configured,
            "mode": "demo-deterministic" if s.llm_provider == "demo" else f"llm:{s.llm_provider}"}


def generate(system: str, user: str) -> LLMResult:
    s = get_settings()
    if s.llm_provider == "anthropic":
        return _anthropic(system, user)
    if s.llm_provider == "openai":
        return _openai(system, user)
    raise LLMUnavailable("LLM provider is 'demo'")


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
