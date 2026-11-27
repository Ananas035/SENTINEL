"""Local LLM provider abstraction and Ollama HTTP implementation.

All inference stays local (`LLM_BASE_URL`, default `http://127.0.0.1:11434`). Unavailability,
timeouts or malformed HTTP responses raise `LLMUnavailableError` so the reporting engine
falls back cleanly to deterministic template generation without hiding source results.
"""

from __future__ import annotations

from typing import Protocol

import httpx

from app.core.config import LlmSettings


class LLMUnavailableError(RuntimeError):
    """Raised when the local LLM service cannot be reached or returns an invalid response."""


class BaseLLMProvider(Protocol):
    model_name: str

    async def generate_json(self, system_prompt: str, user_prompt: str) -> str:
        """Generate a raw JSON string from system and user prompts."""


class OllamaProvider:
    """Calls a local Ollama instance via /api/chat with JSON output format."""

    def __init__(self, settings: LlmSettings) -> None:
        self._base_url = settings.base_url
        self.model_name = settings.model
        self._timeout = float(settings.timeout_seconds)

    async def generate_json(self, system_prompt: str, user_prompt: str) -> str:
        url = f"{self._base_url}/api/chat"
        payload = {
            "model": self.model_name,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.1},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        try:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                response = await client.post(url, json=payload)
        except httpx.HTTPError as exc:
            raise LLMUnavailableError(f"Ollama request failed ({exc.__class__.__name__}): {exc}") from exc

        if response.status_code >= 400:
            detail = response.text[:200].strip()
            raise LLMUnavailableError(f"Ollama returned HTTP {response.status_code}: {detail}")

        try:
            body = response.json()
        except ValueError as exc:
            raise LLMUnavailableError(f"Ollama returned non-JSON envelope: {exc}") from exc

        content = (body.get("message") or {}).get("content")
        if not isinstance(content, str) or not content.strip():
            raise LLMUnavailableError("Ollama returned an empty message content")
        return content
