"""AI provider adapters for Secret Lab.

Ollama is the default local provider.
OpenAI-compatible APIs are optional and require explicit configuration.
API credentials remain on the backend.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from .ollama_client import (
    OllamaError,
    get_ollama_status,
    ollama_chat,
)

from .secrets_store import (
    get_auth_headers,
    get_configured_endpoint,
    get_secret_status,
    validate_integration_endpoint,
    classify_api_error,
    redact_secrets,
    SecretStoreError,
)


class AIProviderAdapter(ABC):
    provider_id: str
    name: str
    local_only: bool
    requires_api_key: bool
    enabled_by_default: bool
    description: str

    @abstractmethod
    async def get_status(
        self,
        endpoint: str | None = None,
    ) -> dict[str, Any]:
        ...

    @abstractmethod
    async def chat(
        self,
        endpoint: str,
        model: str,
        messages: list[dict[str, str]],
        temperature: float = 0.2,
        max_tokens: int = 768,
        timeout_s: float = 90.0,
    ) -> tuple[str, int]:
        ...

    def metadata(self) -> dict[str, Any]:
        credential_status = None

        try:
            credential_status = get_secret_status(
                self.provider_id
            )
        except SecretStoreError:
            pass

        return {
            "id": self.provider_id,
            "name": self.name,
            "localOnly": self.local_only,
            "requiresApiKey": self.requires_api_key,
            "enabledByDefault": self.enabled_by_default,
            "description": self.description,
            "credentialStatus": credential_status,
            "privacyNote": (
                "Prompts remain on your computer."
                if self.local_only
                else (
                    "External provider: prompts may leave "
                    "your computer. Requires explicit configuration."
                )
            ),
        }


class OllamaProviderAdapter(AIProviderAdapter):

    provider_id = "ollama"
    name = "Ollama (Local Runtime)"
    local_only = True
    requires_api_key = False
    enabled_by_default = True

    description = (
        "Runs local AI models through Ollama."
    )

    async def get_status(
        self,
        endpoint: str | None = None,
    ) -> dict[str, Any]:

        return await get_ollama_status(endpoint)

    async def chat(
        self,
        endpoint: str,
        model: str,
        messages: list[dict[str, str]],
        temperature: float = 0.2,
        max_tokens: int = 768,
        timeout_s: float = 90.0,
    ) -> tuple[str, int]:

        return await ollama_chat(
            endpoint,
            model,
            messages,
            temperature,
            max_tokens,
            timeout_s,
        )


class OpenAICompatibleAdapter(AIProviderAdapter):
    """Functional OpenAI-compatible API adapter.

    Supports compatible services exposing:
      GET  /v1/models
      POST /v1/chat/completions

    Examples include OpenAI-compatible hosted APIs and
    compatible local inference servers.

    The user must configure the endpoint and credentials.
    """

    provider_id = "openai_compatible"
    name = "OpenAI-Compatible API"

    local_only = False
    requires_api_key = False
    enabled_by_default = False

    description = (
        "Optional OpenAI-compatible API. "
        "Only contacted after explicit user configuration."
    )

    def _resolve_endpoint(
        self,
        endpoint: str | None = None,
    ) -> str:
        from urllib.parse import urlparse

        configured, _source = get_configured_endpoint(
            self.provider_id
        )

        raw = endpoint or configured

        if not raw:
            raise OllamaError(
                "No API endpoint configured. "
                "Add an endpoint in Secret Lab API settings.",
                400,
                "ENDPOINT_NOT_CONFIGURED",
            )

        try:
            resolved = validate_integration_endpoint(
                raw,
                allow_public_remote=True,
            )
        except SecretStoreError as exc:
            raise OllamaError(
                redact_secrets(exc.message),
                exc.status_code,
                exc.code,
            ) from exc

        # Prevent forwarding stored API keys to an arbitrary request-supplied origin.
        if endpoint and configured and get_auth_headers(self.provider_id):
            try:
                configured_valid = validate_integration_endpoint(
                    configured,
                    allow_public_remote=True,
                )
            except SecretStoreError:
                configured_valid = configured
            req_p = urlparse(resolved)
            cfg_p = urlparse(configured_valid)
            if (req_p.scheme.lower(), req_p.netloc.lower()) != (cfg_p.scheme.lower(), cfg_p.netloc.lower()):
                raise OllamaError(
                    "Refusing to forward stored API credentials to a different endpoint origin than configured. Update the endpoint in Settings or omit the override.",
                    403,
                    "ENDPOINT_MISMATCH",
                )

        return resolved

    def _get_httpx(self):
        try:
            import httpx
            return httpx
        except ImportError as exc:
            raise OllamaError(
                "The httpx package is missing. "
                "Install backend requirements.",
                500,
                "MISSING_DEPENDENCY",
            ) from exc

    def _classify_response(
        self,
        response: Any,
    ) -> OllamaError:

        diagnostic = classify_api_error(
            status_code=response.status_code,
            raw_message=response.text[:500],
            provider_name="OpenAI-compatible API",
            has_key=bool(
                get_secret_status(
                    self.provider_id
                )["configured"]
            ),
        )

        return OllamaError(
            diagnostic["message"],
            diagnostic.get("httpStatus", 502),
            diagnostic["diagnosticCode"],
        )

    async def get_status(
        self,
        endpoint: str | None = None,
    ) -> dict[str, Any]:

        import time

        started = time.monotonic()

        base = self._resolve_endpoint(endpoint)

        httpx = self._get_httpx()

        probe_url = (
            f"{base}/models"
            if base.endswith("/v1")
            else f"{base}/v1/models"
        )

        try:
            async with httpx.AsyncClient(
                timeout=10.0,
                follow_redirects=False,
                headers=get_auth_headers(
                    self.provider_id
                ),
            ) as client:

                response = await client.get(probe_url)

                if response.status_code >= 400:
                    raise self._classify_response(response)

                data = response.json()

                if (
                    not isinstance(data, dict)
                    or not isinstance(data.get("data"), list)
                ):
                    raise OllamaError(
                        "API returned an unexpected models response.",
                        502,
                        "INVALID_RESPONSE",
                    )

                models = data["data"]

                elapsed = int(
                    (time.monotonic() - started) * 1000
                )

                return {
                    "installed": True,
                    "running": True,
                    "connected": True,
                    "endpoint": base,
                    "modelCount": len(models),
                    "models": [
                        item.get("id")
                        for item in models
                        if isinstance(item, dict)
                        and isinstance(item.get("id"), str)
                    ],
                    "latencyMs": elapsed,
                    "message": (
                        f"Connected successfully. "
                        f"{len(models)} model(s) available."
                    ),
                }

        except OllamaError:
            raise

        except Exception as exc:
            diagnostic = classify_api_error(
                exc=exc,
                provider_name="OpenAI-compatible API",
            )

            raise OllamaError(
                diagnostic["message"],
                diagnostic.get("httpStatus", 502),
                diagnostic["diagnosticCode"],
            ) from exc

    async def chat(
        self,
        endpoint: str,
        model: str,
        messages: list[dict[str, str]],
        temperature: float = 0.2,
        max_tokens: int = 768,
        timeout_s: float = 90.0,
    ) -> tuple[str, int]:

        if not model or not model.strip():
            raise OllamaError(
                "A model name must be selected.",
                400,
                "MODEL_REQUIRED",
            )

        if not messages:
            raise OllamaError(
                "At least one message is required.",
                400,
                "MESSAGES_REQUIRED",
            )

        base = self._resolve_endpoint(endpoint)

        httpx = self._get_httpx()

        chat_url = (
            f"{base}/chat/completions"
            if base.endswith("/v1")
            else f"{base}/v1/chat/completions"
        )

        payload = {
            "model": model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }

        try:
            async with httpx.AsyncClient(
                timeout=max(5.0, min(timeout_s, 180.0)),
                follow_redirects=False,
                headers=get_auth_headers(
                    self.provider_id
                ),
            ) as client:

                response = await client.post(
                    chat_url,
                    json=payload,
                )

                if response.status_code >= 400:
                    raise self._classify_response(response)

                data = response.json()

                choices = data.get("choices")

                if not isinstance(choices, list) or not choices:
                    raise OllamaError(
                        "API returned no completion choices.",
                        502,
                        "INVALID_RESPONSE",
                    )

                message = choices[0].get("message", {})
                content = message.get("content")

                if isinstance(content, list):
                    content = "".join(
                        part.get("text", "")
                        for part in content
                        if isinstance(part, dict)
                    )

                if not isinstance(content, str):
                    raise OllamaError(
                        "API returned an invalid message.",
                        502,
                        "INVALID_RESPONSE",
                    )

                usage = data.get("usage") or {}

                tokens = usage.get(
                    "total_tokens",
                    0,
                )

                if not isinstance(tokens, int):
                    tokens = 0

                return content, tokens

        except OllamaError:
            raise

        except Exception as exc:
            diagnostic = classify_api_error(
                exc=exc,
                provider_name="OpenAI-compatible API",
            )

            raise OllamaError(
                diagnostic["message"],
                diagnostic.get("httpStatus", 502),
                diagnostic["diagnosticCode"],
            ) from exc


_PROVIDERS: dict[str, AIProviderAdapter] = {
    "ollama": OllamaProviderAdapter(),
    "openai_compatible": OpenAICompatibleAdapter(),
}


def register_provider(
    adapter: AIProviderAdapter,
) -> None:

    _PROVIDERS[adapter.provider_id] = adapter


def get_provider(
    provider_id: str = "ollama",
) -> AIProviderAdapter:

    if provider_id not in _PROVIDERS:
        raise OllamaError(
            f"Unknown AI provider: {provider_id}",
            404,
            "UNKNOWN_PROVIDER",
        )

    return _PROVIDERS[provider_id]


def list_providers() -> list[dict[str, Any]]:

    return [
        adapter.metadata()
        for adapter in _PROVIDERS.values()
    ]