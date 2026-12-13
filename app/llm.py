"""OpenAI-compatible, validated enrichment with no scanner or subprocess access."""

import json
import time
from collections.abc import Callable
from urllib.parse import urlsplit, urlunsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.config import Settings
from app.llm_output import LLMError, validate_output
from app.models import Finding, NormalizedCategory, Severity
from app.safe_logging import redact

MAX_RETRIES = 2


class LLMProviderError(ValueError):
    """Safe provider diagnostic without response bodies or credentials."""

    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


SYSTEM_PROMPT = (
    "You are a defensive assistant analyzing one finding already produced by a trusted "
    "SAST or DAST scanner. Analyze only the supplied finding. Never invent, add, or "
    "discover another vulnerability. Separate observed facts, possible security "
    "implications, and hypothetical conditions not observed by the scanner. Never "
    "present a hypothetical exploit prerequisite as observed. Do not claim that a "
    "vulnerability becomes exploitable merely because another header or setting might "
    "exist unless that condition was actually observed. For CORS, Access-Control-Allow-"
    "Origin: * permits cross-origin reading only of resources accessible without "
    "credentials and can expose public or otherwise unauthenticated responses. Modern "
    "browsers reject wildcard Access-Control-Allow-Origin for credentialed requests; "
    "credentialed CORS requires a specific allowed origin. Never claim authenticated "
    "cross-origin data theft unless the evidence shows an actually unsafe credentialed "
    "CORS configuration. Never generate commands intended for execution, request "
    "external scanning, call tools, or act as an autonomous pentester. Keep description "
    "and recommendation to 2-4 short sentences, preferably no more than 90 words each. "
    "Keep reasoning_short to 1-2 sentences, preferably no more than 50 words. Use only "
    "the supplied metadata and return JSON only. Do not repeat the complete input, "
    "write an essay, include markdown or headings. Missing Referrer-Policy means an "
    "explicit policy is absent and behavior depends on the browser/default policy. "
    "Modern browsers generally use privacy-conscious defaults such as "
    "strict-origin-when-cross-origin. Recommend an explicit policy for predictable "
    "behavior; never claim full path/query cross-origin leakage solely from a missing "
    "header. Such leakage requires actual scanner evidence, not speculation. "
    "Return exactly this schema: "
)

RETRY_INSTRUCTION = (
    " Return only the required JSON object. Keep the answer concise. "
    "Do not add prose outside the JSON."
)


def enrichment_retry_instruction(
    retry: bool, issues: list[dict[str, str]] | None
) -> str:
    if not retry:
        return ""
    return RETRY_INSTRUCTION + (
        " Generate a new answer using only the original finding. "
        "Validation diagnostics (schema labels only): " + json.dumps(issues)
        if issues
        else ""
    )


class Enrichment(BaseModel):
    """The only fields an LLM is allowed to produce for an existing finding."""

    model_config = ConfigDict(extra="forbid", strict=True)

    description: str = Field(min_length=1, max_length=800)
    normalized_category: NormalizedCategory | None = None
    severity: Severity
    recommendation: str = Field(min_length=1, max_length=800)
    reasoning_short: str = Field(min_length=1, max_length=400)

    @field_validator("description", "recommendation", "reasoning_short")
    @classmethod
    def non_empty_text(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("LLM enrichment fields must not be blank")
        return value

    @model_validator(mode="after")
    def reject_incorrect_wildcard_cors_claim(self) -> "Enrichment":
        """Reject the specific credentialed-wildcard overclaim the prompt forbids."""

        text = " ".join(
            (self.description, self.recommendation, self.reasoning_short)
        ).casefold()
        false_claims = (
            "allows credentialed cross-origin reads",
            "enables credentialed cross-origin reads",
            "permits credentialed cross-origin reads",
            "allows credentialed reads",
            "enables credentialed reads",
            "permits credentialed reads",
        )
        wildcard_context = (
            "access-control-allow-origin: *" in text or "* + credentials" in text
        )
        if wildcard_context and any(claim in text for claim in false_claims):
            raise ValueError(
                "Wildcard Access-Control-Allow-Origin must not be described as enabling "
                "credentialed cross-origin reads"
            )
        return self

    @model_validator(mode="after")
    def reject_referrer_default_overclaim(self) -> "Enrichment":
        """Narrow regression guard, not a general natural-language fact checker."""
        text = " ".join(
            (self.description, self.recommendation, self.reasoning_short)
        ).casefold()
        missing = any(
            s in text
            for s in (
                "missing referrer-policy",
                "absence of referrer-policy",
                "without referrer-policy",
                "absent referrer-policy",
            )
        )
        claim = any(
            s in text
            for s in (
                "sends the full url",
                "sends full path",
                "leaks the full url",
                "full url including path/query",
                "full url including path and query",
            )
        )
        if missing and claim and ("cross-origin" in text or "other origins" in text):
            raise ValueError(
                "Missing policy alone does not prove full cross-origin URL leakage"
            )
        return self


class LLMFindingInput(BaseModel):
    """Privacy-minimized projection sent to the enrichment provider."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    title: str
    source: str
    tool: str
    category: str
    severity: Severity
    confidence: str
    location: str
    description: str
    evidence: str | None = None

    @classmethod
    def from_finding(
        cls, finding: Finding, *, include_evidence: bool = False
    ) -> "LLMFindingInput":
        location = finding.location.replace("\\", "/")
        if finding.source == "SAST" and ":" in location:
            file_name, line = location.rsplit(":", 1)
            location = f"{file_name.rsplit('/', 1)[-1]}:{line}"
        return cls(
            id=finding.id,
            title=finding.title,
            source=finding.source,
            tool=finding.tool,
            category=finding.category,
            severity=finding.severity,
            confidence=finding.confidence,
            location=location,
            description=finding.description,
            evidence=finding.evidence
            if include_evidence and finding.evidence
            else None,
        )


class LLMUsage(BaseModel):
    model_config = ConfigDict(extra="forbid")

    requests: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0

    def add_response(self, usage: object) -> None:
        if not isinstance(usage, dict):
            return
        for field in ("prompt_tokens", "completion_tokens", "total_tokens"):
            value = usage.get(field, 0)
            if isinstance(value, int) and value >= 0:
                setattr(self, field, getattr(self, field) + value)


def _validate_base_url(value: str) -> str:
    candidate = value.strip().rstrip("/")
    try:
        parsed = urlsplit(candidate)
        port = parsed.port
    except ValueError as exc:
        raise LLMProviderError("endpoint_invalid", "Invalid LLM_BASE_URL") from exc
    if parsed.scheme != "https" or not parsed.hostname:
        raise LLMProviderError(
            "endpoint_invalid", "LLM_BASE_URL must be an absolute HTTPS URL"
        )
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise LLMProviderError(
            "endpoint_invalid",
            "LLM_BASE_URL must not contain credentials, query, or fragment",
        )
    if parsed.path.rstrip("/").endswith(("/chat/completions", "/models")):
        raise LLMProviderError(
            "endpoint_invalid", "LLM_BASE_URL must be the API base, not an endpoint URL"
        )
    netloc = parsed.hostname.lower()
    if port is not None:
        netloc += f":{port}"
    return urlunsplit(("https", netloc, parsed.path.rstrip("/"), "", ""))


class OpenAICompatibleClient:
    """A minimal chat-completions client used only for finding enrichment."""

    def __init__(
        self,
        *,
        sleeper: Callable[[float], None] = time.sleep,
        settings: Settings | None = None,
    ) -> None:
        settings = settings or Settings.from_env()
        self.settings = settings
        if settings.llm_provider.lower() != "openai_compatible":
            raise LLMProviderError(
                "configuration_missing",
                "Set LLM_PROVIDER=openai_compatible or use --no-llm",
            )
        self.provider = "openai_compatible"
        self.base_url = _validate_base_url(settings.llm_base_url)
        self.model = settings.llm_model.strip()
        self._key = settings.llm_api_key.get_secret_value()
        if not self.model or not self._key:
            raise LLMProviderError(
                "configuration_missing",
                "LLM_MODEL and LLM_API_KEY are required unless --no-llm",
            )
        self.models_url = f"{self.base_url}/models"
        self.chat_url = f"{self.base_url}/chat/completions"
        self._sleeper = sleeper
        self._model_available = False
        self.available_model_ids: tuple[str, ...] = ()
        self.usage = LLMUsage()
        self.planner_usage = LLMUsage()
        self.brief_usage = LLMUsage()
        self.chat_usage = LLMUsage()
        self.chat_analysis_usage = LLMUsage()
        # Safe envelope metadata only, reset for every logical completion.
        self.last_response_meta: dict[str, dict] = {}

    def usage_for(self, role: str) -> LLMUsage:
        return {
            "planner": self.planner_usage,
            "enrichment": self.usage,
            "brief": self.brief_usage,
            "chat": self.chat_usage,
            "chat_analysis": self.chat_analysis_usage,
        }[role]

    @property
    def model_available(self) -> bool:
        return self._model_available

    def public_metadata(self) -> dict[str, object]:
        return {
            "provider": self.provider,
            "base_url": self.base_url,
            "model": self.model,
            "configured_model": self.settings.llm_model,
            "model_available": self.model_available,
        }

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._key}"}

    def _request(
        self,
        method: str,
        url: str,
        *,
        payload: dict[str, object] | None = None,
        role: str = "enrichment",
    ) -> httpx.Response:
        last_error: Exception | None = None
        # Planner retries are owned by the bounded agent loop, not hidden here.
        retries = 0 if role in ("planner", "chat", "chat_analysis") else MAX_RETRIES
        for attempt in range(retries + 1):
            try:
                with httpx.Client(
                    timeout=30, trust_env=False, follow_redirects=False
                ) as client:
                    if method == "POST":
                        usage = self.usage_for(role)
                        usage.requests += 1
                    response = client.request(
                        method, url, headers=self._headers(), json=payload
                    )
            except httpx.TimeoutException as exc:
                last_error = exc
                if attempt < retries:
                    self._sleeper(0.1 * (2**attempt))
                    continue
                raise LLMError(role, "timeout") from None
            except httpx.HTTPError:
                raise LLMError(role, "http_error") from None

            if response.status_code == 429 or response.status_code >= 500:
                if attempt < retries:
                    self._sleeper(0.1 * (2**attempt))
                    continue
            return response
        raise ValueError("LLM request failed") from last_error

    @staticmethod
    def _raise_status(response: httpx.Response, *, discovery: bool) -> None:
        status = response.status_code
        if 200 <= status < 300:
            return
        messages = {
            400: "invalid request",
            401: "authentication failed",
            403: "access denied",
            404: "wrong model-discovery endpoint"
            if discovery
            else "wrong chat-completions endpoint",
            429: "rate limited after retries",
        }
        if status >= 500:
            detail = "gateway/backend failure after retries"
        else:
            detail = messages.get(status, f"HTTP {status}")
        context = "Model discovery" if discovery else "LLM completion"
        code = (
            "authentication_failed"
            if status == 401
            else "access_denied"
            if status == 403
            else "endpoint_invalid"
            if status == 404
            else "rate_limited"
            if status == 429
            else "provider_unreachable"
            if status >= 500
            else "request_invalid"
        )
        raise LLMProviderError(code, f"{context} failed: {detail}")

    def _select_model(self, models: tuple[str, ...]) -> str:
        unsuitable = ("embedding", "embed", "rerank", "audio", "whisper", "tts")
        suitable = tuple(
            model
            for model in models
            if not any(marker in model.casefold() for marker in unsuitable)
        )
        candidates = suitable
        if not candidates:
            raise LLMProviderError(
                "model_unavailable",
                "No chat models available from the configured provider",
            )

        if self.settings.llm_model_policy == "fast":
            for marker in ("flash", "mini", "turbo"):
                match = next(
                    (model for model in candidates if marker in model.casefold()), None
                )
                if match:
                    return match
        else:
            match = next(
                (
                    model
                    for model in candidates
                    if "flash" not in model.casefold()
                    and "mini" not in model.casefold()
                ),
                None,
            )
            if match:
                return match
        return candidates[0]

    def ensure_model_available(self) -> None:
        """Resolve ``auto`` or validate an exact configured model ID once."""

        if self._model_available:
            return
        response = self._request("GET", self.models_url)
        self._raise_status(response, discovery=True)
        if "json" not in response.headers.get("content-type", "").casefold():
            raise LLMProviderError(
                "endpoint_invalid", "Model discovery returned non-JSON content"
            )
        try:
            payload = response.json()
            data = payload["data"]
        except (ValueError, KeyError, TypeError) as exc:
            raise LLMProviderError(
                "response_invalid", "Invalid OpenAI-compatible model discovery response"
            ) from exc
        if not isinstance(data, list) or any(
            not isinstance(item, dict) or not isinstance(item.get("id"), str)
            for item in data
        ):
            raise LLMProviderError(
                "response_invalid", "Invalid OpenAI-compatible model discovery response"
            )
        self.available_model_ids = tuple(sorted({item["id"] for item in data}))
        if self.model.casefold() == "auto":
            self.model = self._select_model(self.available_model_ids)
        elif self.model not in self.available_model_ids:
            preview = ", ".join(self.available_model_ids[:10]) or "none"
            raise LLMProviderError(
                "model_unavailable",
                redact(
                    f"Configured model unavailable: {self.model}. Available model IDs: {preview}"
                ),
            )
        self._model_available = True

    def enrich(
        self,
        finding: Finding,
        *,
        include_evidence: bool = False,
        retry: bool = False,
        issues: list[dict[str, str]] | None = None,
    ) -> Enrichment:
        system = SYSTEM_PROMPT + json.dumps(Enrichment.model_json_schema())
        system += enrichment_retry_instruction(retry, issues)
        content = self.complete_json(
            system,
            LLMFindingInput.from_finding(
                finding, include_evidence=include_evidence
            ).model_dump_json(exclude_none=True),
            max_tokens=self.settings.llm_enrichment_retry_max_tokens
            if retry
            else self.settings.llm_enrichment_max_tokens,
        )
        return validate_output(content, Enrichment, "enrichment")

    def _complete(
        self,
        system: str,
        user: str,
        *,
        max_tokens: int,
        role: str,
        json_mode: bool,
    ) -> str:
        """Call Chat Completions without exposing reasoning or tool calls.

        Structured callers reject truncated JSON. Text callers keep non-empty
        partial content and expose only safe envelope metadata to their owner.
        """

        self.last_response_meta[role] = {}
        self.ensure_model_available()
        request_body: dict[str, object] = {
            "model": self.model,
            "max_tokens": max_tokens,
            "messages": [
                {"role": "system", "content": system},
                {
                    "role": "user",
                    "content": user,
                },
            ],
        }
        if json_mode:
            request_body["response_format"] = {"type": "json_object"}
        response = self._request("POST", self.chat_url, payload=request_body, role=role)
        if not 200 <= response.status_code < 300:
            code = (
                "authentication_failed"
                if response.status_code == 401
                else "access_denied"
                if response.status_code == 403
                else "endpoint_invalid"
                if response.status_code == 404
                else "rate_limited"
                if response.status_code == 429
                else "provider_unreachable"
                if response.status_code >= 500
                else "request_invalid"
            )
            raise LLMError(role, code)
        if "json" not in response.headers.get("content-type", "").casefold():
            raise LLMError(role, "response_invalid")
        try:
            payload = response.json()
            choice = payload["choices"][0]
            message = choice["message"]
            content = message.get("content")
        except (ValueError, KeyError, IndexError, TypeError, AttributeError):
            raise LLMError(role, "schema_validation_error") from None
        usage = self.usage_for(role)
        usage.add_response(payload.get("usage"))
        reason = choice.get("finish_reason")
        self.last_response_meta[role] = {
            "finish_reason": reason if reason in ("stop", "length") else "other",
            "content_chars": len(content) if isinstance(content, str) else 0,
            "reasoning_present": bool(
                message.get("reasoning") or message.get("reasoning_content")
            ),
            "truncated": reason == "length",
        }
        if message.get("refusal") or reason == "content_filter":
            raise LLMError(role, "response_refused")
        if message.get("tool_calls"):
            raise LLMError(role, "schema_validation_error")
        if reason == "length" and json_mode:
            # A structured caller must never salvage or execute truncated JSON,
            # including an empty provider fragment.
            raise LLMError(role, "response_truncated")
        if (
            content is None
            or content == ""
            or isinstance(content, str)
            and not content.strip()
        ):
            raise LLMError(role, "empty_content")
        if not isinstance(content, str):
            raise LLMError(role, "schema_validation_error")
        if reason not in ("stop", "length") or json_mode and reason != "stop":
            raise LLMError(role, "schema_validation_error")
        return content.strip()

    def complete_json(
        self, system: str, user: str, *, max_tokens: int, role: str = "enrichment"
    ) -> str:
        """Return a complete JSON response for an application contract."""

        return self._complete(
            system,
            user,
            max_tokens=max_tokens,
            role=role,
            json_mode=True,
        )

    def complete_text(
        self, system: str, user: str, *, max_tokens: int, role: str = "chat_analysis"
    ) -> str:
        """Return ordinary assistant text, preserving non-empty truncated content."""

        return self._complete(
            system,
            user,
            max_tokens=max_tokens,
            role=role,
            json_mode=False,
        )

    def enrich_batch(
        self,
        findings: list[Finding],
        *,
        include_evidence: bool = False,
        retry: bool = False,
        issues: list[dict[str, str]] | None = None,
    ) -> dict[str, Enrichment]:
        content = self.complete_json(
            SYSTEM_PROMPT
            + json.dumps(BatchEnrichment.model_json_schema())
            + " Return exactly one result per supplied ID; never add, omit, or duplicate IDs."
            + enrichment_retry_instruction(retry, issues),
            json.dumps(
                [
                    LLMFindingInput.from_finding(
                        f, include_evidence=include_evidence
                    ).model_dump(exclude_none=True)
                    for f in findings
                ]
            ),
            max_tokens=self.settings.llm_enrichment_retry_max_tokens
            if retry
            else self.settings.llm_enrichment_max_tokens,
        )
        batch = validate_output(content, BatchEnrichment, "enrichment")
        ids = [item.id for item in batch.results]
        expected = {f.id for f in findings}
        if len(ids) != len(set(ids)):
            raise LLMError("enrichment", "batch_duplicate_id")
        if set(ids) - expected:
            raise LLMError("enrichment", "batch_extra_id")
        if expected - set(ids):
            raise LLMError("enrichment", "batch_missing_id")
        return {item.id: item.enrichment for item in batch.results}


class BatchItem(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    id: str
    enrichment: Enrichment


class BatchEnrichment(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    results: list[BatchItem]


def enrich_findings(
    findings: list[Finding],
    client: OpenAICompatibleClient,
    *,
    include_evidence: bool = False,
    batch_size: int = 1,
) -> tuple[list[Finding], dict[str, str]]:
    """Enrich fields while preserving count and every identity-bearing field."""

    client.ensure_model_available()
    enriched: list[Finding] = []
    rationales: dict[str, str] = {}
    if not 1 <= batch_size <= 20:
        raise ValueError("Batch size must be between 1 and 20")
    if len({f.id for f in findings}) != len(findings):
        raise LLMError("enrichment", "identity_mismatch")
    batched = {}
    if batch_size > 1:
        for start in range(0, len(findings), batch_size):
            batch = findings[start : start + batch_size]
            results = client.enrich_batch(batch, include_evidence=include_evidence)
            if set(results) != {f.id for f in batch}:
                raise LLMError("enrichment", "identity_mismatch")
            batched.update(results)
    for finding in findings:
        result = Enrichment.model_validate(
            batched[finding.id]
            if batch_size > 1
            else client.enrich(finding, include_evidence=include_evidence)
        )
        enriched.append(
            finding.model_copy(
                update={
                    "description": result.description,
                    "normalized_category": result.normalized_category,
                    "severity": result.severity,
                    "recommendation": result.recommendation,
                }
            )
        )
        rationales[finding.id] = result.reasoning_short
    if len(enriched) != len(findings):
        raise LLMError("enrichment", "identity_mismatch")
    return enriched, rationales


# Backward-compatible import for integrations written against v0.2.1.
LLMClient = OpenAICompatibleClient
