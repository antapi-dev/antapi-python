from __future__ import annotations

import asyncio
import time
from typing import Any, Awaitable, Optional

import httpx

from ._core import (
    AntAPIAuthError,
    AntAPIError,
    AntAPIInsufficientBalanceError,
    AntAPIRateLimitError,
    AntAPIUpstreamError,
    AntAPIValidationError,
    Metadata,
    Result,
    decode,
    headers,
    prepare,
    verify_whois_webhook_signature,
)
from ._resources import (
    _TERMINAL,
    ASR,
    DNS,
    IP,
    OCR,
    SSL,
    TTS,
    Batch,
    Domain,
    Web,
    Whois,
)

__all__ = [
    "AntAPI",
    "AsyncAntAPI",
    "Result",
    "Metadata",
    "verify_whois_webhook_signature",
    "AntAPIError",
    "AntAPIValidationError",
    "AntAPIRateLimitError",
    "AntAPIUpstreamError",
    "AntAPIAuthError",
    "AntAPIInsufficientBalanceError",
]


class _Batch(Batch[Result[dict[str, Any]]]):
    def wait(self, job_id: str, max_polls: int = 60) -> Result[dict[str, Any]]:
        for i in range(max_polls):
            job = self.status(job_id)
            if job.data["status"] in _TERMINAL:
                return job
            if i + 1 < max_polls:
                delay = job.metadata.retry_after or ""
                time.sleep(max(2 ** min(i, 5), int(delay) if delay.isdecimal() else 0))
        raise TimeoutError("WHOIS polling limit reached")


class _Whois(Whois[Result[dict[str, Any]]]):
    @property
    def batch(self) -> _Batch:
        return _Batch(self._request)


class AntAPI:
    def __init__(
        self,
        api_key: Optional[str] = None,
        *,
        timeout: float = 240,
        transport: Optional[httpx.BaseTransport] = None,
    ):
        self._http = httpx.Client(
            headers=headers(api_key),
            timeout=timeout,
            follow_redirects=False,
            transport=transport,
        )
        self.whois = _Whois(self._request)
        self.domain = Domain[Result[dict[str, Any]]](self._request)
        self.dns = DNS[Result[dict[str, Any]]](self._request)
        self.ssl = SSL[Result[dict[str, Any]]](self._request)
        self.ip = IP[Result[dict[str, Any]]](self._request)
        self.web = Web[Result[dict[str, Any]]](self._request)
        self.ocr = OCR[Result[dict[str, Any]]](self._request)
        self.asr = ASR[Result[dict[str, Any]]](self._request)
        self.tts = TTS[Result[bytes]](self._request)

    def _request(self, *args: Any, **kwargs: Any) -> Result[Any]:
        opts = prepare(*args, **kwargs)
        key = opts["headers"].get("Idempotency-Key")
        try:
            response = self._http.request(**opts)
        except httpx.RequestError as exc:
            raise AntAPIError("AntAPI request failed", Metadata(key)) from exc
        return decode(response, key)

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> AntAPI:
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()


class _AsyncBatch(Batch[Awaitable[Result[dict[str, Any]]]]):
    async def wait(self, job_id: str, max_polls: int = 60) -> Result[dict[str, Any]]:
        for i in range(max_polls):
            job = await self.status(job_id)
            if job.data["status"] in _TERMINAL:
                return job
            if i + 1 < max_polls:
                delay = job.metadata.retry_after or ""
                await asyncio.sleep(
                    max(2 ** min(i, 5), int(delay) if delay.isdecimal() else 0)
                )
        raise TimeoutError("WHOIS polling limit reached")


class _AsyncWhois(Whois[Awaitable[Result[dict[str, Any]]]]):
    @property
    def batch(self) -> _AsyncBatch:
        return _AsyncBatch(self._request)


class AsyncAntAPI:
    def __init__(
        self,
        api_key: Optional[str] = None,
        *,
        timeout: float = 240,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ):
        self._http = httpx.AsyncClient(
            headers=headers(api_key),
            timeout=timeout,
            follow_redirects=False,
            transport=transport,
        )
        self.whois = _AsyncWhois(self._request)
        self.domain = Domain[Awaitable[Result[dict[str, Any]]]](self._request)
        self.dns = DNS[Awaitable[Result[dict[str, Any]]]](self._request)
        self.ssl = SSL[Awaitable[Result[dict[str, Any]]]](self._request)
        self.ip = IP[Awaitable[Result[dict[str, Any]]]](self._request)
        self.web = Web[Awaitable[Result[dict[str, Any]]]](self._request)
        self.ocr = OCR[Awaitable[Result[dict[str, Any]]]](self._request)
        self.asr = ASR[Awaitable[Result[dict[str, Any]]]](self._request)
        self.tts = TTS[Awaitable[Result[bytes]]](self._request)

    async def _request(self, *args: Any, **kwargs: Any) -> Result[Any]:
        opts = prepare(*args, **kwargs)
        key = opts["headers"].get("Idempotency-Key")
        try:
            response = await self._http.request(**opts)
        except httpx.RequestError as exc:
            raise AntAPIError("AntAPI request failed", Metadata(key)) from exc
        return decode(response, key)

    async def aclose(self) -> None:
        await self._http.aclose()

    async def __aenter__(self) -> AsyncAntAPI:
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self.aclose()
