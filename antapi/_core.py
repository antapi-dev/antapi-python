from __future__ import annotations

import hashlib
import hmac
import math
import os
import re
import time
from dataclasses import dataclass
from typing import Any, Callable, Generic, Optional, TypeVar
from urllib.parse import quote
from uuid import uuid4

import httpx


@dataclass(frozen=True)
class Metadata:
    idempotency_key: Optional[str]
    status: int = 0
    request_id: Optional[str] = None
    receipt_id: Optional[str] = None
    debit_atoms: Optional[str] = None
    retry_after: Optional[str] = None


T = TypeVar("T")


@dataclass(frozen=True)
class Result(Generic[T]):
    data: T
    metadata: Metadata

    @property
    def request_id(self) -> Optional[str]:
        return self.metadata.request_id


class AntAPIError(Exception):
    def __init__(self, message: str, metadata: Metadata, code: Optional[int] = None):
        super().__init__(message)
        self.metadata = metadata
        self.status = metadata.status
        self.idempotency_key = metadata.idempotency_key
        self.retry_after = metadata.retry_after
        self.code = code


class AntAPIValidationError(AntAPIError):
    pass


class AntAPIAuthError(AntAPIError):
    pass


class AntAPIInsufficientBalanceError(AntAPIError):
    pass


class AntAPIRateLimitError(AntAPIError):
    pass


class AntAPIUpstreamError(AntAPIError):
    pass


_ERRORS: dict[int, type[AntAPIError]] = {
    400: AntAPIValidationError,
    401: AntAPIAuthError,
    403: AntAPIAuthError,
    402: AntAPIInsufficientBalanceError,
    429: AntAPIRateLimitError,
    502: AntAPIUpstreamError,
    504: AntAPIUpstreamError,
}


def verify_whois_webhook_signature(
    raw_body: bytes, signature_header: str, secret: str, tolerance_sec: float = 300
) -> bool:
    match = re.fullmatch(r"t=([0-9]{1,16}),v1=([0-9a-f]{64})", signature_header)
    if (
        not secret
        or not match
        or not math.isfinite(tolerance_sec)
        or abs(int(time.time()) - int(match[1])) > tolerance_sec
    ):
        return False
    mac = hmac.new(secret.encode(), match[1].encode() + b"." + raw_body, hashlib.sha256)
    return hmac.compare_digest(mac.hexdigest(), match[2])


def segment(value: str) -> str:
    if not value or value in (".", "..") or re.search(r"[\\/?#%]", value):
        raise ValueError("Invalid path segment")
    return quote(value, safe="")


def headers(api_key: Optional[str]) -> dict[str, str]:
    key = api_key if api_key is not None else os.getenv("ANTAPI_API_KEY", "")
    if not key.strip():
        raise ValueError("Missing API key")
    return {"Authorization": "Bearer " + key, "User-Agent": "antapi-python/0.1.0"}


def prepare(
    path: str,
    body: Optional[dict[str, Any]] = None,
    *,
    paid: bool = True,
    idempotency_key: Optional[str] = None,
    upload: Optional[tuple[str, bytes]] = None,
    params: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    hdr: dict[str, str] = {}
    if paid:
        key = str(uuid4()) if idempotency_key is None else idempotency_key
        if not key.strip():
            raise ValueError("Missing idempotency key")
        hdr["Idempotency-Key"] = key
    opts: dict[str, Any] = {
        "method": "GET" if body is None else "POST",
        "url": "https://api.antapi.dev" + path,
        "headers": hdr,
        "params": params,
    }
    if upload:
        name, content = upload
        if not name or re.search(r'[\x00-\x1f"\\/\x7f]', name):
            raise ValueError("Invalid filename")
        # The boundary participates in the gateway's request digest.
        hdr["Content-Type"] = (
            "multipart/form-data; boundary=ant-" + hashlib.sha256(content).hexdigest()
        )
        opts.update(
            data=body, files={"file": (name, content, "application/octet-stream")}
        )
    elif body is not None:
        opts["json"] = body
    return opts


def decode(response: httpx.Response, key: Optional[str]) -> Result[Any]:
    h = response.headers
    meta = Metadata(
        key,
        response.status_code,
        h.get("X-Request-ID"),
        h.get("X-AntAPI-Receipt-ID"),
        h.get("X-AntAPI-Debit-Atoms"),
        h.get("Retry-After"),
    )
    audio = response.request.url.path == "/tts/v1/synthesize"
    if (
        audio
        and response.is_success
        and h.get("content-type", "").split(";")[0] == "audio/wav"
    ):
        return Result(response.content, meta)
    try:
        obj = response.json()
    except ValueError:
        obj = {}
    if not isinstance(obj, dict):
        obj = {}
    code = obj.get("code")
    if (
        not response.is_success
        or type(code) is not int
        or code != 0
        or "data" not in obj
        or audio
    ):
        raise _ERRORS.get(response.status_code, AntAPIError)(
            obj.get("error") or "Unexpected AntAPI response", meta, code
        )
    return Result(obj["data"], meta)


class Resource(Generic[T]):
    def __init__(self, request: Callable[..., T]):
        self._request = request
