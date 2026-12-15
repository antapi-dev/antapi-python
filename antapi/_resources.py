from __future__ import annotations

from typing import Any, Optional, TypeVar

from ._core import Resource, segment

T = TypeVar("T")
_JOBS = "/whois/v1/batches"
_TERMINAL = {"completed", "cancelled", "failed", "expired"}


def _fields(**kwargs: Any) -> dict[str, Any]:
    return {k: v for k, v in kwargs.items() if v is not None}


class Domain(Resource[T]):
    def profile(
        self,
        domain: str,
        *,
        port: Optional[int] = None,
        dkim_selectors: Optional[list[str]] = None,
        analyze_spf: Optional[bool] = None,
        check_all_ips: Optional[bool] = None,
        idempotency_key: Optional[str] = None,
    ) -> T:
        return self._request(
            "/domain/v1/profile",
            _fields(
                domain=domain,
                port=port,
                dkim_selectors=dkim_selectors,
                analyze_spf=analyze_spf,
                check_all_ips=check_all_ips,
            ),
            idempotency_key=idempotency_key,
        )


class DNS(Resource[T]):
    def lookup(
        self,
        domain: str,
        *,
        types: Optional[list[str]] = None,
        compare_resolvers: Optional[bool] = None,
        idempotency_key: Optional[str] = None,
    ) -> T:
        return self._request(
            "/dns/v1/lookup",
            _fields(domain=domain, types=types, compare_resolvers=compare_resolvers),
            idempotency_key=idempotency_key,
        )

    def email_security(
        self,
        domain: str,
        *,
        dkim_selectors: Optional[list[str]] = None,
        analyze_spf: Optional[bool] = None,
        idempotency_key: Optional[str] = None,
    ) -> T:
        return self._request(
            "/dns/v1/email-security",
            _fields(
                domain=domain, dkim_selectors=dkim_selectors, analyze_spf=analyze_spf
            ),
            idempotency_key=idempotency_key,
        )

    def batch(
        self,
        domains: list[str],
        *,
        types: Optional[list[str]] = None,
        idempotency_key: Optional[str] = None,
    ) -> T:
        return self._request(
            "/dns/v1/batch",
            _fields(domains=domains, types=types),
            idempotency_key=idempotency_key,
        )


class SSL(Resource[T]):
    def inspect(
        self,
        domain: str,
        *,
        port: Optional[int] = None,
        include_pem: Optional[bool] = None,
        check_all_ips: Optional[bool] = None,
        idempotency_key: Optional[str] = None,
    ) -> T:
        return self._request(
            "/ssl/v1/inspect",
            _fields(
                domain=domain,
                port=port,
                include_pem=include_pem,
                check_all_ips=check_all_ips,
            ),
            idempotency_key=idempotency_key,
        )

    def batch(
        self,
        domains: list[str],
        *,
        port: Optional[int] = None,
        idempotency_key: Optional[str] = None,
    ) -> T:
        return self._request(
            "/ssl/v1/batch",
            _fields(domains=domains, port=port),
            idempotency_key=idempotency_key,
        )


class IP(Resource[T]):
    def lookup(
        self,
        ip: str,
        *,
        include_ptr: Optional[bool] = None,
        idempotency_key: Optional[str] = None,
    ) -> T:
        return self._request(
            "/ip/v1/lookup",
            _fields(ip=ip, include_ptr=include_ptr),
            idempotency_key=idempotency_key,
        )

    def batch(self, ips: list[str], *, idempotency_key: Optional[str] = None) -> T:
        return self._request(
            "/ip/v1/batch", _fields(ips=ips), idempotency_key=idempotency_key
        )


class Web(Resource[T]):
    def search(
        self,
        query: str,
        *,
        count: Optional[int] = None,
        localization: Optional[str] = None,
        need_content: Optional[bool] = None,
        ori_question: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> T:
        return self._request(
            "/web/v1/search",
            _fields(
                query=query,
                count=count,
                localization=localization,
                need_content=need_content,
                ori_question=ori_question,
            ),
            idempotency_key=idempotency_key,
        )

    def fetch(self, url: str, *, idempotency_key: Optional[str] = None) -> T:
        return self._request(
            "/web/v1/fetch", _fields(url=url), idempotency_key=idempotency_key
        )


class TTS(Resource[T]):
    def synthesize(
        self,
        text: str,
        *,
        voice_id: Optional[str] = None,
        filter_markdown: Optional[bool] = None,
        idempotency_key: Optional[str] = None,
    ) -> T:
        return self._request(
            "/tts/v1/synthesize",
            _fields(text=text, voice_id=voice_id, filter_markdown=filter_markdown),
            idempotency_key=idempotency_key,
        )


class Batch(Resource[T]):
    def create(
        self,
        domains: list[str],
        *,
        webhook_url: Optional[str] = None,
        webhook_secret: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> T:
        return self._request(
            _JOBS,
            _fields(
                domains=domains, webhook_url=webhook_url, webhook_secret=webhook_secret
            ),
            idempotency_key=idempotency_key,
        )

    def status(self, job_id: str) -> T:
        return self._request(_JOBS + "/" + segment(job_id), paid=False)

    def cancel(self, job_id: str) -> T:
        return self._request(_JOBS + "/" + segment(job_id) + ":cancel", {}, paid=False)

    def results(
        self, job_id: str, *, cursor: Optional[str] = None, limit: Optional[int] = None
    ) -> T:
        return self._request(
            _JOBS + "/" + segment(job_id) + "/results",
            params=_fields(cursor=cursor, limit=limit),
            paid=False,
        )


class Whois(Resource[T]):
    def lookup(self, domain: str, *, idempotency_key: Optional[str] = None) -> T:
        return self._request(
            "/whois/v1/domains/" + segment(domain), idempotency_key=idempotency_key
        )

    def tlds(self) -> T:
        return self._request("/whois/v1/tlds", paid=False)


class OCR(Resource[T]):
    def recognize(
        self,
        filename: str,
        file: bytes,
        *,
        purpose: str = "text_recognition",
        idempotency_key: Optional[str] = None,
    ) -> T:
        return self._request(
            "/ocr/v1/recognize",
            {"purpose": purpose},
            upload=(filename, file),
            idempotency_key=idempotency_key,
        )


class ASR(Resource[T]):
    def transcribe(
        self, filename: str, file: bytes, *, idempotency_key: Optional[str] = None
    ) -> T:
        return self._request(
            "/asr/v1/transcribe",
            {},
            upload=(filename, file),
            idempotency_key=idempotency_key,
        )
