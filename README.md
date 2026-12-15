# AntAPI for Python

Query domain risk, registration, email security, TLS and hosting, or process web pages, documents and speech through [AntAPI](https://antapi.dev/docs). Verified email signup includes **$2 in permanent credit**. Set `ANTAPI_API_KEY` to a [project key](https://app.antapi.dev) in your server environment. Keep it out of browser bundles, logs and source control.

## First request

Requires Python 3.9+ and httpx. Install from this checkout with `python -m pip install .`. After publication, install with `python -m pip install antapi`.

```python
from antapi import AntAPI

with AntAPI() as client:
    result = client.domain.profile("example.com")
    print(result.data["risk"]["score"], result.data["coverage"], result.request_id)
```

For async applications, reuse one client across calls and close it on shutdown.

```python
import asyncio
from antapi import AsyncAntAPI

async def main():
    async with AsyncAntAPI() as client:
        print((await client.whois.tlds()).data)

asyncio.run(main())
```

The profile call is billable. For a free connection check use `client.whois.tlds()`. Inspect coverage before interpreting the score. An unavailable engine can leave gaps in the assessment.

## Methods and USD prices

| Product | Client methods | Unit price |
| --- | --- | --- |
| Domain | `domain.profile` | $0.005/request |
| WHOIS | `whois.lookup`, `whois.batch.create` | $0.001/domain, batch billed on successful unique items |
| DNS | `dns.lookup`, `dns.email_security`, `dns.batch` | $0.001/lookup, $0.003/audit, $0.0008/batch domain |
| SSL | `ssl.inspect`, `ssl.batch` | $0.002/inspection, $0.0016/batch domain |
| IP | `ip.lookup`, `ip.batch` | $0.001/lookup, $0.0008/batch IP |
| Web | `web.search`, `web.fetch` | $0.005/search, $0.002/fetch |
| OCR | `ocr.recognize` | $0.002/page |
| ASR | `asr.transcribe` | $0.12/hour |
| TTS | `tts.synthesize` | $0.15/10k weighted characters |

Check [current prices](https://antapi.dev/pricing) before sending traffic. Pass the main value first, e.g. `client.dns.email_security("example.com", analyze_spf=True)`. For uploads pass a filename and bytes, e.g. `client.ocr.recognize("scan.pdf", content, purpose="text_recognition")`. TTS returns WAV as `bytes`.

## Recovering a request

Paid operations generate a UUID by default. For recovery across process restarts, persist a unique key **before** the first attempt. Reuse that key with identical input for the same logical operation. A timeout can happen after billing, and synchronous responses may be unavailable for replay. The SDK never retries automatically or follows redirects.

Catch `AntAPIError` to inspect `status`, `code`, `idempotency_key` and `metadata`. Success and failure metadata expose `request_id`, `receipt_id`, `debit_atoms` when present. Atoms remain decimal strings. Subclasses include `AntAPIValidationError`, `AntAPIAuthError`, `AntAPIInsufficientBalanceError`, `AntAPIRateLimitError` (see `retry_after`) and `AntAPIUpstreamError`.

## WHOIS batch

Set `saved_key` to the persisted key. HTTP 202 means accepted. Save the job ID before polling. The free `status`, `results` and `cancel` calls take the job ID. The bounded `wait` helper polls status only. Check individual rows for partial failures.

```python
with AntAPI() as client:
    batch = client.whois.batch
    job = batch.create(["example.com"], idempotency_key=saved_key)
    job_id = job.data["job_id"]
    final = batch.wait(job_id)
    if final.data["status"] == "completed":
        cursor = None
        while True:
            page = batch.results(job_id, cursor=cursor, limit=50).data
            print(page["results"])
            if not page["has_more"]:
                break
            cursor = page["next_cursor"]
```

For [signed callbacks](https://antapi.dev/docs/apis/whois/batch), supply `webhook_url` and `webhook_secret` on creation. Verify the original bytes before parsing JSON with `verify_whois_webhook_signature(raw_body, signature_header, secret)` from the package. Use the `X-AntAPI-Signature` header. The default timestamp tolerance is 300 seconds. Deduplicate deliveries by job ID.

## Explore without a key

[Domain profile](https://antapi.dev/tools/domain-profile) · [WHOIS](https://antapi.dev/tools/whois) · [DNS](https://antapi.dev/tools/dns) · [Email security](https://antapi.dev/tools/email-security) · [TLS](https://antapi.dev/tools/ssl-checker) · [IP/ASN](https://antapi.dev/tools/ip-lookup)

For agents, connect to the [hosted MCP server](https://github.com/antapi-dev/antapi-mcp) at `https://api.antapi.dev/mcp` using browser OAuth. [SDK guide](https://antapi.dev/docs/connect/sdks) · [MCP setup](https://antapi.dev/docs/connect/mcp) · [CLI](https://github.com/antapi-dev/antapi-cli) · [API documentation](https://antapi.dev/docs)

## Development

Run `python -m pip install . mypy && python -m unittest && python -m mypy antapi`. Tests use mock transports. For releases, configure PyPI trusted publishing for `antapi-dev/antapi-python`, workflow `release.yml`, environment `pypi`. A matching `vX.Y.Z` tag triggers publication after tests.

MIT licensed.
