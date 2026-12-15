import hashlib
import hmac
import time
import unittest

import httpx

import antapi


def ok(data):
    return httpx.Response(
        200,
        json={"code": 0, "data": data},
        headers={
            "X-Request-ID": "req",
            "X-AntAPI-Receipt-ID": "receipt",
            "X-AntAPI-Debit-Atoms": "9999999999999999999",
        },
    )


class Tests(unittest.IsolatedAsyncioTestCase):
    async def test_routes(self):
        requests = []

        def handler(request):
            requests.append(request)
            if request.url.path.endswith("synthesize"):
                return httpx.Response(
                    200, content=b"wav", headers={"Content-Type": "audio/wav"}
                )
            return ok({"status": "completed"})

        transport = httpx.MockTransport(handler)
        with antapi.AntAPI("test", transport=transport) as sync:
            async with antapi.AsyncAntAPI("test", transport=transport) as aio:
                for c in (sync, aio):
                    d = "example.com"
                    batch = c.whois.batch
                    for path, call, method, paid in [
                        (
                            "domain/v1/profile",
                            lambda: c.domain.profile(d),
                            "POST",
                            True,
                        ),
                        ("dns/v1/lookup", lambda: c.dns.lookup(d), "POST", True),
                        ("dns/v1/batch", lambda: c.dns.batch([d]), "POST", True),
                        (
                            "dns/v1/email-security",
                            lambda: c.dns.email_security(d),
                            "POST",
                            True,
                        ),
                        ("ip/v1/lookup", lambda: c.ip.lookup("1.1.1.1"), "POST", True),
                        ("ip/v1/batch", lambda: c.ip.batch(["1.1.1.1"]), "POST", True),
                        ("ssl/v1/inspect", lambda: c.ssl.inspect(d), "POST", True),
                        ("ssl/v1/batch", lambda: c.ssl.batch([d]), "POST", True),
                        (
                            "whois/v1/domains/" + d,
                            lambda: c.whois.lookup(d),
                            "GET",
                            True,
                        ),
                        ("whois/v1/tlds", c.whois.tlds, "GET", False),
                        ("whois/v1/batches", lambda: batch.create([d]), "POST", True),
                        ("whois/v1/batches/j", lambda: batch.wait("j"), "GET", False),
                        (
                            "whois/v1/batches/j/results?cursor=a%2Bb&limit=5",
                            lambda: batch.results("j", cursor="a+b", limit=5),
                            "GET",
                            False,
                        ),
                        (
                            "whois/v1/batches/j:cancel",
                            lambda: batch.cancel("j"),
                            "POST",
                            False,
                        ),
                        ("web/v1/search", lambda: c.web.search("test"), "POST", True),
                        (
                            "web/v1/fetch",
                            lambda: c.web.fetch("https://example.com"),
                            "POST",
                            True,
                        ),
                        (
                            "ocr/v1/recognize",
                            lambda: c.ocr.recognize("a.pdf", b"data"),
                            "POST",
                            True,
                        ),
                        (
                            "asr/v1/transcribe",
                            lambda: c.asr.transcribe("a.wav", b"data"),
                            "POST",
                            True,
                        ),
                        (
                            "tts/v1/synthesize",
                            lambda: c.tts.synthesize("hello"),
                            "POST",
                            True,
                        ),
                    ]:
                        result = call() if c is sync else await call()
                        req = requests[-1]
                        self.assertEqual(str(req.url), "https://api.antapi.dev/" + path)
                        self.assertEqual(req.method, method)
                        self.assertEqual(req.headers["authorization"], "Bearer test")
                        self.assertEqual("idempotency-key" in req.headers, paid)
                        if path.startswith("tts"):
                            self.assertEqual(result.data, b"wav")
                        else:
                            self.assertEqual(
                                (
                                    result.request_id,
                                    result.metadata.receipt_id,
                                    result.metadata.debit_atoms,
                                ),
                                ("req", "receipt", "9999999999999999999"),
                            )
                self.assertEqual(requests[16].content, requests[-3].content)
                self.assertIn(b'filename="a.pdf"', requests[16].content)
                with self.assertRaises(ValueError):
                    sync.whois.lookup("..")

    def test_errors(self):
        for status, kind in [
            (400, "Validation"),
            (401, "Auth"),
            (403, "Auth"),
            (402, "InsufficientBalance"),
            (429, "RateLimit"),
            (502, "Upstream"),
            (504, "Upstream"),
            (200, ""),
            (307, ""),
            (0, ""),
        ]:
            calls = []

            def fail(req):
                calls.append(req)
                if not status:
                    raise httpx.ReadTimeout("timeout")
                return httpx.Response(
                    status,
                    json={"code": 7, "error": "bad"},
                    headers={"Retry-After": "10", "Location": "https://example.com"},
                )

            with antapi.AntAPI("test", transport=httpx.MockTransport(fail)) as c:
                with self.assertRaises(
                    getattr(antapi, "AntAPI" + kind + "Error")
                ) as caught:
                    c.domain.profile("example.com")
                self.assertEqual(len(calls), 1)
                self.assertEqual(
                    caught.exception.idempotency_key,
                    calls[0].headers["Idempotency-Key"],
                )
                if status:
                    self.assertEqual(caught.exception.retry_after, "10")
                    self.assertEqual(caught.exception.code, 7)

    def test_webhook(self):
        for t, expected in [(int(time.time()), True), (1, False)]:
            body = b'{"x": 1}'
            digest = hmac.new(
                b"secret", str(t).encode() + b"." + body, hashlib.sha256
            ).hexdigest()
            sig = f"t={t},v1={digest}"
            self.assertEqual(
                antapi.verify_whois_webhook_signature(body, sig, "secret"), expected
            )
            self.assertFalse(
                antapi.verify_whois_webhook_signature(body + b" ", sig, "secret")
            )
