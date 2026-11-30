"""The lease route (spec section 4.5) in the library form (the Go gate's pkg/gate/lease_test.go, mirrored)."""

import asyncio
import json
import logging
import time

import pytest

from chutes_tdx_gate.asgi import GateMiddleware
from chutes_tdx_gate.config import ConfigError, parse_config
import chutes_tdx_gate.asgi as asgi_module
from test_asgi import NOW, FakeQuoter, config, request, sealed

LEASE_APP_PATH = "/v1/lease"


def lease_config(on=True, **over) -> bytes:
    """The tests' configuration (test_asgi.config) with the lease key (on) and ``over`` set."""
    doc = json.loads(config())
    if on:
        doc["lease"] = {"app_path": LEASE_APP_PATH}
    doc.update(over)
    return json.dumps(doc).encode()


def ticket(n: int) -> bytes:
    return bytes((i * 7 + 3) % 256 for i in range(n))


class LeaseApp:
    """A stand-in app: it records each ticket that reaches /v1/lease, then waits for ``release``
    (when set) and answers with ``answer``; the E2E routes get 201."""

    def __init__(self, answer=None):
        self.calls = []
        self.release = None
        self.answer = answer
        self.cancelled = 0

    async def __call__(self, scope, receive, send):
        body = b""
        while True:
            message = await receive()
            body += message.get("body", b"")
            if not message.get("more_body"):
                break
        if scope["path"] != LEASE_APP_PATH:
            await send({"type": "http.response.start", "status": 201, "headers": []})
            await send({"type": "http.response.body", "body": b"echo:" + body})
            return
        self.calls.append((scope["method"], scope["path"], list(scope["headers"]), body))
        try:
            if self.release is not None:
                await self.release.wait()
            if self.answer is not None:
                await self.answer(send)
                return
            await send({"type": "http.response.start", "status": 204, "headers": []})
            await send({"type": "http.response.body", "body": b""})
        except asyncio.CancelledError:
            self.cancelled += 1
            raise


def make_gate(app, on=True, **over):
    return GateMiddleware(app, lease_config(on, **over), test_identity=True, quoter=FakeQuoter(), clock=lambda: NOW)


async def lease(gate, method="POST", body=b"", *, framing="content-length", declared=None, timeout=2.0):
    """One request to /lease as the validator sends it, the body framed as ``framing`` says
    (content-length, chunked, none, declared-only: the declared body never sent, unterminated:
    the body sent with more to come that never comes); the answer must come within ``timeout``."""
    headers = [(b"host", b"10.128.0.7:8080"), (b"accept-encoding", b"identity"), (b"connection", b"close"),
               (b"user-agent", b"chutes-vms-controller/1")]
    if framing != "none":
        headers.append((b"content-type", b"application/octet-stream"))
    if framing == "content-length":
        headers.append((b"content-length", str(len(body)).encode()))
        messages = [{"type": "http.request", "body": body, "more_body": False}]
    elif framing == "chunked":
        headers.append((b"transfer-encoding", b"chunked"))
        parts = [body[i:i + 4096] for i in range(0, len(body), 4096)] or [b""]
        messages = [{"type": "http.request", "body": p, "more_body": i < len(parts) - 1} for i, p in enumerate(parts)]
    elif framing == "declared-only":
        headers.append((b"content-length", str(declared).encode()))
        messages = []
    elif framing == "unterminated":
        headers.append((b"transfer-encoding", b"chunked"))
        messages = [{"type": "http.request", "body": body, "more_body": True}]
    else:
        assert framing == "none"
        messages = [{"type": "http.request", "body": b"", "more_body": False}]

    async def receive():
        if messages:
            return messages.pop(0)
        await asyncio.Event().wait()  # nothing more is sent

    sent = []

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "method": method, "path": "/lease", "query_string": b"", "headers": headers}
    await asyncio.wait_for(gate(scope, receive, send), timeout)
    start = sent[0]
    return start["status"], {k.decode(): v.decode() for k, v in start["headers"]}, b"".join(m.get("body", b"") for m in sent[1:])


def answered(result, status):
    got, headers, body = result
    assert (got, body) == (status, b""), result
    if status == 204:
        assert headers == {}
    else:
        assert headers == {"content-length": "0", **({"allow": "POST"} if status == 405 else {})}


async def until(cond, timeout=3.0):
    deadline = time.monotonic() + timeout
    while not cond():
        assert time.monotonic() < deadline, "timed out"
        await asyncio.sleep(0.01)


def forwarded(body):
    return ("POST", LEASE_APP_PATH, [(b"host", b"127.0.0.1"), (b"content-type", b"application/octet-stream"),
                                     (b"content-length", str(len(body)).encode())], body)


def test_lease_config():
    assert parse_config(config()).lease_app_path is None
    for path in ("/v1/lease", "/lease", "/health"):
        doc = json.loads(config())
        doc["lease"] = {"app_path": path}
        assert parse_config(json.dumps(doc).encode()).lease_app_path == path
    routes = [{"path": "/v1/compress", "stream": False, "app_path": "/v1/compress"},
              {"path": "/lease", "stream": False, "app_path": "/v1/lease"}]
    for on in (True, False):
        for over in ({"routes": routes}, {"health_path": "/lease"}):
            with pytest.raises(ConfigError):
                parse_config(lease_config(on, **over))
    for value in (None, "/v1/lease", {}, {"app_path": "/v1/lease", "timeout_s": 10}, {"app_path": None},
                  {"app_path": "/V1/lease"}, {"app_path": "/"}, {"app_path": "http://127.0.0.1:9000/v1/lease"}):
        with pytest.raises(ConfigError):
            parse_config(lease_config(False, lease=value))


# The 204 is sent while the app still holds the ticket unanswered.
def test_answered_before_the_app():
    async def run():
        app = LeaseApp()
        app.release = asyncio.Event()
        gate = make_gate(app)
        start = time.monotonic()
        answered(await lease(gate, body=ticket(100)), 204)
        assert time.monotonic() - start < 1
        await until(lambda: len(app.calls) == 1)
        assert app.calls == [forwarded(ticket(100))] and len(gate._lease_tasks) == 1
        app.release.set()
        await until(lambda: not gate._lease_tasks)
    asyncio.run(run())


async def answer_200(send):
    await send({"type": "http.response.start", "status": 200,
                "headers": [(b"x-app-secret", b"no"), (b"set-cookie", b"a=b"), (b"content-type", b"text/plain")]})
    await send({"type": "http.response.body", "body": b"the app's answer"})


async def answer_500(send):
    await send({"type": "http.response.start", "status": 500, "headers": []})
    await send({"type": "http.response.body", "body": b'{"error":"down"}'})


async def answer_huge(send):
    await send({"type": "http.response.start", "status": 200, "headers": []})
    chunk = b"x" * (1 << 20)
    for _ in range(64):
        await send({"type": "http.response.body", "body": chunk, "more_body": True})
    await send({"type": "http.response.body", "body": b""})


async def answer_slow(send):
    await asyncio.sleep(1.5)
    await send({"type": "http.response.start", "status": 503, "headers": [(b"retry-after", b"5")]})
    await send({"type": "http.response.body", "body": b""})


async def answer_fails(send):
    raise RuntimeError("the app failed")


# Whatever the app answers, and however long it takes, the caller gets the same 204 at once.
@pytest.mark.parametrize("answer", [answer_200, answer_500, answer_huge, answer_slow, answer_fails])
def test_the_app_never_reaches_the_caller(answer):
    async def run():
        app = LeaseApp(answer)
        gate = make_gate(app)
        for i in range(2):
            start = time.monotonic()
            answered(await lease(gate, body=ticket(64)), 204)
            assert time.monotonic() - start < 1
            await until(lambda: len(app.calls) == i + 1)
        assert app.calls == [forwarded(ticket(64))] * 2
    asyncio.run(run())


# The app receives POST <lease.app_path> with only host, content-type: application/octet-stream and
# content-length, and the ticket's bytes as sent; none of the caller's headers.
def test_forward_exactly():
    async def run():
        app = LeaseApp()
        gate = make_gate(app)
        sent = b"\x00tick\r\n\xffet"
        answered(await lease(gate, body=sent), 204)
        await until(lambda: app.calls)
        assert app.calls == [forwarded(sent)]
    asyncio.run(run())


# At most LEASE_FORWARDS tickets are on their way to the app; more are dropped, still 204.
def test_forward_bound():
    async def run():
        app = LeaseApp()
        app.release = asyncio.Event()
        gate = make_gate(app)
        for i in range(6):
            answered(await lease(gate, body=ticket(10 + i)), 204)
        await until(lambda: len(app.calls) == 4)
        await asyncio.sleep(0.2)
        assert len(app.calls) == 4 and len(gate._lease_tasks) == 4
        app.release.set()
        await until(lambda: not gate._lease_tasks)
        answered(await lease(gate, body=ticket(3)), 204)
        await until(lambda: len(app.calls) == 5)
        assert app.calls[-1] == forwarded(ticket(3))
    asyncio.run(run())


# An app that does not finish within LEASE_FORWARD_TIMEOUT is closed, and its slot freed.
def test_forward_timeout(monkeypatch):
    monkeypatch.setattr(asgi_module, "LEASE_FORWARD_TIMEOUT", 0.1)

    async def run():
        app = LeaseApp()
        app.release = asyncio.Event()  # never set
        gate = make_gate(app)
        for _ in range(4):
            answered(await lease(gate, body=ticket(5)), 204)
        await until(lambda: len(app.calls) == 4)
        await until(lambda: not gate._lease_tasks)
        assert app.cancelled == 4
        answered(await lease(gate, body=ticket(6)), 204)
        await until(lambda: len(app.calls) == 5)
    asyncio.run(run())


# The other answers, each with no body: 413 over 8192 bytes, 405 for another method, 404 without
# the lease key (any method); 204 for 0..8192 bytes, nothing forwarded for 0.
def test_answers():
    async def run():
        app = LeaseApp()
        gate = make_gate(app)
        for framing in ("content-length", "chunked"):
            answered(await lease(gate, body=ticket(8193), framing=framing), 413)
            answered(await lease(gate, body=ticket(4 * 8192), framing=framing), 413)
            answered(await lease(gate, body=ticket(8192), framing=framing), 204)
            answered(await lease(gate, body=ticket(1), framing=framing), 204)
            answered(await lease(gate, body=b"", framing=framing), 204)
        answered(await lease(gate, framing="none"), 204)
        for method in ("GET", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"):
            answered(await lease(gate, method, framing="none"), 405)
        answered(await lease(gate, "PUT", ticket(10)), 405)
        answered(await lease(gate, "GET", ticket(8193)), 405)
        await until(lambda: len(app.calls) == 4)
        await asyncio.sleep(0.2)
        assert [c[3] for c in app.calls] == [ticket(8192), ticket(1)] * 2

        off = LeaseApp()
        gate = make_gate(off, on=False)
        for method in ("POST", "GET", "PUT"):
            answered(await lease(gate, method, ticket(10)), 404)
        answered(await lease(gate, body=ticket(8193)), 404)
        answered(await lease(gate, "GET", framing="none"), 404)
        await asyncio.sleep(0.2)
        assert off.calls == []
    asyncio.run(run())


# A declared length over 8192 is refused before anything is read, and a body of unknown length is
# read to 8193 bytes at most: neither waits for the rest.
def test_over_cap_not_read():
    async def run():
        app = LeaseApp()
        gate = make_gate(app)
        answered(await lease(gate, framing="declared-only", declared=8193), 413)
        answered(await lease(gate, framing="declared-only", declared=1 << 20), 413)
        answered(await lease(gate, body=ticket(8193), framing="unterminated"), 413)
        assert app.calls == []
    asyncio.run(run())


# The lease route works before the identity is known (it binds nothing to it).
def test_identity_not_needed():
    async def run():
        app = LeaseApp()
        raw = lease_config(identity={"source": "gce-metadata"})
        gate = GateMiddleware(app, raw, quoter=FakeQuoter(), clock=lambda: NOW, start_identity=False)
        assert not gate.identity.known
        answered(await lease(gate, body=ticket(20)), 204)
        await until(lambda: len(app.calls) == 1)
    asyncio.run(run())


# /lease is never an E2E route, and the forwards use none of the E2E routes' in-flight cap, memory
# budget or replay cache: with max_inflight 1 and every forward slot held, an E2E request is served.
def test_apart_from_e2e():
    async def run():
        off = make_gate(LeaseApp(), on=False)
        _, blob, _ = request(off, "/lease")
        answered(await lease(off, body=blob), 404)

        app = LeaseApp()
        app.release = asyncio.Event()
        doc = json.loads(lease_config())
        doc["limits"]["max_inflight"] = 1
        gate = GateMiddleware(app, json.dumps(doc).encode(), test_identity=True, quoter=FakeQuoter(), clock=lambda: NOW)
        for _ in range(4):
            answered(await lease(gate, body=ticket(8)), 204)
        await until(lambda: len(app.calls) == 4)
        assert gate.budget.used == 0
        caller, blob, _ = request(gate)
        out = []

        async def receive():
            return {"type": "http.request", "body": blob, "more_body": False}

        async def send(message):
            out.append(message)
        await gate({"type": "http", "method": "POST", "path": "/v1/compress", "query_string": b"", "headers": []},
                   receive, send)
        result = (out[0]["status"], {k.decode(): v.decode() for k, v in out[0]["headers"]},
                  b"".join(m.get("body", b"") for m in out[1:]))
        assert sealed(caller, result) == (201, b"echo:{}")
        assert len(gate.cache) == 1
        app.release.set()
    asyncio.run(run())


# The lease route holds nothing of the key: a middleware called from another process serves it.
def test_lease_in_another_process(monkeypatch):
    async def run():
        app = LeaseApp()
        gate = make_gate(app)
        monkeypatch.setattr(gate, "_pid", gate._pid + 1)
        answered(await lease(gate, body=ticket(9)), 204)
        await until(lambda: len(app.calls) == 1)
    asyncio.run(run())


# The log names the route, the status and whether the ticket was forwarded: no byte of it.
def test_lease_log(caplog):
    async def run():
        app = LeaseApp()
        app.release = asyncio.Event()
        gate = make_gate(app)
        for _ in range(5):
            answered(await lease(gate, body=b"lease-ticket-secret-bytes"), 204)
        answered(await lease(gate, "GET", framing="none"), 405)
        app.release.set()
    with caplog.at_level(logging.INFO, logger="chutes_tdx_gate"):
        asyncio.run(run())
    lines = [r.getMessage() for r in caplog.records if r.name == "chutes_tdx_gate"]
    assert sorted(lines) == ["lease status=204 forward=dropped"] + ["lease status=204 forward=forwarded"] * 4 + [
        "lease status=405"]
    assert "secret" not in caplog.text and "octet" not in caplog.text

