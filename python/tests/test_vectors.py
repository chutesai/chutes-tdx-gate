"""Every vector the gate consumes (spec/vectors), through the Python library."""

import asyncio
import base64
import hashlib
import json
import os

import pytest

from chutes_tdx_gate import attest, e2e, strict_json
from chutes_tdx_gate.asgi import GateMiddleware
from chutes_tdx_gate.config import ConfigError, parse_config
from helpers import VECTORS, load, open_answer, open_sse
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey


def test_sha256sums():
    with open(os.path.join(VECTORS, "SHA256SUMS")) as stream:
        lines = [line.split() for line in stream if line.strip()]
    # The contract's lines for the files the gate consumes (spec/SPEC.md).
    assert sorted(name for _, name in lines) == ["e2e_v2.json", "health.json", "lease.json", "mlkem768.py", "reportdata.json"]
    for digest, name in lines:
        with open(os.path.join(VECTORS, name), "rb") as stream:
            assert hashlib.sha256(stream.read()).hexdigest() == digest, name


def test_reportdata():
    v = load("reportdata.json")
    assert bytes.fromhex(v["tag_hex"]) == attest.TAG
    keys = {}
    for name, entry in v["keys"].items():
        key = e2e.ServerKey.from_seed(bytes.fromhex(entry["seed_d_z_hex"]))
        assert key.public_key == base64.b64decode(entry["public_key_b64"]), name
        keys[name] = key.public_key
    for case in v["cases"]:
        got = attest.reportdata(bytes.fromhex(case["nonce_hex"]), keys[case["public_key"]])
        assert got.hex() == case["report_data_hex"], case["name"]
    first = attest.reportdata(bytes.fromhex(v["cases"][0]["nonce_hex"]), keys[v["cases"][0]["public_key"]]).hex()
    for wrong in v["wrong_forms_for_cases_0"]:
        assert wrong["report_data_hex"] != first, wrong["name"]
    query = v["attest"]["request"].split("?", 1)[1].encode()
    assert attest.parse_nonce_query(query) == bytes.fromhex(v["cases"][0]["nonce_hex"])
    for refused in v["attest"]["refused_queries"]:
        with pytest.raises(ValueError):
            attest.parse_nonce_query(refused["query"].encode())
    quote = b"\x01\x02\x03"
    assert attest.answer(quote, keys["vm-1"]) == (
        b'{"quote":"' + base64.b64encode(quote) + b'","public_key":"' + v["attest"]["answer_shape"]["public_key"].encode() + b'"}')


@pytest.fixture(scope="module")
def e2e_vectors():
    return load("e2e_v2.json")


def test_requests_in_order(e2e_vectors):
    v = e2e_vectors
    key = e2e.ServerKey.from_seed(bytes.fromhex(v["vm_key"]["seed_d_z_hex"]))
    assert key.public_key == base64.b64decode(v["vm_key"]["public_key_b64"])
    routes = e2e.Routes([{"path": r["path"], "stream": r["stream"], "app_path": r["path"]} for r in v["routes"]])
    cache = e2e.ReplayCache()
    own = e2e.Identity(v["identity"]["endpoint_id"], v["identity"]["instance_id"])
    assert len(v["requests"]) == 34
    for case in v["requests"]:
        identity = e2e.Identity() if case.get("own") == "unknown" else own
        expect = case["expect"]
        try:
            opened = e2e.open_request(key, base64.b64decode(case["blob_b64"]), presented_path=case["presented_path"],
                                      method=case["method"], routes=routes, identity=identity, cache=cache,
                                      now_ms=case["now_ms"])
        except e2e.Refusal as exc:
            assert "refused" in expect, f"{case['name']}: refused {exc.status} {exc.code}"
            assert [exc.status, exc.code] == expect["refused"], case["name"]
            continue
        assert expect.get("admit"), f"{case['name']}: admitted, expected {expect}"
        assert opened.body == expect["body"] and opened.path == expect["path"] and opened.stream == expect["stream"]
        assert opened.nonce == expect["nonce"]
        assert hashlib.sha256(opened.response_key).hexdigest() == expect["e2e_response_pk_sha256"]


def test_answers_and_stream(e2e_vectors):
    v = e2e_vectors
    resp = MLKEM768PrivateKey.from_seed_bytes(bytes.fromhex(v["response_key"]["seed_d_z_hex"]))
    blobs = {c["name"].split(" ", 1)[0]: base64.b64decode(c["blob_b64"]) for c in v["requests"]}
    for case in v["answers"]:
        digest = hashlib.sha256(blobs[case["request"]]).digest()
        try:
            status, body = open_answer(resp, digest, base64.b64decode(case["blob_b64"]))
            if status != case["http_status"]:
                raise ValueError("presented status differs")
        except Exception:  # noqa: BLE001
            assert "refused" in case["expect"], case["name"]
            continue
        assert case["expect"] == {"status": status, "body_b64": base64.b64encode(body).decode()}, case["name"]
        if "wire_body" in case:
            assert case["wire_body"].encode() == e2e.answer_body(base64.b64decode(case["blob_b64"]))
    stream = v["stream"]
    digest = hashlib.sha256(blobs[stream["request"]]).digest()
    raw = base64.b64decode(stream["sse_b64"])
    assert base64.b64encode(open_sse(resp, digest, raw, 200)).decode() == stream["expect"]["data_b64"]
    lines = [line for line in raw.split(b"\n\n") if line]
    init, chunks = lines[0], lines[1:]
    for variant in stream["variants"]:
        seq = list(chunks)
        if "drop_chunk" in variant:
            del seq[variant["drop_chunk"]]
        elif "swap" in variant:
            i, j = variant["swap"]
            seq[i], seq[j] = seq[j], seq[i]
        elif "repeat" in variant:
            seq.insert(variant["repeat"], seq[variant["repeat"]])
        with pytest.raises(Exception):
            open_sse(resp, digest, b"\n\n".join([init, *seq]) + b"\n\n", 200)


def test_refusal_bodies(e2e_vectors):
    v = e2e_vectors
    assert sorted(e2e.CODES) == sorted(v["relay_passes"]["codes"]) and len(e2e.CODES) == 15
    for code, body in v["refusal_bodies"].items():
        assert e2e.refusal(code).body() == body.encode(), code


def test_replay_bound(e2e_vectors):
    bound = e2e_vectors["replay_cache"]
    cache = e2e.ReplayCache(max_entries=bound["max_entries"])
    for step in bound["sequence"]:
        nonce = (step["nonce"] * 43)[:43]
        try:
            cache.admit(nonce, step["ts"], step["now_ms"])
            got = "admitted"
        except e2e.Refusal as exc:
            got = [exc.status, exc.code]
            if "retry_after" in step:
                assert exc.retry_after == step["retry_after"]
        assert got == step["expect"], step


def probe_healthy(status, body_bytes, event):
    return event is None and status is not None and 200 <= status <= 299 and body_bytes <= 4096


def test_health():
    cases = load("health.json")["cases"]
    assert len(cases) == 10
    for case in cases:
        want = case["expect"].startswith("healthy")
        assert probe_healthy(case["status"], case["body_bytes"], case["event"]) == want, case
    assert probe_healthy(200, 0, None) and not probe_healthy(503, 0, None)


def test_strict_json_numbers():
    # The kit's own cases, not the contract's (spec/SPEC.md): the Go reader's tests read the same file.
    with open(os.path.join(os.path.dirname(VECTORS), "strict_json", "numbers.json"), "rb") as stream:
        cases = json.load(stream)["cases"]
    assert len(cases) == 60
    for case in cases:
        assert case["expect"] in ("accept", "refuse"), case["name"]
        doc = case["doc"].encode()
        for raw in (doc, b'{"b":[' + doc + b"]}"):
            try:
                strict_json.loads(raw)
                got = "accept"
            except ValueError:
                got = "refuse"
            assert got == case["expect"], case["name"]


def lease_body(spec):
    return bytes((spec["first"] + i) % 256 for i in range(spec["len"]))


def test_lease_configs():
    v = load("lease.json")
    for case in v["configs"]:
        doc = json.dumps({**v["base_config"], **case["set"]}).encode()
        if case["expect"] == "accept":
            assert parse_config(doc).lease_app_path == case["lease_app_path"], case["name"]
        else:
            with pytest.raises(ConfigError):
                parse_config(doc)


def test_lease_requests():
    """Each request through GateMiddleware (its identity unknown, then known) in front of a stand-in
    app that records what reaches it and answers 418 with a header and a body."""
    v = load("lease.json")
    received = []

    async def app(scope, receive, send):
        body = b""
        while True:
            message = await receive()
            body += message.get("body", b"")
            if not message.get("more_body"):
                break
        received.append((scope["method"], scope["path"], list(scope["headers"]), body))
        await send({"type": "http.response.start", "status": 418, "headers": [(b"x-app", b"must-not-pass")]})
        await send({"type": "http.response.body", "body": b"the app's answer"})

    async def exchange(gate, case):
        body = lease_body(case["body"])
        headers = [(b"host", b"10.128.0.7:8080"), (b"accept-encoding", b"identity"), (b"connection", b"close"),
                   (b"user-agent", b"chutes-vms-controller/1")]
        framing = case["framing"]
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
            headers.append((b"content-length", str(case["declared_length"]).encode()))
            messages = []  # the declared body is never sent: the answer comes before it
        else:
            assert framing == "none"
            messages = [{"type": "http.request", "body": b"", "more_body": False}]

        async def receive():
            if messages:
                return messages.pop(0)
            await asyncio.Event().wait()

        sent = []

        async def send(message):
            sent.append(message)
        scope = {"type": "http", "method": case["method"], "path": v["path"], "query_string": b"", "headers": headers}
        await asyncio.wait_for(gate(scope, receive, send), 5)
        return sent

    async def run():
        for on in (True, False):
            doc = dict(v["base_config"])
            if on:
                doc["lease"] = {"app_path": "/v1/lease"}
            gate = GateMiddleware(app, json.dumps(doc).encode(), start_identity=False)
            for known in (False, True):
                if known:
                    gate.set_identity(e2e.Identity("6b1c0e7e-4d0b-4f2a-9a57-1f3d2c8b9e40", "5813945712345678901"))
                for case in v["requests"]:
                    if case["lease"] != on:
                        continue
                    name = f"{case['name']} (identity known: {known})"
                    sent = await exchange(gate, case)
                    start, expect = sent[0], case["expect"]
                    headers = {k.decode(): val.decode() for k, val in start["headers"]}
                    assert start["status"] == expect["status"], name
                    assert b"".join(m.get("body", b"") for m in sent[1:]) == base64.b64decode(expect["answer_body_b64"]), name
                    assert "content-type" not in headers and "transfer-encoding" not in headers, name
                    assert headers.get("allow") == ("POST" if expect["status"] == 405 else None), name
                    assert headers.get("content-length", "0") == "0" and ("content-length" in headers) != (expect["status"] == 204), name
                    if expect["forwarded"] is None:
                        continue
                    want = lease_body(expect["forwarded"])
                    for _ in range(500):
                        if received:
                            break
                        await asyncio.sleep(0.01)
                    assert received.pop(0) == ("POST", "/v1/lease", [
                        (b"host", b"127.0.0.1"), (b"content-type", b"application/octet-stream"),
                        (b"content-length", str(len(want)).encode())], want), name
            await asyncio.sleep(0.3)
            assert received == [], f"lease on={on}: unexpected forwards"
    asyncio.run(run())
