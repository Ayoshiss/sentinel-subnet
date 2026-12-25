"""Chutes TEE verification and end-to-end encryption to the model machine.

Every test builds a fake Chutes machine: a TDX-shaped quote, a signing
certificate, a real ML-KEM-768 key, and an API that only answers if the request
was really encrypted to that key. Each refusal test breaks one check.
"""

from __future__ import annotations

import base64
import datetime
import gzip
import hashlib
import json
import os
import secrets

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import mlkem, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import NameOID

from sentinel.mcp.server import ToolError
from sentinel.mcp.tools import chutes_tee
from sentinel.mcp.tools.chat import ChatSession, parse_chat_spec
from sentinel.mcp.tools.chutes_tee import ChutesTee, verify_instance
from sentinel.tdx import eventlog

API = "https://api.chutes.test"
CHUTE = "chute-1"
REGS = {k: os.urandom(48) for k in eventlog.REGISTERS}
ROW = {"name": "8xh200 test", "version": "1.4.1", **{k.lower(): v.hex().upper() for k, v in REGS.items()}}


class Report:
    def __init__(self, status="UpToDate"):
        self.status = status


def intel_ok(quote):
    return Report()


class Machine:
    """A fake Chutes TEE machine and the evidence it would send."""

    def __init__(self, instance_id="inst-1"):
        self.instance_id = instance_id
        self.kem = mlkem.MLKEM768PrivateKey.generate()
        self.pub_b64 = base64.b64encode(self.kem.public_key().public_bytes_raw()).decode()
        self.rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "attest")])
        now = datetime.datetime.now(datetime.timezone.utc)
        self.cert = (
            x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(self.rsa.public_key()).serial_number(1)
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .sign(self.rsa, hashes.SHA256())
        )
        self.requests = []

    def listed(self, nonces=("n1",)):
        return {"instance_id": self.instance_id, "e2e_pubkey": self.pub_b64, "nonces": list(nonces)}

    def evidence(self, nonce, *, debug=False, regs=None, bind_key=None, signer=None, quote_in_body=None):
        spki = self.cert.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        rd = hashlib.sha256((nonce + (bind_key or self.pub_b64)).encode()).digest() + hashlib.sha256(spki).digest()
        q = bytearray(eventlog.BODY + 584)
        for k, v in (regs or REGS).items():
            o = eventlog.BODY + eventlog.REGISTERS[k]
            q[o : o + 48] = v
        if debug:
            q[eventlog.BODY + eventlog.TD_ATTRIBUTES] = 1
        q[eventlog.BODY + eventlog.REPORT_DATA : eventlog.BODY + eventlog.REPORT_DATA + 64] = rd
        quote_b64 = base64.b64encode(bytes(q)).decode()
        body = json.dumps({"evidence": {"tdx_quote": quote_in_body or quote_b64}, "nonce": nonce}).encode()
        sig = (signer or self.rsa).sign(body, padding.PKCS1v15(), hashes.SHA256())
        return {
            "instance_id": self.instance_id, "tee_type": "tdx", "quote": quote_b64,
            "certificate": base64.b64encode(self.cert.public_bytes(serialization.Encoding.DER)).decode(),
            "signature": base64.b64encode(sig).decode(),
            "attested_body": base64.b64encode(body).decode(),
        }

    def answer(self, headers, blob):
        """Open a request the way the real machine would, and answer it encrypted."""
        assert headers["X-Instance-Id"] == self.instance_id
        kem_ct, iv, ct = blob[:1088], blob[1088:1100], blob[1100:]
        k = HKDF(hashes.SHA256(), 32, salt=kem_ct[:16], info=b"e2e-req-v1").derive(self.kem.decapsulate(kem_ct))
        req = json.loads(gzip.decompress(ChaCha20Poly1305(k).decrypt(iv, ct, None)))
        self.requests.append(req)
        reply = {"choices": [{"message": {"content": "sealed reply"}}], "usage": {"prompt_tokens": 3, "completion_tokens": 2}}
        shared, kem2 = mlkem.MLKEM768PublicKey.from_public_bytes(base64.b64decode(req["e2e_response_pk"])).encapsulate()
        k2 = HKDF(hashes.SHA256(), 32, salt=kem2[:16], info=b"e2e-resp-v1").derive(shared)
        iv2 = os.urandom(12)
        return kem2 + iv2 + ChaCha20Poly1305(k2).encrypt(iv2, gzip.compress(json.dumps(reply).encode()), None)


class FakeChutes:
    """The Chutes API: listings, evidence for any nonce, and E2E invoke."""

    def __init__(self, machines, *, evidence_kw=None):
        self.machines = {m.instance_id: m for m in machines}
        self.evidence_kw = evidence_kw or {}
        self.plain_calls = 0

    def get(self, url, headers):
        if url.endswith("/servers/tdx/measurements"):
            return [ROW]
        if "/e2e/instances/" in url:
            assert headers.get("Authorization") == "Bearer cpk_test"
            return {"instances": [m.listed() for m in self.machines.values()]}
        if "/evidence?nonce=" in url:
            nonce = url.split("nonce=")[1]
            return {"evidence": [m.evidence(nonce, **self.evidence_kw.get(i, {})) for i, m in self.machines.items()]}
        raise AssertionError(url)

    def post_bytes(self, url, headers, blob):
        assert url == f"{API}/e2e/invoke"
        return self.machines[headers["X-Instance-Id"]].answer(headers, blob)


def tee_for(fake):
    return ChutesTee(API, "Authorization", "Bearer cpk_test", get=fake.get, post_bytes=fake.post_bytes, intel=intel_ok)


# --- verify_instance: one broken check per test ---------------------------------

def check(m, nonce="ab" * 32, ev=None, rows=(ROW,), intel=intel_ok):
    return verify_instance(CHUTE, m.listed(), ev or m.evidence(nonce), nonce, list(rows), intel, 0)


def test_a_good_machine_passes_every_check():
    m = Machine()
    v = check(m)
    assert v.instance_id == "inst-1" and v.row == "8xh200 test" and v.tcb == "UpToDate"
    assert v.receipt()["not_checked"] == ["gpu"]


def test_refuses_evidence_for_another_nonce():
    m = Machine()
    with pytest.raises(ToolError, match="nonce"):
        check(m, ev=m.evidence("cd" * 32))


def test_refuses_a_debuggable_td():
    m = Machine()
    with pytest.raises(ToolError, match="debuggable"):
        check(m, ev=m.evidence("ab" * 32, debug=True))


def test_refuses_an_unpublished_image():
    m = Machine()
    other = {k: os.urandom(48) for k in eventlog.REGISTERS}
    with pytest.raises(ToolError, match="published"):
        check(m, ev=m.evidence("ab" * 32, regs=other))


def test_refuses_a_key_that_is_not_bound_to_the_quote():
    m, impostor = Machine(), Machine()
    with pytest.raises(ToolError, match="not bound"):
        check(m, ev=m.evidence("ab" * 32, bind_key=impostor.pub_b64))


def test_refuses_evidence_signed_by_someone_else():
    m = Machine()
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(ToolError, match="signature"):
        check(m, ev=m.evidence("ab" * 32, signer=other))


def test_refuses_a_signed_body_with_a_different_quote():
    m = Machine()
    with pytest.raises(ToolError, match="different quote"):
        check(m, ev=m.evidence("ab" * 32, quote_in_body="AAAA"))


def test_refuses_an_out_of_date_tcb():
    m = Machine()
    with pytest.raises(ToolError, match="TCB"):
        check(m, intel=lambda q: Report("OutOfDate"))


def test_refuses_a_quote_intel_rejects():
    def bad(q):
        raise ValueError("bad signature")
    with pytest.raises(ToolError, match="Intel"):
        check(Machine(), intel=bad)


# --- invoke: encryption to the verified machine ----------------------------------

def test_invoke_encrypts_to_the_verified_machine():
    m = Machine()
    fake = FakeChutes([m])
    reply, verdict = tee_for(fake).invoke(CHUTE, {"model": "x", "messages": [{"role": "user", "content": "secret"}]})
    assert reply["choices"][0]["message"]["content"] == "sealed reply"
    assert m.requests[0]["messages"][0]["content"] == "secret"  # only the machine could open it
    assert verdict.instance_id == "inst-1"


def test_invoke_skips_machines_that_fail_and_uses_the_one_that_passes():
    bad, good = Machine("bad"), Machine("good")
    fake = FakeChutes([bad, good], evidence_kw={"bad": {"debug": True}})
    _, verdict = tee_for(fake).invoke(CHUTE, {"model": "x", "messages": []})
    assert verdict.instance_id == "good" and not bad.requests


def test_invoke_refuses_when_no_machine_verifies():
    m = Machine()
    fake = FakeChutes([m], evidence_kw={"inst-1": {"debug": True}})
    with pytest.raises(ToolError, match="could be verified"):
        tee_for(fake).invoke(CHUTE, {"model": "x", "messages": []})
    assert not m.requests


def test_invoke_refuses_a_machine_whose_listed_key_changed_after_verification():
    m = Machine()
    fake = FakeChutes([m])
    tee = tee_for(fake)
    tee.verified(CHUTE)
    swapped = Machine("inst-1")  # same name, new key, never verified
    fake.machines["inst-1"] = swapped
    with pytest.raises(ToolError, match="busy"):
        tee.invoke(CHUTE, {"model": "x", "messages": []})
    assert not swapped.requests


def test_a_garbled_answer_is_refused():
    m = Machine()
    fake = FakeChutes([m])
    fake.post_bytes = lambda url, headers, blob: b"\x00" * 2000
    with pytest.raises(ToolError, match="could not open"):
        tee_for(fake).invoke(CHUTE, {"model": "x", "messages": []})


def test_verification_is_reused_until_it_expires():
    m = Machine()
    fake = FakeChutes([m])
    clock = [1000.0]
    tee = ChutesTee(API, "Authorization", "Bearer cpk_test", get=fake.get, post_bytes=fake.post_bytes,
                    intel=intel_ok, clock=lambda: clock[0])
    calls = []
    real_get = fake.get
    tee._get = lambda u, h: (calls.append(u), real_get(u, h))[1]
    tee.verified(CHUTE)
    tee.verified(CHUTE)
    assert sum("/evidence" in u for u in calls) == 1
    clock[0] += chutes_tee.VERIFY_TTL + 1
    tee.verified(CHUTE)
    assert sum("/evidence" in u for u in calls) == 2


# --- the chat tool ------------------------------------------------------------------

SPEC = {
    "kind": "chat", "base_url": "https://llm.chutes.test",
    "auth": {"header": "Authorization", "value": "Bearer cpk_test"},
    "models": ["org/sealed-model", "org/plain-model"],
    "e2e": {"api": API, "chutes": {"org/sealed-model": CHUTE}},
}


def test_chat_sends_listed_models_only_to_a_verified_machine():
    m = Machine()
    fake = FakeChutes([m])
    plain = []
    s = ChatSession(parse_chat_spec(json.dumps(SPEC)), tee=tee_for(fake), warm=False,
                    post=lambda u, h, b: plain.append(b) or {"choices": [{"message": {"content": "plain"}}]})
    out = s.complete({"model": "org/sealed-model", "messages": [{"role": "user", "content": "hi"}]})
    assert out["content"] == "sealed reply" and out["tee"]["e2e"] is True and not plain
    out = s.complete({"model": "org/plain-model", "messages": [{"role": "user", "content": "hi"}]})
    assert out["content"] == "plain" and "tee" not in out and len(plain) == 1


def test_chat_never_falls_back_to_plain_text_when_verification_fails():
    m = Machine()
    fake = FakeChutes([m], evidence_kw={"inst-1": {"debug": True}})
    plain = []
    s = ChatSession(parse_chat_spec(json.dumps(SPEC)), tee=tee_for(fake), warm=False,
                    post=lambda u, h, b: plain.append(b) or {})
    with pytest.raises(ToolError, match="could be verified"):
        s.complete({"model": "org/sealed-model", "messages": [{"role": "user", "content": "hi"}]})
    assert not plain


@pytest.mark.parametrize("e2e, msg", [
    ({"api": "http://api.chutes.test", "chutes": {"org/sealed-model": "c"}}, "https"),
    ({"api": API, "chutes": {}}, "map model"),
    ({"api": API, "chutes": {"org/unknown": "c"}}, "not offered"),
    ("yes", "object"),
])
def test_spec_validation(e2e, msg):
    with pytest.raises(ToolError, match=msg):
        parse_chat_spec(json.dumps(dict(SPEC, e2e=e2e)))


def test_spec_without_e2e_still_works():
    spec = parse_chat_spec(json.dumps({k: v for k, v in SPEC.items() if k != "e2e"}))
    assert spec.e2e_api is None and spec.e2e_chutes == ()
    assert "cpk_test" not in repr(spec)
