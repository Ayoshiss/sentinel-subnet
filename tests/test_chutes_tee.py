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
ROW_15 = {**ROW, "version": "1.5.0"}
ROW_16 = {**ROW, "version": "1.6.0", "nvswitch_count": 4}
WORK = {"image_digest": "sha256:" + "5a" * 32, "chute_id": CHUTE, "config_id": "config-1"}
GPU, SWITCHES = '[{"arch":"HOPPER"}]', "[1,2,3,4]"


def sha(*parts):
    return hashlib.sha256(b"".join(p if isinstance(p, bytes) else p.encode() for p in parts)).digest()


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

    def evidence(self, nonce, *, debug=False, regs=None, bind_key=None, signer=None, quote_in_body=None,
                 version="1.4.1", bound=None, work=WORK, gpu=GPU, switches=SWITCHES, extra=None):
        """`version` picks the layout Chutes documents for it; `bound` overrides what the quote holds."""
        spki = self.cert.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        slot = sha(nonce, bind_key or self.pub_b64)
        if version >= "1.6" if bound is None else bound:
            slot = sha(slot, bytes.fromhex("5a" * 32), sha(CHUTE), sha("config-1"), sha(GPU), sha(SWITCHES))
        rd = slot + sha(spki)
        q = bytearray(eventlog.BODY + 584)
        for k, v in (regs or REGS).items():
            o = eventlog.BODY + eventlog.REGISTERS[k]
            q[o : o + 48] = v
        if debug:
            q[eventlog.BODY + eventlog.TD_ATTRIBUTES] = 1
        q[eventlog.BODY + eventlog.REPORT_DATA : eventlog.BODY + eventlog.REPORT_DATA + 64] = rd
        quote_b64 = base64.b64encode(bytes(q)).decode()
        signed = {"tdx_quote" if version < "1.5" else "quote": quote_in_body or quote_b64, **(extra or {})}
        if version >= "1.6":
            signed.update(gpu_evidence=gpu, nvswitch_evidence=switches, workload=work)
        body = json.dumps({"evidence": signed, "nonce": nonce}).encode()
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


# --- newer VM versions: other field names, and a quote that names its workload -----

NONCE = "ab" * 32


def test_a_1_5_machine_passes_under_its_new_field_name():
    m = Machine()
    v = check(m, ev=m.evidence(NONCE, version="1.5.0"), rows=(ROW_15,))
    assert v.version == "1.5.0" and "workload" not in v.receipt()["checks"]


def test_a_1_6_machine_passes_and_the_receipt_says_its_workload_was_checked():
    m = Machine()
    v = check(m, ev=m.evidence(NONCE, version="1.6.0"), rows=(ROW_16,))
    assert v.version == "1.6.0" and "workload" in v.receipt()["checks"]


@pytest.mark.parametrize("version, row", [("1.5.0", ROW_15), ("1.6.0", ROW_16)])
def test_newer_machines_must_still_pass_the_old_checks(version, row):
    m = Machine()
    for kw, msg in [
        ({"bind_key": "c29tZW9uZSBlbHNl"}, "not bound"),
        ({"quote_in_body": "b3RoZXI="}, "different quote"),
        ({"debug": True}, "debuggable"),
        ({"signer": rsa.generate_private_key(public_exponent=65537, key_size=2048)}, "does not verify"),
    ]:
        with pytest.raises(ToolError, match=msg):
            check(m, ev=m.evidence(NONCE, version=version, **kw), rows=(row,))


def test_refuses_a_signed_body_that_names_two_quotes():
    m = Machine()
    ev = m.evidence(NONCE, version="1.5.0", extra={"tdx_quote": "b3RoZXI="})
    with pytest.raises(ToolError, match="different quote"):
        check(m, ev=ev, rows=(ROW_15,))


def test_the_published_version_picks_the_layout_not_the_machine():
    m = Machine()
    for ev, row in [
        (m.evidence(NONCE, version="1.6.0", bound=False), ROW_16),  # new image, older and weaker layout
        (m.evidence(NONCE, version="1.5.0", bound=True), ROW_15),
    ]:
        with pytest.raises(ToolError, match="not bound"):
            check(m, ev=ev, rows=(row,))
    with pytest.raises(ToolError, match="names no workload"):
        check(m, ev=m.evidence(NONCE, version="1.5.0"), rows=(ROW_16,))


@pytest.mark.parametrize("kw, row, msg", [
    ({"work": {**WORK, "chute_id": "chute-2"}}, ROW_16, "another model"),
    ({"work": {**WORK, "config_id": "config-2"}}, ROW_16, "not bound"),
    ({"work": {**WORK, "image_digest": "sha256:" + "5b" * 32}}, ROW_16, "not bound"),
    ({"work": {**WORK, "image_digest": "latest"}}, ROW_16, "names no workload"),
    ({"work": None}, ROW_16, "names no workload"),
    ({"gpu": "[]"}, ROW_16, "not bound"),
    ({"gpu": None}, ROW_16, "names no workload"),
    ({"switches": "[4,3,2,1]"}, ROW_16, "not bound"),
    ({"switches": "[1]"}, ROW_16, "NVSwitch"),
    ({"switches": "not json"}, ROW_16, "NVSwitch"),
    ({}, {k: v for k, v in ROW_16.items() if k != "nvswitch_count"}, "NVSwitch"),
])
def test_refuses_a_workload_the_quote_does_not_hold(kw, row, msg):
    m = Machine()
    with pytest.raises(ToolError, match=msg):
        check(m, ev=m.evidence(NONCE, version="1.6.0", **kw), rows=(row,))


# --- asking for evidence rarely, and using every machine it covers ------------------

class Clocked:
    """A ChutesTee on a hand-moved clock that records evidence fetches."""

    def __init__(self, machines, *, per_listing=5, **kw):
        self.fake, self.now, self.fetches, self.per_listing = FakeChutes(machines, **kw), 1000.0, 0, per_listing
        self.refuse = False
        self.tee = ChutesTee(API, "Authorization", "Bearer cpk_test", get=self.get, post_bytes=self.fake.post_bytes,
                             intel=intel_ok, clock=lambda: self.now)

    def get(self, url, headers):
        if "/evidence?" in url:
            if self.refuse:
                raise ToolError("the model API answered 429")
            self.fetches += 1
        out = self.fake.get(url, headers)
        if "/e2e/instances/" in url:  # like the real API: a few at random
            some = secrets.SystemRandom().sample(out["instances"], min(self.per_listing, len(out["instances"])))
            return {"instances": some}
        return out

    def ask(self):
        return self.tee.invoke(CHUTE, {"model": "x", "messages": []})[1].instance_id


def test_every_message_finds_a_machine_from_one_evidence_answer():
    t = Clocked([Machine(f"m{i}") for i in range(12)], per_listing=2)
    used = {t.ask() for _ in range(40)}
    assert t.fetches == 1 and len(used) > 5


def test_machines_that_started_after_the_evidence_are_checked_on_a_new_answer():
    t = Clocked([Machine("old")])
    assert t.ask() == "old"
    t.fake.machines = {"new": Machine("new")}
    with pytest.raises(ToolError, match="could be verified"):
        t.ask()  # too soon to ask Chutes again
    assert t.fetches == 1
    t.now += chutes_tee.EVIDENCE_GAP
    assert t.ask() == "new" and t.fetches == 2


def test_a_refused_fetch_keeps_what_was_verified_until_it_expires():
    t = Clocked([Machine()])
    t.ask()
    t.refuse, t.now = True, t.now + chutes_tee.VERIFY_TTL - 1
    with pytest.raises(ToolError, match="429"):
        t.tee.refresh(CHUTE)
    assert t.ask() == "inst-1"
    t.now += 2
    with pytest.raises(ToolError, match="429"):
        t.ask()


def test_one_broken_machine_does_not_hide_the_others():
    t = Clocked([Machine("odd"), Machine("good")])
    real = t.fake.get

    def get(url, headers):
        out = real(url, headers)
        if "/evidence?" in url:
            next(e for e in out["evidence"] if e["instance_id"] == "odd")["quote"] = "AAAA"
            out["evidence"] += [None, {}]
        return out
    t.fake.get = get
    assert {t.ask() for _ in range(5)} == {"good"}


def test_a_full_machine_is_skipped_for_the_next_verified_one():
    t = Clocked([Machine("full"), Machine("free")])
    send = t.fake.post_bytes

    def post(url, headers, blob):
        if headers["X-Instance-Id"] == "full":
            raise chutes_tee.MachineBusy("the model machine answered 429")
        return send(url, headers, blob)
    t.tee._post = post
    assert {t.ask() for _ in range(8)} == {"free"}
    t.fake.machines.pop("free")
    with pytest.raises(ToolError, match="busy"):
        t.ask()


def test_only_a_full_or_restarting_machine_is_tried_elsewhere():
    t = Clocked([Machine("a"), Machine("b")])
    tries = []

    def post(url, headers, blob):
        tries.append(headers["X-Instance-Id"])
        raise ToolError("the model machine answered 400")
    t.tee._post = post
    with pytest.raises(ToolError, match="400"):
        t.ask()
    assert len(tries) == 1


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
    with pytest.raises(ToolError, match="could be verified"):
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
