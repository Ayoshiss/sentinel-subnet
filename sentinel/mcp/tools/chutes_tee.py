"""
Verify a Chutes TEE machine, then encrypt a chat request straight to it.

Without this, the model provider sees every prompt in plain text: the enclave
calls an ordinary HTTPS API. With it, the enclave only sends a request after it
has checked, for a nonce it chose, that:

  1. the evidence answers that nonce,
  2. the TDX quote is genuine (Intel DCAP, TCB UpToDate),
  3. the TD is not debuggable (the host cannot read its memory),
  4. its firmware and boot registers (MRTD, RTMR0-3) are a row of Chutes'
     published measurement list,
  5. REPORT_DATA[0:32] = SHA256(nonce_hex + e2e_pubkey_b64): the machine's
     encryption key was made inside that TD,
  6. REPORT_DATA[32:64] = SHA256(certificate public key), and that key signed
     the evidence body containing the same quote and nonce.

Then the request is encrypted to that machine's ML-KEM-768 key, so the API in
between (and anyone else outside the TD) sees only ciphertext. The reply comes
back encrypted to a key made here for that one request.

Not checked: the GPU evidence (NVIDIA's verifier). The receipt says so.

Machines whose evidence uses a newer REPORT_DATA layout than the one Chutes
documents fail check 5 and are skipped, never trusted on faith.

Written from Chutes' public "TEE Evidence Verification" documentation and the
E2E wire format of the MIT-licensed `chutes-e2ee-transport`:

  request  = ct_kem(1088) || nonce(12) || ChaCha20-Poly1305(k, gzip(JSON))
             k = HKDF-SHA256(shared, salt = ct_kem[:16], info = b"e2e-req-v1")
  response = same layout, info = b"e2e-resp-v1", KEM to `e2e_response_pk`
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import os
import secrets
import threading
import time
import zlib
from dataclasses import dataclass
from typing import Any, Callable

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ...tdx import eventlog
from ..server import ToolError

KEM_CT = 1088
PUBKEY_LEN = 1184
TD_DEBUG = 1 << 0
ALLOWED_TCB = frozenset({"UpToDate"})
#: How long a verified machine is trusted before its evidence is fetched again.
VERIFY_TTL = 600.0
#: How long the published measurement list is cached.
MEASUREMENTS_TTL = 3600.0
MAX_REPLY = 4 << 20


def _mlkem():
    from cryptography.hazmat.primitives.asymmetric import mlkem  # cryptography >= 47

    return mlkem


def _kdf(shared: bytes, kem_ct: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=kem_ct[:16], info=info).derive(shared)


@dataclass(frozen=True)
class TeeVerdict:
    """A Chutes machine that passed every check, and what it passed."""

    chute_id: str
    instance_id: str
    pubkey: str  # base64, as listed
    row: str
    version: str
    tcb: str
    checked_at: int

    def receipt(self) -> dict[str, Any]:
        return {
            "provider": "chutes",
            "e2e": True,
            "instance": self.instance_id,
            "measurement_row": self.row,
            "vm_version": self.version,
            "tcb": self.tcb,
            "checked_at": self.checked_at,
            "checks": ["nonce", "intel", "not_debug", "measurement", "key_binding", "signed_evidence"],
            "not_checked": ["gpu"],
        }


def verify_instance(
    chute_id: str,
    listed: dict,
    evidence: dict,
    nonce: str,
    measurements: list[dict],
    intel: Callable[[bytes], Any],
    now: float,
) -> TeeVerdict:
    """Run checks 1 to 6 on one machine, or raise ToolError saying which failed."""
    pub_b64 = listed.get("e2e_pubkey")
    try:
        pub = base64.b64decode(pub_b64, validate=True)
    except Exception:
        raise ToolError("listed key is not base64") from None
    if len(pub) != PUBKEY_LEN:
        raise ToolError("listed key is not an ML-KEM-768 key")
    if evidence.get("instance_id") != listed.get("instance_id"):
        raise ToolError("evidence names another machine")

    try:
        body_raw = base64.b64decode(evidence["attested_body"])
        body = json.loads(body_raw)
        quote = base64.b64decode(evidence["quote"])
        cert = x509.load_der_x509_certificate(base64.b64decode(evidence["certificate"]))
        signature = base64.b64decode(evidence["signature"])
    except Exception:
        raise ToolError("evidence is malformed") from None

    # 1. Fresh: it answers our nonce.
    if body.get("nonce") != nonce:
        raise ToolError("evidence does not answer our nonce")
    # 6 (part). The signed body carries the very quote we are about to check.
    if (body.get("evidence") or {}).get("tdx_quote") != evidence["quote"]:
        raise ToolError("signed evidence carries a different quote")

    # 2. Genuine Intel TDX, current TCB.
    try:
        report = intel(quote)
    except Exception as exc:  # noqa: BLE001
        raise ToolError(f"quote failed Intel verification: {exc}") from None
    status = getattr(report, "status", None)
    if status not in ALLOWED_TCB:
        raise ToolError(f"TCB status {status} is not accepted")

    # 3. Not debuggable.
    start = eventlog.BODY + eventlog.TD_ATTRIBUTES
    if int.from_bytes(quote[start : start + 8], "little") & TD_DEBUG:
        raise ToolError("TD is debuggable")

    # 4. A published image.
    regs = {k.lower(): v.lower() for k, v in eventlog.registers(quote).items()}
    row = next(
        (
            r for r in measurements
            if all(str(r.get(k, "")).lower() == regs[k] for k in ("mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3"))
        ),
        None,
    )
    if row is None:
        raise ToolError("measurements are not in the published list")

    # 5. The key was made inside this TD, for this nonce.
    rd_start = eventlog.BODY + eventlog.REPORT_DATA
    report_data = quote[rd_start : rd_start + 64]
    if report_data[:32] != hashlib.sha256((nonce + pub_b64).encode()).digest():
        raise ToolError("encryption key is not bound to the quote")

    # 6. The evidence was signed by the key the quote names.
    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    if report_data[32:] != hashlib.sha256(spki).digest():
        raise ToolError("evidence signer is not the one the quote names")
    try:
        cert.public_key().verify(signature, body_raw, padding.PKCS1v15(), hashes.SHA256())
    except Exception:
        raise ToolError("evidence signature does not verify") from None

    return TeeVerdict(
        chute_id=chute_id,
        instance_id=listed["instance_id"],
        pubkey=pub_b64,
        row=str(row.get("name", "")),
        version=str(row.get("version", "")),
        tcb=status,
        checked_at=int(now),
    )


class ChutesTee:
    """Finds verified machines for a chute and talks to them end to end."""

    def __init__(
        self,
        api: str,
        auth_header: str,
        auth_value: str,
        *,
        get: Callable[[str, dict], dict],
        post_bytes: Callable[[str, dict, bytes], bytes],
        intel: Callable[[bytes], Any],
        clock: Callable[[], float] = time.time,
        measurements: list[dict] | None = None,
    ) -> None:
        self.api = api.rstrip("/")
        self._auth = {auth_header: auth_value}
        self._get = get
        self._post = post_bytes
        self._intel = intel
        self._clock = clock
        self._pinned = measurements
        self._measurements: tuple[float, list[dict]] | None = None
        self._verified: dict[str, tuple[float, dict[str, TeeVerdict]]] = {}

    def __repr__(self) -> str:  # never print the key
        return f"ChutesTee(api={self.api!r})"

    def measurements(self) -> list[dict]:
        if self._pinned is not None:
            return self._pinned
        now = self._clock()
        if self._measurements is None or now - self._measurements[0] > MEASUREMENTS_TTL:
            rows = self._get(f"{self.api}/servers/tdx/measurements", {})
            if not isinstance(rows, list) or not rows:
                raise ToolError("could not read the published measurement list")
            self._measurements = (now, rows)
        return self._measurements[1]

    def _listing(self, chute_id: str) -> list[dict]:
        listing = self._get(f"{self.api}/e2e/instances/{chute_id}", self._auth)
        inst = listing.get("instances") if isinstance(listing, dict) else None
        if not isinstance(inst, list):
            raise ToolError("could not list the model's machines")
        return inst

    def keep_warm(self, chute_ids, every: float = VERIFY_TTL * 0.8) -> threading.Thread:
        """Re-check machines in the background so a user never waits for verification."""
        def loop() -> None:
            while True:
                for cid in chute_ids:
                    try:
                        self.refresh(cid)
                    except Exception:  # noqa: BLE001 - try again next round
                        pass
                time.sleep(every)
        t = threading.Thread(target=loop, name="chutes-tee-warm", daemon=True)
        t.start()
        return t

    def verified(self, chute_id: str) -> dict[str, TeeVerdict]:
        """Machines that passed every check, re-checked every VERIFY_TTL seconds."""
        now = self._clock()
        cached = self._verified.get(chute_id)
        if cached and now - cached[0] < VERIFY_TTL and cached[1]:
            return cached[1]
        return self.refresh(chute_id)

    def refresh(self, chute_id: str) -> dict[str, TeeVerdict]:
        """Fetch fresh evidence for our own nonce and keep only the machines that pass."""
        now = self._clock()
        nonce = secrets.token_hex(32)
        evidence = self._get(f"{self.api}/chutes/{chute_id}/evidence?nonce={nonce}", {})
        by_id = {e.get("instance_id"): e for e in (evidence.get("evidence") or [])} if isinstance(evidence, dict) else {}
        rows = self.measurements()
        passed: dict[str, TeeVerdict] = {}
        for listed in self._listing(chute_id):
            ev = by_id.get(listed.get("instance_id"))
            if ev is None:
                continue
            try:
                v = verify_instance(chute_id, listed, ev, nonce, rows, self._intel, now)
            except ToolError:
                continue  # skipped, never trusted
            passed[v.instance_id] = v
        self._verified[chute_id] = (now, passed)
        return passed

    def invoke(self, chute_id: str, body: dict) -> tuple[dict, TeeVerdict]:
        """Send `body` to a verified machine, encrypted to it. Returns (reply JSON, verdict)."""
        passed = self.verified(chute_id)
        if not passed:
            raise ToolError("no machine for this model could be verified right now, try another model")
        # Fresh listing for single-use invocation nonces; only a machine whose
        # listed key is still the verified one is used.
        choices = [
            (i, passed[i["instance_id"]])
            for i in self._listing(chute_id)
            if i.get("instance_id") in passed
            and i.get("e2e_pubkey") == passed[i["instance_id"]].pubkey
            and i.get("nonces")
        ]
        if not choices:
            self._verified.pop(chute_id, None)
            raise ToolError("the verified machines for this model are busy, try again")
        listed, verdict = choices[secrets.randbelow(len(choices))]

        mlkem = _mlkem()
        reply_key = mlkem.MLKEM768PrivateKey.generate()
        shared, kem_ct = mlkem.MLKEM768PublicKey.from_public_bytes(base64.b64decode(verdict.pubkey)).encapsulate()
        payload = dict(body, e2e_response_pk=base64.b64encode(reply_key.public_key().public_bytes_raw()).decode())
        iv = os.urandom(12)
        blob = kem_ct + iv + ChaCha20Poly1305(_kdf(shared, kem_ct, b"e2e-req-v1")).encrypt(
            iv, gzip.compress(json.dumps(payload).encode()), None
        )
        headers = {
            **self._auth,
            "Content-Type": "application/octet-stream",
            "X-Chute-Id": chute_id,
            "X-Instance-Id": verdict.instance_id,
            "X-E2E-Nonce": listed["nonces"][0],
            "X-E2E-Stream": "false",
            "X-E2E-Path": "/v1/chat/completions",
        }
        raw = self._post(f"{self.api}/e2e/invoke", headers, blob)
        if len(raw) < KEM_CT + 12 + 16:
            raise ToolError("the model machine sent no encrypted answer")
        kem2, iv2, ct2 = raw[:KEM_CT], raw[KEM_CT : KEM_CT + 12], raw[KEM_CT + 12 :]
        try:
            plain = ChaCha20Poly1305(_kdf(reply_key.decapsulate(kem2), kem2, b"e2e-resp-v1")).decrypt(iv2, ct2, None)
            unzip = zlib.decompressobj(16 + zlib.MAX_WBITS)  # gzip, bounded: no decompression bombs
            text = unzip.decompress(plain, MAX_REPLY)
            if unzip.unconsumed_tail:
                raise ValueError("answer too large")
            reply = json.loads(text)
        except Exception:
            raise ToolError("could not open the model's encrypted answer") from None
        return reply, verdict
