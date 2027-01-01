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
  5. REPORT_DATA[0:32] holds B = SHA256(nonce_hex + e2e_pubkey_b64): the
     machine's encryption key was made inside that TD. From VM version 1.6 on it
     holds a hash of B, the model's image, chute and config, and the GPU evidence
     (see `_bound`), and the chute must be the one we asked for,
  6. REPORT_DATA[32:64] = SHA256(certificate public key), and that key signed
     the evidence body containing the same quote and nonce.

Then the request is encrypted to that machine's ML-KEM-768 key, so the API in
between (and anyone else outside the TD) sees only ciphertext. The reply comes
back encrypted to a key made here for that one request.

Not checked: the GPU evidence (NVIDIA's verifier). The receipt says so.

The published list says which version a machine runs, and so which layout check 5
expects. A layout newer than these fails check 5 and is skipped, never trusted on
faith.

Written from Chutes' public "TEE Evidence Verification" documentation, the rules
of its public checker `chutes-attest` (0.13), and the E2E wire format of the
MIT-licensed `chutes-e2ee-transport`:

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
import re
import secrets
import threading
import time
import zlib
from dataclasses import dataclass, field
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
#: Chutes gives each caller one fresh evidence answer per chute per minute. Ask less often than that.
EVIDENCE_GAP = 90.0
#: How many verified machines to try when one is full.
MAX_TRIES = 3
#: From this VM version on, REPORT_DATA also binds the workload and the GPU evidence.
BOUND_FROM = (1, 6, 0)
#: How long the published measurement list is cached.
MEASUREMENTS_TTL = 3600.0
MAX_REPLY = 4 << 20


def _mlkem():
    from cryptography.hazmat.primitives.asymmetric import mlkem  # cryptography >= 47

    return mlkem


def _kdf(shared: bytes, kem_ct: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=kem_ct[:16], info=info).derive(shared)


class MachineBusy(ToolError):
    """A verified machine is full or restarting. Another one may answer."""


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
    workload: bool = False  # the quote also names the chute it runs

    def receipt(self) -> dict[str, Any]:
        return {
            "provider": "chutes",
            "e2e": True,
            "instance": self.instance_id,
            "measurement_row": self.row,
            "vm_version": self.version,
            "tcb": self.tcb,
            "checked_at": self.checked_at,
            "checks": ["nonce", "intel", "not_debug", "measurement", "key_binding", "signed_evidence"]
            + (["workload"] if self.workload else []),
            "not_checked": ["gpu"],
        }


def _version(row: dict) -> tuple[int, ...]:
    m = re.match(r"(\d+)\.(\d+)\.(\d+)", str(row.get("version") or ""))
    return tuple(int(x) for x in m.groups()) if m else (0, 0, 0)


def _bound(binding: bytes, chute_id: str, signed: dict, row: dict) -> bytes:
    """REPORT_DATA[0:32] from VM version 1.6 on:

    SHA256(binding || image digest || SHA256(chute id) || SHA256(config id)
           || SHA256(GPU evidence text) || SHA256(NVSwitch evidence text))
    """
    work, gpu, switches = (signed.get(k) for k in ("workload", "gpu_evidence", "nvswitch_evidence"))
    if not isinstance(work, dict) or not isinstance(gpu, str) or not isinstance(switches, str):
        raise ToolError("signed evidence names no workload")
    image, config = re.fullmatch(r"sha256:([0-9a-f]{64})", str(work.get("image_digest"))), work.get("config_id")
    if not image or not isinstance(config, str):
        raise ToolError("signed evidence names no workload")
    if work.get("chute_id") != chute_id:
        raise ToolError("the machine runs another model")
    try:
        found = json.loads(switches)
    except ValueError:
        found = None
    if not isinstance(found, list) or len(found) != row.get("nvswitch_count"):
        raise ToolError("NVSwitch evidence does not match the published image")
    parts = b"".join(hashlib.sha256(x.encode()).digest() for x in (chute_id, config, gpu, switches))
    return hashlib.sha256(binding + bytes.fromhex(image[1]) + parts).digest()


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
        signed = dict(body["evidence"])
        quote = base64.b64decode(evidence["quote"])
        cert = x509.load_der_x509_certificate(base64.b64decode(evidence["certificate"]))
        signature = base64.b64decode(evidence["signature"])
    except Exception:
        raise ToolError("evidence is malformed") from None

    # 1. Fresh: it answers our nonce.
    if body.get("nonce") != nonce:
        raise ToolError("evidence does not answer our nonce")
    # 6 (part). The signed body carries the very quote we are about to check. Machines
    # call it `tdx_quote` up to version 1.4 and `quote` after that, never both.
    named = [k for k in ("tdx_quote", "quote") if k in signed]
    if len(named) != 1 or signed[named[0]] != evidence["quote"]:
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

    # 5. The key was made inside this TD, for this nonce. The published row says which
    # layout to expect, never the evidence, so no machine can ask for the older check.
    binding = hashlib.sha256((nonce + pub_b64).encode()).digest()
    is_bound = _version(row) >= BOUND_FROM
    if is_bound:
        binding = _bound(binding, chute_id, signed, row)
    rd_start = eventlog.BODY + eventlog.REPORT_DATA
    report_data = quote[rd_start : rd_start + 64]
    if report_data[:32] != binding:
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
        workload=is_bound,
    )


@dataclass
class _Held:
    """One evidence answer: every machine of a chute, for one nonce of ours."""

    at: float
    nonce: str
    by_id: dict[str, dict]
    checked: dict[tuple[str, str], TeeVerdict | None] = field(default_factory=dict)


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
        self._held: dict[str, _Held] = {}
        self._locks: dict[str, threading.Lock] = {}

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
        """Fetch and check evidence in the background so a user never waits for it."""
        def loop() -> None:
            while True:
                wait = every
                for cid in chute_ids:
                    try:
                        self.refresh(cid)
                    except Exception:  # noqa: BLE001 - what we hold stays valid until it expires
                        wait = EVIDENCE_GAP
                time.sleep(wait)
        t = threading.Thread(target=loop, name="chutes-tee-warm", daemon=True)
        t.start()
        return t

    def _evidence(self, chute_id: str, max_age: float) -> _Held:
        """What we hold if it is younger than `max_age`, else fresh evidence for a new nonce."""
        with self._locks.setdefault(chute_id, threading.Lock()):  # one fetch at a time per chute
            now = self._clock()
            held = self._held.get(chute_id)
            if held and now - held.at < max_age:
                return held
            nonce = secrets.token_hex(32)
            answer = self._get(f"{self.api}/chutes/{chute_id}/evidence?nonce={nonce}", {})
            entries = answer.get("evidence") if isinstance(answer, dict) else None
            by_id = {e["instance_id"]: e for e in entries or [] if isinstance(e, dict) and e.get("instance_id")}
            held = self._held[chute_id] = _Held(now, nonce, by_id)
            return held

    def _passing(self, chute_id: str, held: _Held, listing: list[dict]) -> list[tuple[dict, TeeVerdict]]:
        """The listed machines that pass every check, each checked once per evidence and key."""
        out = []
        for listed in listing:
            key = (str(listed.get("instance_id")), str(listed.get("e2e_pubkey")))
            if key[0] not in held.by_id:
                continue
            if key not in held.checked:
                try:
                    held.checked[key] = verify_instance(
                        chute_id, listed, held.by_id[key[0]], held.nonce, self.measurements(), self._intel, held.at
                    )
                except Exception:  # noqa: BLE001 - one bad machine is skipped, never trusted
                    held.checked[key] = None
            if held.checked[key]:
                out.append((listed, held.checked[key]))
        return out

    def verified(self, chute_id: str) -> dict[str, TeeVerdict]:
        """Listed machines that pass, on evidence no older than VERIFY_TTL seconds."""
        passing = self._passing(chute_id, self._evidence(chute_id, VERIFY_TTL), self._listing(chute_id))
        return {v.instance_id: v for _, v in passing}

    def refresh(self, chute_id: str) -> dict[str, TeeVerdict]:
        """The same, on evidence fetched now for a nonce of our own."""
        passing = self._passing(chute_id, self._evidence(chute_id, 0), self._listing(chute_id))
        return {v.instance_id: v for _, v in passing}

    def invoke(self, chute_id: str, body: dict) -> tuple[dict, TeeVerdict]:
        """Send `body` to a verified machine, encrypted to it. Returns (reply JSON, verdict)."""
        # A listing names five machines at random, with single-use nonces. Each is checked against
        # the evidence we hold, so a machine we have not used before does not need a new fetch.
        held = self._evidence(chute_id, VERIFY_TTL)
        choices = self._passing(chute_id, held, self._listing(chute_id))
        if not choices and self._clock() - held.at >= EVIDENCE_GAP:
            # They may all have started after our evidence. Ask again, at most once per gap.
            held = self._evidence(chute_id, EVIDENCE_GAP)
            choices = self._passing(chute_id, held, self._listing(chute_id))
        if not choices:
            raise ToolError("no machine for this model could be verified right now, try another model")
        choices = [(i, v) for i, v in choices if i.get("nonces")]
        secrets.SystemRandom().shuffle(choices)
        for listed, verdict in choices[:MAX_TRIES]:
            try:
                return self._send(chute_id, listed, verdict, body), verdict
            except MachineBusy:
                continue
        raise ToolError("the verified machines for this model are busy, try again")

    def _send(self, chute_id: str, listed: dict, verdict: TeeVerdict, body: dict) -> dict:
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
        return reply
