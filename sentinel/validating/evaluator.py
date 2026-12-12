"""
Challenge miners, verify their proofs, score them.

The validator trusts nothing a miner says about itself. It picks the nonce, so
the miner cannot answer before being asked; it checks the attestation against
the approved launch measurement, so modified code cannot pass; and it decides
correctness by agreement across miners rather than by asking any one of them.

Correctness by consensus is the important part. A validator cannot know the
right answer to a query against a customer's private database, that is the
whole point of the product. What it can do is send the same query to every
miner and notice who disagrees with the majority. A miner returning fabricated
rows is visible without the validator ever seeing the real data.

No chain access here. This module challenges over HTTP and produces weights;
submitting them is `weights.py`.
"""

from __future__ import annotations

import logging
import random
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from ..attestation import (
    AttestationReport,
    approved_set,
    VerificationError,
    bind_response,
    new_nonce,
    verify,
    verifier_from_public_key,
)
from ..serving.client import MinerClient, MinerClientError
from .probes import GroundTruth, random_probe
from .scoring import (
    DEFAULT_LATENCY_CEILING_MS,
    DEFAULT_LATENCY_TARGET_MS,
    MinerScores,
    latency_score,
)

logger = logging.getLogger("sentinel.validating")

#: Deterministic probe sent to every miner in a round. Read-only by design,
#: a validator must never mutate a customer's data while measuring.
PROBE_TOOL = "postgres.query"
PROBE_ARGUMENTS: dict[str, Any] = {"sql": "SELECT id, email, plan FROM customers ORDER BY id"}

#: Correctness is decided by majority, so it only gates once a round has enough
#: verified miners for a majority to mean anything. With one miner it is its own
#: majority and always agrees with itself; with two, a disagreement is a tie and
#: whichever the counter happens to pick would zero the other. Three is the
#: smallest number where being outvoted is evidence rather than an accident.
MIN_MINERS_FOR_CORRECTNESS_GATE = 3


@dataclass
class MinerTarget:
    uid: int
    hotkey_ss58: str
    base_url: str


@dataclass
class ChallengeOutcome:
    uid: int
    hotkey_ss58: str
    scores: MinerScores = field(default_factory=MinerScores)
    verified: bool = False
    latency_ms: float = 0.0
    response_hash: str | None = None
    error: str | None = None
    #: Set by the round, not the miner: whether there were enough participants
    #: for a majority to be meaningful. See MIN_MINERS_FOR_CORRECTNESS_GATE.
    correctness_gated: bool = False
    #: Correctness came from a known answer (v6 random probe), not a vote.
    ground_truth: bool = False

    @property
    def weight(self) -> float:
        return self.scores.weight(gate_correctness=self.correctness_gated)

    @property
    def legacy_weight(self) -> float:
        """What the original rubric would have paid this miner."""
        return self.scores.legacy_weight()


class MinerEvaluator:
    """Runs one evaluation round against a set of miners."""

    def __init__(
        self,
        wallet: Any,
        approved_measurement: str | Iterable[str],
        *,
        min_tcb: int = 7,
        latency_target_ms: float = DEFAULT_LATENCY_TARGET_MS,
        latency_ceiling_ms: float = DEFAULT_LATENCY_CEILING_MS,
        timeout: float = 30.0,
        product: str = "Milan",
        sevsnp_min_tcb: Mapping[str, int] | None = None,
        tdx_mrtd: Iterable[str] = (),
        tdx_db_cert: bytes | Iterable[bytes] | None = None,
        tdx_collateral: Any = None,
        expected_broker: str | None = None,
        require_tls: bool = False,
        ca_file: str | None = None,
        accept_unsigned_tls: bool = False,
        probe_tool: str = PROBE_TOOL,
        probe_arguments: Mapping[str, Any] | None = None,
        random_probe_measurements: Iterable[str] = (),
        rng: random.Random | None = None,
    ) -> None:
        self.wallet = wallet
        #: Images that serve the v6 dataset. Their miners get a fresh random
        #: query each round, checked against the answer this validator computes
        #: itself (probes.py). Older images keep the fixed probe and the vote.
        self.random_probe_measurements = frozenset(m.lower() for m in random_probe_measurements)
        self.rng = rng or random.SystemRandom()
        self._truth: GroundTruth | None = None
        #: One value or many. The measurement covers host firmware as well as
        #: the image, so honest miners in different zones measure differently
        #: and a single pin would score all but one of them zero.
        self.approved_measurement = approved_set(approved_measurement)
        #: EPYC product line, which selects AMD's root. Wrong here means every
        #: real-silicon miner fails, so it is explicit rather than sniffed.
        self.product = product
        #: `min_tcb` is one integer and a real TCB is four components, so the
        #: hardware floor cannot come from it. Left empty, the floor comes from
        #: `MIN_TCB` in the verifier, which is the subnet-wide value both the
        #: broker and the validator read. Overriding it here is for tests and
        #: for experiments; two validators on different floors would accept
        #: different miners and Yuma would penalise the one out of consensus.
        self.sevsnp_min_tcb = dict(sevsnp_min_tcb or {})
        #: TDX needs two things SEV-SNP does not: the approved TD firmware and
        #: the image's Secure Boot certificate. Approved images themselves come
        #: from `approved_measurement`, the same registry, as UKI digests. Left
        #: empty, every TDX miner is refused rather than half-checked.
        self.tdx_mrtd = frozenset(tdx_mrtd)
        self.tdx_db_cert = tdx_db_cert
        #: Kept across rounds: Intel's collateral is per machine and changes
        #: rarely, so fetching it every round would be wasted traffic.
        self.tdx_collateral = tdx_collateral
        #: A customer checking answers sets this to their broker's fingerprint.
        #: A subnet validator leaves it unset: it cannot know every customer.
        self.expected_broker = expected_broker
        #: A customer requires TLS that ends in the enclave; the subnet does not
        #: yet, so miners that predate it keep scoring.
        self.require_tls = require_tls
        self.ca_file = ca_file
        #: Images before v5 named their TLS key in each proof without the chip
        #: signing it. Accepting that keeps them scoring while the fleet moves
        #: to v5; it proves less (only a CA-pinned client is protected), so it
        #: is off unless asked for, and comes out once v1 to v4 leave the registry.
        self.accept_unsigned_tls = accept_unsigned_tls
        #: The subnet probes the shared test database. A customer's miner has
        #: no such table and names its tool for a scope, so a customer's check
        #: probes their own scope instead.
        self.probe_tool = probe_tool
        self.probe_arguments = dict(probe_arguments or PROBE_ARGUMENTS)
        self.min_tcb = min_tcb
        self.latency_target_ms = latency_target_ms
        self.latency_ceiling_ms = latency_ceiling_ms
        self.timeout = timeout

    # -- one round ------------------------------------------------------------

    def evaluate_round(self, targets: Iterable[MinerTarget]) -> list[ChallengeOutcome]:
        """Probe every miner, then score correctness against the majority answer."""
        outcomes = [self._probe(t) for t in targets]

        # Consensus over miners that actually produced a verified answer. An
        # unverified miner does not get a vote on what the truth is, otherwise
        # a group of fakes could outvote the honest ones.
        votes = Counter(
            o.response_hash for o in outcomes if o.verified and o.response_hash and not o.ground_truth
        )
        majority = votes.most_common(1)[0][0] if votes else None

        # Whether correctness gates is a property of the round, so it is decided
        # once here and applied to every miner rather than per miner.
        gate = sum(votes.values()) >= MIN_MINERS_FOR_CORRECTNESS_GATE

        for outcome in outcomes:
            if outcome.ground_truth:
                # Checked against a known answer in _probe: always gates, at
                # any number of miners, because no vote was involved.
                outcome.correctness_gated = True
            else:
                if majority is not None and outcome.verified:
                    outcome.scores.correctness = 1.0 if outcome.response_hash == majority else 0.0
                outcome.correctness_gated = gate
            # Both rubrics are logged so the fix can be shown to have caught
            # something specific rather than argued for in the abstract.
            logger.info(
                "uid=%s verified=%s weight=%.4f (old rubric %.4f)%s",
                outcome.uid, outcome.verified, outcome.weight, outcome.legacy_weight,
                f" error={outcome.error}" if outcome.error else "",
            )
            if outcome.verified and outcome.weight == 0.0 < outcome.legacy_weight:
                logger.warning(
                    "uid=%s scored %.4f under the old rubric and 0 under the new one; "
                    "gates: attestation=%.2f cache=%.2f nonce=%.2f correctness=%.2f",
                    outcome.uid, outcome.legacy_weight, outcome.scores.attestation,
                    outcome.scores.cache_hygiene, outcome.scores.nonce_discipline,
                    outcome.scores.correctness,
                )
        return outcomes

    @staticmethod
    def weights_from(outcomes: Iterable[ChallengeOutcome]) -> dict[int, float]:
        """uid -> weight, normalised so the round sums to 1.0.

        Yuma expects a distribution. If every miner failed, an all-zero map is
        returned rather than a uniform one: rewarding everyone equally for
        failing is worse than rewarding no one.
        """
        raw = {o.uid: o.weight for o in outcomes}
        total = sum(raw.values())
        if total <= 0:
            return {uid: 0.0 for uid in raw}
        return {uid: w / total for uid, w in raw.items()}

    # -- per miner ------------------------------------------------------------

    def _probe(self, target: MinerTarget) -> ChallengeOutcome:
        outcome = ChallengeOutcome(uid=target.uid, hotkey_ss58=target.hotkey_ss58)
        client = MinerClient(
            target.base_url, self.wallet, target.hotkey_ss58,
            timeout=self.timeout, ca_file=self.ca_file,
        )

        try:
            try:
                health = client.health()
            except MinerClientError:
                # Chain endpoints carry no scheme, so a miner serving TLS from
                # the enclave is first tried over http and drops the connection.
                # Try https once. A downgrade gains nothing: an answer whose
                # proof names a TLS key is refused over plain http below.
                if not target.base_url.startswith("http://"):
                    raise
                client = MinerClient(
                    "https://" + target.base_url[len("http://"):], self.wallet,
                    target.hotkey_ss58, timeout=self.timeout, ca_file=self.ca_file,
                )
                health = client.health()
            if health.get("attestation") not in ("sev-snp", "tdx"):
                public_key = health.get("public_key")
                if not public_key:
                    outcome.error = "health did not advertise a public key"
                    return outcome

            nonce = new_nonce()
            request_id = f"probe-{nonce[:12]}"
            claimed = str(health.get("launch_measurement") or "").lower()
            use_random = claimed in self.random_probe_measurements
            arguments = random_probe(self.rng) if use_random else self.probe_arguments
            expected = self._ground_truth().expected_hash(arguments) if use_random else None
            response = client.call_full(self.probe_tool, arguments, nonce, request_id=request_id)
        except MinerClientError as exc:
            outcome.error = str(exc)
            return outcome

        outcome.latency_ms = response.latency_ms
        outcome.scores.latency = latency_score(
            response.latency_ms, self.latency_target_ms, self.latency_ceiling_ms
        )

        # An attested reply must not be cacheable: a cached body would be served
        # to someone else without the proof that belongs to it.
        cache_control = response.header("Cache-Control").lower()
        outcome.scores.cache_hygiene = 1.0 if "no-store" in cache_control else 0.0

        payload = response.payload
        outcome.response_hash = payload.get("response_hash")

        try:
            report = AttestationReport(**payload["attestation"])
        except (KeyError, TypeError) as exc:
            outcome.error = f"malformed attestation: {exc}"
            return outcome

        # Nonce discipline is scored separately from attestation validity so a
        # miner replaying an old report is distinguishable from one with no
        # valid report at all.
        outcome.scores.nonce_discipline = 1.0 if report.nonce == nonce else 0.0

        # The broker the miner names is bound into its proof, so it cannot claim
        # one broker while answering from another. Which broker is acceptable is
        # the customer's call (`expected_broker`); the subnet only needs the
        # claim to be honest.
        broker = str(payload.get("broker") or "")
        if self.expected_broker is not None and broker != self.expected_broker:
            outcome.error = f"attestation rejected: answered from broker {broker[:16] or 'none'}, not ours"
            return outcome
        # The proof names the TLS key the enclave serves under. Over https it
        # must be the key this connection actually met, or something between us
        # and the enclave terminated it. Over plain http a proof naming a key
        # means the answer was relayed from an https endpoint we never reached.
        tls = str(payload.get("tls") or "")
        if response.peer_tls and tls != response.peer_tls:
            outcome.error = (
                "attestation rejected: the TLS connection did not end in the enclave "
                f"(met {response.peer_tls[:16]}, proof names {tls[:16] or 'none'})"
            )
            return outcome
        if not response.peer_tls and tls:
            outcome.error = "attestation rejected: proof names a TLS key but the answer came over plain http"
            return outcome
        if self.require_tls and not response.peer_tls:
            outcome.error = "TLS required, and the miner answered over plain http"
            return outcome
        binding = bind_response(request_id, outcome.response_hash or "", broker, tls)
        if tls and self.accept_unsigned_tls:
            unsigned = bind_response(request_id, outcome.response_hash or "", broker)
            if getattr(report, "report_data", None) == unsigned:
                logger.warning("%s: TLS key named but not signed (image before v5)", target.hotkey_ss58[:8])
                binding = unsigned
        try:
            if health.get("attestation") == "sev-snp":
                self._verify_sevsnp(report, health, binding, expected_nonce=nonce)
            elif health.get("attestation") == "tdx":
                self._verify_tdx(report, health, binding, expected_nonce=nonce)
            else:
                verify(
                    report,
                    verifier_from_public_key(public_key),
                    approved_measurement=self.approved_measurement,
                    expected_nonce=nonce,
                    min_tcb=self.min_tcb,
                    expected_report_data=binding,
                )
        except VerificationError as exc:
            outcome.error = f"attestation rejected: {exc}"
            return outcome

        outcome.verified = True
        outcome.scores.attestation = 1.0
        if use_random:
            # The proof must also say the image is one that holds the v6
            # dataset; claiming v6 in /health while running something else
            # earns a random query and then fails here.
            outcome.ground_truth = True
            proven = str(getattr(report, "launch_measurement", "") or "").lower()
            outcome.scores.correctness = (
                1.0 if proven in self.random_probe_measurements and outcome.response_hash == expected else 0.0
            )
        return outcome

    def _ground_truth(self) -> GroundTruth:
        if self._truth is None:
            self._truth = GroundTruth()
        return self._truth

    def _verify_sevsnp(
        self, report, health: dict[str, Any], binding: str, *, expected_nonce: str
    ) -> None:
        """Verify a real chip's report against AMD's chain, using the miner's certs.

        The certificates come from the miner, which is the party being judged.
        That is safe only because of what is not taken from it: the root is
        pinned in `CertChain.verify_self`, so a miner that mints its own chain
        fails here rather than passing with its own signature. What it buys is
        that scoring never depends on AMD's KDS being up, and a KDS outage
        cannot zero an honest miner's score.
        """
        import base64

        from cryptography import x509

        from ..sevsnp import SevSnpPolicy, SevSnpVerifier
        from ..sevsnp.certs import CertChain
        from ..sevsnp.verifier import min_tcb_for

        certificates = health.get("certificates") or {}
        try:
            certs = {n: base64.b64decode(v) for n, v in certificates.items()}
        except Exception as exc:  # noqa: BLE001 - miner-supplied, treat as hostile
            raise VerificationError(f"unreadable certificates: {exc}") from exc

        missing = {"ASK", "ARK"} - set(certs)
        leaf = certs.get("VCEK") or certs.get("VLEK")
        if missing or leaf is None:
            raise VerificationError(
                "miner advertised SEV-SNP but not a full certificate chain"
            )

        try:
            chain = CertChain(
                product=self.product,
                ask=x509.load_der_x509_certificate(certs["ASK"]),
                ark=x509.load_der_x509_certificate(certs["ARK"]),
            )
            vcek = x509.load_der_x509_certificate(leaf)
        except Exception as exc:  # noqa: BLE001 - malformed DER is a rejection
            raise VerificationError(f"malformed certificate: {exc}") from exc

        verifier = SevSnpVerifier(
            self.product,
            SevSnpPolicy(
                approved_measurement=[bytes.fromhex(m) for m in self.approved_measurement],
                **(self.sevsnp_min_tcb or min_tcb_for(self.product)),
            ),
            chain=chain,
            offline=True,
        )
        # Proves the chip produced exactly this report. The report's own fields
        # are checked separately below, because a genuine signature over the
        # wrong claims is still the wrong claims.
        verifier.verify_signed_message(report.canonical(), report.signature, vcek=vcek)
        self._check_claims(report, binding, expected_nonce=expected_nonce)

    def _verify_tdx(
        self, report, health: dict[str, Any], binding: str, *, expected_nonce: str
    ) -> None:
        """Verify an Intel TDX quote and the firmware event log the miner sent.

        The log comes from the miner, the party being judged, and that is safe
        for the same reason the SEV-SNP certificates are: nothing in it is
        believed until it replays to the registers Intel signed.
        """
        import base64

        from ..tdx import CollateralCache, TdxPolicy, TdxVerifier, decode_event_log

        if not self.tdx_mrtd or not self.tdx_db_cert:
            raise VerificationError("this validator is not configured to verify TDX")
        try:
            packed = base64.b64decode(health.get("event_log") or "", validate=True)
        except Exception as exc:  # noqa: BLE001 - miner-supplied, treat as hostile
            raise VerificationError(f"unreadable event log: {exc}") from exc
        if not packed:
            raise VerificationError("miner advertised TDX but sent no event log")

        if self.tdx_collateral is None:
            self.tdx_collateral = CollateralCache()
        verifier = TdxVerifier(
            TdxPolicy(
                approved_uki=self.approved_measurement,
                approved_mrtd=self.tdx_mrtd,
                db_cert=self.tdx_db_cert,
            ),
            collateral=self.tdx_collateral,
        )
        verifier.verify_signed_message(
            report.canonical(), report.signature, decode_event_log(packed)
        )
        self._check_claims(report, binding, expected_nonce=expected_nonce)

    @staticmethod
    def _check_claims(report, binding: str, *, expected_nonce: str) -> None:
        """The report's own fields, once a chip has been shown to have signed them."""
        # The signature covers the nonce, but covering it and being the one we
        # asked for are different claims. Checked explicitly rather than left to
        # the binding: today request_id is derived from the nonce so a stale
        # report fails anyway, and a validator should not depend on that holding.
        if report.nonce != expected_nonce:
            raise VerificationError("report answers a different nonce (replay)")

        if report.report_data != binding:
            raise VerificationError(
                "response binding mismatch (proof is for a different response)"
            )
