"""The validator daemon's guard rails, exercised rather than read.

Three of the four branches below decide *not* to submit weights. They matter
more than the happy path: a validator that submits the wrong thing is worse than
one that submits nothing, and each of these guards was a single line that was
easy to write and easy to get backwards.

The chain is faked here on purpose. Testing "no validator permit" against the
live subnet would mean unstaking, and testing "no miners" would mean taking a
live miner down.
"""

from __future__ import annotations

import asyncio
import importlib.util
import pathlib
from types import SimpleNamespace

import bittensor
import pytest

from sentinel.validating import ChallengeOutcome
from sentinel.validating.scoring import MinerScores

SCRIPTS = pathlib.Path(__file__).resolve().parent.parent / "scripts"


@pytest.fixture(scope="module")
def rv():
    spec = importlib.util.spec_from_file_location("run_validator", SCRIPTS / "run_validator.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def args(**over):
    base = dict(netuid=554, dry_run=False)
    base.update(over)
    return SimpleNamespace(**base)


WALLET = SimpleNamespace(hotkey=SimpleNamespace(ss58_address="5Validator"))


class FakeChain:
    """Enough of a subtensor for one_round: it only asks for the head block."""

    def __init__(self, block=8_000_000):
        self.block = block

    async def read(self, name, **params):
        return {"block": self.block}


class FakeSource:
    """A registry that is already resolved.

    Scoring against the on-chain list is covered in test_registry_source; here
    the point is that one_round asks the source rather than reading a flag it
    was handed at startup.
    """

    def __init__(self, approved=frozenset({"ab" * 48}), tdx=None):
        self.approved = approved
        self.refreshed = 0
        self._tdx = tdx

    def tdx(self):
        return self._tdx

    async def refresh(self, st):
        self.refreshed += 1
        return False

    def approved_at(self, block):
        return self.approved


def miner(uid=1):
    return SimpleNamespace(uid=uid, hotkey_ss58=f"5Miner{uid}",
                           base_url=f"http://10.0.0.{uid}:8091")


def outcome(uid=1, attestation=1.0):
    return ChallengeOutcome(
        uid=uid, hotkey_ss58=f"5Miner{uid}",
        scores=MinerScores(attestation=attestation, latency=1.0, correctness=1.0,
                           cache_hygiene=1.0, nonce_discipline=1.0),
        verified=attestation > 0,
    )


class Spy:
    """Records whether weights were submitted, and what."""

    def __init__(self) -> None:
        self.calls: list[dict] = []

    async def __call__(self, st, signer, netuid, weights, **kw):
        self.calls.append({"netuid": netuid, "weights": weights})
        return SimpleNamespace(success=True, data={})


def run(rv, monkeypatch, *, miners, outcomes, permit) -> Spy:
    """Drive one round with the chain and the evaluator faked out."""
    spy = Spy()

    async def fake_discover(st, netuid, exclude_hotkeys=None):
        return miners

    async def fake_permit(st, netuid, hotkey):
        return permit

    monkeypatch.setattr(rv, "discover_miners", fake_discover)
    monkeypatch.setattr(rv, "has_validator_permit", fake_permit)
    monkeypatch.setattr(rv, "set_weights", spy)
    # one_round resolves a signer from the wallet before submitting; the fake
    # wallet is not one, and signing is not what these tests are about.
    monkeypatch.setattr(bittensor, "resolve_signer", lambda w, role: "signer")

    evaluator = SimpleNamespace(evaluate_round=lambda targets: outcomes)
    asyncio.run(rv.one_round(FakeChain(), args(), WALLET, evaluator, FakeSource()))
    return spy


def test_a_round_takes_its_measurements_from_the_registry(rv, monkeypatch):
    """The flag is a fallback; the chain decides what is approved.

    Two validators holding different lists score the same miner differently, and
    the one that withheld weight from an honest miner accrues no bond in it. So
    a round must read the list in force for that round rather than whatever it
    was started with.
    """
    async def fake_discover(st, netuid, exclude_hotkeys=None):
        return []

    monkeypatch.setattr(rv, "discover_miners", fake_discover)

    source = FakeSource(approved=frozenset({"cd" * 48}))
    evaluator = SimpleNamespace(
        evaluate_round=lambda targets: [], approved_measurement=frozenset({"ab" * 48})
    )
    asyncio.run(rv.one_round(FakeChain(), args(), WALLET, evaluator, source))

    assert source.refreshed == 1, "the registry was not refreshed this round"
    assert evaluator.approved_measurement == {"cd" * 48}, (
        "the evaluator kept its startup list instead of the registry's"
    )


def test_no_miners_means_no_submission(rv, monkeypatch):
    """An empty subnet is not an occasion to write anything on-chain."""
    spy = run(rv, monkeypatch, miners=[], outcomes=[], permit=True)
    assert spy.calls == []


def test_without_a_permit_it_does_not_submit(rv, monkeypatch):
    """Weights from a hotkey with no permit are rejected on-chain anyway.

    Checked every round rather than once at startup, because permits follow
    stake and can be lost while the daemon is running.
    """
    spy = run(rv, monkeypatch, miners=[miner()], outcomes=[outcome()], permit=False)
    assert spy.calls == []


def test_every_miner_failing_submits_nothing_rather_than_a_flat_distribution(rv, monkeypatch):
    """Rewarding everyone equally for failing is worse than rewarding no one."""
    spy = run(rv, monkeypatch, miners=[miner(1), miner(2)],
              outcomes=[outcome(1, attestation=0.0), outcome(2, attestation=0.0)],
              permit=True)
    assert spy.calls == []


def test_a_good_round_submits_normalised_weights(rv, monkeypatch):
    """And the happy path still reaches the chain, with weights summing to one."""
    spy = run(rv, monkeypatch, miners=[miner(1), miner(2)],
              outcomes=[outcome(1), outcome(2)], permit=True)

    assert len(spy.calls) == 1
    weights = spy.calls[0]["weights"]
    assert spy.calls[0]["netuid"] == 554
    assert set(weights) == {1, 2}
    assert sum(weights.values()) == pytest.approx(1.0)


def test_dry_run_scores_but_never_writes(rv, monkeypatch):
    """The flag operators are told to try first must not touch the chain."""
    spy = Spy()

    async def fake_discover(st, netuid, exclude_hotkeys=None):
        return [miner()]

    async def fake_permit(st, netuid, hotkey):
        return True

    monkeypatch.setattr(rv, "discover_miners", fake_discover)
    monkeypatch.setattr(rv, "has_validator_permit", fake_permit)
    monkeypatch.setattr(rv, "set_weights", spy)

    evaluator = SimpleNamespace(evaluate_round=lambda targets: [outcome()])
    asyncio.run(rv.one_round(FakeChain(), args(dry_run=True), WALLET, evaluator, FakeSource()))
    assert spy.calls == []


def test_tdx_firmware_and_certificate_also_come_from_the_registry(rv, monkeypatch):
    """Same reasoning as the image list: flags are the fallback, not the source."""
    async def fake_discover(st, netuid, exclude_hotkeys=None):
        return []

    monkeypatch.setattr(rv, "discover_miners", fake_discover)
    source = FakeSource(tdx=(frozenset({"ef" * 48}), (b"cert",)))
    evaluator = SimpleNamespace(evaluate_round=lambda t: [], approved_measurement=frozenset(),
                                tdx_mrtd=frozenset({"00" * 48}), tdx_db_cert=b"flag-cert")
    asyncio.run(rv.one_round(FakeChain(), args(), WALLET, evaluator, source))
    assert evaluator.tdx_mrtd == {"ef" * 48}
    assert evaluator.tdx_db_cert == (b"cert",)


# Burn: the share of miner emission sent to the owner's uid instead of miners.

from sentinel.validating.weights import apply_burn


def run_burn(rv, monkeypatch, *, miners, outcomes, burn, burn_uid=0, permit=True,
             scored=None, **extra) -> Spy:
    spy = Spy()

    async def fake_discover(st, netuid, exclude_hotkeys=None):
        return miners

    async def fake_permit(st, netuid, hotkey):
        return permit

    monkeypatch.setattr(rv, "discover_miners", fake_discover)
    monkeypatch.setattr(rv, "has_validator_permit", fake_permit)
    monkeypatch.setattr(rv, "set_weights", spy)
    monkeypatch.setattr(bittensor, "resolve_signer", lambda w, role: "signer")
    def evaluate_round(targets):
        if scored is not None:
            scored.extend(t.uid for t in targets)
        return outcomes

    evaluator = SimpleNamespace(evaluate_round=evaluate_round)
    asyncio.run(rv.one_round(FakeChain(), args(burn=burn, burn_uid=burn_uid, **extra),
                             WALLET, evaluator, FakeSource()))
    return spy


def test_team_miner_is_scored_but_its_share_goes_to_the_others(rv, monkeypatch):
    """99.5% step: uid 122 is checked every round, the 0.5% goes to outside miners."""
    scored = []
    spy = run_burn(rv, monkeypatch, miners=[miner(1), miner(2), miner(3)],
                   outcomes=[outcome(1), outcome(2), outcome(3)], burn=0.995,
                   scored=scored, no_reward_hotkey=["5Miner1"])
    w = spy.calls[0]["weights"]
    assert sorted(scored) == [1, 2, 3]
    assert 1 not in w
    assert w[0] == pytest.approx(0.995)
    assert w[2] == pytest.approx(0.0025) and w[3] == pytest.approx(0.0025)
    assert sum(w.values()) == pytest.approx(1.0)


def test_team_miner_alone_means_everything_is_burned(rv, monkeypatch):
    """If only the team miner passes, nothing is released to it: all of it burns."""
    spy = run_burn(rv, monkeypatch, miners=[miner(1), miner(2)],
                   outcomes=[outcome(1), outcome(2, attestation=0.0)], burn=0.995,
                   no_reward_hotkey=["5Miner1"])
    assert spy.calls[0]["weights"] == {0: 1.0}


def test_no_unpaid_hotkeys_is_the_old_behaviour(rv, monkeypatch):
    spy = run_burn(rv, monkeypatch, miners=[miner(1), miner(2)],
                   outcomes=[outcome(1), outcome(2)], burn=0.5, no_reward_hotkey=[])
    w = spy.calls[0]["weights"]
    assert w[1] == pytest.approx(0.25) and w[2] == pytest.approx(0.25)


def test_full_burn_sends_every_bit_of_weight_to_the_owner_uid(rv, monkeypatch):
    """Month one on 78: miners are scored, but nothing is paid out."""
    spy = run_burn(rv, monkeypatch, miners=[miner(1), miner(2)],
                   outcomes=[outcome(1), outcome(2)], burn=1.0)
    assert spy.calls[0]["weights"] == {0: 1.0}


def test_partial_burn_splits_the_rest_by_score(rv, monkeypatch):
    spy = run_burn(rv, monkeypatch, miners=[miner(1), miner(2)],
                   outcomes=[outcome(1), outcome(2)], burn=0.7)
    w = spy.calls[0]["weights"]
    assert w[0] == pytest.approx(0.7)
    assert w[1] + w[2] == pytest.approx(0.3)
    assert sum(w.values()) == pytest.approx(1.0)


def test_burn_still_submits_when_no_miner_is_serving(rv, monkeypatch):
    """Otherwise the validator goes quiet and the owner row looks inactive."""
    spy = run_burn(rv, monkeypatch, miners=[], outcomes=[], burn=1.0)
    assert spy.calls[0]["weights"] == {0: 1.0}


def test_burn_with_every_miner_failing_burns_everything(rv, monkeypatch):
    """Nothing was earned, so nothing is paid; it is burned instead."""
    spy = run_burn(rv, monkeypatch, miners=[miner(1)],
                   outcomes=[outcome(1, attestation=0.0)], burn=0.5)
    assert spy.calls[0]["weights"] == {0: 1.0}


def test_zero_burn_is_the_old_behaviour():
    assert apply_burn({1: 2.0, 2: 2.0}, 0.0, 0) == {1: 0.5, 2: 0.5}
    assert apply_burn({1: 0.0}, 0.0, 0) == {}


def test_the_burn_uid_is_never_paid_as_a_miner():
    """If the owner uid were also scored as a miner, it must not get paid twice."""
    assert apply_burn({0: 5.0, 1: 1.0}, 0.5, 0) == {1: 0.5, 0: 0.5}


def test_burn_outside_zero_to_one_is_refused():
    with pytest.raises(ValueError):
        apply_burn({1: 1.0}, 1.5, 0)
