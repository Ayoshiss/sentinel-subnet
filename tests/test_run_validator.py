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


# Reward allowlist: burn a share, pay the rest only to listed hotkeys.

from sentinel.validating.allowlist import (
    RewardAllowlist, looks_like_ss58, parse_hotkeys, pay_only_listed,
)


def hk(uid):
    return f"5Miner{uid}"


def scored(uid, hotkey=None, latency=1.0, attestation=1.0):
    return ChallengeOutcome(
        uid=uid, hotkey_ss58=hotkey or hk(uid),
        scores=MinerScores(attestation=attestation, latency=latency, correctness=1.0,
                           cache_hygiene=1.0, nonce_discipline=1.0),
        verified=attestation > 0,
    )


def served(uid, hotkey=None):
    return SimpleNamespace(uid=uid, hotkey_ss58=hotkey or hk(uid),
                           base_url=f"http://10.0.0.{uid % 250}:8091")


# The SN78 shape: these uids stand in for the qualified miners; uid 122 and the
# non-qualified early miners are never listed.
QUALIFIED = [4, 5, 6, 7, 8, 9, 10, 11, 166, 167, 169]
NOT_LISTED = [122, 1, 2, 3, 150]


def sn78_round(rv, monkeypatch, *, listed, outcomes=None, burn=0.97, **extra):
    uids = QUALIFIED + NOT_LISTED
    outcomes = outcomes if outcomes is not None else [scored(u) for u in uids]
    miners = [served(o.uid, o.hotkey_ss58) for o in outcomes]
    return run_burn(rv, monkeypatch, miners=miners, outcomes=outcomes, burn=burn,
                    reward_allowlist=RewardAllowlist([hk(u) for u in listed]), **extra)


def test_unlisted_uids_get_exactly_zero_and_the_row_sums_to_one(rv, monkeypatch):
    spy = sn78_round(rv, monkeypatch, listed=QUALIFIED)
    w = spy.calls[0]["weights"]
    assert w[0] == pytest.approx(0.97)
    for uid in NOT_LISTED:
        assert w.get(uid, 0.0) == 0.0
        assert uid not in w
    paid = QUALIFIED
    assert sum(w[u] for u in paid) == pytest.approx(0.03)
    for u in paid:
        assert w[u] == pytest.approx(0.03 / len(paid))
    assert set(w) == {0, *paid}
    assert sum(w.values()) == pytest.approx(1.0)


def test_the_unburned_share_is_split_by_score(rv, monkeypatch):
    outcomes = [scored(4), scored(5, latency=0.5), scored(122)]
    spy = sn78_round(rv, monkeypatch, listed=[4, 5], outcomes=outcomes)
    w = spy.calls[0]["weights"]
    full, half = outcomes[0].weight, outcomes[1].weight
    assert 0 < half < full
    assert w[4] == pytest.approx(0.03 * full / (full + half))
    assert w[5] == pytest.approx(0.03 * half / (full + half))
    assert 122 not in w
    assert sum(w.values()) == pytest.approx(1.0)


def test_no_listed_miner_serving_burns_everything(rv, monkeypatch):
    """The 3% must not fall through to whoever else is serving."""
    outcomes = [scored(u) for u in NOT_LISTED]
    spy = sn78_round(rv, monkeypatch, listed=QUALIFIED, outcomes=outcomes)
    assert spy.calls[0]["weights"] == {0: 1.0}


def test_every_listed_miner_failing_burns_everything(rv, monkeypatch):
    outcomes = [scored(4, attestation=0.0), scored(5, attestation=0.0), scored(122)]
    spy = sn78_round(rv, monkeypatch, listed=[4, 5], outcomes=outcomes)
    assert spy.calls[0]["weights"] == {0: 1.0}


def test_an_empty_allowlist_burns_everything(rv, monkeypatch):
    spy = sn78_round(rv, monkeypatch, listed=[])
    assert spy.calls[0]["weights"] == {0: 1.0}


def test_unlisted_miners_are_still_scored(rv, monkeypatch):
    """They stay in the correctness vote; they just are not paid."""
    seen = []
    outcomes = [scored(4), scored(122)]
    sn78_round(rv, monkeypatch, listed=[4], outcomes=outcomes, scored=seen)
    assert sorted(seen) == [4, 122]


def test_the_never_pay_list_wins_over_the_allowlist(rv, monkeypatch):
    outcomes = [scored(4), scored(5)]
    spy = sn78_round(rv, monkeypatch, listed=[4, 5], outcomes=outcomes,
                     no_reward_hotkey=[hk(5)])
    w = spy.calls[0]["weights"]
    assert 5 not in w and w[4] == pytest.approx(0.03)


def test_allowlist_follows_the_hotkey_not_the_uid(rv, monkeypatch):
    """A listed miner re-registered at uid 200 is paid; a stranger at its old uid 4 is not."""
    outcomes = [scored(200, hotkey=hk(4)), scored(4, hotkey="5Stranger")]
    spy = sn78_round(rv, monkeypatch, listed=[4], outcomes=outcomes)
    w = spy.calls[0]["weights"]
    assert w[200] == pytest.approx(0.03)
    assert 4 not in w


def test_no_allowlist_is_the_old_behaviour(rv, monkeypatch):
    spy = run_burn(rv, monkeypatch, miners=[served(4), served(122)],
                   outcomes=[scored(4), scored(122)], burn=0.97)
    w = spy.calls[0]["weights"]
    assert w[4] == pytest.approx(0.015) and w[122] == pytest.approx(0.015)


def test_the_burn_uid_is_not_paid_twice_when_listed(rv, monkeypatch):
    outcomes = [scored(0, hotkey=hk(0)), scored(4)]
    spy = sn78_round(rv, monkeypatch, listed=[0, 4], outcomes=outcomes)
    w = spy.calls[0]["weights"]
    assert w == {4: pytest.approx(0.03), 0: pytest.approx(0.97)}


def test_pay_only_listed_drops_uids_with_no_known_hotkey():
    assert pay_only_listed({1: 0.5, 2: 0.5}, {1: "a"}, frozenset({"a", "b"})) == {1: 0.5}


# The allowlist file.

KEY_A = "5Cr5KECvuR7vTFPeRdromhtBBb1qqYd7n7fxrLnuBh4P3NeG"
KEY_B = "5HTpT1SeV5WXb8D8wGJ5Qyh9VVGqLmFufim1VRD3x4uEKTvL"


def test_file_takes_names_comments_and_blank_lines():
    text = f"# qualified\n{KEY_A}   miner-a\n\n  {KEY_B}  # miner-b\n# {KEY_A[:-1]}X\n"
    assert parse_hotkeys(text) == {KEY_A, KEY_B}


def test_file_with_a_line_that_is_not_a_hotkey_is_refused():
    with pytest.raises(ValueError, match=":2:"):
        parse_hotkeys(f"{KEY_A}\nuid 122\n")


def test_ss58_shape_check():
    assert looks_like_ss58(KEY_A)
    assert not looks_like_ss58("122")
    assert not looks_like_ss58(KEY_A[:20])
    assert not looks_like_ss58(KEY_A[:-1] + "0")  # 0 is not base58


def test_a_missing_file_at_startup_is_fatal(tmp_path):
    with pytest.raises(OSError):
        RewardAllowlist(path=tmp_path / "nope.txt")


def test_file_is_reread_each_round_and_a_bad_edit_keeps_the_last_good(tmp_path):
    f = tmp_path / "reward-hotkeys.txt"
    f.write_text(f"{KEY_A}\n")
    allow = RewardAllowlist(path=f)
    assert allow.current() == {KEY_A}
    f.write_text(f"{KEY_A}\n{KEY_B}\n")
    assert allow.current() == {KEY_A, KEY_B}
    f.write_text("not a key\n")
    assert allow.current() == {KEY_A, KEY_B}
    f.unlink()
    assert allow.current() == {KEY_A, KEY_B}
    f.write_text(f"{KEY_B}\n")
    assert allow.current() == {KEY_B}


def test_flags_and_file_combine(tmp_path):
    f = tmp_path / "r.txt"
    f.write_text(f"{KEY_A}\n")
    assert RewardAllowlist([KEY_B], f).current() == {KEY_A, KEY_B}


def test_the_example_file_parses_to_its_one_placeholder():
    example = SCRIPTS.parent / "deploy" / "reward-hotkeys.txt.example"
    assert len(parse_hotkeys(example.read_text())) == 1
