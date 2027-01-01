"""
A Sentinel validator, running continuously against a live subnet.

    python scripts/run_validator.py --netuid 554 --wallet sentinel --hotkey validator

Once per tempo it reads the metagraph, challenges every miner advertising an
endpoint, verifies each attestation, scores five axes, and submits weights.

Nothing is told to it. Miners are discovered on-chain, the nonce is chosen here
so a miner cannot answer before being asked, and correctness is decided by
agreement across miners rather than by trusting any one of them. A validator
that cannot verify a proof scores that miner zero rather than giving it the
benefit of the doubt.

`run_epoch.py` does one round and starts its own miner, which is a demonstration.
This is the thing you leave running.
"""

import argparse
import asyncio
import logging
import os
import pathlib
import signal
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from sentinel.chain import discover_miners, has_validator_permit
from sentinel.registry_source import RegistrySource
from sentinel.validating import MinerEvaluator, MinerTarget
from sentinel.validating.allowlist import RewardAllowlist, looks_like_ss58, pay_only_listed
from sentinel.validating.scoring import DEFAULT_LATENCY_CEILING_MS
from sentinel.validating.weights import apply_burn, set_weights

logger = logging.getLogger("sentinel.validator")

#: How long to wait after a round before starting the next one.
#:
#: The binding constraint is `weights_rate_limit`, 100 blocks on 554, which at
#: ~12s blocks is exactly 20 minutes. Defaulting to 20 minutes would sit on that
#: boundary and lose submissions to any block-time jitter, so this leaves a
#: margin. Check the subnet's own value rather than assuming this one:
#:
#:     btcli subnet hyperparameters 554 --network test
DEFAULT_INTERVAL_SECONDS = 22 * 60


async def one_round(st, args, wallet, evaluator, source) -> None:
    """Discover, challenge, score, submit. Any failure ends this round, not the run."""
    import bittensor as bt

    val_hotkey = wallet.hotkey.ss58_address

    # Refresh before scoring, not on a timer of its own: the approved list that
    # matters is the one in force for this round, and reading it here means a
    # round never scores against a list nobody else is using.
    block = int((await st.read("metagraph", netuid=args.netuid))["block"])
    await source.refresh(st)
    evaluator.approved_measurement = source.approved_at(block)
    # TDX firmware and Secure Boot certificate come from the same registry when
    # it carries them, so validators agree on those as well as on images.
    tdx = source.tdx()
    if tdx is not None:
        evaluator.tdx_mrtd, evaluator.tdx_db_cert = tdx

    burn = getattr(args, "burn", 0.0)
    burn_uid = getattr(args, "burn_uid", 0)

    miners = await discover_miners(st, args.netuid, exclude_hotkeys=[val_hotkey])
    miner_weights: dict[int, float] = {}
    if not miners:
        logger.info("no miners advertising an endpoint yet")
        if burn <= 0:
            return
    else:
        outcomes = evaluator.evaluate_round([
            MinerTarget(uid=m.uid, hotkey_ss58=m.hotkey_ss58, base_url=m.base_url)
            for m in miners
        ])

        for o in outcomes:
            s = o.scores
            logger.info(
                "uid=%-3d attest=%.2f latency=%.2f correct=%.2f cache=%.2f nonce=%.2f weight=%.4f%s",
                o.uid, s.attestation, s.latency, s.correctness, s.cache_hygiene,
                s.nonce_discipline, o.weight, f"  error={o.error}" if o.error else "",
            )
        miner_weights = MinerEvaluator.weights_from(outcomes)

        # Scored, never paid. The subnet team's own miner is checked every round
        # and counts in the correctness consensus like anyone else, but takes no
        # share of released emission: its weight is dropped here and the rest
        # is split across the other miners. Matched by hotkey, so a re-register
        # under a new uid stays unpaid.
        unpaid = set(getattr(args, "no_reward_hotkey", None) or [])
        held = [o.uid for o in outcomes if o.hotkey_ss58 in unpaid and o.uid in miner_weights]
        for uid in held:
            miner_weights.pop(uid)
        if held:
            logger.info("scored but unpaid (team miner): uid %s",
                        ", ".join(str(u) for u in sorted(held)))

        # Paid only if listed. With an allowlist on, everyone not on it is
        # scored as usual but takes nothing: their weight is dropped before the
        # burn split, so the unburned share goes only to listed miners, and to
        # the burn uid if none of them earned anything this round.
        allowlist = getattr(args, "reward_allowlist", None)
        if allowlist is not None:
            allowed = allowlist.current()
            hotkey_of = {o.uid: o.hotkey_ss58 for o in outcomes}
            before = set(miner_weights)
            miner_weights = pay_only_listed(miner_weights, hotkey_of, allowed)
            dropped = sorted(before - set(miner_weights))
            if dropped:
                logger.info("scored but not on the reward allowlist: %s",
                            ", ".join(f"uid {u} ({hotkey_of.get(u, '?')[:8]})" for u in dropped))
            seen = set(hotkey_of.values())
            absent = sorted(k for k in allowed if k not in seen)
            if absent:
                logger.info("allowlisted but not serving this round: %s",
                            ", ".join(k[:8] for k in absent))

    # Miners are still scored at 100% burn: the checks keep running, and the
    # scores are what the monthly burn review is decided on.
    weights = apply_burn(miner_weights, burn, burn_uid)
    if not any(weights.values()):
        # Every miner failed. Submitting a uniform distribution would reward
        # them all equally for failing, which is worse than submitting nothing.
        logger.warning("every miner scored zero; not submitting weights")
        return
    if burn > 0:
        logger.info("burn %g%%: uid %d gets %.4f of this round's weight",
                    burn * 100, burn_uid, weights.get(burn_uid, 0.0))

    if not await has_validator_permit(st, args.netuid, val_hotkey):
        # Worth checking each round rather than once at startup: permits move
        # with stake, so one can be lost between rounds.
        logger.warning("no validator permit, weights would be rejected on-chain")
        return

    if args.dry_run:
        logger.info("dry run, not submitting: %s", weights)
        return

    result = await set_weights(st, bt.resolve_signer(wallet, "hotkey"), args.netuid, weights)
    logger.info("weights submitted: success=%s", getattr(result, "success", result))
    reveal = getattr(result, "data", {}).get("reveal_round") if hasattr(result, "data") else None
    if reveal:
        # Timelocked, so no other validator can copy this round's weights before
        # the reveal. Copying is the cheapest attack on any subnet.
        logger.info("timelock reveal_round=%s", reveal)


async def main(args) -> int:
    import bittensor as bt

    wallet = bt.Wallet(name=args.wallet, hotkey=args.hotkey)

    # --measurement stops being the source of truth and becomes the fallback.
    # The chain is authoritative, because every validator reading the same
    # commitment at the same height is the only way two of them cannot disagree
    # about which miners are honest.
    source = RegistrySource(
        args.netuid,
        args.registry_hotkey,
        fallback=frozenset(args.measurement or []),
        cache_path=pathlib.Path(args.registry_cache).expanduser(),
    )
    evaluator = MinerEvaluator(
        wallet.hotkey,
        source.fallback or {"0" * 96},
        latency_ceiling_ms=args.latency_ceiling_ms,
        product=args.product,
        tdx_mrtd=args.tdx_mrtd,
        tdx_db_cert=pathlib.Path(args.tdx_db_cert).read_bytes() if args.tdx_db_cert else None,
        accept_unsigned_tls=args.accept_unsigned_tls,
        random_probe_measurements=args.random_probe_measurement,
    )
    logger.info(
        "validator %s on netuid %d, every %ds",
        wallet.hotkey.ss58_address, args.netuid, args.interval,
    )

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)

    while not stop.is_set():
        try:
            async with bt.Subtensor(args.endpoint) as st:
                await one_round(st, args, wallet, evaluator, source)
        except Exception as exc:  # noqa: BLE001 - one bad round must not end the run
            logger.warning("round failed: %s", exc)

        if args.once:
            break
        try:
            await asyncio.wait_for(stop.wait(), timeout=args.interval)
        except asyncio.TimeoutError:
            pass

    logger.info("shutting down")
    return 0


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--netuid", type=int, default=554)
    # 554 is a testnet subnet. Pointing at finney would read the wrong chain and
    # find no miners, with nothing in the logs to say why.
    p.add_argument("--endpoint", "--network", dest="endpoint", default="test")
    p.add_argument("--wallet", default="sentinel")
    p.add_argument("--hotkey", default="validator")
    # Repeatable. Miners on different hosts measure differently through no
    # fault of their own, so a validator pinning one value scores every honest
    # miner elsewhere zero. Pass --measurement once per approved platform.
    p.add_argument("--measurement", action="append", default=[],
                   help="fallback approved measurement, used only when the "
                        "on-chain registry cannot be read; repeat for each platform")
    # Whose commitment carries the registry. The subnet owner by default,
    # because approving an image is an owner decision, and the pallet requires
    # the publishing hotkey to be registered on the subnet.
    p.add_argument("--random-probe-measurement", action="append", default=[], metavar="UKI",
                   help="image digest that serves the v6 dataset; its miners get a random query "
                        "each round, checked against the known answer (repeat for several)")
    p.add_argument("--registry-hotkey",
                   default="5H5uDA7TRyisfPLgRJaFYhVZEQ7mhKPb2mZJVwSw6UvKo3RV",
                   help="hotkey whose on-chain commitment holds the measurement registry")
    p.add_argument("--registry-cache", default="~/.cache/sentinel/registry.json",
                   help="last verified registry, so a restart during an outage "
                        "does not silently fall back to --measurement")
    p.add_argument("--product", default="Milan", help="EPYC product line")
    # Fallbacks for TDX, used only until the registry carries a tdx section.
    # Without either source, TDX miners are refused rather than half-checked.
    p.add_argument("--tdx-mrtd", action="append", default=[],
                   help="approved TD firmware measurement (MRTD); repeat for each")
    p.add_argument("--accept-unsigned-tls", action="store_true",
                   help="while miners move to v5: accept proofs that name their TLS key "
                        "without the chip signing it (images v1 to v4)")
    p.add_argument("--tdx-db-cert",
                   help="DER certificate in the approved image's Secure Boot db")
    p.add_argument("--interval", type=int, default=DEFAULT_INTERVAL_SECONDS)
    # Protocol, not preference. Two validators using different ceilings score the
    # same miner differently, and Yuma penalises whichever one disagrees with
    # consensus. Change it only if the subnet changes it for everyone.
    p.add_argument("--latency-ceiling-ms", type=float, default=DEFAULT_LATENCY_CEILING_MS)
    # The share of miner emission sent to --burn-uid instead of to miners. Set
    # by agreement with the subnet owner, so it is a flag, not a constant: the
    # monthly review changes this number and nothing else.
    p.add_argument("--burn", type=float, default=0.0,
                   help="fraction of weight burned via --burn-uid, 0 to 1 (1 = burn everything)")
    p.add_argument("--burn-uid", type=int, default=0,
                   help="uid that receives the burned weight: the subnet owner's hotkey, uid 0 on 78")
    p.add_argument("--no-reward-hotkey", action="append", default=[], metavar="SS58",
                   help="miner hotkey that is scored but never paid (the team's own "
                        "miner); repeatable")
    # The other side of --no-reward-hotkey. Given either of these two, only
    # listed hotkeys are paid; every other miner is scored but gets exactly 0,
    # and what they would have had is burned. --no-reward-hotkey still wins
    # over the allowlist. The file is re-read every round.
    p.add_argument("--reward-hotkey", action="append", default=[], metavar="SS58",
                   help="miner hotkey that may be paid; repeatable. Turns the allowlist on")
    p.add_argument("--reward-hotkey-file",
                   default=os.environ.get("REWARD_HOTKEYS_FILE") or None, metavar="PATH",
                   help="file of payable miner hotkeys, one per line, # for comments; "
                        "re-read each round. Turns the allowlist on. "
                        "Default: $REWARD_HOTKEYS_FILE")
    p.add_argument("--once", action="store_true", help="run one round and exit")
    p.add_argument("--dry-run", action="store_true",
                   help="score and print, but do not submit weights")
    args = p.parse_args()
    if not 0.0 <= args.burn <= 1.0:
        p.error("--burn must be between 0 and 1")
    bad = [k for k in args.reward_hotkey if not looks_like_ss58(k)]
    if bad:
        p.error(f"--reward-hotkey is not an SS58 hotkey: {', '.join(bad)}")

    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)-7s %(name)s: %(message)s"
    )
    args.reward_allowlist = None
    if args.reward_hotkey or args.reward_hotkey_file:
        try:
            args.reward_allowlist = RewardAllowlist(args.reward_hotkey, args.reward_hotkey_file)
        except (OSError, ValueError) as exc:
            p.error(f"reward allowlist: {exc}")
        logger.info("reward allowlist on: %d hotkeys may be paid",
                    len(args.reward_allowlist.current()))
    raise SystemExit(asyncio.run(main(args)))
