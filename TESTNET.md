# Sentinel on Bittensor testnet

Sentinel runs on **subnet 78 on Bittensor mainnet**. **Netuid 554 on testnet** is
the test network: the same code and the same approved release, without real TAO.
Use it to try a miner or a validator before running one on 78.

| | |
|---|---|
| Network | Bittensor **testnet** (`--network test`) |
| Netuid | **554**, created 2026-08-29, block 7,894,075 |
| Owner coldkey | `5DvbHKF4E8To8zhGdEfgZKSZQCAqD2xVacE9y6GQmqw1E1Ut` |
| uid 0, owner hotkey | `5H5uDA7TRyisfPLgRJaFYhVZEQ7mhKPb2mZJVwSw6UvKo3RV` (also publishes the release list) |
| Tempo | 360 blocks (~72 min) |
| Registration | about τ0.0005 of testnet TAO |

## Approved release

The same as on 78, and read from the chain the same way: the owner hotkey
publishes the list as a commitment and every validator reads it each round.
The copy in this repository is [measurements.json](measurements.json).

| | |
|---|---|
| Image | `sentinel-miner-v5`, built from commit `12c891a` |
| Platform | Intel TDX, GCP `c3-standard-4` |
| Measurement | `33794b1755d3a108178f8c2b14296200fb965be12dcdaa81cdd62134ac43a2fe2ce8fd9db02bb91ebe96254248b62aec` |
| TD firmware (MRTD) | `f21e6b48743fe14c2d090078ca1197f09ae4c99438677f2c79901ef80e2aeefe2f9a7eb6e3eb3b5047c4f1511731e5d3` |
| Secure Boot db certificate | `image/secureboot/db.der` |

Do not take these values from a miner. A miner supplying the measurement it is
checked against is grading its own homework.

## Differences from 78

| | Mainnet 78 | Testnet 554 |
|---|---|---|
| Flags | `--netuid 78 --network finney` | `--netuid 554 --network test` |
| Validator `--burn` | `1.0` | `0` |
| Miner `allow_hotkey` | `5EptHKWioJ3j4UnVcraXdnKhhQonvXgiGGR4UK7AcVqzg5kz` | `5H5uDA7TRyisfPLgRJaFYhVZEQ7mhKPb2mZJVwSw6UvKo3RV` |

Hyperparameters that matter are the same on both: `weights_rate_limit` 100
blocks, `activity_cutoff` and `immunity_period` 5000 blocks, commit-reveal on,
up to 64 validator permits. Check them yourself with
`btcli subnet hyperparameters 554 --network test`.

Guides: [mining](docs/mining.md) and [validating](docs/validating.md). Both are
written for 78; apply the table above for 554.

## What is running (checked 2026-12-09)

No miner on 554 is active right now, and our own testnet validator is paused
while we run 78. One outside validator is active. A new validator here will
discover no miners until one is up; a new miner here is scored only once a
validator that has it on its allowlist is running. If you want to test against
a live peer, ask in the channel and we will bring one up.

## Notes for anyone reproducing this

Things the chain enforces that cost time to discover:

- `burned_register` is MEV-shielded; the inner extrinsic expires if retried too
  fast. Space attempts ~30s, and use `btcli` rather than a hand-rolled
  `execute()`, which gets the nonce sequencing wrong.
- Never set `max_spend_tao` in a policy for registration, the cost cannot be
  bounded in advance, so the policy blocks the call outright.
- A new subnet has no alpha liquidity, so staking trips the slippage guard at
  any size. Bootstrapping legitimately needs `slippage_protection=False`.
- Creating a subnet auto-registers the signing hotkey as uid 0.
- Loopback axons are rejected; publish an address peers can reach.
- Validator permits are recalculated on epoch boundaries, not on stake.
