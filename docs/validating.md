# Run a Sentinel validator

About thirty minutes. No confidential hardware required: a validator *checks*
attestations, it does not produce them, so an ordinary always-on Linux box is
enough.

**Sentinel is subnet 78 on Bittensor mainnet** (`--netuid 78 --network finney`).
Netuid 554 on testnet is the test network, for trying this without real TAO.
The commands below are written for 78. On 554, change these:

| | Mainnet 78 | Testnet 554 |
|---|---|---|
| Flags | `--netuid 78 --network finney` | `--netuid 554 --network test` |
| `--burn` | `1.0` | `0` |
| Registration | real TAO, check `burn-cost` | about τ0.0005 of testnet TAO |
| Release list | on chain, same as 554 | on chain, same as 78 |

Both read the same approved release from the chain, so `measurements.json` and
the fallback flags are identical on both.

Read [mining.md](mining.md) first if you have not. A validator's job only makes
sense alongside what it is judging.

---

## What a validator actually does

Once per interval it:

1. Reads the metagraph and finds every miner advertising an endpoint. Miners are
   never configured by hand; if it is not on-chain, it is not challenged.
2. Reads the approved release list from the chain (see step 3).
3. Picks a fresh random nonce and sends the same query to each miner, signed with
   your hotkey.
4. Checks each answer's Intel TDX quote: Intel's signature, debug mode off, the
   approved TD firmware, and the boot log against the approved release, signed
   under Secure Boot.
5. Scores five axes and submits weights through Yuma.

**The nonce is the point.** The validator chooses it, so a miner cannot prepare an
answer before being asked. A reply that arrives without the right nonce bound
into its proof is not a fast miner, it is a replayed one.

**Correctness is decided by agreement, not by us.** A validator cannot know the
right answer to a query against a private database. It sends the same query to
every miner and notices who disagrees with the majority. This is also the part of
the design that does not survive real customers, and it is honest to say so.

Intel's collateral (TCB status, revocation lists) is fetched from a public PCCS
mirror and cached between rounds. Everything in it is signed by Intel, so the
mirror can make a check fail but cannot make a bad quote pass. Nothing is
fetched from us.

---

## Prerequisites

- Python 3.11+ on Linux or a Mac. No TDX needed.
- A Bittensor wallet with a hotkey registered on 78. Check the registration
  cost first: `btcli subnets burn-cost --netuid 78 --network finney`.
- Stake on that hotkey, if you want your weights to count. See the permit note
  below.
- Your hotkey on the miners' allowlist. See step 4.

---

## 1. Get the code

```bash
git clone https://github.com/Ayoshiss/sentinel-subnet.git
cd sentinel-subnet
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## 2. Register a hotkey on 78

```bash
.venv/bin/btcli wallet new-hotkey --wallet <your-wallet> --wallet-hotkey sentinel-validator
```

```bash
.venv/bin/btcli subnet register --netuid 78 --network finney --wallet <your-wallet> --hotkey sentinel-validator
```

## 3. The approved release list

You do not configure which image miners must run. The list is published on
chain as a commitment, and the validator reads it every round, so every
validator scores against the same list at the same block. A change takes effect
720 blocks (about 2.4 hours) after it is published.

The same list is in [measurements.json](../measurements.json) in this
repository. Pass its measurement as `--measurement`, its `tdx.mrtd` as
`--tdx-mrtd`, and `image/secureboot/db.der` as `--tdx-db-cert` (below). They
are a fallback, used only if the chain cannot be read. Leave out the two TDX
flags and a validator that cannot read the chain refuses every miner, since
every miner is TDX. The validator also keeps the last list it verified in
`--registry-cache`, so a restart during an RPC outage does not silently fall
back to a stale value.

Do not take this value from a miner. A miner reporting its own approved
measurement is grading its own homework.

## 4. Get on the miners' allowlist

A miner answers only hotkeys on its `allow_hotkey` list, so a new validator
gets `HTTP 401 ... is not permitted` from every miner until it is added. Send
your validator hotkey (the SS58 address, never a key file) in the subnet 78
channel, or by email (see the [README](../README.md#contact)). We add it to our
miner and pass it to the miner operators.

You can do steps 5 and 6 in the meantime. Refused miners score zero, which is
expected at this point.

## 5. Do a dry run first

Score the subnet without submitting anything:

```bash
.venv/bin/python scripts/run_validator.py \
  --netuid 78 --network finney \
  --wallet <your-wallet> --hotkey sentinel-validator \
  --measurement <the sentinel-miner measurement from measurements.json> \
  --tdx-mrtd <tdx.mrtd from measurements.json> \
  --tdx-db-cert image/secureboot/db.der \
  --random-probe-measurement <the sentinel-chat-v9 measurement from measurements.json> \
  --random-probe-measurement <the sentinel-chat-v9-1 measurement from measurements.json> \
  --burn 1.0 --burn-uid 0 \
  --once --dry-run
```

You should see each miner scored across five axes. `--once` runs a single round
and exits, `--dry-run` skips the on-chain submission. Together they let you check
your setup without spending a transaction or publishing a bad weight set.

**`--random-probe-measurement` names the images with the larger sample data.**
Give it once for every `sentinel-chat` image in measurements.json, now v9 and
v9-1. Their miners get a different question each round, checked against the known
answer. Leave one out and its miners are compared with miners that hold the
smaller data, disagree with them, and score zero. This setting is not read from
the chain: when a new `sentinel-chat` image is approved, add it and restart.

**`--burn` follows the subnet, not your preference.** It is the share of miner
emission sent to uid 0 instead of to miners. On 78 it is currently `1.0`: miners
are scored every round but not yet paid, and the burn comes down as independent
miners join. A validator using a different value ends up outside consensus, and
Yuma penalises it. Check the current value with us before changing it; you can
also see it on the metagraph, where uid 0 receives the burned share.

**The reward allowlist follows the subnet too.** With `--reward-hotkey-file`
(or `REWARD_HOTKEYS_FILE` in `validator.env`), only the listed miner hotkeys are
paid the unburned share. Every other miner is still scored and still counts in
the correctness vote, but gets exactly 0, and if no listed miner earns anything
that round the whole row goes to uid 0. So `--burn 0.97` with an allowlist pays
0.03 to listed miners by score, and nothing to anyone else. The file is re-read
each round; `deploy/reward-hotkeys.txt.example` shows the format. Use the same
list as the other validators on 78, or your weights disagree with theirs.

## 6. Run it continuously

```bash
.venv/bin/python scripts/run_validator.py \
  --netuid 78 --network finney \
  --wallet <your-wallet> --hotkey sentinel-validator \
  --measurement <the sentinel-miner measurement from measurements.json> \
  --tdx-mrtd <tdx.mrtd from measurements.json> \
  --tdx-db-cert image/secureboot/db.der \
  --random-probe-measurement <the sentinel-chat-v9 measurement from measurements.json> \
  --random-probe-measurement <the sentinel-chat-v9-1 measurement from measurements.json> \
  --burn 1.0 --burn-uid 0
```

Default interval is 22 minutes. The limit that actually bites is
`weights_rate_limit`, 100 blocks on 78, which is almost exactly 20 minutes at
12s blocks. Running at 20 would sit on that boundary and lose submissions to
block-time jitter, so the default leaves a margin. Check the subnet's own value
before changing it:

```bash
.venv/bin/btcli subnet hyperparameters 78 --network finney
```

Other parameters worth knowing on 78:

- **Commit-reveal is on.** Weights are timelock-encrypted when submitted and
  revealed by the chain later, so nobody can copy a round's weights before the
  reveal. The validator does this for you; there is no separate reveal step.
  The log shows `timelock reveal_round=...`.
- **`activity_cutoff` is 5000 blocks**, about 16h40m, after which a validator
  that has set no weights counts as inactive.
- **`immunity_period` is also 5000 blocks**, so a newly registered miner cannot
  be pruned for its first 17 hours.

### Keeping it running

A validator that stops is not just idle. After `activity_cutoff` it counts as
inactive, and its weights stop counting in consensus. That is visible on the
metagraph to anyone who looks at the subnet, so an outage costs more than the
rounds it misses.

Run it under systemd rather than in a terminal. `deploy/sentinel-validator.service`
and `deploy/validator.env.example` are in this repository:

```bash
sudo useradd --system --create-home --shell /usr/sbin/nologin sentinel
sudo git clone https://github.com/Ayoshiss/sentinel-subnet.git /opt/sentinel
sudo python3 -m venv /opt/sentinel/.venv
sudo /opt/sentinel/.venv/bin/pip install -r /opt/sentinel/requirements.txt
sudo chown -R sentinel:sentinel /opt/sentinel

sudo mkdir -p /etc/sentinel
sudo install -m 0640 -o root -g sentinel \
    /opt/sentinel/deploy/validator.env.example /etc/sentinel/validator.env
sudo $EDITOR /etc/sentinel/validator.env

sudo cp /opt/sentinel/deploy/sentinel-validator.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sentinel-validator
journalctl -u sentinel-validator -f
```

**Only the hotkey belongs on that machine.** Weight extrinsics are signed by the
hotkey, never the coldkey, which is why this runs unattended with no password.
Copy the hotkey file and `coldkeypub.txt`, which is a public key, into
`/home/sentinel/.bittensor/wallets/<wallet>/`. Do not copy the coldkey. Someone
who takes that box can set weights as you on one subnet; they cannot move,
unstake or spend anything.

**Do not run two validators on the same hotkey.** `weights_rate_limit` is 100
blocks, so the second submission inside that window is rejected on-chain, and
you end up debugging a rate limit that is working correctly. Stop the one on
your laptop before enabling the service.

### Where to run it

Any always-on Linux box will do, and a small cloud VM (a free-tier `e2-micro`,
for example) is enough. A laptop is the one option that does not work. It
sleeps, and a sleeping validator goes inactive in under 17 hours.

---

## The validator permit

Weights from a hotkey without a validator permit are rejected on-chain. Permits
go to the top hotkeys by stake, up to 64 on 78, so a freshly registered hotkey
with no stake has none. The chain also sets a minimum stake for setting
weights, which changes over time; check it before staking.

The daemon checks the permit every round rather than once at startup, because
permits move with stake and can be lost between rounds. If you see
`no validator permit, weights would be rejected on-chain`, that is what happened.
Stake to the hotkey and wait for an epoch boundary (a tempo is 360 blocks,
about 72 minutes).

You can still run with `--dry-run` without a permit, and the scoring output is
useful on its own.

---

## Reading the scores

```
uid=122 attest=1.00 latency=0.80 correct=1.00 cache=1.00 nonce=1.00 weight=0.9397
uid=201 attest=0.00 latency=0.00 correct=0.00 cache=0.00 nonce=0.00 weight=0.0000  error=POST /call -> HTTP 401: hotkey 5Fxx... is not permitted
burn 100%: uid 0 gets 1.0000 of this round's weight
weights submitted: success=True
```

- **attest** is a gate, not a weight. Zero here means zero overall, whatever else
  the miner did.
- **latency** scores full marks under 250ms and zero at the ceiling, which is
  5000ms. **Do not change this.** It is protocol rather than preference: two
  validators using different ceilings produce different weights for the same
  miner, and Yuma penalises whoever ends up outside consensus.
- **correct** is agreement with the majority of verified miners, or with the
  known answer for `sentinel-chat` miners.
- **cache** is zero if the miner allowed its attested reply to be cached. A
  cached body reaches the next caller without the proof that belongs to it.
- **nonce** is scored separately from attestation, so a miner replaying an old
  report is distinguishable from one with no valid report at all.

At a burn of 1.0, every miner is still scored and logged, but all submitted
weight goes to uid 0. The scores are what decides when the burn comes down.

If every miner scores zero and the burn is 0, the daemon submits nothing rather
than a uniform distribution. Rewarding everyone equally for failing is worse
than rewarding no one.

---

## When it goes wrong

**`HTTP 401 ... is not permitted`.** Your hotkey is not on that miner's
allowlist yet. See step 4.

**Every miner fails with an attestation error.** Most likely the chain could not
be read and your fallback is stale or incomplete: `--measurement`, `--tdx-mrtd`
and `--tdx-db-cert` all need to match measurements.json. Check them against it
before assuming the miners are dishonest.

**One miner shows `correct=0.00` and passes everything else.** If it runs a
`sentinel-chat` image, that image is missing from `--random-probe-measurement`.
See step 5.

**No miners advertising an endpoint.** Either nobody is mining, or ServeAxon is
rate limited (50 blocks per neuron) and a miner has not published yet.

**Nothing is discovered at all.** Almost always the wrong network. 78 is mainnet
(`--network finney`); 554 is testnet (`--network test`). Pointing at the wrong
chain does not error: it connects, finds no subnet it recognises, and scores
nothing while looking healthy.

---

## Feedback worth sending

- Did the scoring match what you would have judged by hand?
- Is a fixed interval right, or should it track tempo and weights_rate_limit
  from the chain instead of being configured?
- Every miner must run a byte-identical signed image. Workable for you as a
  validator, or does it get in the way?
- What would stop you validating 78 long term?
