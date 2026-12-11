# Architecture

How a Sentinel request moves from an AI agent to a real system and back, which
parts are trusted, and what each one checks. Sentinel runs on Intel TDX. The
earlier AMD SEV-SNP design is kept in
[`docs/history/architecture-sevsnp-2026-10.md`](history/architecture-sevsnp-2026-10.md)
for the record; it was replaced because on Google Cloud its launch measurement
covers the firmware and nothing above it.

## The parts

| Part | What it is | Run by | Trusted? |
|---|---|---|---|
| Agent | Any MCP client that needs a database or an API | Customer | Yes, it is the customer |
| Miner host | A Google Cloud `c3-standard-4` Intel TDX confidential VM | Miner operator | No |
| Trust domain | The measured Sentinel image running inside that VM | Booted from our signed release | Yes, because its boot is measured and checked |
| Key server | Holds the customer's credential, releases it only to an approved trust domain | Customer (or us, for a hosted pilot) | Yes, by the customer |
| Validator | Challenges miners every round, verifies their proofs, sets weights | Anyone with stake on subnet 78 | Checks, does not hold secrets |
| Registry | The approved release (image digest, TD firmware, Secure Boot certificates), its hash on chain | Subnet owner | It is the policy validators enforce |
| Intel CPU | Signs the quote | Intel | Root of trust |

The cloud provider, the hypervisor, the miner operator and the network are all
outside the trust boundary.

```
Agent ──TLS──────────────────────────────────────┐
                                                 ▼
Miner host (untrusted)      ┌───────────────────────────────────┐
  hypervisor, host OS       │ TDX trust domain (measured)        │
                            │  MCP server: postgres.query, http  │
                            │  credential, sealed to the enclave │
                            │  TLS key, made inside, in the quote│
                            └───────────────────────────────────┘
                                    │ quote (Intel-signed)
Key server (customer) ◄─────────────┘ releases the credential only
                                      to an approved trust domain
Validator ── nonce ──► miner ── answer + quote ──► checks, weights
```

## The image

One signed unified kernel image (UKI) boots a read-only root filesystem
protected by dm-verity. The root hash sits in the kernel command line inside the
UKI, so the UKI's digest covers the kernel, initrd, command line and, through
the root hash, every block of the filesystem. Secure Boot with our own keys stops
the firmware loading anything else or overriding the command line.

There is no SSH, no guest agent, no getty, and root is locked. The operator
configures the miner through instance metadata, read as data.

Anyone can rebuild a release from its commit with `image/build.sh` and get the
same digest without any key. Signing (`image/sign.sh`) does not change it.
Details: [`docs/key-custody.md`](key-custody.md).

## What a validator checks, every round

1. Picks a fresh random nonce and sends a query to every miner on the metagraph.
2. Verifies each answer's TDX quote: Intel's signature and TCB status, debug mode
   off, the TD firmware (MRTD) approved in the registry.
3. Replays the boot log against the quote's measurement registers: the only image
   loaded has an approved digest, under an approved Secure Boot certificate.
4. Checks the quote binds its own nonce and the TLS key the miner serves.
5. Scores attestation (a gate: fail it and the weight is zero), latency,
   correctness against the other miners, cache hygiene and nonce discipline, and
   submits weights through Yuma Consensus with commit-reveal.

Full walkthrough: [`docs/validating.md`](validating.md).

## A request

1. The agent connects to a miner over TLS. The TLS key was made inside the trust
   domain and is named in its quote, so the connection ends inside it.
2. On boot, the trust domain asked the customer's key server for the credential.
   The key server checked the quote against the values it pins and released the
   credential sealed to a key that exists only in that trust domain's memory.
3. The MCP tool runs the request (read-only SQL, or an HTTPS call with an API key
   the agent never sees).
4. The answer comes back with a fresh quote binding the request, so the agent, or
   anyone, can check where it ran. The key server is named in every answer.

## What this does not do

- One person signs releases. There is no second signer or hardware security module yet.
- Custody is proven only when a third party runs the key server. When we host it, the customer is trusting us with that part.
- The operator still controls whether the machine is up, and sees traffic metadata (timing, sizes, who connects), though not contents.
- Correctness by agreement works for the shared test database, not for a customer's private data, where miners do not all see the same rows.

The full list, with status per threat: [`docs/threat-register.md`](threat-register.md).
