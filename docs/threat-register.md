# Sentinel: Threat Register v0.1

A structured inventory of attack and failure modes, each scored by
**impact × likelihood** (1–5 each; risk = product, range 1–25), ranked, and
paired with an architecture-level mitigation. Scores reflect *inherent* risk
before the listed mitigation.

**Severity bands:** Low 1–6 · Medium 8–12 · High 15–25

## Attestation & TEE layer

| ID | Threat | Imp | Lik | Risk | Sev | Mitigation |
|----|--------|-----|-----|------|-----|------------|
| T1 | Malicious miner runs modified enclave image | 5 | 3 | 15 | HIGH | KBS verifies launch measurement before credential release; mismatch = no credentials. Read with T23: this holds for a modified *boot* image and not for modified application code |
| T23 | Miner modifies anything above the firmware without changing the launch measurement | 5 | 4 | 20 | HIGH | **Closed on Intel TDX 2026-11-06 (end of this entry); open on AMD SEV-SNP. Every miner on 554 has run on TDX since 2026-11-09. It is the root of T20 and T22.** Verified on our own host 2026-10-04: the boot chain is shim then GRUB then kernel, all read from the disk, `/proc/cmdline` carries `BOOT_IMAGE=`, and Secure Boot is disabled. The launch measurement is fixed at launch, so nothing GRUB loads afterwards is in it: not the kernel, not the initrd, not the command line, not the bootloader, and not the root filesystem, so editing the served code, the CA trust store or the Python packages leaves the measurement identical. Demonstrated: a tampered miner scored 1.0 on real silicon. Fix is a change of boot chain, not a flag: measured direct boot where the hypervisor injects kernel/initrd/cmdline hashes into the firmware, or a unified kernel image measured before launch, and only then is a dm-verity root hash worth carrying. **Achievable, and verified 2026-10-05: switch the trust domain, not the cloud.** Intel TDX on the same GCP project measures the guest boot chain into RTMR1 and RTMR2, carried in the hardware-signed quote. The identical command-line change that left the SEV-SNP measurement byte-identical moved two TDX registers. Because the command line is measured there, a dm-verity root hash on it is anchored, which is exactly the fix that is worthless on SEV-SNP. See docs/results.md. Cost is a rewrite of `sentinel/sevsnp/` for Intel PCK quote verification, not a platform migration. A vTPM exists at /dev/tpm0 and measures the boot chain into PCRs, but it is emulated by the host, and our threat model (section 2 of the whitepaper) does not trust the host, so it cannot anchor this. **2026-11-06:** a unified kernel image booted directly on GCP TDX and its embedded command line is in RTMR1, reproducibly across two zones, so the path holds, subject to T24. **2026-11-06, later:** a TDX miner ran end to end on that path and the validator verified it. **Then closed on Intel TDX:** `image/` builds a reproducible image whose dm-verity root hash is on the measured UKI command line; it booted on GCP TDX, verified at 1.0, two independent builds matched, and a disk with changed code was refused by the kernel and never served (docs/results.md). Still open on AMD SEV-SNP, and the production keys and registry entries are not set up. See docs/results.md. Numbered out of sequence because IDs are stable |
| T24 | Miner overrides the unified kernel image's embedded command line from a boot entry | 5 | 4 | 20 | HIGH | **Fix verified 2026-11-06; in every signed release since v1 (2026-11-08).** With the image carrying our own Secure Boot keys, the stub ignored the override, unsigned and Microsoft-signed binaries were refused, and turning Secure Boot off is visible in the event log, so `boot_policy` in `sentinel/tdx/eventlog.py` refuses it (evidence in `docs/evidence/tdx-uki-secureboot-2026-11-06`). Enforced by the validator's TDX verifier (`sentinel/tdx/verifier.py`) since 2026-11-06. Original finding: Found 2026-11-06 on GCP TDX with Secure Boot off: the stub accepted a boot entry's load options, the guest booted with the operator's command line, and RTMR1 was identical to the approved image. Only RTMR0 recorded it, because the firmware measures boot variables there. Pinning RTMR0 and RTMR1 values does not work, because refused boot attempts also change RTMR1; the check has to read the log. Evidence in `docs/evidence/tdx-uki-2026-11-06`, asserted in `tests/test_tdx_uki_evidence.py` |
| T25 | Anyone on the path between an agent and the miner reads its API key and query results | 4 | 4 | 16 | HIGH | **Closed on Intel TDX 2026-11-08; one gap found and fixed 2026-11-10.** The gap: each answer's proof named the TLS key but the chip did not sign that name (`bind_response` took it and left it out of the hash), so a proxy ending TLS under its own key could rename it in the proof and pass validators and `check_miner.py` without `--ca`. An agent trusting only the customer's CA was never exposed: the key server certifies only the attested key, and that binding was always signed. Fixed from release v5: the TLS name is in the signed binding, and the rename is a test (tests/test_tls.py). Images v1 to v4 pass only with `--accept-unsigned-tls`, for the move to v5. Found while scoping a browser verifier. Shown on GCP TDX with release `sentinel-miner-v2`: a recording of an agent's MCP call holds the API key, the query and the result 0 times, and the TLS key the connection met is the one the proof names (docs/results.md). The enclave generates a TLS key in memory and binds its fingerprint into the attestation it sends the key server; a key server started with `--tls-ca` signs a certificate for that key with the customer's own CA, and refuses an enclave that sends none. Every answer's proof names the TLS key, and `check_miner.py` refuses unless the connection met that key. The measured image always serves TLS. Tested: a relay swapping in its own TLS key at release is refused; a proxy terminating TLS with another key, and a TLS proof delivered over plain http, are both caught (tests/test_tls.py). Residual: an agent that does not restrict trust to the customer's CA gets no protection from this. Original finding, 2026-11-07, while writing the pilot guide. The credential to the customer's database is sealed to the enclave (T22), but the miner serves plain HTTP, so the agent's bearer key and every result cross the network readable. An operator who runs the machine is on that path. Not fixed by putting TLS in front, since the operator would hold that key. Fix: terminate TLS inside the enclave with a key generated there, and bind the certificate's fingerprint into the attestation so a client can check it is talking to the measured code. Until then the pilot runs the miner in the customer's own cloud project, on a network only the customer controls (docs/pilot-install.md) |
| T2 | Credential exfiltration from enclave memory | 5 | 2 | 10 | MED | Intel TDX memory encryption; credentials sealed to PK_TEE |
| T3 | Spoofed / forged attestation report | 5 | 2 | 10 | MED | Intel DCAP quote signature and TCB status checked offline (AMD VCEK chain for the legacy SEV-SNP verifier) |
| T4 | Attestation replay | 4 | 3 | 12 | MED | Fresh nonce per challenge; reportData binds nonce + response hash |
| T5 | Vulnerable / outdated firmware (TCB) | 4 | 3 | 12 | MED | Minimum TCB enforced; old microcode auto-deregistered |
| T6 | Micro-architectural side-channel (SMT) | 3 | 2 | 6 | LOW | SMT disabled on host; minimal TCB; audit scope |

## Payment layer (x402)

| ID | Threat | Imp | Lik | Risk | Sev | Mitigation |
|----|--------|-----|-----|------|-----|------------|
| T7 | Revert-Grant | 3 | 3 | 9 | MED | Two-tier finality: high-value calls await confirmation |
| T8 | Settlement preemption | 3 | 2 | 6 | LOW | Caller-bound signatures scoped to a facilitator |
| T9 | Payment replay | 3 | 3 | 9 | MED | Atomic nonce tracking, 300s TTL |
| T10 | Cache confusion | 3 | 3 | 9 | MED | no-store headers on paid responses; scored |
| T11 | Bazaar Sybil (fake tool-servers) | 4 | 3 | 12 | MED | Only attested miners are discoverable |

## Subnet & consensus layer

| ID | Threat | Imp | Lik | Risk | Sev | Mitigation |
|----|--------|-----|-----|------|-----|------------|
| T12 | Validator collusion / weight gaming | 4 | 3 | 12 | MED | Yuma median clipping; outlier trust decay |
| T13 | Miner Sybil | 3 | 3 | 9 | MED | TAO collateral + attestation required to serve |
| T14 | Weight-copying | 2 | 3 | 6 | LOW | Commit-reveal; challenge-based scoring |
| T15 | Stake concentration / capture | 4 | 2 | 8 | MED | Nakamoto tracking; validator diversity plan |

## Infrastructure & operations

| ID | Threat | Imp | Lik | Risk | Sev | Mitigation |
|----|--------|-----|-----|------|-----|------------|
| T16 | KBS compromise | 5 | 2 | 10 | MED | Releases only to attested enclaves; v2 threshold release |
| T17 | AMD KDS outage | 2 | 2 | 4 | LOW | Cached VCEK (72h TTL) |
| T18 | x402 facilitator downtime | 3 | 2 | 6 | LOW | Secondary facilitator failover; refunds |
| T19 | Customer downstream failure | 2 | 3 | 6 | LOW | Structured isError; graceful degradation |
| T20 | Miner operator reads the credential from its own broker | 5 | 4 | 20 | HIGH | Closed by running the broker elsewhere: `run_broker.py` on the customer's host, miner started with `--broker-url`. Since 2026-11-07 the credential is also sealed to the enclave's attested key, so a broker on the operator's side of the wire releases nothing readable. Self-brokering remains the default on the testnet and the miner warns at startup, so on the subnet this threat is open and accepted because the data is seeded |
| T21 | Miner supplies a forged certificate chain to its remote broker | 5 | 3 | 15 | HIGH | AMD's root SPKI is pinned in `CertChain.verify_self` on the broker side, so a self-signed chain is refused; tested in `test_a_miner_supplied_chain_with_its_own_root_is_refused` |
| T22 | Miner operator intercepts the released credential by MITM of its own guest | 5 | 4 | 20 | HIGH | **Closed on Intel TDX 2026-11-07, open on AMD SEV-SNP.** The credential is sealed to a key the enclave generated and bound into its attestation, and on the measured image only measured code holds that key. Shown on GCP TDX with the operator's relay between miner and broker over plain HTTP: the relay recorded the whole exchange and never saw the credential. Certificate pinning was replaced by attested broker identity: the broker signs the release, every answer names that broker inside its attestation, and a customer checks it is theirs; the operator repointing the miner at their own broker was refused by that check (docs/results.md). On SEV-SNP the code is not measured (T23), so the original finding stands there. Original finding: `RemoteBroker` does not pin the broker's certificate, so TLS is validated against the guest's CA store, which the operator owns. Combined with T23 (the launch measurement covers the firmware and nothing above it) the operator can install a CA, proxy the broker, and read the DSN without changing the measurement. Requires both: a boot chain whose kernel and rootfs are actually measured, then a pinned broker certificate inside that measured image. Encrypting the credential to the enclave's ephemeral report key is also needed, and is worth little before the rootfs is measured, since whoever can edit the code can read what it decrypts |

## Risk summary

- **High (15–25):** 1, T1, T20, T21, T22, T23.
- **Medium (8–12):** 11, payment, consensus, KBS, TCB.
- **Low (1–6):** 7, side-channel, outages, degradation.

T1 is only partly neutralised. The KBS does refuse credentials to any enclave
whose launch measurement doesn't match, which stops a miner booting a different
image. It does not stop a miner editing the code inside the approved image, which
is T23, and earlier versions of this file claimed the former as though it covered
the latter.

T20 and T22 are the two to read carefully, because both were missing from this
table and both undercut T1. If the broker runs in the miner's own process, the
operator holds the secret and the measurement check is a formality performed on
themselves. The code to close it exists and is tested; what closes it is a
deployment decision, and on testnet 554 it is deliberately not taken, because the
database is seeded data and nobody is harmed. Against a real database, running
the broker on the miner's host makes T1's mitigation void. T21 is the attack that
separation invites, and the pinned root answers it.

T22 is where the current claim is weakest, and an earlier version of this file
scored it MED on the assumption that TLS protects the credential from the miner's
operator. It does not. The client validates the broker's certificate against the
guest's own trust store, and the operator owns that store. So the separation
achieved by T20's mitigation raises the cost of theft from reading a local
variable to actively intercepting one's own guest, which is a real improvement and
leaves unambiguous evidence, but it does not yet make the credential unobtainable.

T20, T22 and T23 reduce to one missing control: the launch measurement does not
cover the root filesystem. A dm-verity root hash in the measured kernel command
line closes T23, makes a pinned broker certificate trustworthy and so closes
T22, and is the precondition for credential encryption
being worth building at all. Until it lands, do not describe the operator as
unable to obtain the credential. Describe them as unable to obtain it without
tampering that leaves evidence.

## T23: can the boot chain be fixed on our provider? Answered 2026-10-04

**No, not on GCP Confidential VM as offered.** Established three ways rather than
one, because the answer determines whether Sentinel's integrity claim is
achievable on this platform at all.

**1. Experiment on our own host.** Added an inert kernel parameter, rebooted, and
the launch measurement was byte-identical (`docs/results.md`). The kernel command
line is not in the measurement.

**2. Google's own documentation.** The launch measurement is "a SHA-384 digest,
based on its initial launch measurements taken before the Confidential VM instance
UEFI executes". A launch endorsement binds that digest to a firmware build and a
vCPU count, and nothing else. Bootloader, kernel and userspace measurements are
explicitly routed elsewhere: Google calls the launch measurement "hardware
attested" and the vTPM-based measurements "software attested". That split is the
whole answer.

**3. Why the vTPM cannot substitute.** Misono et al., *Confidential VMs Explained*
(ACM, 2024), section 3.1: "the traditional vTPM is inappropriate for CVMs since the
VMM manages it". Our threat model does not trust the host, and the host emulates
the vTPM, so a PCR chain through it proves nothing against the adversary we
actually named.

The same section describes the fix and why it is not ours to apply: "AMD proposes a
measured direct boot, where the VMM additionally inserts the hash of the kernel,
initrd, and kernel parameters into the initial guest memory. Thus, they become part
of the measurement in the attestation report." The VMM is the hypervisor. It is the
provider's, not ours, so this is a platform choice and no amount of guest-side work
substitutes for it.

### What follows

Sentinel cannot make an application-integrity claim on GCP Confidential VM. Not
"has not yet"; cannot, with the current offering. Three options, and they are
strategic rather than technical:

1. **Move to a platform whose VMM does measured direct boot.** Reported to exist
   elsewhere, including Azure via IGVM and self-hosted QEMU/KVM, which is the
   obvious path since AMD's own flow supports it. **Unverified by us.** Do not
   plan around it until someone reproduces the command-line experiment there and
   sees the measurement move.
2. **Self-host on bare metal**, where we control the VMM and can enable kernel
   hashes. Maximum control, and a different business.
3. **Stop claiming application integrity and sell what is actually true.** The
   attestation proves a genuine AMD processor running SEV-SNP at VMPL0 in a known
   firmware state, with the credential released only to that environment, scoped
   so it cannot read beyond its views, and consensus catching a miner that lies
   about data. That is a real product. It is confidential *access*, not
   confidential *compute integrity*.

Option 3 is available today and costs nothing. Options 1 and 2 are the only ones
that close T23, and both are moves, not patches.
