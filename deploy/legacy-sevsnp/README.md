# Legacy: SEV-SNP miner provisioning

These scripts provisioned a miner on a GCP AMD SEV-SNP confidential VM (N2D), the
setup testnet 554 used until November 2026. They are kept for the record and are
not used.

Sentinel miners now boot the signed, measured image on Intel TDX. On Google Cloud
the SEV-SNP launch measurement covers the firmware and nothing above it, so a
validator cannot tell which code such a miner runs (`docs/results.md`). Validators
no longer accept SEV-SNP miners. To run a miner today, follow `docs/mining.md`.
