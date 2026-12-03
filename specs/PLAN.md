# FortChecker implementation plan

Approved direction: Python 3, standard library only; Conventional Commits; basic tests.

Build a read-only Linux command-line readiness checker based on Epic's EAC Linux v2 announcement:
https://onlineservices.epicgames.com/news/introducing-easy-anti-cheat-linux-v2

1. Match the ten local readiness decisions in upstream Bazzite `check-anticheat`, with the same privileged evidence when available.
2. Use PASS when the check matches, FAIL when it does not or required evidence is unavailable, and SKIP for modules when Secure Boot does not pass.
3. Keep the terminal and JSON output. Use JSON schema v2 for the new status set and split signing checks.
4. Test with offline fixtures and compare with the upstream recipe on the same host and at the same privilege level.

Architecture: probes and results in `fortchecker/checks.py`; rendering and CLI in `fortchecker/__main__.py`.
Safety: no writes to system settings, automatic elevation, or network access at runtime. MOK exports are temporary. No key deletion or kernel argument changes.
Limitations: the checks do not replace Epic attestation. Distributions may expose kernel images and hardware detection differently. Containers and VMs may expose incomplete host evidence.

## Why the first implementation differed

FortChecker deliberately left signing, measured boot and kexec undecided even when the host provided enough local evidence for Bazzite's checks. It also read firmware variables without checking shim validation and used IOMMU group types instead of the registered device and boot arguments. Bazzite runs with elevated access and inspects the actual MOKs, kernel signatures, kernel taint and boot manager PCR events before ruling on readiness.

Parity target: [Bazzite's upstream recipe at `67b3e03`](https://github.com/ublue-os/bazzite/blob/67b3e03d7c2b29ca4557f99dd2fec6a6874df413/system_files/desktop/shared/usr/share/ublue-os/just/96-bazzite-anticheat.just). Older installed recipes differ: for example, they may accept IOMMU and kexec without the required boot arguments and accept confidentiality lockdown instead of exactly integrity.
