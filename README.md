# FortChecker

A read-only Linux readiness checker for **Easy Anti-Cheat Linux v2**. It follows the checks in the linked upstream [Bazzite `check-anticheat` recipe](https://github.com/ublue-os/bazzite/blob/main/system_files/desktop/shared/usr/share/ublue-os/just/96-bazzite-anticheat.just) without requiring Bazzite or modifying boot settings.

## Run

You need Python 3.8 or newer and these tools on the host: `mokutil`, `openssl`, `tpm2_eventlog` (usually from `tpm2-tools`), and `sbverify` (usually from `sbsigntools`). No extra Python packages are needed.

```sh
./FortChecker
# Or:
python3 -m fortchecker
```

Bazzite runs its recipe as root. If this scan cannot read protected evidence, such as the TPM event log, rerun it on the gaming system with the same access. From a trusted checkout:

```sh
sudo ./FortChecker --verbose
```

FortChecker does not elevate itself, change firmware or boot settings, or access the network. It uses a temporary directory to inspect exported MOK certificates and removes it when done. Never remove signing keys or change boot settings blindly; keep a working recovery entry and check your distribution's instructions.

## Results

- **PASS**: The local evidence meets the check.
- **FAIL**: A requirement was not met, or the required evidence could not be read. The check explains which.
- **SKIP**: The signed-module check is deferred when Secure Boot does not pass, as in Bazzite.

| Check | What FortChecker looks for |
| --- | --- |
| Secure Boot | `mokutil` reports enabled without disabled shim validation. |
| Machine Owner Keys | Every enrolled MOK matches a well-known certificate name by subject or issuer. No enrolled MOKs is also valid. |
| TPM 2.0 | The primary TPM (`tpm0`) reports version 2. |
| Measured boot | `tpm2_eventlog` parses boot manager events in PCRs 8, 9, 11 or 12. |
| Signed kernel | `sbverify` lists a signature matching a well-known publisher for the running kernel release. FortChecker looks in the kernel module tree and in `/boot`. |
| Signed modules | No loaded module or past module load set the unsigned-module taint. |
| IOMMU | A registered IOMMU, no disabling or passthrough arguments, and both `iommu.passthrough=0` and `intel_iommu=on`, including on AMD. Detected handhelds are exempt. |
| Lockdown | Exactly `integrity` mode and an explicit `lockdown=integrity` boot argument. |
| Kexec | Runtime disablement and `sysctl.kernel.kexec_load_disabled=1` on the running command line. |
| BPF LSM | `bpf` is in the list of active LSMs. |

When installed, FortChecker uses Bazzite's hardware detectors, including its early failure for affected Valve firmware. It also honors the recipe's Valve vendor and SMBIOS chassis fallbacks for the IOMMU exemption. On other distributions, missing detectors or nonstandard kernel paths can limit what FortChecker can verify. Containers and VMs may expose incomplete host evidence. An older installed Bazzite recipe may use different rules than the linked upstream version.

**A pass is not Epic attestation or a guarantee that Fortnite will launch.** Like Bazzite, FortChecker matches certificate names and checks TPM events locally; it does not contact Epic or verify that Epic accepts the boot session. See [Epic's EAC Linux v2 announcement](https://onlineservices.epicgames.com/news/introducing-easy-anti-cheat-linux-v2).

## Output and exit codes

```sh
./FortChecker --verbose       # Evidence and requirement source
./FortChecker --json          # JSON only; no colors or animation
./FortChecker --no-animation
./FortChecker --no-color      # Also respects NO_COLOR
```

Exit codes: `0` for a passing scan, `1` for at least one failure, `2` for unsupported OS or invalid arguments. Unlike Bazzite's recipe, a failed readiness check returns a nonzero exit code so scripts can use it. JSON schema v2 adds `SKIP` and splits the former `signatures` check into `mok`, `signed_kernel`, and `signed_modules`. Review verbose or JSON reports before sharing them; they may include security configuration details.

## Development

```sh
python3 -m unittest discover -s tests
python3 -m compileall -q fortchecker
```

Basic tests use temporary filesystem fixtures, not the host's security settings.
No build step is required.
