"""Local evidence only: never substitute heuristics for Epic attestation."""

from dataclasses import asdict, dataclass
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

SOURCE = "https://onlineservices.epicgames.com/news/introducing-easy-anti-cheat-linux-v2"
DISCLAIMER = (
    "FortChecker checks local EAC Linux v2 readiness, not whether Fortnite will launch. "
    "Matching a certificate name or TPM event is not Epic verification or attestation."
)


@dataclass
class Result:
    id: str
    name: str
    status: str
    reason: str
    action: str = ""
    evidence: str = ""

    def to_dict(self):
        return asdict(self)


class System:
    """Small, read-only filesystem boundary; a fixture root supports offline tests."""

    def __init__(self, root=Path("/")):
        self.root = Path(root)
        self.release = os.uname().release if self.root == Path("/") else "fixture"

    def path(self, path):
        return self.root / path.lstrip("/")

    def exists(self, path):
        try:
            self.path(path).stat()
            return True
        except OSError:
            return False

    def run(self, *args, cwd=None):
        if self.root != Path("/"):
            return subprocess.CompletedProcess(args, 127, "", "No command response in fixture")
        try:
            return subprocess.run(
                args, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True,
                encoding="utf-8", errors="replace", timeout=30,
                env={**os.environ, "LC_ALL": "C"},
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            return subprocess.CompletedProcess(args, 1, "", str(error))

    def read(self, path, binary=False):
        try:
            with self.path(path).open("rb") as stream:
                if binary:
                    return stream.read(4096)
                return stream.read().decode("utf-8", errors="replace").strip()
        except OSError:
            return None

    def entries(self, path):
        try:
            return sorted(p.name for p in self.path(path).iterdir())
        except OSError:
            return None


# Certificate name rules from Epic's announced list as applied by Bazzite's readiness recipe.
# These are local compatibility checks, not a cryptographic trust store.
KNOWN_PUBLISHER = re.compile(
    r"Canonical Ltd\. Master Certificate Authority|Fedora Secure Boot CA|Universal Blue|"
    r"Debian Secure Boot CA|openSUSE Secure Boot CA|SUSE Linux Enterprise Secure Boot CA|"
    r"Rocky Linux Secure Boot Root CA|Microsoft (Corporation )?UEFI CA|AlmaLinux Secure Boot CA"
)


def machine_owner_keys(system):
    identity = ("mok", "Only well-known Machine Owner Keys")
    with TemporaryDirectory(prefix="fortchecker-mok-") as exported:
        keys = system.run("mokutil", "--export", cwd=exported)
        if keys.returncode != 0:
            return Result(*identity, "FAIL", "Could not export enrolled MOKs. " + command_details(keys),
                          "Run on the host with mokutil installed and permission to read EFI variables.")
        issues = []
        certs = sorted(Path(exported).glob("MOK-*.der"))
        for cert in certs:
            inspected = system.run("openssl", "x509", "-inform", "DER", "-in", str(cert),
                                   "-noout", "-subject", "-issuer")
            if inspected.returncode != 0:
                issues.append(f"{cert.name}: could not read certificate ({command_details(inspected)})")
            elif not KNOWN_PUBLISHER.search(inspected.stdout):
                issues.append(f"{cert.name}: {command_details(inspected) or 'no certificate names reported'}")
    if issues:
        return Result(*identity, "FAIL", "Not every enrolled MOK could be matched to a well-known publisher.",
                      "Consult your distribution before changing keys. A key may be required to boot or load drivers.",
                      "; ".join(issues))
    return Result(*identity, "PASS", f"No unrecognized publisher names among {len(certs)} enrolled MOKs.")


def signed_kernel(system):
    identity = ("signed_kernel", "Signed kernel")
    release = system.release
    candidates = (f"/usr/lib/modules/{release}/vmlinuz", f"/lib/modules/{release}/vmlinuz",
                  f"/boot/vmlinuz-{release}", f"/boot/vmlinux-{release}")
    kernel = next((path for path in candidates if system.exists(path)), None)
    if kernel is None:
        return Result(*identity, "FAIL", f"Could not find a kernel image for the running release {release}.",
                      "Check that /boot is mounted and the running kernel is still installed.", ", ".join(candidates))
    inspected = system.run("sbverify", "--list", str(system.path(kernel)))
    signatures = command_details(inspected)
    evidence = f"{kernel}: {signatures}"
    action = "Use your distribution's signed kernel and make sure sbverify can read the image."
    if inspected.returncode != 0:
        return Result(*identity, "FAIL", "Could not inspect kernel signatures. " + signatures, action, evidence)
    if "subject:" not in signatures:
        return Result(*identity, "FAIL", "The kernel image has no listed signature certificate.", action, evidence)
    publisher = KNOWN_PUBLISHER.search(signatures)
    if not publisher:
        return Result(*identity, "FAIL", "No listed kernel signature matches a well-known publisher.", action, evidence)
    return Result(*identity, "PASS", f"Listed kernel signature matches {publisher[0]}.", evidence=evidence)


def signed_modules(system, secure_boot_enabled):
    identity = ("signed_modules", "Signed kernel modules")
    if not secure_boot_enabled:
        return Result(*identity, "SKIP", "Secure Boot did not pass; module trust is checked after it is enabled.")
    modules = [line.split()[0] for line in (system.read("/proc/modules") or "").splitlines() if line.strip()]
    unsigned = [name for name in modules if "E" in (system.read(f"/sys/module/{name}/taint") or "")]
    flags = system.read("/proc/sys/kernel/tainted") or ""
    if unsigned:
        reason = "Loaded modules have unsigned-module taint (E): " + ", ".join(unsigned)
    elif not re.fullmatch(r"[0-9]+", flags):
        reason = "Could not read the kernel's taint flags from /proc/sys/kernel/tainted."
    elif int(flags) & (1 << 13):
        reason = "An unsigned module was loaded earlier in this boot."
    else:
        return Result(*identity, "PASS", "No unsigned-module taint detected.",
                      evidence=f"Loaded modules listed: {len(modules)}; kernel taint flags: {flags}")
    return Result(*identity, "FAIL", reason,
                  "Use trusted, signed modules and reboot to clear taint left by an earlier load.")


def tpm(system):
    device = "/sys/class/tpm/tpm0"
    version = system.read(f"{device}/tpm_version_major")
    if version == "2":
        return Result("tpm", "TPM 2.0", "PASS", "The primary TPM reports version 2.0.")
    if not system.exists(device):
        reason = "Linux does not expose a primary TPM (tpm0)."
    elif not version:
        reason = "The version of the primary TPM could not be read."
    else:
        reason = f"The primary TPM reports major version {version}, not 2."
    return Result("tpm", "TPM 2.0", "FAIL", reason,
                  "Check firmware settings for TPM 2.0, Intel PTT, or AMD fTPM.")


def command_details(completed):
    return " ".join((completed.stdout + "\n" + completed.stderr).split())


def secure_boot(system):
    identity = ("secure_boot", "Secure Boot enabled")
    state = command_details(system.run("mokutil", "--sb-state"))
    if "SecureBoot enabled" in state and "validation is disabled" not in state:
        return Result(*identity, "PASS", "Secure Boot is enabled and shim validation is not disabled.",
                      evidence=state)
    if "validation is disabled" in state:
        reason = "Shim validation is disabled. Firmware Secure Boot alone is not enough."
    elif "SecureBoot disabled" in state:
        reason = "Firmware Secure Boot is disabled."
    else:
        reason = "mokutil did not report that Secure Boot is enabled. " + state
    return Result(*identity, "FAIL", reason.strip(),
                  "Check mokutil and follow your distribution's Secure Boot guide before changing firmware settings.",
                  state)


EVENT_LOG = "/sys/kernel/security/tpm0/binary_bios_measurements"
BOOT_MANAGER_PCR = re.compile(r"^[ \t]*PCRIndex: (8|9|11|12)$", re.MULTILINE)


def has_sm3_bank(header):
    # A legacy event header precedes the TPM 2.0 Spec ID event and digest algorithm table.
    if len(header) < 60 or header[32:48] != b"Spec ID Event03\0":
        return False
    count = int.from_bytes(header[56:60], "little")
    end = 60 + 4 * count
    if end > len(header):
        return False
    return any(header[i:i + 2] == b"\x12\0" for i in range(60, end, 4))


def measured_boot(system):
    identity = ("measured_boot", "Measured boot")
    if not system.exists(EVENT_LOG):
        return Result(*identity, "FAIL", "The primary TPM event log is missing or inaccessible.",
                      "Check securityfs access and your distribution's measured boot support.", EVENT_LOG)
    parsed = system.run("tpm2_eventlog", str(system.path(EVENT_LOG)))
    if parsed.returncode != 0:
        details = command_details(parsed)
        header = system.read(EVENT_LOG, binary=True)
        if header is None:
            return Result(*identity, "FAIL", "The TPM event log exists but this scan could not read it.",
                          "Run on the host with permission to read the TPM event log; it may require root.", details)
        if has_sm3_bank(header):
            return Result(*identity, "FAIL", "The TPM event log parser could not replay the SM3_256 bank.",
                          "Check your distribution's TPM guidance and your firmware's PCR bank settings.", details)
        return Result(*identity, "FAIL", "Could not parse the TPM event log. " + details,
                      "Check that tpm2_eventlog is installed and supports your TPM log format.", details)
    match = BOOT_MANAGER_PCR.search(parsed.stdout)
    if match:
        return Result(*identity, "PASS", "The TPM log contains a boot manager measurement.",
                      evidence=f"PCR {match[1]}")
    return Result(*identity, "FAIL", "The log has no boot manager events in PCRs 8, 9, 11 or 12.",
                  "Check your bootloader's measured boot support.")


def boot_args(system):
    return set((system.read("/proc/cmdline") or "").split())


def hardware_helper(system, name):
    helper = f"/usr/libexec/hwsupport/{name}"
    return system.exists(helper) and system.run(helper).returncode == 0


def handheld(system):
    return (system.read("/sys/class/dmi/id/sys_vendor") == "Valve" or
            system.read("/sys/class/dmi/id/chassis_type") in {"30", "31", "32"} or
            hardware_helper(system, "handheld-hardware"))


def iommu(system):
    identity = ("iommu", "IOMMU enabled, passthrough disabled")
    args = boot_args(system)
    required = {"iommu.passthrough=0", "intel_iommu=on"}
    off = args & {"iommu=off", "intel_iommu=off", "amd_iommu=off"}
    passthrough = args & {"iommu=pt", "amd_iommu=pt", "iommu.passthrough=1"}
    devices = system.entries("/sys/class/iommu")
    if handheld(system):
        return Result(*identity, "PASS", "IOMMU boot settings are not required on handheld devices.")
    if off:
        reason = "An IOMMU boot argument disables it: " + ", ".join(sorted(off))
    elif not devices:
        reason = "Linux did not expose a device in /sys/class/iommu. Check IOMMU (VT-d or AMD-Vi) in firmware."
    elif not passthrough and required <= args:
        return Result(*identity, "PASS", "Linux exposes an IOMMU and both required boot arguments are set.",
                      evidence=", ".join(devices))
    elif passthrough:
        reason = "An IOMMU boot argument enables passthrough: " + ", ".join(sorted(passthrough))
    else:
        reason = "Required boot arguments missing: " + ", ".join(sorted(required - args))
    return Result(*identity, "FAIL", reason,
                  "Follow your distribution's IOMMU guide; do not remove hardware workarounds blindly.")


def lockdown(system):
    identity = ("lockdown", "Kernel lockdown integrity mode")
    state = system.read("/sys/kernel/security/lockdown") or ""
    requested = "lockdown=integrity" in boot_args(system)
    evidence = f"Active modes: {state or 'unavailable'}; lockdown=integrity present: {requested}"
    if "[integrity]" in state and requested:
        return Result(*identity, "PASS", "Integrity lockdown is active and requested at boot.", evidence=evidence)
    if "[integrity]" in state:
        reason = "Integrity lockdown is active, but lockdown=integrity is missing from the command line."
    elif "[confidentiality]" in state:
        reason = "Confidentiality lockdown is active; EAC requires exactly integrity mode."
    elif "[none]" in state:
        reason = "Kernel lockdown is off."
    else:
        reason = "Could not read the active kernel lockdown mode."
    action = ("Hold off on changing lockdown on handhelds; it can break power controls." if handheld(system) else
              "Set up Secure Boot first, then consult your distribution's lockdown instructions.")
    return Result(*identity, "FAIL", reason, action, evidence)


def kexec(system):
    identity = ("kexec", "Kexec disabled")
    arg = "sysctl.kernel.kexec_load_disabled=1"
    value = system.read("/proc/sys/kernel/kexec_load_disabled")
    if value == "1" and arg in boot_args(system):
        return Result(*identity, "PASS", "Kexec is disabled and the required boot argument is present.")
    if not value:
        reason = "The required kexec_load_disabled sysctl is missing or unreadable."
    elif value == "1":
        reason = f"Kexec is disabled now, but {arg} is missing from the command line."
    else:
        reason = f"Kexec is not disabled (kexec_load_disabled={value})."
    return Result(*identity, "FAIL", reason,
                  f"Check your distribution's kernel support and boot settings for {arg}.")


def bpf(system):
    identity = ("bpf", "BPF LSM active")
    lsms = system.read("/sys/kernel/security/lsm")
    if not lsms:
        return Result(*identity, "FAIL", "Could not read the active LSMs from /sys/kernel/security/lsm.",
                      "Check access to securityfs and your distribution's BPF LSM support.")
    if "bpf" in lsms.split(","):
        return Result(*identity, "PASS", "BPF is in the active LSM list.", evidence=lsms)
    if any(arg.startswith("lsm=") for arg in boot_args(system)):
        action = "Check your existing lsm= boot setting with your distribution's guidance. Preserve other LSMs."
    else:
        action = "Check for a kernel that enables BPF LSM by default. An lsm= override replaces the entire list."
    return Result(*identity, "FAIL", "BPF is not in the active LSM list.", action, lsms)


BOOT_CHECKS = (machine_owner_keys, tpm, measured_boot, signed_kernel)
RUNTIME_CHECKS = (iommu, lockdown, kexec, bpf)
STANDARD_CHECK_COUNT = len(BOOT_CHECKS) + len(RUNTIME_CHECKS) + 2  # Secure Boot and modules.


def scan(system):
    if hardware_helper(system, "valve-hardware"):
        yield Result("hardware", "Supported hardware", "FAIL",
                     "This device's firmware does not fully support Secure Boot according to the host detector.",
                     "Do not enable it; this can prevent boot. Check with the manufacturer for a firmware update.")
        return
    boot = secure_boot(system)
    yield boot
    for check in BOOT_CHECKS:
        yield check(system)
    yield signed_modules(system, boot.status == "PASS")
    for check in RUNTIME_CHECKS:
        yield check(system)


def exit_code(results):
    if not results:
        return 2
    return int(any(r.status == "FAIL" for r in results))
