"""Local evidence only: never substitute heuristics for Epic attestation."""

from dataclasses import asdict, dataclass
import os
from pathlib import Path
import subprocess

SOURCE = "https://onlineservices.epicgames.com/news/introducing-easy-anti-cheat-linux-v2"
DISCLAIMER = (
    "FortChecker checks local EAC Linux v2 readiness, not whether Fortnite will launch. "
    "Epic must still verify signing keys and boot attestation. Requirements can change."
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
                data = stream.read(131072)
            return data if binary else data.decode("utf-8", errors="replace").strip()
        except OSError:
            return None

    def entries(self, path):
        try:
            return sorted(p.name for p in self.path(path).iterdir())
        except OSError:
            return None


def signed_code(system):
    modules = system.entries("/sys/module")
    unsigned = []
    if modules is not None:
        for name in modules:
            taint = system.read(f"/sys/module/{name}/taint")
            if taint is not None and "E" in taint:
                unsigned.append(name)
    if unsigned:
        return Result(
            "signatures", "Signed kernel & drivers", "FAIL",
            "A loaded driver failed the kernel's signature verification.",
            "Use drivers signed by a publisher Epic accepts. A personal signing key is not enough.",
            "Modules with unsigned-module taint (E): " + ", ".join(unsigned),
        )
    return Result(
        "signatures", "Signed kernel & drivers", "UNKNOWN",
        "Local checks cannot prove that your running kernel and drivers use keys Epic accepts.",
        "Use your distribution's signed kernel and drivers. Epic must also validate all enrolled MOK keys.",
        "No unsigned-module taint found." if modules is not None else "Cannot read /sys/module.",
    )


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


def secure_boot(system):
    base = "/sys/firmware/efi/efivars/"
    guid = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
    boot = system.read(base + "SecureBoot-" + guid, binary=True)
    setup = system.read(base + "SetupMode-" + guid, binary=True)
    # efivarfs prefixes each value with four attribute bytes.
    def value(data):
        return data[4] if data is not None and len(data) == 5 and data[4] in (0, 1) else None
    enabled, setup_mode = value(boot), value(setup)
    if enabled == 0 or setup_mode == 1:
        status, reason = "FAIL", "UEFI Secure Boot is disabled or the firmware is in setup mode."
        action = "Follow your distribution's Secure Boot guide before changing firmware settings."
    elif enabled == 1 and setup_mode == 0:
        status, reason, action = "PASS", "Firmware reports Secure Boot enabled (not setup mode).", ""
    else:
        status, reason = "UNKNOWN", "Secure Boot state could not be fully read."
        action = "Check Secure Boot in firmware settings. UEFI variables may be unavailable or restricted."
    return Result("secure_boot", "Secure Boot", status, reason, action,
                  f"SecureBoot={enabled}; SetupMode={setup_mode}. Key acceptance is checked separately.")


def measured_boot(system):
    log = system.read("/sys/kernel/security/tpm0/binary_bios_measurements", binary=True)
    return Result(
        "measured_boot", "Measured boot", "UNKNOWN",
        "A boot measurement log exists, but its validity needs attestation." if log else
        "Boot measurements could not be confirmed from this session.",
        "Use a measured-boot-capable bootloader. Epic must verify that measurements match your boot session.",
        "TPM event log is nonempty; contents not validated." if log else
        "TPM event log missing, empty, or unreadable; this alone does not prove measured boot is disabled.",
    )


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
    lsms = system.read("/sys/kernel/security/lsm")
    if lsms:
        active = "bpf" in lsms.split(",")
        return Result("bpf", "BPF security hooks", "PASS" if active else "FAIL",
                      "The BPF security module is loaded and active." if active else
                      "The BPF security module is not in the active module list.",
                      "" if active else "Use a kernel with BPF LSM support and enable it in your distribution's boot settings.",
                      f"Active security modules: {lsms}")
    return Result("bpf", "BPF security hooks", "FAIL",
                  "Could not read the active LSMs from /sys/kernel/security/lsm.",
                  "Check access to securityfs and your distribution's BPF LSM support.")


CHECKS = (signed_code, tpm, secure_boot, measured_boot, iommu, lockdown, kexec, bpf)


def exit_code(results):
    if any(r.status == "FAIL" for r in results):
        return 1
    if not results or any(r.status == "UNKNOWN" for r in results):
        return 2
    return 0
