"""Basic offline fixture coverage; never depends on the test host's security setup."""

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from fortchecker.__main__ import main
from fortchecker.checks import CHECKS, System, bpf, exit_code, iommu, kexec, lockdown, secure_boot, signed_code, tpm


class ChecksTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.system = System(self.root)

    def put(self, name, value):
        target = self.root / name.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(value if isinstance(value, bytes) else value.encode())

    def test_missing_evidence_is_unknown_not_pass(self):
        results = [check(self.system) for check in CHECKS]
        self.assertEqual(len(results), 8)
        self.assertEqual({r.id for r in results if r.status == "UNKNOWN"},
                         {"signatures", "secure_boot", "measured_boot"})
        self.assertEqual(exit_code(results), 1)

    def test_secure_boot_requires_valid_variables(self):
        base = "/sys/firmware/efi/efivars/"
        guid = "-8be4df61-93ca-11d2-aa0d-00e098032b8c"
        self.put(base + "SecureBoot" + guid, b"\x07\0\0\0\x01")
        self.assertEqual(secure_boot(self.system).status, "UNKNOWN")
        self.put(base + "SetupMode" + guid, b"\x07\0\0\0\0")
        self.assertEqual(secure_boot(self.system).status, "PASS")
        self.put(base + "SetupMode" + guid, b"\x07\0\0\0\x01")
        self.assertEqual(secure_boot(self.system).status, "FAIL")

    def test_tpm_and_bpf_positive_and_negative(self):
        self.put("/sys/class/tpm/tpm0/tpm_version_major", "2")
        self.put("/sys/kernel/security/lsm", "lockdown,capability,bpf")
        self.assertEqual(tpm(self.system).status, "PASS")
        self.assertEqual(bpf(self.system).status, "PASS")
        self.put("/sys/kernel/security/lsm", "lockdown,notbpf")
        self.assertEqual(bpf(self.system).status, "FAIL")

    def test_lockdown_requires_explicit_boot_request(self):
        self.put("/sys/kernel/security/lockdown", "none [integrity] confidentiality")
        self.assertEqual(lockdown(self.system).status, "FAIL")
        self.put("/proc/cmdline", "quiet lockdown=integrity")
        self.assertEqual(lockdown(self.system).status, "PASS")
        self.put("/sys/kernel/security/lockdown", "none integrity [confidentiality]")
        self.assertEqual(lockdown(self.system).status, "FAIL")

    def test_kexec_needs_both_runtime_state_and_exact_boot_argument(self):
        arg = "sysctl.kernel.kexec_load_disabled=1"
        for state, cmdline, expected in (
            (None, arg, "FAIL"), ("0", arg, "FAIL"), ("1", "", "FAIL"),
            ("1", arg + "0", "FAIL"), ("1", "quiet " + arg, "PASS"),
        ):
            with self.subTest(state=state, cmdline=cmdline):
                if state is not None:
                    self.put("/proc/sys/kernel/kexec_load_disabled", state)
                self.put("/proc/cmdline", cmdline)
                self.assertEqual(kexec(self.system).status, expected)

    def test_iommu_uses_registered_device_and_both_boot_arguments(self):
        args = "iommu.passthrough=0 intel_iommu=on"
        self.put("/proc/cmdline", args)
        self.assertEqual(iommu(self.system).status, "FAIL")
        self.put("/sys/class/iommu/ivhd0", "")
        self.put("/sys/kernel/iommu_groups/0/type", "identity")
        for cmdline, expected in (
            (args, "PASS"), ("iommu.passthrough=0", "FAIL"), ("intel_iommu=on", "FAIL"),
            *[(f"{args} {option}", "FAIL") for option in (
                "iommu=pt", "amd_iommu=pt", "iommu.passthrough=1", "iommu=off",
                "amd_iommu=off", "intel_iommu=off",
            )],
        ):
            with self.subTest(cmdline=cmdline):
                self.put("/proc/cmdline", cmdline)
                self.assertEqual(iommu(self.system).status, expected)

    def test_iommu_exempts_handheld_even_when_disabled(self):
        self.put("/proc/cmdline", "iommu=off")
        self.put("/sys/class/dmi/id/chassis_type", "29")
        self.assertEqual(iommu(self.system).status, "FAIL")
        for chassis in ("30", "31", "32"):
            self.put("/sys/class/dmi/id/chassis_type", chassis)
            self.assertEqual(iommu(self.system).status, "PASS")
        self.put("/sys/class/dmi/id/chassis_type", "")
        self.put("/sys/class/dmi/id/sys_vendor", "Valve")
        self.assertEqual(iommu(self.system).status, "PASS")

    def test_tpm_uses_primary_device_as_bazzite_does(self):
        self.put("/sys/class/tpm/tpm1/tpm_version_major", "2")
        self.assertEqual(tpm(self.system).status, "FAIL")
        self.put("/sys/class/tpm/tpm0/tpm_version_major", "1")
        self.assertEqual(tpm(self.system).status, "FAIL")

    def test_unsigned_driver_fails_and_failure_has_priority(self):
        self.put("/sys/module/example/taint", "OE")
        self.assertEqual(signed_code(self.system).status, "FAIL")
        self.assertEqual(exit_code([check(self.system) for check in CHECKS]), 1)

    def test_json_is_clean_and_has_all_checks(self):
        output = io.StringIO()
        with patch("fortchecker.__main__.System", return_value=self.system), \
                patch("platform.system", return_value="Linux"), contextlib.redirect_stdout(output):
            code = main(["--json"])
        report = json.loads(output.getvalue())
        self.assertEqual(code, 1)
        self.assertEqual(len(report["checks"]), 8)
        self.assertNotIn("\x1b", output.getvalue())


if __name__ == "__main__":
    unittest.main()
