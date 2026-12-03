"""Basic offline fixture coverage; never depends on the test host's security setup."""

import contextlib
import io
import json
from pathlib import Path
from subprocess import CompletedProcess
import tempfile
import unittest
from unittest.mock import patch

from fortchecker.__main__ import main
from fortchecker.checks import (
    CHECKS, System, bpf, exit_code, iommu, kexec, lockdown, measured_boot, secure_boot, signed_code, tpm,
)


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
                         {"signatures"})
        self.assertEqual(exit_code(results), 1)

    def test_secure_boot_uses_shim_validation_state(self):
        for stdout, stderr, status in (
            ("SecureBoot enabled\n", "", "PASS"),
            ("SecureBoot enabled\nSecureBoot validation is disabled in shim\n", "", "FAIL"),
            ("SecureBoot disabled", "", "FAIL"),
            ("", "EFI variables are not supported on this system", "FAIL"),
        ):
            with self.subTest(stdout=stdout, stderr=stderr), patch.object(self.system, "run") as run:
                run.return_value = CompletedProcess([], 0 if stdout else 1, stdout, stderr)
                self.assertEqual(secure_boot(self.system).status, status)
                run.assert_called_once_with("mokutil", "--sb-state")

    def test_measured_boot_requires_boot_manager_pcr(self):
        path = "/sys/kernel/security/tpm0/binary_bios_measurements"
        with patch.object(self.system, "run") as run:
            self.assertEqual(measured_boot(self.system).status, "FAIL")
            run.assert_not_called()
            self.put(path, b"tpm event log")
            for code, output, status in (
                (0, "  PCRIndex: 7\n  PCRIndex: 18", "FAIL"),
                *[(0, f"  PCRIndex: {pcr}\n", "PASS") for pcr in (8, 9, 11, 12)],
                (1, "  PCRIndex: 8\n", "FAIL"),
            ):
                with self.subTest(code=code, output=output):
                    run.reset_mock()
                    run.return_value = CompletedProcess([], code, output, "permission denied" if code else "")
                    result = measured_boot(self.system)
                    self.assertEqual(result.status, status)
                    if code:
                        self.assertIn("permission denied", result.evidence)
                    run.assert_called_once_with("tpm2_eventlog", str(self.system.path(path)))

    def test_measured_boot_explains_sm3_bank_on_parser_failure(self):
        path = "/sys/kernel/security/tpm0/binary_bios_measurements"
        header = bytearray(68)
        header[32:48] = b"Spec ID Event03\0"
        header[56:60] = (2).to_bytes(4, "little")
        header[60:68] = b"\x0b\0\x20\0\x12\0\x20\0"
        self.put(path, bytes(header))
        with patch.object(self.system, "run", return_value=CompletedProcess([], 1, "", "parse error")):
            result = measured_boot(self.system)
        self.assertEqual(result.status, "FAIL")
        self.assertIn("SM3_256", result.reason)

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
