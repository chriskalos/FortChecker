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
    System, bpf, exit_code, iommu, kexec, lockdown, machine_owner_keys, measured_boot,
    scan, secure_boot, signed_kernel, signed_modules, tpm,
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

    def test_missing_evidence_fails_except_modules_when_secure_boot_is_off(self):
        results = list(scan(self.system))
        self.assertEqual(len(results), 10)
        self.assertEqual({r.id: r.status for r in results}, {
            name: "SKIP" if name == "signed_modules" else "FAIL" for name in (
                "secure_boot", "mok", "tpm", "measured_boot", "signed_kernel", "signed_modules",
                "iommu", "lockdown", "kexec", "bpf",
            )
        })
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

    def test_iommu_uses_host_handheld_detector_when_available(self):
        helper = "/usr/libexec/hwsupport/handheld-hardware"
        self.put(helper, "")
        with patch.object(self.system, "run", return_value=CompletedProcess([], 0, "", "")) as run:
            self.assertEqual(iommu(self.system).status, "PASS")
            run.assert_called_once_with(helper)

    def test_tpm_uses_primary_device_as_bazzite_does(self):
        self.put("/sys/class/tpm/tpm1/tpm_version_major", "2")
        self.assertEqual(tpm(self.system).status, "FAIL")
        self.put("/sys/class/tpm/tpm0/tpm_version_major", "1")
        self.assertEqual(tpm(self.system).status, "FAIL")

    def test_module_signatures_follow_loaded_modules_and_boot_taint(self):
        self.put("/proc/modules", "example 12345 0 - Live 0x0\n")
        self.put("/sys/module/example/taint", "OE")
        self.assertEqual(signed_modules(self.system, False).status, "SKIP")
        result = signed_modules(self.system, True)
        self.assertEqual(result.status, "FAIL")
        self.assertIn("example", result.reason)
        self.put("/proc/modules", "different 12345 0 - Live 0x0\n")
        self.assertEqual(signed_modules(self.system, True).status, "FAIL")  # No taint flags.
        self.put("/proc/sys/kernel/tainted", "8193")
        self.assertEqual(signed_modules(self.system, True).status, "FAIL")  # Even after unload.
        self.put("/proc/sys/kernel/tainted", "1")
        self.assertEqual(signed_modules(self.system, True).status, "PASS")

    def test_signed_kernel_checks_running_release_and_certificate_names(self):
        kernel = "/boot/vmlinuz-fixture"
        with patch.object(self.system, "run") as run:
            self.assertEqual(signed_kernel(self.system).status, "FAIL")
            run.assert_not_called()
            self.put(kernel, b"kernel")
            for code, output, status in (
                (0, "No signature table present", "FAIL"),
                (0, " - subject: /CN=Local build key", "FAIL"),
                (0, " - subject: /CN=Local build key\n   issuer: /CN=Debian Secure Boot CA", "PASS"),
                (1, " - subject: /CN=Debian Secure Boot CA", "FAIL"),
            ):
                with self.subTest(output=output, code=code):
                    run.reset_mock()
                    run.return_value = CompletedProcess([], code, output, "")
                    self.assertEqual(signed_kernel(self.system).status, status)
                    run.assert_called_once_with("sbverify", "--list", str(self.system.path(kernel)))

    def test_mok_export_empty_fails_only_on_error(self):
        with patch.object(self.system, "run", return_value=CompletedProcess([], 0, "", "")) as run:
            self.assertEqual(machine_owner_keys(self.system).status, "PASS")
            self.assertEqual(run.call_args.args, ("mokutil", "--export"))
            self.assertFalse(Path(run.call_args.kwargs["cwd"]).exists())
            run.return_value = CompletedProcess([], 1, "", "permission denied")
            self.assertEqual(machine_owner_keys(self.system).status, "FAIL")

    def test_every_enrolled_mok_must_be_recognized_and_readable(self):
        for issuer, code, status in (
            ("Microsoft Corporation UEFI CA", 0, "PASS"),
            ("Personal MOK", 0, "FAIL"),
            ("Microsoft UEFI CA", 1, "FAIL"),
        ):
            def run(tool, *args, cwd=None):
                if tool == "mokutil":
                    for name in ("MOK-0001.der", "MOK-0002.der"):
                        Path(cwd, name).write_bytes(b"mock certificate")
                    return CompletedProcess([], 0, "", "")
                self.assertEqual((tool, *args[:3]), ("openssl", "x509", "-inform", "DER"))
                if args[4].endswith("0001.der"):
                    return CompletedProcess([], 0, "subject=O=Universal Blue", "")
                return CompletedProcess([], code, f"issuer=CN={issuer}", "")

            with self.subTest(issuer=issuer, code=code), patch.object(self.system, "run", side_effect=run):
                self.assertEqual(machine_owner_keys(self.system).status, status)

    def test_bazzite_valve_helper_stops_scan_before_boot_advice(self):
        helper = "/usr/libexec/hwsupport/valve-hardware"
        self.put(helper, "")
        with patch.object(self.system, "run", return_value=CompletedProcess([], 0, "", "")) as run:
            results = list(scan(self.system))
        self.assertEqual([(r.id, r.status) for r in results], [("hardware", "FAIL")])
        run.assert_called_once_with(helper)

    def test_desktop_scan_can_pass_all_checks(self):
        self.put("/proc/cmdline", "iommu.passthrough=0 intel_iommu=on lockdown=integrity sysctl.kernel.kexec_load_disabled=1")
        self.put("/sys/class/iommu/dmar0", "")
        self.put("/sys/class/tpm/tpm0/tpm_version_major", "2")
        self.put("/sys/kernel/security/tpm0/binary_bios_measurements", b"event log")
        self.put("/usr/lib/modules/fixture/vmlinuz", b"kernel")
        self.put("/proc/modules", "")
        self.put("/proc/sys/kernel/tainted", "0")
        self.put("/sys/kernel/security/lockdown", "none [integrity] confidentiality")
        self.put("/proc/sys/kernel/kexec_load_disabled", "1")
        self.put("/sys/kernel/security/lsm", "lockdown,bpf")
        responses = {
            ("mokutil", "--sb-state"): "SecureBoot enabled",
            ("mokutil", "--export"): "",
            ("tpm2_eventlog",): "  PCRIndex: 12",
            ("sbverify", "--list"): " - subject: /CN=Fedora Secure Boot CA",
        }
        with patch.object(self.system, "run", side_effect=lambda *a, **_: CompletedProcess(
            a, 0, responses[a[:1] if a[0] == "tpm2_eventlog" else a[:2]], ""
        )) as run:
            results = list(scan(self.system))
        self.assertEqual([r.status for r in results], ["PASS"] * 10)
        self.assertEqual(exit_code(results), 0)
        self.assertEqual(sum(call.args == ("mokutil", "--sb-state") for call in run.call_args_list), 1)

    def test_json_is_clean_and_has_all_checks(self):
        output = io.StringIO()
        with patch("fortchecker.__main__.System", return_value=self.system), \
                patch("platform.system", return_value="Linux"), contextlib.redirect_stdout(output):
            code = main(["--json"])
        report = json.loads(output.getvalue())
        self.assertEqual(code, 1)
        self.assertEqual(report["schema_version"], 2)
        self.assertEqual(len(report["checks"]), 10)
        self.assertEqual(report["summary"], {"PASS": 0, "FAIL": 9, "SKIP": 1})
        self.assertNotIn("\x1b", output.getvalue())

    def test_terminal_renders_deferred_modules(self):
        output = io.StringIO()
        with patch("fortchecker.__main__.System", return_value=self.system), \
                patch("platform.system", return_value="Linux"), contextlib.redirect_stdout(output):
            self.assertEqual(main(["--no-color", "--no-animation"]), 1)
        self.assertIn("0 PASS  /  9 FAIL  /  1 SKIP", output.getvalue())
        self.assertIn("[SKIP]  Signed kernel modules", output.getvalue())


if __name__ == "__main__":
    unittest.main()
