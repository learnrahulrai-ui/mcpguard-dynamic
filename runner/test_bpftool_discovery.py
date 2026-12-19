#!/usr/bin/env python3
# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

"""
Regression tests for bpftool discovery.

Ubuntu's /usr/sbin/bpftool is a wrapper script shipped by linux-tools-common
that execs /usr/lib/linux-tools/$(uname -r)/bpftool. On a custom or RC kernel
the matching linux-tools-$(uname -r) package does not exist, so the wrapper
exits 1 even though a usable bpftool is installed for another kernel version.
Both the eBPF Makefile and proxy/ebpf_sandbox.py must notice that and fall back.

These tests reproduce the broken wrapper with a stub binary rather than
requiring a custom kernel, so they run anywhere. They never load, attach or
run a BPF program, and they do not need root.

Usage:
    python3 -m unittest runner.test_bpftool_discovery -v
"""

import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from proxy.ebpf_sandbox import _find_bpftool  # noqa: E402

EBPF_DIR = REPO_ROOT / "ebpf"

# Resolved before any test narrows PATH to the stub directory.
MAKE = shutil.which("make")

# A stub that behaves like Ubuntu's wrapper when the per-kernel package is
# missing: it prints the same complaint and exits non-zero for every argument.
BROKEN_WRAPPER = """#!/bin/sh
echo "Cannot find bpftool for kernel $(uname -r)" >&2
exit 1
"""

WORKING_BPFTOOL = """#!/bin/sh
if [ "$1" = "version" ]; then
    echo "bpftool v7.7.0"
    exit 0
fi
exit 0
"""


def _install_stub(path: Path, script: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(script, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


class BpftoolDiscoveryTestCase(unittest.TestCase):
    """Shared scaffolding: a fake PATH and a fake linux-tools tree."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.bin_dir = self.tmp / "bin"
        self.bin_dir.mkdir()
        self.tools_dir = self.tmp / "linux-tools"
        self.tools_dir.mkdir()

        self._old_path = os.environ.get("PATH", "")
        os.environ["PATH"] = str(self.bin_dir)
        self.addCleanup(self._restore_path)

    def _restore_path(self) -> None:
        os.environ["PATH"] = self._old_path
        self._tmp.cleanup()

    def _make_env(self) -> dict:
        env = dict(os.environ)
        env["PATH"] = str(self.bin_dir)
        # BPFTOOL is assigned with ?=, so an inherited value would win.
        env.pop("BPFTOOL", None)
        return env

    def _makefile_bpftool(self) -> str:
        """Ask the Makefile which bpftool it resolved, without building."""
        result = subprocess.run(
            [
                MAKE,
                "-f",
                str(EBPF_DIR / "Makefile"),
                f"LINUX_TOOLS_DIR={self.tools_dir}",
                # The trailing ";" keeps make from taking its no-shell fast
                # path, which would exec echo straight off the stubbed PATH.
                "--eval=show-bpftool:\n\t@echo $(BPFTOOL) ;",
                "show-bpftool",
            ],
            cwd=EBPF_DIR,
            env=self._make_env(),
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()


class TestPythonDiscovery(BpftoolDiscoveryTestCase):
    def test_prefers_working_bpftool_on_path(self) -> None:
        _install_stub(self.bin_dir / "bpftool", WORKING_BPFTOOL)
        _install_stub(self.tools_dir / "6.8.0-generic" / "bpftool", WORKING_BPFTOOL)
        self.assertEqual(_find_bpftool(str(self.tools_dir)), "bpftool")

    def test_falls_back_when_wrapper_is_broken(self) -> None:
        _install_stub(self.bin_dir / "bpftool", BROKEN_WRAPPER)
        fallback = _install_stub(
            self.tools_dir / "6.8.0-generic" / "bpftool", WORKING_BPFTOOL
        )
        self.assertEqual(_find_bpftool(str(self.tools_dir)), str(fallback))

    def test_skips_fallback_candidates_that_also_fail(self) -> None:
        _install_stub(self.bin_dir / "bpftool", BROKEN_WRAPPER)
        _install_stub(self.tools_dir / "5.15.0-generic" / "bpftool", BROKEN_WRAPPER)
        good = _install_stub(
            self.tools_dir / "6.8.0-generic" / "bpftool", WORKING_BPFTOOL
        )
        self.assertEqual(_find_bpftool(str(self.tools_dir)), str(good))

    def test_falls_back_when_bpftool_is_absent_from_path(self) -> None:
        fallback = _install_stub(
            self.tools_dir / "6.8.0-generic" / "bpftool", WORKING_BPFTOOL
        )
        self.assertEqual(_find_bpftool(str(self.tools_dir)), str(fallback))

    def test_returns_default_name_when_nothing_works(self) -> None:
        _install_stub(self.bin_dir / "bpftool", BROKEN_WRAPPER)
        self.assertEqual(_find_bpftool(str(self.tools_dir)), "bpftool")


@unittest.skipIf(MAKE is None, "make is not installed")
class TestMakefileDiscovery(BpftoolDiscoveryTestCase):
    def test_prefers_working_bpftool_on_path(self) -> None:
        _install_stub(self.bin_dir / "bpftool", WORKING_BPFTOOL)
        _install_stub(self.tools_dir / "6.8.0-generic" / "bpftool", WORKING_BPFTOOL)
        self.assertEqual(self._makefile_bpftool(), "bpftool")

    def test_falls_back_when_wrapper_is_broken(self) -> None:
        _install_stub(self.bin_dir / "bpftool", BROKEN_WRAPPER)
        fallback = _install_stub(
            self.tools_dir / "6.8.0-generic" / "bpftool", WORKING_BPFTOOL
        )
        self.assertEqual(self._makefile_bpftool(), str(fallback))

    def test_skips_fallback_candidates_that_also_fail(self) -> None:
        _install_stub(self.bin_dir / "bpftool", BROKEN_WRAPPER)
        _install_stub(self.tools_dir / "5.15.0-generic" / "bpftool", BROKEN_WRAPPER)
        good = _install_stub(
            self.tools_dir / "6.8.0-generic" / "bpftool", WORKING_BPFTOOL
        )
        self.assertEqual(self._makefile_bpftool(), str(good))

    def test_returns_default_name_when_nothing_works(self) -> None:
        _install_stub(self.bin_dir / "bpftool", BROKEN_WRAPPER)
        self.assertEqual(self._makefile_bpftool(), "bpftool")


class TestVmlinuxTypedefs(unittest.TestCase):
    """The checked-in vmlinux.h already defines __u32/__u64.

    Guards against a regression where common.h would introduce a conflicting
    definition of a type vmlinux.h already provides.
    """

    def test_checked_in_vmlinux_defines_the_types(self) -> None:
        vmlinux = EBPF_DIR / "vmlinux.h"
        if not vmlinux.exists():
            self.skipTest("vmlinux.h has not been generated")
        text = vmlinux.read_text(encoding="utf-8", errors="replace")
        self.assertIn("typedef unsigned int __u32;", text)
        self.assertIn("__u64;", text)

    def test_vmlinux_is_included_before_the_libbpf_headers(self) -> None:
        """libbpf's bpf_helper_defs.h references __u32/__u64 directly.

        If vmlinux.h is not included first, those headers are parsed with no
        kernel types in scope and the build fails with
        "unknown type name '__u32'".
        """
        for source in sorted(EBPF_DIR.glob("*.bpf.c")):
            with self.subTest(source=source.name):
                includes = [
                    line.strip()
                    for line in source.read_text(encoding="utf-8").splitlines()
                    if line.strip().startswith("#include")
                ]
                self.assertTrue(includes, f"{source.name} has no includes")
                self.assertEqual(
                    includes[0],
                    '#include "vmlinux.h"',
                    f"{source.name} must include vmlinux.h first",
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
