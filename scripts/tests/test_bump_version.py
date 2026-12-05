"""Tests for scripts/bump-version.sh against a scratch copy of the files it edits."""

import os
import pathlib
import shutil
import stat
import subprocess
import tempfile
import unittest

REPOSITORY_ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = REPOSITORY_ROOT / "scripts" / "bump-version.sh"
VERSIONED_FILES = (
    "Cargo.toml",
    "crates/hf-gui/package.json",
    "crates/hf-gui/package-lock.json",
    "crates/hf-gui/src-tauri/tauri.conf.json",
    ".github/ISSUE_TEMPLATE/bug_report.yml",
    ".github/workflows/fuzz.yml.example",
    "website/release.mjs",
    "website/sandbox-kit-README.md",
)


class BumpVersionTests(unittest.TestCase):
    def bump(self, version: str) -> tuple[subprocess.CompletedProcess[str], pathlib.Path]:
        scratch = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, scratch)
        for relative in VERSIONED_FILES:
            target = scratch / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(REPOSITORY_ROOT / relative, target)
        (scratch / "scripts").mkdir()
        shutil.copy(SCRIPT, scratch / "scripts" / "bump-version.sh")
        stubs = scratch / "stubs"
        stubs.mkdir()
        cargo = stubs / "cargo"
        cargo.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        cargo.chmod(cargo.stat().st_mode | stat.S_IEXEC)
        environment = dict(os.environ, PATH=f"{stubs}{os.pathsep}{os.environ['PATH']}")
        result = subprocess.run(
            [str(scratch / "scripts" / "bump-version.sh"), version],
            check=False, capture_output=True, text=True, timeout=30,
            env=environment, cwd=scratch,
        )
        return result, scratch

    def test_every_file_a_release_names_carries_the_new_version(self) -> None:
        result, scratch = self.bump("9.8.7")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            'export const version = "9.8.7";',
            (scratch / "website/release.mjs").read_text(encoding="utf-8"),
        )
        self.assertTrue(
            (scratch / "website/sandbox-kit-README.md")
            .read_text(encoding="utf-8")
            .startswith("# oxfuzz 9.8.7 sandbox build kit\n")
        )
        self.assertIn(
            'version = "9.8.7"', (scratch / "Cargo.toml").read_text(encoding="utf-8")
        )
        self.assertIn(
            "OXFUZZ_REF: v9.8.7",
            (scratch / ".github/workflows/fuzz.yml.example").read_text(encoding="utf-8"),
        )

    def test_a_version_that_is_not_plain_semver_is_rejected(self) -> None:
        result, _ = self.bump("1.0")
        self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
