"""What the GitLab pipeline keeps in the runner's volumes."""

import re
import subprocess
import tempfile
import unittest
from pathlib import Path

PIPELINE = Path(__file__).resolve().parents[2] / ".gitlab-ci.yml"


def cached_paths(text: str) -> dict[str, list[str]]:
    """The paths each job caches. The job images have no YAML parser."""
    paths: dict[str, list[str]] = {}
    job = ""
    in_cache = in_paths = False
    for line in text.splitlines():
        if re.match(r"\S+:\s*$", line):
            job = line.rstrip()[:-1]
            in_cache = in_paths = False
        elif re.match(r"  \S", line) and not line.lstrip().startswith("#"):
            in_cache = line.rstrip() == "  cache:"
            in_paths = False
        elif in_cache and re.match(r"    \S+:", line):
            in_paths = line.rstrip() == "    paths:"
        elif in_paths and (entry := re.match(r"      - (\S+)", line)):
            paths.setdefault(job, []).append(entry.group(1))
    return paths


def after_script(text: str, job: str) -> list[str]:
    """The commands a job runs once its script has ended."""
    body = re.search(rf"^{re.escape(job)}:\n((?:[ #].*\n|\n)*)", text, re.MULTILINE)
    block = re.search(r"^  after_script:\n((?:    .*\n)+)", body.group(1), re.MULTILINE) if body else None
    return re.findall(r"^    - (.+)$", block.group(1), re.MULTILINE) if block else []


class GitlabCiCacheTest(unittest.TestCase):
    def test_the_reader_finds_every_cache(self):
        text = PIPELINE.read_text()
        cached = cached_paths(text)
        self.assertEqual(len(cached), len(re.findall(r"^  cache:", text, re.MULTILINE)))
        self.assertIn(".cargo/registry", cached["rust"])
        self.assertIn(".cargo/bin", cached["coverage"])

    def test_no_job_caches_build_output(self):
        # Cached target/ directories held hundreds of gigabytes on the runner
        # and saved no time: unpacking and packing them took as long as building.
        for job, paths in cached_paths(PIPELINE.read_text()).items():
            for path in paths:
                self.assertNotEqual(path.split("/")[0], "target", f"{job} caches {path}")

    def after_job(self, job: str) -> set[str]:
        """What is left of a job's directory once its after_script has run."""
        commands = after_script(PIPELINE.read_text(), job)
        self.assertTrue(commands, f"{job} has no after_script")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in (
                "target/debug/deps/hf_core",
                "target/.rustc_info.json",
                "target/llvm-cov-target/debug/hf_core",
                "target/coverage/domain.json",
                ".cargo/registry/index",
                "Cargo.toml",
            ):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("x")
            result = subprocess.run(
                ["sh", "-ec", "\n".join(commands)], cwd=root, capture_output=True, text=True, check=False
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            left = {str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()}
            return left

    def test_the_rust_job_deletes_its_build_output(self):
        # A build volume keeps what a job leaves until the next job cleans it.
        left = self.after_job("rust")
        self.assertEqual(left, {".cargo/registry/index", "Cargo.toml"})

    def test_the_coverage_job_keeps_the_reports_it_uploads(self):
        # GitLab uploads artifacts after after_script has run.
        left = self.after_job("coverage")
        self.assertEqual(
            left, {"target/coverage/domain.json", ".cargo/registry/index", "Cargo.toml"}
        )

    def test_a_job_that_failed_before_building_has_nothing_to_delete(self):
        for job in ("rust", "coverage"):
            commands = after_script(PIPELINE.read_text(), job)
            self.assertTrue(commands, f"{job} has no after_script")
            with tempfile.TemporaryDirectory() as tmp:
                result = subprocess.run(
                    ["sh", "-ec", "\n".join(commands)], cwd=tmp, capture_output=True, text=True, check=False
                )
                self.assertEqual((result.returncode, result.stderr), (0, ""), job)


if __name__ == "__main__":
    unittest.main()
