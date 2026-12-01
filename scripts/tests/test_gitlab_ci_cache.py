"""What the GitLab pipeline keeps in the runner's cache volumes."""

import re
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


if __name__ == "__main__":
    unittest.main()
