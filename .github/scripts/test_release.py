import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("release.py").resolve()


class ReleasePlanTest(unittest.TestCase):
    def setUp(self):
        repo = tempfile.TemporaryDirectory()
        self.addCleanup(repo.cleanup)
        self.repo = Path(repo.name)
        self.git("init", "--quiet")
        self.git("config", "user.name", "Release CI")
        self.git("config", "user.email", "release@example.test")
        self.git("config", "commit.gpgsign", "false")
        self.git("config", "tag.gpgsign", "false")
        self.commit("feat: before release automation")
        script = self.repo / ".github/scripts/release.py"
        script.parent.mkdir(parents=True)
        script.touch()
        self.git("add", str(script))
        self.base = self.commit("ci: install release automation")

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.repo, text=True).strip()

    def commit(self, message):
        self.git("commit", "--quiet", "--allow-empty", "-m", message)
        return self.git("rev-parse", "HEAD")

    def plan(self, *, main=None, published=(), error=None):
        releases = self.repo / ".git/releases.json"
        releases.write_text(json.dumps([[{"tag_name": tag, "draft": False} for tag in published]]))
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--releases", str(releases),
             "--main", main or self.git("rev-parse", "HEAD")],
            cwd=self.repo, text=True, capture_output=True,
        )
        if error:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(error, result.stderr)
            self.assertEqual(result.stdout, "")
            return None
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_bootstrap_requires_an_explicit_version(self):
        self.commit("feat: new capability")
        self.assertIsNone(self.plan())
        self.commit("ci: request initial release\n\nRelease-As: v0.2.0")
        plan = self.plan()
        self.assertEqual(plan["tag"], "v0.2.0")
        self.assertIn("- new capability", plan["notes"])
        self.assertNotIn("before release automation", plan["notes"])

    def test_commit_types_are_case_insensitive(self):
        self.git("tag", "v1.0.0", self.base)
        self.commit("FIX: correct the output")
        self.assertEqual(self.plan()["tag"], "v1.0.1")
        self.commit("Feat(API): add a summary")
        plan = self.plan()
        self.assertEqual(plan["tag"], "v1.1.0")
        self.assertIn("## Fixes\n\n- correct the output", plan["notes"])
        self.assertIn("## Features\n\n- add a summary", plan["notes"])

    def test_invalid_duplicate_and_too_low_trailers_fail(self):
        self.git("tag", "v1.0.0", self.base)
        cases = [
            ("ci: bad override\n\nRelease-As: v1.1", "Use one Release-As trailer"),
            ("ci: duplicate\n\nRelease-As: v1.1.0\nRelease-As: v1.2.0",
             "Use one Release-As trailer"),
            ("feat: needs a minor bump\n\nRelease-As: v1.0.1",
             "v1.0.1 is below the required bump from v1.0.0"),
        ]
        for message, error in cases:
            with self.subTest(message=message):
                self.git("switch", "--quiet", "--detach", self.base)
                self.commit(message)
                self.plan(error=error)
                self.commit("ci: later maintenance")
                self.plan(error=error)

    def test_reservation_retries_pinned_plan_after_manual_ancestor_tag(self):
        self.git("tag", "v1.0.0", self.base)
        feature = self.commit("feat: new capability")
        target = self.commit("ci: update workflow")
        initial = self.plan()
        self.assertEqual(initial["tag"], "v1.1.0")
        self.assertIn("- new capability", initial["notes"])
        snapshot = json.loads(initial["reservation"].split("\n\n", 1)[1])
        self.assertEqual((snapshot["previous"], snapshot["baseline"], snapshot["head"]),
                         ("v1.0.0", self.base, target))
        self.git("tag", "-a", initial["tag"], target, "-m", initial["reservation"])
        self.git("tag", "v1.0.1", feature)
        later = self.commit("fix: later bug")
        self.plan(error=f"Finish v1.1.0 by rerunning CI on {target}")
        self.git("switch", "--quiet", "--detach", target)
        self.assertEqual(self.plan(main=later), {"tag": "v1.1.0", "notes": initial["notes"]})
        self.assertEqual(self.plan(main=later, published=("v1.1.0",)), {"complete": True})
        self.git("switch", "--quiet", "--detach", later)
        self.assertEqual(self.plan(published=("v1.1.0",))["tag"], "v1.1.1")

    def test_version_collision_with_unreachable_tag_or_metadata_alias(self):
        self.git("tag", "v1.0.0", self.base)
        side = self.commit("ci: side branch")
        self.git("switch", "--quiet", "--detach", self.base)
        self.commit("feat: needs v1.1.0")
        for tag in ("v1.1.0", "v1.1.0+manual"):
            with self.subTest(tag=tag):
                self.git("tag", tag, side)
                self.plan(error="Release version v1.1.0 conflicts with an existing tag")
                self.git("tag", "-d", tag)

    def test_retry_rejects_missing_or_mismatched_reservation_data(self):
        target = self.commit("ci: request initial release\n\nRelease-As: v0.2.0")
        message = self.plan()["reservation"]
        for annotation, error in (
            (message.split("\n", 1)[0], "missing a valid saved release plan"),
            (message.replace(target, self.base), "invalid or unsupported saved release plan"),
            (message.replace('"schema": 1', '"schema": 2'), "invalid or unsupported saved release plan"),
        ):
            with self.subTest(error=error):
                self.git("tag", "-a", "v0.2.0", target, "-m", annotation)
                self.plan(error=error)
                self.git("tag", "-d", "v0.2.0")


if __name__ == "__main__":
    unittest.main()
