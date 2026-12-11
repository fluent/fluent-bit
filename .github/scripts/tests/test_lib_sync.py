"""Guard the import of bundled libraries: tree replacement, refs and commit messages."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / ".github/scripts"))

import lib_sync  # noqa: E402


def git(directory, *args):
    return subprocess.run(["git", *args], cwd=directory, check=True, text=True,
                          capture_output=True).stdout.strip()


def init(directory):
    Path(directory).mkdir(parents=True)
    git(directory, "init", "-q", "-b", "master")
    git(directory, "config", "user.name", "Test")
    git(directory, "config", "user.email", "test@example.invalid")
    git(directory, "config", "commit.gpgsign", "false")


def commit(directory, message, files, remove=()):
    for path, content in files.items():
        target = Path(directory, path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)
    for path in remove:
        Path(directory, path).unlink()
    git(directory, "add", "-A")
    git(directory, "commit", "-q", "-m", message)
    return git(directory, "rev-parse", "HEAD")


class SyncTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.upstream = str(Path(directory.name) / "upstream")
        self.repo = str(Path(directory.name) / "fluent-bit")

        init(self.upstream)
        self.first = commit(self.upstream, "v1", {"src/a.c": "one\n", "old.c": "old\n",
                                                  "build/.gitkeep": ""})
        git(self.upstream, "tag", "v1.0.0")
        self.second = commit(self.upstream, "v2", {"src/a.c": "two\n", "src/new.c": "new\n"},
                             remove=["old.c"])
        git(self.upstream, "tag", "v2.0.0")

        init(self.repo)
        commit(self.repo, "core: base", {".gitignore": "build/\n", "src/flb.c": "core\n",
                                         "lib/demo/src/a.c": "one\n", "lib/demo/old.c": "old\n",
                                         "lib/other/x.c": "x\n"})

    def sync(self, ref):
        return lib_sync.sync(self.repo, "demo", ref, source=self.upstream)

    def test_tree_is_replaced_by_the_upstream_tag(self):
        version, sha, changed = self.sync("v2.0.0")

        self.assertEqual((version, sha, changed), ("v2.0.0", self.second, True))
        staged = git(self.repo, "diff", "--cached", "--name-status").splitlines()
        self.assertEqual(sorted(staged), ["A\tlib/demo/src/new.c", "D\tlib/demo/old.c",
                                          "M\tlib/demo/src/a.c"])

    def test_nothing_outside_the_library_changes_and_ignored_files_stay_out(self):
        self.sync("v2.0.0")
        self.assertEqual(git(self.repo, "status", "--porcelain", "--ignored"),
                         "D  lib/demo/old.c\nM  lib/demo/src/a.c\nA  lib/demo/src/new.c")

    def test_same_content_reports_no_change(self):
        self.assertFalse(self.sync("v1.0.0")[2])
        self.assertEqual(git(self.repo, "status", "--porcelain", "--ignored"), "")

    def test_commit_id_is_shortened_for_the_subject(self):
        version, sha, _ = self.sync(self.second[:12])
        self.assertEqual((version, sha), (self.second[:7], self.second))

    def test_unknown_ref_fails_before_touching_the_tree(self):
        for ref in ("v9.9.9", "--upload-pack=x", "a..b", ""):
            with self.assertRaises(lib_sync.SyncError, msg=ref):
                self.sync(ref)
            self.assertEqual(git(self.repo, "status", "--porcelain"), "")

    def test_unknown_library_is_rejected(self):
        with self.assertRaises(lib_sync.SyncError):
            lib_sync.sync(self.repo, "missing", "v2.0.0", source=self.upstream)
        with self.assertRaises(lib_sync.SyncError):
            lib_sync.sync(self.repo, "../src", "v2.0.0", source=self.upstream)
        with self.assertRaises(lib_sync.SyncError):
            lib_sync.source_url("other")

    def test_command_commits_with_the_project_subject(self):
        code = lib_sync.main(["--library", "demo", "--ref", "v2.0.0", "--source", self.upstream,
                              "--repo-dir", self.repo])
        self.assertEqual(code, 0)
        message = git(self.repo, "log", "-1", "--format=%B")
        self.assertTrue(message.startswith("lib: demo: upgrade to v2.0.0\n\nSync with "))
        self.assertIn(self.second, message)
        self.assertIn("Signed-off-by: Test <test@example.invalid>", message)
        self.assertEqual(git(self.repo, "status", "--porcelain"), "")

    def test_command_leaves_other_staged_changes_out_of_the_commit(self):
        Path(self.repo, "src/flb.c").write_text("staged\n")
        git(self.repo, "add", "src/flb.c")
        code = lib_sync.main(["--library", "demo", "--ref", "v2.0.0", "--source", self.upstream,
                              "--repo-dir", self.repo])
        self.assertEqual(code, 0)
        committed = git(self.repo, "show", "--name-only", "--format=", "HEAD").splitlines()
        self.assertTrue(all(path.startswith("lib/demo/") for path in committed), committed)
        self.assertEqual(git(self.repo, "status", "--porcelain"), "M  src/flb.c")

    def test_command_refuses_a_dirty_library(self):
        Path(self.repo, "lib/demo/src/a.c").write_text("local\n")
        code = lib_sync.main(["--library", "demo", "--ref", "v2.0.0", "--source", self.upstream,
                              "--repo-dir", self.repo])
        self.assertEqual(code, 1)
        self.assertEqual(Path(self.repo, "lib/demo/src/a.c").read_text(), "local\n")


class MetadataTest(unittest.TestCase):
    def test_message_matches_previous_upgrades(self):
        self.assertEqual(lib_sync.commit_message("cmetrics", "v2.3.2", "a" * 40, "fluent/cmetrics"),
                         "lib: cmetrics: upgrade to v2.3.2\n\nSync with fluent/cmetrics at\n"
                         + "a" * 40 + ".\n")

    def test_every_known_library_exists_and_is_offered_by_the_workflow(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/lib-sync.yaml").read_text())
        dispatch = workflow.get("on", workflow.get(True))["workflow_dispatch"]
        self.assertEqual(dispatch["inputs"]["library"]["options"], sorted(lib_sync.LIBRARIES))
        for name in lib_sync.LIBRARIES:
            self.assertTrue((ROOT / "lib" / name).is_dir(), name)

    def test_inputs_reach_the_shell_through_the_environment_only(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/lib-sync.yaml").read_text())
        for step in workflow["jobs"]["upgrade"]["steps"]:
            self.assertNotIn("${{", step.get("run", ""), step.get("name"))


if __name__ == "__main__":
    unittest.main()
