"""Guard the label-driven backport: label parsing, commit selection and cherry-picking."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / ".github/scripts"))

import backport  # noqa: E402


class Repository:
    """A throwaway repository with a `master` and a `5.2` branch behind an `origin` remote."""

    def __init__(self, directory):
        self.path = str(Path(directory) / "work")
        upstream = str(Path(directory) / "upstream.git")
        subprocess.run(["git", "init", "-q", "--bare", "-b", "master", upstream], check=True)
        subprocess.run(["git", "clone", "-q", upstream, self.path], check=True,
                       capture_output=True)
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "commit.gpgsign", "false")
        self.git("checkout", "-q", "-b", "master")
        self.commit("core: add base", "base.c", "base\n")
        self.git("branch", "5.2")
        self.git("push", "-q", "origin", "master", "5.2")

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.path, check=True, text=True,
                              capture_output=True).stdout.strip()

    def commit(self, subject, path, content):
        Path(self.path, path).write_text(content)
        self.git("add", path)
        self.git("commit", "-q", "-s", "-m", subject)
        return self.git("rev-parse", "HEAD")

    def publish(self):
        self.git("push", "-q", "origin", "master", "5.2")
        self.git("fetch", "-q", "origin")


class LabelTest(unittest.TestCase):
    def test_backport_labels_name_a_release_branch(self):
        self.assertEqual(backport.target_from_label("backport-5.2"), "5.2")
        self.assertEqual(backport.target_from_label("backport-10.11"), "10.11")

    def test_other_labels_are_ignored(self):
        for label in ("docs-required", "backport to v5.1.x", "backport-master", "backport-5.2.1",
                      "backport-5.2; rm -rf /", "backport-", "", None):
            self.assertIsNone(backport.target_from_label(label), label)

    def test_title_gets_the_marker_once_and_at_the_end(self):
        title = backport.backport_title("in_tail: fix rotation", "5.2")
        self.assertEqual(title, "in_tail: fix rotation [Backport to 5.2]")
        self.assertEqual(backport.backport_title(title, "5.2"), title)

    def test_branch_name(self):
        self.assertEqual(backport.backport_branch("5.2", 123), "backport/5.2/pr-123")


class CommitSelectionTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.repo = Repository(self.directory.name)

    def original(self, sha, **changes):
        """Describe a commit the way the pull request API does."""
        entry = {"oid": sha, "subject": self.repo.git("log", "-1", "--format=%s", sha),
                 "date": int(self.repo.git("log", "-1", "--format=%at", sha))}
        entry.update(changes)
        return entry

    def test_rebase_merge_returns_every_commit_in_order(self):
        first = self.repo.commit("in_tail: fix rotation", "tail.c", "one\n")
        second = self.repo.commit("tests: runtime: cover rotation", "test.c", "two\n")
        commits = backport.merged_commits(self.repo.path, second,
                                          [self.original(first), self.original(second)])
        self.assertEqual(commits, [first, second])

    def test_squash_merge_returns_the_single_commit(self):
        self.repo.commit("out_http: unrelated", "http.c", "x\n")
        squashed = self.repo.commit("in_tail: fix rotation (#1)", "tail.c", "one\n")
        originals = [{"oid": "a" * 40, "subject": "in_tail: fix rotation", "date": 1},
                     {"oid": "b" * 40, "subject": "fixup", "date": 2}]
        self.assertEqual(backport.merged_commits(self.repo.path, squashed, originals,
                                                 is_squash=lambda sha: sha == squashed),
                         [squashed])

    def test_no_match_without_squash_evidence_is_refused(self):
        tip = self.repo.commit("in_tail: fix rotation", "tail.c", "one\n")
        originals = [{"oid": "a" * 40, "subject": "something else", "date": 1}]
        for is_squash in (None, lambda sha: False, lambda sha: None):
            with self.assertRaises(backport.BackportError) as raised:
                backport.merged_commits(self.repo.path, tip, originals, is_squash=is_squash)
            self.assertIn("could not be confirmed as its squash", str(raised.exception))

    def test_separator_characters_in_a_message_do_not_break_the_history(self):
        Path(self.repo.path, "tail.c").write_text("one\n")
        self.repo.git("add", "tail.c")
        self.repo.git("commit", "-q", "-m", "in_tail: fix rotation\n\nBody \x1e with \x1f bytes.")
        first = self.repo.git("rev-parse", "HEAD")
        second = self.repo.commit("tests: runtime: cover rotation", "test.c", "two\n")
        self.assertEqual(backport.merged_commits(self.repo.path, second,
                                                 [self.original(first), self.original(second)]),
                         [first, second])

    def test_subject_is_read_as_utf8_whatever_the_log_encoding(self):
        self.repo.git("config", "i18n.logOutputEncoding", "ISO-8859-1")
        only = self.repo.commit("in_tail: fix caf\u00e9 rotation", "tail.c", "one\n")
        original = {"oid": only, "subject": "in_tail: fix caf\u00e9 rotation",
                    "date": int(self.repo.git("log", "-1", "--format=%at", only))}
        self.assertEqual(backport.merged_commits(self.repo.path, only, [original]), [only])

    def test_subject_wrapped_on_two_lines_still_matches(self):
        Path(self.repo.path, "tail.c").write_text("one\n")
        self.repo.git("add", "tail.c")
        self.repo.git("commit", "-q", "-m", "in_tail: fix\nrotation of files\n\nBody.")
        first = self.repo.git("rev-parse", "HEAD")
        second = self.repo.commit("tests: runtime: cover rotation", "test.c", "two\n")
        originals = [self.original(first, subject="in_tail: fix"), self.original(second)]
        self.assertEqual(backport.merged_commits(self.repo.path, second, originals),
                         [first, second])

    def test_squash_is_not_confused_by_matching_headlines(self):
        # master: an unrelated commit titled like the first original, then a
        # squash titled like the last one. Only the squash belongs to the PR.
        self.repo.commit("in_tail: fix rotation", "unrelated.c", "x\n")
        squashed = self.repo.commit("tests: runtime: cover rotation", "tail.c", "one\n")
        originals = [{"oid": "a" * 40, "subject": "in_tail: fix rotation", "date": 1},
                     {"oid": "b" * 40, "subject": "tests: runtime: cover rotation", "date": 2}]
        self.assertEqual(backport.merged_commits(self.repo.path, squashed, originals,
                                                 is_squash=lambda sha: True), [squashed])

    def test_rebase_merge_that_dropped_an_empty_commit(self):
        first = self.repo.commit("in_tail: fix rotation", "tail.c", "one\n")
        second = self.repo.commit("tests: runtime: cover rotation", "test.c", "two\n")
        originals = [self.original(first),
                     {"oid": "e" * 40, "subject": "ci: retrigger", "date": 5},
                     self.original(second)]

        commits = backport.merged_commits(self.repo.path, second, originals,
                                          is_empty=lambda oid: oid == "e" * 40)
        self.assertEqual(commits, [first, second])

    def test_partial_match_is_refused_when_the_gap_is_not_an_empty_commit(self):
        first = self.repo.commit("in_tail: fix rotation", "tail.c", "one\n")
        second = self.repo.commit("tests: runtime: cover rotation", "test.c", "two\n")
        originals = [self.original(first),
                     {"oid": "c" * 40, "subject": "in_tail: more", "date": 5},
                     self.original(second)]

        for is_empty in (None, lambda oid: False, lambda oid: None):
            with self.assertRaises(backport.BackportError) as raised:
                backport.merged_commits(self.repo.path, second, originals, is_empty=is_empty)
            self.assertIn("cccccccccccc `in_tail: more`", str(raised.exception))

    def test_pull_request_commits_tell_empty_commits_apart(self):
        self.repo.git("checkout", "-q", "-b", "feature")
        change = self.repo.commit("in_tail: fix rotation", "tail.c", "one\n")
        self.repo.git("commit", "-q", "--allow-empty", "-m", "ci: retrigger")
        empty = self.repo.git("rev-parse", "HEAD")
        self.repo.git("push", "-q", "origin", "feature:refs/pull/7/head")
        self.repo.git("checkout", "-q", "master")

        source = backport.PullRequestCommits(self.repo.path, "origin", 7, empty)
        self.assertIs(source.is_empty(empty), True)
        self.assertIs(source.is_empty(change), False)
        self.assertIsNone(source.is_empty("f" * 40))
        missing = backport.PullRequestCommits(self.repo.path, "origin", 8, empty)
        self.assertIsNone(missing.is_empty(empty))
        self.assertIsNone(missing.is_squash(change))

    def test_squash_is_confirmed_by_the_tree_it_produces(self):
        self.repo.commit("core: five lines", "tail.c", "1\n2\n3\n4\n5\n6\n7\n")
        self.repo.git("checkout", "-q", "-b", "feature")
        self.repo.commit("in_tail: fix rotation", "tail.c", "1\n2\n3\n4\nfive\n6\n7\n")
        head = self.repo.commit("fixup", "other.c", "x\n")
        self.repo.git("push", "-q", "origin", "feature:refs/pull/7/head")
        self.repo.git("checkout", "-q", "master")
        # master changes a nearby line meanwhile: the diffs differ in context,
        # the merged tree does not.
        self.repo.commit("core: landed meanwhile", "tail.c", "1\n2\nthree\n4\n5\n6\n7\n")
        self.repo.git("merge", "-q", "--squash", "feature")
        self.repo.git("commit", "-q", "-m", "in_tail: fix rotation (#7)")
        squashed = self.repo.git("rev-parse", "HEAD")
        other = self.repo.commit("out_http: unrelated", "http.c", "y\n")

        source = backport.PullRequestCommits(self.repo.path, "origin", 7, head)
        self.assertIs(source.is_squash(squashed), True)
        self.assertIs(source.is_squash(other), False)

    def test_last_commit_of_a_rebase_merge_is_not_a_squash(self):
        self.repo.git("checkout", "-q", "-b", "feature")
        self.repo.commit("in_tail: fix rotation", "tail.c", "one\n")
        head = self.repo.commit("tests: runtime: cover rotation", "test.c", "two\n")
        self.repo.git("push", "-q", "origin", "feature:refs/pull/7/head")
        self.repo.git("checkout", "-q", "master")
        self.repo.commit("out_http: landed meanwhile", "http.c", "x\n")
        self.repo.git("cherry-pick", "feature~1", "feature")
        tip = self.repo.git("rev-parse", "HEAD")

        source = backport.PullRequestCommits(self.repo.path, "origin", 7, head)
        self.assertIs(source.is_squash(tip), False)

    def test_merge_commit_is_refused(self):
        self.repo.git("checkout", "-q", "-b", "feature")
        picked = self.repo.commit("in_tail: fix rotation", "tail.c", "one\n")
        self.repo.git("checkout", "-q", "master")
        self.repo.commit("out_http: unrelated", "http.c", "x\n")
        self.repo.git("merge", "-q", "--no-ff", "-m", "Merge pull request #1", "feature")
        merge = self.repo.git("rev-parse", "HEAD")

        with self.assertRaises(backport.BackportError) as raised:
            backport.merged_commits(self.repo.path, merge, [self.original(picked)])
        self.assertIn("by hand", str(raised.exception))

    def test_single_commit_pull_request(self):
        only = self.repo.commit("in_tail: fix rotation", "tail.c", "one\n")
        self.assertEqual(backport.merged_commits(self.repo.path, only, [self.original(only)]),
                         [only])

    def test_api_timestamps_are_read_as_epoch_seconds(self):
        self.assertEqual(backport.epoch("2026-12-10T12:00:00Z"), 1796904000)
        self.assertEqual(backport.epoch("2026-12-10T09:00:00-03:00"), 1796904000)


class CherryPickTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.repo = Repository(self.directory.name)

    def assert_checkout_untouched(self, head):
        self.assertEqual(self.repo.git("status", "--porcelain"), "")
        self.assertEqual(self.repo.git("rev-parse", "--abbrev-ref", "HEAD"), "master")
        self.assertEqual(self.repo.git("rev-parse", "HEAD"), head)
        self.assertEqual(len(self.repo.git("worktree", "list").splitlines()), 1)

    def test_commits_land_on_the_release_branch_with_their_origin(self):
        first = self.repo.commit("in_tail: fix rotation", "tail.c", "one\n")
        Path(self.repo.path, "test.c").write_text("two\n")
        self.repo.git("add", "test.c")
        self.repo.git("commit", "-q", "--author", "Contributor <contributor@example.invalid>",
                      "-m", "tests: runtime: cover rotation\n\n"
                            "Signed-off-by: Contributor <contributor@example.invalid>")
        second = self.repo.git("rev-parse", "HEAD")
        self.repo.publish()

        applied, tip = backport.cherry_pick(self.repo.path, "origin/5.2", [first, second])

        self.assertEqual(applied, [first, second])
        self.assertEqual(self.repo.git("log", "--format=%s", f"origin/5.2..{tip}"),
                         "tests: runtime: cover rotation\nin_tail: fix rotation")
        message = self.repo.git("log", "-1", "--format=%B", tip)
        self.assertIn(f"(cherry picked from commit {second})", message)
        self.assertIn("Signed-off-by: Contributor <contributor@example.invalid>", message)
        self.assertEqual(self.repo.git("log", "-1", "--format=%an <%ae> / %cn", tip),
                         "Contributor <contributor@example.invalid> / Test")
        self.assert_checkout_untouched(second)

    def test_local_branch_with_the_backport_name_is_left_alone(self):
        first = self.repo.commit("in_tail: fix rotation", "tail.c", "one\n")
        self.repo.publish()
        self.repo.git("branch", "backport/5.2/pr-1", "master")

        backport.cherry_pick(self.repo.path, "origin/5.2", [first])

        self.assertEqual(self.repo.git("rev-parse", "backport/5.2/pr-1"), first)

    def test_commit_in_the_release_branch_history_is_not_picked_again(self):
        # 5.2 is created after the commit landed, then changes the same line.
        old = self.repo.commit("core: change base", "base.c", "development\n")
        self.repo.git("branch", "-f", "5.2", "master")
        self.repo.git("checkout", "-q", "5.2")
        self.repo.commit("core: later change", "base.c", "release\n")
        self.repo.git("checkout", "-q", "master")
        new = self.repo.commit("in_tail: fix rotation", "tail.c", "one\n")
        self.repo.publish()

        applied, tip = backport.cherry_pick(self.repo.path, "origin/5.2", [old, new])

        self.assertEqual(applied, [new])
        self.assertEqual(self.repo.git("show", f"{tip}:base.c"), "release")

    def test_setup_failure_leaves_no_scratch_directory(self):
        before = set(Path(tempfile.gettempdir()).glob("backport-*"))
        with self.assertRaises(subprocess.CalledProcessError):
            backport.cherry_pick(self.repo.path, "origin/does-not-exist", [])
        self.assertEqual(set(Path(tempfile.gettempdir()).glob("backport-*")), before)
        self.assertEqual(len(self.repo.git("worktree", "list").splitlines()), 1)

    def test_commit_already_in_the_release_branch_is_skipped(self):
        first = self.repo.commit("in_tail: fix rotation", "tail.c", "one\n")
        second = self.repo.commit("tests: runtime: cover rotation", "test.c", "two\n")
        self.repo.git("checkout", "-q", "5.2")
        self.repo.git("cherry-pick", first)
        self.repo.git("checkout", "-q", "master")
        self.repo.publish()

        applied, _ = backport.cherry_pick(self.repo.path, "origin/5.2", [first, second])

        self.assertEqual(applied, [second])
        self.assert_checkout_untouched(second)

    def test_conflict_names_the_commit_and_does_not_affect_the_next_target(self):
        self.repo.git("checkout", "-q", "5.2")
        self.repo.commit("core: diverge", "a b.c", "release\n")
        self.repo.git("checkout", "-q", "master")
        conflicting = self.repo.commit("core: change base", "a b.c", "development\n")
        clean = self.repo.commit("in_tail: fix rotation", "tail.c", "one\n")
        self.repo.publish()

        with self.assertRaises(backport.BackportError) as raised:
            backport.cherry_pick(self.repo.path, "origin/5.2", [conflicting])

        self.assertIn(conflicting[:12], str(raised.exception))
        self.assertIn("- `a b.c`", str(raised.exception))
        self.assertIn("`5.2`", str(raised.exception))
        self.assert_checkout_untouched(clean)

        applied, _ = backport.cherry_pick(self.repo.path, "origin/5.2", [clean])
        self.assertEqual(applied, [clean])

    def test_manual_steps_list_every_commit(self):
        steps = backport.manual_steps("5.2", "backport/5.2/pr-1", ["a" * 40, "b" * 40])
        self.assertIn("git checkout -b backport/5.2/pr-1 origin/5.2", steps)
        self.assertIn("git cherry-pick -x aaaaaaaaaaaa bbbbbbbbbbbb", steps)
        self.assertIn("git fetch origin master +refs/heads/5.2:refs/remotes/origin/5.2", steps)
        self.assertIn("git cherry-pick --continue", steps)
        self.assertIn("git cherry-pick --skip", steps)


class WorkflowTest(unittest.TestCase):
    def setUp(self):
        self.workflow = yaml.safe_load((ROOT / ".github/workflows/pr-backport.yaml").read_text())
        self.job = self.workflow["jobs"]["backport"]

    def test_runs_only_for_merged_pull_requests(self):
        self.assertIn("github.event.pull_request.merged == true", self.job["if"])

    def test_never_checks_out_the_pull_request(self):
        checkout = self.job["steps"][0]
        self.assertEqual(checkout["with"]["ref"], "${{ github.event.repository.default_branch }}")
        text = (ROOT / ".github/workflows/pr-backport.yaml").read_text()
        self.assertNotIn("pull_request.head", text)

    def test_event_data_reaches_the_shell_through_the_environment_only(self):
        for step in self.job["steps"]:
            self.assertNotIn("${{", step.get("run", ""), step.get("name"))

    def test_write_access_is_limited_to_the_job(self):
        self.assertEqual(self.workflow["permissions"], {"contents": "read"})
        self.assertEqual(self.job["permissions"], {"contents": "write", "pull-requests": "write"})


if __name__ == "__main__":
    unittest.main()
