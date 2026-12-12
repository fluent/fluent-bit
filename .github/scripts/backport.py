#!/usr/bin/env python3
"""Open the backport of a merged pull request on a release branch.

A merged pull request labelled `backport-<branch>` (for example `backport-5.2`)
gets its commits cherry-picked on top of `<branch>` and proposed as a new pull
request. When a commit does not apply, nothing is pushed and the original pull
request receives a comment with the commands to finish the backport by hand.

The script never runs code from the pull request: it only moves commits that
are already part of the default branch.
"""
import argparse
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

LABEL_PATTERN = re.compile(r"^backport-([0-9]+\.[0-9]+)$")
COMMENT_MARK = "<!-- backport-bot:{branch} -->"


class BackportError(Exception):
    """The backport cannot be prepared; the message is safe to post as a comment."""


def run(args, cwd=None, check=True, env=None):
    # Output is always read as UTF-8, whatever the locale. Bytes that are not
    # valid UTF-8 are replaced rather than raising in the middle of a run; a
    # commit subject altered that way simply fails to match.
    result = subprocess.run(args, cwd=cwd, env=env, capture_output=True, encoding="utf-8",
                            errors="replace")
    if check and result.returncode != 0:
        raise subprocess.CalledProcessError(result.returncode, args, result.stdout, result.stderr)
    return result


def git(repo, *args, check=True):
    return run(["git", *args], cwd=repo, check=check)


def target_from_label(label):
    """Return the release branch a label asks for, or None when it is not a backport label."""
    match = LABEL_PATTERN.match(label or "")
    if match is None:
        return None
    return match.group(1)


def backport_branch(target, number):
    return f"backport/{target}/pr-{number}"


def backport_title(title, target):
    marker = f"[Backport to {target}]"
    if marker in title:
        return title
    return f"{title} {marker}"


def epoch(timestamp):
    """Seconds since the epoch of an ISO 8601 timestamp as the GitHub API returns it."""
    return int(datetime.datetime.fromisoformat(timestamp.replace("Z", "+00:00")).timestamp())


def first_line(message):
    lines = message.strip().splitlines()
    return lines[0].strip() if lines else ""


def merged_commits(repo, merge_sha, originals, is_empty=None, is_squash=None):
    """List, oldest first, the commits a merged pull request left on the default branch.

    `originals` describes the commits of the pull request, oldest first, as
    dictionaries with `oid`, `subject` (first line of the message) and `date`
    (author date, epoch seconds).

    A rebase merge leaves one commit per pull request commit, ending at
    `merge_sha`, each keeping its message and author date; a commit is taken
    only when both match. Commits that were empty are dropped by a rebase
    merge: an original with no counterpart is accepted only when
    `is_empty(oid)` confirms it.

    When nothing matches, `merge_sha` alone is returned only if
    `is_squash(merge_sha)` confirms that it is the squash of the pull request.

    A merge commit, a partial match, or no match without that confirmation is
    refused with BackportError rather than guessed.
    """
    parents = git(repo, "rev-list", "--parents", "-n", "1", merge_sha).stdout.split()[1:]
    if len(parents) > 1:
        # A merge commit can carry its own changes (conflict resolutions), which
        # picking the branch commits one by one would silently leave out.
        raise BackportError(
            f"The pull request was merged with a merge commit ({merge_sha[:12]}). Its commits "
            "cannot be moved one by one without risking the loss of changes made in the merge "
            "itself, so this backport has to be prepared by hand.")

    # Records end with NUL, which a commit message cannot contain; the message
    # is the last field, so a separator inside it is harmless.
    log = git(repo, "log", "-z", "--encoding=UTF-8", f"-{len(originals)}",
              "--format=%H%x1f%at%x1f%B", merge_sha)
    history = []
    for record in log.stdout.split("\0"):
        if record:
            sha, date, message = record.split("\x1f", 2)
            history.append((sha, int(date), first_line(message)))

    matched = []
    missing = []
    position = 0
    for original in reversed(originals):
        if position < len(history):
            sha, date, subject = history[position]
            if subject == original["subject"] and date == original["date"]:
                matched.append(sha)
                position += 1
                continue
        missing.append(original)

    if not matched:
        if is_squash is not None and is_squash(merge_sha) is True:
            return [merge_sha]
        raise BackportError(
            f"Commit {merge_sha[:12]} on the default branch matches none of the commits of the "
            "pull request and could not be confirmed as its squash. Nothing was backported, to "
            "avoid proposing an incomplete change.")

    unexplained = [original for original in missing
                   if is_empty is None or is_empty(original["oid"]) is not True]
    if unexplained:
        names = "\n".join(f"- {original['oid'][:12]} `{original['subject']}`"
                          for original in unexplained)
        raise BackportError(
            "The commits on the default branch could not be matched one to one with the commits "
            f"of the pull request. No counterpart was found for:\n{names}\n\n"
            "Nothing was backported, to avoid proposing an incomplete or unrelated change.")

    matched.reverse()
    return matched


class PullRequestCommits:
    """Answers questions that need the commits of the pull request itself.

    They are fetched from `refs/pull/<number>/head` on first use, as objects
    only. Every answer is None when it cannot be established.
    """

    def __init__(self, repo, remote, number, head):
        self.repo = repo
        self.remote = remote
        self.number = number
        self.head = head
        self.fetched = None

    def available(self, oid):
        if self.fetched is None:
            fetched = git(self.repo, "fetch", "-q", self.remote,
                          f"refs/pull/{self.number}/head", check=False)
            self.fetched = fetched.returncode == 0
        if not self.fetched:
            return False
        return git(self.repo, "cat-file", "-e", f"{oid}^{{commit}}", check=False).returncode == 0

    def is_empty(self, oid):
        """True when the commit of the pull request changes nothing."""
        if not self.available(oid):
            return None
        parents = git(self.repo, "rev-list", "--parents", "-n", "1", oid).stdout.split()[1:]
        if len(parents) != 1:
            return None
        return git(self.repo, "diff-tree", "--quiet", parents[0], oid,
                   check=False).returncode == 0

    def is_squash(self, merge_sha):
        """True when `merge_sha` alone carries the change of the whole pull request.

        Two things must hold. Merging the head of the pull request, in memory,
        into the parent of `merge_sha` gives the tree of `merge_sha`. And
        `merge_sha` changes the same files by the same number of lines as the
        pull request does: the last commit of a rebase merge passes the first
        test too, but carries only its own part of the change.
        """
        if not self.head or not self.available(self.head):
            return None
        parent = f"{merge_sha}^"
        merged = git(self.repo, "merge-tree", "--write-tree", parent, self.head, check=False)
        if merged.returncode != 0 or not merged.stdout.strip():
            return None
        tree = git(self.repo, "rev-parse", f"{merge_sha}^{{tree}}").stdout.strip()
        if merged.stdout.split()[0] != tree:
            return False

        base = git(self.repo, "merge-base", parent, self.head, check=False)
        if base.returncode != 0:
            return None
        carried = git(self.repo, "diff", "--numstat", "--no-renames", parent, merge_sha).stdout
        proposed = git(self.repo, "diff", "--numstat", "--no-renames", base.stdout.strip(),
                       self.head).stdout
        return bool(carried.strip()) and carried == proposed


def cherry_pick(repo, base, commits):
    """Apply `commits` on top of `base`; return the commits applied and the resulting commit.

    The work happens on a detached HEAD in a temporary worktree, so the
    checkout and the branches of `repo` are never touched, and a failure
    leaves nothing behind for the next target.

    Commits that `base` already contains, or whose change is already in
    `base`, are skipped. A conflict raises BackportError naming the commit.
    """
    applied = []
    scratch = tempfile.mkdtemp(prefix="backport-")
    tree = os.path.join(scratch, "tree")

    try:
        git(repo, "worktree", "add", "-q", "--detach", tree, base)
        for commit in commits:
            # A commit that is part of the release branch history is not picked
            # again: replaying it over later changes to the same lines would
            # conflict, or undo them.
            if git(repo, "merge-base", "--is-ancestor", commit, base,
                   check=False).returncode == 0:
                continue

            result = git(tree, "cherry-pick", "-x", commit, check=False)
            if result.returncode == 0:
                applied.append(commit)
                continue

            unmerged = [path for path in git(tree, "diff", "--name-only", "-z",
                                             "--diff-filter=U").stdout.split("\0") if path]
            staged = git(tree, "diff", "--cached", "--quiet", check=False).returncode
            if not unmerged and staged == 0:
                git(tree, "cherry-pick", "--skip")
                continue

            subject = git(repo, "log", "-1", "--format=%s", commit).stdout.strip()
            files = "\n".join(f"- `{path}`" for path in unmerged) or "- (no file list available)"
            raise BackportError(
                f"Commit {commit[:12]} (`{subject}`) does not apply to "
                f"`{base.split('/')[-1]}`.\n\nConflicting files:\n{files}")

        return applied, git(tree, "rev-parse", "HEAD").stdout.strip()
    finally:
        git(repo, "worktree", "remove", "--force", tree, check=False)
        shutil.rmtree(scratch, ignore_errors=True)
        git(repo, "worktree", "prune", check=False)


def manual_steps(target, branch, commits):
    picks = " ".join(commit[:12] for commit in commits)
    return ("To finish it by hand:\n\n"
            "```shell\n"
            f"git fetch origin master +refs/heads/{target}:refs/remotes/origin/{target}\n"
            f"git checkout -b {branch} origin/{target}\n"
            f"git cherry-pick -x {picks}\n"
            "# when a commit stops with conflicts: resolve them, then git cherry-pick --continue\n"
            "# when a commit stops because it is already in the branch: git cherry-pick --skip\n"
            f"git push origin {branch}\n"
            "```\n")


def gh(*args, check=True):
    return run(["gh", *args], check=check)


def comment(repository, number, target, text):
    """Post `text` on the pull request unless the same note is already there."""
    body = COMMENT_MARK.format(branch=target) + "\n" + text
    listed = gh("pr", "view", str(number), "-R", repository, "--json", "comments", check=False)
    if listed.returncode == 0:
        for existing in json.loads(listed.stdout).get("comments", []):
            if existing.get("body", "").strip() == body.strip():
                return
    gh("pr", "comment", str(number), "-R", repository, "--body", body)


def pull_request_commits(repository, number, expected):
    """Describe every commit of the pull request, oldest first.

    The API lists at most 250 commits. A list shorter than the pull request
    is refused, because the selection could not be verified against it.
    """
    listed = gh("api", "--paginate", f"repos/{repository}/pulls/{number}/commits?per_page=100",
                "--jq", ".[] | [.sha, .commit.author.date, .commit.message] | @json").stdout
    originals = []
    for line in listed.splitlines():
        if line.strip():
            oid, date, message = json.loads(line)
            originals.append({"oid": oid, "subject": first_line(message), "date": epoch(date)})
    if not originals or len(originals) != expected:
        raise BackportError(
            f"The pull request has {expected} commits but {len(originals)} could be listed, so "
            "the commits to move cannot be verified. This backport has to be prepared by hand.")
    return originals


def backport(repo, repository, number, info, target, remote, dry_run):
    if info["base"]["ref"] == target:
        print(f"#{number} was merged into {target} itself, nothing to backport")
        return

    branch = backport_branch(target, number)
    # Only a pull request from this repository into the release branch counts:
    # anyone can open one from a fork with the same branch name.
    listed = json.loads(gh("pr", "list", "-R", repository, "--head", branch, "--base", target,
                           "--state", "all", "--json",
                           "number,url,state,isCrossRepository").stdout)
    existing = [entry for entry in listed if not entry.get("isCrossRepository")]
    live = [entry for entry in existing if entry.get("state") != "CLOSED"]
    if live:
        print(f"backport already proposed: {live[0]['url']}")
        if not dry_run:
            # A previous run may have opened the pull request and failed before linking it.
            comment(repository, number, target, f"Backport to `{target}` opened: {live[0]['url']}")
        return
    if existing:
        # Closed without being merged: someone decided against it, so nothing
        # is pushed or reopened here.
        text = (f"A backport to `{target}` was already proposed and closed without being merged: "
                f"{existing[0]['url']}. Reopen it if it is still wanted, or delete its branch "
                f"`{branch}` and run the backport again to replace it.")
        print(text)
        if not dry_run:
            comment(repository, number, target, text)
        return

    if git(repo, "rev-parse", "--verify", "-q", f"{remote}/{target}", check=False).returncode != 0:
        raise BackportError(f"Branch `{target}` does not exist, so the label cannot be honoured.")

    merge_sha = info["merge_commit_sha"]
    originals = pull_request_commits(repository, number, info["commits"])
    source = PullRequestCommits(repo, remote, number, info["head"]["sha"])
    commits = merged_commits(repo, merge_sha, originals, source.is_empty, source.is_squash)
    print(f"#{number}: {len(commits)} commit(s) to move to {target}")

    try:
        applied, tip = cherry_pick(repo, f"{remote}/{target}", commits)
    except BackportError as error:
        raise BackportError(f"{error}\n\n{manual_steps(target, branch, commits)}") from error

    if not applied:
        text = f"Every commit of this pull request is already in `{target}`; no backport is needed."
        print(text)
        if not dry_run:
            comment(repository, number, target, text)
        return

    listing = "\n".join("- " + git(repo, "log", "-1", "--format=%h %s", commit).stdout.strip()
                        for commit in applied)
    body = (f"Backport of #{number} to `{target}`.\n\n"
            f"Commits cherry-picked from `{info['base']['ref']}`:\n\n{listing}\n")
    title = backport_title(info["title"], target)

    if dry_run:
        print(f"dry run: would push {branch} and open:\n  {title}\n{body}")
        return

    # A branch without a pull request is left alone: it may hold a correction
    # pushed by hand after an earlier attempt.
    if git(repo, "ls-remote", "--exit-code", "--heads", remote, f"refs/heads/{branch}",
           check=False).returncode == 0:
        raise BackportError(
            f"Branch `{branch}` already exists without a pull request, so it was not "
            "overwritten. Open the pull request from it, or delete the branch and run the "
            "backport again.")

    # The empty lease makes the push create the branch or fail: a branch that
    # appeared since the check above is not moved.
    pushed = git(repo, "push", f"--force-with-lease=refs/heads/{branch}:", remote,
                 f"{tip}:refs/heads/{branch}", check=False)
    if pushed.returncode != 0:
        raise BackportError(
            f"The commits apply to `{target}`, but pushing `{branch}` was refused. This happens "
            "when the change touches `.github/workflows/` and the workflow runs without a token "
            f"allowed to update workflows.\n\n{manual_steps(target, branch, commits)}")

    created = gh("pr", "create", "-R", repository, "--base", target, "--head", branch,
                 "--title", title, "--body", body, check=False)
    if created.returncode != 0:
        raise BackportError(
            f"Branch `{branch}` was pushed, but the pull request could not be opened: "
            f"{created.stderr.strip() or 'no reason given'}. Open it from that branch. With the "
            "workflow token this needs the repository setting that allows GitHub Actions to "
            "create pull requests.")

    url = created.stdout.strip()
    print(url)
    comment(repository, number, target, f"Backport to `{target}` opened: {url}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--pr", type=int, required=True, help="number of the merged pull request")
    parser.add_argument("--label", action="append", default=[],
                        help="backport label to honour; repeat for several. Without it, every "
                             "backport label the pull request has now is honoured")
    parser.add_argument("--repository", default=os.environ.get("GITHUB_REPOSITORY"))
    parser.add_argument("--remote", default="origin")
    parser.add_argument("--repo-dir", default=".")
    parser.add_argument("--dry-run", action="store_true",
                        help="cherry-pick locally, do not push, open or comment")
    args = parser.parse_args(argv)

    if not args.repository:
        parser.error("--repository or GITHUB_REPOSITORY is required")

    info = json.loads(gh("api", f"repos/{args.repository}/pulls/{args.pr}").stdout)
    if not info.get("merged") or not info.get("merge_commit_sha"):
        print(f"#{args.pr} is not merged, nothing to backport")
        return 0

    # The commits are matched against the history of the default branch, so a
    # truncated history would give wrong answers.
    if git(args.repo_dir, "rev-parse", "--is-shallow-repository").stdout.strip() == "true":
        print("error: this checkout has a shallow history; fetch the full history first "
              "(git fetch --unshallow)", file=sys.stderr)
        return 1

    labels = args.label or [label["name"] for label in info.get("labels", [])]
    targets = []
    for label in labels:
        target = target_from_label(label)
        if target is not None and target not in targets:
            targets.append(target)
    if not targets:
        print("no backport label, nothing to do")
        return 0

    failed = False
    for target in targets:
        try:
            backport(args.repo_dir, args.repository, args.pr, info, target, args.remote,
                     args.dry_run)
            continue
        except BackportError as error:
            reason = str(error)
        except subprocess.CalledProcessError as error:
            reason = (f"`{' '.join(error.cmd[:3])}` failed: "
                      f"{(error.stderr or '').strip() or 'no output'}")

        failed = True
        text = f"The automatic backport to `{target}` could not be completed.\n\n{reason}"
        print(f"::warning::backport of #{args.pr} to {target} needs manual work")
        print(text)
        if not args.dry_run:
            try:
                comment(args.repository, args.pr, target, text)
            except subprocess.CalledProcessError as error:
                print(f"::warning::could not comment on #{args.pr}: {(error.stderr or '').strip()}")

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
