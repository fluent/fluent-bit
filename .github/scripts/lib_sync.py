#!/usr/bin/env python3
"""Import a release of a bundled library into lib/<name>.

The content of lib/<name> is replaced by the tree of the upstream repository at
the requested tag or commit, exactly as `git archive` produces it: submodules
of the library are not included, and files ignored by Fluent Bit stay out.
The result is committed as `lib: <name>: upgrade to <version>`.

Only maintainers update bundled libraries. Fixes go to the upstream repository
first; this script only brings a published upstream state into the tree.
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

# Libraries maintained in their own repository and imported as a plain copy.
LIBRARIES = {
    "cfl": "fluent/cfl",
    "chunkio": "fluent/chunkio",
    "cmetrics": "fluent/cmetrics",
    "cprofiles": "fluent/cprofiles",
    "ctraces": "fluent/ctraces",
    "monkey": "monkey/monkey",
    "onigmo": "fluent/onigmo",
}

SHA_PATTERN = re.compile(r"^[0-9a-f]{7,40}$")
REF_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")


class SyncError(Exception):
    pass


def run(args, cwd=None, check=True, stdout=subprocess.PIPE):
    result = subprocess.run(args, cwd=cwd, text=stdout is subprocess.PIPE, stdout=stdout,
                            stderr=subprocess.PIPE)
    if check and result.returncode != 0:
        stderr = result.stderr if isinstance(result.stderr, str) else result.stderr.decode()
        raise SyncError(f"{' '.join(args)}: {stderr.strip()}")
    return result


def source_url(library, repository=None, source=None):
    if source:
        return source
    if repository is None:
        repository = LIBRARIES.get(library)
    if repository is None:
        raise SyncError(f"unknown library '{library}': pass --repository <owner>/<name>, "
                        f"known libraries are {', '.join(sorted(LIBRARIES))}")
    return f"https://github.com/{repository}.git"


def resolve(clone, ref):
    """Return the commit a tag, branch or commit id of the upstream clone points to."""
    if not REF_PATTERN.match(ref) or ".." in ref:
        raise SyncError(f"invalid ref '{ref}'")
    for candidate in (f"refs/tags/{ref}", f"refs/remotes/origin/{ref}", ref):
        result = run(["git", "rev-parse", "--verify", "-q", f"{candidate}^{{commit}}"],
                     cwd=clone, check=False)
        if result.returncode == 0:
            return result.stdout.strip()
    raise SyncError(f"ref '{ref}' does not exist upstream")


def version_label(ref, sha):
    """Name used in the commit subject: the tag as given, or a short commit id."""
    if SHA_PATTERN.match(ref) and sha.startswith(ref):
        return sha[:7]
    return ref


def export(clone, sha, destination):
    """Extract the upstream tree at `sha` into `destination`."""
    archive = Path(destination).with_suffix(".tar")
    with open(archive, "wb") as output:
        result = subprocess.run(["git", "archive", "--format=tar", sha], cwd=clone,
                                stdout=output, stderr=subprocess.PIPE)
    if result.returncode != 0:
        raise SyncError(f"git archive: {result.stderr.decode().strip()}")
    os.makedirs(destination)
    with tarfile.open(archive) as tar:
        tar.extractall(destination, filter="tar")
    archive.unlink()


def sync(repo, library, ref, repository=None, source=None):
    """Replace lib/<library> with the upstream tree at `ref` and stage it.

    Returns (version, sha, changed).
    """
    target = Path(repo) / "lib" / library
    if not re.match(r"^[A-Za-z0-9_-]+$", library) or not target.is_dir():
        raise SyncError(f"lib/{library} does not exist in this checkout")

    url = source_url(library, repository, source)
    with tempfile.TemporaryDirectory(prefix="lib-sync-") as scratch:
        clone = os.path.join(scratch, "upstream")
        run(["git", "clone", "-q", "--no-checkout", url, clone])
        sha = resolve(clone, ref)
        tree = os.path.join(scratch, "tree")
        export(clone, sha, tree)

        shutil.rmtree(target)
        shutil.copytree(tree, target, symlinks=True)

    run(["git", "add", "-A", "--", f"lib/{library}"], cwd=repo)
    changed = run(["git", "diff", "--cached", "--quiet", "--", f"lib/{library}"], cwd=repo,
                  check=False).returncode != 0
    # Ignored and untracked leftovers (empty submodule directories, build output)
    # are not part of the import.
    run(["git", "clean", "-q", "-fdx", "--", f"lib/{library}"], cwd=repo)
    return version_label(ref, sha), sha, changed


def commit_message(library, version, sha, repository):
    return (f"lib: {library}: upgrade to {version}\n\n"
            f"Sync with {repository} at\n{sha}.\n")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--library", required=True, help="directory name under lib/")
    parser.add_argument("--ref", required=True, help="upstream tag, or commit id")
    parser.add_argument("--repository", help="upstream <owner>/<name> for a library not listed")
    parser.add_argument("--source", help="clone from this URL or path instead of GitHub")
    parser.add_argument("--repo-dir", default=".")
    parser.add_argument("--no-commit", action="store_true", help="stage the import only")
    args = parser.parse_args(argv)

    try:
        if run(["git", "status", "--porcelain", "--", f"lib/{args.library}"],
               cwd=args.repo_dir).stdout.strip():
            raise SyncError(f"lib/{args.library} has local changes, commit or discard them first")
        version, sha, changed = sync(args.repo_dir, args.library, args.ref, args.repository,
                                     args.source)
    except SyncError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    if not changed:
        print(f"lib/{args.library} already matches {version} ({sha})")
        return 0

    repository = args.repository or LIBRARIES.get(args.library) or args.source
    stat = run(["git", "diff", "--cached", "--shortstat", "--", f"lib/{args.library}"],
               cwd=args.repo_dir).stdout.strip()
    print(f"lib/{args.library} -> {version} ({sha}): {stat}")
    if not args.no_commit:
        # The pathspec keeps anything else that is staged out of the upgrade commit.
        run(["git", "commit", "-q", "-s", "-m",
             commit_message(args.library, version, sha, repository),
             "--", f"lib/{args.library}"], cwd=args.repo_dir)
        print(run(["git", "log", "-1", "--format=%h %s"], cwd=args.repo_dir).stdout.strip())
    return 0


if __name__ == "__main__":
    sys.exit(main())
