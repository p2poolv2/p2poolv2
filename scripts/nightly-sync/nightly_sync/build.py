"""Build P2Poolv2 binaries for the latest release tag and for main.

One clone lives in the state dir and is used only by this suite, never a
developer's checkout. Builds share one cargo target dir, so main and
the release reuse each other's compiled dependencies, and the binaries
of each commit are kept under builds/<commit>/, so an unchanged commit
(usually the release) is not rebuilt every night.
"""

import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

# Release tags only: v<major>.<minor>.<patch>, no -rc or other suffix
RELEASE_TAG_PATTERN = re.compile(r"^v([0-9]+)\.([0-9]+)\.([0-9]+)$")
BINARY_NAMES = ("p2poolv2", "verify_chain")
GIT_TIMEOUT_SECONDS = 300


class BuildError(Exception):
    """Fetching the source or compiling failed."""


@dataclass(frozen=True)
class Build:
    """Binaries for one commit; label is the tag or branch it came from."""

    label: str
    commit: str
    binary_dir: Path

    @property
    def node_binary(self) -> Path:
        return self.binary_dir / "p2poolv2"

    @property
    def verify_chain_binary(self) -> Path:
        return self.binary_dir / "verify_chain"


def select_release_tag(tags: list[str]) -> str | None:
    """Return the highest v<semver> tag, ignoring pre-releases and others."""
    releases = [
        (tuple(int(part) for part in match.groups()), tag)
        for tag in tags
        if (match := RELEASE_TAG_PATTERN.match(tag))
    ]
    if not releases:
        return None
    return max(releases)[1]


def _git(source_dir: Path, *arguments: str) -> str:
    try:
        completed = subprocess.run(
            ["git", "-C", str(source_dir), *arguments],
            capture_output=True,
            text=True,
            timeout=GIT_TIMEOUT_SECONDS,
            check=True,
        )
    except subprocess.CalledProcessError as error:
        raise BuildError(f"git {' '.join(arguments)}: {error.stderr.strip()}") from error
    except (subprocess.SubprocessError, OSError) as error:
        raise BuildError(f"git {' '.join(arguments)}: {error}") from error
    return completed.stdout.strip()


def update_source(state_dir: Path, source_repo: str) -> Path:
    """Clone the repo on first use, then fetch branches and tags."""
    source_dir = state_dir / "src"
    if not (source_dir / ".git").exists():
        try:
            subprocess.run(
                ["git", "clone", "--quiet", source_repo, str(source_dir)],
                capture_output=True,
                text=True,
                timeout=GIT_TIMEOUT_SECONDS,
                check=True,
            )
        except subprocess.CalledProcessError as error:
            raise BuildError(f"git clone {source_repo}: {error.stderr.strip()}") from error
    _git(source_dir, "fetch", "--quiet", "--prune", "--tags", "--force", "origin")
    return source_dir


def resolve_targets(
    source_dir: Path, head_ref: str, local_checkout: Path | None
) -> tuple[tuple[str, str], tuple[str, str]]:
    """Return (label, commit) for the latest release tag and for head_ref.

    head_ref is a branch on origin (main by default, or a fix branch to
    check before it merges) or a commit; a branch name is resolved on
    origin so the fetched tip is built, never a stale local branch.

    With local_checkout, head_ref is instead a branch (or HEAD) of that
    checkout, fetched into the suite's clone so unpushed commits can be
    checked; its label is local:<ref>.
    """
    if head_ref.startswith("-"):
        raise BuildError(f"ref {head_ref!r} must not start with '-'")
    release_tag = select_release_tag(_git(source_dir, "tag", "--list", "v*").split())
    if release_tag is None:
        raise BuildError("no v<semver> release tag found")
    release_commit = _git(source_dir, "rev-parse", f"{release_tag}^{{commit}}")
    if local_checkout is None:
        head_target = (head_ref, _resolve_ref(source_dir, head_ref))
    else:
        head_target = (
            f"local:{head_ref}",
            _fetch_local_ref(source_dir, local_checkout, head_ref),
        )
    return (release_tag, release_commit), head_target


def checkout_root(path: Path) -> Path:
    """Top of the git checkout (or worktree) containing path."""
    return Path(_git(path, "rev-parse", "--show-toplevel"))


def has_uncommitted_changes(checkout: Path) -> bool:
    """True if tracked files differ from HEAD; those changes are not built."""
    return _git(checkout, "status", "--porcelain", "--untracked-files=no") != ""


def _fetch_local_ref(source_dir: Path, checkout: Path, ref: str) -> str:
    """Fetch ref from a local checkout into the suite's clone; return its commit."""
    local_name = f"refs/nightly-local/{ref}"
    _git(source_dir, "fetch", "--quiet", "--no-tags", str(checkout), f"+{ref}:{local_name}")
    return _git(source_dir, "rev-parse", f"{local_name}^{{commit}}")


def _resolve_ref(source_dir: Path, ref: str) -> str:
    """Commit of origin/<ref> if that branch exists, else of ref itself."""
    try:
        return _git(source_dir, "rev-parse", "--verify", "--quiet", f"origin/{ref}^{{commit}}")
    except BuildError:
        pass
    try:
        return _git(source_dir, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
    except BuildError as error:
        raise BuildError(f"ref {ref!r} is neither a branch on origin nor a commit") from error


def build_commit(
    state_dir: Path, source_dir: Path, label: str, commit: str, log_path: Path, timeout: int
) -> Build:
    """Build commit unless its binaries are already cached, and return them."""
    binary_dir = state_dir / "builds" / commit
    build = Build(label, commit, binary_dir)
    if all((binary_dir / name).exists() for name in BINARY_NAMES):
        log_path.write_text(f"{label} {commit}: cached in {binary_dir}\n")
        return build
    _git(source_dir, "checkout", "--quiet", "--force", "--detach", commit)
    target_dir = state_dir / "target"
    command = [
        "cargo",
        "build",
        "--release",
        "--locked",
        "-p",
        "p2poolv2_node",
        "--bin",
        "p2poolv2",
        "--bin",
        "verify_chain",
        "--features",
        "debug-tools",
        "--target-dir",
        str(target_dir),
    ]
    with log_path.open("w") as log_file:
        log_file.write(f"{label} {commit}: {' '.join(command)}\n")
        log_file.flush()
        try:
            completed = subprocess.run(
                command,
                cwd=source_dir,
                stdout=log_file,
                stderr=subprocess.STDOUT,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise BuildError(f"{label} build timed out after {timeout}s") from error
        except OSError as error:
            raise BuildError(f"{label} build could not start: {error}") from error
    if completed.returncode != 0:
        raise BuildError(f"{label} build failed with exit {completed.returncode}; see {log_path}")
    _install_binaries(target_dir / "release", binary_dir)
    return build


def _install_binaries(release_dir: Path, binary_dir: Path) -> None:
    """Copy into a temp dir, then rename, so a half copy is never cached."""
    partial_dir = binary_dir.with_name(binary_dir.name + ".partial")
    shutil.rmtree(partial_dir, ignore_errors=True)
    partial_dir.mkdir(parents=True)
    for name in BINARY_NAMES:
        shutil.copy2(release_dir / name, partial_dir / name)
    shutil.rmtree(binary_dir, ignore_errors=True)
    partial_dir.rename(binary_dir)
