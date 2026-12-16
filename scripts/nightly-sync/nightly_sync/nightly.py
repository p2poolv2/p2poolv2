"""One nightly run: preflight, build, then the release, main and upgrade syncs.

Order matters: the upgrade run starts main on the store the release run
just synced, so it exercises the store migrations main adds and only
has to catch up the shares mined since, not sync from scratch.

Results go to <run dir>/<kind>/result.json and <run dir>/summary.json.
"""

import json
import shutil
import time
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from nightly_sync.build import (
    Build,
    BuildError,
    build_commit,
    has_uncommitted_changes,
    resolve_targets,
    update_source,
)
from nightly_sync.node_config import blocked_addresses, host_addresses
from nightly_sync.preflight import (
    CheckResult,
    format_results,
    preflight_failed,
    run_preflight,
    write_results,
)
from nightly_sync.settings import Settings
from nightly_sync.sync import PASS, SyncResult, run_sync

EXIT_OK = 0
EXIT_REGRESSION = 1
EXIT_INFRA_FAILURE = 2

BUILD_FAILED = "build_failed"
SKIPPED = "skipped"
STORE_NAME = "store.db"
DAY_SECONDS = 86400


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def prune_old_runs(runs_dir: Path, current_run: Path, keep_days: int) -> None:
    """Delete stores of earlier runs, and whole runs older than keep_days.

    Stores are large and only useful the night they were made; logs and
    results stay for the history.
    """
    cutoff = time.time() - keep_days * DAY_SECONDS
    earlier_runs = [path for path in runs_dir.iterdir() if path.is_dir() and path != current_run]
    for run in earlier_runs:
        if run.stat().st_mtime < cutoff:
            shutil.rmtree(run, ignore_errors=True)
        else:
            for store in run.glob(f"*/{STORE_NAME}"):
                shutil.rmtree(store, ignore_errors=True)


def _build_or_fail(
    settings: Settings, source_dir: Path, kind: str, target: tuple[str, str], run_dir: Path
) -> tuple[Build | None, SyncResult | None]:
    """Return the build, or a failed result to record in its place."""
    label, commit = target
    try:
        build = build_commit(
            settings.state_dir,
            source_dir,
            label,
            commit,
            run_dir / f"build-{kind}.log",
            settings.build_timeout_seconds,
        )
    except BuildError as error:
        failed = SyncResult(kind=kind, label=label, commit=commit, started_at=_now())
        failed.fail(BUILD_FAILED, str(error))
        return None, failed
    return build, None


def _skipped(kind: str, build: Build | None, reason: str) -> SyncResult:
    skipped = SyncResult(
        kind=kind,
        label=build.label if build else "",
        commit=build.commit if build else "",
        started_at=_now(),
    )
    skipped.verdict = SKIPPED
    skipped.failures.append(f"{SKIPPED}: {reason}")
    return skipped


def _run_or_record(
    kind: str,
    build: Build | None,
    build_failure: SyncResult | None,
    settings: Settings,
    run_dir: Path,
    blocked_ips: list[str],
) -> SyncResult:
    if build is None:
        return build_failure  # type: ignore[return-value]
    kind_dir = run_dir / kind
    return run_sync(kind, build, settings, kind_dir, kind_dir / STORE_NAME, blocked_ips)


def _upgrade(
    release_result: SyncResult,
    main_build: Build | None,
    settings: Settings,
    run_dir: Path,
    blocked_ips: list[str],
) -> SyncResult:
    """Start main on the release run's store, if that run left a good one."""
    release_store = run_dir / "release" / STORE_NAME
    if main_build is None:
        return _skipped("upgrade", main_build, "main did not build")
    if release_result.verdict != PASS or not release_store.exists():
        return _skipped("upgrade", main_build, "release run did not pass")
    return run_sync("upgrade", main_build, settings, run_dir / "upgrade", release_store, blocked_ips)


def format_summary(results: list[SyncResult]) -> str:
    return "\n".join(
        f"{result.kind:8} {result.label:10} {result.commit[:12]:12} {result.verdict:20} "
        f"synced {result.synced_seconds}s {result.shares_per_second} shares/s"
        for result in results
    )


def preflight_step(settings: Settings, run_dir: Path) -> list[CheckResult] | None:
    """Run preflight, save and print it; None when it failed."""
    results = run_preflight(settings)
    write_results(results, run_dir / "preflight.json")
    print(format_results(results), flush=True)
    if preflight_failed(results):
        print("preflight failed: infrastructure problem, not a regression")
        return None
    return results


def run_nightly(
    settings: Settings, run_dir: Path, head_ref: str, local_checkout: Path | None
) -> int:
    """Run the whole suite and return the process exit code.

    head_ref is what the main and upgrade runs build: main for the
    nightly, or a branch to check by hand before it merges. Its name is
    the label in each result, so history can tell the two apart. With
    local_checkout, head_ref comes from that checkout, unpushed commits
    included, and is labelled local:<ref>.
    """
    preflight_results = preflight_step(settings, run_dir)
    if preflight_results is None:
        return EXIT_INFRA_FAILURE
    prune_old_runs(run_dir.parent, run_dir, settings.keep_run_days)
    try:
        source_dir = update_source(settings.state_dir, settings.source_repo)
        release_target, main_target = resolve_targets(source_dir, head_ref, local_checkout)
    except BuildError as error:
        print(f"fetching source failed: {error}")
        return EXIT_INFRA_FAILURE
    if local_checkout is not None and has_uncommitted_changes(local_checkout):
        print(f"warning: {local_checkout} has uncommitted changes; only commits are built")
    print(
        f"release {release_target[0]} {release_target[1]}, "
        f"main run on {main_target[0]} {main_target[1]}",
        flush=True,
    )
    release_build, release_failure = _build_or_fail(
        settings, source_dir, "release", release_target, run_dir
    )
    main_build, main_failure = _build_or_fail(settings, source_dir, "main", main_target, run_dir)
    blocked_ips = blocked_addresses(host_addresses(), settings.extra_blocked_ips)
    release_result = _run_or_record(
        "release", release_build, release_failure, settings, run_dir, blocked_ips
    )
    print(format_summary([release_result]), flush=True)
    main_result = _run_or_record("main", main_build, main_failure, settings, run_dir, blocked_ips)
    print(format_summary([main_result]), flush=True)
    upgrade_result = _upgrade(release_result, main_build, settings, run_dir, blocked_ips)
    print(format_summary([upgrade_result]), flush=True)
    results = [release_result, main_result, upgrade_result]
    summary = {
        "run": run_dir.name,
        "finished_at": _now(),
        "preflight": [result.to_dict() for result in preflight_results],
        "results": [asdict(result) for result in results],
    }
    (run_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    regressions = [result for result in results if result.verdict not in (PASS, SKIPPED)]
    return EXIT_REGRESSION if regressions else EXIT_OK
