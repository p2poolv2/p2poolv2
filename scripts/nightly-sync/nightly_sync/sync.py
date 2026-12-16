"""Run one node until it catches up with the reference node, then judge it.

The node has no "sync done" signal (is_current() needs a recent tip,
which a quiet testnet5 share chain may not have), so a run is done when
the local confirmed tip equals the reference tip from this poll or the
previous one (the reference moves about every 10s), and the local
candidate tip equals the local confirmed tip.
"""

import csv
import json
import os
import signal
import subprocess
import time
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from nightly_sync.build import Build
from nightly_sync.clients import ClientError, get_json
from nightly_sync.logscan import scan_log
from nightly_sync.node_config import NodePaths, write_config
from nightly_sync.settings import Settings

SHUTDOWN_GRACE_SECONDS = 120
VERIFY_CHAIN_TIMEOUT_SECONDS = 1800
TIMELINE_COLUMNS = (
    "elapsed_seconds",
    "local_height",
    "local_candidate_height",
    "reference_height",
    "peer_count",
)

# Verdicts, first failure wins
PASS = "pass"
CRASHED = "crashed"
TIMEOUT = "timeout"
DIVERGED = "diverged"
SHUTDOWN_HUNG = "shutdown_hung"
BAD_EXIT = "bad_exit"
PANIC = "panic"
NOT_ISOLATED = "not_isolated"
VERIFY_CHAIN_FAILED = "verify_chain_failed"


@dataclass
class SyncProgress:
    """What the polls have seen so far; seconds are since node start."""

    start_height: int | None = None
    first_peer_seconds: float | None = None
    headers_caught_up_seconds: float | None = None
    synced_seconds: float | None = None
    last_local: dict[str, Any] | None = None
    last_reference_height: int | None = None
    reference_tips: list[str] = field(default_factory=list)
    max_peer_count: int = 0
    local_peer_seen: bool = False


@dataclass
class Poll:
    elapsed_seconds: float
    local: dict[str, Any] | None
    reference: dict[str, Any] | None
    peer_ips: list[str] | None


def is_synced(local: dict[str, Any], reference_tips: list[str]) -> bool:
    """Local confirmed tip is a recent reference tip and candidate matches it."""
    local_tip = local.get("chain_tip_blockhash")
    return (
        local_tip is not None
        and local_tip in reference_tips
        and local.get("top_candidate_blockhash") == local_tip
    )


def observe(progress: SyncProgress, poll: Poll, blocked_ips: set[str]) -> None:
    """Fold one poll into progress, marking each phase the first time it is reached."""
    if poll.reference is not None and poll.reference.get("chain_tip_blockhash"):
        # Keep this poll's and the previous poll's reference tips
        progress.reference_tips = [
            *progress.reference_tips[-1:],
            poll.reference["chain_tip_blockhash"],
        ]
        progress.last_reference_height = poll.reference.get("chain_tip_height")
    if poll.peer_ips is not None:
        progress.max_peer_count = max(progress.max_peer_count, len(poll.peer_ips))
        progress.local_peer_seen |= any(ip in blocked_ips for ip in poll.peer_ips)
        if poll.peer_ips and progress.first_peer_seconds is None:
            progress.first_peer_seconds = poll.elapsed_seconds
    if poll.local is None:
        return
    progress.last_local = poll.local
    if progress.start_height is None:
        progress.start_height = poll.local.get("chain_tip_height") or 0
    candidate_height = poll.local.get("top_candidate_height") or 0
    reference_height = progress.last_reference_height
    if (
        progress.headers_caught_up_seconds is None
        and reference_height is not None
        and candidate_height >= reference_height
    ):
        progress.headers_caught_up_seconds = poll.elapsed_seconds
    if progress.synced_seconds is None and is_synced(poll.local, progress.reference_tips):
        progress.synced_seconds = poll.elapsed_seconds


def unsynced_verdict(progress: SyncProgress) -> str:
    """Name a run that hit the timeout: diverged if it reached the reference
    height on another tip, otherwise just too slow."""
    local_height = (progress.last_local or {}).get("chain_tip_height") or 0
    reference_height = progress.last_reference_height
    if reference_height is not None and local_height >= reference_height:
        return DIVERGED
    return TIMEOUT


@dataclass
class SyncResult:
    kind: str
    label: str
    commit: str
    started_at: str
    verdict: str = PASS
    failures: list[str] = field(default_factory=list)
    elapsed_seconds: float = 0.0
    first_peer_seconds: float | None = None
    headers_caught_up_seconds: float | None = None
    synced_seconds: float | None = None
    start_height: int | None = None
    final_height: int | None = None
    final_tip: str | None = None
    shares_synced: int | None = None
    shares_per_second: float | None = None
    max_peer_count: int = 0
    exit_status: int | None = None
    max_rss_kilobytes: int | None = None
    cpu_user_seconds: float | None = None
    cpu_system_seconds: float | None = None
    store_bytes: int | None = None
    log_error_count: int = 0
    log_dial_failure_count: int = 0
    log_panic_count: int = 0
    log_sample_errors: list[str] = field(default_factory=list)
    migrated_to_versions: list[int] = field(default_factory=list)
    verify_chain_exit: int | None = None

    def fail(self, verdict: str, detail: str) -> None:
        if self.verdict == PASS:
            self.verdict = verdict
        self.failures.append(f"{verdict}: {detail}")


def _write_timeline_row(writer: Any, poll: Poll, progress: SyncProgress) -> None:
    """Heights and peer count only: the timeline never records peer IPs."""
    local = poll.local or {}
    writer.writerow(
        (
            poll.elapsed_seconds,
            local.get("chain_tip_height"),
            local.get("top_candidate_height"),
            progress.last_reference_height,
            None if poll.peer_ips is None else len(poll.peer_ips),
        )
    )


def _poll(settings: Settings, elapsed_seconds: float) -> Poll:
    local_api = f"http://127.0.0.1:{settings.api_port}"

    def fetch(url: str) -> Any:
        try:
            return get_json(url)
        except ClientError:
            # The local API is down while the node starts; the reference
            # may blip. Either way this poll just has no data.
            return None

    peers = fetch(f"{local_api}/peers")
    return Poll(
        elapsed_seconds=elapsed_seconds,
        local=fetch(f"{local_api}/chain_info"),
        reference=fetch(f"{settings.reference_url}/chain_info"),
        peer_ips=None if peers is None else [peer.get("ip") for peer in peers],
    )


def _reap(pid: int, blocking: bool) -> tuple[int, Any] | None:
    """Return (wait status, rusage) once the process has exited."""
    reaped_pid, status, usage = os.wait4(pid, 0 if blocking else os.WNOHANG)
    if reaped_pid == 0:
        return None
    return status, usage


def _stop(process: subprocess.Popen[bytes]) -> tuple[tuple[int, Any], bool]:
    """SIGTERM, wait for a clean shutdown, SIGKILL after the grace period.

    Returns the reaped (status, rusage) and whether SIGKILL was needed.
    """
    process.send_signal(signal.SIGTERM)
    deadline = time.monotonic() + SHUTDOWN_GRACE_SECONDS
    reaped = _reap(process.pid, blocking=False)
    while reaped is None and time.monotonic() < deadline:
        time.sleep(1)
        reaped = _reap(process.pid, blocking=False)
    if reaped is not None:
        return reaped, False
    process.kill()
    return _reap(process.pid, blocking=True), True  # type: ignore[return-value]


def _directory_bytes(path: Path) -> int:
    return sum(entry.stat().st_size for entry in path.rglob("*") if entry.is_file())


def _verify_chain(build: Build, store: Path, log_path: Path) -> int:
    with log_path.open("w") as log_file:
        try:
            completed = subprocess.run(
                [str(build.verify_chain_binary), str(store)],
                stdout=log_file,
                stderr=subprocess.STDOUT,
                timeout=VERIFY_CHAIN_TIMEOUT_SECONDS,
                check=False,
            )
        except subprocess.TimeoutExpired:
            log_file.write(f"verify_chain timed out after {VERIFY_CHAIN_TIMEOUT_SECONDS}s\n")
            return -1
    return completed.returncode


def _record_usage(result: SyncResult, status: int, usage: Any) -> None:
    result.exit_status = os.waitstatus_to_exitcode(status)
    result.max_rss_kilobytes = usage.ru_maxrss
    result.cpu_user_seconds = round(usage.ru_utime, 1)
    result.cpu_system_seconds = round(usage.ru_stime, 1)


def _record_progress(result: SyncResult, progress: SyncProgress) -> None:
    result.first_peer_seconds = progress.first_peer_seconds
    result.headers_caught_up_seconds = progress.headers_caught_up_seconds
    result.synced_seconds = progress.synced_seconds
    result.start_height = progress.start_height
    result.max_peer_count = progress.max_peer_count
    last_local = progress.last_local or {}
    result.final_height = last_local.get("chain_tip_height")
    result.final_tip = last_local.get("chain_tip_blockhash")
    if result.final_height is not None and result.start_height is not None:
        result.shares_synced = result.final_height - result.start_height
    if result.shares_synced and progress.synced_seconds:
        result.shares_per_second = round(result.shares_synced / progress.synced_seconds, 1)


def run_sync(
    kind: str,
    build: Build,
    settings: Settings,
    run_dir: Path,
    store: Path,
    blocked_ips: list[str],
) -> SyncResult:
    """Sync one node on store (fresh or existing), stop it, verify the store.

    Writes config.toml, node.log, timeline.csv, verify_chain.log and
    result.json into run_dir.
    """
    run_dir.mkdir(parents=True, exist_ok=True)
    paths = NodePaths(store=store, stats=run_dir / "stats", config=run_dir / "config.toml")
    write_config(settings, paths, blocked_ips)
    result = SyncResult(
        kind=kind,
        label=build.label,
        commit=build.commit,
        started_at=datetime.now(UTC).isoformat(timespec="seconds"),
    )
    progress = SyncProgress()
    blocked_set = set(blocked_ips)
    node_log = run_dir / "node.log"
    started = time.monotonic()
    deadline = started + settings.sync_timeout_seconds
    with node_log.open("w") as log_file, (run_dir / "timeline.csv").open("w") as timeline:
        writer = csv.writer(timeline)
        writer.writerow(TIMELINE_COLUMNS)
        process = subprocess.Popen(
            [str(build.node_binary), "--config", str(paths.config)],
            cwd=run_dir,
            stdout=log_file,
            stderr=subprocess.STDOUT,
            env={**os.environ, "NO_COLOR": "1"},
        )
        reaped = None
        try:
            while (
                reaped is None
                and progress.synced_seconds is None
                and time.monotonic() < deadline
            ):
                time.sleep(settings.poll_interval_seconds)
                reaped = _reap(process.pid, blocking=False)
                poll = _poll(settings, round(time.monotonic() - started, 1))
                observe(progress, poll, blocked_set)
                _write_timeline_row(writer, poll, progress)
                timeline.flush()
            if reaped is None:
                reaped, killed = _stop(process)
                if killed:
                    result.fail(SHUTDOWN_HUNG, f"no exit {SHUTDOWN_GRACE_SECONDS}s after SIGTERM")
            else:
                result.fail(CRASHED, "node exited before it synced")
        finally:
            # The runner itself is being stopped: never leave a node behind
            if reaped is None:
                process.kill()
                process.wait()
        # wait4 reaped it; tell Popen so it does not wait again
        process.returncode = os.waitstatus_to_exitcode(reaped[0])
    result.elapsed_seconds = round(time.monotonic() - started, 1)
    _record_usage(result, *reaped)
    _record_progress(result, progress)
    _judge(result, progress, build, store, run_dir)
    (run_dir / "result.json").write_text(json.dumps(asdict(result), indent=2) + "\n")
    return result


def _judge(
    result: SyncResult, progress: SyncProgress, build: Build, store: Path, run_dir: Path
) -> None:
    """Apply every failure check to a finished run, in verdict order."""
    if progress.synced_seconds is None and result.verdict != CRASHED:
        result.fail(unsynced_verdict(progress), "did not reach the reference tip in time")
    if result.verdict not in (CRASHED, SHUTDOWN_HUNG) and result.exit_status != 0:
        result.fail(BAD_EXIT, f"exit status {result.exit_status} after SIGTERM")
    log_summary = scan_log(run_dir / "node.log")
    result.log_error_count = log_summary.error_count
    result.log_dial_failure_count = log_summary.dial_failure_count
    result.log_panic_count = log_summary.panic_count
    result.log_sample_errors = log_summary.sample_errors
    result.migrated_to_versions = log_summary.migrated_to_versions
    if log_summary.panic_count:
        result.fail(PANIC, f"{log_summary.panic_count} panics in node.log")
    if progress.local_peer_seen:
        result.fail(NOT_ISOLATED, "connected to a peer on this host; timings not comparable")
    if store.exists():
        result.store_bytes = _directory_bytes(store)
        result.verify_chain_exit = _verify_chain(build, store, run_dir / "verify_chain.log")
        if result.verify_chain_exit != 0:
            result.fail(VERIFY_CHAIN_FAILED, f"exit {result.verify_chain_exit}")
