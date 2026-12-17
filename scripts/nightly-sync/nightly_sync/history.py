"""Run history: one JSON file in the state dir, one record per sync run.

Every night appends a record for each kind (release, main, upgrade),
or a single infra record when the run could not start. The trend
checks in stats.py read it back.
"""

import json
import os
from pathlib import Path
from typing import Any

from nightly_sync.preflight import CheckResult
from nightly_sync.sync import SyncResult

HISTORY_NAME = "history.json"
INFRA = "infra"
INFRA_FAILURE = "infra_failure"

# SyncResult fields kept in history; the rest stay in result.json
RECORDED_FIELDS = (
    "kind",
    "label",
    "commit",
    "verdict",
    "failures",
    "synced_seconds",
    "first_peer_seconds",
    "headers_caught_up_seconds",
    "start_height",
    "final_height",
    "shares_synced",
    "shares_per_second",
    "max_peer_count",
    "max_rss_kilobytes",
    "cpu_user_seconds",
    "cpu_system_seconds",
    "store_bytes",
    "log_error_count",
    "log_dial_failure_count",
    "log_panic_count",
    "migrated_to_versions",
    "verify_chain_exit",
)


def bitcoind_version(preflight_results: list[CheckResult]) -> str | None:
    """The bitcoind build preflight recorded, if it got that far."""
    versions = [result.detail for result in preflight_results if result.name == "bitcoind_version"]
    return versions[0] if versions else None


def sync_record(
    run: str, finished_at: str, result: SyncResult, bitcoind: str | None, track: str
) -> dict[str, Any]:
    """History record for one sync run. track is "main" for the scheduled
    nightly and "branch" for --ref and --local runs."""
    record: dict[str, Any] = {
        "run": run,
        "finished_at": finished_at,
        "track": track,
        "bitcoind": bitcoind,
    }
    record.update({name: getattr(result, name) for name in RECORDED_FIELDS})
    return record


def infra_record(
    run: str, finished_at: str, failures: list[str], track: str
) -> dict[str, Any]:
    """History record for a night that never reached the syncs, so gaps
    in the trend are explained."""
    return {
        "run": run,
        "finished_at": finished_at,
        "track": track,
        "kind": INFRA,
        "label": "",
        "commit": "",
        "verdict": INFRA_FAILURE,
        "failures": failures,
    }


def load_history(state_dir: Path) -> list[dict[str, Any]]:
    path = state_dir / HISTORY_NAME
    if not path.exists():
        return []
    return json.loads(path.read_text())


def append_history(state_dir: Path, records: list[dict[str, Any]]) -> None:
    """Append records, writing a temp file and renaming it so a crash
    never leaves a half-written history."""
    history = load_history(state_dir)
    history.extend(records)
    path = state_dir / HISTORY_NAME
    partial = path.with_name(HISTORY_NAME + ".partial")
    partial.write_text(json.dumps(history, indent=1) + "\n")
    os.replace(partial, path)
