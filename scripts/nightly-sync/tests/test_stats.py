"""Unit tests for history records and the findings in stats.py.

Run from scripts/nightly-sync: python3 -m unittest discover tests
"""

import tempfile
import unittest
from pathlib import Path
from typing import Any

from nightly_sync.history import (
    append_history,
    bitcoind_version,
    infra_record,
    load_history,
    sync_record,
)
from nightly_sync.preflight import INFO as PREFLIGHT_INFO
from nightly_sync.preflight import PASS as PREFLIGHT_PASS
from nightly_sync.preflight import CheckResult
from nightly_sync.stats import ALERT, CRITICAL, INFO, WARN, evaluate, trend_threshold
from nightly_sync.sync import SyncResult

COMMIT = "15f1a46475ca3fe43e4e6fddcb4c747dd8fc9573"
# Shares per second of 14 earlier passing runs: median 200, MAD 4.5,
# so the trend threshold is 186.5
STEADY_RATES = [190.0, 195.0, 195.0, 198.0, 200.0, 200.0, 200.0,
                200.0, 202.0, 205.0, 205.0, 208.0, 210.0, 196.0]


def record(
    run: str,
    kind: str,
    shares_per_second: float | None,
    verdict: str = "pass",
    label: str = "main",
    log_error_count: int = 0,
) -> dict[str, Any]:
    return {
        "run": run,
        "finished_at": f"{run}-finished",
        "kind": kind,
        "label": label,
        "commit": COMMIT,
        "verdict": verdict,
        "failures": [] if verdict == "pass" else [f"{verdict}: detail"],
        "shares_per_second": shares_per_second,
        "log_error_count": log_error_count,
    }


def steady_history(kind: str, label: str = "main") -> list[dict[str, Any]]:
    """Fourteen earlier nights of one kind at STEADY_RATES."""
    return [
        record(f"2026-11-{night + 1:02d}", kind, rate, label=label)
        for night, rate in enumerate(STEADY_RATES)
    ]


def checks(findings: list) -> list[tuple[str, str, str]]:
    return [(finding.severity, finding.kind, finding.check) for finding in findings]


class TrendThresholdTest(unittest.TestCase):
    def test_too_few_runs_gives_no_threshold(self) -> None:
        self.assertIsNone(trend_threshold([200.0, 201.0, 199.0, 200.0, 202.0, 198.0]))

    def test_threshold_is_median_minus_three_mad(self) -> None:
        self.assertEqual(trend_threshold(STEADY_RATES), 186.5)


class TrendFindingTest(unittest.TestCase):
    def test_rate_inside_trend_has_no_finding(self) -> None:
        tonight = [record("2026-12-16", "main", 190.0)]
        self.assertEqual(evaluate(tonight, steady_history("main")), [])

    def test_first_night_below_trend_warns(self) -> None:
        tonight = [record("2026-12-16", "main", 150.0)]
        self.assertEqual(
            checks(evaluate(tonight, steady_history("main"))), [(WARN, "main", "trend")]
        )

    def test_second_night_below_trend_alerts(self) -> None:
        #* Last night was already below the steady baseline
        history = [*steady_history("main"), record("2026-12-15", "main", 150.0)]
        tonight = [record("2026-12-16", "main", 150.0)]
        self.assertEqual(checks(evaluate(tonight, history)), [(ALERT, "main", "trend")])

    def test_branch_runs_never_form_main_baseline(self) -> None:
        #* Only --ref runs in history: main has no baseline yet
        tonight = [record("2026-12-16", "main", 100.0)]
        history = steady_history("main", label="local:fix-branch")
        self.assertEqual(evaluate(tonight, history), [])

    def test_branch_run_is_checked_against_main_baseline(self) -> None:
        tonight = [record("2026-12-16", "main", 150.0, label="local:fix-branch")]
        self.assertEqual(
            checks(evaluate(tonight, steady_history("main"))), [(WARN, "main", "trend")]
        )


class MainVersusReleaseTest(unittest.TestCase):
    def test_main_within_limit_of_release_has_no_finding(self) -> None:
        tonight = [record("2026-12-16", "release", 200.0), record("2026-12-16", "main", 160.0)]
        self.assertEqual(evaluate(tonight, []), [])

    def test_first_night_main_much_slower_warns(self) -> None:
        tonight = [record("2026-12-16", "release", 200.0), record("2026-12-16", "main", 140.0)]
        self.assertEqual(checks(evaluate(tonight, [])), [(WARN, "main", "main_vs_release")])

    def test_second_night_main_much_slower_alerts(self) -> None:
        history = [record("2026-12-15", "release", 158.0), record("2026-12-15", "main", 107.0)]
        tonight = [record("2026-12-16", "release", 200.0), record("2026-12-16", "main", 140.0)]
        self.assertEqual(checks(evaluate(tonight, history)), [(ALERT, "main", "main_vs_release")])


class FailureFindingTest(unittest.TestCase):
    def test_divergence_is_critical(self) -> None:
        tonight = [record("2026-12-16", "main", None, verdict="diverged")]
        self.assertEqual(checks(evaluate(tonight, [])), [(CRITICAL, "main", "diverged")])

    def test_failed_verify_chain_alerts(self) -> None:
        tonight = [record("2026-12-16", "release", 203.7, verdict="verify_chain_failed")]
        self.assertEqual(
            checks(evaluate(tonight, [])), [(ALERT, "release", "verify_chain_failed")]
        )

    def test_skipped_upgrade_is_not_a_finding(self) -> None:
        tonight = [record("2026-12-16", "upgrade", None, verdict="skipped")]
        self.assertEqual(evaluate(tonight, []), [])

    def test_errors_besides_dial_failures_warn(self) -> None:
        tonight = [record("2026-12-16", "main", 200.0, log_error_count=3)]
        self.assertEqual(checks(evaluate(tonight, [])), [(WARN, "main", "log_errors")])

    def test_infra_night_alerts(self) -> None:
        tonight = [infra_record("2026-12-16", "2026-12-16T02:01:00+00:00", ["port_p2p: taken"], "main")]
        self.assertEqual(checks(evaluate(tonight, [])), [(ALERT, "infra", "infra")])


class RecoveryTest(unittest.TestCase):
    def test_pass_after_failure_is_recovery(self) -> None:
        history = [record("2026-12-15", "main", 107.0, verdict="verify_chain_failed")]
        tonight = [record("2026-12-16", "main", 216.6)]
        self.assertEqual(checks(evaluate(tonight, history)), [(INFO, "main", "recovered")])

    def test_pass_after_pass_is_quiet(self) -> None:
        history = [record("2026-12-15", "main", 200.0)]
        tonight = [record("2026-12-16", "main", 216.6)]
        self.assertEqual(evaluate(tonight, history), [])

    def test_severest_finding_comes_first(self) -> None:
        history = [record("2026-12-15", "main", 107.0, verdict="verify_chain_failed")]
        tonight = [
            record("2026-12-16", "release", 203.7, verdict="verify_chain_failed"),
            record("2026-12-16", "main", 216.6),
        ]
        self.assertEqual(
            checks(evaluate(tonight, history)),
            [(ALERT, "release", "verify_chain_failed"), (INFO, "main", "recovered")],
        )


class HistoryFileTest(unittest.TestCase):
    def test_records_append_across_nights(self) -> None:
        with tempfile.TemporaryDirectory() as state:
            state_dir = Path(state)
            append_history(state_dir, [record("2026-12-15", "main", 107.4)])
            append_history(state_dir, [record("2026-12-16", "main", 216.6)])
            history = load_history(state_dir)
            self.assertEqual([entry["run"] for entry in history], ["2026-12-15", "2026-12-16"])
            self.assertFalse((state_dir / "history.json.partial").exists())

    def test_missing_history_is_empty(self) -> None:
        with tempfile.TemporaryDirectory() as state:
            self.assertEqual(load_history(Path(state)), [])

    def test_sync_record_keeps_rates_and_dial_failures(self) -> None:
        result = SyncResult(
            kind="main",
            label="main",
            commit=COMMIT,
            started_at="2026-12-16T01:00:00+00:00",
            synced_seconds=1295.8,
            shares_per_second=216.6,
            log_dial_failure_count=133,
        )
        entry = sync_record("20261216T010000Z", "2026-12-16T02:00:00+00:00", result, None, "main")
        self.assertEqual(entry["shares_per_second"], 216.6)
        self.assertEqual(entry["log_dial_failure_count"], 133)
        self.assertNotIn("log_sample_errors", entry)

    def test_bitcoind_version_from_preflight(self) -> None:
        results = [
            CheckResult("bitcoind_genesis", PREFLIGHT_PASS, "testnet5 genesis"),
            CheckResult("bitcoind_version", PREFLIGHT_INFO, "/Satoshi:32.1.0/ (320100)"),
        ]
        self.assertEqual(bitcoind_version(results), "/Satoshi:32.1.0/ (320100)")


if __name__ == "__main__":
    unittest.main()
