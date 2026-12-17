"""Turn tonight's records plus history into findings for the alert step.

Findings, by severity:

- critical: a run diverged from the reference chain (possible split).
- alert: a run failed, the infrastructure failed, or a performance
  check breached two nights in a row.
- warn: a performance check breached for the first night, or the node
  logged errors other than failed outbound dials.
- info: a kind that failed or breached last night is healthy again.

Performance checks use shares per second, which, unlike wall time,
does not grow as the chain grows:

- trend: below the median minus 3 * MAD of the last TREND_WINDOW
  passing runs of the same kind, once MIN_TREND_RUNS exist;
- main vs release: main more than MAIN_SLOWDOWN_LIMIT slower than the
  same night's release, the primary signal, since both meet the same
  public peers.

Only runs of main itself build main's baseline; --ref and --local runs
are recorded and checked against it but never become part of it.
"""

import statistics
from dataclasses import asdict, dataclass
from typing import Any

from nightly_sync.history import INFRA
from nightly_sync.sync import DIVERGED, PASS

CRITICAL = "critical"
ALERT = "alert"
WARN = "warn"
INFO = "info"

TREND_WINDOW = 14
MIN_TREND_RUNS = 7
MAD_MULTIPLIER = 3
MAIN_SLOWDOWN_LIMIT = 0.25
MAIN_LABEL = "main"
RELEASE = "release"
MAIN = "main"
TREND_KINDS = (RELEASE, MAIN)
# Not failures: an upgrade skipped because the release run failed is
# already reported through that failure
NOT_FAILED = (PASS, "skipped")


@dataclass(frozen=True)
class Finding:
    severity: str
    kind: str
    label: str
    check: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


def trend_threshold(baseline: list[float]) -> float | None:
    """Median minus 3 * MAD of the baseline, or None with too few runs."""
    if len(baseline) < MIN_TREND_RUNS:
        return None
    median = statistics.median(baseline)
    mad = statistics.median([abs(value - median) for value in baseline])
    return median - MAD_MULTIPLIER * mad


def is_baseline_record(record: dict[str, Any], kind: str) -> bool:
    """A passing run of kind that may set the trend baseline."""
    return (
        record.get("kind") == kind
        and record.get("verdict") == PASS
        and record.get("shares_per_second") is not None
        and (kind == RELEASE or record.get("label") == MAIN_LABEL)
    )


def baseline_before(history: list[dict[str, Any]], kind: str) -> list[float]:
    """Shares per second of the last TREND_WINDOW baseline runs in history."""
    values = [
        record["shares_per_second"] for record in history if is_baseline_record(record, kind)
    ]
    return values[-TREND_WINDOW:]


def trend_breached(record: dict[str, Any], history_before: list[dict[str, Any]]) -> bool:
    """True if record's rate is below the trend threshold of the runs before it."""
    rate = record.get("shares_per_second")
    threshold = trend_threshold(baseline_before(history_before, record["kind"]))
    return rate is not None and threshold is not None and rate < threshold


def main_slower_than_release(release: dict[str, Any], main: dict[str, Any]) -> bool:
    """True if main's rate is more than MAIN_SLOWDOWN_LIMIT below release's."""
    release_rate = release.get("shares_per_second")
    main_rate = main.get("shares_per_second")
    if not release_rate or main_rate is None:
        return False
    return main_rate < release_rate * (1 - MAIN_SLOWDOWN_LIMIT)


def previous_record(
    history: list[dict[str, Any]], kind: str, label: str
) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """Last history record of kind and label, and the history before it."""
    indexes = [
        index
        for index, record in enumerate(history)
        if record.get("kind") == kind and record.get("label") == label
    ]
    if not indexes:
        return None, []
    last = indexes[-1]
    return history[last], history[:last]


def records_of_run(history: list[dict[str, Any]], run: str) -> dict[str, dict[str, Any]]:
    """Records of one earlier run, by kind."""
    return {record["kind"]: record for record in history if record.get("run") == run}


def _failure_findings(record: dict[str, Any]) -> list[Finding]:
    verdict = record["verdict"]
    if verdict in NOT_FAILED:
        return []
    severity = CRITICAL if verdict == DIVERGED else ALERT
    detail = "; ".join(record.get("failures") or [verdict])
    return [Finding(severity, record["kind"], record.get("label", ""), verdict, detail)]


def _log_error_findings(record: dict[str, Any]) -> list[Finding]:
    count = record.get("log_error_count") or 0
    if count == 0:
        return []
    return [
        Finding(
            WARN,
            record["kind"],
            record["label"],
            "log_errors",
            f"{count} ERROR lines besides failed outbound dials; see node.log",
        )
    ]


def _repeat_severity(breached_last_night: bool) -> str:
    """Two nights in a row is an alert, the first night only a warning."""
    return ALERT if breached_last_night else WARN


def _trend_findings(record: dict[str, Any], history: list[dict[str, Any]]) -> list[Finding]:
    if record["kind"] not in TREND_KINDS or not trend_breached(record, history):
        return []
    previous, before_previous = previous_record(history, record["kind"], record["label"])
    breached_last_night = previous is not None and trend_breached(previous, before_previous)
    baseline = baseline_before(history, record["kind"])
    return [
        Finding(
            _repeat_severity(breached_last_night),
            record["kind"],
            record["label"],
            "trend",
            f"{record['shares_per_second']} shares/s below "
            f"{trend_threshold(baseline):.1f} (median - 3 MAD of last {len(baseline)} runs)",
        )
    ]


def _main_vs_release_findings(
    tonight: dict[str, dict[str, Any]], history: list[dict[str, Any]]
) -> list[Finding]:
    release = tonight.get(RELEASE)
    main = tonight.get(MAIN)
    if release is None or main is None or not main_slower_than_release(release, main):
        return []
    previous_main, _ = previous_record(history, MAIN, main["label"])
    breached_last_night = False
    if previous_main is not None:
        last_night = records_of_run(history, previous_main["run"])
        breached_last_night = RELEASE in last_night and main_slower_than_release(
            last_night[RELEASE], previous_main
        )
    return [
        Finding(
            _repeat_severity(breached_last_night),
            MAIN,
            main["label"],
            "main_vs_release",
            f"main {main['shares_per_second']} shares/s vs release "
            f"{release['shares_per_second']} shares/s, more than "
            f"{MAIN_SLOWDOWN_LIMIT:.0%} slower",
        )
    ]


def _recovery_findings(record: dict[str, Any], history: list[dict[str, Any]]) -> list[Finding]:
    """Info when a kind is healthy again after a failure or breach."""
    if record["verdict"] != PASS:
        return []
    previous, before_previous = previous_record(history, record["kind"], record["label"])
    if previous is None:
        return []
    failed_last_night = previous["verdict"] not in NOT_FAILED
    breached_last_night = record["kind"] in TREND_KINDS and trend_breached(
        previous, before_previous
    )
    if not (failed_last_night or breached_last_night) or trend_breached(record, history):
        return []
    return [
        Finding(
            INFO,
            record["kind"],
            record["label"],
            "recovered",
            f"passing again after {previous['verdict']} in run {previous['run']}",
        )
    ]


def _infra_findings(tonight: list[dict[str, Any]]) -> list[Finding]:
    return [
        Finding(ALERT, INFRA, "", "infra", "; ".join(record.get("failures") or []))
        for record in tonight
        if record["kind"] == INFRA
    ]


def evaluate(tonight: list[dict[str, Any]], history: list[dict[str, Any]]) -> list[Finding]:
    """Findings for tonight's records against the history before them,
    most severe first."""
    sync_records = [record for record in tonight if record["kind"] != INFRA]
    by_kind = {record["kind"]: record for record in sync_records}
    findings = [
        *_infra_findings(tonight),
        *[finding for record in sync_records for finding in _failure_findings(record)],
        *[finding for record in sync_records for finding in _log_error_findings(record)],
        *[finding for record in sync_records for finding in _trend_findings(record, history)],
        *_main_vs_release_findings(by_kind, history),
        *[finding for record in sync_records for finding in _recovery_findings(record, history)],
    ]
    severity_order = (CRITICAL, ALERT, WARN, INFO)
    return sorted(findings, key=lambda finding: severity_order.index(finding.severity))
