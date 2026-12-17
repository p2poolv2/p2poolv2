"""Push a night's results to a Prometheus Pushgateway for Grafana.

Prometheus scrapes the gateway (with honor_labels, so the pushed job and
grouping labels survive). The gateway may sit behind nginx with basic
auth on another host; only PUT to this job's paths is needed.

One group per kind (release, main, upgrade, infra, findings) and track:
"main" for the scheduled nightly, "branch" for --ref and --local runs,
so a branch check never overwrites main's numbers. Each push replaces
its group whole, so series of an older ref or commit disappear instead
of lingering as stale values.

history.json stays the long-term record; Prometheus keeps what its
retention allows.
"""

import base64
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from nightly_sync.history import INFRA
from nightly_sync.settings import Settings
from nightly_sync.stats import TREND_KINDS, Finding, baseline_before, trend_threshold
from nightly_sync.sync import PASS

JOB = "p2poolv2_nightly"
PREFIX = "p2poolv2_nightly_"
FINDINGS = "findings"
MAIN_TRACK = "main"
BRANCH_TRACK = "branch"
SYNC_KINDS = ("release", "main", "upgrade")
REQUEST_TIMEOUT_SECONDS = 15
CONTENT_TYPE = "text/plain; version=0.0.4"
KILOBYTE = 1024


class PushError(Exception):
    """The gateway refused or could not be reached."""


@dataclass(frozen=True)
class Sample:
    name: str
    value: float
    labels: dict[str, str] = field(default_factory=dict)


def record_track(record: dict[str, Any]) -> str:
    """Track of a history record; records from before tracks were kept
    are main if labelled main."""
    return record.get("track") or (MAIN_TRACK if record.get("label") == "main" else BRANCH_TRACK)


def epoch_seconds(timestamp: str) -> float:
    return datetime.fromisoformat(timestamp).timestamp()


def escape_label_value(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def render(samples: list[Sample]) -> str:
    """Prometheus text exposition: one TYPE line per name, then its samples."""
    lines: list[str] = []
    typed: set[str] = set()
    for sample in samples:
        name = PREFIX + sample.name
        if name not in typed:
            lines.append(f"# TYPE {name} gauge")
            typed.add(name)
        label_text = ",".join(
            f'{key}="{escape_label_value(value)}"' for key, value in sample.labels.items()
        )
        lines.append(f"{name}{{{label_text}}} {sample.value}" if label_text else f"{name} {sample.value}")
    return "\n".join(lines) + "\n"


def last_success_seconds(history: list[dict[str, Any]], kind: str, track: str) -> float | None:
    """When kind last passed on track, from history including tonight."""
    passes = [
        record["finished_at"]
        for record in history
        if record.get("kind") == kind
        and record_track(record) == track
        and record.get("verdict") == PASS
    ]
    return epoch_seconds(passes[-1]) if passes else None


# Gauges taken straight from a history record: (record field, metric name, scale)
RECORD_GAUGES = (
    ("synced_seconds", "synced_seconds", 1),
    ("first_peer_seconds", "first_peer_seconds", 1),
    ("headers_caught_up_seconds", "headers_caught_up_seconds", 1),
    ("shares_synced", "shares_synced", 1),
    ("shares_per_second", "shares_per_second", 1),
    ("final_height", "final_height", 1),
    ("max_peer_count", "max_peers", 1),
    ("max_rss_kilobytes", "max_rss_bytes", KILOBYTE),
    ("store_bytes", "store_bytes", 1),
    ("log_error_count", "log_error_lines", 1),
    ("log_dial_failure_count", "log_dial_failure_lines", 1),
    ("log_panic_count", "log_panic_lines", 1),
)


def sync_samples(
    record: dict[str, Any], history_before: list[dict[str, Any]], history_after: list[dict[str, Any]]
) -> list[Sample]:
    """Samples for one sync run; fields the run never reached are left out."""
    ref = {"ref": record.get("label") or ""}
    track = record_track(record)
    samples = [
        Sample("run_timestamp_seconds", epoch_seconds(record["finished_at"]), ref),
        Sample("passed", 1 if record["verdict"] == PASS else 0, ref),
        Sample("verdict", 1, {**ref, "verdict": record["verdict"]}),
        Sample("commit", 1, {**ref, "commit": record.get("commit") or ""}),
    ]
    samples.extend(
        Sample(metric, record[field_name] * scale, ref)
        for field_name, metric, scale in RECORD_GAUGES
        if record.get(field_name) is not None
    )
    samples.extend(
        Sample("cpu_seconds", record[field_name], {**ref, "mode": mode})
        for field_name, mode in (("cpu_user_seconds", "user"), ("cpu_system_seconds", "system"))
        if record.get(field_name) is not None
    )
    last_success = last_success_seconds(history_after, record["kind"], track)
    if last_success is not None:
        samples.append(Sample("last_success_timestamp_seconds", last_success, ref))
    if record["kind"] in TREND_KINDS:
        threshold = trend_threshold(baseline_before(history_before, record["kind"]))
        if threshold is not None:
            samples.append(Sample("trend_threshold_shares_per_second", threshold, ref))
    return samples


def infra_samples(records: list[dict[str, Any]]) -> list[Sample]:
    """1 on a night that never reached the syncs, else 0, so it clears."""
    failed = [record for record in records if record["kind"] == INFRA]
    run_seconds = epoch_seconds(records[0]["finished_at"])
    return [
        Sample("infra_failure", 1 if failed else 0),
        Sample("run_timestamp_seconds", run_seconds),
    ]


def finding_samples(findings: list[Finding]) -> list[Sample]:
    """One sample per finding; none on a clean night, which clears the group."""
    return [
        Sample(
            "finding",
            1,
            {"severity": finding.severity, "finding_kind": finding.kind, "check": finding.check},
        )
        for finding in findings
    ]


def group_path(kind: str, track: str) -> str:
    return f"/metrics/job/{JOB}/kind/{kind}/track/{track}"


def push_group(settings: Settings, kind: str, track: str, body: str) -> None:
    """PUT one group, replacing whatever it held."""
    request = urllib.request.Request(
        settings.pushgateway_url + group_path(kind, track),
        data=body.encode(),
        method="PUT",
        headers={"Content-Type": CONTENT_TYPE},
    )
    if settings.pushgateway_user or settings.pushgateway_password:
        credentials = f"{settings.pushgateway_user}:{settings.pushgateway_password}"
        token = base64.b64encode(credentials.encode()).decode()
        request.add_header("Authorization", f"Basic {token}")
    try:
        with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS):
            pass
    except (urllib.error.URLError, OSError) as error:
        raise PushError(f"push {kind}/{track}: {error}") from error


def build_groups(
    records: list[dict[str, Any]],
    findings: list[Finding],
    history_before: list[dict[str, Any]],
    track: str,
) -> dict[str, str]:
    """Exposition text per kind for tonight. Sync kinds that did not run
    tonight (an infra night) are left as they were."""
    history_after = [*history_before, *records]
    groups = {
        record["kind"]: render(sync_samples(record, history_before, history_after))
        for record in records
        if record["kind"] in SYNC_KINDS
    }
    groups[INFRA] = render(infra_samples(records))
    groups[FINDINGS] = render(finding_samples(findings)) if findings else ""
    return groups


def publish(
    settings: Settings,
    records: list[dict[str, Any]],
    findings: list[Finding],
    history_before: list[dict[str, Any]],
    track: str,
) -> list[str]:
    """Push every group; return the errors, empty on success or when no
    gateway is configured."""
    if settings.pushgateway_url == "":
        return []
    errors = []
    for kind, body in build_groups(records, findings, history_before, track).items():
        try:
            push_group(settings, kind, track, body)
        except PushError as error:
            errors.append(str(error))
    return errors
