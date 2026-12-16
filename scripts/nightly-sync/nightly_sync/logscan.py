"""Scan a node log for errors, panics and store migrations."""

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

ERROR_PATTERN = re.compile(r"\sERROR\s")
PANIC_PATTERN = re.compile(r"panicked at")
# Failed outbound dials to unreachable peers learned from the DHT: normal
# churn on a public network, counted apart from other errors
DIAL_FAILURE_PATTERN = re.compile(r"Failed to connect to peer")
MIGRATION_PATTERN = re.compile(r"Store migrated to schema version (\d+)")
IPV4_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# Lines kept in results, which may be sent to the alert room
SAMPLE_LINE_LIMIT = 5


@dataclass
class LogSummary:
    error_count: int = 0
    dial_failure_count: int = 0
    panic_count: int = 0
    migrated_to_versions: list[int] = field(default_factory=list)
    sample_errors: list[str] = field(default_factory=list)


def redact_addresses(line: str) -> str:
    """Hide peer IPv4 addresses; results must not carry peer IPs."""
    return IPV4_PATTERN.sub("<ip>", line)


def scan_lines(lines: Iterable[str]) -> LogSummary:
    """Count error, dial failure and panic lines, record migrations and a
    few sample errors. Dial failures are not counted as errors."""
    summary = LogSummary()
    for line in lines:
        is_error_level = bool(ERROR_PATTERN.search(line))
        is_dial_failure = is_error_level and bool(DIAL_FAILURE_PATTERN.search(line))
        is_error = is_error_level and not is_dial_failure
        is_panic = bool(PANIC_PATTERN.search(line))
        migration = MIGRATION_PATTERN.search(line)
        summary.error_count += is_error
        summary.dial_failure_count += is_dial_failure
        summary.panic_count += is_panic
        if migration:
            summary.migrated_to_versions.append(int(migration.group(1)))
        if (is_error or is_panic) and len(summary.sample_errors) < SAMPLE_LINE_LIMIT:
            summary.sample_errors.append(redact_addresses(line.rstrip())[:300])
    return summary


def scan_log(path: Path) -> LogSummary:
    if not path.exists():
        return LogSummary()
    with path.open(errors="replace") as log_file:
        return scan_lines(log_file)
