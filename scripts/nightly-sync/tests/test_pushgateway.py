"""Unit tests for pushing a night's results to a Pushgateway.

Run from scripts/nightly-sync: python3 -m unittest discover tests
"""

import base64
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

from nightly_sync.history import infra_record
from nightly_sync.pushgateway import (
    Sample,
    build_groups,
    publish,
    record_track,
    render,
    sync_samples,
)
from nightly_sync.settings import SettingsError, load_settings
from nightly_sync.stats import Finding

COMMIT = "c7d523a14fb75f5fb2598382e1cae632e8f716c3"
CREDENTIALS = {"BITCOIN_RPC_USER": "p2pool", "BITCOIN_RPC_PASSWORD": "rpc-password"}


def main_record(run: str, verdict: str = "pass", label: str = "main") -> dict[str, Any]:
    return {
        "run": run,
        "finished_at": f"{run}T02:40:00+00:00",
        "track": "main" if label == "main" else "branch",
        "kind": "main",
        "label": label,
        "commit": COMMIT,
        "verdict": verdict,
        "synced_seconds": 1295.8,
        "first_peer_seconds": 10.2,
        "headers_caught_up_seconds": None,
        "shares_per_second": 216.6,
        "max_rss_kilobytes": 812000,
        "cpu_user_seconds": 950.5,
        "cpu_system_seconds": 120.25,
        "log_dial_failure_count": 133,
    }


def by_name(samples: list[Sample]) -> dict[str, Sample]:
    return {sample.name: sample for sample in samples}


class RenderTest(unittest.TestCase):
    def test_type_line_once_per_metric(self) -> None:
        text = render(
            [
                Sample("cpu_seconds", 950.5, {"mode": "user"}),
                Sample("cpu_seconds", 120.25, {"mode": "system"}),
            ]
        )
        self.assertEqual(
            text,
            "# TYPE p2poolv2_nightly_cpu_seconds gauge\n"
            'p2poolv2_nightly_cpu_seconds{mode="user"} 950.5\n'
            'p2poolv2_nightly_cpu_seconds{mode="system"} 120.25\n',
        )

    def test_label_values_are_escaped(self) -> None:
        text = render([Sample("verdict", 1, {"ref": 'local:a"b\\c'})])
        self.assertIn('{ref="local:a\\"b\\\\c"} 1', text)

    def test_sample_without_labels(self) -> None:
        self.assertIn("p2poolv2_nightly_infra_failure 0\n", render([Sample("infra_failure", 0)]))


class SyncSamplesTest(unittest.TestCase):
    def test_passing_run_samples(self) -> None:
        record = main_record("2026-12-16")
        samples = by_name(sync_samples(record, [], [record]))
        self.assertEqual(samples["passed"].value, 1)
        self.assertEqual(samples["shares_per_second"].value, 216.6)
        self.assertEqual(samples["max_rss_bytes"].value, 812000 * 1024)
        self.assertEqual(samples["log_dial_failure_lines"].value, 133)
        self.assertEqual(samples["commit"].labels, {"ref": "main", "commit": COMMIT})
        self.assertEqual(
            samples["last_success_timestamp_seconds"].value,
            samples["run_timestamp_seconds"].value,
        )

    def test_fields_never_reached_are_left_out(self) -> None:
        record = main_record("2026-12-16")
        samples = by_name(sync_samples(record, [], [record]))
        self.assertNotIn("headers_caught_up_seconds", samples)
        self.assertNotIn("store_bytes", samples)

    def test_failed_run_keeps_last_success_from_history(self) -> None:
        last_night = main_record("2026-12-15")
        tonight = main_record("2026-12-16", verdict="verify_chain_failed")
        samples = by_name(sync_samples(tonight, [last_night], [last_night, tonight]))
        self.assertEqual(samples["passed"].value, 0)
        self.assertEqual(samples["verdict"].labels["verdict"], "verify_chain_failed")
        self.assertEqual(
            samples["last_success_timestamp_seconds"].value,
            by_name(sync_samples(last_night, [], [last_night]))["run_timestamp_seconds"].value,
        )

    def test_branch_pass_is_not_main_last_success(self) -> None:
        branch = main_record("2026-12-15", label="local:fix-branch")
        tonight = main_record("2026-12-16", verdict="timeout")
        samples = by_name(sync_samples(tonight, [branch], [branch, tonight]))
        self.assertNotIn("last_success_timestamp_seconds", samples)

    def test_record_without_track_is_main_when_labelled_main(self) -> None:
        self.assertEqual(record_track({"label": "main"}), "main")
        self.assertEqual(record_track({"label": "v0.19.1"}), "branch")


class BuildGroupsTest(unittest.TestCase):
    def test_sync_night_pushes_each_kind_infra_and_findings(self) -> None:
        findings = [Finding("warn", "main", "main", "main_vs_release", "slower")]
        groups = build_groups([main_record("2026-12-16")], findings, [], "main")
        self.assertEqual(sorted(groups), ["findings", "infra", "main"])
        self.assertIn("p2poolv2_nightly_infra_failure 0", groups["infra"])
        self.assertIn('check="main_vs_release"', groups["findings"])

    def test_infra_night_leaves_sync_groups_alone(self) -> None:
        record = infra_record("2026-12-16", "2026-12-16T02:01:00+00:00", ["port_p2p: taken"], "main")
        groups = build_groups([record], [], [], "main")
        self.assertEqual(sorted(groups), ["findings", "infra"])
        self.assertIn("p2poolv2_nightly_infra_failure 1", groups["infra"])

    def test_clean_night_empties_findings_group(self) -> None:
        groups = build_groups([main_record("2026-12-16")], [], [], "main")
        self.assertEqual(groups["findings"], "")


class PushgatewaySettingsTest(unittest.TestCase):
    def test_remote_http_with_password_is_refused(self) -> None:
        with self.assertRaises(SettingsError):
            load_settings(
                {
                    **CREDENTIALS,
                    "NIGHTLY_PUSHGATEWAY_URL": "http://grafana.example.org/pushgateway",
                    "NIGHTLY_PUSHGATEWAY_PASSWORD": "push-password",
                }
            )

    def test_local_http_with_password_is_allowed(self) -> None:
        settings = load_settings(
            {
                **CREDENTIALS,
                "NIGHTLY_PUSHGATEWAY_URL": "http://127.0.0.1:9091/",
                "NIGHTLY_PUSHGATEWAY_PASSWORD": "push-password",
            }
        )
        self.assertEqual(settings.pushgateway_url, "http://127.0.0.1:9091")

    def test_unset_url_disables_pushing(self) -> None:
        settings = load_settings(CREDENTIALS)
        self.assertEqual(publish(settings, [main_record("2026-12-16")], [], [], "main"), [])


class RecordingGateway(BaseHTTPRequestHandler):
    """Stands in for nginx + Pushgateway: records each PUT."""

    requests: list[tuple[str, str, str, str]] = []

    def do_PUT(self) -> None:  # noqa: N802 - http.server naming
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode()
        RecordingGateway.requests.append(
            (self.path, self.headers.get("Authorization", ""), self.headers["Content-Type"], body)
        )
        self.send_response(200)
        self.end_headers()

    def log_message(self, format: str, *arguments: Any) -> None:  # noqa: A002
        pass


class PublishTest(unittest.TestCase):
    def setUp(self) -> None:
        RecordingGateway.requests = []
        self.server = HTTPServer(("127.0.0.1", 0), RecordingGateway)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        port = self.server.server_address[1]
        self.settings = load_settings(
            {
                **CREDENTIALS,
                "NIGHTLY_PUSHGATEWAY_URL": f"http://127.0.0.1:{port}/pushgateway",
                "NIGHTLY_PUSHGATEWAY_USER": "p2poolv2-nightly",
                "NIGHTLY_PUSHGATEWAY_PASSWORD": "push-password",
            }
        )

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def test_groups_are_put_with_basic_auth(self) -> None:
        errors = publish(self.settings, [main_record("2026-12-16")], [], [], "main")
        self.assertEqual(errors, [])
        paths = sorted(request[0] for request in RecordingGateway.requests)
        self.assertEqual(
            paths,
            [
                "/pushgateway/metrics/job/p2poolv2_nightly/kind/findings/track/main",
                "/pushgateway/metrics/job/p2poolv2_nightly/kind/infra/track/main",
                "/pushgateway/metrics/job/p2poolv2_nightly/kind/main/track/main",
            ],
        )
        expected = "Basic " + base64.b64encode(b"p2poolv2-nightly:push-password").decode()
        self.assertEqual(RecordingGateway.requests[0][1], expected)
        self.assertEqual(RecordingGateway.requests[0][2], "text/plain; version=0.0.4")

    def test_unreachable_gateway_returns_errors_not_exceptions(self) -> None:
        #* Bind a port, then free it, so nothing listens there
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            closed_port = probe.getsockname()[1]
        settings = load_settings(
            {**CREDENTIALS, "NIGHTLY_PUSHGATEWAY_URL": f"http://127.0.0.1:{closed_port}"}
        )
        errors = publish(settings, [main_record("2026-12-16")], [], [], "main")
        self.assertEqual(len(errors), 3)

if __name__ == "__main__":
    unittest.main()
