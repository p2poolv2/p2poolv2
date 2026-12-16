"""Unit tests for the runner's pure logic: tags, node config, sync
detection and log scanning.

Run from scripts/nightly-sync: python3 -m unittest discover tests
"""

import tomllib
import unittest
from pathlib import Path

from nightly_sync.build import select_release_tag
from nightly_sync.logscan import redact_addresses, scan_lines
from nightly_sync.node_config import (
    NodePaths,
    blocked_addresses,
    parse_interface_addresses,
    render_config,
)
from nightly_sync.settings import load_settings
from nightly_sync.sync import (
    DIVERGED,
    TIMEOUT,
    Poll,
    SyncProgress,
    is_synced,
    observe,
    unsynced_verdict,
)

TIP_A = "8ce8e9d8b7d407675d5ed0e6630556880eb22efaeb88f8d6535d75dc7d226c9d"
TIP_B = "21ce3194c368018f1ced6fa6d757729308ac8c36c3503909e9b1fabd17c7c034"
TIP_C = "e6734cb76cdd6670bb22b0eb2af69f967f110cdbd07eaa6aeeebb7fc52847d9a"


def chain_info(height: int, tip: str, candidate_height: int, candidate_tip: str) -> dict:
    return {
        "chain_tip_height": height,
        "chain_tip_blockhash": tip,
        "top_candidate_height": candidate_height,
        "top_candidate_blockhash": candidate_tip,
    }


class SelectReleaseTagTest(unittest.TestCase):
    def test_picks_highest_semver_not_highest_string(self) -> None:
        self.assertEqual(select_release_tag(["v0.9.0", "v0.19.1", "v0.19.0"]), "v0.19.1")

    def test_ignores_release_candidates(self) -> None:
        self.assertEqual(select_release_tag(["v0.19.1", "v0.20.0-rc1"]), "v0.19.1")

    def test_no_release_tags_gives_none(self) -> None:
        self.assertIsNone(select_release_tag(["v0.20.0-rc1", "testnet5-genesis"]))


class InterfaceAddressesTest(unittest.TestCase):
    def test_collects_ipv4_and_ipv6_of_every_interface(self) -> None:
        ip_json = [
            {"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1"},
                                           {"family": "inet6", "local": "::1"}]},
            {"ifname": "eth0", "addr_info": [{"family": "inet", "local": "192.168.1.20"}]},
            {"ifname": "wg0", "addr_info": []},
        ]
        self.assertEqual(
            parse_interface_addresses(ip_json), ["127.0.0.1", "::1", "192.168.1.20"]
        )

    def test_blocked_addresses_adds_configured_public_ip_once(self) -> None:
        blocked = blocked_addresses(["127.0.0.1", "192.168.1.20"], ("203.0.113.7", "127.0.0.1"))
        self.assertEqual(blocked, ["127.0.0.1", "192.168.1.20", "203.0.113.7"])


class RenderConfigTest(unittest.TestCase):
    def setUp(self) -> None:
        self.settings = load_settings(
            {
                "BITCOIN_RPC_USER": "p2pool",
                "BITCOIN_RPC_PASSWORD": 'quote"and\\backslash',
                "BITCOIN_ZMQ_HASHBLOCK": "tcp://127.0.0.1:28333",
            }
        )
        self.paths = NodePaths(
            store=Path("/state/runs/x/release/store.db"),
            stats=Path("/state/runs/x/release/stats"),
            config=Path("/state/runs/x/release/config.toml"),
        )

    def test_config_is_valid_toml_for_testnet5_on_nightly_ports(self) -> None:
        config = tomllib.loads(render_config(self.settings, self.paths, ["127.0.0.1"]))
        self.assertEqual(config["stratum"]["network"], "testnet5")
        self.assertEqual(config["network"]["listen_address"], "/ip4/0.0.0.0/tcp/26886")
        self.assertEqual(config["stratum"]["port"], 3343)
        self.assertEqual(config["api"]["port"], 26897)
        self.assertEqual(config["stratum"]["zmqpubhashblock"], "tcp://127.0.0.1:28333")

    def test_config_blocks_host_addresses_and_uses_dns_seeds(self) -> None:
        config = tomllib.loads(
            render_config(self.settings, self.paths, ["127.0.0.1", "192.168.1.20"])
        )
        self.assertEqual(config["network"]["blocked_ips"], ["127.0.0.1", "192.168.1.20"])
        self.assertEqual(config["network"]["dial_peers"], [])
        self.assertTrue(config["network"]["dns_seed"])

    def test_password_with_quotes_survives_escaping(self) -> None:
        config = tomllib.loads(render_config(self.settings, self.paths, []))
        self.assertEqual(config["bitcoinrpc"]["password"], 'quote"and\\backslash')


class IsSyncedTest(unittest.TestCase):
    def test_tip_matching_latest_reference_with_candidate_is_synced(self) -> None:
        self.assertTrue(is_synced(chain_info(100, TIP_A, 100, TIP_A), [TIP_B, TIP_A]))

    def test_tip_matching_previous_reference_is_synced(self) -> None:
        self.assertTrue(is_synced(chain_info(99, TIP_B, 99, TIP_B), [TIP_B, TIP_A]))

    def test_candidate_ahead_of_confirmed_is_not_synced(self) -> None:
        self.assertFalse(is_synced(chain_info(100, TIP_A, 101, TIP_C), [TIP_B, TIP_A]))

    def test_tip_not_in_reference_is_not_synced(self) -> None:
        self.assertFalse(is_synced(chain_info(100, TIP_C, 100, TIP_C), [TIP_B, TIP_A]))


class ObserveTest(unittest.TestCase):
    def test_phases_are_marked_in_order_of_the_polls(self) -> None:
        progress = SyncProgress()
        reference = chain_info(500, TIP_A, 500, TIP_A)
        #* Node API not up yet, no peers: nothing marked
        observe(progress, Poll(10.0, None, reference, None), set())
        self.assertIsNone(progress.first_peer_seconds)
        #* First peer connects while the store is still at genesis
        observe(
            progress,
            Poll(20.0, chain_info(0, TIP_C, 0, TIP_C), reference, ["198.51.100.4"]),
            set(),
        )
        self.assertEqual(progress.first_peer_seconds, 20.0)
        self.assertEqual(progress.start_height, 0)
        #* Headers reach the reference height before bodies confirm
        observe(
            progress,
            Poll(30.0, chain_info(200, TIP_C, 500, TIP_A), reference, ["198.51.100.4"]),
            set(),
        )
        self.assertEqual(progress.headers_caught_up_seconds, 30.0)
        self.assertIsNone(progress.synced_seconds)
        #* Confirmed catches up to the reference tip
        observe(
            progress,
            Poll(40.0, chain_info(500, TIP_A, 500, TIP_A), reference, ["198.51.100.4"]),
            set(),
        )
        self.assertEqual(progress.synced_seconds, 40.0)
        self.assertFalse(progress.local_peer_seen)

    def test_peer_on_this_host_is_flagged(self) -> None:
        progress = SyncProgress()
        observe(progress, Poll(10.0, None, None, ["192.168.1.20"]), {"192.168.1.20"})
        self.assertTrue(progress.local_peer_seen)

    def test_upgrade_start_height_is_the_existing_store_height(self) -> None:
        progress = SyncProgress()
        observe(progress, Poll(10.0, chain_info(269000, TIP_C, 269000, TIP_C), None, []), set())
        self.assertEqual(progress.start_height, 269000)


class UnsyncedVerdictTest(unittest.TestCase):
    def test_behind_reference_is_timeout(self) -> None:
        progress = SyncProgress(
            last_local=chain_info(400, TIP_C, 400, TIP_C), last_reference_height=500
        )
        self.assertEqual(unsynced_verdict(progress), TIMEOUT)

    def test_at_reference_height_on_other_tip_is_diverged(self) -> None:
        progress = SyncProgress(
            last_local=chain_info(500, TIP_C, 500, TIP_C), last_reference_height=500
        )
        self.assertEqual(unsynced_verdict(progress), DIVERGED)

    def test_node_never_answered_is_timeout(self) -> None:
        self.assertEqual(unsynced_verdict(SyncProgress(last_reference_height=500)), TIMEOUT)


class ScanLinesTest(unittest.TestCase):
    def test_counts_errors_panics_and_migrations(self) -> None:
        lines = [
            "2026-12-15T02:00:01Z  INFO p2poolv2: Running on testnet5 network\n",
            "2026-12-15T02:00:02Z  INFO store: Store migrated to schema version 3\n",
            "2026-12-15T02:00:03Z ERROR node: Failed to dial 198.51.100.4:56886\n",
            "2026-12-15T02:00:04Z ERROR p2poolv2_lib::node: Failed to connect to peer: "
            "Some(PeerId(..)), error: Failed to negotiate transport protocol(s)\n",
            "thread 'tokio-runtime-worker' panicked at p2poolv2_lib/src/node/actor.rs:10:5\n",
        ]
        summary = scan_lines(lines)
        self.assertEqual(summary.error_count, 1)
        self.assertEqual(summary.dial_failure_count, 1)
        self.assertEqual(summary.panic_count, 1)
        self.assertEqual(summary.migrated_to_versions, [3])
        self.assertEqual(len(summary.sample_errors), 2)

    def test_error_word_inside_message_is_not_an_error_line(self) -> None:
        lines = ["2026-12-15T02:00:01Z  INFO node: peer sent ERROR_CODE 5\n"]
        self.assertEqual(scan_lines(lines).error_count, 0)

    def test_sample_errors_hide_peer_addresses(self) -> None:
        self.assertEqual(
            redact_addresses("ERROR node: Failed to dial 198.51.100.4:56886"),
            "ERROR node: Failed to dial <ip>:56886",
        )


if __name__ == "__main__":
    unittest.main()
