"""Unit tests for the pure preflight evaluators.

Run from scripts/nightly-sync: python3 -m unittest discover tests
"""

import unittest

from nightly_sync.preflight import (
    FAIL,
    INFO,
    PASS,
    CheckResult,
    evaluate_bitcoin_genesis,
    evaluate_bitcoin_synced,
    evaluate_bitcoind_pin,
    evaluate_ephemeral_ports,
    evaluate_free_space,
    evaluate_reference_chain_info,
    evaluate_zmq_hashblock,
    evaluate_zmq_without_rpc,
    parse_reserved_ports,
    preflight_failed,
)
from nightly_sync.settings import TESTNET5_BITCOIN_GENESIS, TESTNET5_SHARE_GENESIS

# Testnet4 genesis, a real block 0 from another network
TESTNET4_BITCOIN_GENESIS = "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043"
SHARE_TIP = "8ce8e9d8b7d407675d5ed0e6630556880eb22efaeb88f8d6535d75dc7d226c9d"
GIGABYTE = 1024**3


class BitcoinGenesisTest(unittest.TestCase):
    def test_testnet5_genesis_passes(self) -> None:
        self.assertEqual(evaluate_bitcoin_genesis(TESTNET5_BITCOIN_GENESIS).status, PASS)

    def test_other_network_genesis_fails(self) -> None:
        self.assertEqual(evaluate_bitcoin_genesis(TESTNET4_BITCOIN_GENESIS).status, FAIL)


class BitcoinSyncedTest(unittest.TestCase):
    def test_caught_up_node_passes(self) -> None:
        info = {"blocks": 4120, "headers": 4120, "initialblockdownload": False}
        self.assertEqual(evaluate_bitcoin_synced(info).status, PASS)

    def test_node_in_initial_block_download_fails(self) -> None:
        info = {"blocks": 4120, "headers": 4120, "initialblockdownload": True}
        self.assertEqual(evaluate_bitcoin_synced(info).status, FAIL)

    def test_blocks_behind_headers_fails(self) -> None:
        info = {"blocks": 4118, "headers": 4120, "initialblockdownload": False}
        self.assertEqual(evaluate_bitcoin_synced(info).status, FAIL)

    def test_missing_initial_block_download_field_fails(self) -> None:
        info = {"blocks": 4120, "headers": 4120}
        self.assertEqual(evaluate_bitcoin_synced(info).status, FAIL)


class ZmqHashblockTest(unittest.TestCase):
    def test_hashblock_on_expected_address_passes(self) -> None:
        notifications = [
            {"type": "pubhashblock", "address": "tcp://127.0.0.1:28333", "hwm": 1000}
        ]
        result = evaluate_zmq_hashblock(notifications, "tcp://127.0.0.1:28333")
        self.assertEqual(result.status, PASS)

    def test_hashblock_on_other_address_fails(self) -> None:
        notifications = [
            {"type": "pubhashblock", "address": "tcp://127.0.0.1:28335", "hwm": 1000}
        ]
        result = evaluate_zmq_hashblock(notifications, "tcp://127.0.0.1:28333")
        self.assertEqual(result.status, FAIL)

    def test_only_rawtx_on_expected_address_fails(self) -> None:
        notifications = [{"type": "pubrawtx", "address": "tcp://127.0.0.1:28333", "hwm": 1000}]
        result = evaluate_zmq_hashblock(notifications, "tcp://127.0.0.1:28333")
        self.assertEqual(result.status, FAIL)


class ZmqWithoutRpcTest(unittest.TestCase):
    def test_listening_endpoint_passes(self) -> None:
        result = evaluate_zmq_without_rpc("tcp://127.0.0.1:28333", True)
        self.assertEqual(result.status, PASS)

    def test_silent_endpoint_fails_with_rebuild_hint(self) -> None:
        result = evaluate_zmq_without_rpc("tcp://127.0.0.1:28333", False)
        self.assertEqual(result.status, FAIL)
        self.assertIn("-DWITH_ZMQ=ON", result.detail)


class ReferenceChainInfoTest(unittest.TestCase):
    def test_testnet5_chain_with_tip_passes(self) -> None:
        chain_info = {
            "genesis_blockhash": TESTNET5_SHARE_GENESIS,
            "chain_tip_height": 269269,
            "chain_tip_blockhash": SHARE_TIP,
        }
        self.assertEqual(evaluate_reference_chain_info(chain_info).status, PASS)

    def test_other_share_genesis_fails(self) -> None:
        chain_info = {
            "genesis_blockhash": SHARE_TIP,
            "chain_tip_height": 269269,
            "chain_tip_blockhash": SHARE_TIP,
        }
        self.assertEqual(evaluate_reference_chain_info(chain_info).status, FAIL)

    def test_no_tip_fails(self) -> None:
        chain_info = {
            "genesis_blockhash": TESTNET5_SHARE_GENESIS,
            "chain_tip_height": None,
            "chain_tip_blockhash": None,
        }
        self.assertEqual(evaluate_reference_chain_info(chain_info).status, FAIL)


class EphemeralPortsTest(unittest.TestCase):
    def test_ports_below_range_pass(self) -> None:
        ports = {"p2p": 26886, "stratum": 3343, "api": 26897}
        self.assertEqual(evaluate_ephemeral_ports(ports, (32768, 60999), set()).status, PASS)

    def test_port_inside_range_fails(self) -> None:
        ports = {"p2p": 57886, "stratum": 3343, "api": 26897}
        result = evaluate_ephemeral_ports(ports, (32768, 60999), set())
        self.assertEqual(result.status, FAIL)
        self.assertIn("p2p 57886", result.detail)

    def test_reserved_port_inside_range_passes(self) -> None:
        ports = {"p2p": 57886, "stratum": 3343, "api": 26897}
        self.assertEqual(evaluate_ephemeral_ports(ports, (32768, 60999), {57886}).status, PASS)

    def test_parse_reserved_ports_with_ranges(self) -> None:
        self.assertEqual(parse_reserved_ports("57886,46897-46898\n"), {57886, 46897, 46898})

    def test_parse_empty_reserved_ports(self) -> None:
        self.assertEqual(parse_reserved_ports("\n"), set())


class FreeSpaceTest(unittest.TestCase):
    def test_enough_space_passes(self) -> None:
        self.assertEqual(evaluate_free_space(456 * GIGABYTE, 20).status, PASS)

    def test_too_little_space_fails(self) -> None:
        self.assertEqual(evaluate_free_space(19 * GIGABYTE, 20).status, FAIL)


class BitcoindPinTest(unittest.TestCase):
    def test_branch_at_pinned_commit_passes(self) -> None:
        result = evaluate_bitcoind_pin(SHARE_TIP, SHARE_TIP, "2026-07-t5-draft")
        self.assertEqual(result.status, PASS)

    def test_moved_branch_is_info_not_failure(self) -> None:
        result = evaluate_bitcoind_pin(SHARE_TIP, TESTNET5_SHARE_GENESIS, "2026-07-t5-draft")
        self.assertEqual(result.status, INFO)

    def test_unpinned_is_info(self) -> None:
        result = evaluate_bitcoind_pin("", SHARE_TIP, "2026-07-t5-draft")
        self.assertEqual(result.status, INFO)


class PreflightFailedTest(unittest.TestCase):
    def test_info_results_do_not_fail_preflight(self) -> None:
        results = [
            CheckResult("bitcoind_genesis", PASS, "testnet5 genesis"),
            CheckResult("bitcoind_pin", INFO, "moved"),
        ]
        self.assertFalse(preflight_failed(results))

    def test_one_failure_fails_preflight(self) -> None:
        results = [
            CheckResult("bitcoind_genesis", PASS, "testnet5 genesis"),
            CheckResult("free_space", FAIL, "full"),
        ]
        self.assertTrue(preflight_failed(results))


if __name__ == "__main__":
    unittest.main()
