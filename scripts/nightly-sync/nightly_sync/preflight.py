"""Preflight: check the host is ready before any build or sync run.

A failed preflight is an infrastructure problem (bitcoind down or
behind, reference node unreachable, ports taken, disk full), reported
separately from a P2Poolv2 regression. Checks with status "info" never
fail the run; they record facts for the history (bitcoind version) or
things worth a look (pinned bitcoind branch moved).

Each check is split into a pure evaluate_* function, which turns
fetched data into a CheckResult and is unit tested, and the code in
run_preflight that fetches the data.
"""

import json
import shutil
import socket
import subprocess
import urllib.parse
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from nightly_sync.clients import ClientError, RpcError, bitcoin_rpc, get_json
from nightly_sync.settings import (
    TESTNET5_BITCOIN_GENESIS,
    TESTNET5_SHARE_GENESIS,
    Settings,
)

PASS = "pass"
FAIL = "fail"
INFO = "info"

GIGABYTE = 1024**3
# JSON-RPC "Method not found": bitcoind does not register the RPC
RPC_METHOD_NOT_FOUND = -32601
GIT_TIMEOUT_SECONDS = 30


@dataclass(frozen=True)
class CheckResult:
    name: str
    status: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


def preflight_failed(results: list[CheckResult]) -> bool:
    """True if any check failed."""
    return any(result.status == FAIL for result in results)


def evaluate_bitcoin_genesis(genesis_hash: str) -> CheckResult:
    """bitcoind is on testnet5 if its block 0 is the BIP 95 genesis."""
    if genesis_hash == TESTNET5_BITCOIN_GENESIS:
        return CheckResult("bitcoind_genesis", PASS, "testnet5 genesis")
    return CheckResult(
        "bitcoind_genesis",
        FAIL,
        f"block 0 is {genesis_hash}, expected testnet5 {TESTNET5_BITCOIN_GENESIS}",
    )


def evaluate_bitcoin_synced(blockchain_info: dict[str, Any]) -> CheckResult:
    """bitcoind must be out of IBD with blocks caught up to headers."""
    blocks = blockchain_info.get("blocks")
    headers = blockchain_info.get("headers")
    initial_block_download = blockchain_info.get("initialblockdownload")
    if initial_block_download is not False:
        return CheckResult(
            "bitcoind_synced", FAIL, f"initialblockdownload={initial_block_download}"
        )
    if blocks != headers:
        return CheckResult(
            "bitcoind_synced", FAIL, f"blocks {blocks} behind headers {headers}"
        )
    return CheckResult("bitcoind_synced", PASS, f"height {blocks}")


def evaluate_zmq_hashblock(
    notifications: list[dict[str, Any]], expected_address: str
) -> CheckResult:
    """bitcoind must publish hashblock on the address P2Poolv2 subscribes to."""
    hashblock_addresses = [
        notification.get("address")
        for notification in notifications
        if notification.get("type") == "pubhashblock"
    ]
    if expected_address in hashblock_addresses:
        return CheckResult("bitcoind_zmq", PASS, f"pubhashblock on {expected_address}")
    return CheckResult(
        "bitcoind_zmq",
        FAIL,
        f"no pubhashblock on {expected_address}; bitcoind publishes {hashblock_addresses}",
    )


def evaluate_zmq_without_rpc(
    expected_address: str, endpoint_listening: bool
) -> CheckResult:
    """Judge ZMQ when bitcoind has no getzmqnotifications RPC.

    Without the RPC we cannot see what bitcoind publishes, so fall back
    to whether anything listens on the endpoint. Nothing listening most
    likely means a bitcoind built without ZMQ, which still accepts
    -zmqpubhashblock and silently ignores it.
    """
    if endpoint_listening:
        return CheckResult(
            "bitcoind_zmq",
            PASS,
            f"{expected_address} listening (getzmqnotifications unavailable)",
        )
    return CheckResult(
        "bitcoind_zmq",
        FAIL,
        f"nothing listens on {expected_address} and bitcoind has no "
        "getzmqnotifications; check -zmqpubhashblock and that bitcoind is "
        "built with -DWITH_ZMQ=ON",
    )


def evaluate_bitcoind_version(network_info: dict[str, Any]) -> CheckResult:
    """Record the bitcoind build for the run history."""
    return CheckResult(
        "bitcoind_version",
        INFO,
        f"{network_info.get('subversion')} ({network_info.get('version')})",
    )


def evaluate_reference_chain_info(chain_info: dict[str, Any]) -> CheckResult:
    """The reference node must serve the testnet5 share chain with a tip."""
    genesis = chain_info.get("genesis_blockhash")
    tip_height = chain_info.get("chain_tip_height")
    if genesis != TESTNET5_SHARE_GENESIS:
        return CheckResult(
            "reference_node",
            FAIL,
            f"share genesis {genesis}, expected testnet5 {TESTNET5_SHARE_GENESIS}",
        )
    if not isinstance(tip_height, int) or tip_height <= 0:
        return CheckResult("reference_node", FAIL, f"no confirmed tip ({tip_height})")
    return CheckResult(
        "reference_node",
        PASS,
        f"tip {tip_height} {chain_info.get('chain_tip_blockhash')}",
    )


def evaluate_free_space(free_bytes: int, minimum_gigabytes: int) -> CheckResult:
    """The state dir needs room for a few fresh stores and build output."""
    free_gigabytes = free_bytes // GIGABYTE
    if free_gigabytes < minimum_gigabytes:
        return CheckResult(
            "free_space",
            FAIL,
            f"{free_gigabytes} GiB free, need {minimum_gigabytes} GiB",
        )
    return CheckResult("free_space", PASS, f"{free_gigabytes} GiB free")


def parse_reserved_ports(text: str) -> set[int]:
    """Parse net.ipv4.ip_local_reserved_ports: "8080,9000-9002" or empty."""
    reserved: set[int] = set()
    for part in text.replace("\n", "").split(","):
        if "-" in part:
            low, high = part.split("-")
            reserved.update(range(int(low), int(high) + 1))
        elif part.strip():
            reserved.add(int(part))
    return reserved


def evaluate_ephemeral_ports(
    ports: dict[str, int], ephemeral_range: tuple[int, int], reserved: set[int]
) -> CheckResult:
    """Fail a nightly port the kernel may hand to an outgoing connection.

    Any process's outgoing connection can be given a port from the
    ephemeral range, which then makes the node's listen fail at random.
    """
    low, high = ephemeral_range
    exposed = [
        f"{name} {port}"
        for name, port in ports.items()
        if low <= port <= high and port not in reserved
    ]
    if exposed:
        return CheckResult(
            "ephemeral_ports",
            FAIL,
            f"{', '.join(exposed)} in ephemeral range {low}-{high}; pick ports "
            "outside it or add them to net.ipv4.ip_local_reserved_ports",
        )
    return CheckResult("ephemeral_ports", PASS, f"outside ephemeral range {low}-{high}")


def evaluate_bitcoind_pin(pinned_commit: str, branch_head: str, branch: str) -> CheckResult:
    """Note when the testnet5 bitcoind branch moves past the pinned commit."""
    if pinned_commit == "":
        return CheckResult(
            "bitcoind_pin", INFO, f"no BITCOIND_PINNED_COMMIT; {branch} is at {branch_head}"
        )
    if branch_head == pinned_commit:
        return CheckResult("bitcoind_pin", PASS, f"{branch} still at pinned {pinned_commit}")
    return CheckResult(
        "bitcoind_pin",
        INFO,
        f"{branch} moved from pinned {pinned_commit} to {branch_head}; consider rebuilding bitcoind",
    )


def _bitcoind_checks(settings: Settings) -> list[CheckResult]:
    """Check bitcoind; after a first call proves RPC works, each check stands alone.

    So one failing RPC (say, ZMQ missing) still reports the others.
    """

    def call(method: str, params: list[Any] | None = None) -> Any:
        return bitcoin_rpc(
            settings.bitcoin_rpc_url,
            settings.bitcoin_rpc_user,
            settings.bitcoin_rpc_password,
            method,
            params,
        )

    try:
        genesis_hash = call("getblockhash", [0])
    except ClientError as error:
        return [CheckResult("bitcoind_rpc", FAIL, f"{settings.bitcoin_rpc_url}: {error}")]
    return [
        evaluate_bitcoin_genesis(genesis_hash),
        _rpc_check("bitcoind_synced", lambda: evaluate_bitcoin_synced(call("getblockchaininfo"))),
        _zmq_check(call, settings.bitcoin_zmq_hashblock),
        _rpc_check("bitcoind_version", lambda: evaluate_bitcoind_version(call("getnetworkinfo"))),
    ]


def _rpc_check(name: str, check: Callable[[], CheckResult]) -> CheckResult:
    try:
        return check()
    except ClientError as error:
        return CheckResult(name, FAIL, str(error))


def _zmq_check(call: Callable[[str], Any], expected_address: str) -> CheckResult:
    try:
        notifications = call("getzmqnotifications")
    except RpcError as error:
        if error.code == RPC_METHOD_NOT_FOUND:
            return evaluate_zmq_without_rpc(
                expected_address, _endpoint_listening(expected_address)
            )
        return CheckResult("bitcoind_zmq", FAIL, str(error))
    except ClientError as error:
        return CheckResult("bitcoind_zmq", FAIL, str(error))
    return evaluate_zmq_hashblock(notifications, expected_address)


def _endpoint_listening(zmq_address: str) -> bool:
    """True if a TCP connect to a tcp://host:port ZMQ address succeeds."""
    parsed = urllib.parse.urlsplit(zmq_address)
    if parsed.hostname is None or parsed.port is None:
        return False
    try:
        with socket.create_connection((parsed.hostname, parsed.port), timeout=5):
            return True
    except OSError:
        return False


def _reference_check(settings: Settings) -> CheckResult:
    try:
        chain_info = get_json(f"{settings.reference_url}/chain_info")
    except ClientError as error:
        return CheckResult("reference_node", FAIL, str(error))
    return evaluate_reference_chain_info(chain_info)


def _port_check(name: str, port: int) -> CheckResult:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        try:
            probe.bind(("0.0.0.0", port))
        except OSError as error:
            return CheckResult(f"port_{name}", FAIL, f"port {port} is taken: {error}")
    return CheckResult(f"port_{name}", PASS, f"port {port} free")


def _ephemeral_ports_check(settings: Settings) -> CheckResult:
    sysctl_dir = Path("/proc/sys/net/ipv4")
    try:
        low, high = (sysctl_dir / "ip_local_port_range").read_text().split()
        reserved = parse_reserved_ports((sysctl_dir / "ip_local_reserved_ports").read_text())
    except (OSError, ValueError) as error:
        return CheckResult("ephemeral_ports", INFO, f"could not read port sysctls: {error}")
    ports = {
        "p2p": settings.p2p_port,
        "stratum": settings.stratum_port,
        "api": settings.api_port,
    }
    return evaluate_ephemeral_ports(ports, (int(low), int(high)), reserved)


def _free_space_check(settings: Settings) -> CheckResult:
    settings.state_dir.mkdir(parents=True, exist_ok=True)
    free_bytes = shutil.disk_usage(settings.state_dir).free
    return evaluate_free_space(free_bytes, settings.minimum_free_gigabytes)


def _bitcoind_pin_check(settings: Settings) -> CheckResult:
    command = [
        "git",
        "ls-remote",
        settings.bitcoind_source_repo,
        f"refs/heads/{settings.bitcoind_source_branch}",
    ]
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True, timeout=GIT_TIMEOUT_SECONDS, check=True
        )
    except (subprocess.SubprocessError, OSError) as error:
        return CheckResult("bitcoind_pin", INFO, f"could not read branch head: {error}")
    fields = completed.stdout.split()
    if not fields:
        return CheckResult(
            "bitcoind_pin", INFO, f"branch {settings.bitcoind_source_branch} not found"
        )
    return evaluate_bitcoind_pin(
        settings.bitcoind_pinned_commit, fields[0], settings.bitcoind_source_branch
    )


def _production_unit_check(settings: Settings) -> CheckResult:
    """Record whether the host's production node is up; never fails the run."""
    if settings.production_unit == "":
        return CheckResult("production_unit", INFO, "PRODUCTION_UNIT not set")
    completed = subprocess.run(
        ["systemctl", "is-active", settings.production_unit],
        capture_output=True,
        text=True,
        check=False,
    )
    return CheckResult(
        "production_unit", INFO, f"{settings.production_unit} {completed.stdout.strip()}"
    )


def run_preflight(settings: Settings) -> list[CheckResult]:
    """Run every preflight check and return all results, failed or not."""
    return [
        *_bitcoind_checks(settings),
        _reference_check(settings),
        _port_check("p2p", settings.p2p_port),
        _port_check("stratum", settings.stratum_port),
        _port_check("api", settings.api_port),
        _ephemeral_ports_check(settings),
        _free_space_check(settings),
        _bitcoind_pin_check(settings),
        _production_unit_check(settings),
    ]


def format_results(results: list[CheckResult]) -> str:
    """One line per check, for the run log and the terminal."""
    return "\n".join(
        f"{result.status.upper():4}  {result.name:18} {result.detail}" for result in results
    )


def write_results(results: list[CheckResult], path: Path) -> None:
    """Save the results as JSON in the run dir, for the history step."""
    path.write_text(json.dumps([result.to_dict() for result in results], indent=2) + "\n")
