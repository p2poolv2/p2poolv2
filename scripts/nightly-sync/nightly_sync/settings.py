"""Settings for the nightly sync suite, read from the environment.

run.sh sources the env file (default ~/.config/p2poolv2-nightly/env)
before starting Python, so every value here comes from that file or
falls back to the default below. Defaults follow docs/testnet5.md; a
host overrides them through its ansible-templated env file.
"""

import os
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

# Testnet5 bitcoin genesis block (BIP 95), see docs/testnet5.md
TESTNET5_BITCOIN_GENESIS = "00000000000008c1637e7d3252dc1c333d4546fd6fff6a474b200d674a91d497"

# Testnet5 share chain genesis, from p2poolv2_lib/src/shares/genesis/testnet5.dat
TESTNET5_SHARE_GENESIS = "69836c9821a7aa5285cfe8844492b31cdee2f62b9e896f6d8fcadc512199dd63"


class SettingsError(Exception):
    """A required setting is missing or malformed."""


@dataclass(frozen=True)
class Settings:
    bitcoin_rpc_url: str
    bitcoin_rpc_user: str
    bitcoin_rpc_password: str
    bitcoin_zmq_hashblock: str
    bitcoind_source_repo: str
    bitcoind_source_branch: str
    bitcoind_pinned_commit: str
    reference_url: str
    state_dir: Path
    p2p_port: int
    stratum_port: int
    api_port: int
    minimum_free_gigabytes: int
    production_unit: str
    source_repo: str
    bootstrap_address: str
    extra_blocked_ips: tuple[str, ...]
    sync_timeout_seconds: int
    poll_interval_seconds: int
    build_timeout_seconds: int
    keep_run_days: int
    pushgateway_url: str
    pushgateway_user: str
    pushgateway_password: str


def _required(environment: dict[str, str], name: str) -> str:
    value = environment.get(name, "")
    if value == "":
        raise SettingsError(f"{name} is not set; add it to the env file")
    return value


def _port(environment: dict[str, str], name: str, default: int) -> int:
    text = environment.get(name, str(default))
    try:
        port = int(text)
    except ValueError as error:
        raise SettingsError(f"{name}={text!r} is not a port number") from error
    if not 1 <= port <= 65535:
        raise SettingsError(f"{name}={port} is outside 1-65535")
    return port


def _integer(environment: dict[str, str], name: str, default: int) -> int:
    text = environment.get(name, str(default))
    try:
        return int(text)
    except ValueError as error:
        raise SettingsError(f"{name}={text!r} is not an integer") from error


def _pushgateway_url(environment: dict[str, str]) -> str:
    """Pushgateway base URL, or empty to skip pushing.

    Credentials over plain http are refused unless the gateway is on
    this host, so a password never crosses the network unencrypted.
    """
    url = environment.get("NIGHTLY_PUSHGATEWAY_URL", "").rstrip("/")
    if url == "":
        return url
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise SettingsError(f"NIGHTLY_PUSHGATEWAY_URL={url!r} is not an http(s) URL")
    has_credentials = environment.get("NIGHTLY_PUSHGATEWAY_PASSWORD", "") != ""
    local_host = parsed.hostname in ("127.0.0.1", "localhost", "::1")
    if parsed.scheme == "http" and has_credentials and not local_host:
        raise SettingsError(
            "NIGHTLY_PUSHGATEWAY_URL must be https when a password is set for a remote gateway"
        )
    return url


def load_settings(environment: dict[str, str] | None = None) -> Settings:
    """Build Settings from the environment, raising SettingsError on bad input.

    The nightly ports default to values that collide with neither the
    P2Poolv2 defaults nor a production testnet5 instance (56886, 3333,
    46884-46887), and sit below the kernel's usual ephemeral range
    (32768-60999), so no outgoing connection can be handed one of them.
    """
    if environment is None:
        environment = dict(os.environ)
    default_state_dir = Path.home() / ".local" / "state" / "p2poolv2-nightly"
    return Settings(
        bitcoin_rpc_url=environment.get("BITCOIN_RPC_URL", "http://127.0.0.1:18352"),
        bitcoin_rpc_user=_required(environment, "BITCOIN_RPC_USER"),
        bitcoin_rpc_password=_required(environment, "BITCOIN_RPC_PASSWORD"),
        bitcoin_zmq_hashblock=environment.get(
            "BITCOIN_ZMQ_HASHBLOCK", "tcp://127.0.0.1:28335"
        ),
        bitcoind_source_repo=environment.get(
            "BITCOIND_SOURCE_REPO", "https://github.com/fjahr/bitcoin.git"
        ),
        bitcoind_source_branch=environment.get(
            "BITCOIND_SOURCE_BRANCH", "2026-07-t5-draft"
        ),
        bitcoind_pinned_commit=environment.get("BITCOIND_PINNED_COMMIT", ""),
        reference_url=environment.get(
            "REFERENCE_URL", "https://testnet5.p2poolv2.org"
        ).rstrip("/"),
        state_dir=Path(environment.get("NIGHTLY_STATE_DIR", str(default_state_dir))),
        p2p_port=_port(environment, "NIGHTLY_P2P_PORT", 26886),
        stratum_port=_port(environment, "NIGHTLY_STRATUM_PORT", 3343),
        api_port=_port(environment, "NIGHTLY_API_PORT", 26897),
        minimum_free_gigabytes=_integer(environment, "NIGHTLY_MIN_FREE_GB", 20),
        production_unit=environment.get("PRODUCTION_UNIT", ""),
        source_repo=environment.get(
            "P2POOLV2_SOURCE_REPO", "https://github.com/p2poolv2/p2poolv2.git"
        ),
        # Pays nothing: the nightly node has no miners. Same address as
        # config.sample.toml.
        bootstrap_address=environment.get(
            "NIGHTLY_BOOTSTRAP_ADDRESS", "tb1qyazxde6558qj6z3d9np5e6msmrspwpf6k0qggk"
        ),
        extra_blocked_ips=tuple(environment.get("NIGHTLY_BLOCKED_IPS", "").split()),
        sync_timeout_seconds=_integer(environment, "NIGHTLY_SYNC_TIMEOUT_SECONDS", 3600),
        poll_interval_seconds=_integer(environment, "NIGHTLY_POLL_INTERVAL_SECONDS", 10),
        build_timeout_seconds=_integer(environment, "NIGHTLY_BUILD_TIMEOUT_SECONDS", 5400),
        keep_run_days=_integer(environment, "NIGHTLY_KEEP_RUN_DAYS", 30),
        pushgateway_url=_pushgateway_url(environment),
        pushgateway_user=environment.get("NIGHTLY_PUSHGATEWAY_USER", ""),
        pushgateway_password=environment.get("NIGHTLY_PUSHGATEWAY_PASSWORD", ""),
    )
