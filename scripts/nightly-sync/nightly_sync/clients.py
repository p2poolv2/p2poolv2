"""Minimal HTTP clients: bitcoind JSON-RPC and P2Poolv2 API.

Standard library only, so the suite runs on a bare host.
"""

import base64
import json
import urllib.error
import urllib.request
from typing import Any

REQUEST_TIMEOUT_SECONDS = 15


class ClientError(Exception):
    """A request failed: unreachable, bad status, or bad response body."""


class RpcError(ClientError):
    """bitcoind answered with a JSON-RPC error object."""

    def __init__(self, method: str, code: int | None, message: str) -> None:
        super().__init__(f"bitcoind {method}: {message} (code {code})")
        self.code = code


def bitcoin_rpc(
    url: str, user: str, password: str, method: str, params: list[Any] | None = None
) -> Any:
    """Call a bitcoind JSON-RPC method and return its result."""
    body = json.dumps(
        {"jsonrpc": "1.0", "id": "nightly-sync", "method": method, "params": params or []}
    ).encode()
    credentials = base64.b64encode(f"{user}:{password}".encode()).decode()
    request = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Basic {credentials}",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
            payload = json.load(response)
    except urllib.error.HTTPError as error:
        # bitcoind answers RPC errors with 500 and a JSON body
        payload = _error_payload(error, method)
    except (urllib.error.URLError, OSError, json.JSONDecodeError) as error:
        raise ClientError(f"bitcoind {method}: {error}") from error
    error_object = payload.get("error")
    if error_object:
        raise RpcError(method, error_object.get("code"), error_object.get("message", ""))
    return payload["result"]


def _error_payload(error: urllib.error.HTTPError, method: str) -> dict[str, Any]:
    if error.code == 401:
        raise ClientError(f"bitcoind {method}: unauthorized, check RPC credentials")
    try:
        return json.load(error)
    except json.JSONDecodeError as decode_error:
        raise ClientError(f"bitcoind {method}: HTTP {error.code}") from decode_error


def get_json(url: str) -> Any:
    """GET a URL and decode its JSON body."""
    request = urllib.request.Request(url, headers={"User-Agent": "p2poolv2-nightly-sync"})
    try:
        with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
            return json.load(response)
    except (urllib.error.URLError, OSError, json.JSONDecodeError) as error:
        raise ClientError(f"GET {url}: {error}") from error
