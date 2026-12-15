# Nightly testnet5 sync suite

Builds the latest release and `main`, syncs each from the public
testnet5 share chain with a fresh store, then upgrades a release
store to `main`, and alerts on failures and performance drift. The
target is a Linux box with a synced testnet5 bitcoind, where an
ansible role installs it and a systemd timer runs it nightly.

Status: preflight only. The runner, history, alerts and trend page
follow.

## Requirements

- Linux with systemd, bash, `flock` (util-linux), git, python3 3.11
  or newer. Standard library only, nothing to pip install.
- A synced testnet5 bitcoind, kept running outside this suite, with
  RPC and `zmqpubhashblock` on localhost (see `docs/testnet5.md`).

## Env file

`run.sh` loads `~/.config/p2poolv2-nightly/env` (override with
`NIGHTLY_ENV_FILE`) and refuses it unless it is mode 0600, because
it holds credentials. Every setting except the RPC credentials has a
default:

| Variable | Default |
|---|---|
| `BITCOIN_RPC_URL` | `http://127.0.0.1:18352` |
| `BITCOIN_RPC_USER` | required |
| `BITCOIN_RPC_PASSWORD` | required |
| `BITCOIN_ZMQ_HASHBLOCK` | `tcp://127.0.0.1:28335` |
| `BITCOIND_SOURCE_REPO` | `https://github.com/fjahr/bitcoin.git` |
| `BITCOIND_SOURCE_BRANCH` | `2026-07-t5-draft` |
| `BITCOIND_PINNED_COMMIT` | empty: report the branch head only |
| `REFERENCE_URL` | `https://testnet5.p2poolv2.org` |
| `NIGHTLY_STATE_DIR` | `~/.local/state/p2poolv2-nightly` |
| `NIGHTLY_P2P_PORT` | `57886` |
| `NIGHTLY_STRATUM_PORT` | `3343` |
| `NIGHTLY_API_PORT` | `46897` |
| `NIGHTLY_MIN_FREE_GB` | `20` |
| `PRODUCTION_UNIT` | empty, e.g. `p2poolv2@testnet5.service` |

The nightly ports stay clear of the P2Poolv2 defaults and of a
production testnet5 instance on the same host.

## Running by hand

```sh
scripts/nightly-sync/run.sh preflight
```

Each run gets `runs/<UTC timestamp>/` under the state dir with
`run.log` and `preflight.json`. A lock file in the state dir stops
runs from overlapping.

Exit codes: 0 ok, 2 infrastructure failure (preflight), 3 bad env
file or settings, 4 another run holds the lock.

## Preflight checks

A failed check is an infrastructure problem, reported apart from a
P2Poolv2 regression. Info checks never fail the run.

| Check | Fails when |
|---|---|
| `bitcoind_rpc` | RPC unreachable or credentials rejected |
| `bitcoind_genesis` | block 0 is not the testnet5 genesis |
| `bitcoind_synced` | in IBD, or blocks behind headers |
| `bitcoind_zmq` | no `pubhashblock` on `BITCOIN_ZMQ_HASHBLOCK` (*) |
| `bitcoind_version` | info: bitcoind build, for the history |
| `reference_node` | unreachable, wrong share genesis, or no tip |
| `port_*` | a nightly port is taken |
| `free_space` | state dir has less than `NIGHTLY_MIN_FREE_GB` |
| `bitcoind_pin` | info: testnet5 bitcoind branch moved |
| `production_unit` | info: state of the host's production node |

(*) A bitcoind without the `getzmqnotifications` RPC is checked by a
TCP connect to the endpoint instead.

## Tests

```sh
cd scripts/nightly-sync && python3 -m unittest discover tests
```
