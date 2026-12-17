# Nightly testnet5 sync suite

Builds the latest release and `main`, syncs each from the public
testnet5 share chain with a fresh store, then upgrades a release
store to `main`, and alerts on failures and performance drift. The
target is a Linux box with a synced testnet5 bitcoind, where an
ansible role installs it and a systemd timer runs it nightly.

Status: preflight, runner, history, findings and a Pushgateway push
for a private Grafana dashboard. Grafana alert rules follow.

## Requirements

- Linux with systemd, bash, `flock` and `ip` (util-linux, iproute2),
  git, python3 3.11 or newer. Standard library only, nothing to pip
  install.
- rustup or cargo on the PATH, plus the RocksDB build dependencies
  (clang, cmake); `rust-toolchain.toml` picks the toolchain.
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
| `NIGHTLY_P2P_PORT` | `26886` |
| `NIGHTLY_STRATUM_PORT` | `3343` |
| `NIGHTLY_API_PORT` | `26897` |
| `NIGHTLY_MIN_FREE_GB` | `20` |
| `PRODUCTION_UNIT` | empty, e.g. `p2poolv2@testnet5.service` |
| `P2POOLV2_SOURCE_REPO` | `https://github.com/p2poolv2/p2poolv2.git` |
| `NIGHTLY_BOOTSTRAP_ADDRESS` | testnet address from `config.sample.toml` |
| `NIGHTLY_BLOCKED_IPS` | empty; space separated, e.g. the public IP |
| `NIGHTLY_SYNC_TIMEOUT_SECONDS` | `3600` per sync run |
| `NIGHTLY_POLL_INTERVAL_SECONDS` | `10` |
| `NIGHTLY_BUILD_TIMEOUT_SECONDS` | `5400` per build |
| `NIGHTLY_KEEP_RUN_DAYS` | `30` |
| `NIGHTLY_PUSHGATEWAY_URL` | empty: no push; e.g. `https://grafana.example.org/pushgateway` |
| `NIGHTLY_PUSHGATEWAY_USER` | empty: no basic auth |
| `NIGHTLY_PUSHGATEWAY_PASSWORD` | empty; needs `https` unless the gateway is local |

The nightly ports stay clear of the P2Poolv2 defaults and of a
production testnet5 instance on the same host. They also sit below
the kernel's ephemeral range (`net.ipv4.ip_local_port_range`, usually
32768-60999): any outgoing connection on the host can be given a port
in that range, which then makes the node's listen fail. Preflight
fails a nightly port in that range unless it is listed in
`net.ipv4.ip_local_reserved_ports`.

## Running by hand

```sh
scripts/nightly-sync/run.sh preflight   # checks only
scripts/nightly-sync/run.sh             # the whole nightly suite
scripts/nightly-sync/run.sh run --ref fix-branch
scripts/nightly-sync/run.sh run --local --ref fix-branch
```

`--ref` checks a branch before it merges: the main and upgrade runs
build `origin/<ref>` (a branch pushed to `P2POOLV2_SOURCE_REPO`, or a
commit) instead of `origin/main`. The release run is unchanged. The
run kind stays `main`, and each result's `label` names the ref, so a
branch run is never mistaken for a main run.

`--local` takes the ref from the checkout `run.sh` lives in instead,
so a branch can be checked before it is pushed. `--ref` is then a
local branch name or `HEAD`. Only commits are built, never
uncommitted changes; the run warns when the checkout has any. The
label is `local:<ref>`.

Exit codes: 0 ok, 1 regression, 2 infrastructure failure (preflight
or fetching the source), 3 bad env file or settings, 4 another run
holds the lock.

## What a run does

1. Preflight (below).
2. Clone or fetch the repo into `<state>/src`, a checkout used only
   by this suite. Pick the highest `v<major>.<minor>.<patch>` tag
   (no `-rc`) and `origin/main`, or `origin/<ref>` with `--ref`.
3. Build `p2poolv2` and `verify_chain` for each, sharing
   `<state>/target`. Binaries are kept in `<state>/builds/<commit>/`,
   so an unchanged commit is not rebuilt.
4. Sync three times, one after another:
   - `release`: the release on a fresh store;
   - `main`: main on a fresh store;
   - `upgrade`: main on the store the release run left, which runs
     any store migrations main adds and catches up the shares mined
     since. Skipped if the release run failed.
5. Write `summary.json`, judge the night against the history
   (`findings.json`), append tonight's records to
   `<state>/history.json`, then push the night to the Pushgateway if
   one is configured.

Each sync writes a config with this host's addresses plus
`NIGHTLY_BLOCKED_IPS` in `blocked_ips`, so the node syncs from public
peers only, never from a production node on the same host. It polls
the local and reference `/chain_info` and the local `/peers` every
poll interval. The run is done when the local confirmed tip equals
the reference tip of this poll or the previous one, and the local
candidate equals the confirmed tip. Then the node gets SIGTERM and
`verify_chain` checks the store.

Verdicts, the first failure wins: `crashed` (exited before syncing),
`timeout`, `diverged` (reached the reference height on another tip),
`shutdown_hung` (no exit 120s after SIGTERM), `bad_exit`, `panic` (in
the node log), `not_isolated` (connected to a peer on this host),
`verify_chain_failed`. Also `build_failed` and `skipped`.

## Files

```
<state>/history.json   one record per sync run, plus infra nights
<state>/runs/<UTC timestamp>/
  run.log  preflight.json  summary.json  findings.json
  build-release.log  build-main.log
  release/ main/ upgrade/
    config.toml (0600)  node.log  timeline.csv  verify_chain.log
    result.json  store.db/ (release and main only)  stats/
```

`timeline.csv` records heights and peer counts each poll, never peer
addresses. `result.json` holds the phase times (first peer, headers
caught up, synced), shares per second, peak RSS, CPU time, store size,
log error counts and the verdict. Stores of earlier runs are deleted
at the start of each run; whole runs after `NIGHTLY_KEEP_RUN_DAYS`.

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
| `ephemeral_ports` | a nightly port is in the unreserved ephemeral range |
| `free_space` | state dir has less than `NIGHTLY_MIN_FREE_GB` |
| `bitcoind_pin` | info: testnet5 bitcoind branch moved |
| `production_unit` | info: state of the host's production node |

(*) A bitcoind without the `getzmqnotifications` RPC is checked by a
TCP connect to the endpoint instead.

## History and findings

Each sync run adds a record to `history.json`: run, kind, label,
commit, verdict, phase times, shares per second, peak RSS, CPU time,
store size, log counts and the bitcoind version. A night that never
reaches the syncs (preflight or fetch failure) adds one `infra`
record, so gaps in the trend are explained. The file is rewritten
through a temp file and a rename.

`findings.json` lists what the night found, most severe first:

| Severity | When |
|---|---|
| `critical` | a run diverged from the reference chain |
| `alert` | a run failed; infra failed; a performance check breached two nights in a row |
| `warn` | a performance check breached for the first night; other `ERROR` lines |
| `info` | a kind is healthy again after a failure or breach |

Performance is judged by shares per second, which does not grow with
the chain the way wall time does:

- trend: below the median minus 3 MAD of the last 14 passing runs of
  the same kind, once 7 exist (release and main);
- main vs release: main more than 25% slower than the same night's
  release. Both meet the same public peers, so this is the primary
  regression signal.

Failed outbound dials (`Failed to connect to peer`) are counted as
`log_dial_failure_count`, apart from `log_error_count`: they are
normal churn on a public network. Any other `ERROR` line is a warning.

Runs with `--ref` or `--local` are recorded and checked against
main's baseline, but only runs of `main` itself form that baseline.

## Prometheus and Grafana

With `NIGHTLY_PUSHGATEWAY_URL` set, the end of each run pushes the
night to a Prometheus Pushgateway, one group per kind and track:

```
PUT <url>/metrics/job/p2poolv2_nightly/kind/<kind>/track/<track>
```

- `kind`: `release`, `main`, `upgrade`, `infra` and `findings`.
- `track`: `main` for the scheduled nightly, `branch` for `--ref` and
  `--local` runs, so a branch check never overwrites main's numbers.

Each PUT replaces its group, so series of an older ref or commit
vanish instead of lingering. Every metric is a gauge with a `ref`
label: run and last-pass timestamps, `passed`, `verdict{verdict}`,
`commit{commit}`, phase times, shares per second and the trend floor,
peak memory, CPU, store size, peers and log line counts. Findings are
pushed as `p2poolv2_nightly_finding{severity,finding_kind,check}`.

Prometheus must scrape the gateway with `honor_labels: true`, or the
pushed `job` and grouping labels are renamed `exported_*`. The gateway
can sit on another host behind nginx with TLS and basic auth; the
runner only needs PUT on `/metrics/job/p2poolv2_nightly/`. A failed
push is a warning in `run.log` and does not change the exit code; the
dashboard's "Since last run" panel shows a missing night.

There are two dashboards, provisioned with the other Grafana
dashboards:

- `prometheus/grafana/dashboards/nightly-sync-provision.json` (uid
  `p2poolv2-nightly`) is private: it needs a Grafana login and has a
  `track` variable to show `branch` runs.
- `prometheus/grafana/dashboards-public/nightly-sync-public.json`
  (uid `p2poolv2-nightly-pub`) is the variable-free copy for Grafana's
  *Share externally*. Its queries are fixed to `track="main"`, so
  branch names from `--ref` and `--local` runs never appear on it.
  Change both files together.

`history.json` stays the long-term record; the dashboards show what
Prometheus retains.

## Limits

- The node has no metric for shares rejected during sync, so only
  log `ERROR` lines are counted. They warn, never fail a run.
- The node logs failed outbound dials at `ERROR`, with the peer's
  address. Until that changes, they are only counted, and the sample
  error lines in `result.json` have IPv4 addresses redacted.

## Tests

```sh
cd scripts/nightly-sync && python3 -m unittest discover tests
```
