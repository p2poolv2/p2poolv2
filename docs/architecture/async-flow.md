**The architecture files are LLM generated. The goal is make it easier
for new comers to the code base and other LLMs to quickly understand
the design and remain consistent with the design choices.**

# Async Flow and Concurrency Model

## The Node Actor Loop

`NodeActor::run` (`node/actor.rs`) owns the libp2p `Swarm` and is the only
task that polls it or calls it. It is a **non-blocking dispatcher**:

> Every `select!` arm body is a short synchronous handler. It either calls the
> `Swarm` directly (the loop owns it) or hands work to a worker through a
> bounded channel with `try_send`. No arm body awaits.

The arms:

| Source | Handler | What it does |
|---|---|---|
| `swarm.select_next_some()` | `Node::handle_swarm_event` | Connection lifecycle, identify/ping/kademlia, request-response dispatch |
| `swarm_rx` (outbound ops) | `on_swarm_send` | Executes `SwarmSend` from workers: `send_request`, `send_response`, block broadcast, disconnect |
| `command_rx` (control plane) | `on_command` | `GetPeers`, `SendToPeer`, `BlockIp`, `Shutdown`, ... answered on oneshot replies |
| `workers.join_next_with_id()` | `on_worker_exit` | Supervision: a fatal error or panic in any worker stops the node |
| reconnect / sync-retry / kademlia intervals | inline / `on_sync_retry_tick` | Periodic swarm maintenance. The sync retry (60s, only while not current) is skipped while the confirmed tip keeps moving: during body sync each retry reply re-runs the missing-block scan on the ResponseWorker and stalls block responses, and every case the retry rescues (rejected batch, dead peer, dropped body, drained fetcher) stops the confirmed tip anyway |

The invariant is enforced by types: `handle_swarm_event` and the
request-response handlers are plain `fn`s, so an `.await` on a channel send
inside them does not compile. Code on the loop sends on the swarm through the
`RequestSender` trait (`send_request`, `disconnect_peer`) and builds messages
with the synchronous `build_handshake_message` / `build_getheaders_message`.
A non-async `#[test]` calling `dispatch_response` guards this.

**Why it matters.** The loop is the sole consumer of `swarm_tx`. If an arm
awaited a send on `swarm_tx` while the channel was full, nothing would drain
it and the node would stop answering P2P traffic and commands entirely -- the
2026-09-19 deadlock. With synchronous arms the loop drains `swarm_tx` every
iteration, so producers sending on it see bounded backpressure that always
completes.

**What may still run inline.** Driver-owned state (`connection_tracker`,
`peer_reconnector`, peer block knowledge) is updated in place; it has a single
owner and needs no lock. Three low-frequency handlers read the store on the
loop: the handshake on connection, the sync-retry locator, and
`Command::GetPplnsShares`. They are infrequent, so the read is accepted; if
profiling ever shows loop stalls, move them to `spawn_blocking` or a worker.

**Shutdown.** Every exit breaks the loop with a `StopReason` and runs one
teardown, `shut_down`: it stops all workers (`JoinSet::shutdown`) and only
then answers `Command::Shutdown`, or, for a fatal stop (worker failure, closed
command channel), signals `stopping_tx`, which the node binary treats as an
error exit. Workers are cancelled at their current await point; durable
effects go through the StoreWriter's atomic batches and in-memory state is
rebuilt on restart, so there is nothing to clean up.

## Workers and Channels

Heavy work runs on dedicated tasks, all spawned into the actor's `JoinSet`
except the per-peer services and the StoreWriter thread:

- **ResponseWorker** -- runs `handle_response` for inbound responses
  (`ShareHeaders` can mean up to `MAX_HEADERS_IN_RESPONSE` (900)
  `organise_header` calls). One task, FIFO, so each peer's header batches
  stay in order.
- **Per-peer service tasks** -- Tower stack (rate limit, inactivity) running
  inbound request handlers; one per connected peer.
- **BlockReceiver** -- persists received share blocks, resolves dependencies,
  queues validation.
- **BlockFetcher** -- distributes `GetData` requests across peers with timeouts.
- **ValidationWorker** -- context-free validation, one spawned task per block,
  concurrency capped by a semaphore sized to the CPU count.
- **OrganiseWorker** -- serial candidate-to-confirmed promotion.
- **EmissionWorker** -- turns stratum shares into share blocks (P2Poolv2
  mode).
- **PplnsShareWorker** -- stores hydrapool PPLNS shares that met their session
  difficulty; spawned by `build_node`, outside the actor.
- **StoreWriter** -- serializes all RocksDB writes on a `spawn_blocking` thread.
- **Electrum supervisor** -- runs the optional Electrum wallet server
  (`p2poolv2_electrum`); spawned by `build_node`, outside the actor, only
  when `[electrum] enabled = true`. See below.

Every channel is bounded, and every edge has an explicit policy:

| From -> To | Capacity | Policy on full |
|---|---|---|
| Actor -> per-peer service | max(rps, 16) | `try_send`; disconnect the peer |
| Actor -> ResponseWorker | 1024 | `try_send`; warn and drop (header sync re-requests, fetcher times out) |
| Actor -> BlockFetcher (`PeerRemoved`) | 8192 | `try_send`; warn (in-flight requests time out) |
| Workers / services -> Actor (`swarm_tx`) | 100 | awaited send; bounded because the actor always drains |
| ResponseWorker -> BlockReceiver | 8192 | awaited send |
| BlockReceiver -> ValidationWorker | 8192 | awaited send |
| BlockReceiver -> BlockFetcher | 8192 | awaited send |
| EmissionWorker -> ValidationWorker | 8192 | awaited send |
| Stratum connection -> PplnsShareWorker | 1000 | awaited send (enqueue only) |
| ValidationWorker -> OrganiseWorker | 512 | awaited send, holding the validation permit |
| OrganiseWorker -> ValidationWorker | 8192 | `try_send` for startup and side parents, `reserve` alongside receive for deferred candidates |
| ResponseWorker -> OrganiseWorker (candidate changed signal) | 1 stored permit (`Notify`) | `notify_one`, never blocks; repeats collapse into one permit, never lost |
| OrganiseWorker (`Share`), actor (`Peer`) -> monitoring broadcast (API `/ws` clients, Electrum tip watcher) | 256 | `broadcast` send, never blocks; a receiver that falls behind gets `Lagged` and skips ahead |

**The cycle rule.** The channel graph must have no cycle of awaited sends.
Where a cycle is unavoidable, at least one edge in it is non-blocking:

- `swarm_tx` <-> actor: the actor never awaits; it drains `swarm_tx` and
  hands inbound work out with `try_send`.
- Validation <-> Organise uses `select!` to receive results while reserving a
  slot for a stored candidate. A full validation channel cannot prevent a
  parent result from reaching organise.

**Validation permits.** A validation task holds its semaphore permit until it
finishes, including the broadcast send on `swarm_tx`. The permit therefore also
bounds how many validated blocks can wait on a full `swarm_tx`. Releasing it
before the broadcast would let tasks pile up without limit, so do not.

When adding a channel, add it to this table with its capacity and policy, and
check that it does not close a cycle of awaited sends.

## Electrum Server Supervision

The Electrum server is the one task whose failure does not stop the node.
Every other worker failure is fatal (actor supervision above, and the
`ShutdownReason::Error` sends in `build_node`), because those tasks are the
node's job. Electrum is opt-in, read-only and not needed for mining, so
`start_electrum_server` runs it under its own supervisor:

- `supervise` loops `run_server`. A returned error (bind failure, or
  `MAX_CONSECUTIVE_ACCEPT_ERRORS` accept failures in a row) is logged and
  the listener is rebound after a backoff of 1s doubling to 60s, reset once
  an instance has run longer than 60s. It retries for as long as the node
  runs and never sends a `ShutdownReason`.
- `run_server` runs each connection as a task in a `JoinSet`, capped by a
  `max_connections` semaphore. A panicking connection task is logged and
  reaped; the server keeps running. Release builds are `panic = "abort"`,
  so this containment only applies to non-release builds.
- Shutdown is one `CancellationToken`, created in `build_node` and held by
  `NodeRunner`. Each server instance gets a child token and each connection
  a child of that, so one `cancel()` in `stop_all` reaches the backoff wait,
  the accept loop and every open connection. The server drains connections
  for up to 5s before aborting them, and `stop_all` waits up to
  `ELECTRUM_SHUTDOWN_TIMEOUT` (10s) for the supervisor task.

Electrum methods read the store through `ChainStoreHandle`, on a
`spawn_blocking` thread per request line, so RocksDB reads never run on the
tokio workers shared with P2P and stratum (WALLET_API_PLAN.md section 5.3).

The one channel into the node is the monitoring broadcast, which drives
`blockchain.headers.subscribe`:

- Each server instance runs one tip watcher (`tip.rs`), subscribed to the
  broadcast, under the instance's connection token. It stops with the
  instance and a restarted instance starts it again from a fresh tip read.
  `run_server` awaits that first read before it signals readiness and
  accepts connections, so a subscribe to a current node never finds the
  tip channel empty. If that read fails the instance returns the error and
  the supervisor restarts it with backoff; a later read failure in the
  watcher is logged and retried on the next event.
- The watcher coalesces: on each wake-up it discards every event already
  queued and reads the confirmed tip once, so a sync burst of thousands of
  `Share` events costs one read. `Lagged` is handled the same way, since
  only the latest tip matters. It publishes on a `watch` channel, only when
  the node is current and the tip changed.
- Connections hold a `watch` receiver and a `Session` (`session.rs`) with
  what the client subscribed to. A subscribe is answered from the watched
  tip, and every later change is pushed from it, so a client never receives
  a tip older than one it already has. The session moves to the blocking
  thread with each request line and back. The connection's `select!` is
  biased so a pending tip change is written before the next request is
  read.

## RocksDB Reads in Request Handlers

Request handlers (`getheaders`, `getblocks`, `getdata_block`) call
`ChainStoreHandle` methods that read RocksDB synchronously on the tokio
thread. These do NOT need `spawn_blocking` because:

1. RocksDB checks memtable then block cache before touching disk
2. At P2Pool scale, the working set of recent shares and headers fits
   comfortably in the block cache and OS page cache
3. Reads complete in single-digit microseconds in the common case
4. `spawn_blocking` overhead (thread scheduling, context switch, future
   wakeup) would cost more than the reads themselves

Write operations correctly use async channels to the StoreWriter thread
because they involve compaction-visible mutations and batch commits.

This rule covers the P2P request path. The REST API follows the
Electrum pattern instead: API traffic must never leave shares waiting
to be processed, and its handlers include range scans of up to 1000
rows. Every API store read, and the JSON serialisation of its
response, goes through `run_store_read` (`p2poolv2_api/src/api/store_read.rs`):

- The read runs on a `spawn_blocking` thread, so it never holds a
  tokio worker.
- At most `MAX_CONCURRENT_STORE_READS` (4) run at once. This bounds the
  CPU, block cache and disk the API takes from the StoreWriter. The
  slot moves into the blocking task, so it is held until the read
  returns even if the client has gone.
- A request that waits more than `STORE_READ_WAIT` (2s) for a slot gets
  503 with `Retry-After`. `/metrics` leaves out its store-backed
  series instead, and `/health` does not read the store at all.

## Memory Budget: Two Weeks at One Share per 10 Seconds

The chain retains two weeks of shares: 1,209,600 seconds / 10 = ~121,000 shares.

Per-share storage breakdown:

| Component               | Per share  | 121K shares |
|-------------------------|------------|-------------|
| ShareHeader (with uncles) | ~282 B   | ~34 MB      |
| BlockMetadata           | 38 B       | ~4.6 MB     |
| Indexes (height, children) | ~64 B   | ~7.7 MB     |
| Coinbase tx + share txids | ~120 B   | ~14.5 MB    |
| Bitcoin txids (~2000/share) | ~64 KB  | ~7.7 GB     |

Bitcoin transaction bodies are deduplicated across shares (~60 shares per
bitcoin block). Over two weeks that is ~2016 bitcoin blocks at ~1 MB each
= ~2 GB.

Totals:

- Core share chain (headers + metadata + indexes): ~60 MB
- Bitcoin txid lists per share: ~7.7 GB
- Deduplicated bitcoin tx bodies: ~2 GB
- Total on disk: ~10 GB

The core share chain (~60 MB) fits easily in the RocksDB block cache, so
`getheaders` and `getblocks` reads stay in memory. `getdata_block` serves
full shares including bitcoin txids (~7.7 GB total) which will not all fit
in a typical block cache (256 MB - 1 GB). Serving old shares may hit disk,
but this is acceptable because block fetching is decoupled to the
BlockFetcher worker and is not latency-critical.

## When to Revisit

- If the share chain grows large enough to exceed available memory
- If RocksDB compaction stalls become measurable under load
- If peer counts increase significantly beyond current expectations
