# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- The default stratum version rolling mask is the BIP 323 mask `1fffffe0`
  (reverted to the BIP 320 mask `1fffe000` in v0.16.3). BIP 320 offers
  negotiate down to `1fffe000`. `stratum.version_mask` must be exactly eight
  hexadecimal digits within `1fffffe0`; operators with a BIP 320-only fleet
  should set `version_mask = "1fffe000"`.
- `mining.configure` requires `version-rolling.min-bit-count` for
  `version-rolling` offers and returns a BIP 310 result for every requested
  extension. Declined offers (malformed, missing min-bit-count, or empty
  intersection) report `false` and leave the session mask unchanged;
  unsupported extensions (`minimum-difficulty`, `subscribe-extranonce` and
  unknown codes) report `false`.

### Fixed
- `mining.configure` replies for `version-rolling` now carry the BIP 310
  intersection of the configured and miner-offered masks (an omitted offer
  defaults to `ffffffff`) instead of the configured mask, so BIP 320 miners
  receive `1fffe000` from the `1fffffe0` default.
- `mining.submit` rejects `version_bits` outside the negotiated mask instead
  of silently stripping them.

## [v0.21.0] - 2026-12-21

The release has no store migration and no share chain consensus
change, so nodes do not all have to upgrade at the same time.

### Security

- Blocks received before the body of their parent or an uncle are held
  in a pending set capped at 1000 blocks. Earlier this was unbounded
  and could be used to attack running nodes.
- REST API handlers read the store and serialise their responses on
  blocking threads. API traffic no longer holds the tokio workers that
  process shares.

### Changed

- `/metrics` exposes found block gauges for the latest 100 bitcoin
- Electrum closes the client connection when a scripthash is malformed
  or its history cannot be read.
- Failed outgoing peer dials are logged at debug instead of error.
- Stratum logs a miner dropping its connection at debug. A line that
  is too long or is not UTF-8 is logged once at warn.
- The CLI `shares`, `candidates` and `dag` commands reject `--dot`
  without `--db-path`. Earlier they ignored `--dot` and printed JSON.
- The Nix flake uses nixpkgs 26.11.

### Fixed

- A node listening only on loopback no longer advertises its public IP
  automatically. Behind a local forwarder, set
  `network.external_address`.
- A stratum worker stays active while any of its connections is open.
- A stratum connection that ends with a read error runs the same
  cleanup as a normal disconnect, so the worker is marked inactive and
  no longer lingers in the saved mertics and stats.
- The CLI `info` command shows the genesis hash on an offline
  database instead of null.

## [v0.20.0] - 2026-12-17

This release adds an optional TLS listener for stratum and reports
peer round trip times in the `/peers` API. It has no store migration
and no share chain consensus change, so nodes do not all have to
upgrade at the same time.

Building from source now needs Rust 1.89 or newer.

### Added

- Optional stratum TLS listener for `stratum+ssl://` on a second
  port, next to the plain stratum port. Set `tls_port`,
  `tls_cert_path` and `tls_key_path` in `[stratum]` (all three or
  none). The certificate and key are loaded and checked at startup
  and reloaded when their contents change, checked every 60 seconds.
- The `/peers` API endpoint returns
  `latest_round_trip_time_milliseconds` and
  `smoothed_round_trip_time_milliseconds` for each peer, from the
  ping every 30 seconds, or `null` before the first successful ping.
- Peer connection close logs give the cause: active close, keep-alive
  timeout, or the I/O error kind.

### Changed

- DNS seeds are looked up in parallel, and addresses from each seed
  are dialed as soon as that seed answers, so a slow or unreachable
  seed no longer delays finding peers. Seeds are now resolved with the
  same resolver as `/dns` dial_peers, configured from
  /etc/resolv.conf, instead of the system getaddrinfo.
- The minimum supported Rust version is now 1.89, required by `aes`
  0.9.4, which the `snow` update pulls in.
- In Hydrapool mode the coinbase leaves out the share commitment
  OP_RETURN and its zero-value padding output, which Hydrapool does
  not use. The P2Poolv2 coinbase is unchanged.
- The API server, plain stratum, stratum TLS and Electrum accept a
  hostname and bind every address it resolves to, so a hostname with
  both IPv4 and IPv6 addresses serves clients on both. The API server
  earlier accepted only an IPv4 address and panicked on anything else.
- `network.dial_timeout_secs` now limits the whole connection setup.
  Earlier a fixed 10 second libp2p timeout applied first, so values
  above 10 had no effect. The default stays 10 seconds.
- Stale-tip sync retries rotate through every connected peer in turn.
  Earlier the peer was picked from the clock, so with some peer counts
  only one or two peers were ever asked.
- P2P messages with bytes left over after the decoded message are
  rejected.
- Config loading rejects a zero stratum start, minimum or maximum
  difficulty, a minimum difficulty above the maximum, a start
  difficulty outside the minimum and maximum, and a zero
  `max_requests_per_second`.
- A bitcoind `submitblock` rejection, such as `high-hash`, is logged
  as a failure with bitcoind's reason instead of as a successful
  submission.
- The CLI `gen-auth` command rejects usernames containing a colon,
  which basic authentication cannot carry.

### Fixed

- A peer listed more than once in `network.dial_peers` is dialed and
  retried once instead of once per entry.
- The node exits with an error instead of panicking when the
  `[stratum]` section is invalid, when it cannot listen on the P2P
  address, when the log file cannot be opened, or when bitcoind
  returns a non-numeric `getdifficulty` result. An invalid
  `[stratum]` section is now reported before the store is opened.
- The sim prints config load errors on stderr instead of exiting
  silently.
- The Nix package includes the static assets and genesis files.
- A candidate chain reorg that forked from the confirmed chain left the
  blocks it replaced marked as candidates. A later reorg could then
  start from one of them, leaving the candidate chain unlinked and
  clearing confirmed membership from blocks still on the confirmed
  chain. A fresh sync of testnet5 confirmed a competing branch at
  heights 1 to 13 this way, which `verify_chain` reports. Stores that
  already have it are not repaired; resync to fix them. Stale
  candidate marks in existing stores stop mattering once they fall
  below the prune target.

### Security

- Updated `snow` to 0.10.3 for a handshake error rollback that did not
  restore the cipher state (RUSTSEC-2026-0626).
- Updated `serde_json` to 1.0.157 for a published vulnerability.

## [v0.19.1] - 2026-11-30

This is a security release. All P2Poolv2 nodes should upgrade.

Nodes on v0.19.0 and earlier accept shares that v0.19.1 rejects, so
mixed networks can split until operators upgrade.

### Security

- Share validation limits donation and fee to at most 200 basis
  points (2%) each, and their sum to at most 200 basis points. Earlier
  versions accepted up to 10000 basis points for each, which let a
  malicious miner pay the whole block reward to itself through the fee
  or donation outputs when its share found a bitcoin block. A share
  header above the limit is now rejected on arrival, before relay.

### Changed

- In P2Poolv2 mode the node refuses to start when the stratum config
  sets `donation` or `fee` above 200 basis points, or their sum above
  200 basis points. Hydrapool mode keeps the 10000 basis points limit.

## [v0.19.0] - 2026-11-29

This release requires Bitcoin Core 29.0 or newer. The node now needs
bitcoin with `blockreservedweight` config option so the node's
coinbase fits in a block (see the README).

On first start the node migrates its store to schema version 2, which
indexes transactions by wtxid. The migration runs automatically and
cannot be undone. v0.18.0 and earlier do not check the schema version
and misread a migrated store, so do not downgrade onto it; start an
earlier version from a fresh data directory. 

P2P messages are unchanged on the wire for nodes on earlier versions,
so nodes don't all have to upgrade at the same time.

### Added

- Testnet5 DNS seed `seed.p2pool.testnet5.roose.io`.
- `/found_blocks` API endpoint listing the bitcoin blocks found by the
  pool. It has a `num` parameter (default 10, at most 100). A new a
  found blocks panel on the API dashboard.
- Node has support for fork activation now. No fork is included in
  this release, but we have the groundwork for it. Fork heights are
  hard coded, and new `[forks]` config section overrides those fork
  heights for development or private networks. The node logs a warning
  for each override to let the operator know they are on a custom
  network.
- Store schema versioning and automatic migrations in
  `Store::new`. The CLI `db version` command reports the schema
  version, and a CLI binary that is too old for a store asks user to
  point to a matching version of store instead of downgrading the
  store.
- P2P request-response protocol versioning. Nodes offer protocol
  `1.1.0` and `1.0.0` and negotiate through libp2p. This is then used
  to handle dense height sync changes.
- Add metric `stale_shares_dropped_total` and a Grafana node dashboard
  panel. The metric counts found shares dropped because if they are
  too stale to ever become uncles. The chain can privately grow on
  such blocks and once it has more weight than main chain, all nodes
  will reorg.
- New grafana table listing every coinbase output instead of limiting to
  top 25.
- The store directory is logged at startup to help developers.x
- `docs/testnet5.md` explains how to get a `tp2pool1...` share chain
  address.

### Changed

- The `/pplns_shares` API endpoint takes `start_time` and `end_time` as unix
  seconds instead of RFC 3339 strings, e.g.
  `/pplns_shares?start_time=1760730000&end_time=1760730600`. Clients sending
  RFC 3339 strings now get 400 Bad Request.
- The `/share` API endpoint returns `time` and `bitcoin_header.time` as unix
  seconds instead of a formatted UTC string, matching `/shares` and the
  WebSocket events.
- The CLI share lookup prints `time` and `bitcoin_header.time` as unix
  seconds instead of a formatted UTC string, and `shares --dot` and
  `candidates --dot` labels show unix seconds instead of `HH:MM:SS`.
- The node shuts down when bitcoind requires a rule P2Poolv2 does not
  implement, and logs an error naming the rule. This prevents nodes
  hashing on blocks that may be invalid..  This covers bitcoind
  rejecting the `getblocktemplate` request parameters
  (`RPC_INVALID_PARAMETER`, which Bitcoin Core returns when an active
  deployment needs an undeclared rule), and a template that marks such
  a rule required (`!` prefix).
- The bitcoind RPC client reports a JSON-RPC error carried in a non-200
  HTTP reply as an RPC error with bitcoind's code and message, instead of
  an HTTP error holding the raw body.
- Stratum rejects a share whose extranonce2 is not the 8 bytes announced in
  `mining.subscribe`.
- Stratum rejects coinbases reconstructed from `mining.submit` that
  result in bytes left over after decoding.  The miner can no longer
  shift the coinbase's BIP54 nSequence and nLockTime.
- The node requires Bitcoin Core 29.0 or newer and exits at startup with the
  required version otherwise. Each block template is checked for room for
  the coinbase the node builds; if it leaves too little, the node logs that
  `blockreservedweight` must be raised and shuts down, instead of handing out
  work for blocks that would be rejected. The sample bitcoind configs set
  `blockreservedweight=104000`.
- Transactions and their inputs are stored by wtxid instead of txid. The
  txid index is kept for Electrum and for serving blocks to syncing peers.
- A share found on work whose base is more than the maximum uncle depth below
  the mining base is dropped instead of stored as an orphan, since no later
  share can reference it. A share that meets bitcoin difficulty is still kept
  and relayed.
- Stratum sends new work whenever the mining base moves, including when this
  node's own shares become valid ahead of the confirmed tip, instead of only
  when the confirmed tip catches up with the candidate tip.
- A difficulty set with `d=` in the stratum password is no longer replaced
  by a lower `mining.suggest_difficulty` from the miner.
- Header sync continues through heights holding many shares instead of
  refusing to serve or fetch them.
- The stratum first share timeout log names the remote address, and the
  notify JSON is logged at debug level.

### Removed

- The `chrono` dependency, which is unmaintained (RUSTSEC-2026-0543).

### Fixed

- A network partition healing no longer slows down or stalls the share chain.
  A block already validated is not validated or relayed again, organising a
  long fork rooted deep in the confirmed chain is much faster, a candidate
  chain change is never lost when the organise channel is full, header sync
  organises a newly forked candidate chain, and a candidate fork below the
  confirmed tip is revalidated on restart.
- Coinbases shaped txs are checked to be allowed only at index 0.
- A store error while answering `getshareheaders` no longer sends an empty
  reply that the peer reads as the end of headers.
- An extreme difficulty no longer overflows payout distribution or a miner's
  unaccounted share count; both are checked, and the share count caps at
  `u64::MAX` with a warning.
- The Grafana coinbase pie chart shows the top 25 outputs, rather than the
  first 25 in output order.
- The CLI `db version` command works on a migrated store.
- A read-only store open, as used by the CLI, refuses a store with column
  families the binary does not know instead of deleting them on close.

### Security

- Share header timestamps more than 120 seconds in the future are rejected
  on header arrival, not only during block validation, so they cannot stall
  sync or distort ASERT.
- Donation and fee above 10000 basis points are rejected in share headers,
  in expected coinbase outputs and in the stratum config, instead of
  underflowing the payout split and panicking.
- Indexing transactions by wtxid stops a transaction with a different
  witness from overwriting a stored block's transaction data.
- Updated `libz` and `url` for cargo-deny advisories (RUSTSEC-2026-0592).
- Updated `curve25519-dalek` to 5.1.0 for an AVX-512 scalar
  multiplication bug (RUSTSEC-2026-0620).

## [v0.18.0] - 2026-11-14

This release moves testnet5 from the rehearsal chain to the final BIP 95
chain, mined on 2026-11-14. The testnet5 share chain is reset: testnet5 nodes
must upgrade, rebuild Bitcoin Core for the new chain and start both bitcoind
and p2poolv2 from fresh data directories. Testnet4 and mainnet are unchanged.

### Added

- `dial_peers` accepts hostnames as `/dns4/`, `/dns6/` or `/dns/` multiaddrs,
  resolved when the node dials them. Only hostnames listed in `dial_peers` are
  dialed; `/dns` addresses learned from peers through Kademlia are ignored.

### Changed

- The testnet5 share chain genesis anchors on block 35
  (`00000000000002bd...b3b8`) of the final BIP 95 testnet5 chain, replacing
  the rehearsal chain genesis. `docs/testnet5.md` now builds Bitcoin Core from
  PR #35861 patched with the final genesis parameters.

### Fixed

- The node no longer redials a `dial_peers` peer while an earlier dial to it
  is still pending, and backs off after dials that fail asynchronously.
- A host without a usable resolver config (no `/etc/resolv.conf` or no
  nameservers, as in some minimal containers) no longer stops the node. It
  warns and runs with `/ip4` and `/ip6` peers only; `/dns` dials fail.

### Security

- Blocked IPs are checked after a `/dns` address resolves, so a hostname
  that resolves to a blocked IP is not dialed.

## [v0.17.0] - 2026-11-11

This release adds testnet5 and changes share chain consensus: uncle work now
counts toward chain work. Nodes running earlier versions compute different
chain work for the same headers, so every node on a share chain must upgrade
together.

### Added

- Testnet5 (BIP 95) support, mining on the bootstrap rehearsal chain run at
  `lapis.erisian.com.au`. Set `network = "testnet5"`. Testnet5 has its own
  share chain genesis, anchored on the rehearsal chain's genesis block
  (`00000000000027fb...42d7`), and its own P2P protocol string, so testnet5
  nodes never connect to testnet4 nodes. The genesis share is replaced once
  the final BIP 95 genesis is mined, which will need a testnet5 share chain
  reset. Addresses use testnet4 formats: `tb1...` bitcoin addresses and
  `tp2pool1...` share chain addresses. See `docs/testnet5.md` for building and
  running a testnet5 Bitcoin Core node.
- Testnet5 DNS seed `seed.testnet5.p2poolv2.org`. Testnet5 nodes listen on
  P2P port 56886.
- Electrum wallet server over the share chain, in the new `[electrum]` config
  section (off by default, binds localhost). Supports `server.version`,
  `server.ping`, `server.banner`, `server.features`,
  `blockchain.block.header`, `blockchain.headers.subscribe`,
  `blockchain.transaction.get`, `blockchain.scripthash.get_history`,
  `blockchain.scripthash.subscribe` and `blockchain.scripthash.unsubscribe`,
  with scripthash notifications. The server is supervised and restarted if
  it fails.
- Nix flake with a development shell and crane-based package builds.
- Ansible role to install Prometheus and Grafana natively, with provisioned
  dashboards. Ansible can also build p2poolv2 from source on the host
  (`p2poolv2_install_method: source`), and the nginx role supports Arch
  Linux.
- Share difficulty in the log line for a confirmed share.

### Changed

- Uncle work counts toward share chain work. Header sync waits for a header's
  uncles as it waits for its parent, and uncles are validated during header
  sync.
- A share may not include an uncle already referenced by one of its
  ancestors. Shares built by the node exclude such uncles.
- `getblocktemplate` requests declare the BIP 54 `consensuscleanup` rule on
  every network. Testnet5 bitcoind refuses templates to clients that do not
  declare it; nodes that do not know the rule ignore it.
- The startup log and the found blocks `network` label in `/metrics` use the
  chain name, so testnet5 shows as `testnet5` rather than `testnet4`. The
  startup log now says `main` for mainnet, where it said `bitcoin`.
- The Grafana found blocks table links to the block explorer from a new
  Explorer column instead of the block hash. Chains without a public explorer
  (testnet5) show no link.
- Ansible no longer manages certbot certificates.

### Fixed

- In Hydrapool mode, the node again ignores a change of share chain genesis.
- The vendored libzmq build no longer crashes with SIGSEGV when the compiler
  enables AVX by default.
- The Docker node image build copies the `p2poolv2_electrum` crate.

### Security

- Updated `tokio`, `zstd` and `crypto-bigint` for cargo-deny advisories, and
  upgraded `sha2` and `hmac`.
- Removed the unused `k256` secp256k1 dependency from libp2p.

## [v0.16.3] - 2026-11-06

### Fixed

- The default stratum version rolling mask is back to the BIP320 mask
  `1fffe000`, reverting the v0.16.0 switch to the BIP323 mask `1fffffe0`.
  Some miners, such as Antminer S19, reject a `mining.configure` reply with
  bits they did not offer and fail to initiate stratum. Existing deployments
  should set `version_mask = "1fffe000"` in their config.

## [v0.16.2] - 2026-10-21

### Added

- Built-in DNS seeds, compiled in per network like Bitcoin's chainparams.
  Testnet4 uses `seed.testnet4.p2poolv2.org`. Seeds are a fallback only: they
  are queried at startup when no `dial_peers` are configured, or 10s after
  startup when `dial_peers` are set but none connected. At most 16 addresses
  are taken from one seed. The new `network.dns_seed` option (default `true`)
  turns them off.

### Changed

- `network.dial_peers` is now optional and defaults to empty, so a node can
  find its peers through the DNS seeds alone.
- A node without a `listen_address` now still dials its `dial_peers`.

### Fixed

- In Hydrapool mode, a PPLNS share is stored only when its hash meets
  the session difficulty it is credited at. Since share chain
  emissions were added, shares below the session difficulty were
  stored and credited at the full session difficulty. Hydrapool shares
  now go to a dedicated PPLNS share worker and are never emitted to
  the share chain.

### Security

- Updated `rustls-webpki` to 0.103.16.

## [v0.16.1] - 2026-10-20

This release changes the testnet4 genesis share. Testnet4 needs a chain reset,
and existing testnet4 share chain stores must be cleared.

### Fixed

- The testnet4 genesis timestamp moves from 2026-09-06 13:30 UTC to
  2026-10-20 05:00 UTC. ASERT measures elapsed time from the genesis
  timestamp, so the six week gap before the v0.16.0 chain started held the
  share target at the easiest allowed value. The genesis hash changes, so
  v0.16.1 testnet4 nodes do not connect to v0.16.0 testnet4 nodes.

## [v0.16.0] - 2026-10-19

This release changes consensus and the store format. It needs a chain reset,
and existing share chain stores must be cleared.

### Changed

- Every share header field is now bound to the proof of work, so one bitcoin
  header can no longer stand behind many share hashes. The share commitment
  moves to the last output of the bitcoin coinbase (`OP_RETURN` after the
  BIP141 witness commitment, with zero padding before it). Each header carries
  a `CoinbaseProof`: a SHA256 midstate of the coinbase prefix, its length and
  the share witness root. Header sync verifies every header's proof against its
  coinbase merkle branch before storing it. The commitment also digests the
  miner bitcoin address and the share witness root (`share_witness_root`
  replaces `non_coinbase_root`). This is a consensus change.
- The header's `merkle_root`, `coinbase_value`, aux flags, extranonce,
  nanosecond timestamp and witness commitment are removed. The share block now
  carries the bitcoin coinbase the miner hashed, stored in a new
  `BitcoinCoinbase` column family, and payout validation reads those values
  back out of it. The API and CLI report the share witness root instead of the
  merkle root.
- `ShareHeaders` responses are now a `ShareHeaderBatch`. Each distinct
  coinbase merkle branch is sent once, and headers omit the bitcoin merkle root
  that the proof and branch give back. Addresses encode as a network class
  byte plus the script pubkey. `MAX_HEADERS_IN_RESPONSE` drops from 1,500 to
  900, and header merkle branches are kept in a new `TemplateMerkleBranches`
  column family so pruned nodes can serve header sync.
- The pool signature is no longer part of consensus, so each node can tag the
  bitcoin coinbase with its own.
- The share chain PPLNS window no longer weights shares by a difficulty
  multiplier.
- A found block's coinbase now pays only shares that are mature for it. The
  PPLNS walk skips the shares less than `COINBASE_MATURITY` (6,048) below the
  paying share, the same depth spending a share coinbase needs, then pays the
  next `PPLNS_WINDOW_SHARES`. The first `COINBASE_MATURITY` shares of the chain
  are always mature for payout, so a young chain pays its shares and the paid
  set never shrinks; spending them still needs the full depth. This is a
  consensus change and needs a chain reset.
- Share chain outputs now expire at `PAYOUT_DEPTH` (`COINBASE_MATURITY +
  PPLNS_WINDOW_SHARES`, 127,008) instead of `PPLNS_WINDOW_SHARES`, so an output
  stays spendable for a full window after it matures. This is a consensus
  change.
- The full-validation zone, the PPLNS window cache and `PRUNE_DEPTH` grow with
  the maturity skip: the zone is `PAYOUT_DEPTH`, the cache holds
  `PAYOUT_DEPTH` plus its 1% buffer, and `PRUNE_DEPTH` is `2 * PAYOUT_DEPTH`
  (254,016). Nodes retain about 5% more block bodies.
- The default stratum version rolling mask is now the BIP323 mask `1fffffe0`
  (previously `1fffe000`).
- The P2P message size limit drops from 5 MB to 1 MB.
- The Rust toolchain is pinned to 1.99.0 for CI, development and the Docker
  build.
- Genesis shares are regenerated for every network and now load from raw
  `.dat` files. The genesis hash is part of the libp2p protocol string, so
  v0.16.0 nodes do not connect to nodes running earlier versions.
- The `p2poolv2_address` crate is renamed to `p2poolv2_wallet`.
- The mining base is now the highest-work valid block.
- The debug log file is truncated on restart, keeping its latest entries.

### Added

- Nodes now delete block bodies more than `PRUNE_DEPTH + PRUNE_INTERVAL`
  below the confirmed tip. Headers and their merkle branches are kept, so
  pruned nodes still serve header sync from genesis. Pruning runs
  automatically while the node is current. The candidate chain refuses a reorg
  whose fork point is below the prune target, or less than `MAX_UNCLES_DEPTH`
  above it.
- Found bitcoin blocks are recorded in a new `FoundBlocks` column family, so
  they survive restarts. `/metrics` reads them as `bitcoin_blocks_found_total`
  and `bitcoin_block_found_time_seconds`, labeled with block hash, height and
  miner. This replaces the in-memory list persisted in `pool_stats.json`.
- The Grafana pool dashboards show a found blocks table with block explorer
  links, and the public dashboard shows a 1h average hashrate.
- P2P health metrics (`p2p_` prefix: peers, ping failures, message failures,
  dropped messages) on `/metrics`, with a P2P health row on the private node
  dashboard.
- The node dashboard links to Grafana.
- `docs/architecture/payout-distribution.md` describes the whole payout
  scheme, including the maturity window. `docs/architecture/pruning.md` and
  `docs/architecture/mine-on-bitcoin-chain.md` describe pruning and the planned
  rule for mining on the active bitcoin chain.

### Fixed

- The node no longer deadlocks under flaky network conditions. The event loop
  awaited a swarm channel that only it drained. Swarm responses are now
  handled in their own task, workers are supervised in a `JoinSet`, and every
  exit goes through one teardown.
- Connections to a peer no longer pile up when the link is flaky. Peers are
  tracked by dial address, redials are skipped while connected, idle
  connections are closed, and at most two connections per peer are allowed.
  Ping failures now disconnect the peer.
- Sync no longer stalls during initial body sync. A full header sync scanning
  the whole chain every minute is now gated, restarts sync headers from the
  candidate tip, and a handshake requests headers unless the peer's tip is
  already validated (a taller but lower-work tip no longer skips it).
- A node restart no longer gets stuck on candidates that have bodies but were
  never validated. They are revalidated in batches on startup, and a parent
  with a body that is not yet validated is redriven when its child arrives.
- Bodies with a repeated share transaction (CVE-2012-2459), a bitcoin coinbase
  with a witness, or a coinbase other than the one the header's proof gives
  are rejected at the admission gate, before they can mark the real block
  invalid. The share block size check now includes the bitcoin coinbase.
- The admission gate now verifies the coinbase proof of every header. It had
  exempted any header with an all-zeros parent.
- `ShareHeaderBatch` decoding rejects branch and header counts above a full
  response before allocating.

### Removed

- The `store.background_task_frequency_hours` config option. Background
  cleanup now runs every 6 hours, fixed in code. Existing configs that still
  set it keep loading; the value is ignored.

### Security

- Updated `rustls` to 0.23.46, flagged by `cargo-deny`.

## [v0.15.3] - 2026-09-21

### Changed

- Relicensed from AGPL-3.0-or-later to the dual license `MIT OR Apache-2.0`.
  `LICENSE` is replaced by `LICENSE-MIT` and `LICENSE-APACHE`, and every source
  file now carries an SPDX header instead of the GPL notice. Downstream users
  may take the project under either license at their option.

### Fixed

- Block fetching no longer degrades to quadratic time on a large initial sync.
  Duplicate detection across the pending and backlog queues used nested linear
  scans, so fetching the whole chain could spend a long time enqueuing before it
  dispatched a single request. It now uses a hash-set membership index and
  begins requesting block bodies immediately, while the queues keep their
  request order.
- `p2poolv2_cli db cleanup-dense-heights` now collapses a dense height to its
  real chain block. It invalidates off-chain `BlockValid` siblings (shares this
  node mined onto a losing fork), not only `HeaderValid` ones, and processes
  heights top-down so flood siblings that merely reference each other as uncles
  are removed as well; genuine uncles referenced by a served block are kept.
  Previously such heights stayed dense and could still stop peers syncing past
  them.

### Security

- Updated `rustls` to 0.23.45, resolving RUSTSEC-2026-0285: version 0.23.43 could
  accept a TLS 1.3 handshake message packed into the same record as a preceding
  key-changing message, contrary to RFC 8446 section 5.1. The handshake
  transcript remains authenticated, so this could not alter or complete a
  handshake.

## [v0.15.2] - 2026-09-06

### Fixed

- Increase docker action timeout on github

### Removed

- x86_64 macOS (Intel) release binaries
- linux/arm/v7 docker images

## [v0.15.1] - 2026-09-06

### Breaking

- Environment variable overrides now use `__` between a config section and its
  key: `P2POOL_STORE__PATH`, not `P2POOL_STORE_PATH`. A single underscore could
  not address a field whose own name contains one, so
  `P2POOL_STORE_PPLNS_TTL_DAYS` resolved to `store.pplns.ttl.days` and was
  silently discarded. Operators setting any `P2POOL_*` override must add the
  second underscore. `P2POOL_CONFIG` and `P2POOL_STATIC_DIR` are unaffected;
  they are read directly rather than through the config crate.
- RocksDB engine moves from 10.4.2 to 11.8.1 with the `rocksdb` 0.25 upgrade,
  and libp2p moves from 0.53 to 0.56. Both are format-relevant and land
  together with the planned chain reset.
- docker-compose now requires `NETWORK` in `.env` and refuses to start without
  it. It selects bitcoind's config file and p2poolv2's share chain and store
  directory, so one value keeps them on the same chain. It overrides `network`
  in a mounted `config.toml`, which is ignored under compose.
- The libp2p protocol strings now carry the share chain genesis hash as well as
  the bitcoin network: `/p2pool/<network>/<genesis prefix>/1.0.0`, used for the
  request-response protocol, Kademlia, Identify and the Noise prologue. Nodes on
  different share chains no longer negotiate a protocol, so a node on an older
  release cannot connect to one on this release. The genesis hash is derived in
  code rather than taken from config, so a chain cannot be joined by mistyping a
  network name.
- The testnet4 share chain genesis moves to bitcoin block
  `0000000000a57b6dd9b7340a2e2cbb7069a0ccdf28f3db69070ea89d7287444b` at height
  151197, resetting that share chain. Existing testnet4 stores are on the old
  chain and must be deleted.

### Added

- `cargo-deny` in CI, checking advisories, licences, duplicate versions and
  source registries, with a `deny.toml` policy and `just deny`. Licence, ban
  and source violations block; advisories run non-blocking with a daily
  schedule, so a newly published advisory does not stop an unrelated merge.
- Dependabot for cargo, GitHub Actions and Docker base images, weekly.
  Semver-compatible cargo updates arrive as one grouped PR. Majors are left to
  Dependabot except for libp2p, rocksdb and bitcoinconsensus, and bitcoin is
  also held at minor because 0.32 to 0.33 changes consensus serialization.
- Known-answer tests for `password_to_hmac` and `build_basic_auth_header`,
  pinning the values that operator `auth_token` config depends on.
- Characterisation tests for environment-variable overrides, including the
  exact keys docker-compose sets.
- Startup check that the genesis this node is built for matches the one the
  store was built on. A store holding another share chain now fails with
  `GenesisMismatch` naming both hashes and telling the operator to delete the
  store directory, instead of quietly keeping two chains in one database and
  serving the heavier old one to peers on the new chain. The check reads the
  share header, which pruning never removes.

### Changed

- Dependencies updated across the tree. Packages with known advisories drop
  from 25 to 3, and the lockfile from 574 packages to 542. The three that
  remain are blocked upstream in libp2p and are recorded in `deny.toml` with
  the conditions for removing them.
- `reqwest` 0.13 changes what `default-tls` means, so TLS moves from OpenSSL to
  rustls. `openssl`, `openssl-sys`, `native-tls` and `hyper-tls` leave the tree
  entirely. Certificate trust is unchanged: `rustls-platform-verifier` still
  uses the platform trust store.
- Container base images move to Debian 13 (trixie) for both build and runtime
  stages, and the runtime image now installs `ca-certificates`, which rustls
  requires when constructing an HTTPS client.
- CI lint runs `cargo clippy --workspace --all-targets --all-features
  -- -D warnings`, matching what AGENTS.md already required.
- GitHub Actions in `rust.yml` are pinned by commit SHA, as `docker.yml`
  already did.
- The node logs its P2P protocol string at startup, so an operator can see which
  share chain a node will peer on.
- CI runs coverage through `cargo nextest`, pins the remaining action hashes,
  builds on a newer Rust docker image, and skips the codecov upload on
  dependabot PRs, where the token is not available.

### Removed

- `void` and `rust_decimal` dependencies. libp2p 0.55 replaced `void::Void`
  with `std::convert::Infallible`, and `rust_decimal` had no references in any
  source file.

### Fixed

- `P2POOL_NETWORK_LISTEN_ADDRESS` in docker-compose silently did nothing,
  because it could not reach a field whose name contains an underscore. It now
  applies, with the same default the shipped config already used.
- docker-compose hardcoded the bitcoind endpoint to `127.0.0.1`, contradicting
  the `http://bitcoind:38332` in the shipped config. It is now passed through
  only when set, so platforms that inject it (Umbrel and similar) can, while
  everyone else keeps the value from their `config.toml`. Neither this nor the
  chain override had any effect before, because both named a `bitcoin` config
  section that does not exist.
- `publish = false` had no effect on eight of the nine crates. Workspace
  package keys apply only where a member opts in, so those crates were
  publishable despite the workspace declaring otherwise.
- `OutgoingConnectionError` logged every failed outbound connection twice.

## [v0.14.1] - 2026-09-04

### Fixed

- Docker image build to handle new p2poolv2_address crate.

## [v0.14.0] - 2026-09-04

### Added

- Share chain addresses: a new `p2poolv2_address` crate encoding a taproot
  output key as bech32m under a P2Poolv2 human readable part (`p2pool`,
  `tp2pool`, `sp2pool`, `rp2pool`). Witness version 1 only; testnet3 is
  unsupported.
- `ShareHeader.miner_address`, the share chain owner of a share's coinbase
  output, alongside the existing `miner_bitcoin_address` that receives the
  bitcoin payout. The two are never derived from one another. It is stored as
  the taproot witness program an address encodes, not as the address, because
  an address also names a network and the network is not consensus data.
- `p2p=<address>` in the stratum password, naming the share chain address for
  a miner's shares. Combines with the existing `d=` and `th=` hints.
- Any well formed P2TR share chain address is accepted, including one whose
  output key is not a curve point. Bitcoin lets anyone pay to such an output
  and it is unspendable at the owner's own cost, while rejecting it would have
  put an elliptic curve operation on every share header decode.
- Optional `[stratum] miner_address`. When set it owns every share the pool
  mines, so miners need no password change; a miner sending a different
  address is rejected.
- Prometheus pool metrics and Grafana dashboards for the pool, node, and
  users, with provisioning and import-ready public variants.
- Pool-wide block fund tracking, with effort reset only on a pool-wide
  block find rather than on every bitcoin block.
- Grafana dashboard setup instructions in the README.
- `p2poolv2_cli address`, which encodes a taproot output key as a share chain
  address. It takes the `witness_program` field of `bitcoin-cli
  getaddressinfo` on stdin or as an argument, applies no tweak because the
  wallet already did, and checks the key is a curve point so a typo cannot
  produce an address whose shares nobody can spend. It needs no running node
  and no config file, and it never sees a private key.
- A security policy file.

### Changed

- **BREAKING (consensus):** share chain restart on all networks. `ShareHeader`
  gained `miner_address` and the share coinbase now pays it, so every share
  block hash changes, genesis included. The commitment hash embedded in the
  bitcoin coinbase scriptSig changes with it. `miner_address` is encoded as a
  witness version byte, a length byte and the program, rather than as an
  address string. An address string would have carried the human readable
  part, which names a network and is covered by `block_hash`, so one owner
  could be spelled four ways and each spelling would have been a distinct
  share block carrying the same proof of work. The version travels in the
  encoding, so accepting a further witness version later is a policy change
  rather than a format break, and validation rejects anything but P2TR.
- **BREAKING (consensus):** the share coinbase carries the weak block hash in
  its scriptSig, and is no longer covered by the share commitment. Every share
  a miner produced was previously byte identical -- null prevout, empty
  scriptSig, and a payout derived only from the address -- so one miner's
  shares all shared a txid and their share units collided on a single
  outpoint. A miner with ten thousand shares held one. The weak block hash is
  unique per share by construction, because `prev_share_blockhash` is in the
  commitment, so a replay under a different parent changes the commitment, the
  bitcoin coinbase, and therefore the hash.

  This required the commitment to stop covering the coinbase, which would
  otherwise be circular: the commitment is fixed before the miner hashes,
  while the weak block hash exists only afterwards. `ShareCommitment` drops
  `merkle_root` and gains `non_coinbase_root`, the merkle root over the share
  transactions excluding the coinbase, which is all zeros while share blocks
  carry nothing else. It also now digests `miner_address` directly: that used
  to be committed only through the coinbase that pays it, so with the coinbase
  outside the commitment it is the sole binding between a share's owner and
  its proof of work.

  `ShareHeader` is unchanged in shape. `merkle_root` keeps bitcoin's meaning,
  the root over all share transactions with the coinbase at leaf zero, and is
  computed at assembly from the final coinbase rather than copied from the
  commitment. `validate_share_coinbase` rebuilds the coinbase from the header
  and compares, which proves it is the canonical one rather than merely well
  shaped.
- **BREAKING (stratum):** in p2poolv2 mode, authorize is rejected unless a
  share chain address is available, either from `[stratum] miner_address` or
  from `p2p=<address>` in the miner's password. Hydrapool mode is unaffected,
  and rejects `miner_address` at startup.
- In p2poolv2 mode, config parsing rejects a network that has no share chain
  human readable part, and a configured `miner_address` is re-checked against
  the pool's network when a miner authorizes. Without the startup check the
  node ran and rejected every authorize forever, for a reason no miner could
  fix.
- **BREAKING (JSON API):** `miner_address` on the `/share`, `/shares`,
  `/share_headers`, `/candidates` and `/dag` endpoints, in `db-query` output
  and in WebSocket `Share` events now carries the share chain address. The bitcoin payout
  address moved to a new `miner_bitcoin_address` field. The key kept its name
  and changed meaning, so consumers must be updated rather than warned by a
  missing field.
- Share chain addresses are parsed with the same segwit decoder bitcoin uses
  for its own addresses, minus the restriction on the human readable part, so
  the BIP350 pairing of witness version to checksum applies: version 0
  requires bech32 and later versions bech32m. The 90 character segwit limit
  applies too.
- `db-query` renders a share chain owner as its witness program hex when no
  `--config` is given, since without one there is no network to choose a
  human readable part with. Pass `--config` to see the address form; the API
  and the WebSocket feed always have the configured network and always render
  the address.
- The dashboard shows both addresses, truncated client side.
- The `share_sync` test fixture is regenerated from a live signet node, with
  bitcoin headers carrying real proof of work mined under the two-address
  commitment and the per-share coinbase.
- `impl Encodable for ShareCommitment` is removed. It was a second, unused
  definition of the commitment byte layout that had already drifted from the
  one `hash()` uses, so it could only ever produce a digest no peer would
  reconstruct.
- The notify path no longer computes a share merkle root. The commitment does
  not cover the coinbase, so there is nothing per-miner left to compute there;
  the root was previously recomputed for every miner on every notify despite
  being constant for the life of a session.
- **BREAKING (JSON API):** the `status` field is renamed to
  `validation_status` on the `/share` and `/dag` endpoints and in
  `db-query` output; read the sibling `chain` field for chain position.
- Block metadata `Status` now tracks validation state only, with chain
  position moved to a separate `chain` field.
- `ValidationError` carries a failure kind (`Consensus`, `StoreAccess`,
  `Recoverable`) so a transient store failure no longer shuts the node down.
- Ingest-time prevout validation no longer judges whether a prevout's source
  is confirmed or whether the prevout is already spent. Both answers change
  with a reorg, so recording them as a permanent `Invalid` barred a
  higher-work fork from ever being adopted when the same transaction appeared
  on both sides of the fork. Confirmation re-checks them with the reorg
  overlay applied, and marks the block `Invalid` there.
- A template that cannot be prepared now stops the notifier, which shuts the
  node down, instead of being logged and skipped. The watch channel hands its
  last value to every connected and newly connecting miner, so skipping left
  the pool hashing a previousblockhash bitcoin had moved past, with nothing to
  age the job out.
- An empty sharechain PPLNS window and a zero PPLNS total difficulty are both
  errors rather than fallbacks onto the bootstrap address, so they reach the
  notifier and shut the node down. Paying a whole coinbase to one address at
  the moment the payout data is known to be wrong is worse than stopping.
  Neither is a bootstrapping state: genesis is on the confirmed index, so a new
  chain has it in the window, and the total difficulty is at least 1 on every
  network unless `difficulty_multiplier` is configured below 1.0, which
  truncates to zero when cast.
- Every block a promotion confirms is now reported at its own height, instead
  of only the block that triggered the promotion being reported at the new
  confirmed tip's height. A promotion confirms a whole prefix whenever
  confirmation was stalled and then catches up, and the rest of that prefix was
  missing from the share feed and from the pool effort numerator entirely.
- The mining base search keeps a validated block it has already found when it
  hits its search bound, instead of discarding it and falling back to the
  confirmed tip. Discarding it defeated the search in the case it exists for: a
  subtree above the confirmed tip large enough to exhaust the budget, which a
  peer can produce cheaply at minimum pool difficulty.
- The organise worker's pending buffer no longer holds one entry per delivery
  of the same block. A stored `HeaderValid` block is re-validated and
  re-emitted every time a peer sends it, so replaying one observed share filled
  the buffer and started dropping live blocks -- which are already stored with
  their bodies, so nothing re-requests them and confirmation stops at their
  height.
- The DoS gate now checks the header's merkle root against the transactions
  carried with the block. A block's identity is its header hash, so a peer
  could attach arbitrary transactions -- up to the 200 KB size limit, and even
  in reply to a block requested by hash -- and have them buffered and stored
  under a hash that said nothing about them.
- Uncle block bodies are required only for blocks inside the PPLNS zone. The
  BlockReceiver admits a block whose uncle sits below `prune_height`, because
  those bodies are never fetched, but validation required them in both tiers --
  so such a block was stored and then failed validation forever on data nothing
  would request. Uncle acceptance is now a pure function of chain shape, with
  body presence checked separately which runs during block validation in pplns
  zone
- A failed `mark_invalid` is no longer reported as an invalidation. The batch
  is dropped uncommitted, so the block keeps its `HeaderValid` status and
  candidate membership and confirmation still stops at its height; both the
  chain-context path and the `InvalidBlock` event path acted as though the
  candidate chain had been rebuilt. The block is now re-buffered for a retry
  where it is available, the confirmed-chain follow-up is skipped where it is
  not, and a closed store writer channel is fatal rather than logged.
- The validation tier is recorded on `OrganiseEvent::Block` instead of being
  re-derived by the organise worker. Both stages read `check_pplns_zone`
  independently and the candidate tip can shorten between them, so a block
  tiered below the PPLNS zone at stage 1 could be marked `BlockValid` back
  inside the zone with its merkle root, coinbase, witness commitment and
  scripts never checked. Those checks now run before promotion when that flip
  happens.
- `ValidationError` gains a fourth failure kind, `Unresolvable`: a check that
  needs data this node no longer retains and that no retry can decide. The
  organise worker drops such a block without recording a verdict, rather than
  buffering it. A PPLNS anchor deeper than the retained window is the first
  case; it was `Recoverable`, which buffered the share under a parent height
  that drains never revisit, so the entry held its slot until the buffer began
  dropping live blocks.
- `difficulty_multiplier` is validated at config parse: it must be a finite
  whole number of at least 1. Every consumer reads it through an `as u128`
  cast, so a smaller value truncated to zero and a fractional one silently
  rounded down, changing the payout window for the whole pool.
- Invalidating the last candidate above the confirmed tip now leaves the
  candidate top at the confirmed tip instead of deleting it. An absent top
  candidate height means the candidate chain has never been written, which
  stopped `organise_block` from promoting and let any header become the
  candidate tip with no parent, contiguity or work check.
- Coinbase maturity is measured from the stored `coinbase_root_height` to the
  spending block's own height, so the verdict no longer depends on which
  branch this node has confirmed. `check_prevouts_and_find_coinbase` is now
  `check_prevouts` and enforces existence, the payout window, and maturity in
  one batch read; `find_immature_coinbase_prevout` is removed.
- PPLNS payout is anchored on `prev_share_blockhash` instead of the live tip.
- The PPLNS window scan is bounded relative to its anchor.
- The PPLNS window retains an extra 1% of shares.
- Uncle selection requires at least `HeaderValid` status and excludes
  ancestors, nephews, and blocks beyond `MAX_UNCLES_DEPTH`.
- The mining base is loaded from confirmed tip descendants rather than the
  confirmed tip itself.
- The organise worker's pending block buffer capacity is reduced to bound
  memory use.
- The fallback confirmation path is removed.
- The unused `OrganiseEvent::Header` variant is removed; header
  organisation was already a direct store call.
- CI runs the workspace test suite both with and without the `sim` feature.
- The share blockhash is computed once per stratum submit, and the
  extranonce only when an emission needs it.

### Fixed

- Reject blocks whose transactions exceed `BLOCK_TXS_SIZE_LIMIT` before
  buffering them.
- Buffer a block until its parent and uncle bodies are available, so
  validation no longer fails on missing ancestor transactions.
- Re-check prevouts when extending and when reorging the confirmed chain,
  using an in-batch overlay so blocks in the same batch are visible.
- Use parent height plus one when checking coinbase maturity.
- Reorg the candidate chain onto the best surviving branch when a block is
  invalidated, instead of stalling confirmation at its height.
- Stop adding `Invalid` blocks to the candidate chain or confirming them.
- Mark a block `BlockValid` only once its parent is `BlockValid`.
- Mark prune-window blocks `BlockValid` so confirmation can pass them.
- Set the candidate top correctly on reorg.
- Drain descendants of every removed block on reorg, not just the tip.
- Re-buffer and retry a block that failed with a recoverable error instead
  of leaving the chain stalled.
- Validate share timestamps against chain structure.
- Remove a TOCTOU race between reading the chain tip and its height.
- Propagate errors when building the output distribution instead of
  falling back to a default.
- Fix a flaky tip-currency test that depended on a one-second clock tick.
- Store a locally mined block and organise its header atomically, matching
  the received-share path and fixing a sync failure under the sped-up
  nightly simulation.
- Record a miner's share even when it misses pool difficulty, fixing
  under-reported per-miner hashrate as pool difficulty rose.
- Publish self-contained multi-arch release manifests, with cleanup of
  per-arch temporary tags on both success and failure.

## [v0.13.0] - 2026-07-14

### Added

- Network isolation for P2P: the bitcoin network name is now embedded
  in the libp2p protocol strings (request-response, Kademlia, and
  Identify) and in the Noise handshake prologue. Nodes on different
  networks (main, testnet4, signet, regtest) derive different protocol
  strings and fail to negotiate. This results in so cross-network
  connections being dropped during the Noise handshake before any
  P2Poolv2 messages are exchanged or peer slots are allocated.

- Ansible deployment: Add playbook and roles to deploy P2Poolv2 nodes.
  Supports multiple instances (e.g. mainnet + testnet4) on the same
  host with per-instance configs, systemd services, and data
  directories. Includes nginx reverse proxy role with rate limiting,
  WebSocket support, Let's Encrypt certificates, and optional Grafana
  proxy. Credentials managed via ansible-vault. See ansible/README.adoc
  for setup instructions.

- Pruning support: Add two-zone block body validation, PPLNS zone and
  Prune Zone. Full block bodies are required for PPLNS zone at sync
  time. We fetch and retain only headers in the prune zone. All blocks
  below the prune zone will be deleted in a future PR. See wiki page
  on Pruning and/or the LLM architecture docs in docs/architecture for
  more details.
  - Block bodies are only fetched within PRUNE_DEPTH of the candidate
    tip. Blocks below this are validated header-only with PoW at sync
    time.
  - `validate_below_pplns_depth`: lightweight validation for
    prune-zone blocks, including PoW, uncles check, block size, tx
    count.
  - `coinbase_root_height` stored in StoredTxOut: tracks oldest
    coinbase ancestor. Outputs deeper than PPLNS_DEPTH from tip are
    unspendable.
  - Confirmation pipeline promotes prune-zone blocks without body
    data.  SpendsIndex skipped for these blocks as outputs are
    unspendable anyway.
  - `verify_chain` tool respects prune boundary. There are no body
    checks below it.
  - Constants: `PPLNS_DEPTH=120960`, `PRUNE_DEPTH=241920`,
    `PRUNE_INTERVAL=360`.

- ShareBlock relay: blocks are now pushed directly as full ShareBlocks
  instead of the Inv-then-fetch protocol, reducing propagation latency.
  Blocks are relayed on validation and broadcast only when the chain is
  current.

- Kademlia peer discovery with periodic bootstrap. libp2p identity is
  now configured from the node key, routable IPv6 address detection is
  improved, and the node advertises its external address to peers.

- Local block validation: locally mined blocks are enqueued for
  validation before being broadcast, matching the same path as
  remotely received blocks. Blocks are always broadcast after
  successful validation.

- Simulation framework: no-PoW share emitter, sim_overrides module,
  separate sim binary crate, log-based metrics with target rate
  auto-detect, nightly integration test, and simulation runbook.

- TLA+ pruning specification with two-window (Spend and Prune) model
  and blockchain transaction specs.

- Build script that embeds the git version; version is printed in info
  log on startup.

- Docker image builds for release tags. Podman-specific commands added
  to docker compose setup.

- Nightly sim script with configurable dial fanout, lagging node
  detection, and clean starts between runs.

### Changed

- RocksDB bloom filters enabled for column families using point
  queries, improving read performance.

- Limit transient dependencies to only those required, reducing
  compile times and binary size.

- PPLNS window rebuild no longer evicts the cache, avoiding redundant
  recalculations during sync.

- Candidates with available body are now preferred when selecting
  uncles.

- Do not candidatize a block that is already confirmed. Update
  candidates when a local block is confirmed.

- Use fresh timestamp when building work instead of reusing stale
  values.

- Send getheaders when a received block has a missing parent, resuming
  sync without waiting for the next periodic retry.

- Refactor node main into separate build and runner functions. Move
  sim to a separate binary crate with sim_overrides module localising
  pool difficulty, payout distribution, genesis, PoW, and emission
  overrides.

- Remove network parameter from Emission Worker.

- Use Bitcoin Core 31.0 for regtest in sim.

- Docker compose uses net mode host to avoid NAT issues.

- Run docker checks and builds only on release branches.

- Use debug logging level for nightly runs.

### Fixed

- Block receiver no longer early-returns on pending blocks, which
  could cause missed block processing.

- Sim uncle rate metric no longer over-counts under reorg churn by
  counting distinct blocks instead of all appearances.

- Do not advertise observed address with ephemeral source port to
  peers, which caused unreachable address entries in peer routing
  tables.

- Reject inbound messages whose advertised payload length exceeds the
  maximum message size before allocating the payload buffer. Closes a
  DoS/OOM vector where a malicious peer could advertise a large length
  prefix to exhaust memory.

## [v0.12.0] - 2026-06-12

### Changed

- PPLNS payout implementation is selected based on pool mode from
  stratum config. Simple PPLNS uses shares stored in rocksdb for
  hydrapool standalone PPLNS mode. Sharechain PPLNS uses shares from
  rocksdb stored for the chain DAG.

## [v0.11.2] - 2026-06-12

### Fixed

- Fix high-hashrate miners causing 90%+ rejection rate for
  low-hashrate miners in Hydrapool (standalone PPLNS) mode. The share
  chain ASERT difficulty acts as a global floor for all shares. When a
  powerful miner (e.g. Antminer S21 at 200TH) joined a pool of
  NerdAxe miners (~30TH total), ASERT raised the pool difficulty to
  match the combined hashrate, making it impossible for low-hashrate
  miners to produce shares meeting the pool target. In Hydrapool mode
  the ASERT pool difficulty check on submitted shares is now skipped,
  so per-worker vardiff is the sole difficulty control.

### Added

- Pool operating mode config field (`mode` in `[stratum]` section).
  Defaults to `p2poolv2` (full share chain with ASERT enforcement).
  Set to `hydrapool` for standalone PPLNS pools where the ASERT pool
  difficulty check is skipped and the share commitment is omitted from
  the coinbase to save space.

## [v0.11.0] - 2026-05-25

### Fixed

- Fix confirmed chain divergence during sync. Blocks are now confirmed
  strictly in candidate chain order instead of by block body arrival
  order. The candidate chain resolves historical forks via cumulative
  work (ASERT breaks equal-work ties at the next height through
  different parent timestamps), and the confirmed chain follows it.
  Previously, `build_direct_candidates` confirmed whichever block body
  arrived first at each height, which could diverge from the peer's
  confirmed chain, causing PPLNS distribution mismatches and merkle
  root validation failures.

- Add uncle body availability check before block confirmation. Both
  `should_extend_confirmed` and `reorg_confirmed` now verify that all
  uncle bodies referenced by candidate blocks are available in the
  store before promoting them. This prevents missing uncle data in the
  PPLNS window which caused incorrect payout distributions.

- Add fallback confirmation path. When the candidate chain cannot be
  advanced (e.g. stuck on a fork with missing block data), any block
  at confirmed_height + 1 that is a child of the confirmed tip with
  all block and uncle data available can be confirmed. This allows
  locally mined blocks to advance the confirmed chain.

- Trigger confirmed chain advancement when blocks are buffered by the
  organise worker. After a candidate chain reorg, the block at
  `confirmed_tip + 1` may already have its body stored but no
  OrganiseEvent was sent for it. The organise worker now calls
  organise_block when buffering blocks to pick up such blocks.

- Downgrade uncle-on-confirmed-chain validation log from error to
  debug. This validation failure is expected during sync when the
  confirmed chain has not yet settled and is harmless because the
  block body is still stored and confirmed via the candidate chain
  path.

- Cap the candidate chain scan in `find_promotable_candidates` to
  `FETCH_BATCH_SIZE` entries beyond the confirmed tip. Previously
  scanned the entire gap to the candidate tip (up to 50k+ entries),
  causing ~25ms delays per call during sync.

## [v0.10.15] - 2026-05-19

### Fixed

- Gracefully handle bad submit responses from broken ASICs

## [v0.10.15] - 2026-05-17

### Fixed

- Fix worker stats reset on reconnect. We used to replace existing
  worker entries, resetting `shares_valid_total` to zero. Changed to
  preserve accumulated stats across reconnections.

- Add grace period for stats persistence. Inactive workers are kept
  for 6 hours and users for 3 days before being removed from stats,
  allowing reconnections to preserve accumulated history.

## [v0.10.14] - 2026-05-16

### Fixed

- Fix user and worker `shares_valid_total` Prometheus counter overflow.
  The TWO32 multiplication used saturating_mul on u64, capping at
  u64::MAX for users with accumulated difficulty above ~4.29 billion.
  Switched to f64 arithmetic which handles the full range correctly.

## [v0.10.13] - 2026-05-15

### Changed

- Use precomputed merkle branches in share validation instead of
  re-parsing all transaction IDs from hex on every mining.submit.
  The branches are computed once when the block template arrives and
  reused across all miners, eliminating ~30% CPU overhead from hex
  parsing and full merkle tree rebuilds. Submit latency reduced by
  ~33% average and ~51% at p99, throughput increased ~40%.

- Parameterize JMeter stratum test plan so host, port, thread count,
  ramp-up, duration and submit delay can be overridden from the
  command line via JMeter properties.

### Added

- Standalone JMeter load generator script (run_remote_load.sh) for
  driving stratum traffic against a remote server without needing a
  local build or mock-bitcoind.

## [v0.10.12] - 2026-05-14

### Added

- Max stratum connections limit to prevent resource exhaustion from
  too many concurrent miner connections.

- Support for `extranonce.subscribe` stratum extension, allowing
  miners to request extranonce updates.

- Support for user-provided start difficulty with d and th params in
  password field.

- Per-user share valid total prometheus metric for tracking individual
  miner contribution rates.

- Test coverage for max connections limit, empty authorize requests,
  non-hex nonce in submit params, NotSubscribed and InvalidJobId
  stratum error paths.

### Changed

- Stratum error handling refactored to use a dedicated
  `StratumErrorCode` module with a minimal set of error codes,
  replacing the ckpool/blitzpool codes that were not used in
  production. Validation failures now pass the error reason in the
  response message.

- Set coinbase locktime and sequence per BIP54 and rename coinbase
  builder functions for clarity.

- Use Vec for share duplicate detection instead of HashMap.

- Feature gate hydrapool PPLNS share storage so it is only compiled
  when the hydrapool pplns storage feature is enabled.

- Use non-blocking compact console logging and quieter info-level
  logging to reduce log noise.

- Use debug log level for max connections reached events.

- Use share count for all users with non-zero shares in metrics.

- Simplify finding height from coinbase and remove extract height
  from coinbase dead code.

- Update mainnet genesis block.

### Fixed

- Remove unwraps from submit param parsing and diff validator to
  prevent panics on malformed miner input.

- Check for none version masks to avoid panics when version rolling
  is not configured.

- Fix docker signet bootstrap script.

- Fix typos across the codebase.

## [v0.10.11] - 2026-05-09

### Changed

- Share header sync now uses height-based DAG walking instead of
  confirmed-chain walk + uncle reference chasing. The sender collects
  ALL valid blocks at each height from the height index, producing a
  complete topologically sorted subgraph. This fixes sync failures
  caused by missing fork block ancestors that the old approach never
  included.

- Locator matching relaxed from confirmed-only to any valid block
  status (HeaderValid, Candidate, Confirmed, BlockValid). This
  prevents follow-up batch failures when the last header in a batch
  was a fork block.

- Receiver supports multiple chain anchors per batch, allowing
  height-based batches with blocks from different branches to
  validate correctly.

### Fixed

- Fork block ancestors missing from header sync response. The old
  confirmed-chain walk + `collect_uncle_chain` missed fork blocks whose
  `prev_share_blockhash` pointed to non-confirmed blocks, causing
  "parent not in batch or store" errors during testnet4 sync.

- Out-of-order header arrival no longer creates phantom entries at
  height 1 in the height index. `initialise_new_header` now returns an
  error when the parent is missing instead of silently defaulting.

- Missing external parents in a share headers batch now trigger a
  retry with a deeper locator instead of dropping the batch.
  HeaderSyncError enum distinguishes retryable errors (missing
  parent/uncle) from non-retryable errors (ASERT mismatch,
  insufficient work). Retry depth is computed from the lowest anchor
  height in the failed batch.

- `build_locator` and `send_getheaders` accept a depth parameter so
  the retry locator can start further back than the confirmed tip.

## [v0.10.10] - 2026-05-06

### Fixed

- Locator response now starts the confirmed chain walk from
  `anchor_height` - `MAX_UNCLES_DEPTH`, ensuring uncle blocks
  referenced by shares near the anchor are included in header
  batches. Previously the walk started at anchor_height + 1, causing
  "Declared uncle not delivered in batch and not in store" errors that
  broke sync between nodes.

- Block fetcher now dispatches body requests to the announcing peer
  (the inv/headers source) when the chain is current. Previously
  round-robin selection often picked a peer that hadn't received the
  body yet, resulting in NotFound responses and 2-7 second lag on
  non-mining nodes.

- Node now retries header sync every 60 seconds when the confirmed
  tip is stale (older than 300 seconds). Previously a single failed
  sync attempt during handshake left the node permanently stuck with
  no recovery path.

- Locator response now chases transitive uncle references
  (uncle-of-uncle chains) so the receiver has all declared uncle
  bodies available. Previously only direct uncles of confirmed blocks
  were included, causing "Declared uncle not delivered in batch"
  errors when an uncle itself referenced another uncle.

## [v0.10.9] - 2026-05-02

### Fixed

- Ignore verify_chain binary from cargo dist release binaries

## [v0.10.8] - 2026-05-02

### Changed

- Streamline header organisation by simplifying the candidate chain
  extension path and removing redundant lookups during header sync.

- Block fetcher now fetches missing blocks in batches instead of
  one at a time, reducing round-trips during sync.

- Buffer out-of-order blocks in the BlockReceiver actor until their
  parent and uncle dependencies are ready, then validate ASERT
  difficulty and commit atomically. Cascading descendants are driven
  iteratively when ancestors arrive.

- Remove `schedule_dependents` from the organise worker.
  `drain_pending_blocks` and the normal block pipeline already handle
  chain advancement, so scheduling dependents caused 40% redundant
  validation work during sync.

- Refactor `get_candidate_blocks_missing_data` into smaller functions
  for readability: `missing_data_scan_start` and
  `scan_heights_for_missing_blocks`.

### Fixed

- Use confirmed tip (not candidate) in `is_current()` to fix slow
  initial sync. The candidate tip is always recent during sync (each
  newly-received header has a fresh timestamp), which prevented inv
  suppression. Using the confirmed tip correctly identifies the node
  as not-current during initial sync, allowing bulk header-first sync
  to run in batches of 2000 instead of one block per inv message.

- BlockReceiver now checks uncle block bodies via `share_block_exists`
  and fetches missing uncles, preventing confirmation stalls when uncle
  bodies were never retrieved.

## [v0.10.7] - 2026-04-28

### Fixed

- Increase `MAX_TIP_AGE_SECS` from 60s to 300s to prevent chain stall
  where inventory messages were ignored after sync. The chance of a
  60s gap is about 1 in 400. At 5min we have a 1 in trillion chance
  now.

## [v0.10.6] - 2026-04-24

### Fixed

- Fix uncle sync errors by skipping uncles when looking for anchor
  and committing new headers so new branch lookups can see them.

- Respond to getdata block for all known blocks, not just confirmed
  ones.

- Update locator handling to use confirmed chain only and remove
  pre-seeding headers when handling headers messages.

- Initialise new header only if it doesn't exist, avoiding
  overwrites during sync.

- Include uncles when building block fetch list during sync.

- Clear block fetcher for any received block to avoid stale
  in-flight requests.

- Include details in Message::NotFound response.

### Changed

- Follow candidate chain for payout distribution.

- Change the testnet4 genesis to today. This is our testnet4 daa
  anchor. Genesis timestamps are now in genesis data.

- Stop clamping asert daa to bitcoin difficulty.

- Refactor extend and reorg candidate functions for clarity.

- Dashboard: show chain tip and height in page title, show
  difficulty, and fix layout for mobile.

### Added

- Add `debug_tools/share_latency.py` for computing share propagation and
  confirmation latencies across nodes from log files. Supports glob
  patterns, per-pair and aggregate statistics, and --include-uncles flag
  to separately track uncle vs confirmed chain latencies.

## [v0.10.5] - 2026-04-20

### Fixed

- Fix shared headers to always include uncles at chain boundary. This
  bug was causing sync to fail when this corner case was reached.

- Send getheaders in response to Inv blockhash for proper sync. We do
  not immediately send ShareBlock now, instead we let getheaders and
  headers sync drive the chain sync.

- Don't emit BlockFetch for ancestors on BlockReceive, reducing
  redundant fetches. Related to the fix in the previous point.

- Fallback to confirmed tip only on NotFound, propagating real store
  errors instead of silently masking them.

### Changed

- Per-peer rate limiting with dedicated service tasks. Each connected
  peer now gets its own spawned task with an independent rate limiter,
  so one flooding peer cannot block requests from others. Requests are
  forwarded via bounded channels with two-tier overload protection:
  channel full (instant disconnect) and rate limit timeout (sustained
  flood disconnect). Peer service tasks are spawned on connection and
  cleaned up on disconnect.

- Raise default max_requests_per_second from 1 to 100 to match sample
  config and support legitimate sync traffic.

- Remove rate limit window config option. The rate limit config uses
  per second semantics, so the window option was unnecessary.

- Check candidate chain (not just confirmed) for is_current

- Send Inv messages with peer block knowledge for protocol correctness

- Remove bitcoin transactions from ShareBlock to reduce message
  size. We will deal with building bitcoin blocks for submitting from
  other pool peers in a later version.

- Ignore Request ShareBlock messages during sync. This avoids block
  fetch storms during initial sync from both sides of the chain,
  genesis and tip.

- Clean up unused peer id from ShareBlockReceived as we don't respond
  to share block received to the same peer now.

## [v0.10.4] - 2026-04-18

## Added

- cargo dist artefact for dashboard static files

## [v0.10.3] - 2026-04-18

- Dashboard: add favicon
- Dashboard: switch to pico dark mode
- Dashboard: add P2Poolv2 logo in nav bar with mission tagline
- Dashboard: add link to p2poolv2.org landing page
- Dashboard: change logout to link style for consistency
- Dashboard: show difficulty alongside bits in share details

## [v0.10.2] - 2026-04-18

- Add testnet4 genesis block

## [v0.10.1] - 2026-04-16

### Changed

- Update version in Cargo.toml

## [v0.10.0] - 2026-04-16

### Added

- Input value sufficiency validation: non-coinbase share transactions
  are rejected if total input value is less than total output value,
  and total input value must not exceed `Amount::MAX_MONEY`
  
- Sigop cost validation: share blocks are rejected when the aggregate
  BIP141 sigop cost exceeds `MAX_BLOCK_SIGOPS_COST` (80000), using
  `Transaction::total_sigop_cost` with the collected spent outputs

- BIP141 witness commitment on the share coinbase: the coinbase now
  carries a second output containing `SHA256d(witness_root ||
  reserved_value)` over wtxids of the share transactions (coinbase
  wtxid replaced with all-zeros per BIP141), and the coinbase input
  carries the 32-byte witness reserved value on its witness stack

- `validate_share_witness_commitment` validator recomputes the
  witness root and compares it against the embedded commitment

- `StoredTxIn` wrapper persists TxIn witness data in the Inputs CF
  (bitcoin's `TxIn::consensus_encode` does not include witness, since
  BIP144 serializes witnesses at the Transaction level)

### Changed

- **Breaking database change**: the Inputs CF now stores TxIn bytes
  followed by the witness encoding via `StoredTxIn`. Existing
  databases populated by earlier versions cannot be read; users must
  resync from genesis. `rm -rf store.db` and then start again.

- `create_coinbase_transaction` now takes the other share
  transactions so it can compute the BIP141 witness commitment

- `validate_share_coinbase` expects two coinbase outputs (payout +
  witness commitment) instead of one

- `validate_scripts` refactored to `validate_scripts_values_and_sigops`
  which collects spent outputs once per transaction and runs script,
  value, and sigop validation in a single pass

### Fixed

- `test_three_nodes_share_sync` ignored: the
  `test_data/share_sync/share_blocks.json` fixture predates the
  BIP141 share coinbase format and needs regeneration

## [v0.9.1] - 2026-04-13

### Changed

- Updated version in Cargo.toml
- Updated release notes to sync with version

## [v0.9.0] - 2026-04-13

### Added

- Coinbase maturity validation: prevouts spending coinbase outputs are
  rejected unless the containing block is at least 6048 blocks deep
  (70% of blocks-per-day at 10s block time)

- StoredTxOut struct marking outputs with `is_coinbase` flag in Outputs
  CF

- Batch txid-to-blockhash lookups via `get_blockhashes_for_all_txids`

- Updated setup instructions to use prebuilt binaries

### Changed

- Replaced `is_missing_any_prevout` with
  `check_prevouts_and_find_coinbase` combining existence check and
  coinbase detection in a single batch read

- Optimised `are_all_txids_confirmed` to use two batch calls instead
  of per-txid individual lookups

- Deduplicate blockhashes before looking up metadata

## [v0.8.0] - 2026-04-12

### Added

- Sharechain PPLNS accounting with running payout distribution,
  reorg handling, fork buffer, and u128 difficulty (#402, #422, #425,
  #426, #429, #430, #433, #434)
- Share validation pipeline: context-free checks, header validation
  during sync, script validation via libbitcoinconsensus, coinbase
  commitment verification, coinbase payout validation, timestamp
  validation, and transaction prevout spend validation (#414, #417,
  #418, #419, #443, #454, #455, #468, #469)
- WebSocket API support and simple dashboard (#399, #400)
- Batch queries for API requests and API request tracing (#445, #453)
- Donation fees in share commitment with required pairing of
  donation/amount config (#438, #439)
- Prepared notify params as first step toward remote mode (#406, #407)
- Solo mode stratum support (#408)

### Changed

- Switched to address-based identification instead of pubkey (#403)
- Improved header and block storage layout (#415)
- Shared PPLNS window with notifier and validation workers (#436)
- Simplified uncles emissions and payout distribution trait (#401, #428)
- Optimised address map and payout distribution collection (#431)
- Changed coinbase nsecs to u64 and network magic (#456, #435)
- Extracted height computation and subsidy calculation (#442)
- Send notify when chain is extended (#421)
- Build system switched to just; brought back jmeter load testing
  (#471, #472)

### Fixed

- Write atomicity during sync (#466)
- Chain sync reliability and block fetching on reconnects (#459, #463)
- Wait for parent share blocks during normal runs (#464)
- Connection health monitoring improvements (#460)
- Docker setup fixes (#470)
- Task failure handling in main.rs (#437)
- Integration test compatibility with validation (#457)

### Removed

- Unused build_notify and extraneous config files (#440, #458)

## [v0.7.0] - 2026-01-24

### Changed

- Performance Optimizations - Replaced JobTracker actor pattern with
  optimized sync primitives, added TCP nodelay, preallocated hashmaps,
  implemented lazy transaction deserialization, and reused HTTP
  clients for Bitcoin RPC calls

- Graceful Shutdown & Signal Handling - Implemented proper exit signal
  handlers with cross-platform support (Unix + Windows), added
  shutdown reason tracking for correct exit codes, and automatic
  metrics saving on shutdown

- Storage Layer Enhancements - Added new database indexes (uncles,
  transactions, candidates/confirmed, spends tracking), implemented
  RocksDB merge operators for thread-safe updates, and reorganized
  store module architecture

- TLA+ Formal Specification - Created formal specifications for share
  chain candidate/confirmation/reorg logic, added fairness properties,
  and documented uncle chain handling

- Share Chain & Reorg Support - Implemented chain reorganization
  support, added uncle block handling with work contribution to
  chain_work, and improved share commitment mechanism linking miner
  shares to Bitcoin coinbase

- Stratum Protocol Improvements - Added duplicate share detection,
  configurable difficulty handling for testing, optional address
  validation, and two-strike policy for authorization failures

- Metrics & Monitoring Fixes - Fixed user/worker counting, improved
  Prometheus exposition for accepted/rejected shares, added coinbase
  reward split metrics, and filtered inactive users from reporting

- Standalone/Hydrapool Mode - Added support for running without chain
  maintenance, optional accounting bypass for 100% donation mode, and
  configurable miner pubkey coinbase building

## Pre v0.7.0

We used tags like hydrapool.v0.x.0 and we didn't keep a changelog.

[Unreleased]: https://github.com/p2poolv2/p2poolv2/compare/v0.21.0...HEAD
[v0.21.0]: https://github.com/p2poolv2/p2poolv2/compare/v0.20.0...v0.21.0
[v0.20.0]: https://github.com/p2poolv2/p2poolv2/compare/v0.19.1...v0.20.0
[v0.19.1]: https://github.com/p2poolv2/p2poolv2/compare/v0.19.0...v0.19.1
[v0.19.0]: https://github.com/p2poolv2/p2poolv2/compare/v0.18.0...v0.19.0
[v0.18.0]: https://github.com/p2poolv2/p2poolv2/compare/v0.17.0...v0.18.0
[v0.17.0]: https://github.com/p2poolv2/p2poolv2/compare/v0.16.3...v0.17.0
[v0.16.3]: https://github.com/p2poolv2/p2poolv2/compare/v0.16.2...v0.16.3
[v0.16.2]: https://github.com/p2poolv2/p2poolv2/compare/v0.16.1...v0.16.2
[v0.16.1]: https://github.com/p2poolv2/p2poolv2/compare/v0.16.0...v0.16.1
[v0.16.0]: https://github.com/p2poolv2/p2poolv2/compare/v0.15.3...v0.16.0
[v0.15.3]: https://github.com/p2poolv2/p2poolv2/compare/v0.15.2...v0.15.3
[v0.15.2]: https://github.com/p2poolv2/p2poolv2/compare/v0.15.1...v0.15.2
[v0.15.1]: https://github.com/p2poolv2/p2poolv2/compare/v0.14.1...v0.15.1
[v0.14.1]: https://github.com/p2poolv2/p2poolv2/compare/v0.14.0...v0.14.1
[v0.14.0]: https://github.com/p2poolv2/p2poolv2/compare/v0.13.0...v0.14.0
[v0.13.0]: https://github.com/p2poolv2/p2poolv2/compare/v0.12.0...v0.13.0
[v0.12.0]: https://github.com/p2poolv2/p2poolv2/compare/v0.11.2...v0.12.0
[v0.11.2]: https://github.com/p2poolv2/p2poolv2/compare/v0.11.0...v0.11.2
[v0.11.0]: https://github.com/p2poolv2/p2poolv2/compare/v0.10.15...v0.11.0
[v0.10.15]: https://github.com/p2poolv2/p2poolv2/compare/v0.10.14...v0.10.15
[v0.10.14]: https://github.com/p2poolv2/p2poolv2/compare/v0.10.13...v0.10.14
[v0.10.13]: https://github.com/p2poolv2/p2poolv2/compare/v0.10.12...v0.10.13
[v0.10.12]: https://github.com/p2poolv2/p2poolv2/compare/v0.10.11...v0.10.12
[v0.10.11]: https://github.com/p2poolv2/p2poolv2/compare/v0.10.10...v0.10.11
[v0.10.10]: https://github.com/p2poolv2/p2poolv2/compare/v0.10.9...v0.10.10
[v0.10.9]: https://github.com/p2poolv2/p2poolv2/compare/v0.10.8...v0.10.9
[v0.10.8]: https://github.com/p2poolv2/p2poolv2/compare/v0.10.7...v0.10.8
[v0.10.7]: https://github.com/p2poolv2/p2poolv2/compare/v0.10.6...v0.10.7
[v0.10.6]: https://github.com/p2poolv2/p2poolv2/compare/v0.10.5...v0.10.6
[v0.10.5]: https://github.com/p2poolv2/p2poolv2/compare/v0.10.4...v0.10.5
[v0.10.4]: https://github.com/p2poolv2/p2poolv2/compare/v0.10.3...v0.10.4
[v0.10.3]: https://github.com/p2poolv2/p2poolv2/compare/v0.10.2...v0.10.3
[v0.10.2]: https://github.com/p2poolv2/p2poolv2/compare/v0.10.1...v0.10.2
[v0.10.1]: https://github.com/p2poolv2/p2poolv2/compare/v0.10.0...v0.10.1
[v0.10.0]: https://github.com/p2poolv2/p2poolv2/compare/v0.9.1...v0.10.0
[v0.9.1]: https://github.com/p2poolv2/p2poolv2/compare/v0.9.0...v0.9.1
[v0.9.0]: https://github.com/p2poolv2/p2poolv2/compare/v0.8.0...v0.9.0
[v0.8.0]: https://github.com/p2poolv2/p2poolv2/compare/v0.7.0...v0.8.0
[v0.7.0]: https://github.com/p2poolv2/p2poolv2/compare/v0.1.0...v0.7.0
