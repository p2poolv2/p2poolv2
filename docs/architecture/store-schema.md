---
name: Chain Store RocksDB Schema
description: Captures the rocksdb schema design currently in use
---

**The architecture files are LLM generated. The goal is make it easier
for new comers to the code base and other LLMs to quickly understand
the design and remain consistent with the design choices.**

# Chain Store RocksDB Schema

This document captures the RocksDB storage schema used by `Store` and `ChainStore` in P2Poolv2.
It describes schema version 2 (`CURRENT_SCHEMA_VERSION`); see `store-migrations.md`
for how older stores are migrated.

## Overview

- **Database**: RocksDB with column families for independent compaction
- **Serialization**: Bitcoin consensus encoding for most types
- **Location**: `p2poolv2_lib/src/store/` and `p2poolv2_lib/src/shares/chain/chain_store_handle.rs`

## Architecture

```
ChainStore (high-level chain operations)
    └── Store (low-level RocksDB operations)
            └── RocksDB (column families)
```

### Chain State (in-memory, thread-safe)

Managed by `Store` using `Arc<RwLock<T>>`:

| Field                | Type                 | Description                         |
|----------------------|----------------------|-------------------------------------|
| `genesis_block_hash` | `Option<BlockHash>`  | Hash of genesis block               |
| `chain_tip`          | `BlockHash`          | Current chain tip (highest work)    |
| `tips`               | `HashSet<BlockHash>` | All current chain tips (DAG leaves) |

---

## Column Families

### 1. `BlockMetadata` - Block Metadata

Stores block metadata (height, chain work, status).

| Key                    | Value                            | Notes                                    |
|------------------------|----------------------------------|------------------------------------------|
| `blockhash` (32 bytes) | `BlockMetadata` (serialized)     | Height, chain_work, and status           |

**BlockMetadata Structure:**
```rust
pub struct BlockMetadata {
    pub expected_height: Option<u32>,      // Expected block height in chain, if known
    pub chain_work: Work,         // Cumulative chain work (32 bytes LE)
}
```

---

### 1b. `Header` - Share Headers

Stores share headers independently, enabling header-first sync before full blocks arrive.

| Key                    | Value                        | Notes                                |
|------------------------|------------------------------|--------------------------------------|
| `blockhash` (32 bytes) | `ShareHeader` (serialized)   | Written during header sync and block storage |

The serialized header carries its `CoinbaseProof` and encodes each address as a
one-byte network class (main, test, regtest) followed by its script pubkey. It
holds no share merkle root and no bitcoin coinbase data: every header field is
bound to the proof of work, and the coinbase lives in `BitcoinCoinbase`.

### 1c. `TemplateMerkleBranches` - Coinbase Merkle Branches

The coinbase merkle branch a header's `CoinbaseProof` is checked against.

| Key                    | Value                                  | Notes |
|------------------------|----------------------------------------|-------|
| `blockhash` (32 bytes) | `MerkleBranches` (count + 32-byte nodes) | Written with a full block, and during header sync for headers held without their body, so they can be served on |

### 1d. `BitcoinCoinbase` - Bitcoin Coinbase

The bitcoin coinbase a share block carries: the transaction the miner hashed,
holding the aux flags, extranonce, nanosecond timestamp, payouts and BIP141
witness commitment. Not part of the block hash; its txid is the one the
header's `CoinbaseProof` gives.

| Key                    | Value                                  | Notes |
|------------------------|----------------------------------------|-------|
| `blockhash` (32 bytes) | `Transaction` (consensus serialized)   | Written with a full block only; a header held without its body has none, and `get_share` returns `None` without it |

Body data: deleted by the pruner below the prune target.

---

### 2. `BlockIndex` - Parent->Children Index

Tracks parent-to-children relationships for DAG traversal. Uses merge operator for atomic appends.

| Key                 | Value                         |
|---------------------|-------------------------------|
| `blockhash` + `_bi` | `Vec<BlockHash>` (serialized) |

---

### 3. `BlockHeight` - Height Indexes

Three key kinds share this column family. The merge operator is registered
for it and only the `h:` keys use it.

| Key                                  | Value                         | Notes |
|--------------------------------------|-------------------------------|-------|
| `h:` + `height` (4 bytes BE)         | `Vec<BlockHash>` (serialized) | Every block at that height, forks and uncles included. Kept forever |
| `height` (4 bytes BE) + `:c`         | `blockhash` (32 bytes)        | Candidate chain entry. Deleted by the pruner below the prune target |
| `height` (4 bytes BE) + `:f`         | `blockhash` (32 bytes)        | Confirmed chain entry. Kept forever |

---

### 4. `BlockTxids` - Block→Transaction IDs

Maps share blocks to the ids of their sharechain transactions, in block
order.

| Key                    | Value                                                          |
|------------------------|----------------------------------------------------------------|
| `blockhash` + `_txids` | `BlockTransactionIds`: varint count, then `txid` + `wtxid` each |

The wtxid finds the exact transaction the block holds in `Tx` and
`Inputs`; the txid finds its outputs. One key holds both, so the marker for
"body present" and the data to rebuild the body cannot drift apart.

`share_block_exists` keys off this entry, so a block with no entry is held
header-only. Body data: deleted by the pruner below the prune target.

---

### 4b. `BlockMerkleRoot` - Block Merkle Root

The merkle root over a share block's txids, in block order, coinbase first.

| Key                    | Value                         | Notes |
|------------------------|-------------------------------|-------|
| `blockhash` (32 bytes) | `TxMerkleNode` (32 bytes)     | Written with a full block only; a header held without its body has none |

Kept forever: the pruner deletes `BlockTxids` but not the root computed
from it. The header does not commit to the root, so the proof of work
does not cover it.

---

### 5. `BitcoinTxids` - Block→Bitcoin Transaction IDs

Maps share blocks to their Bitcoin transaction IDs (separate from sharechain txs).

| Key                            | Value                          |
|--------------------------------|--------------------------------|
| `blockhash` + `_bitcoin_txids` | `Txids` (Vec<Txid> serialized) |

Nothing writes this column family yet. The pruner still deletes its key for
every pruned block, so a future writer cannot leak data.

---

### 6. `Tx` - Transaction Metadata

Stores transaction metadata (not full tx data).

| Key                | Value                     |
|--------------------|---------------------------|
| `wtxid` (32 bytes) | `TxMetadata` (serialized) |

Keyed by wtxid, which covers the witness: a share can carry another
block's transaction with a different witness under the same txid, and that
copy must not overwrite the original (GHSA-78w3-x227-xp6x, issue 755). The
metadata carries the txid, which the transaction's outputs are keyed by.
For a transaction without witness data the wtxid equals the txid.

**TxMetadata Structure:**
```rust
pub struct TxMetadata {
    pub txid: Txid,
    pub version: transaction::Version,
    pub lock_time: absolute::LockTime,
    pub input_count: u32,
    pub output_count: u32,
    pub validated: bool,              // Script validation passed
}
```

---

### 7. `Inputs` - Transaction Inputs

Stores individual transaction inputs, each with its witness.

| Key                        | Value                          |
|----------------------------|--------------------------------|
| `{wtxid}:{index}` (string) | `TxIn` + witness (serialized)  |

Keyed by wtxid for the same reason as `Tx`.

---

### 8. `Outputs` - Transaction Outputs

Stores individual transaction outputs.

| Key                       | Value                |
|---------------------------|----------------------|
| `{txid}:{index}` (string) | `TxOut` (serialized) |

Keyed by txid, since spends refer to an outpoint. Every row depends only on
its txid: outputs are covered by the txid, and only the coinbase at index 0
writes coinbase rows (see `pruning.md`), so rewriting a row is harmless.

---

### 9. `TxidsBlocks` - Transaction→Blocks Index

The blocks that include a transaction. Uses the merge operator for appends.
The pruner reads it to keep a transaction that a kept block still includes,
and rewrites the list without the pruned blocks.

| Key               | Value                         |
|-------------------|-------------------------------|
| `txid` (32 bytes) | `Vec<BlockHash>` (serialized) |

---

### 9b. `SpendsIndex` - Outpoint→Spending Input

Records which input on the confirmed chain spends an outpoint. Written only
from the confirmation path (`put_confirmed_entry`) and cleared on reorg-out,
so presence means "spent on the confirmed chain". This replaces the old
`UnspentOutputs` set.

| Key                       | Value                                              |
|---------------------------|----------------------------------------------------|
| `{txid}:{index}` (string) | spending `txid` (32 bytes) + input index (4 bytes) |

---

### 9c. `Uncles` - Uncle→Nephews Index

The blocks that declare a block as an uncle. Uses the merge operator.

| Key                    | Value                         |
|------------------------|-------------------------------|
| `blockhash` (32 bytes) | `Vec<BlockHash>` (serialized) |

---

### 9d. `ScriptHistory` - Script→Confirmed Transactions

The confirmed transactions that touch each script, for wallet history. A
transaction touches a script when an output pays it (`OP_RETURN` outputs
excluded) or an input spends an output that paid it, with one row per
distinct script per transaction. A prefix scan returns a script's history in
height then position order. See `store/script_history.rs`.

| Key (40 bytes)                                                                  | Value             |
|---------------------------------------------------------------------------------|-------------------|
| `sha256(script_pubkey)` (32 bytes) + height (4 bytes BE) + position (4 bytes BE) | `txid` (32 bytes) |

`position` is the transaction's index in its block.

- **Window:** spendable depth, heights from `candidate tip + 1 -
  PAYOUT_DEPTH`. Rows are written only for blocks confirmed inside it
  (`put_confirmed_entry`, and `setup_genesis` for genesis), and reads never
  go below it.
- **Reorg-out:** the reorged-out block's keys are recomputed from its
  transactions and deleted in the reorg batch.
- **Old rows:** never deleted explicitly. A compaction filter drops rows
  below `confirmed tip - PAYOUT_DEPTH - PRUNE_INTERVAL` (threshold raised by
  the prune task while the node is current), and periodic compaction filters
  every file at least daily.

---

### Pruning

`Tx` and `Inputs` rows are deleted with a pruned block unless a kept block
holds the same wtxid. `Outputs`, `TxidsBlocks` and `SpendsIndex` rows are
deleted unless a kept block still includes the txid.
`BlockTxids`, `BitcoinTxids`, `BitcoinCoinbase` and candidate `BlockHeight`
entries are deleted below the prune target. `ScriptHistory` is not pruned:
its compaction filter drops rows at spendable depth (section 9d). Headers, metadata, the block
index, `h:` and confirmed height entries, `TemplateMerkleBranches`,
`BlockMerkleRoot`, `Uncles` and `FoundBlocks` are kept forever. See
`pruning.md`.

---

### 10. `Share` - PPLNS Shares

Stores local miner PPLNS shares for reward tracking.

| Key (24 bytes)                                                      | Value                           |
|---------------------------------------------------------------------|---------------------------------|
| `n_time` (8 bytes BE) + `user_id` (8 bytes BE) + `seq` (8 bytes BE) | `SimplePplnsShare` (serialized) |

**SimplePplnsShare Structure:**
```rust
pub struct SimplePplnsShare {
    pub user_id: u64,           // Internal user ID
    pub difficulty: u64,        // Share difficulty
    pub btcaddress: Option<String>,  // Skipped in serialization
    pub workername: Option<String>,  // Skipped in serialization
    pub n_time: u64,            // Mining timestamp
    pub job_id: String,         // Job ID
    pub extranonce2: String,    // Extranonce2 from submit
    pub nonce: String,          // Nonce from submit
}
```

---

### 11. `User` - User Registry

Stores user data indexed by internal ID.

| Key                    | Value                     |
|------------------------|---------------------------|
| `user_id` (8 bytes BE) | `StoredUser` (serialized) |

**StoredUser Structure:**
```rust
pub struct StoredUser {
    pub user_id: u64,           // Internal unique ID
    pub btcaddress: String,     // Bitcoin address
    pub created_at: u64,        // Timestamp (seconds since epoch)
}
```

---

### 12. `UserIndex` - BTC Address→User ID

Secondary index for looking up users by Bitcoin address.

| Key                   | Value                  |
|-----------------------|------------------------|
| `btcaddress` (string) | `user_id` (8 bytes BE) |

---

### 13. `Metadata` - General Metadata

Store-wide values that belong to no block.

| Key              | Value                              |
|------------------|------------------------------------|
| `schema_version` | store layout version, u32 big-endian |

`schema_version` is written by `store::migrations` when a store is created
or migrated. See `store-migrations.md`.

---

### 14. `FoundBlocks` - Bitcoin Blocks Found by the Pool

One entry per bitcoin block carried by a confirmed share or by an uncle
of a confirmed share (a share header whose bitcoin header meets the
bitcoin network target). Written in `confirm_blocks`, in the same batch
as the confirmation, from header data only, so prune-zone header-only
confirmation during sync rebuilds the list. Entries are never deleted:
a share chain reorg does not undo the bitcoin block, and re-confirmation
rewrites identical bytes. Never pruned. Read by the `/metrics` handler.

| Key                                                     | Value                                                                                      |
|---------------------------------------------------------|--------------------------------------------------------------------------------------------|
| `bitcoin_height` (8 bytes BE) + `bitcoin_blockhash` (32 bytes) | consensus-encoded `share_blockhash` (32 bytes), `bitcoin_time` (u32), `miner_bitcoin_address` (string) |

---

## Key Constants

```rust
// store/dag_store.rs
pub const MAX_UNCLES_DEPTH: u8 = 3;                  // Max uncle inclusion depth
// shares/chain/chain_store_handle.rs
pub(crate) const COMMON_ANCESTOR_DEPTH: usize = 2160; // Ancestor search depth (6 hours)
```

The depths that size the PPLNS window, full validation and pruning
(`PPLNS_WINDOW_SHARES`, `COINBASE_MATURITY`, `PAYOUT_DEPTH`, `PRUNE_DEPTH`,
`PRUNE_INTERVAL`) are in `accounting/payout/sharechain_pplns/pplns_window.rs`;
see `pruning.md`.

---

## Key Operations

### Adding a Share

1. Store transactions in `Inputs`, `Outputs` and `Tx`, and append the block to
   each transaction's `TxidsBlocks` list
2. Store `blockhash → (txid, wtxid)` pairs in `BlockTxids`
3. Store the merkle root over the txids in `BlockMerkleRoot`
4. Store the bitcoin coinbase in `BitcoinCoinbase`
5. Update `BlockIndex` (parent→child relationship)
6. Update `BlockHeight` (height→blockhash mapping)
7. Store `BlockMetadata` (height + chain_work)
8. Store `ShareHeader` in `Header`
9. Handle reorg if new chain has more work

### Reorg Logic

- Find common ancestor with current tip
- If shares have common ancestor: compare cumulative `chain_work`
- If disjoint chains: compare work over PPLNS window
- Update tips: remove prev_share_blockhash and uncles from tips

---

## File Locations

| Component          | Path                                              | Description                              |
|--------------------|---------------------------------------------------|------------------------------------------|
| Store (main)       | `p2poolv2_lib/src/store/mod.rs`                   | Core Store struct, chain state, genesis  |
| Column Families    | `p2poolv2_lib/src/store/column_families.rs`       | ColumnFamily enum definitions            |
| Block/Tx Metadata  | `p2poolv2_lib/src/store/block_tx_metadata.rs`     | BlockMetadata, TxMetadata structs        |
| DAG Store          | `p2poolv2_lib/src/store/dag_store.rs`             | DAG traversal, common ancestor, locators |
| Share Store        | `p2poolv2_lib/src/store/share_store.rs`           | Share block storage and retrieval        |
| Transaction Store  | `p2poolv2_lib/src/store/transaction_store.rs`     | Transaction storage, inputs, outputs     |
| User Store         | `p2poolv2_lib/src/store/user.rs`                  | User CRUD operations                     |
| StoredUser         | `p2poolv2_lib/src/store/stored_user.rs`           | StoredUser struct definition             |
| PPLNS Shares       | `p2poolv2_lib/src/store/pplns_shares.rs`          | PPLNS share storage and filtering        |
| Block Pruning      | `p2poolv2_lib/src/store/prune_blocks.rs`          | Prune boundaries and body deletion       |
| Background Tasks   | `p2poolv2_node/src/background_tasks.rs`           | Periodic pruning, per pool mode          |
| ChainStoreHandle   | `p2poolv2_lib/src/shares/chain/chain_store_handle.rs` | High-level chain operations          |
| SimplePplnsShare   | `p2poolv2_lib/src/accounting/payout/simple_pplns/mod.rs` | PPLNS share struct definition            |
