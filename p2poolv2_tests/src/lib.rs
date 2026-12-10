// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[cfg(all(test, feature = "sim"))]
mod branch_sync_test;
#[cfg(test)]
mod common;
#[cfg(test)]
mod dense_height_serving_test;
#[cfg(test)]
mod node_swarm_test;
#[cfg(test)]
mod organise_pipeline_test;
#[cfg(test)]
mod pruned_serving_test;
#[cfg(all(test, feature = "sim"))]
mod stale_share_test;
#[cfg(test)]
mod share_transaction_fetch_test;
#[cfg(test)]
mod stratum_server_test;
#[cfg(all(test, feature = "sim"))]
mod sync_scenarios_test;
#[cfg(test)]
mod test_api_server_health_check;
