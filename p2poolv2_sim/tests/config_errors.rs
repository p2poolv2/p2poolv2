// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "sim")]

use std::process::Command;
use tempfile::tempdir;

#[test]
fn reports_config_load_error_on_stderr() {
    let dir = tempdir().unwrap();
    let missing = dir.path().join("missing.toml");

    let output = Command::new(env!("CARGO_BIN_EXE_p2poolv2_sim"))
        .arg("--config")
        .arg(&missing)
        .output()
        .unwrap();

    assert!(!output.status.success());
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        format!(
            "Failed to load config: configuration file \"{}\" not found\n",
            missing.display()
        )
    );
}
