#!/usr/bin/env bash
# Entry point for the nightly testnet5 sync suite (systemd timer or by hand).
#
#   run.sh [preflight|run]     defaults to run, the whole nightly suite
#   run.sh run --ref BRANCH    main and upgrade runs use BRANCH, not main
#   run.sh run --local --ref BRANCH   BRANCH from this checkout, unpushed ok
#
# Takes a lock so runs never overlap, loads the 0600 env file, makes a
# per-run directory and hands over to the Python package.
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
env_file="${NIGHTLY_ENV_FILE:-$HOME/.config/p2poolv2-nightly/env}"
state_dir="${NIGHTLY_STATE_DIR:-$HOME/.local/state/p2poolv2-nightly}"
command="${1:-run}"
extra_arguments=("${@:2}")

if [[ ! -f "$env_file" ]]; then
    echo "env file $env_file not found; see scripts/nightly-sync/README.md" >&2
    exit 3
fi
# The env file holds RPC and Matrix credentials: refuse a readable one
if [[ "$(stat -c '%a' "$env_file")" != "600" ]]; then
    echo "env file $env_file must be mode 0600" >&2
    exit 3
fi

mkdir -p "$state_dir/runs"
exec 9>"$state_dir/lock"
if ! flock --nonblock 9; then
    echo "another nightly run holds $state_dir/lock" >&2
    exit 4
fi

set -a
# shellcheck source=/dev/null
source "$env_file"
set +a
export NIGHTLY_STATE_DIR="$state_dir"

run_dir="$state_dir/runs/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$run_dir"

cd "$script_dir"
python3 -u -m nightly_sync "$command" "${extra_arguments[@]}" --run-dir "$run_dir" 2>&1 | tee "$run_dir/run.log"
exit "${PIPESTATUS[0]}"
