"""Command line entry point: python3 -m nightly_sync <command> --run-dir DIR.

Commands: preflight (checks only) and run (the whole nightly suite).
`run --ref BRANCH` builds that branch (or commit) on origin for the main
and upgrade runs instead of main; add --local to take BRANCH from the
checkout this script lives in, unpushed commits included.
Exit codes: 0 ok, 1 regression, 2 infrastructure failure, 3 bad settings.
"""

import argparse
import signal
import sys
from pathlib import Path
from types import FrameType

from nightly_sync.build import BuildError, checkout_root
from nightly_sync.nightly import EXIT_INFRA_FAILURE, EXIT_OK, preflight_step, run_nightly
from nightly_sync.preflight import preflight_failed
from nightly_sync.settings import SettingsError, load_settings

EXIT_BAD_SETTINGS = 3


def _parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="nightly_sync")
    parser.add_argument("command", choices=["preflight", "run"])
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument(
        "--ref",
        default="main",
        help="branch on origin or commit for the main and upgrade runs (default main)",
    )
    parser.add_argument(
        "--local",
        action="store_true",
        help="take --ref from this script's own checkout instead of origin",
    )
    return parser.parse_args()


def _exit_on_sigterm(signal_number: int, frame: FrameType | None) -> None:
    """Turn SIGTERM (systemd stop or timeout) into SystemExit, so cleanup
    code runs and a node under test is never left running."""
    raise SystemExit(128 + signal_number)


def main() -> int:
    arguments = _parse_arguments()
    signal.signal(signal.SIGTERM, _exit_on_sigterm)
    arguments.run_dir.mkdir(parents=True, exist_ok=True)
    try:
        settings = load_settings()
    except SettingsError as error:
        print(f"settings: {error}", file=sys.stderr)
        return EXIT_BAD_SETTINGS
    if arguments.command == "preflight":
        results = preflight_step(settings, arguments.run_dir)
        return EXIT_INFRA_FAILURE if preflight_failed(results) else EXIT_OK
    local_checkout = None
    if arguments.local:
        try:
            local_checkout = checkout_root(Path(__file__).resolve().parent)
        except BuildError as error:
            print(f"--local: {error}", file=sys.stderr)
            return EXIT_BAD_SETTINGS
    return run_nightly(settings, arguments.run_dir, arguments.ref, local_checkout)


if __name__ == "__main__":
    sys.exit(main())
