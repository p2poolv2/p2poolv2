"""Command line entry point: python3 -m nightly_sync <command> --run-dir DIR.

Exit codes: 0 ok, 2 infrastructure failure (preflight), 3 bad settings.
"""

import argparse
import sys
from pathlib import Path

from nightly_sync.preflight import (
    format_results,
    preflight_failed,
    run_preflight,
    write_results,
)
from nightly_sync.settings import SettingsError, load_settings

EXIT_OK = 0
EXIT_INFRA_FAILURE = 2
EXIT_BAD_SETTINGS = 3


def _parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="nightly_sync")
    parser.add_argument("command", choices=["preflight"])
    parser.add_argument("--run-dir", type=Path, required=True)
    return parser.parse_args()


def _preflight(run_dir: Path) -> int:
    try:
        settings = load_settings()
    except SettingsError as error:
        print(f"settings: {error}", file=sys.stderr)
        return EXIT_BAD_SETTINGS
    results = run_preflight(settings)
    write_results(results, run_dir / "preflight.json")
    print(format_results(results))
    if preflight_failed(results):
        print("preflight failed: infrastructure problem, not a regression")
        return EXIT_INFRA_FAILURE
    return EXIT_OK


def main() -> int:
    arguments = _parse_arguments()
    arguments.run_dir.mkdir(parents=True, exist_ok=True)
    return _preflight(arguments.run_dir)


if __name__ == "__main__":
    sys.exit(main())
