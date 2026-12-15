"""Thin Python CLI wrapper over `hardground._native`."""

from __future__ import annotations

import argparse
import json
import sys

from hardground import version


def main(argv: list[str] | None = None) -> int:
    """Entrypoint for `hardground-py`."""
    parser = argparse.ArgumentParser(prog="hardground-py")
    parser.add_argument("--version", action="store_true", help="Print native extension version")
    args = parser.parse_args(argv)
    if args.version:
        print(json.dumps({"version": version()}))
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
