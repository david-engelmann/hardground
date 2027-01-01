"""Repository hygiene check: forbid IDE artifacts and non-ASCII paths or text."""

from __future__ import annotations

import os
import sys

FORBIDDEN_NAMES = {
    ".agents",
    ".claude",
    ".grok",
    ".opencode",
    ".pi",
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    "GROK.md",
}

SKIP_DIRS = {
    ".git",
    "target",
    ".venv",
    "dist",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
}

SKIP_CONTENT_FILES = {"Cargo.lock"}
SKIP_BINARY_EXTS = (".so", ".pyd", ".dylib", ".dll", ".jpg", ".jpeg", ".png")


def main() -> int:
    """Walk the repository and enforce hygiene invariants."""
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    checked = 0

    for root, dirs, files in os.walk(repo_root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in dirs + files:
            full_path = os.path.join(root, name)
            if name in FORBIDDEN_NAMES:
                print(f"Forbidden path found: {full_path}", file=sys.stderr)
                return 1
            if not name.isascii():
                print(f"Non-ASCII path found: {full_path}", file=sys.stderr)
                return 1

        for fname in files:
            if fname in SKIP_CONTENT_FILES or fname.endswith(SKIP_BINARY_EXTS):
                continue
            full_path = os.path.join(root, fname)
            with open(full_path, "rb") as fh:
                data = fh.read()
            if not data.isascii():
                print(f"Non-ASCII content found: {full_path}", file=sys.stderr)
                return 1
            checked += 1

    print(f"Hygiene check passed ({checked} files checked)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
