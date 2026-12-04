#!/bin/sh
# Build the documentation site: generate the command reference, then build with no warning allowed.
set -eu
cd "$(dirname "$0")/.."
uv run --group docs python scripts/gen_cli_docs.py
uv run --group docs zensical build --strict
