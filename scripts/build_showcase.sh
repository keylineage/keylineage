#!/bin/sh
# Build the showcase pages keylineage.io serves at /demo/, from examples/showcase/.
#
#   scripts/build_showcase.sh OUT_DIR
#
# Writes OUT_DIR/index.html, the `ui` page of the showcase's five repositories and their stores,
# and OUT_DIR/diff.html, the same page with one pull request's changes overlaid (`ui --diff`).
# The names in the showcase are illustrative; the commands below are the ones a user runs. They are
# run from the showcase's folder with relative paths, since the page shows the policy's path in the
# commands it offers to copy. Last, the pages are searched for anything of the machine that built
# them: the checkout's path, the home folder, the temporary folder, the user and the host names.
set -eu

[ $# -eq 1 ] || { echo "usage: $0 OUT_DIR" >&2; exit 2; }
mkdir -p "$1"
out=$(cd "$1" && pwd -P)
root=$(cd "$(dirname "$0")/.." && pwd -P)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
work=$(cd "$work" && pwd -P)

keylineage() { uv run --quiet --project "$root" keylineage "$@"; }

cd "$root/examples/showcase"
title="acme (illustrative): where secrets are referenced and stored"
keylineage scan base.workspace.toml --json "$work/base.json" > /dev/null
keylineage ui showcase.workspace.toml --policy naming.toml --title "$title" --out "$work/index.html"
keylineage ui showcase.workspace.toml --policy naming.toml --diff "$work/base.json" \
    --title "acme (illustrative): what one pull request changes" --out "$work/diff.html"

# Nothing of this machine in the pages. A user or host name is looked for where one would appear in
# a path, a login or an address, since a short one is also an ordinary word.
user=$(id -un)
host=$(hostname)
for page in index.html diff.html; do
    for found in "$root" "$work" "$out" "${HOME:-/nonexistent-home}" "${TMPDIR:-/nonexistent-tmp}" "/$user/" "$user@" "\\\\$user\\\\" "$host"; do
        [ -n "$found" ] || continue
        if grep -F -q -- "$found" "$work/$page"; then
            echo "$0: $page holds '$found', which is of the machine that built it" >&2
            exit 1
        fi
    done
done
cp "$work/index.html" "$work/diff.html" "$out/"
echo "wrote $out/index.html and $out/diff.html"
