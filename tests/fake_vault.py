"""A stand-in for the `vault` program, driven by files in the directory $FAKE_VAULT.

who          the display name of the login (absent: not logged in)
mounts.json  what `read -format=json sys/internal/ui/mounts` prints (absent: permission denied)
tree.json    {"MOUNT": {"FOLDER": ["name", "folder/"]}}: what `kv list` gives for each folder ("" is the top)
denied       lines of "MOUNT FOLDER" this login may not list
slow         lines of "MOUNT FOLDER" that answer with a rate limit
meta.json    {"MOUNT": {"PATH": {...}}}: the data `kv metadata get` gives for a secret

Anything that would print a value prints PLANTED text, so a test can tell if it was ever asked.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

TOKEN = "hvs.PLANTEDTOKENVALUE0123456789"
VALUE = "PLANTED-SECRET-VALUE"

DENIED = """Error listing {path}: Error making API request.

URL: GET https://vault.example.com/v1/{path}?list=true
Code: 403. Errors:

* 1 error occurred:
\t* permission denied

"""


def main(argv: list[str]) -> int:
    state = Path(os.environ["FAKE_VAULT"])
    with open(state / "log", "a", encoding="utf-8") as log:
        log.write(json.dumps(argv) + "\n")

    def pairs(name: str) -> list[list[str]]:
        return (
            [
                line.split(" ", 1) if " " in line else [line, ""]
                for line in (state / name).read_text().splitlines()
            ]
            if (state / name).exists()
            else []
        )

    flags = [word for word in argv if word.startswith("-")]
    words = [word for word in argv if not word.startswith("-")]
    mount = next((flag.split("=", 1)[1] for flag in flags if flag.startswith("-mount=")), "")
    if words[:1] == ["read"] and words[1:] == ["auth/token/lookup-self"]:
        if not (state / "who").exists():
            sys.stderr.write(
                "Error reading auth/token/lookup-self: Error making API request.\n\nCode: 403. Errors:\n\n* permission denied\n"
            )
            return 2
        who = (state / "who").read_text()
        # Asked for one field, it prints that field. Asked for everything, it prints the token too.
        sys.stdout.write(
            who
            if "-field=display_name" in flags
            else json.dumps({"data": {"display_name": who, "id": TOKEN}})
        )
    elif words[:1] == ["read"] and words[1:] == ["sys/internal/ui/mounts"]:
        if not (state / "mounts.json").exists():
            sys.stderr.write("Error reading sys/internal/ui/mounts: permission denied\n")
            return 2
        sys.stdout.write((state / "mounts.json").read_text())
    elif words[:2] == ["kv", "list"] and "-format=json" in flags and mount and len(words) == 3:
        folder = "" if words[2] == "/" else words[2]
        if [mount, folder] in pairs("slow"):
            sys.stderr.write(
                "Error listing: Error making API request.\n\nCode: 429. Errors:\n\n* request path rate limit exceeded\n"
            )
            return 2
        if [mount, folder] in pairs("denied"):
            sys.stderr.write(DENIED.format(path=f"{mount}/metadata/{folder}".rstrip("/")))
            return 2
        tree = json.loads((state / "tree.json").read_text()).get(mount, {})
        if folder not in tree:
            sys.stderr.write(f"No value found at {mount}/metadata/{folder}".rstrip("/") + "\n")
            return 2
        print(json.dumps(tree[folder], indent=2))
    elif (
        words[:3] == ["kv", "metadata", "get"]
        and "-format=json" in flags
        and mount
        and len(words) == 4
    ):
        meta = (
            json.loads((state / "meta.json").read_text()).get(mount, {})
            if (state / "meta.json").exists()
            else {}
        )
        if words[3] not in meta:
            sys.stderr.write(
                DENIED.format(path=f"{mount}/metadata/{words[3]}")
                .replace("?list=true", "")
                .replace("listing", "reading")
            )
            return 2
        print(json.dumps({"request_id": "r-1", "data": meta[words[3]]}, indent=2))
    else:
        # `kv get`, `token lookup` and anything else: what a real tool would print is a value.
        sys.stdout.write(f"{VALUE} {TOKEN}\n")
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
