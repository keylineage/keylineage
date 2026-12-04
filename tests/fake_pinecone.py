"""Stand-ins for `pc`, `vault` and `databricks`, as one program told apart by the name it is run by.

Each keeps its state in the directory `FAKE_STORES` names, and logs each call. They print what the
real tools print where the plan reads it (`pc`'s JSON, as `pinecone-io/cli` v1.0.1 writes it; `vault
kv get -field`, with no newline), and take a value on standard input where the real ones do.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

PROJECT = "pppppppp-0000-0000-0000-000000000001"
OLD = "aaaaaaaa-0000-0000-0000-000000000001"
# An organisation's id may start with `-`, as a real one does.
ORGANIZATION = "-Org_00000000000001"
# Made here, so that no file holds what a scanner of secrets takes for a vendor's key.
NEW_VALUE = "_".join(("pcsk", "NewLb", "0123456789abcdef0123456789abcdef"))


def _state(root: Path) -> dict:
    path = root / "state.json"
    if path.exists():
        return json.loads(path.read_text())
    return {
        "keys": [{"id": OLD, "name": "prod", "project_id": PROJECT, "roles": ["ProjectEditor"]}],
        "vault": {"secret/ml/pinecone": {"api_key": "old", "host": "h1"}},
        "kv1": [],
        "databricks": {},
    }  # fmt: skip


def main() -> int:
    root = Path(os.environ["FAKE_STORES"])
    tool, args = Path(sys.argv[0]).name, sys.argv[1:]
    with (root / "log").open("a") as log:
        log.write(json.dumps([tool, *args]) + "\n")
    fail = root / "fail"
    if fail.exists() and fail.read_text() in " ".join([tool, *args]):
        sys.stderr.write("refused\n")
        return 1
    state = _state(root)

    def arg(flag: str) -> str:
        return args[args.index(flag) + 1]

    def save() -> None:
        (root / "state.json").write_text(json.dumps(state))

    def out(found: object) -> None:
        print(json.dumps(found, indent=2))

    if tool == "pc":
        if args[:2] == ["auth", "whoami"]:
            out({"email": "op@example.com", "organization_id": state.get("login", ORGANIZATION)})
        elif args[:2] == ["project", "describe"]:
            if arg("--id") != PROJECT:
                return 1
            out({"name": "prod", "id": PROJECT, "organization_id": ORGANIZATION, "max_pods": 0})
        elif args[:2] == ["api-key", "describe"]:
            found = [key for key in state["keys"] if key["id"] == arg("--id")]
            if not found:
                return 1
            out(found[0])
        elif args[:2] == ["api-key", "list"]:
            keys = [key for key in state["keys"] if key["project_id"] == arg("--id")]
            out(sorted(keys, key=lambda key: key["name"]))
        elif args[:2] == ["api-key", "create"]:
            key = {
                "id": f"aaaaaaaa-0000-0000-0000-{len(state['keys']) + 1:012d}",
                "name": arg("--name"),
                "project_id": arg("--id"),
                "roles": arg("--roles").split(","),
            }
            state["keys"].append(key)
            save()
            out({"key": key, "value": NEW_VALUE})
        elif args[:2] == ["api-key", "delete"]:
            state["keys"] = [key for key in state["keys"] if key["id"] != arg("--id")]
            save()
            out({"deleted": True})
        else:
            return 2
        return 0
    if tool == "vault":
        mount = next((a.removeprefix("-mount=") for a in args if a.startswith("-mount=")), "")
        path = args[args.index("--") + 1]
        if args[:2] == ["kv", "patch"]:
            field, _ = args[-1].split("=", 1)
            if mount in state["kv1"] or f"{mount}/{path}" not in state["vault"]:
                return 2
            state["vault"][f"{mount}/{path}"][field] = sys.stdin.read()
            save()
            print("== Secret Path ==")
            return 0
        if args[:2] == ["kv", "get"]:
            field = next(a.removeprefix("-field=") for a in args if a.startswith("-field="))
            sys.stdout.write(state["vault"][f"{mount}/{path}"][field])
            return 0
        if args[0] == "read":
            mount, _, key = path.partition("/metadata/")
            if mount in state["kv1"] or f"{mount}/{key}" not in state["vault"]:
                print(f"No value found at {path}", file=sys.stderr)
                return 2
            sys.stdout.write("3")
            return 0
        return 2
    if tool == "databricks" and args[:2] == ["secrets", "put-secret"]:
        state["databricks"][f"{args[2]}/{args[3]}"] = sys.stdin.read()
        save()
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
