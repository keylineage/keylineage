"""Stand-ins for `pc`, `vault`, `databricks` and `curl` (OpenAI's API), as one program told apart by the name it is run by.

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
OPENAI_PROJECT, OPENAI_ACCOUNT, OPENAI_OLD = "proj_test0001", "svc_acct_test0001", "key_old000001"
OPENAI_VALUE = "-".join(("sk", "svcacct", "NewOpenAi0123456789abcdef0123456789"))


def _state(root: Path) -> dict:
    path = root / "state.json"
    if path.exists():
        return json.loads(path.read_text())
    return {
        "keys": [{"id": OLD, "name": "prod", "project_id": PROJECT, "roles": ["ProjectEditor"]}],
        "vault": {"secret/ml/pinecone": {"api_key": "old", "host": "h1"}},
        "kv1": [],
        "databricks": {},
        "openai": {"keys": [{"id": OPENAI_OLD, "name": "prod", "status": "active"}]},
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
    if tool == "curl":
        return _openai(args, state, save)
    if tool == "databricks" and args[:2] == ["secrets", "put-secret"]:
        state["databricks"][f"{args[2]}/{args[3]}"] = sys.stdin.read()
        save()
        return 0
    return 2


def _openai(args: list[str], state: dict, save) -> int:
    """OpenAI's Administration API behind `curl`: its answers on one line, as compact JSON, the harder case for `sed`."""
    if not os.environ.get("OPENAI_ADMIN_KEY") or "%OPENAI_ADMIN_KEY" not in args:
        sys.stderr.write("curl: option --variable: variable expansion failure\n")
        return 2
    method, url = args[args.index("--request") + 1], args[-1]
    path = url.removeprefix("https://api.openai.com/v1/organization/projects/")
    project, _, rest = path.partition("/")
    keys = state["openai"]["keys"]

    def answer(found: object) -> int:
        print(json.dumps(found, separators=(",", ":")))
        return 0

    if project != OPENAI_PROJECT:
        return 22  # curl --fail on a 404
    if method == "GET" and not rest:
        return answer({"id": OPENAI_PROJECT, "name": "prod", "status": "active"})
    if method == "GET" and rest == f"service_accounts/{OPENAI_ACCOUNT}":
        return answer({"id": OPENAI_ACCOUNT, "name": "search", "role": "member"})
    if method == "GET" and rest.startswith("api_keys?limit="):
        # Oldest first, one page of `limit`, and `has_more` when there are more: a key past the page is not seen.
        limit = int(rest.removeprefix("api_keys?limit="))
        listed = [{**key, "redacted_value": "sk-...xyz"} for key in keys]
        return answer({"object": "list", "data": listed[:limit], "has_more": len(listed) > limit})
    if method == "GET" and rest.startswith("api_keys/"):
        # A revoked key is described only with `include_disabled=true`; without it, a 404.
        key_id, _, query = rest.removeprefix("api_keys/").partition("?")
        found = [
            key
            for key in keys
            if key["id"] == key_id
            and (key["status"] == "active" or query == "include_disabled=true")
        ]
        return answer({**found[0], "redacted_value": "sk-...xyz"}) if found else 22
    if method == "POST" and rest == f"service_accounts/{OPENAI_ACCOUNT}/api_keys":
        key = {
            "id": f"key_new{len(keys):06d}",
            "name": json.loads(args[args.index("--json") + 1])["name"],
            "status": "active",
        }
        keys.append(key)
        save()
        return answer(
            {"object": "organization.project.service_account.api_key", **key, "value": OPENAI_VALUE}
        )
    if method == "DELETE" and rest.startswith("api_keys/"):
        if not any(key["id"] == rest.removeprefix("api_keys/") for key in keys):
            return 22
        state["openai"]["keys"] = [
            key for key in keys if key["id"] != rest.removeprefix("api_keys/")
        ]
        save()
        return answer(
            {
                "object": "organization.project.api_key.deleted",
                "id": rest.removeprefix("api_keys/"),
                "deleted": True,
            }
        )
    return 22


if __name__ == "__main__":
    sys.exit(main())
