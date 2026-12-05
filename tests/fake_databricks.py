"""A stand-in for the `databricks` program, driven by files in the directory $FAKE_DBX.

profiles.json what `auth profiles` prints (absent: one default profile, of example-ws.cloud.databricks.com)
me.json       what `current-user me` prints (absent: not logged in)
scopes.json   what `secrets list-scopes` prints, as it is
secrets/      NAME.json: what `secrets list-secrets NAME` prints
denied        scope names this login may not read
slow          scope names that answer with a rate limit
tokens.json   the user's tokens: a list of {token_id, comment}
store/        SCOPE__KEY: what `secrets put-secret` was given
shape         optional: "compact" prints a new token on one line; "other" prints it under another name
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

SECRET = "dapiPLANTEDTOKENVALUE0123456789abcdef"
OTHER_RUN_TOKEN_ID = "bb" * 32
NEW_TOKEN_ID = "aa11bb22cc33dd44ee55ff66aa11bb22cc33dd44ee55ff66aa11bb22cc33dd44"


def main(argv: list[str]) -> int:
    state = Path(os.environ["FAKE_DBX"])
    with open(state / "log", "a", encoding="utf-8") as log:
        log.write(json.dumps(argv) + "\n")

    def words(name: str) -> list[str]:
        return (state / name).read_text().split() if (state / name).exists() else []

    def option(name: str) -> str:
        return argv[argv.index(name) + 1] if name in argv else ""

    if argv[:2] == ["tokens", "create"] and (state / "other-run").exists():
        # Another run of the same plan made its token, with the same comment, just before this one was refused.
        made = json.loads((state / "tokens.json").read_text())
        made.append({"token_id": OTHER_RUN_TOKEN_ID, "comment": option("--comment")})
        (state / "tokens.json").write_text(json.dumps(made))
        sys.stderr.write("Error: RESOURCE_EXHAUSTED: too many requests\n")
        return 1
    if argv[:2] == ["tokens", "list"] and (state / "list-broken").exists():
        sys.stderr.write("Error: the service is unavailable\n")
        return 1
    if any(word in argv for word in words("fail")):
        if (state / "break-list").exists():
            # From the failed command on, the list of tokens cannot be had either.
            (state / "list-broken").touch()
        given = sys.stdin.read() if "put-secret" in argv else SECRET
        sys.stdout.write(f"partial {given}\n")
        sys.stderr.write(f"Error: something went wrong with {given}\n")
        return 1
    command = argv[:2]
    if command == ["auth", "profiles"]:
        path = state / "profiles.json"
        default = {
            "profiles": [
                {
                    "name": "ops",
                    "host": "https://example-ws.cloud.databricks.com",
                    "workspace_id": "1234",
                    "default": True,
                }
            ]
        }
        sys.stdout.write(path.read_text() if path.exists() else json.dumps(default))
    elif command == ["current-user", "me"]:
        if not (state / "me.json").exists():
            sys.stderr.write("Error: default auth: cannot configure default credentials\n")
            return 1
        sys.stdout.write((state / "me.json").read_text())
    elif command == ["secrets", "list-scopes"]:
        sys.stdout.write((state / "scopes.json").read_text())
    elif command == ["secrets", "list-secrets"]:
        scope = argv[2]
        if scope in words("slow"):
            sys.stderr.write("Error: RESOURCE_EXHAUSTED: Too many requests\n")
            return 1
        if scope in words("denied"):
            sys.stderr.write(
                f"Error: User operator@example.com does not have READ permission on scope {scope}\nmore detail\n"
            )
            return 1
        path = state / "secrets" / f"{scope}.json"
        sys.stdout.write(path.read_text() if path.exists() else "[]")
    elif command == ["secrets", "put-secret"]:
        if "--string-value" in argv or "--bytes-value" in argv:
            return 2
        value = sys.stdin.read()
        if not value:
            sys.stderr.write("Error: the value is empty\n")
            return 1
        (state / "store" / f"{argv[2]}__{argv[3]}").write_text(value)
    elif command == ["tokens", "list"]:
        print(
            json.dumps({"token_infos": json.loads((state / "tokens.json").read_text())}, indent=2)
        )
    elif command == ["tokens", "create"]:
        tokens = json.loads((state / "tokens.json").read_text())
        tokens.append(
            {
                "token_id": NEW_TOKEN_ID,
                "comment": option("--comment"),
                "lifetime": option("--lifetime-seconds"),
            }
        )
        (state / "tokens.json").write_text(json.dumps(tokens))
        if (state / "lost").exists():
            # The token is made, and the answer lost on its way back: the CLI fails, though the token is there.
            sys.stderr.write("Error: unexpected EOF\n")
            return 1
        shape = (state / "shape").read_text().strip() if (state / "shape").exists() else ""
        made = {
            "token_value" if shape != "other" else "value": SECRET,
            "token_info": {"token_id": NEW_TOKEN_ID, "comment": option("--comment")},
        }
        print(json.dumps(made) if shape == "compact" else json.dumps(made, indent=2))
    elif command == ["tokens", "delete"]:
        tokens = json.loads((state / "tokens.json").read_text())
        kept = [token for token in tokens if token["token_id"] != argv[2]]
        if len(kept) == len(tokens):
            sys.stderr.write("Error: RESOURCE_DOES_NOT_EXIST: no such token\n")
            return 1
        (state / "tokens.json").write_text(json.dumps(kept))
    else:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
