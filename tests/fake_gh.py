"""A stand-in for `gh`'s secret listings, driven by files in the directory $FAKE_GH.

who           the login (absent: not logged in)
secrets.json  {"OWNER/NAME": [{"name": ..., "updatedAt": ...}]}: a repository's Actions secrets (absent repository: HTTP 404)
envs.json     {"OWNER/NAME": {"ENV": [{"name": ..., "updatedAt": ...}]}}: its environments and their secrets
orgs.json     {"OWNER": [{"name": ..., "updatedAt": ..., "visibility": ...}]}: an organisation's (absent owner: HTTP 403)
slow          lines naming a repository or an owner whose listing answers with a rate limit

Anything else prints PLANTED text, so a test can tell if a command that is not a listing was ever run.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

VALUE = "PLANTED-SECRET-VALUE"
ORG_REFUSED = 'failed to get secrets: HTTP 403: You must be an org admin or have the actions secrets fine-grained permission. (https://api.github.com/orgs/{owner}/actions/secrets?per_page=100)\nThis API operation needs the "admin:org" scope. To request it, run:  gh auth refresh -h github.com -s admin:org\n'


def main(argv: list[str]) -> int:
    state = Path(os.environ["FAKE_GH"])
    with open(state / "log", "a", encoding="utf-8") as log:
        log.write(json.dumps(argv) + "\n")

    def read(name: str) -> dict:
        return json.loads((state / name).read_text()) if (state / name).exists() else {}

    slow = (state / "slow").read_text().split() if (state / "slow").exists() else []
    if argv[:2] == ["api", "--hostname"] and argv[3:] == ["user", "--jq", ".login"]:
        if not (state / "who").exists():
            sys.stderr.write("gh: To get started with GitHub CLI, please run:  gh auth login\n")
            return 4
        print((state / "who").read_text())
        return 0
    if (
        argv[:2] == ["api", "--hostname"]
        and argv[3] == "--paginate"
        and argv[4].endswith("/environments")
        and argv[5:] == ["--jq", ".environments[].name"]
    ):
        repository = argv[4].removeprefix("repos/").removesuffix("/environments")
        for name in read("envs.json").get(repository, {}):
            print(name)
        return 0
    if argv[:2] == ["secret", "list"]:
        flags = dict(zip(argv[2::2], argv[3::2], strict=False))
        if "--org" in flags:
            owner = flags["--org"]
            if owner in slow:
                sys.stderr.write(
                    "failed to get secrets: HTTP 403: API rate limit exceeded for user ID 1.\n"
                )
                return 1
            if owner not in read("orgs.json"):
                sys.stderr.write(ORG_REFUSED.format(owner=owner))
                return 1
            print(json.dumps(read("orgs.json")[owner]))
            return 0
        repository = flags.get("--repo", "").split("/", 1)[1]
        if repository in slow:
            sys.stderr.write("failed to get secrets: HTTP 429: too many requests\n")
            return 1
        if "--env" in flags:
            print(json.dumps(read("envs.json").get(repository, {}).get(flags["--env"], [])))
            return 0
        if repository not in read("secrets.json"):
            sys.stderr.write(
                f"failed to get secrets: HTTP 404: Not Found (https://api.github.com/repos/{repository}/actions/secrets?per_page=100)\n"
            )
            return 1
        print(json.dumps(read("secrets.json")[repository]))
        return 0
    sys.stdout.write(VALUE + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
