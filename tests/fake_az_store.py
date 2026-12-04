"""A stand-in for the `az` program's Key Vault listings, driven by files in $FAKE_AZ_STORE.

account.json      what `account show --query ...` prints (absent: not logged in)
vaults.json       what `keyvault list --query ...` prints (absent: AuthorizationFailed)
VAULT.secrets     what `keyvault secret list --vault-name VAULT --query ...` prints (absent: Forbidden)
VAULT.deleted     what `keyvault secret list-deleted ...` prints (absent: [])
slow              lines naming a vault whose listing is throttled

Anything else prints PLANTED text, so a test can tell if a command that is not a listing was ever run.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

VALUE = "PLANTED-SECRET-VALUE"


def main(argv: list[str]) -> int:
    state = Path(os.environ["FAKE_AZ_STORE"])
    with open(state / "log", "a", encoding="utf-8") as log:
        log.write(json.dumps(argv) + "\n")

    def option(name: str) -> str:
        return argv[argv.index(name) + 1] if name in argv else ""

    def answer(name: str, missing: str, code: int = 1) -> int:
        if not (state / name).exists():
            if missing:
                sys.stderr.write(missing)
                return code
            print("[]")
            return 0
        print((state / name).read_text())
        return 0

    if argv[:2] == ["account", "show"] and "--query" in argv:
        return answer("account.json", "ERROR: Please run 'az login' to setup account.\n")
    if argv[:2] == ["keyvault", "list"] and "--query" in argv:
        return answer(
            "vaults.json",
            "ERROR: (AuthorizationFailed) The client does not have authorization to perform action.\n",
        )
    if (
        argv[:3] in (["keyvault", "secret", "list"], ["keyvault", "secret", "list-deleted"])
        and "--query" in argv
    ):
        vault = option("--vault-name")
        if (state / "slow").exists() and vault in (state / "slow").read_text().split():
            sys.stderr.write(
                "ERROR: (Throttled) Operation returned an invalid status 'Too Many Requests'\n"
            )
            return 1
        if argv[2] == "list":
            return answer(
                f"{vault}.secrets",
                "ERROR: (Forbidden) The user does not have secrets list permission on key vault.\n",
            )
        return answer(f"{vault}.deleted", "")
    sys.stdout.write(VALUE + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
