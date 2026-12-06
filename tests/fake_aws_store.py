"""A stand-in for the `aws` program's listings of Secrets Manager and Parameter Store, driven by files in $FAKE_AWS_STORE.

who               the ARN of the login (absent: not logged in)
region            the profile's region (absent: none set)
REGION.secrets    what `list-secrets --query ...` prints for that region (absent: AccessDenied)
REGION.params     what `describe-parameters --query ...` prints (absent: AccessDenied)
slow              lines naming a region whose listings are throttled

Anything that would print a value prints PLANTED text, so a test can tell if it was ever asked.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

VALUE = "PLANTED-SECRET-VALUE"


def main(argv: list[str]) -> int:
    state = Path(os.environ["FAKE_AWS_STORE"])
    with open(state / "log", "a", encoding="utf-8") as log:
        log.write(json.dumps(argv) + "\n")

    def option(name: str) -> str:
        return argv[argv.index(name) + 1] if name in argv else ""

    words = [
        word
        for index, word in enumerate(argv)
        if not word.startswith("-") and (index == 0 or not argv[index - 1].startswith("--"))
    ]
    region = option("--region")
    if words[:2] == ["sts", "get-caller-identity"]:
        if not (state / "who").exists():
            sys.stderr.write(
                "\naws: [ERROR]: Your session has expired. Please reauthenticate using 'aws login'.\n"
            )
            return 255
        print(json.dumps((state / "who").read_text().strip()))
        return 0
    # The settings that send the tool elsewhere (`http.AWS_PLACE_SETTINGS`): from a file of that name, else not set.
    if words[:2] == ["configure", "get"] and words[2:3] != ["region"]:
        if not (state / words[2]).exists():
            return 1
        print((state / words[2]).read_text().strip())
        return 0
    if words[:3] == ["configure", "get", "region"]:
        if not (state / "region").exists():
            return 1
        print((state / "region").read_text().strip())
        return 0
    slow = (state / "slow").read_text().split() if (state / "slow").exists() else []
    listing = {"secretsmanager list-secrets": "secrets", "ssm describe-parameters": "params"}.get(
        " ".join(words[:2])
    )
    if listing and "--query" in argv:
        if region in slow:
            sys.stderr.write(
                "\nAn error occurred (ThrottlingException) when calling the ListSecrets operation: Rate exceeded\n"
            )
            return 254
        found = state / f"{region}.{listing}"
        if not found.exists():
            sys.stderr.write(
                f"\nAn error occurred (AccessDeniedException) when calling the operation in {region}: not authorized\n"
            )
            return 254
        print(found.read_text())
        return 0
    sys.stdout.write(VALUE + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
