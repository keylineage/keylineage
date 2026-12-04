"""A stand-in for the `gcloud` program's Secret Manager listings, driven by files in $FAKE_GCLOUD_STORE.

project           what `config get-value project` prints (absent: "(unset)" on standard error, as gcloud does)
account           what `config get-value account` prints (absent: as for project)
describe.json     what `projects describe PROJECT --format=...` prints (absent: PERMISSION_DENIED)
secrets.json      what `secrets list --project=P --format=...` prints (absent: PERMISSION_DENIED)
secrets.LOC.json  the same, with `--location=LOC`
slow              lines naming a location (`global` for none) whose listing is throttled
slow-said         what a throttled listing prints on standard error, if not the usual line

Anything else prints PLANTED text, so a test can tell if a command that is not a listing was ever run.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

VALUE = "PLANTED-SECRET-VALUE"
DENIED = "ERROR: (gcloud.secrets.list) PERMISSION_DENIED: Permission 'secretmanager.secrets.list' denied for resource 'projects/x'\n"


def main(argv: list[str]) -> int:
    state = Path(os.environ["FAKE_GCLOUD_STORE"])
    with open(state / "log", "a", encoding="utf-8") as log:
        log.write(json.dumps(argv) + "\n")

    def given(name: str) -> str:
        return next((word.split("=", 1)[1] for word in argv if word.startswith(f"--{name}=")), "")

    def answer(name: str, missing: str) -> int:
        if not (state / name).exists():
            sys.stderr.write(missing)
            return 1
        print((state / name).read_text())
        return 0

    if argv[:2] == ["config", "get-value"] and len(argv) == 3:
        if not (state / argv[2]).exists():
            sys.stderr.write("(unset)\n")
            return 0
        print((state / argv[2]).read_text())
        return 0
    if argv[:2] == ["projects", "describe"] and given("format"):
        return answer("describe.json", "ERROR: (gcloud.projects.describe) PERMISSION_DENIED\n")
    if argv[:2] == ["secrets", "list"] and given("format") and given("project"):
        location = given("location")
        if (state / "slow").exists() and (location or "global") in (
            state / "slow"
        ).read_text().split():
            said = state / "slow-said"
            sys.stderr.write(
                said.read_text()
                if said.exists()
                else "ERROR: (gcloud.secrets.list) RESOURCE_EXHAUSTED: Quota exceeded for quota metric 'Access requests'\n"
            )
            return 1
        return answer(f"secrets.{location}.json" if location else "secrets.json", DENIED)
    sys.stdout.write(VALUE + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
