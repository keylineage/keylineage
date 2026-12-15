"""A stand-in for the `aws` program, driven by files in the directory $FAKE_AWS.

keys.json   the user's access keys and their status
stores/     one file per Secrets Manager secret
log         one JSON line per call: the arguments it was given
fail        optional: command names that fail; a failing command prints what it was given to stderr
history     optional: the profile's `cli_history` setting (absent: not set); each time it is asked is a line of
            `history-asked`, not of `log`
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

SECRET = "PLANTED-SECRET-ACCESS-KEY-VALUE"
NEW_KEY = "AKIANEWNEWNEWNEWNEW2"


def main(argv: list[str]) -> int:
    state = Path(os.environ["FAKE_AWS"])
    # The settings that send the tool elsewhere (`http.AWS_PLACE_SETTINGS`): from `places.json`, else not set.
    if argv[:2] == ["configure", "get"] and argv[2:] != ["cli_history"]:
        places = (
            json.loads((state / "places.json").read_text())
            if (state / "places.json").exists()
            else {}
        )
        if argv[2] not in places:
            return 1
        print(places[argv[2]])
        return 0
    if argv == ["configure", "get", "cli_history"]:
        with open(state / "history-asked", "a", encoding="utf-8") as asked:
            asked.write(json.dumps(argv) + "\n")
        if not (state / "history").exists():
            return 1
        print((state / "history").read_text().strip())
        return 0
    with open(state / "log", "a", encoding="utf-8") as log:
        log.write(json.dumps(argv) + "\n")
    keys = json.loads((state / "keys.json").read_text())

    def option(name: str) -> str:
        return argv[argv.index(name) + 1] if name in argv else ""

    def save() -> None:
        (state / "keys.json").write_text(json.dumps(keys))

    def store(name: str) -> Path:
        return state / "stores" / name.replace("/", "__")

    command, query = " ".join(argv[:2]), option("--query")
    fail = (state / "fail").read_text().split() if (state / "fail").exists() else []
    if argv[1] in fail:
        given = sys.stdin.read() if argv[1] == "put-secret-value" else SECRET
        sys.stdout.write(f"partial output {given}\n")
        sys.stderr.write(f"An error occurred (AccessDenied): the value was {given}\n")
        return 254
    if command == "sts get-caller-identity":
        print("arn:aws:iam::123456789012:user/operator")
    elif command == "iam list-access-keys":
        if query.startswith("join(',', sort("):
            print(",".join(sorted(keys)))
        elif query.startswith("join("):
            print(",".join(keys))
        elif "!=" in query:
            others = [key for key in keys if key != query.split("'")[1]]
            print(others[0] if others else "None")
        else:
            print(keys.get(query.split("'")[1], "None"))
    elif command == "iam create-access-key":
        keys[NEW_KEY] = "Active"
        save()
        fields = [part.split(":")[0].strip() for part in query.strip("{}").split(",")]
        print(json.dumps({fields[0]: NEW_KEY, fields[1]: SECRET}, indent=4))
    elif command == "secretsmanager put-secret-value":
        if option("--secret-string") != "file:///dev/stdin":
            return 252
        value = sys.stdin.read()
        if not value:
            sys.stderr.write("Invalid length for parameter SecretString\n")
            return 252
        store(option("--secret-id")).write_text(value)
        counter = store(option("--secret-id")).with_suffix(".version")
        counter.write_text(str(int(counter.read_text() if counter.exists() else 0) + 1))
        if (state / "land-then-fail").exists():
            if (state / "land-then-fail").read_text() == "hang":
                time.sleep(30)  # the write reached Secrets Manager, and no answer came back in time
            return 255  # the write reached Secrets Manager, and the answer did not come back
        print(json.dumps({"ARN": "arn:...", "note": f"echoing {value}"}))
    elif command == "secretsmanager list-secret-version-ids":
        # The id of the current version: one more each write (`secretsmanager put-secret-value`).
        counter = store(option("--secret-id")).with_suffix(".version")
        print(f"{int(counter.read_text() if counter.exists() else 0):032d}")
    elif command == "secretsmanager get-secret-value":
        print(store(option("--secret-id")).read_text())
    elif command == "iam update-access-key":
        keys[option("--access-key-id")] = option("--status")
        save()
    elif command == "iam delete-access-key":
        if option("--access-key-id") not in keys:
            sys.stderr.write("An error occurred (NoSuchEntity): no such key\n\nmore lines\n")
            return 254
        del keys[option("--access-key-id")]
        save()
    elif command == "iam get-access-key-last-used":
        print("None" if option("--access-key-id") == NEW_KEY else "2026-11-20T10:00:00+00:00")
    else:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
