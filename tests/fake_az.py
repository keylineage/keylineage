"""A stand-in for the `az` program, driven by files in the directory $FAKE_AZ.

pairs.json  the two keys of each account, by "storage" and "ai"
app.json    the application's secrets: a list of {keyId, displayName}
vault/      one file per Key Vault secret
log         one JSON line per call: the arguments it was given
fail        optional: words that make a command fail when they are among its arguments
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

SECRET = "PLANTED-AZURE-SECRET-VALUE"
NEW_KEY_ID = "99999999-8888-7777-6666-555555555555"


def main(argv: list[str]) -> int:
    state = Path(os.environ["FAKE_AZ"])
    with open(state / "log", "a", encoding="utf-8") as log:
        log.write(json.dumps(argv) + "\n")

    def option(name: str) -> str:
        return argv[argv.index(name) + 1] if name in argv else ""

    def load(name: str):
        return json.loads((state / name).read_text())

    def save(name: str, value) -> None:
        (state / name).write_text(json.dumps(value))

    def show(value: str) -> None:
        # Without --output none or a query, the real tool prints everything it got back.
        if option("--output") == "none":
            return
        print(
            value if option("--query") else json.dumps({"everything": value, "including": SECRET})
        )

    query = option("--query")
    fail = (state / "fail").read_text().split() if (state / "fail").exists() else []
    if any(word in argv for word in fail):
        given = sys.stdin.read() if "set" in argv else SECRET
        sys.stdout.write(f"partial output {given}\n")
        sys.stderr.write(f"ERROR: (Forbidden) the value was {given}\n")
        return 1
    command = " ".join(argv[:4])
    if argv[:2] == ["account", "show"]:
        if query == "tenantId":
            tenant = (
                (state / "tenant").read_text().strip()
                if (state / "tenant").exists()
                else "22222222-2222-2222-2222-222222222222"
            )
            print(tenant)
        else:
            print("operator@example.com in Test Subscription")
    elif argv[:2] == ["cloud", "show"]:
        cloud = (
            (state / "cloud").read_text().strip() if (state / "cloud").exists() else "AzureCloud"
        )
        print(cloud)
    elif argv[:3] == ["ad", "app", "show"] or argv[:3] == ["ad", "sp", "show"]:
        print(option("--id"))
    elif command in ("storage account keys list", "cognitiveservices account keys list"):
        print("key1,key2" if argv[0] == "storage" else "2")
    elif command in ("storage account keys renew", "cognitiveservices account keys regenerate"):
        pairs = load("pairs.json")
        kind = "storage" if argv[0] == "storage" else "ai"
        key = (option("--key") or option("--key-name")).lower()
        pairs[kind][key] = f"{SECRET}-{kind}-{key}"
        save("pairs.json", pairs)
        show(pairs[kind][key])
    elif argv[:3] == ["keyvault", "secret", "set"]:
        if option("--file") != "/dev/stdin" or option("--output") != "none":
            return 2
        value = sys.stdin.read()
        if not value:
            sys.stderr.write("ERROR: the secret value is empty\n")
            return 1
        (state / "vault" / f"{option('--vault-name')}__{option('--name')}").write_text(value)
    elif argv[:3] == ["keyvault", "secret", "show"]:
        print((state / "vault" / f"{option('--vault-name')}__{option('--name')}").read_text())
    elif command == "ad app credential list":
        secrets = load("app.json")
        named = re.findall(r"displayName=='([^']+)'", query)
        ids = re.findall(r"keyId=='([^']+)'", query)
        if query.startswith("length("):
            print(sum(1 for s in secrets if s["displayName"] in named or s["keyId"] in ids))
        else:
            found = [s["keyId"] for s in secrets if s["displayName"] in named]
            print(found[0] if found else "")
    elif command == "ad app credential reset":
        if "--append" not in argv:
            return 2
        secrets = load("app.json")
        secrets.append(
            {
                "keyId": NEW_KEY_ID,
                "displayName": option("--display-name"),
                "years": option("--years"),
            }
        )
        save("app.json", secrets)
        show(SECRET)
    elif command == "ad app credential delete":
        secrets = load("app.json")
        kept = [s for s in secrets if s["keyId"] != option("--key-id")]
        if len(kept) == len(secrets):
            sys.stderr.write("ERROR: no credential with that key id\n")
            return 1
        save("app.json", kept)
    else:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
