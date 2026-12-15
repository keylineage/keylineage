"""Stand-ins for `pc`, `vault`, `databricks`, `curl` (OpenAI's, LangSmith's and Datadog's APIs), `gcloud` (a service account's keys) and `kubectl`, as one program told apart by the name it is run by.

Each keeps its state in the directory `FAKE_STORES` names, and logs each call. They print what the
real tools print where the plan reads it (`pc`'s JSON, as `pinecone-io/cli` v1.0.1 writes it; `vault
kv get -field`, with no newline), and take a value on standard input where the real ones do.

`kubectl` stands in for a cluster too: its External Secrets Operator copies a Vault field into a
Secret when an ExternalSecret's annotations change (after `lag` reads of its status, as a controller
takes a moment), and a workload restarted takes the Secret's value as it is then. Asked for a Secret,
it prints the Secret's data, as the real one would: the tests find that no plan ever asks.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qsl

PROJECT = "pppppppp-0000-0000-0000-000000000001"
OLD = "aaaaaaaa-0000-0000-0000-000000000001"
# An organisation's id may start with `-`, as a real one does.
ORGANIZATION = "-Org_00000000000001"
# Made here, so that no file holds what a scanner of secrets takes for a vendor's key.
NEW_VALUE = "_".join(("pcsk", "NewLb", "0123456789abcdef0123456789abcdef"))
OPENAI_PROJECT, OPENAI_ACCOUNT, OPENAI_OLD = "proj_test0001", "svc_acct_test0001", "key_old000001"
OPENAI_VALUE = "-".join(("sk", "svcacct", "NewOpenAi0123456789abcdef0123456789"))
GCP_PROJECT = "ml-prod-1"
GCP_ACCOUNT = f"deploy@{GCP_PROJECT}.iam.gserviceaccount.com"
GCP_OLD = "0" * 39 + "1"
# What no test may find in anything keylineage prints or writes. The PEM lines are made here, as the key's value is.
GCP_PRIVATE = "PlantedGcpPrivateKey0123456789abcdef"
_PEM = ("-" * 5 + "BEGIN PRIVATE KEY" + "-" * 5, "-" * 5 + "END PRIVATE KEY" + "-" * 5)


def gcp_key_file(key: str) -> str:
    """A key file as gcloud writes one: indented JSON, its key's line breaks written as `\\n`, and a newline at the end."""
    return (
        json.dumps(
            {
                "type": "service_account",
                "project_id": GCP_PROJECT,
                "private_key_id": key,
                "private_key": f"{_PEM[0]}\n{GCP_PRIVATE}\n{_PEM[1]}\n",
                "client_email": GCP_ACCOUNT,
                "client_id": "100000000000000000001",
                "token_uri": "https://oauth2.googleapis.com/token",
            },
            indent=2,
        )
        + "\n"
    )


def gcp_state(*others: str) -> dict:
    """The service account's keys: the old one, others made before it, and the time the next key made is stamped with.

    Each key made moves that time a minute on, as Google's clock would. `impersonate` is what gcloud acts as, if set.
    """
    keys = [
        {
            "id": GCP_OLD,
            "made": "2020-06-01T09:00:00Z",
            "disabled": False,
            "origin": "GOOGLE_PROVIDED",
        }
    ]
    keys += [
        {
            "id": key,
            "made": f"2019-{position:02d}-02T10:00:00Z",
            "disabled": False,
            "origin": "GOOGLE_PROVIDED",
        }
        for position, key in enumerate(others, 1)
    ]
    return {"keys": keys, "now": "2021-01-04T12:00:00Z"}  # fmt: skip


LANGSMITH_ORG = "0e0e0e0e-0000-4000-8000-000000000001"
LANGSMITH_OLD = "0a0a0a0a-0000-4000-8000-000000000001"
LANGSMITH_ROLE = "0b0b0b0b-0000-4000-8000-000000000001"
LANGSMITH_ORG_ROLE = "0c0c0c0c-0000-4000-8000-000000000001"
LANGSMITH_WORKSPACE = "0d0d0d0d-0000-4000-8000-000000000001"
LANGSMITH_VALUE = "_".join(("lsv2", "sk", "NewLangSmith0123456789abcdef0123", "0a1b2c3d4e"))
# What a listing shows of a key: a few of its characters, never the key.
LANGSMITH_SHORT = "lsv2_sk_****2c3d"


def langsmith_key(key_id: str, description: str, workspaces: list[str] | None = None) -> dict:
    """A service key as LangSmith lists it (`APIKeyGetResponse`)."""
    return {
        "created_at": "2026-12-04T10:00:00.000000",
        "id": key_id,
        "short_key": LANGSMITH_SHORT,
        "description": description,
        "read_only": False,
        "last_used_at": None,
        "expires_at": None,
        "revoked_at": None,
        "workspace_names": ["prod"] if workspaces else None,
        "role_id": LANGSMITH_ROLE,
        "org_role_id": LANGSMITH_ORG_ROLE,
        "access_scope": "workspace" if workspaces else "organization",
        "workspace_ids": workspaces or [],
        "is_tracing_key": False,
        "can_delete": False,
    }


DATADOG_OLD = "0a0a0a0a-0000-4000-8000-0000000000dd"
# A Datadog API key: 32 hexadecimal characters.
DATADOG_VALUE = "0123456789abcdef" + "fedcba9876543210"
DATADOG_LISTING = "/api/v2/api_keys?page%5Bsize%5D=100&sort=name"


def datadog_key(
    key_id: str, name: str, remote_config: bool | None = True, category: str = "default"
) -> dict:
    """An API key as Datadog lists it (`PartialAPIKey`): its value is not there, only its last four characters."""
    attributes = {
        "category": category,
        "created_at": "2026-12-05T10:00:00.000000+00:00",
        "date_last_used": None,
        "last4": "3210",
        "modified_at": "2026-12-05T10:00:00.000000+00:00",
        "name": name,
        "remote_config_read_enabled": remote_config,
    }
    if remote_config is None:
        del attributes["remote_config_read_enabled"]
    return {
        "type": "api_keys",
        "id": key_id,
        "attributes": attributes,
        "relationships": {
            "created_by": {"data": {"type": "users", "id": "00000000-0000-4000-8000-00000000000u"}}
        },
    }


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
        "gcp": gcp_state(),
        "langsmith": {"host": "api.smith.langchain.com", "indent": False, "keys": [langsmith_key(LANGSMITH_OLD, "prod")]},
        "datadog": {"host": "api.datadoghq.com", "keys": [datadog_key(DATADOG_OLD, "prod")]},
    }  # fmt: skip


GITHUB_GIVEN = frozenset(
    {
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "GH_ENTERPRISE_TOKEN",
        "GITHUB_ENTERPRISE_TOKEN",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
    }
)


def main() -> int:
    root = Path(os.environ["FAKE_STORES"])
    tool, args = Path(sys.argv[0]).name, sys.argv[1:]
    with (root / "log").open("a") as log:
        log.write(json.dumps([tool, *args]) + "\n")
    # Which GitHub tokens and CA settings each program was given, by name: only `gh` may hold a token.
    given = sorted(n for n in os.environ if n in GITHUB_GIVEN)
    with (root / "given").open("a") as log:
        log.write(json.dumps([tool, *given]) + "\n")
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
    if tool == "curl" and args[-1].startswith("https://api.openai.com/"):
        return _openai(args, state, save)
    if tool == "gcloud":
        return _gcloud(args, state, save)
    if (
        tool == "curl"
        and "datadog" in state
        and args[-1].startswith(f"https://{state['datadog']['host']}/")
    ):
        return _datadog(args, state, save)
    if tool == "curl" and any(a.startswith("DD-") for a in args):
        return 6  # curl: could not resolve host, or another site's: the organization is on another site
    if tool == "curl":
        return _langsmith(args, state, save)
    if tool == "gh":
        return _github(args, state, save)
    if tool == "aws":
        return _ssm(args, state, save)
    if tool == "kubectl":
        return _kubectl(args, state, save)
    if tool == "az":
        return _key_vault(args, state, save)
    if tool == "databricks" and args[:2] == ["secrets", "put-secret"]:
        state["databricks"][f"{args[2]}/{args[3]}"] = sys.stdin.read()
        save()
        return 0
    return 2


def _github(args: list[str], state: dict, save) -> int:
    """A repository's Actions secrets behind `gh`, as gh 2.105.0 asks for them.

    `secret set` reads the value from standard input with no `--body` and takes the newlines off its
    end, as gh does; `api` answers the one read of a secret's name, and 404 for one not there.
    """
    held = state.setdefault("github", {})
    # How a write goes, by the files beside the state: `gh-hang` gives no answer and writes nothing, `gh-fail` fails
    # and writes nothing, `gh-noop` says it wrote and did not, `gh-fail-landed` writes and then fails (a 502 after
    # the PUT), `slow` writes and then gives no answer; `gh-read-fails` fails the `updated_at` read once written.
    # `gh-fail-502` and `gh-fail-reset` write nothing and fail with a 5xx, and with a connection reset, as gh says them.
    stores = Path(os.environ["FAKE_STORES"])
    if args[:2] == ["secret", "set"]:
        if "--body" in args or args[args.index("--app") + 1] != "actions":
            return 2
        repository = args[args.index("--repo") + 1]
        if repository not in held:
            sys.stderr.write("HTTP 404: Not Found\n")
            return 1
        if (stores / "gh-hang").exists():
            time.sleep(30)
        if (stores / "gh-fail").exists():
            sys.stderr.write("HTTP 422\n")
            return 1
        if (stores / "gh-fail-502").exists():
            sys.stderr.write(
                "failed to set secret: HTTP 502: Bad Gateway (https://api.github.com/repos/x)\n"
            )
            return 1
        if (stores / "gh-fail-reset").exists():
            sys.stderr.write('Put "https://api.github.com/repos/x": read tcp 10.0.0.2:5000->140.82.112.6:443: connection reset by peer\n')  # fmt: skip
            return 1
        if (stores / "gh-noop").exists():
            return 0
        held[repository][args[2]] = sys.stdin.read().rstrip("\r\n")
        # When each was written: a second later at each write, unless the state says writes land and change nothing.
        if not state.get("github_writes_nothing"):
            written = state.setdefault("github_written", {})
            written[f"{repository}:{args[2]}"] = written.get(f"{repository}:{args[2]}", 0) + 1
        save()
        if (stores / "gh-fail-landed").exists():
            sys.stderr.write("HTTP 502: Bad Gateway\n")
            return 1
        # A write that lands, and whose answer never comes.
        if (stores / "slow").exists():
            time.sleep(30)
        return 0
    if (
        args[:2] == ["api", "--hostname"]
        and args[3:5] == ["--method", "GET"]
        and args[6] == "--jq"
        and args[7:] in ([".name"], [".updated_at"])
    ):
        _, owner, repository, _, _, name = args[5].split("/")
        secrets = held.get(f"{args[2]}/{owner}/{repository}", {})
        if name not in secrets:
            sys.stderr.write("gh: Not Found (HTTP 404)\n")
            return 1
        times = state.get("github_written", {}).get(f"{args[2]}/{owner}/{repository}:{name}", 0)
        if args[7] == ".updated_at" and times and (stores / "gh-read-fails").exists():
            sys.stderr.write("HTTP 502: Bad Gateway\n")
            return 1
        print(name if args[7] == ".name" else f"2026-12-05T10:00:{times:02d}Z")
        return 0
    return 2


def _kubectl(args: list[str], state: dict, save) -> int:
    """A cluster with the External Secrets Operator, behind `kubectl`: the answers the real one gives, as its source reads."""
    cluster = state["k8s"]
    if args[:2] == ["config", "get-contexts"]:
        if args[2] not in cluster["contexts"]:
            sys.stderr.write(f"error: context {args[2]} not found\n")
            return 1
        print(args[2])
        return 0
    flags = [a for a in args if a.startswith(("--context=", "--namespace="))]
    context = next((a.removeprefix("--context=") for a in flags if a.startswith("--context=")), "")
    if context not in cluster["contexts"]:
        sys.stderr.write(f'error: context "{context}" does not exist\n')
        return 1
    words = [a for a in args if a not in flags]
    named = {"auth": 3, "rollout": 2}.get(words[0], 1)  # where the TYPE/NAME is
    kind, _, name = words[named].partition("/")

    def operator(es: dict) -> None:
        """The operator's refresh, if it runs: the store's value copied into the Secret, and the status set."""
        if not es["runs"] or es["seen"] == es["annotations"]:
            return
        if es["lag"] > 0:
            es["lag"] -= 1
            return
        mount, _, key = es["store"].partition("/")
        field = es["field"]
        if es["store_fails"]:
            # Ready False, the version kept, and the operator tries again: `store_fails` times, or always when True.
            es["ready"] = "False"
            if es["store_fails"] is not True:
                es["store_fails"] -= 1
            return
        else:
            cluster["secrets"][es["target"]] = {
                es["secret_key"]: state["vault"][f"{mount}/{key}"][field]
            }
            marked = json.dumps(es["annotations"], sort_keys=True).encode()
            es["synced"] = f"1-{hashlib.sha256(marked).hexdigest()[:28]}"
            es["ready"] = "True"
        es["seen"] = dict(es["annotations"])

    if words[:2] == ["auth", "can-i"]:
        # A denial names the object, for every verb, or one verb and the object.
        denied = cluster.get("denied", [])
        if f"{kind}/{name}" in denied or f"{words[2]} {kind}/{name}" in denied:
            print("no")
            return 1
        print("yes")
        return 0
    if words[0] == "get" and kind == "externalsecrets.external-secrets.io":
        es = cluster["external_secrets"].get(name)
        if es is None:
            sys.stderr.write(
                f'Error from server (NotFound): externalsecrets.external-secrets.io "{name}" not found\n'
            )
            return 1
        operator(es)
        save()
        path = words[2].removeprefix("--output=jsonpath=")
        reason = "SecretSynced" if es["ready"] == "True" else "SecretSyncedError"
        if path.startswith("{.status.syncedResourceVersion}"):
            print(f"{es['synced']}/{es['ready']}/{reason}")
        elif path.startswith("{.spec.data[*]"):
            print(es.get("pinned", ""))
        else:
            print(f"{es['policy']}/{es['interval']}/{es.get('creation', '')}/{es['ready']}")
        return 0
    if words[0] == "get" and kind == "secret":
        print(json.dumps({"data": cluster["secrets"].get(name, {})}))
        return 0
    workload = cluster["workloads"].get(f"{kind}/{name}")
    if words[0] == "get" and workload is not None:
        if kind == "deployment":
            print(str(workload["paused"]).lower())
        elif kind == "statefulset":
            print(f"{workload['strategy']}/{workload.get('partition', '')}")
        else:
            print(workload["strategy"])
        return 0
    if (
        words[0] in ("get", "rollout")
        and workload is None
        and kind in ("deployment", "statefulset", "daemonset")
    ):
        sys.stderr.write(f'Error from server (NotFound): {kind}s.apps "{name}" not found\n')
        return 1
    if words[0] == "annotate":
        key, _, value = words[2].partition("=")
        cluster["external_secrets"][name]["annotations"][key] = value
        save()
        print(f"externalsecret.external-secrets.io/{name} annotated")
        return 0
    if words[:2] == ["rollout", "restart"] and workload is not None:
        if workload["paused"]:
            sys.stderr.write("error: can't restart paused deployment (run rollout resume first)\n")
            return 1
        workload["sees"] = dict(cluster["secrets"].get(workload["reads"], {}))
        save()
        print(f"{kind}.apps/{name} restarted")
        return 0
    if words[:2] == ["rollout", "status"] and workload is not None:
        if workload["fails"]:
            sys.stderr.write(f'error: {kind} "{name}" exceeded its progress deadline\n')
            return 1
        print(f'{kind} "{name}" successfully rolled out')
        return 0
    sys.stderr.write(f"error: the stand-in does not know {' '.join(words)}\n")
    return 2


def ssm_query(name: str) -> str:
    return f"Parameters[?Name=='{name}' && Type=='SecureString'].{{KeyId: KeyId, Tier: Tier}} | [0]"


def _ssm(args: list[str], state: dict, save) -> int:
    """Parameter Store behind `aws ssm`, as the PutParameter and DescribeParameters references describe it.

    A `file://` value is loaded from the file, as the aws tool does; any other is stored as written. A write that
    names no KMS key takes `alias/aws/ssm`, and one that names no tier the default, `Standard`.
    """

    def arg(flag: str) -> str:
        return args[args.index(flag) + 1] if flag in args else ""

    parameters = state.setdefault("ssm", {})
    if args[:2] == ["sts", "get-caller-identity"]:
        print(state.get("account", "123456789012"))
        return 0
    words = [a for a in args if a != "--profile" and a != arg("--profile")]
    if words[:2] == ["configure", "get"] and words[2:] in (
        ["cli_history"],
        ["endpoint_url"],
        ["services"],
        ["data_path"],
        ["ca_bundle"],
    ):
        # As `configure get` answers: the setting of the profile asked, or nothing and 1 when it is not set.
        settings = state.get(words[2], {})
        if arg("--profile") not in settings:
            return 1
        print(settings[arg("--profile")])
        return 0
    if args[:2] == ["ssm", "describe-parameters"]:
        filters = arg("--parameter-filters")
        asked = filters.removeprefix("Key=Name,Option=Equals,Values=")
        if not filters.startswith("Key=Name,Option=Equals,Values=") or arg("--query") != ssm_query(
            asked
        ):
            return 2  # this stand-in answers only the one read a plan makes
        found = parameters.get(asked)
        held = (
            {"KeyId": found["KeyId"], "Tier": found["Tier"]}
            if found and found["Type"] == "SecureString"
            else None
        )
        print(json.dumps(held, indent=4))
        return 0
    if args[0] == "secretsmanager":
        return _secrets_manager(args, state, save)
    name = arg("--name")
    if args[:2] == ["ssm", "get-parameter"]:
        if name not in parameters:
            sys.stderr.write("An error occurred (ParameterNotFound)\n")
            return 254
        found = parameters[name]
        decrypted = found["Type"] != "SecureString" or "--with-decryption" in args
        print(found["Value"] if decrypted else "AQICAHciphertext")
        return 0
    if args[:2] == ["ssm", "put-parameter"]:
        given = arg("--value")
        if given.startswith("file://"):
            given = Path(given.removeprefix("file://")).read_text()
        old = parameters.get(name)
        if old is not None and "--overwrite" not in args:
            sys.stderr.write("An error occurred (ParameterAlreadyExists)\n")
            return 254
        kind = arg("--type") or (old["Type"] if old else "")
        tier = arg("--tier") or "Standard"
        if not kind or (
            old and (old["Type"] != kind or (old["Tier"], tier) == ("Advanced", "Standard"))
        ):
            sys.stderr.write("An error occurred (ValidationException)\n")
            return 254
        parameters[name] = {
            "Type": kind,
            "KeyId": arg("--key-id") or "alias/aws/ssm",
            "Tier": tier,
            "Value": given,
            "Version": old["Version"] + 1 if old else 1,
            "History": [*old["History"], old["Value"]] if old else [],
        }
        save()
        print(json.dumps({"Version": parameters[name]["Version"], "Tier": tier}, indent=4))
        return 0
    return 2


def _secrets_manager(args: list[str], state: dict, save) -> int:
    """Secrets Manager behind `aws secretsmanager`, as the CreateSecret, DescribeSecret and ListSecrets references say.

    `describe-secret` leaves `KmsKeyId` out for a secret under Secrets Manager's own key; `create-secret` refuses a
    name that is there; `put-secret-value` writes only one that is.
    """

    def arg(flag: str) -> str:
        return args[args.index(flag) + 1] if flag in args else ""

    secrets = state.setdefault("sm", {})
    verb = args[1]
    if verb == "list-secrets":
        asked = arg("--filters").removeprefix("Key=name,Values=")
        if (
            arg("--query") != f"SecretList[?Name=='{asked}'].Name | [0]"
            or arg("--output") != "json"
        ):
            return 2  # this stand-in answers only the one read a plan makes
        print(json.dumps(asked if asked in secrets else None))
        return 0
    name = arg("--secret-id") or arg("--name")
    if verb == "create-secret":
        if name in secrets:
            sys.stderr.write("An error occurred (ResourceExistsException)\n")
            return 254
        given = Path(arg("--secret-string").removeprefix("file://")).read_text()
        key = arg("--kms-key-id")
        secrets[name] = {"Value": given, **({"KmsKeyId": key} if key else {})}
        save()
        print(json.dumps({"ARN": f"arn:aws:secretsmanager:us-east-1:123456789012:secret:{name}-AbCdEf", "Name": name}))  # fmt: skip
        return 0
    if name not in secrets:
        sys.stderr.write("An error occurred (ResourceNotFoundException)\n")
        return 254
    if verb == "describe-secret":
        if arg("--query") != "KmsKeyId || 'alias/aws/secretsmanager'":
            return 2
        print(secrets[name].get("KmsKeyId", "alias/aws/secretsmanager"))
        return 0
    if verb == "list-secret-version-ids":
        print(f"{secrets[name].get('Version', 0):032d}")  # the id of the current version
        return 0
    if verb == "get-secret-value":
        print(secrets[name]["Value"])
        return 0
    if verb == "put-secret-value":
        secrets[name]["Value"] = Path(arg("--secret-string").removeprefix("file://")).read_text()
        secrets[name]["Version"] = secrets[name].get("Version", 0) + 1
        save()
        return 0
    return 2


def _key_vault(args: list[str], state: dict, save) -> int:
    """Key Vault behind `az keyvault secret`: `set` makes a secret or a new version of it, by a name of any case."""

    def arg(flag: str) -> str:
        return args[args.index(flag) + 1]

    secrets = state.setdefault("keyvault", {})
    where = f"{arg('--vault-name')}/{arg('--name')}".lower()
    if args[:3] == ["keyvault", "secret", "set"]:
        secrets[where] = Path(arg("--file")).read_text(encoding=arg("--encoding"))
        save()
        return 0
    if args[:3] == ["keyvault", "secret", "show"] and where in secrets:
        sys.stdout.write(f"{secrets[where]}\n")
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
        if state["openai"].get("lag"):
            # The listing a few reads behind a create: the keys this run made are not in it yet.
            state["openai"]["lag"] -= 1
            save()
            keys = [key for key in keys if not key["id"].startswith("key_new")]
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


def _gcloud(args: list[str], state: dict, save) -> int:
    """gcloud's `iam service-accounts` and `secrets versions` commands, in the shapes keylineage writes."""
    gcp = state["gcp"]
    options = dict(a.split("=", 1) for a in args if a.startswith("--") and "=" in a)
    words = [a for a in args if not a.startswith("--")]
    if words[:2] == ["secrets", "versions"]:
        secrets = state.setdefault("gcp_secrets", {})
        project, location = options.get("--project", ""), options.get("--location", "")
        if (
            words[2:] == ["add", *(words[3:4])]
            and len(words) == 4
            and options.get("--data-file") == "-"
            and project
        ):
            name = words[3]
            key = f"{project}@{location}/{name}" if location else f"{project}/{name}"
            if key not in secrets:
                sys.stderr.write("ERROR: (gcloud.secrets.versions.add) NOT_FOUND\n")
                return 1
            secrets[key]["versions"].append(sys.stdin.read())
            save()
            version = len(secrets[key]["versions"])
            sys.stderr.write(f"Created version [{version}] of the secret [{name}].\n")
            print(
                json.dumps(
                    {
                        "name": f"projects/123456789012/secrets/{name}/versions/{version}",
                        "state": "ENABLED",
                    }
                )
            )
            return 0
        if words[2:] == ["access", "latest"] and "--secret" in options and project:
            name = options["--secret"]
            key = f"{project}@{location}/{name}" if location else f"{project}/{name}"
            if key not in secrets or not secrets[key]["versions"]:
                sys.stderr.write("ERROR: (gcloud.secrets.versions.access) NOT_FOUND\n")
                return 1
            # gcloud prints the payload bytes as they are, with no trailing newline of its own.
            sys.stdout.write(secrets[key]["versions"][-1])
            return 0
        return 2
    if args == ["config", "get-value", "account"]:
        print("op@example.com")
        return 0
    if args == ["config", "get-value", "auth/impersonate_service_account"]:
        if not gcp.get("impersonate"):
            sys.stderr.write("(unset)\n")
            return 0
        print(gcp["impersonate"])
        return 0
    if words[:3] == ["iam", "service-accounts", "describe"]:
        if words[3] != GCP_ACCOUNT or options.get("--format") != "value(projectId)":
            sys.stderr.write("ERROR: (gcloud.iam.service-accounts.describe) PERMISSION_DENIED\n")
            return 1
        print(GCP_PROJECT)
        return 0
    if (
        words[:3] != ["iam", "service-accounts", "keys"]
        or options.get("--iam-account") != GCP_ACCOUNT
    ):
        return 2
    keys = gcp["keys"]
    if words[3] == "list":
        found = sorted(keys, key=lambda k: k["made"])
        for term in options["--filter"].split(" AND ") if "--filter" in options else []:
            # gcloud compares two times as times, not as text (`resource_expr`); `-PT0S` is now.
            if term.startswith("name~/keys/") and term.endswith("$"):
                found = [k for k in found if k["id"] == term[len("name~/keys/") : -1]]
            elif term == "validAfterTime<-PT0S":
                found = [k for k in found if datetime.fromisoformat(k["made"]) < datetime.now(UTC)]
            elif term.startswith("validAfterTime>"):
                after = datetime.fromisoformat(term.removeprefix("validAfterTime>"))
                found = [k for k in found if datetime.fromisoformat(k["made"]) > after]
            else:
                return 2
        field = {
            "value(name.scope(keys))": "id",
            "value(validAfterTime)": "made",
            "value(disabled.yesno(yes=disabled,no=enabled))": "status",
        }.get(options.get("--format", ""))
        if field is None:
            return 2
        for key in found:
            print(
                ("disabled" if key["disabled"] else "enabled") if field == "status" else key[field]
            )
        return 0
    if words[3] == "create" and words[4:] == ["-"] and options.get("--key-file-type") == "json":
        # Ten keys, or an organisation policy that forbids keys (`iam.disableServiceAccountKeyCreation`): nothing is made.
        if len(keys) >= 10 or gcp.get("forbidden"):
            sys.stderr.write(
                "ERROR: (gcloud.iam.service-accounts.keys.create) FAILED_PRECONDITION\n"
            )
            return 1
        key = {
            "id": f"{len(keys) + 1:040x}",
            "made": gcp["now"],
            "disabled": False,
            "origin": "GOOGLE_PROVIDED",
        }
        keys.append(key)
        made = datetime.fromisoformat(gcp["now"]) + timedelta(minutes=1)
        gcp["now"] = made.strftime("%Y-%m-%dT%H:%M:%SZ")
        save()
        sys.stdout.write(gcp_key_file(key["id"]))
        sys.stderr.write(f"created key [{key['id']}] of type [json] as [-] for [{GCP_ACCOUNT}]\n")
        return 0
    # `keys disable` and `keys enable` take the key as a project's resource: without a project they fail.
    if words[3] in ("disable", "enable", "delete") and "--project" in options:
        if not [k for k in keys if k["id"] == words[4]]:
            return 1
        if words[3] == "delete":
            gcp["keys"] = [k for k in keys if k["id"] != words[4]]
        else:
            next(k for k in keys if k["id"] == words[4])["disabled"] = words[3] == "disable"
        save()
        return 0
    return 2


def _langsmith(args: list[str], state: dict, save) -> int:
    """LangSmith's API behind `curl`, in the one region `state` names: on one line, or indented when `state` says."""
    held = state["langsmith"]
    if not os.environ.get("LANGSMITH_ADMIN_KEY") or "%LANGSMITH_ADMIN_KEY" not in args:
        sys.stderr.write("curl: option --variable: variable expansion failure\n")
        return 2
    if f"X-Organization-Id: {LANGSMITH_ORG}" not in args:
        return 22  # curl --fail on a 403: the admin key is not of the organization named
    method, url = args[args.index("--request") + 1], args[-1]
    host = f"https://{held['host']}"
    if not url.startswith(f"{host}/"):
        return 6  # curl: could not resolve host: the organization is in another region
    path, keys = url.removeprefix(host), held["keys"]

    def answer(found: object) -> int:
        print(
            json.dumps(found, indent=2)
            if held["indent"]
            else json.dumps(found, separators=(",", ":"))
        )
        return 0

    if method == "GET" and path == "/api/v1/platform/orgs/current/info":
        info = {
            "id": LANGSMITH_ORG,
            "display_name": "Acme",
            "is_personal": False,
            "permissions": [],
        }
        return answer(
            info | {"api_key_creation_from_api_keys_enabled": held.get("keys_make_keys", True)}
        )
    keys_path = "/api/v1/orgs/current/service-keys"
    if method == "GET" and path == keys_path:
        return answer(keys)
    if method == "POST" and path == keys_path:
        asked = json.loads(args[args.index("--json") + 1])
        key = langsmith_key(
            f"0f0f0f0f-0000-4000-8000-{len(keys):012d}",
            asked["description"],
            asked.get("workspaces"),
        )
        key |= {"role_id": asked.get("role_id"), "org_role_id": asked.get("org_role_id")}
        keys.append(key)
        save()
        # The value before `short_key`: on one line, a filter that took the last field like `key` would take the wrong one.
        # A nested object with a `key` of its own: what an answer LangSmith changed might hold.
        nested = {"workspace": {"key": "OTHER"}} if held.get("nested") else {}
        return answer({"key": LANGSMITH_VALUE, **key, **nested})
    if method == "DELETE" and path.startswith(f"{keys_path}/"):
        gone = [key for key in keys if key["id"] == path.removeprefix(f"{keys_path}/")]
        if not gone:
            return 22
        held["keys"] = [key for key in keys if key not in gone]
        save()
        return answer(gone[0])
    return 22


def _datadog(args: list[str], state: dict, save) -> int:
    """Datadog's API behind `curl`, on the one site `state` names: compact JSON on one line, as Datadog answers."""
    held = state["datadog"]
    for variable in ("DATADOG_ADMIN_API_KEY", "DATADOG_ADMIN_APP_KEY"):
        if not os.environ.get(variable) or f"%{variable}" not in args:
            sys.stderr.write("curl: option --variable: variable expansion failure\n")
            return 2
    method, path = (
        args[args.index("--request") + 1],
        args[-1].removeprefix(f"https://{held['host']}"),
    )
    keys = held["keys"]

    def answer(found: object) -> int:
        print(json.dumps(found, separators=(",", ":")))
        return 0

    if method == "GET" and path.partition("?")[0] == "/api/v2/api_keys":
        # Ten keys a page unless asked for more, at most 100, from page 0; by name unless asked otherwise (or as made,
        # where the state says so, to put a given key off a page).
        asked = dict(parse_qsl(path.partition("?")[2]))
        size = min(int(asked.get("page[size]", 10)), 100)
        number = int(asked.get("page[number]", 0))
        if held.get("lag"):
            # The listing a few reads behind a create: the keys this run made are not in it yet.
            held["lag"] -= 1
            save()
            keys = [key for key in keys if not key["id"].startswith("0f0f0f0f-")]
        if asked.get("sort", "name") == "name" and not held.get("as_made"):
            keys = sorted(keys, key=lambda key: key["attributes"]["name"])
        page = keys[number * size : (number + 1) * size]
        total = held.get("total", len(keys))
        meta = (
            {"max_allowed": 50, "page": {"total_filtered_count": total}}
            if total is not None
            else {}
        )
        return answer({"data": page, "meta": meta} if meta else {"data": page})
    if method == "POST" and path == "/api/v2/api_keys":
        asked = json.loads(args[args.index("--json") + 1])["data"]
        attributes = asked["attributes"]
        refused = held.get("refuse_create") or (
            409 if any(key["attributes"]["name"] == attributes["name"] for key in keys) else 0
        )
        if refused:
            # curl --fail: Datadog lets no two keys share a name; or a status the state names (a 403, a 429).
            sys.stderr.write(f"curl: (22) The requested URL returned error: {refused}\n")
            return 22
        key = datadog_key(
            f"0f0f0f0f-0000-4000-8000-{len(keys):012d}",
            attributes["name"],
            attributes.get("remote_config_read_enabled", held.get("default_remote_config", True)),
            attributes.get("category", "default"),
        )
        keys.append(key)
        save()
        made = {**key, "attributes": {**key["attributes"], "key": DATADOG_VALUE}}
        if held.get("second_key"):
            made["relationships"] = {"created_by": {"data": {"key": "OTHER"}}}
        return answer({"data": made})
    if method == "DELETE" and path.startswith("/api/v2/api_keys/"):
        gone = [key for key in keys if key["id"] == path.removeprefix("/api/v2/api_keys/")]
        if not gone or held.get("deleted_elsewhere"):
            sys.stderr.write("curl: (22) The requested URL returned error: 404\n")
            return 22
        held["keys"] = [key for key in keys if key not in gone]
        save()
        return 0  # 204, no content
    return 22


if __name__ == "__main__":
    sys.exit(main())
