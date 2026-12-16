"""Probing Azure Key Vault: which vaults a subscription has, and which secrets each holds, by name.

The probe asks through the `az` tool, with the login it holds, one request at a time with a pause
between: the subscription it is set to, the vaults in it (`az keyvault list`), then for each vault
its secrets (`az keyvault secret list`) and its deleted secrets still kept for recovery
(`az keyvault secret list-deleted`). Every listing gets a record, made or not.

Only names, ids and dates are read. A secret's listing holds no value: "only the base secret
identifier and its attributes are provided in the response" (the tool's own help, azure-cli
2.93.0, read 2026-11-27), and each command is asked with `--query` for named fields alone, so a
secret's tags and content type, which people write things in, are never printed either. The one
tag asked for is `keylineage-credential`, which says which credential a secret is a copy of
(`copies.py`); its value is kept only when it is a plain label. The
tool lists every page itself (`list_secret` hands back the SDK's pager whole; its source, read
the same day). Unlike AWS, a Key Vault secret has no date it was last read: that is in the
vault's diagnostic logs, which belong to whoever runs the subscription.

Run on 2026-11-27 against one subscription, which held no vault.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable
from datetime import datetime
from typing import Any

from .aws_probe import when
from .copies import label
from .model import AZURE_SECRET_NAME, MARKER_KEY, bounded, read_json, texts
from .probe import MAX_OUTPUT_BYTES, NO_ANSWER, PROBE_SCHEMA, REFUSED, Runner, _stamp, not_run

KIND = "azure-keyvault"
DEFAULT_PAUSE_SECONDS = 1.0
DEFAULT_MAX_VAULTS = 200
OUTCOMES = ("listed", "not-listed", "not-asked")
VAULT = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{2,23}")
SECRET = AZURE_SECRET_NAME
SUBSCRIPTION = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
# What Azure says when throttling, as words: a bare 429 is in request ids and times as often as in a status.
_SLOW_DOWN = (
    "TooManyRequests",
    "Throttled",
    "Too Many Requests",
    "(429)",
    "status code: 429",
)  # matched in any case

ACCOUNT_QUERY = "{id:id,user:user.name}"
VAULTS_QUERY = "[?type=='Microsoft.KeyVault/vaults'].{name:name}"
# `managed`: Key Vault keeps the secret for a certificate of the same name (azure-keyvault-secrets' SecretProperties:
# "If the secret backs a certificate, this will be true"); it goes with its certificate (the second audit, L8).
SECRETS_QUERY = '[].{name:name,enabled:attributes.enabled,created:attributes.created,updated:attributes.updated,expires:attributes.expires,managed:managed,credential:tags."keylineage-credential"}'
DELETED_QUERY = "[].{name:name,deleted:deletedDate,purge:scheduledPurgeDate}"


def _said(error: str, code: int) -> str:
    said = " ".join(line.strip() for line in error.splitlines() if line.strip())
    return bounded(said) if said else f"exit code {code}"


def _json(output: bytes) -> object:
    if len(output) > MAX_OUTPUT_BYTES:
        return None
    try:
        return json.loads(output)
    except (ValueError, RecursionError):
        return None


def probe_azure(
    run: Runner,
    now: Callable[[], datetime],
    sleep: Callable[[float], None],
    pause_seconds: float = DEFAULT_PAUSE_SECONDS,
    max_vaults: int = DEFAULT_MAX_VAULTS,
) -> dict[str, Any]:
    """Ask the subscription the `az` tool is set to, and give the record of what it answered.

    Args:
        run: Runs one command and returns its exit code, standard output and standard error.
        now: Returns the current time, for the record.
        sleep: Waits this many seconds, between requests.
        pause_seconds: Seconds to wait between requests.
        max_vaults: The most vaults to list before stopping.

    Returns:
        The record of what the subscription's vaults and their secrets answered.
    """
    if not 0 <= pause_seconds <= 3600 or not 1 <= max_vaults <= 100_000:
        raise ValueError(
            "pause must be between 0 and 3600 seconds, and max-vaults between 1 and 100000"
        )
    document: dict[str, Any] = {
        MARKER_KEY: "probe",
        "schema": PROBE_SCHEMA,
        "kind": KIND,
        "subscription": "",
        "as": "",
        "started_at": _stamp(now()),
        "pause_seconds": pause_seconds,
        "vaults_listing": {
            "outcome": "not-asked",
            "said": "",
            "asked_at": "",
            "command": [],
            "exit_code": None,
        },
        "vaults": [],
        "problems": [],
    }

    def finish() -> dict[str, Any]:
        document["finished_at"] = _stamp(now())
        document["complete"] = not document["problems"]
        return document

    code, output, error = run(
        ("az", "account", "show", "--query", ACCOUNT_QUERY, "--output", "json")
    )
    if code in (127, REFUSED):
        document["problems"].append(not_run("az", code, error))
        return finish()
    found = _json(output) if code == 0 else None
    subscription = found.get("id") if isinstance(found, dict) else None
    if (
        not isinstance(found, dict)
        or not isinstance(subscription, str)
        or not SUBSCRIPTION.fullmatch(subscription)
    ):
        document["problems"].append(
            f"could not tell which subscription is set ({_said(error, code)}); run: az login"
        )
        return finish()
    document["subscription"], document["as"] = subscription, bounded(str(found.get("user") or ""))
    stopped = ""
    requests = 0

    def ask(command: tuple[str, ...], record: dict[str, Any]) -> list[Any] | None:
        nonlocal stopped, requests
        if stopped:
            record["said"] = stopped
            return None
        if requests:
            sleep(pause_seconds)
        requests += 1
        record["asked_at"], record["command"] = _stamp(now()), list(command)
        code, output, error = run(command)
        record["exit_code"] = code
        if code in NO_ANSWER:
            record["said"] = _said(error, code)
            if (problem := not_run("az", code, error)) not in document["problems"]:
                document["problems"].append(problem)
            return None
        if code != 0:
            record["outcome"], record["said"] = "not-listed", _said(error, code)
            if any(word.lower() in error.lower() for word in _SLOW_DOWN):  # in any case (L8)
                stopped = "not asked: Azure said to slow down"
                document["problems"].append(
                    "stopped: Azure said to slow down; the rest were not asked"
                )
            return None
        listed = _json(output)
        if not isinstance(listed, list):
            record["outcome"], record["said"] = "not-listed", "the tool's reply is not a list"
            return None
        record["outcome"] = "listed"
        return listed

    base = ("--subscription", subscription, "--output", "json")
    vaults = (
        ask(
            ("az", "keyvault", "list", "--resource-type", "vault", "--query", VAULTS_QUERY, *base),
            document["vaults_listing"],
        )
        or []
    )
    names = sorted(
        {
            raw_name
            for item in vaults
            if isinstance(item, dict)
            and isinstance(raw_name := item.get("name"), str)
            and VAULT.fullmatch(raw_name)
        }
    )
    document["vaults_listing"]["names_not_plain"] = len(vaults) - len(names)
    for index, vault in enumerate(names):
        entry: dict[str, Any] = {"vault": vault.lower()}
        for key, command, query in (
            ("secrets", "list", SECRETS_QUERY),
            ("deleted", "list-deleted", DELETED_QUERY),
        ):
            record: dict[str, Any] = {
                "outcome": "not-asked",
                "said": "",
                "asked_at": "",
                "command": [],
                "exit_code": None,
                "entries": [],
                "names_not_plain": 0,
            }
            if index >= max_vaults:
                record["said"] = f"over the bound of {max_vaults} vaults"
            else:
                for item in (
                    ask(
                        (
                            "az",
                            "keyvault",
                            "secret",
                            command,
                            "--vault-name",
                            vault,
                            "--query",
                            query,
                            *base,
                        ),
                        record,
                    )
                    or []
                ):
                    name = item.get("name") if isinstance(item, dict) else None
                    if not isinstance(name, str) or not SECRET.fullmatch(name):
                        record["names_not_plain"] += 1
                    elif key == "secrets":
                        record["entries"].append(
                            {
                                "name": name,
                                "enabled": item.get("enabled") is not False,
                                "created": when(item.get("created")),
                                "updated": when(item.get("updated")),
                                "expires": when(item.get("expires")),
                                "managed": item.get("managed") is True,
                                "credential": label(item.get("credential")),
                            }
                        )
                    else:
                        record["entries"].append(
                            {
                                "name": name,
                                "deleted": when(item.get("deleted")),
                                "purge": when(item.get("purge")),
                            }
                        )
            record["entries"].sort(key=lambda found: found["name"])
            entry[key] = record
        document["vaults"].append(entry)
    if len(names) > max_vaults:
        document["problems"].append(
            f"stopped at max-vaults ({max_vaults}); the rest were not asked"
        )
    return finish()


def summary(document: dict[str, Any]) -> str:
    """Format a human-readable summary of an Azure Key Vault probe document.

    Args:
        document: Validated `azure-keyvault` probe record.

    Returns:
        Multi-line summary of probed vaults, active/deleted counts, and problems.
    """
    who = f" as {document['as']}" if document["as"] else ""
    listing = document["vaults_listing"]
    lines = [
        f"subscription {document['subscription'] or 'not known'} ({document['kind']}){who}: vaults {listing['outcome']}, {len(document['vaults'])}"
    ]
    lines += [f"  problem: {problem}" for problem in document["problems"]]
    if listing["outcome"] == "not-listed":
        lines.append(f"  vaults not-listed: {listing['said']}")
    for vault in document["vaults"]:
        secrets, deleted = vault["secrets"], vault["deleted"]
        lines.append(
            f"  {vault['vault']}: secrets {secrets['outcome']}, {len(secrets['entries'])}; deleted and recoverable {deleted['outcome']}, {len(deleted['entries'])}"
        )
        lines += [
            f"    {what} {record['outcome']}: {record['said']}"
            for what, record in (("secrets", secrets), ("deleted", deleted))
            if record["outcome"] != "listed"
        ]
    return "\n".join(lines) + "\n"


def load(path: str) -> dict[str, Any]:
    """A probe document read back and checked for shape. Its file name goes with it, as its evidence.

    Args:
        path: The probe file to read.

    Returns:
        The probe document, checked for its shape, with its file name kept as its evidence.
    """
    document = read_json(path, MAX_OUTPUT_BYTES, "probe")
    if (
        not isinstance(document, dict)
        or document.get(MARKER_KEY) != "probe"
        or document.get("kind") != KIND
    ):
        raise ValueError("this is not a keylineage probe of Azure Key Vault")
    if str(document.get("schema", "")).split(".", 1)[0] != PROBE_SCHEMA.split(".", 1)[0]:
        raise ValueError(
            f"the probe has schema {document.get('schema')!r}; this build reads {PROBE_SCHEMA}"
        )
    vaults = document.get("vaults")
    if not (
        isinstance(vaults, list)
        and isinstance(document.get("vaults_listing"), dict)
        and document["vaults_listing"].get("outcome") in OUTCOMES
        and all(
            isinstance(v, dict)
            and isinstance(v.get("vault"), str)
            and VAULT.fullmatch(v["vault"])
            and all(
                isinstance(v.get(key), dict)
                and v[key].get("outcome") in OUTCOMES
                and isinstance(v[key].get("entries"), list)
                and all(
                    isinstance(e, dict)
                    and isinstance(e.get("name"), str)
                    and SECRET.fullmatch(e["name"])
                    for e in v[key]["entries"]
                )
                for key in ("secrets", "deleted")
            )
            # What the join reads of each secret listed (the second audit, contracts).
            and all(
                isinstance(e.get("enabled"), bool) and texts(e, "created", "updated", "expires")
                for e in v["secrets"]["entries"]
            )
            and all(texts(e, "deleted", "purge") for e in v["deleted"]["entries"])
            for v in vaults
        )
    ):
        raise ValueError("the probe's listings are not as keylineage writes them")
    return document | {"file": bounded(os.path.basename(path))}
