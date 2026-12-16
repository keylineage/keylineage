"""Probing a Vault server's KV mounts: which secrets exist, by name, as far as this login can list.

The probe asks which KV mounts this login can see, then lists each one folder by folder, one
request at a time with a pause between. Every folder gets a record, listed or not: when it was
asked, with which command, and what the tool said. With `metadata`, each secret of a KV v2 mount
is also asked when it was made and last written, and how many versions it has.

Only names, times and counts are read. `vault kv list` and `vault kv metadata get` return no
values, and no command here can. Two things are deliberately not asked for:

- **The token.** The whole answer to a token lookup holds the token itself, so who is logged in
  is asked for as one field (`-field=display_name`) and nothing else of that answer is printed.
- **A secret's custom metadata.** It is free text that people put things in; of it, only the key
  `keylineage-credential` is kept, and only when its value is a plain label: it says which
  credential the secret is a copy of (`copies.py`).

Vault keeps no record a login like this one can read of who READS a secret: that is in its audit
log, which belongs to whoever runs the server. So "in use" here can only mean "something read
references it", and the probe adds when each secret was last written.

What the tool says on a refusal is recorded as it said it and not interpreted. Two answers are
read for what they are. A place with nothing in it is answered with `{}`, exit code 2 and no
complaint (a refusal complains, with `Code: 403`): that is a listing with no names in it. And
text that names a rate limit stops the probe at once.

The commands are from HashiCorp's documentation as read on 2026-11-27 (`vault kv list`, `vault kv
metadata get`, `vault read`, the `sys/internal/ui/mounts` endpoint, which the documentation says
may change), and were run the same day against a development server of Vault 2.2.2 (`vault server
-dev`) as its root login and as one allowed to list a single folder: `/` lists the top of a
mount, the JSON is the tool's plain list, a refusal and a throttled request read as recorded
here, and neither record held a value, a token or a client id. `-mount` needs Vault 1.11 or
later. No other version, and no server that is not a development one, has been asked.
"""

from __future__ import annotations

import json
import os
import re
from collections import deque
from collections.abc import Callable, Collection, Mapping, Sequence
from datetime import datetime
from typing import Any

from .copies import TAG, label
from .model import MARKER_KEY, NOT_DOTS, VAULT_MAX_DEPTH, bounded, read_json
from .probe import MAX_OUTPUT_BYTES, NAME, NO_ANSWER, PROBE_SCHEMA, REFUSED, Runner, _stamp, not_run

KIND = "vault-kv"
DEFAULT_PAUSE_SECONDS = 1.0
DEFAULT_MAX_REQUESTS = 2000
MAX_DEPTH = VAULT_MAX_DEPTH

# No part of a mount or a path is "." or "..", which would step out of it on a command line.
MOUNT = re.compile(
    NOT_DOTS + r"[A-Za-z0-9_.][A-Za-z0-9_.-]{0,63}(?:/" + NOT_DOTS + r"[A-Za-z0-9_.-]{1,64}){0,7}"
)
SECRET_PATH = re.compile(
    rf"{NOT_DOTS}[A-Za-z0-9_.@][A-Za-z0-9_.@-]{{0,127}}(?:/{NOT_DOTS}[A-Za-z0-9_.@][A-Za-z0-9_.@-]{{0,127}}){{0,{MAX_DEPTH}}}"
)
FOLDER_PATH = re.compile(rf"(?:{NOT_DOTS}[A-Za-z0-9_.@][A-Za-z0-9_.@-]{{0,127}}/){{0,{MAX_DEPTH}}}")
OUTCOMES = ("listed", "not-listed", "not-asked")
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
# The server the tool asks: VAULT_AGENT_ADDR, which the tool puts before VAULT_ADDR and before its
# own -address flag (Vault 2.2.2, tried 2026-11-28), else VAULT_ADDR, else the tool's own default;
# and the namespace, VAULT_NAMESPACE. Kept so that a cleanup acts on the server and namespace that
# were probed (`clean.py`), and only when each is plain: no login in an address.
# No `.` or `..` as a part of either: `team/..` is the root namespace (the second audit, S7).
ADDRESS = re.compile(
    r"https?://[A-Za-z0-9.-]{1,253}(?::[0-9]{1,5})?(?:/" + NOT_DOTS + r"[A-Za-z0-9._~-]{1,64}){0,4}"
)
DEFAULT_ADDRESS = "https://127.0.0.1:8200"
NAMESPACE = re.compile(
    NOT_DOTS + r"[A-Za-z0-9_.-]{1,64}(?:/" + NOT_DOTS + r"[A-Za-z0-9_.-]{1,64}){0,7}"
)
_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z")
_SLOW_DOWN = ("Code: 429", "Too Many Requests", "rate limit")

WHO = ("vault", "read", "-field=display_name", "auth/token/lookup-self")
MOUNTS = ("vault", "read", "-format=json", "sys/internal/ui/mounts")


def _said(error: str, code: int) -> str:
    """What the tool said, on one line. Vault puts the reason (`permission denied`) on a later line than the first."""
    said = " ".join(line.strip() for line in error.splitlines() if line.strip())
    return bounded(said) if said else f"exit code {code}"


def _json(output: bytes) -> object:
    if len(output) > MAX_OUTPUT_BYTES:
        return None
    try:
        return json.loads(output)
    except (ValueError, RecursionError):
        return None


def _kv_mounts(output: bytes) -> dict[str, str] | None:
    """Mount name -> KV version, from the answer to MOUNTS. None when it is not that answer."""
    found = _json(output)
    data = found.get("data") if isinstance(found, dict) else None
    engines = data.get("secret") if isinstance(data, dict) else None
    if not isinstance(engines, dict):
        return None
    mounts: dict[str, str] = {}
    for name, entry in engines.items():
        if not isinstance(name, str) or not isinstance(entry, dict) or entry.get("type") != "kv":
            continue
        options = entry.get("options")
        version = str(options.get("version") or "1") if isinstance(options, dict) else "1"
        # A KV mount made with no version stated is version 1.
        mounts[name.strip("/")] = version if version in ("1", "2") else ""
    return mounts


def _names(output: bytes) -> list[Any] | None:
    """The names one listing gave: the tool's JSON list, or the API's object around it."""
    found = _json(output)
    if found == {}:
        return []  # the tool's answer for a place with nothing in it
    if isinstance(found, dict):
        data = found.get("data", found)
        found = data.get("keys") if isinstance(data, dict) else None
    return found if isinstance(found, list) else None


def _when(value: object) -> str:
    return value if isinstance(value, str) and _TIME.fullmatch(value) else ""


def _metadata(output: bytes) -> dict[str, Any] | None:
    """When a secret was made and last written, the state of its versions, and of its custom metadata the credential it is a copy of."""
    found = _json(output)
    data = found.get("data", found) if isinstance(found, dict) else None
    if not isinstance(data, dict):
        return None
    current = data.get("current_version")
    current = current if isinstance(current, int) and not isinstance(current, bool) else None
    versions = data.get("versions")
    versions = versions if isinstance(versions, dict) else {}
    latest = versions.get(str(current))
    latest = latest if isinstance(latest, dict) else {}
    state = (
        "destroyed"
        if latest.get("destroyed") is True
        else "deleted"
        if _when(latest.get("deletion_time"))
        else ""
    )
    return {
        "created_at": _when(data.get("created_time")),
        "updated_at": _when(data.get("updated_time")),
        "current_version": current,
        "versions": len(versions),
        "state": state,
        "credential": label(custom.get(TAG))
        if isinstance(custom := data.get("custom_metadata"), dict)
        else "",
    }


def asked(environ: Mapping[str, str] | None = None) -> tuple[str, str | None]:
    """The address and the namespace the tool asks in an environment (by default this one's).

    The address is empty when it is not a plain address, and the namespace None when it is not a
    plain namespace; the root namespace is "". Vault reads a namespace with its slashes trimmed.

    Args:
        environ: The environment the tool runs in; this process's by default.

    Returns:
        The address the tool asks, empty when it is not a plain address; and the namespace, None when it is not a plain namespace and empty for the root namespace.
    """
    environ = os.environ if environ is None else environ
    address = (environ.get("VAULT_AGENT_ADDR", "") or environ.get("VAULT_ADDR", "")).rstrip(
        "/"
    ) or DEFAULT_ADDRESS
    namespace = environ.get("VAULT_NAMESPACE", "").strip("/")
    return (address if ADDRESS.fullmatch(address) else ""), (
        namespace if not namespace or NAMESPACE.fullmatch(namespace) else None
    )


def elsewhere(
    document: dict[str, Any], entries: Collection[str], environ: Mapping[str, str] | None = None
) -> str:
    """Why a Vault secret is not asked from this shell: its probe asked another server or namespace. Empty when it may be.

    The same path on another server, or in another namespace, is another secret. A mount whose probe
    recorded no server says nothing against it.

    Args:
        document: A graph document.
        entries: The secret's ids in the graph: itself, and each field of it named.
        environ: The environment the tool would run in; this process's by default.

    Returns:
        Why the secret is not to be asked from this shell, or an empty string.
    """
    by_id = {str(node.get("id", "")): node for node in document.get("nodes", [])}
    mounts = sorted(
        {
            str(edge.get("dst", ""))
            for edge in document.get("edges", [])
            if edge.get("kind") == "in-mount" and str(edge.get("src", "")) in entries
        }
    )
    here, here_namespace = asked(environ)
    for mount in mounts:
        attrs = by_id.get(mount, {}).get("attrs") or {}
        address = str(attrs.get("address", ""))
        namespace = str(attrs.get("namespace", "")).removesuffix("/")
        if address and (address, namespace) != (here, here_namespace):
            return (
                f"its probe asked {bounded(address)}"
                + (f" in namespace {bounded(namespace)}" if namespace else "")
                + ", and this shell asks another: point VAULT_ADDR (or VAULT_AGENT_ADDR) and VAULT_NAMESPACE at the server probed"
            )
    return ""


def probe_vault(
    server: str,
    run: Runner,
    now: Callable[[], datetime],
    sleep: Callable[[float], None],
    mounts: Sequence[str] = (),
    pause_seconds: float = DEFAULT_PAUSE_SECONDS,
    max_requests: int = DEFAULT_MAX_REQUESTS,
    metadata: bool = False,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Ask the server the `vault` tool is logged in to, and give the record of what it answered.

    Args:
        server: A short label for the server the tool is logged in to.
        run: Runs one command and returns its exit code, standard output and standard error.
        now: Returns the current time, for the record.
        sleep: Waits this many seconds, between requests.
        mounts: The KV mounts to list; empty for every mount the login can see.
        pause_seconds: Seconds to wait between requests.
        max_requests: The most requests made before stopping.
        metadata: Whether each secret's last write is asked for as well.
        environ: The environment the tool runs in; this process's by default.

    Returns:
        The record of what the server answered.
    """
    if not _LABEL.fullmatch(server):
        raise ValueError("server must be a short plain label for the Vault server that was asked")
    if not 0 <= pause_seconds <= 3600 or not 1 <= max_requests <= 1_000_000:
        raise ValueError(
            "pause must be between 0 and 3600 seconds, and max-requests between 1 and 1000000"
        )
    for mount in mounts:
        if not MOUNT.fullmatch(mount):
            raise ValueError(f"{bounded(mount)!r} is not a plain mount name")
    address, namespace = asked(environ)
    document: dict[str, Any] = {
        MARKER_KEY: "probe",
        "schema": PROBE_SCHEMA,
        "kind": KIND,
        "server": server,
        "address": address,
        "as": "",
        "started_at": _stamp(now()),
        "pause_seconds": pause_seconds,
        "metadata": metadata,
        "requests": 0,
        "mounts": [],
        "problems": [],
    }
    if (
        namespace is not None
    ):  # with none recorded, the namespace asked is not known: "" is the root one
        document["namespace"] = namespace

    def finish() -> dict[str, Any]:
        document["finished_at"] = _stamp(now())
        document["complete"] = not document["problems"]
        return document

    code, output, error = run(WHO)
    if code in (127, REFUSED):
        document["problems"].append(not_run("vault", code, error))
        return finish()
    login = output.decode("utf-8", "replace").strip() if code == 0 and len(output) <= 512 else ""
    if not login or login != bounded(login):
        document["problems"].append(
            f"could not tell who is logged in ({_said(error, code)}); run: vault login"
        )
        return finish()
    document["as"] = login

    code, output, error = run(MOUNTS)
    visible = _kv_mounts(output) if code == 0 else None
    if visible is None and not mounts:
        document["problems"].append(
            f"the mounts could not be listed ({_said(error, code)}); name them with --mount"
        )
        return finish()
    visible = visible or {}
    chosen = sorted(set(mounts)) if mounts else sorted(visible)

    stopped = ""

    def ask(command: tuple[str, ...], record: dict[str, Any]) -> bytes | None:
        """Run one request for a record, within the bound and after the pause. None when it gave no answer."""
        nonlocal stopped
        if not stopped and document["requests"] >= max_requests:
            stopped = f"over the bound of {max_requests} requests"
            document["problems"].append(
                f"stopped at max-requests ({max_requests}); the rest were not asked"
            )
        if stopped:
            record["said"] = stopped
            return None
        if document["requests"]:
            sleep(pause_seconds)
        document["requests"] += 1
        record["asked_at"], record["command"] = _stamp(now()), list(command)
        code, output, error = run(command)
        record["exit_code"] = code
        if code == 0 or (code == 2 and output.strip() == b"{}" and not error.strip()):
            return output
        record["said"] = _said(error, code)
        if code in NO_ANSWER:
            if (problem := not_run("vault", code, error)) not in document["problems"]:
                document["problems"].append(problem)
            return None
        if any(word.lower() in error.lower() for word in _SLOW_DOWN):
            stopped = "not asked: the server said to slow down"
            document["problems"].append(
                "stopped: the server said to slow down; the rest were not asked"
            )
        return None

    for mount in chosen:
        entry: dict[str, Any] = {
            "mount": bounded(mount),
            "version": visible.get(mount, ""),
            "folders": [],
            "secrets": [],
            "names_not_plain": 0,
        }
        document["mounts"].append(entry)
        plain = MOUNT.fullmatch(mount) is not None
        secrets: dict[str, dict[str, Any]] = {}
        queue: deque[str] = deque([""])
        seen = {""}
        while queue:
            folder = queue.popleft()
            record: dict[str, Any] = {
                "path": folder,
                "outcome": "not-asked",
                "said": "",
                "asked_at": "",
                "command": [],
                "exit_code": None,
            }
            entry["folders"].append(record)
            if not plain:
                record["said"] = (
                    "the mount's name is not plain, so it was not put on a command line"
                )
                continue
            answer = ask(
                ("vault", "kv", "list", "-format=json", f"-mount={mount}", folder or "/"), record
            )
            if answer is None:
                if record["exit_code"] not in (None, *NO_ANSWER) and not stopped:
                    record["outcome"] = "not-listed"
                continue
            names = _names(answer)
            if names is None:
                record["outcome"], record["said"] = "not-listed", "the tool's reply is not a list"
                continue
            record["outcome"] = "listed"
            for name in names:
                inner = name[:-1] if isinstance(name, str) and name.endswith("/") else name
                if not isinstance(inner, str) or not NAME.fullmatch(inner):
                    entry["names_not_plain"] += 1
                elif name.endswith("/"):
                    below = f"{folder}{inner}/"
                    if below.count("/") > MAX_DEPTH:
                        deep = f"{mount}: folders nest deeper than {MAX_DEPTH}; the rest were not asked"
                        if deep not in document["problems"]:
                            document["problems"].append(deep)
                    elif below not in seen:
                        seen.add(below)
                        queue.append(below)
                else:
                    secrets.setdefault(
                        f"{folder}{inner}",
                        {
                            "path": f"{folder}{inner}",
                            "created_at": "",
                            "updated_at": "",
                            "current_version": None,
                            "versions": None,
                            "state": "",
                            "said": "",
                        },
                    )
        entry["folders"].sort(key=lambda found: found["path"])
        entry["secrets"] = [secrets[path] for path in sorted(secrets)]
        if metadata and entry["version"] == "2":
            for secret in entry["secrets"]:
                record = {}
                answer = ask(
                    (
                        "vault",
                        "kv",
                        "metadata",
                        "get",
                        "-format=json",
                        f"-mount={mount}",
                        secret["path"],
                    ),
                    record,
                )
                found = _metadata(answer) if answer is not None else None
                if found is None:
                    secret["said"] = record.get("said") or "the tool's reply is not as documented"
                else:
                    secret.update(found)
    return finish()


def summary(document: dict[str, Any]) -> str:
    """Format a human-readable summary of a Vault KV probe document.

    Args:
        document: Validated `vault-kv` probe record.

    Returns:
        Multi-line summary of probed mounts, folder outcomes, and any problems.
    """
    mounts = document["mounts"]
    folders = [folder for mount in mounts for folder in mount["folders"]]
    counts = {outcome: sum(1 for f in folders if f["outcome"] == outcome) for outcome in OUTCOMES}
    who = f" as {document['as']}" if document["as"] else ""
    where = (" at " + document["address"] if document.get("address") else "") + (
        f" in namespace {document['namespace']}" if document.get("namespace") else ""
    )
    lines = [
        f"{document['server']}{where} ({document['kind']}){who}: {len(mounts)} mounts, {sum(len(m['secrets']) for m in mounts)} secrets, "
        f"{counts['listed']} folders listed, {counts['not-listed']} not listed, {counts['not-asked']} not asked"
    ]
    lines += [f"  problem: {problem}" for problem in document["problems"]]
    for mount in mounts:
        version = f"KV v{mount['version']}" if mount["version"] else "KV version not known"
        lines.append(f"  {mount['mount']} ({version}): {len(mount['secrets'])} secrets")
        if mount.get("names_not_plain"):
            lines.append(
                f"    {mount['names_not_plain']} listed names are not plain and were set aside: a reference to one of them cannot be checked"
            )
        for folder in mount["folders"]:
            if folder["outcome"] != "listed":
                lines.append(
                    f"    {folder['outcome']:10} {folder['path'] or '/'}: {folder['said']}"
                )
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
        raise ValueError("this is not a keylineage probe of Vault KV mounts")
    if str(document.get("schema", "")).split(".", 1)[0] != PROBE_SCHEMA.split(".", 1)[0]:
        raise ValueError(
            f"the probe has schema {document.get('schema')!r}; this build reads {PROBE_SCHEMA}"
        )
    address = document.get("address", "")
    if not isinstance(address, str) or (address and not ADDRESS.fullmatch(address)):
        raise ValueError("the probe's address is not a plain address of a server")
    namespace = document.get("namespace", "")
    if not isinstance(namespace, str) or (namespace and not NAMESPACE.fullmatch(namespace)):
        raise ValueError("the probe's namespace is not a plain namespace")
    mounts = document.get("mounts")
    if not isinstance(mounts, list) or not all(
        isinstance(m, dict)
        and isinstance(m.get("mount"), str)
        and m.get("version") in ("", "1", "2")
        and isinstance(m.get("folders"), list)
        and all(
            isinstance(f, dict)
            and isinstance(f.get("path"), str)
            and FOLDER_PATH.fullmatch(f["path"])
            and f.get("outcome") in OUTCOMES
            for f in m["folders"]
        )
        and isinstance(m.get("secrets"), list)
        and all(
            isinstance(s, dict)
            and isinstance(s.get("path"), str)
            and SECRET_PATH.fullmatch(s["path"])
            for s in m["secrets"]
        )
        for m in mounts
    ):
        raise ValueError("the probe's mounts are not as keylineage writes them")
    return document | {"file": bounded(os.path.basename(path))}
