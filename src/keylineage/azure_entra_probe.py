"""Probing Microsoft Entra ID applications, API permissions, and Azure RBAC role assignments.

Asks through the `az` tool with the login it holds, one request at a time with a pause between:
the active account and cloud (`az account show`), application registrations (`az ad app list`),
and for each application's service principal up to `--max-apps`, its granted Entra app roles
(`appRoleAssignments` via the active cloud's Microsoft Graph endpoint) and Azure RBAC role
assignments (`az role assignment list`).

Only IDs, display names, credential expiry timestamps (`keyId`, `displayName`, `endDateTime`),
API permission GUIDs/names, and RBAC scopes/roles are read. Client secret hints or secret values
are never requested or stored.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable
from datetime import datetime
from typing import Any

from . import entra
from .aws_probe import when
from .model import MARKER_KEY, bounded, read_json, texts
from .probe import MAX_OUTPUT_BYTES, PROBE_SCHEMA, REFUSED, Runner, _stamp, not_run

KIND = "azure-entra"
DEFAULT_PAUSE_SECONDS = 1.0
DEFAULT_MAX_APPS = 100
OUTCOMES = ("listed", "not-listed", "not-asked")
_GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_SLOW_DOWN = (
    "TooManyRequests",
    "Throttled",
    "Too Many Requests",
    "(429)",
    "status code: 429",
)

ACCOUNT_QUERY = "{id:id,tenantId:tenantId,user:user.name,cloudName:environmentName}"
APPS_QUERY = (
    "[].{appId:appId,id:id,displayName:displayName,signInAudience:signInAudience,"
    "passwordCredentials:passwordCredentials[].{keyId:keyId,displayName:displayName,endDateTime:endDateTime},"
    "requiredResourceAccess:requiredResourceAccess[].{resourceAppId:resourceAppId,"
    "resourceAccess:resourceAccess[].{id:id,type:type}}}"
)
SP_QUERY = "{id:id,appId:appId}"
APP_ROLES_QUERY = (
    "value[].{appRoleId:appRoleId,resourceDisplayName:resourceDisplayName,resourceId:resourceId}"
)
RBAC_QUERY = "[].{roleDefinitionName:roleDefinitionName,scope:scope}"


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


def _empty_record() -> dict[str, Any]:
    return {
        "outcome": "not-asked",
        "said": "",
        "asked_at": "",
        "command": [],
        "exit_code": None,
        "entries": [],
    }


def probe_azure_entra(
    run: Runner,
    now: Callable[[], datetime],
    sleep: Callable[[float], None],
    pause_seconds: float = DEFAULT_PAUSE_SECONDS,
    max_apps: int = DEFAULT_MAX_APPS,
) -> dict[str, Any]:
    """Ask the signed-in tenant and subscription for Entra apps, API permissions, and RBAC roles.

    Args:
        run: Runs one command and returns `(exit_code, stdout, stderr)`.
        now: Returns the current time for timestamps.
        sleep: Sleeps between requests.
        pause_seconds: Seconds to pause between requests (0 to 3600).
        max_apps: Maximum number of Entra applications to inspect in detail (1 to 10000).

    Returns:
        Validated `azure-entra` probe document.
    """
    if not 0 <= pause_seconds <= 3600 or not 1 <= max_apps <= 10_000:
        raise ValueError(
            "pause must be between 0 and 3600 seconds, and max-apps between 1 and 10000"
        )
    document: dict[str, Any] = {
        MARKER_KEY: "probe",
        "schema": PROBE_SCHEMA,
        "kind": KIND,
        "subscription": "",
        "tenant": "",
        "cloud": "",
        "graph_host": "",
        "as": "",
        "started_at": _stamp(now()),
        "pause_seconds": pause_seconds,
        "apps_listing": {
            "outcome": "not-asked",
            "said": "",
            "asked_at": "",
            "command": [],
            "exit_code": None,
        },
        "apps": [],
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
    tenant = found.get("tenantId") if isinstance(found, dict) else None
    if (
        not isinstance(found, dict)
        or not isinstance(subscription, str)
        or not _GUID.fullmatch(subscription)
        or not isinstance(tenant, str)
        or not _GUID.fullmatch(tenant)
    ):
        document["problems"].append(
            f"could not tell which tenant/subscription is set ({_said(error, code)}); run: az login"
        )
        return finish()
    cloud = str(found.get("cloudName") or "AzureCloud")
    _, graph_host, _ = entra.cloud_endpoints(cloud)
    document["subscription"] = subscription.lower()
    document["tenant"] = tenant.lower()
    document["cloud"] = bounded(cloud)
    document["graph_host"] = graph_host
    document["as"] = bounded(str(found.get("user") or ""))

    stopped = ""
    requests = 0

    def ask_raw(command: tuple[str, ...], record: dict[str, Any]) -> object | None:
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
        if code != 0:
            record["outcome"], record["said"] = "not-listed", _said(error, code)
            if any(word.lower() in error.lower() for word in _SLOW_DOWN):
                stopped = "not asked: Azure said to slow down"
                document["problems"].append(
                    "stopped: Azure said to slow down; the rest were not asked"
                )
            return None
        parsed = _json(output)
        if parsed is None:
            record["outcome"], record["said"] = "not-listed", "the tool's reply is not JSON"
            return None
        record["outcome"] = "listed"
        return parsed

    apps_raw = ask_raw(
        ("az", "ad", "app", "list", "--all", "--query", APPS_QUERY, "--output", "json"),
        document["apps_listing"],
    )
    if not isinstance(apps_raw, list):
        if document["apps_listing"]["outcome"] == "listed":
            document["apps_listing"]["outcome"] = "not-listed"
            document["apps_listing"]["said"] = "the tool's reply is not a list"
        return finish()

    apps = [
        item
        for item in apps_raw
        if isinstance(item, dict)
        and isinstance(item.get("appId"), str)
        and _GUID.fullmatch(item["appId"])
    ]
    apps.sort(key=lambda item: item["appId"].lower())

    for index, item in enumerate(apps):
        app_id = item["appId"].lower()
        creds: list[dict[str, Any]] = []
        for c in item.get("passwordCredentials") or []:
            if (
                isinstance(c, dict)
                and isinstance(c.get("keyId"), str)
                and _GUID.fullmatch(c["keyId"])
            ):
                creds.append(
                    {
                        "key_id": c["keyId"].lower(),
                        "display_name": bounded(str(c.get("displayName") or "")),
                        "expires": when(c.get("endDateTime")),
                    }
                )
        creds.sort(key=lambda c: c["key_id"])

        required: list[dict[str, Any]] = []
        for req in item.get("requiredResourceAccess") or []:
            if not isinstance(req, dict):
                continue
            res_app_id = str(req.get("resourceAppId") or "").lower()
            if not _GUID.fullmatch(res_app_id):
                continue
            for acc in req.get("resourceAccess") or []:
                if not isinstance(acc, dict):
                    continue
                acc_id = str(acc.get("id") or "").lower()
                if not _GUID.fullmatch(acc_id):
                    continue
                required.append(
                    {
                        "resource_app_id": res_app_id,
                        "id": acc_id,
                        "type": bounded(str(acc.get("type") or "")),
                    }
                )
        required.sort(key=lambda r: (r["resource_app_id"], r["id"]))

        app_roles = _empty_record()
        rbac = _empty_record()
        sp_id = ""

        if index >= max_apps:
            msg = f"over the bound of {max_apps} applications"
            app_roles["said"] = msg
            rbac["said"] = msg
        else:
            sp_record = _empty_record()
            sp_raw = ask_raw(
                ("az", "ad", "sp", "show", "--id", app_id, "--query", SP_QUERY, "--output", "json"),
                sp_record,
            )
            if (
                isinstance(sp_raw, dict)
                and isinstance(sp_raw.get("id"), str)
                and _GUID.fullmatch(sp_raw["id"])
            ):
                sp_id = sp_raw["id"].lower()
                roles_raw = ask_raw(
                    (
                        "az",
                        "rest",
                        "--method",
                        "GET",
                        "--url",
                        f"https://{graph_host}/v1.0/servicePrincipals/{sp_id}/appRoleAssignments",
                        "--query",
                        APP_ROLES_QUERY,
                        "--output",
                        "json",
                    ),
                    app_roles,
                )
                if isinstance(roles_raw, list):
                    for role in roles_raw:
                        if not isinstance(role, dict):
                            continue
                        role_id = str(role.get("appRoleId") or "").lower()
                        if not _GUID.fullmatch(role_id):
                            continue
                        app_roles["entries"].append(
                            {
                                "app_role_id": role_id,
                                "resource_id": str(role.get("resourceId") or "").lower(),
                                "resource_display_name": bounded(
                                    str(role.get("resourceDisplayName") or "")
                                ),
                            }
                        )
                    app_roles["entries"].sort(key=lambda e: (e["resource_id"], e["app_role_id"]))
                elif app_roles["outcome"] == "listed":
                    app_roles["outcome"] = "not-listed"
                    app_roles["said"] = "the tool's reply is not a list"

                rbac_raw = ask_raw(
                    (
                        "az",
                        "role",
                        "assignment",
                        "list",
                        "--assignee",
                        sp_id,
                        "--all",
                        "--query",
                        RBAC_QUERY,
                        "--output",
                        "json",
                    ),
                    rbac,
                )
                if isinstance(rbac_raw, list):
                    for assign in rbac_raw:
                        if not isinstance(assign, dict):
                            continue
                        role_name = bounded(str(assign.get("roleDefinitionName") or ""))
                        scope_str = bounded(str(assign.get("scope") or ""))
                        if role_name and scope_str:
                            rbac["entries"].append({"role": role_name, "scope": scope_str})
                    rbac["entries"].sort(key=lambda e: (e["scope"], e["role"]))
                elif rbac["outcome"] == "listed":
                    rbac["outcome"] = "not-listed"
                    rbac["said"] = "the tool's reply is not a list"

        document["apps"].append(
            {
                "app_id": app_id,
                "object_id": str(item.get("id") or "").lower()
                if _GUID.fullmatch(str(item.get("id") or ""))
                else "",
                "sp_id": sp_id,
                "display_name": bounded(str(item.get("displayName") or "")),
                "sign_in_audience": bounded(str(item.get("signInAudience") or "")),
                "credentials": creds,
                "required_resource_access": required,
                "app_roles": app_roles,
                "rbac": rbac,
            }
        )

    if len(apps) > max_apps:
        document["problems"].append(f"stopped at max-apps ({max_apps}); the rest were not asked")
    return finish()


def summary(document: dict[str, Any]) -> str:
    """Format a human-readable summary of an Azure Entra ID probe document.

    Args:
        document: Validated `azure-entra` probe record.

    Returns:
        Multi-line summary of probed applications, permissions, RBAC assignments, and problems.
    """
    who = f" as {document['as']}" if document.get("as") else ""
    listing = document["apps_listing"]
    lines = [
        f"tenant {document.get('tenant') or 'not known'} ({document['kind']}){who}: apps {listing['outcome']}, {len(document['apps'])}"
    ]
    lines += [f"  problem: {problem}" for problem in document["problems"]]
    if listing["outcome"] == "not-listed":
        lines.append(f"  apps not-listed: {listing['said']}")
    for app in document["apps"]:
        roles, rbac = app["app_roles"], app["rbac"]
        label = app["display_name"] or app["app_id"]
        lines.append(
            f"  {label} ({app['app_id']}): credentials {len(app['credentials'])}; "
            f"app roles {roles['outcome']}, {len(roles['entries'])}; "
            f"rbac {rbac['outcome']}, {len(rbac['entries'])}"
        )
    return "\n".join(lines) + "\n"


def load(path: str) -> dict[str, Any]:
    """Read and validate an `azure-entra` probe document from disk.

    Args:
        path: Path to the probe JSON file.

    Returns:
        Validated probe dictionary with its basename recorded in `file`.
    """
    document = read_json(path, MAX_OUTPUT_BYTES, "probe")
    if (
        not isinstance(document, dict)
        or document.get(MARKER_KEY) != "probe"
        or document.get("kind") != KIND
    ):
        raise ValueError("this is not a keylineage probe of Azure Entra ID")
    if str(document.get("schema", "")).split(".", 1)[0] != PROBE_SCHEMA.split(".", 1)[0]:
        raise ValueError(
            f"the probe has schema {document.get('schema')!r}; this build reads {PROBE_SCHEMA}"
        )
    apps = document.get("apps")
    listing = document.get("apps_listing")
    if not (
        texts(
            document,
            "subscription",
            "tenant",
            "cloud",
            "graph_host",
            "as",
            "started_at",
            "finished_at",
        )
        and isinstance(apps, list)
        and isinstance(listing, dict)
        and listing.get("outcome") in OUTCOMES
        and all(
            isinstance(a, dict)
            and isinstance(a.get("app_id"), str)
            and _GUID.fullmatch(a["app_id"])
            and texts(a, "object_id", "sp_id", "display_name", "sign_in_audience")
            and isinstance(a.get("credentials"), list)
            and all(
                isinstance(c, dict)
                and isinstance(c.get("key_id"), str)
                and _GUID.fullmatch(c["key_id"])
                and texts(c, "display_name", "expires")
                for c in a["credentials"]
            )
            and isinstance(a.get("required_resource_access"), list)
            and all(
                isinstance(r, dict)
                and isinstance(r.get("resource_app_id"), str)
                and _GUID.fullmatch(r["resource_app_id"])
                and isinstance(r.get("id"), str)
                and _GUID.fullmatch(r["id"])
                and texts(r, "type")
                for r in a["required_resource_access"]
            )
            and all(
                isinstance(a.get(k), dict)
                and a[k].get("outcome") in OUTCOMES
                and isinstance(a[k].get("entries"), list)
                for k in ("app_roles", "rbac")
            )
            and all(
                isinstance(e, dict)
                and isinstance(e.get("app_role_id"), str)
                and _GUID.fullmatch(e["app_role_id"])
                and texts(e, "resource_id", "resource_display_name")
                for e in a["app_roles"]["entries"]
            )
            and all(
                isinstance(e, dict)
                and isinstance(e.get("role"), str)
                and bool(e["role"].strip())
                and isinstance(e.get("scope"), str)
                and bool(e["scope"].strip())
                for e in a["rbac"]["entries"]
            )
            for a in apps
        )
    ):
        raise ValueError("the probe's listings are not as keylineage writes them")
    return document | {"file": bounded(os.path.basename(path))}
