"""Rotating Azure credentials through the `az` tool.

Two shapes:

- **A pair of keys** (a storage account; an Azure AI or Azure OpenAI account). Both keys always
  exist and either one works. `introduce` regenerates the key that is not in use and stores it;
  `retire`, once consumers have moved, regenerates the other, which ends the old value. Azure
  has no record of which key a consumer uses, so the operator says which one is in use.
- **An application's client secret** (Microsoft Entra). `introduce` adds a secret beside the old
  one and stores it; `retire` deletes the old one. A secret cannot be switched off, only deleted.

A command that would print a key and is not joined to a store is always given `--output none`.

Commands, options and what they print are as Azure CLI 2.93 has them: options from each
command's help, and the printed shapes from the tool's own source.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence

from .. import entra
from . import stores as store_module
from .aws_iam import copies
from .plan import Plan, PlanError, Step

STORAGE, AI, APP = "azure-storage-key", "azure-ai-key", "azure-app-secret"
PAIR_PHASES = ("introduce", "retire")
GUID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"

_GROUP = re.compile(r"[A-Za-z0-9_()][A-Za-z0-9_().-]{0,89}")
_STORAGE_ACCOUNT = re.compile(r"[a-z0-9]{3,24}")
_AI_ACCOUNT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{1,63}")
_GUID = re.compile(GUID)

_WHO = Step(
    id="who",
    says="Show which Azure login and subscription will make these changes",
    effect="read",
    pipeline=(
        ("az", "account", "show", "--query", "join(' in ', [user.name, name])", "--output", "tsv"),
    ),
)


def _other(key: str) -> str:
    return "key2" if key == "key1" else "key1"


def _pair(
    recipe: str, group: str, account: str, in_use: str, phase: str, stores: Sequence[str]
) -> Plan:
    if phase not in PAIR_PHASES:
        raise PlanError(f"phase must be one of {', '.join(PAIR_PHASES)}")
    if not _GROUP.fullmatch(group):
        raise PlanError("resource-group must be a resource group name")
    if in_use not in ("key1", "key2"):
        raise PlanError("in-use must be key1 or key2: the key consumers have today")
    storage = recipe == STORAGE
    if not (_STORAGE_ACCOUNT if storage else _AI_ACCOUNT).fullmatch(account):
        raise PlanError("account must be the account's name")
    fresh = _other(in_use)
    inputs = {"resource_group": group, "account": account, "in_use": in_use}

    def regenerate(key: str, joined_to_a_store: bool) -> tuple[str, ...]:
        if storage:
            command = (
                "az",
                "storage",
                "account",
                "keys",
                "renew",
                "--resource-group",
                group,
                "--account-name",
                account,
                "--key",
                key,
            )
            query = f"[?keyName=='{key}'].value | [0]"
        else:
            command = (
                "az",
                "cognitiveservices",
                "account",
                "keys",
                "regenerate",
                "--resource-group",
                group,
                "--name",
                account,
                "--key-name",
                key.capitalize(),
            )
            query = key
        return (
            (*command, "--query", query, "--output", "tsv")
            if joined_to_a_store
            else (*command, "--output", "none")
        )

    if storage:
        both = (
            "az",
            "storage",
            "account",
            "keys",
            "list",
            "--resource-group",
            group,
            "--account-name",
            account,
            "--query",
            "join(',', sort([].keyName))",
            "--output",
            "tsv",
        )
        expect = "key1,key2"
    else:
        both = (
            "az",
            "cognitiveservices",
            "account",
            "keys",
            "list",
            "--resource-group",
            group,
            "--name",
            account,
            "--query",
            "length(@)",
            "--output",
            "tsv",
        )
        expect = "2"
    exists = Step(
        id="account-has-both-keys",
        says=f"Check that {account} is there and has its two keys",
        effect="read",
        pipeline=(both,),
        expect=expect,
    )

    if phase == "introduce":
        targets = store_module.parse_all(stores)
        inputs["stores"] = ", ".join(target.spec for target in targets)
        steps = [
            _WHO,
            exists,
            Step(
                id="regenerate-and-store",
                says=f"Regenerate {fresh} of {account}, which nothing should be using, and put it in {targets[0].shown}",
                effect="create",
                pipeline=store_module.write_from(regenerate(fresh, True), targets[0]),
                carries_secret=True,
            ),
            *copies(targets),
        ]
    else:
        steps = [
            _WHO,
            exists,
            Step(
                id="end-the-old-key",
                says=f"Regenerate {in_use} of {account}, which ends its old value. Anything still using it stops working. This cannot be undone",
                effect="delete",
                pipeline=(regenerate(in_use, False),),
            ),
        ]
    return Plan(recipe, phase, tuple(sorted(inputs.items())), tuple(steps))


def storage_key(
    group: str, account: str, in_use: str, phase: str = "introduce", stores: Sequence[str] = ()
) -> Plan:
    """Build an Azure Storage account access-key rotation plan (`key1`/`key2`).

    Args:
        group: The resource group of the storage account.
        account: The storage account's name.
        in_use: The key the applications read now: `key1` or `key2`.
        phase: The phase: `introduce`, `retire` or `remove`.
        stores: The stores that hold the key, as their specs.

    Returns:
        The rotation plan.
    """
    return _pair(STORAGE, group, account, in_use, phase, stores)


def ai_key(
    group: str, account: str, in_use: str, phase: str = "introduce", stores: Sequence[str] = ()
) -> Plan:
    """Build an Azure AI Services / Cognitive Services key rotation plan (`key1`/`key2`).

    Args:
        group: The resource group of the AI account.
        account: The account's name.
        in_use: The key the applications read now: `key1` or `key2`.
        phase: The phase: `introduce`, `retire` or `remove`.
        stores: The stores that hold the key, as their specs.

    Returns:
        The rotation plan.
    """
    return _pair(AI, group, account, in_use, phase, stores)


def _entra_preflight(
    app_id: str, tenant: str, cloud: str, check_permissions: bool
) -> tuple[dict[str, str], list[Step]]:
    """Build optional Entra tenant, cloud endpoint, and Graph visibility preflight steps."""
    extra_inputs: dict[str, str] = {}
    steps: list[Step] = []
    if cloud:
        if cloud not in entra.CLOUD_ENDPOINTS:
            raise PlanError(
                f"azure-cloud must be one of {', '.join(sorted(entra.CLOUD_ENDPOINTS))}"
            )
        auth_host, graph_host, _ = entra.cloud_endpoints(cloud)
        extra_inputs["azure_cloud"] = cloud
        steps.append(
            Step(
                id="cloud-matches",
                says=f"Check that Azure CLI targets {cloud} (authority {auth_host}, Graph {graph_host})",
                effect="read",
                pipeline=(("az", "cloud", "show", "--query", "name", "--output", "tsv"),),
                expect=cloud,
                fails=f"switch Azure CLI cloud to {cloud} (az cloud set --name {cloud}) before rotating",
            )
        )
    if tenant:
        if not _GUID.fullmatch(tenant):
            raise PlanError("azure-tenant must be the Entra tenant id, a GUID")
        tenant = tenant.lower()
        extra_inputs["azure_tenant"] = tenant
        steps.append(
            Step(
                id="tenant-matches",
                says=f"Check that Azure CLI is signed into Entra tenant {tenant}",
                effect="read",
                pipeline=(("az", "account", "show", "--query", "tenantId", "--output", "tsv"),),
                expect=tenant,
                fails=f"sign in to Entra tenant {tenant} (az login --tenant {tenant}) before rotating",
            )
        )
    if check_permissions:
        extra_inputs["check_permissions"] = "true"
        steps.extend(
            [
                Step(
                    id="app-readable",
                    says=f"Check that the signed-in login can read Entra application {app_id} in Microsoft Graph",
                    effect="read",
                    pipeline=(
                        (
                            "az",
                            "ad",
                            "app",
                            "show",
                            "--id",
                            app_id,
                            "--query",
                            "appId",
                            "--output",
                            "tsv",
                        ),
                    ),
                    expect=app_id,
                    fails="grant Application.ReadWrite.All or Application.ReadWrite.OwnedBy (as owner), or Entra Application Administrator",
                ),
                Step(
                    id="sp-readable",
                    says=f"Check that the service principal for {app_id} is visible in Entra",
                    effect="read",
                    pipeline=(
                        (
                            "az",
                            "ad",
                            "sp",
                            "show",
                            "--id",
                            app_id,
                            "--query",
                            "appId",
                            "--output",
                            "tsv",
                        ),
                    ),
                    expect=app_id,
                    fails="ensure a service principal exists for this app and the login can read directory applications",
                ),
            ]
        )
    return extra_inputs, steps


def app_secret(
    app_id: str,
    old_key: str,
    phase: str = "introduce",
    stores: Sequence[str] = (),
    new_key: str = "",
    years: int = 1,
    tenant: str = "",
    cloud: str = "",
    check_permissions: bool = False,
) -> Plan:
    """Build an Entra ID application client-secret rotation plan (`introduce` or `retire`).

    Args:
        app_id: Application (client) GUID.
        old_key: Existing credential key GUID being replaced.
        phase: Rotation phase (`introduce` or `retire`).
        stores: Target secret stores for the new secret during `introduce`.
        new_key: Replacement credential key GUID required during `retire`.
        years: Lifetime in years for the new client secret.
        tenant: Optional Entra tenant GUID to pin via `az account show`.
        cloud: Optional Azure cloud name (`AzureCloud`, `AzureUSGovernment`, etc.) to pin.
        check_permissions: Whether to add Graph visibility preflight steps for app and SP.

    Returns:
        Validated `Plan` ready for rendering, checking, or execution.
    """
    if phase not in PAIR_PHASES:
        raise PlanError(f"phase must be one of {', '.join(PAIR_PHASES)}")
    if not _GUID.fullmatch(app_id):
        raise PlanError("app-id must be the application's id, a GUID")
    if not _GUID.fullmatch(old_key):
        raise PlanError("old-key must be the key id of the secret being replaced, a GUID")
    app_id, old_key = app_id.lower(), old_key.lower()
    extra_inputs, preflight = _entra_preflight(app_id, tenant, cloud, check_permissions)
    inputs = {"app_id": app_id, "old_key": old_key, **extra_inputs}

    def credentials(query: str) -> tuple[str, ...]:
        return (
            "az",
            "ad",
            "app",
            "credential",
            "list",
            "--id",
            app_id,
            "--query",
            query,
            "--output",
            "tsv",
        )

    if phase == "introduce":
        if not isinstance(years, int) or isinstance(years, bool) or not 1 <= years <= 2:
            raise PlanError("years must be 1 or 2")
        targets = store_module.parse_all(stores)
        # A name no other secret of this application has, so the new one can be found again by it.
        digest = hashlib.sha256(f"{app_id}/{old_key}".encode()).hexdigest()[:12]
        name = "keylineage-" + digest
        inputs |= {
            "stores": ", ".join(t.spec for t in targets),
            "display_name": name,
            "years": str(years),
        }
        # Every secret of that name, one id a line: two fail the GUID pattern, never one taken for the other.
        mine = f"[?displayName=='{name}'].keyId"
        steps = [
            _WHO,
            *preflight,
            Step(
                id="old-secret-is-there",
                says=f"Check that the application has the secret {old_key}",
                effect="read",
                pipeline=(credentials(f"length([?keyId=='{old_key}'])"),),
                expect="1",
            ),
            Step(
                id="not-already-added",
                says=f"Check that no secret named {name} exists yet: this plan has not already been run",
                effect="read",
                pipeline=(credentials(f"length([?displayName=='{name}'])"),),
                expect="0",
            ),
            Step(
                id="add-and-store",
                says=f"Add a secret named {name}, valid {years} year(s), beside the old one, and put it in {targets[0].shown}",
                effect="create",
                pipeline=store_module.write_from(
                    (
                        "az",
                        "ad",
                        "app",
                        "credential",
                        "reset",
                        "--id",
                        app_id,
                        "--append",
                        "--display-name",
                        name,
                        "--years",
                        str(years),
                        "--query",
                        "password",
                        "--output",
                        "tsv",
                    ),
                    targets[0],
                ),
                carries_secret=True,
                undo=(
                    # Found by its display name, which no secret had before (`not-already-added`); two fail the find.
                    # After a create that may have made nothing, the find runs and reports, and nothing is deleted.
                    Step(
                        id="find-the-new-secret",
                        says="Find the secret that was added but could not be stored",
                        effect="read",
                        pipeline=(credentials(mine),),
                        matches=GUID,
                        capture="orphan_key",
                        by_name=True,
                    ),
                    Step(
                        id="delete-the-new-secret",
                        says="Delete that secret: its value was never kept anywhere",
                        effect="delete",
                        pipeline=(
                            (
                                "az",
                                "ad",
                                "app",
                                "credential",
                                "delete",
                                "--id",
                                app_id,
                                "--key-id",
                                "<<orphan_key>>",
                            ),
                        ),
                    ),
                ),
            ),
            # The new id is shown before any copy is made: a copy that fails stops the run, and retire needs the id.
            Step(
                id="new-key-id",
                says="Show the new secret's key id (an id, not a secret): the retire phase needs it",
                effect="read",
                pipeline=(credentials(mine),),
                matches=GUID,
                capture="new_key",
            ),
            *copies(targets),
        ]
        return Plan(APP, phase, tuple(sorted(inputs.items())), tuple(steps))

    if not _GUID.fullmatch(new_key) or new_key.lower() == old_key:
        raise PlanError(
            "retire needs new-key, the key id of the secret added in the introduce phase"
        )
    new_key = new_key.lower()
    inputs["new_key"] = new_key
    steps = [
        _WHO,
        *preflight,
        Step(
            id="both-secrets",
            says="Check that the application has both the old secret and the new one",
            effect="read",
            pipeline=(credentials(f"length([?keyId=='{old_key}' || keyId=='{new_key}'])"),),
            expect="2",
        ),
        Step(
            id="delete-the-old-secret",
            says=f"Delete the secret {old_key}. Anything still using it stops working. This cannot be undone",
            effect="delete",
            pipeline=(
                ("az", "ad", "app", "credential", "delete", "--id", app_id, "--key-id", old_key),
            ),
        ),
    ]
    return Plan(APP, phase, tuple(sorted(inputs.items())), tuple(steps))
