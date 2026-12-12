"""The recipes by name, and how each is made from command-line options."""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Callable, Mapping

from ..model import bounded
from ..naming.policy import Policy, PolicyError, load_policy, load_policy_bytes
from ..probe import PROFILE
from ..vault_probe import asked as vault_asked
from . import aws_iam, azure, databricks, datadog, gcp_iam, kubernetes, langsmith, openai, pinecone
from . import stores as store_module
from .plan import Plan, PlanError, Step, at_server, workspace_check

PHASES = ("introduce", "retire", "remove", "create", "sync")


def _text(options: Mapping[str, object], name: str) -> str:
    value = options.get(name)
    return value if isinstance(value, str) else ""


def _stores(options: Mapping[str, object]) -> list[str]:
    return _texts(options, "store")


def _texts(options: Mapping[str, object], name: str) -> list[str]:
    value = options.get(name)
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def _aws_iam_key(phase: str, o: Mapping[str, object]) -> Plan:
    return aws_iam.plan(
        _text(o, "user"), _text(o, "old_key"), phase, _stores(o), _text(o, "new_key"),
        _text(o, "id_field") or "access_key_id", _text(o, "secret_field") or "secret_access_key",
    )  # fmt: skip


def _azure_storage_key(phase: str, o: Mapping[str, object]) -> Plan:
    return azure.storage_key(
        _text(o, "resource_group"), _text(o, "account"), _text(o, "in_use"), phase, _stores(o)
    )


def _azure_ai_key(phase: str, o: Mapping[str, object]) -> Plan:
    return azure.ai_key(
        _text(o, "resource_group"), _text(o, "account"), _text(o, "in_use"), phase, _stores(o)
    )


def _azure_app_secret(phase: str, o: Mapping[str, object]) -> Plan:
    years = o.get("years")
    return azure.app_secret(
        _text(o, "app_id"),
        _text(o, "old_key"),
        phase,
        _stores(o),
        _text(o, "new_key"),
        years if isinstance(years, int) else 1,
        _text(o, "azure_tenant"),
        _text(o, "azure_cloud"),
        bool(o.get("check_permissions")),
    )


def _databricks_token(phase: str, o: Mapping[str, object]) -> Plan:
    days = o.get("lifetime_days")
    return databricks.plan(
        _text(o, "old_key"), phase, _stores(o), _text(o, "new_key"),
        days if isinstance(days, int) else databricks.DEFAULT_LIFETIME_DAYS,
    )  # fmt: skip


def _policy(o: Mapping[str, object]) -> Policy:
    # A new key's name follows the naming policy given, or the default one (`naming.toml` with an empty table).
    path = _text(o, "policy")
    try:
        return load_policy(path) if path else load_policy_bytes(b"[naming]\n")
    except PolicyError as err:
        raise PlanError(str(err)) from None


def _openai_api_key(phase: str, o: Mapping[str, object]) -> Plan:
    return openai.plan(
        _text(o, "project"),
        _text(o, "service_account"),
        _text(o, "old_key"),
        phase,
        _stores(o),
        _text(o, "new_key"),
        _text(o, "name"),
        _policy(o),
    )


def _langsmith_api_key(phase: str, o: Mapping[str, object]) -> Plan:
    return langsmith.plan(
        _text(o, "organization"),
        _text(o, "old_key"),
        phase,
        _stores(o),
        _text(o, "new_key"),
        _text(o, "name"),
        _policy(o),
        _text(o, "langsmith_role_id"),
        _text(o, "langsmith_org_role_id"),
        _text(o, "langsmith_region") or "us",
    )


def _datadog_api_key(phase: str, o: Mapping[str, object]) -> Plan:
    return datadog.plan(
        _text(o, "old_key"),
        phase,
        _stores(o),
        _text(o, "new_key"),
        _text(o, "name"),
        _policy(o),
        _text(o, "dd_remote_config"),
        _text(o, "dd_site") or "datadoghq.com",
        _text(o, "dd_category"),
    )


def _pinecone_api_key(phase: str, o: Mapping[str, object]) -> Plan:
    policy = _policy(o)
    return pinecone.plan(
        _text(o, "project"),
        _text(o, "old_key"),
        phase,
        _stores(o),
        _text(o, "new_key"),
        _text(o, "name"),
        policy,
        _text(o, "organization"),
        o.get("link_names") is True,
    )


def _gcp_service_account_key(phase: str, o: Mapping[str, object]) -> Plan:
    return gcp_iam.plan(
        _text(o, "service_account"),
        _text(o, "project"),
        _text(o, "old_key"),
        phase,
        _stores(o),
        _text(o, "new_key"),
    )


def _kubernetes_sync(phase: str, o: Mapping[str, object]) -> Plan:
    if _stores(o):
        raise PlanError(
            f"{kubernetes.RECIPE} writes to no store: it brings what a rotation wrote into a cluster; give no --store"
        )
    sync, rollout = o.get("sync_timeout"), o.get("rollout_timeout")
    return kubernetes.plan(
        _text(o, "context"),
        _text(o, "namespace"),
        _texts(o, "external_secret"),
        [kubernetes.workload_of(spec) for spec in _texts(o, "workload")],
        _text(o, "force_sync"),
        phase,
        _texts(o, "not_handled"),
        _text(o, "credential"),
        sync if isinstance(sync, int) else kubernetes.DEFAULT_SYNC_SECONDS,
        rollout if isinstance(rollout, int) else kubernetes.DEFAULT_ROLLOUT_SECONDS,
        _text(o, "env"),
        _text(o, "after"),
        _texts(o, "shared"),
        _texts(o, "folded"),
    )


RECIPES: dict[str, Callable[[str, Mapping[str, object]], Plan]] = {
    aws_iam.RECIPE: _aws_iam_key,
    databricks.RECIPE: _databricks_token,
    azure.STORAGE: _azure_storage_key,
    azure.AI: _azure_ai_key,
    azure.APP: _azure_app_secret,
    pinecone.RECIPE: _pinecone_api_key,
    openai.RECIPE: _openai_api_key,
    gcp_iam.RECIPE: _gcp_service_account_key,
    langsmith.RECIPE: _langsmith_api_key,
    datadog.RECIPE: _datadog_api_key,
    kubernetes.RECIPE: _kubernetes_sync,
}


def _profiled(step: Step, profile: str) -> Step:
    """The step with every `databricks` command in it, and in its undo, asking the workspace a profile names."""
    pipeline = tuple(
        (*command, "--profile", profile) if command[0] == "databricks" else command
        for command in step.pipeline
    )
    return dataclasses.replace(
        step, pipeline=pipeline, undo=tuple(_profiled(undo, profile) for undo in step.undo)
    )


def _pinned(step: Step, where: tuple[str, ...]) -> Step:
    """The step with every `vault` command in it, and in its undo, asking the server and namespace named."""
    pipeline = tuple(at_server(command, where) for command in step.pipeline)
    return dataclasses.replace(
        step, pipeline=pipeline, undo=tuple(_pinned(undo, where) for undo in step.undo)
    )


def _parameter_checks(parameters: list[store_module.Store]) -> tuple[Step, ...]:
    """For each parameter, two reads of the one command that describes it: its KMS key, and its tier, each kept."""
    checks: list[Step] = []
    for number, parameter in enumerate(parameters, 1):
        region, name = parameter.parameter
        where = f" in {region}" if region else ""
        key, tier = parameter.held_as
        checks += [
            Step(
                id=f"aws-parameter-key-{number}",
                says=bounded(
                    f"Check that the parameter {store_module.shown(name, parameter.spec)}{where} is a SecureString, and keep its KMS key"
                ),
                effect="read",
                pipeline=(parameter.described(),),
                select=("", "", "", "KeyId"),
                matches=store_module.SSM_KEY,
                capture=key,
            ),
            Step(
                id=f"aws-parameter-tier-{number}",
                says=bounded(
                    f"Keep the tier of the parameter {store_module.shown(name, parameter.spec)}{where}"
                ),
                effect="read",
                pipeline=(parameter.described(),),
                select=("", "", "", "Tier"),
                matches=store_module.SSM_TIERS,
                capture=tier,
            ),
        ]
    return tuple(checks)


def _namespace(namespace: str) -> str:
    return f"namespace {namespace}" if namespace else "the root namespace"


def _github_checks(held: list[store_module.Store], steps: tuple[Step, ...]) -> tuple[Step, ...]:
    """The plan's steps with each GitHub secret read before anything is made, and read again after its write.

    Before: that the repository holds it (by its name), and when it was last written. After the write: that GitHub
    says it was written since, so a write that did nothing (an answer that was not GitHub's, a redirect followed as a
    GET) is not taken as done. Neither read gives the value.
    """
    before: list[Step] = []
    after: dict[tuple[str, ...], Step] = {}
    for number, store in enumerate(held, 1):
        host, owner, repository, name = store.github
        where = f"{host}/{owner}/{repository}"
        before += [
            Step(
                id=f"github-secret-there-{number}",
                says=bounded(
                    f"Check that {where} holds a secret {name}, and that this login may read its name"
                ),
                effect="read",
                pipeline=(store.described(),),
                expect=name,
            ),
            Step(
                id=f"github-secret-written-before-{number}",
                says=bounded(f"Keep when {where}'s secret {name} was last written"),
                effect="read",
                pipeline=(store.described(".updated_at"),),
                matches=store_module.GITHUB_WRITTEN,
                capture=f"github_written_{number}",
            ),
        ]
        after[store.put()] = Step(
            id=f"github-secret-written-{number}",
            says=bounded(
                f"Check that GitHub says {where}'s secret {name} was written since the plan read it"
            ),
            effect="read",
            pipeline=(store.described(".updated_at"),),
            matches=store_module.GITHUB_WRITTEN,
            differs=f"github_written_{number}",
        )
    placed: list[Step] = []
    for step in steps:
        placed.append(step)
        placed += [after.pop(put) for put in list(after) if put in step.pipeline]
    return (*before, *placed)


def _secret_checks(held: list[store_module.Store], steps: tuple[Step, ...]) -> tuple[Step, ...]:
    """The plan's steps with the current version of each Secrets Manager secret read before anything is made, and again after its write.

    A write that timed out, or failed after it reached the store, may have landed: then `AWSCURRENT` is the new
    version, and deleting the key just made would leave readers a key that no longer works. The id the second read
    prints differs from the first's only where the write landed (`run._after_written`). Neither read gives the value.
    """
    before: list[Step] = []
    after: dict[tuple[str, ...], Step] = {}
    for number, store in enumerate(held, 1):
        _, name = store.aws_name
        where = bounded(store_module.shown(name, store.spec))
        before.append(
            Step(
                id=f"aws-secret-version-before-{number}",
                says=bounded(f"Keep which version of the secret {where} is current"),
                effect="read",
                pipeline=(store.versions(),),
                matches=store_module.SM_VERSION,
                capture=f"sm_version_{number}",
            )
        )
        after[store.put()] = Step(
            id=f"aws-secret-version-after-{number}",
            says=bounded(
                f"Check that a version of the secret {where} was made since the plan read it"
            ),
            effect="read",
            pipeline=(store.versions(),),
            matches=store_module.SM_VERSION,
            differs=f"sm_version_{number}",
        )
    placed: list[Step] = []
    for step in steps:
        placed.append(step)
        placed += [after.pop(put) for put in list(after) if put in step.pipeline]
    return (*before, *placed)


def build(
    recipe: str,
    phase: str,
    options: Mapping[str, object],
    environ: Mapping[str, str] | None = None,
) -> Plan:
    """The plan a recipe makes from these options. A missing or malformed option is a PlanError.

    With `databricks_profile`, every `databricks` command asks the workspace that profile names. A
    Databricks store named with its workspace (`databricks:[HOST]SCOPE/KEY`, as the graph names a
    key a probe listed) needs one, and the plan first checks that the profile asks that host: a
    workspace is told apart by its host, and a profile could name another.

    A Vault secret (`vault:[MOUNT]KEY#FIELD`) is written on the server and in the namespace this shell
    asks when the plan is made (`VAULT_ADDR` or `VAULT_AGENT_ADDR`, and `VAULT_NAMESPACE`), and every
    `vault` command of the plan names both, so a shell pointed elsewhere when it runs changes
    nothing. Before anything is made, the plan reads each such secret's version: that is there only
    on a KV version 2 mount, the one kind whose field can be written alone, and only if the secret
    is there already.

    A GitHub Actions secret (`gh-secret:HOST/OWNER/REPO:NAME`) is written only where the repository
    already holds a secret of that name: the plan reads its name first (GitHub gives no value back),
    which also shows the login may read the repository's secrets, as writing them needs.

    A Parameter Store parameter (`aws-ssm:NAME`) is written only where it is already a SecureString:
    before anything is made, the plan reads its KMS key and tier (no value), and the write names
    both, so that it keeps them (`stores.py`).

    Args:
        recipe: The recipe's name, such as `aws-iam-key`.
        phase: The phase: `introduce`, `retire`, `remove`, or `create`.
        options: The options the recipe needs, by name.
        environ: The environment the Vault server and namespace are taken from; this process's when None.

    Returns:
        The rotation plan.
    """
    profile = _text(options, "databricks_profile")
    if profile and not PROFILE.fullmatch(profile):
        raise PlanError(
            "databricks-profile must be the plain name of a profile in ~/.databrickscfg"
        )
    hosts = sorted(
        {
            found[1]
            for spec in _stores(options)
            if (found := re.match(r"databricks:\[([^\]]*)\]", spec))
        }
    )
    if len(hosts) > 1:
        raise PlanError("a plan writes to one Databricks workspace: make one plan for each")
    if hosts and not profile:
        raise PlanError(
            f"a store in the workspace {hosts[0]} needs --databricks-profile, the profile that asks that workspace"
        )
    # An AWS secret named with its account (`aws-sm:[ACCOUNT/REGION]NAME`, as several probes name it): the plan
    # first checks that the run reaches that account, since the same name in another is another secret.
    accounts = sorted(
        {
            found[1]
            for spec in _stores(options)
            if (found := re.match(r"aws-(?:sm|ssm):\[([0-9]{12})/", spec))
        }
    )
    if len(accounts) > 1:
        raise PlanError("a plan writes to one AWS account: make one plan for each")
    if options.get("link_names") is True and recipe != pinecone.RECIPE:
        raise PlanError(
            f"--link-names writes a key under its standardized name beside each store, which only {pinecone.RECIPE} does"
        )
    made = RECIPES[recipe](phase, options)
    # Of the stores the recipe took, its GitHub secrets, each read for its name: a write would make one not there.
    secrets_held = [
        store_module.parse(spec)
        for spec in _stores(options)
        if spec.startswith("gh-secret:") and phase not in ("remove", "retire")
    ]
    if secrets_held:
        made = Plan(made.recipe, made.phase, made.inputs, _github_checks(secrets_held, made.steps))
    # Of the stores the plan names (a bare name is the recipe's own kind), its Secrets Manager secrets it writes (`put-secret-value`): each one's
    # current version, read before the write and after it.
    written = [
        store
        for store in (
            store_module.parse(spec)
            for spec in dict(made.inputs).get("stores", "").split(", ")
            if spec and phase not in ("remove", "retire")
        )
        if store.kind == "aws-sm" and any(store.put() in step.pipeline for step in made.steps)
    ]
    if written:
        made = Plan(made.recipe, made.phase, made.inputs, _secret_checks(written, made.steps))
    # Of the stores the recipe took, its parameters, each read for the KMS key and tier its write keeps.
    parameters = [
        store_module.parse(spec)
        for spec in _stores(options)
        if spec.startswith("aws-ssm:") and phase not in ("retire", "remove")
    ]
    if parameters:
        made = Plan(
            made.recipe, made.phase, made.inputs, (*_parameter_checks(parameters), *made.steps)
        )
    if accounts:
        made = Plan(
            made.recipe,
            made.phase,
            made.inputs,
            (
                Step(
                    id="account-is-the-one-named",
                    says=f"Check that the run reaches AWS account {accounts[0]}",
                    effect="read",
                    pipeline=(
                        (
                            "aws",
                            "sts",
                            "get-caller-identity",
                            "--query",
                            "Account",
                            "--output",
                            "text",
                        ),
                    ),
                    expect=accounts[0],
                ),
                *made.steps,
            ),
        )
    # Of the stores the recipe took, its Vault secrets: a recipe that writes none (retire) took none.
    secrets = [
        store_module.parse(spec).secret
        for spec in _stores(options)
        if spec.startswith("vault:") and phase in ("introduce", "create")
    ]
    if secrets:
        address, namespace = vault_asked(environ)
        if not address or namespace is None:
            raise PlanError(
                "this shell's Vault address or namespace is not plain: set VAULT_ADDR (or VAULT_AGENT_ADDR) and VAULT_NAMESPACE to the server that holds the secret, then plan again"
            )
        where = (f"-address={address}", f"-agent-address={address}", f"-namespace={namespace}")
        # `vault read -field` prints the one number; a KV version 1 mount has no metadata, and a secret not there none.
        checks = tuple(
            Step(
                id=f"vault-secret-there-{number}",
                says=f"Check that {mount}/{key} is a KV version 2 secret at {address} in {_namespace(namespace)}",
                effect="read",
                pipeline=(("vault", "read", "-field=current_version", "--", f"{mount}/metadata/{key}"),),
                matches=r"[0-9]+",
            )
            for number, (mount, key, _) in enumerate(secrets, 1)
        )  # fmt: skip
        made = Plan(
            made.recipe,
            made.phase,
            tuple(
                sorted((*made.inputs, ("vault_address", address), ("vault_namespace", namespace)))
            ),
            tuple(_pinned(step, where) for step in (*checks, *made.steps)),
        )
    if not profile:
        return made
    steps = tuple(_profiled(step, profile) for step in made.steps)
    if hosts:
        steps = (workspace_check(profile, hosts[0]), *steps)
    return Plan(
        made.recipe,
        made.phase,
        tuple(sorted((*made.inputs, ("databricks_profile", profile)))),
        steps,
    )
