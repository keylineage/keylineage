"""Linking: settle what one file could not, then say what joined to nothing.

Every join is an exact match of written names inside one unit. A name that matches nothing, or
more than one thing, is listed with its candidates and never resolved by guessing.
"""

from __future__ import annotations

import json
import posixpath
import re
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

from . import crossfile, deadcode, entra, serving
from .copies import READER as COPIES_READER
from .copies import TAG, kind_of, label
from .model import (
    AWS_SECRET_NAME,
    AZURE_SECRET_NAME,
    CONFIG_SHAPES,
    MARKER_KEY,
    PROBE_NAME,
    SCHEMA,
    VALUE_SHAPE_LABELS,
    VAULT_MAX_DEPTH,
    Attrs,
    Edge,
    Evidence,
    Facts,
    Node,
    Note,
    Place,
    RemoteRef,
    StoreDef,
    Unresolved,
    attrs,
    aws_parameter,
    aws_secret,
    azure_permission,
    azure_secret,
    bounded,
    credential,
    databricks_scope,
    databricks_stored,
    ends_as_key,
    entra_app,
    external,
    file_node,
    gcp_secret,
    in_scope,
    is_non_secret_name,
    k8s_secret,
    may_embed_key,
    says_key,
    vault_kv_mount,
    vault_mount,
)
from .providers import AGGREGATOR_TOKENS, package_tokens, vendor_key, vendor_product_key
from .readers import actions, buildkite, kustomize, terraform
from .readers.actions import organisation_secret
from .readers.actions import secret as github_secret
from .readers.python import _ENV_NAME, KEY_HEADERS
from .readers.python import env as env_node
from .readers.python import host as host_node
from .readers.python import provider as provider_node
from .readers.written import (
    GCP_LOCATION,
    GCP_PROJECT,
    GCP_SECRET,
    KV_NAME,
    KV_VAULT_URL,
)
from .readers.written import (
    READERS as WRITTEN_READERS,
)
from .walk import (
    YAML_EXTS,
    is_c_family,
    is_go,
    is_java,
    is_javascript,
    is_python,
    is_rust,
    is_shell,
    repository_of,
)

_WRITTEN_MENTION_READERS = frozenset(reader.id for reader in WRITTEN_READERS)
CONSUMES = frozenset({"env", "env-from", "mount", "image-pull"})
BINDS = (
    "env",
    "mentions",
    "sets",
)  # an edge that binds the name it carries: a workload's env, a whole value in a file, a workflow's env
FILLS = frozenset({"synced-from", "value-in-file", "sealed-in-file"})

_MOUNT = re.compile(r"[A-Za-z0-9_./-]{0,200}")
_SERVER = re.compile(r"[A-Za-z0-9_.:/-]{1,200}")
_NAMESPACE = re.compile(
    r"(?!\.\.?(?:/|\Z))[A-Za-z0-9_.-]{1,64}(?:/(?!\.\.?(?:/|\Z))[A-Za-z0-9_.-]{1,64}){0,7}"
)  # vault_probe.NAMESPACE's
_REGION = re.compile(r"[a-z0-9-]{1,32}")


PROBE_READER = "probe.databricks-scopes"
VAULT_READER = "probe.vault-kv"
INJECT_READER = "vault.agent-inject-annotation"
ENV_READER = "link.env-binding"
MAX_LOCAL_SIGNALS = 3
_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_VAULT_MOUNT = re.compile(
    r"(?!.*(?:^|/)\.\.?(?:/|$))[A-Za-z0-9_.][A-Za-z0-9_./-]{0,200}"
)  # no part "." or ".."
# An endpoint that serves a kind of credential its provider has retired: (host, or a suffix of it after a dot; the start of its
# path; why). Adobe's date is from its documentation (developer.adobe.com, "Service Account (JWT) credentials", read
# 2026-11-27). The exchange's path is from memory: that page no longer gives it.
RETIRED = (
    (
        "adobelogin.com",
        "/ims/exchange/",
        "Adobe retired Service Account (JWT) credentials on 2025-06-30; OAuth Server-to-Server replaces them",
    ),
)
AWS_READER = "probe.aws-secrets"
AZURE_READER = "probe.azure-keyvault"
AZURE_ENTRA_READER = "probe.azure-entra"
GCP_READER = "probe.gcp-secrets"
VAULT_AUDIT_READER = "audit.vault"
# On a KV version 2 mount, the paths that read no value: a first part of these, or `config` alone.
_VAULT_NOT_VALUES = frozenset({"metadata", "delete", "undelete", "destroy", "subkeys"})
# The kinds of probe of which a scan takes several, told apart by their scope; what a reference of each is; the
# gap of one held by some of them and not the others; and what each probe is named by.
SEVERAL: dict[str, tuple[tuple[str, ...], str, str]] = {
    "aws-secrets": (("aws-secretsmanager", "aws-ssm"), "account-not-stated", "account"),
    "vault-kv": (("vault", "avp"), "server-not-stated", "server"),
}
# Gaps a probe gives of a reference it holds, which stand whatever the others say.
_WHILE_HELD = frozenset({"scheduled-deletion", "version-gone"})
AWS_READS_READER = "cloudtrail.aws"
GITHUB_READER = "probe.github-actions-secrets"
RECEIVED = "a reusable workflow: the secret is whichever one its caller passes"
GITHUB_VISIBILITIES = ("all", "private", "selected")
# What a workflow says of a secret: that it reads it, the variable it sets from it, and the action it hands it to.
_WORKFLOW_SAYS = ("reads", "sets", "sent-to")
NON_UNREAD_NOTES = frozenset({"keylineage-output", "bindings-not-compared", "probe-not-joined"})
_CLOUD_STORES = frozenset(
    {"vault", "aws-secretsmanager", "aws-ssm", "azure-keyvault", "databricks", "gcp-secretmanager"}
)
_ALL_STORES = _CLOUD_STORES | {"github-actions-secret"}
# An External Secrets provider, as a SecretStore names it -> the kinds of entry it reads (`_remote_address`).
STORE_PROVIDERS = {
    "vault": frozenset({"vault"}),
    "aws": frozenset({"aws-secretsmanager", "aws-ssm"}),
    "azurekv": frozenset({"azure-keyvault"}),
    "gcpsm": frozenset({"gcp-secretmanager"}),
}
_CODE_NOTES = frozenset(
    {
        "python-not-parsed",
        "javascript-partly-parsed",
        "javascript-minified",
        "javascript-not-parsed",
        "rust-partly-parsed",
        "rust-not-parsed",
        "go-partly-parsed",
        "go-not-parsed",
        "java-partly-parsed",
        "java-not-parsed",
        "shell-partly-parsed",
        "shell-not-parsed",
        "cpp-partly-parsed",
        "cpp-not-parsed",
    }
)
# The notes of a code reader that reads store entries from the syntax tree, so what it did not parse may hold a store
# read. C and C++ read the AWS and Azure SDKs' stores too; a partly parsed C or C++ file is noted only for a lost
# environment read. The shell reader reads every cloud store's command line (`aws secretsmanager get-secret-value`,
# `vault kv get`, ...), so the read lost to a syntax error is a store's. The Go, Rust and Java readers read no store
# from the tree: what they did not parse still went through `written.read`, which reads the whole text.
_CODE_STORE_NOTES = frozenset(
    {
        "python-not-parsed",
        "javascript-partly-parsed",
        "javascript-not-parsed",
        "cpp-not-parsed",
        "shell-partly-parsed",
        "shell-not-parsed",
    }
)
_CONFIG_NOTES = frozenset(
    {
        "template-not-parsed",
        "yaml-error",
        "yaml-too-deep",
        "dockerfile-not-read",
        "mcp-config-not-read",
        "mcp-config-partly-read",
        "hcl-partly-parsed",
        "sops-not-parsed",
    }
)
_TF_NOTES = frozenset({"terraform-partly-parsed", "terraform-not-read"})
# Each reader whose evidence cites a record (a probe's, a log's, a statement of copies) and not a file of the tree: such a
# place is in no repository (the second audit, R3).
RECORD_READERS = frozenset(
    {
        PROBE_READER,
        VAULT_READER,
        AWS_READER,
        AZURE_READER,
        GCP_READER,
        GITHUB_READER,
        VAULT_AUDIT_READER,
        AWS_READS_READER,
        COPIES_READER,
    }
)

# A secret's ARN: its region, then its account.
_SECRET_ARN = re.compile(r"arn:aws[a-z-]*:secretsmanager:([a-z0-9-]+):([0-9]{12}):secret:.+")


def _remote_address(store: StoreDef, ref: RemoteRef) -> tuple[Node, Attrs] | str:
    """The typed address a remote key names in its store, or the reason it cannot be given."""
    params = dict(store.params)
    if store.provider == "vault":
        mount = params.get("path", "")
        if not _MOUNT.fullmatch(mount):
            return "the store's mount path is templated"
        server = params.get("server", "")
        version = params.get("version", "")
        space = params.get("namespace", "").strip("/")
        if space and not _NAMESPACE.fullmatch(space):
            return "the store's namespace is templated"
        return vault_mount(mount, ref.key, ref.property), attrs(
            server=server if _SERVER.fullmatch(server) else "",
            kv_version=version if version in ("v1", "v2") else "",
            namespace=space,  # the Vault namespace the store asks in (the second audit, L7)
        )
    if store.provider == "aws":
        region = params.get("region", "")
        edge_attrs = attrs(region=region if _REGION.fullmatch(region) else "")
        service = params.get("service", "")
        if service == "SecretsManager":
            return aws_secret(ref.key, ref.property), edge_attrs
        if service == "ParameterStore":
            return aws_parameter(ref.key), attrs(property=ref.property, **dict(edge_attrs))
        return "the store does not state SecretsManager or ParameterStore"
    if store.provider == "azurekv":
        url = KV_VAULT_URL.fullmatch(params.get("vaultUrl", ""))
        if url is None:
            return "the store's vaultUrl is templated or missing"
        key, object_type = ref.key, "secret"
        for prefix, kind in (("secret/", "secret"), ("cert/", "certificate"), ("key/", "key")):
            if key.startswith(prefix):
                key, object_type = key[len(prefix) :], kind
                break
        if not KV_NAME.fullmatch(key):
            return "the remote key is not a Key Vault object name"
        return azure_secret(url["vault"], key, object_type), attrs(property=ref.property)
    if store.provider == "gcpsm":
        project, location = params.get("projectID", ""), params.get("location", "")
        # A store that names no project uses the one its login is in: a project not written.
        if project and not GCP_PROJECT.fullmatch(project):
            return "the store's projectID is templated"
        if location and not GCP_LOCATION.fullmatch(location):
            return "the store's location is templated"
        if not GCP_SECRET.fullmatch(ref.key):
            return "the remote key is not a Secret Manager secret id"
        return gcp_secret(project, ref.key, location), attrs(property=ref.property)
    return f"provider {store.provider} is not read yet"


def _resolve_remote_refs(facts: Facts) -> None:
    local: dict[tuple[str, str, str], list[StoreDef]] = defaultdict(list)
    cluster: dict[tuple[str, str], list[StoreDef]] = defaultdict(list)
    for store in facts.stores:
        if store.kind == "ClusterSecretStore":
            # A cluster store is one object in the cluster, whatever number of units read its file: a
            # Kustomize base that staging and prod both take in is read once for each, and the two reads
            # (the same file, line and content, only the unit differs) are one definition, not two stores
            # with one name. Two files, or one file that differs, stay candidates. A namespaced store needs
            # no such care: it is looked up in its own unit, and a unit reads each file once.
            same = cluster[(store.repository, store.name)]
            if replace(store, unit="") not in [replace(s, unit="") for s in same]:
                same.append(store)
        else:
            local[(store.unit, store.namespace, store.name)].append(store)

    # One edge for one Secret key filled from one remote key, whatever number of ExternalSecrets fill it: each is named.
    synced: dict[tuple[str, str, Attrs], tuple[set[str], list[Evidence]]] = {}
    for ref in sorted(facts.remote_refs):
        if ref.store_kind == "ClusterSecretStore":
            candidates = cluster.get((ref.repository, ref.store_name), [])
        else:
            candidates = local.get((ref.unit, ref.namespace, ref.store_name), [])
        node: Node | None = None
        edge_attrs: Attrs = ()
        reason = ""
        if len(candidates) == 1:
            resolved = _remote_address(candidates[0], ref)
            if isinstance(resolved, str):
                reason = resolved
            else:
                node, edge_attrs = resolved
        elif len(candidates) > 1:
            reason = "more than one store has this name"
        if reason:
            facts.unresolved.add(
                Unresolved(
                    ref.evidence.file,
                    ref.evidence.line,
                    ref.evidence.reader,
                    reason,
                    ref.evidence.text,
                    tuple(sorted(f"{s.evidence.file}:{s.evidence.line}" for s in candidates)),
                )
            )
        if node is None:
            # The store was not read, or could not be: the provider stays unnamed.
            node = external(ref.unit, ref.store_kind, ref.store_name, ref.key, ref.property)
        merged = dict(edge_attrs)
        merged["version"] = ref.version
        names, found = synced.setdefault(
            (ref.target, facts.node(node), attrs(**merged)), (set(), [])
        )
        names.add(ref.external_secret)
        found.append(ref.evidence)
    for (target, source, kept), (names, found) in synced.items():
        # The names, comma-separated: a Kubernetes object's name holds no comma.
        named = attrs(**dict(kept), external_secret=",".join(sorted(names - {""})))
        for evidence in found:
            facts.edge(Edge(target, source, "synced-from", "", named), evidence)


def _drop_repeated_mentions(facts: Facts) -> None:
    """A reference a structural reader placed is not also listed as a bare mention of its line.

    Nor is one a reader placed with the name it binds (an ECS task definition's secret, or an App
    Service setting, whose name is on another line than its reference): the bare mention of the
    same line is the same reference.
    """
    placed = {
        (evidence.file, evidence.line, dst)
        for edge, found in facts.edges.items()
        for evidence in found
        if edge.kind != "mentions"
        or edge.name
        or not edge.src.startswith("file:")
        or evidence.reader not in _WRITTEN_MENTION_READERS
        for dst in (
            (edge.dst, edge.dst.split("#", 1)[0])
            if edge.dst.startswith("vault:") and "#" in edge.dst
            else (edge.dst,)
        )
    }
    for edge in [
        edge
        for edge in facts.edges
        if edge.kind == "mentions" and not edge.name and edge.src.startswith("file:")
    ]:
        kept = {
            e
            for e in facts.edges[edge]
            if (e.file, e.line, edge.dst) not in placed or e.reader not in _WRITTEN_MENTION_READERS
        }
        if kept:
            facts.edges[edge] = kept
        else:
            del facts.edges[edge]


def _part_of(facts: Facts) -> None:
    """Each key of a Kubernetes Secret points at the whole Secret, so either can be followed."""
    for node in list(facts.nodes.values()):
        if node.kind == "k8s-secret" and "#" in node.id:
            found = dict(node.attrs)
            parent = k8s_secret(found["unit"], found["namespace"], found["name"])
            facts.edge(Edge(node.id, facts.node(parent), "part-of"))


def _gaps(facts: Facts) -> list[dict[str, Any]]:
    consumed: dict[str, set[str]] = defaultdict(set)
    filled: dict[str, set[str]] = defaultdict(set)
    scope: dict[str, tuple[str, str, str]] = {}

    def parts(secret_id: str) -> tuple[str, str]:
        # From the node's own fields: a unit is a directory path and may hold any character.
        found = dict(facts.nodes[secret_id].attrs)
        whole = k8s_secret(found["unit"], found["namespace"], found["name"]).id
        scope[whole] = (found["unit"], found["namespace"], found["name"])
        return whole, found.get("key", "")

    for edge in facts.edges:
        if edge.kind in CONSUMES:
            whole, key = parts(edge.dst)
            consumed[whole].add(key)
        elif edge.kind in FILLS:
            whole, key = parts(edge.src)
            filled[whole].add(key)

    def node_id(whole: str, key: str) -> str:
        return f"{whole}#{key}" if key else whole

    # A templated or missing Secret name or key may be this Secret's key: not known.
    uncertain: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    for unit, namespace, name, file in facts.k8s_secret_uncertain:
        uncertain[(unit, namespace, name)].add(file)

    gaps: list[dict[str, Any]] = []
    for whole in sorted(set(consumed) | set(filled)):
        reads, fills = consumed.get(whole, set()), filled.get(whole, set())
        for key in sorted(reads):
            if not (key in fills or "" in fills or (key == "" and fills)):
                gaps.append(
                    {
                        "kind": "no-source-read",
                        "node": node_id(whole, key),
                        "detail": "a workload reads it; nothing read in this unit fills it",
                    }
                )
        for key in sorted(fills):
            if not (key in reads or "" in reads or (key == "" and reads)):
                detail = "filled here; no workload read in this unit reads it"
                unit, namespace, name = scope[whole]
                maybe = sorted(
                    uncertain.get((unit, namespace, name), set())
                    | uncertain.get((unit, namespace, ""), set())
                )
                if maybe:
                    gaps.append(
                        {
                            "kind": "file-not-read",
                            "was": "no-consumer-read",
                            "node": node_id(whole, key),
                            "files": maybe[:10],
                            "detail": f"{detail}; not called dead because a Secret name or key in {', '.join(maybe[:3])} is templated",
                        }
                    )
                    continue
                gaps.append(
                    {"kind": "no-consumer-read", "node": node_id(whole, key), "detail": detail}
                )
    return gaps


def _keys_in_files(facts: Facts) -> list[dict[str, str]]:
    """Each file a key is written out in (`value-in-code`): what it is sent to. Its place is the edge's; the key is in no record."""
    sent: dict[str, set[str]] = defaultdict(set)
    for edge in facts.edges:
        if edge.kind == "value-in-code":
            sent[edge.src].add(edge.dst)
    return [
        {
            "kind": "key-in-file",
            "node": source,
            "detail": f"a key is written out in it, and sent to {', '.join(sorted(targets))}; it is taken from no store",
        }
        for source, targets in sorted(sent.items())
    ]


def _from_ms(value: object) -> str:
    """A time a store gave as milliseconds, as text; empty when it is not a time this century."""
    if not isinstance(value, int) or isinstance(value, bool) or not 0 < value < 4_102_444_800_000:
        return ""
    return datetime.fromtimestamp(value / 1000, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def serves(file: str, deploys: Sequence[tuple[str, str]]) -> tuple[str, ...]:
    """The repositories whose code a file's bindings are for, by what the operator stated; none when nothing was stated for it.

    Of two stated directories one inside the other, the inner one decides: the more exact statement.

    Args:
        file: The file's repository-relative path.
        deploys: The (directory, repository) pairs the operator stated.

    Returns:
        The repositories whose code the file's bindings are for; empty when nothing was stated for it.
    """
    over = [
        (0 if directory == "." else len(directory), code)
        for directory, code in deploys
        if directory == "." or file.startswith(f"{directory}/")
    ]
    return tuple(sorted({code for length, code in over if length == max(over)[0]}))


def in_parts(name: str, words: set[str]) -> bool:
    """Return whether `name` appears in `words` split into prefix/suffix or `__` parts.

    Matches `env_prefix="APP_"` + `api_key`, `"STRIPE_" + "KEY"`, or `__`-delimited segments.

    Args:
        name: The environment variable name to check.
        words: The key words to look for.

    Returns:
        True when one of the words is a whole part of the name.
    """
    if any(
        name[:cut] in words and name[cut:] in words
        for cut in range(1, len(name))
        if name[cut - 1] == "_"
    ):
        return True
    parts = name.split("__")
    return len(parts) > 1 and all(part in words for part in parts)


def _binding_where(edge: Edge, evidence: Evidence) -> str:
    """Describe where a single binding applies: its workload, Nomad task, workflow job, or file."""
    if edge.src.startswith(("workload:", "nomad-task:")):
        return edge.src
    if edge.kind == "sets":
        job = dict(edge.attrs).get("job", "")
        if job:
            return f"{evidence.file} (job {job})"
    env_sec = dict(edge.attrs).get("environment", "")
    if env_sec:
        return f"{evidence.file} ({env_sec})"
    return evidence.file


def _leads_to(
    facts: Facts, target: str, fills: Mapping[str, set[str]], part_of: Mapping[str, str]
) -> frozenset[str]:
    """The store entries a binding's target holds: itself, when it is one; what fills a Kubernetes Secret, or its whole."""
    node = facts.nodes.get(target)
    if node is not None and node.kind in (_ALL_STORES | {"external", "avp", "sops"}):
        return frozenset({target})
    whole = part_of.get(target, target)
    return frozenset(fills.get(target, set()) | fills.get(whole, set()))


def _local_signals(
    loaders_by_repo: dict[str, set[Evidence]],
    repository: str,
    name: str,
    case_any: bool,
    shell_envs: dict[tuple[str, str], set[tuple[str, int]]],
) -> list[str]:
    """Return bounded, deterministically sorted positive local-environment signals for `(repository, name)`."""
    signals: list[str] = []
    shell_places: set[tuple[str, int]] = set()
    if case_any:
        folded = name.casefold()
        for (srepo, sname), places in shell_envs.items():
            if srepo == repository and sname.casefold() == folded:
                shell_places |= places
    else:
        shell_places |= shell_envs.get((repository, name), set())
    if shell_places:
        first_file, first_line = min(shell_places)
        signals.append(bounded(f"developer shell in {first_file}:{first_line}"))
    loaders = sorted(
        loaders_by_repo.get(repository, ()),
        key=lambda ev: (ev.file, ev.line, ev.text),
    )
    seen_loader: set[tuple[str, int, str]] = set()
    for ev in loaders:
        key = (ev.file, ev.line, ev.text)
        if key in seen_loader:
            continue
        seen_loader.add(key)
        signals.append(bounded(f"{ev.text} in {ev.file}:{ev.line}"))
    if len(signals) > MAX_LOCAL_SIGNALS:
        shown = signals[:MAX_LOCAL_SIGNALS]
        shown.append(f"+{len(signals) - MAX_LOCAL_SIGNALS} more")
        return shown
    return signals


def _bind_env(
    facts: Facts, repositories: Sequence[str], deploys: Sequence[tuple[str, str]] = ()
) -> list[dict[str, Any]]:
    """Join each environment name that code reads to what binds that name for that code.

    A binding is a workload's `env` entry, a workflow's `env:` entry, or a reference written as
    the whole value of that name in a configuration file. It is for the code of the repository it
    is written in, unless the operator stated otherwise: `deploys` holds pairs of a directory and
    the repository whose code that directory deploys, and a binding under such a directory is for
    that repository instead. Nothing else crosses from one repository to another.

    When every binding of the name for a repository points at one place, a single `bound-to` edge
    joins them. When bindings point at more than one place (such as staging and production, or CI
    and a deployment), every target keeps its `bound-to` edge marked `binding: one-of-several`
    with `where` naming the workload, workflow job, or file; the candidates are also recorded
    under `unresolved` and as a `multiple-bindings` gap.

    A settings class reads its names in any letter case unless it says otherwise, and such a
    read says so on its edge (`case: any`): it joins a binding of the same name however that is
    capitalised. A client reads its key by a name its library fixes when it is given none
    (`default: first`), and some libraries then try further names (`default: also`): one of
    those further names is kept only where something binds it, and otherwise left out of the
    graph, since nothing says it exists.

    A name that is bound and that no code reads is a gap too, of one of two kinds. When no code
    read in the repository the binding is for holds the name at all, in any letter case, it is
    `bound-not-named`: nothing there uses it. When the name is there but in no form read as a
    read (a settings class, a helper), it is `bound-not-read`: not known. Where no code was
    read at all, nothing is compared, and a note says so. A name a workflow sets for its steps
    (`sets`) that no code read reads is in no gap: a program a step runs, such as `gh`, may read
    it, and the workflow's reference to the secret is already in the graph.

    A place (`Facts.places`: a file that sets a name and names no store) is joined only to a name
    code reads that nothing binds: the read is then `set-in-file`, not `no-binding-read`, with an
    edge to each file that sets it. A place never displaces a binding, never makes one ambiguous,
    and a name only a place sets is in no gap at all: keylineage does not judge whether it is a secret.
    """
    roots = frozenset(repositories)

    def served(file: str, own: str) -> tuple[str, ...]:
        return serves(file, deploys) or (own,)

    stated_for = {code for _, code in deploys}
    bindings: dict[tuple[str, str], dict[str, set[tuple[str, Evidence]]]] = defaultdict(
        lambda: defaultdict(set)
    )
    spelled: dict[tuple[str, str], set[str]] = defaultdict(
        set
    )  # by repository and name in lower case: each way the name is written where it is bound
    # each binding as written, and whether a file that writes it also uses the name as `$(NAME)`
    written: dict[tuple[str, str, str, tuple[str, ...]], bool] = {}
    by_step: set[tuple[str, str, str, tuple[str, ...]]] = (
        set()
    )  # the bindings a workflow's env writes
    suppressed_k8s: dict[tuple[str, str], set[str]] = defaultdict(set)
    fills: dict[str, set[str]] = defaultdict(
        set
    )  # by Kubernetes Secret, or key of one: the entries that fill it
    part_of: dict[str, str] = {}  # by key of a Secret: the whole Secret
    for edge in facts.edges:
        if edge.kind in FILLS:
            fills[edge.src].add(edge.dst)
        elif edge.kind == "part-of":
            part_of[edge.src] = edge.dst
    for edge, found in facts.edges.items():
        if not edge.name or edge.kind not in BINDS:
            continue
        uncertain_unit = ""
        if edge.kind == "env" and facts.kustomize_uncertain:
            unit = dict(facts.nodes[edge.src].attrs).get("unit", "")
            # A unit that a namespace, prefix or suffix moves whole keeps its bindings: Kustomize rewrites the
            # references with the names (the audit of #57, 2026-11-30). Only one a patch may rewrite loses them.
            if unit in facts.kustomize_uncertain and not kustomize.keeps_bindings(
                facts.kustomize_uncertain[unit][1]
            ):
                uncertain_unit = unit
        for evidence in found:
            if evidence.reader == INJECT_READER:
                continue
            own = repository_of(evidence.file, roots)
            readers = served(evidence.file, own)
            if uncertain_unit:
                for code in readers:
                    suppressed_k8s[(code, edge.name)].add(uncertain_unit)
                continue
            key = (own, edge.name, edge.dst, readers)
            written[key] = written.get(key, False) or edge.name in facts.expansions.get(
                evidence.file, ()
            )
            if edge.kind == "sets":
                by_step.add(key)
            place_where = _binding_where(edge, evidence)
            for code in readers:
                bindings[(code, edge.name)][edge.dst].add((place_where, evidence))
                spelled[(code, edge.name.casefold())].add(edge.name)

    placed: dict[tuple[str, str], set[Place]] = defaultdict(
        set
    )  # by repository whose code it is for, and name
    for place in facts.places:
        for code in served(place.evidence.file, place.repository):
            placed[(code, place.name)].add(place)

    loaders_by_repo: dict[str, set[Evidence]] = defaultdict(set)
    for loader_repo, loader_evs in facts.local_env_loaders.items():
        for ev in loader_evs:
            for code in served(ev.file, loader_repo):
                loaders_by_repo[code].add(ev)

    shell_envs: dict[tuple[str, str], set[tuple[str, int]]] = defaultdict(set)
    for edge, found_ev in facts.edges.items():
        src_node = facts.nodes.get(edge.src)
        if src_node is not None and src_node.kind == "shell-env":
            sa = dict(src_node.attrs)
            shell_envs[(sa.get("repository", ""), sa.get("name", ""))].update(
                (ev.file, ev.line) for ev in found_ev
            )

    gaps: list[dict[str, Any]] = []
    sent = {edge.src for edge in facts.edges if edge.kind == "sent-to"}  # names code sends as a key
    read: set[tuple[str, str]] = set()
    read_in_any_case: set[tuple[str, str]] = set()
    read_at: dict[str, list[Evidence]] = defaultdict(list)
    ways: dict[str, set[tuple[str, str]]] = defaultdict(
        set
    )  # by name read: how each read of it is marked
    plainly: set[str] = set()
    for edge, found_at in facts.edges.items():
        if edge.dst.startswith("env:"):
            read_at[edge.dst] += found_at
            marks = dict(
                edge.attrs
            )  # every edge into a name is a read of it: by a file, or by a route
            ways[edge.dst].add((marks.get("case", ""), marks.get("default", "")))
            if marks.get("fallback") != "yes":
                plainly.add(edge.dst)  # some read of it has no default of the script's own
    dropped: set[str] = set()
    for node in sorted(n for n in facts.nodes.values() if n.kind == "env"):
        node_attrs = dict(node.attrs)
        where = (
            "for this repository"
            if node_attrs["repository"] in stated_for
            else "in this repository"
        )
        names = {node_attrs["name"]}
        if any(case == "any" for case, _ in ways[node.id]):
            names |= spelled.get((node_attrs["repository"], node_attrs["name"].casefold()), set())
            read_in_any_case.add((node_attrs["repository"], node_attrs["name"].casefold()))
        targets: dict[str, set[tuple[str, Evidence]]] = defaultdict(set)
        for name in sorted(names):
            for target, bound_evidence in bindings.get(
                (node_attrs["repository"], name), {}
            ).items():
                targets[target] |= bound_evidence
        if not targets and ways[node.id] and all(default == "also" for _, default in ways[node.id]):
            dropped.add(
                node.id
            )  # a further name a library would try, bound nowhere: nothing says it exists
            continue
        read.add((node_attrs["repository"], node_attrs["name"]))
        # A binding a kustomization may rewrite was dropped: it is still a place the name may be bound.
        suppressed_units = set(
            suppressed_k8s.get((node_attrs["repository"], node_attrs["name"]), ())
        )
        if any(case == "any" for case, _ in ways[node.id]):
            target_fold = node_attrs["name"].casefold()
            for (code, bname), b_units in suppressed_k8s.items():
                if code == node_attrs["repository"] and bname.casefold() == target_fold:
                    suppressed_units |= b_units
        if len(targets) == 1 and not suppressed_units:
            ((target, bound_evidence),) = targets.items()
            for _, item in bound_evidence:
                # A join made because the operator said which code a directory deploys says so.
                told = node_attrs["repository"] in serves(item.file, deploys)
                facts.edge(
                    Edge(node.id, target, "bound-to", "", attrs(stated="deploys") if told else ()),
                    item,
                )
        elif targets:
            # Where every place leads to one store entry (one base in staging and prod), the key is known: the
            # links say so, and nothing is left to settle (the audit of #57, 2026-11-30).
            leads = {target: _leads_to(facts, target, fills, part_of) for target in targets}
            one = set(leads.values())
            same = (
                next(iter(one))
                if len(one) == 1 and len(next(iter(one))) == 1 and not suppressed_units
                else frozenset()
            )
            for target, bound_evidence in sorted(targets.items()):
                by_told: dict[bool, list[tuple[str, Evidence]]] = defaultdict(list)
                for place_where, item in sorted(bound_evidence):
                    by_told[node_attrs["repository"] in serves(item.file, deploys)].append(
                        (place_where, item)
                    )
                for told, items in sorted(by_told.items()):
                    edge = Edge(
                        node.id,
                        target,
                        "bound-to",
                        "",
                        attrs(
                            stated="deploys" if told else "",
                            binding="one-of-several",
                            where=bounded(", ".join(sorted({pw for pw, _ in items}))),
                            leads_to=next(iter(same), ""),
                        ),
                    )
                    for _, item in items:
                        facts.edge(edge, item)
            if same:
                continue
            under = [
                f"kustomization {facts.kustomize_uncertain[unit][0]} (not applied)"
                for unit in sorted(suppressed_units)
            ]
            first = min(read_at[node.id])
            facts.unresolved.add(
                Unresolved(
                    first.file,
                    first.line,
                    ENV_READER,
                    f"the name is bound to more than one place {where}",
                    node_attrs["name"],
                    tuple(sorted(targets)),
                )
            )
            gaps.append(
                {
                    "kind": "multiple-bindings",
                    "node": node.id,
                    "targets": [*sorted(targets), *under],
                    "detail": bounded(
                        f"bound in {len(targets) + len(under)} places {where}: {', '.join([*sorted(targets), *under])}"
                    ),
                }
            )
        else:
            by_default = bool(ways[node.id]) and all(default for _, default in ways[node.id])
            reads_it = (
                "a client reads it by its own default when it is given no key"
                if by_default
                else (
                    "code reads it"
                    if node.id in plainly
                    else "a script reads it with a default of its own"
                )
            )
            case_any = any(case == "any" for case, _ in ways[node.id])
            lookup_name = node_attrs["name"].upper() if case_any else node_attrs["name"]
            product = vendor_product_key(lookup_name)
            places = {
                place
                for (code, name), found_places in placed.items()
                if code == node_attrs["repository"] and name in names
                for place in found_places
            }
            if case_any:
                places |= {
                    place
                    for (code, name), found_places in placed.items()
                    if code == node_attrs["repository"]
                    and name.casefold() == node_attrs["name"].casefold()
                    for place in found_places
                }
            if places:
                for place in sorted(places):
                    facts.edge(
                        Edge(
                            node.id,
                            facts.node(file_node(place.evidence.file)),
                            "set-in",
                            "",
                            attrs(
                                how=place.how,
                                shape=place.shape,
                                gitignored="yes" if place.gitignored else "",
                            ),
                        ),
                        place.evidence,
                    )
                files = sorted(
                    {
                        f"{place.evidence.file} ({place.how}, gitignored)"
                        if place.gitignored
                        else f"{place.evidence.file} ({place.how})"
                        for place in places
                    }
                )
                written_out = sorted(
                    {
                        place.evidence.file
                        for place in places
                        if place.how == "literal" and not place.gitignored
                    }
                )
                gitignored_literal = any(
                    place.how == "literal" and place.gitignored for place in places
                )
                if (
                    written_out
                    and (node.id in sent or says_key(node_attrs["name"]))
                    and not (product is not None and product.role == "secret-file")
                ):
                    # A key code reads, written out in a file (decision o): whoever reads the file has it.
                    gaps.append(
                        {
                            "kind": "key-in-file",
                            "node": node.id,
                            "detail": f"{reads_it} as a key; it is written out in {', '.join(written_out)}, not taken from a store",
                        }
                    )
                else:
                    detail_parts = [reads_it]
                    if product is not None:
                        detail_parts.append(f"default key name for {product.provider}")
                    detail_parts.append(
                        f"nothing read {where} binds it to a store, and it is set in {', '.join(files)}"
                    )
                    if gitignored_literal:
                        detail_parts.append("matched by .gitignore; verify not tracked in git")
                    gap: dict[str, object] = {
                        "kind": "set-in-file",
                        "node": node.id,
                        "detail": bounded("; ".join(detail_parts)),
                    }
                    if product is not None:
                        gap["vendor_default"] = product.provider
                    gaps.append(gap)
            else:
                if suppressed_units:
                    first_unit = sorted(suppressed_units)[0]
                    krel, reasons, _ = facts.kustomize_uncertain[first_unit]
                    gaps.append(
                        {
                            "kind": "kustomization-not-applied",
                            "node": node.id,
                            "kustomization": krel,
                            "reasons": list(reasons),
                            "detail": bounded(
                                f"{reads_it}; bound under kustomization {krel} ({', '.join(reasons)})"
                            ),
                        }
                    )
                else:
                    signals = _local_signals(
                        loaders_by_repo,
                        node_attrs["repository"],
                        node_attrs["name"],
                        case_any,
                        shell_envs,
                    )
                    detail_parts = [reads_it]
                    if product is not None:
                        detail_parts.append(f"default key name for {product.provider}")
                    detail_parts.append(f"nothing read {where} binds that name")
                    if signals:
                        detail_parts.append(f"likely local: {', '.join(signals)}")
                    gap = {
                        "kind": "no-binding-read",
                        "node": node.id,
                        "detail": bounded("; ".join(detail_parts)),
                    }
                    if product is not None:
                        gap["vendor_default"] = product.provider
                    if signals:
                        gap["local_signals"] = signals
                    gaps.append(gap)
    for edge in [
        edge
        for edge in facts.edges
        if edge.src in dropped or edge.dst in dropped or dict(edge.attrs).get("key") in dropped
    ]:
        del facts.edges[edge]

    for (own, name, target, readers), expanded in sorted(written.items()):
        if any(
            (code, name) in read or (code, name.casefold()) in read_in_any_case for code in readers
        ):
            continue
        where = "this repository" if readers == (own,) else ", ".join(readers)
        words = [facts.words[code] for code in readers if code in facts.words]
        unread = [code for code in readers if code not in facts.words]
        if (own, name, target, readers) in by_step:
            continue  # a workflow's env: what a step runs may read it, and the workflow's reference is already there
        if not words:
            facts.notes.add(
                Note(
                    own,
                    "bindings-not-compared",
                    f"no Python, JavaScript, TypeScript, Rust, Go, Java, C, C++ or shell was read in {where}, so the names bound for it were not compared with code",
                )
            )
            continue
        if not _WORD.fullmatch(name):
            kind, said = "bound-not-read", "the name is not one that can be looked for in code"
        elif any(name.casefold() in found for found in words):
            kind, said = "bound-not-read", f"code in {where} names it, in no form read as a read"
        elif expanded:
            kind, said = (
                "bound-not-read",
                "the file that binds it uses it again as $(NAME), so it may reach code under another name",
            )
        elif any(in_parts(name.casefold(), found) for found in words):
            kind, said = (
                "bound-not-read",
                f"code in {where} holds it in parts that go together, in no form read as a read",
            )
        elif unread:
            facts.notes.add(
                Note(
                    own,
                    "bindings-not-compared",
                    f"no Python, JavaScript, TypeScript, Rust, Go, Java, C, C++ or shell was read in {', '.join(unread)}, so the names bound for it were not compared with code",
                )
            )
            continue
        elif (
            (product := vendor_product_key(name)) is not None
            and not any((code, name) in facts.suppressed_defaults for code in readers)
            and ((package_tokens(product) | AGGREGATOR_TOKENS) & set().union(*words))
        ):
            kind, said = (
                "bound-not-read",
                f"default key name for {product.provider}, and {where} references its SDK or an aggregator, which may read it implicitly",
            )
        else:
            kind, said = "bound-not-named", f"no code read in {where} names it"
        gaps.append(
            {
                "kind": kind,
                "node": target,
                "name": name,
                "repository": own,
                "code": list(readers),
                "detail": f"bound as {name}; {said}",
            }
        )
    return gaps


def _apply_databricks(facts: Facts, probes: Sequence[dict[str, Any]]) -> list[dict[str, str]]:
    """Join what probes of Databricks secret scopes saw, one probe for each workspace, to what the repositories reference.

    A scope and a key belong to a workspace, named by its host: the same names in two workspaces
    are two secrets. Every scope a probe recorded becomes a node, readable or not, and every key
    it listed a store entry in it, each named as the probe listed it. A reference names a scope and
    a key and no workspace, so it is joined to the entry of that name in each workspace that holds
    one. Databricks does not tell scope names or key names apart by case, so neither does the join:
    a reference written in another case than the workspace keeps meets the listed scope and the
    listed key (`in-secret` to the entry as the probe named it). What does not meet is a gap:
    referenced and not visible, referenced and absent, stored and unreferenced. When some
    workspaces hold it and others do not, which one the code runs in is not stated, and that is
    not known rather than broken.
    """
    referenced = sorted(n for n in facts.nodes.values() if n.kind == "databricks")
    workspaces: list[
        tuple[str, dict[str, Any], dict[str, dict[str, Any]], dict[str, str], dict[str, str]]
    ] = []  # host, probe, scopes by name, scope node ids, each scope's name by its name in lower case
    gaps: list[dict[str, str]] = []
    for probe in probes:
        host = _told(probe.get("host") or probe.get("workspace"))
        scopes = {entry["scope"]: entry for entry in probe["scopes"]}
        # Databricks keeps one scope of a name whatever its case, so the name in lower case finds it.
        listed = {name.lower(): name for name in scopes}
        scope_ids = {
            name: facts.node(databricks_scope(
                host, name,
                outcome=entry["outcome"],
                workspace=_told(probe.get("workspace")),
                profile=_told(probe.get("profile")),
                asked_at=_told(entry.get("asked_at")),
                backend_type=_told(entry.get("backend_type")),
                keyvault=_told(entry.get("keyvault_dns_name")),
            ))
            for name, entry in scopes.items()
        }  # fmt: skip
        workspaces.append((host, probe, scopes, scope_ids, listed))

    joined: set[str] = set()
    several = len(workspaces) > 1
    for node in referenced:
        scope, key = dict(node.attrs)["scope"], dict(node.attrs)["key"]
        held: list[str] = []
        missing: list[
            tuple[str, str, str]
        ] = []  # the gap each workspace gives: kind, workspace, what it said
        for host, probe, scopes, scope_ids, listed in workspaces:
            name = listed.get(scope.lower())
            if name is None:
                if probe.get("complete") is True:
                    missing.append(
                        ("scope-not-listed", host, "the workspace's scope list has no such scope")
                    )
                else:
                    missing.append(("", host, "the probe did not finish"))
                continue
            entry = scopes[name]
            # Each listed key of the name in any case: a record that lists two is not taken to hold one dead.
            keys = [item["key"] for item in entry["keys"] if item["key"].lower() == key.lower()]
            if entry["outcome"] == "readable" and keys:
                for found in keys:
                    stored = databricks_stored(host, name, found)
                    facts.edge(Edge(node.id, facts.node(stored), "in-secret"))
                    joined.add(stored.id)
                held.append(host)
                continue
            facts.edge(Edge(node.id, scope_ids[name], "in-scope"))
            if entry["outcome"] == "not-readable":
                missing.append(
                    ("not-visible", host, "the scope exists and this login could not read it")
                )
            elif entry["outcome"] == "not-asked":
                missing.append(("not-probed", host, "the scope was listed and not asked"))
            elif entry.get("keys_not_plain") and not PROBE_NAME.fullmatch(key):
                # The probe sets aside a listed key that is not plain, so it cannot say this one is absent.
                missing.append(
                    (
                        "not-probed",
                        host,
                        "its key is one the probe does not record, so it was not looked for",
                    )
                )
            else:
                missing.append(("not-in-store", host, "the scope was read and has no such key"))
        if held and missing:
            said = "; ".join(f"{host}: {what}" for _, host, what in missing)
            gaps.append(
                {
                    "kind": "workspace-not-stated",
                    "node": node.id,
                    "detail": f"referenced; held in {', '.join(held)}, not in the others ({said}); nothing says which workspace this runs in",
                }
            )
        elif missing and not several:
            kind, _, what = missing[0]
            if kind:
                gaps.append({"kind": kind, "node": node.id, "detail": f"referenced; {what}"})
        elif missing:
            kinds = [kind for kind, _, _ in missing]
            # Absent from every workspace only when each one said so; otherwise what one could not see stands.
            kind = (
                "not-in-store"
                if all(k in ("not-in-store", "scope-not-listed") for k in kinds)
                else next((k for k in ("not-visible", "not-probed") if k in kinds), "")
            )
            said = "; ".join(f"{host}: {what}" for _, host, what in missing)
            if kind:
                gaps.append(
                    {
                        "kind": kind,
                        "node": node.id,
                        "detail": f"referenced; in none of the workspaces probed ({said})",
                    }
                )

    dead: list[dict[str, str]] = []
    for host, probe, scopes, scope_ids, _ in workspaces:
        for name, entry in scopes.items():
            for item in entry["keys"]:
                stored = databricks_stored(host, name, item["key"])
                facts.edge(
                    Edge(
                        facts.node(stored),
                        scope_ids[name],
                        "in-scope",
                        "",
                        attrs(updated_at=_from_ms(item.get("last_updated_ms"))),
                    ),
                    Evidence(
                        _told(probe.get("file")),
                        1,
                        PROBE_READER,
                        bounded(f"listed {_told(entry.get('asked_at'))}".strip()),
                    ),
                )
                if stored.id not in joined:
                    gap = {
                        "kind": "no-reference-read",
                        "node": stored.id,
                        "detail": f"stored in {host}; nothing read references it",
                    }
                    written = _from_ms(item.get("last_updated_ms"))
                    dead.append(gap | {"written": written} if written else gap)
    return gaps + sorted(dead, key=lambda gap: gap["node"])


def _told(value: object) -> str:
    """Text from a probe record, which is a file like any other: on one line and no longer than any other text."""
    return bounded(str(value or ""))


def _vault_address(node: Node, mounts: dict[str, dict[str, Any]]) -> tuple[str, str] | None:
    """The probed mount and the secret under it that a written reference names, if it names one.

    A reference written as a mount and a key names them itself. One written as a path is read
    against the probed mount it starts with: on KV version 2 the API path has `data/` after the
    mount, and a path without it can only be the short form of the same secret; on version 1
    the rest of the path is the secret. A mount whose version the probe could not learn joins
    no path.
    """
    found = dict(node.attrs)
    if found.get("form") == "mount-key":
        # A key written `/app/db` is joined as `app/db`: were it another secret, the one listed would be called dead.
        mount = found.get("mount", "").strip("/")
        return (mount, found["key"].lstrip("/")) if mount in mounts else None
    # A path written `/secret/data/app/db` names what `secret/data/app/db` does (the second audit of 2026-11-29, L2).
    path = found["path"].strip("/")
    for mount in sorted(mounts, key=len, reverse=True):
        if path.startswith(f"{mount}/"):
            rest, version = path[len(mount) + 1 :], mounts[mount]["version"]
            if version == "2":
                return mount, rest.removeprefix("data/")
            return (mount, rest) if version == "1" else None
    return None


def _vault_folder_state(mount: dict[str, Any], secret: str) -> str:
    """Whether the folders above a secret were listed: "listed", or the outcome of the first that was not."""
    folders = {folder["path"]: folder["outcome"] for folder in mount["folders"]}
    parts = secret.split("/")[:-1]
    for depth in range(len(parts) + 1):
        outcome = folders.get("".join(f"{part}/" for part in parts[:depth]))
        if outcome is None:
            # Its parent was listed and did not hold it, unless the mount was never asked at all,
            # or this folder lies deeper than the probe goes.
            return "listed" if 0 < depth <= VAULT_MAX_DEPTH else "not-asked"
        if outcome != "listed":
            return str(outcome)
    return "listed"


def _apply_vault(
    facts: Facts,
    probe: dict[str, Any],
    avp_backend: str,
    scope: str = "",
    references: Sequence[Node] | None = None,
) -> list[dict[str, str]]:
    """Join what a probe of Vault KV mounts listed to what the repositories reference.

    Every probed mount becomes a node, and every secret it listed a store entry that points at
    its mount. A reference points at the secret it names, whatever field of it is meant: the
    probe lists secrets, not their fields. What does not meet is a gap: referenced and not
    visible, referenced and absent, stored and referenced by nothing read.

    An argocd-vault-plugin placeholder is joined only when the scan was told that the plugin
    reads from Vault. Otherwise a secret that a placeholder's path would name is neither called
    referenced nor called unreferenced.

    `scope`, when this is one of several probes of Vault, names each mount and secret it listed by
    the server's address and namespace (`vault:[SCOPE][MOUNT]PATH`); `references` are then the
    ones meant by this probe (`_apply_several`).
    """

    def scoped(node: Node) -> Node:
        return in_scope(node, scope) if scope else node

    mounts = {m["mount"]: m for m in probe["mounts"] if _VAULT_MOUNT.fullmatch(m["mount"])}
    file = _told(probe.get("file"))
    mount_ids: dict[str, str] = {}
    # The namespace asked, as Vault writes one: the root one is "/", and with none recorded it is not known.
    namespace = _told(probe["namespace"]) + "/" if isinstance(probe.get("namespace"), str) else ""
    for name, mount in mounts.items():
        top: dict[str, Any] = next((f for f in mount["folders"] if f["path"] == ""), {})
        mount_ids[name] = facts.node(
            scoped(
                vault_kv_mount(
                    name,
                    kv_version=mount["version"],
                    outcome=_told(top.get("outcome") or "not-asked"),
                    server=_told(probe.get("server")),
                    address=_told(probe.get("address")),
                    namespace=namespace,
                    asked_at=_told(top.get("asked_at")),
                )
            )
        )

    if references is None:
        references = sorted(node for node in facts.nodes.values() if node.kind in ("vault", "avp"))
    # The Vault namespace each reference is asked in, where a store says (an ExternalSecret's SecretStore): one that asks
    # only other namespaces than the probe's is not this probe's to join (L7).
    asked_in: dict[str, set[str]] = defaultdict(set)
    for edge in facts.edges:
        if edge.kind in ("synced-from", "csi-object", "mentions", "reads") and dict(edge.attrs).get(
            "namespace"
        ):
            asked_in[edge.dst].add(dict(edge.attrs)["namespace"])
    probed_in = probe["namespace"].strip("/") if isinstance(probe.get("namespace"), str) else None
    listed: dict[tuple[str, str], str] = {}
    written: dict[str, str] = {}
    gone: dict[
        str, str
    ] = {}  # by listed secret: "deleted" or "destroyed", when its latest version is
    for name, mount in mounts.items():
        for secret in mount["secrets"]:
            node_id = facts.node(scoped(vault_mount(name, secret["path"])))
            listed[(name, secret["path"])] = node_id
            written[node_id] = _told(secret.get("updated_at"))
            if secret.get("state") in ("deleted", "destroyed"):
                gone[node_id] = secret["state"]
            facts.edge(
                Edge(
                    node_id,
                    mount_ids[name],
                    "in-mount",
                    "",
                    attrs(
                        updated_at=written[node_id],
                        created_at=_told(secret.get("created_at")),
                        versions=_told(secret.get("versions")),
                        state=_told(secret.get("state")),
                    ),
                ),
                Evidence(
                    file,
                    1,
                    VAULT_READER,
                    bounded(
                        f"listed {_told(next((f.get('asked_at') for f in mount['folders'] if f['path'] == ''), ''))}".strip()
                    ),
                ),
            )

    gaps: list[dict[str, str]] = []
    referenced: set[str] = set()
    unstated: set[str] = set()
    unwritten: dict[str, list[str]] = defaultdict(list)
    unversioned: dict[str, list[str]] = defaultdict(list)
    for node in references:
        if probed_in is not None and asked_in.get(node.id) and probed_in not in asked_in[node.id]:
            gaps.append(
                {
                    "kind": "not-probed",
                    "node": node.id,
                    "detail": f"referenced; its store asks Vault namespace {bounded(', '.join(sorted(asked_in[node.id])))}, and the probe asked {probed_in or 'the root one'}",
                }
            )
            continue
        address = _vault_address(node, mounts)
        if address is None:
            # A reference that names no mount (a library's or a store's default) is joined to nothing,
            # and what it could mean is not called unreferenced.
            found = dict(node.attrs)
            if found.get("form") == "mount-key" and not found.get("mount"):
                for (mount, path), stored_id in listed.items():
                    if found["key"].lstrip("/") in (
                        path,
                        f"{mount}/{path}",
                        f"{mount}/data/{path}",
                    ):
                        unwritten[stored_id].append(node.id)
            elif found.get("form") != "mount-key" and (
                node.kind == "vault" or avp_backend == "vault"
            ):
                # A path under a mount whose version the probe could not learn: whether `data/` is part of it is not known.
                for (mount, path), stored_id in listed.items():
                    if mounts[mount]["version"] not in ("1", "2") and found.get("path", "").strip(
                        "/"
                    ) in (f"{mount}/{path}", f"{mount}/data/{path}"):
                        unversioned[stored_id].append(node.id)
            continue
        stored = listed.get(address)
        if node.kind == "avp" and avp_backend != "vault":
            if stored is not None:
                unstated.add(stored)
            continue
        if stored is not None:
            referenced.add(stored)
            if stored != node.id:
                facts.edge(Edge(node.id, stored, "in-secret"))
            if stored in gone:
                gaps.append(
                    {
                        "kind": "version-gone",
                        "node": node.id,
                        "detail": f"referenced; the secret is listed and its latest version is {gone[stored]}, so there is nothing to read",
                    }
                )
            continue
        state = _vault_folder_state(mounts[address[0]], address[1])
        if state == "listed" and not all(
            PROBE_NAME.fullmatch(part) for part in address[1].split("/")
        ):
            # The probe sets aside a listed name that is not plain, so it cannot say this one is absent.
            gaps.append(
                {
                    "kind": "not-probed",
                    "node": node.id,
                    "detail": "referenced; its name is one the probe does not record, so it was not looked for",
                }
            )
        elif state == "listed" and dict(node.attrs).get("runtime") == "yes":
            continue  # read at runtime once, and gone now: no file names it, so nothing read is broken
        elif state == "listed":
            gaps.append(
                {
                    "kind": "not-in-store",
                    "node": node.id,
                    "detail": "referenced; its folder was listed and has no such secret",
                }
            )
        elif state == "not-listed":
            gaps.append(
                {
                    "kind": "not-visible",
                    "node": node.id,
                    "detail": "referenced; a folder above it could not be listed by this login",
                }
            )
        else:
            gaps.append(
                {
                    "kind": "not-probed",
                    "node": node.id,
                    "detail": "referenced; a folder above it was not asked",
                }
            )
    for node_id in sorted(set(listed.values()) - referenced):
        if node_id in unwritten:
            gaps.append(
                {
                    "kind": "mount-not-written",
                    "node": node_id,
                    "detail": f"stored; a reference that does not write its mount may mean it: {', '.join(sorted(unwritten[node_id])[:3])}",
                }
            )
        elif node_id in unversioned:
            gaps.append(
                {
                    "kind": "version-not-known",
                    "node": node_id,
                    "detail": f"stored; the probe did not learn its mount's KV version, so a path that may mean it was not joined: {', '.join(sorted(unversioned[node_id])[:3])}",
                }
            )
        elif node_id in unstated:
            gaps.append(
                {
                    "kind": "backend-not-stated",
                    "node": node_id,
                    "detail": "stored; an argocd-vault-plugin placeholder names this path, and the scan was not told that the plugin reads from Vault",
                }
            )
        else:
            gap = {
                "kind": "no-reference-read",
                "node": node_id,
                "detail": "stored; nothing read references it",
            }
            gap |= {"written": written[node_id]} if written[node_id] else {}
            gaps.append(gap | {"state": gone[node_id]} if node_id in gone else gap)
    return gaps


def vault_scope(probe: dict[str, Any]) -> str:
    """A Vault probe's scope: the server's address without its scheme, and the namespace asked under it.

    Args:
        probe: A Vault probe record.

    Returns:
        The server's address, without its scheme, and the namespace asked under it.
    """
    address = str(probe.get("address") or "")
    address = address.split("://", 1)[-1].rstrip("/")
    namespace = probe.get("namespace")
    namespace = namespace.strip("/") if isinstance(namespace, str) else ""
    return f"{address}/{namespace}" if namespace else address


def probe_scope(probe: dict[str, Any]) -> str:
    """What one of several probes of a kind is named by, from the store's own identifier: never its file.

    Args:
        probe: A probe record of any store.

    Returns:
        The identifier that tells this probe apart from others of its kind.
    """
    if probe.get("kind") == "aws-secrets":
        return f"account {_told(probe.get('account'))}"
    return _told(vault_scope(probe))


def _sites(facts: Facts, ids: set[str]) -> dict[str, set[str]]:
    """Each file that references one of `ids`: where an edge to it was read (a reader draws none from one).

    A read a log saw in a known account is placed by that account (`_apply_several`), not by its file.
    """
    found: dict[str, set[str]] = defaultdict(set)
    for edge, evidence in facts.edges.items():
        if edge.dst in ids and not (
            edge.kind == "read-at-runtime" and dict(edge.attrs).get("account")
        ):
            found[edge.dst].update(item.file for item in evidence)
    return found


def _apply_several(
    facts: Facts,
    kind: str,
    probes: Sequence[dict[str, Any]],
    stated: Sequence[tuple[str, int]],
    join: Callable[[dict[str, Any], list[Node]], list[dict[str, str]]],
) -> list[dict[str, str]]:
    """Join several probes of one kind, each to the references it is meant for, and say what that leaves.

    `stated` are (directory, probe) pairs, the probe by its place in `probes`: a reference read
    under the directory, or in the file if it names one, means that probe alone, by the longest
    directory above it. A reference
    read under none means every probe of the kind, as a Databricks reference means every
    workspace. `join` joins one probe to the references it is given, naming what it lists by its
    scope, and returns its gaps.

    Of a reference, what each probe says is put together. Where a statement means a probe, its
    gap stands: absent there is broken, whatever another holds. Where none does: held by some and
    not others is not known (`account-not-stated`, `server-not-stated`); held by none, it is absent
    only if each probe says so, and otherwise what one could not see stands. What a probe lists
    and nothing meant for it references is a dead candidate there.
    """
    reads, not_stated, what = SEVERAL[kind]
    references = sorted(node for node in facts.nodes.values() if node.kind in reads)
    ids = {node.id for node in references}
    sites = _sites(facts, ids)
    by_length = sorted(stated, key=lambda pair: 0 if pair[0] == "." else len(pair[0]), reverse=True)
    meant: dict[
        str, dict[int, bool]
    ] = {}  # by reference: each probe it means, and whether a statement says so
    # A read CloudTrail saw in an account means that account's probe, as a statement would.
    by_account: dict[str, set[int]] = defaultdict(set)
    for edge in facts.edges:
        account = dict(edge.attrs).get("account")
        if edge.kind == "read-at-runtime" and edge.dst in ids and account:
            found = {
                at for at, probe in enumerate(probes) if str(probe.get("account", "")) == account
            }
            if found:  # an account no probe is of places it nowhere: every probe says what it has
                by_account[edge.dst] |= found
    placed: set[str] = set()  # references whose own text names the account
    if kind == "aws-secrets":
        # A reference written as the secret's full ARN names its account, as a read CloudTrail saw does.
        for node in references:
            arn = _SECRET_ARN.fullmatch(str(dict(node.attrs).get("secret_id", "")))
            found = {
                at
                for at, probe in enumerate(probes)
                if arn is not None and str(probe.get("account", "")) == arn[2]
            }
            if found:
                by_account[node.id] |= found
                placed.add(node.id)
    for node in references:
        means: dict[int, bool] = dict.fromkeys(by_account.get(node.id, set()), True)
        # A reference placed by nothing at all (no file, no account) means every probe of its kind.
        files = sites.get(node.id) or ({""} if node.id not in by_account else set())
        for file in sorted(files):
            which = next(
                (
                    at
                    for directory, at in by_length
                    if directory == "." or file == directory or file.startswith(f"{directory}/")
                ),
                None,
            )
            if which is None:
                if node.id not in placed:
                    means |= {at: means.get(at, False) for at in range(len(probes))}
            else:
                means[which] = True
        meant[node.id] = means
    gaps: list[dict[str, str]] = []
    said: dict[str, list[tuple[int, dict[str, str]]]] = defaultdict(list)
    held: dict[str, set[int]] = defaultdict(set)
    for at, probe in enumerate(probes):
        before = set(facts.edges)
        for gap in join(probe, [node for node in references if at in meant[node.id]]):
            if gap["node"] in ids:
                said[gap["node"]].append((at, gap))
            else:
                gaps.append(gap)
        for edge in set(facts.edges) - before:
            if edge.kind == "in-secret" and edge.src in ids:
                held[edge.src].add(at)
    for node_id, means in sorted(meant.items()):
        missing: list[tuple[int, dict[str, str]]] = []
        for at, gap in said[node_id]:
            # A probe that holds it says only what stands while it is held (a deletion), which is kept.
            if gap["kind"] in _WHILE_HELD or means[at]:
                gaps.append(gap | {"detail": f"{gap['detail']} (in {probe_scope(probes[at])})"})
            else:
                missing.append((at, gap))
        if not missing:
            continue
        told = "; ".join(f"{probe_scope(probes[at])}: {gap['detail']}" for at, gap in missing)
        if held[node_id]:
            holders = ", ".join(probe_scope(probes[at]) for at in sorted(held[node_id]))
            gaps.append(
                {
                    "kind": not_stated,
                    "node": node_id,
                    "detail": f"referenced; held in {holders}, not in the others ({told}); nothing says which {what} this reads",
                }
            )
        elif not any(means[at] for at in means):
            kinds = [gap["kind"] for _, gap in missing]
            worst = (
                "not-in-store"
                if all(kind == "not-in-store" for kind in kinds)
                else next(kind for kind in kinds if kind != "not-in-store")
            )
            gaps.append(
                {
                    "kind": worst,
                    "node": node_id,
                    "detail": f"referenced; in none of the {what}s probed ({told})",
                }
            )
    return gaps


def _retired(facts: Facts) -> list[dict[str, str]]:
    """A key sent to an endpoint of a credential kind its provider has retired: what it reaches no longer answers."""
    gaps: list[dict[str, str]] = []
    for edge in sorted(
        edge
        for edge in facts.edges
        if edge.kind == "sent-to" and facts.nodes[edge.dst].kind == "endpoint"
    ):
        found = dict(facts.nodes[edge.dst].attrs)
        for suffix, path, why in RETIRED:
            if (found["host"] == suffix or found["host"].endswith(f".{suffix}")) and found[
                "path"
            ].startswith(path):
                gaps.append(
                    {
                        "kind": "retired-credential",
                        "node": edge.src,
                        "detail": f"sent to {found['method']} {found['host']}{found['path']}: {why}",
                    }
                )
    return gaps


def _aws_listed(entry: dict[str, Any]) -> tuple[str, ...]:
    """Every way a reference can name a listed secret: its name, its ARN, and its ARN without the six characters AWS adds."""
    arn = entry["arn"]
    partial = arn[:-7] if len(arn) > 7 and arn[-7] == "-" else ""
    return tuple(name for name in (entry["name"], arn, partial) if name)


def _apply_aws(
    facts: Facts,
    probe: dict[str, Any],
    scoped: bool = False,
    references: Sequence[Node] | None = None,
) -> list[dict[str, str]]:
    """Join what a probe of Secrets Manager and Parameter Store listed to what the files and code reference.

    A reference finds the secret it names however it writes it: by name, by ARN, or by an ARN
    without its suffix. A reference written as an ARN says its account and region; one written
    by name does not, so not finding it in the regions asked never makes it absent, only not
    looked for everywhere it may be. A secret nothing read references is a dead candidate, and
    the probe says whether it was ever retrieved in its region: the strongest line a store gives.

    `scoped`, when this is one of several probes of Secrets Manager, names each entry it listed by
    its account and region (`aws-sm:[ACCOUNT/REGION]NAME`); `references` are then the ones meant
    by this probe (`_apply_several`).
    """
    file, account = _told(probe.get("file")), str(probe.get("account", ""))
    gaps: list[dict[str, str]] = []

    def secret(region: str, name: str) -> Node:
        return in_scope(aws_secret(name), f"{account}/{region}") if scoped else aws_secret(name)

    def parameter(region: str, name: str) -> Node:
        found = aws_parameter(name)
        return in_scope(found, f"{account}/{region}") if scoped else found

    # What the files and code reference, taken before the probe adds what it listed.
    if references is None:
        references = sorted(
            n for n in facts.nodes.values() if n.kind in ("aws-secretsmanager", "aws-ssm")
        )
    named: dict[str, list[tuple[str, dict[str, Any]]]] = defaultdict(
        list
    )  # by every name a secret answers to: (region, entry)
    parameters: dict[str, list[tuple[str, dict[str, Any]]]] = defaultdict(list)
    listed_regions: dict[str, set[str]] = {"secrets": set(), "parameters": set()}
    set_aside: set[str] = (
        set()
    )  # the regions whose listing of secrets set a name aside as not plain
    for region in probe["regions"]:
        name = region["region"]
        if region["secrets"].get("names_not_plain"):
            set_aside.add(name)
        store = facts.node(
            Node(
                f"aws-store:{account}/{name}",
                "aws-store",
                attrs(
                    account=account,
                    region=name,
                    profile=_told(probe.get("profile")),
                    secrets=region["secrets"]["outcome"],
                    parameters=region["parameters"]["outcome"],
                ),
            )
        )
        for what in ("secrets", "parameters"):
            if region[what]["outcome"] == "listed":
                listed_regions[what].add(name)
        for entry in region["secrets"]["entries"]:
            node_id = facts.node(secret(name, entry["name"]))
            facts.edge(
                Edge(
                    node_id,
                    store,
                    "in-store",
                    "",
                    attrs(
                        arn=entry["arn"],
                        updated_at=entry["changed"],
                        accessed_at=entry["accessed"],
                        deleted_at=entry["deleted"],
                    ),
                ),
                Evidence(file, 1, AWS_READER, bounded(f"listed in {name}")),
            )
            for alias in _aws_listed(entry):
                named[alias].append((name, entry))
        for entry in region["parameters"]["entries"]:
            node_id = facts.node(parameter(name, entry["name"]))
            facts.edge(
                Edge(
                    node_id,
                    store,
                    "in-store",
                    "",
                    attrs(type=entry["type"], updated_at=entry["modified"]),
                ),
                Evidence(file, 1, AWS_READER, bounded(f"listed in {name}")),
            )
            parameters[entry["name"]].append((name, entry))

    referenced_secrets: set[tuple[str, str]] = set()
    referenced_params: set[tuple[str, str]] = set()
    # The region each reference is asked in, where a store says (an ExternalSecret's SecretStore): it meets a listed
    # secret of its name only there (the second audit, L8).
    asked_in: dict[str, set[str]] = defaultdict(set)
    for edge in facts.edges:
        if (
            edge.kind in ("synced-from", "csi-object")
            or (edge.kind == "mentions" and not edge.dst.startswith("aws-sm:arn:"))
        ) and dict(edge.attrs).get("region"):
            asked_in[edge.dst].add(dict(edge.attrs)["region"])
    for node in references:
        found = dict(node.attrs)
        is_secret = node.kind == "aws-secretsmanager"
        written = found["secret_id"] if is_secret else found["name"]
        matches = (named if is_secret else parameters).get(written, [])
        if asked_in.get(node.id):
            elsewhere = sorted(
                {region_name for region_name, _ in matches if region_name not in asked_in[node.id]}
            )
            matches = [
                (region_name, entry)
                for region_name, entry in matches
                if region_name in asked_in[node.id]
            ]
            regions = ", ".join(sorted(asked_in[node.id]))
            if not matches:
                listed = all(
                    region_name in listed_regions["secrets" if is_secret else "parameters"]
                    for region_name in asked_in[node.id]
                )
                said = (
                    f"{regions} was listed and has no such {'secret' if is_secret else 'parameter'}"
                    if listed
                    else f"{regions} was not asked"
                )
                held = f" (one of its name is in {', '.join(elsewhere)})" if elsewhere else ""
                gaps.append(
                    {
                        "kind": "not-probed",
                        "node": node.id,
                        "detail": f"referenced through a store that asks {regions}; {said}{held}, and the store does not say its account",
                    }
                )
                continue
        if matches:
            for region_name, entry in matches:
                stored = (secret if is_secret else parameter)(region_name, entry["name"]).id
                if is_secret:
                    referenced_secrets.add((region_name, entry["arn"]))
                else:
                    referenced_params.add((region_name, entry["name"]))
                if stored != node.id:
                    facts.edge(Edge(node.id, stored, "in-secret"))
                if is_secret and entry["deleted"]:
                    gaps.append(
                        {
                            "kind": "scheduled-deletion",
                            "node": node.id,
                            "detail": f"referenced; the secret is scheduled for deletion since {entry['deleted']}",
                        }
                    )
            continue
        arn = _SECRET_ARN.fullmatch(written) if is_secret else None
        asked = sorted(listed_regions["secrets" if is_secret else "parameters"])
        if (
            arn is not None
            and arn[2] == account
            and arn[1] in asked
            and arn[1] in set_aside
            and not AWS_SECRET_NAME.fullmatch(written.partition(":secret:")[2])
        ):
            # The probe sets aside a listed name that is not plain, so it cannot say this one is absent.
            gaps.append(
                {
                    "kind": "not-probed",
                    "node": node.id,
                    "detail": f"referenced by its ARN; {arn[1]} was listed, and its name is one the probe does not record, so it was not looked for",
                }
            )
        elif arn is not None and arn[2] == account and arn[1] in asked:
            gaps.append(
                {
                    "kind": "not-in-store",
                    "node": node.id,
                    "detail": f"referenced by its ARN; {arn[1]} was listed and has no such secret",
                }
            )
        elif arn is not None:
            gaps.append(
                {
                    "kind": "not-probed",
                    "node": node.id,
                    "detail": f"referenced by its ARN, in {arn[1]} of account {arn[2]}, which was not asked",
                }
            )
        else:
            gaps.append(
                {
                    "kind": "not-probed",
                    "node": node.id,
                    "detail": f"referenced by name; none of the regions asked ({', '.join(asked) or 'none'}) holds it, and the name does not say which region or account it means",
                }
            )

    for region in probe["regions"]:
        for entry in region["secrets"]["entries"]:
            node_id = secret(region["region"], entry["name"]).id
            if (region["region"], entry["arn"]) in referenced_secrets:
                continue
            retrieved = (
                f"last retrieved {entry['accessed']}" if entry["accessed"] else "never retrieved"
            )
            gap = {
                "kind": "no-reference-read",
                "node": node_id,
                "detail": f"stored in {region['region']}; nothing read references it, and it was {retrieved} in its region",
                "retrieved": entry["accessed"] or "never",
            }
            gaps.append(gap | {"written": entry["changed"]} if entry["changed"] else gap)
        for entry in region["parameters"]["entries"]:
            # Only a SecureString is a secret: a plain parameter nothing references is not called dead here.
            node_id = parameter(region["region"], entry["name"]).id
            if (region["region"], entry["name"]) in referenced_params or entry[
                "type"
            ] != "SecureString":
                continue
            gap = {
                "kind": "no-reference-read",
                "node": node_id,
                "detail": f"a SecureString stored in {region['region']}; nothing read references it",
            }
            gaps.append(gap | {"written": entry["modified"]} if entry["modified"] else gap)
    return gaps


def _apply_azure(facts: Facts, probe: dict[str, Any]) -> list[dict[str, str]]:
    """Join what a probe of Azure Key Vault listed to what the files and code reference.

    A reference names its vault and its secret, so it meets the listed secret by both; Key Vault
    does not tell names apart by case, so neither does the join, and a reference written in
    another case than the vault keeps is joined to it (`in-secret`). A vault the subscription does
    not have may be another subscription's: not looked for. A secret the vault
    keeps deleted, or holds disabled or past its expiry, cannot be read: a broken reference. Key
    Vault keeps no date a secret was last read, so a listed secret nothing references is a dead
    candidate with when it was last written, and no more. A reference whose vault is computed
    (`VaultName=${keyVaultName}`) names a secret in a vault not written: every listed secret of
    that name may be the one it means, and none of them is called dead (`vault-not-written`); a
    reference no listed vault holds the name of may mean another subscription's vault.
    """
    file, subscription = _told(probe.get("file")), str(probe.get("subscription", ""))
    finished = _told(probe.get("finished_at"))
    references = sorted(
        n
        for n in facts.nodes.values()
        if n.kind == "azure-keyvault" and dict(n.attrs).get("object_type", "secret") == "secret"
    )
    # A vault name is a DNS label, as `azure_secret` keeps it: a record that wrote one in capitals still meets its references.
    vaults = {vault["vault"].lower(): vault for vault in probe["vaults"]}
    stored: dict[str, dict[str, Any]] = {}
    by_name: dict[tuple[str, str], str] = {}  # (vault, name in lower case) -> the listed secret
    for name, vault in vaults.items():
        store = facts.node(
            Node(
                f"azure-vault:{name}",
                "azure-vault",
                attrs(vault=name, subscription=subscription, secrets=vault["secrets"]["outcome"]),
            )
        )
        for entry in vault["secrets"]["entries"]:
            node_id = facts.node(azure_secret(name, entry["name"]))
            stored[node_id] = entry
            by_name[(name, entry["name"].lower())] = node_id
            told = attrs(
                enabled="" if entry["enabled"] else "no",
                created_at=entry["created"],
                updated_at=entry["updated"],
                expires_at=entry["expires"],
            )
            facts.edge(
                Edge(node_id, store, "in-store", "", told),
                Evidence(file, 1, AZURE_READER, bounded(f"listed in {name}")),
            )
    gaps: list[dict[str, str]] = []
    referenced: set[str] = set()
    unwritten: dict[str, list[str]] = defaultdict(
        list
    )  # a listed secret -> references that may mean it
    for node in references:
        found = dict(node.attrs)
        if not found.get("vault"):
            meant = [
                node_id for (_, name), node_id in by_name.items() if name == found["name"].lower()
            ]
            for node_id in meant:
                unwritten[node_id].append(node.id)
            if not meant:
                gaps.append(
                    {
                        "kind": "not-probed",
                        "node": node.id,
                        "detail": "referenced with no vault written; no vault listed holds it, and the reference may mean a vault of another subscription",
                    }
                )
            continue
        vault = vaults.get(found["vault"])
        deleted = (
            {entry["name"].lower(): entry for entry in vault["deleted"]["entries"]}
            if vault is not None
            else {}
        )
        listed = by_name.get((found["vault"], found["name"].lower()))
        if listed is not None:
            referenced.add(listed)
            if listed != node.id:
                facts.edge(Edge(node.id, listed, "in-secret"))
            entry = stored[listed]
            if not entry["enabled"]:
                gaps.append(
                    {
                        "kind": "not-usable",
                        "node": node.id,
                        "detail": "referenced; the vault holds it disabled",
                    }
                )
            elif entry["expires"] and finished and entry["expires"] < finished:
                gaps.append(
                    {
                        "kind": "not-usable",
                        "node": node.id,
                        "detail": f"referenced; it expired {entry['expires']}, before the probe asked",
                    }
                )
        elif vault is None:
            listing = probe["vaults_listing"]["outcome"]
            said = (
                "the subscription asked has no such vault; it may be another subscription's"
                if listing == "listed"
                else "the vaults could not be listed"
            )
            gaps.append({"kind": "not-probed", "node": node.id, "detail": f"referenced; {said}"})
        elif found["name"].lower() in deleted:
            purge = deleted[found["name"].lower()]["purge"]
            gaps.append(
                {
                    "kind": "scheduled-deletion",
                    "node": node.id,
                    "detail": "referenced; the vault keeps it deleted"
                    + (f", to be purged {purge}" if purge else ""),
                }
            )
        elif (
            vault["secrets"]["outcome"] == "listed"
            and vault["secrets"].get("names_not_plain")
            and not AZURE_SECRET_NAME.fullmatch(found["name"])
        ):
            # The probe sets aside a listed name that is not plain, so it cannot say this one is absent.
            gaps.append(
                {
                    "kind": "not-probed",
                    "node": node.id,
                    "detail": "referenced; its name is one the probe does not record, so it was not looked for",
                }
            )
        elif vault["secrets"]["outcome"] == "listed":
            gaps.append(
                {
                    "kind": "not-in-store",
                    "node": node.id,
                    "detail": "referenced; the vault was listed and has no such secret",
                }
            )
        elif vault["secrets"]["outcome"] == "not-listed":
            gaps.append(
                {
                    "kind": "not-visible",
                    "node": node.id,
                    "detail": "referenced; this login could not list the vault's secrets",
                }
            )
        else:
            gaps.append(
                {
                    "kind": "not-probed",
                    "node": node.id,
                    "detail": "referenced; the vault was not asked",
                }
            )
    # A certificate keeps its value in a secret of its own name, which the vault lists with the others: a
    # reference to the certificate uses that secret. The probe does not list certificates, so nothing more is said of one.
    for node in (
        n
        for n in facts.nodes.values()
        if n.kind == "azure-keyvault" and dict(n.attrs).get("object_type") == "certificate"
    ):
        found = dict(node.attrs)
        listed = by_name.get((found["vault"], found["name"].lower()))
        if listed is not None:
            referenced.add(listed)
            facts.edge(Edge(node.id, listed, "in-secret"))
    for node_id, entry in sorted(stored.items()):
        # A secret Key Vault keeps for a certificate goes with it: it is no entry of its own to call dead (L8).
        if node_id in referenced or entry.get("managed") is True:
            continue
        if node_id in unwritten:
            gaps.append(
                {
                    "kind": "vault-not-written",
                    "node": node_id,
                    "detail": f"stored; a reference that does not write its vault may mean it: {', '.join(sorted(unwritten[node_id])[:3])}",
                }
            )
            continue
        gap = {
            "kind": "no-reference-read",
            "node": node_id,
            "detail": "stored; nothing read references it (Key Vault keeps no date a secret was last read)",
        }
        gaps.append(gap | {"written": entry["updated"]} if entry["updated"] else gap)
    return gaps


def _apply_azure_entra(facts: Facts, probe: dict[str, Any]) -> list[dict[str, str]]:
    """Join an `azure-entra` probe's Graph/API permissions, RBAC assignments, and credential expiry."""
    file = _told(probe.get("file"))
    finished = _told(probe.get("finished_at"))
    known_by_id: dict[str, Node] = {}
    known_by_name: dict[str, list[Node]] = defaultdict(list)
    for node in facts.nodes.values():
        if node.kind != "entra-app":
            continue
        found = dict(node.attrs)
        app_id = str(found.get("app_id", "")).lower()
        if app_id:
            known_by_id[app_id] = node
        if disp := str(found.get("display_name", "")).strip().lower():
            known_by_name[disp].append(node)

    gaps: list[dict[str, str]] = []
    prov_id = facts.node(provider_node("azure-entra"))

    def attach_perm(
        target_app_id: str,
        auth_kind: str,
        resource: str,
        perm: str,
        scope_str: str,
        ep_host: str,
        broad_seen: list[str],
    ) -> None:
        perm_node = azure_permission(auth_kind, resource, perm, scope=scope_str, host=ep_host)
        perm_id = facts.node(perm_node)
        shown = bounded(f"{auth_kind}: {perm}")
        facts.edge(
            Edge(target_app_id, perm_id, "allows"),
            Evidence(file, 1, AZURE_ENTRA_READER, shown),
        )
        facts.edge(
            Edge(perm_id, prov_id, "on"),
            Evidence(file, 1, AZURE_ENTRA_READER, shown),
        )
        if ep_host:
            facts.edge(
                Edge(perm_id, facts.node(host_node(ep_host)), "allows", "", attrs(permission=perm)),
                Evidence(file, 1, AZURE_ENTRA_READER, bounded(ep_host)),
            )
        if entra.is_broad_permission(auth_kind, perm, scope_str):
            broad_seen.append(f"{perm} on {resource}")

    for app in probe.get("apps", []):
        app_id = str(app.get("app_id", "")).lower()
        disp = str(app.get("display_name", "")).strip().lower()
        matched = known_by_id.get(app_id)
        if matched is None and disp and len(known_by_name.get(disp, ())) == 1:
            matched = known_by_name[disp][0]
        if matched is None:
            continue
        node_id = matched.id
        facts.node(entra_app(app_id, str(app.get("display_name", "")), str(app.get("sp_id", ""))))
        broad: list[str] = []
        for req in app.get("required_resource_access", []):
            res_name, res_host = entra.resolve_resource_app(str(req.get("resource_app_id", "")))
            perm_name, _ = entra.resolve_graph_role(str(req.get("id", "")))
            attach_perm(
                node_id,
                "api-access",
                res_host or res_name or "entra-resource",
                perm_name,
                "",
                res_host,
                broad,
            )
        for role in (app.get("app_roles") or {}).get("entries", []):
            perm_name, _ = entra.resolve_graph_role(str(role.get("app_role_id", "")))
            res_disp = str(role.get("resource_display_name") or role.get("resource_id") or "entra")
            res_host = "graph.microsoft.com" if perm_name != role.get("app_role_id") else ""
            attach_perm(node_id, "app-role", res_disp, perm_name, "", res_host, broad)
        for assign in (app.get("rbac") or {}).get("entries", []):
            role_name = entra.resolve_rbac_role(str(assign.get("role", "")))
            scope_str = str(assign.get("scope", ""))
            ep_host = entra.host_for_arm_scope(scope_str)
            attach_perm(node_id, "rbac", scope_str, role_name, scope_str, ep_host, broad)

        if broad:
            shown = ", ".join(sorted(set(broad))[:3])
            gaps.append(
                {
                    "kind": "entra-broad-permission",
                    "node": node_id,
                    "detail": f"Entra app holds privileged or broad permissions: {bounded(shown)}",
                }
            )
        creds = app.get("credentials") or []
        if creds and finished:
            expiries = [str(c.get("expires", "")) for c in creds]
            if all(exp and exp < finished for exp in expiries):
                gaps.append(
                    {
                        "kind": "not-usable",
                        "node": node_id,
                        "detail": "all client secrets on this Entra ID application are past their expiry date",
                    }
                )
    return gaps


def _apply_gcp(facts: Facts, probe: dict[str, Any]) -> list[dict[str, str]]:
    """Join what a probe of Google Secret Manager listed to what the files and code reference.

    A reference names its project by id or by number, and both are the project asked; a regional
    secret is another secret than a global one of its name, and is met only in its own location.
    A reference that writes no project (Cloud Build's `$PROJECT_ID`, an ESO store that names
    none) means whichever project it runs in: the project asked holds it, or it is not looked for
    everywhere it may be. A secret past its expiry is deleted by Google: a broken reference.
    Secret Manager keeps no date a secret was last read, so a listed secret nothing references is a
    dead candidate with when it was made, and no more.
    """
    file, project, number = (
        _told(probe.get("file")),
        str(probe.get("project", "")),
        str(probe.get("project_number", "")),
    )
    finished = _told(probe.get("finished_at"))
    mine = {project, number} - {""}
    references = sorted(n for n in facts.nodes.values() if n.kind == "gcp-secretmanager")
    records = {record["location"]: record for record in probe["locations"]}
    stored: dict[
        tuple[str, str], tuple[str, dict[str, Any]]
    ] = {}  # (location, name) -> the listed secret
    for location, record in records.items():
        where = f"{project}@{location}" if location else project
        store = facts.node(
            Node(
                f"gcp-store:{where}",
                "gcp-store",
                attrs(project=project, number=number, location=location, secrets=record["outcome"]),
            )
        )
        for entry in record["entries"]:
            node_id = facts.node(gcp_secret(project, entry["name"], location))
            stored[(location, entry["name"])] = (node_id, entry)
            told = attrs(created_at=entry["created"], expires_at=entry["expires"])
            facts.edge(
                Edge(node_id, store, "in-store", "", told),
                Evidence(file, 1, GCP_READER, bounded(f"listed in {where}")),
            )
    gaps: list[dict[str, str]] = []
    referenced: set[str] = set()
    for node in references:
        found = {"project": "", "location": ""} | dict(node.attrs)
        record = records.get(found["location"])
        if found["project"] and found["project"] not in mine:
            gaps.append(
                {
                    "kind": "not-probed",
                    "node": node.id,
                    "detail": f"referenced in project {found['project']}, which was not asked",
                }
            )
            continue
        listed = stored.get((found["location"], found["name"]))
        if listed is not None:
            node_id, entry = listed
            referenced.add(node_id)
            if node_id != node.id:
                facts.edge(Edge(node.id, node_id, "in-secret"))
            if entry["expires"] and finished and entry["expires"] < finished:
                gaps.append(
                    {
                        "kind": "not-usable",
                        "node": node.id,
                        "detail": f"referenced; it expired {entry['expires']}, before the probe asked, and Google deletes an expired secret",
                    }
                )
        elif record is None:
            gaps.append(
                {
                    "kind": "not-probed",
                    "node": node.id,
                    "detail": f"referenced in location {found['location']}, which was not asked",
                }
            )
        elif not found["project"]:
            gaps.append(
                {
                    "kind": "not-probed",
                    "node": node.id,
                    "detail": f"referenced with no project written; {project} has no such secret, and the reference may mean another project",
                }
            )
        elif record["outcome"] == "listed" and not number and record.get("names_not_plain"):
            # Names a listing gives by the project's number cannot be told for the project's own, the number not being
            # known: the secret may be among them (the second audit of 2026-11-29, L5).
            gaps.append(
                {
                    "kind": "not-probed",
                    "node": node.id,
                    "detail": f"referenced; the project's number was not learned, and {record['names_not_plain']} listed names were set aside for it",
                }
            )
        elif record["outcome"] == "listed":
            gaps.append(
                {
                    "kind": "not-in-store",
                    "node": node.id,
                    "detail": "referenced; the project was listed and has no such secret",
                }
            )
        elif record["outcome"] == "not-listed":
            gaps.append(
                {
                    "kind": "not-visible",
                    "node": node.id,
                    "detail": "referenced; this login could not list the project's secrets",
                }
            )
        else:
            gaps.append(
                {
                    "kind": "not-probed",
                    "node": node.id,
                    "detail": "referenced; the project's secrets were not asked",
                }
            )
    for node_id, entry in sorted(stored.values()):
        if node_id not in referenced:
            gap = {
                "kind": "no-reference-read",
                "node": node_id,
                "detail": "stored; nothing read references it (Secret Manager keeps no date a secret was last read)",
            }
            gaps.append(gap | {"written": entry["created"]} if entry["created"] else gap)
    return gaps


def vault_key_of(path: str, version: str) -> str | None:
    """The secret a read of `path` under its mount names, by the mount's KV version; None when it reads no value.

    On version 1 the path is the secret. On version 2 it is after `data/`, and `metadata/` and its kin read
    none. With no version known, a `data/` path is read as version 2's, and any other as version 1's (the
    second audit of 2026-11-29, L4: a version 1 secret `config-prod` is a secret, and `data/x` may be one).

    Args:
        path: The path of the read, under its mount.
        version: The mount's KV version as text: `1`, `2`, or empty when unknown.

    Returns:
        The secret the read names, or None when it reads no value.
    """
    if version == "1":
        key = path
    elif path.startswith("data/"):
        key = path[len("data/") :]
    elif version == "2" or path.split("/", 1)[0] in _VAULT_NOT_VALUES or path == "config":
        return None  # on version 2, only `data/` holds a value
    else:
        key = path
    return key if key and all(PROBE_NAME.fullmatch(part) for part in key.split("/")) else None


def runtime_reader(store: str, name: str, address: str) -> Node:
    """Who a store's own log says read an entry: a token's display name, and the address it came from.

    Args:
        store: The store whose log recorded the read: `vault` or `aws`.
        name: The name of the entry that was read.
        address: The address the read came from.

    Returns:
        The node for the token or caller that read the entry.
    """
    return Node(
        f"runtime-reader:{store}:{name}@{address}",
        "runtime-reader",
        attrs(store=store, name=name, address=address),
    )


def _apply_vault_audit(
    facts: Facts, record: dict[str, Any], probes: Sequence[dict[str, Any]] = ()
) -> None:
    """Each secret a Vault audit log says was read, joined in as read by whoever read it (`read-at-runtime`).

    It is applied before a probe of Vault is, so that a secret read at runtime is referenced as a
    file's reference is: in use, and never a dead candidate, though no file names it.
    """
    file = _told(record.get("file"))
    # The mounts' KV versions, and the namespace, from a probe of Vault: a path is read by its mount's version, and
    # only reads in the probed namespace (else the root one) are joined (the second audit of 2026-11-29, L4).
    # A log does not say which server wrote it: with several probes of Vault, a mount's version is the one they all
    # give it, and a read in the namespace any of them asked is joined (each probe then meaning it, `_apply_several`).
    vaults = [probe for probe in probes if probe.get("kind") == "vault-kv"]
    given: dict[str, set[str]] = defaultdict(set)
    for probe in vaults:
        for mount in probe.get("mounts", []):
            given[mount["mount"]].add(str(mount.get("version", "")))
    versions = {mount: found.pop() for mount, found in given.items() if len(found) == 1}
    wanted = {str(probe.get("namespace") or "").strip("/") for probe in vaults} or {""}
    for item in record["secrets"]:
        key = vault_key_of(item["path"], versions.get(item["mount"], ""))
        if key is None or item.get("namespace", "") not in wanted:
            continue
        # A secret no file names is marked as read at runtime alone: gone from the store since, it is no broken reference.
        named = vault_mount(item["mount"], key)
        secret = facts.node(Node(named.id, named.kind, attrs(**dict(named.attrs), runtime="yes")))
        for reader in item["readers"]:
            who = facts.node(runtime_reader("vault", reader["name"], reader["address"]))
            told = attrs(reads=str(reader["reads"]), last=str(reader.get("last") or ""))
            facts.edge(
                Edge(who, secret, "read-at-runtime", "", told),
                Evidence(
                    file,
                    1,
                    VAULT_AUDIT_READER,
                    bounded(
                        f"read {reader['reads']} times by {reader['name'] or 'a token with no name'}"
                    ),
                ),
            )


def _apply_aws_reads(
    facts: Facts, record: dict[str, Any], probes: Sequence[dict[str, Any]] = ()
) -> None:
    """Each secret CloudTrail says was read, joined in as read by whoever read it (`read-at-runtime`).

    It is applied before a probe of Secrets Manager is, so that the secret is referenced as a
    file's reference is, by the name or the ARN its caller wrote: in use, and never a dead candidate.
    """
    file = _told(record.get("file"))
    # The account the record says it read in (a newer record). An older record says none, and its reads still join.
    caller = str(record.get("account") or "")
    caller = caller if re.fullmatch(r"[0-9]{12}", caller) else ""
    aws_probes = [probe for probe in probes if probe.get("kind") == "aws-secrets"]
    wanted = {str(probe.get("account") or "") for probe in aws_probes}
    for item in record["secrets"]:
        # An ARN names the secret's own account, whoever read it. A name is looked up in the caller's: with one or
        # more probes of Secrets Manager, a name read in an account none of them is of means none of their secrets.
        arn = _SECRET_ARN.fullmatch(item["secret_id"])
        account = arn[2] if arn else caller
        if not arn and aws_probes and account and account not in wanted:
            continue
        secret = facts.node(aws_secret(item["secret_id"]))
        for reader in item["readers"]:
            who = facts.node(runtime_reader("aws", reader["name"], reader["address"]))
            told = attrs(
                reads=str(reader["reads"]),
                last=str(reader.get("last") or ""),
                region=item["region"],
                account=account,
            )
            facts.edge(
                Edge(who, secret, "read-at-runtime", "", told),
                Evidence(
                    file,
                    1,
                    AWS_READS_READER,
                    bounded(
                        f"read {reader['reads']} times in {item['region']} by {reader['name'] or 'a caller with no name'}"
                    ),
                ),
            )


def _resolve_received(facts: Facts) -> None:
    """Resolve reusable-workflow secrets that are received from a caller.

    Promotes `secrets: inherit` calls within the same repository to concrete edges and
    records all other received-secret reads as unresolved.
    """
    for edge in [edge for edge in facts.edges if dict(edge.attrs).get("received") == "yes"]:
        found = facts.edges.pop(edge)
        stored = edge.dst if edge.kind in ("reads", "sets") else edge.src
        repository = dict(facts.nodes[stored].attrs)["repository"]
        inherited = {
            evidence for evidence in found if (repository, evidence.file) in facts.inherits
        }
        if inherited:
            facts.edges.setdefault(
                Edge(
                    edge.src,
                    edge.dst,
                    edge.kind,
                    edge.name,
                    tuple(pair for pair in edge.attrs if pair[0] != "received"),
                ),
                set(),
            ).update(inherited)
        for evidence in found - inherited if edge.kind == "reads" else ():
            facts.unresolved.add(
                Unresolved(evidence.file, evidence.line, evidence.reader, RECEIVED, evidence.text)
            )


def _github_listings(
    probe: dict[str, Any], repository: str, stated: str = ""
) -> dict[str, Any] | None:
    """Return the GitHub probe listing matching a scanned repository, if present.

    Matches cloned `HOST/OWNER/NAME` paths as well as explicit `--address` overrides.
    """
    repos: list[dict[str, Any]] = probe["repositories"]
    for entry in repos:
        address = f"{probe['host']}/{entry['repository']}".lower()
        if (
            repository.lower() == address
            or repository.lower().endswith(f"/{address}")
            or stated.lower() == address
        ):
            return entry
    return None


def _github_names(record: dict[str, Any]) -> set[str]:
    """The names one listing holds, as GitHub stores them: in upper case."""
    return {str(stored["name"]).upper() for stored in record["secrets"]}


def _github_visibility(stored: dict[str, Any]) -> str:
    """Which repositories an organisation's secret is given to, as its listing says; empty when it does not say."""
    visibility = stored.get("visibility")
    return visibility if visibility in GITHUB_VISIBILITIES else ""


def _own_listings_made(entry: dict[str, Any]) -> bool:
    """Whether a repository's own listings were all made, with no name set aside: its secrets, its environments, and each environment's secrets."""
    return all(
        record["outcome"] == "listed" and not record.get("names_not_plain", 0)
        for record in (entry, entry["environments"], *entry["environment_secrets"])
    )


def _environments_listed(entry: dict[str, Any]) -> str:
    """How a repository's environments were listed: `listed` when they and each one's secrets were, with no name set aside; else how one was not."""
    for record in (entry["environments"], *entry["environment_secrets"]):
        if record["outcome"] != "listed":
            return str(record["outcome"])
        if record.get("names_not_plain", 0):
            return "names-not-plain"
    return "listed"


def _organisation_secrets(
    facts: Facts,
    probes: Sequence[dict[str, Any]],
    repositories: Sequence[str],
    addresses: Mapping[str, str],
) -> None:
    """Point each workflow's reference at its organisation's secret, where a probe's listings say that is the one a job is given.

    GitHub gives a job the secret "at the lowest level" ("Secrets" reference, docs.github.com,
    read 2026-11-30): an environment's before the repository's, and the repository's before the
    organisation's. So a name a workflow writes is the organisation's where the organisation's
    listing holds it, and the repository's own listings (its secrets, its environments, and each
    environment's secrets) were all made and none holds it. Every repository that names it then
    points at one node. Anything less leaves the reference the repository's own, as it was.

    What moves is what a workflow says: that it reads the secret, the variable it sets from it,
    and the action it hands it to. A Terraform module that manages a repository's secret manages
    the repository's own, and stays there.
    """
    for probe in probes:
        if probe.get("kind") != "github-actions-secrets":
            continue
        organisations = {entry["owner"].lower(): entry for entry in probe["organisations"]}
        moved: dict[str, str] = {}
        for repository in sorted(repositories):
            entry = _github_listings(probe, repository, addresses.get(repository, ""))
            if entry is None or not _own_listings_made(entry):
                continue
            owner = entry["repository"].split("/", 1)[0].lower()
            organisation = organisations.get(owner)
            if organisation is None or organisation["outcome"] != "listed":
                continue
            own = _github_names(entry).union(
                *(_github_names(found) for found in entry["environment_secrets"])
            )
            for stored in organisation["secrets"]:
                named = github_secret(repository, stored["name"])
                if (
                    named.id not in facts.nodes
                    or dict(named.attrs).get("automatic")
                    or dict(named.attrs)["name"] in own
                ):
                    continue
                moved[named.id] = facts.node(
                    organisation_secret(
                        str(probe["host"]).lower(),
                        owner,
                        stored["name"],
                        _github_visibility(stored),
                    )
                )
        for edge in [
            edge
            for edge in facts.edges
            if edge.kind in _WORKFLOW_SAYS and (edge.src in moved or edge.dst in moved)
        ]:
            found_at = facts.edges.pop(edge)
            facts.edges.setdefault(
                Edge(
                    moved.get(edge.src, edge.src),
                    moved.get(edge.dst, edge.dst),
                    edge.kind,
                    edge.name,
                    edge.attrs,
                ),
                set(),
            ).update(found_at)
        facts.workflow_envs = [
            replace(binding, secret_id=moved.get(binding.secret_id, binding.secret_id))
            for binding in facts.workflow_envs
        ]


def _unnamed_reads(facts: Facts, repository: str) -> list[tuple[str, str, int]]:
    """Each workflow read of a repository that may be of any of its secrets: (the environment, `*` for any; its file and line).

    A reusable workflow's read is of its caller's secrets: it is this repository's only where a
    workflow of the same repository calls it with `secrets: inherit`, as `_resolve_received` keeps
    a named one.
    """
    return [
        (environment, file, line)
        for own, environment, file, line, received in facts.unnamed_secret_reads
        if own == repository and (not received or (repository, file) in facts.inherits)
    ]


def _apply_github(
    facts: Facts,
    probe: dict[str, Any],
    repositories: Sequence[str],
    addresses: Mapping[str, str] | None = None,
) -> list[dict[str, str]]:
    """Join what a probe of GitHub Actions secrets listed to what the workflows name.

    A secret a workflow names is stored when the repository, one of its environments, or its
    organisation lists it. When none does, it is absent only if all three were listed; a
    listing this login was refused (an organisation's, without `admin:org`) leaves it "not
    visible". A secret the repository or one of its environments stores and no workflow read
    names is a dead candidate, unless a workflow read that names no one secret may read it
    (`toJSON(secrets)`, `secrets[matrix.key]`, `secrets: inherit` to another repository's
    workflow): then it is `name-not-written`, not known. Such a read is given the repository's
    secrets, and those of the environment its job names (any, where that is not known).

    An organisation's secret is an entry of its own, one for the organisation, with the store
    its listing is (`_organisation_secrets` has pointed at it each reference it could). It is
    never judged dead: other repositories than the ones scanned may use it
    (`_organisation_unnamed`). A repository's own node says the organisation holds the name too
    (an `in-store` edge at the level `organisation OWNER`) only where the repository has such a
    node: it stores the name itself, or it names it and the two could not be combined.
    """
    file = _told(probe.get("file"))
    host = str(probe["host"]).lower()
    organisations = {entry["owner"].lower(): entry for entry in probe["organisations"]}
    gaps: list[dict[str, str]] = []
    stated = dict(addresses or {})
    joined = {
        id(found)
        for repository in repositories
        if (found := _github_listings(probe, repository, stated.get(repository, ""))) is not None
    }
    for entry in probe["repositories"]:
        if id(entry) not in joined:
            # Said, not passed over: a probe of a repository the scan does not hold joins nothing (the second audit, L8).
            facts.notes.add(
                Note(
                    file,
                    "probe-not-joined",
                    bounded(
                        f"asked about {probe['host']}/{entry['repository']}, which is no repository scanned: clone it as HOST/OWNER/NAME, or state --address DIR={probe['host']}/{entry['repository']}"
                    ),
                )
            )
    owners: set[str] = set()
    for repository in sorted(repositories):
        entry = _github_listings(probe, repository, stated.get(repository, ""))
        if entry is None:
            continue
        owner = entry["repository"].split("/", 1)[0].lower()
        owners.add(owner)
        organisation = organisations.get(owner, {"outcome": "not-asked", "secrets": [], "said": ""})
        store = facts.node(
            Node(
                f"gh-store:{repository}",
                "github-store",
                attrs(
                    repository=repository,
                    outcome=entry["outcome"],
                    # Whether every environment's secrets were listed: where one was not, an environment may hold a
                    # name the repository holds, and a job there is given that one (`guard.environments_unlisted`).
                    environments=_environments_listed(entry),
                    host=_told(probe.get("host")),
                    asked_at=_told(entry.get("asked_at")),
                ),
            )
        )
        # A workflow that reads it, or a Terraform module that manages it (the second audit of 2026-11-29, L6).
        referenced = {
            edge.dst
            for edge in facts.edges
            if edge.kind in ("reads", "manages")
            and facts.nodes[edge.dst].kind == "github-actions-secret"
            and dict(facts.nodes[edge.dst].attrs).get("repository") == repository
        }
        where: dict[str, list[tuple[str, str]]] = defaultdict(
            list
        )  # by name: (level, when it was last written)
        own = [("repository", entry)] + [
            (f"environment {e['environment']}", e) for e in entry["environment_secrets"]
        ]
        for level, record in own:
            for stored in record["secrets"]:
                where[stored["name"]].append((level, _told(stored.get("updated_at"))))
        for stored in organisation["secrets"]:
            # Said of this repository's node only where it has one: the organisation's secret is an entry of its own.
            name = stored["name"]
            if name in where or github_secret(repository, name).id in referenced:
                where[name].append((f"organisation {owner}", _told(stored.get("updated_at"))))
        for name, levels in sorted(where.items()):
            stored_id = facts.node(github_secret(repository, name))
            for level, written in levels:
                facts.edge(
                    Edge(stored_id, store, "in-store", "", attrs(level=level, updated_at=written)),
                    Evidence(file, 1, GITHUB_READER, bounded(f"listed at {level}")),
                )
        for node_id in sorted(referenced):
            found = dict(facts.nodes[node_id].attrs)
            if found.get("automatic") or found["name"] in where:
                continue
            asked = [
                entry["outcome"],
                entry["environments"]["outcome"],
                *(e["outcome"] for e in entry["environment_secrets"]),
                organisation["outcome"],
            ]
            unlisted_names = (
                entry.get("names_not_plain", 0)
                or entry["environments"].get("names_not_plain", 0)
                or organisation.get("names_not_plain", 0)
                or any(e.get("names_not_plain", 0) for e in entry["environment_secrets"])
            )
            if all(outcome == "listed" for outcome in asked) and not unlisted_names:
                gaps.append(
                    {
                        "kind": "not-in-store",
                        "node": node_id,
                        "detail": "referenced; neither the repository, its environments nor its organisation stores it",
                    }
                )
            elif "not-listed" in asked:
                said = (
                    "the organisation's secrets"
                    if organisation["outcome"] == "not-listed"
                    else "some of the places it may be stored"
                )
                gaps.append(
                    {
                        "kind": "not-visible",
                        "node": node_id,
                        "detail": f"referenced; the repository does not store it, and this login could not list {said}",
                    }
                )
            else:
                gaps.append(
                    {
                        "kind": "not-probed",
                        "node": node_id,
                        "detail": "referenced; a place it may be stored was not asked",
                    }
                )
        unnamed = _unnamed_reads(facts, repository)
        for name, levels in sorted(where.items()):
            stored_id = github_secret(repository, name).id
            held = [
                (level, written)
                for level, written in levels
                if not level.startswith("organisation ")
            ]
            if stored_id in referenced or not held:
                continue
            stored_at = ", ".join(level for level, _ in held)
            # A job is given the repository's secrets, and those of the environment it names.
            may = sorted(
                {
                    (file, line)
                    for environment, file, line in unnamed
                    if any(
                        level == "repository"
                        or environment == "*"
                        or level.casefold() == f"environment {environment}".casefold()
                        for level, _ in held
                    )
                }
            )
            if may:
                shown = f"{may[0][0]}:{may[0][1]}" + (
                    f" (+{len(may) - 1} more)" if len(may) > 1 else ""
                )
                gap = {
                    "kind": "name-not-written",
                    "node": stored_id,
                    "detail": bounded(
                        f"stored at {stored_at}; a workflow read that does not write the secret's name may read it: {shown}"
                    ),
                }
            else:
                gap = {
                    "kind": "no-reference-read",
                    "node": stored_id,
                    "detail": f"stored at {stored_at}; no workflow read names it",
                }
            written = max(when for _, when in held)
            gaps.append(gap | {"written": written} if written else gap)
    for owner in sorted(owners):
        organisation = organisations.get(owner, {"outcome": "not-asked", "secrets": []})
        if organisation["outcome"] != "listed":
            continue  # a refusal is said beside each name it leaves not visible
        shared = facts.node(
            Node(
                f"gh-org-store:{host}/{owner}",
                "github-store",
                attrs(
                    organisation=owner,
                    outcome=organisation["outcome"],
                    host=host,
                    asked_at=_told(organisation.get("asked_at")),
                ),
            )
        )
        for stored in organisation["secrets"]:
            entry_id = facts.node(
                organisation_secret(host, owner, stored["name"], _github_visibility(stored))
            )
            facts.edge(
                Edge(
                    entry_id,
                    shared,
                    "in-store",
                    "",
                    attrs(
                        level=f"organisation {owner}", updated_at=_told(stored.get("updated_at"))
                    ),
                ),
                Evidence(file, 1, GITHUB_READER, bounded(f"listed at organisation {owner}")),
            )
    return gaps


def _organisation_unnamed(facts: Facts) -> list[dict[str, str]]:
    """Each organisation secret a probe listed that no workflow read is given: not known, and never a dead candidate.

    Repositories of the organisation that were not read may use it. With each goes any node of
    the same name that a repository read has of its own (it stores one itself, or names one and
    its own listings were not all made): a job there may be given this one, or its own instead.
    """
    named = {edge.dst for edge in facts.edges if edge.kind == "reads"}
    written: dict[str, list[str]] = defaultdict(list)
    beside: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    for edge in facts.edges:
        if edge.kind != "in-store" or facts.nodes[edge.src].kind != "github-actions-secret":
            continue
        found, level = dict(facts.nodes[edge.src].attrs), dict(edge.attrs).get("level", "")
        if found.get("level") == "organisation":
            written[edge.src].append(dict(edge.attrs).get("updated_at", ""))
        elif level.startswith("organisation "):
            host = dict(facts.nodes[edge.dst].attrs).get("host", "")
            beside[(host, level.removeprefix("organisation "), found["name"])].add(edge.src)
    gaps: list[dict[str, str]] = []
    for entry_id in sorted(written):
        if entry_id in named:
            continue
        found = dict(facts.nodes[entry_id].attrs)
        others = sorted(beside.get((found["host"], found["organisation"], found["name"]), ()))
        also = (
            f"; one of this name is also at {', '.join(others)}, which may be given its own instead"
            if others
            else ""
        )
        gap = {
            "kind": "organisation-not-named",
            "node": entry_id,
            "detail": bounded(
                f"stored for the organisation {found['organisation']}; no workflow read is given it{also}"
            ),
        }
        if found.get("visibility"):
            gap["visibility"] = found["visibility"]
        if max(written[entry_id]):
            gap["written"] = max(written[entry_id])
        gaps.append(gap)
    return gaps


def _resolve_rust_calls(facts: Facts) -> None:
    """A call of a function of the repository that reads the environment for its caller reads the name it was given.

    The function is found exactly: by the crate's name as its `Cargo.toml` gives it (or `crate`
    for the caller's own crate), the module's path, and the function's name, in the same
    repository. Every other call is nothing to this.
    """
    wrappers = {
        (repository, facts.crates.get(directory, ""), module, name)
        for repository, directory, module, name in facts.rust_wrappers
    }
    for repository, directory, path, name, evidence in facts.rust_calls:
        head, *middle, function = path.split("::")
        crate = facts.crates.get(directory, "") if head == "crate" else head
        if not crate or (repository, crate, "::".join(middle), function) not in wrappers:
            continue
        if name is None or not _ENV_NAME.fullmatch(name):
            facts.unresolved.add(
                Unresolved(
                    evidence.file,
                    evidence.line,
                    evidence.reader,
                    "the name is computed",
                    evidence.text,
                )
            )
            continue
        source = facts.node(file_node(evidence.file))
        facts.edge(
            Edge(source, facts.node(env_node(repository, name)), "reads", "", attrs(through=path)),
            evidence,
        )


def _tagged(probe: dict[str, Any], scoped: bool = False) -> tuple[str, list[tuple[str, object]]]:
    """The reader of a probe, and each entry it listed with the credential its tag names: an entry as its own join names it.

    `scoped`, when this is one of several probes of its kind, names each entry by its scope, as `_apply_aws` and `_apply_vault` do.
    """
    kind = probe.get("kind")
    if kind == "aws-secrets":
        account = str(probe.get("account", ""))
        return AWS_READER, [
            (
                (
                    in_scope(aws_secret(e["name"]), f"{account}/{r['region']}")
                    if scoped
                    else aws_secret(e["name"])
                ).id,
                e.get("credential"),
            )
            for r in probe["regions"]
            for e in r["secrets"]["entries"]
        ]
    if kind == "azure-keyvault":
        return AZURE_READER, [
            (azure_secret(v["vault"], e["name"]).id, e.get("credential"))
            for v in probe["vaults"]
            for e in v["secrets"]["entries"]
        ]
    if kind == "vault-kv":
        return VAULT_READER, [
            (
                (
                    in_scope(vault_mount(m["mount"], s["path"]), vault_scope(probe))
                    if scoped
                    else vault_mount(m["mount"], s["path"])
                ).id,
                s.get("credential"),
            )
            for m in probe["mounts"]
            if _VAULT_MOUNT.fullmatch(m["mount"])
            for s in m["secrets"]
        ]
    return "", []


def _copies(
    facts: Facts, probes: Sequence[dict[str, Any]], stated: dict[str, Any] | None
) -> list[dict[str, str]]:
    """Each entry a tag or the statement calls a copy of a credential points at it; one called a copy of two is a gap.

    A tag is read only on an entry its probe listed. An entry the statement names that nothing
    else did is added, so that the copy is on the map; whether a probe saw it is the audit's to say.
    """
    said: dict[str, dict[str, list[str]]] = defaultdict(
        dict
    )  # by entry, by credential: how each was said
    several = Counter(str(probe.get("kind")) for probe in probes)
    for probe in probes:
        reader, entries = _tagged(probe, several[str(probe.get("kind"))] > 1)
        for node_id, tag in entries:
            found = label(tag)
            if found:
                facts.edge(
                    Edge(node_id, facts.node(credential(found)), "copy-of"),
                    Evidence(_told(probe.get("file")), 1, reader, f"tagged {TAG}={found}"),
                )
                said[node_id].setdefault(found, []).append(
                    f"tagged in its store ({_told(probe.get('file'))})"
                )
    for name, entry, line in (stated or {}).get("copies", []):
        if entry not in facts.nodes:
            facts.node(Node(entry, kind_of(entry), attrs(stated="copy")))
        facts.edge(
            Edge(entry, facts.node(credential(name)), "copy-of"),
            Evidence(
                _told(stated and stated.get("file")),
                line,
                COPIES_READER,
                f"stated a copy of {name}",
            ),
        )
        said[entry].setdefault(name, []).append(f"stated ({_told(stated and stated.get('file'))})")
    gaps: list[dict[str, str]] = []
    for entry in sorted(said):
        if len(said[entry]) > 1:
            told = "; ".join(
                f"a copy of {name}: {', '.join(how)}" for name, how in sorted(said[entry].items())
            )
            gaps.append(
                {
                    "kind": "copies-disagree",
                    "node": entry,
                    "detail": f"said to hold two credentials ({told}); a rotation of either would replace it, or miss it",
                }
            )
    return gaps


def _store_own_name(kind: str, na: Mapping[str, object], node_id: str = "") -> str:
    """The leaf entry or field name of a store node, ignoring parent status."""
    if kind == "github-actions-secret":
        if na.get("automatic") == "yes":
            return ""
        return str(na.get("name", "")) or (node_id.rsplit(":", 1)[-1] if ":" in node_id else "")
    if kind == "k8s-secret":
        return str(na.get("key", ""))
    if kind == "vault":
        if na.get("field"):
            return str(na["field"])
        found = str(na.get("key") or na.get("path", "")).rsplit("/", 1)[-1]
        if found:
            return found
        if "#" in node_id:
            return node_id.split("#", 1)[1]
        return node_id.split("]", 1)[-1].rsplit("/", 1)[-1] if ":" in node_id else ""
    if kind == "aws-secretsmanager":
        if na.get("json_key"):
            return str(na["json_key"])
        found = str(na.get("secret_id", "")).rsplit("/", 1)[-1]
        if found:
            return found
        if "#" in node_id:
            return node_id.split("#", 1)[1]
        return (
            node_id.split(":", 1)[-1].split("]", 1)[-1].rsplit("/", 1)[-1] if ":" in node_id else ""
        )
    if kind == "aws-ssm":
        found = str(na.get("name", "")).rsplit("/", 1)[-1]
        if found:
            return found
        return (
            node_id.split(":", 1)[-1].split("]", 1)[-1].rsplit("/", 1)[-1] if ":" in node_id else ""
        )
    if kind == "azure-keyvault":
        if na.get("object_type", "secret") != "secret":
            return ""
        if "/certificate:" in node_id or "/key:" in node_id:
            return ""
        return str(na.get("name", "")) or (node_id.rsplit("/", 1)[-1] if "/" in node_id else "")
    if kind == "gcp-secretmanager":
        return str(na.get("name", "")) or (
            node_id.split(":", 1)[-1].rsplit("/", 1)[-1] if ":" in node_id else ""
        )
    if kind in ("databricks", "avp"):
        found = str(na.get("key", ""))
        if found:
            return found
        if "#" in node_id:
            return node_id.split("#", 1)[1]
        return node_id.rsplit("/", 1)[-1] if "/" in node_id else ""
    if kind == "external":
        return (
            str(na["property"]) if na.get("property") else str(na.get("key", "")).rsplit("/", 1)[-1]
        )
    if kind == "sops":
        return str(na.get("key", "")).rsplit(".", 1)[-1]
    return ""


def _non_secret_store_name(node: Node, parents: set[str]) -> tuple[str, bool]:
    """The plain entry or field name of a store node eligible for non-secret tagging, and whether its name alone may decide.

    A whole Vault secret, a whole Secrets Manager secret and an entry of a store not read are named by
    a path, whose last part says what the secret is for (`prod/rds/app-user`), not what it holds: only
    the operator's statement (`--non-secret`) makes one configuration. The name is `""` for what is
    never tagged.
    """
    kind = node.kind
    na = dict(node.attrs)
    if kind == "github-actions-secret":
        return ("" if na.get("automatic") == "yes" else na.get("name", "")), True
    if kind == "k8s-secret":
        return _field_non_secret_name(na.get("name", ""), na.get("key", ""))
    if kind == "vault":
        whole = (na.get("key") or na.get("path", "")).rsplit("/", 1)[-1]
        if na.get("field"):
            return _field_non_secret_name(whole, na["field"])
        return ("" if node.id in parents else whole), False
    if kind == "aws-secretsmanager":
        whole = na.get("secret_id", "").rsplit("/", 1)[-1]
        if na.get("json_key"):
            return _field_non_secret_name(whole, na["json_key"])
        return ("" if node.id in parents else whole), False
    if kind == "aws-ssm":
        return na.get("name", "").rsplit("/", 1)[-1], True
    if kind == "azure-keyvault":
        return (na.get("name", "") if na.get("object_type", "secret") == "secret" else ""), True
    if kind == "gcp-secretmanager":
        return na.get("name", ""), True
    if kind in ("databricks", "avp"):
        return _field_non_secret_name(na.get("scope", ""), na.get("key", ""))
    if kind == "external":
        whole = na.get("key", "").rsplit("/", 1)[-1]
        if na.get("property"):
            return _field_non_secret_name(whole, na["property"])
        return whole, False
    if kind == "sops":
        return na.get("key", "").rsplit(".", 1)[-1], True
    return "", False


def _field_non_secret_name(parent: str, field: str) -> tuple[str, bool]:
    """Return `(field, True)` unless `parent_field` may embed a key (e.g. `database` + `url` -> `database_url`)."""
    if field and parent and may_embed_key(f"{parent}_{field}"):
        return "", False
    return field, True


def credential_sinks(document: Mapping[str, object]) -> set[str]:
    """Graph node ids proven to reach a credential sink or carry a known credential shape.

    Mirrors `_mark_non_secrets` on a serialized graph document, including propagation across
    `bound-to`, `synced-from`, and `in-secret` edges (plus downstream propagation from any node
    already annotated with a `credential:*` `value_shape`).

    Args:
        document: A graph document.

    Returns:
        The set of node ids that must never be demoted to `non_secret`.
    """
    raw_nodes = document.get("nodes", [])
    nodes_by_id = (
        {str(n.get("id", "")): n for n in raw_nodes if isinstance(n, dict)}
        if isinstance(raw_nodes, list)
        else {}
    )
    sinks: set[str] = set()
    cred_links: dict[str, set[str]] = defaultdict(set)
    downstream_links: dict[str, set[str]] = defaultdict(set)
    fields: dict[str, set[str]] = defaultdict(set)
    copies: set[str] = set()
    raw_edges = document.get("edges", [])
    for edge in raw_edges if isinstance(raw_edges, list) else ():
        if not isinstance(edge, dict):
            continue
        kind = str(edge.get("kind", ""))
        src, dst = str(edge.get("src", "")), str(edge.get("dst", ""))
        raw_ea = edge.get("attrs")
        ea: dict[str, object] = raw_ea if isinstance(raw_ea, dict) else {}
        if (
            kind == "reads"
            and str(ea.get("how", "")).startswith("with ")
            and says_key(str(ea["how"])[5:])
        ):
            sinks.add(dst)
        elif kind == "sent-to":
            through = str(ea.get("through", ""))
            dst_node = nodes_by_id.get(dst)
            dst_kind = str(dst_node.get("kind", "")) if dst_node is not None else ""
            if (
                (through.startswith("with ") and says_key(through[5:]))
                or dst_kind in ("provider", "endpoint", "operation", "pinecone-index")
                or (
                    dst_kind == "host"
                    and (
                        any(h in through.lower() for h in KEY_HEADERS)
                        or (not through.lower().startswith("headers[") and "(" in through)
                    )
                )
            ):
                sinks.add(src)
        elif kind in ("bound-to", "synced-from", "in-secret"):
            cred_links[src].add(dst)
            if kind == "in-secret":
                fields[dst].add(src)
                downstream_links[src].add(dst)
            else:
                cred_links[dst].add(src)
                downstream_links[dst].add(src)
        elif kind == "copy-of":
            copies.add(src)
    for nid in nodes_by_id:
        if "#" in nid:
            fields[nid.rsplit("#", 1)[0]].add(nid)
    for copied in copies:
        sinks |= {copied} | fields.get(copied, set())
    queue = list(sinks)
    while queue:
        for nxt in cred_links.get(queue.pop(), ()):
            if nxt not in sinks:
                sinks.add(nxt)
                queue.append(nxt)
    cred_shaped = {
        nid
        for nid, node in nodes_by_id.items()
        if isinstance(node.get("attrs"), dict)
        and str(node["attrs"].get("value_shape", "")).startswith("credential:")
    }
    queue = list(cred_shaped)
    seen = set(cred_shaped)
    while queue:
        cur = queue.pop()
        sinks.add(cur)
        for nxt in downstream_links.get(cur, ()):
            if nxt not in seen:
                seen.add(nxt)
                queue.append(nxt)
    return sinks


def apply_value_shapes(document: dict[str, Any], shapes: Mapping[str, str]) -> dict[str, Any]:
    """Return a copy of `document` annotated with remote `value_shape` classifications and updated `non_secret` tags.

    Never stores raw secret values, prefixes, digests, or lengths. Never demotes entries whose shape
    is `credential:*`, `unknown`, or `mixed`, entries in credential sinks, entries whose name
    `says_key` or matches a reviewed `vendor_key`, or multi-key parents with non-config children.
    When an entry is classified `credential:*`, strips any pre-existing `non_secret` tag on it and
    propagates stripping across `in-secret` (`field -> parent`), reverse `synced-from`
    (`store -> k8s-secret`), and reverse `bound-to` (`store/k8s-secret -> env`).

    Args:
        document: A graph document (not mutated).
        shapes: Mapping of graph node ids to validated labels in `VALUE_SHAPE_LABELS`.

    Returns:
        A new graph document with `value_shape` annotations and updated `non_secret` flags.
    """
    for nid, label_value in shapes.items():
        if not isinstance(nid, str) or label_value not in VALUE_SHAPE_LABELS:
            raise ValueError(f"unknown value shape {bounded(str(label_value))!r}")
    out = deepcopy(document)
    nodes_by_id: dict[str, dict[str, Any]] = {
        str(node["id"]): node
        for node in out.get("nodes", [])
        if isinstance(node, dict) and "id" in node
    }
    parents: set[str] = set()
    children_of: dict[str, set[str]] = defaultdict(set)
    fills_of: dict[str, set[str]] = defaultdict(set)
    synced_from_rev: dict[str, set[str]] = defaultdict(set)
    bound_targets: dict[str, set[str]] = defaultdict(set)
    bound_rev: dict[str, set[str]] = defaultdict(set)
    in_secret_parent: dict[str, set[str]] = defaultdict(set)
    for edge in out.get("edges", []):
        if not isinstance(edge, dict):
            continue
        kind, src, dst = (
            str(edge.get("kind", "")),
            str(edge.get("src", "")),
            str(edge.get("dst", "")),
        )
        if kind == "in-secret":
            parents.add(dst)
            children_of[dst].add(src)
            in_secret_parent[src].add(dst)
        elif kind in FILLS:
            fills_of[src].add(dst)
            if kind == "synced-from":
                synced_from_rev[dst].add(src)
        elif kind == "bound-to":
            bound_targets[src].add(dst)
            bound_rev[dst].add(src)

    sinks = credential_sinks(out)
    cred_seeds = {
        nid
        for nid, label_value in shapes.items()
        if nid in nodes_by_id and label_value.startswith("credential:")
    }
    cred_seeds |= {
        nid
        for nid, node in nodes_by_id.items()
        if str((node.get("attrs") or {}).get("value_shape", "")).startswith("credential:")
    }
    cred_proven = set(cred_seeds)
    queue = list(cred_seeds)
    while queue:
        cur = queue.pop()
        for nxt in (
            in_secret_parent.get(cur, set())
            | synced_from_rev.get(cur, set())
            | bound_rev.get(cur, set())
        ):
            if nxt not in cred_proven:
                cred_proven.add(nxt)
                queue.append(nxt)
    sinks |= cred_proven

    for nid in cred_proven:
        node = nodes_by_id.get(nid)
        if node is not None and isinstance(node.get("attrs"), dict):
            node["attrs"].pop("non_secret", None)

    def _safe_config_name(node: dict[str, Any]) -> bool:
        own = _store_own_name(
            str(node.get("kind", "")), node.get("attrs") or {}, str(node.get("id", ""))
        )
        return bool(own) and not says_key(own) and not vendor_key(own)

    # Annotate matched nodes; process non-parents before parents so child classifications are in place.
    matched = [(nid, shapes[nid]) for nid in sorted(shapes) if nid in nodes_by_id]
    for is_parent_pass in (False, True):
        for nid, label_value in matched:
            if (nid in parents) != is_parent_pass:
                continue
            node = nodes_by_id[nid]
            node_attrs = dict(node.get("attrs") or {})
            node_attrs["value_shape"] = label_value
            if label_value.startswith("credential:") or nid in cred_proven:
                node_attrs.pop("non_secret", None)
            elif label_value.startswith("config:") and nid not in sinks:
                if is_parent_pass:
                    children = children_of.get(nid, set())
                    children_ok = all(
                        child not in sinks
                        and child in nodes_by_id
                        and _safe_config_name(nodes_by_id[child])
                        and (
                            str(
                                (nodes_by_id[child].get("attrs") or {}).get("value_shape", "")
                            ).startswith("config:")
                            or (nodes_by_id[child].get("attrs") or {}).get("non_secret") == "yes"
                        )
                        for child in children
                    )
                    if children_ok and _safe_config_name(node):
                        node_attrs.update({"non_secret": "yes"})
                elif _safe_config_name(node):
                    node_attrs.update({"non_secret": "yes"})
            node["attrs"] = dict(sorted(node_attrs.items()))

    non_secret_nodes = {
        nid
        for nid, node in nodes_by_id.items()
        if (node.get("attrs") or {}).get("non_secret") == "yes"
    }
    for nid, node in sorted(nodes_by_id.items()):
        if node.get("kind") != "k8s-secret" or nid in sinks or nid in non_secret_nodes:
            continue
        node_attrs = dict(node.get("attrs") or {})
        key_name = str(node_attrs.get("key", ""))
        if not key_name or says_key(key_name) or vendor_key(key_name):
            continue
        sources = fills_of.get(nid, set())
        if sources and sources <= non_secret_nodes:
            node_attrs.update({"non_secret": "yes"})
            node["attrs"] = dict(sorted(node_attrs.items()))
            non_secret_nodes.add(nid)

    for nid, node in sorted(nodes_by_id.items()):
        if node.get("kind") != "env" or nid in sinks or nid in non_secret_nodes:
            continue
        node_attrs = dict(node.get("attrs") or {})
        env_name = str(node_attrs.get("name", ""))
        if not env_name or says_key(env_name) or vendor_key(env_name):
            continue
        targets = bound_targets.get(nid, set())
        if targets and targets <= non_secret_nodes:
            node_attrs.update({"non_secret": "yes"})
            node["attrs"] = dict(sorted(node_attrs.items()))
            non_secret_nodes.add(nid)

    return out


def _mark_non_secrets(facts: Facts, non_secrets: Sequence[str] = ()) -> None:
    """Tag plainly non-secret store entries and env names (e.g., `OKTA_DOMAIN`, `DB_NAME`, `DOCKER_USERNAME`) unless sent to a credential sink.

    What holds a credential is never tagged, whatever it is called: what is sent as a key, an entry a
    tag or the statement calls a copy of a credential (and its fields), and whatever is bound to or
    synced from one of those, in either direction. Run after `_copies`, which adds the `copy-of` edges.
    """
    explicit = {name.strip().upper() for name in non_secrets if name.strip()}
    credential_sinks: set[str] = set()
    cred_links: dict[str, set[str]] = defaultdict(set)
    parents: set[str] = set()
    fields: dict[str, set[str]] = defaultdict(set)
    copies: set[str] = set()
    bound_targets: dict[str, set[str]] = defaultdict(set)
    literal_shapes: dict[str, set[str]] = defaultdict(set)
    for edge in facts.edges:
        ea = dict(edge.attrs)
        if (
            edge.kind == "reads"
            and ea.get("how", "").startswith("with ")
            and says_key(ea["how"][5:])
        ):
            credential_sinks.add(edge.dst)
        elif edge.kind == "sent-to":
            through = ea.get("through", "")
            dst_node = facts.nodes.get(edge.dst)
            dst_kind = dst_node.kind if dst_node is not None else ""
            if (
                (through.startswith("with ") and says_key(through[5:]))
                or dst_kind in ("provider", "endpoint", "operation", "pinecone-index")
                or (
                    dst_kind == "host"
                    and (
                        any(h in through.lower() for h in KEY_HEADERS)
                        or (not through.lower().startswith("headers[") and "(" in through)
                    )
                )
            ):
                credential_sinks.add(edge.src)
        elif edge.kind in ("bound-to", "synced-from", "in-secret"):
            cred_links[edge.src].add(edge.dst)
            if edge.kind == "in-secret":
                # A field that is a credential makes its secret one, and says nothing of the fields beside it.
                parents.add(edge.dst)
                fields[edge.dst].add(edge.src)
            else:
                cred_links[edge.dst].add(edge.src)
                if edge.kind == "bound-to":
                    bound_targets[edge.src].add(edge.dst)
        elif edge.kind == "copy-of":
            copies.add(edge.src)
        elif edge.kind == "set-in" and ea.get("how") == "literal":
            literal_shapes[edge.src].add(ea.get("shape", ""))

    # A copy's fields are the credential too: those a probe linked to it, and those only a reference named (`<entry>#<field>`).
    for nid in facts.nodes:
        if "#" in nid:
            fields[nid.rsplit("#", 1)[0]].add(nid)
    for copy in copies:
        credential_sinks |= {copy} | fields.get(copy, set())
    queue = list(credential_sinks)
    while queue:
        for nxt in cred_links.get(queue.pop(), ()):
            if nxt not in credential_sinks:
                credential_sinks.add(nxt)
                queue.append(nxt)

    non_secret_stores: set[str] = set()
    for nid, node in list(facts.nodes.items()):
        name, by_name = _non_secret_store_name(node, parents)
        if not name or nid in credential_sinks:
            continue
        if not (name.upper() in explicit or (by_name and is_non_secret_name(name))):
            continue
        facts.nodes[nid] = Node(nid, node.kind, attrs(**(dict(node.attrs) | {"non_secret": "yes"})))
        non_secret_stores.add(nid)

    for nid, node in list(facts.nodes.items()):
        if node.kind != "env" or nid in credential_sinks:
            continue
        na = dict(node.attrs)
        name = na["name"]
        targets = bound_targets.get(nid, set())
        shapes = literal_shapes.get(nid, set())
        if (
            name.upper() in explicit
            or is_non_secret_name(name)
            or (
                bool(targets)
                and targets <= non_secret_stores
                and not says_key(name)
                and not may_embed_key(name)
            )
            or (
                bool(shapes)
                and shapes <= CONFIG_SHAPES
                and not targets
                and not vendor_key(name)
                and not ends_as_key(name)
            )
        ):
            facts.nodes[nid] = Node(nid, node.kind, attrs(**(na | {"non_secret": "yes"})))


def _workflow_env_unused(facts: Facts) -> list[dict[str, Any]]:
    """Detect GitHub Actions `env: VAR: ${{ secrets.X }}` bindings never referenced in their workflow scope or repository code."""
    gaps: list[dict[str, Any]] = []
    for we in sorted(set(facts.workflow_envs)):
        target = facts.nodes.get(we.secret_id)
        if target is not None and dict(target.attrs).get("non_secret") == "yes":
            continue
        usage = facts.workflow_usage.get(we.file)
        if (
            usage is None
            or we.scope in usage.unsafe_scopes
            or we.scope in usage.uses_steps
            or we.scope in usage.opaque_action_scopes
        ):
            continue
        folded = we.var_name.casefold()
        if (we.scope, folded) in usage.env_refs or folded in usage.run_words.get(we.scope, ()):
            continue
        if any(
            folded in words
            for (repo, _), words in facts.file_words.items()
            if repo == we.repository
        ):
            continue
        gaps.append(
            {
                "kind": "workflow-env-unused",
                "node": we.secret_id,
                "name": we.var_name,
                "repository": we.repository,
                "file": we.file,
                "line": we.line,
                "detail": bounded(
                    f"workflow env {we.var_name} in {we.file}:{we.line} is never referenced by any step or code read"
                ),
            }
        )
    return gaps


def _unread_scopes(
    notes: Iterable[Note], repositories: Sequence[str]
) -> tuple[dict[str, set[str]], dict[str, set[str]], dict[str, set[str]], dict[str, set[str]]]:
    """Classify unread-file notes by the store/code/K8s scopes they could plausibly have referenced."""
    repos = frozenset(repositories)
    store_files: dict[str, set[str]] = defaultdict(set)
    gh_repo_files: dict[str, set[str]] = defaultdict(set)
    code_repo_files: dict[str, set[str]] = defaultdict(set)
    k8s_repo_files: dict[str, set[str]] = defaultdict(set)

    for note in notes:
        if note.kind in NON_UNREAD_NOTES:
            continue
        rel = note.file
        repo = repository_of(rel, repos)
        is_wf = actions.is_workflow(rel, repo) or actions.is_action(rel)
        is_bk = buildkite.is_pipeline(rel, repo)
        if note.kind == "workflow-partly-read" or (
            is_wf and note.kind in ("yaml-error", "yaml-too-deep")
        ):
            gh_repo_files[repo].add(rel)
            for k in _CLOUD_STORES:
                store_files[k].add(rel)
        elif note.kind == "run-not-read":
            gh_repo_files[repo].add(rel)
            code_repo_files[repo].add(rel)
        elif is_bk and note.kind in ("yaml-error", "yaml-too-deep"):
            for k in _CLOUD_STORES:
                store_files[k].add(rel)
        elif note.kind in _TF_NOTES:
            for k in _ALL_STORES:
                store_files[k].add(rel)
        elif note.kind in _CONFIG_NOTES:
            for k in _CLOUD_STORES:
                store_files[k].add(rel)
            if note.kind in ("template-not-parsed", "yaml-error", "yaml-too-deep"):
                k8s_repo_files[repo].add(rel)
        elif note.kind in _CODE_NOTES:
            code_repo_files[repo].add(rel)
            if note.kind in _CODE_STORE_NOTES:
                for k in _CLOUD_STORES:
                    store_files[k].add(rel)
        elif is_wf:
            gh_repo_files[repo].add(rel)
            code_repo_files[repo].add(rel)
            for k in _CLOUD_STORES:
                store_files[k].add(rel)
        elif (
            is_python(rel)
            or is_javascript(rel)
            or is_c_family(rel)
            or is_rust(rel)
            or is_go(rel)
            or is_java(rel)
            or is_shell(rel)
        ):
            # A code file not read at all (too large, not UTF-8, a link, unreadable): its reader never saw it, and
            # neither did `written.read`, which finds an ARN, a vault path or a Key Vault URI in any file.
            code_repo_files[repo].add(rel)
            for k in _CLOUD_STORES:
                store_files[k].add(rel)
        elif terraform.is_terraform(rel) or terraform.is_tfvars(rel):
            for k in _ALL_STORES:
                store_files[k].add(rel)
        elif posixpath.splitext(rel)[1].lower() in YAML_EXTS:
            for k in _CLOUD_STORES:
                store_files[k].add(rel)
            k8s_repo_files[repo].add(rel)
        else:
            # Unreadable directory, symlink, too-deep, or unknown extension: fail closed across all scopes.
            for k in _ALL_STORES:
                store_files[k].add(rel)
            gh_repo_files[repo].add(rel)
            code_repo_files[repo].add(rel)
            k8s_repo_files[repo].add(rel)
    return store_files, gh_repo_files, code_repo_files, k8s_repo_files


def _kustomize_store_kinds(
    facts: Facts, repositories: Sequence[str]
) -> dict[str, list[tuple[str, tuple[str, ...]]]]:
    """By kind of store entry: each kustomization that may add a reference to one, with why.

    A kustomization not read in full (a patch, a remote base, a resource not followed) may add an
    ExternalSecret, but only through a store its repository can reach: the kinds of the stores the
    repository's own files define or already reference (the audit of #57, 2026-11-30). A
    repository that names no store adds none. A store whose provider keylineage does not read yet
    may hold any kind.
    """
    roots = frozenset(repositories)
    kinds: dict[str, set[str]] = defaultdict(set)
    for store in facts.stores:
        kinds[store.repository] |= STORE_PROVIDERS.get(store.provider, _CLOUD_STORES)
    for edge, found in facts.edges.items():
        target = facts.nodes.get(edge.dst)
        if target is not None and target.kind in _CLOUD_STORES:
            for evidence in found:
                kinds[repository_of(evidence.file, roots)].add(target.kind)
    risks: dict[str, list[tuple[str, tuple[str, ...]]]] = defaultdict(list)
    for unit, (krel, reasons, store_risk) in sorted(facts.kustomize_uncertain.items()):
        if store_risk:
            for kind in sorted(kinds.get(repository_of(posixpath.join(unit, "_"), roots), ())):
                risks[kind].append((krel, reasons))
    return risks


def _downgrade_for_kustomize(
    facts: Facts, gaps: list[dict[str, Any]], repositories: Sequence[str] = ()
) -> list[dict[str, Any]]:
    """Downgrade dead/ambiguous gaps in uncertain Kustomize units to `kustomization-not-applied`."""
    if not facts.kustomize_uncertain:
        return gaps
    store_risks = _kustomize_store_kinds(facts, repositories)
    updated: list[dict[str, Any]] = []
    for gap in gaps:
        kind = gap.get("kind")
        node = facts.nodes.get(str(gap.get("node", "")))
        if kind in ("no-consumer-read", "no-source-read"):
            unit = dict(node.attrs).get("unit", "") if node is not None else ""
            if unit in facts.kustomize_uncertain:
                krel, reasons, _ = facts.kustomize_uncertain[unit]
                prior = str(gap.get("detail", ""))
                why = f"not settled because {krel} ({', '.join(reasons)})"
                updated.append(
                    dict(gap)
                    | {
                        "kind": "kustomization-not-applied",
                        "was": str(kind),
                        "kustomization": krel,
                        "reasons": list(reasons),
                        "detail": bounded(f"{prior}; {why}" if prior else why),
                    }
                )
                continue
        elif kind == "no-reference-read" and node is not None and store_risks.get(node.kind):
            risks = store_risks[node.kind]
            krel, reasons = risks[0]
            more = f" and {len(risks) - 1} more" if len(risks) > 1 else ""
            prior = str(gap.get("detail", ""))
            why = f"not called dead because {krel}{more} ({', '.join(reasons)})"
            updated.append(
                dict(gap)
                | {
                    "kind": "kustomization-not-applied",
                    "was": "no-reference-read",
                    "kustomization": krel,
                    "reasons": list(reasons),
                    "detail": bounded(f"{prior}; {why}" if prior else why),
                }
            )
            continue
        updated.append(gap)
    return updated


def _downgrade_for_unread(
    facts: Facts, gaps: list[dict[str, Any]], repositories: Sequence[str]
) -> list[dict[str, Any]]:
    """Downgrade dead-candidate gaps to `file-not-read` (`Not known`) when an unread file in their scope may reference them."""
    store_files, gh_repo_files, code_repo_files, k8s_repo_files = _unread_scopes(
        facts.notes, repositories
    )
    if not (store_files or gh_repo_files or code_repo_files or k8s_repo_files):
        return gaps
    repos = frozenset(repositories)
    updated: list[dict[str, Any]] = []
    for gap in gaps:
        kind = gap.get("kind")
        files: list[str] = []
        if kind == "no-reference-read":
            node = facts.nodes[str(gap.get("node", ""))]
            if node.kind == "github-actions-secret":
                repo = dict(node.attrs).get("repository", ".")
                files = sorted(
                    gh_repo_files.get(repo, set()) | store_files.get("github-actions-secret", set())
                )
            else:
                files = sorted(store_files.get(node.kind, set()))
        elif kind == "bound-not-named":
            target_repos = gap.get("code") or (gap.get("repository", "."),)
            files = sorted({f for r in target_repos for f in code_repo_files.get(str(r), ())})
        elif kind == "no-consumer-read":
            consumer = facts.nodes.get(str(gap.get("node", "")))
            unit = dict(consumer.attrs).get("unit", "") if consumer is not None else ""
            repo = repository_of(posixpath.join(unit, "_"), repos)
            files = sorted(k8s_repo_files.get(repo, ()))
        if files:
            shown = ", ".join(files[:3]) + (f" (+{len(files) - 3} more)" if len(files) > 3 else "")
            prior = str(gap.get("detail", ""))
            detail = (
                f"{prior}; not called dead because {shown} could not be read in full"
                if prior
                else f"not called dead because {shown} could not be read in full"
            )
            updated.append(
                dict(gap)
                | {
                    "kind": "file-not-read",
                    "was": str(kind),
                    "files": files[:10],
                    "detail": bounded(detail),
                }
            )
        else:
            updated.append(gap)
    return updated


def _said_of_reads(same_key: dict[str, Any]) -> dict[str, Any]:
    """A statement of reads as the graph keeps it: its file, and each read with the entry it was said of, in one order."""
    reads: list[dict[str, Any]] = [
        {
            "entry": _told(read["entry"]),
            "read": _told(read["read"]),
            "same": read["same"] is True,
            "line": read["line"],
        }
        for read in same_key["reads"]
    ]
    return {
        "file": _told(same_key.get("file")),
        "reads": sorted(reads, key=lambda read: (read["entry"], read["read"])),
    }


def link(
    facts: Facts,
    files_read: int,
    repositories: Sequence[str] = (),
    probes: Sequence[dict[str, Any]] = (),
    avp_backend: str = "",
    deploys: Sequence[tuple[str, str]] = (),
    copies: dict[str, Any] | None = None,
    non_secrets: Sequence[str] = (),
    addresses: Sequence[tuple[str, str]] = (),
    same_key: dict[str, Any] | None = None,
    serves: Sequence[tuple[str, str, str]] = (),
    probe_for: Sequence[tuple[str, int]] = (),
    renders: Sequence[tuple[str, str]] = (),
) -> dict[str, Any]:
    """The finished graph as a plain document, sorted so that the same tree gives the same bytes.

    `probe_for` states which of several probes of a kind holds the references read under a
    directory: (directory, the probe's place in `probes`). The graph keeps it, each probe by its
    scope.

    `avp_backend` and `deploys` are what the operator stated, not what was read. The document
    keeps them under `stated`, so a saved graph says what it was told. So it keeps `same_key`,
    what a person said of a read that may hold an entry's key (`samekey.py`): the linker joins
    nothing by it.

    Args:
        facts: The facts the readers collected from the tree.
        files_read: How many files were read, for the summary.
        repositories: The repositories read, by name.
        probes: The probe records, as read.
        avp_backend: The store the operator stated argocd-vault-plugin placeholders read from; empty when not stated.
        deploys: The (directory, repository) pairs the operator stated.
        copies: The statement of copies, or None.
        non_secrets: Store entry or environment names the operator stated are configuration.
        addresses: The (directory, repository) pairs the operator stated a directory is.
        same_key: What a person said of reads that may hold an entry's key, or None.
        serves: The (host, base, repository) triples the operator stated serve an API.
        probe_for: The (directory, probe position) pairs stating which of several probes holds a directory's references.
        renders: The (chart, SHA-256) pairs of the Helm renders the operator gave.

    Returns:
        The graph as a plain document, sorted so that the same tree gives the same bytes.
    """
    # The same graph whatever the order the probes were given in (the second audit, contracts): by kind, then file.
    order = sorted(
        range(len(probes)),
        key=lambda at: (
            str(probes[at].get("kind", "")),
            str(probes[at].get("file", "")),
            json.dumps(probes[at], sort_keys=True, default=str),
        ),
    )
    probes = [probes[at] for at in order]
    # A statement names its probe by its place as given: the same probe, now it has another.
    probe_for = [(directory, order.index(at)) for directory, at in probe_for]
    _resolve_remote_refs(facts)
    _resolve_rust_calls(facts)
    crossfile.resolve(facts)
    _resolve_received(facts)
    _organisation_secrets(facts, probes, repositories, dict(addresses))
    _drop_repeated_mentions(facts)
    _part_of(facts)
    gaps: list[dict[str, Any]] = list(_gaps(facts))
    gaps += _bind_env(facts, repositories, deploys)
    gaps += _retired(facts)
    gaps += _keys_in_files(facts)
    for probe in probes:
        if probe.get("kind") == "vault-audit":
            _apply_vault_audit(facts, probe, probes)
        elif probe.get("kind") == "aws-secret-reads":
            _apply_aws_reads(facts, probe, probes)
    several = {
        kind: [at for at, probe in enumerate(probes) if probe.get("kind") == kind]
        for kind in SEVERAL
    }
    for at, probe in enumerate(probes):
        group = several.get(str(probe.get("kind")), [])
        if len(group) > 1:
            if at == group[0]:
                gaps += _apply_several(
                    facts,
                    str(probe.get("kind")),
                    [probes[member] for member in group],
                    [(directory, group.index(of)) for directory, of in probe_for if of in group],
                    lambda one, mine: (
                        _apply_aws(facts, one, True, mine)
                        if one.get("kind") == "aws-secrets"
                        else _apply_vault(facts, one, avp_backend, vault_scope(one), mine)
                    ),
                )
        elif probe.get("kind") == "vault-kv":
            gaps += _apply_vault(facts, probe, avp_backend)
        elif probe.get("kind") == "github-actions-secrets":
            gaps += _apply_github(facts, probe, repositories, dict(addresses))
        elif probe.get("kind") == "aws-secrets":
            gaps += _apply_aws(facts, probe)
        elif probe.get("kind") == "azure-keyvault":
            gaps += _apply_azure(facts, probe)
        elif probe.get("kind") == "azure-entra":
            gaps += _apply_azure_entra(facts, probe)
        elif probe.get("kind") == "gcp-secrets":
            gaps += _apply_gcp(facts, probe)
    gaps += _apply_databricks(
        facts, [probe for probe in probes if probe.get("kind") == "databricks-secret-scopes"]
    )
    gaps += _organisation_unnamed(facts)
    # Before the tagging, which must know what is a copy of a credential; its gaps keep their place below.
    copy_gaps = _copies(facts, probes, copies)
    _mark_non_secrets(facts, non_secrets)
    gaps += _workflow_env_unused(facts)
    gaps += [
        {
            "kind": "read-not-used",
            "node": nid,
            "name": ename,
            "repository": repo,
            "file": rel,
            "line": lineno,
            "detail": detail,
        }
        for nid, ename, repo, rel, lineno, detail in deadcode.resolve(facts)
    ]
    gaps += copy_gaps
    gaps += serving.join(facts, serves)
    gaps = _downgrade_for_kustomize(facts, gaps, repositories)
    gaps = _downgrade_for_unread(facts, gaps, repositories)

    # A scope or a mount is kept even when nothing points at it: that it exists is what the probe found.
    used = {edge.src for edge in facts.edges} | {edge.dst for edge in facts.edges}
    used |= {
        node.id
        for node in facts.nodes.values()
        if node.kind
        in (
            "databricks-scope",
            "vault-mount",
            "github-store",
            "aws-store",
            "azure-vault",
            "gcp-store",
        )
    }
    return {
        MARKER_KEY: "graph",
        "schema": SCHEMA,
        "view": "operator",
        "files": {"read": files_read},
        "repositories": sorted(repositories),
        "stated": {
            "avp_backend": avp_backend,
            "deploys": [
                {"directory": directory, "code": code} for directory, code in sorted(deploys)
            ],
        }
        | ({"copies": _told(copies.get("file"))} if copies else {})
        | ({"same_key": _said_of_reads(same_key)} if same_key else {})
        | (
            {
                "serves": [
                    {"host": host, "base": base, "repository": code}
                    for host, base, code in sorted(serves)
                ]
            }
            if serves
            else {}
        )
        | (
            {"rendered": [{"chart": chart, "sha256": digest} for chart, digest in renders]}
            if renders
            else {}
        )
        | (
            {
                "addresses": [
                    {"directory": directory, "address": address}
                    for directory, address in sorted(addresses)
                ]
            }
            if addresses
            else {}
        )
        | (
            {
                "probe_for": sorted(
                    (
                        {"directory": directory, "probe": probe_scope(probes[at])}
                        for directory, at in probe_for
                    ),
                    key=lambda item: (item["directory"], item["probe"]),
                )
            }
            if probe_for
            else {}
        ),
        "probes": [
            {
                "kind": _told(probe.get("kind")),
                "file": _told(probe.get("file")),
                "of": _told(
                    # A record of reads names its profile and days first, and the account they reached after.
                    (
                        probe.get("days")
                        and f"profile {probe.get('profile')}, {probe.get('days')} days"
                        + (f", account {probe.get('account')}" if probe.get("account") else "")
                    )
                    or probe.get("server")
                    or probe.get("workspace")
                    or probe.get("host")
                    or (probe.get("account") and f"account {probe.get('account')}")
                    or (probe.get("subscription") and f"subscription {probe.get('subscription')}")
                    or (probe.get("project") and f"project {probe.get('project')}")
                    or (probe.get("log") and f"log {probe.get('log')}")
                ),
                "as": _told(probe.get("as")),
                "finished_at": _told(probe.get("finished_at")),
                "complete": probe.get("complete") is True,
            }
            for probe in probes
        ],
        "nodes": [
            {"id": node.id, "kind": node.kind, "attrs": dict(node.attrs)}
            for node in sorted(facts.nodes.values())
            if node.id in used
        ],
        "edges": [
            {
                "src": edge.src,
                "dst": edge.dst,
                "kind": edge.kind,
                "name": edge.name,
                "attrs": dict(edge.attrs),
                "evidence": [
                    {"file": e.file, "line": e.line, "reader": e.reader, "text": e.text}
                    for e in sorted(facts.edges[edge])
                ],
            }
            for edge in sorted(facts.edges)
        ],
        "gaps": gaps,
        "unresolved": [
            {
                "file": u.file,
                "line": u.line,
                "reader": u.reader,
                "reason": u.reason,
                "text": u.text,
                "candidates": list(u.candidates),
            }
            for u in sorted(facts.unresolved)
        ],
        "notes": [
            {"file": n.file, "kind": n.kind, "detail": n.detail} for n in sorted(facts.notes)
        ],
    }
