"""Kubernetes manifests: which workload reads which Secret, and what fills that Secret.

What fills a Secret: a value written in its own manifest, an argocd-vault-plugin placeholder, an
External Secrets Operator `ExternalSecret`, or a Sealed Secrets `SealedSecret`. The last is read
by the controller's own rule (`pkg/apis/sealedsecrets/v1alpha1`, `unseal`, v0.41.2, read
2026-11-30): the Secret it makes has the `SealedSecret`'s own name and namespace, whatever its
template says; its keys are those of `encryptedData`, and those of `template.data`, which the
controller renders from them; a key whose template value is null is removed; and the deprecated
`data` field holds a whole Secret, whose keys cannot be seen. An encrypted value is never read:
only its key name.

The YAML is composed to nodes, never constructed to objects, so every finding has its line and
no value is turned into a Python object. Lookups follow known key paths only; nothing walks the
whole tree, so an alias-heavy file costs no more than its size. A name reaches a node id only
when it is plain; anything templated is listed as unresolved, though a workload or ExternalSecret
whose own name is templated still reads what its references name, under an object with no name.

What fills a Secret includes the Vault Secrets Operator's `VaultStaticSecret`, `VaultDynamicSecret`
and `VaultPKISecret` (`secrets.hashicorp.com/`), read by the operator's own types and controllers
(v1.6.2, read 2026-11-30): each writes the Secret `destination.name` in its own namespace, from
`mount` and `path` (a KV secret, `kv-v1` or `kv-v2`, or a dynamic secret's path), or from
`mount/[issuer/REF/]issue/ROLE` for a certificate. The Secret's keys are whatever Vault returns,
or what a transformation makes of them, so the whole Secret is filled.

A Secret manifest's values are never read into the output. A key whose value is written in the
file is recorded by its key name alone.
"""

from __future__ import annotations

import re

import yaml

from ..lines import LineIndex
from ..model import (
    NOT_WRITTEN,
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
    avp,
    bounded,
    file_node,
    is_sops_ciphertext,
    k8s_secret,
    literal_shape,
    vault_mount,
    workload,
)
from . import csi
from .written import AVP_PLACEHOLDER

READER_OBJECT = "k8s.object"
READER_ENV = "k8s.env-secret-key-ref"
READER_ENV_PLACE = "k8s.env-value"
READER_ENV_FROM = "k8s.env-from-secret"
READER_CONFIGMAP = "k8s.configmap"
READER_ENV_CM_KEY = "k8s.env-configmap-key-ref"
READER_ENV_CM_FROM = "k8s.env-from-configmap"
READER_MOUNT = "k8s.secret-volume"
READER_PULL = "k8s.image-pull-secret"
READER_SECRET = "k8s.secret-manifest"  # noqa: S105
READER_AVP = "avp.secret-placeholder"
READER_ES = "eso.external-secret"
READER_STORE = "eso.secret-store"
READER_VSO = "vso.vault-secret"
# An object a kustomization renames: what a plan names it by is not its name in the cluster.
READER_RENAMED = "kustomize.renamed"
READER_SEALED = "sealed-secrets.sealed-secret"
READER_CSI = "csi.secret-provider-class"
READER_CLUSTER_ES = "eso.cluster-external-secret"
READER_UNREAD = "k8s.unread-kind"
# What an unread object's kind, name or Secret is shown as when a template writes it.
TEMPLATED = "(templated)"

MAX_MERGE_DEPTH = 8
_MERGE_TAG = "tag:yaml.org,2002:merge"
_NULL_TAG = "tag:yaml.org,2002:null"
_YAML_SCALAR_TAGS = frozenset(
    {
        "tag:yaml.org,2002:str",
        "tag:yaml.org,2002:int",
        "tag:yaml.org,2002:float",
        "tag:yaml.org,2002:bool",
    }
)

_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9])?")
_KEY = re.compile(r"[A-Za-z0-9._-]{1,253}")
_ENV = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,255}")
_ENV_STRICT = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,255}")
_REMOTE = re.compile(r"[A-Za-z0-9_./@:+=-]{1,512}")
_AVP_BARE = re.compile(r"<(?P<key>[A-Za-z0-9_.-]{1,200})(?:[ \t]*\|[^<>\n]{0,200})?>")
_AVP_PATH = re.compile(r"[A-Za-z0-9_./@:+=-]{1,400}")

_POD_SPEC: dict[str, tuple[str, ...]] = {
    "Pod": ("spec",),
    "Deployment": ("spec", "template", "spec"),
    "StatefulSet": ("spec", "template", "spec"),
    "DaemonSet": ("spec", "template", "spec"),
    "ReplicaSet": ("spec", "template", "spec"),
    "ReplicationController": ("spec", "template", "spec"),
    "Job": ("spec", "template", "spec"),
    "Rollout": ("spec", "template", "spec"),
    "CronJob": ("spec", "jobTemplate", "spec", "template", "spec"),
}

# The Vault Secrets Operator's kinds, and the engine each reads (v1.6.2, `api/v1beta1`).
_VSO_KINDS = {"VaultStaticSecret": "kv", "VaultDynamicSecret": "dynamic", "VaultPKISecret": "pki"}
_KV_TYPES = {"kv-v1": "v1", "kv-v2": "v2"}
# A KV version is an integer (`Version int`). Not `str.isdigit()`, which takes "²" and other scripts' digits.
_KV_VERSION = re.compile(r"[0-9]{1,10}")
_VAULT_PART = re.compile(r"[A-Za-z0-9_.@-]{1,200}(?:/[A-Za-z0-9_.@-]{1,200}){0,31}")
POD_SPEC = _POD_SPEC  # where each workload kind holds its pod spec, for `suggest`

# A file is composed only when it names a kind read here (or a List, which may hold one).
_READ_KIND = re.compile(
    r"kind[\"']?[ \t]*:[ \t]*[\"']?(?:"
    + "|".join(
        sorted(
            [
                *_POD_SPEC,
                "Secret",
                "ExternalSecret",
                "ClusterExternalSecret",
                "SecretStore",
                "ClusterSecretStore",
                *_VSO_KINDS,
                "SealedSecret",
                "SecretProviderClass",
                "List",
            ]
        )
    )
    + r")\b"
    # Or any object that runs containers, whatever its kind: what it reads is recorded, unresolved.
    + r"|\bcontainers[\"']?[ \t]*:"
)
# ConfigMap-only files are composed quietly so Helm-templated ConfigMaps do not emit parse notes.
_CONFIGMAP_KIND = re.compile(r"kind[\"']?[ \t]*:[ \t]*[\"']?ConfigMap\b")
# Where an object of a kind not read here may hold a pod spec: a Knative Service, a KEDA ScaledJob, and others.
_UNREAD_POD_SPEC = (
    ("spec", "template", "spec"),
    ("spec", "jobTemplate", "spec", "template", "spec"),
    ("spec", "jobTargetRef", "template", "spec"),
    ("spec",),
)


# --- YAML nodes ------------------------------------------------------------------------------


def compose(text: str) -> tuple[list[yaml.Node], str]:
    """The documents that compose, and what stopped the reading if something did.

    The pure-Python loader is used on purpose: a document nested too deeply raises
    RecursionError, which is caught here whatever libyaml the C loader was built against.
    It is several times slower than the C loader, so `read` composes only files that name a
    kind it reads.

    Args:
        text: The YAML text.

    Returns:
        The documents parsed, and the reason parsing stopped early, or an empty string when it did not.
    """
    documents: list[yaml.Node] = []
    try:
        for document in yaml.compose_all(text, Loader=yaml.SafeLoader):
            documents.append(document)
    except RecursionError:
        return documents, "yaml-too-deep"
    except (yaml.YAMLError, ValueError):
        return documents, "yaml-error"
    return documents, ""


def child(node: yaml.Node | None, key: str) -> yaml.Node | None:
    """The value under `key` in a mapping, through merge keys (`<<`) when it is not written directly.

    Args:
        node: A YAML node, or None.
        key: The key to look up.

    Returns:
        The value under the key, or None.
    """
    return _child(node, key, 0, set())


def _child(node: yaml.Node | None, key: str, depth: int, seen: set[int]) -> yaml.Node | None:
    if not isinstance(node, yaml.MappingNode) or id(node) in seen:
        return None
    seen.add(id(node))
    found: yaml.Node | None = None
    merges: list[yaml.Node] = []
    for key_node, value_node in node.value:
        if not isinstance(key_node, yaml.ScalarNode):
            continue
        if key_node.tag == _MERGE_TAG:
            merges.append(value_node)
        elif key_node.value == key:
            found = value_node  # a repeated key: the last one wins, as a YAML loader has it
    if found is not None or depth >= MAX_MERGE_DEPTH:
        return found
    for merge in merges:
        for source in merge.value if isinstance(merge, yaml.SequenceNode) else [merge]:
            got = _child(source, key, depth + 1, seen)
            if got is not None:
                return got
    return None


def dig(node: yaml.Node | None, *keys: str) -> yaml.Node | None:
    """Traverse nested YAML mappings in `node` along `keys`, returning `None` if absent.

    Args:
        node: A YAML node, or None.
        *keys: The keys to follow, one level each.

    Returns:
        The value at the end of the keys, or None.
    """
    for key in keys:
        node = child(node, key)
        if node is None:
            return None
    return node


def entries(node: yaml.Node | None) -> list[tuple[str, yaml.Node, yaml.Node]]:
    """A mapping's entries as (key, key node, value node): written keys, then merged ones not overridden.

    Args:
        node: A YAML mapping, or None.

    Returns:
        Each entry as (key, key node, value node): the keys written out first, then merged ones not overridden.
    """
    found: dict[str, tuple[yaml.Node, yaml.Node]] = {}
    _entries(node, 0, set(), found, True)
    return [(key, pair[0], pair[1]) for key, pair in found.items()]


def _entries(
    node: yaml.Node | None,
    depth: int,
    seen: set[int],
    found: dict[str, tuple[yaml.Node, yaml.Node]],
    overwrite: bool,
) -> None:
    if not isinstance(node, yaml.MappingNode) or id(node) in seen:
        return
    seen.add(id(node))
    merges: list[yaml.Node] = []
    for key_node, value_node in node.value:
        if not isinstance(key_node, yaml.ScalarNode):
            continue
        if key_node.tag == _MERGE_TAG:
            merges.append(value_node)
        elif overwrite or key_node.value not in found:
            found[key_node.value] = (key_node, value_node)
    if depth >= MAX_MERGE_DEPTH:
        return
    for merge in merges:
        for source in merge.value if isinstance(merge, yaml.SequenceNode) else [merge]:
            _entries(source, depth + 1, seen, found, False)


def items(node: yaml.Node | None) -> list[yaml.Node]:
    """A sequence's items, each node once: an alias repeated in a list would only repeat its facts.

    Args:
        node: A YAML sequence, or None.

    Returns:
        Each item of the sequence, once.
    """
    if not isinstance(node, yaml.SequenceNode):
        return []
    unique: dict[int, yaml.Node] = {}
    for item in node.value:
        unique.setdefault(id(item), item)
    return list(unique.values())


def scalar(node: yaml.Node | None) -> str:
    """A scalar's text as written, or the empty string when there is none or it is a YAML null.

    Args:
        node: A YAML node, or None.

    Returns:
        The scalar's text as written, or an empty string when there is none or it is a YAML null
        (`null`, `~`), which is not written; a quoted "null" is text.
    """
    if not isinstance(node, yaml.ScalarNode) or node.tag == _NULL_TAG:
        return ""
    return str(node.value)


# --- The reader ------------------------------------------------------------------------------


class _Context:
    def __init__(
        self,
        rel: str,
        unit: str,
        repository: str,
        facts: Facts,
        index: LineIndex,
        namespace: str = "",
        renamed: str = "",
    ) -> None:
        self.rel = rel
        self.unit = unit
        # The namespace a kustomization gives every object of this file in this unit; empty for none.
        self.namespace = namespace
        # What renames this file's objects in this unit, not applied (`namePrefix`); empty for none.
        self.renamed = renamed
        self.repository = repository
        self.facts = facts
        self.index = index

    def line(self, at: yaml.Node) -> int:
        """The node's line, counted as the other readers count: by newline, from its offset.

        YAML also breaks lines at a lone carriage return and at three Unicode separators; using
        its own line count would put one reference on two different lines in two readers.
        """
        return self.index.line_of(at.start_mark.index)

    def evidence(self, at: yaml.Node, reader: str, text: str) -> Evidence:
        return Evidence(self.rel, self.line(at), reader, bounded(text))

    def edge(
        self,
        src: Node,
        dst: Node,
        kind: str,
        name: str,
        edge_attrs: tuple[tuple[str, str], ...],
        evidence: Evidence,
    ) -> None:
        self.facts.edge(
            Edge(self.facts.node(src), self.facts.node(dst), kind, name, edge_attrs), evidence
        )

    def unresolved(self, at: yaml.Node, reader: str, reason: str, text: str) -> None:
        self.facts.unresolved.add(
            Unresolved(self.rel, self.line(at), reader, reason, bounded(text))
        )


def read(
    rel: str,
    text: str,
    unit: str,
    repository: str,
    facts: Facts,
    index: LineIndex,
    namespace: str = "",
    renamed: str = "",
) -> None:
    """Parse Kubernetes/ESO/Argo YAML manifests in `text` and record secret facts.

    Args:
        rel: Repository-relative POSIX file path.
        text: Raw YAML document text.
        unit: Deployment unit identifier scoping Kubernetes `Secret` and workload nodes.
        repository: Repository identifier owning `rel`.
        facts: Shared `Facts` accumulator mutated with discovered nodes, edges, and notes.
        index: Precomputed `LineIndex` for `text`.
        namespace: The namespace a kustomization gives the file's objects in this unit, which
            replaces theirs, as Kustomize does; empty for none.
        renamed: The renames a kustomization sets on the file's objects in this unit, which are not
            applied: each workload and ExternalSecret is recorded as renamed. Empty for none.
    """
    if "apiVersion" not in text:
        return
    has_secret_kind = _READ_KIND.search(text) is not None
    has_configmap = _CONFIGMAP_KIND.search(text) is not None
    if not has_secret_kind and not has_configmap:
        return
    documents, problem = compose(text)
    if problem and has_secret_kind:
        kind = "template-not-parsed" if "{{" in text and problem == "yaml-error" else problem
        facts.notes.add(
            Note(rel, kind, "structure not read past the error; line patterns still apply")
        )
    context = _Context(rel, unit, repository, facts, index, namespace, renamed)
    for document in documents:
        if scalar(child(document, "kind")) == "List":
            for item in items(child(document, "items")):
                _object(context, item)
        else:
            _object(context, document)


def _object(c: _Context, obj: yaml.Node) -> None:
    kind = scalar(child(obj, "kind"))
    api = scalar(child(obj, "apiVersion"))
    if kind == "ConfigMap" and api == "v1":
        _configmap(c, obj)
        return
    is_eso = api.startswith("external-secrets.io/") and kind in (
        "ExternalSecret",
        "SecretStore",
        "ClusterSecretStore",
    )
    is_vso = kind in _VSO_KINDS and api.startswith("secrets.hashicorp.com/")
    is_sealed = kind == "SealedSecret" and api.startswith("bitnami.com/")
    is_csi = kind == "SecretProviderClass" and api.startswith("secrets-store.csi.x-k8s.io/")
    if not (
        kind in _POD_SPEC
        or (kind == "Secret" and api == "v1")
        or is_eso
        or is_vso
        or is_sealed
        or is_csi
    ):
        _unread(c, obj, kind, api)
        return
    metadata = child(obj, "metadata")
    name_node = child(metadata, "name")
    name = scalar(name_node)
    # A workload or ExternalSecret reads what its references name, and those are read even when its own
    # name is templated: the object is recorded without a name, and the plan lists it as not known. For
    # any other kind the name is the object's identity — which Secret it is, which store — so a
    # templated one leaves nothing to record.
    reads = kind in _POD_SPEC or kind == "ExternalSecret"
    if not _NAME.fullmatch(name):
        c.unresolved(name_node or obj, READER_OBJECT, f"{kind} name is templated or missing", name)
        if not reads:
            return
        name = TEMPLATED
    namespace_node = child(metadata, "namespace")
    namespace = scalar(namespace_node)
    if namespace_node is not None and namespace and not _NAME.fullmatch(namespace):
        c.unresolved(namespace_node, READER_OBJECT, f"{kind} namespace is templated", namespace)
        return
    namespace = c.namespace or namespace or NOT_WRITTEN
    if c.renamed and _NAME.fullmatch(name) and (kind in _POD_SPEC or kind == "ExternalSecret"):
        _renamed(c, obj, kind, namespace, name, name_node or obj)
    if kind in _POD_SPEC:
        _workload(c, obj, kind, namespace, name)
    elif kind == "Secret":
        _secret(c, obj, namespace, name)
    elif kind == "ExternalSecret":
        _external_secret(c, obj, namespace, name)
    elif kind in _VSO_KINDS:
        _vso_secret(c, obj, kind, namespace, name)
    elif kind == "SealedSecret":
        _sealed_secret(c, obj, namespace, name)
    elif kind == "SecretProviderClass":
        _provider_class(c, obj, namespace, name)
    else:
        _store(c, obj, kind, namespace, name)


def _renamed(
    c: _Context, obj: yaml.Node, kind: str, namespace: str, name: str, at: yaml.Node
) -> None:
    """A workload or ExternalSecret a kustomization renames: recorded, by its node, as not its name in the cluster.

    An ExternalSecret is told by the Secret it writes, which its edges start from.
    """
    if kind == "ExternalSecret":
        target = scalar(dig(obj, "spec", "target", "name")) or name
        if not _NAME.fullmatch(target):
            return
        node = k8s_secret(c.unit, namespace, target).id
    else:
        node = workload(c.unit, kind, namespace, name).id
    c.facts.unresolved.add(
        Unresolved(
            c.rel,
            c.line(at),
            READER_RENAMED,
            f"read in {bounded(c.unit)}, whose {c.renamed} keylineage does not apply: its name in the cluster is not {name}",
            bounded(name),
            (node,),
        )
    )


def _unread(c: _Context, obj: yaml.Node, kind: str, api: str) -> None:
    """An object of a kind not read here that may read a Secret or make one: recorded as unresolved, never left out."""
    name_node = dig(obj, "metadata", "name")
    name = scalar(name_node)
    if kind == "ClusterExternalSecret" and api.startswith("external-secrets.io/"):
        c.unresolved(
            name_node or obj,
            READER_CLUSTER_ES,
            "a ClusterExternalSecret is not read: which ExternalSecrets it makes, in which namespaces, is not known",
            f"ClusterExternalSecret {name or TEMPLATED}",
        )
        return
    namespace = scalar(dig(obj, "metadata", "namespace"))
    namespace = c.namespace or (namespace if _NAME.fullmatch(namespace) else NOT_WRITTEN)
    spec = next(
        (
            found
            for path in _UNREAD_POD_SPEC
            if isinstance(child(found := dig(obj, *path), "containers"), yaml.SequenceNode)
        ),
        None,
    )
    # A field a template writes is no plain text: it is said to be one, not left empty.
    shown_kind, shown_name = kind or TEMPLATED, name or TEMPLATED
    for at, secret_name in _secrets_named(spec):
        plain = _NAME.fullmatch(secret_name) is not None
        c.facts.unresolved.add(
            Unresolved(
                c.rel,
                c.line(at),
                READER_UNREAD,
                f"a {bounded(shown_kind)} is not a kind keylineage reads, and it runs containers that read a Secret",
                bounded(f"{shown_kind} {shown_name}: Secret {secret_name or TEMPLATED}"),
                (k8s_secret(c.unit, namespace, secret_name).id,) if plain else (),
            )
        )


def _secrets_named(spec: yaml.Node | None) -> list[tuple[yaml.Node, str]]:
    """Each Secret a pod spec names, by where it is named: env, envFrom and volumes."""
    found: list[tuple[yaml.Node, str]] = []
    for group in ("initContainers", "containers"):
        for container in items(child(spec, group)):
            for entry in items(child(container, "env")):
                reference = dig(entry, "valueFrom", "secretKeyRef")
                if reference is not None:
                    found.append((reference, scalar(child(reference, "name"))))
            for entry in items(child(container, "envFrom")):
                reference = child(entry, "secretRef")
                if reference is not None:
                    found.append((reference, scalar(child(reference, "name"))))
    for volume in items(child(spec, "volumes")):
        secret = child(volume, "secret")
        if secret is not None:
            found.append((secret, scalar(child(secret, "secretName"))))
        for source in items(dig(volume, "projected", "sources")):
            projected = child(source, "secret")
            if projected is not None:
                found.append((projected, scalar(child(projected, "name"))))
    return found


def _workload(c: _Context, obj: yaml.Node, kind: str, namespace: str, name: str) -> None:
    spec = dig(obj, *_POD_SPEC[kind])
    if spec is None:
        return
    consumer = workload(c.unit, kind, namespace, name)

    def whole(
        secret_node: yaml.Node | None,
        at: yaml.Node,
        reader: str,
        edge_kind: str,
        edge_name: str,
        edge_attrs: tuple[tuple[str, str], ...],
        shown: str,
    ) -> None:
        secret_name = scalar(secret_node)
        if not _NAME.fullmatch(secret_name):
            c.unresolved(
                secret_node or at, reader, "secret name is templated or missing", secret_name
            )
            return
        c.edge(
            consumer,
            k8s_secret(c.unit, namespace, secret_name),
            edge_kind,
            edge_name,
            edge_attrs,
            c.evidence(secret_node or at, reader, f"{shown} {secret_name}"),
        )

    for group in ("initContainers", "containers"):
        for container in items(child(spec, group)):
            container_name = scalar(child(container, "name"))
            if not _KEY.fullmatch(container_name):
                container_name = ""
            for entry in items(child(container, "env")):
                reference = dig(entry, "valueFrom", "secretKeyRef")
                if reference is None:
                    env_name = scalar(child(entry, "name"))
                    cm_ref = dig(entry, "valueFrom", "configMapKeyRef")
                    if cm_ref is not None:
                        if _ENV_STRICT.fullmatch(env_name):
                            cm_name = scalar(child(cm_ref, "name"))
                            cm_key = scalar(child(cm_ref, "key"))
                            if _NAME.fullmatch(cm_name) and _KEY.fullmatch(cm_key):
                                c.facts.k8s_configmap_refs.append(
                                    (
                                        c.repository,
                                        c.unit,
                                        namespace,
                                        cm_name,
                                        "key",
                                        cm_key,
                                        env_name,
                                        c.evidence(
                                            child(cm_ref, "name") or cm_ref,
                                            READER_ENV_CM_KEY,
                                            f"configMapKeyRef {cm_name}#{cm_key}",
                                        ),
                                    )
                                )
                            else:
                                c.facts.k8s_configmap_refs.append(
                                    (
                                        c.repository,
                                        c.unit,
                                        namespace,
                                        "",
                                        "key",
                                        "",
                                        env_name,
                                        c.evidence(
                                            cm_ref,
                                            READER_ENV_CM_KEY,
                                            f"{env_name}=<handed-in>",
                                        ),
                                    )
                                )
                        continue
                    value_node = child(entry, "value")
                    if (
                        child(entry, "valueFrom") is None
                        and isinstance(value_node, yaml.ScalarNode)
                        and _ENV.fullmatch(env_name)
                        and "{{" not in value_node.value
                        and not is_sops_ciphertext(value_node.value)
                    ):
                        raw = value_node.value
                        how = "handed-in" if "$(" in raw else ("literal" if raw else "empty")
                        c.facts.places.add(
                            Place(
                                c.repository,
                                env_name,
                                how,
                                c.evidence(value_node, READER_ENV_PLACE, f"{env_name}=<{how}>"),
                                literal_shape(raw) if how == "literal" else "",
                            )
                        )
                    continue
                env_name = scalar(child(entry, "name"))
                secret_node = child(reference, "name")
                secret_name, secret_key = scalar(secret_node), scalar(child(reference, "key"))
                if not (
                    _ENV.fullmatch(env_name)
                    and _NAME.fullmatch(secret_name)
                    and _KEY.fullmatch(secret_key)
                ):
                    c.unresolved(
                        reference,
                        READER_ENV,
                        "a name here is templated or missing",
                        f"{env_name} <- {secret_name}#{secret_key}",
                    )
                    c.facts.k8s_secret_uncertain.append(
                        (
                            c.unit,
                            namespace,
                            secret_name if _NAME.fullmatch(secret_name) else "",
                            c.rel,
                        )
                    )
                    continue
                c.edge(
                    consumer,
                    k8s_secret(c.unit, namespace, secret_name, secret_key),
                    "env",
                    env_name,
                    attrs(container=container_name),
                    c.evidence(
                        secret_node or reference,
                        READER_ENV,
                        f"secretKeyRef {secret_name}#{secret_key}",
                    ),
                )
            for entry in items(child(container, "envFrom")):
                reference = child(entry, "secretRef")
                if reference is None:
                    cm_ref = child(entry, "configMapRef")
                    if cm_ref is not None:
                        cm_name = scalar(child(cm_ref, "name"))
                        prefix = scalar(child(entry, "prefix"))
                        if _NAME.fullmatch(cm_name) and (
                            not prefix or _ENV_STRICT.fullmatch(prefix)
                        ):
                            c.facts.k8s_configmap_refs.append(
                                (
                                    c.repository,
                                    c.unit,
                                    namespace,
                                    cm_name,
                                    "from",
                                    "",
                                    prefix,
                                    c.evidence(
                                        child(cm_ref, "name") or cm_ref,
                                        READER_ENV_CM_FROM,
                                        f"configMapRef {cm_name}",
                                    ),
                                )
                            )
                    continue
                prefix = scalar(child(entry, "prefix"))
                if prefix and not _ENV.fullmatch(prefix):
                    c.unresolved(reference, READER_ENV_FROM, "prefix is templated", prefix)
                    continue
                whole(
                    child(reference, "name"),
                    reference,
                    READER_ENV_FROM,
                    "env-from",
                    "",
                    attrs(container=container_name, prefix=prefix),
                    "secretRef",
                )

    for volume in items(child(spec, "volumes")):
        volume_name = scalar(child(volume, "name"))
        if not _KEY.fullmatch(volume_name):
            volume_name = ""
        secret = child(volume, "secret")
        if secret is not None:
            whole(
                child(secret, "secretName"),
                secret,
                READER_MOUNT,
                "mount",
                volume_name,
                (),
                "secretName",
            )
        for source in items(dig(volume, "projected", "sources")):
            projected = child(source, "secret")
            if projected is not None:
                whole(
                    child(projected, "name"),
                    projected,
                    READER_MOUNT,
                    "mount",
                    volume_name,
                    (),
                    "projected secret",
                )

    for pull in items(child(spec, "imagePullSecrets")):
        whole(child(pull, "name"), pull, READER_PULL, "image-pull", "", (), "imagePullSecrets")


def _secret(c: _Context, obj: yaml.Node, namespace: str, name: str) -> None:
    avp_path = scalar(dig(obj, "metadata", "annotations", "avp.kubernetes.io/path"))
    for section in ("data", "stringData"):
        for key, key_node, value_node in entries(child(obj, section)):
            if not _KEY.fullmatch(key):
                c.unresolved(key_node, READER_SECRET, "key is templated", f"{section} key")
                continue
            value = scalar(value_node).strip()
            if not value:
                continue
            target = k8s_secret(c.unit, namespace, name, key)
            inline = AVP_PLACEHOLDER.fullmatch(value)
            bare = _AVP_BARE.fullmatch(value)
            if inline:
                c.edge(
                    target,
                    avp(inline["path"], inline["key"]),
                    "synced-from",
                    "",
                    attrs(version=inline["version"] or ""),
                    c.evidence(value_node, READER_AVP, f"<path:{inline['path']}#{inline['key']}>"),
                )
            elif bare and _AVP_PATH.fullmatch(avp_path):
                c.edge(
                    target,
                    avp(avp_path, bare["key"]),
                    "synced-from",
                    "",
                    (),
                    c.evidence(value_node, READER_AVP, f"<{bare['key']}> under {avp_path}"),
                )
            elif AVP_PLACEHOLDER.search(value):
                # Placeholders inside a larger text (`postgres://u:<path:...#pw>@h`): AVP fills each, so the key is
                # synced from each (the line reader lists each as a mention too; the second audit, L7).
                for found in AVP_PLACEHOLDER.finditer(value):
                    c.edge(
                        target,
                        avp(found["path"], found["key"]),
                        "synced-from",
                        "",
                        attrs(version=found["version"] or "", embedded="yes"),
                        c.evidence(
                            value_node, READER_AVP, f"<path:{found['path']}#{found['key']}>"
                        ),
                    )
            elif avp_path and _AVP_PATH.fullmatch(avp_path) and _AVP_BARE.search(value):
                # Bare placeholders inside a larger text, under the Secret's own path: AVP fills each (L7).
                for found in _AVP_BARE.finditer(value):
                    c.edge(
                        target,
                        avp(avp_path, found["key"]),
                        "synced-from",
                        "",
                        attrs(embedded="yes"),
                        c.evidence(value_node, READER_AVP, f"<{found['key']}> under {avp_path}"),
                    )
            elif avp_path and _AVP_BARE.search(value):
                # The Secret's path is templated (`secret/data/{{ .Values.env }}/app`): which entry fills it is not known (L7).
                c.unresolved(
                    value_node,
                    READER_AVP,
                    "the avp.kubernetes.io/path is templated or not a path",
                    f"{section}.{key}",
                )
            elif "{{" in value and "}}" in value:
                c.unresolved(value_node, READER_SECRET, "value is templated", f"{section}.{key}")
            elif is_sops_ciphertext(value):
                c.edge(
                    target,
                    file_node(c.rel),
                    "sealed-in-file",
                    "",
                    attrs(form="sops"),
                    c.evidence(key_node, READER_SECRET, f"{section}.{key}"),
                )
            else:
                # The value itself is in the repository. Only its key name is recorded.
                c.edge(
                    target,
                    file_node(c.rel),
                    "value-in-file",
                    "",
                    (),
                    c.evidence(key_node, READER_SECRET, f"{section}.{key}"),
                )


def _vso_secret(c: _Context, obj: yaml.Node, kind: str, namespace: str, name: str) -> None:
    """What a Vault Secrets Operator resource fills: the whole of its destination Secret, from Vault."""
    spec = child(obj, "spec")
    engine = _VSO_KINDS[kind]
    destination = dig(spec, "destination", "name")
    target = scalar(destination)
    mount = scalar(child(spec, "mount")).strip("/")
    if engine == "pki":
        role, issuer = scalar(child(spec, "role")), scalar(child(spec, "issuerRef"))
        parts = ("issuer", issuer, "issue", role) if issuer else ("issue", role)
        path = "/".join(parts)
        plain = bool(role) and all(_VAULT_PART.fullmatch(part) for part in parts)
    else:
        path = scalar(child(spec, "path")).strip("/")
        plain = bool(_VAULT_PART.fullmatch(path))
    space = scalar(child(spec, "namespace")).strip("/")
    kv_type = scalar(child(spec, "type"))
    version = scalar(child(spec, "version"))
    if not (
        _NAME.fullmatch(target)
        and _VAULT_PART.fullmatch(mount)
        and plain
        and (not space or _VAULT_PART.fullmatch(space))
        and (engine != "kv" or kv_type in _KV_TYPES)
        and (not version or _KV_VERSION.fullmatch(version))
    ):
        c.unresolved(
            destination or spec or obj,
            READER_VSO,
            "destination, mount, path or type is templated or missing",
            f"{kind} {name}: {mount}/{path} -> {target}",
        )
        return
    edge_attrs = (
        attrs(kv_version=_KV_TYPES[kv_type], namespace=space, version=version)
        if engine == "kv"
        else attrs(engine=engine, namespace=space)
    )
    c.edge(
        k8s_secret(c.unit, namespace, target),
        vault_mount(mount, path),
        "synced-from",
        "",
        edge_attrs,
        c.evidence(child(spec, "mount") or obj, READER_VSO, f"{kind} {name}: [{mount}]{path}"),
    )


def _sealed_secret(c: _Context, obj: yaml.Node, namespace: str, name: str) -> None:
    """What a `SealedSecret` fills: its own Secret's keys, each sealed in this file."""
    spec = child(obj, "spec")
    sealed = entries(child(spec, "encryptedData"))
    whole = child(spec, "data")
    if whole is not None:
        if sealed:
            c.unresolved(
                whole, READER_SEALED, "both data and encryptedData: the controller refuses it", name
            )
        else:
            # The deprecated form: one encrypted Secret, whose keys are inside it.
            c.edge(
                k8s_secret(c.unit, namespace, name),
                file_node(c.rel),
                "sealed-in-file",
                "",
                attrs(form="data"),
                c.evidence(whole, READER_SEALED, "data (a whole Secret, sealed)"),
            )
        return
    template = entries(dig(spec, "template", "data"))
    removed = {key for key, _, value in template if value.tag == _NULL_TAG}
    for key, key_node, _ in sealed:
        if not _KEY.fullmatch(key):
            c.unresolved(key_node, READER_SEALED, "key is templated", "encryptedData key")
        elif key not in removed:
            c.edge(
                k8s_secret(c.unit, namespace, name, key),
                file_node(c.rel),
                "sealed-in-file",
                "",
                (),
                c.evidence(key_node, READER_SEALED, f"encryptedData.{key}"),
            )
    known = {key for key, _, _ in sealed}
    for key, key_node, value_node in template:
        if key in known or key in removed:
            continue  # an encrypted value takes precedence over a template of the same key
        if not _KEY.fullmatch(key):
            c.unresolved(key_node, READER_SEALED, "key is templated", "template.data key")
        elif "{{" in scalar(value_node):
            # Rendered by the controller from the sealed values: filled, and sealed.
            c.edge(
                k8s_secret(c.unit, namespace, name, key),
                file_node(c.rel),
                "sealed-in-file",
                "",
                attrs(form="template"),
                c.evidence(key_node, READER_SEALED, f"template.data.{key}"),
            )
        else:
            # Written out in the file, as a Secret manifest's own value would be. Only its key name is recorded.
            c.edge(
                k8s_secret(c.unit, namespace, name, key),
                file_node(c.rel),
                "value-in-file",
                "",
                (),
                c.evidence(key_node, READER_SEALED, f"template.data.{key}"),
            )


def _provider_class(c: _Context, obj: yaml.Node, namespace: str, name: str) -> None:
    """What a Secrets Store CSI `SecretProviderClass` mounts, and the Secret its `secretObjects` sync."""
    spec = child(obj, "spec")
    provider_node = child(spec, "provider")
    provider = scalar(provider_node)
    if provider not in csi.PROVIDERS:
        reason = (
            "a provider not read here"
            if provider
            else "no provider written: a patch, or a class made elsewhere"
        )
        c.unresolved(provider_node or obj, READER_CSI, reason, f"{name}: {provider}")
        return
    given = {key: (scalar(value), value) for key, _, value in entries(child(spec, "parameters"))}
    key, mounted, problems = csi.read(provider, {key: text for key, (text, _) in given.items()})
    where = given.get(key, ("", provider_node))[1] or obj

    def line(inner: int) -> int:
        # A block scalar's text starts on the line after its indicator.
        block = isinstance(where, yaml.ScalarNode) and where.style in ("|", ">")
        return c.line(where) + (1 + inner if block else 0)

    for problem in problems:
        c.facts.unresolved.add(
            Unresolved(c.rel, line(problem.line), READER_CSI, problem.reason, bounded(problem.text))
        )
    by_file: dict[str, list[csi.Mounted]] = {}
    for one in mounted:
        by_file.setdefault(one.file, []).append(one)
        c.facts.edge(
            Edge(
                c.facts.node(file_node(c.rel)),
                c.facts.node(one.node),
                "csi-object",
                "",
                tuple(sorted((*one.edge_attrs, ("class", name), ("file", one.file)))),
            ),
            Evidence(
                c.rel, line(one.line), READER_CSI, bounded(f"{name}: {one.file} <- {one.node.id}")
            ),
        )
    for synced in items(child(spec, "secretObjects")):
        secret_name = scalar(child(synced, "secretName"))
        if not _NAME.fullmatch(secret_name):
            c.unresolved(synced, READER_CSI, "secretName is templated or missing", secret_name)
            continue
        for entry in items(child(synced, "data")):
            file, secret_key = scalar(child(entry, "objectName")), scalar(child(entry, "key"))
            sources = by_file.get(file, [])
            if len(sources) != 1 or not _KEY.fullmatch(secret_key):
                reason = (
                    "key is templated or missing"
                    if len(sources) == 1
                    else "objectName is a file no object of the class mounts, or more than one"
                )
                c.unresolved(entry, READER_CSI, reason, f"{secret_name}.{secret_key} <- {file}")
                continue
            c.edge(
                k8s_secret(c.unit, namespace, secret_name, secret_key),
                sources[0].node,
                "synced-from",
                "",
                sources[0].edge_attrs,
                c.evidence(entry, READER_CSI, f"{name}: {secret_name}.{secret_key} <- {file}"),
            )


def _external_secret(c: _Context, obj: yaml.Node, namespace: str, name: str) -> None:
    spec = child(obj, "spec")
    target = child(spec, "target")
    target_name = scalar(child(target, "name")) or name
    if not _NAME.fullmatch(target_name):
        c.unresolved(target or obj, READER_ES, "target name is templated", target_name)
        return
    # With a target template the Secret's keys are made by the template, not copied one to one.
    templated_target = child(target, "template") is not None
    default_store = child(spec, "secretStoreRef")

    def remote(entry: yaml.Node, reference: yaml.Node | None, key_in_secret: str) -> None:
        store = dig(entry, "sourceRef", "storeRef") or default_store
        store_name = scalar(child(store, "name"))
        store_kind = scalar(child(store, "kind")) or "SecretStore"
        remote_key = scalar(child(reference, "key"))
        prop = scalar(child(reference, "property"))
        version = scalar(child(reference, "version"))
        if not (
            _NAME.fullmatch(store_name)
            and store_kind in ("SecretStore", "ClusterSecretStore")
            and _REMOTE.fullmatch(remote_key)
            and (not prop or _REMOTE.fullmatch(prop))
            and (not version or _REMOTE.fullmatch(version))
        ):
            c.unresolved(
                reference or entry,
                READER_ES,
                "store or remote key is templated or missing",
                f"{store_kind}/{store_name}: {remote_key}#{prop}",
            )
            return
        at = child(reference, "key") or entry
        shown = f"{remote_key}#{prop}" if prop else remote_key
        c.facts.remote_refs.append(
            RemoteRef(
                repository=c.repository,
                unit=c.unit,
                namespace=namespace,
                store_kind=store_kind,
                store_name=store_name,
                target=c.facts.node(k8s_secret(c.unit, namespace, target_name, key_in_secret)),
                key=remote_key,
                property=prop,
                version=version,
                evidence=c.evidence(at, READER_ES, f"remoteRef {shown}"),
                external_secret=name,
            )
        )

    for entry in items(child(spec, "data")):
        secret_key = scalar(child(entry, "secretKey"))
        if not _KEY.fullmatch(secret_key):
            c.unresolved(entry, READER_ES, "secretKey is templated or missing", secret_key)
            continue
        remote(entry, child(entry, "remoteRef"), "" if templated_target else secret_key)

    for entry in items(child(spec, "dataFrom")):
        extract = child(entry, "extract")
        if extract is not None:
            remote(entry, extract, "")
        elif child(entry, "key") is not None:
            remote(entry, entry, "")  # the v1alpha1 form: the remote key sits on the entry
        else:
            c.unresolved(entry, READER_ES, "dataFrom selects by pattern or generator", "dataFrom")


def _store(c: _Context, obj: yaml.Node, kind: str, namespace: str, name: str) -> None:
    provider_node = dig(obj, "spec", "provider")
    providers = entries(provider_node)
    if len(providers) != 1:
        c.unresolved(provider_node or obj, READER_STORE, "expected exactly one provider", name)
        return
    provider, key_node, settings = providers[0]
    if not _KEY.fullmatch(provider):
        c.unresolved(key_node, READER_STORE, "provider is templated", provider)
        return
    wanted = {
        "vault": ("path", "version", "server", "namespace"),
        "aws": ("service", "region"),
        "azurekv": ("vaultUrl",),
        "gcpsm": ("projectID", "location"),
    }
    params = {key: scalar(child(settings, key)) for key in wanted.get(provider, ())}
    c.facts.stores.append(
        StoreDef(
            repository=c.repository,
            unit=c.unit,
            namespace=NOT_WRITTEN if kind == "ClusterSecretStore" else namespace,
            kind=kind,
            name=name,
            provider=provider,
            params=attrs(**params),
            evidence=c.evidence(key_node, READER_STORE, f"{kind} {name}: {provider}"),
        )
    )


def _configmap(c: _Context, obj: yaml.Node) -> None:
    """Record transient `(how, shape)` metadata for a ConfigMap's `data` keys without storing raw values."""
    metadata = child(obj, "metadata")
    name = scalar(child(metadata, "name"))
    if not _NAME.fullmatch(name):
        return
    namespace_node = child(metadata, "namespace")
    namespace = scalar(namespace_node)
    if namespace_node is not None and namespace and not _NAME.fullmatch(namespace):
        return
    namespace = c.namespace or namespace or NOT_WRITTEN
    avp_path = scalar(dig(metadata, "annotations", "avp.kubernetes.io/path"))
    bucket = c.facts.k8s_configmaps.setdefault((c.unit, namespace, name), {})
    for key, _, value_node in entries(child(obj, "data")):
        if not _KEY.fullmatch(key):
            continue
        if not (isinstance(value_node, yaml.ScalarNode) and value_node.tag in _YAML_SCALAR_TAGS):
            continue
        raw = value_node.value
        if "{{" in raw or "}}" in raw or is_sops_ciphertext(raw):
            continue
        if AVP_PLACEHOLDER.search(raw):
            continue
        if avp_path and _AVP_BARE.search(raw):
            continue
        how = "handed-in" if ("$(" in raw or "${" in raw) else ("literal" if raw else "empty")
        shape = literal_shape(raw) if how == "literal" else ""
        ev = c.evidence(value_node, READER_CONFIGMAP, f"{key}=<{how}>")
        bucket.setdefault(key, set()).add((c.repository, how, shape, ev))


def resolve_configmaps(facts: Facts) -> None:
    """Join Kubernetes ConfigMap transient literal shapes with workload ConfigMap references.

    Resolves `configMapKeyRef` and `envFrom.configMapRef` references against ConfigMaps in the
    same `(unit, namespace, name)` after all manifests have been read, emitting all matching
    `(how, shape)` pairs so conflicting shapes fail safe. Standalone ConfigMap `data` keys are
    emitted as direct places only when no `configMapKeyRef` in that repository targets the same
    env variable and no workload reference in that repository targets that ConfigMap name in
    another `(unit, namespace)`.

    Args:
        facts: The shared `Facts` accumulator populated by all `k8s.read` calls.
    """
    key_ref_envs: set[tuple[str, str]] = set()
    cm_ref_targets: dict[tuple[str, str], set[tuple[str, str]]] = {}
    for ref_repo, unit, namespace, cm_name, kind, _, env_or_prefix, _ in facts.k8s_configmap_refs:
        if kind == "key":
            key_ref_envs.add((ref_repo, env_or_prefix))
        if cm_name:
            cm_ref_targets.setdefault((ref_repo, cm_name), set()).add((unit, namespace))

    for (
        ref_repo,
        unit,
        namespace,
        cm_name,
        kind,
        cm_key,
        env_or_prefix,
        ev,
    ) in facts.k8s_configmap_refs:
        cm_data = facts.k8s_configmaps.get((unit, namespace, cm_name)) if cm_name else None
        if kind == "key":
            env_name = env_or_prefix
            matched = cm_data.get(cm_key) if cm_data else None
            if matched:
                for _, how, shape, _ in matched:
                    facts.places.add(
                        Place(
                            ref_repo,
                            env_name,
                            how,
                            ev,
                            shape if how == "literal" else "",
                        )
                    )
            else:
                facts.places.add(Place(ref_repo, env_name, "handed-in", ev, ""))
        elif kind == "from" and cm_data:
            prefix = env_or_prefix
            for key, matched in cm_data.items():
                env_name = f"{prefix}{key}"
                if not _ENV_STRICT.fullmatch(env_name):
                    continue
                for _, how, shape, _ in matched:
                    facts.places.add(
                        Place(
                            ref_repo,
                            env_name,
                            how,
                            ev,
                            shape if how == "literal" else "",
                        )
                    )

    for (unit, namespace, cm_name), data_map in facts.k8s_configmaps.items():
        for key, matched in data_map.items():
            if not _ENV_STRICT.fullmatch(key):
                continue
            for cm_repo, how, shape, ev in matched:
                if (cm_repo, key) in key_ref_envs:
                    continue
                targeted_locs = cm_ref_targets.get((cm_repo, cm_name))
                if targeted_locs and any(loc != (unit, namespace) for loc in targeted_locs):
                    continue
                facts.places.add(
                    Place(
                        cm_repo,
                        key,
                        how,
                        ev,
                        shape if how == "literal" else "",
                    )
                )
