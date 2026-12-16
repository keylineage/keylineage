"""Bringing a rotated key into the Kubernetes clusters that read it (`rotate plan kubernetes-sync`).

`introduce` writes the new key to a store (Vault, AWS Secrets Manager), but a cluster does not see it
at once. The External Secrets Operator copies it into a Kubernetes Secret only at its next refresh,
and a pod that read the Secret into its environment holds the old value until it restarts. `retire`
must not delete the old key before then. This plan is the step between: it makes no key and writes no
store, so it is a recipe of its own phase, `sync`, run after `introduce` and before `retire`.

In order, and stopping at the first step that fails:

1. Reads, which `rotate check` runs: the kubeconfig has the context; the login may change each
   ExternalSecret and each workload, and list and watch each workload as `rollout status` does
   (`auth can-i`, which asks the cluster); each ExternalSecret is
   Ready, refreshes when asked, writes its Secret (no `creationPolicy: None`) and pins no version;
   each workload replaces all its pods on a restart (no paused Deployment, no `OnDelete`, no
   StatefulSet partition above 0). Then each ExternalSecret's synced version and Ready state are
   kept: what its next refresh changes.
2. For each ExternalSecret: set its `force-sync` annotation to the plan's own value, and wait until
   its synced version or its Ready state is no longer the one kept. Then check it is a new version,
   Ready, with the reason `SecretSynced`. A failed refresh leaves the version as it was and sets
   Ready `False` with its reason; the operator tries again within seconds, so that state is given
   `RETRY_SECONDS` to pass, then the plan stops and shows the reason. A refresh that never comes
   stops it when its wait is over. Either way, before anything is restarted.
3. For each workload, one at a time: `rollout restart`, then wait for `rollout status`. A rollout that
   fails or runs out of time stops the plan, and the old key must not be retired: past its progress
   deadline, the new pods are failing on the new value; refused (`Forbidden`), it was not watched. Nothing is rolled back: the Secret already holds the new value, so pods
   rolled back would read the new value too. The pods of the old template that still run keep the
   old key until a person has looked.

What the operator does is from its documentation (external-secrets.io, "FAQ" and "ExternalSecret")
and its controller's source (`pkg/controllers/externalsecret`, main and `helm-chart-2.15.0`), read
2026-12-04:

- Any change to an ExternalSecret's annotations makes it refresh, because its synced version is
  `<generation>-<hash of its labels and annotations>`. Setting the value it already has changes
  nothing, so the value is the plan's own: `keylineage-` and the time the plan was made. A rerun of
  the same plan sets the same value, sees no refresh, and stops before any restart: make a new plan.
- It does not refresh when asked with `refreshPolicy: CreatedOnce`, nor with the default policy and
  `refreshInterval: 0`. The plan checks for both before changing anything.
- On success it sets the synced version, `refreshTime` and `Ready: True` (`SecretSynced`) in one
  status update; on a failure it sets `Ready: False` and its reason only. The synced version is the
  mark, not `refreshTime`: a periodic refresh that started before the annotation sets a new time
  but the old version, so only a refresh that saw the plan's annotation changes the version.
- The resource is named in full, `externalsecrets.external-secrets.io` (its CRD's group and
  plural), so that another CRD of the kind `ExternalSecret` is never the one asked.
- A `remoteRef` that names a `version` fetches that version again, not the latest (read for Vault).
- With `target.creationPolicy: None` it writes no Secret, yet marks the refresh `SecretSynced`.

A plan that runs to its end proves the operator refreshed each ExternalSecret from its store and wrote
its Secret, not that the value is the new one: no Secret is read. That holds only if `introduce` wrote
to the store, server, namespace and region the SecretStore reads, which the plan's `proves` input says.
A plan of workloads alone, with no ExternalSecret, only restarts: what a plan whose rollout failed did
not reach.

The targets are given (`--external-secret`, `--workload`) or found in a graph (`--credential`): the
ExternalSecrets whose `remoteRef` names a stated copy of the credential, and the workloads that read
the Secrets they make, by `env`, `envFrom` or a volume. A manifest does not say which cluster it is
deployed to, so the context is always given. What the graph shows reading the credential another way
(a Secret filled by the Vault Secrets Operator or the CSI driver, the Vault Agent injector, a Job, a
bare Pod, another ExternalSecret writing the same key) and what the scan could not read in the
manifests it read are listed in the plan as not handled, with why (`from_graph`).
"""

from __future__ import annotations

import posixpath
import re
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from functools import cached_property
from typing import Any

from ..model import NOT_WRITTEN, bounded
from ..readers.k8s import READER_RENAMED as RENAMED
from ..readers.k8s import TEMPLATED
from ..rendered import MARK
from ..walk import Glob, compile_glob
from . import kubectl
from .plan import MAX_STEPS, Plan, PlanError, Step

RECIPE = "kubernetes-sync"
PHASES = ("sync",)
DEFAULT_SYNC_SECONDS = 120
DEFAULT_ROLLOUT_SECONDS = 600
# `REFRESH_POLICY/REFRESH_INTERVAL/CREATION_POLICY/READY`: Ready, refreshed when asked, and writing its Secret.
# `OnChange` refreshes on any change of its annotations; the default, `Periodic`, only with an interval that is not
# zero (a zero duration has no digit but 0). The creation policy `None` writes no Secret.
REFRESHES = r"(?:OnChange/[^/]*|(?:Periodic)?/[^/]*[1-9][^/]*)/(?!None/)[^/]*/True"
# `SYNCED_VERSION/READY/REASON` once a refresh has succeeded.
SYNCED = r"[^/]+/True/SecretSynced"
# How long a refresh that failed is given to succeed at the operator's next try, which comes within seconds.
RETRY_SECONDS = 30
# Why each kind of workload `rollout restart` does not take is left to a person.
NOT_RESTARTED = {
    "Pod": "a bare Pod is not rolled out: delete it so that what made it makes a new one, or make it again",
    "Job": "a Job's pods ran once: its next run reads the new value",
    "CronJob": "each run starts new pods, which read the new value; a run already going holds the old one",
    "ReplicaSet": "restart the Deployment that owns it, or delete its pods",
    "ReplicationController": "delete its pods: `rollout restart` does not take it",
    "Rollout": "an Argo Rollout is restarted with its own plugin (kubectl argo rollouts restart), which a plan never runs",
}
# What fills a Secret from a copy, other than an ExternalSecret, by the reader that found it.
FILLED_ELSEWHERE = {
    "vso.vault-secret": "filled by the Vault Secrets Operator, which refreshes it on its own schedule and restarts only what its rolloutRestartTargets name",
    "csi.secret-provider-class": "synced by the Secrets Store CSI driver, only while a pod mounts it, and anew only when the driver's rotation is on",
}
INJECTED = (
    "vault.agent-inject-annotation",
    "vault.template-secret",
    "vault.template-binding",
    "vault.inline-reference",
)
# The readers of Kubernetes manifests, whose unresolved entries may hide what reads the credential.
MANIFEST_READERS = ("k8s.", "eso.", "vso.", "csi.", "sealed-secrets.", "avp.", "kustomize")
UNREAD_KIND = "k8s.unread-kind"
# At most this many of what the scan could not read are listed in a plan, then a count of the rest.
MAX_UNREAD = 20
# A not-handled line is at most this long: a graph is a file, and names in it may be many or long.
MAX_LINE = 1000
# At most this many ExternalSecrets are named in one line, then a count of the rest.
MAX_NAMES = 5
# Why an object no environment takes in is in no plan: it is listed in every one.
# The first graph schema that lists what a kustomization renames, and applies its `namespace:`.
GRAPH_SCHEMA = (1, 9)
UNPLACED = (
    "states no namespace, and environment {name} has several: map its manifest under "
    "[environments.{name}.namespaces], or state its namespace"
)
NOWHERE = "no environment's paths take in its manifest, so no --env plan has it: add its path to the environment it is deployed to, or plan it with --context"
# The files a manifest may be: what the scan could not read in full in one of these is listed.
MANIFEST_FILES = (".yaml", ".yml", ".json", ".tpl")
_SECRET_ID = re.compile(r"k8s-secret:.*:([^:/]+)/([^:/#]+)(?:#.*)?")

# An environment's name, as a workspace declares it; a plan's hash, which a plan that runs after it names.
ENVIRONMENT = r"[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?"
PLAN_HASH = r"[0-9a-f]{64}"
_WORKLOAD = re.compile(r"(?i)(deployment|statefulset|daemonset)/(.+)")


def workload_of(spec: str) -> str:
    """A workload as `--workload` names it (`deployment/api`), as the plan names it (`Deployment/api`).

    Args:
        spec: `KIND/NAME`, the kind being deployment, statefulset or daemonset.

    Returns:
        `Kind/name`, the kind as Kubernetes writes it.
    """
    found = _WORKLOAD.fullmatch(spec)
    if found is None:
        raise PlanError(
            f"--workload {bounded(spec)}: name it KIND/NAME, the kind deployment, statefulset or daemonset"
        )
    kind = next(k for k in kubectl.WORKLOADS if k.lower() == found[1].lower())
    return f"{kind}/{found[2]}"


def _seconds(value: int, what: str) -> int:
    if isinstance(value, bool) or not 1 <= value <= 3600:
        raise PlanError(f"{what} is a number of seconds from 1 to 3600")
    return value


def plan(
    context: str,
    namespace: str,
    external_secrets: Sequence[str],
    workloads: Sequence[str] = (),
    force_sync: str = "",
    phase: str = "sync",
    not_handled: Sequence[str] = (),
    credential: str = "",
    sync_seconds: int = DEFAULT_SYNC_SECONDS,
    rollout_seconds: int = DEFAULT_ROLLOUT_SECONDS,
    env: str = "",
    after: str = "",
    shared: Sequence[str] = (),
    folded: Sequence[str] = (),
) -> Plan:
    """Build a plan that refreshes ExternalSecrets, then restarts the workloads that read their Secrets.

    Args:
        context: The kubeconfig context every command names.
        namespace: The namespace every command names.
        external_secrets: The ExternalSecrets to refresh, by name.
        workloads: The workloads to restart, as `Kind/name` (`workload_of`).
        force_sync: The value the plan writes to each ExternalSecret's `force-sync` annotation.
        phase: The phase: `sync`, the only one.
        not_handled: What reads the credential another way, with why: kept in the plan, to be read before it is approved.
        credential: The credential's label, when the targets were found in a graph.
        sync_seconds: How long to wait for each refresh.
        rollout_seconds: How long to wait for each rollout.
        env: The environment the plan is for, as a workspace declares it; "" for a plan by its context.
        after: The hash of the plan this one runs after: `rotate apply` refuses it until that one has run.
        shared: What another environment's plan has too, each on a line: sealed with the plan.
        folded: Each kustomization taken as a base of the one taking it in, by a glob environments
            both name (`folds`), each on a line: sealed with the plan.

    Returns:
        The plan, ready to print, check or run.
    """
    if phase not in PHASES:
        raise PlanError(f"phase must be one of {', '.join(PHASES)}")
    if not re.fullmatch(kubectl.CONTEXT, context):
        raise PlanError(
            "context must be the name of a context in your kubeconfig (kubectl config get-contexts): "
            "manifests do not say which cluster they are deployed to, so every plan names one"
        )
    if not re.fullmatch(kubectl.NAMESPACE, namespace):
        raise PlanError("namespace must be the name of a Kubernetes namespace")
    if not re.fullmatch(kubectl.FORCE_SYNC, force_sync):
        raise PlanError("force-sync must be keylineage-YYYYMMDDTHHMMSSZ, the time the plan is made")
    if env and not re.fullmatch(ENVIRONMENT, env):
        raise PlanError(f"{bounded(env)} is not an environment's name")
    if after and not (env and re.fullmatch(PLAN_HASH, after)):
        raise PlanError(
            "a plan runs after another by its hash, and only in a plan of an environment"
        )
    sync_seconds = _seconds(sync_seconds, "sync-timeout")
    rollout_seconds = _seconds(rollout_seconds, "rollout-timeout")
    secrets = list(dict.fromkeys(external_secrets))
    restarted = list(dict.fromkeys(workloads))
    if not secrets and not restarted:
        raise PlanError(
            "name the ExternalSecrets to refresh (--external-secret NAME), or find them in a graph (--credential LABEL --graph FILE)"
        )
    bad = [n for n in secrets if not re.fullmatch(kubectl.NAME, n)] + [
        w
        for w in restarted
        if w.split("/", 1)[0] not in kubectl.WORKLOADS
        or not re.fullmatch(kubectl.NAME, w.partition("/")[2])
    ]
    if bad:
        raise PlanError(f"{bounded(bad[0])} is not the name of an object this plan changes")
    count = 1 + 7 * len(secrets) + 6 * len(restarted)
    if count > MAX_STEPS:
        raise PlanError(
            f"{_count(len(secrets), 'ExternalSecret', 'ExternalSecrets')} and {_count(len(restarted), 'workload', 'workloads')} "
            f"make {count} steps, more than {MAX_STEPS}: "
            "make one plan for some of them, then another"
        )
    where = f"{context}/{namespace}"
    inputs = {
        "context": context,
        "namespace": namespace,
        "external_secrets": ", ".join(secrets) or "none",
        "workloads": ", ".join(restarted) or "none",
        "force_sync": force_sync,
    }
    # Each on a line of its own, in the order found: read before the plan is approved, and sealed with it.
    # Numbered wide enough that sorting the inputs keeps that order.
    width = max(2, len(str(len(not_handled))))
    inputs |= {f"not_handled_{n:0{width}}": line for n, line in enumerate(not_handled, 1)} or {
        "not_handled": "none"
    }
    if credential:
        inputs["credential"] = credential
    # Only in a plan of an environment: a plan by its context keeps its inputs, and its hash.
    if env:
        inputs["env"] = env
    if after:
        inputs["after"] = after
    # Only when another environment takes in some of the same objects: every other plan keeps its hash.
    width = max(2, len(str(len(shared))))
    inputs |= {f"shared_{n:0{width}}": line for n, line in enumerate(shared, 1)}
    # Only where a glob both name folds a base into what takes it in: every other plan keeps its hash.
    width = max(2, len(str(len(folded))))
    inputs |= {f"folded_{n:0{width}}": line for n, line in enumerate(folded, 1)}
    inputs["proves"] = (
        "that each ExternalSecret was refreshed from its store and wrote its Secret, not that the value is the new one: "
        "run it only after introduce wrote the new key to the store, server, namespace and region each SecretStore reads"
        if secrets
        else "nothing of a refresh: it only restarts. Run it only once a refresh has written the new key"
    )
    reads: list[Step] = [
        Step(
            id="context",
            says=f"Check that your kubeconfig has the context {context}: every command names it, never the one selected",
            effect="read",
            pipeline=(kubectl.has_context(context),),
            expect=context,
        )
    ]
    changes: list[Step] = []
    for number, name in enumerate(secrets, 1):

        def get(path: str, name: str = name) -> tuple[tuple[str, ...], ...]:
            return (kubectl.field(context, namespace, kubectl.EXTERNAL_SECRET, name, path),)

        reads += [
            Step(
                id=f"may-sync-{number}",
                says=f"Check that this login may annotate the ExternalSecret {name} in {where}",
                effect="read",
                pipeline=(kubectl.can_patch(context, namespace, kubectl.EXTERNAL_SECRET, name),),
                expect="yes",
            ),
            Step(
                id=f"refreshes-{number}",
                says=f"Check that {name} is Ready, refreshes when asked and writes its Secret: no refreshPolicy CreatedOnce, no refreshInterval 0, no creationPolicy None",
                effect="read",
                pipeline=get(kubectl.SYNC_STATE),
                matches=REFRESHES,
            ),
            Step(
                id=f"not-pinned-{number}",
                says=f"Check that {name} pins no version of the store's secret: a pinned one would bring the old value again",
                effect="read",
                pipeline=get(kubectl.PINNED),
                expect="",
            ),
            Step(
                id=f"synced-before-{number}",
                says=f"Keep the version {name} last synced, and its Ready state: its next refresh changes them",
                effect="read",
                pipeline=get(kubectl.SYNCED),
                capture=f"synced_{number}",
            ),
        ]
        changes += [
            Step(
                id=f"sync-{number}",
                says=f"Ask the operator to refresh {name} now, from the store: set its force-sync annotation to {force_sync}",
                effect="write",
                pipeline=(kubectl.force_sync(context, namespace, name, force_sync),),
            ),
            Step(
                id=f"synced-{number}",
                says=f"Wait up to {sync_seconds} seconds for the refresh of {name}: its synced version, or its Ready state, changes",
                effect="read",
                pipeline=get(kubectl.SYNCED),
                differs=f"synced_{number}",
                waits=sync_seconds,
            ),
            Step(
                id=f"ready-{number}",
                says=f"Check, for up to {min(RETRY_SECONDS, sync_seconds)} seconds, that the refresh of {name} succeeded: a new version, Ready, SecretSynced",
                effect="read",
                pipeline=get(kubectl.SYNCED),
                differs=f"synced_{number}",
                matches=SYNCED,
                waits=min(RETRY_SECONDS, sync_seconds),
            ),
        ]
    # Without a refresh in the plan, a restart brings no value it can call new.
    value = "the new value" if secrets else "the Secret as it is now"
    for number, spec in enumerate(restarted, 1):
        kind, name = spec.split("/", 1)
        word, resource = kubectl.WORKLOADS[kind]
        state, pattern, why = {
            "Deployment": (
                kubectl.PAUSED,
                "(?:false)?",
                "is not paused: a paused one is not restarted",
            ),
            "StatefulSet": (
                kubectl.STATEFUL,
                "(?:RollingUpdate)?/0?",
                "replaces all its pods when restarted: its update strategy is RollingUpdate, with no partition above 0",
            ),
            "DaemonSet": (
                kubectl.STRATEGY,
                "(?:RollingUpdate)?",
                "replaces its pods when restarted: its update strategy is RollingUpdate",
            ),
        }[kind]
        reads += [
            Step(
                id=f"may-restart-{number}",
                says=f"Check that this login may restart the {kind} {name} in {where}",
                effect="read",
                pipeline=(kubectl.can_patch(context, namespace, resource, name),),
                expect="yes",
            ),
        ]
        # `rollout status` lists and watches the workload: a login without them is refused after the restart.
        reads += [
            Step(
                id=f"may-{verb}-{number}",
                says=f"Check that this login may {verb} the {kind} {name} in {where}, as waiting for its rollout does",
                effect="read",
                pipeline=(kubectl.can_watch(context, namespace, verb, resource, name),),
                expect="yes",
            )
            for verb in ("list", "watch")
        ]
        reads += [
            Step(
                id=f"restartable-{number}",
                says=f"Check that the {kind} {name} {why}",
                effect="read",
                pipeline=(kubectl.field(context, namespace, word, name, state),),
                matches=pattern,
            ),
        ]
        changes += [
            Step(
                id=f"restart-{number}",
                says=f"Restart the {kind} {name}: its new pods read the Secret as it is now",
                effect="write",
                pipeline=(kubectl.restart(context, namespace, kind, name),),
            ),
            Step(
                id=f"rolled-out-{number}",
                says=f"Wait up to {rollout_seconds} seconds for {kind} {name} to run on {value}. If this fails, do not retire the old key: check the rollout by hand",
                effect="read",
                pipeline=(kubectl.rollout_status(context, namespace, kind, name),),
                waits=rollout_seconds,
            ),
        ]
    return Plan(RECIPE, phase, tuple(sorted(inputs.items())), tuple(reads + changes))


def _forms(entry: str) -> set[str]:
    """The ids one store entry has in a graph: a Vault secret named by mount and key is also named by its path."""
    found = re.fullmatch(r"vault:\[([^\]]+)\]([^#]+)(#.*)?", entry)
    if found is None:
        return {entry}
    mount, key, field = found[1].strip("/"), found[2].strip("/"), found[3] or ""
    return {entry, f"vault:{mount}/data/{key}{field}", f"vault:{mount}/{key}{field}"}


def _remote(entry: str) -> tuple[str, str]:
    """A store entry as an ExternalSecret's remoteRef names it, whatever its store: its key, and its field."""
    found = re.fullmatch(r"[a-z0-9-]+:(?:\[[^\]]+\])?([^#]+)(?:#(.*))?", entry)
    return (found[1].strip("/"), found[2] or "") if found else ("", "")


def _may_copy(attrs: dict[str, Any], copies: set[str]) -> bool:
    """Whether a remote key whose store the scan did not find has the key, and field, of a copy of the credential."""
    key, field = str(attrs.get("key", "")).strip("/"), str(attrs.get("property", ""))
    for copy_key, copy_field in map(_remote, copies):
        same = bool(key and copy_key) and (
            key == copy_key or copy_key.endswith(f"/{key}") or key.endswith(f"/{copy_key}")
        )
        if same and (not field or not copy_field or field == copy_field):
            return True
    return False


def _named(edge: dict[str, Any]) -> list[str]:
    """The ExternalSecrets an edge says fill its Secret key, comma-separated in the graph.

    An ExternalSecret whose own name a template writes is no name a plan may use: it is left out.
    """
    written = str((edge.get("attrs") or {}).get("external_secret", ""))
    return [bounded(name) for name in written.split(",") if name and name != TEMPLATED]


def _unnamed(edge: dict[str, Any]) -> bool:
    """Whether an edge names an ExternalSecret a template writes: the object is there, but a plan may not name it."""
    written = str((edge.get("attrs") or {}).get("external_secret", ""))
    return TEMPLATED in written.split(",")


def _where(edge: dict[str, Any]) -> str:
    evidence = edge.get("evidence") or [{}]
    return bounded(f"{evidence[0].get('file', '?')}:{evidence[0].get('line', '?')}")


def _overlaps(key: str, keys: set[str]) -> bool:
    """Whether a Secret's key, or the whole Secret (`""`), is among the keys written."""
    return not key or "" in keys or key in keys


@dataclass(frozen=True)
class Scope:
    """One plan's environment, as it finds its objects in a graph: its manifests' globs, its renders' digests.

    `digests` are the first `SHOWN` hex digits of each render's SHA-256, as an evidence place gives them.
    `paths` are every glob of the environment's. For an environment of several namespaces, `own` are the
    globs `[environments.NAME.namespaces]` gives this plan's namespace and `siblings`
    those of the environment's other namespaces: a manifest that states no namespace is this plan's
    only when `own` takes it in.
    """

    name: str
    paths: tuple[str, ...]
    digests: frozenset[str] = frozenset()
    own: tuple[str, ...] = ()
    siblings: tuple[str, ...] = ()
    several: bool = False

    @cached_property
    def _globs(self) -> tuple[list[Glob], ...]:
        # Compiled once: a plan asks of every edge, for its environment and every other.
        return tuple(
            [compile_glob(glob) for glob in globs]
            for globs in (self.paths, self.own, self.siblings)
        )

    def takes(self, unit: str, files: Sequence[str], which: int = 0) -> bool:
        """Whether an object read from `files`, in `unit`, is deployed to this environment.

        A document of a render is told by its render alone: a chart's templates are the same files in
        every environment. Any other is told by its file, or by its unit: a base an overlay takes in is
        read in the overlay's unit.

        Args:
            unit: The unit the object was read in.
            files: The files its evidence names.
            which: 0 for every glob of the environment; 1 for `own`; 2 for `siblings`.

        Returns:
            True when the object is deployed to this environment.
        """
        renders = [file.partition(MARK)[2] for file in files if MARK in file]
        if renders:
            return which == 0 and any(digest in self.digests for digest in renders)
        return bool(self.taking(unit, files, which))

    def taking(self, unit: str, files: Sequence[str], which: int = 0) -> set[str]:
        """The globs of the environment that take in an object read from `files`, in `unit`; none for a render's.

        Args:
            unit: The unit the object was read in.
            files: The files its evidence names.
            which: 0 for every glob of the environment; 1 for `own`; 2 for `siblings`.

        Returns:
            Each such glob, as the workspace file writes it.
        """
        if any(MARK in file for file in files):
            return set()
        globs = (self.paths, self.own, self.siblings)[which]
        return {
            text
            for text, glob in zip(globs, self._globs[which], strict=True)
            if any(glob.fullmatch(place) for place in (*files, unit, f"{unit}/"))
        }


def overlapping(document: dict[str, Any], scopes: Sequence[Scope]) -> str:
    """Why two environments take in one object, when they may not both; else "".

    Two environments that deploy one folder to two clusters (an overlay, or plain `shared/` manifests)
    each name it by the same glob, and both plans have its objects. A glob both name is that folder's
    only when it takes in at most one unit, or the two name the same `paths` (one set of manifests
    deployed to two clusters) and it takes in at most one kustomization: one glob both name, as
    `overlays/**` or `**/common.yaml`, may take each one's own overlay into the other's plan. Units
    are what the graph's objects were read in, each as it is, and the folders the scan recorded as
    kustomizations (`kustomizations`) that no object was read in, never the tree as it is now. A glob that takes in an object another
    environment takes only by another glob (`deploy/**` over another's overlay, or one naming another's
    file) is refused, and so is one of the two taking it in by another glob too. A document of a
    render is taken by its digest alone: the same render in two environments is the same bytes
    deployed to both.

    Args:
        document: A graph document.
        scopes: Every environment the workspace declares.

    Returns:
        Why the plans cannot be made, or "" when no object is taken in so.
    """
    nodes = {str(node.get("id", "")): node.get("attrs") or {} for node in document.get("nodes", [])}
    objects = _objects(document, nodes)
    tree, read = _recorded(document, objects)
    # What makes each glob too broad depends on nothing but the glob: worked out once for each.
    judged: dict[str, _Judged] = {}
    for edge, source, unit, files in objects:
        taking = [(scope, scope.taking(unit, files)) for scope in scopes]
        taking = [(scope, globs) for scope, globs in taking if globs]
        for at, (first, theirs) in enumerate(taking):
            for second, globs in taking[at + 1 :]:
                both = theirs & globs
                # The same paths: one set of manifests, deployed to two clusters, unless it holds overlays.
                alike = set(first.paths) == set(second.paths)
                # Every glob both name is too broad: none of them is one folder both deploy.
                broad = [_judged(judged, glob, tree, read) for glob in sorted(both)]
                # One that takes it in by another glob too names it as its own, not as a folder both deploy.
                own = [
                    (scope, other, mine - both)
                    for scope, other, mine in ((first, second, theirs), (second, first, globs))
                    if mine - both
                ]
                if not both:
                    why = (
                        f"by different globs ({first.name}'s {bounded(min(theirs))!r}, {second.name}'s "
                        f"{bounded(min(globs))!r})",
                        "narrow the broader glob, or name a folder both deploy by the same glob in each",
                    )
                elif all(judged.why for judged in broad) and not (
                    alike and any(judged.plain for judged in broad)
                ):
                    why = (broad[0].why, broad[0].remedy)
                elif own:
                    mine, other, extra = own[0]
                    why = (
                        f"by the glob {bounded(min(both))!r}, and {mine.name}'s {bounded(min(extra))!r} too",
                        f"drop {mine.name}'s {bounded(min(extra))!r}, or name it in {other.name} too",
                    )
                else:
                    why = ("", "")
                if why[0]:
                    return (
                        f"environments {first.name} and {second.name} both take in {_what(edge, source)} ({_where(edge)}, "
                        f"read in {bounded(unit)}), {why[0]}: each object is deployed where one environment's paths "
                        f"say; {why[1]}"
                    )
    return ""


def _recorded(
    document: dict[str, Any],
    objects: Sequence[tuple[dict[str, Any], dict[str, Any], str, list[str]]],
) -> tuple[_Kustomized, dict[str, list[str]]]:
    """What the scan recorded of the kustomizations, and each unit objects were read in, with their files."""
    recorded = document.get("kustomizations")
    # A graph without the record is refused before it is judged; here it has none.
    folders = (
        frozenset(str(folder) for folder in recorded) if isinstance(recorded, list) else frozenset()
    )
    # Each kustomization's folder, with those it takes in; and each taken in, with what takes it in.
    resources = document.get("kustomization_resources")
    takes_in: dict[str, frozenset[str]] = {
        str(folder): frozenset(str(child) for child in taken)
        for folder, taken in (resources.items() if isinstance(resources, dict) else ())
        if isinstance(taken, list)
    }
    taken_by: dict[str, set[str]] = defaultdict(set)
    for folder, taken in takes_in.items():
        for child in taken:
            taken_by[child].add(folder)
    read: dict[str, list[str]] = defaultdict(list)
    for _, _, unit, found in objects:
        read[unit] += found
    return _Kustomized(folders, takes_in, taken_by), read


def folds(document: dict[str, Any], scope: Scope, others: Sequence[Scope]) -> list[str]:
    """Each kustomization a glob this environment names with another is taken as a base of, each on a line.

    The tree cannot say whether a base is deployed on its own too, nor tell `deploy/base` under
    `deploy/overlays/prod` from an overlay one folder down taking in another (`envs/stage/eu` taking
    in `../../prod`): so each is said, and sealed with the plan, for the approver to see.

    Args:
        document: A graph document.
        scope: The environment of the plan.
        others: The other environments the workspace declares.

    Returns:
        A line for each kustomization taken so, at most `MAX_UNREAD` and a count of the rest.
    """
    nodes = {str(node.get("id", "")): node.get("attrs") or {} for node in document.get("nodes", [])}
    tree, read = _recorded(document, _objects(document, nodes))
    judged: dict[str, _Judged] = {}
    lines: list[str] = []
    for glob in dict.fromkeys(scope.paths):
        named = sorted(other.name for other in others if glob in other.paths)
        if not named:
            continue
        names = sorted([scope.name, *named])
        envs = f"{', '.join(names[:-1])} and {names[-1]}"
        for base, takers in _judged(judged, glob, tree, read).folded:
            lines.append(
                f"{bounded(base)} is taken as a base of {_names([bounded(taker) for taker in takers])}, deployed "
                f"with it by environments {envs} (the glob {bounded(glob)!r}): if {bounded(base)} is deployed on "
                "its own, name it by a glob of its own in each"
            )
    lines = list(dict.fromkeys(lines))
    if len(lines) > MAX_UNREAD:
        lines = [
            *lines[:MAX_UNREAD],
            _count(len(lines) - MAX_UNREAD, "more base", "more bases") + " taken so",
        ]
    return _capped(lines)


@dataclass(frozen=True)
class _Judged:
    """What one glob both environments name is, as `_too_broad` judges it.

    `why` and `remedy` are why it is too broad and what to do, or empty; `plain` whether fewer than
    two of what it takes in are kustomizations; `folded` the bases it folds, each with what takes it in.
    """

    why: str
    remedy: str
    plain: bool
    folded: tuple[tuple[str, tuple[str, ...]], ...] = ()


@dataclass(frozen=True)
class _Kustomized:
    """What the scan recorded of the kustomizations: their folders, and which takes in which."""

    folders: frozenset[str]
    takes_in: Mapping[str, frozenset[str]]
    taken_by: Mapping[str, set[str]]


def _judged(
    judged: dict[str, _Judged],
    glob: str,
    tree: _Kustomized,
    read: dict[str, list[str]],
) -> _Judged:
    """`_too_broad` of a glob, worked out once in a call: each object asks it again of the same glob."""
    if glob not in judged:
        judged[glob] = _too_broad(glob, tree, read)
    return judged[glob]


def _too_broad(glob: str, tree: _Kustomized, read: dict[str, list[str]]) -> _Judged:
    """Why one glob two environments name is not one folder both deploy, what to do, and whether it is plain.

    It is when it takes in at most one unit: a named file, `shared/**`, or one overlay deployed to two
    clusters. A unit is taken in when the glob takes in its folder, or a file read in it (a base it
    takes in); a recorded kustomization no object was read in, when the glob takes in its folder
    (`_unread_kustomizations`), unless it is a base the glob deploys with what takes it in: one that
    takes in no other kustomization (not an overlay), each kustomization taking it in taken in by the
    glob too and taking in nothing else (not an aggregator, nor an overlay of several bases, which
    may each be deployed on their own), and none of them beside it in one folder (as
    `overlays/stage` taking in `../prod`, a sibling overlay, not a base). The tree cannot say whether a base is deployed on its own
    too: one that is folded is taken to be not, and anything else counts.

    Args:
        glob: A glob both environments name.
        tree: What the scan recorded of the kustomizations.
        read: Each unit objects were read in, with the files they were read from.

    Returns:
        Why it is too broad and what to do, or ("", ""); whether fewer than two of what it takes in
        are kustomizations, so two environments of the same paths may both deploy them; and the
        bases it folds, each with what takes it in, said in each plan (`folds`).
    """
    matcher = compile_glob(glob)

    def takes(place: str) -> bool:
        return bool(matcher.fullmatch(place) or matcher.fullmatch(f"{place}/"))

    def files(unit: str) -> list[str]:
        return [file for file in read[unit] if MARK not in file and matcher.fullmatch(file)]

    units = {unit for unit in read if MARK not in unit and (takes(unit) or files(unit))}
    held = {folder for folder in tree.folders if takes(folder)}

    def deploys(folder: str) -> bool:
        return folder in units or takes(folder)

    def folded(folder: str) -> bool:
        return (
            not tree.takes_in.get(folder)
            and bool(tree.taken_by.get(folder))
            and all(
                deploys(by) and len(tree.takes_in[by]) == 1 and _parent(by) != _parent(folder)
                for by in tree.taken_by[folder]
            )
        )

    taken = sorted(
        units | _unread_kustomizations(set(read), {folder for folder in held if not folded(folder)})
    )
    bases = tuple(
        (folder, tuple(sorted(tree.taken_by[folder]))) for folder in sorted(held) if folded(folder)
    )
    if len(taken) < 2:
        return _Judged("", "", True, bases)
    folders = tree.folders
    plain = len([unit for unit in taken if unit in folders]) < 2
    shown = _names([_folder(unit) for unit in taken])
    # The folder a remedy names by a glob of its own: the tree's top has none but `**`, which takes in all.
    example = _own_glob(taken[1] if taken[0] == "." else taken[0], taken, read)
    # A kustomization the glob deploys that takes in several of what it counts, from outside its own
    # folder: if only it is deployed, a glob of its folder alone takes in none of them.
    several = sorted(
        by
        for by in {by for folder in taken if folder in held for by in tree.taken_by.get(folder, ())}
        if deploys(by)
        and len(tree.takes_in[by]) > 1
        and by != "."
        and not any(child.startswith(f"{by}/") for child in tree.takes_in[by])
    )
    if several:
        # Not a glob of each one's own: what it takes in is read in its unit alone, and is refused again.
        # Where each is a unit of its own (overlays of several bases), each environment's own comes first.
        own = (
            f"narrow it in each to that environment's own folder (as {_own_glob(min(units), taken, read)}); "
            if len(units) > 1 and all(by in units for by in several)
            else ""
        )
        return _Judged(
            f"by the glob {bounded(glob)!r}, which takes in the folders {shown}: "
            f"{bounded(several[0])} takes in several kustomizations, and each may be deployed on its own",
            f"{own}if only {bounded(several[0])} is deployed, name {bounded(several[0])}/** in both; otherwise "
            "plan each environment on its own",
            plain,
            bases,
        )
    # The same at the tree's top, which no glob names alone: each environment's own folder, or a plan of each.
    if "." in units and len(tree.takes_in.get(".", frozenset()) & set(taken)) > 1:
        return _Judged(
            f"by the glob {bounded(glob)!r}, which takes in the folders {shown}: the top of the tree takes in "
            "several kustomizations, and each may be deployed on its own",
            "narrow it in each to that environment's own folder; otherwise plan each environment on its own",
            plain,
            bases,
        )
    # A deployed kustomization that takes in another the glob counts, beside it or above it: one
    # overlay deploying another's objects with its own, read in its unit alone, which no glob keeps apart.
    chained = sorted(
        (by, folder)
        for by in units
        if by != "."
        for folder in tree.takes_in.get(by, ())
        if folder in taken and len(tree.takes_in[by]) == 1 and not folder.startswith(f"{by}/")
    )
    if chained:
        by, folder = chained[0]
        # What the overlay taken in deploys, as the record says: its folder, and each kustomization below it.
        deployed, queue = [folder], [folder]
        while queue:
            for child in sorted(tree.takes_in.get(queue.pop(0), ())):
                if child not in deployed:
                    deployed.append(child)
                    queue.append(child)
        return _Judged(
            f"by the glob {bounded(glob)!r}, which takes in the folders {shown}: {bounded(by)} takes in "
            f"{bounded(folder)}, so {bounded(folder)}'s objects are read only in {bounded(by)}'s unit",
            f"plan the environment whose own overlay is {bounded(folder)} on its own (a workspace that "
            f"declares only it), with paths {' and '.join(f'{bounded(place)}/**' for place in deployed)}, and the "
            "other on its own too; retire the old key only once both plans have run",
            plain,
            bases,
        )
    # A unit taken in only by files read from outside its folder: a base, as that unit deploys it.
    deploying = [
        unit
        for unit in taken
        if unit in units
        and not takes(unit)
        and unit != "."
        and not any(file.startswith(f"{unit}/") for file in files(unit))
    ]
    if deploying:
        overlays = _names([bounded(unit) for unit in deploying])
        return _Judged(
            f"by the glob {bounded(glob)!r}, which takes in a base as "
            + (
                f"the overlays {overlays} each deploy it"
                if len(deploying) > 1
                else f"the overlay {overlays} deploys it"
            ),
            "narrow it in each to that environment's own overlay",
            plain,
            bases,
        )
    return _Judged(
        f"by the glob {bounded(glob)!r}, which takes in the folders {shown}",
        f"if both deploy each, name each by a glob of its own in each (as {example}); if not, narrow it "
        "in each to that environment's own folder",
        plain,
        bases,
    )


def _parent(folder: str) -> str:
    """The folder a folder is in: "" for one at the tree's top, or the top itself."""
    return folder.rpartition("/")[0]


def _folder(unit: str) -> str:
    """A unit's folder as a refusal names it: the tree's top by those words, not by `.`."""
    return "the top of the tree" if unit == "." else bounded(unit)


def _own_glob(unit: str, taken: Sequence[str], read: dict[str, list[str]]) -> str:
    """A glob of one unit's own: its folder's, or its own files' beside the first unit inside it.

    Args:
        unit: A unit a glob takes in.
        taken: Every unit the glob takes in.
        read: Each unit objects were read in, with the files they were read from.

    Returns:
        `unit/**`; or, when another unit is inside it, `unit/*.yaml and inner/**`, as `unit/**` would
        take that one in too: where its own files are not all `.yaml` files in its folder, those
        files by name.
    """
    inner = [other for other in taken if other.startswith(f"{unit}/")]
    if not inner:
        return f"{bounded(unit)}/**"
    own = sorted(
        file
        for file in read.get(unit, ())
        if MARK not in file
        and file.startswith(f"{unit}/")
        and not any(file.startswith(f"{other}/") for other in inner)
    )
    if not own or all(posixpath.dirname(file) == unit and file.endswith(".yaml") for file in own):
        return f"{bounded(unit)}/*.yaml and {bounded(inner[0])}/**"
    return f"{_names([bounded(file) for file in own])} and {bounded(inner[0])}/**"


def _unread_kustomizations(every: set[str], recorded: set[str]) -> set[str]:
    """The recorded kustomizations that count as units of their own: those no object was read in.

    A unit objects were read in counts as it is, whatever kustomization file is above it: one that
    takes it in reads it in its own unit, and one that does not (an empty file, a link to nothing)
    deploys nothing of it. A kustomization no object was read in counts when it holds no unit: an
    overlay of nothing but its kustomization file, a linked one, or a base `recorded` still holds
    (one not folded into what takes it in).

    Args:
        every: Every unit objects were read in.
        recorded: The folders the scan recorded as kustomizations that a glob takes in, but the bases folded.

    Returns:
        Those of `recorded` that count as units.
    """
    holding = {"/".join(parts[:end]) for unit in every for parts in [unit.split("/")] for end in range(1, len(parts))}  # fmt: skip
    return {folder for folder in recorded if folder not in every and folder not in holding}


def _objects(
    document: dict[str, Any], nodes: dict[str, dict[str, Any]]
) -> list[tuple[dict[str, Any], dict[str, Any], str, list[str]]]:
    """Each edge that is an object a plan takes (an ExternalSecret's, a workload's): its source, unit and files."""
    found = []
    for edge in document.get("edges", []):
        src = str(edge.get("src", ""))
        if edge.get("kind") != "synced-from" and not src.startswith("workload:"):
            continue
        source = nodes.get(src, {})
        files = [str(place.get("file", "")) for place in edge.get("evidence", [])]
        found.append((edge, source, str(source.get("unit", "")), files))
    return found


def _what(edge: dict[str, Any], source: dict[str, Any]) -> str:
    """The object an edge is, as a plan names it."""
    if edge.get("kind") == "synced-from":
        return f"the ExternalSecret {_names(_named(edge))}"
    return f"the {bounded(source.get('workload_kind', ''))} {bounded(source.get('name', ''))}"


def shared(document: dict[str, Any], scope: Scope, others: Sequence[Scope]) -> list[str]:
    """The objects this environment's plan takes that another environment's takes in too, each on a line.

    Args:
        document: A graph document.
        scope: The environment of the plan.
        others: The other environments the workspace declares.

    Returns:
        A line for each such object, at most `MAX_UNREAD` and a count of the rest.
    """
    nodes = {str(node.get("id", "")): node.get("attrs") or {} for node in document.get("nodes", [])}
    lines: list[str] = []
    for edge, source, unit, files in _objects(document, nodes):
        if not scope.takes(unit, files):
            continue
        also = [other.name for other in others if other.takes(unit, files)]
        if also:
            lines.append(
                f"{_what(edge, source)} ({_where(edge)}) is in environment {', '.join(also)}'s plan too: their paths both take it in"
            )
    lines = list(dict.fromkeys(lines))
    if len(lines) > MAX_UNREAD:
        lines = [
            *lines[:MAX_UNREAD],
            f"{_count(len(lines) - MAX_UNREAD, 'more object', 'more objects')} in another environment's plan too",
        ]
    return _capped(lines)


def _scoped(
    document: dict[str, Any], scope: Scope, others: Sequence[Scope]
) -> tuple[dict[str, Any], dict[str, Any], dict[int, str], int]:
    """The graph as one plan sees it; as it sees it with what it may not plan added; why each may not; and a count.

    An object of another environment is left out: it is another cluster's. So is what the scan could
    not read in a file only another environment takes in, judged by the units the graph reads that
    file in, or by the file alone when it shows nothing of it; those are counted.
    """
    nodes = {str(node.get("id", "")): node.get("attrs") or {} for node in document.get("nodes", [])}
    common: list[dict[str, Any]] = []
    mine: list[dict[str, Any]] = []
    listed: dict[int, str] = {}
    unplaced = UNPLACED.format(name=scope.name)
    nowhere = NOWHERE
    for edge in document.get("edges", []):
        ends = [
            end
            for end in (str(edge.get("src", "")), str(edge.get("dst", "")))
            if end.split(":", 1)[0] in ("k8s-secret", "workload")
        ]
        if not ends:
            common.append(edge)
            continue
        attrs = nodes.get(ends[0], {})
        unit = str(attrs.get("unit", ""))
        files = [str(found.get("file", "")) for found in edge.get("evidence", [])]
        if scope.takes(unit, files):
            # In an environment of several namespaces, what states none is placed only by a namespace's globs.
            placed = not (scope.several and attrs.get("namespace") == NOT_WRITTEN)
            if placed or scope.takes(unit, files, 1):
                mine.append(edge)
            elif not scope.takes(unit, files, 2):
                listed[id(edge)] = unplaced
        elif not any(other.takes(unit, files) for other in others):
            listed[id(edge)] = nowhere
    read_in: dict[str, set[str]] = defaultdict(set)
    for edge in document.get("edges", []):
        for end in (str(edge.get("src", "")), str(edge.get("dst", ""))):
            if end.split(":", 1)[0] in ("k8s-secret", "workload"):
                for found in edge.get("evidence", []):
                    read_in[str(found.get("file", ""))].add(str(nodes.get(end, {}).get("unit", "")))

    def anothers(entry: dict[str, Any]) -> bool:
        file = str(entry.get("file", ""))
        units = read_in.get(file) or {""}
        return not any(scope.takes(unit, [file]) for unit in units) and any(
            other.takes(unit, [file]) for other in others for unit in units
        )

    kept = {
        key: [entry for entry in document.get(key, []) if not anothers(entry)]
        for key in ("unresolved", "notes")
    }
    elsewhere = sum(len(document.get(key, [])) - len(kept[key]) for key in kept)
    extra = [edge for edge in document.get("edges", []) if id(edge) in listed]
    return (
        document | kept | {"edges": common + mine},
        document | kept | {"edges": common + mine + extra},
        listed,
        elsewhere,
    )


def from_graph(
    document: dict[str, Any],
    label: str,
    namespace: str,
    scope: Scope | None = None,
    others: Sequence[Scope] = (),
    covered: Sequence[str] = (),
    held: set[tuple[str, str, str]] | None = None,
    unmapped: list[str] | None = None,
) -> tuple[list[str], list[str], list[str]]:
    """What a graph says reads a credential in a cluster: what a plan refreshes and restarts, and what it does not.

    A Secret is one object in a namespace, whatever part of the tree its manifest is in, so a workload
    is matched to a Secret by namespace and name; a manifest that states no namespace is taken to be in
    the plan's. What the scan could not read in the manifests it read (a templated name, a
    `dataFrom.find`, a kustomize transform, a ClusterExternalSecret, a kind it does not read) is listed
    as not handled. What lies outside the scanned trees is not known here at all.

    Args:
        document: A graph document.
        label: The credential's label, as a statement of copies or a tag gives it.
        namespace: The namespace the plan is for; a manifest that states none is taken to be in it.
        scope: The environment the plan is for: only what its manifests make is planned. None for all.
        others: The other environments the workspace declares: what they take in is theirs, and left out.
        covered: The namespaces of the plan's environment: what is in another of them is that one's plan's.
        held: Given, each Secret of the credential the plan's environment holds in its namespace (or in
            one it does not declare) is added, planned or not: one renamed, or stating no namespace,
            is held too. What no environment takes in is not.
        unmapped: Given, the place of each object of the credential that states no namespace, in an
            environment of several, that no namespace's globs place, is added.

    Returns:
        The ExternalSecrets to refresh; the workloads to restart, as `Kind/name`; and what reads the
        credential another way, or may, each with why it is not handled.
    """
    if scope is None:
        synced, restarted, not_handled = _found(document, label, namespace)
        return synced, restarted, _capped(not_handled)
    mine, seen, listed, elsewhere = _scoped(document, scope, others)
    synced, restarted, _ = _found(mine, label, namespace, env=scope.name, covered=covered)
    # What the plan lists rather than takes is in a cluster of its own, or a namespace not known: its
    # Secrets are kept apart by unit, so a copy of one name elsewhere never stands for this cluster's.
    # So is a Secret a renamed ExternalSecret writes: its name in the cluster is not the file's, so it is
    # never the Secret an unrenamed one of that name writes.
    apart = frozenset(
        end.split("#", 1)[0]
        for edge in seen.get("edges", [])
        if id(edge) in listed
        for end in (str(edge.get("src", "")), str(edge.get("dst", "")))
        if end.startswith("k8s-secret:")
    ) | frozenset(
        str(candidate).split("#", 1)[0]
        for entry in document.get("unresolved", [])
        if entry.get("reader") == RENAMED
        for candidate in entry.get("candidates", [])
        if str(candidate).startswith("k8s-secret:")
    )
    if held is not None:
        # What the environment takes in, the objects it lists rather than plans included.
        theirs = [edge for edge in seen.get("edges", []) if listed.get(id(edge)) != NOWHERE]
        _found(
            seen | {"edges": theirs}, label, namespace, None, scope.name, 0, covered, held, apart
        )
    chosen: list[dict[str, Any]] = []
    _, _, not_handled = _found(
        seen, label, namespace, chosen, scope.name, elsewhere, covered, None, apart
    )
    # What the plan may not take is never guessed into it: each such object it would have taken is
    # listed, by the edge it was found by, so one of a name the plan has is listed too.
    nodes = {str(n.get("id", "")): n.get("attrs") or {} for n in seen.get("nodes", [])}
    lines = []
    for edge in chosen:
        why = listed.get(id(edge))
        if why is None:
            continue
        source = nodes.get(str(edge.get("src", "")), {})
        # A base is read once in each unit that takes it in: the unit says which copy.
        where = f"{_where(edge)}, read in {bounded(str(source.get('unit', '?')))}"
        if unmapped is not None and why == UNPLACED.format(name=scope.name):
            unmapped.append(where)
        if edge.get("kind") == "synced-from":
            lines.append(
                f"the ExternalSecret {_names(_named(edge))} ({where}) copies the credential, but {why}"
            )
        else:
            lines.append(
                f"the {bounded(source.get('workload_kind', ''))} {bounded(source.get('name', ''))} ({where}) "
                f"reads a Secret the credential fills, but {why}"
            )
    return synced, restarted, _capped([*_most(lines), *not_handled])


def _names(names: Sequence[str]) -> str:
    """Names (of ExternalSecrets, of folders), at most `MAX_NAMES` of them, then a count of the rest."""
    more = f" and {len(names) - MAX_NAMES} more" if len(names) > MAX_NAMES else ""
    return ", ".join(names[:MAX_NAMES]) + more


def at_most(lines: list[str]) -> list[str]:
    """Lines as a plan lists them: each once, at most `MAX_UNREAD` and a count, each at most `MAX_LINE` long.

    Args:
        lines: Lines of what is not handled, as one plan or several gave them.

    Returns:
        The lines, bounded.
    """
    return _capped(_most(lines))


def _most(lines: list[str]) -> list[str]:
    """At most `MAX_UNREAD` lines, then a count of the rest: a large tree cannot bury the plan's text."""
    lines = list(dict.fromkeys(lines))
    if len(lines) <= MAX_UNREAD:
        return lines
    return [
        *lines[:MAX_UNREAD],
        f"{_count(len(lines) - MAX_UNREAD, 'more line', 'more lines')} not handled: see `keylineage scan`",
    ]


def _capped(lines: list[str]) -> list[str]:
    """Each line once, and each at most `MAX_LINE` long."""
    return list(
        dict.fromkeys(
            line if len(line) <= MAX_LINE else line[: MAX_LINE - 1] + "…" for line in lines
        )
    )


def _count(number: int, one: str, many: str) -> str:
    """A number and what it counts: `1 workload`, `2 workloads`."""
    return f"{number} {one if number == 1 else many}"


def _found(
    document: dict[str, Any],
    label: str,
    namespace: str,
    chosen: list[dict[str, Any]] | None = None,
    env: str = "",
    elsewhere_count: int = 0,
    covered: Sequence[str] = (),
    held: set[tuple[str, str, str]] | None = None,
    apart: frozenset[str] = frozenset(),
) -> tuple[list[str], list[str], list[str]]:
    """`from_graph` for the whole graph given; each edge planned is added to `chosen`, when given.

    `env` is the environment of a plan of one, and `elsewhere_count` what the scan could not read in
    another environment's files, which is counted, not listed. What is in another of `covered`, the
    environment's namespaces, is that namespace's plan's, and not listed here. `held`, when given,
    gets each Secret of the credential found in the plan's namespace, or in none of `covered`.

    A Secret is one object of a namespace and name in a cluster, whichever unit's manifest makes it,
    so it is found by those: but one of `apart`, a Secret node's id, is found by its unit too.
    """
    chosen = [] if chosen is None else chosen
    # What a kustomization renames, which the scan does not: its name in the cluster is not the file's.
    renamed = {
        str(candidate): bounded(str(entry.get("reason", "")))
        for entry in document.get("unresolved", [])
        if entry.get("reader") == RENAMED
        for candidate in entry.get("candidates", [])
    }
    credential = f"credential:{label}"
    copies = {
        str(edge.get("src", ""))
        for edge in document.get("edges", [])
        if edge.get("kind") == "copy-of" and edge.get("dst") == credential
    }
    if not copies:
        raise PlanError(
            f"no copy of the credential {bounded(label)!r} is in the graph: state its copies (--copies), or tag them, and scan again"
        )
    forms = set().union(*(_forms(entry) for entry in copies))

    def holds(entry: str) -> bool:
        # The entry itself, the whole secret it is a field of, or a field of it.
        return any(
            entry == f or entry.startswith(f"{f}#") or f.startswith(f"{entry}#") for f in forms
        )

    def place(attrs: dict[str, Any], node: str = "") -> tuple[str, str, str]:
        # A graph may be edited by hand: what it names is shown in the plan, so it is made one plain line.
        written = bounded(str(attrs.get("namespace", "")))
        return (
            str(attrs.get("unit", "")) if node.split("#", 1)[0] in apart else "",
            namespace if written in ("", NOT_WRITTEN) else written,
            bounded(str(attrs.get("name", ""))),
        )

    nodes = {str(node.get("id", "")): node.get("attrs") or {} for node in document.get("nodes", [])}
    synced: list[str] = []
    by_operator: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    elsewhere: dict[tuple[str, str, str], str] = {}
    not_handled: list[str] = []
    # Every key an ExternalSecret writes from what is not the credential: (Secret, key, ExternalSecret, where, from).
    others: list[tuple[tuple[str, str, str], str, str, str, str]] = []
    for edge in document.get("edges", []):
        dst, kind = str(edge.get("dst", "")), edge.get("kind")
        readers = {str(found.get("reader", "")) for found in edge.get("evidence", [])}
        if kind == "synced-from" and not holds(dst):
            secret = nodes.get(str(edge.get("src", "")), {})
            names = _named(edge)
            made_by = _names(names)
            store = nodes.get(dst, {})
            if made_by and dst.startswith("external:") and _may_copy(store, copies):
                # The ExternalSecret's store was not found in the scan: what it reads may be the credential.
                not_handled.append(
                    f"the ExternalSecret {made_by} ({_where(edge)}) reads {bounded(str(store.get('key', '')))}"
                    + (
                        f"#{bounded(str(store.get('property', '')))}"
                        if store.get("property")
                        else ""
                    )
                    + f" through the {bounded(str(store.get('store_kind', '')))} {bounded(str(store.get('store_name', '')))}, "
                    "which the scan did not find: if that is a copy of the credential, refresh it by hand, or scan the store's manifest with it"
                )
            others += [
                (
                    place(secret, str(edge.get("src", ""))),
                    str(secret.get("key", "")),
                    name,
                    _where(edge),
                    bounded(dst),
                )
                for name in names
            ]
            continue
        if not holds(dst):
            continue
        if kind == "synced-from":
            secret = nodes.get(str(edge.get("src", "")), {})
            at = place(secret, str(edge.get("src", "")))
            names = _named(edge)
            # An ExternalSecret whose own name a template writes is named by no name the plan may refresh:
            # it is not taken, and `_unread` lists it as not known.
            made_by = _names(names)
            unnamed = _unnamed(edge)
            pinned = bounded(str((edge.get("attrs") or {}).get("version", "")))
            if not made_by and not unnamed and "eso.external-secret" in readers:
                raise PlanError(
                    f"the graph does not name the ExternalSecret at {_where(edge)}: it was made before keylineage "
                    "kept an ExternalSecret's name; scan again"
                )
            if not made_by:
                if unnamed:
                    continue
                elsewhere[at] = next(
                    (why for reader, why in FILLED_ELSEWHERE.items() if reader in readers),
                    "written another way, not by an ExternalSecret",
                )
            elif at[1] != namespace and at[1] in covered:
                continue
            elif at[1] != namespace:
                elsewhere[at] = (
                    f"made by the ExternalSecret {made_by} ({_where(edge)}) in namespace {at[1]}: "
                    + (
                        f"add {at[1]} to environment {env}'s namespaces, or plan it with --context"
                        if env
                        else f"plan it on its own (--namespace {at[1]})"
                    )
                )
            elif str(edge.get("src", "")).split("#", 1)[0] in renamed:
                elsewhere[at] = (
                    f"made by the ExternalSecret {made_by} ({_where(edge)}), {renamed[str(edge.get('src', '')).split('#', 1)[0]]}; "
                    "name it with --external-secret"
                )
            elif pinned:
                elsewhere[at] = (
                    f"made by the ExternalSecret {made_by} ({_where(edge)}), which asks for version {pinned} "
                    "of the store's secret: a refresh brings that version again, not the new one"
                )
            else:
                synced += names
                chosen.append(edge)
                by_operator[at].add(str(secret.get("key", "")))
        elif kind == "csi-object":
            not_handled.append(
                f"{_where(edge)}: the Secrets Store CSI driver mounts {bounded(dst)} as a file, changed only when its rotation is on: restart the pods that mount it by hand"
            )
        elif readers & set(INJECTED):
            not_handled.append(
                f"{_where(edge)}: the Vault Agent injector writes {bounded(dst)} into a pod's files itself: a process that read it only at its start must be restarted by hand"
            )
    # A Secret stated as a copy itself is written another way: no ExternalSecret makes it.
    for entry in copies:
        attrs = nodes.get(entry, {})
        if entry.startswith("k8s-secret:"):
            elsewhere.setdefault(
                place(attrs, entry), "written another way, not by an ExternalSecret"
            )
    # Another ExternalSecret that writes a key the plan refreshes, from elsewhere: its next refresh may write that key again.
    for at, key, made_by, where, written_from in others:
        keys = by_operator.get(at)
        if keys is not None and made_by not in synced and _overlaps(key, keys):
            not_handled.append(
                f"the ExternalSecret {made_by} ({where}) also writes the Secret {bounded(at[2])}"
                + (f" key {bounded(key)}" if key else "")
                + f", from {written_from}, which is not a stated copy of the credential: its next refresh may write the old value back. "
                "Check what it copies, and state that copy if it is one"
            )
    restarted: list[str] = []
    read: set[tuple[str, str, str]] = set()
    for edge in document.get("edges", []):
        source, target = (
            nodes.get(str(edge.get("src", "")), {}),
            nodes.get(str(edge.get("dst", "")), {}),
        )
        if not str(edge.get("src", "")).startswith("workload:") or not str(
            edge.get("dst", "")
        ).startswith("k8s-secret:"):
            continue
        at = place(target, str(edge.get("dst", "")))
        kind, name = bounded(source.get("workload_kind", "")), bounded(source.get("name", ""))
        if name == TEMPLATED:
            # A workload the plan cannot name is not restarted: `_unread` lists it as not known.
            read.add(at)
            continue
        keys = by_operator.get(at)
        if keys is not None:
            # A key the refresh does not write is not read anew: a workload that reads only such a key is left as it is.
            if not _overlaps(str(target.get("key", "")), keys):
                continue
            read.add(at)
            if str(edge.get("src", "")) in renamed:
                not_handled.append(
                    f"{kind} {name} ({_where(edge)}) reads the Secret {bounded(at[2])}, but was {renamed[str(edge.get('src', ''))]}; "
                    "name it with --workload"
                )
            elif kind in kubectl.WORKLOADS:
                restarted.append(f"{kind}/{name}")
                chosen.append(edge)
            else:
                not_handled.append(
                    f"{kind} {name} ({_where(edge)}) reads the Secret {bounded(at[2])}: {NOT_RESTARTED.get(kind, 'not a workload rollout restart takes')}"
                )
        elif at in elsewhere:
            read.add(at)
            not_handled.append(
                f"{kind} {name} ({_where(edge)}) reads the Secret {bounded(at[2])}, {elsewhere[at]}"
            )
    not_handled += [
        f"the Secret {bounded(at[2])}, {why}; no workload in the graph reads it"
        for at, why in sorted(elsewhere.items())
        if at not in read
    ]
    if held is not None:
        # Another of `covered` was passed over above: what is left is this namespace's, or one undeclared.
        held.update(by_operator.keys() | elsewhere.keys())
    not_handled = _most(not_handled)
    not_handled += _unread(
        document, by_operator.keys() | elsewhere.keys(), place, namespace, elsewhere_count
    )
    return (
        list(dict.fromkeys(synced)),
        list(dict.fromkeys(restarted)),
        list(dict.fromkeys(not_handled)),
    )


def _namespaces(document: dict[str, Any]) -> dict[str, set[str]]:
    """The namespaces each file's Kubernetes objects are in, as the graph shows them: none for a file it shows nothing of."""
    nodes = {str(node.get("id", "")): node.get("attrs") or {} for node in document.get("nodes", [])}
    found: dict[str, set[str]] = defaultdict(set)
    for edge in document.get("edges", []):
        spaces = {
            str(nodes.get(end, {}).get("namespace", ""))
            for end in (str(edge.get("src", "")), str(edge.get("dst", "")))
            if end.startswith(("k8s-secret:", "workload:"))
        }
        for evidence in edge.get("evidence", []):
            found[str(evidence.get("file", ""))] |= spaces
    return found


def _unread(
    document: dict[str, Any],
    secrets: set[tuple[str, str, str]],
    place: Callable[..., tuple[str, str, str]],
    namespace: str,
    elsewhere: int = 0,
) -> list[str]:
    """What the scan of the cluster's manifests could not read: each may read or copy the credential, unseen.

    Listed only when it may be in the plan's namespace. An entry that names a Secret is judged by that
    Secret's namespace, which its own document gives; any other by its file, which must hold no object
    the graph shows in another namespace alone (a file the graph shows nothing of is listed). An object
    of a kind not read is listed only when it reads one of `secrets`, or a Secret whose name is not plain. At most `MAX_UNREAD` are listed, then a count of the rest; what is
    left out is counted too, so nothing goes without a word.
    """
    spaces = _namespaces(document)

    def here(file: str) -> bool:
        found = spaces.get(file, set())
        return not found or bool(found & {"", NOT_WRITTEN, namespace})

    lines: list[str] = []
    other = elsewhere
    for entry in document.get("unresolved", []):
        reader = str(entry.get("reader", ""))
        # A renamed object is listed where the plan would have taken it (`_found`), not here.
        if not reader.startswith(MANIFEST_READERS) or reader == RENAMED:
            continue
        where = bounded(f"{entry.get('file', '?')}:{entry.get('line', '?')}")
        text, reason = bounded(str(entry.get("text", ""))), bounded(str(entry.get("reason", "")))
        named = [_SECRET_ID.fullmatch(str(c)) for c in entry.get("candidates", [])]
        own = {found[1] for found in named if found}
        near = bool(own & {"", NOT_WRITTEN, namespace}) if own else here(str(entry.get("file", "")))
        if not near or (
            reader == UNREAD_KIND
            and named
            and not any(
                found and place({"namespace": found[1], "name": found[2]}) in secrets
                for found in named
            )
        ):
            other += 1
        elif reader == UNREAD_KIND:
            lines.append(
                f"{where}: {text}: {reason}. Restart it by hand once the Secret is refreshed"
            )
        else:
            lines.append(
                f"{where}: the scan could not read this ({reason}: {text}); what it reads or makes is not known: check by hand whether it holds the credential"
            )
    # A manifest whose structure was not read in full may hold anything past the point it stopped.
    for note in document.get("notes", []):
        file = str(note.get("file", ""))
        # A document keylineage wrote (a graph) is no manifest.
        if not file.endswith(MANIFEST_FILES) or note.get("kind") == "keylineage-output":
            continue
        if not here(file):
            other += 1
            continue
        lines.append(
            f"{bounded(file)}: the scan could not read this file in full ({bounded(str(note.get('kind', '')))}): "
            "what it reads or makes past that point is not known: check by hand whether it holds the credential"
        )
    lines = list(dict.fromkeys(lines))
    if len(lines) > MAX_UNREAD:
        lines[MAX_UNREAD:] = [
            f"{_count(len(lines) - MAX_UNREAD, 'more entry', 'more entries')} the scan could not read, which may bear on namespace {namespace}: "
            "see `keylineage scan`, and check each by hand"
        ]
    if other:
        lines.append(
            f"{_count(other, 'more unresolved entry', 'more unresolved entries')} elsewhere in the graph, in another "
            + ("environment's files or namespace, or" if elsewhere else "namespace or")
            + " reading other Secrets: see `keylineage scan`"
        )
    return lines
