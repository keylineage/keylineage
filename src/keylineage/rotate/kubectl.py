"""`kubectl`, as `rotate plan kubernetes-sync` writes it: a few whole shapes, each naming its cluster and namespace.

A plan read back holds a `kubectl` command only if it is exactly one of the shapes written here
(`refusal`), as it holds `curl` only in the shape `http.py` writes: a plan is a file like any other,
and `kubectl` with other words could read a Secret's data (`get secret -o yaml`), run a command in a
pod (`exec`), copy files (`cp`), apply or delete objects, read another kubeconfig (`--kubeconfig`),
send to another server (`--server`, `--token`), act as someone else (`--as`), or run a plugin
(`kubectl-NAME` on the path, run as `kubectl NAME`). None of these is any shape here.

- **Every command names its context and namespace** (`--context=C --namespace=N`), so the context
  the shell has selected is never used. The one exception reads only the kubeconfig: whether it has
  the context (`config get-contexts C --output=name`).
- **No Secret is ever asked for.** A read takes one of a few fixed fields of an ExternalSecret's
  status or spec, or of a workload's spec (`FIELDS`); none is a Secret's, and none is `.data`.
- **A check runs only the reads** (`read_refusal`): the context check, `auth can-i`, `get` of a fixed
  field, and `rollout status`. `annotate` and `rollout restart` change the cluster.

What each command does and prints is from kubectl's reference (kubernetes.io/docs/reference/kubectl,
v1.37) and its source, read 2026-12-04; no command has been run against a cluster.

- `config get-contexts NAME --output=name` prints the name, and fails with `context NAME not found`
  when the kubeconfig has no such context. It reads the kubeconfig only.
- `auth can-i VERB TYPE/NAME` asks the API server (a SelfSubjectAccessReview) and prints `yes`, or
  prints `no` and exits 1. It is asked for `patch` on each object changed, and for `list` and `watch`
  on each workload: `rollout status` lists and watches it (a `ListWatch` by its name).
- `rollout restart` works on Deployments, DaemonSets and StatefulSets: it sets the pod template's
  `kubectl.kubernetes.io/restartedAt`. It refuses a paused Deployment.
- `rollout status --timeout=D` waits for the rollout and exits 0 only once it is complete. It exits 1
  when the time is up, when a Deployment exceeds its progress deadline, and for a StatefulSet or
  DaemonSet whose update strategy is not RollingUpdate.
- A plugin never takes the place of a built-in command, and every command here is a built-in one.
"""

from __future__ import annotations

import re

from ..model import bounded

PROGRAM = "kubectl"
# A context's name in a kubeconfig: what the cloud tools write (`gke_PROJECT_ZONE_CLUSTER`,
# `arn:aws:eks:REGION:ACCOUNT:cluster/NAME`, `kind-kind`, `user@cluster`). Never starting with `-`.
CONTEXT = r"[A-Za-z0-9][A-Za-z0-9_.:@/+-]{0,252}"
# A namespace is a DNS label; an object's name a DNS subdomain.
NAMESPACE = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
NAME = r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?"
EXTERNAL_SECRET = "externalsecrets.external-secrets.io"  # noqa: S105
# The workloads `rollout restart` and `rollout status` take, by kind: the word each is named by, and its resource.
WORKLOADS = {
    "Deployment": ("deployment", "deployments.apps"),
    "StatefulSet": ("statefulset", "statefulsets.apps"),
    "DaemonSet": ("daemonset", "daemonsets.apps"),
}
# The value written to an ExternalSecret's `force-sync` annotation: the plan's own, made when it is made.
FORCE_SYNC = r"keylineage-[0-9]{8}T[0-9]{6}Z"
# How long one `rollout status` watches. A step is ended after 120 seconds, so it is run again until its wait is over.
ROLLOUT_WATCH = "60s"
# The fields a read may take, each whole. None is a Secret's.
# `SYNCED_VERSION/READY/REASON`: what a refresh changes. A success writes a new version, `True` and `SecretSynced` in
# one status update; a failure leaves the version and writes `False` and its reason (`SecretSyncedError`,
# `SecretImmutable`, ...). The condition's message, which a provider's error could fill, is never read.
SYNCED = (
    "{.status.syncedResourceVersion}"
    '/{.status.conditions[?(@.type=="Ready")].status}'
    '/{.status.conditions[?(@.type=="Ready")].reason}'
)
# Any `version` a remote reference pins: a refresh fetches that version again, never the new one.
PINNED = "{.spec.data[*].remoteRef.version}{.spec.dataFrom[*].extract.version}"
# `REFRESH_POLICY/REFRESH_INTERVAL/CREATION_POLICY/READY`, text outside braces printed as written. With the
# creation policy `None` the operator writes no Secret, yet says `SecretSynced`.
SYNC_STATE = (
    "{.spec.refreshPolicy}/{.spec.refreshInterval}/{.spec.target.creationPolicy}"
    '/{.status.conditions[?(@.type=="Ready")].status}'
)
PAUSED = "{.spec.paused}"
STRATEGY = "{.spec.updateStrategy.type}"
# `TYPE/PARTITION`: a StatefulSet with a partition above 0 updates only the pods from that ordinal up,
# and `rollout status` says it is complete while the others still run the old template.
STATEFUL = "{.spec.updateStrategy.type}/{.spec.updateStrategy.rollingUpdate.partition}"
FIELDS = {
    EXTERNAL_SECRET: (SYNCED, SYNC_STATE, PINNED),
    "deployment": (PAUSED,),
    "statefulset": (STATEFUL,),
    "daemonset": (STRATEGY,),
}
# What kubectl prints first, to its error stream, when asking again cannot change the answer: the object
# is not there, the login may not see it, or the rollout has failed (or cannot be watched).
LASTING = re.compile(
    r"Error from server \((?:NotFound|Forbidden)\)"
    r"|exceeded its progress deadline"
    r"|is only available for RollingUpdate"
    r"|no status viewer has been implemented"
)

# Every shape, as patterns each word must match in full: (is a read, words).
_SCOPED = (re.escape(PROGRAM), f"--context={CONTEXT}", f"--namespace={NAMESPACE}")
_WORDS = "|".join(re.escape(word) for word, _ in WORKLOADS.values())
_RESOURCES = "|".join(re.escape(r) for r in (EXTERNAL_SECRET, *(r for _, r in WORKLOADS.values())))
_WORKLOAD_RESOURCES = "|".join(re.escape(r) for _, r in WORKLOADS.values())
SHAPES: tuple[tuple[bool, tuple[str, ...]], ...] = (
    (True, (re.escape(PROGRAM), "config", "get-contexts", CONTEXT, "--output=name")),
    (True, (*_SCOPED, "auth", "can-i", "patch", f"(?:{_RESOURCES})/{NAME}")),
    # `rollout status` lists and watches the workload it waits on.
    (True, (*_SCOPED, "auth", "can-i", "(?:list|watch)", f"(?:{_WORKLOAD_RESOURCES})/{NAME}")),
    *(
        (True, (*_SCOPED, "get", f"{re.escape(kind)}/{NAME}", re.escape(f"--output=jsonpath={path}")))
        for kind, paths in FIELDS.items()
        for path in paths
    ),
    (False, (*_SCOPED, "annotate", f"{re.escape(EXTERNAL_SECRET)}/{NAME}", f"force-sync={FORCE_SYNC}", "--overwrite")),
    (False, (*_SCOPED, "rollout", "restart", f"(?:{_WORDS})/{NAME}")),
    (True, (*_SCOPED, "rollout", "status", f"(?:{_WORDS})/{NAME}", re.escape(f"--timeout={ROLLOUT_WATCH}"))),
)  # fmt: skip

_CONTEXT = re.compile(CONTEXT)
_NAMESPACE = re.compile(NAMESPACE)
_NAME = re.compile(NAME)


def _where(context: str, namespace: str) -> tuple[str, ...]:
    if not _CONTEXT.fullmatch(context) or not _NAMESPACE.fullmatch(namespace):
        raise ValueError(
            f"not a context and namespace keylineage names: {bounded(context)} {bounded(namespace)}"
        )
    return (PROGRAM, f"--context={context}", f"--namespace={namespace}")


def _named(name: str) -> str:
    if not _NAME.fullmatch(name):
        raise ValueError(f"{bounded(name)} is not the name of a Kubernetes object")
    return name


def has_context(context: str) -> tuple[str, ...]:
    """Whether the kubeconfig has a context of this name: it prints the name, or fails.

    Args:
        context: The context's name.

    Returns:
        The command.
    """
    if not _CONTEXT.fullmatch(context):
        raise ValueError(f"{bounded(context)} is not a context's name keylineage names")
    return (PROGRAM, "config", "get-contexts", context, "--output=name")


def can_watch(context: str, namespace: str, verb: str, resource: str, name: str) -> tuple[str, ...]:
    """Whether the login may list, or watch, one workload, as `rollout status` does: `yes`, or `no` and a failure.

    Args:
        context: The context the command asks with.
        namespace: The workload's namespace.
        verb: `list` or `watch`.
        resource: Its resource: `deployments.apps` and so on.
        name: The workload's name.

    Returns:
        The command.
    """
    if verb not in ("list", "watch") or resource not in (r for _, r in WORKLOADS.values()):
        raise ValueError(f"{bounded(verb)} {bounded(resource)} is not a watch keylineage asks for")
    return (*_where(context, namespace), "auth", "can-i", verb, f"{resource}/{_named(name)}")


def can_patch(context: str, namespace: str, resource: str, name: str) -> tuple[str, ...]:
    """Whether the login may change one object: `yes`, or `no` and a failure. It asks the cluster.

    Args:
        context: The context the command asks with.
        namespace: The object's namespace.
        resource: Its resource: `externalsecrets.external-secrets.io`, `deployments.apps` and so on.
        name: The object's name.

    Returns:
        The command.
    """
    if resource not in (EXTERNAL_SECRET, *(r for _, r in WORKLOADS.values())):
        raise ValueError(f"{bounded(resource)} is not a resource keylineage changes")
    return (*_where(context, namespace), "auth", "can-i", "patch", f"{resource}/{_named(name)}")


def field(context: str, namespace: str, kind: str, name: str, path: str) -> tuple[str, ...]:
    """One fixed field of one object: an ExternalSecret's (`externalsecrets.external-secrets.io`) or a workload's.

    Args:
        context: The context the command asks with.
        namespace: The object's namespace.
        kind: `externalsecrets.external-secrets.io`, or a workload's word (`deployment`).
        name: The object's name.
        path: The field, as a jsonpath this module names (`FIELDS`).

    Returns:
        The command.
    """
    if path not in FIELDS.get(kind, ()):
        raise ValueError(f"{bounded(path)} is not a field keylineage reads of a {bounded(kind)}")
    return (
        *_where(context, namespace),
        "get",
        f"{kind}/{_named(name)}",
        f"--output=jsonpath={path}",
    )


def force_sync(context: str, namespace: str, name: str, value: str) -> tuple[str, ...]:
    """Set an ExternalSecret's `force-sync` annotation: a change to its annotations makes the operator refresh it.

    Args:
        context: The context the command asks with.
        namespace: The ExternalSecret's namespace.
        name: The ExternalSecret's name.
        value: The plan's own value (`keylineage-YYYYMMDDTHHMMSSZ`).

    Returns:
        The command.
    """
    if not re.fullmatch(FORCE_SYNC, value):
        raise ValueError(f"{bounded(value)} is not a force-sync value keylineage writes")
    return (
        *_where(context, namespace),
        "annotate",
        f"{EXTERNAL_SECRET}/{_named(name)}",
        f"force-sync={value}",
        "--overwrite",
    )


def _workload(kind: str, name: str) -> str:
    if kind not in WORKLOADS:
        raise ValueError(f"{bounded(kind)} is not a workload `rollout restart` takes")
    return f"{WORKLOADS[kind][0]}/{_named(name)}"


def restart(context: str, namespace: str, kind: str, name: str) -> tuple[str, ...]:
    """Restart a workload's pods: new ones start, and read the Secret as it is now.

    Args:
        context: The context the command asks with.
        namespace: The workload's namespace.
        kind: `Deployment`, `StatefulSet` or `DaemonSet`.
        name: The workload's name.

    Returns:
        The command.
    """
    return (*_where(context, namespace), "rollout", "restart", _workload(kind, name))


def rollout_status(context: str, namespace: str, kind: str, name: str) -> tuple[str, ...]:
    """Watch a workload's rollout for up to a minute: it succeeds once every pod is a new one, and ready.

    Args:
        context: The context the command asks with.
        namespace: The workload's namespace.
        kind: `Deployment`, `StatefulSet` or `DaemonSet`.
        name: The workload's name.

    Returns:
        The command.
    """
    return (
        *_where(context, namespace),
        "rollout",
        "status",
        _workload(kind, name),
        f"--timeout={ROLLOUT_WATCH}",
    )


def _shape(command: tuple[str, ...]) -> bool | None:
    """Whether the command is a read, when it is one of the shapes; None when it is none."""
    for read, words in SHAPES:
        if len(words) == len(command) and all(
            re.fullmatch(word, argument) for word, argument in zip(words, command, strict=True)
        ):
            return read
    return None


def refusal(command: tuple[str, ...]) -> str:
    """Why a `kubectl` command is not one keylineage writes; empty when it is exactly one.

    Args:
        command: A command from a plan.

    Returns:
        Why it is refused, or an empty string.
    """
    if _shape(command) is None:
        return "it is not a kubectl command as keylineage writes one"
    return ""


def context_of(command: tuple[str, ...]) -> str:
    """The context a command names, when it is one of the shapes; empty when it is none.

    Args:
        command: A command from a plan.

    Returns:
        The context's name.
    """
    if _shape(command) is None:
        return ""
    return command[3] if command[1] == "config" else command[1].removeprefix("--context=")


def waitable(command: tuple[str, ...]) -> bool:
    """Whether a read may be run again until it passes: only the synced state of an ExternalSecret, and `rollout status`.

    Args:
        command: A read step's command.

    Returns:
        True for those two shapes alone.
    """
    if _shape(command) is None:
        return False
    return command[3:5] == ("rollout", "status") or command[-1] == f"--output=jsonpath={SYNCED}"


def lasting(detail: str) -> bool:
    """Whether a failed command's first line says asking again cannot change the answer.

    Args:
        detail: What a failed command printed first.

    Returns:
        True when it is the object not found, a login refused, or a rollout that has failed.
    """
    return LASTING.search(detail) is not None


def read_refusal(command: tuple[str, ...]) -> str:
    """Why a `kubectl` command is not a read a check may run unapproved; empty when it is.

    Args:
        command: A read step's command.

    Returns:
        Why it is refused, or an empty string.
    """
    read = _shape(command)
    if read is None:
        return "it is not a kubectl command as keylineage writes one"
    if not read:
        return f"kubectl {bounded(command[3])} changes the cluster: a check runs only reads"
    return ""
