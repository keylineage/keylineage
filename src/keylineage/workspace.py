"""A workspace file: every input of a scan, named in one file that the CLI reads, and a page may write.

The inputs of a scan are each a flag today: the tree, what to leave unread, the probe records, and
what only the operator knows (`--deploys`, `--serves`, copies, and the rest). A workspace names
them together, so that what was read can be read again the same way, by anyone, from one file:

    keylineage = "workspace"
    version = 1
    root = "."                                  # the directory to read
    exclude = ["vendor/**"]
    address = [".=github.com/acme/api"]
    probe = ["probes/vault.json"]               # records written by `keylineage probe`
    avp_backend = "vault"
    deploys = ["deploy/prod=github.com/acme/api"]
    serves = ["api.acme.com/v1=github.com/acme/api"]
    copies = "statements/copies.toml"
    same_key = "statements/same-key.toml"
    non_secret = ["NODE_ENV"]
    probe_for = ["deploy/prod=probes/aws-prod.json"]  # of several probes of AWS or Vault, which a directory reads
    rendered = ["charts/api=renders/prod.yaml"]  # a chart in the tree, and its render from here

Each key is its flag's name, and takes what the flag takes, in the same form: the same code reads
both. A path (`root`, `probe`, `copies`, `same_key`, the FILE of `probe_for`) is from the workspace file's own directory,
so the file means the same wherever it is checked out. A key keylineage does not know is refused, as
a misspelt flag is: an input silently dropped would change what is read and say nothing.

A command that reads a tree takes the workspace file in the tree's place (`keylineage audit
keylineage.toml`). Flags given beside it add to its lists; a single value given both ways is refused,
since which of the two was meant is not known. The graph made from a workspace is the same bytes
as the one made from the same inputs as flags: it keeps no path of either.

Several roots are read as one tree, in place of `root`: each a `[[roots]]` table with `path`, and
`as`, the name its files are read under, always stated (decision am). A local checkout of
`github.com/acme/api` read `as = "github.com/acme/api"` is named exactly as `repos fetch` names
its copy, so `deploys`, `serves` and the GitHub probe join it the same way; the work folder
`repos fetch` wrote is a root `as = ""`, since its clones carry their names. A root takes its own
`exclude`, from its own top, and `repositories`, the only ones of it read, by their names in the
tree. A repository two roots give is refused, naming the `exclude` line that leaves one out
(decision an). The graph keeps each root's `as` and picked repositories, never its path:

    [[roots]]
    path = "../work"                            # what `keylineage repos fetch` wrote
    as = ""
    exclude = ["github.com/acme/api"]           # read from the local checkout instead
    repositories = ["github.com/acme/web", "github.com/acme/deploy"]

    [[roots]]
    path = "../api"
    as = "github.com/acme/api"

`sources` is refused until it is read.

The clusters a rotation reaches are declared as environments, each an `[environments.NAME]`
table, which `rotate plan kubernetes-sync --env NAME` reads (a scan does not):

    [environments.prod]
    context = "prod-eu"                         # one context of your kubeconfig
    namespaces = ["ml"]                         # one plan each
    paths = ["overlays/prod/**"]                # the manifests deployed there, as the graph names files
    renders = ["renders/prod.yaml"]             # a chart's render for it, as `rendered` gives one

`paths` are globs over the files of the tree, as `exclude`'s are: `*` stays inside one name, `**`
crosses directories. A glob of every file (`**`, `*/**`) is refused: it would take in every other
environment's manifests. A base an overlay takes in is read in the overlay's unit, so
`overlays/prod/**` takes in the base too, as deployed there. A chart's templates are the same files in
every environment, so a render is told by its own file, `renders`, down from the workspace file's
directory. Two environments may name one context only with no namespace in common.

An environment of several namespaces may say which manifests each namespace's plan takes, as a table:

    [environments.prod.namespaces]
    ml = ["overlays/prod-ml/**"]
    web = ["overlays/prod-web/**"]

A manifest that states no namespace, which `paths` alone take in, is then in no plan of it: which
namespace it is deployed to is not known.
"""

from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass, field
from typing import Any

from .model import bounded, open_regular, unshown
from .rotate import kubectl, kubernetes
from .walk import Root

MARKER = "workspace"
VERSION = 1
MAX_BYTES = 256 * 1024
MAX_ITEMS = 1000
MAX_ITEM = 1024
# One value each, and lists of values; the paths among them are from the workspace file's directory.
SINGLE = ("root", "avp_backend", "copies", "same_key", "ignore")
LISTS = (
    "exclude",
    "address",
    "probe",
    "deploys",
    "serves",
    "non_secret",
    "rendered",
    "probe_for",
    "var_file",
    "github_owner",
)
PATHS = frozenset({"root", "probe", "copies", "same_key", "ignore"})
LATER = frozenset({"sources"})
ROOT_KEYS = frozenset({"path", "as", "exclude", "repositories"})
MAX_ROOTS = 64
ENVIRONMENT_KEYS = frozenset({"context", "namespaces", "paths", "renders"})
MAX_ENVIRONMENTS = 32


@dataclass(frozen=True)
class Environment:
    """A cluster a rotation reaches: its context, its namespaces, and the manifests deployed to it.

    `renders` are paths made from the workspace file's directory.
    """

    name: str
    context: str
    namespaces: tuple[str, ...]
    paths: tuple[str, ...]
    renders: tuple[str, ...] = field(default=())
    # The globs each namespace's plan takes, when `namespaces` is a table; empty when it is a list.
    mapped: tuple[tuple[str, tuple[str, ...]], ...] = field(default=())

    def globs(self, namespace: str) -> tuple[str, ...]:
        """The globs that take a manifest into `namespace`'s plan alone.

        Args:
            namespace: One of the environment's namespaces.

        Returns:
            Its globs under `[environments.NAME.namespaces]`; none when `namespaces` is a list.
        """
        return dict(self.mapped).get(namespace, ())


@dataclass(frozen=True)
class Workspace:
    """A workspace file read and checked: its inputs, with each path made from the file's directory.

    `root` is the one directory read, or "" when `roots` names several.
    """

    root: str
    avp_backend: str = ""
    copies: str = ""
    same_key: str = ""
    ignore: str = ""
    exclude: tuple[str, ...] = field(default=())
    address: tuple[str, ...] = field(default=())
    probe: tuple[str, ...] = field(default=())
    deploys: tuple[str, ...] = field(default=())
    serves: tuple[str, ...] = field(default=())
    non_secret: tuple[str, ...] = field(default=())
    rendered: tuple[str, ...] = field(default=())
    var_file: tuple[str, ...] = field(default=())
    github_owner: tuple[str, ...] = field(default=())
    probe_for: tuple[str, ...] = field(default=())
    roots: tuple[Root, ...] = field(default=())
    environments: tuple[Environment, ...] = field(default=())


def is_workspace(path: str) -> bool:
    """Whether a command's source names a workspace file rather than a tree or a graph.

    Args:
        path: A command's source argument.

    Returns:
        True when the argument names a workspace file, rather than a tree or a graph.
    """
    return path.endswith(".toml") and not os.path.isdir(path)


def _text(key: str, value: object) -> str:
    if isinstance(value, str) and len(value) <= MAX_ITEM and unshown(value):
        raise ValueError(f"the workspace's {key} {unshown(value)}")
    if not isinstance(value, str) or not 0 < len(value) <= MAX_ITEM:
        raise ValueError(f"the workspace's {key} is text of 1 to {MAX_ITEM} characters")
    return value


def _name(value: object) -> str:
    """A name in the tree, as a root's `as` or a repository it picks: a path down from the top, or ""."""
    if value == "":
        return ""
    text = _text("root's as", value)
    parts = text.split("/")
    if text != text.strip() or "\\" in text or any(part in ("", ".", "..") for part in parts):
        raise ValueError(
            f"{bounded(text)!r} is not a name in the tree: a path down from its top, as github.com/acme/api"
        )
    return text


def load(path: str) -> Workspace:
    """The workspace in `path`, read and checked.

    Args:
        path: The workspace file to read.

    Returns:
        The workspace, checked.
    """
    name = bounded(os.path.basename(path))
    with open_regular(path) as handle:
        data = handle.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError(f"{name} is larger than a workspace file can be")
    try:
        found = tomllib.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as err:
        raise ValueError(f"{name} is not TOML: {bounded(str(err))}") from None
    if found.get("keylineage") != MARKER:
        raise ValueError(
            f'{name} is not a keylineage workspace: it has no line keylineage = "{MARKER}"'
        )
    if found.get("version") != VERSION:
        raise ValueError(
            f"{name} is a workspace of version {bounded(repr(found.get('version')))}; this build reads {VERSION}"
        )
    later = sorted(LATER & set(found))
    if later:
        raise ValueError(f"{name}: {', '.join(later)} is not read yet")
    unknown = sorted(
        set(found) - {"keylineage", "version", "roots", "environments", *SINGLE, *LISTS}
    )
    if unknown:
        raise ValueError(f"{name}: {bounded(', '.join(unknown))} is not a key of a workspace")
    if ("root" in found) == ("roots" in found):
        raise ValueError(
            f"{name}: a workspace names the directory to read, as root, or several, as [[roots]]; one of the two"
        )
    here = os.path.dirname(os.path.abspath(path))

    def place(key: str, value: str) -> str:
        if key in ("rendered", "var_file"):  # CHART=FILE, DIR=FILE: in the tree, the file from here
            chart, equals, file = value.partition("=")
            return f"{chart}={os.path.normpath(os.path.join(here, file))}" if equals else value
        if key == "probe_for":  # DIR=FILE: the file is from here, the directory of the tree
            directory, equals, file = value.rpartition("=")
            return f"{directory}={place('probe', file)}" if equals and file else value
        return os.path.normpath(os.path.join(here, value)) if key in PATHS else value

    def one(key: str) -> str:
        return place(key, _text(key, found[key])) if key in found else ""

    def many(key: str, table: dict[str, Any] = found) -> tuple[str, ...]:
        values = table.get(key, [])
        if not isinstance(values, list) or len(values) > MAX_ITEMS:
            raise ValueError(f"the workspace's {key} is a list of at most {MAX_ITEMS}")
        return tuple(place(key, _text(key, value)) for value in values)

    roots: list[Root] = []
    tables = found.get("roots", [])
    if not isinstance(tables, list) or len(tables) > MAX_ROOTS or ("roots" in found and not tables):
        raise ValueError(f"the workspace's roots are 1 to {MAX_ROOTS} [[roots]] tables")
    for table in tables:
        if not isinstance(table, dict):
            raise ValueError("each of the workspace's roots is a [[roots]] table")
        strange = sorted(set(table) - ROOT_KEYS)
        if strange:
            raise ValueError(f"{name}: {bounded(', '.join(strange))} is not a key of a root")
        if "path" not in table or "as" not in table:
            raise ValueError(
                f"{name}: each root names its directory, as path, and the name its files are read under, "
                'as as ("" for the work folder `repos fetch` wrote)'
            )
        roots.append(
            Root(
                place("root", _text("root's path", table["path"])),
                _name(table["as"]),
                many("exclude", table),
                tuple(_name(value) for value in many("repositories", table)),
            )
        )

    return Workspace(
        root=one("root"),
        roots=tuple(roots),
        environments=_environments(name, found.get("environments", {}), here),
        avp_backend=one("avp_backend"),
        copies=one("copies"),
        same_key=one("same_key"),
        ignore=one("ignore"),
        exclude=many("exclude"),
        address=many("address"),
        probe=many("probe"),
        deploys=many("deploys"),
        serves=many("serves"),
        non_secret=many("non_secret"),
        rendered=many("rendered"),
        var_file=many("var_file"),
        github_owner=many("github_owner"),
        probe_for=many("probe_for"),
    )


def _environments(name: str, tables: object, here: str) -> tuple[Environment, ...]:
    """The `[environments.NAME]` tables, each checked; two of one context have no namespace in common."""
    if not isinstance(tables, dict) or len(tables) > MAX_ENVIRONMENTS:
        raise ValueError(
            f"{name}: environments are at most {MAX_ENVIRONMENTS} [environments.NAME] tables"
        )
    found: list[Environment] = []
    for env, entry in tables.items():
        # A plan's input, and a part of a file's name: plain, short, lower case.
        if not re.fullmatch(kubernetes.ENVIRONMENT, env):
            raise ValueError(
                f"{name}: {bounded(env)!r} is not an environment's name: lower-case letters, digits and -, at most 32"
            )
        if not isinstance(entry, dict):
            raise ValueError(f"{name}: environment {env} is an [environments.{env}] table")
        extra = sorted(set(entry) - ENVIRONMENT_KEYS)
        if extra:
            raise ValueError(f"{name}: {bounded(', '.join(extra))} is not a key of an environment")
        context = entry.get("context")
        if not isinstance(context, str) or not re.fullmatch(kubectl.CONTEXT, context):
            raise ValueError(
                f"{name}: environment {env} names one context of your kubeconfig, as context"
            )

        def listed(
            key: str,
            pattern: str,
            what: str,
            entry: dict[str, Any] = entry,
            env: str = env,
            label: str = "",
        ) -> tuple[str, ...]:
            values = entry.get(key, [])
            for value in values if isinstance(values, list | dict) else ():
                if isinstance(value, str) and len(value) <= MAX_ITEM and unshown(value):
                    raise ValueError(
                        f"{name}: environment {env}'s {label or key}: an entry {unshown(value)}"
                    )
            if (
                key == "namespaces"
                and isinstance(values, dict)
                and 0 < len(values) <= MAX_ITEMS
                and all(isinstance(v, str) and re.fullmatch(pattern, v) for v in values)
            ):
                return tuple(values)
            if (
                not isinstance(values, list)
                or len(values) > MAX_ITEMS
                or not all(isinstance(v, str) and re.fullmatch(pattern, v) for v in values)
                or len(set(values)) != len(values)
            ):
                raise ValueError(
                    f"{name}: environment {env}'s {label or key} are {what}, each once"
                )
            return tuple(values)

        namespaces = listed("namespaces", kubectl.NAMESPACE, "Kubernetes namespaces")
        paths = listed("paths", r"[^\x00-\x1f\x7f]{1,1024}", "globs of the tree's files")
        renders = listed("renders", r"[^\x00-\x1f\x7f]{1,1024}", "a chart's rendered files")
        # `namespaces` as a table: each namespace's own manifests.
        table = entry.get("namespaces")
        table = table if isinstance(table, dict) else {}
        mapped = tuple(
            (
                namespace,
                listed(
                    namespace,
                    r"[^\x00-\x1f\x7f]{1,1024}",
                    "globs of the tree's files",
                    table,
                    label=f"namespaces.{namespace}",
                ),
            )
            for namespace in (namespaces if table else ())
        )
        if not namespaces or not (paths or renders or any(globs for _, globs in mapped)):
            raise ValueError(
                f"{name}: environment {env} names its namespaces, and its manifests as paths or renders"
            )
        for glob in [*paths, *(glob for _, globs in mapped for glob in globs)]:
            climbs = {"", ".", ".."} & set(glob.split("/"))
            # A path from `/` has an empty first part: it climbs out as `..` does.
            if "\\" in glob or climbs:
                raise ValueError(
                    f"{name}: environment {env}'s path {bounded(glob)!r} is not a glob of the tree's files: "
                    f"a path down from its top, as overlays/{env}/**"
                )
            # A glob of every file takes in every other environment's manifests too, without a word.
            parts = glob.split("/")
            if set(parts) <= {"*", "**"}:
                depth = len(parts) - 1
                every = (
                    "every file of the tree"
                    if "**" in parts
                    else "every top-level file and folder of the tree"
                    if not depth
                    else f"every file and folder {depth} down in the tree"
                )
                raise ValueError(
                    f"{name}: environment {env}'s path {bounded(glob)!r} takes in {every}, every other "
                    f"environment's too: name the manifests deployed there, as overlays/{env}/**"
                )
        for render in renders:
            if os.path.isabs(render) or "\\" in render or ".." in render.split("/"):
                raise ValueError(
                    f"{name}: environment {env}'s render {bounded(render)!r} is not a file down from the "
                    "workspace file's directory"
                )
        for other in found:
            shared = sorted(set(other.namespaces) & set(namespaces))
            if other.context == context and shared:
                raise ValueError(
                    f"{name}: environments {other.name} and {env} both name context {context} and namespace {shared[0]}: "
                    "one namespace of one cluster is one environment"
                )
        found.append(
            Environment(
                env,
                context,
                namespaces,
                paths,
                tuple(os.path.normpath(os.path.join(here, r)) for r in renders),
                mapped,
            )
        )
    return tuple(found)
