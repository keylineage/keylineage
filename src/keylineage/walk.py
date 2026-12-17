"""The walk: which files are read, in a fixed order, and which unit each belongs to.

The scanned tree is untrusted. Symbolic links are never followed, a file over the size cap or
not UTF-8 is skipped with a note, and exclusion happens here, so an excluded file is never read
and defines no unit.
"""

from __future__ import annotations

import os
import posixpath
import re
import stat
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field

import icontract

from .model import Note, bounded

MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_DIR_DEPTH = 64
MAX_GITIGNORE_RULES = 2000
MAX_GITIGNORE_PATTERN = 512

SKIP_DIRS = frozenset(
    {
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".tox",
        ".terraform",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".next",
        ".nuxt",
        ".svelte-kit",
        ".turbo",
        ".yarn",
        "bower_components",
        # Git worktrees kept inside a repository: each is another checkout of it, which would be read as one more.
        ".worktrees",
    }
)
_SKILL_DIRS = (
    ".github/skills",
    ".claude/skills",
    ".cursor/skills",
    ".agents/skills",
    ".codex/skills",
    ".gemini/skills",
)

# Routing is by extension only; content is never sniffed.
WRITTEN_EXTS = frozenset(
    {
        ".yaml",
        ".yml",
        ".json",
        ".tf",
        ".tofu",
        ".tfvars",
        ".hcl",
        ".bicep",
        ".bicepparam",
        ".tpl",
        ".tmpl",
        ".ctmpl",
        ".template",
        ".gotmpl",
        ".gtpl",
        ".tftpl",
        ".j2",
        ".jinja",
        ".jinja2",
        ".hbs",
        ".erb",
        ".nomad",
        ".ini",
        ".cfg",
        ".conf",
        ".toml",
        ".py",
    }
)
YAML_EXTS = frozenset({".yaml", ".yml"})
JAVASCRIPT_EXTS = frozenset({".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"})
CODE_EXTS = frozenset({".rs", ".go", ".java"})  # read for their environment reads, and their words
SHELL_EXTS = frozenset({".sh", ".bash"})
# C and C++, by their extension exactly, as their compilers take them (item 34): `.c` is C; a `.h` may be either
C_FAMILY_EXTS = frozenset({".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx"})
# Buildkite's repository hooks: shell scripts with no extension, under `.buildkite/hooks/` (`readers/buildkite.py`)
BUILDKITE_HOOKS = frozenset(
    {
        "post-checkout",
        "pre-command",
        "command",
        "post-command",
        "pre-artifact",
        "post-artifact",
        "pre-exit",
    }
)  # shell scripts: their environment reads, the keys curl sends, and their words
# Spring's configuration files: read for the placeholders in their values
SPRING_CONFIG = re.compile(r"(?:application|bootstrap)(?:-[A-Za-z0-9_.-]+)?\.(?:properties|ya?ml)")
# Files that set environment variables, by name (`readers/places.py`): Compose files, Dockerfiles, .env files
COMPOSE_FILE = re.compile(r"(?:docker-)?compose(?:[-.][A-Za-z0-9_.-]+)?\.ya?ml")
DOCKERFILE = re.compile(
    r"(?:Dockerfile|Containerfile)(?:\.[A-Za-z0-9_-]+)?|[A-Za-z0-9_.-]+\.[Dd]ockerfile"
)
DOTENV = re.compile(r"\.env(?:\.[A-Za-z0-9_.-]+)?|[A-Za-z0-9_.-]+\.env")
_COMPOUND_DOTENV = re.compile(
    r"[A-Za-z0-9_.-]+\.env\.(?:template|tmpl|tpl|ctmpl|gotmpl|gtpl|j2|jinja|jinja2|hbs|erb"
    r"|example|sample|dist|local|dev|development|prod|production|staging|stage|test|testing|ci)"
)
_SOPS_ENCRYPTED_FILE = re.compile(
    r"(?:[A-Za-z0-9_.-]+\.)?(?:enc|sops)\.(?:ya?ml|json|env|ini)"
    r"|(?:[A-Za-z0-9_.-]+\.)?(?:ya?ml|json|env|ini)\.enc"
    r"|\.env\.(?:enc|sops)"
)
_TELLER_FILES = frozenset({".teller.yml", ".teller.yaml"})
_SUMMON_FILES = frozenset({"secrets.yml", "secrets.yaml", "summon.yml", "summon.yaml"})
_SOPS_CONFIG_FILES = frozenset({".sops.yaml", ".sops.yml"})

KUSTOMIZATION_FILES = frozenset({"kustomization.yaml", "kustomization.yml", "Kustomization"})
# A kustomization file named otherwise (`KUSTOMIZATION.YAML`, `Kustomization.yaml`) is one kustomize finds
# where its folder's filesystem gives it for one of kustomize's own names (macOS's, Windows', a casefolded
# folder), by whatever rule that filesystem folds names by; elsewhere (Linux's) it is inert. So each folder is
# asked (`kustomize_finds`), never a rule of case.


def identity(path: str) -> tuple[int, int] | None:
    """The entry a path names on its folder's own filesystem (its device and inode), or None for none.

    Args:
        path: A path on disk.

    Returns:
        The entry's device and inode; None when the path names nothing, or cannot be asked.
    """
    try:
        found = os.lstat(path)
    except OSError:
        return None
    return (found.st_dev, found.st_ino)


def _own_entries(folder: str) -> set[tuple[int, int]]:
    """What a folder gives for kustomize's own names, each asked once: the entries kustomize finds there."""
    return {
        found
        for own in sorted(KUSTOMIZATION_FILES)
        if (found := identity(os.path.join(folder, own))) is not None
    }


def kustomize_finds(folder: str, name: str) -> bool:
    """Whether kustomize, asking a folder for its kustomization by its own names, finds this file.

    One of its own names is found as it is. Any other is found when the folder gives that very file
    for one of its own names: a question of the folder's own filesystem, whatever rule it folds
    names by and whatever the folders above it are on.

    Args:
        folder: The folder on disk.
        name: A file's name in it.

    Returns:
        True when kustomize takes the file as the folder's kustomization.
    """
    if name in KUSTOMIZATION_FILES:
        return True
    owns = _own_entries(folder)
    return bool(owns) and identity(os.path.join(folder, name)) in owns


def kustomization_files(
    files: Sequence[str], where: Mapping[str, tuple[str, str]]
) -> frozenset[str]:
    """The files of a tree kustomize takes as their folder's kustomization (`kustomize_finds`).

    Each folder on disk is asked once for kustomize's own names; a file in one that gives none is
    not asked.

    Args:
        files: The files of the tree.
        where: Where each is on disk, as the walk gives it: its root, and its path from it.

    Returns:
        Those files, by their names in the tree.
    """
    found = {rel for rel in files if posixpath.basename(rel) in KUSTOMIZATION_FILES}
    folders: dict[str, list[tuple[str, str]]] = {}
    for rel in files:
        if rel in found or rel not in where:
            continue
        place = os.path.join(*where[rel])
        folders.setdefault(os.path.dirname(place), []).append((rel, place))
    for folder, placed in folders.items():
        owns = _own_entries(folder)
        if owns:
            found |= {rel for rel, place in placed if identity(place) in owns}
    return frozenset(found)


# A glob's parts: a character as written, `?` (one character of a name), `*` (any of a name), `**/`
# (any whole directories) and a last `**` (anything).
_CHAR, _ONE, _STAR, _DIRS, _ANY = range(5)


class Glob:
    """A glob over the whole relative path, matched by stepping through it once: never by backtracking.

    A regular expression of several `*` and `**` tries every split of a long name between them, which
    takes minutes for a glob of twenty characters. Here every place the glob may be at is kept at once,
    so a match takes time in proportion to the path's length times the glob's.
    """

    def __init__(self, pattern: str) -> None:
        self.pattern = pattern
        parts: list[tuple[int, str]] = []
        i = 0
        while i < len(pattern):
            if pattern.startswith("**/", i):
                parts.append((_DIRS, ""))
                i += 3
            elif pattern.startswith("**", i):
                parts.append((_ANY, ""))
                i += 2
            elif pattern[i] == "*":
                parts.append((_STAR, ""))
                i += 1
            elif pattern[i] == "?":
                parts.append((_ONE, ""))
                i += 1
            else:
                parts.append((_CHAR, pattern[i]))
                i += 1
        self.parts = tuple(parts)

    def _closed(self, places: set[tuple[int, bool]]) -> set[tuple[int, bool]]:
        """The places, with each place a part that may match nothing lets the glob be at past it."""
        todo = list(places)
        while todo:
            at, inside = todo.pop()
            if (
                not inside
                and at < len(self.parts)
                and self.parts[at][0] in (_STAR, _DIRS, _ANY)
                and (at + 1, False) not in places
            ):
                places.add((at + 1, False))
                todo.append((at + 1, False))
        return places

    def fullmatch(self, text: str) -> bool:
        """Whether the glob matches the whole of `text`.

        Args:
            text: A relative path.

        Returns:
            True when the glob matches all of it.
        """
        # A place is the part the glob is at, and whether it is inside a name a `**/` began.
        places = self._closed({(0, False)})
        for char in text:
            moved: set[tuple[int, bool]] = set()
            for at, inside in places:
                if at == len(self.parts):
                    continue
                kind, wanted = self.parts[at]
                if kind == _DIRS:
                    if char != "/":
                        moved.add((at, True))
                    elif inside:
                        moved.add((at, False))
                elif kind == _ANY:
                    moved.add((at, False))
                elif kind == _STAR:
                    if char != "/":
                        moved.add((at, False))
                elif kind == _ONE:
                    if char != "/":
                        moved.add((at + 1, False))
                elif char == wanted:
                    moved.add((at + 1, False))
            if not moved:
                return False
            places = self._closed(moved)
        return (len(self.parts), False) in places


def compile_glob(pattern: str) -> Glob:
    """A glob over the whole relative path: `*` stays inside one name, `**` crosses directories.

    Args:
        pattern: A glob, relative to the tree's root.

    Returns:
        The glob, whose `fullmatch` says whether it matches a whole relative path.
    """
    return Glob(pattern)


@dataclass(frozen=True)
class _IgnoreRule:
    """One parsed `.gitignore` line compiled onto a linear-time `Glob` automaton."""

    glob: Glob
    negated: bool
    dir_only: bool
    anchored: bool


def _parse_gitignore(text: str) -> tuple[_IgnoreRule, ...]:
    """Parse `.gitignore` text into bounded, linear-time `Glob` rules (no regexes, no backtracking)."""
    rules: list[_IgnoreRule] = []
    for raw_line in text.split("\n"):
        line = raw_line.rstrip("\r")
        # Strip trailing unescaped spaces per gitignore(5).
        end = len(line)
        while end > 0 and line[end - 1] == " ":
            bs = 0
            idx = end - 2
            while idx >= 0 and line[idx] == "\\":
                bs += 1
                idx -= 1
            if bs % 2 == 1:
                break
            end -= 1
        line = line[:end]
        if not line or line.startswith("#"):
            continue
        negated = False
        if line.startswith("!"):
            negated = True
            line = line[1:]
        elif line.startswith(("\\#", "\\!")):
            line = line[1:]
        if not line or len(line) > MAX_GITIGNORE_PATTERN:
            continue
        dir_only = line.endswith("/")
        if dir_only:
            line = line[:-1]
        if not line:
            continue
        # Remove backslashes before spaces at the end (e.g. `foo\ ` -> `foo `).
        line = line.replace("\\ ", " ")
        anchored = "/" in line
        if line.startswith("/"):
            line = line[1:]
        if not line:
            continue
        if len(rules) >= MAX_GITIGNORE_RULES:
            # Fail closed: never apply a truncated ruleset that may have dropped trailing `!` negations.
            return ()
        rules.append(_IgnoreRule(Glob(line), negated, dir_only, anchored))
    return tuple(rules)


def _rule_matches(rule: _IgnoreRule, subpath: str, is_dir: bool) -> bool:
    """Return whether `_IgnoreRule` matches `subpath` (relative to the `.gitignore` directory)."""
    if rule.dir_only and not is_dir:
        return False
    if rule.anchored:
        return rule.glob.fullmatch(subpath)
    return rule.glob.fullmatch(posixpath.basename(subpath))


def gitignored_dotenvs(
    files: Sequence[str],
    where: Mapping[str, tuple[str, str]],
    repositories: Collection[str] = frozenset(),
) -> frozenset[str]:
    """Return the dotenv files in `files` matched by an enclosing in-repository `.gitignore`.

    Reads `.gitignore` files strictly inside the already-walked tree via `read_text` (regular
    files only, `O_NOFOLLOW`, bounded bytes, never runs external programs) and evaluates patterns using
    non-backtracking `Glob` automata scoped to each `.gitignore`'s directory and repository.

    Args:
        files: Walked relative POSIX file paths in the tree.
        where: Mapping from relative path to `(root_dir, inner_rel)` as returned by `walk_roots`.
        repositories: Known repository root paths in the tree, for cross-repo isolation.

    Returns:
        Frozenset of dotenv relative paths matched by an enclosing `.gitignore`.
    """
    dotenvs = [rel for rel in files if is_dotenv(rel)]
    if not dotenvs:
        return frozenset()
    repos = frozenset(repositories)
    rules_by_dir: dict[str, tuple[_IgnoreRule, ...]] = {}
    for rel in files:
        if posixpath.basename(rel) != ".gitignore" or rel not in where:
            continue
        base, inner = where[rel]
        text = read_text(base, rel, inner)
        if not isinstance(text, str):
            continue
        parsed = _parse_gitignore(text)
        if parsed:
            folder = posixpath.dirname(rel)
            rules_by_dir[folder] = parsed
    if not rules_by_dir:
        return frozenset()

    def _ancestors(folder: str, repo: str) -> list[str]:
        """Directories from the repository root down to `folder` that hold parsed `.gitignore` rules."""
        chain: list[str] = []
        cur = folder
        repo_prefix = "" if repo in ("", ".") else repo
        while True:
            if cur in rules_by_dir:
                chain.append(cur)
            if cur == repo_prefix or cur == "":
                break
            parent = posixpath.dirname(cur)
            if parent == cur:
                break
            cur = parent
        chain.reverse()
        return chain

    def _is_ignored(target: str, is_dir: bool, repo: str) -> bool:
        folder = posixpath.dirname(target)
        ignored = False
        for rule_dir in _ancestors(folder, repo):
            subpath = target[len(rule_dir) + 1 :] if rule_dir else target
            for rule in rules_by_dir[rule_dir]:
                if _rule_matches(rule, subpath, is_dir):
                    ignored = not rule.negated
        return ignored

    ignored_files: set[str] = set()
    for rel in dotenvs:
        repo = repository_of(rel, repos) if repos else "."
        # First check whether any ancestor directory inside the repo is ignored (git does not descend into ignored dirs).
        repo_prefix = "" if repo in ("", ".") else repo
        inner_rel = (
            rel[len(repo_prefix) + 1 :]
            if repo_prefix and rel.startswith(repo_prefix + "/")
            else rel
        )
        parts = inner_rel.split("/")
        dir_ignored = False
        for depth in range(1, len(parts)):
            anc = "/".join(parts[:depth])
            anc_full = f"{repo_prefix}/{anc}" if repo_prefix else anc
            if _is_ignored(anc_full, True, repo):
                dir_ignored = True
                break
        if dir_ignored or _is_ignored(rel, False, repo):
            ignored_files.add(rel)
    return frozenset(ignored_files)


def _plain_name(name: str) -> bool:
    return all(ord(c) >= 32 and ord(c) != 127 for c in name)


def _utf8_name(name: str) -> bool:
    """Whether a name can be written as UTF-8: a file name that is not valid UTF-8 reaches Python with lone surrogates."""
    try:
        name.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _agent_worktrees(rel: str) -> bool:
    """Whether a directory is where Claude Code keeps its worktrees: `.claude/worktrees`, at any depth.

    By the two names together: a directory called `worktrees` may be anyone's, and what else
    `.claude` holds is read.
    """
    return rel == ".claude/worktrees" or rel.endswith("/.claude/worktrees")


def _in_agent_skills(rel: str) -> bool:
    """Whether a path is an agent skills directory or sits inside one (e.g. `.github/skills/...`).

    Skill directories hold prompt documentation (`SKILL.md`) and are often symlinked across agent
    folders; ignoring symlinks inside them prevents a symlinked skill from failing closed and
    downgrading every unused secret in the workspace to `file-not-read`, while regular `.md` files
    under them can still be scanned for mentions of already-ingested environment variables.
    """
    return any(
        rel == d or rel.startswith(f"{d}/") or f"/{d}/" in rel or rel.endswith(f"/{d}")
        for d in _SKILL_DIRS
    )


def is_skill_md(rel: str) -> bool:
    """Return whether `rel` is a Markdown file inside an agent skills directory (e.g. `.github/skills/*/SKILL.md`).

    Args:
        rel: The file's repository-relative path.

    Returns:
        True when the file is a `.md` file under an agent skills directory.
    """
    return _in_agent_skills(rel) and posixpath.splitext(rel)[1].lower() == ".md"


def walk(
    root: str, exclude: Sequence[str] = (), prefix: str = "", own: Sequence[str] = ()
) -> tuple[list[str], list[Note], frozenset[str]]:
    """Walk `root` and collect regular files, skip notes, and repository roots.

    Args:
        root: Directory path to traverse without following symlinks.
        exclude: Glob patterns of paths or directories to omit, in the tree's paths.
        prefix: Where `root` sits in the tree (a root's `as`); "" when it is the tree. Every
            path returned is under it, and `root`'s own top is a repository of that name.
        own: Glob patterns to omit from `root`'s own top, as a root's `exclude` names them.

    Returns:
        Tuple of `(sorted_posix_files, notes, repository_roots)`.
    """
    patterns = [compile_glob(p) for p in exclude]
    owned = [compile_glob(p) for p in own]
    lead = f"{prefix}/" if prefix else ""

    def excluded(rel: str, is_dir: bool) -> bool:
        tree = lead + rel
        return any(
            p.fullmatch(tree) or (is_dir and p.fullmatch(tree + "/")) for p in patterns
        ) or any(p.fullmatch(rel) or (is_dir and p.fullmatch(rel + "/")) for p in owned)

    files: list[str] = []
    notes: list[Note] = []
    repositories: set[str] = set()
    stack: list[tuple[str, str, int]] = [(root, "", 0)]
    while stack:
        abs_dir, rel_dir, depth = stack.pop()
        try:
            entries = sorted(os.scandir(abs_dir), key=lambda e: e.name)
        except OSError as err:
            notes.append(Note(rel_dir or ".", "unreadable", err.strerror or ""))
            continue
        for entry in entries:
            rel = f"{rel_dir}/{entry.name}" if rel_dir else entry.name
            if entry.name == ".git":
                # A directory, or the file a worktree or submodule has. Never read, only noted.
                repositories.add(rel_dir or ".")
                continue
            if not _plain_name(entry.name):
                notes.append(Note(bounded(rel), "name-has-control-characters"))
                continue
            if not _utf8_name(entry.name):
                notes.append(Note(bounded(rel), "name-not-utf-8"))
                continue
            if entry.is_symlink():
                if not _in_agent_skills(rel):
                    notes.append(Note(rel, "symlink-not-followed"))
                continue
            if entry.is_dir(follow_symlinks=False):
                if entry.name in SKIP_DIRS or _agent_worktrees(rel) or excluded(rel, True):
                    continue
                if depth + 1 >= MAX_DIR_DEPTH:
                    notes.append(Note(rel, "too-deep"))
                    continue
                stack.append((entry.path, rel, depth + 1))
            elif entry.is_file(follow_symlinks=False) and not excluded(rel, False):
                files.append(rel)
    if prefix:
        files = [lead + rel for rel in files]
        notes = [Note(bounded(lead + note.file), note.kind, note.detail) for note in notes]
        repositories = {lead + rel if rel != "." else prefix for rel in repositories} | {prefix}
    files.sort()
    return files, notes, frozenset(repositories)


@dataclass(frozen=True)
class Root:
    """One directory read into the tree: where it is, the name its files are read under, and what of it is read.

    `name` is the root's `as`: "" for a root that is the tree's top (one checkout, or the work
    folder `repos fetch` wrote, whose clones carry their names), else the path its files sit
    under, which is a repository of that name. `exclude` is from the root's own top.
    `repositories`, when given, are the only ones read, by their names in the tree.
    """

    path: str
    name: str = ""
    exclude: tuple[str, ...] = field(default=())
    repositories: tuple[str, ...] = field(default=())


def walk_roots(
    roots: Sequence[Root], exclude: Sequence[str] = ()
) -> tuple[list[str], list[Note], frozenset[str], dict[str, tuple[str, str]]]:
    """Walk each root into one tree: its files, notes and repositories, and where each file is read from.

    The last is each file's (root directory, path from it). Refused, naming the roots: two roots
    giving one repository or one file, a root whose `as` is inside another's, and a repository
    picked that the root does not hold.

    Args:
        roots: The roots to walk, each with its `as` name.
        exclude: Path globs to leave out.

    Returns:
        The files, the notes, the repositories, and each file's (root directory, path from it).
    """
    files: list[str] = []
    notes: list[Note] = []
    repositories: set[str] = set()
    where: dict[str, tuple[str, str]] = {}
    given: dict[str, int] = {}
    provided: dict[str, int] = {}
    named = [root.name for root in roots if root.name]
    for at, first in enumerate(named):
        for second in named[at + 1 :]:
            if first == second or first.startswith(f"{second}/") or second.startswith(f"{first}/"):
                raise ValueError(
                    f"two roots are read as {bounded(first)!r} and {bounded(second)!r}: one would be inside the other"
                )
    for number, root in enumerate(roots):
        found, found_notes, found_repositories = walk(root.path, exclude, root.name, root.exclude)
        if root.repositories:
            missing = sorted(set(root.repositories) - found_repositories)
            if missing:
                raise ValueError(
                    f"the root at {bounded(root.path)} holds no repository {bounded(missing[0])!r}; it holds: "
                    f"{bounded(', '.join(sorted(found_repositories)) or 'none')}"
                )

            def picked(rel: str, chosen: tuple[str, ...] = root.repositories) -> bool:
                return any(rel == pick or rel.startswith(f"{pick}/") for pick in chosen)

            found = [rel for rel in found if picked(rel)]
            found_notes = [note for note in found_notes if picked(note.file)]
            found_repositories = frozenset(rel for rel in found_repositories if picked(rel))
        for repository in sorted(found_repositories):
            if repository in given:
                raise _twice(repository, roots[given[repository]], root)
            given[repository] = number
        for other in roots:
            if other is not root and other.name:
                inside = next((rel for rel in found if rel.startswith(f"{other.name}/")), None)
                if inside is not None:
                    raise _twice(other.name, root, other)
        for rel in found:
            if rel in provided:
                raise _twice(rel, roots[provided[rel]], root)
            provided[rel] = number
            where[rel] = (root.path, rel[len(root.name) + 1 :] if root.name else rel)
        files += found
        notes += found_notes
        repositories |= found_repositories
    files.sort()
    return files, notes, frozenset(repositories), where


def _twice(repository: str, first: Root, second: Root) -> ValueError:
    """The refusal of a repository two roots give: which one is meant is the operator's to say.

    The hint is to leave it out of the unnamed root (the work folder), where its path from the
    root's top is its name: two named roots cannot give one, since one would be inside the other.
    """
    keep, drop = (second, first) if second.name else (first, second)
    return ValueError(
        f"{bounded(repository)!r} is given by two roots, {bounded(first.path)} and {bounded(second.path)}: "
        f'leave one out. To read the one at {bounded(keep.path)}, add exclude = ["{bounded(repository)}"] '
        f"to the root at {bounded(drop.path)}"
    )


def is_kustomization(rel: str, found: Collection[str] = frozenset()) -> bool:
    """Return whether `rel` is a Kustomize manifest: `kustomization.yaml`, `.yml`, or `Kustomization`.

    Args:
        rel: The file's repository-relative path.
        found: The files kustomize finds under another name, as the scan asked each folder
            (`kustomization_files`).

    Returns:
        True when kustomize takes the file as its folder's kustomization.
    """
    return posixpath.basename(rel) in KUSTOMIZATION_FILES or rel in found


def routed(rel: str, found: Collection[str] = frozenset()) -> bool:
    """Return whether any scanner reader handles `rel`.

    Go, Rust, Java, C/C++, and shell files match exact extension case just as their
    toolchains do (for example, `go build` ignores `Main.GO`).

    Args:
        rel: The file's repository-relative path.
        found: The files kustomize finds under another name (`is_kustomization`).

    Returns:
        True when some reader reads the file.
    """
    ext = posixpath.splitext(rel)[1]
    return (
        ext.lower() in WRITTEN_EXTS | JAVASCRIPT_EXTS
        or ext in CODE_EXTS | SHELL_EXTS | C_FAMILY_EXTS
        or is_spring_config(rel)
        or is_dockerfile(rel)
        or is_dotenv(rel)
        or is_envrc(rel)
        or is_sops_encrypted(rel)
        or is_buildkite_hook(rel)
        or is_kustomization(rel, found)
    )


def is_envrc(rel: str) -> bool:
    """Return whether `rel` is a direnv `.envrc` script (read as shell).

    Args:
        rel: The file's repository-relative path.

    Returns:
        True when the file's basename is `.envrc`.
    """
    return posixpath.basename(rel) == ".envrc"


def is_buildkite_hook(rel: str) -> bool:
    """A Buildkite repository hook, by its place and name: read as a shell script, wherever its repository's top is.

    Args:
        rel: The file's repository-relative path.

    Returns:
        True when the file is a Buildkite repository hook, read as a shell script.
    """
    folder, name = posixpath.split(rel)
    return name in BUILDKITE_HOOKS and (
        folder == ".buildkite/hooks" or folder.endswith("/.buildkite/hooks")
    )


def is_python(rel: str) -> bool:
    """Return whether `rel` is a Python source file (`.py`).

    Args:
        rel: The file's repository-relative path.

    Returns:
        True when the file is a Python source file (`.py`).
    """
    return posixpath.splitext(rel)[1].lower() == ".py"


def is_javascript(rel: str) -> bool:
    """Return whether `rel` is a JavaScript or TypeScript source file.

    Args:
        rel: The file's repository-relative path.

    Returns:
        True when the file is a JavaScript or TypeScript source file.
    """
    return posixpath.splitext(rel)[1].lower() in JAVASCRIPT_EXTS


def is_rust(rel: str) -> bool:
    """Return whether `rel` is a Rust source file (`.rs`).

    Args:
        rel: The file's repository-relative path.

    Returns:
        True when the file is a Rust source file (`.rs`).
    """
    return posixpath.splitext(rel)[1] == ".rs"


def is_java(rel: str) -> bool:
    """Return whether `rel` is a Java source file (`.java`).

    Args:
        rel: The file's repository-relative path.

    Returns:
        True when the file is a Java source file (`.java`).
    """
    return posixpath.splitext(rel)[1] == ".java"


def is_shell(rel: str) -> bool:
    """Return whether `rel` is a shell script (`.sh`, `.bash`, `.zsh`).

    Args:
        rel: The file's repository-relative path.

    Returns:
        True when the file is a shell script (`.sh`, `.bash` or `.zsh`).
    """
    return posixpath.splitext(rel)[1] in SHELL_EXTS


def is_compose(rel: str) -> bool:
    """Return whether `rel` is a Docker Compose file.

    Args:
        rel: The file's repository-relative path.

    Returns:
        True when the file is a Docker Compose file.
    """
    return COMPOSE_FILE.fullmatch(posixpath.basename(rel)) is not None


def is_dockerfile(rel: str) -> bool:
    """Return whether `rel` is a Dockerfile.

    Args:
        rel: The file's repository-relative path.

    Returns:
        True when the file is a Dockerfile.
    """
    return DOCKERFILE.fullmatch(posixpath.basename(rel)) is not None


def is_dotenv(rel: str) -> bool:
    """Return whether `rel` is a `.env` file (including compound templates such as `.vault_local.env.template`).

    Args:
        rel: The file's repository-relative path.

    Returns:
        True when the file is a `.env` file.
    """
    name = posixpath.basename(rel)
    return DOTENV.fullmatch(name) is not None or _COMPOUND_DOTENV.fullmatch(name) is not None


def is_spring_config(rel: str) -> bool:
    """Return whether `rel` is a Spring Boot configuration file.

    Args:
        rel: The file's repository-relative path.

    Returns:
        True when the file is a Spring Boot configuration file.
    """
    return SPRING_CONFIG.fullmatch(posixpath.basename(rel)) is not None


def is_c_family(rel: str) -> bool:
    """Return whether `rel` is a C or C++ source or header file.

    Args:
        rel: The file's repository-relative path.

    Returns:
        True when the file is a C or C++ source or header file.
    """
    return posixpath.splitext(rel)[1] in C_FAMILY_EXTS


def is_go(rel: str) -> bool:
    """Return whether `rel` is a Go source file (`.go`).

    Args:
        rel: The file's repository-relative path.

    Returns:
        True when the file is a Go source file (`.go`).
    """
    return posixpath.splitext(rel)[1] == ".go"


def is_yaml(rel: str) -> bool:
    """Return whether `rel` is a YAML file (`.yaml` or `.yml`).

    Args:
        rel: The file's repository-relative path.

    Returns:
        True when the file is a YAML file (`.yaml` or `.yml`).
    """
    return posixpath.splitext(rel)[1].lower() in YAML_EXTS


def is_nomad(rel: str) -> bool:
    """Return whether `rel` is a HashiCorp Nomad jobspec (`.nomad` or `.nomad.hcl`).

    Args:
        rel: The file's repository-relative path.

    Returns:
        True when the file is a Nomad jobspec.
    """
    return rel.lower().endswith((".nomad", ".nomad.hcl"))


def is_teller(rel: str) -> bool:
    """Return whether `rel` is a Teller configuration file (`.teller.yml` or `.teller.yaml`).

    Args:
        rel: The file's repository-relative path.

    Returns:
        True when the file is a Teller configuration file.
    """
    return posixpath.basename(rel).lower() in _TELLER_FILES


def is_summon(rel: str) -> bool:
    """Return whether `rel` has a Summon configuration filename (`secrets.yml`, `summon.yml`, etc.).

    Args:
        rel: The file's repository-relative path.

    Returns:
        True when the file's basename matches a Summon secrets manifest name.
    """
    return posixpath.basename(rel).lower() in _SUMMON_FILES


def is_sops_config(rel: str) -> bool:
    """Return whether `rel` is a `.sops.yaml` or `.sops.yml` creation-rules file.

    Args:
        rel: The file's repository-relative path.

    Returns:
        True when the file's basename is `.sops.yaml` or `.sops.yml`.
    """
    return posixpath.basename(rel).lower() in _SOPS_CONFIG_FILES


def is_sops_encrypted(rel: str) -> bool:
    """Return whether `rel` has a SOPS-encrypted filename (`*.enc.yaml`, `*.enc.json`, `*.enc.env`, etc.).

    Args:
        rel: The file's repository-relative path.

    Returns:
        True when the file's basename matches a SOPS-encrypted naming convention.
    """
    return _SOPS_ENCRYPTED_FILE.fullmatch(posixpath.basename(rel).lower()) is not None


def read_text(root: str, rel: str, inner: str = "") -> str | Note:
    """The file's text, or a note saying why it was not read.

    `inner` is the file's path from `root` when it is not `rel`, its path in the tree: a file of a
    root read under its `as`. A note names the file by `rel`.

    Args:
        root: The root directory of the tree.
        rel: The file's path, as the tree names it.
        inner: The file's path from `root` when it differs from `rel`, as for a root read under its `as`; empty otherwise.

    Returns:
        The file's text, or a note saying why it was not read.
    """
    path = os.path.join(root, *(inner or rel).split("/"))
    try:
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode):
            return Note(rel, "not-a-regular-file")
        if info.st_size > MAX_FILE_BYTES:
            return Note(rel, "too-large", f"over {MAX_FILE_BYTES} bytes")
        # Opened without following a link, and checked again once open: the path may have changed since lstat.
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(descriptor, "rb") as handle:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                return Note(rel, "not-a-regular-file")
            data = handle.read(MAX_FILE_BYTES + 1)
    except OSError as err:
        return Note(rel, "unreadable", err.strerror or "")
    if len(data) > MAX_FILE_BYTES:
        return Note(rel, "too-large", f"over {MAX_FILE_BYTES} bytes")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return Note(rel, "not-utf8")


def unit_roots(files: Sequence[str], found: Collection[str] = frozenset()) -> frozenset[str]:
    """Directories that hold a chart or a kustomization: each is one unit.

    Args:
        files: The files of the tree.
        found: The files kustomize finds under another name (`is_kustomization`).

    Returns:
        The directories that hold a chart or a kustomization: each is one unit.
    """
    return frozenset(
        posixpath.dirname(f) or "."
        for f in files
        if posixpath.basename(f) == "Chart.yaml" or is_kustomization(f, found)
    )


def kustomizations(
    files: Sequence[str],
    notes: Sequence[Note],
    roots: Sequence[Root],
    kustomized: Collection[str] = frozenset(),
) -> list[str]:
    """Each folder of the tree that holds a kustomization file, by its name in the tree.

    A kustomization file that is a link counts, unread. A link to a folder is never read through: it
    counts when the folder it leads to, inside its root, holds a kustomization file; and when it leads
    out of its root or to nothing, as what is there is not asked. A link to a file does not count.

    Args:
        files: The files of the tree.
        notes: What the walk set aside, the links it did not follow among them.
        roots: The roots walked, each with its `as` name.
        kustomized: The files kustomize finds under another name (`is_kustomization`).

    Returns:
        The folders, sorted; "." for the tree's top.
    """
    found = {posixpath.dirname(rel) or "." for rel in files if is_kustomization(rel, kustomized)}
    for note in notes:
        if note.kind != "symlink-not-followed":
            continue
        place = _on_disk(note.file, roots)
        name = posixpath.basename(note.file)
        if name in KUSTOMIZATION_FILES or (place and kustomize_finds(os.path.dirname(place), name)):
            found.add(posixpath.dirname(note.file) or ".")
        elif _linked_kustomization(note.file, roots):
            found.add(note.file)
    return sorted(found)


def _linked_kustomization(rel: str, roots: Sequence[Root]) -> bool:
    """Whether a link the walk did not follow leads to a folder that holds a kustomization, out of its root, or to nothing."""
    root = _root_of(rel, roots)
    place = _on_disk(rel, roots)
    if root is None or place is None:
        return False
    top = os.path.realpath(root.path)
    target = os.path.realpath(place)
    # A link to nothing (a folder not checked out, or made later) is not asked either.
    if not os.path.exists(target):
        return True
    if not os.path.isdir(target):
        return False
    if target != top and not target.startswith(top + os.sep):
        return True
    try:
        return any(kustomize_finds(target, name) for name in os.listdir(target))
    except OSError:
        return False


def _root_of(rel: str, roots: Sequence[Root]) -> Root | None:
    """The root a path of the tree is read from: the one whose `as` it is under, else the unnamed one."""
    return next(
        (root for root in roots if root.name and rel.startswith(f"{root.name}/")),
        next((root for root in roots if not root.name), None),
    )


def _on_disk(rel: str, roots: Sequence[Root]) -> str | None:
    """Where a path of the tree is on disk, by its root; None for one of no root."""
    root = _root_of(rel, roots)
    if root is None:
        return None
    return os.path.join(root.path, rel[len(root.name) + 1 :] if root.name else rel)


@icontract.ensure(lambda repositories, result: result == "." or result in repositories)
def repository_of(rel: str, repositories: frozenset[str]) -> str:
    """The nearest repository root above `rel`, else the scan root itself.

    Args:
        rel: The file's path.
        repositories: The repository roots of the tree.

    Returns:
        The nearest repository root above the file, or the scan root itself when there is none.
    """
    current = posixpath.dirname(rel) or "."
    while current != "." and current not in repositories:
        current = posixpath.dirname(current) or "."
    return current


@icontract.ensure(
    lambda rel, roots, result: result == (posixpath.dirname(rel) or ".") or result in roots
)
def unit_of(rel: str, roots: frozenset[str], repository: str = ".") -> str:
    """The nearest directory above `rel` that is a unit root, else the file's own directory.

    Names join only inside one unit, so two services in one repository never link by name.
    The search stops at the file's repository root: a unit never spans two repositories.

    Args:
        rel: The file's path.
        roots: The unit roots of the tree.
        repository: The repository the file belongs to.

    Returns:
        The nearest unit root above the file, or the file's own directory when there is none.
    """
    own = posixpath.dirname(rel) or "."
    current = own
    while True:
        if current in roots:
            return current
        if current in (repository, "."):
            return own
        current = posixpath.dirname(current) or "."
