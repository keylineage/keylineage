"""A client made in one file and used in another: joined once every file is read.

A reader sees one file. Where `lib/clients.ts` makes `openai` and a route imports it, the key's
read and its provider are found where the client is made, and the operation the route calls was
found nowhere. Each reader therefore keeps two things (`model.ClientMade`, `model.ClientUse`):
the clients a file makes at its top level under a name another file can import, with the key
each was given; and each call a file makes on a name it imports. Here the two are joined, inside
one repository, where the import leads to the file that makes the client. The call then sends
the client's key to the operation it names, and a route of ours that makes the call is said to.

**How an import is resolved** is each language's own rule, as its documentation gives it (read
2026-11-30), and never a guess: a name that may be more than one file joins nothing.

- **Python** ("The import statement" and "The import system", docs.python.org). A relative
  import starts at the package of the file that makes it: "One leading dot means the current
  package where the module making the import exists. Two dots means up one package level." An
  absolute import is searched for on `sys.path`, which no file states: so it is looked for under
  each folder above the importing file, nearest first, and failing that anywhere in the
  repository, and it is resolved only where one module answers. `from package import name`
  takes an attribute of the package, and otherwise its submodule: "check if the imported module
  has an attribute by that name; if not, attempt to import a submodule with that name".
- **TypeScript and JavaScript** ("Modules: Reference", typescriptlang.org). A relative import
  is a path from the importing file. One with no extension is tried with each a source file
  has, then as a folder's `index` file; one written `.js` may be a `.ts` or `.tsx` file ("File
  extension substitution"), `.mjs` an `.mts`, `.cjs` a `.cts`. Any other name is looked up in
  the nearest `tsconfig.json` or `jsconfig.json` above the file (`readers/tsconfig.py`): the
  pattern of `paths` that fits it with the longest text before its `*` (from memory: the
  handbook's wording was not read), each of its places in order, and then under `baseUrl`. A
  name nothing there resolves is a package, and no file of the repository.

**What a file hands on** is followed, a few files deep: a Python module's own `from x import
name` (as an `__init__.py` does), and `export { name } from "./x"`, `export * from "./x"` or an
import exported again.

**Unresolved**, listed and joined to nothing: a client imported from a module that may be more
than one file; one handed on through more files than are followed; and one imported by a name
no configuration read here resolves, where a file of that name makes a client under the name
imported.

Not followed: a function that returns a client, a client handed to a function or kept on an
object, `import package.module` with no `as`, and CommonJS `module.exports`.
"""

from __future__ import annotations

import posixpath
from collections import defaultdict

from .model import (
    ClientMade,
    ClientUse,
    Edge,
    Evidence,
    Facts,
    HeaderHelperMade,
    SessionCallForm,
    SessionKey,
    SessionMade,
    SessionUse,
    Unresolved,
    attrs,
    bounded,
    file_node,
)
from .readers import javascript, python
from .readers.python import _place, endpoint, host, operation, provider

MAX_HOPS = 4  # how many files a client may be handed on through
# What a TypeScript or JavaScript source file ends with, in the order an import with no extension is tried.
EXTENSIONS = (".ts", ".tsx", ".js", ".jsx", ".mts", ".cts", ".mjs", ".cjs")
# What an import written with a JavaScript extension may be: the TypeScript file of the same name first.
SUBSTITUTED = {
    ".js": (".ts", ".tsx", ".js", ".jsx"),
    ".mjs": (".mts", ".mjs"),
    ".cjs": (".cts", ".cjs"),
}
READERS = {
    "python": (python.READER_KEY, python.READER_ROUTE),
    "javascript": (javascript.READER_KEY, javascript.READER_ROUTE),
}
SEVERAL = "a client is imported from a module that may be more than one file of this repository"
TOO_FAR = "a client is handed on through more files than are followed"
NO_FILE = "a client is imported by a name that no tsconfig.json or jsconfig.json read here resolves to a file"

Made = ClientMade | SessionMade
Found = tuple[
    Made, tuple[str, ...]
]  # the client or session a call is made on, and the names of the call after it


class _Tree:
    """The files of the repositories read, and what each makes and hands on."""

    def __init__(self, facts: Facts) -> None:
        self.facts = facts
        self.files: dict[str, set[str]] = defaultdict(set)
        self.folders: dict[str, set[str]] = defaultdict(
            set
        )  # each folder that holds a file read, at any depth
        # By repository and a module's last name: each place a Python module of that name is, with no extension.
        self.modules_named: dict[tuple[str, str], set[str]] = defaultdict(set)
        for repository, rel in facts.file_words:
            self.files[repository].add(rel)
            folder = posixpath.dirname(rel)
            if rel.endswith(".py") and posixpath.basename(rel) != "__init__.py":
                self.modules_named[(repository, posixpath.basename(rel)[:-3])].add(rel[:-3])
            while folder and folder not in self.folders[repository]:
                self.folders[repository].add(folder)
                self.modules_named[(repository, posixpath.basename(folder))].add(folder)
                folder = posixpath.dirname(folder)
        self.made: dict[tuple[str, str], dict[str, Made]] = defaultdict(dict)
        self.named: set[tuple[str, str]] = (
            set()
        )  # each name some file of a repository makes a client under
        for client in sorted(facts.clients_made):
            self.made[(client.repository, client.file)][client.name] = client
            self.named.add((client.repository, client.name))
        for session in sorted(facts.sessions_made, key=lambda s: (s.repository, s.file, s.name)):
            self.made[(session.repository, session.file)][session.name] = session
            self.named.add((session.repository, session.name))
        self.helpers: dict[tuple[str, str], dict[str, HeaderHelperMade]] = defaultdict(dict)
        for helper in sorted(facts.header_helpers_made):
            self.helpers[(helper.repository, helper.file)][helper.name] = helper

    def modules(self, repository: str, importer: str, module: str) -> list[str]:
        """The places a Python module may be, each a path with no extension: `app/clients` for `app.clients`."""
        dots = len(module) - len(module.lstrip("."))
        path = module[dots:].replace(".", "/")
        folder = posixpath.dirname(importer)
        if dots:
            for _ in range(dots - 1):
                if not folder:
                    return []  # above the tree: no file of it
                folder = posixpath.dirname(folder)
            return [posixpath.join(folder, path) if path else folder]
        # Under each folder above the importing file, nearest first: what `sys.path` most often holds. Only the
        # repository's own files are looked among, so a folder above the repository holds none of them.
        while True:
            found = posixpath.join(folder, path)
            if self.is_module(repository, found):
                return [found]
            if not folder:
                break
            folder = posixpath.dirname(folder)
        # Nowhere above the file: each module of that name in the repository, a file or a folder.
        named = self.modules_named.get((repository, posixpath.basename(path)), ())
        return sorted(found for found in named if found.endswith(f"/{path}"))

    def is_module(self, repository: str, path: str) -> bool:
        """Whether a path is a module of the repository: a file, a package, or a folder of files, which is a package with no `__init__.py`."""
        return (
            bool({f"{path}.py", f"{path}/__init__.py"} & self.files[repository])
            or path in self.folders[repository]
        )

    def in_module(
        self, repository: str, path: str, name: str, call: tuple[str, ...], hops: int
    ) -> Found | str | None:
        """What a name imported from a Python module is: a client the module makes, one it hands on, or one a submodule makes."""
        for file in (f"{path}.py", f"{path}/__init__.py"):
            made = self.made.get((repository, file), {})
            if name in made:
                return made[name], call
            if not name and call and call[0] in made:
                return made[call[0]], call[1:]  # `import app.clients as c`, then `c.client`
            for module, other in self.facts.handed_on.get((repository, file), {}).get(name, ()):
                return self.find(repository, file, "python", module, other, call, hops - 1)
        # Not an attribute of the module: its submodule of that name, as the import statement tries next.
        sub = self.made.get((repository, f"{path}/{name}.py"), {}) | self.made.get(
            (repository, f"{path}/{name}/__init__.py"), {}
        )
        return (sub[call[0]], call[1:]) if name and call and call[0] in sub else None

    def file(self, repository: str, importer: str, module: str) -> str | None:
        """The file a TypeScript or JavaScript import names, by the language's own rules; None for a package."""
        if module.startswith(("./", "../")) or module in (".", ".."):
            return self.source(repository, posixpath.join(posixpath.dirname(importer), module))
        folder = posixpath.dirname(importer)
        while folder not in self.facts.module_paths and folder and folder != repository:
            folder = posixpath.dirname(folder)
        base, patterns = self.facts.module_paths.get(folder, (None, ()))
        fitting = [
            (len(pattern.partition("*")[0]), pattern, places)
            for pattern, places in patterns
            if _fits(pattern, module) is not None
        ]
        # The one pattern that fits with the most text before its star; each of its places, in order.
        _, pattern, places = max(fitting, default=(0, "", ()))
        for place in places:
            found = self.source(repository, place.replace("*", _fits(pattern, module) or ""))
            if found is not None:
                return found
        return None if base is None else self.source(repository, posixpath.join(base, module))

    def source(self, repository: str, written: str) -> str | None:
        """The source file a path names: itself, the TypeScript file its JavaScript name stands for, with an extension, or a folder's index."""
        path = posixpath.normpath(written)
        stem, extension = posixpath.splitext(path)
        tried = [stem + other for other in SUBSTITUTED.get(extension, ())]
        tried += [path, *(path + other for other in EXTENSIONS)]
        tried += [posixpath.join(path, "index" + other) for other in EXTENSIONS]
        return next((rel for rel in tried if rel in self.files[repository]), None)

    def in_file(
        self, repository: str, file: str, name: str, call: tuple[str, ...], hops: int
    ) -> Found | str | None:
        """What a name imported from a TypeScript or JavaScript file is: a client it makes, or one it hands on."""
        made = self.made.get((repository, file), {})
        handed = self.facts.handed_on.get((repository, file), {})
        if name in made:
            return made[name], call
        if not name and call and call[0] in made:
            return made[call[0]], call[1:]  # `import * as clients`, then `clients.openai`
        if not name and "default" in made:
            return made["default"], call  # `import openai from "./clients"`
        wanted = name or "default"
        for module, other in [
            *handed.get(wanted, ()),
            *((m, wanted) for m, _ in handed.get("*", ())),
        ]:
            found = self.find(repository, file, "javascript", module, other, call, hops - 1)
            if found is not None:
                return found
        return None

    def find(
        self,
        repository: str,
        importer: str,
        language: str,
        module: str,
        name: str,
        call: tuple[str, ...],
        hops: int = MAX_HOPS,
    ) -> Found | str | None:
        """The client a call on an imported name is made on, why it is not told, or None when the name is no client's."""
        if hops < 0:
            # Said only of a name some file makes a client under: imports that go round in a ring are no client's.
            return TOO_FAR if (repository, name) in self.named else None
        if language == "python":
            found = [
                answer
                for path in self.modules(repository, importer, module)
                for answer in [self.in_module(repository, path, name, call, hops)]
                if answer is not None
            ]
            if len(found) > 1:
                return SEVERAL
            return found[0] if found else None
        file = self.file(repository, importer, module)
        if file is not None:
            return self.in_file(repository, file, name, call, hops)
        # No file: a package, or a name written somewhere not read (a file the configuration extends, a package of
        # the workspace). Said only where a file named as the import ends makes a client under the name imported.
        named = [
            client
            for (other, rel), made in self.made.items()
            for client in made.values()
            if other == repository
            and client.name == name
            and _stem(rel) == posixpath.basename(module)
        ]
        return NO_FILE if named and not module.startswith(".") else None


def _stem(rel: str) -> str:
    """What an import that means a file ends with: the file's name with no extension, or its folder's for an index file."""
    name = posixpath.basename(rel).split(".", 1)[0]
    return posixpath.basename(posixpath.dirname(rel)) if name == "index" else name


def _fits(pattern: str, module: str) -> str | None:
    """What a pattern's `*` stands for in a module's name; empty for a pattern written out in full; None when it does not fit."""
    before, star, after = pattern.partition("*")
    if not star:
        return "" if pattern == module else None
    fits = (
        len(module) >= len(before) + len(after)
        and module.startswith(before)
        and module.endswith(after)
    )
    return module[len(before) : len(module) - len(after)] if fits else None


def _join(facts: Facts, use: ClientUse, client: ClientMade, call: tuple[str, ...]) -> None:
    """One call, made on a client another file makes: each key the client was given goes to the operation the call names."""
    reader_key, reader_route = READERS[use.language]
    named = ".".join(call)
    target = operation(client.provider, named)
    for key, how, reader, written in client.keys:
        said = f"{how}=<{written}>).{named}" if written else f"{how}.{named}"
        facts.edge(
            Edge(key, facts.node(target), "sent-to", "", attrs(through=how, made_in=client.file)),
            Evidence(use.file, use.line, reader, bounded(said)),
        )
        shown = bounded(f"{client.provider} {named}")
        facts.edge(
            Edge(target.id, facts.node(provider(client.provider)), "on"),
            Evidence(use.file, use.line, reader_key, shown),
        )
        for served, via in use.routes:
            facts.edge(
                Edge(facts.node(served), target.id, "calls", "", attrs(how=via, key=key)),
                Evidence(use.file, use.line, reader_route, shown),
            )


def resolve(facts: Facts) -> None:
    """Join each call on an imported name to the client another file of its repository makes, or say why it is not joined.

    Args:
        facts: The facts collected from every file of the repository; joined in place.
    """
    tree = _Tree(facts)
    for use in sorted(set(facts.client_uses)):
        found = tree.find(use.repository, use.file, use.language, use.module, use.name, use.call)
        if isinstance(found, str):
            shown = ".".join([part for part in (use.name, *use.call) if part])
            facts.unresolved.add(
                Unresolved(
                    use.file,
                    use.line,
                    READERS[use.language][0],
                    found,
                    bounded(f"{use.module}: {shown}"),
                )
            )
        elif found is not None and found[1]:
            client, call = found
            if isinstance(client, ClientMade):
                _join(facts, use, client, call)
    _resolve_sessions(facts, tree)
    _resolve_header_helpers(facts, tree)


def _session_use_key(use: SessionUse) -> tuple[object, ...]:
    """Deterministic sort key for `SessionUse` without comparing `None` against `str`."""
    return (
        use.repository,
        use.file,
        use.line,
        use.language,
        use.module,
        use.name,
        use.call,
        tuple((f.library, f.tail, f.method, f.url or "", f.base_override or "") for f in use.forms),
    )


def _resolve_session_header_helper(
    facts: Facts, use: SessionUse, tree: _Tree
) -> tuple[str, list[SessionKey]] | None:
    """Resolve an optional Python imported header helper/dict passed to a cross-file session call."""
    if use.header_helper is None:
        return None
    mod, sym_name, attr = use.header_helper
    candidates = tree.modules(use.repository, use.file, mod)
    if len(candidates) != 1:
        return None
    target_mod = candidates[0]
    target_file = (
        f"{target_mod}.py"
        if f"{target_mod}.py" in tree.files[use.repository]
        else f"{target_mod}/__init__.py"
    )
    sym = sym_name or attr
    helper = tree.helpers.get((use.repository, target_file), {}).get(sym)
    if helper is None:
        return None
    keys = [
        SessionKey(f"headers[{hdr_name}]", "read", facts.nodes[key_id], written)
        for key_id, hdr_name, written in helper.keys
    ]
    return helper.file, keys


def _join_session(
    facts: Facts,
    use: SessionUse,
    session: SessionMade,
    tail: str,
    form: SessionCallForm,
    tree: _Tree,
) -> None:
    """Emit endpoint, sent-to, value-in-code, calls, and unresolved facts for one cross-file HTTP session call."""
    reader_key, reader_route = READERS[use.language]
    how = f"{session.maker}.{tail}" if tail else session.maker
    base = form.base_override if form.base_override is not None else session.base
    place = _place(form.url, base)
    helper_resolved = _resolve_session_header_helper(facts, use, tree)
    helper_file, helper_keys = helper_resolved if helper_resolved is not None else ("", [])
    own_labels = {k.label.lower() for k in (*form.keys, *helper_keys)}
    carried: list[tuple[SessionKey, str]] = [
        *((k, session.file) for k in session.keys if k.label.lower() not in own_labels),
        *((k, use.file) for k in form.keys),
        *((k, helper_file) for k in helper_keys),
    ]
    opaque_auth = session.opaque_auth or form.opaque_auth
    opaque_headers = session.opaque_headers or (form.opaque_headers and helper_resolved is None)
    if opaque_auth:
        facts.unresolved.add(
            Unresolved(
                use.file,
                use.line,
                reader_key,
                "an HTTP call passes auth that cannot be read statically",
                bounded(f"{how}(auth)"),
            )
        )
    if (
        opaque_headers
        and place is not None
        and not any(k.label.startswith("headers[") for k, _ in carried)
    ):
        facts.unresolved.add(
            Unresolved(
                use.file,
                use.line,
                reader_key,
                "an HTTP call passes headers that cannot be read statically",
                bounded(f"{how}(headers)"),
            )
        )
    for key, origin_file in carried:
        if place is None:
            facts.unresolved.add(
                Unresolved(
                    use.file,
                    use.line,
                    reader_key,
                    "a key is sent to a URL that is not written out",
                    bounded(f"{how}({key.label})"),
                )
            )
            continue
        target = endpoint(form.method, *place)
        shown = bounded(f"{form.method} {place[0]}{place[1]}")
        if key.kind == "literal":
            src = file_node(origin_file)
            facts.node(src)
            facts.edge(
                Edge(src.id, facts.node(target), "value-in-code"),
                Evidence(
                    use.file, use.line, reader_key, bounded(f"{how}({key.label}=<a literal>)")
                ),
            )
            key_id = ""
        elif key.node is not None:
            key_id = facts.node(key.node)
            through = f"{how}({key.label}"
            facts.edge(
                Edge(
                    key_id,
                    facts.node(target),
                    "sent-to",
                    "",
                    attrs(through=through, made_in=session.file),
                ),
                Evidence(use.file, use.line, reader_key, bounded(f"{through}=<{key.written}>)")),
            )
        else:
            facts.unresolved.add(
                Unresolved(
                    use.file,
                    use.line,
                    reader_key,
                    "the key passed here is computed or comes from further away",
                    bounded(f"{how}({key.label}=...)"),
                )
            )
            continue
        facts.edge(
            Edge(target.id, facts.node(host(place[0])), "on"),
            Evidence(use.file, use.line, reader_key, shown),
        )
        for served, via in use.routes:
            facts.edge(
                Edge(facts.node(served), target.id, "calls", "", attrs(how=via, key=key_id)),
                Evidence(use.file, use.line, reader_route, shown),
            )


def _resolve_sessions(facts: Facts, tree: _Tree) -> None:
    """Join each call on an imported HTTP session to the session another file of its repository makes."""
    for use in sorted(set(facts.session_uses), key=_session_use_key):
        found = tree.find(use.repository, use.file, use.language, use.module, use.name, use.call)
        if isinstance(found, str):
            label = ".".join([part for part in (use.name, *use.call) if part])
            facts.unresolved.add(
                Unresolved(
                    use.file,
                    use.line,
                    READERS[use.language][0],
                    found,
                    bounded(f"{use.module}: {label}"),
                )
            )
        elif found is not None:
            session, rest = found
            if not isinstance(session, SessionMade) or len(rest) > 1:
                continue
            tail = rest[0] if rest else ""
            form = next(
                (f for f in use.forms if f.library == session.library and f.tail == tail),
                None,
            )
            if form is not None:
                _join_session(facts, use, session, tail, form, tree)


def _resolve_header_helpers(facts: Facts, tree: _Tree) -> None:
    """Resolve cross-file imported header helpers/dicts used in HTTP calls."""
    for use in sorted(set(facts.header_helper_uses)):
        candidates = tree.modules(use.repository, use.file, use.module)
        if len(candidates) != 1:
            continue
        target_mod = candidates[0]
        target_file = (
            f"{target_mod}.py"
            if f"{target_mod}.py" in tree.files[use.repository]
            else f"{target_mod}/__init__.py"
        )
        sym = use.attr if not use.name else use.name
        helper = tree.helpers.get((use.repository, target_file), {}).get(sym)
        if helper is None:
            continue
        reader_key, reader_route = READERS[use.language]
        facts.unresolved.discard(
            Unresolved(
                use.file,
                use.line,
                reader_key,
                "an HTTP call passes headers that cannot be read statically",
                bounded(f"{use.how}(headers)"),
            )
        )
        target = endpoint(use.method, use.host_name, use.path)
        shown = bounded(f"{use.method} {use.host_name}{use.path}")
        for key_id, header_name, written in helper.keys:
            how = f"{use.how}(headers[{header_name}]"
            facts.edge(
                Edge(
                    key_id,
                    facts.node(target),
                    "sent-to",
                    "",
                    attrs(through=how, made_in=helper.file),
                ),
                Evidence(use.file, use.line, reader_key, bounded(f"{how}=<{written}>)")),
            )
            facts.edge(
                Edge(target.id, facts.node(host(use.host_name)), "on"),
                Evidence(use.file, use.line, reader_key, shown),
            )
            for served, via in use.routes:
                facts.edge(
                    Edge(facts.node(served), target.id, "calls", "", attrs(how=via, key=key_id)),
                    Evidence(use.file, use.line, reader_route, shown),
                )
