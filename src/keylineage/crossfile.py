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
  each folder above the importing file, and failing that anywhere in the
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
import re
from collections import defaultdict

from . import entra, providers, sinks
from .model import (
    ClientMade,
    ClientUse,
    Edge,
    Evidence,
    Facts,
    HeaderHelperMade,
    IrBinding,
    IrSource,
    Node,
    SessionCallForm,
    SessionKey,
    SessionMade,
    SessionUse,
    SinkCall,
    Unresolved,
    attrs,
    azure_scope,
    bounded,
    file_node,
)
from .readers import javascript, python
from .readers.python import _place, endpoint, env, host, operation, provider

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
CYCLE = "a symbol or client is imported through a cycle and cannot be resolved statically"
DYNAMIC = "a client method is dispatched dynamically and cannot be resolved statically"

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
        )  # each folder that holds a Python file, at any depth
        # By repository and a module's last name: each place a Python module of that name is, with no extension.
        self.modules_named: dict[tuple[str, str], set[str]] = defaultdict(set)
        for repository, rel in facts.file_words:
            self.files[repository].add(rel)
            folder = posixpath.dirname(rel)
            if rel.endswith(".py") and posixpath.basename(rel) != "__init__.py":
                self.modules_named[(repository, posixpath.basename(rel)[:-3])].add(rel[:-3])
            while rel.endswith(".py") and folder and folder not in self.folders[repository]:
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
        # Under each folder above the importing file: what `sys.path` may hold, which no file states (the folder
        # of a script, or the one `python -m` is run from). Where more than one answers, it is not one module. Only
        # the repository's own files are looked among, so a folder above the repository holds none of them.
        above = []
        while True:
            found = posixpath.join(folder, path)
            if self.is_module(repository, found):
                above.append(found)
            if not folder:
                break
            folder = posixpath.dirname(folder)
        if above:
            return above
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
        # A package is found before a module file of its name.
        for file in (f"{path}/__init__.py", f"{path}.py"):
            made = self.made.get((repository, file), {})
            if name in made:
                return made[name], call
            if not name and call and call[0] in made:
                return made[call[0]], call[1:]  # `import app.clients as c`, then `c.client`
            for module, other in self.facts.handed_on.get((repository, file), {}).get(name, ()):
                return self.find(repository, file, "python", module, other, call, hops - 1)
        # Not an attribute of the module: its submodule of that name, as the import statement tries next.
        inner = posixpath.join(path, name)
        sub = self.made.get((repository, f"{inner}.py"), {}) | self.made.get(
            (repository, f"{inner}/__init__.py"), {}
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
    sink_label = client.host_name or client.provider
    part_of = host(client.host_name) if client.host_name else provider(client.provider)
    targets: list[tuple[Node, str, str]] = []
    if client.provider == "azure-entra" and use.scopes:
        for raw_scope in use.scopes:
            if parsed := entra.parse_scope(raw_scope):
                scope_str, resource, scope_host = parsed
                targets.append(
                    (azure_scope(scope_str, resource, scope_host), scope_host, scope_str)
                )
    if not targets:
        targets.append((operation(sink_label, named), "", ""))
    for target, scope_host, scope_str in targets:
        for key, how, reader, written in client.keys:
            said = f"{how}=<{written}>).{named}" if written else f"{how}.{named}"
            facts.edge(
                Edge(
                    key, facts.node(target), "sent-to", "", attrs(through=how, made_in=client.file)
                ),
                Evidence(use.file, use.line, reader, bounded(said)),
            )
            shown = bounded(f"{sink_label} {scope_str or named}")
            facts.edge(
                Edge(target.id, facts.node(part_of), "on"),
                Evidence(use.file, use.line, reader_key, shown),
            )
            if scope_host:
                facts.edge(
                    Edge(
                        target.id,
                        facts.node(host(scope_host)),
                        "allows",
                        "",
                        attrs(scope=scope_str),
                    ),
                    Evidence(use.file, use.line, reader_key, bounded(scope_str)),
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
    _resolve_ir(facts, tree)
    _resolve_generic_sdk_calls(facts, tree)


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
            target = operation("http", form.method)
            part_of = provider("http")
            shown = bounded(f"http {form.method}")
        else:
            target = endpoint(form.method, *place)
            part_of = host(place[0])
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
            Edge(target.id, facts.node(part_of), "on"),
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


def _format_operation(style: str, subscripts: tuple[str, ...], chain: tuple[str, ...]) -> str:
    """Format an operation name from `sinks.toml`'s `operation_style`, subscripts, and method chain."""
    if style == "subscript-chain":
        parts = [*subscripts, *chain]
        return f"{parts[-2]}.{parts[-1]}" if len(parts) >= 2 else parts[0]
    return ".".join(chain)


class _FixpointSolver:
    """Bounded, cycle-safe, deterministic cross-file taint & call-graph fixpoint solver."""

    def __init__(self, facts: Facts, tree: _Tree) -> None:
        self.facts = facts
        self.tree = tree
        self.bindings_sorted: list[IrBinding] = sorted(set(facts.ir_bindings))
        self.bindings_by_key: dict[tuple[str, str, str], list[IrBinding]] = defaultdict(list)
        for binding in self.bindings_sorted:
            self.bindings_by_key[(binding.repository, binding.file, binding.symbol)].append(binding)
        self._catalog: dict[str, dict[str, sinks.Sink]] = {}
        self.sinks_by_id: dict[tuple[str, str, str], SinkCall] = {}
        self.sink_exports: dict[tuple[str, str, str], tuple[str, str]] = {}
        self.known_symbols: set[tuple[str, str]] = set()
        for binding in self.bindings_sorted:
            self.known_symbols.add((binding.repository, binding.symbol.split(".", 1)[0]))
        for call in sorted(set(facts.ir_sink_calls)):
            if call.symbol not in self.catalog(call.language):
                continue
            self.sinks_by_id[(call.repository, call.file, call.sink_id)] = call
            if call.exported_as:
                self.sink_exports[(call.repository, call.file, call.exported_as)] = (
                    call.file,
                    call.sink_id,
                )
                self.known_symbols.add((call.repository, call.exported_as))
        self.taint: dict[tuple[str, str, str], set[IrSource]] = defaultdict(set)
        self.taint_hop: dict[tuple[str, str, str], int] = {}
        self.sink_of: dict[tuple[str, str, str], set[tuple[str, str]]] = defaultdict(set)
        self.sink_hop: dict[tuple[str, str, str], int] = {}
        self.errors: dict[tuple[str, str, str], str] = {}
        self._import_cache: dict[tuple[str, str, str, str], tuple[str, list[str], str]] = {}
        self._target_cache: dict[
            tuple[str, str, str, str, str, str, int, bool],
            tuple[str, tuple[str, str] | None, int],
        ] = {}

    def catalog(self, language: str) -> dict[str, sinks.Sink]:
        """Return the cached `sinks.toml` mapping for `language`."""
        if language not in self._catalog:
            self._catalog[language] = sinks.for_language(language)
        return self._catalog[language]

    def _import_files(
        self, repo: str, importer: str, language: str, module: str
    ) -> tuple[str, list[str], str]:
        """Resolve a language-specific import module to candidate repository files."""
        cache_key = (repo, importer, language, module)
        cached = self._import_cache.get(cache_key)
        if cached is not None:
            return cached
        if language == "python":
            candidates = self.tree.modules(repo, importer, module)
            if len(candidates) > 1:
                result: tuple[str, list[str], str] = (SEVERAL, [], "")
            elif not candidates:
                result = ("", [], "")
            else:
                mod_path = candidates[0]
                files = [
                    rel
                    for rel in (f"{mod_path}.py", f"{mod_path}/__init__.py")
                    if rel in self.tree.files[repo]
                ]
                result = ("ok", files, mod_path)
        else:
            target = self.tree.file(repo, importer, module)
            result = ("ok", [target], "") if target is not None else ("", [], "")
        self._import_cache[cache_key] = result
        return result

    def resolve_target(
        self,
        repo: str,
        importer: str,
        language: str,
        module: str,
        symbol: str,
        attr: str,
        hops: int = MAX_HOPS,
        visited: frozenset[tuple[str, str]] = frozenset(),
        require_known: bool = False,
    ) -> tuple[str, tuple[str, str] | None, int]:
        """Resolve `(module, symbol, attr)` to `(status, (target_file, target_sym), hops_used)`.

        `status` is `"ok"`, `""` (not found), `SEVERAL`, `TOO_FAR`, or `CYCLE`.
        """
        cache_key = (
            (repo, importer, language, module, symbol, attr, hops, require_known)
            if not visited
            else None
        )
        if cache_key is not None and cache_key in self._target_cache:
            return self._target_cache[cache_key]
        result = self._resolve_target_uncached(
            repo, importer, language, module, symbol, attr, hops, visited, require_known
        )
        if cache_key is not None:
            self._target_cache[cache_key] = result
        return result

    def _resolve_target_uncached(
        self,
        repo: str,
        importer: str,
        language: str,
        module: str,
        symbol: str,
        attr: str,
        hops: int,
        visited: frozenset[tuple[str, str]],
        require_known: bool,
    ) -> tuple[str, tuple[str, str] | None, int]:
        full_sym = f"{symbol}.{attr}" if (symbol and attr) else (symbol or attr)
        if not module:
            return "ok", (importer, full_sym), 0
        if hops <= 0:
            head_sym = (symbol or attr).split(".", 1)[0]
            return (
                (TOO_FAR, None, MAX_HOPS + 1)
                if (not require_known or (repo, head_sym) in self.known_symbols)
                else ("", None, 0)
            )
        status, files, mod_path = self._import_files(repo, importer, language, module)
        if status != "ok":
            return status, None, 0
        for rel in files:
            key = (repo, rel, full_sym)
            if (rel, full_sym) in visited:
                head_sym = (symbol or attr).split(".", 1)[0]
                return (
                    (CYCLE, None, 0)
                    if (not require_known or (repo, head_sym) in self.known_symbols)
                    else ("", None, 0)
                )
            if key in self.bindings_by_key or key in self.sink_exports:
                return "ok", (rel, full_sym), 1
            handed = self.facts.handed_on.get((repo, rel), {})
            head = symbol or attr.split(".", 1)[0]
            remainder = attr if symbol else (attr.split(".", 1)[1] if "." in attr else "")
            if head in handed:
                for re_mod, re_sym in handed[head]:
                    sub_status, found, sub_hops = self.resolve_target(
                        repo,
                        rel,
                        language,
                        re_mod,
                        re_sym,
                        remainder,
                        hops - 1,
                        visited | {(rel, full_sym)},
                        require_known=require_known,
                    )
                    if sub_status:
                        return sub_status, found, sub_hops + 1
        if language == "python" and mod_path and symbol and attr:
            for sub_rel in (f"{mod_path}/{symbol}.py", f"{mod_path}/{symbol}/__init__.py"):
                if sub_rel in self.tree.files[repo]:
                    sub_key = (repo, sub_rel, attr)
                    if sub_key in self.bindings_by_key or sub_key in self.sink_exports:
                        return "ok", (sub_rel, attr), 1
        return "", None, 0

    def _record_taint(self, key: tuple[str, str, str], items: set[IrSource], hop: int) -> bool:
        """Merge taint sources into `key` at `hop`; return True when state changed."""
        if hop > MAX_HOPS:
            if key not in self.errors and not self.taint[key]:
                self.errors[key] = TOO_FAR
            return False
        before = len(self.taint[key])
        self.taint[key].update(items)
        prev_hop = self.taint_hop.get(key)
        if prev_hop is None or hop < prev_hop:
            self.taint_hop[key] = hop
            return True
        return len(self.taint[key]) > before

    def _record_sinks(
        self, key: tuple[str, str, str], items: set[tuple[str, str]], hop: int
    ) -> bool:
        """Merge sink references into `key` at `hop`; return True when state changed."""
        if hop > MAX_HOPS:
            if key not in self.errors and not self.sink_of[key]:
                self.errors[key] = TOO_FAR
            return False
        before = len(self.sink_of[key])
        self.sink_of[key].update(items)
        prev_hop = self.sink_hop.get(key)
        if prev_hop is None or hop < prev_hop:
            self.sink_hop[key] = hop
            return True
        return len(self.sink_of[key]) > before

    def _propagate_ref(
        self,
        dst_key: tuple[str, str, str],
        repo: str,
        file: str,
        language: str,
        module: str,
        symbol: str,
        attr: str,
        propagate_sinks: bool,
    ) -> bool:
        """Propagate taint (and optionally sink refs) from one symbolic reference into `dst_key`."""
        status, target, step = self.resolve_target(repo, file, language, module, symbol, attr)
        if status in (SEVERAL, TOO_FAR, CYCLE):
            if dst_key not in self.errors:
                self.errors[dst_key] = status
                return True
            return False
        if status != "ok" or target is None:
            return False
        src_key = (repo, target[0], target[1])
        changed = False
        if src_key in self.errors and dst_key not in self.errors:
            self.errors[dst_key] = self.errors[src_key]
            changed = True
        if self.taint.get(src_key):
            changed |= self._record_taint(
                dst_key, self.taint[src_key], self.taint_hop[src_key] + step
            )
        if propagate_sinks:
            sinks_here = set(self.sink_of.get(src_key, ()))
            if src_key in self.sink_exports:
                sinks_here.add(self.sink_exports[src_key])
            if sinks_here:
                base_hop = self.sink_hop.get(src_key, 0)
                changed |= self._record_sinks(dst_key, sinks_here, base_hop + step)
        return changed

    def _detect_cycles(self) -> None:
        """Mark unresolved alias/call bindings that form an import/alias cycle with `CYCLE`."""
        acyclic: set[tuple[str, str, str]] = set()
        in_cycle: set[tuple[str, str, str]] = set()
        for binding in self.bindings_sorted:
            if binding.kind not in ("alias", "call"):
                continue
            key = (binding.repository, binding.file, binding.symbol)
            if self.taint.get(key) or self.sink_of.get(key) or key in self.errors:
                continue
            if key in acyclic:
                continue
            if key in in_cycle:
                self.errors[key] = CYCLE
                continue
            seen: set[tuple[str, str]] = {(binding.file, binding.symbol)}
            path_keys: list[tuple[str, str, str]] = [key]
            cur: IrBinding | None = binding
            found_cycle = False
            while cur is not None and cur.kind in ("alias", "call"):
                status, target, _ = self.resolve_target(
                    cur.repository,
                    cur.file,
                    cur.language,
                    cur.target_module,
                    cur.target_symbol,
                    cur.target_attr,
                )
                if status != "ok" or target is None:
                    break
                next_key = (cur.repository, target[0], target[1])
                if target in seen or next_key in in_cycle:
                    found_cycle = True
                    break
                if next_key in acyclic:
                    break
                seen.add(target)
                path_keys.append(next_key)
                next_list = self.bindings_by_key.get(next_key, [])
                cur = next_list[0] if next_list else None
            if found_cycle:
                in_cycle.update(path_keys)
                self.errors[key] = CYCLE
            else:
                acyclic.update(path_keys)

    def run(self) -> None:
        """Compute bounded fixpoint for all IR bindings, then emit graph edges for sinks, calls, and HTTP refs."""
        for binding in self.bindings_sorted:
            key = (binding.repository, binding.file, binding.symbol)
            if binding.kind == "source" and binding.sources:
                self._record_taint(key, set(binding.sources), 0)
            elif binding.kind == "sink" and binding.sink_id:
                self._record_sinks(key, {(binding.file, binding.sink_id)}, 0)
            elif binding.kind == "composite" and binding.sources:
                self._record_taint(key, set(binding.sources), 0)
        rounds = 0
        changed = True
        while changed and rounds <= MAX_HOPS + 1:
            changed = False
            rounds += 1
            for binding in self.bindings_sorted:
                key = (binding.repository, binding.file, binding.symbol)
                if binding.kind in ("alias", "call"):
                    changed |= self._propagate_ref(
                        key,
                        binding.repository,
                        binding.file,
                        binding.language,
                        binding.target_module,
                        binding.target_symbol,
                        binding.target_attr,
                        propagate_sinks=True,
                    )
                elif binding.kind == "composite":
                    for mod, sym, attr in binding.parts:
                        changed |= self._propagate_ref(
                            key,
                            binding.repository,
                            binding.file,
                            binding.language,
                            mod,
                            sym,
                            attr,
                            propagate_sinks=False,
                        )
        self._detect_cycles()
        self._emit_sinks_and_methods()
        self._emit_http_refs()

    def _resolve_ref_sources(
        self, repo: str, file: str, language: str, refs: tuple[tuple[str, str, str], ...]
    ) -> tuple[list[IrSource], str]:
        """Resolve symbolic references to their deduplicated sorted `IrSource`s and optional error."""
        found: set[IrSource] = set()
        error = ""
        for mod, sym, attr in refs:
            status, target, step = self.resolve_target(repo, file, language, mod, sym, attr)
            if status in (SEVERAL, TOO_FAR, CYCLE):
                error = error or status
                continue
            if status != "ok" or target is None:
                continue
            src_key = (repo, target[0], target[1])
            if src_key in self.errors:
                error = error or self.errors[src_key]
            if self.taint.get(src_key):
                if self.taint_hop[src_key] + step > MAX_HOPS:
                    error = error or TOO_FAR
                else:
                    # A computed source (`os.getenv(<not a name>)`) names no node: it is no key sent,
                    # and the call is left to say what it is given is computed.
                    found.update(s for s in self.taint[src_key] if s.kind != "computed")
        return sorted(found), error

    def _emit_to_target(
        self,
        file: str,
        line: int,
        language: str,
        target: object,
        part_of: object | None,
        shown: str,
        how: str,
        src: IrSource,
        made_in: str,
        routes: tuple[tuple[object, str], ...],
        op_name: str = "",
    ) -> None:
        """Emit `sent-to` or `value-in-code`, `on`, and `calls` edges for one resolved `IrSource`."""
        reader_key, reader_route = READERS[language]
        target_id = self.facts.node(target)  # type: ignore[arg-type]
        if src.kind == "literal":
            origin = file_node(src.file or file)
            self.facts.node(origin)
            self.facts.edge(
                Edge(origin.id, target_id, "value-in-code"),
                Evidence(file, line, reader_key, bounded(f"{how}=<a literal>)")),
            )
            key_id = ""
        else:
            key_id = src.node_id
            edge_attrs = attrs(
                through=bounded(how), made_in=made_in if made_in and made_in != file else ""
            )
            suffix = f".{op_name}" if op_name else ""
            said = f"{how}=<{src.written}>){suffix}" if src.written else f"{how}{suffix}"
            ev_reader = python.READER_DEFAULT if src.reader == python.READER_DEFAULT else reader_key
            self.facts.edge(
                Edge(key_id, target_id, "sent-to", "", edge_attrs),
                Evidence(file, line, ev_reader, bounded(said)),
            )
        if part_of is not None:
            self.facts.edge(
                Edge(target_id, self.facts.node(part_of), "on"),  # type: ignore[arg-type]
                Evidence(file, line, reader_key, bounded(shown)),
            )
        for served, via in routes:
            self.facts.edge(
                Edge(
                    self.facts.node(served),  # type: ignore[arg-type]
                    target_id,
                    "calls",
                    "",
                    attrs(how=via, key=key_id),
                ),
                Evidence(file, line, reader_route, bounded(shown)),
            )

    def _resolve_sink_keys(
        self, sc: SinkCall, sink: sinks.Sink
    ) -> tuple[list[tuple[str, IrSource]], list[tuple[str, str]]]:
        """Resolve all credential arguments (or defaults) for `SinkCall`; returns `(keys, errors)`."""
        short = sc.symbol.rsplit(".", 1)[-1]
        keys: list[tuple[str, IrSource]] = []
        errors: list[tuple[str, str]] = []
        for arg in sc.args:
            how = f"{short}({arg.param}"
            arg_sources: set[IrSource] = {s for s in arg.sources if s.kind != "computed"}
            ref_sources, err = self._resolve_ref_sources(
                sc.repository, sc.file, sc.language, arg.refs
            )
            arg_sources.update(ref_sources)
            if arg_sources:
                for item in sorted(arg_sources):
                    keys.append((how, item))
            elif err:
                errors.append((err, f"{how}=...)"))
            else:
                # A sink argument always holds a source, a reference or a dynamic part (the readers emit no other):
                # with no source found and no error, the key is computed or comes from further away.
                errors.append(
                    ("the key passed here is computed or comes from further away", f"{how}=...)")
                )
        if not sc.args and not sc.has_star_args and sink.defaults:
            stated = set(sc.stated_params)
            how = f"{short}() by its own default"
            source_file = file_node(sc.file)
            for idx, default in enumerate(sink.defaults):
                if stated & set(default.unless):
                    self.facts.suppressed_defaults.add((sc.repository, default.env))
                    continue
                read_id = self.facts.node(env(sc.repository, default.env))
                self.facts.node(source_file)
                rank = attrs(default="also" if idx else "first")
                self.facts.edge(
                    Edge(source_file.id, read_id, "reads", "", rank),
                    Evidence(
                        sc.file,
                        sc.line,
                        python.READER_DEFAULT,
                        bounded(f"{short}() reads {default.env}"),
                    ),
                )
                keys.append((how, IrSource("read", read_id, "", python.READER_DEFAULT, sc.file)))
        return keys, errors

    def _emit_sinks_and_methods(self) -> None:
        """Resolve all `SinkCall`s and `MethodCall`s and emit graph edges and `Unresolved` items."""
        resolved_keys: dict[tuple[str, str, str], list[tuple[str, IrSource]]] = {}
        resolved_errors: dict[tuple[str, str, str], list[tuple[str, str]]] = {}
        ordered_sinks = sorted(self.sinks_by_id.values())
        for sc in ordered_sinks:
            sink = self.catalog(sc.language)[sc.symbol]
            keys, errs = self._resolve_sink_keys(sc, sink)
            resolved_keys[(sc.repository, sc.file, sc.sink_id)] = keys
            resolved_errors[(sc.repository, sc.file, sc.sink_id)] = errs
            if sink.direct_client and keys:
                reader_key = READERS[sc.language][0]
                for how, _ in keys:
                    self.facts.unresolved.discard(
                        Unresolved(
                            sc.file,
                            sc.line,
                            reader_key,
                            "the key passed here is computed or comes from further away",
                            bounded(f"{how}=...)"),
                        )
                    )
        used_sinks: set[tuple[str, str, str]] = set()
        for mc in sorted(set(self.facts.ir_method_calls)):
            reader_key = READERS[mc.language][0]
            sinks_found: set[tuple[str, str]] = set()
            error = ""
            if (
                not mc.receiver_module
                and (mc.repository, mc.file, mc.receiver_symbol) in self.sinks_by_id
            ):
                sinks_found.add((mc.file, mc.receiver_symbol))
            else:
                status, target, step = self.resolve_target(
                    mc.repository,
                    mc.file,
                    mc.language,
                    mc.receiver_module,
                    mc.receiver_symbol,
                    "",
                    require_known=True,
                )
                if status in (SEVERAL, TOO_FAR, CYCLE):
                    error = status
                elif status == "ok" and target is not None:
                    src_key = (mc.repository, target[0], target[1])
                    if src_key in self.errors:
                        error = self.errors[src_key]
                    if src_key in self.sink_exports:
                        sinks_found.add(self.sink_exports[src_key])
                    if self.sink_of.get(src_key):
                        if self.sink_hop[src_key] + step > MAX_HOPS:
                            error = error or TOO_FAR
                        else:
                            sinks_found.update(self.sink_of[src_key])
            if error and not sinks_found:
                label = ".".join(part for part in (mc.receiver_symbol, *mc.chain) if part)
                shown = f"{mc.receiver_module}: {label}" if mc.receiver_module else label
                self.facts.unresolved.add(
                    Unresolved(mc.file, mc.line, reader_key, error, bounded(shown))
                )
                continue
            for sink_file, sink_id in sorted(sinks_found):
                sc_key = (mc.repository, sink_file, sink_id)
                sc_found = self.sinks_by_id[sc_key]
                sink = self.catalog(sc_found.language)[sc_found.symbol]
                if mc.is_dynamic:
                    self.facts.unresolved.add(
                        Unresolved(mc.file, mc.line, reader_key, DYNAMIC, bounded(mc.dynamic_text))
                    )
                    used_sinks.add(sc_key)
                    continue
                op_name = _format_operation(sink.operation_style, mc.subscripts, mc.chain)
                used_sinks.add(sc_key)
                sink_label = sc_found.host_name or sink.provider
                part_of_node = (
                    host(sc_found.host_name) if sc_found.host_name else provider(sink.provider)
                )
                target_node = operation(sink_label, op_name)
                shown = f"{sink_label} {op_name}"
                for how, src in resolved_keys.get(sc_key, ()):
                    self._emit_to_target(
                        mc.file,
                        mc.line,
                        mc.language,
                        target_node,
                        part_of_node,
                        shown,
                        how,
                        src,
                        sc_found.file,
                        mc.enclosing_routes,
                        op_name=op_name,
                    )
        for sc in ordered_sinks:
            sc_key = (sc.repository, sc.file, sc.sink_id)
            sink = self.catalog(sc.language)[sc.symbol]
            reader_key = READERS[sc.language][0]
            for reason, text in resolved_errors.get(sc_key, ()):
                self.facts.unresolved.add(
                    Unresolved(sc.file, sc.line, reader_key, reason, bounded(text))
                )
            if sc_key in used_sinks and sink.operation_style != "none":
                continue
            sink_node = host(sc.host_name) if sc.host_name else provider(sink.provider)
            sink_label = sc.host_name or sink.provider
            for how, src in resolved_keys.get(sc_key, ()):
                self._emit_to_target(
                    sc.file,
                    sc.line,
                    sc.language,
                    sink_node,
                    None,
                    sink_label,
                    how,
                    src,
                    sc.file,
                    sc.enclosing_routes,
                )

    def _emit_http_refs(self) -> None:
        """Resolve cross-file symbolic credentials passed to HTTP calls (`urllib`, `requests`, `httpx`, `aiohttp`)."""
        for hr in sorted(set(self.facts.ir_http_refs)):
            reader_key = READERS[hr.language][0]
            sources, err = self._resolve_ref_sources(hr.repository, hr.file, hr.language, hr.refs)
            if sources:
                self.facts.unresolved.discard(
                    Unresolved(
                        hr.file,
                        hr.line,
                        reader_key,
                        "the key passed here is computed or comes from further away",
                        bounded(f"{hr.how}=...)"),
                    )
                )
                if hr.host_name:
                    target_node = endpoint(hr.method, hr.host_name, hr.path)
                    part_of_node = host(hr.host_name)
                    shown = f"{hr.method} {hr.host_name}{hr.path}"
                else:
                    op_name = hr.op_name or hr.method
                    target_node = operation("http", op_name)
                    part_of_node = provider("http")
                    shown = f"http {op_name}"
                for src in sources:
                    self._emit_to_target(
                        hr.file,
                        hr.line,
                        hr.language,
                        target_node,
                        part_of_node,
                        shown,
                        hr.how,
                        src,
                        src.file,
                        hr.routes,
                    )
            elif err:
                self.facts.unresolved.add(
                    Unresolved(hr.file, hr.line, reader_key, err, bounded(f"{hr.how}=...)"))
                )


def _resolve_generic_sdk_calls(facts: Facts, tree: _Tree) -> None:
    """Resolve candidate uncataloged third-party SDK calls, skipping any local repository modules."""
    for call in sorted(set(facts.generic_sdk_calls)):
        if tree.modules(call.repository, call.file, call.module):
            continue
        if call.package != call.module and tree.modules(call.repository, call.file, call.package):
            continue
        slug = providers.package_provider(call.package) or re.sub(
            r"[^a-z0-9-]+", "-", call.package.lower()
        ).strip("-")
        if not slug or not re.fullmatch(r"[a-z0-9-]+", slug):
            continue
        reader_key, reader_route = READERS[call.language]
        target = host(call.host_name) if call.host_name else provider(slug)
        shown = bounded(call.host_name or slug)
        facts.edge(
            Edge(call.key_id, facts.node(target), "sent-to", "", attrs(through=bounded(call.how))),
            Evidence(call.file, call.line, reader_key, bounded(f"{call.how}=<{call.written}>)")),
        )
        for served, via in call.routes:
            facts.edge(
                Edge(
                    facts.node(served),
                    target.id,
                    "calls",
                    "",
                    attrs(how=via, key=call.key_id),
                ),
                Evidence(call.file, call.line, reader_route, shown),
            )


def _resolve_ir(facts: Facts, tree: _Tree) -> None:
    """Run the bounded cross-file fixpoint solver on collected per-file IR facts."""
    if not (
        facts.ir_bindings or facts.ir_sink_calls or facts.ir_method_calls or facts.ir_http_refs
    ):
        return
    _FixpointSolver(facts, tree).run()
