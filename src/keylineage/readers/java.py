"""Java code, and Spring's configuration files: where an environment variable is read, never by running anything.

- **Reads.** `System.getenv("NAME")`, and `System.getenv().get("NAME")`; a name may be a
  `static final String` of the file given a string written out. `System.getProperty` reads a JVM
  property, not the environment, and is not a read of one.
- **Spring.** A placeholder `${name}` or `${name:default}` in `@Value("...")`, and a name asked of
  something declared as Spring's `Environment` (`getProperty`, `getRequiredProperty`), read the
  environment by Spring's own rule (`SystemEnvironmentPropertySource.resolvePropertyName`,
  spring-core 6.2.0 and 7.0.0-M6, read 2026-11-27): the name as written, then with `.` and `-`
  made `_`, then the same in upper case. So `${app.api-key}` reads `APP_API_KEY` (the edge says
  `spring: relaxed`), and `${OPENAI_API_KEY}` reads `OPENAI_API_KEY` as it is. Spring Boot, when a
  property is read from the environment, also drops the dashes (`demo.item-price` is
  `DEMO_ITEMPRICE`, its own example, read 2026-12-15), so a name with a dash in it is read under
  both forms: `${app.foo-bar}` reads `APP_FOO_BAR` and `APP_FOOBAR`. Only the form a variable can
  have in a shell is recorded: `app_api_key` is not.
- **Spring's configuration files**, `application*.properties` and `application*.yml` (and
  `bootstrap*`): a `${NAME}` placeholder in a value is a read of that name by the application.

- **Keys sent.** A key an HTTP call carries, with the JDK's `HttpRequest`, OkHttp, and Spring's
  `WebClient`, `RestClient` and `RestTemplate`, is followed to the endpoint it goes to
  (`java_http.py`, which says what is read there).

Not read yet: `@ConfigurationProperties` classes (Spring Boot binds those by a rule of its own),
store reads, routes, and other frameworks (Quarkus, Micronaut).

The parser recurses on some inputs, so each file is parsed on a thread with a stack sized from
the file, as the JavaScript reader does.
"""

from __future__ import annotations

import re

import tree_sitter_java
import yaml
from tree_sitter import Language, Parser
from tree_sitter import Node as Syntax

from ..lines import LineIndex
from ..model import (
    Edge,
    Evidence,
    Facts,
    Note,
    Place,
    Unresolved,
    attrs,
    bounded,
    file_node,
    literal_shape,
)
from .java_http import Source, _string, _text, keys_sent
from .javascript import MIN_STACK_BYTES, STACK_BYTES_PER_INPUT_BYTE, _on_own_stack
from .k8s import compose, entries
from .python import _ENV_NAME, env

READER = "java.env-read"
READER_SPRING = "spring.placeholder"
READER_SPRING_PLACE = "spring.property"
_JAVA = Language(tree_sitter_java.language())
VALUE = "org.springframework.beans.factory.annotation.Value"
# Spring's Environment and the interfaces and classes that extend it (spring-core's `org.springframework.core.env`)
ENVIRONMENTS = frozenset(
    f"org.springframework.core.env.{name}"
    for name in (
        "Environment",
        "ConfigurableEnvironment",
        "StandardEnvironment",
        "AbstractEnvironment",
    )
) | {
    "org.springframework.web.context.ConfigurableWebEnvironment",
    "org.springframework.web.context.support.StandardServletEnvironment",
}
GETTERS = frozenset({"getProperty", "getRequiredProperty"})
# `${name}` or `${name:default}`: the name, which a placeholder may not hold a brace or a colon in
_PLACEHOLDER_NAME = re.compile(r"[^{}:\s$]{1,256}")
_PROPERTY = re.compile(r"[A-Za-z0-9_.\[\]-]{1,256}")
_YAML_SCALAR_TAGS = frozenset(
    {
        "tag:yaml.org,2002:str",
        "tag:yaml.org,2002:int",
        "tag:yaml.org,2002:float",
        "tag:yaml.org,2002:bool",
    }
)
_SECRET_PREFIXES = (
    "enc[",
    "enc(",
    "{cipher}",
    "sm://",
    "vault://",
    "kv://",
    "@microsoft.keyvault(",
)
MAX_DEPTH = 256
MAX_YAML_DEPTH = 32
MAX_YAML_NODES = 10_000


def placeholders(text: str, depth: int = 0) -> list[tuple[str, int]]:
    """Extract `${name}` Spring placeholders and their start offsets from `text`.

    Recurses into nested defaults (`${PRIMARY:${FALLBACK}}`) up to `MAX_DEPTH` and
    ignores unclosed braces.

    Args:
        text: The text to search.
        depth: How deeply this call is nested; 0 at the top.

    Returns:
        Each placeholder's name, with its start offset.
    """
    found: list[tuple[str, int]] = []
    at = 0
    while depth < MAX_DEPTH and (start := text.find("${", at)) != -1:
        end, open_ = start + 2, 1
        while end < len(text) and open_:
            if text.startswith("${", end):
                open_, end = open_ + 1, end + 2
                continue
            open_ -= text[end] == "}"
            end += 1
        if open_:
            break
        name, colon, default = text[start + 2 : end - 1].partition(":")
        if _PLACEHOLDER_NAME.fullmatch(name):
            found.append((name, start))
            if colon:
                offset = start + 2 + len(name) + 1
                found += [
                    (inner, offset + where) for inner, where in placeholders(default, depth + 1)
                ]
        at = end
    return found


def spring_names(name: str) -> list[tuple[str, bool]] | None:
    """Every environment variable a Spring property name is read by, or `None` when it is not a property name.

    Two rules are at work, so a name with a dash in it has two environment forms. Spring's own
    lookup (`SystemEnvironmentPropertySource.resolvePropertyName`, spring-core 6.2.0 and 7.0.0-M6,
    read 2026-11-27) tries the name with `.` and `-` made `_`, in the same case and upper-cased;
    Spring Boot's relaxed binding, for a property read from the environment, drops the dashes
    (`demo.item-price` is `DEMO_ITEMPRICE`, its own example, read 2026-12-15). `app.foo-bar` is
    therefore read as `APP_FOO_BAR` and as `APP_FOOBAR`. A name already written as an environment
    variable's is returned as it is, and one without a dash in it has one form.

    Args:
        name: A Spring property name.

    Returns:
        Each environment variable name, and whether a relaxed binding was used; None when the name is not a property name.
    """
    if _ENV_NAME.fullmatch(name) and name == name.upper():
        return [(name, False)]
    if not _PROPERTY.fullmatch(name):
        return None
    forms = (
        name.replace(".", "_").replace("-", "_").upper(),  # Spring: dots and dashes to underscores
        name.replace("-", "").replace(".", "_").upper(),  # Boot: drops the dashes
    )
    return list(dict.fromkeys((form, True) for form in forms if _ENV_NAME.fullmatch(form))) or None


def config(rel: str, text: str, repository: str, facts: Facts, index: LineIndex) -> None:
    """Spring's configuration file: each `${NAME}` placeholder in a value, outside a comment, is a read by the application.

    Args:
        rel: The file's repository-relative POSIX path.
        text: The file's text.
        repository: The repository the file belongs to.
        facts: The facts to record what is read in.
        index: The line index of the text, to give each fact its line.
    """
    source = file_node(rel)
    offset = 0
    for line in text.split("\n"):
        stripped = line.lstrip()
        if not stripped.startswith(("#", "!")):
            for name, start in placeholders(line):
                at = index.line_of(offset + start)
                named = spring_names(name)
                if named is None:
                    facts.unresolved.add(
                        Unresolved(
                            rel,
                            at,
                            READER_SPRING,
                            "not a name an environment variable can have",
                            bounded(f"${{{name}}}"),
                        )
                    )
                    continue
                facts.node(source)
                for env_name, relaxed in named:
                    facts.edge(
                        Edge(
                            source.id,
                            facts.node(env(repository, env_name)),
                            "reads",
                            "",
                            attrs(spring="relaxed" if relaxed else ""),
                        ),
                        Evidence(rel, at, READER_SPRING, bounded(f"${{{name}}}")),
                    )
        offset += len(line) + 1
    if rel.endswith(".properties"):
        _read_properties_places(rel, text, repository, facts)
    elif rel.endswith((".yml", ".yaml")):
        _read_yaml_places(rel, text, repository, facts, index)


def _record_spring_place(
    rel: str, repository: str, prop_name: str, raw: str, line: int, facts: Facts
) -> None:
    named = spring_names(prop_name)
    if named is None:
        return
    stripped = raw.strip()
    if stripped.lower().startswith(_SECRET_PREFIXES):
        return
    if "{{" in raw or "}}" in raw:
        return
    if "${" in raw or "#{" in raw or "$(" in raw:
        how = "handed-in"
    else:
        how = "literal" if stripped else "empty"
    for env_name, _ in named:
        facts.places.add(
            Place(
                repository,
                env_name,
                how,
                Evidence(rel, line, READER_SPRING_PLACE, bounded(f"{env_name}=<{how}>")),
                literal_shape(stripped) if how == "literal" else "",
            )
        )


def _split_property_line(line: str) -> tuple[str, str] | None:
    """Split a `.properties` assignment on the first unescaped `=` or `:`."""
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch in ("=", ":"):
            return line[:idx].strip(), line[idx + 1 :]
    return None


def _read_properties_places(rel: str, text: str, repository: str, facts: Facts) -> None:
    continued = False
    for line_no, line in enumerate(text.split("\n"), start=1):
        # Count trailing backslashes; an odd count continues the logical line.
        no_cr = line.rstrip("\r")
        trailing = len(no_cr) - len(no_cr.rstrip("\\"))
        ends_continuation = (trailing % 2) == 1
        if continued:
            continued = ends_continuation
            continue
        stripped = no_cr.lstrip()
        if not stripped or stripped.startswith(("#", "!")):
            continue
        if ends_continuation:
            continued = True
            continue
        pair = _split_property_line(stripped)
        if pair is None:
            continue
        key, value = pair
        if key:
            _record_spring_place(rel, repository, key, value, line_no, facts)


def _read_yaml_places(rel: str, text: str, repository: str, facts: Facts, index: LineIndex) -> None:
    documents, _ = compose(text)
    budget = MAX_YAML_NODES
    for document in documents:
        stack: list[tuple[yaml.Node, str, int]] = [(document, "", 0)]
        while stack and budget > 0:
            node, prefix, depth = stack.pop()
            budget -= 1
            if not isinstance(node, yaml.MappingNode) or depth >= MAX_YAML_DEPTH:
                continue
            for key, _, value_node in reversed(entries(node)):
                full_key = f"{prefix}.{key}" if prefix else key
                if isinstance(value_node, yaml.MappingNode):
                    stack.append((value_node, full_key, depth + 1))
                elif (
                    isinstance(value_node, yaml.ScalarNode) and value_node.tag in _YAML_SCALAR_TAGS
                ):
                    _record_spring_place(
                        rel,
                        repository,
                        full_key,
                        value_node.value,
                        index.line_of(value_node.start_mark.index),
                        facts,
                    )


def _value_written(annotation: Syntax) -> str | None:
    """What `@Value("...")` is given, as a string written out; None when it is computed."""
    listed = annotation.child_by_field_name("arguments")
    first = listed.named_children[0] if listed is not None and listed.named_children else None
    if (
        first is not None
        and first.type == "element_value_pair"
        and _text(first.child_by_field_name("key")) == "value"
    ):
        first = first.child_by_field_name("value")
    return _string(first)


def _java_bound_names(node: Syntax | None) -> set[str]:
    """Identifier names bound by a Java parameter list, catch parameter, or resource list."""
    if node is None:
        return set()
    names: set[str] = set()
    kind = node.type
    if kind == "identifier":
        names.add(_text(node))
    elif kind in ("formal_parameter", "spread_parameter", "catch_formal_parameter", "resource"):
        name = node.child_by_field_name("name")
        if name is not None:
            names.add(_text(name))
        elif kind == "spread_parameter":
            for child in node.named_children:
                if child.type == "variable_declarator":
                    vname = child.child_by_field_name("name")
                    if vname is not None:
                        names.add(_text(vname))
    elif kind in ("formal_parameters", "inferred_parameters", "resources"):
        for child in node.named_children:
            names.update(_java_bound_names(child))
    return names


def _java_local_names(decl_node: Syntax) -> set[str]:
    """Variable names bound by a `local_variable_declaration` or `field_declaration`."""
    return {
        _text(name)
        for child in decl_node.named_children
        if child.type == "variable_declarator"
        if (name := child.child_by_field_name("name")) is not None
    }


def _read_tree(rel: str, repository: str, facts: Facts, data: bytes) -> None:
    root = Parser(_JAVA).parse(data).root_node
    if root.has_error:
        facts.notes.add(
            Note(
                rel,
                "java-partly-parsed",
                "the parser did not accept all of it; read where it recovered",
            )
        )
    imports: dict[str, str] = {}
    wildcards: set[str] = set()
    environments: set[str] = (
        set()
    )  # the names declared as Spring's Environment, anywhere in the file
    static_getenv = False
    nodes: list[Syntax] = []
    work: list[tuple[Syntax, int]] = [(root, 0)]
    while work:
        node, depth = work.pop()
        if depth > MAX_DEPTH:
            facts.notes.add(
                Note(
                    rel,
                    "java-partly-parsed",
                    f"nested deeper than {MAX_DEPTH} levels; what is below that was not read",
                )
            )
            continue
        nodes.append(node)
        work.extend((child, depth + 1) for child in node.named_children)
        if node.type == "import_declaration":
            path = _text(
                next(
                    (child for child in node.named_children if child.type == "scoped_identifier"),
                    None,
                )
            )
            if any(child.type == "static" for child in node.children):
                # `import static java.lang.System.getenv` (or `.*`): a bare `getenv(...)` is System's.
                if path == "java.lang.System.getenv" or (
                    path == "java.lang.System"
                    and any(child.type == "asterisk" for child in node.named_children)
                ):
                    static_getenv = True
            elif any(child.type == "asterisk" for child in node.named_children):
                wildcards.add(path)
            else:
                imports[path.rsplit(".", 1)[-1]] = path

    def resolve_type(short: str) -> str:
        if short in imports:
            return imports[short]
        for package in sorted(wildcards):
            candidate = f"{package}.{short}"
            if candidate in ENVIRONMENTS or candidate == VALUE:
                return candidate
        return short

    for node in nodes:
        if node.type in ("field_declaration", "local_variable_declaration", "formal_parameter"):
            declared = _text(node.child_by_field_name("type"))
            full = resolve_type(declared)
            if full in ENVIRONMENTS:
                declarators = (
                    [node]
                    if node.type == "formal_parameter"
                    else [
                        child
                        for child in node.named_children
                        if child.type == "variable_declarator"
                    ]
                )
                for declarator in declarators:
                    environments.add(_text(declarator.child_by_field_name("name")))
    source = file_node(rel)

    def is_system_getenv_zero(call: Syntax | None) -> bool:
        if call is None or call.type != "method_invocation" or call.has_error:
            return False
        if _text(call.child_by_field_name("name")) != "getenv":
            return False
        target = call.child_by_field_name("object")
        if not (
            _text(target) in ("System", "java.lang.System") or (target is None and static_getenv)
        ):
            return False
        listed = call.child_by_field_name("arguments")
        return listed is None or not listed.named_children

    def read(
        at: Syntax, name: str | None, how: str, reader: str = READER, spring: bool = False
    ) -> None:
        line = at.start_point[0] + 1
        named = (
            spring_names(name)
            if name is not None and spring
            else ([(name, False)] if name is not None and _ENV_NAME.fullmatch(name) else None)
        )
        if named is None:
            facts.unresolved.add(
                Unresolved(rel, line, reader, "the name is computed", bounded(f"{how}(...)"))
            )
            return
        facts.node(source)
        for env_name, relaxed in named:
            facts.edge(
                Edge(
                    source.id,
                    facts.node(env(repository, env_name)),
                    "reads",
                    "",
                    attrs(spring="relaxed" if relaxed else ""),
                ),
                Evidence(rel, line, reader, bounded(f"{how}({name})")),
            )

    def argument(
        call: Syntax,
        constants: dict[str, str | None],
        shadowed: frozenset[str],
        max_args: int = 1,
        min_args: int = 1,
    ) -> tuple[bool, str | None]:
        """Whether a call has between `min_args` and `max_args` arguments, and the first argument's name: a string, or a constant of the class holding one."""
        listed = call.child_by_field_name("arguments")
        given = listed.named_children if listed is not None else []
        if not min_args <= len(given) <= max_args:
            return False, None
        first = given[0]
        if first.type == "identifier":
            ident = _text(first)
            return True, None if ident in shadowed else constants.get(ident)
        return True, _string(first)

    zero_arg_getenvs: list[tuple[Syntax, str | None]] = []
    used_env_maps: set[str] = set()

    def walk(
        node: Syntax,
        depth: int,
        constants: dict[str, str | None],
        shadowed: frozenset[str],
        env_maps: frozenset[str],
    ) -> None:
        if depth > MAX_DEPTH:
            return
        kind = node.type
        if kind == "method_invocation" and not node.has_error:
            target, method = (
                node.child_by_field_name("object"),
                _text(node.child_by_field_name("name")),
            )
            one, env_name = argument(node, constants, shadowed)
            if (
                method == "getenv"
                and (
                    _text(target) in ("System", "java.lang.System")
                    or (target is None and static_getenv)
                )
                and one
            ):
                read(node, env_name, "System.getenv")
            elif is_system_getenv_zero(node):
                parent = node.parent
                chained = (
                    parent is not None
                    and parent.type == "method_invocation"
                    and parent.child_by_field_name("object") == node
                    and _text(parent.child_by_field_name("name")) in ("get", "getOrDefault")
                )
                assigned_var = (
                    _text(parent.child_by_field_name("name"))
                    if parent is not None
                    and parent.type == "variable_declarator"
                    and parent.child_by_field_name("value") == node
                    else None
                )
                if not chained:
                    zero_arg_getenvs.append((node, assigned_var))
            elif (
                method in ("get", "getOrDefault")
                and target is not None
                and (
                    (target.type == "method_invocation" and is_system_getenv_zero(target))
                    or _environment(target) in env_maps
                )
            ):
                arity = 2 if method == "getOrDefault" else 1
                found, env_name = argument(
                    node, constants, shadowed, max_args=arity, min_args=arity
                )
                if found:
                    if target.type != "method_invocation":
                        used_env_maps.add(_environment(target))
                    read(node, env_name, f"System.getenv().{method}")
            elif method in GETTERS and target is not None and _environment(target) in environments:
                has_key, key_name = argument(node, constants, shadowed, max_args=3)
                if has_key:
                    read(node, key_name, f"Environment.{method}", spring=True)
        elif (
            kind == "annotation" and resolve_type(_text(node.child_by_field_name("name"))) == VALUE
        ):
            written = _value_written(node)
            if written is None:
                facts.unresolved.add(
                    Unresolved(
                        rel, node.start_point[0] + 1, READER, "the name is computed", "@Value(...)"
                    )
                )
                return
            for name, _ in placeholders(written):
                read(node, name, "@Value", READER, spring=True)

        if kind in ("class_body", "enum_body", "interface_body"):
            own_constants: dict[str, str | None] = {}
            class_env_maps = set(env_maps)
            class_shadowed = set(shadowed)
            for child in node.named_children:
                if child.type == "field_declaration":
                    mods = _text(
                        next((c for c in child.named_children if c.type == "modifiers"), None)
                    ).split()
                    static_final = "static" in mods and "final" in mods
                    for decl in child.named_children:
                        if decl.type == "variable_declarator":
                            fname = _text(decl.child_by_field_name("name"))
                            val = decl.child_by_field_name("value")
                            if static_final:
                                own_constants[fname] = (
                                    None if fname in own_constants else _string(val)
                                )
                            else:
                                class_shadowed.add(fname)
                            if is_system_getenv_zero(val):
                                class_env_maps.add(fname)
            merged_constants = {**constants, **own_constants}
            for child in node.named_children:
                walk(
                    child,
                    depth + 1,
                    merged_constants,
                    frozenset(class_shadowed),
                    frozenset(class_env_maps),
                )
        elif kind in (
            "method_declaration",
            "constructor_declaration",
            "compact_constructor_declaration",
            "lambda_expression",
        ):
            params = _java_bound_names(node.child_by_field_name("parameters"))
            for child in node.named_children:
                walk(
                    child,
                    depth + 1,
                    constants,
                    shadowed | params,
                    env_maps - params,
                )
        elif kind == "catch_clause":
            params = _java_bound_names(node.child_by_field_name("parameter"))
            for child in node.named_children:
                walk(child, depth + 1, constants, shadowed | params, env_maps - params)
        elif kind == "enhanced_for_statement":
            name_node = node.child_by_field_name("name")
            bound = {_text(name_node)} if name_node is not None else set()
            for child in node.named_children:
                walk(child, depth + 1, constants, shadowed | bound, env_maps - bound)
        elif kind == "for_statement":
            init = node.child_by_field_name("init")
            bound = _java_local_names(init) if init is not None else set()
            for child in node.named_children:
                if child == init:
                    walk(child, depth + 1, constants, shadowed, env_maps)
                else:
                    walk(child, depth + 1, constants, shadowed | bound, env_maps - bound)
        elif kind == "try_with_resources_statement":
            bound = _java_bound_names(node.child_by_field_name("resources"))
            for child in node.named_children:
                walk(child, depth + 1, constants, shadowed | bound, env_maps - bound)
        elif kind == "block":
            local_shadowed = set(shadowed)
            local_env_maps = set(env_maps)
            for child in node.named_children:
                walk(
                    child,
                    depth + 1,
                    constants,
                    frozenset(local_shadowed),
                    frozenset(local_env_maps),
                )
                if child.type == "local_variable_declaration":
                    for decl in child.named_children:
                        if decl.type == "variable_declarator":
                            vname = _text(decl.child_by_field_name("name"))
                            val = decl.child_by_field_name("value")
                            local_shadowed.add(vname)
                            if is_system_getenv_zero(val):
                                local_env_maps.add(vname)
                            else:
                                local_env_maps.discard(vname)
        else:
            for child in node.named_children:
                walk(child, depth + 1, constants, shadowed, env_maps)

    walk(root, 0, {}, frozenset(), frozenset())
    for call_node, assigned_var in zero_arg_getenvs:
        if assigned_var is not None and assigned_var in used_env_maps:
            continue
        facts.unresolved.add(
            Unresolved(
                rel,
                call_node.start_point[0] + 1,
                READER,
                "reads the whole environment",
                "System.getenv()",
            )
        )

    def value_reads(annotation: Syntax) -> list[str] | None:
        """What Spring's `@Value` reads, by the names of the environment variables; None for any other annotation."""
        if resolve_type(_text(annotation.child_by_field_name("name"))) != VALUE:
            return None
        written = _value_written(annotation) or ""
        return [
            env_name
            for name, _ in placeholders(written)
            for env_name, _ in spring_names(name) or ()
        ]

    # `import okhttp3.*;` names a package of one word, which is no scoped name: read from the import itself.
    okhttp = any(
        _text(child).split(".", 1)[0] == "okhttp3"
        for node in nodes
        if node.type == "import_declaration"
        for child in node.named_children
        if child.type in ("identifier", "scoped_identifier")
    )
    keys_sent(Source(rel, repository, facts, static_getenv, okhttp, value_reads), nodes)


def _environment(target: Syntax) -> str:
    """The name an Environment is held in, as a call is made on it: `env`, or `this.env`. Empty for anything else."""
    if target.type == "identifier":
        return _text(target)
    if target.type == "field_access" and _text(target.child_by_field_name("object")) == "this":
        return _text(target.child_by_field_name("field"))
    return ""


def read(rel: str, text: str, repository: str, facts: Facts) -> None:
    """Parse a Java source file on a dedicated stack and record env/Spring reads into `facts`.

    Args:
        rel: The file's repository-relative POSIX path.
        text: The file's text.
        repository: The repository the file belongs to.
        facts: The facts to record what is read in.
    """
    data = text.encode("utf-8")
    megabyte = 1024 * 1024
    stack = max(MIN_STACK_BYTES, -(-len(data) * STACK_BYTES_PER_INPUT_BYTE // megabyte) * megabyte)
    if not _on_own_stack(stack, lambda: _read_tree(rel, repository, facts, data)):
        facts.notes.add(
            Note(rel, "java-not-parsed", "no thread with a large enough stack could be started")
        )
