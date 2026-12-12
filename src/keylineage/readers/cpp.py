"""C and C++ code reader (item 34) powered by tree-sitter without preprocessing or execution.

What each call takes was read in its own documentation or source (2026-11-30):

- **Reads.** `getenv` and `std::getenv`, `secure_getenv` (man-pages 6.19); `_wgetenv`, `_dupenv_s` and `_wdupenv_s`
  (the name is the third argument), `getenv_s` and `_wgetenv_s` (the name is the last argument: the fourth, or the
  third in the C++ template form) (Microsoft's C runtime reference); `GetEnvironmentVariableA` and `W`, and
  `GetEnvironmentVariable`, the alias of one of them (Win32, processenv.h); Qt's `qgetenv` and `qEnvironmentVariable`
  (Qt 6.12). `setenv` and `putenv` write, and are not reads.
- **A name kept in a constant.** A `#define NAME "TEXT"`, or a `const` or `constexpr` declaration given a string
  written out, at the top of the file, in a namespace or an `extern "C"` block, stands for that string. One given two
  values (in two branches of an `#ifdef`, say) is no one string. `TEXT("NAME")` and `_T("NAME")` are the string.
  A name that is none of these is listed as unresolved.
- **Store reads.** The AWS SDK for C++: a `GetSecretValueRequest` (`Aws::SecretsManager::Model`) given a secret id with
  `SetSecretId` or `WithSecretId`; a `GetParameterRequest` (`Aws::SSM::Model`) given a name with `SetName` or `WithName`
  and decryption with `SetWithDecryption(true)` or `WithWithDecryption(true)` (aws-sdk-cpp, main, read 2026-11-30). The
  request is a variable of that type or one made right there (`GetSecretValueRequest().WithSecretId("id")`). The Azure
  SDK for C++: a `SecretClient` made with a vault's URL, whose `GetSecret(name)` is called (azure-sdk-for-cpp, main).
- **Keys sent.** libcurl: a header added with `curl_slist_append` whose name is a key's (`Authorization`,
  `X-API-Key`), and whose value holds a variable the code read, or a key written out (its place only); and a token
  given to `CURLOPT_XOAUTH2_BEARER` (curl.se, read 2026-11-30). The header is followed through the variables of its own
  function: one value each, joined with `+`, filled by `snprintf` or `sprintf`, `.c_str()`. It is sent to the one URL
  the same function writes out for `CURLOPT_URL`; with none, or more than one, the key is listed as unresolved.

Not read: what the preprocessor would make of a macro. The grammar reads the text as it is, so a file whose macros it
cannot take is read where the parser recovered; it is noted when its text names more environment reads than the tree
gives as calls. A `.c` file is parsed as C; any other as C++, and a `.h`
file the C++ grammar refuses is parsed as C when C takes all of it.
"""

from __future__ import annotations

import posixpath
import re

import tree_sitter_c
import tree_sitter_cpp
from tree_sitter import Language, Parser
from tree_sitter import Node as Syntax

from ..model import (
    Edge,
    Evidence,
    Facts,
    Node,
    Note,
    Unresolved,
    attrs,
    aws_parameter,
    aws_secret,
    azure_secret,
    bounded,
    file_node,
)
from .javascript import MIN_STACK_BYTES, STACK_BYTES_PER_INPUT_BYTE, _on_own_stack
from .python import _ENV_NAME, _place, endpoint, env, host, is_key_header
from .shell import _writes_key
from .written import _AWS_ID, _SM_ARN_WHOLE, _SSM_NAME, KV_NAME, KV_VAULT_URL

READER = "cpp.env-read"
READER_STORE = "cpp.store-read"
READER_KEY = "cpp.key-sent"
_C = Language(tree_sitter_c.language())
_CPP = Language(tree_sitter_cpp.language())
MAX_DEPTH = 256
MAX_HOPS = 6  # how many variables a header is followed through

# what reads a variable -> where its name is (an index of the arguments; -1 is the last)
READS = {
    "getenv": 0,
    "std::getenv": 0,
    "secure_getenv": 0,
    "_wgetenv": 0,
    "_dupenv_s": 2,
    "_wdupenv_s": 2,
    "getenv_s": -1,
    "_wgetenv_s": -1,
    "GetEnvironmentVariable": 0,
    "GetEnvironmentVariableA": 0,
    "GetEnvironmentVariableW": 0,
    "qgetenv": 0,
    "qEnvironmentVariable": 0,
}
_TEXT_MACROS = frozenset({"TEXT", "_T", "_TEXT", "__TEXT"})
_DEFINED = re.compile(r'(?:L|u8|u|U)?"([^"\\\n]*)"')
_CONTAINERS = frozenset(
    {
        "translation_unit",
        "declaration_list",
        "preproc_if",
        "preproc_ifdef",
        "preproc_else",
        "preproc_elif",
        "preproc_elifdef",
    }
)
# A request of the AWS SDK, by its type's last name -> its kind; and each setter -> what it gives. A setter of the
# other kind's (`SetName` on a secret's request) gives what that kind never asks for, and so is never read.
REQUESTS = {"GetSecretValueRequest": "secret", "GetParameterRequest": "parameter"}
SETTERS = {
    "SetSecretId": "id",
    "WithSecretId": "id",
    "SetName": "name",
    "WithName": "name",
    "SetWithDecryption": "decrypt",
    "WithWithDecryption": "decrypt",
}
_MAKERS = frozenset({"make_shared", "make_unique"})
# a conversion that leaves a string's text as it was
_SAME = frozenset(
    {"std::string", "std::string_view", "string", "QString", "QByteArray", "QStringLiteral"}
)
_KEEPS = frozenset({"c_str", "data", "toUtf8", "toStdString", "constData"})
_FORMATS = {
    "snprintf": 2,
    "sprintf": 1,
    "_snprintf": 2,
    "swprintf": 2,
}  # what fills a buffer -> where its format is
_CONVERSION = re.compile(
    r"%[-+ #0]*(?:\d+|\*)?(?:\.(?:\d+|\*))?(?:hh|h|ll|l|z|j|t|L)?([diouxXeEfFgGaAcspn%])"
)
_HEADER = re.compile(r"\s*([A-Za-z0-9-]{1,64})\s*:(.*)", re.DOTALL)
# A read as the text names it, for a file the parser did not take in full: where the text names more than the tree
# gives as calls, a read may be missed. Most refusals are macros the grammar cannot take (two files in five of git's),
# with every read still a call around them, and these are not noted.
_READ_TEXT = re.compile(
    rb"(?<![\w.>:])(?:std\s*::\s*|::\s*)?\b(?:"
    + "|".join(
        sorted({_name.rsplit("::", 1)[-1] for _name in READS}, key=len, reverse=True)
    ).encode()
    + rb")\s*\("
)
_NOT_CODE = frozenset({"comment", "string_literal", "raw_string_literal", "char_literal"})


def _text(node: Syntax | None) -> str:
    return (node.text or b"").decode("utf-8", "replace") if node is not None else ""


def _called(node: Syntax | None) -> str:
    """What a call calls, as written without spaces, and without a leading `::` (`::getenv` is `getenv`)."""
    return (
        re.sub(r"\s+", "", _text(node)).removeprefix("::")
        if node is not None and node.type in ("identifier", "qualified_identifier")
        else ""
    )


def _last(name: str) -> str:
    return name.rsplit("::", 1)[-1]


def _string(node: Syntax | None) -> str | None:
    """A string written out in full, with no escape: `"NAME"`, `L"NAME"`, `R"(NAME)"`. None for anything else."""
    if (
        node is not None
        and node.type == "string_literal"
        and not any(child.type == "escape_sequence" for child in node.named_children)
    ):
        return "".join(
            _text(child) for child in node.named_children if child.type == "string_content"
        )
    if node is not None and node.type == "raw_string_literal":
        return "".join(
            _text(child) for child in node.named_children if child.type == "raw_string_content"
        )
    return None


def _arguments(call: Syntax) -> list[Syntax]:
    arguments = call.child_by_field_name("arguments")
    return (
        [child for child in arguments.named_children if child.type != "comment"]
        if arguments is not None
        else []
    )


def _declared_name(declarator: Syntax | None) -> str:
    """The name a declarator declares, under its `*`, `&` and `[]`."""
    hops = 0
    while declarator is not None and declarator.type != "identifier" and hops < 16:
        declarator = declarator.child_by_field_name("declarator") or next(
            (c for c in declarator.named_children if c.type == "identifier"), None
        )
        hops += 1
    return _text(declarator) if declarator is not None and declarator.type == "identifier" else ""


def _constants(root: Syntax) -> dict[str, str | None]:
    """Collect file-scope, namespace, and `extern "C"` string constants from `root`.

    Maps each constant name to its literal string, or `None` if ambiguous/non-literal.
    """
    found: dict[str, str | None] = {}

    def keep(name: str, value: str | None) -> None:
        found[name] = None if name in found else value

    work = list(root.named_children)
    while work:
        child = work.pop()
        if child.type in _CONTAINERS:
            work.extend(child.named_children)
        elif child.type in ("namespace_definition", "linkage_specification"):
            # a namespace's body is a list; `extern "C"`'s is a list, or one declaration
            work.extend(child.children_by_field_name("body"))
        elif child.type == "preproc_def":
            value = _DEFINED.fullmatch(_text(child.child_by_field_name("value")).strip())
            keep(_text(child.child_by_field_name("name")), value[1] if value is not None else None)
        elif child.type == "declaration" and any(
            q.type == "type_qualifier" and _text(q) in ("const", "constexpr")
            for q in child.named_children
        ):
            for declarator in child.children_by_field_name("declarator"):
                if declarator.type == "init_declarator":
                    keep(
                        _declared_name(declarator.child_by_field_name("declarator")),
                        _string(declarator.child_by_field_name("value")),
                    )
    return found


class _File:
    def __init__(self, rel: str, repository: str, facts: Facts, root: Syntax) -> None:
        self.rel, self.repository, self.facts = rel, repository, facts
        self.source = file_node(rel)
        self.declared = _constants(root)
        self.constants = {name: value for name, value in self.declared.items() if value is not None}
        known = facts.cpp_constants.setdefault(repository, {})
        for name, value in self.declared.items():
            known.setdefault(name, set()).add(value)

    def named(self, node: Syntax | None) -> str | None:
        """A string as code gives it: written out, a constant's, or inside `TEXT(...)`."""
        hops = 0
        while node is not None and hops < 4:
            if node.type == "parenthesized_expression" and node.named_children:
                node = node.named_children[0]
            elif (
                node.type == "call_expression"
                and _called(node.child_by_field_name("function")) in _TEXT_MACROS
                and len(_arguments(node)) == 1
            ):
                node = _arguments(node)[0]
            elif node.type == "identifier":
                return self.constants.get(_text(node))
            else:
                return _string(node)
            hops += 1
        return None

    def line(self, node: Syntax) -> int:
        return node.start_point[0] + 1

    def read(self, at: Syntax, target: Node, reader: str, shown: str) -> None:
        self.facts.node(self.source)
        self.facts.edge(
            Edge(self.source.id, self.facts.node(target), "reads"),
            Evidence(self.rel, self.line(at), reader, bounded(shown)),
        )

    def unresolved(self, at: Syntax, reader: str, reason: str, shown: str) -> None:
        self.facts.unresolved.add(
            Unresolved(self.rel, self.line(at), reader, reason, bounded(shown))
        )

    def env_read(self, call: Syntax) -> tuple[str, str | None, Syntax | None] | None:
        """The call, if it reads a variable: what it calls, the name (None when the name is computed), and what gives it."""
        called = _called(call.child_by_field_name("function"))
        if called not in READS:
            return None
        arguments = _arguments(call)
        at = READS[called]
        given = arguments[at] if -len(arguments) <= at < len(arguments) else None
        name = self.named(given)
        return called, name if name is not None and _ENV_NAME.fullmatch(name) else None, given


def _walk(root: Syntax, stop: frozenset[str] = frozenset()) -> list[Syntax]:
    """Every node under `root`, to a bound depth, not going into a node of a type in `stop`."""
    found: list[Syntax] = []
    work: list[tuple[Syntax, int]] = [(root, 0)]
    while work:
        node, depth = work.pop()
        found.append(node)
        if depth < MAX_DEPTH:
            work.extend(
                (child, depth + 1)
                for child in reversed(node.named_children)
                if child.type not in stop
            )
    return found


def _too_deep(root: Syntax) -> bool:
    """Whether `_walk` stops short of a node under `root`: something sits below `MAX_DEPTH`."""
    work: list[tuple[Syntax, int]] = [(root, 0)]
    while work:
        node, depth = work.pop()
        if depth >= MAX_DEPTH and node.named_children:
            return True
        work.extend((child, depth + 1) for child in node.named_children)
    return False


def _env_reads(f: _File, nodes: list[Syntax]) -> int:
    """Each environment read the tree gives as a call; how many there were."""
    calls = 0
    for node in nodes:
        if node.type != "call_expression" or node.has_error:
            continue
        found = f.env_read(node)
        if found is None:
            continue
        calls += 1
        called, name, given = found
        if name is None and given is not None and given.type == "identifier":
            # a name kept in a constant this file does not give one string, a header's say: settled once every file is
            # read, from what all the repository's files give it (this file's own included)
            f.facts.cpp_reads.append((f.repository, _text(given), f.rel, f.line(node), called))
        elif name is None:
            f.unresolved(node, READER, "the name is computed", f"{called}(...)")
        else:
            f.read(node, env(f.repository, name), READER, f"{called}({name})")
    return calls


# --- the stores' SDKs ----------------------------------------------------------------------------------------------


def _type_name(node: Syntax | None) -> str:
    """The last name of a type as written (`Aws::SSM::Model::GetParameterRequest` -> `GetParameterRequest`)."""
    return _last(re.sub(r"\s+", "", _text(node))) if node is not None else ""


def _made_of(node: Syntax | None, types: dict[str, str] | frozenset[str]) -> str:
    """The type, of those given, that an expression makes right there: `T(...)`, `T{...}`, `std::make_shared<T>(...)`."""
    if node is None:
        return ""
    if node.type == "compound_literal_expression":
        name = _type_name(node.child_by_field_name("type"))
        return name if name in types else ""
    if node.type != "call_expression":
        return ""
    function = node.child_by_field_name("function")
    name = _last(_called(function))
    if name in types:
        return name
    template = function
    while template is not None and template.type == "qualified_identifier":
        template = template.child_by_field_name("name")
    if (
        template is not None
        and template.type == "template_function"
        and _text(template.child_by_field_name("name")) in _MAKERS
    ):
        given = template.child_by_field_name("arguments")
        made = (
            _type_name(given.named_children[0])
            if given is not None and given.named_children
            else ""
        )
        return made if made in types else ""
    return ""


def _variables_of(
    nodes: list[Syntax], types: dict[str, str] | frozenset[str]
) -> dict[str, tuple[str, Syntax | None]]:
    """Collect single-declaration variables matching `types` and their initializer nodes.

    Omits any variable name declared more than once in `nodes`.
    """
    found: dict[str, tuple[str, Syntax | None] | None] = {}
    for node in nodes:
        if node.type != "declaration":
            continue
        declared = _type_name(node.child_by_field_name("type"))
        for declarator in node.children_by_field_name("declarator"):
            value = (
                declarator.child_by_field_name("value")
                if declarator.type == "init_declarator"
                else None
            )
            name = _declared_name(declarator)
            made = _made_of(value, types)
            if declared in types and (
                value is None or value.type in ("argument_list", "initializer_list")
            ):
                kind: tuple[str, Syntax | None] | None = (declared, value)
            elif made and value is not None:
                kind = (made, _made_with(value))
            else:
                kind = None
            found[name] = None if name in found else kind
    return {name: kind for name, kind in found.items() if kind is not None}


def _made_with(made: Syntax) -> Syntax | None:
    """What an expression that makes a value was given: a call's arguments, or a `T{...}`'s initializer list."""
    return made.child_by_field_name("arguments" if made.type == "call_expression" else "value")


def _first(given: Syntax | None) -> Syntax | None:
    """The first argument of an argument list or an initializer list."""
    if given is None or given.type not in ("argument_list", "initializer_list"):
        return None
    return next((child for child in given.named_children if child.type != "comment"), None)


def _aws(f: _File, nodes: list[Syntax]) -> None:
    variables = _variables_of(nodes, REQUESTS)
    groups: dict[object, tuple[str, dict[str, list[Syntax]]]] = {}
    for node in nodes:
        function = node.child_by_field_name("function") if node.type == "call_expression" else None
        if (
            function is None
            or function.type != "field_expression"
            or _text(function.child_by_field_name("field")) not in SETTERS
        ):
            continue
        gives = SETTERS[_text(function.child_by_field_name("field"))]
        root = function.child_by_field_name("argument")
        hops = 0
        while (
            root is not None and root.type == "call_expression" and hops < 16
        ):  # a chain of `With...` calls
            inner = root.child_by_field_name("function")
            if inner is None or inner.type != "field_expression":
                break
            root, hops = inner.child_by_field_name("argument"), hops + 1
        if root is not None and root.type == "identifier" and _text(root) in variables:
            key: object = _text(root)
            request = REQUESTS[variables[_text(root)][0]]
        elif _made_of(root, REQUESTS):
            key, request = root.id if root is not None else 0, REQUESTS[_made_of(root, REQUESTS)]
        else:
            continue
        given = _arguments(node)
        groups.setdefault(key, (request, {}))[1].setdefault(gives, []).extend(given[:1])
    for request, req_given in groups.values():
        if request == "secret":
            for at in req_given.get("id", []):
                secret_id = f.named(at)
                if secret_id is None or not (
                    _AWS_ID.fullmatch(secret_id) or _SM_ARN_WHOLE.fullmatch(secret_id)
                ):
                    f.unresolved(
                        at,
                        READER_STORE,
                        "the secret id is computed",
                        "GetSecretValueRequest SecretId(...)",
                    )
                else:
                    f.read(
                        at,
                        aws_secret(secret_id),
                        READER_STORE,
                        f"GetSecretValueRequest SecretId({secret_id})",
                    )
        elif any(_text(at) == "true" for at in req_given.get("decrypt", [])):
            for at in req_given.get("name", []):
                name = f.named(at)
                if name is None or not _SSM_NAME.fullmatch(name):
                    f.unresolved(
                        at,
                        READER_STORE,
                        "the parameter's name is computed",
                        "GetParameterRequest Name(...)",
                    )
                else:
                    f.read(
                        at,
                        aws_parameter(name),
                        READER_STORE,
                        f"GetParameterRequest Name({name}) WithDecryption",
                    )


def _azure(f: _File, nodes: list[Syntax]) -> None:
    clients = _variables_of(nodes, frozenset({"SecretClient"}))
    for node in nodes:
        function = node.child_by_field_name("function") if node.type == "call_expression" else None
        if (
            function is None
            or function.type != "field_expression"
            or _text(function.child_by_field_name("field")) != "GetSecret"
        ):
            continue
        root = function.child_by_field_name("argument")
        if root is not None and root.type == "identifier" and _text(root) in clients:
            made_with = clients[_text(root)][1]
        elif root is not None and _made_of(root, frozenset({"SecretClient"})):
            made_with = _made_with(root)
        else:
            continue
        url = f.named(_first(made_with))
        vault = KV_VAULT_URL.fullmatch(url) if url is not None else None
        given = _arguments(node)
        name = f.named(given[0]) if given else None
        if vault is None or name is None or not KV_NAME.fullmatch(name):
            f.unresolved(
                node,
                READER_STORE,
                "the vault or the secret's name is computed",
                "SecretClient(...).GetSecret(...)",
            )
            continue
        f.read(
            node,
            azure_secret(vault["vault"], name),
            READER_STORE,
            f"SecretClient({vault['vault']}).GetSecret({name})",
        )


# --- keys sent with libcurl ----------------------------------------------------------------------------------------

# A piece of a string as the code puts it together: ("text", what is written), ("read", a variable's name), or
# ("other", "") for anything else.
Piece = tuple[str, str]


class _Function:
    """One function's body: the values its variables are given, and what it hands libcurl."""

    def __init__(self, f: _File, nodes: list[Syntax]) -> None:
        self.f = f
        self.nodes = nodes
        self.values: dict[str, list[Syntax]] = {}
        for node in self.nodes:
            if node.type == "init_declarator" and node.child_by_field_name("value") is not None:
                self.values.setdefault(
                    _declared_name(node.child_by_field_name("declarator")), []
                ).append(node.child_by_field_name("value"))  # type: ignore[arg-type]
            elif (
                node.type == "assignment_expression"
                and (left := node.child_by_field_name("left")) is not None
                and left.type == "identifier"
            ):
                given = node.child_by_field_name("right")
                self.values.setdefault(_text(left), []).append(
                    given
                    if _text(node.child_by_field_name("operator")) == "=" and given is not None
                    else node
                )
            elif (
                node.type == "call_expression"
                and _called(node.child_by_field_name("function")) in _FORMATS
            ):
                fmt_args = _arguments(node)
                if fmt_args and fmt_args[0].type == "identifier":
                    self.values.setdefault(_text(fmt_args[0]), []).append(node)

    def pieces(self, node: Syntax | None, hops: int = 0) -> list[Piece]:
        if node is None or hops > MAX_HOPS:
            return [("other", "")]
        written = self.f.named(node)
        if written is not None:
            return [("text", written)]
        if node.type == "parenthesized_expression" and node.named_children:
            return self.pieces(node.named_children[0], hops)
        if node.type == "binary_expression" and _text(node.child_by_field_name("operator")) == "+":
            return self.pieces(node.child_by_field_name("left"), hops) + self.pieces(
                node.child_by_field_name("right"), hops
            )
        if node.type == "identifier":
            given = self.values.get(_text(node), [])
            return self.pieces(given[0], hops + 1) if len(given) == 1 else [("other", "")]
        if node.type in ("call_expression", "compound_literal_expression"):
            return self._call(node, hops)
        return [("other", "")]

    def _call(self, node: Syntax, hops: int) -> list[Piece]:
        if node.type == "compound_literal_expression":  # `std::string{token}`
            value = node.child_by_field_name("value")
            first = _first(value)
            return (
                self.pieces(first, hops)
                if _called(node.child_by_field_name("type")) in _SAME and first is not None
                else [("other", "")]
            )
        found = self.f.env_read(node)
        if found is not None:
            return [("read", found[1])] if found[1] is not None else [("other", "")]
        function = node.child_by_field_name("function")
        given = _arguments(node)
        called = _called(function)
        if called in _SAME and len(given) == 1:
            return self.pieces(given[0], hops)
        if (
            function is not None
            and function.type == "field_expression"
            and _text(function.child_by_field_name("field")) in _KEEPS
            and not given
        ):
            return self.pieces(function.child_by_field_name("argument"), hops)
        if called in _FORMATS and len(given) > _FORMATS[called]:
            return self._format(given[_FORMATS[called]], given[_FORMATS[called] + 1 :], hops)
        return [("other", "")]

    def _format(self, form: Syntax, given: list[Syntax], hops: int) -> list[Piece]:
        written = self.f.named(form)
        if written is None:
            return [("other", "")]
        pieces: list[Piece] = []
        at = 0
        rest = list(given)
        for found in _CONVERSION.finditer(written):
            pieces.append(("text", written[at : found.start()]))
            at = found.end()
            if found[1] == "%":
                pieces.append(("text", "%"))
                continue
            stars = found[0].count("*")
            rest = rest[stars:]
            value = rest.pop(0) if rest else None
            pieces.extend(self.pieces(value, hops + 1) if found[1] == "s" else [("other", "")])
        pieces.append(("text", written[at:]))
        return pieces

    def setopts(self) -> list[tuple[Syntax, str, Syntax]]:
        """Each `curl_easy_setopt(handle, OPTION, value)`: the call, the option's name and the value."""
        found = []
        for node in self.nodes:
            if (
                node.type == "call_expression"
                and _called(node.child_by_field_name("function")) == "curl_easy_setopt"
            ):
                given = _arguments(node)
                if len(given) == 3 and given[1].type == "identifier":
                    found.append((node, _text(given[1]), given[2]))
        return found


def _header(pieces: list[Piece]) -> tuple[str, list[Piece]] | None:
    """A header that is a key's: its name, and the pieces of its value. None for any other header."""
    head = ""
    for index, (kind, written) in enumerate(pieces):
        if kind != "text":
            break
        head += written
        found = _HEADER.fullmatch(head)
        if found is not None:
            if not is_key_header(found[1]):
                return None
            return found[1], [("text", found[2]), *pieces[index + 1 :]]
    return None


def _curl(f: _File, function: _Function) -> None:
    sent: list[tuple[Syntax, str, list[Piece]]] = []  # where, how, the value's pieces
    urls: list[Syntax] = []
    method = ""
    for node, option, value in function.setopts():
        if option == "CURLOPT_URL":
            urls.append(value)
        elif option == "CURLOPT_XOAUTH2_BEARER":
            sent.append((node, "CURLOPT_XOAUTH2_BEARER", function.pieces(value)))
        elif option == "CURLOPT_CUSTOMREQUEST":
            method = f.named(value) or method
        elif (
            option
            in ("CURLOPT_POST", "CURLOPT_POSTFIELDS", "CURLOPT_COPYPOSTFIELDS", "CURLOPT_MIMEPOST")
            and not method
        ):
            method = "POST"
        elif option == "CURLOPT_NOBODY" and not method:
            method = "HEAD"
    for node in function.nodes:
        if (
            node.type == "call_expression"
            and _called(node.child_by_field_name("function")) == "curl_slist_append"
        ):
            given = _arguments(node)
            header = _header(function.pieces(given[1])) if len(given) == 2 else None
            if header is not None:
                sent.append((node, header[0], header[1]))
    if not sent:
        return
    written = [f.named(url) for url in urls]
    place = _place(written[0], None) if len(written) == 1 else None
    for at, how, pieces in sent:
        reads = [name for kind, name in pieces if kind == "read"]
        literal = all(kind == "text" for kind, _ in pieces) and _writes_key(
            "".join(written for _, written in pieces)
        )
        if not reads and not literal:
            if any(kind == "other" for kind, _ in pieces):
                f.unresolved(at, READER_KEY, "the key is computed", f"curl {how}")
            continue
        if place is None:
            reason = (
                "more than one URL is written"
                if len(urls) > 1
                else ("the URL is computed" if urls else "no URL is written in the same function")
            )
            f.unresolved(at, READER_KEY, reason, f"curl {how}")
            continue
        target = endpoint((method or "GET").upper(), place[0], place[1])
        shown = f"{(method or 'GET').upper()} {place[0]}{place[1]}"
        line = f.line(at)
        if literal:
            f.facts.node(f.source)
            f.facts.edge(
                Edge(f.source.id, f.facts.node(target), "value-in-code"),
                Evidence(f.rel, line, READER_KEY, bounded(f"curl {how} <a literal> {shown}")),
            )
        for name in reads:
            f.facts.edge(
                Edge(
                    f.facts.node(env(f.repository, name)),
                    f.facts.node(target),
                    "sent-to",
                    "",
                    attrs(through=f"curl {how}"),
                ),
                Evidence(f.rel, line, READER_KEY, bounded(f"curl {how} <{name}> {shown}")),
            )
        f.facts.edge(
            Edge(f.facts.node(target), f.facts.node(host(place[0])), "on"),
            Evidence(f.rel, line, READER_KEY, bounded(shown)),
        )


# --- a file --------------------------------------------------------------------------------------------------------


def resolve(facts: Facts) -> None:
    """Resolve cross-file C/C++ string constants referenced in env reads.

    Records a concrete `reads` edge when the repository defines exactly one string
    value for the constant, or an `Unresolved` entry otherwise.

    Args:
        facts: The facts of the tree; resolved in place.
    """
    for repository, constant, rel, line, called in facts.cpp_reads:
        values = facts.cpp_constants.get(repository, {}).get(constant, set())
        name = next(iter(values)) if len(values) == 1 else None
        if name is None or not _ENV_NAME.fullmatch(name):
            facts.unresolved.add(
                Unresolved(rel, line, READER, "the name is computed", bounded(f"{called}(...)"))
            )
            continue
        source = facts.node(file_node(rel))
        facts.edge(
            Edge(
                source,
                facts.node(env(repository, name)),
                "reads",
                "",
                attrs(through=f"{constant}, of another file"),
            ),
            Evidence(rel, line, READER, bounded(f"{called}({constant}: {name})")),
        )


def _parsed(rel: str, data: bytes) -> Syntax:
    ext = posixpath.splitext(rel)[1]
    root = Parser(_C if ext == ".c" else _CPP).parse(data).root_node
    if ext == ".h" and root.has_error:
        as_c = Parser(_C).parse(data).root_node
        if not as_c.has_error:
            return as_c
    return root


def _named_in_text(root: Syntax, data: bytes) -> int:
    """How many environment reads the file's text names outside its comments and strings."""
    skipped = sorted(
        (node.start_byte, node.end_byte) for node in _walk(root) if node.type in _NOT_CODE
    )
    return sum(
        1
        for found in _READ_TEXT.finditer(data)
        if not any(start <= found.start() < end for start, end in skipped)
    )


def _read_tree(rel: str, repository: str, facts: Facts, data: bytes) -> None:
    root = _parsed(rel, data)
    f = _File(rel, repository, facts, root)
    if _too_deep(root):
        facts.notes.add(
            Note(
                rel,
                "cpp-partly-parsed",
                f"nested deeper than {MAX_DEPTH} levels; what is below that was not read",
            )
        )
    calls = _env_reads(f, _walk(root))
    named = _named_in_text(root, data) if root.has_error else calls
    if named > calls:
        detail = f"the parser did not accept all of it (a macro it cannot take, say), and {named - calls} of the {named} environment reads its text names were not read"
        facts.notes.add(Note(rel, "cpp-partly-parsed", detail))
    # Each function's variables are its own: the file's top is one more scope, and a lambda is part of its function's.
    scopes = [root] + [node for node in _walk(root) if node.type == "function_definition"]
    for scope in scopes:
        nodes = _walk(scope, frozenset({"function_definition"}))
        _aws(f, nodes)
        _azure(f, nodes)
        _curl(f, _Function(f, nodes))


def read(rel: str, text: str, repository: str, facts: Facts) -> None:
    """Parse a C/C++ file on a dedicated stack and record env, store, and libcurl facts.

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
            Note(rel, "cpp-not-parsed", "no thread with a large enough stack could be started")
        )
