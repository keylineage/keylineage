r"""Compose files, Dockerfiles and `.env` files: where each sets an environment variable, and how, never its value.

What one of these sets is a place (`model.Place`), not a binding: it names no store, so it joins only a
name code reads that nothing binds, and it is never a node of its own (`link._bind_env`). Each place
says how the name is set:

- `literal`: a value written in the file (keylineage does not judge whether it is a secret);
- `empty`: set to the empty string;
- `handed-in`: taken from the environment of whoever runs the file (`NAME` alone in Compose, or a value
  that is `${OTHER}` or holds one);
- `build-arg`: a Dockerfile `ARG`, set by whoever builds the image;
- `build-secret`: a Dockerfile `RUN --mount=type=secret,...,env=NAME`, a build secret given to that step.

What the documentation says (read 2026-11-28, docs.docker.com: the Compose file reference for
`environment`, `env_file`, `secrets` and interpolation; "Compose application model"; the Dockerfile
reference):

- **Compose files** are `compose.yaml`, `compose.yml`, `docker-compose.yaml` and `docker-compose.yml`,
  and files named after them (`docker-compose-redis.yaml`, `compose.override.yml`). Each service's
  `environment`, as a mapping or a list: "Environment variables can be declared by a single key (no
  value to equals sign). In this case Compose relies on you to resolve the value." Interpolation is
  `$NAME` and `${NAME...}`, and `$$` is a dollar written out.
- Not read in a Compose file: `env_file` (a file it names is read where its own name is one of the
  `.env` names below), `build.args`, which set a build's `ARG` and not the container's environment,
  and `secrets`, which a container reads as files under `/run/secrets/`, not as variables. A top-level
  secret's `environment:` takes a variable of the host's; it sets none.
- **Dockerfiles** are `Dockerfile`, `Containerfile`, either with a suffix (`Dockerfile.dev`), and
  `NAME.Dockerfile`. `ENV KEY=value ...`, and the older `ENV KEY value`, whose value is the rest of the
  line; `ARG NAME[=default]`; `RUN --mount=type=secret,id=...,env=NAME` (Dockerfile 1.10). A line
  ending in the escape character (`\`, or what a `# escape=` directive names) goes on.
- **`.env` files** are `.env`, `.env.SUFFIX` and `NAME.env`. A line is `NAME=VALUE`, or `NAME: VALUE`,
  after an optional `export `; `#` starts a comment; single quotes are literal; `NAME` alone leaves it
  unset, and sets nothing. A quoted value may run over several lines, which are passed over.
"""

from __future__ import annotations

import re
import shlex

import yaml

from ..lines import LineIndex
from ..model import Evidence, Facts, Note, Place, bounded, is_sops_ciphertext, literal_shape
from .k8s import child, compose
from .python import _ENV_NAME

READER_COMPOSE = "compose.environment"
READER_DOCKERFILE = "dockerfile.env"
READER_DOTENV = "dotenv.assignment"

_INTERPOLATION = re.compile(r"\$(?:\{|[A-Za-z_])")
_TEMPLATE_VALUE = re.compile(r"^(?:(?:Bearer|Basic|Token)\s+)?(?:\{\{.*\}\}|\{%.*%\}|<%.*%>)$")
_TEMPLATE_EXTS = frozenset(
    {
        ".template",
        ".tmpl",
        ".tpl",
        ".ctmpl",
        ".gotmpl",
        ".gtpl",
        ".j2",
        ".jinja",
        ".jinja2",
        ".hbs",
        ".erb",
    }
)
_SECRET_MOUNT = re.compile(r"""--mount=(?:"([^"]*)"|'([^']*)'|(\S+))""")
_QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')
_ESCAPE = re.compile(r"#\s*escape\s*=\s*(\S)\s*")
_DOTENV_LINE = re.compile(r"(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*([=:])(.*)")


def _interpolates(value: str, escaped: str = "$$") -> bool:
    r"""Return whether `value` contains unescaped `$NAME` or `${...}` interpolation (`$$` or `\$`)."""
    return _INTERPOLATION.search(value.replace(escaped, "")) is not None


def _how(value: str, escaped: str = "$$") -> str:
    """How a value written in Compose or a Dockerfile sets its name."""
    if _interpolates(value, escaped):
        return "handed-in"
    return "literal" if value else "empty"


def _place(
    facts: Facts,
    repository: str,
    name: str,
    how: str,
    rel: str,
    line: int,
    reader: str,
    value: str = "",
    gitignored: bool = False,
) -> None:
    """One place a file sets a name. Of a literal, only its shape is kept (`literal_shape`), never the value."""
    if _ENV_NAME.fullmatch(name):
        shape = literal_shape(
            value
        )  # only a literal can be shaped as one: a handed-in or empty value is no number
        facts.places.add(
            Place(
                repository,
                name,
                how,
                Evidence(rel, line, reader, bounded(f"{name}=<{how}>")),
                shape,
                gitignored,
            )
        )


def read_compose(rel: str, text: str, repository: str, facts: Facts, index: LineIndex) -> None:
    """Parse a Docker Compose file and record environment variable `Place` entries.

    Args:
        rel: The file's repository-relative POSIX path.
        text: The file's text.
        repository: The repository the file belongs to.
        facts: The facts to record what is read in.
        index: The line index of the text, to give each fact its line.
    """
    documents, problem = compose(text)
    if problem:
        facts.notes.add(Note(rel, problem, "Compose file not read past the error"))
    services = child(documents[0], "services") if documents else None
    if not isinstance(services, yaml.MappingNode):
        return
    for _, service in services.value:
        env_file = child(service, "env_file")
        if (
            isinstance(env_file, yaml.ScalarNode)
            and bool(env_file.value)
            and env_file.tag != "tag:yaml.org,2002:null"
        ) or (isinstance(env_file, yaml.SequenceNode) and bool(env_file.value)):
            facts.local_env_loaders.setdefault(repository, set()).add(
                Evidence(
                    rel,
                    index.line_of(env_file.start_mark.index),
                    READER_COMPOSE,
                    "compose env_file",
                )
            )
        environment = child(service, "environment")
        if isinstance(environment, yaml.MappingNode):
            for key, value in environment.value:
                if not isinstance(key, yaml.ScalarNode):
                    continue
                # A key with no value (`NAME:`) is Compose's to resolve from the environment it runs in.
                plain = isinstance(value, yaml.ScalarNode) and not (
                    value.tag == "tag:yaml.org,2002:null" and value.style is None
                )
                if plain and is_sops_ciphertext(value.value):
                    continue
                how = _how(value.value) if plain else "handed-in"
                _place(
                    facts,
                    repository,
                    key.value,
                    how,
                    rel,
                    index.line_of(key.start_mark.index),
                    READER_COMPOSE,
                    value.value if plain else "",
                )
        elif isinstance(environment, yaml.SequenceNode):
            for item in environment.value:
                if isinstance(item, yaml.ScalarNode):
                    name, equals, value = item.value.partition("=")
                    if equals and is_sops_ciphertext(value):
                        continue
                    _place(
                        facts,
                        repository,
                        name,
                        _how(value) if equals else "handed-in",
                        rel,
                        index.line_of(item.start_mark.index),
                        READER_COMPOSE,
                        value,
                    )


def _instructions(text: str) -> list[tuple[int, str]]:
    """Each instruction of a Dockerfile on one line, with the line it starts on. Comments and blank lines are left out."""
    lines = text.split("\n")
    escape = "\\"
    for line in lines:
        directive = _ESCAPE.fullmatch(line.strip())
        if directive is not None:
            escape = directive[1]
            break
        if not line.strip().startswith("#"):
            break  # parser directives come before anything else
    found: list[tuple[int, str]] = []
    current, start = "", 0
    for number, line in enumerate(lines, start=1):
        if not current and (not line.strip() or line.lstrip().startswith("#")):
            continue
        if current and line.lstrip().startswith("#"):
            continue  # a comment inside a continued instruction is not part of it
        start = start or number
        stripped = line.rstrip()
        if stripped.endswith(escape):
            current += stripped[: -len(escape)] + " "
            continue
        found.append((start, current + stripped))
        current, start = "", 0
    if current:
        found.append((start, current))
    return found


def read_dockerfile(rel: str, text: str, repository: str, facts: Facts) -> None:
    """Parse a Dockerfile and record `ENV`, `ARG`, and secret-mount `Place` entries.

    Args:
        rel: The file's repository-relative POSIX path.
        text: The file's text.
        repository: The repository the file belongs to.
        facts: The facts to record what is read in.
    """
    for line, instruction in _instructions(text):
        parts = instruction.strip().split(None, 1)  # a keyword ends at a space or a tab
        if not parts:
            continue  # a lone continuation, `\` on a line of its own at the end, is no instruction
        keyword, rest = parts[0].upper(), parts[1] if len(parts) > 1 else ""
        if keyword not in ("ENV", "ARG", "RUN"):
            continue
        if keyword == "RUN":
            for quoted, single, bare in _SECRET_MOUNT.findall(rest):
                options = dict(
                    part.partition("=")[::2] for part in (quoted or single or bare).split(",")
                )
                if options.get("type") == "secret" and options.get("env"):
                    _place(
                        facts,
                        repository,
                        options["env"],
                        "build-secret",
                        rel,
                        line,
                        READER_DOCKERFILE,
                    )
            continue
        try:
            words = shlex.split(rest, comments=False, posix=True)
        except ValueError:
            facts.notes.add(Note(rel, "dockerfile-not-read", f"line {line}: a quote is not closed"))
            continue
        if keyword == "ARG":
            for word in words:
                _place(
                    facts,
                    repository,
                    word.partition("=")[0],
                    "build-arg",
                    rel,
                    line,
                    READER_DOCKERFILE,
                )
        elif words and "=" not in words[0]:
            # The older form: one name, and the rest of the line is its value, its quotes taken off (`ENV NAME ""` is empty).
            how = (
                "handed-in"
                if _interpolates(rest.strip()[len(words[0]) :], "\\$")
                else ("literal" if " ".join(words[1:]) else "empty")
            )
            _place(
                facts, repository, words[0], how, rel, line, READER_DOCKERFILE, " ".join(words[1:])
            )
        else:
            for word in words:
                name, _, value = word.partition("=")
                _place(
                    facts, repository, name, _how(value, "\\$"), rel, line, READER_DOCKERFILE, value
                )


def read_dotenv(
    rel: str, text: str, repository: str, facts: Facts, gitignored: bool = False
) -> None:
    """Parse a `.env` file and record variable assignment `Place` entries without values.

    Args:
        rel: The file's repository-relative POSIX path.
        text: The file's text.
        repository: The repository the file belongs to.
        facts: The facts to record what is read in.
        gitignored: Whether `rel` is matched by an enclosing in-repository `.gitignore`.
    """
    if "sops_version=" in text or "sops_mac=ENC[" in text or ("ENC[" in text and "sops_" in text):
        return
    is_template = any(rel.lower().endswith(ext) for ext in _TEMPLATE_EXTS)
    open_quote = ""
    for number, line in enumerate(text.split("\n"), start=1):
        if open_quote:
            if open_quote in line:
                open_quote = ""
            continue
        found = _DOTENV_LINE.fullmatch(line.strip())
        if found is None:
            continue
        name, value = found[1], found[3].strip()
        if value[:1] in ("'", '"') and value.count(value[0]) == 1:
            open_quote = value[0]  # the value goes on over the lines after this one
        quoted = _QUOTED.match(value) if value[:1] == '"' else None
        if value[:1] == "'":
            inner = value.strip("'")
            how, written = (
                (
                    "handed-in"
                    if is_template and _TEMPLATE_VALUE.fullmatch(inner.strip())
                    else ("literal" if inner else "empty")
                ),
                value,
            )
        elif quoted is not None:
            # A quoted value is what its quotes hold: a comment after them is no part of it.
            how, written = (
                (
                    "handed-in"
                    if _interpolates(quoted[1]) or _TEMPLATE_VALUE.fullmatch(quoted[1].strip())
                    else ("literal" if quoted[1] else "empty")
                ),
                quoted[1],
            )
        else:
            # An unquoted value ends where a comment begins: a `#` after a space, or one the value starts with.
            unquoted = (
                re.split(r"(?:^|\s)#", value, maxsplit=1)[0].strip() if value[:1] != '"' else value
            )
            how, written = (
                (
                    "handed-in"
                    if _interpolates(unquoted) or _TEMPLATE_VALUE.fullmatch(unquoted.strip())
                    else ("literal" if unquoted.strip('"') else "empty")
                ),
                unquoted,
            )
        if is_sops_ciphertext(written):
            continue
        _place(facts, repository, name, how, rel, number, READER_DOTENV, written, gitignored)
