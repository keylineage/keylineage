"""CyberArk Summon configuration reader (`secrets.yml`, `secrets.yaml`, `summon.yml`).

Reads declarative `ENV_VAR: !var path/to/secret` and `!var:file` mappings (flat or grouped by
Summon `-e <environment>` sections) without reading or recording literal `!file` secret contents:

- Activates only when a YAML document carries at least one Summon tag (`!var`, `!file`, `!var:file`,
  etc.), avoiding false positives on Kubernetes `Secret`, SOPS, or framework `secrets.yml` files.
- Dynamic `-D` variable substitutions (`$ENV`, `${ENV}`) in `!var` paths become `Unresolved`.
- Self-identifying cloud ARNs/URIs map directly to their typed store nodes; generic `!var` paths
  resolve via unambiguous repository `summon -p` / `SUMMON_PROVIDER` hints (Conjur, AWS, Vault,
  GCP, Azure, Keyring) or remain `external:<repo>:summon/default:<path>` without guessing.
"""

from __future__ import annotations

import posixpath
import re

import yaml

from ..lines import LineIndex
from ..model import (
    Edge,
    Evidence,
    Facts,
    Node,
    Note,
    Place,
    SummonVar,
    Unresolved,
    attrs,
    aws_parameter,
    aws_secret,
    azure_secret,
    bounded,
    external,
    file_node,
    gcp_secret,
    is_sops_ciphertext,
    literal_shape,
    scrubbed,
    vault_path,
)
from .k8s import compose, entries
from .python import _ENV_NAME
from .written import (
    _SM_ARN_WHOLE,
    _VAULT_PATH,
    AWS_ID,
    GCP_NAME,
    GCP_SECRET,
    GCP_UNWRITTEN,
    KV_URI,
    SM_ARN,
    SSM_NAME,
)

READER = "summon.secret"
READER_PLACE = "summon.place"

_DYNAMIC = re.compile(r"\$(?:\{|[A-Za-z_])|\{\{")
_REMOTE = re.compile(r"[A-Za-z0-9_./@:+=-]{1,512}")
_FIELD = re.compile(r"[A-Za-z0-9_.@-]{1,200}")
_SECTION = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_VAULT_PATH_RE = re.compile(rf"(?:{_VAULT_PATH})")
_SSM_ARN = re.compile(
    r"arn:(?:aws|aws-cn|aws-us-gov):ssm:[a-z0-9-]+:\d{12}:parameter/(?P<name>[A-Za-z0-9_./-]{1,1010})"
)
_PROVIDER_ENV_HINT = re.compile(r"""\bSUMMON_PROVIDER[ \t]*[:=][ \t]*["']?(?P<prov>[^\s"';|#]+)""")
_PROVIDER_CLI_HINT = re.compile(
    r"""\bsummon(?:\s+-[^\n;|&]*?)?\s+(?:-p|--provider)(?:=|\s+)["']?(?P<prov>[^\s"';|#]+)"""
)
_PROVIDER_ALIASES = {
    "conjur": "conjur",
    "summon-conjur": "conjur",
    "aws-secrets": "aws-secrets",
    "summon-aws-secrets": "aws-secrets",
    "aws_secretsmanager": "aws-secrets",
    "aws-ssm": "aws-ssm",
    "aws_ssm": "aws-ssm",
    "summon-aws-ssm": "aws-ssm",
    "ssm": "aws-ssm",
    "vault": "vault",
    "summon-vault": "vault",
    "gcp": "gcp",
    "gcp-secrets": "gcp",
    "gcp_secret_manager": "gcp",
    "summon-gcp": "gcp",
    "summon-gcp-secrets": "gcp",
    "azure": "azure",
    "azure-keyvault": "azure",
    "summon-azure-keyvault": "azure",
    "keyring": "keyring",
    "summon-keyring": "keyring",
}


def _summon_tag_flags(tag: str) -> tuple[bool, bool, bool]:
    """Return `(is_summon_tag, has_var, has_file)` for a YAML node tag."""
    if not tag.startswith("!"):
        return False, False, False
    parts = [part.lower() for part in tag[1:].split(":") if part]
    has_var = "var" in parts
    has_file = "file" in parts
    return (has_var or has_file), has_var, has_file


def _doc_has_summon_tag(node: yaml.Node) -> bool:
    stack = [node]
    seen: set[int] = set()
    while stack:
        curr = stack.pop()
        if id(curr) in seen:
            continue
        seen.add(id(curr))
        is_sum, _, _ = _summon_tag_flags(curr.tag)
        if is_sum:
            return True
        if isinstance(curr, yaml.MappingNode):
            for k, v in curr.value:
                stack.append(k)
                stack.append(v)
        elif isinstance(curr, yaml.SequenceNode):
            stack.extend(curr.value)
    return False


def collect_provider_hints(text: str, repository: str, facts: Facts) -> None:
    """Scan a shell, Dockerfile, workflow, or `.env` text for `SUMMON_PROVIDER` or `summon -p` hints.

    Args:
        text: File text to inspect.
        repository: Repository identifier.
        facts: Shared `Facts` accumulator.
    """
    if "summon" not in text.lower():
        return
    for pattern in (_PROVIDER_ENV_HINT, _PROVIDER_CLI_HINT):
        for match in pattern.finditer(text):
            raw = match["prov"].strip()
            if _DYNAMIC.search(raw):
                facts.summon_providers.setdefault(repository, set()).add("__dynamic__")
                continue
            stem = posixpath.basename(raw.rstrip("/"))
            for ext in (".exe", ".py", ".sh", ".rb"):
                if stem.lower().endswith(ext):
                    stem = stem[: -len(ext)]
                    break
            normalized = _PROVIDER_ALIASES.get(stem.lower(), stem.lower())
            if normalized:
                facts.summon_providers.setdefault(repository, set()).add(normalized)


def _self_identifying_node(path: str) -> tuple[Node, str] | None:
    """Return `(node, shown)` when `path` is an unambiguous cloud ARN or URI, else `None`."""
    base, _hash_sep, fragment = path.partition("#")
    sm_match = SM_ARN.fullmatch(base)
    if sm_match is not None:
        arn = base[: sm_match.end("name")]
        key = fragment or sm_match["json_key"] or ""
        if not key or _FIELD.fullmatch(key):
            return aws_secret(arn, key), path
    ssm_match = _SSM_ARN.fullmatch(base)
    if ssm_match is not None and not fragment:
        return aws_parameter("/" + ssm_match["name"].lstrip("/")), path
    norm_gcp = (
        "projects/$PROJECT_ID/" + base[len("projects/-/") :]
        if base.startswith(("projects/-/", "projects/_/"))
        else base
    )
    gcp_match = GCP_NAME.fullmatch(norm_gcp)
    if gcp_match is not None and not fragment:
        proj = "" if gcp_match["project"] in GCP_UNWRITTEN else gcp_match["project"]
        return gcp_secret(proj, gcp_match["name"], gcp_match["location"] or ""), path
    kv_match = KV_URI.fullmatch(base.rstrip("/"))
    if kv_match is not None and not fragment:
        return azure_secret(kv_match["vault"], kv_match["name"]), path
    return None


def _read_var_map(
    rel: str,
    repository: str,
    mapping: yaml.MappingNode,
    section: str,
    index: LineIndex,
    facts: Facts,
) -> None:
    source_file = file_node(rel)
    for var_name, key_node, val_node in entries(mapping):
        line = index.line_of(key_node.start_mark.index)
        is_sum, has_var, has_file = _summon_tag_flags(val_node.tag)
        if not _ENV_NAME.fullmatch(var_name):
            if is_sum:
                facts.unresolved.add(
                    Unresolved(
                        rel,
                        line,
                        READER,
                        "Summon variable name is not a valid environment variable identifier",
                        bounded(f"summon: {scrubbed(var_name)}"),
                    )
                )
            continue
        if not isinstance(val_node, yaml.ScalarNode):
            if is_sum:
                facts.unresolved.add(
                    Unresolved(
                        rel,
                        line,
                        READER,
                        "Summon tagged entry is not a scalar path",
                        bounded(f"{var_name}: {val_node.tag}"),
                    )
                )
            continue
        raw = val_node.value
        if has_var:
            cleaned = raw.strip()
            if not cleaned or _DYNAMIC.search(cleaned):
                facts.unresolved.add(
                    Unresolved(
                        rel,
                        line,
                        READER,
                        "the Summon secret path has a dynamic substitution or is empty",
                        bounded(f"{var_name}: {val_node.tag} {scrubbed(cleaned or '...')}"),
                    )
                )
                continue
            delivery = "file" if has_file else ""
            direct = _self_identifying_node(cleaned)
            if direct is not None:
                target_node, shown = direct
                facts.node(source_file)
                facts.edge(
                    Edge(
                        source_file.id,
                        facts.node(target_node),
                        "mentions",
                        var_name,
                        attrs(delivery=delivery, environment=section),
                    ),
                    Evidence(rel, line, READER, bounded(f"{var_name} <- {shown}")),
                )
                continue
            base, _, prop = cleaned.partition("#")
            if not base or not _REMOTE.fullmatch(base) or (prop and not _FIELD.fullmatch(prop)):
                facts.unresolved.add(
                    Unresolved(
                        rel,
                        line,
                        READER,
                        "the Summon secret path is not plain",
                        bounded(f"{var_name}: {val_node.tag} {scrubbed(cleaned)}"),
                    )
                )
                continue
            facts.summon_vars.append(
                SummonVar(
                    repository=repository,
                    file=rel,
                    line=line,
                    env_name=var_name,
                    path=cleaned,
                    delivery=delivery,
                    environment=section,
                )
            )
        elif has_file:
            how = "literal" if raw else "empty"
            facts.places.add(
                Place(
                    repository,
                    var_name,
                    how,
                    Evidence(rel, line, READER_PLACE, bounded(f"{var_name}=<temp-file:{how}>")),
                    "",
                )
            )
        else:
            if is_sops_ciphertext(raw):
                continue
            how = "handed-in" if _DYNAMIC.search(raw) else ("literal" if raw else "empty")
            facts.places.add(
                Place(
                    repository,
                    var_name,
                    how,
                    Evidence(rel, line, READER_PLACE, bounded(f"{var_name}=<{how}>")),
                    literal_shape(raw) if how == "literal" else "",
                )
            )


def read(
    rel: str, text: str, repository: str, facts: Facts, index: LineIndex | None = None
) -> None:
    """Parse a Summon `secrets.yml` / `summon.yml` file into `facts` when Summon tags are present.

    Args:
        rel: Repository-relative POSIX file path.
        text: Raw YAML text.
        repository: Repository identifier.
        facts: Shared `Facts` accumulator.
        index: Precomputed `LineIndex` for `text`, or `None` to build one.
    """
    if "!" not in text:
        return
    index = index or LineIndex(text)
    documents, problem = compose(text)
    if problem:
        facts.notes.add(Note(rel, problem, "Summon file not read past the error"))
    for doc in documents:
        if not isinstance(doc, yaml.MappingNode) or not _doc_has_summon_tag(doc):
            continue
        flat_items: list[tuple[yaml.Node, yaml.Node]] = []
        for key_name, key_node, val_node in entries(doc):
            if isinstance(val_node, yaml.MappingNode) and not _summon_tag_flags(val_node.tag)[0]:
                section = "" if key_name == "secrets" else key_name
                if section and not _SECTION.fullmatch(section):
                    facts.unresolved.add(
                        Unresolved(
                            rel,
                            index.line_of(key_node.start_mark.index),
                            READER,
                            "Summon environment section name is not plain",
                            bounded(scrubbed(key_name)),
                        )
                    )
                    continue
                _read_var_map(rel, repository, val_node, section, index, facts)
            else:
                flat_items.append((key_node, val_node))
        if flat_items:
            synthetic = yaml.MappingNode(
                "tag:yaml.org,2002:map", flat_items, doc.start_mark, doc.end_mark
            )
            _read_var_map(rel, repository, synthetic, "", index, facts)


def _node_for_provider(repository: str, provider: str, cleaned: str) -> Node:
    base, _, prop = cleaned.partition("#")
    base_stripped = base.strip("/")
    if provider == "aws-secrets" and (
        _SM_ARN_WHOLE.fullmatch(base)
        or (AWS_ID.fullmatch(base_stripped) and not base.startswith("arn:"))
    ):
        return aws_secret(base if base.startswith("arn:") else base_stripped, prop)
    if provider == "aws-ssm" and not prop and SSM_NAME.fullmatch(base):
        return aws_parameter(base)
    if provider == "vault" and _VAULT_PATH_RE.fullmatch(base_stripped):
        return vault_path(base_stripped, prop)
    if provider == "gcp" and not prop and GCP_SECRET.fullmatch(base_stripped):
        return gcp_secret("", base_stripped)
    store_name = provider if re.fullmatch(r"[A-Za-z0-9._-]+", provider) else "default"
    return external(repository, "summon", store_name, base_stripped, prop)


def resolve(facts: Facts) -> None:
    """Resolve deferred Summon `!var` entries using merged per-repository provider hints.

    Args:
        facts: Shared `Facts` accumulator after worker chunks have merged.
    """
    if not facts.summon_vars:
        return
    for item in sorted(set(facts.summon_vars)):
        hints = facts.summon_providers.get(item.repository, set())
        provider = (
            next(iter(hints)) if len(hints) == 1 and "__dynamic__" not in hints else "default"
        )
        target_node = _node_for_provider(item.repository, provider, item.path)
        src = file_node(item.file)
        facts.node(src)
        facts.edge(
            Edge(
                src.id,
                facts.node(target_node),
                "mentions",
                item.env_name,
                attrs(delivery=item.delivery, environment=item.environment),
            ),
            Evidence(
                item.file,
                item.line,
                READER,
                bounded(f"{item.env_name} <- {item.path}"),
            ),
        )
