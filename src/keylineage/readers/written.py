"""Reference forms that are complete where they stand: a store address written out in text.

Each reader has a strict pattern, which reads one written address, and a trigger, the literal
that marks the form. A trigger the strict pattern does not cover is listed as unresolved: a
reference is there, and it is computed or not in the form this reader knows. Nothing is dropped
silently and nothing is guessed.

Readers run in order and an earlier one claims its text, so a Key Vault URI inside an
`@Microsoft.KeyVault(...)` reference is one finding, not two.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Callable
from dataclasses import dataclass

from ..lines import LineIndex
from ..model import (
    MAX_TEXT,
    Attrs,
    Edge,
    Evidence,
    Facts,
    Node,
    Unresolved,
    attrs,
    avp,
    aws_parameter,
    aws_secret,
    azure_secret,
    bounded,
    databricks_secret,
    file_node,
    gcp_secret,
    scrubbed,
    vault_path,
)

# The address, the binding's name where one is written, and attributes of the edge.
Read = tuple[Node, str, Attrs]

NOT_ONE_ADDRESS = "computed, a pattern, or not in the written form"


_KV_SUFFIX = (
    r"vault\.azure\.net|vault\.azure\.cn|vault\.usgovcloudapi\.net|vault\.microsoftazure\.de"
)
_KV_VAULT = re.compile(r"[A-Za-z0-9-]{3,24}")
_KV_NAME = re.compile(r"[0-9A-Za-z-]{1,127}")
_KV_VERSION = re.compile(r"[0-9A-Fa-f]{32}")
# A vault name computed where the reference is written: Bicep's interpolation, "surround it by `${`
# and `}`", or a placeholder of `format`, which "uses the same formatting options as the
# System.String.Format method in .NET" (`{0}`) (Bicep's "Data types" and "String functions", read
# 2026-12-01). With the secret's name written, it is that secret in a vault not written. An
# escaped `\${` is text, not a computed part, and is not taken.
_KV_VAULT_COMPUTED = re.compile(r"(?:[A-Za-z0-9-]|\$\{[^{}\\\n]{1,200}\}|\{[0-9]{1,2}\})+")
# The look-ahead refuses a name that runs on into more name or into an interpolation.
KV_URI = re.compile(
    rf"https://(?P<vault>[A-Za-z0-9-]{{3,24}})\.(?:{_KV_SUFFIX})(?::443)?/secrets/"
    r"(?P<name>[0-9A-Za-z-]{1,127})(?:/(?P<version>[0-9A-Fa-f]{32}))?"
    r"(?![0-9A-Za-z_$({<%\[*-])",
    re.IGNORECASE,
)
_KV_URI_TRIGGER = re.compile(rf"\.(?:{_KV_SUFFIX})(?::443)?/secrets/", re.IGNORECASE)
KV_VAULT_URL = re.compile(
    rf"https://(?P<vault>[A-Za-z0-9-]{{3,24}})\.(?:{_KV_SUFFIX})(?::443)?/?", re.IGNORECASE
)
KV_NAME = _KV_NAME
KV_VAULT = _KV_VAULT
_KV_REFERENCE = re.compile(r"@Microsoft\.KeyVault\((?P<body>[^)\n]{0,400})\)", re.IGNORECASE)
_KV_REFERENCE_TRIGGER = re.compile(r"@Microsoft\.KeyVault\(", re.IGNORECASE)
_REGION = r"[a-z]{2}(?:-[a-z]{1,12}){1,3}-\d"
_SM_ARN_HEAD = rf"arn:(?:aws|aws-cn|aws-us-gov):secretsmanager:{_REGION}:\d{{12}}:secret:"
_AWS_ID = re.compile(r"[A-Za-z0-9/_+=.@-]{1,512}")
_AWS_PLAIN = re.compile(r"[A-Za-z0-9/_+=.@-]{0,256}")
_SM_ARN_WHOLE = re.compile(_SM_ARN_HEAD + r"[A-Za-z0-9/_+=.@-]{1,512}")
_SSM_NAME = re.compile(r"[A-Za-z0-9_./-]{1,1011}")
_CFN = re.compile(
    r"\{\{resolve:(?P<service>secretsmanager|ssm-secure):(?P<body>[^{}\s]{1,700})\}\}"
)
_CFN_TRIGGER = re.compile(r"\{\{resolve:(?:secretsmanager|ssm-secure):")
_SM_ARN = re.compile(
    _SM_ARN_HEAD
    + r"(?P<name>[A-Za-z0-9/_+=.@-]{1,512})(?::(?P<json_key>[A-Za-z0-9_.@/+=-]{1,256}))?"
)
_SM_ARN_TRIGGER = re.compile(r"arn:aws[a-z-]{0,7}:secretsmanager:")
SM_ARN, AWS_ID, SSM_NAME = _SM_ARN, _AWS_ID, _SSM_NAME
# A project id is 6 to 30 lowercase letters, digits and hyphens, from a letter, not to a hyphen; a
# project number is digits; a secret id is letters, digits, hyphens and underscores, to 255
# ("Creating and managing projects", "Create a secret", both read 2026-11-29). Cloud Build's
# `$PROJECT_ID` is whichever project the build runs in: a project not written.
_GCP_PROJECT = r"[a-z][a-z0-9-]{4,28}[a-z0-9]|[0-9]{1,20}"
_GCP_UNWRITTEN = ("$PROJECT_ID", "${PROJECT_ID}", "$PROJECT_NUMBER", "${PROJECT_NUMBER}")
GCP_UNWRITTEN = _GCP_UNWRITTEN
GCP_NAME = re.compile(
    r"projects/(?P<project>"
    + _GCP_PROJECT
    + r"|\$PROJECT_ID|\$\{PROJECT_ID\}|\$PROJECT_NUMBER|\$\{PROJECT_NUMBER\})"
    r"/(?:locations/(?P<location>[a-z][a-z0-9-]{0,62})/)?secrets/(?P<name>[A-Za-z0-9_-]{1,255})"
    r"(?:/versions/(?P<version>[0-9]{1,20}|[A-Za-z0-9_-]{1,63}))?"
    # A name that runs on into more name, an interpolation or a pattern is not one secret.
    r"(?![A-Za-z0-9_$({<%\[*-])(?!/versions/)"
)
GCP_PROJECT = re.compile(_GCP_PROJECT)
GCP_LOCATION = re.compile(r"[a-z][a-z0-9-]{0,62}")
GCP_SECRET = re.compile(r"[A-Za-z0-9_-]{1,255}")
_GCP_TRIGGER = re.compile(r"projects/[^/\s\"'`]{0,100}/(?:locations/[^/\s\"'`]{0,100}/)?secrets/")
_DATABRICKS = re.compile(
    r"\{\{secrets/(?P<scope>[A-Za-z0-9_.@-]{1,128})/(?P<key>[A-Za-z0-9_.@-]{1,128})\}\}"
)
_DATABRICKS_TRIGGER = re.compile(r"\{\{secrets/")
AVP_PLACEHOLDER = re.compile(
    r"<path:(?P<path>[A-Za-z0-9_./@:+=-]{1,400})#(?P<key>[A-Za-z0-9_.@-]{1,200})"
    r"(?:#(?P<version>[A-Za-z0-9_.-]{1,64}))?(?:[ \t]*\|[^<>\n]{0,200})?>"
)
_AVP_TRIGGER = re.compile(r"<path:")
_VAULT_PATH = r"[A-Za-z0-9_./-]{1,400}"
_VAULT_PATH_END = r"(?![A-Za-z0-9_./$({<%\[*-])"
_VAULT_ANNOTATION = re.compile(
    r"vault\.hashicorp\.com/agent-inject-secret-(?P<name>[A-Za-z0-9._-]{1,200})"
    r"[\"']?[ \t]*[:=][ \t]*[\"']?"
    rf"(?P<path>{_VAULT_PATH}){_VAULT_PATH_END}"
)
_VAULT_ANNOTATION_TRIGGER = re.compile(r"vault\.hashicorp\.com/agent-inject-secret-")
_VAULT_TEMPLATE = re.compile(
    rf"\{{\{{-?[ \t]{{0,64}}(?:with|range)[ \t]{{1,64}}\(?[ \t]{{0,16}}secret[ \t]{{1,64}}"
    rf"(?:\"(?P<path>{_VAULT_PATH})\"|\\\"(?P<esc_path>{_VAULT_PATH})\\\"[ \t)]*(?:\\\"version=[0-9]+\\\"[ \t)]*)?-?\}}\}}|`(?P<raw_path>{_VAULT_PATH})`)"
)
_VAULT_TEMPLATE_TRIGGER = re.compile(
    r"\{\{-?[ \t]{0,64}(?:with|range)[ \t]{1,64}\(?[ \t]{0,16}secret[ \t]"
)
# vals / Helmfile URIs: `ref+vault://path#key`, `ref+awssecrets://name#key`, `ref+awsssm:///param`,
# `ref+gcpsecrets://project/secret`, `ref+azurekeyvault://vault/secret`.
_VALS = re.compile(
    r"ref\+(?P<scheme>vault|awssecrets|awsssm|gcpsecrets|azurekeyvault)://"
    r"(?P<body_path>[A-Za-z0-9_./@:+=-]{1,512})(?:\?[A-Za-z0-9_=&%./:+-]{1,200})?"
    r"(?:#/?(?P<key>[A-Za-z0-9_.@-]{1,200}))?"
    r"(?![A-Za-z0-9_./$({<%\[*-])"
)
_VALS_TRIGGER = re.compile(r"ref\+(?:vault|awssecrets|awsssm|gcpsecrets|azurekeyvault)://")
# Bank-Vaults (`vault-secrets-webhook`) inline URI: `vault:secret/data/app#KEY` (requires `/` and `#key`).
_VAULT_INLINE = re.compile(
    r'(?<!"id": ")(?<!"src": ")(?<!"dst": ")(?<!"node": ")'
    r"(?<![A-Za-z0-9_./:-])vault:(?P<path>[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]{1,400})"
    r"#(?P<key>[A-Za-z0-9_.@-]{1,200})(?![A-Za-z0-9_./$({<%\[*-])"
)
_VAULT_INLINE_TRIGGER = re.compile(
    r'(?<!"id": ")(?<!"src": ")(?<!"dst": ")(?<!"node": ")'
    r"(?<![A-Za-z0-9_./:-])vault:[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+#"
)
# GCP Secret Manager / berglas short URI: `sm://project/secret[#version]`.
_GCP_SM_URI = re.compile(
    r"(?<![A-Za-z0-9_./:-])sm://(?P<project>"
    + _GCP_PROJECT
    + r"|\$PROJECT_ID|\$\{PROJECT_ID\}|\$PROJECT_NUMBER|\$\{PROJECT_NUMBER\})"
    r"/(?P<name>[A-Za-z0-9_-]{1,255})(?:#(?P<version>[0-9]{1,20}|latest))?"
    r"(?![A-Za-z0-9_$({<%\[*-])"
)
_GCP_SM_URI_TRIGGER = re.compile(r"(?<![A-Za-z0-9_./:-])sm://")
MAX_LINE_CONTEXT = 400
# `NAME: <form>` or `"NAME": "<form>",` or `NAME = "<form>"`, with nothing else on the line. Only a
# name written like an environment variable counts: a generic key such as `value` says nothing.
_BOUND_BEFORE = re.compile(
    r"[ \t]*(?:-[ \t]+)?[\"']?(?P<name>[A-Z][A-Z0-9_]{1,127})[\"']?[ \t]*[:=][ \t]*[\"']?"
)
_BOUND_AFTER = re.compile(r"[\"']?[ \t]*,?[ \t]*(?:#.*)?\r?")
_TOKEN_STOP = frozenset(" \t\r\n\"'`")


class _Spans:
    """Half-open spans of text, asked whether one of them holds a position."""

    def __init__(self) -> None:
        self._spans: list[tuple[int, int]] = []
        self._starts: list[int] | None = None
        self._reach: list[int] = []

    def add(self, start: int, end: int) -> None:
        self._spans.append((start, end))
        self._starts = None

    def extend(self, other: _Spans) -> None:
        self._spans.extend(other._spans)
        self._starts = None

    def covers(self, position: int) -> bool:
        if self._starts is None:
            self._spans.sort()
            self._starts = [start for start, _ in self._spans]
            self._reach = []
            furthest = -1
            for _, end in self._spans:
                furthest = max(furthest, end)
                self._reach.append(furthest)
        index = bisect_right(self._starts, position) - 1
        return index >= 0 and self._reach[index] > position


# --- Azure Key Vault -------------------------------------------------------------------------


def _kv_uri(match: re.Match[str], text: str) -> Read | None:
    return (
        azure_secret(match["vault"], match["name"]),
        "",
        attrs(version=match["version"] or ""),
    )


def _kv_reference(match: re.Match[str], text: str) -> Read | None:
    body = match["body"].strip()
    if body.lower().startswith("secreturi="):
        uri = KV_URI.fullmatch(body[len("secreturi=") :].strip().removesuffix("/"))
        if uri is None:
            return None
        return azure_secret(uri["vault"], uri["name"]), "", attrs(version=uri["version"] or "")
    pairs: dict[str, str] = {}
    for part in body.split(";"):
        if not part.strip():
            continue
        key, separator, value = part.partition("=")
        if not separator:
            return None
        pairs[key.strip().lower()] = value.strip()
    if set(pairs) - {"vaultname", "secretname", "secretversion"}:
        return None
    vault, name = pairs.get("vaultname", ""), pairs.get("secretname", "")
    version = pairs.get("secretversion", "")
    if not _KV_VAULT.fullmatch(vault) and "{" in vault and _KV_VAULT_COMPUTED.fullmatch(vault):
        vault = ""  # computed: the secret in a vault not written
    elif not _KV_VAULT.fullmatch(vault):
        return None
    if not _KV_NAME.fullmatch(name):
        return None
    if version and not _KV_VERSION.fullmatch(version):
        return None
    return azure_secret(vault, name), "", attrs(version=version)


def key_vault_reference(value: str) -> Read | None:
    """The secret a whole `@Microsoft.KeyVault(...)` value names, as the line reader reads it; None if it names none.

    Args:
        value: A whole YAML or config value, as the line reader reads it.

    Returns:
        The secret the value names, or None when it names none.
    """
    found = _KV_REFERENCE.fullmatch(value)
    return _kv_reference(found, value) if found is not None else None


# --- AWS -------------------------------------------------------------------------------------


def _cfn(match: re.Match[str], text: str) -> Read | None:
    parts = match["body"].split(":")
    if match["service"] == "ssm-secure":
        if len(parts) > 2 or not _SSM_NAME.fullmatch(parts[0]):
            return None
        version = parts[1] if len(parts) == 2 else ""
        if version and not (version.isascii() and version.isdigit()):
            return None
        return aws_parameter(parts[0]), "", attrs(version=version)
    if parts[0] == "arn":
        secret_id, rest = ":".join(parts[:7]), parts[7:]
        if not _SM_ARN_WHOLE.fullmatch(secret_id):
            return None
    else:
        secret_id, rest = parts[0], parts[1:]
        if not _AWS_ID.fullmatch(secret_id):
            return None
    if len(rest) > 4:
        return None
    kind, json_key, stage, version_id = rest + [""] * (4 - len(rest))
    if kind not in ("", "SecretString"):
        return None
    if not all(_AWS_PLAIN.fullmatch(part) for part in (json_key, stage, version_id)):
        return None
    return aws_secret(secret_id, json_key), "", attrs(version_stage=stage, version_id=version_id)


def _sm_arn(match: re.Match[str], text: str) -> Read | None:
    # An ARN that runs on into a wildcard or an interpolation is a pattern, not one secret.
    if text[match.end() : match.end() + 1] in tuple("*?$<{[%"):
        return None
    arn = text[match.start() : match.end("name")]
    return aws_secret(arn, match["json_key"] or ""), "", ()


# --- Google Secret Manager -------------------------------------------------------------------


def _gcp(match: re.Match[str], text: str) -> Read | None:
    project = "" if match["project"] in _GCP_UNWRITTEN else match["project"]
    return (
        gcp_secret(project, match["name"], match["location"] or ""),
        "",
        attrs(version=match["version"] or ""),
    )


# --- Databricks ------------------------------------------------------------------------------


def _databricks(match: re.Match[str], text: str) -> Read | None:
    return databricks_secret(match["scope"], match["key"]), "", ()


# --- argocd-vault-plugin ---------------------------------------------------------------------


def _avp(match: re.Match[str], text: str) -> Read | None:
    return avp(match["path"], match["key"]), "", attrs(version=match["version"] or "")


# --- Vault -----------------------------------------------------------------------------------


def _vault_annotation(match: re.Match[str], text: str) -> Read | None:
    return vault_path(match["path"]), match["name"], ()


def _vault_template(match: re.Match[str], text: str) -> Read | None:
    path = match["path"] or match["esc_path"] or match["raw_path"]
    return vault_path(path), "", ()


def _vault_inline(match: re.Match[str], text: str) -> Read | None:
    return vault_path(match["path"], match["key"]), "", ()


def _gcp_sm_uri(match: re.Match[str], text: str) -> Read | None:
    project = "" if match["project"] in _GCP_UNWRITTEN else match["project"]
    return gcp_secret(project, match["name"]), "", attrs(version=match["version"] or "")


def _vals(match: re.Match[str], text: str) -> Read | None:
    scheme, body, key = match["scheme"], match["body_path"].rstrip("/"), match["key"] or ""
    if scheme == "vault":
        return (
            (vault_path(body.lstrip("/"), key), "", ())
            if re.fullmatch(_VAULT_PATH, body.lstrip("/"))
            else None
        )
    if scheme == "awssecrets":
        return (
            (aws_secret(body, key), "", ())
            if _AWS_ID.fullmatch(body) or _SM_ARN_WHOLE.fullmatch(body)
            else None
        )
    if scheme == "awsssm":
        return (aws_parameter(body), "", attrs(property=key)) if _SSM_NAME.fullmatch(body) else None
    if scheme == "gcpsecrets":
        parts = body.split("/")
        if (
            len(parts) not in (2, 3)
            or not GCP_PROJECT.fullmatch(parts[0])
            or not GCP_SECRET.fullmatch(parts[1])
        ):
            return None
        return gcp_secret(parts[0], parts[1]), "", attrs(property=key)
    parts = body.split("/")
    if (
        len(parts) not in (2, 3)
        or not _KV_VAULT.fullmatch(parts[0])
        or not _KV_NAME.fullmatch(parts[1])
    ):
        return None
    return azure_secret(parts[0], parts[1]), "", attrs(property=key)


# --- The readers, in claiming order ----------------------------------------------------------


@dataclass(frozen=True)
class _Reader:
    id: str
    strict: re.Pattern[str]
    trigger: re.Pattern[str]
    handle: Callable[[re.Match[str], str], Read | None]
    quote_to_closing_braces: bool = False
    trigger_is_mid_url: bool = False


READERS: tuple[_Reader, ...] = (
    _Reader("azure.keyvault-reference", _KV_REFERENCE, _KV_REFERENCE_TRIGGER, _kv_reference),
    _Reader("azure.keyvault-uri", KV_URI, _KV_URI_TRIGGER, _kv_uri, trigger_is_mid_url=True),
    _Reader("aws.cloudformation-dynamic-reference", _CFN, _CFN_TRIGGER, _cfn),
    _Reader("aws.secretsmanager-arn", _SM_ARN, _SM_ARN_TRIGGER, _sm_arn),
    _Reader("databricks.secret-reference", _DATABRICKS, _DATABRICKS_TRIGGER, _databricks),
    _Reader("gcp.secret-name", GCP_NAME, _GCP_TRIGGER, _gcp),
    _Reader("gcp.sm-uri", _GCP_SM_URI, _GCP_SM_URI_TRIGGER, _gcp_sm_uri),
    _Reader("avp.path-placeholder", AVP_PLACEHOLDER, _AVP_TRIGGER, _avp),
    _Reader("vals.reference", _VALS, _VALS_TRIGGER, _vals),
    _Reader(
        "vault.agent-inject-annotation",
        _VAULT_ANNOTATION,
        _VAULT_ANNOTATION_TRIGGER,
        _vault_annotation,
    ),
    _Reader(
        "vault.template-secret",
        _VAULT_TEMPLATE,
        _VAULT_TEMPLATE_TRIGGER,
        _vault_template,
        quote_to_closing_braces=True,
    ),
    _Reader("vault.inline-reference", _VAULT_INLINE, _VAULT_INLINE_TRIGGER, _vault_inline),
)


def bound_name(text: str, index: LineIndex, start: int, end: int) -> str:
    """The environment-style name a reference is the whole value of, on its own line; else empty.

    Args:
        text: The file's text.
        index: The line index of the text.
        start: The offset where the reference starts.
        end: The offset where the reference ends.

    Returns:
        The environment-style name the reference is the whole value of, or an empty string.
    """
    line_start = index.start_of(index.line_of(start))
    line_end = text.find("\n", end)
    line_end = len(text) if line_end == -1 else line_end
    if start - line_start > MAX_LINE_CONTEXT or line_end - end > MAX_LINE_CONTEXT:
        return ""
    before = _BOUND_BEFORE.fullmatch(text, line_start, start)
    return before["name"] if before and _BOUND_AFTER.fullmatch(text, end, line_end) else ""


def _token(text: str, position: int, back_to_scheme: bool = False) -> str:
    """The form from its first character to the next white space or quote.

    Text in front of the form is never quoted, even when nothing separates the two. A trigger
    that sits in the middle of a URL is taken back to that URL's `https://` and no further.
    """
    start = position
    if back_to_scheme:
        window = text[max(0, position - MAX_TEXT // 2) : position]
        cut = window.rfind("https://")
        if cut != -1 and not any(c in _TOKEN_STOP for c in window[cut:]):
            start = position - (len(window) - cut)
    end = position
    while end < len(text) and end - start < MAX_TEXT and text[end] not in _TOKEN_STOP:
        end += 1
    return text[start:end]


def _template_action(text: str, position: int, trigger_end: int) -> str:
    """One template action, from its opening braces to its closing ones, and nothing after.

    When the action does not close on its line within the bound, only the trigger is quoted.
    """
    line_end = text.find("\n", position, position + MAX_TEXT)
    close = text.find("}}", position, line_end if line_end != -1 else position + MAX_TEXT)
    return text[position : close + 2] if close != -1 else text[position:trigger_end].rstrip()


def read(rel: str, text: str, index: LineIndex, facts: Facts) -> None:
    """Scan `text` for written store addresses (Vault, AWS, Azure, GCP, Databricks, AVP).

    Args:
        rel: Repository-relative POSIX file path.
        text: Raw file text to scan.
        index: Precomputed `LineIndex` for `text`.
        facts: Shared `Facts` accumulator mutated with discovered nodes, edges, and unresolved items.
    """
    source = file_node(rel)
    claimed = _Spans()
    for reader in READERS:
        own = _Spans()
        for match in reader.strict.finditer(text):
            if claimed.covers(match.start()):
                continue
            own.add(match.start(), match.end())
            line = index.line_of(match.start())
            found = reader.handle(match, text)
            if found is None:
                facts.unresolved.add(
                    Unresolved(rel, line, reader.id, NOT_ONE_ADDRESS, scrubbed(match.group(0)))
                )
                continue
            node, name, edge_attrs = found
            name = name or bound_name(text, index, match.start(), match.end())
            facts.node(source)
            # A placeholder's modifiers (`| default '...'`) are no part of the reference, and may hold a value
            # (the audit of 2026-11-29, SL1): its evidence ends where its address does.
            shown = (
                match.group(0).split("|", 1)[0].rstrip()
                if reader.id == "avp.path-placeholder"
                else match.group(0)
            )
            facts.edge(
                Edge(source.id, facts.node(node), "mentions", name, edge_attrs),
                Evidence(rel, line, reader.id, bounded(shown)),
            )
        for trigger in reader.trigger.finditer(text):
            position = trigger.start()
            if own.covers(position) or claimed.covers(position):
                continue
            quoted = (
                _template_action(text, position, trigger.end())
                if reader.quote_to_closing_braces
                else _token(text, position, reader.trigger_is_mid_url)
            )
            facts.unresolved.add(
                Unresolved(
                    rel, index.line_of(position), reader.id, NOT_ONE_ADDRESS, scrubbed(quoted)
                )
            )
        claimed.extend(own)
