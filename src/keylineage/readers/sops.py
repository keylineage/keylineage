"""Mozilla / getsops SOPS reader (`.sops.yaml` and SOPS-encrypted YAML, JSON, dotenv, and INI files).

Parses unencrypted key names and `sops` metadata (`kms`, `gcp_kms`, `azure_kv` / `azure_keyvault`,
`hc_vault` / `hc_vault_transit_uri`, `age`, and `pgp`) without decrypting or recording any
ciphertext, MAC, or private key material:

- **`.sops.yaml` / `.sops.yml`:** links `creation_rules` (and nested `key_groups`) to each configured
  KMS, Vault Transit, Azure Key Vault, age, or PGP master key.
- **SOPS-encrypted files (`*.enc.yaml`, `*.enc.json`, `*.enc.env`, `*.enc.ini`, and in-place SOPS
  files):** creates a per-key `sops:<repo>:<file>#<key>` store entry node, binds environment-style
  keys for `link._bind_env`, and links each encrypted entry (`encrypted-with`) to the file's master
  keys. For SOPS-encrypted Kubernetes `Secret` manifests, coordinates with `readers/k8s.py` to mark
  keys `sealed-in-file` (`form="sops"`) and attach `encrypted-with` edges.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

import yaml

from ..lines import LineIndex
from ..model import (
    NOT_WRITTEN,
    Attrs,
    Edge,
    Evidence,
    Facts,
    Node,
    Note,
    Place,
    Unresolved,
    attrs,
    azure_secret,
    bounded,
    file_node,
    is_sops_ciphertext,
    k8s_secret,
    kms_key,
    literal_shape,
    scrubbed,
    sops_entry,
    vault_mount,
)
from ..walk import is_dotenv, is_sops_config, is_sops_encrypted, is_yaml
from .k8s import _KEY as _K8S_KEY
from .k8s import _NAME as _K8S_NAME
from .k8s import child, compose, entries, items, scalar
from .python import _ENV_NAME
from .written import KV_NAME, KV_VAULT, KV_VAULT_URL

READER = "sops.encrypted"
READER_CONFIG = "sops.config"
READER_PLACE = "sops.place"

MAX_SOPS_DEPTH = 32

_DYNAMIC = re.compile(r"\$(?:\{|[A-Za-z_])|\{\{")
_AWS_KMS_ARN = re.compile(
    r"arn:(?:aws|aws-cn|aws-us-gov):kms:[a-z0-9-]+:\d{12}:(?:key/[A-Za-z0-9-]+|alias/[A-Za-z0-9/_-]+)"
)
_AWS_IAM_ROLE_ARN = re.compile(
    r"arn:(?:aws|aws-cn|aws-us-gov):iam::\d{12}:role/[A-Za-z0-9+=,.@_/-]+"
)
_GCP_KMS_ID = re.compile(
    r"(?P<base>projects/(?:[a-z][a-z0-9-]{4,28}[a-z0-9]|[0-9]{1,20})"
    r"/locations/[A-Za-z0-9_-]{1,63}/keyRings/[A-Za-z0-9_-]{1,63}/cryptoKeys/[A-Za-z0-9_-]{1,63})"
    r"(?:/cryptoKeyVersions/[0-9]{1,20})?"
)
_AZURE_KV_KEY_URI = re.compile(
    r"https://(?P<vault>[A-Za-z0-9-]{3,24})\."
    r"(?:vault\.azure\.net|vault\.azure\.cn|vault\.usgovcloudapi\.net|vault\.microsoftazure\.de)"
    r"(?::443)?/keys/(?P<name>[0-9A-Za-z-]{1,127})(?:/(?P<version>[0-9A-Fa-f]{32}))?/?",
    re.IGNORECASE,
)
_VAULT_TRANSIT_URI = re.compile(
    r"(?P<server>https?://[A-Za-z0-9_.:-]+?)/v1/(?P<engine>[A-Za-z0-9_./-]+?)/keys/(?P<key>[A-Za-z0-9_.-]{1,200})/?"
)
_VAULT_MOUNT_RE = re.compile(r"(?!.*(?:^|/)\.\.?(?:/|$))[A-Za-z0-9_.][A-Za-z0-9_./-]{0,200}")
_VAULT_KEY_RE = re.compile(r"[A-Za-z0-9_.-]{1,200}")
_SERVER_RE = re.compile(r"[A-Za-z0-9_.:/-]{1,200}")
_AGE_RECIPIENT = re.compile(r"age1[a-z0-9]{20,256}")
_PGP_FP = re.compile(r"[0-9A-Fa-f]{16,64}")
_PLAIN_PATH_PART = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_DOTENV_LINE = re.compile(r"(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)")
_SOPS_FLAT_META = re.compile(
    r"sops_(?P<backend>kms|gcp_kms|azure_kv|azure_keyvault|hc_vault|age|pgp)__list_(?P<idx>\d+)"
    r"(?:__(?:map_)?(?P<field>[A-Za-z0-9_]+))?"
)
_INI_FLAT_META = re.compile(
    r"(?P<backend>kms|gcp_kms|azure_kv|azure_keyvault|hc_vault|age|pgp)__list_(?P<idx>\d+)"
    r"(?:__(?:map_)?(?P<field>[A-Za-z0-9_]+))?"
)
_INI_SECTION = re.compile(r"\[([^\[\]]+)\]")


def is_sops_dotenv_text(text: str) -> bool:
    """Return whether a `.env` file's text is SOPS-encrypted (`ENC[...]` or `sops_version=`).

    Args:
        text: Raw `.env` file text.

    Returns:
        True when SOPS dotenv metadata or ciphertext markers are present.
    """
    return (
        "sops_version=" in text or "sops_mac=ENC[" in text or ("ENC[" in text and "sops_" in text)
    )


def is_candidate(rel: str, text: str) -> bool:
    """Return whether `rel` should be inspected by the SOPS reader.

    Args:
        rel: Repository-relative POSIX file path.
        text: Raw file text.

    Returns:
        True when `rel` is `.sops.yaml`, has a SOPS-encrypted filename, or carries SOPS metadata.
    """
    if is_sops_config(rel) or is_sops_encrypted(rel):
        return True
    if "sops" not in text or "ENC[" not in text:
        return False
    lower = rel.lower()
    return is_yaml(rel) or lower.endswith((".json", ".ini")) or is_dotenv(rel)


def _scrub_master_raw(raw: str) -> str:
    if "AGE-SECRET-KEY-" in raw.upper():
        return "AGE-SECRET-KEY-…"
    return scrubbed(raw)


def _parse_aws_kms(
    rel: str, line: int, reader: str, arn: str, role: str, profile: str, facts: Facts
) -> tuple[Node, Attrs, str] | None:
    arn = arn.strip()
    if "+" in arn and not role:
        arn, _, role = arn.partition("+")
        arn, role = arn.strip(), role.strip()
    if not arn or _DYNAMIC.search(arn) or not _AWS_KMS_ARN.fullmatch(arn):
        facts.unresolved.add(
            Unresolved(
                rel,
                line,
                reader,
                "AWS KMS key ARN is computed or not in ARN form",
                bounded(f"sops.kms: {_scrub_master_raw(arn or '...')}"),
            )
        )
        return None
    clean_role = (
        role if role and not _DYNAMIC.search(role) and _AWS_IAM_ROLE_ARN.fullmatch(role) else ""
    )
    clean_prof = profile if profile and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", profile) else ""
    return kms_key("aws", arn), attrs(aws_profile=clean_prof, role=clean_role), f"sops.kms {arn}"


def _parse_gcp_kms(
    rel: str, line: int, reader: str, resource_id: str, facts: Facts
) -> tuple[Node, Attrs, str] | None:
    resource_id = resource_id.strip()
    matched = _GCP_KMS_ID.fullmatch(resource_id)
    if not resource_id or _DYNAMIC.search(resource_id) or matched is None:
        facts.unresolved.add(
            Unresolved(
                rel,
                line,
                reader,
                "GCP Cloud KMS resource_id is computed or malformed",
                bounded(f"sops.gcp_kms: {_scrub_master_raw(resource_id or '...')}"),
            )
        )
        return None
    base = matched["base"]
    return kms_key("gcp", base), (), f"sops.gcp_kms {base}"


def _parse_azure_kv(
    rel: str,
    line: int,
    reader: str,
    vault_url_or_uri: str,
    key_name: str,
    version: str,
    facts: Facts,
) -> tuple[Node, Attrs, str] | None:
    raw_url = vault_url_or_uri.strip()
    uri_match = _AZURE_KV_KEY_URI.fullmatch(raw_url)
    if uri_match is not None:
        vault = uri_match["vault"]
        name = key_name.strip() or uri_match["name"]
        ver = version.strip() or (uri_match["version"] or "")
    else:
        base_match = KV_VAULT_URL.fullmatch(raw_url)
        vault = base_match["vault"] if base_match is not None else ""
        name = key_name.strip()
        ver = version.strip()
    if (
        not vault
        or not name
        or _DYNAMIC.search(raw_url)
        or _DYNAMIC.search(name)
        or not KV_VAULT.fullmatch(vault)
        or not KV_NAME.fullmatch(name)
    ):
        facts.unresolved.add(
            Unresolved(
                rel,
                line,
                reader,
                "Azure Key Vault key reference is computed or malformed",
                bounded(f"sops.azure_kv: {_scrub_master_raw(raw_url or name or '...')}"),
            )
        )
        return None
    clean_ver = ver if re.fullmatch(r"[0-9A-Fa-f]{32}", ver) else ""
    return (
        azure_secret(vault, name, object_type="key"),
        attrs(version=clean_ver),
        f"sops.azure_kv {vault}/key:{name}",
    )


def _parse_hc_vault(
    rel: str,
    line: int,
    reader: str,
    uri_or_addr: str,
    engine_path: str,
    key_name: str,
    facts: Facts,
) -> tuple[Node, Attrs, str] | None:
    raw = uri_or_addr.strip()
    uri_match = _VAULT_TRANSIT_URI.fullmatch(raw)
    if uri_match is not None and not key_name:
        server = uri_match["server"]
        engine = uri_match["engine"].strip("/")
        kname = uri_match["key"]
    else:
        server = raw.rstrip("/")
        engine = (engine_path or "transit").strip("/")
        kname = key_name.strip()
    if server:
        try:
            parts = urlsplit(server)
            valid_srv = (
                parts.scheme in ("http", "https")
                and bool(parts.hostname)
                and _SERVER_RE.fullmatch(server) is not None
            )
        except ValueError:
            valid_srv = False
    else:
        valid_srv = True
    if (
        not engine
        or not kname
        or _DYNAMIC.search(raw)
        or _DYNAMIC.search(engine)
        or _DYNAMIC.search(kname)
        or not valid_srv
        or not _VAULT_MOUNT_RE.fullmatch(engine)
        or not _VAULT_KEY_RE.fullmatch(kname)
    ):
        facts.unresolved.add(
            Unresolved(
                rel,
                line,
                reader,
                "HashiCorp Vault transit key reference is computed or malformed",
                bounded(f"sops.hc_vault: {_scrub_master_raw(kname or raw or '...')}"),
            )
        )
        return None
    return (
        vault_mount(engine, f"keys/{kname}"),
        attrs(engine="transit", server=server),
        f"sops.hc_vault [{engine}]keys/{kname}",
    )


def _parse_age(
    rel: str, line: int, reader: str, recipient: str, facts: Facts
) -> tuple[Node, Attrs, str] | None:
    cleaned = recipient.strip()
    if (
        "AGE-SECRET-KEY-" in cleaned.upper()
        or not cleaned
        or _DYNAMIC.search(cleaned)
        or not _AGE_RECIPIENT.fullmatch(cleaned)
    ):
        facts.unresolved.add(
            Unresolved(
                rel,
                line,
                reader,
                "SOPS age recipient is not a valid public age1... key",
                bounded(f"sops.age: {_scrub_master_raw(cleaned or '...')}"),
            )
        )
        return None
    return kms_key("age", cleaned), (), f"sops.age {cleaned}"


def _parse_pgp(
    rel: str, line: int, reader: str, fp: str, facts: Facts
) -> tuple[Node, Attrs, str] | None:
    compact = fp.strip().rstrip("!").replace(" ", "")
    if not compact or _DYNAMIC.search(compact) or not _PGP_FP.fullmatch(compact):
        facts.unresolved.add(
            Unresolved(
                rel,
                line,
                reader,
                "SOPS PGP fingerprint is computed or not hexadecimal",
                bounded(f"sops.pgp: {_scrub_master_raw(fp.strip() or '...')}"),
            )
        )
        return None
    upper = compact.upper()
    return kms_key("pgp", upper), (), f"sops.pgp {upper}"


def _split_csv_scalars(raw: str) -> list[str]:
    return [part.strip() for part in raw.split(",") if part.strip()]


def _parse_master_entry(
    rel: str,
    line: int,
    reader: str,
    backend: str,
    fields: dict[str, str],
    default_profile: str,
    facts: Facts,
) -> tuple[Node, Attrs, str] | None:
    if backend == "kms":
        return _parse_aws_kms(
            rel,
            line,
            reader,
            fields.get("arn") or fields.get("resource_id") or fields.get("_scalar", ""),
            fields.get("role", ""),
            fields.get("aws_profile") or default_profile,
            facts,
        )
    if backend == "gcp_kms":
        return _parse_gcp_kms(
            rel, line, reader, fields.get("resource_id") or fields.get("_scalar", ""), facts
        )
    if backend in ("azure_kv", "azure_keyvault"):
        return _parse_azure_kv(
            rel,
            line,
            reader,
            fields.get("vaultUrl")
            or fields.get("vault_url")
            or fields.get("resource_id")
            or fields.get("_scalar", ""),
            fields.get("name") or fields.get("key", ""),
            fields.get("version", ""),
            facts,
        )
    if backend in ("hc_vault", "hc_vault_transit_uri"):
        return _parse_hc_vault(
            rel,
            line,
            reader,
            fields.get("vault_address") or fields.get("uri") or fields.get("_scalar", ""),
            fields.get("engine_path", ""),
            fields.get("key_name", ""),
            facts,
        )
    if backend == "age":
        return _parse_age(
            rel, line, reader, fields.get("recipient") or fields.get("_scalar", ""), facts
        )
    return _parse_pgp(rel, line, reader, fields.get("fp") or fields.get("_scalar", ""), facts)


def extract_yaml_master_keys(
    rel: str,
    holder: yaml.Node | None,
    facts: Facts,
    index: LineIndex,
    reader: str = READER,
) -> list[tuple[Node, Attrs, int, str]]:
    """Extract validated SOPS master-key nodes from a YAML `sops:` or rule mapping.

    Args:
        rel: Repository-relative POSIX file path.
        holder: YAML `MappingNode` (`sops:` metadata block or `.sops.yaml` creation rule).
        facts: Shared `Facts` accumulator (receives `Unresolved` items on invalid keys).
        index: Precomputed `LineIndex` for `rel`.
        reader: Reader identifier used on `Unresolved` entries.

    Returns:
        List of `(master_node, edge_attrs, line_number, shown_summary)` tuples.
    """
    found: list[tuple[Node, Attrs, int, str]] = []
    if not isinstance(holder, yaml.MappingNode):
        return found

    rule_prof = scalar(child(holder, "aws_profile"))
    for backend in (
        "kms",
        "gcp_kms",
        "azure_kv",
        "azure_keyvault",
        "hc_vault",
        "hc_vault_transit_uri",
        "age",
        "pgp",
    ):
        sec = child(holder, backend)
        if sec is None:
            continue
        elements = items(sec) if isinstance(sec, yaml.SequenceNode) else [sec]
        for elem in elements:
            line = index.line_of(elem.start_mark.index)
            if isinstance(elem, yaml.ScalarNode):
                for part in _split_csv_scalars(elem.value) or [""]:
                    parsed = _parse_master_entry(
                        rel, line, reader, backend, {"_scalar": part}, rule_prof, facts
                    )
                    if parsed is not None:
                        found.append((parsed[0], parsed[1], line, parsed[2]))
            elif isinstance(elem, yaml.MappingNode):
                fmap = {k: scalar(v) for k, _, v in entries(elem)}
                parsed = _parse_master_entry(rel, line, reader, backend, fmap, rule_prof, facts)
                if parsed is not None:
                    found.append((parsed[0], parsed[1], line, parsed[2]))
    return found


def link_k8s_secret_keys(
    rel: str,
    secret_targets: list[Node],
    sops_node: yaml.Node | None,
    facts: Facts,
    index: LineIndex,
) -> None:
    """Attach `encrypted-with` edges from SOPS-sealed Kubernetes `Secret` keys to their master keys.

    Args:
        rel: Repository-relative POSIX file path.
        secret_targets: `k8s-secret` key nodes sealed with SOPS `ENC[...]` in this manifest.
        sops_node: Top-level `sops:` YAML mapping node, or `None`.
        facts: Shared `Facts` accumulator.
        index: Precomputed `LineIndex` for `rel`.
    """
    if not secret_targets:
        return
    masters = extract_yaml_master_keys(rel, sops_node, facts, index, READER)
    if not masters and sops_node is None:
        facts.unresolved.add(
            Unresolved(
                rel,
                1,
                READER,
                "encrypted SOPS values found without sops key metadata",
                bounded(rel),
            )
        )
        return
    for target in secret_targets:
        target_id = facts.node(target)
        for master_node, edge_meta, m_line, shown in masters:
            facts.edge(
                Edge(target_id, facts.node(master_node), "encrypted-with", "", edge_meta),
                Evidence(rel, m_line, READER, bounded(shown)),
            )


def read_k8s_secret_sops(
    rel: str, text: str, unit: str, given: str, facts: Facts, index: LineIndex
) -> None:
    """Attach `encrypted-with` edges for SOPS-sealed Kubernetes `Secret` manifests in `unit`.

    Args:
        rel: Repository-relative POSIX file path.
        text: Raw YAML manifest text.
        unit: Kubernetes deployment unit (`kustomize` / Helm unit).
        given: Namespace supplied by an enclosing `kustomization.yaml`, or empty string.
        facts: Shared `Facts` accumulator.
        index: Precomputed `LineIndex` for `text`.
    """
    if "Secret" not in text or "ENC[" not in text:
        return
    documents, _ = compose(text)
    for doc in documents:
        if not isinstance(doc, yaml.MappingNode):
            continue
        if scalar(child(doc, "apiVersion")) != "v1" or scalar(child(doc, "kind")) != "Secret":
            continue
        metadata = child(doc, "metadata")
        name = scalar(child(metadata, "name"))
        if not _K8S_NAME.fullmatch(name):
            continue
        ns_node = child(metadata, "namespace")
        ns = scalar(ns_node)
        if ns_node is not None and ns and not _K8S_NAME.fullmatch(ns):
            continue
        namespace = given or ns or NOT_WRITTEN
        targets: list[Node] = []
        for sec in ("data", "stringData"):
            for key, _, val_node in entries(child(doc, sec)):
                if _K8S_KEY.fullmatch(key) and is_sops_ciphertext(scalar(val_node)):
                    targets.append(k8s_secret(unit, namespace, name, key))
        link_k8s_secret_keys(rel, targets, child(doc, "sops"), facts, index)


def _read_sops_config(rel: str, text: str, facts: Facts, index: LineIndex) -> None:
    documents, problem = compose(text)
    if problem:
        facts.notes.add(Note(rel, problem, "SOPS config not read past the error"))
    source = file_node(rel)
    for doc in documents:
        for rule in items(child(doc, "creation_rules")):
            if not isinstance(rule, yaml.MappingNode):
                continue
            path_regex = scalar(child(rule, "path_regex"))
            holders = [
                rule,
                *(g for g in items(child(rule, "key_groups")) if isinstance(g, yaml.MappingNode)),
            ]
            for holder in holders:
                for master_node, edge_meta, m_line, shown in extract_yaml_master_keys(
                    rel, holder, facts, index, READER_CONFIG
                ):
                    rule_attrs = attrs(
                        **dict(edge_meta),
                        path_regex=bounded(path_regex) if path_regex else "",
                    )
                    facts.node(source)
                    facts.edge(
                        Edge(source.id, facts.node(master_node), "mentions", "", rule_attrs),
                        Evidence(rel, m_line, READER_CONFIG, bounded(shown)),
                    )


def _flat_meta_to_masters(
    rel: str,
    grouped: dict[tuple[str, int], tuple[int, dict[str, str]]],
    facts: Facts,
) -> list[tuple[Node, Attrs, int, str]]:
    masters: list[tuple[Node, Attrs, int, str]] = []
    for (backend, _idx), (line, fields) in sorted(grouped.items()):
        parsed = _parse_master_entry(rel, line, READER, backend, fields, "", facts)
        if parsed is not None:
            masters.append((parsed[0], parsed[1], line, parsed[2]))
    return masters


def _read_sops_dotenv(rel: str, text: str, repository: str, facts: Facts) -> None:
    grouped: dict[tuple[str, int], tuple[int, dict[str, str]]] = {}
    encrypted_vars: list[tuple[int, str]] = []
    plain_vars: list[tuple[int, str, str]] = []
    has_sops_meta = False

    for line_no, raw_line in enumerate(text.split("\n"), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        matched = _DOTENV_LINE.fullmatch(stripped)
        if matched is None:
            continue
        key, raw_val = matched[1], matched[2].strip()
        if len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ("'", '"'):
            val = raw_val[1:-1]
        else:
            val = re.split(r"(?:^|\s)#", raw_val, maxsplit=1)[0].strip()

        if key.startswith("sops_"):
            has_sops_meta = True
            meta_match = _SOPS_FLAT_META.fullmatch(key)
            if meta_match is not None:
                field_name = meta_match["field"] or "_scalar"
                if field_name not in ("enc", "created_at"):
                    slot = (meta_match["backend"], int(meta_match["idx"]))
                    first_line, fmap = grouped.setdefault(slot, (line_no, {}))
                    fmap[field_name] = val
                    grouped[slot] = (first_line, fmap)
            continue

        if is_sops_ciphertext(val):
            encrypted_vars.append((line_no, key))
        else:
            plain_vars.append((line_no, key, val))

    if not has_sops_meta and not encrypted_vars:
        return
    masters = _flat_meta_to_masters(rel, grouped, facts)
    if encrypted_vars and not masters:
        facts.unresolved.add(
            Unresolved(
                rel,
                encrypted_vars[0][0],
                READER,
                "encrypted SOPS values found without sops key metadata",
                bounded(rel),
            )
        )
    source = file_node(rel)
    for line_no, key in encrypted_vars:
        entry = sops_entry(repository, rel, key)
        entry_id = facts.node(entry)
        facts.node(source)
        facts.edge(
            Edge(source.id, entry_id, "mentions", key if _ENV_NAME.fullmatch(key) else ""),
            Evidence(rel, line_no, READER, bounded(f"{key} (SOPS encrypted)")),
        )
        for master_node, edge_meta, m_line, shown in masters:
            facts.edge(
                Edge(entry_id, facts.node(master_node), "encrypted-with", "", edge_meta),
                Evidence(rel, m_line, READER, bounded(shown)),
            )
    for line_no, key, val in plain_vars:
        how = "handed-in" if _DYNAMIC.search(val) else ("literal" if val else "empty")
        facts.places.add(
            Place(
                repository,
                key,
                how,
                Evidence(rel, line_no, READER_PLACE, bounded(f"{key}=<{how}>")),
                literal_shape(val) if how == "literal" else "",
            )
        )


def _read_sops_ini(rel: str, text: str, repository: str, facts: Facts) -> None:
    grouped: dict[tuple[str, int], tuple[int, dict[str, str]]] = {}
    encrypted_items: list[tuple[int, str, str]] = []
    section = ""
    has_sops_section = False

    for line_no, raw_line in enumerate(text.split("\n"), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        sec_match = _INI_SECTION.fullmatch(stripped)
        if sec_match is not None:
            section = sec_match[1].strip()
            if section == "sops":
                has_sops_section = True
            continue
        key, sep, val = stripped.partition("=")
        if not sep:
            if is_sops_encrypted(rel):
                facts.notes.add(Note(rel, "sops-not-parsed", "SOPS INI line has no = separator"))
            continue
        key, val = key.strip(), val.strip()
        if section == "sops":
            meta_match = _INI_FLAT_META.fullmatch(key)
            if meta_match is not None:
                field_name = meta_match["field"] or "_scalar"
                if field_name not in ("enc", "created_at"):
                    slot = (meta_match["backend"], int(meta_match["idx"]))
                    first_line, fmap = grouped.setdefault(slot, (line_no, {}))
                    fmap[field_name] = val
                    grouped[slot] = (first_line, fmap)
        elif is_sops_ciphertext(val):
            path_key = (
                f"{section}.{key}"
                if section and section != "DEFAULT" and _PLAIN_PATH_PART.fullmatch(section)
                else key
            )
            if _PLAIN_PATH_PART.fullmatch(key):
                bound_env = key if section in ("", "DEFAULT") and _ENV_NAME.fullmatch(key) else ""
                encrypted_items.append((line_no, path_key, bound_env))

    if not has_sops_section and not encrypted_items:
        return
    masters = _flat_meta_to_masters(rel, grouped, facts)
    if encrypted_items and not masters:
        facts.unresolved.add(
            Unresolved(
                rel,
                encrypted_items[0][0],
                READER,
                "encrypted SOPS values found without sops key metadata",
                bounded(rel),
            )
        )
    source = file_node(rel)
    for line_no, path_key, bound_env in encrypted_items:
        entry_id = facts.node(sops_entry(repository, rel, path_key))
        facts.node(source)
        facts.edge(
            Edge(source.id, entry_id, "mentions", bound_env),
            Evidence(rel, line_no, READER, bounded(f"{path_key} (SOPS encrypted)")),
        )
        for master_node, edge_meta, m_line, shown in masters:
            facts.edge(
                Edge(entry_id, facts.node(master_node), "encrypted-with", "", edge_meta),
                Evidence(rel, m_line, READER, bounded(shown)),
            )


def _walk_structured_sops(
    rel: str,
    repository: str,
    node: yaml.Node,
    prefix: tuple[str, ...],
    masters: list[tuple[Node, Attrs, int, str]],
    index: LineIndex,
    facts: Facts,
    seen: set[int],
) -> int:
    if len(prefix) > MAX_SOPS_DEPTH or id(node) in seen:
        return 0
    seen.add(id(node))
    count = 0
    source = file_node(rel)
    if isinstance(node, yaml.MappingNode):
        for key, key_node, val_node in entries(node):
            if not prefix and key == "sops":
                continue
            if not _PLAIN_PATH_PART.fullmatch(key):
                if isinstance(val_node, yaml.ScalarNode) and is_sops_ciphertext(val_node.value):
                    facts.unresolved.add(
                        Unresolved(
                            rel,
                            index.line_of(key_node.start_mark.index),
                            READER,
                            "SOPS encrypted key name is not plain",
                            bounded(scrubbed(key)),
                        )
                    )
                continue
            path_parts = (*prefix, key)
            if isinstance(val_node, yaml.ScalarNode):
                line = index.line_of(key_node.start_mark.index)
                if is_sops_ciphertext(val_node.value):
                    count += 1
                    dotted = ".".join(path_parts)
                    entry_id = facts.node(sops_entry(repository, rel, dotted))
                    is_env_scope = len(path_parts) == 1 or prefix in (("env",), ("environment",))
                    bound_env = key if is_env_scope and _ENV_NAME.fullmatch(key) else ""
                    facts.node(source)
                    facts.edge(
                        Edge(source.id, entry_id, "mentions", bound_env),
                        Evidence(rel, line, READER, bounded(f"{dotted} (SOPS encrypted)")),
                    )
                    for master_node, edge_meta, m_line, shown in masters:
                        facts.edge(
                            Edge(
                                entry_id, facts.node(master_node), "encrypted-with", "", edge_meta
                            ),
                            Evidence(rel, m_line, READER, bounded(shown)),
                        )
                elif len(path_parts) == 1 and _ENV_NAME.fullmatch(key):
                    raw = val_node.value
                    how = "handed-in" if _DYNAMIC.search(raw) else ("literal" if raw else "empty")
                    facts.places.add(
                        Place(
                            repository,
                            key,
                            how,
                            Evidence(rel, line, READER_PLACE, bounded(f"{key}=<{how}>")),
                            literal_shape(raw) if how == "literal" else "",
                        )
                    )
            else:
                count += _walk_structured_sops(
                    rel, repository, val_node, path_parts, masters, index, facts, seen
                )
    elif isinstance(node, yaml.SequenceNode):
        for idx, item in enumerate(node.value):
            if isinstance(item, yaml.ScalarNode) and is_sops_ciphertext(item.value):
                count += 1
                dotted = ".".join((*prefix, str(idx)))
                line = index.line_of(item.start_mark.index)
                entry_id = facts.node(sops_entry(repository, rel, dotted))
                facts.node(source)
                facts.edge(
                    Edge(source.id, entry_id, "mentions", ""),
                    Evidence(rel, line, READER, bounded(f"{dotted} (SOPS encrypted)")),
                )
                for master_node, edge_meta, m_line, shown in masters:
                    facts.edge(
                        Edge(entry_id, facts.node(master_node), "encrypted-with", "", edge_meta),
                        Evidence(rel, m_line, READER, bounded(shown)),
                    )
            else:
                count += _walk_structured_sops(
                    rel, repository, item, (*prefix, str(idx)), masters, index, facts, seen
                )
    return count


def read(
    rel: str, text: str, repository: str, facts: Facts, index: LineIndex | None = None
) -> None:
    """Parse `.sops.yaml` creation rules or a SOPS-encrypted config file into `facts`.

    Args:
        rel: Repository-relative POSIX file path.
        text: Raw file text.
        repository: Repository identifier.
        facts: Shared `Facts` accumulator.
        index: Precomputed `LineIndex` for `text`, or `None` to build one.
    """
    index = index or LineIndex(text)
    if is_sops_config(rel):
        _read_sops_config(rel, text, facts, index)
        return
    lower = rel.lower()
    if lower.endswith((".ini", ".enc.ini", ".sops.ini", ".ini.enc")):
        _read_sops_ini(rel, text, repository, facts)
        return
    if is_dotenv(rel) or lower.endswith((".enc.env", ".sops.env", ".env.enc", ".env.sops")):
        _read_sops_dotenv(rel, text, repository, facts)
        return

    documents, problem = compose(text)
    if problem:
        note_kind = "sops-not-parsed" if lower.endswith((".json", ".json.enc")) else problem
        facts.notes.add(Note(rel, note_kind, "SOPS file not read past the error"))
    for doc in documents:
        if not isinstance(doc, yaml.MappingNode):
            continue
        sops_node = child(doc, "sops")
        is_k8s_secret = (
            scalar(child(doc, "apiVersion")) == "v1" and scalar(child(doc, "kind")) == "Secret"
        )
        if is_k8s_secret and is_yaml(rel):
            # `readers/k8s.py` owns Kubernetes Secret key nodes and delegates `encrypted-with` edges via `link_k8s_secret_keys`.
            continue
        if is_k8s_secret:
            masters = extract_yaml_master_keys(rel, sops_node, facts, index, READER)
            found_count = 0
            for sec in ("data", "stringData"):
                sec_node = child(doc, sec)
                if isinstance(sec_node, yaml.MappingNode):
                    found_count += _walk_structured_sops(
                        rel, repository, sec_node, (sec,), masters, index, facts, set()
                    )
            if found_count and not masters:
                facts.unresolved.add(
                    Unresolved(
                        rel,
                        1,
                        READER,
                        "encrypted SOPS values found without sops key metadata",
                        bounded(rel),
                    )
                )
            continue
        has_sops_block = isinstance(sops_node, yaml.MappingNode)
        if not has_sops_block and not is_sops_encrypted(rel):
            continue
        masters = extract_yaml_master_keys(rel, sops_node, facts, index, READER)
        found_count = _walk_structured_sops(rel, repository, doc, (), masters, index, facts, set())
        if found_count and not masters:
            facts.unresolved.add(
                Unresolved(
                    rel,
                    1,
                    READER,
                    "encrypted SOPS values found without sops key metadata",
                    bounded(rel),
                )
            )
