"""Tests for `keylineage.naming.policy`: loading, validation, normalization, and multi-instance schema assembly."""

from __future__ import annotations

import pytest

from keylineage.naming.policy import (
    DEFAULT_POLICY_TOML,
    MAX_POLICY_BYTES,
    KeyRule,
    PolicyError,
    Schema,
    assemble,
    default_policy,
    load_policy,
    load_policy_bytes,
    normalize_segment,
    provider_id_for_segment,
    provider_segment,
    schema_for,
)

SAMPLE_TOML = """\
[naming]
separator = "__"
case = "upper"
segments = ["provider", "instance", "role"]
optional = ["sub_category"]

[naming.providers]
pinecone = "PINECONE"
databricks = "DATABRICKS"
azure-openai = "AZURE_OPENAI"

[naming.schemas.databricks]
segments = ["provider", "workspace", "project", "role"]
optional = ["sub_category"]

[naming.schemas.pinecone]
segments = ["provider", "project", "role"]

[naming.instances.databricks]
"adb-111.1.azuredatabricks.net" = "A"
"adb-222.2.azuredatabricks.net" = "B"

[naming.projects]
"github.com/acme/search" = "semantic-search"

[naming.keys."VECTOR_STORE_PC"]
project = "semantic_search"
role = "ProjectEditor"

[naming.keys."app:DBX_TOKEN"]
provider = "databricks"
workspace = "A"
project = "etl"
role = "admin"
sub_category = "nightly"
"""


def test_normalize_segment_handles_camel_kebab_spaces_and_repeated_underscores():
    assert normalize_segment("ProjectEditor") == "PROJECT_EDITOR"
    assert normalize_segment("semantic-search") == "SEMANTIC_SEARCH"
    assert normalize_segment("HTTPClient") == "HTTP_CLIENT"
    assert normalize_segment("a__b   c") == "A_B_C"
    assert normalize_segment("A") == "A"


def test_normalize_segment_rejects_empty_and_digit_leading():
    with pytest.raises(PolicyError, match="non-empty"):
        normalize_segment("   ")
    with pytest.raises(PolicyError, match="non-empty"):
        normalize_segment(123)  # type: ignore[arg-type]
    with pytest.raises(PolicyError, match="not a valid UPPER_SNAKE"):
        normalize_segment("123-bad")
    with pytest.raises(PolicyError, match="not a valid UPPER_SNAKE"):
        normalize_segment("___")


def test_schema_validation():
    s = Schema(("provider", "project", "role"), ("sub_category",))
    assert s.segments == ("provider", "project", "role")
    with pytest.raises(PolicyError, match="start with 'provider'"):
        Schema(("project", "role"))
    with pytest.raises(PolicyError, match="start with 'provider'"):
        Schema(("provider",))
    with pytest.raises(PolicyError, match="lower_snake_case"):
        Schema(("provider", "BadName"))
    with pytest.raises(PolicyError, match="repeat"):
        Schema(("provider", "role"), ("role",))


def test_load_policy_and_multi_instance_assembly(tmp_path):
    path = tmp_path / "naming.toml"
    path.write_text(SAMPLE_TOML, encoding="utf-8")
    policy = load_policy(str(path))

    assert policy.separator == "__"
    assert policy.case == "upper"
    assert policy.project_map() == {"github.com/acme/search": "SEMANTIC_SEARCH"}
    assert policy.instance_map("databricks") == {
        "adb-111.1.azuredatabricks.net": "A",
        "adb-222.2.azuredatabricks.net": "B",
    }
    assert policy.instance_map("unknown") == {}
    assert provider_segment(policy, "azure-openai") == "AZURE_OPENAI"
    assert provider_segment(policy, "stripe-live") == "STRIPE_LIVE"
    assert provider_id_for_segment(policy, "PINECONE") == "pinecone"
    assert provider_id_for_segment(policy, "UNKNOWN") is None

    dbx_schema = schema_for(policy, "databricks")
    assert dbx_schema.segments == ("provider", "workspace", "project", "role")
    assert (
        assemble(
            policy,
            dbx_schema,
            {"provider": "databricks", "workspace": "A", "project": "etl", "role": "admin"},
        )
        == "DATABRICKS__A__ETL__ADMIN"
    )
    assert (
        assemble(
            policy,
            dbx_schema,
            {
                "provider": "databricks",
                "workspace": "B",
                "project": "etl",
                "role": "admin",
                "sub_category": "nightly",
            },
        )
        == "DATABRICKS__B__ETL__ADMIN__NIGHTLY"
    )

    pc_schema = schema_for(policy, "pinecone")
    assert (
        assemble(
            policy,
            pc_schema,
            {"provider": "pinecone", "project": "semantic-search", "role": "ProjectEditor"},
        )
        == "PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR"
    )

    # Fallback to default schema
    assert schema_for(policy, "openai") == policy.default_schema
    # KeyRule lookup prefers repo-qualified key over bare key
    rule = policy.key_rule("app", "DBX_TOKEN")
    assert rule is not None and rule.provider == "databricks" and rule.as_dict()["workspace"] == "A"
    bare = policy.key_rule("other", "VECTOR_STORE_PC")
    assert bare is not None and bare.as_dict()["role"] == "ProjectEditor"
    assert policy.key_rule("other", "MISSING") is None


def test_schema_lookup_by_canonical_segment_and_reverse_lookup_from_schemas():
    toml = """\
[naming]
[naming.schemas.custom_svc]
segments = ["provider", "region", "role"]
"""
    policy = load_policy_bytes(toml.encode("utf-8"))
    assert provider_id_for_segment(policy, "CUSTOM_SVC") == "custom_svc"
    assert schema_for(policy, "custom-svc").segments == ("provider", "region", "role")


def test_assemble_rejects_overlong_name():
    policy = load_policy_bytes(b"[naming]\n")
    long_val = "A" * 60
    with pytest.raises(PolicyError, match="exceeds 128"):
        assemble(
            policy,
            policy.default_schema,
            {"provider": long_val, "instance": long_val, "role": long_val},
        )


def test_load_policy_errors(tmp_path):
    with pytest.raises(PolicyError, match="cannot read"):
        load_policy(str(tmp_path / "missing.toml"))

    big = tmp_path / "big.toml"
    big.write_bytes(b"a" * (MAX_POLICY_BYTES + 1))
    with pytest.raises(PolicyError, match="too large"):
        load_policy(str(big))
    with pytest.raises(PolicyError, match="too large"):
        load_policy_bytes(b"a" * (MAX_POLICY_BYTES + 1))

    bad_cases = [
        (b"[naming\n", "cannot parse"),
        (b"[other]\nx = 1\n", "only a \\[naming\\]"),
        (b"[naming]\nunknown = 1\n", "unknown key"),
        (b'[naming]\nseparator = "-"\n', "separator"),
        (b'[naming]\ncase = "lower"\n', "case"),
        (b"[naming]\nsegments = 123\n", "list of strings"),
        (b"[naming]\nproviders = 123\n", "providers"),
        (b"[naming]\nschemas = 123\n", "schemas"),
        (b"[naming.schemas]\nfoo = 123\n", "must be a table"),
        (b"[naming.schemas.foo]\nextra = 1\n", "unknown key"),
        (b"[naming.schemas.foo]\noptional = []\n", "must define 'segments'"),
        (b"[naming]\ninstances = 123\n", "instances"),
        (b"[naming.instances]\ndbx = 123\n", "must map hosts/ids"),
        (b"[naming]\nprojects = 123\n", "projects"),
        (b"[naming]\nkeys = 123\n", "keys"),
        (b"[naming.keys]\nX = 123\n", "map segment names"),
        (b'[naming.keys.X]\nBadField = "a"\n', "lower_snake_case"),
    ]
    for raw, pattern in bad_cases:
        with pytest.raises(PolicyError, match=pattern):
            load_policy_bytes(raw)

    assert KeyRule().as_dict() == {}


def test_a_provider_a_recipe_names_keys_after_is_known_without_being_declared():
    # `rotate plan pinecone-api-key` names a key PINECONE__... under any policy: that name is the policy's.
    bare = load_policy_bytes(b"[naming]\n")
    assert provider_id_for_segment(bare, "PINECONE") == "pinecone"
    assert provider_id_for_segment(bare, "OPENAI") == "openai"
    assert provider_id_for_segment(bare, "LANGSMITH") == "langsmith"
    assert provider_id_for_segment(bare, "DATADOG") == "datadog"
    assert provider_id_for_segment(bare, "STRIPE") is None  # no recipe names keys after it
    # Renamed by the policy, it is known by its new segment, and the old one names nothing.
    renamed = load_policy_bytes(b'[naming]\n[naming.providers]\npinecone = "PC"\n')
    assert provider_id_for_segment(renamed, "PC") == "pinecone"
    assert provider_id_for_segment(renamed, "PINECONE") is None
    # A provider the policy declares is found first, even one whose segment a recipe's would take.
    taken = load_policy_bytes(b'[naming]\n[naming.providers]\nvector-db = "PINECONE"\n')
    assert provider_id_for_segment(taken, "PINECONE") == "vector-db"
    # Under one underscore, no recipe gives a name (each refuses that separator), so none of its providers is known.
    single = load_policy_bytes(b'[naming]\nseparator = "_"\n')
    assert provider_id_for_segment(single, "OPENAI") is None
    assert provider_id_for_segment(single, "PINECONE") is None
    assert provider_id_for_segment(single, "LANGSMITH") is None
    assert provider_id_for_segment(single, "DATADOG") is None


def test_default_policy_matches_empty_naming_table():
    policy = default_policy()
    assert policy == load_policy_bytes(DEFAULT_POLICY_TOML.encode("utf-8"))
    assert policy.separator == "__"
    assert policy.default_schema == Schema(("provider", "instance", "role"), ("sub_category",))
    assert policy.raw_toml == "[naming]\n"


def test_a_key_rule_value_that_is_no_segment_is_refused_when_the_policy_is_read():
    # `role = "9lives"` was only refused by `naming check`, naming no key (keylineage#86, item 15).
    with pytest.raises(PolicyError, match=r"^\[naming\.keys\.'OLD_KEY'\] role: segment '9lives'"):
        load_policy_bytes(
            b'[naming]\n[naming.keys."OLD_KEY"]\nprovider = "openai"\nrole = "9lives"\n'
        )
