"""Contract and unit tests for the language-agnostic sink catalog (`src/keylineage/sinks.toml`)."""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest

from keylineage import sinks
from keylineage.readers import javascript, python

CATALOG = Path(__file__).resolve().parents[1] / "src" / "keylineage" / "sinks.toml"


def _raw_entries() -> list[dict]:
    return tomllib.loads(CATALOG.read_text(encoding="utf-8"))["sink"]


def test_catalog_loads_deterministically_and_covers_all_languages_and_layers() -> None:
    entries = sinks.catalog()
    assert entries
    assert entries == tuple(sorted(entries, key=lambda s: (s.language, s.symbol)))
    assert {s.language for s in entries} == sinks.LANGUAGES
    assert {s.layer for s in entries} == sinks.LAYERS
    assert {s.kind for s in entries} == sinks.KINDS
    assert {s.operation_style for s in entries} == sinks.OPERATION_STYLES


def test_each_language_symbol_pair_is_unique_in_raw_toml() -> None:
    keys = [(entry["language"], entry["symbol"]) for entry in _raw_entries()]
    assert len(keys) == len(set(keys))


def test_for_language_and_reader_tables_match_catalog() -> None:
    py_sinks = sinks.for_language("python")
    assert "pymongo.MongoClient" in py_sinks
    assert py_sinks["pymongo.MongoClient"].operation_style == "subscript-chain"
    assert py_sinks["pymongo.MongoClient"].provider == "mongodb"
    assert py_sinks["pymongo.MongoClient"].credential_positions == (0,)
    assert py_sinks["openai.OpenAI"].direct_client is True
    assert py_sinks["pymongo.MongoClient"].direct_client is False

    go_sinks = sinks.for_language("go")
    assert go_sinks["go.mongodb.org/mongo-driver/mongo.Connect"].provider == "mongodb"
    assert go_sinks["net/http.NewRequest"].layer == "stdlib-net"

    java_sinks = sinks.for_language("java")
    assert java_sinks["com.mongodb.client.MongoClients.create"].provider == "mongodb"

    rust_sinks = sinks.for_language("rust")
    assert rust_sinks["reqwest::Client::new"].layer == "stdlib-net"
    assert rust_sinks["async_openai::Client::default"].provider == "openai"

    cpp_sinks = sinks.for_language("cpp")
    assert cpp_sinks["curl_easy_init"].provider == "http"

    assert sinks.clients_for("python") == python.CLIENTS
    assert sinks.defaults_for("python") == python.DEFAULTS
    assert sinks.clients_for("javascript") == javascript.CLIENTS
    assert sinks.defaults_for("javascript") == javascript.DEFAULTS
    assert python.CLIENTS["pinecone.Pinecone"] == ("pinecone", ("api_key",), 0)
    assert "pymongo.MongoClient" not in python.CLIENTS
    assert python.DEFAULTS["openai.OpenAI"] == (
        ("OPENAI_API_KEY", ("workload_identity", "provider")),
    )
    assert javascript.CLIENTS["stripe"] == ("stripe", (), 0)
    assert "mongodb:MongoClient" not in javascript.CLIENTS
    assert javascript.DEFAULTS["@pinecone-database/pinecone:Pinecone"] == (
        ("PINECONE_API_KEY", ("*",)),
    )


def test_query_helpers_reject_unknown_language_and_return_isolated_dicts() -> None:
    for fn in (sinks.for_language, sinks.clients_for, sinks.defaults_for):
        with pytest.raises(ValueError, match="unknown sink language"):
            fn("ruby")

    first = sinks.for_language("python")
    first.clear()
    assert "openai.OpenAI" in sinks.for_language("python")

    clients = sinks.clients_for("python")
    clients.clear()
    assert "openai.OpenAI" in sinks.clients_for("python")

    defaults = sinks.defaults_for("python")
    defaults.clear()
    assert "openai.OpenAI" in sinks.defaults_for("python")


def test_load_sorts_entries_deterministically_regardless_of_input_order() -> None:
    text = """\
[[sink]]
language = "python"
symbol = "z.Client"
provider = "z"
kind = "client-ctor"
layer = "cloud-saas"

[[sink]]
language = "go"
symbol = "a.Connect"
provider = "a"
kind = "connect-call"
layer = "database-cache"
"""
    loaded = sinks.load(text)
    assert [(s.language, s.symbol) for s in loaded] == [("go", "a.Connect"), ("python", "z.Client")]


INVALID_TOML = [
    ("missing sink array", "other = 1\n", "non-empty"),
    ("empty sink array", "sink = []\n", "non-empty"),
    ("non-table sink item", 'sink = ["bad"]\n', "must be a table"),
    (
        "unknown field",
        '[[sink]]\nlanguage = "python"\nsymbol = "x.Y"\nprovider = "x"\nkind = "client-ctor"\nlayer = "cloud-saas"\nextra = 1\n',
        "unknown sink fields",
    ),
    (
        "missing required string",
        '[[sink]]\nlanguage = "python"\nsymbol = ""\nprovider = "x"\nkind = "client-ctor"\nlayer = "cloud-saas"\n',
        "symbol",
    ),
    (
        "unknown language",
        '[[sink]]\nlanguage = "ruby"\nsymbol = "x.Y"\nprovider = "x"\nkind = "client-ctor"\nlayer = "cloud-saas"\n',
        "unknown sink language",
    ),
    (
        "unknown kind",
        '[[sink]]\nlanguage = "python"\nsymbol = "x.Y"\nprovider = "x"\nkind = "magic"\nlayer = "cloud-saas"\n',
        "unknown sink kind",
    ),
    (
        "unknown layer",
        '[[sink]]\nlanguage = "python"\nsymbol = "x.Y"\nprovider = "x"\nkind = "client-ctor"\nlayer = "other"\n',
        "unknown sink layer",
    ),
    (
        "unknown operation_style",
        '[[sink]]\nlanguage = "python"\nsymbol = "x.Y"\nprovider = "x"\nkind = "client-ctor"\nlayer = "cloud-saas"\noperation_style = "weird"\n',
        "unknown sink operation_style",
    ),
    (
        "non-bool direct_client",
        '[[sink]]\nlanguage = "python"\nsymbol = "x.Y"\nprovider = "x"\nkind = "client-ctor"\nlayer = "cloud-saas"\ndirect_client = "yes"\n',
        "direct_client",
    ),
    (
        "bad credential_params",
        '[[sink]]\nlanguage = "python"\nsymbol = "x.Y"\nprovider = "x"\nkind = "client-ctor"\nlayer = "cloud-saas"\ncredential_params = [""]\n',
        "credential_params",
    ),
    (
        "bool in credential_positions",
        '[[sink]]\nlanguage = "python"\nsymbol = "x.Y"\nprovider = "x"\nkind = "client-ctor"\nlayer = "cloud-saas"\ncredential_positions = [true]\n',
        "credential_positions",
    ),
    (
        "negative credential_positions",
        '[[sink]]\nlanguage = "python"\nsymbol = "x.Y"\nprovider = "x"\nkind = "client-ctor"\nlayer = "cloud-saas"\ncredential_positions = [-1]\n',
        "credential_positions",
    ),
    (
        "non-list defaults",
        '[[sink]]\nlanguage = "python"\nsymbol = "x.Y"\nprovider = "x"\nkind = "client-ctor"\nlayer = "cloud-saas"\ndefaults = "KEY"\n',
        "defaults",
    ),
    (
        "invalid default entry keys",
        '[[sink]]\nlanguage = "python"\nsymbol = "x.Y"\nprovider = "x"\nkind = "client-ctor"\nlayer = "cloud-saas"\ndefaults = [{ env = "KEY", bad = 1 }]\n',
        "default entry",
    ),
    (
        "duplicate language and symbol",
        (
            '[[sink]]\nlanguage = "python"\nsymbol = "x.Y"\nprovider = "x"\nkind = "client-ctor"\nlayer = "cloud-saas"\n'
            '[[sink]]\nlanguage = "python"\nsymbol = "x.Y"\nprovider = "x"\nkind = "client-ctor"\nlayer = "cloud-saas"\n'
        ),
        "duplicate sink entry",
    ),
    (
        "invalid provider slug",
        '[[sink]]\nlanguage = "python"\nsymbol = "x.Y"\nprovider = "Bad:Provider"\nkind = "client-ctor"\nlayer = "cloud-saas"\n',
        "invalid sink provider slug",
    ),
    (
        "duplicate credential_params",
        '[[sink]]\nlanguage = "python"\nsymbol = "x.Y"\nprovider = "x"\nkind = "client-ctor"\nlayer = "cloud-saas"\ncredential_params = ["api_key", "api_key"]\n',
        "must not contain duplicates",
    ),
    (
        "duplicate credential_positions",
        '[[sink]]\nlanguage = "python"\nsymbol = "x.Y"\nprovider = "x"\nkind = "client-ctor"\nlayer = "cloud-saas"\ncredential_positions = [0, 0]\n',
        "must not contain duplicates",
    ),
    (
        "direct_client with multiple positional indices",
        '[[sink]]\nlanguage = "python"\nsymbol = "x.Y"\nprovider = "x"\nkind = "client-ctor"\nlayer = "cloud-saas"\ncredential_positions = [0, 1]\ndirect_client = true\n',
        "at most one positional index",
    ),
    (
        "invalid default env name",
        '[[sink]]\nlanguage = "python"\nsymbol = "x.Y"\nprovider = "x"\nkind = "client-ctor"\nlayer = "cloud-saas"\ndefaults = [{ env = "BAD:ENV" }]\n',
        "invalid sink default env name",
    ),
    (
        "duplicate default env name",
        '[[sink]]\nlanguage = "python"\nsymbol = "x.Y"\nprovider = "x"\nkind = "client-ctor"\nlayer = "cloud-saas"\ndefaults = [{ env = "API_KEY" }, { env = "API_KEY" }]\n',
        "duplicate sink default env",
    ),
]


@pytest.mark.parametrize(("what", "text", "match"), INVALID_TOML, ids=[c[0] for c in INVALID_TOML])
def test_load_rejects_invalid_sink_definitions(what: str, text: str, match: str) -> None:
    with pytest.raises(ValueError, match=match):
        sinks.load(text)
