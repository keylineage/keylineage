"""Rust and Go: where code reads an environment variable, and a function of the repository that reads for its caller."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import edges, write_tree

from keylineage.model import Facts
from keylineage.readers import go, rust
from keylineage.readers.rust import crate_dir
from keylineage.scan import scan, to_json


def scanned(tmp_path: Path, files: dict[str, str]) -> dict:
    return scan(write_tree(tmp_path, files))


def reads(document: dict, reader: str) -> list[tuple[str, int, dict]]:
    return sorted(
        (e["dst"].removeprefix("env:.:"), ev["line"], e["attrs"])
        for e in edges(document, "reads")
        for ev in e["evidence"]
        if ev["reader"] == reader
    )


def unresolved(document: dict) -> list[tuple[str, int, str]]:
    return [(u["file"], u["line"], u["text"]) for u in document["unresolved"]]


# --- Rust -----------------------------------------------------------------------------------------

RUST = """
use std::env;
use std::env::var as get;
use std::{env::var_os, io};

const KEY_NAME: &str = "FROM_A_CONST";
static TWICE: &str = "A";
static TWICE: &str = "B";

fn main() {
    let a = std::env::var("FULL_PATH");
    let b = env::var("THROUGH_USE");
    let c = get("THROUGH_ALIAS");
    let d = var_os("FROM_A_LIST");
    let e = ::std::env::var("LEADING_COLONS");
    let f = dotenvy::var("DOTENVY");
    let g = std::env::var(KEY_NAME);
    let h = std::env::var(computed);
    let i = std::env::var(TWICE);
    let j = std::env::var("not a name");
    let k = std::env::var(r"RAW");
    let l = std::env::var("ESCAPED\\n");
    assert_eq!(std::env::var("IN_A_MACRO").ok(), None);
    let m = env!("BUILD_TIME");
    let n = option_env!("MAYBE_AT_BUILD");
    let o = env!("CARGO_MANIFEST_DIR");
    let p = std::env!("OUT_DIR");
    let q = env!(concat!("A", "B"));
    other::thing("NOT_A_READ");
    // std::env::var("IN_A_COMMENT")
    let r = "std::env::var(\\"IN_A_STRING\\")";
}
"""


def test_rust_reads_each_way_a_name_is_read_and_says_which_are_read_at_build_time(tmp_path):
    document = scanned(tmp_path, {"src/main.rs": RUST})

    assert reads(document, "rust.env-read") == [
        ("BUILD_TIME", 23, {"when": "build"}),
        ("DOTENVY", 15, {}),
        ("FROM_A_CONST", 16, {}),
        ("FROM_A_LIST", 13, {}),
        ("FULL_PATH", 10, {}),
        ("IN_A_MACRO", 22, {"inside": "macro"}),
        ("LEADING_COLONS", 14, {}),
        ("MAYBE_AT_BUILD", 24, {"when": "build"}),
        ("RAW", 20, {}),
        ("THROUGH_ALIAS", 12, {}),
        ("THROUGH_USE", 11, {}),
    ]
    # Cargo's own names are left out; a name that is not written out, or not a name, is unresolved.
    assert unresolved(document) == [
        ("src/main.rs", 17, "std::env::var(...)"),
        ("src/main.rs", 18, "std::env::var(...)"),
        ("src/main.rs", 19, "std::env::var(...)"),
        ("src/main.rs", 21, "std::env::var(...)"),
        ("src/main.rs", 27, "env!(...)"),
    ]


WRAPPER = """
pub fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

pub fn not_a_reader(name: &str) -> Option<String> {
    std::env::var("FIXED").ok()
}

fn private(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

pub fn two(name: &str, other: &str) -> Option<String> {
    std::env::var(name).ok()
}

pub mod nested {
    pub fn get(key: &str) -> Option<std::ffi::OsString> {
        std::env::var_os(key)
    }
}
"""
CALLER = """
const SECRET: &str = "FROM_CONST_KEY";

fn main() {
    let a = my_core::env::var("WRAPPED_KEY");
    let b = my_core::env::not_a_reader("NOT_READ");
    let c = my_core::env::private("NOT_PUBLIC");
    let d = my_core::env::two("NOT_ONE_PARAMETER");
    let e = my_core::env::nested::get("NESTED_KEY");
    let f = my_core::env::var(SECRET);
    let g = my_core::env::var(computed);
    let h = other_crate::env::var("ANOTHER_CRATE");
    assert!(my_core::env::var("WRAPPED_IN_A_MACRO").is_some());
}
"""


def test_a_public_function_of_the_repository_that_reads_its_parameter_reads_what_its_callers_name(
    tmp_path,
):
    files = {
        "core/Cargo.toml": '[package]\nname = "my-core"\nversion = "0.1.0"\n',
        "core/src/env.rs": WRAPPER,
        "app/Cargo.toml": '[package]\nname = "app"\n',
        "app/src/main.rs": CALLER,
        "app/tests/it.rs": 'fn t() { let k = my_core::env::var("FROM_A_TEST"); }\n',
        "app/src/bin/tool-x.rs": 'fn main() { let k = crate::env::var("NOT_THIS_CRATE"); let j = my_core::env::var("FROM_A_BINARY"); }\n',
    }
    document = scanned(tmp_path, files)

    found = {
        (name, attrs.get("through", "")) for name, _, attrs in reads(document, "rust.env-read")
    }
    assert found == {
        ("WRAPPED_KEY", "my_core::env::var"), ("NESTED_KEY", "my_core::env::nested::get"), ("FROM_CONST_KEY", "my_core::env::var"),
        ("WRAPPED_IN_A_MACRO", "my_core::env::var"), ("FROM_A_TEST", "my_core::env::var"), ("FROM_A_BINARY", "my_core::env::var"),
        ("FIXED", ""),  # what the function that is no reader reads itself
    }  # fmt: skip
    assert ("app/src/main.rs", 10, "my_core::env::var(...)") in unresolved(document)
    # The wrapper's own read of its parameter is computed, and says so.
    assert ("core/src/env.rs", 2, "std::env::var(...)") in unresolved(document)


def test_a_literal_given_to_a_wrapper_that_is_no_name_is_never_quoted(tmp_path):
    # It may be a value (the review of 2026-11-29): the call is listed as computed, without it.
    caller = 'fn main() {\n    let a = my_core::env::var("sk-live-PLANTED");\n    let b = format!("{}", my_core::env::var("sk-PLANTED-in-a-macro"));\n}\n'
    files = {
        "core/Cargo.toml": '[package]\nname = "my-core"\nversion = "0.1.0"\n',
        "core/src/env.rs": WRAPPER,
        "app/Cargo.toml": '[package]\nname = "app"\n',
        "app/src/main.rs": caller,
    }
    document = scanned(tmp_path, files)
    assert {
        ("app/src/main.rs", 2, "my_core::env::var(...)"),
        ("app/src/main.rs", 3, "my_core::env::var(...)"),
    } <= set(unresolved(document))
    assert "PLANTED" not in json.dumps(document)


def test_crate_paths_are_resolved_through_the_crates_own_name(tmp_path):
    files = {
        "core/Cargo.toml": '[package]\nname = "pkg-name"\n[lib]\nname = "libname"\n',
        "core/src/lib.rs": 'pub mod env;\npub fn read() { let k = crate::env::var("THROUGH_CRATE"); }\n',
        "core/src/env.rs": WRAPPER,
        "other/Cargo.toml": "not [valid toml",
        "other/src/lib.rs": 'pub fn x() { let k = libname::env::var("BY_LIB_NAME"); let j = pkg_name::env::var("NOT_THE_LIB_NAME"); }\n',
    }
    document = scanned(tmp_path, files)
    assert {name for name, _, _ in reads(document, "rust.env-read")} == {
        "THROUGH_CRATE",
        "BY_LIB_NAME",
        "FIXED",
    }


@pytest.mark.parametrize(
    ("rel", "placed"),
    [
        ("a/src/env.rs", ("a", "env")), ("a/src/lib.rs", ("a", "")), ("a/src/x/mod.rs", ("a", "x")), ("src/main.rs", (".", "")),
        ("a/src/bin/tool.rs", ("a", None)), ("a/tests/it.rs", ("a", None)), ("a/benches/b.rs", ("a", None)), ("tests/t.rs", (".", None)),
        ("a/src/bad-name.rs", ("a", None)), ("script.rs", ("", None)), ("a/examples/src/x.rs", ("a/examples", "x")),
    ],
)  # fmt: skip
def test_a_files_crate_and_module_are_told_from_where_it_lies(rel, placed):
    assert crate_dir(rel) == placed


def test_a_broken_rust_file_is_noted_and_read_where_it_recovered(tmp_path):
    document = scanned(
        tmp_path, {"src/main.rs": 'fn main() { let a = std::env::var("KEPT");\nfn broken( {\n'}
    )
    assert [n["kind"] for n in document["notes"]] == ["rust-partly-parsed"]


def test_a_thread_that_cannot_start_is_noted_and_ends_nothing(monkeypatch):
    monkeypatch.setattr(rust, "_on_own_stack", lambda size, work: False)
    monkeypatch.setattr(go, "_on_own_stack", lambda size, work: False)
    facts = Facts()
    rust.read("a.rs", "fn main() {}", ".", facts)
    go.read("a.go", "package main", ".", facts)
    assert sorted(n.kind for n in facts.notes) == ["go-not-parsed", "rust-not-parsed"]


def test_a_cargo_manifest_without_a_plain_name_names_no_crate():
    facts = Facts()
    for text in (
        '[package]\nname = "has space"\n',
        "[workspace]\nmembers = []\n",
        '[lib]\nname = 3\n[package]\nname = "fallback"\n',
        "x = [",
        "[package]\nname = 3\n",
    ):
        rust.cargo("c/Cargo.toml", text, facts)
    assert facts.crates == {"c": "fallback"}


# --- Go -------------------------------------------------------------------------------------------

GO = """
package main

import (
	"fmt"
	myos "os"
	"syscall"
)

import . "os"

const KeyName = "FROM_A_CONST"
const (
	Twice = "A"
	Twice = "B"
	One, Two = "FIRST", "SECOND"
)

func main() {
	a := myos.Getenv("THROUGH_ALIAS")
	b, ok := myos.LookupEnv("LOOKED_UP")
	c := syscall.Getenv("SYSCALL")
	d := Getenv("DOT_IMPORT")
	e := myos.Getenv(KeyName)
	f := myos.Getenv(computed)
	g := myos.Getenv(`RAW`)
	h := myos.Getenv("ESCAPED\\n")
	i := myos.Getenv(Twice)
	j := myos.Getenv(Two)
	k := other.Getenv("NOT_OS")
	l := fmt.Sprintf("os.Getenv(\\"IN_A_STRING\\")")
	// os.Getenv("IN_A_COMMENT")
}
"""


def test_go_reads_each_way_a_name_is_read(tmp_path):
    document = scanned(tmp_path, {"main.go": GO})

    assert reads(document, "go.env-read") == [
        ("DOT_IMPORT", 22, {}), ("FROM_A_CONST", 23, {}), ("LOOKED_UP", 20, {}), ("RAW", 25, {}), ("SECOND", 28, {}), ("SYSCALL", 21, {}), ("THROUGH_ALIAS", 19, {}),
    ]  # fmt: skip
    assert unresolved(document) == [
        ("main.go", 24, "os.Getenv(...)"),
        ("main.go", 26, "os.Getenv(...)"),
        ("main.go", 27, "os.Getenv(...)"),
    ]


def test_a_broken_go_file_is_noted_and_read_where_it_recovered(tmp_path):
    document = scanned(
        tmp_path,
        {
            "main.go": 'package main\nimport "os"\nfunc main() { a := os.Getenv("KEPT") }\nfunc broken( {\n'
        },
    )
    assert [n["kind"] for n in document["notes"]] == ["go-partly-parsed"]
    assert [name for name, _, _ in reads(document, "go.env-read")] == ["KEPT"]


# --- What both add to the audit -------------------------------------------------------------------


def test_a_name_bound_for_rust_or_go_code_is_compared_with_that_code(tmp_path):
    job = '{"env": {\n  "RUST_KEY": "{{secrets/s/rust}}",\n  "GO_KEY": "{{secrets/s/go}}",\n  "DEAD_KEY": "{{secrets/s/dead}}"\n}}\n'
    document = scanned(
        tmp_path,
        {
            "job.json": job,
            "src/main.rs": 'fn main() { let k = std::env::var("RUST_KEY"); }\n',
            "cmd/main.go": 'package main\nimport "os"\nfunc main() { k := os.Getenv("GO_KEY") }\n',
        },
    )

    assert sorted((e["src"], e["dst"]) for e in edges(document, "bound-to")) == [
        ("env:.:GO_KEY", "databricks:s/go"),
        ("env:.:RUST_KEY", "databricks:s/rust"),
    ]
    assert [(g["kind"], g["name"]) for g in document["gaps"] if g["kind"].startswith("bound-")] == [
        ("bound-not-named", "DEAD_KEY")
    ]


def test_rust_uses_of_every_shape_and_calls_that_are_no_reads(tmp_path):
    deep = "(" * 300 + 'std::env::var("TOO_DEEP")' + ")" * 300
    code = (
        "use std::env::{self as e, var_os};\nuse {std::env::var as braced};\nuse std::{env::{self}};\nuse std::collections::*;\n"
        'fn main() {\n    let a = e::var("SELF_ALIAS");\n    let b = braced("BRACED");\n    let c = my::f();\n    let s = env::var("SELF");\n'
        '    println!("no call in here");\n    assert!(std::env::var("not a name").is_ok());\n    assert!(local("NOT_A_PATH"));\n'
        f'    let d = {deep};\n    let e = std::env::var("BROKEN";\n}}\n'
    )
    document = scanned(tmp_path, {"src/main.rs": code})
    assert {name for name, _, _ in reads(document, "rust.env-read")} == {
        "SELF_ALIAS",
        "BRACED",
        "SELF",
    }
    assert any(
        n["kind"] == "rust-partly-parsed" and "nested deeper" in n["detail"]
        for n in document["notes"]
    )


def test_go_calls_with_no_name_an_import_list_with_a_comment_and_deep_nesting(tmp_path):
    deep = "(" * 300 + 'os.Getenv("TOO_DEEP")' + ")" * 300
    code = f'package main\nimport (\n\t// the standard one\n\t"os"\n\t"o\\x73"\n)\nfunc main() {{\n\ta := os.Getenv()\n\tb := {deep}\n}}\n'
    document = scanned(tmp_path, {"main.go": code})
    assert reads(document, "go.env-read") == [] and [u["line"] for u in document["unresolved"]] == [
        8
    ]
    assert [(n["kind"], n["file"]) for n in document["notes"]] == [("go-partly-parsed", "main.go")]


# --- A Rust client's key --------------------------------------------------------------------------

CLIENTS = """
use async_openai::{config::{AzureConfig, OpenAIConfig}, Client};

const NAME: &str = "FROM_CONST";

fn main() -> Result<(), std::env::VarError> {
    let a = Client::new();
    let b = async_openai::Client::default();
    let c = Client::with_config(OpenAIConfig::new().with_api_key(std::env::var("GIVEN_DIRECTLY").unwrap()));
    let key = std::env::var("THROUGH_LET")?;
    let d = OpenAIConfig::new().with_api_key(&key);
    let e = OpenAIConfig::new().with_api_key(std::env::var(NAME).expect("set"));
    let f = OpenAIConfig::default().with_api_key("PLANTED-LITERAL");
    let g = OpenAIConfig::new().with_api_key(load());
    let twice = std::env::var("A")?;
    let twice = std::env::var("B")?;
    let h = OpenAIConfig::new().with_api_key(twice);
    let i = AzureConfig::new();
    let j = OpenAIConfig::new().with_org_id("org");
    let k = OpenAIConfig::new().with_api_key(key.to_uppercase());
    let l = OpenAIConfig::new().with_api_key(key.clone().clone().clone().clone().clone().clone().clone());
    let m = OpenAIConfig::new().with_api_key(format!("{key}"));
    Ok(())
}
"""


def test_an_async_openai_client_reads_its_default_or_sends_the_key_it_is_given(tmp_path):

    document = scanned(tmp_path, {"src/main.rs": CLIENTS})
    sent = sorted(
        (e["src"].removeprefix("env:.:"), e["dst"], e["attrs"]["through"], e["evidence"][0]["line"])
        for e in edges(document, "sent-to")
    )

    assert sent == [
        ("FROM_CONST", "provider:openai", "OpenAIConfig::new().with_api_key", 11),
        ("GIVEN_DIRECTLY", "provider:openai", "OpenAIConfig::new().with_api_key", 8),
        ("OPENAI_API_KEY", "provider:azure-openai", "AzureConfig::new() by its own default", 17),
        ("OPENAI_API_KEY", "provider:openai", "Client::default() by its own default", 7),
        ("OPENAI_API_KEY", "provider:openai", "Client::new() by its own default", 6),
        ("OPENAI_API_KEY", "provider:openai", "OpenAIConfig::new() by its own default", 18),
        ("THROUGH_LET", "provider:openai", "OpenAIConfig::new().with_api_key", 10),
    ]
    assert [(e["dst"], e["evidence"][0]["text"]) for e in edges(document, "value-in-code")] == [
        ("provider:openai", "OpenAIConfig::default().with_api_key(<a literal>)")
    ]
    assert [(u["line"], u["text"]) for u in document["unresolved"] if u["reader"] == "rust.key-sent"] == [
        (13, "OpenAIConfig::new().with_api_key(...)"), (16, "OpenAIConfig::new().with_api_key(...)"),
        (19, "OpenAIConfig::new().with_api_key(...)"), (20, "OpenAIConfig::new().with_api_key(...)"), (21, "OpenAIConfig::new().with_api_key(...)"),
    ]  # fmt: skip
    assert "PLANTED" not in to_json(document)


def test_go_constant_shadowed_by_parameter_or_local_is_unresolved(tmp_path):
    code = """package main
import "os"

const envKey = "DEFAULT_TOKEN"

func direct() string { return os.Getenv(envKey) }
func get(envKey string) string { return os.Getenv(envKey) }
func other() string {
    var envKey string = compute()
    return os.Getenv(envKey)
}
func withBlock(ch chan string, x any) string {
    if envKey := compute(); envKey != "" {
        return os.Getenv(envKey)
    }
    for envKey := 0; envKey < 1; envKey++ {
        _ = os.Getenv(envKey)
    }
    for range ch {
    }
    select {
    case envKey := <-ch:
        return os.Getenv(envKey)
    case <-ch:
    }
    switch envKey := x.(type) {
    case string:
        return os.Getenv(envKey)
    }
    return os.Getenv(envKey)
}
func compute() string { return "X" }
"""
    document = scanned(tmp_path, {"main.go": code})
    assert reads(document, "go.env-read") == [
        ("DEFAULT_TOKEN", 6, {}),
        ("DEFAULT_TOKEN", 30, {}),
    ]
    assert unresolved(document) == [
        ("main.go", 7, "os.Getenv(...)"),
        ("main.go", 10, "os.Getenv(...)"),
        ("main.go", 14, "os.Getenv(...)"),
        ("main.go", 17, "os.Getenv(...)"),
        ("main.go", 23, "os.Getenv(...)"),
        ("main.go", 28, "os.Getenv(...)"),
    ]


def test_rust_nested_env_macro_and_function_local_use(tmp_path):
    code = """
fn main() {
    use std::env::var;
    let a = var("LOCAL_USE_KEY");
    let b = format!("prefix:{}", env!("FORMAT_ENV_KEY"));
    let bad = format!("prefix:{}", env!("not-an-env-name"));
    let cargo = format!("pkg:{}", env!("CARGO_PKG_NAME"));
    let c = concat!("x=", option_env!("CONCAT_OPTION_KEY"));
}

fn other() {
    let d = var("NOT_STD_ENV_VAR");
}
"""
    document = scanned(tmp_path, {"src/main.rs": code})
    assert reads(document, "rust.env-read") == [
        ("CONCAT_OPTION_KEY", 7, {"inside": "macro", "when": "build"}),
        ("FORMAT_ENV_KEY", 4, {"inside": "macro", "when": "build"}),
        ("LOCAL_USE_KEY", 3, {}),
    ]
