"""JavaScript and TypeScript code: where a secret is read, where the key then goes, and which route does it."""

from __future__ import annotations

import json
import os
import random
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from conftest import edges, node_ids, write_tree
from test_invariants import SNIPPETS, check, mutate

from keylineage.model import Facts
from keylineage.readers import javascript
from keylineage.readers.javascript import CLIENTS, FETCH, HTTP_LIBS, ROUTE_MAKERS, next_path
from keylineage.scan import scan, to_json


def scanned(tmp_path: Path, code: str, name: str = "app.js", **others: str) -> dict:
    return scan(write_tree(tmp_path, {name: code, **others}))


def reads(document: dict) -> list[tuple[str, int]]:
    return sorted(
        (e["dst"], ev["line"])
        for e in edges(document, "reads")
        if e["src"].startswith("file:")
        for ev in e["evidence"]
    )


def sent(document: dict) -> list[tuple[str, str]]:
    return sorted((e["src"], e["dst"]) for e in edges(document, "sent-to"))


def unresolved(document: dict) -> list[tuple[int, str, str]]:
    return [(u["line"], u["reader"], u["text"]) for u in document["unresolved"]]


def served(document: dict) -> list[tuple[str, str, str, str]]:
    """What each route reads and calls: (route, kind, target, how)."""
    return sorted(
        (e["src"], e["kind"], e["dst"], e["attrs"].get("how", ""))
        for e in document["edges"]
        if e["src"].startswith("route:")
    )


KEY = "env:.:API_KEY"

# --- Reads of the environment ------------------------------------------------------------------------------

ENV_READS = [
    "const x = process.env.API_KEY;",
    'const x = process.env["API_KEY"];',
    "const x = process.env['API_KEY'];",
    "const x = process.env[`API_KEY`];",
    "const x = process?.env?.API_KEY;",
    "const { API_KEY } = process.env;",
    "const { API_KEY: key } = process.env;",
    'const { API_KEY = "" } = process.env;',
    'const { API_KEY: key = "" } = process.env;',
    'const { "API_KEY": key } = process.env;',
    "const { OTHER, ...rest } = {}; const { API_KEY, ...more } = process.env;",
    "var { API_KEY } = process.env;",
    "const env = process.env; const x = env.API_KEY;",
    "const { env } = process; const x = env.API_KEY;",
    "const x = (process.env).API_KEY;",
    "const x = import.meta.env.API_KEY;",
    "const x = Bun.env.API_KEY;",
    'const x = Deno.env.get("API_KEY");',
    'import process from "node:process"; const x = process.env.API_KEY;',
    'import { env } from "node:process"; const x = env.API_KEY;',
    'import { env as e } from "process"; const x = e["API_KEY"];',
    'const { env } = require("node:process"); const x = env.API_KEY;',
    "function f() { return process.env.API_KEY; }",
    "const f = () => process.env.API_KEY;",
    "class C { key = process.env.API_KEY; }",
    "class C { m() { return process.env.API_KEY; } }",
    "const x = [process.env.API_KEY].map((k) => k);",
    "async function f() { await g(process.env.API_KEY); }",
    "export default { key: process.env.API_KEY };",
    "if (!process.env.API_KEY) throw new Error();",
    "const x = <App k={process.env.API_KEY} />;",
]


@pytest.mark.parametrize("code", ENV_READS)
@pytest.mark.parametrize("name", ["app.js", "app.mjs", "app.cjs", "app.jsx", "app.tsx", "APP.JS"])
def test_every_way_of_reading_the_environment_is_one_read_of_that_name(tmp_path, code, name):
    document = scanned(tmp_path, code + "\n", name)
    assert [target for target, _ in reads(document)] == [KEY], document["unresolved"]
    assert [e["evidence"][0]["reader"] for e in edges(document, "reads")] == ["javascript.env-read"]
    assert document["unresolved"] == []


@pytest.mark.parametrize(
    "code",
    [
        "const x = process.env.API_KEY!;",
        "const x = process.env.API_KEY as string;",
        "const x: string = process.env.API_KEY ?? '';",
        "const x = (process.env.API_KEY satisfies string);",
        "const x = <string>process.env.API_KEY;",
        "const x = process.env!.API_KEY;",
        "const x = (process.env as Record<string, string>).API_KEY;",
        "const x = (process.env as Record<string, string>)['API_KEY'];",
        "function f(a: string = process.env.API_KEY!): void {}",
        "class C { private readonly key: string = process.env.API_KEY!; }",
        "enum E { A } const x = process.env.API_KEY;",
        "namespace N { export const x = process.env.API_KEY; }",
        "declare const y: string; const x = process.env.API_KEY;",
        "const x = Deno.env.get('API_KEY')!;",
    ],
)
@pytest.mark.parametrize("name", ["app.ts", "app.mts", "app.cts"])
def test_typescript_reads_the_environment_through_its_own_syntax(tmp_path, code, name):
    document = scanned(tmp_path, code + "\n", name)
    assert [target for target, _ in reads(document)] == [KEY]
    assert document["unresolved"] == [] and document["notes"] == []


def test_a_read_says_where_it_is_and_how_it_is_written(tmp_path):
    document = scanned(
        tmp_path,
        """
        // a comment first
        const a = process.env.FIRST;
        const { SECOND,
                THIRD: third } = process.env;
        const b = import.meta.env.VITE_FOURTH, c = Deno.env.get("FIFTH"), d = Bun.env["SIXTH"];
        """,
    )
    found = sorted(
        (e["dst"], ev["line"], ev["text"]) for e in edges(document, "reads") for ev in e["evidence"]
    )
    assert found == [
        ("env:.:FIFTH", 5, "Deno.env.get(FIFTH)"),
        ("env:.:FIRST", 2, "process.env.FIRST"),
        ("env:.:SECOND", 3, "process.env.SECOND"),
        ("env:.:SIXTH", 5, "Bun.env.SIXTH"),
        ("env:.:THIRD", 4, "process.env.THIRD"),
        ("env:.:VITE_FOURTH", 5, "import.meta.env.VITE_FOURTH"),
    ]
    assert node_ids(document, "env") == [
        "env:.:FIFTH",
        "env:.:FIRST",
        "env:.:SECOND",
        "env:.:SIXTH",
        "env:.:THIRD",
        "env:.:VITE_FOURTH",
    ]


@pytest.mark.parametrize(
    ("code", "text"),
    [
        ("const x = process.env[name];", "process.env[...]"),
        ("const x = process.env[`${prefix}_KEY`];", "process.env[...]"),
        ('const x = process.env["a" + b];', "process.env[...]"),
        ('const x = process.env["NOT-A-NAME"];', "process.env[...]"),
        ('const x = process.env["A\\u0042"];', "process.env[...]"),
        ("const x = process.env.$weird;", "process.env[...]"),
        ("const x = import.meta.env[name];", "import.meta.env[...]"),
        ("const x = Deno.env.get(name);", "Deno.env.get(...)"),
        ("const x = Deno.env.get();", "Deno.env.get(...)"),
        ('const x = Deno.env.get("not a name");', "Deno.env.get(...)"),
        ("const { [name]: x } = process.env;", "process.env[...]"),
        ('const { "NOT-A-NAME": x } = process.env;', "process.env[...]"),
    ],
)
def test_a_name_that_is_not_written_out_is_unresolved_and_reads_nothing(tmp_path, code, text):
    document = scanned(tmp_path, code + "\n")
    assert unresolved(document) == [(1, "javascript.env-read", text)]
    assert document["unresolved"][0]["reason"] == "the name is computed"
    assert reads(document) == []


@pytest.mark.parametrize(
    "code",
    [
        "const x = process.env;",
        "const x = process.environment.API_KEY;",
        "const x = other.env.API_KEY;",
        "const x = env.API_KEY;",
        "const x = process.env.API_KEY.length.API_KEY;".replace(
            "process.env.API_KEY", "config.env.API_KEY"
        ),
        "process.env.API_KEY = 'x';",
        'process.env["API_KEY"] = value;',
        "function f(process) { return process.env.API_KEY; }",
        "const process = { env: {} }; const x = process.env.API_KEY;",
        "let process; process = a; process = b; const x = process.env.API_KEY;",
        "import process from './fake'; const x = process.env.API_KEY;",
        "const env = {}; const x = env.API_KEY;",
        "function f(env) { return env.API_KEY; }",
        'const x = "process.env.API_KEY";',
        "// process.env.API_KEY",
        "const x = `process.env.API_KEY`;",
        "const x = /process.env.API_KEY/;",
        "const x = Deno.env.set('API_KEY', v);",
        "const x = Deno.environment.get('API_KEY');",
        "const x = import.meta.url;",
        "const x = new.target.env.API_KEY;",
        "const { API_KEY } = config;",
        "const { API_KEY } = process;",
        "const [API_KEY] = process.env;",
        "const x = require('node:process');",
        "function require() {} const { env } = require('node:process'); const x = env.API_KEY;",
        "interface ProcessEnv { API_KEY: string }",
        "type T = typeof process.env.API_KEY;",
    ],
)
def test_what_only_looks_like_a_read_of_the_environment_is_not_one(tmp_path, code):
    document = scanned(tmp_path, code + "\n", "app.ts")
    assert reads(document) == []
    assert node_ids(document, "env") == []
    assert document["unresolved"] == []


def test_a_name_is_looked_up_outwards_through_the_functions_around_it(tmp_path):
    document = scanned(
        tmp_path,
        """
        const env = process.env;
        function outer() {
          const inner = () => {
            return function deepest() { return env.FOUND; };
          };
          function shadowed(env) { return env.NOT_THIS; }
          { const env = other; }
        }
        """,
    )
    # The block inside `outer` binds `env` there, so inside `outer` it is no longer the module's:
    # blocks are not told apart from the function they are in.
    assert reads(document) == []
    document = scanned(
        tmp_path,
        """
        const env = process.env;
        function outer() {
          const inner = () => {
            return function deepest() { return env.FOUND; };
          };
          function shadowed(env) { return env.NOT_THIS; }
        }
        """,
    )
    assert reads(document) == [("env:.:FOUND", 4)]


def test_a_name_used_above_the_line_that_gives_it_is_still_followed(tmp_path):
    document = scanned(tmp_path, "function f() { return env.API_KEY; }\nconst env = process.env;\n")
    assert reads(document) == [(KEY, 1)]


@pytest.mark.parametrize(
    "rebinding",
    [
        "env = other;",
        "env += 1;",
        "env++;",
        "for (env of list) {}",
        "function g() { env = other; }",
        "({ env } = other);",
    ],
)
def test_a_name_given_more_than_one_thing_is_followed_to_none_of_them(tmp_path, rebinding):
    document = scanned(tmp_path, f"let env = process.env;\n{rebinding}\nconst x = env.API_KEY;\n")
    assert reads(document) == []


def test_scopes_nested_past_the_bound_are_not_resolved_and_do_not_fail(tmp_path):
    deep = (
        "const env = process.env;\n"
        + "(() => {" * (javascript.MAX_SCOPES + 2)
        + " env.API_KEY; "
        + "})();" * (javascript.MAX_SCOPES + 2)
    )
    assert reads(scanned(tmp_path, deep + "\n")) == []
    shallow = (
        "const env = process.env;\n"
        + "(() => {" * (javascript.MAX_SCOPES - 2)
        + " env.API_KEY; "
        + "})();" * (javascript.MAX_SCOPES - 2)
    )
    assert reads(scanned(tmp_path, shallow + "\n")) == [(KEY, 2)]


# --- Reads of a store --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("code", "target", "text"),
    [
        (
            'import { GetSecretValueCommand } from "@aws-sdk/client-secrets-manager";\nclient.send(new GetSecretValueCommand({ SecretId: "prod/orders/db" }));',
            "aws-sm:prod/orders/db",
            "GetSecretValueCommand(SecretId=prod/orders/db)",
        ),
        (
            'const { GetSecretValueCommand: Get } = require("@aws-sdk/client-secrets-manager");\nconst command = new Get({ SecretId: "arn:aws:secretsmanager:us-east-1:123456789012:secret:app-AbCdEf", VersionStage: "AWSCURRENT" });',
            "aws-sm:arn:aws:secretsmanager:us-east-1:123456789012:secret:app-AbCdEf",
            "GetSecretValueCommand(SecretId=arn:aws:secretsmanager:us-east-1:123456789012:secret:app-AbCdEf)",
        ),
        (
            'import * as sm from "@aws-sdk/client-secrets-manager";\nconst input = { SecretId: "prod/key" };\nnew sm.GetSecretValueCommand(input);',
            "aws-sm:prod/key",
            "GetSecretValueCommand(SecretId=prod/key)",
        ),
        (
            'const AWS = require("aws-sdk");\nnew AWS.SecretsManager().getSecretValue({ SecretId: "prod/key" }, done);',
            "aws-sm:prod/key",
            "getSecretValue(SecretId=prod/key)",
        ),
        (
            'await secrets.getSecretValue({ SecretId: "prod/key" }).promise();',
            "aws-sm:prod/key",
            "getSecretValue(SecretId=prod/key)",
        ),
        (
            'import { GetParameterCommand } from "@aws-sdk/client-ssm";\nssm.send(new GetParameterCommand({ Name: "/prod/orders/token", WithDecryption: true }));',
            "aws-ssm:/prod/orders/token",
            "GetParameterCommand(Name=/prod/orders/token)",
        ),
        (
            'ssm.getParameter({ WithDecryption: (true), Name: "/prod/token" }, done);',
            "aws-ssm:/prod/token",
            "getParameter(Name=/prod/token)",
        ),
        (
            'import { SecretClient } from "@azure/keyvault-secrets";\nconst client = new SecretClient("https://orders-kv.vault.azure.net", credential);\nconst s = await client.getSecret("db-password");',
            "azure-kv:orders-kv/db-password",
            "SecretClient(orders-kv).getSecret(db-password)",
        ),
        (
            'const { SecretClient } = require("@azure/keyvault-secrets");\nconst s = await new SecretClient("https://Orders-KV.vault.azure.net/", credential).getSecret("db-password", { version: v });',
            "azure-kv:orders-kv/db-password",
            "SecretClient(Orders-KV).getSecret(db-password)",
        ),
        (
            'const vault = require("node-vault")({ endpoint: e });\nconst s = await vault.read("secret/data/orders/db");',
            "vault:secret/data/orders/db",
            "node-vault().read(secret/data/orders/db)",
        ),
        (
            'import nodeVault from "node-vault";\nclass Store { vault = nodeVault(); load() { return this.vault.read("kv/app"); } }',
            "vault:kv/app",
            "node-vault().read(kv/app)",
        ),
    ],
)
def test_a_read_of_a_store_names_the_entry_it_reads(tmp_path, code, target, text):
    document = scanned(tmp_path, code + "\n")
    found = [
        (e["dst"], ev["reader"], ev["text"])
        for e in edges(document, "reads")
        for ev in e["evidence"]
    ]
    assert found == [(target, "javascript.store-read", text)]
    assert document["unresolved"] == []


@pytest.mark.parametrize(
    ("code", "text"),
    [
        ("secrets.getSecretValue({ SecretId: name });", "getSecretValue(SecretId=...)"),
        ("secrets.getSecretValue({ SecretId: `prod/${name}` });", "getSecretValue(SecretId=...)"),
        ('secrets.getSecretValue({ SecretId: "has space" });', "getSecretValue(SecretId=...)"),
        (
            'import { GetSecretValueCommand as G } from "@aws-sdk/client-secrets-manager";\nnew G({ SecretId });',
            "GetSecretValueCommand(SecretId=...)",
        ),
        (
            "ssm.getParameter({ Name: name, WithDecryption: true });",
            "getParameter(Name=..., WithDecryption=true)",
        ),
        (
            "ssm.getParameter({ WithDecryption: true });",
            "getParameter(Name=..., WithDecryption=true)",
        ),
        (
            'ssm.getParameter({ Name: "has space", WithDecryption: true });',
            "getParameter(Name=..., WithDecryption=true)",
        ),
        (
            'import { SecretClient } from "@azure/keyvault-secrets";\nnew SecretClient(url, c).getSecret("name");',
            "SecretClient(...).getSecret(...)",
        ),
        (
            'import { SecretClient } from "@azure/keyvault-secrets";\nnew SecretClient("https://kv.vault.azure.net", c).getSecret(name);',
            "SecretClient(...).getSecret(...)",
        ),
        (
            'import { SecretClient } from "@azure/keyvault-secrets";\nnew SecretClient("https://example.com", c).getSecret("name");',
            "SecretClient(...).getSecret(...)",
        ),
        (
            'import { SecretClient } from "@azure/keyvault-secrets";\nnew SecretClient("https://kv.vault.azure.net", c).getSecret("not a name");',
            "SecretClient(...).getSecret(...)",
        ),
        ('const v = require("node-vault")();\nv.read(path);', "node-vault().read(...)"),
        ('const v = require("node-vault")();\nv.read("has space");', "node-vault().read(...)"),
    ],
)
def test_a_store_read_whose_name_is_not_written_out_is_unresolved(tmp_path, code, text):
    document = scanned(tmp_path, code + "\n")
    assert [(u["reader"], u["text"], u["reason"]) for u in document["unresolved"]] == [
        ("javascript.store-read", text, "the name is computed")
    ]
    assert edges(document, "reads") == []


@pytest.mark.parametrize(
    "code",
    [
        "secrets.getSecretValue();",
        "secrets.getSecretValue(input);",
        'secrets.getSecretValue({ Name: "x" });',
        'secrets.getSecretValue(...[{ SecretId: "x" }]);',
        'new GetSecretValueCommand({ SecretId: "x" });',
        'import { GetSecretValueCommand } from "./mine";\nnew GetSecretValueCommand({ SecretId: "x" });',
        'import { GetSecretValueCommand } from "@aws-sdk/client-secrets-manager";\nGetSecretValueCommand.name;',
        'import { GetSecretValueCommand } from "@aws-sdk/client-secrets-manager";\nnew GetSecretValueCommand({ Other: "x" });',
        'ssm.getParameter({ Name: "/plain/setting" });',
        'ssm.getParameter({ Name: "/plain/setting", WithDecryption: false });',
        'ssm.getParameter({ Name: "/plain/setting", WithDecryption: flag });',
        'import { GetParameterCommand } from "@aws-sdk/client-ssm";\nnew GetParameterCommand({ Name: "/plain/setting" });',
        'client.getSecret("name");',
        'const client = makeClient();\nclient.getSecret("name");',
        'import { SecretClient } from "./mine";\nnew SecretClient("https://kv.vault.azure.net", c).getSecret("name");',
        'import { SecretClient } from "@azure/keyvault-secrets";\nfunction f(client) { client.getSecret("name"); }',
        'vault.read("secret/data/app");',
        'const vault = require("./vault")();\nvault.read("secret/data/app");',
        'const vault = require("node-vault")();\nvault.write("secret/data/app", {});',
        'fs.read("secret/data/app");',
    ],
)
def test_a_call_that_only_looks_like_a_store_read_is_not_one(tmp_path, code):
    document = scanned(tmp_path, code + "\n")
    assert edges(document, "reads") == []
    assert document["unresolved"] == []


# --- Known clients -----------------------------------------------------------------------------------------


def imported(dotted: str) -> tuple[str, str]:
    """An import that makes a table entry reachable, and the expression that then names it."""
    module, _, path = dotted.partition(":")
    if not path:
        return f'import Client from "{module}";', "Client"
    first, _, rest = path.partition(".")
    return f'import {{ {first} }} from "{module}";', path if rest else first


def passing(dotted: str, key: str) -> list[tuple[str, str]]:
    """Each way the table says a client takes a key, as the arguments that pass `key` that way and the label for it."""
    _, options, position = CLIENTS[dotted]
    found = [(f"{{ {option}: {key} }}", option) for option in options]
    if position is not None:
        found.append((", ".join(["other"] * position + [key]), f"argument {position + 1}"))
    return found


CLIENT_CASES = [
    (dotted, arguments, label)
    for dotted in sorted(CLIENTS)
    for arguments, label in passing(dotted, "process.env.API_KEY")
]


@pytest.mark.parametrize(("dotted", "arguments", "label"), CLIENT_CASES)
@pytest.mark.parametrize("made", ["new", ""])
def test_every_known_client_sends_the_key_it_is_given_to_its_provider(
    tmp_path, dotted, arguments, label, made
):
    line, name = imported(dotted)
    document = scanned(tmp_path, f"{line}\nconst client = {made} {name}({arguments});\n")
    name_of_provider = CLIENTS[dotted][0]
    assert sent(document) == [(KEY, f"provider:{name_of_provider}")]
    edge = edges(document, "sent-to")[0]
    short = dotted.rsplit(":", 1)[-1]
    assert edge["attrs"] == {"through": f"{short}({label}"}
    assert edge["evidence"] == [
        {
            "file": "app.js",
            "line": 2,
            "reader": "javascript.key-sent",
            "text": f"{short}({label}=<process.env.API_KEY>)",
        }
    ]
    assert document["unresolved"] == []


def test_the_table_of_clients_holds_what_the_tests_take_it_to_hold():
    assert len(CLIENTS) == 48 and len(CLIENT_CASES) == 71
    assert {name for name, _, _ in CLIENTS.values()} == {
        "anthropic", "azure-entra", "azure-openai", "cohere", "github", "google-genai", "groq", "huggingface", "langsmith", "mistral",
        "openai", "pinecone", "resend", "sendgrid", "slack", "snowflake", "stripe", "supabase", "twilio",
    }  # fmt: skip
    assert all(options or position is not None for _, options, position in CLIENTS.values())


@pytest.mark.parametrize(
    "code",
    [
        'import OpenAI from "openai";\nnew OpenAI({ apiKey: process.env.API_KEY });',
        'import { OpenAI } from "openai";\nnew OpenAI({ apiKey: process.env.API_KEY });',
        'import { OpenAI as Client } from "openai";\nnew Client({ apiKey: process.env.API_KEY });',
        'import { default as Client } from "openai";\nnew Client({ apiKey: process.env.API_KEY });',
        'import * as sdk from "openai";\nnew sdk.OpenAI({ apiKey: process.env.API_KEY });',
        'import sdk from "openai";\nnew sdk.OpenAI({ apiKey: process.env.API_KEY });',
        'import type Unused from "x";\nimport OpenAI, { type ClientOptions } from "openai";\nnew OpenAI({ apiKey: process.env.API_KEY });',
        'const OpenAI = require("openai");\nnew OpenAI({ apiKey: process.env.API_KEY });',
        'const { OpenAI } = require("openai");\nnew OpenAI({ apiKey: process.env.API_KEY });',
        'const { OpenAI: Client } = require("openai");\nnew Client({ apiKey: process.env.API_KEY });',
        'const Client = require("openai").OpenAI;\nnew Client({ apiKey: process.env.API_KEY });',
        'const { OpenAI } = await import("openai");\nnew OpenAI({ apiKey: process.env.API_KEY });',
        'const sdk = await import("openai");\nnew sdk.OpenAI({ apiKey: process.env.API_KEY });',
        'new (require("openai"))({ apiKey: process.env.API_KEY });',
        'import OpenAI from "openai";\nconst Client = OpenAI;\nconst Again = Client;\nnew Again({ apiKey: process.env.API_KEY });',
        'import OpenAI from "openai";\nclass S { static make() { return new OpenAI({ apiKey: process.env.API_KEY }); } }',
        'import OpenAI from "openai";\nconst options = { apiKey: process.env.API_KEY };\nnew OpenAI(options);',
        'import OpenAI from "openai";\nconst apiKey = process.env.API_KEY;\nnew OpenAI({ apiKey });',
        'import OpenAI from "openai";\nnew OpenAI({ ...defaults, "apiKey": process.env.API_KEY });',
        'import OpenAI from "openai";\nnew OpenAI({ apiKey: "ignored", apiKey: process.env.API_KEY });',
        'import OpenAI from "openai";\nnew OpenAI(({ apiKey: (process.env.API_KEY) }));',
    ],
)
def test_a_client_is_known_however_it_is_imported_and_however_its_options_are_written(
    tmp_path, code
):
    document = scanned(tmp_path, code + "\n", "app.mjs")
    assert sent(document) == [(KEY, "provider:openai")], document["unresolved"]
    assert document["unresolved"] == []


def test_a_client_key_a_spread_in_after_it_may_replace_is_unresolved(tmp_path):
    document = scanned(
        tmp_path,
        'import OpenAI from "openai";\n'
        "new OpenAI({ apiKey: process.env.REPLACED_KEY, ...overrides });\n"
        "new OpenAI({ ...overrides, apiKey: process.env.KEPT_KEY });\n",
        "app.mjs",
    )
    # A spread written after the key may put its own value there, so the key the option gives is not
    # certain; one written before it cannot replace it, so that key is still sent.
    assert unresolved(document) == [(2, "javascript.key-sent", "openai(apiKey=...)")]
    assert sent(document) == [("env:.:KEPT_KEY", "provider:openai")]


@pytest.mark.parametrize(
    "code",
    [
        "new OpenAI({ apiKey: process.env.API_KEY });",
        'import OpenAI from "./openai";\nnew OpenAI({ apiKey: process.env.API_KEY });',
        'import OpenAI from "openai/other";\nnew OpenAI({ apiKey: process.env.API_KEY });',
        'import { Other } from "openai";\nnew Other({ apiKey: process.env.API_KEY });',
        'import OpenAI from "openai";\nfunction f(OpenAI) { new OpenAI({ apiKey: process.env.API_KEY }); }',
        'import OpenAI from "openai";\n{ const OpenAI = Mine; }\nnew OpenAI({ apiKey: process.env.API_KEY });',
        "const OpenAI = require(name);\nnew OpenAI({ apiKey: process.env.API_KEY });",
        'const OpenAI = require("openai", extra);\nnew OpenAI({ apiKey: process.env.API_KEY });',
        'const OpenAI = load("openai");\nnew OpenAI({ apiKey: process.env.API_KEY });',
        'import OpenAI from "openai";\nnew OpenAI.Nested.Deeper({ apiKey: process.env.API_KEY });',
        'import OpenAI from "openai";\nnew OpenAI[name]({ apiKey: process.env.API_KEY });',
        'import x = require("openai");\nnew x({ apiKey: process.env.API_KEY });',
        'import "openai";\nnew OpenAI({ apiKey: process.env.API_KEY });',
        'import OpenAI from "' + "a" * 201 + '";\nnew OpenAI({ apiKey: process.env.API_KEY });',
    ],
)
def test_what_is_not_the_client_of_the_table_sends_nothing(tmp_path, code):
    document = scanned(tmp_path, code + "\n", "app.ts")
    assert sent(document) == []
    assert node_ids(document, "provider") == []


@pytest.mark.parametrize(
    ("arguments", "by_default"),
    [
        # Made with no key, the client reads the name its library fixes: see test_schemas.py.
        ("", True),
        ("{}", True),
        ("{ organization: process.env.API_KEY }", True),
        # Options that are not written out in full may hold the key, so nothing is said of them.
        ("options", False),
        ("...[{ apiKey: process.env.API_KEY }]", False),
        ("{ [name]: process.env.API_KEY }", False),
        ("{ apiKey() { return k; } }", False),
        ("{ ...shared }", False),
    ],
)
def test_a_client_made_without_a_key_argument_sends_no_key_of_the_files_and_is_not_unresolved(
    tmp_path, arguments, by_default
):
    document = scanned(tmp_path, f'import OpenAI from "openai";\nnew OpenAI({arguments});\n')
    assert (
        sent(document) == ([("env:.:OPENAI_API_KEY", "provider:openai")] if by_default else [])
        and document["unresolved"] == []
    )


@pytest.mark.parametrize(
    ("arguments", "outcome"),
    [
        ("process.env.API_KEY", "sent"),
        ("other, process.env.API_KEY", "nothing"),
        ("...rest, process.env.API_KEY", "nothing"),
        ("...[process.env.API_KEY]", "nothing"),
        ("process.env.API_KEY, ...rest", "sent"),
    ],
)
def test_a_key_passed_by_position_is_the_argument_at_that_position_and_no_other(
    tmp_path, arguments, outcome
):
    document = scanned(tmp_path, f'import Stripe from "stripe";\nnew Stripe({arguments});\n')
    assert sent(document) == ([(KEY, "provider:stripe")] if outcome == "sent" else [])
    # Only a first argument that is there, and is no read, is unresolved; a position that cannot be known is no key at all.
    assert len(document["unresolved"]) == (1 if arguments.startswith("other") else 0)


def test_twilio_takes_its_key_second(tmp_path):
    document = scanned(
        tmp_path,
        'const client = require("twilio")(process.env.ACCOUNT_SID, process.env.AUTH_TOKEN);\n',
    )
    assert sent(document) == [("env:.:AUTH_TOKEN", "provider:twilio")]
    assert edges(document, "sent-to")[0]["attrs"] == {"through": "twilio(argument 2"}


def test_a_client_with_several_keys_sends_each_one(tmp_path):
    document = scanned(
        tmp_path,
        """
        import { App } from "@slack/bolt";
        const app = new App({ token: process.env.SLACK_BOT_TOKEN, signingSecret: process.env.SLACK_SIGNING_SECRET, appToken: "xapp-1-abc", clientSecret: load() });
        """,
    )
    assert sent(document) == [
        ("env:.:SLACK_BOT_TOKEN", "provider:slack"),
        ("env:.:SLACK_SIGNING_SECRET", "provider:slack"),
    ]
    assert [
        (e["src"], e["dst"], e["evidence"][0]["text"]) for e in edges(document, "value-in-code")
    ] == [("file:app.js", "provider:slack", "App(appToken=<a literal>)")]
    assert unresolved(document) == [(2, "javascript.key-sent", "App(clientSecret=...)")]


# --- Following a key back to its read ----------------------------------------------------------------------

FOLLOWED = [
    "process.env.API_KEY",
    "process.env.API_KEY || ''",
    "process.env.API_KEY ?? fallback()",
    "process.env.API_KEY.trim()",
    "process.env.API_KEY.toString()",
    "String(process.env.API_KEY)",
    "(process.env.API_KEY)",
    "String(process.env.API_KEY || '').trim()",
    "await process.env.API_KEY",
    "KEY",
    "KEY || ''",
    "config.key",
    "(config).key",
]


@pytest.mark.parametrize("expression", FOLLOWED)
def test_a_key_is_followed_back_to_its_read(tmp_path, expression):
    document = scanned(
        tmp_path,
        f"""
        import Stripe from "stripe";
        const KEY = process.env.API_KEY;
        const config = {{ other: 1, key: KEY }};
        new Stripe({expression});
        """,
        "app.mjs",
    )
    assert sent(document) == [(KEY, "provider:stripe")], unresolved(document)
    assert document["unresolved"] == []


@pytest.mark.parametrize(
    "expression",
    [
        "process.env.API_KEY as string",
        "process.env.API_KEY!",
        "<string>process.env.API_KEY",
        "(process.env.API_KEY satisfies string)",
        "this.key",
        "this.key!",
        "this.config.key",
    ],
)
def test_typescript_follows_a_key_through_assertions_and_fields_of_this(tmp_path, expression):
    document = scanned(
        tmp_path,
        f"""
        import Stripe from "stripe";
        class Payments {{
          private key = process.env.API_KEY;
          private config = {{ key: process.env.API_KEY }};
          private client: Stripe;
          constructor() {{ this.client = new Stripe({expression}); }}
        }}
        """,
        "app.ts",
    )
    assert sent(document) == [(KEY, "provider:stripe")], unresolved(document)


@pytest.mark.parametrize(
    "expression",
    [
        "load()",
        "getKey().trim()",
        "process.env.API_KEY + suffix",
        "process.env.API_KEY.trim(1)",
        "process.env.API_KEY.slice(1)",
        "String(process.env.API_KEY, 1)",
        "Other(process.env.API_KEY)",
        "fallback || process.env.API_KEY",
        "fallback && process.env.API_KEY",
        "process.env.API_KEY && other",
        "cond ? process.env.API_KEY : other",
        "unknown",
        "parameter",
        "twice",
        "config.missing",
        "settings.key",
        "config[name]",
        "other.key",
        "config.key.nested",
        "imported.key",
        "this.key",
        "taken",
        "elements[0]",
        "`sk-${process.env.API_KEY}`",
        "`${process.env.API_KEY}${suffix}`",
        "far",
    ],
)
def test_a_key_that_leads_to_no_read_is_unresolved_and_never_guessed(tmp_path, expression):
    document = scanned(
        tmp_path,
        f"""
        import Stripe from "stripe";
        import imported from "./config";
        let twice = process.env.API_KEY;
        twice = process.env.OTHER;
        const config = {{ key: process.env.API_KEY }};
        const settings = config;
        const {{ nested: {{ taken }} }} = process.env;
        const a = process.env.API_KEY, b = a, c = b, d = c, far = d;
        function f(parameter) {{ new Stripe({expression}); }}
        """,
        "app.mjs",
    )
    assert sent(document) == []
    assert unresolved(document) == [(9, "javascript.key-sent", "stripe(argument 1=...)")]
    assert (
        document["unresolved"][0]["reason"]
        == "the key passed here is computed or comes from further away"
    )


def test_a_name_is_followed_as_far_as_the_bound_and_no_further(tmp_path):
    def chain(length: int) -> str:
        lines = ["import Stripe from 'stripe';", "const k0 = process.env.API_KEY;"]
        lines += [f"const k{i} = k{i - 1};" for i in range(1, length)]
        return "\n".join([*lines, f"new Stripe(k{length - 1});"]) + "\n"

    assert sent(scanned(tmp_path, chain(javascript.MAX_HOPS - 1))) == [(KEY, "provider:stripe")]
    assert sent(scanned(tmp_path, chain(javascript.MAX_HOPS))) == []


def test_a_field_of_this_belongs_to_its_own_class_and_to_methods_and_arrows_only(tmp_path):
    document = scanned(
        tmp_path,
        """
        import Stripe from "stripe";
        class A {
          key = process.env.A_KEY;
          viaMethod() { return new Stripe(this.key); }
          viaArrow = () => new Stripe(this.key);
          nested() { return [1].map(() => new Stripe(this.key)); }
          lost() { return function () { return new Stripe(this.key); }; }
        }
        class B {
          constructor() { this.key = process.env.B_KEY; }
          use() { return new Stripe(this.key); }
        }
        class C {
          key = fallback;
          reset() { this.key = process.env.C_KEY; }
          use() { return new Stripe(this.key); }
        }
        class D {
          constructor(private key: string, readonly other: string, plain: string) {}
          use() { return new Stripe(this.key); }
        }
        function free() { return new Stripe(this.key); }
        const arrow = () => new Stripe(this.key);
        """,
        "app.ts",
    )
    assert sent(document) == [
        ("env:.:A_KEY", "provider:stripe"),
        ("env:.:B_KEY", "provider:stripe"),
    ]
    assert sorted(e["evidence"][0]["line"] for e in edges(document, "sent-to") for _ in [0]) == [
        4,
        11,
    ]
    assert [line for line, _, _ in unresolved(document)] == [7, 16, 20, 22, 23]


@pytest.mark.parametrize(
    ("key", "kind"),
    [
        ('"sk_live_abcdef"', "literal"),
        ("'sk_live_abcdef'", "literal"),
        ("`sk_live_abcdef`", "literal"),
        ('("sk_live_abcdef")', "literal"),
        ('""', "empty"),
        ("''", "empty"),
        ("``", "empty"),
    ],
)
def test_a_literal_key_is_a_value_in_the_code_recorded_by_place_only(tmp_path, key, kind):
    document = scanned(tmp_path, f'import Stripe from "stripe";\n\nnew Stripe({key});\n')
    assert sent(document) == [] and document["unresolved"] == []
    found = [(e["src"], e["dst"], e["evidence"]) for e in edges(document, "value-in-code")]
    if kind == "empty":
        assert found == []
    else:
        assert found == [
            (
                "file:app.js",
                "provider:stripe",
                [
                    {
                        "file": "app.js",
                        "line": 3,
                        "reader": "javascript.key-sent",
                        "text": "stripe(argument 1=<a literal>)",
                    }
                ],
            )
        ]
        assert "sk_live" not in to_json(document)


# --- Calls on a client: one operation each ------------------------------------------------------------------


def test_a_key_goes_to_each_call_made_on_its_client(tmp_path):
    document = scanned(
        tmp_path,
        """
        import OpenAI from "openai";
        import Stripe from "stripe";
        const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
        const stripe = new Stripe(process.env.STRIPE_KEY);
        async function ask() {
          await openai.chat.completions.create({});
          await openai.embeddings.create({});
          return openai.chat.completions.create({});
        }
        export const charge = (id) => stripe.charges.retrieve(id);
        """,
    )
    assert sent(document) == [
        ("env:.:OPENAI_API_KEY", "operation:openai:chat.completions.create"),
        ("env:.:OPENAI_API_KEY", "operation:openai:embeddings.create"),
        ("env:.:STRIPE_KEY", "operation:stripe:charges.retrieve"),
    ]
    first = edges(document, "sent-to", "operation:openai:chat.completions.create")[0]
    assert first["attrs"] == {"through": "openai(apiKey"}
    assert [(ev["line"], ev["text"]) for ev in first["evidence"]] == [
        (6, "openai(apiKey=<process.env.OPENAI_API_KEY>).chat.completions.create"),
        (8, "openai(apiKey=<process.env.OPENAI_API_KEY>).chat.completions.create"),
    ]
    assert sorted((e["src"], e["dst"]) for e in edges(document, "on")) == [
        ("operation:openai:chat.completions.create", "provider:openai"),
        ("operation:openai:embeddings.create", "provider:openai"),
        ("operation:stripe:charges.retrieve", "provider:stripe"),
    ]
    assert node_ids(document, "operation") == [
        "operation:openai:chat.completions.create",
        "operation:openai:embeddings.create",
        "operation:stripe:charges.retrieve",
    ]


@pytest.mark.parametrize(
    ("use", "target"),
    [
        ("client.messages.create({})", "operation:anthropic:messages.create"),
        ("(client).messages.create({})", "operation:anthropic:messages.create"),
        ("(await client).messages.stream({})", "operation:anthropic:messages.stream"),
        ("client.a.b.c.d.e.f.g.h.i.j.k.l()", "operation:anthropic:a.b.c.d.e.f.g.h.i.j.k.l"),
        ("client.a.b.c.d.e.f.g.h.i.j.k.l.m()", "provider:anthropic"),
        ("client()", "provider:anthropic"),
        ("client.messages", "provider:anthropic"),
        ("client.$odd.create()", "provider:anthropic"),
        ("client[name].create()", "provider:anthropic"),
        ("other.messages.create({})", "provider:anthropic"),
        ("new client.Thing()", "operation:anthropic:Thing"),
    ],
)
def test_what_counts_as_a_call_on_a_client(tmp_path, use, target):
    document = scanned(
        tmp_path,
        f'import Anthropic from "@anthropic-ai/sdk";\nconst client = new Anthropic({{ apiKey: process.env.API_KEY }});\n{use};\n',
    )
    assert sent(document) == [(KEY, target)]


def test_a_client_kept_on_this_sends_its_key_to_the_calls_made_on_that_field(tmp_path):
    document = scanned(
        tmp_path,
        """
        import OpenAI from "openai";
        export class Assistant {
          private readonly client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
          async ask(q: string) { return this.client.chat.completions.create({}); }
        }
        export class Other {
          ask() { return this.client.chat.completions.create({}); }
        }
        """,
        "assistant.ts",
    )
    assert sent(document) == [("env:.:OPENAI_API_KEY", "operation:openai:chat.completions.create")]
    assert [ev["line"] for ev in edges(document, "sent-to")[0]["evidence"]] == [4]


def test_a_literal_or_untraced_key_stays_on_the_provider_even_when_calls_are_seen(tmp_path):
    document = scanned(
        tmp_path,
        """
        import Stripe from "stripe";
        const a = new Stripe("sk_live_abcdef");
        const b = new Stripe(load());
        a.charges.create({});
        b.charges.create({});
        """,
    )
    assert sent(document) == []
    assert [(e["src"], e["dst"]) for e in edges(document, "value-in-code")] == [
        ("file:app.js", "provider:stripe")
    ]
    assert unresolved(document) == [(3, "javascript.key-sent", "stripe(argument 1=...)")]
    assert node_ids(document, "operation") == []


# --- HTTP calls: one endpoint each --------------------------------------------------------------------------

BEARER = "{ Authorization: `Bearer ${process.env.API_KEY}` }"


def endpoints(document: dict) -> list[tuple[str, str, str]]:
    return sorted((e["src"], e["dst"], e["attrs"]["through"]) for e in edges(document, "sent-to"))


@pytest.mark.parametrize(
    ("call", "target", "through"),
    [
        (
            f'fetch("https://api.example.com/v1/items", {{ headers: {BEARER} }})',
            "endpoint:GET:api.example.com/v1/items",
            "fetch(headers[Authorization]",
        ),
        (
            f'fetch("https://api.example.com/v1/items", {{ method: "POST", headers: {BEARER} }})',
            "endpoint:POST:api.example.com/v1/items",
            "fetch(headers[Authorization]",
        ),
        (
            f'fetch("https://api.example.com/v1/items", {{ method: "delete", headers: {BEARER} }})',
            "endpoint:DELETE:api.example.com/v1/items",
            "fetch(headers[Authorization]",
        ),
        (
            f'fetch("https://api.example.com/v1/items", {{ method: verb, headers: {BEARER} }})',
            "endpoint:*:api.example.com/v1/items",
            "fetch(headers[Authorization]",
        ),
        (
            f'fetch("https://api.example.com/v1/items", {{ method: "not a method", headers: {BEARER} }})',
            "endpoint:*:api.example.com/v1/items",
            "fetch(headers[Authorization]",
        ),
        (
            f'fetch("https://API.Example.com", {{ headers: {BEARER} }})',
            "endpoint:GET:api.example.com/",
            "fetch(headers[Authorization]",
        ),
        (
            f'fetch("https://api.example.com/v1/items?page=2#top", {{ headers: {BEARER} }})',
            "endpoint:GET:api.example.com/v1/items",
            "fetch(headers[Authorization]",
        ),
        (
            f"fetch(`https://api.example.com/v1/items/${{id}}/parts/${{part.id}}`, {{ headers: {BEARER} }})",
            "endpoint:GET:api.example.com/v1/items/{}/parts/{}",
            "fetch(headers[Authorization]",
        ),
        (
            f'fetch("https://api.example.com/v1/items/" + id + "/parts", {{ headers: {BEARER} }})',
            "endpoint:GET:api.example.com/v1/items/{}/parts",
            "fetch(headers[Authorization]",
        ),
        (
            f"fetch(`${{BASE}}/items/${{id}}`, {{ headers: {BEARER} }})",
            "endpoint:GET:api.example.com/v1/items/{}",
            "fetch(headers[Authorization]",
        ),
        (
            f'fetch(BASE + "/items", {{ headers: {BEARER} }})',
            "endpoint:GET:api.example.com/v1/items",
            "fetch(headers[Authorization]",
        ),
        (
            f"fetch(ITEMS, {{ headers: {BEARER} }})",
            "endpoint:GET:api.example.com/v1/items",
            "fetch(headers[Authorization]",
        ),
        (
            f"fetch((ITEMS as string), {{ headers: {BEARER} }})",
            "endpoint:GET:api.example.com/v1/items",
            "fetch(headers[Authorization]",
        ),
        (
            'fetch("https://api.example.com/v1/items", { headers: { "X-API-Key": process.env.API_KEY } })',
            "endpoint:GET:api.example.com/v1/items",
            "fetch(headers[X-API-Key]",
        ),
        (
            'fetch("https://api.example.com/v1/items", { headers: { "api-key": process.env.API_KEY ?? "" } })',
            "endpoint:GET:api.example.com/v1/items",
            "fetch(headers[api-key]",
        ),
        (
            'fetch("https://api.example.com/v1/items", { headers: { authorization: "Bearer " + process.env.API_KEY } })',
            "endpoint:GET:api.example.com/v1/items",
            "fetch(headers[authorization]",
        ),
        (
            'fetch("https://api.example.com/v1/items", { headers: { authorization: "Bearer " + process.env.API_KEY + "" } })',
            "endpoint:GET:api.example.com/v1/items",
            "fetch(headers[authorization]",
        ),
        (
            'fetch("https://api.example.com/v1/items", { headers: new Headers({ Authorization: process.env.API_KEY }) })',
            "endpoint:GET:api.example.com/v1/items",
            "fetch(headers[Authorization]",
        ),
        (
            'fetch("https://api.example.com/v1/items", { headers: HEADERS })',
            "endpoint:GET:api.example.com/v1/items",
            "fetch(headers[Authorization]",
        ),
        (
            'fetch("https://api.example.com/v1/items", { headers: MADE })',
            "endpoint:GET:api.example.com/v1/items",
            "fetch(headers[Authorization]",
        ),
        (
            'fetch("https://api.example.com/v1/items", OPTIONS)',
            "endpoint:PUT:api.example.com/v1/items",
            "fetch(headers[Authorization]",
        ),
        (
            "fetch(`https://api.example.com/v1/items?api_key=${process.env.API_KEY}`)",
            "endpoint:GET:api.example.com/v1/items",
            "fetch(query[api_key]",
        ),
        (
            'fetch("https://api.example.com/v1/items?page=1&token=" + process.env.API_KEY, { method: "POST" })',
            "endpoint:POST:api.example.com/v1/items",
            "fetch(query[token]",
        ),
        (
            "fetch(`${BASE}/items?access_token=${process.env.API_KEY}&page=${page}`)",
            "endpoint:GET:api.example.com/v1/items",
            "fetch(query[access_token]",
        ),
    ],
)
def test_fetch_sends_a_key_to_the_one_endpoint_its_method_and_url_name(
    tmp_path, call, target, through
):
    document = scanned(
        tmp_path,
        f"""
        const BASE = "https://api.example.com/v1";
        const ITEMS = `${{BASE}}/items`;
        const HEADERS = {{ Accept: "application/json", Authorization: process.env.API_KEY }};
        const MADE = new Headers(HEADERS);
        const OPTIONS = {{ method: "PUT", headers: HEADERS }};
        async function go(id, part, verb, page) {{ return {call}; }}
        """,
        "app.ts",
    )
    assert endpoints(document) == [(KEY, target, through)], document["unresolved"]
    host = target.split(":", 2)[2].split("/")[0]
    assert [(e["src"], e["dst"]) for e in edges(document, "on")] == [(target, f"host:{host}")]
    assert document["unresolved"] == []


@pytest.mark.parametrize("dotted", sorted(FETCH))
def test_everything_called_like_fetch_is_read_like_fetch(tmp_path, dotted):
    module, _, name = dotted.partition(":")
    line = (
        ""
        if dotted == "fetch"
        else f'import {{ {name} }} from "{module}";'
        if name
        else f'import fetch from "{module}";'
    )
    document = scanned(
        tmp_path,
        f'{line}\n{name or "fetch"}("https://api.example.com/v1", {{ method: "POST", headers: {BEARER} }});\n',
    )
    shown = "request" if name == "request" else "fetch"
    assert endpoints(document) == [
        (KEY, "endpoint:POST:api.example.com/v1", f"{shown}(headers[Authorization]")
    ]


@pytest.mark.parametrize(
    "call",
    [
        'fetch("https://api.example.com/v1/items")',
        'fetch("https://api.example.com/v1/items", { headers: { Accept: "application/json" } })',
        'fetch("https://api.example.com/v1/items", { headers: { "Content-Type": process.env.API_KEY } })',
        'fetch("https://api.example.com/v1/items", { body: process.env.API_KEY })',
        'fetch("https://api.example.com/v1/items", options)',
        'fetch("https://api.example.com/v1/items", { headers: new Headers() })',
        "fetch(`https://api.example.com/v1/items?page=${process.env.API_KEY}`)",
        "fetch(`https://api.example.com/v1/items/api_key=${process.env.API_KEY}`)",
        "fetch(`https://api.example.com/v1/items&token=${process.env.API_KEY}`)",
        "fetch(`https://api.example.com/v1/items?api_key=x${process.env.API_KEY}`)",
        "fetch()",
        'window.fetch("https://api.example.com/v1", { headers: { Authorization: process.env.API_KEY } })',
        'function f(fetch) { fetch("https://api.example.com/v1", { headers: { Authorization: process.env.API_KEY } }); }',
        'import fetch from "./mine"; fetch("https://api.example.com/v1", { headers: { Authorization: process.env.API_KEY } })',
        'new fetch("https://api.example.com/v1", { headers: { Authorization: process.env.API_KEY } })',
        "fetch`https://api.example.com/v1`",
    ],
)
def test_a_call_that_carries_no_key_goes_nowhere(tmp_path, call):
    document = scanned(tmp_path, f"{call};\n")
    assert endpoints(document) == [] and node_ids(document, "endpoint") == []
    assert [u for u in document["unresolved"] if u["reader"] == "javascript.key-sent"] == []


def test_opaque_http_headers_and_auth_are_unresolved(tmp_path):
    document = scanned(
        tmp_path,
        """
        import axios from "axios";
        import got from "got";
        import ky from "ky";
        import { request } from "undici";

        function send(externalAuth, customAuth, payload, dynUrl) {
          fetch("https://api.example.com/v1/items", { method: "PUT", headers: externalAuth.getHeaders() });
          axios.put("https://ax.example.com/v1/items", payload, { headers: externalAuth.getHeaders() });
          axios.put("https://ax.example.com/v1/items", payload, { auth: customAuth });
          axios.put(dynUrl, payload, { auth: customAuth });
          got.post("https://got.example.com/v1", { headers: externalAuth.getHeaders() });
          ky.post("https://ky.example.com/v1", { headers: externalAuth.getHeaders() });
          request("https://ud.example.com/v1", { headers: externalAuth.getHeaders() });
          // Resolved non-auth headers and headerless calls must NOT be flagged:
          fetch("https://ok.example.com/v1", { headers: { Accept: "application/json" } });
          fetch("https://ok.example.com/v2");
          fetch("http://localhost:3000/v1", { headers: externalAuth.getHeaders() });
          // Resolved axios basic auth (password and user-only):
          axios.get("https://basic.example.com/v1", { auth: { username: "u", password: process.env.AX_PASS } });
          axios.get("https://basic.example.com/v2", { auth: { username: process.env.AX_USER, password: "" } });
          fetch("https://other.example.com/v1", { headers: new Other({ Authorization: process.env.AX_PASS }) });
        }
        """,
    )
    assert endpoints(document) == [
        ("env:.:AX_PASS", "endpoint:GET:basic.example.com/v1", "axios.get(auth[password]"),
        ("env:.:AX_USER", "endpoint:GET:basic.example.com/v2", "axios.get(auth[user]"),
    ]
    assert [(u["line"], u["reason"], u["text"]) for u in document["unresolved"]] == [
        (7, "an HTTP call passes headers that cannot be read statically", "fetch(headers)"),
        (8, "an HTTP call passes headers that cannot be read statically", "axios.put(headers)"),
        (9, "an HTTP call passes auth that cannot be read statically", "axios.put(auth)"),
        (10, "an HTTP call passes auth that cannot be read statically", "axios.put(auth)"),
        (11, "an HTTP call passes headers that cannot be read statically", "got.post(headers)"),
        (12, "an HTTP call passes headers that cannot be read statically", "ky.post(headers)"),
        (13, "an HTTP call passes headers that cannot be read statically", "request(headers)"),
        (21, "an HTTP call passes headers that cannot be read statically", "fetch(headers)"),
    ]


def test_local_require_and_langchain_openai_pinecone_env_vars(tmp_path):
    document = scanned(
        tmp_path,
        """
        async function run() {
          const { OpenAI } = require("openai");
          const { ChatOpenAI } = require("@langchain/openai");
          const { Pinecone } = require("@pinecone-database/pinecone");
          const oai = new OpenAI();
          const lc = new ChatOpenAI();
          const pc = new Pinecone();
          return { oai, lc, pc };
        }
        """,
    )
    assert sent(document) == [
        ("env:.:OPENAI_API_KEY", "provider:openai"),
        ("env:.:OPENAI_API_KEY", "provider:openai"),
        ("env:.:PINECONE_API_KEY", "provider:pinecone"),
    ]


@pytest.mark.parametrize(
    "url",
    [
        "url",
        "`${base}/v1/items`",
        "base + '/v1/items'",
        "'/v1/items'",
        "'v1/items'",
        "`https://${host}/v1/items`",
        "'https://localhost/v1'",
        "'ftp://api.example.com/v1'",
        "'https://api.example.com/has space'",
        "'https://api.example.com/v1\\n'",
        "`https://api.example.com/v1\\n`",
        "new URL('/v1', 'https://api.example.com')",
        "'https://[bad/v1'",
        "TWICE",
        "DEEPER",
        "'" + "https://api.example.com/" + "a" * 5000 + "'",
        "`" + "https://api.example.com/" + "a" * 5000 + "`",
    ],
)
def test_a_key_sent_to_a_url_that_is_not_written_out_is_unresolved(tmp_path, url):
    document = scanned(
        tmp_path,
        f"""
        let TWICE = "https://api.example.com/a";
        TWICE = "https://api.example.com/b";
        const INNER = "https://api.example.com/c", OUTER = INNER, DEEPER = OUTER;
        fetch({url}, {{ headers: {BEARER} }});
        """,
    )
    assert endpoints(document) == [
        ("env:.:API_KEY", "operation:http:GET", "fetch(headers[Authorization]")
    ]
    assert not [n for n in document["nodes"] if n["kind"] in ("host", "endpoint")]
    assert [(u["line"], u["reader"], u["reason"], u["text"]) for u in document["unresolved"]] == [
        (
            4,
            "javascript.key-sent",
            "a key is sent to a URL that is not written out",
            "fetch(headers[Authorization])",
        )
    ]


def test_every_key_a_call_carries_goes_to_its_endpoint_and_a_literal_one_is_a_value_in_the_code(
    tmp_path,
):
    document = scanned(
        tmp_path,
        """
        fetch(`https://api.example.com/v1/items?token=${process.env.QUERY_TOKEN}`, {
          method: "PATCH",
          headers: { Authorization: `Bearer ${process.env.BEARER_TOKEN}`, "x-api-key": "sk_live_abcdef", "X-Auth-Token": compute(), apikey: "" },
        });
        """,
    )
    target = "endpoint:PATCH:api.example.com/v1/items"
    assert endpoints(document) == [
        ("env:.:BEARER_TOKEN", target, "fetch(headers[Authorization]"),
        ("env:.:QUERY_TOKEN", target, "fetch(query[token]"),
    ]
    assert [(e["dst"], e["evidence"][0]["text"]) for e in edges(document, "value-in-code")] == [
        (target, "fetch(headers[x-api-key]=<a literal>)")
    ]
    assert unresolved(document) == [(1, "javascript.key-sent", "fetch(headers[X-Auth-Token]=...)")]
    assert "sk_live" not in to_json(document)


AXIOS = [
    (
        'axios.get("https://api.example.com/v1/items", { headers: H })',
        "GET",
        "axios.get(headers[Authorization]",
    ),
    (
        'axios.delete("https://api.example.com/v1/items", { headers: H })',
        "DELETE",
        "axios.delete(headers[Authorization]",
    ),
    (
        'axios.head("https://api.example.com/v1/items", { headers: H })',
        "HEAD",
        "axios.head(headers[Authorization]",
    ),
    (
        'axios.options("https://api.example.com/v1/items", { headers: H })',
        "OPTIONS",
        "axios.options(headers[Authorization]",
    ),
    (
        'axios.post("https://api.example.com/v1/items", body, { headers: H })',
        "POST",
        "axios.post(headers[Authorization]",
    ),
    (
        'axios.put("https://api.example.com/v1/items", body, { headers: H })',
        "PUT",
        "axios.put(headers[Authorization]",
    ),
    (
        'axios.patch("https://api.example.com/v1/items", body, { headers: H })',
        "PATCH",
        "axios.patch(headers[Authorization]",
    ),
    (
        'axios.get("https://api.example.com/v1/items", { params: { api_key: process.env.API_KEY, page: 2 } })',
        "GET",
        "axios.get(params[api_key]",
    ),
    (
        'axios.get("https://api.example.com/v1/items", { params: new URLSearchParams({ token: process.env.API_KEY }) })',
        "GET",
        "axios.get(params[token]",
    ),
    (
        'axios({ url: "https://api.example.com/v1/items", method: "post", headers: H })',
        "POST",
        "axios(headers[Authorization]",
    ),
    (
        'axios({ url: "https://api.example.com/v1/items", headers: H })',
        "GET",
        "axios(headers[Authorization]",
    ),
    ("axios(CONFIG)", "PUT", "axios(headers[Authorization]"),
    (
        'axios.request({ url: "https://api.example.com/v1/items", method: m, headers: H })',
        "*",
        "axios.request(headers[Authorization]",
    ),
    (
        'axios("https://api.example.com/v1/items", { method: "DELETE", headers: H })',
        "DELETE",
        "axios(headers[Authorization]",
    ),
    (
        'axios("https://api.example.com/v1/items", { headers: H })',
        "GET",
        "axios(headers[Authorization]",
    ),
]


@pytest.mark.parametrize(("call", "method", "through"), AXIOS)
@pytest.mark.parametrize(
    "line",
    [
        'import axios from "axios";',
        'const axios = require("axios");',
        'import * as axios from "axios";',
        'const axios = require("axios").default;',
    ],
)
def test_axios_takes_its_options_where_each_of_its_forms_puts_them(
    tmp_path, call, method, through, line
):
    document = scanned(
        tmp_path,
        f"""
        {line}
        const H = {{ Authorization: process.env.API_KEY }};
        const CONFIG = {{ url: "https://api.example.com/v1/items", method: "put", headers: H }};
        function go(body, m) {{ return {call}; }}
        """,
    )
    assert endpoints(document) == [(KEY, f"endpoint:{method}:api.example.com/v1/items", through)], (
        document["unresolved"]
    )


@pytest.mark.parametrize(
    "call",
    [
        'axios.get("https://api.example.com/v1/items", body, { headers: H })',
        'axios.post("https://api.example.com/v1/items", { headers: H })',
        'axios.request("https://api.example.com/v1/items", { headers: H })',
        'axios.isCancel({ url: "https://api.example.com/v1/items", headers: H })',
        'axios.create({ baseURL: "https://api.example.com", headers: H })',
        'axios.get.call(x, "https://api.example.com/v1/items", { headers: H })',
        'axios.verbs.get("https://api.example.com/v1/items", { headers: H })',
        'new axios("https://api.example.com/v1/items", { headers: H })',
    ],
)
def test_axios_options_in_the_wrong_place_carry_nothing(tmp_path, call):
    document = scanned(
        tmp_path,
        f'import axios from "axios";\nconst H = {{ Authorization: process.env.API_KEY }};\n{call};\n',
    )
    assert endpoints(document) == [] and document["unresolved"] == []


@pytest.mark.parametrize(
    ("library", "call", "target", "through"),
    [
        (
            "got",
            'got("https://api.example.com/v1/items", { headers: H })',
            "GET",
            "got(headers[Authorization]",
        ),
        (
            "got",
            'got("https://api.example.com/v1/items", { method: "POST", headers: H })',
            "POST",
            "got(headers[Authorization]",
        ),
        (
            "got",
            'got.post("https://api.example.com/v1/items", { headers: H })',
            "POST",
            "got.post(headers[Authorization]",
        ),
        (
            "got",
            'got.get("https://api.example.com/v1/items", { searchParams: { apikey: process.env.API_KEY } })',
            "GET",
            "got.get(searchParams[apikey]",
        ),
        (
            "ky",
            'ky("https://api.example.com/v1/items", { headers: H })',
            "GET",
            "ky(headers[Authorization]",
        ),
        (
            "ky",
            'ky.put("https://api.example.com/v1/items", { headers: H })',
            "PUT",
            "ky.put(headers[Authorization]",
        ),
        (
            "ky",
            'ky.get("https://api.example.com/v1/items", { searchParams: { token: process.env.API_KEY } })',
            "GET",
            "ky.get(searchParams[token]",
        ),
    ],
)
def test_got_and_ky_take_their_options_second_and_their_query_as_search_params(
    tmp_path, library, call, target, through
):
    document = scanned(
        tmp_path,
        f'import {library} from "{library}";\nconst H = {{ Authorization: process.env.API_KEY }};\n{call};\n',
    )
    assert endpoints(document) == [(KEY, f"endpoint:{target}:api.example.com/v1/items", through)]


@pytest.mark.parametrize(
    "call",
    [
        'got({ url: "https://api.example.com/v1/items", headers: H })',
        'got.post("https://api.example.com/v1/items", body, { headers: H })',
        'got.get("https://api.example.com/v1/items", { params: { apikey: process.env.API_KEY } })',
        'got.request({ url: "https://api.example.com/v1/items", headers: H })',
    ],
)
def test_got_is_not_read_as_axios(tmp_path, call):
    document = scanned(
        tmp_path,
        f'import got from "got";\nconst H = {{ Authorization: process.env.API_KEY }};\n{call};\n',
    )
    assert endpoints(document) == []


def test_the_tables_of_http_libraries_hold_what_the_tests_take_them_to_hold():
    assert sorted(HTTP_LIBS) == ["axios", "got", "ky"]
    # The body options are from each library's own type definitions (axios 1.21.1, got 16.2.0, ky 2.2.0), read 2026-11-27.
    assert HTTP_LIBS["axios"] == (
        ("post", "put", "patch"),
        ("baseURL",),
        "params",
        ("create",),
        True,
        ("data",),
    )
    assert HTTP_LIBS["got"] == (
        (),
        ("prefixUrl",),
        "searchParams",
        ("extend",),
        False,
        ("form", "json", "body"),
    )
    assert HTTP_LIBS["ky"] == (
        (),
        ("prefix", "prefixUrl", "baseUrl"),
        "searchParams",
        ("create", "extend"),
        False,
        ("json", "body"),
    )
    assert sorted(FETCH) == [
        "cross-fetch",
        "cross-fetch:fetch",
        "fetch",
        "node-fetch",
        "undici:fetch",
        "undici:request",
    ]


# --- Instances that carry a key from one call to the next ----------------------------------------------------


def test_an_instance_sends_its_keys_with_every_call_made_on_it_to_that_calls_endpoint(tmp_path):
    document = scanned(
        tmp_path,
        """
        import axios from "axios";
        const api = axios.create({ baseURL: "https://api.example.com/v1/", headers: { "X-API-Key": process.env.API_KEY } });
        const bare = axios.create();
        export async function load(id) {
          await api.get("/items");
          await api.get(`items/${id}`);
          await api.post("/items", body);
          await api.delete("https://other.example.com/hooks/1");
          await api({ url: "/whole", method: "put" });
          await api.request({ url: "/asked" });
          await api("/called", { method: "PATCH" });
          await api.get("/extra", { headers: { Authorization: process.env.SECOND_KEY } });
          await bare.get("https://api.example.com/v1/items");
          api.interceptors.request.use(fn);
          api.getUri();
        }
        """,
    )
    through = "axios.create()"
    assert endpoints(document) == [
        (KEY, "endpoint:DELETE:other.example.com/hooks/1", f"{through}.delete(headers[X-API-Key]"),
        (KEY, "endpoint:GET:api.example.com/v1/asked", f"{through}.request(headers[X-API-Key]"),
        (KEY, "endpoint:GET:api.example.com/v1/extra", f"{through}.get(headers[X-API-Key]"),
        (KEY, "endpoint:GET:api.example.com/v1/items", f"{through}.get(headers[X-API-Key]"),
        (KEY, "endpoint:GET:api.example.com/v1/items/{}", f"{through}.get(headers[X-API-Key]"),
        (KEY, "endpoint:PATCH:api.example.com/v1/called", f"{through}(headers[X-API-Key]"),
        (KEY, "endpoint:POST:api.example.com/v1/items", f"{through}.post(headers[X-API-Key]"),
        (KEY, "endpoint:PUT:api.example.com/v1/whole", f"{through}(headers[X-API-Key]"),
        (
            "env:.:SECOND_KEY",
            "endpoint:GET:api.example.com/v1/extra",
            f"{through}.get(headers[Authorization]",
        ),
    ]
    assert document["unresolved"] == []
    assert sorted({e["dst"] for e in edges(document, "on")}) == [
        "host:api.example.com",
        "host:other.example.com",
    ]


@pytest.mark.parametrize(
    "putting",
    [
        'api.defaults.headers.common["Authorization"] = `Bearer ${process.env.API_KEY}`;',
        "api.defaults.headers.common.Authorization = process.env.API_KEY;",
        'api.defaults.headers["authorization"] = process.env.API_KEY;',
        "api.defaults.headers.Authorization = process.env.API_KEY;",
        "function later() { api.defaults.headers.common.Authorization = process.env.API_KEY; }",
    ],
)
def test_a_header_put_on_an_instance_afterwards_is_carried_too(tmp_path, putting):
    document = scanned(
        tmp_path,
        f'import axios from "axios";\nconst api = axios.create({{ baseURL: "https://api.example.com" }});\n{putting}\napi.get("/items");\n',
    )
    assert [(src, dst) for src, dst, _ in endpoints(document)] == [
        (KEY, "endpoint:GET:api.example.com/items")
    ]


@pytest.mark.parametrize(
    "putting",
    [
        'api.defaults.headers.common["Accept"] = process.env.API_KEY;',
        "api.defaults.headers.common[name] = process.env.API_KEY;",
        "api.defaults.headers.post.Authorization = process.env.API_KEY;",
        "api.defaults.Authorization = process.env.API_KEY;",
        "api.headers.common.Authorization = process.env.API_KEY;",
        "other.defaults.headers.common.Authorization = process.env.API_KEY;",
        "axios.defaults.headers.common.Authorization = process.env.API_KEY;",
        "api.defaults.headers.common.Authorization += process.env.API_KEY;",
        "Authorization = process.env.API_KEY;",
    ],
)
def test_what_is_not_a_key_header_of_that_instance_is_not_carried(tmp_path, putting):
    document = scanned(
        tmp_path,
        f'import axios from "axios";\nconst api = axios.create({{ baseURL: "https://api.example.com" }});\n{putting}\napi.get("/items");\n',
    )
    assert endpoints(document) == []


@pytest.mark.parametrize(
    ("making", "call", "outcome"),
    [
        (
            'got.extend({ prefixUrl: "https://api.example.com/v1", headers: H })',
            'api.get("items")',
            "endpoint:GET:api.example.com/v1/items",
        ),
        (
            'got.extend({ prefixUrl: "https://api.example.com/v1", headers: H })',
            'api("items", { method: "POST" })',
            "endpoint:POST:api.example.com/v1/items",
        ),
        (
            'ky.create({ prefix: "https://api.example.com/v1", headers: H })',
            'api.get("items")',
            "endpoint:GET:api.example.com/v1/items",
        ),
        (
            'ky.create({ prefixUrl: "https://api.example.com/v1", headers: H })',
            'api.post("items")',
            "endpoint:POST:api.example.com/v1/items",
        ),
        (
            'ky.extend({ baseUrl: "https://api.example.com/v1", headers: H })',
            'api.put("items")',
            "endpoint:PUT:api.example.com/v1/items",
        ),
        (
            'ky.create({ prefixUrl: "https://api.example.com/v1", searchParams: { token: process.env.API_KEY } })',
            'api.get("items")',
            "endpoint:GET:api.example.com/v1/items",
        ),
        ("axios.create({ baseURL: BASE, headers: H })", 'api.get("/items")', "unresolved"),
        (
            "axios.create({ baseURL: compute(), headers: H })",
            'api.get("https://api.example.com/v1/items")',
            "endpoint:GET:api.example.com/v1/items",
        ),
        ("axios.create({ headers: H })", 'api.get("/items")', "unresolved"),
        (
            'axios.create({ baseURL: "https://api.example.com/v1", headers: H })',
            "api.get(path)",
            "unresolved",
        ),
        (
            'axios.create({ baseURL: "https://api.example.com/v1", headers: H })',
            "api.get(`${path}/x`)",
            "unresolved",
        ),
        ('axios.create({ baseURL: "https://api.example.com/v1" })', 'api.get("/items")', "nothing"),
        ("axios.create(options)", 'api.get("https://api.example.com/v1/items")', "nothing"),
        (
            'axios.extend({ baseURL: "https://api.example.com/v1", headers: H })',
            'api.get("/items")',
            "nothing",
        ),
        (
            'got.create({ prefixUrl: "https://api.example.com/v1", headers: H })',
            'api.get("items")',
            "nothing",
        ),
        (
            'new axios.create({ baseURL: "https://api.example.com/v1", headers: H })',
            'api.get("/items")',
            "nothing",
        ),
    ],
)
def test_what_makes_an_instance_and_where_it_points(tmp_path, making, call, outcome):
    document = scanned(
        tmp_path,
        f"""
        import axios from "axios";
        import got from "got";
        import ky from "ky";
        const H = {{ Authorization: process.env.API_KEY }};
        const api = {making};
        function go(path, BASE) {{ return {call}; }}
        """,
    )
    assert [dst for _, dst, _ in endpoints(document)] == (
        [outcome]
        if outcome.startswith("endpoint:")
        else (["operation:http:GET"] if outcome == "unresolved" else [])
    )
    assert [u["reason"] for u in document["unresolved"]] == (
        ["a key is sent to a URL that is not written out"] if outcome == "unresolved" else []
    )


def test_an_instance_is_known_through_one_name_or_a_field_of_this_and_no_further(tmp_path):
    document = scanned(
        tmp_path,
        """
        import axios from "axios";
        const H = { Authorization: process.env.API_KEY };
        class Client {
          http = axios.create({ baseURL: "https://one.example.com", headers: H });
          load() { return this.http.get("/a"); }
        }
        const direct = axios.create({ baseURL: "https://two.example.com", headers: H });
        const alias = direct;
        let twice = axios.create({ baseURL: "https://three.example.com", headers: H });
        twice = other;
        direct.get("/b");
        alias.get("/c");
        twice.get("/d");
        axios.create({ baseURL: "https://four.example.com", headers: H }).get("/e");
        function f(direct) { direct.get("/f"); }
        """,
        "app.ts",
    )
    assert [dst for _, dst, _ in endpoints(document)] == [
        "endpoint:GET:four.example.com/e",
        "endpoint:GET:one.example.com/a",
        "endpoint:GET:two.example.com/b",
    ]


# --- Our own routes ---------------------------------------------------------------------------------------

ROUTERS = [
    ('import express from "express";', "express()"),
    ('const express = require("express");', "express()"),
    ('import express from "express";', "express.Router()"),
    ('import { Router } from "express";', "Router()"),
    ('const { Router } = require("express");', "Router({ mergeParams: true })"),
    ('import Router from "express-promise-router";', "Router()"),
    ('import Fastify from "fastify";', "Fastify({ logger: true })"),
    ('import { fastify } from "fastify";', "fastify()"),
    ("// nothing is imported", 'require("fastify")()'),
    ('import { Hono } from "hono";', "new Hono()"),
    ('import Router from "@koa/router";', "new Router()"),
    ('const Router = require("koa-router");', "new Router()"),
]


@pytest.mark.parametrize(("line", "made"), ROUTERS)
def test_a_route_put_on_a_router_this_file_makes_reads_what_its_handler_reads(tmp_path, line, made):
    document = scanned(
        tmp_path,
        f"""
        {line}
        const app = {made};
        app.get("/items/:id", async (req, res) => {{
          res.json(await load(process.env.API_KEY));
        }});
        app.post("/items", function (req, res) {{ use(process.env.OTHER_KEY); }});
        """,
    )
    assert served(document) == [
        ("route:.:GET:/items/:id", "reads", KEY, "handler"),
        ("route:.:POST:/items", "reads", "env:.:OTHER_KEY", "handler"),
    ]
    assert [n["attrs"] for n in document["nodes"] if n["kind"] == "route"] == [
        {"method": "GET", "path": "/items/:id", "repository": "."},
        {"method": "POST", "path": "/items", "repository": "."},
    ]
    edge = next(e for e in document["edges"] if e["src"] == "route:.:GET:/items/:id")
    assert edge["evidence"] == [
        {"file": "app.js", "line": 4, "reader": "javascript.route", "text": "process.env.API_KEY"}
    ]


def test_the_table_of_route_makers_holds_what_the_tests_take_it_to_hold():
    assert sorted(ROUTE_MAKERS) == [
        "@koa/router",
        "express",
        "express-promise-router",
        "express:Router",
        "fastify",
        "fastify:fastify",
        "hono:Hono",
        "koa-router",
    ]
    assert {maker for maker, option in ROUTE_MAKERS.items() if option} == {
        "@koa/router",
        "koa-router",
        "fastify",
        "fastify:fastify",
    }


@pytest.mark.parametrize(
    ("verb", "method"),
    [
        ("get", "GET"),
        ("post", "POST"),
        ("put", "PUT"),
        ("patch", "PATCH"),
        ("delete", "DELETE"),
        ("head", "HEAD"),
        ("options", "OPTIONS"),
        ("all", "*"),
    ],
)
def test_every_verb_is_a_route_of_that_method_and_all_is_every_method(tmp_path, verb, method):
    document = scanned(
        tmp_path,
        f'const app = require("express")();\napp.{verb}("/x", (req, res) => res.send(process.env.API_KEY));\n',
    )
    assert served(document) == [(f"route:.:{method}:/x", "reads", KEY, "handler")]


def test_a_route_calls_the_endpoints_and_operations_its_handler_calls_with_the_key_each_carries(
    tmp_path,
):
    document = scanned(
        tmp_path,
        """
        import express from "express";
        import OpenAI from "openai";
        import Stripe from "stripe";
        const app = express();
        const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
        const NIST = process.env.NIST_API_KEY;
        app.post("/ask", async (req, res) => {
          const answer = await openai.chat.completions.create({});
          const cves = await fetch("https://services.nvd.nist.gov/rest/json/cves/2.0", { headers: { apiKey: NIST } });
          const stripe = new Stripe(process.env.STRIPE_KEY);
          const literal = await fetch("https://api.example.com/v1", { headers: { Authorization: "Bearer abc" } });
          res.json({ answer });
        });
        """,
    )
    assert sorted(
        (e["src"], e["kind"], e["dst"], e["attrs"])
        for e in document["edges"]
        if e["src"].startswith("route:")
    ) == [
        ("route:.:POST:/ask", "calls", "endpoint:GET:api.example.com/v1", {"how": "handler"}),
        (
            "route:.:POST:/ask",
            "calls",
            "endpoint:GET:services.nvd.nist.gov/rest/json/cves/2.0",
            {"how": "handler", "key": "env:.:NIST_API_KEY"},
        ),
        (
            "route:.:POST:/ask",
            "calls",
            "operation:openai:chat.completions.create",
            {"how": "handler", "key": "env:.:OPENAI_API_KEY"},
        ),
        (
            "route:.:POST:/ask",
            "calls",
            "provider:stripe",
            {"how": "handler", "key": "env:.:STRIPE_KEY"},
        ),
        ("route:.:POST:/ask", "reads", "env:.:NIST_API_KEY", {"how": "handler"}),
        ("route:.:POST:/ask", "reads", "env:.:STRIPE_KEY", {"how": "handler"}),
    ]
    by_name = next(
        e
        for e in document["edges"]
        if e["src"].startswith("route:") and e["dst"] == "env:.:NIST_API_KEY"
    )
    assert by_name["evidence"] == [
        {
            "file": "app.js",
            "line": 9,
            "reader": "javascript.route",
            "text": "NIST = <process.env.NIST_API_KEY>",
        }
    ]


def test_a_route_passes_through_the_functions_given_before_its_handler(tmp_path):
    document = scanned(
        tmp_path,
        """
        const express = require("express");
        const app = express();
        function requireKey(req, res, next) { if (req.get("x-api-key") !== process.env.SERVICE_KEY) return res.sendStatus(401); next(); }
        const audit = (req, res, next) => { log(process.env.AUDIT_TOKEN); next(); };
        const role = (name) => (req, res, next) => { check(process.env.ROLE_KEY); next(); };
        const wrap = (fn) => (req, res, next) => fn(req, res).catch(next);
        async function list(req, res) { res.json(process.env.LIST_KEY); }
        app.get("/plain", list);
        app.get("/guarded", requireKey, audit, list);
        app.get("/inline", (req, res, next) => { use(process.env.INLINE_KEY); next(); }, list);
        app.get("/made", role("admin"), list);
        app.get("/wrapped", wrap(async (req, res) => { res.json(process.env.WRAPPED_KEY); }));
        app.get("/wrapped-name", wrap(list));
        app.get("/several", [requireKey, audit], list);
        app.get("/unknown", imported.check, other(), 1, list);
        app.get("/none", imported.handler);
        """,
    )
    assert served(document) == [
        ("route:.:GET:/guarded", "reads", "env:.:AUDIT_TOKEN", "depends on audit"),
        ("route:.:GET:/guarded", "reads", "env:.:LIST_KEY", "handler"),
        ("route:.:GET:/guarded", "reads", "env:.:SERVICE_KEY", "depends on requireKey"),
        (
            "route:.:GET:/inline",
            "reads",
            "env:.:INLINE_KEY",
            "depends on a function written in place",
        ),
        ("route:.:GET:/inline", "reads", "env:.:LIST_KEY", "handler"),
        ("route:.:GET:/made", "reads", "env:.:LIST_KEY", "handler"),
        ("route:.:GET:/made", "reads", "env:.:ROLE_KEY", "depends on role"),
        ("route:.:GET:/plain", "reads", "env:.:LIST_KEY", "handler"),
        ("route:.:GET:/several", "reads", "env:.:AUDIT_TOKEN", "depends on audit"),
        ("route:.:GET:/several", "reads", "env:.:LIST_KEY", "handler"),
        ("route:.:GET:/several", "reads", "env:.:SERVICE_KEY", "depends on requireKey"),
        ("route:.:GET:/unknown", "reads", "env:.:LIST_KEY", "handler"),
        ("route:.:GET:/wrapped", "reads", "env:.:WRAPPED_KEY", "handler"),
        ("route:.:GET:/wrapped-name", "reads", "env:.:LIST_KEY", "handler"),
    ]


def test_what_a_router_uses_is_passed_through_by_every_route_of_it_and_of_no_other(tmp_path):
    document = scanned(
        tmp_path,
        """
        import express, { Router } from "express";
        const app = express();
        const admin = Router();
        const open = Router();
        function requireKey(req, res, next) { check(process.env.SERVICE_KEY); next(); }
        admin.use(requireKey, (req, res, next) => { log(process.env.AUDIT_TOKEN); next(); });
        admin.use("/static", requireKey);
        admin.get("/users", (req, res) => res.json(process.env.USERS_KEY));
        open.get("/health", (req, res) => res.json(process.env.HEALTH_KEY));
        """,
    )
    assert served(document) == [
        ("route:.:GET:/health", "reads", "env:.:HEALTH_KEY", "handler"),
        (
            "route:.:GET:/users",
            "reads",
            "env:.:AUDIT_TOKEN",
            "depends on a function written in place",
        ),
        ("route:.:GET:/users", "reads", "env:.:SERVICE_KEY", "depends on requireKey"),
        ("route:.:GET:/users", "reads", "env:.:USERS_KEY", "handler"),
    ]


def test_a_router_mounted_in_the_same_file_has_its_routes_under_that_path(tmp_path):
    document = scanned(
        tmp_path,
        """
        import express, { Router } from "express";
        const app = express();
        const api = Router();
        const v1 = Router();
        const both = Router();
        const nowhere = Router();
        const h = (req, res) => res.json(process.env.API_KEY);
        api.get("/status", h);
        v1.get("/items", h);
        both.get("/ping", h);
        nowhere.get("/lost", h);
        api.use("/v1/", v1);
        app.use("/api", limiter, api);
        app.use("/a", both);
        app.use("/b", both);
        app.use(prefix, nowhere);
        app.get("/", h);
        """,
    )
    assert node_ids(document, "route") == [
        "route:.:GET:/",
        "route:.:GET:/a/ping",
        "route:.:GET:/api/status",
        "route:.:GET:/api/v1/items",
        "route:.:GET:/b/ping",
    ]
    # A router put under a path that is not written out is under a path that is not known.
    assert [(u["line"], u["reader"], u["text"]) for u in document["unresolved"]] == [
        (11, "javascript.route", ".get(...)")
    ]


def test_mounts_are_followed_a_few_levels_and_past_that_the_path_is_not_known(tmp_path):
    def chain(levels: int) -> str:
        lines = [
            'import { Router } from "express";',
            "const h = (req, res) => res.json(process.env.API_KEY);",
        ]
        lines += [f"const r{i} = Router();" for i in range(levels + 1)]
        lines += [f'r{i}.use("/p{i}", r{i + 1});' for i in range(levels)]
        return "\n".join([*lines, f'r{levels}.get("/leaf", h);']) + "\n"

    within = scanned(tmp_path / "within", chain(javascript.MAX_MOUNTS))
    assert (
        node_ids(within, "route") == ["route:.:GET:/p0/p1/p2/p3/leaf"]
        and within["unresolved"] == []
    )
    beyond = scanned(tmp_path / "beyond", chain(javascript.MAX_MOUNTS + 1))
    assert node_ids(beyond, "route") == [] and [u["text"] for u in beyond["unresolved"]] == [
        ".get(...)"
    ]
    # A router mounted on itself has no path that can be written down, and looking for one ends.
    loop = scanned(
        tmp_path / "loop",
        'import { Router } from "express";\nconst r = Router();\nr.use("/again", r);\nr.get("/x", (q, s) => s.json(process.env.API_KEY));\n',
    )
    assert node_ids(loop, "route") == [] and [u["text"] for u in loop["unresolved"]] == [
        ".get(...)"
    ]


def test_a_chain_from_route_puts_each_verb_on_the_one_path(tmp_path):
    document = scanned(
        tmp_path,
        """
        const router = require("express").Router();
        const key = () => process.env.API_KEY;
        router.route("/items/:id")
          .get((req, res) => res.json(process.env.GET_KEY))
          .put(check, (req, res) => res.json(process.env.PUT_KEY))
          .all((req, res) => res.json(key()));
        function check(req, res, next) { verify(process.env.CHECK_KEY); next(); }
        router.route(path).get((req, res) => res.json(process.env.LOST_KEY));
        router.route("/alone");
        other.route("/x").get((req, res) => res.json(process.env.NOT_OURS));
        """,
    )
    assert served(document) == [
        ("route:.:GET:/items/:id", "reads", "env:.:GET_KEY", "handler"),
        ("route:.:PUT:/items/:id", "reads", "env:.:CHECK_KEY", "depends on check"),
        ("route:.:PUT:/items/:id", "reads", "env:.:PUT_KEY", "handler"),
    ]
    assert [(u["line"], u["reader"], u["reason"], u["text"]) for u in document["unresolved"]] == [
        (8, "javascript.route", "a route whose path or methods are not written out", ".get(...)")
    ]


def test_a_prefix_given_when_the_router_is_made_stands_in_front_of_its_routes(tmp_path):
    document = scanned(
        tmp_path,
        """
        import Router from "@koa/router";
        import Fastify from "fastify";
        const h = (ctx) => { ctx.body = process.env.API_KEY; };
        const koa = new Router({ prefix: "/api/" });
        const plain = new Router({});
        const computed = new Router({ prefix: base });
        const app = Fastify({ prefix: "/v2" });
        koa.get("/items", h);
        plain.get("/items", h);
        computed.get("/items", h);
        app.get("/items", { preHandler: check }, h);
        """,
    )
    assert node_ids(document, "route") == [
        "route:.:GET:/api/items",
        "route:.:GET:/items",
        "route:.:GET:/v2/items",
    ]
    assert [(u["line"], u["text"]) for u in document["unresolved"]] == [(10, ".get(...)")]


def test_fastify_routes_can_be_written_as_one_object(tmp_path):
    document = scanned(
        tmp_path,
        """
        const app = require("fastify")();
        const list = async (request, reply) => reply.send(process.env.LIST_KEY);
        app.route({ method: "GET", url: "/items", handler: list });
        app.route({ method: ["put", "PATCH"], url: "/items/:id", handler: async () => process.env.WRITE_KEY });
        app.route({ method: verbs, url: "/computed", handler: list });
        app.route({ method: ["GET", 1], url: "/mixed", handler: list });
        app.route({ method: "GET", url: path, handler: list });
        app.route({ method: "GET", url: "/imported", handler: imported.handler });
        app.route({ url: "/no-method", handler: list });
        app.route({ method: "GET", handler: list });
        app.route(options);
        app.route();
        """,
    )
    assert served(document) == [
        ("route:.:GET:/items", "reads", "env:.:LIST_KEY", "handler"),
        ("route:.:PATCH:/items/:id", "reads", "env:.:WRITE_KEY", "handler"),
        ("route:.:PUT:/items/:id", "reads", "env:.:WRITE_KEY", "handler"),
    ]
    assert [(u["line"], u["text"]) for u in document["unresolved"]] == [
        (5, ".route(...)"),
        (6, ".route(...)"),
        (7, ".route(...)"),
    ]


@pytest.mark.parametrize(
    "registration",
    [
        "app.get(path, (req, res) => res.json(process.env.API_KEY));",
        "app.get(`/items/${kind}`, (req, res) => res.json(process.env.API_KEY));",
        "app.get((req, res) => res.json(process.env.API_KEY));",
        'app.get("no-leading-slash", (req, res) => res.json(process.env.API_KEY));',
        'app.get("/has space", (req, res) => res.json(process.env.API_KEY));',
        "app.get(...args, (req, res) => res.json(process.env.API_KEY));",
    ],
)
def test_a_route_whose_path_is_not_written_out_is_unresolved_and_serves_nothing(
    tmp_path, registration
):
    document = scanned(tmp_path, f'const app = require("express")();\n{registration}\n')
    assert node_ids(document, "route") == []
    assert [(u["line"], u["reader"], u["text"]) for u in document["unresolved"]] == [
        (2, "javascript.route", ".get(...)")
    ]
    assert reads(document) == [(KEY, 2)]


@pytest.mark.parametrize(
    "code",
    [
        'app.get("/x", (req, res) => res.json(process.env.API_KEY));',
        'function register(app) { app.get("/x", (req, res) => res.json(process.env.API_KEY)); }',
        'const app = makeApp();\napp.get("/x", (req, res) => res.json(process.env.API_KEY));',
        'import express from "./express";\nconst app = express();\napp.get("/x", (req, res) => res.json(process.env.API_KEY));',
        'const cache = new Map();\ncache.get("/x", () => process.env.API_KEY);',
        'import axios from "axios";\naxios.get("/x", () => process.env.API_KEY);',
        'const app = require("express")();\napp.listen(3000, () => log(process.env.API_KEY));',
        'const app = require("express")();\napp.set("/x", () => process.env.API_KEY);',
        'const app = require("express")();\napp["get"]("/x", () => process.env.API_KEY);',
        'const app = require("express")();\nnew app.get("/x", () => process.env.API_KEY);',
        'let app = require("express")();\napp = other;\napp.get("/x", () => process.env.API_KEY);',
        'const app = require("express");\napp.get("/x", () => process.env.API_KEY);',
    ],
)
def test_what_is_not_put_on_a_router_this_file_makes_is_not_a_route(tmp_path, code):
    document = scanned(tmp_path, code + "\n")
    assert node_ids(document, "route") == []
    assert [u for u in document["unresolved"] if u["reader"] == "javascript.route"] == []
    assert [target for target, _ in reads(document)] == [KEY]


def test_a_route_reads_through_nested_functions_and_not_what_lies_outside_its_handler(tmp_path):
    document = scanned(
        tmp_path,
        """
        const app = require("express")();
        const OUTSIDE = process.env.OUTSIDE_KEY;
        const UNUSED = process.env.UNUSED_KEY;
        function helper() { return process.env.HELPER_KEY; }
        app.get("/x", (req, res) => {
          const inner = () => [1].map(() => process.env.NESTED_KEY);
          const local = process.env.LOCAL_KEY;
          res.json({ a: OUTSIDE, b: helper(), c: local, d: UNKNOWN, e: req.query.OUTSIDE });
        });
        """,
    )
    assert served(document) == [
        ("route:.:GET:/x", "reads", "env:.:LOCAL_KEY", "handler"),
        ("route:.:GET:/x", "reads", "env:.:NESTED_KEY", "handler"),
        ("route:.:GET:/x", "reads", "env:.:OUTSIDE_KEY", "handler"),
    ]
    local = next(
        e
        for e in document["edges"]
        if e["src"].startswith("route:") and e["dst"] == "env:.:LOCAL_KEY"
    )
    assert [(ev["line"], ev["text"]) for ev in local["evidence"]] == [
        (7, "process.env.LOCAL_KEY"),
        (8, "local = <process.env.LOCAL_KEY>"),
    ]


NEST_CONTROLLER = """
import {{ Controller, Get, Post, Put, Patch, Delete, Head, Options, All, UseGuards }} from "@nestjs/common";
import OpenAI from "openai";

class ApiKeyGuard {{
  canActivate(context) {{ return context.header === process.env.SERVICE_KEY; }}
  helper() {{ return process.env.GUARD_HELPER_KEY; }}
}}
class RoleGuard {{ canActivate() {{ return process.env.ROLE_KEY; }} }}

{controller}
export class OrdersController {{
  openai = new OpenAI({{ apiKey: process.env.OPENAI_API_KEY }});

  @Get()
  list() {{ return process.env.LIST_KEY; }}

  @Get(":id")
  @UseGuards(RoleGuard, ImportedGuard)
  one() {{ return this.openai.chat.completions.create({{}}); }}

  @Post("/bulk/")
  create() {{ return process.env.CREATE_KEY; }}

  @All("any")
  any() {{ return process.env.ANY_KEY; }}

  notARoute() {{ return process.env.PLAIN_KEY; }}

  @Other("x")
  decorated() {{ return process.env.OTHER_KEY; }}
}}
"""


@pytest.mark.parametrize(
    ("controller", "prefix"),
    [
        ('@Controller("orders")', "/orders"),
        ('@Controller("/orders/")', "/orders"),
        ("@Controller()", ""),
        ('@Controller({ path: "orders", scope: 1 })', "/orders"),
        ("@Controller({ host: h })", ""),
        ('@UseGuards(ApiKeyGuard)\n@Controller("v1/orders")', "/v1/orders"),
    ],
)
@pytest.mark.parametrize("name", ["orders.controller.ts", "orders.controller.js"])
def test_a_nest_controller_serves_a_route_for_each_decorated_method(
    tmp_path, controller, prefix, name
):
    document = scanned(tmp_path, NEST_CONTROLLER.format(controller=controller), name)
    guarded = "ApiKeyGuard" in controller
    expected = [
        (f"route:.:*:{prefix}/any", "reads", "env:.:ANY_KEY", "handler"),
        (f"route:.:GET:{prefix or '/'}", "reads", "env:.:LIST_KEY", "handler"),
        (
            f"route:.:GET:{prefix}/:id",
            "calls",
            "operation:openai:chat.completions.create",
            "handler",
        ),
        (f"route:.:GET:{prefix}/:id", "reads", "env:.:ROLE_KEY", "depends on RoleGuard"),
        (f"route:.:POST:{prefix}/bulk", "reads", "env:.:CREATE_KEY", "handler"),
    ]
    if guarded:
        for route_id in (
            f"route:.:*:{prefix}/any",
            f"route:.:GET:{prefix}",
            f"route:.:GET:{prefix}/:id",
            f"route:.:POST:{prefix}/bulk",
        ):
            expected += [
                (route_id, "reads", "env:.:GUARD_HELPER_KEY", "depends on ApiKeyGuard"),
                (route_id, "reads", "env:.:SERVICE_KEY", "depends on ApiKeyGuard"),
            ]
    assert served(document) == sorted(expected)
    assert [u for u in document["unresolved"] if u["reader"] == "javascript.route"] == []
    assert document["notes"] == []


@pytest.mark.parametrize(
    ("controller", "method", "text"),
    [
        ("@Controller(prefix)", '@Get("x")', "@Get(...)"),
        ('@Controller(["a", "b"])', '@Get("x")', "@Get(...)"),
        ('@Controller("orders")', "@Get(path)", "@Get(...)"),
        ('@Controller("orders")', '@Post(["a", "b"])', "@Post(...)"),
        ('@Controller("orders")', '@Get("has space")', "@Get(...)"),
        ("@Controller({ path: p })", '@Get("x")', "@Get(...)"),
        # A version may stand in front of the path, or not: that is set where the application is made.
        ('@Controller({ path: "orders", version: "1" })', '@Get("x")', "@Get(...)"),
        ('@Controller("orders")', '@Get("x")\n  @Version("2")', "@Get(...)"),
    ],
)
def test_a_nest_route_whose_path_is_not_written_out_is_unresolved(
    tmp_path, controller, method, text
):
    code = f'import {{ Controller, Get, Post, Version }} from "@nestjs/common";\n{controller}\nclass C {{\n  {method}\n  m() {{ return process.env.API_KEY; }}\n}}\n'
    document = scanned(tmp_path, code, "c.ts")
    assert node_ids(document, "route") == []
    assert [(u["line"], u["reader"], u["text"]) for u in document["unresolved"]] == [
        (4, "javascript.route", text)
    ]


@pytest.mark.parametrize(
    "code",
    [
        'import { Get } from "@nestjs/common";\nclass C {\n  @Get("x")\n  m() { return process.env.API_KEY; }\n}',
        'import { Controller, Get } from "./mine";\n@Controller("a")\nclass C {\n  @Get("x")\n  m() { return process.env.API_KEY; }\n}',
        'import { Controller } from "@nestjs/common";\n@Controller("a")\nclass C {\n  @Get("x")\n  m() { return process.env.API_KEY; }\n}',
        'import { Controller, Get } from "@nestjs/common";\n@Controller\nclass C {\n  @Get\n  m() { return process.env.API_KEY; }\n}',
        'import { Controller, Get } from "@nestjs/common";\n@Controller("a")\nclass C {\n  @Get("x")\n  field = () => process.env.API_KEY;\n  m() { return process.env.OTHER_KEY; }\n}',
        # A decorator in front of something that is no method does not pass to the method after it.
        'import { Controller, Get } from "@nestjs/common";\n@Controller("a")\nclass C {\n  first() {}\n  @Get("x")\n  +* 2;\n  m() { return process.env.OTHER_KEY; }\n}',
        'import { Get } from "@nestjs/common";\nimport { Controller } from "./mine";\n@Controller("a")\nclass C {\n  @Get("x")\n  m() { return process.env.API_KEY; }\n}',
        'import { Controller, Get } from "@nestjs/common";\nclass C {\n  @Get("x")\n  m() { return process.env.API_KEY; }\n}\n@Controller("a")\nclass D {}',
    ],
)
def test_what_is_not_a_decorated_method_of_a_nest_controller_is_not_a_route(tmp_path, code):
    document = scanned(tmp_path, code + "\n", "c.ts")
    assert node_ids(document, "route") == []
    assert [u for u in document["unresolved"] if u["reader"] == "javascript.route"] == []


@pytest.mark.parametrize(
    ("rel", "repository", "path"),
    [
        ("app/api/orders/route.ts", ".", "/api/orders"),
        ("app/route.js", ".", "/"),
        ("src/app/api/orders/route.tsx", ".", "/api/orders"),
        ("apps/web/app/api/orders/route.jsx", ".", "/api/orders"),
        ("app/api/orders/[id]/route.ts", ".", "/api/orders/{id}"),
        ("app/api/[...slug]/route.ts", ".", "/api/{...slug}"),
        ("app/api/[[...slug]]/route.ts", ".", "/api/{...slug}"),
        ("app/(admin)/api/(v1)/users/route.ts", ".", "/api/users"),
        ("app/api/.well-known/x~y/route.ts", ".", "/api/.well-known/x~y"),
        ("github.com/acme/app/src/app/hooks/route.ts", "github.com/acme/app", "/hooks"),
        ("github.com/acme/web/app/hooks/route.ts", "github.com/acme/web", "/hooks"),
        ("app/api/orders/page.ts", ".", None),
        ("app/api/orders/route.mjs", ".", None),
        ("app/api/orders/routes.ts", ".", None),
        ("app/api/orders/my-route.ts", ".", None),
        ("api/orders/route.ts", ".", None),
        ("route.ts", ".", None),
        ("application/api/route.ts", ".", None),
        ("app/api/app/route.ts", ".", None),
        ("packages/app/app/api/route.ts", ".", None),
        ("app/@modal/api/route.ts", ".", None),
        ("app/api/has space/route.ts", ".", None),
        ("app/api/[id/route.ts", ".", None),
        ("github.com/acme/app/hooks/route.ts", "github.com/acme/app", None),
    ],
)
def test_a_next_route_file_serves_the_path_of_the_directory_it_is_in(rel, repository, path):
    assert next_path(rel, repository) == path


def test_a_next_route_file_serves_one_route_for_each_method_it_exports_a_function_as(tmp_path):
    root = write_tree(
        tmp_path,
        {
            "web/.git/HEAD": "ref: refs/heads/main\n",
            "web/src/app/api/orders/[id]/route.ts": """
                import Anthropic from "@anthropic-ai/sdk";
                const client = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY });
                const shared = async (request: Request) => Response.json(process.env.SHARED_KEY);
                export async function GET(request: Request) { return Response.json(await client.messages.create({})); }
                export const POST = async (request: Request) => Response.json(process.env.POST_KEY);
                export const PUT = shared, PATCH = shared;
                export function helper() { return process.env.HELPER_KEY; }
                export const DELETE = imported;
                export const dynamic = "force-dynamic";
                export default function page() { return process.env.DEFAULT_KEY; }
                export { shared as HEAD };
                function OPTIONS() { return process.env.NOT_EXPORTED_KEY; }
                export const { TRACE } = handlers;
                """,
            "web/src/app/api/orders/[id]/page.ts": "export async function GET() { return process.env.PAGE_KEY; }\n",
        },
    )
    document = scan(root)
    assert served(document) == [
        (
            "route:web:GET:/api/orders/{id}",
            "calls",
            "operation:anthropic:messages.create",
            "handler",
        ),
        ("route:web:PATCH:/api/orders/{id}", "reads", "env:web:SHARED_KEY", "handler"),
        ("route:web:POST:/api/orders/{id}", "reads", "env:web:POST_KEY", "handler"),
        ("route:web:PUT:/api/orders/{id}", "reads", "env:web:SHARED_KEY", "handler"),
    ]


# --- Files that are not what they seem ----------------------------------------------------------------------


def notes(document: dict) -> list[tuple[str, str]]:
    return [(n["file"], n["kind"]) for n in document["notes"]]


def test_a_file_with_syntax_errors_is_read_where_the_parser_recovered_and_says_so(tmp_path):
    document = scanned(
        tmp_path,
        """
        import Stripe from "stripe";
        const good = process.env.GOOD_KEY;
        const broken = process.env.BROKEN_KEY +* 2;
        new Stripe(process.env.SENT_KEY);
        new Stripe(process.env.LOST_KEY +* 2);
        fetch("https://api.example.com/v1", { headers: { Authorization: process.env.HEADER_KEY } }, () => { oops +* 1; });
        fetch("https://api.example.com/v2", { headers: { Authorization: process.env.BAD_HEADER_KEY +* 1 } });
        """,
    )
    assert notes(document) == [("app.js", "javascript-partly-parsed")]
    assert document["notes"][0]["detail"] == javascript.PARTLY_PARSED
    assert javascript.PARTLY_PARSED.startswith(
        "the parser did not accept all of it (a syntax error, or syntax newer than its grammar)"
    )
    assert sent(document) == [
        ("env:.:HEADER_KEY", "endpoint:GET:api.example.com/v1"),
        ("env:.:SENT_KEY", "provider:stripe"),
    ]
    assert "env:.:GOOD_KEY" in node_ids(document, "env")
    assert document["unresolved"] == []


@pytest.mark.parametrize(
    "code",
    [
        "const x = process.env.API_KEY;\nconst y = ;\n",
        "function f( { return process.env.API_KEY; }\nconst x = process.env.API_KEY;\n",
        "const x = process.env.API_KEY;\n}}}}\n",
        "const x = process.env.API_KEY;\nclass {\n",
        "const x = process.env.API_KEY;\nconst s = 'unterminated\n",
        "@@@\nconst x = process.env.API_KEY;\n",
        "const x: = process.env.API_KEY;\nconst y = process.env.API_KEY;\n",
    ],
)
def test_a_syntax_error_elsewhere_in_the_file_does_not_lose_a_read(tmp_path, code):
    document = scanned(tmp_path, code, "app.ts")
    assert notes(document) == [("app.ts", "javascript-partly-parsed")]
    assert {target for target, _ in reads(document)} == {KEY}


def test_a_broken_declaration_binds_its_names_to_nothing_known(tmp_path):
    document = scanned(
        tmp_path,
        'import Stripe from "stripe";\nconst key = process.env.API_KEY || +* 1;\nfetch = +* 1;\nnew Stripe(key);\nfetch("https://api.example.com", { headers: { Authorization: process.env.OTHER } });\n',
    )
    assert sent(document) == []
    assert unresolved(document) == [(4, "javascript.key-sent", "stripe(argument 1=...)")]


@pytest.mark.parametrize("name", ["app.min.js", "vendor.min.mjs", "lib.MIN.cjs"])
def test_a_file_named_as_minified_is_not_parsed(tmp_path, name):
    document = scanned(tmp_path, "const x = process.env.API_KEY;\n", name)
    assert notes(document) == [(name, "javascript-minified")]
    assert reads(document) == []


def test_a_file_with_a_line_no_person_wrote_is_not_parsed_and_one_just_under_the_bound_is(tmp_path):
    padding = "a" * (javascript.MAX_LINE - len("const x = process.env.API_KEY; //"))
    document = scanned(tmp_path, f"const x = process.env.API_KEY; //{padding}\n")
    assert notes(document) == [] and [target for target, _ in reads(document)] == [KEY]
    document = scanned(tmp_path, f"const y = 1;\nconst x = process.env.API_KEY; //{padding}a\n")
    assert notes(document) == [("app.js", "javascript-minified")]
    assert (
        document["notes"][0]["detail"]
        == "looks built or minified, so it was not parsed; line patterns still apply"
    )
    assert reads(document) == []


def test_line_patterns_still_apply_to_a_file_that_is_not_parsed(tmp_path):
    document = scanned(
        tmp_path,
        'const arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/app-AbCdEf"; const x = process.env.API_KEY;\n',
        "bundle.min.js",
    )
    assert node_ids(document, "aws-secretsmanager") == [
        "aws-sm:arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/app-AbCdEf"
    ]
    assert node_ids(document, "env") == []


@pytest.mark.parametrize("name", ["env.d.ts", "types/global.d.mts", "legacy.D.CTS"])
def test_a_declaration_file_holds_no_code_and_is_not_parsed(tmp_path, name):
    document = scanned(
        tmp_path, "declare const x = process.env.API_KEY;\nconst y = process.env.API_KEY;\n", name
    )
    assert reads(document) == [] and document["notes"] == []


@pytest.mark.parametrize(
    "skipped",
    ["node_modules", ".next", ".nuxt", ".svelte-kit", ".turbo", ".yarn", "bower_components"],
)
def test_directories_of_installed_and_built_code_are_not_walked(tmp_path, skipped):
    root = write_tree(
        tmp_path,
        {
            f"{skipped}/pkg/index.js": "const x = process.env.INSTALLED;\n",
            "src/index.js": "const x = process.env.API_KEY;\n",
        },
    )
    document = scan(root)
    assert reads(document) == [(KEY, 1)]
    assert document["files"]["read"] == 1


@pytest.mark.parametrize(
    "name", ["a.vue", "a.svelte", "a.coffee", "a.js.map", "a.jsonc", "a.es6", "a.tsbuildinfo"]
)
def test_only_the_extensions_the_grammars_cover_are_read_as_javascript(tmp_path, name):
    document = scanned(tmp_path, "const x = process.env.API_KEY;\n", name)
    assert reads(document) == [] and document["files"]["read"] == 0


def test_lines_are_counted_by_newlines_like_every_other_reader(tmp_path):
    path = tmp_path / "app.js"
    path.write_bytes(
        "\ufeff// é\r\nconst a = 'x\\\ny';\rconst b = 1;\u2028const c = process.env.FIRST;\r\n\r\nconst d = process.env.SECOND;\n".encode()
    )
    document = scan(str(tmp_path))
    assert reads(document) == [("env:.:FIRST", 3), ("env:.:SECOND", 5)]


def test_text_from_the_file_reaches_the_graph_only_as_checked_names(tmp_path):
    odd = "weird‮\u0007name"
    document = scanned(
        tmp_path,
        f"""
        import Stripe from "stripe";
        const app = require("express")();
        function {"x" * 300}(req, res, next) {{ use(process.env.LONG_KEY); next(); }}
        app.get("/x", {"x" * 300}, (req, res) => {{
          const {odd} = process.env.API_KEY;
          new Stripe({odd});
        }});
        """,
    )
    text = to_json(document)
    assert "\u0007" not in text and "x" * 201 not in text
    assert (
        "route:.:GET:/x",
        "reads",
        "env:.:LONG_KEY",
        "depends on a function written in place",
    ) in served(document)
    assert all(len(ev["text"]) <= 200 for e in document["edges"] for ev in e["evidence"])


def test_the_same_tree_gives_the_same_bytes(tmp_path):
    files = {
        "b/server.ts": NEST_CONTROLLER.format(controller='@Controller("orders")'),
        "a/app.js": 'const app = require("express")();\napp.get("/x", (q, s) => fetch(`https://api.example.com/${q.id}`, { headers: { Authorization: process.env.API_KEY } }));\n',
        "a/broken.js": "const x = process.env.API_KEY +* 1;\n",
    }
    root = write_tree(tmp_path, files)
    first = to_json(scan(root))
    assert all(to_json(scan(root)) == first for _ in range(3))


# --- The parser must not take the scan down ------------------------------------------------------------------

HOSTILE = [
    "{a:", "<a>(", "label:{", "(", "[", "{", "a?b:", "a.", "a+", "!", "a=>", "`${", "f(", "new a(", "class a{b(){", "(a,", "[{", "async(",
    "function(){", "a??", "typeof ", "'\"`", "@#%^&*~", "/a/ /", "a as ", "A<", "if(a)", "x={a:", "process.env.",
]  # fmt: skip

RUN_ALL = """
import json
import sys
from keylineage.model import Facts
from keylineage.readers import javascript

def run(name, unit, size):
    print(name, json.dumps(unit), size, flush=True)
    line = unit * (4000 // len(unit)) + chr(10)
    facts = Facts()
    javascript.read(name, (line * (size // len(line) + 1))[:size], ".", facts)
    assert not any(note.kind == "javascript-minified" for note in facts.notes)

for name in ("hostile.js", "hostile.ts", "hostile.tsx"):
    for unit in json.loads(sys.argv[1]):
        run(name, unit, 24 * 1024)
# Big enough that the smallest stack a file is given is not enough for it: about 19 MiB is used.
run("hostile.js", "{a:", 512 * 1024)
run("hostile.tsx", "<a>(", 512 * 1024)
print("done")
"""


def test_shapes_that_overflow_an_ordinary_stack_in_the_parser_are_read_without_a_crash():
    # Repeated `{a:` makes the parser recurse once for each: a few hundred kilobytes of it overflow
    # the 8 MiB an ordinary main thread has, and 14 KiB the 512 KiB an ordinary thread has. Run in a
    # process of its own, so that a crash fails this test and takes nothing else with it.

    done = subprocess.run(
        [sys.executable, "-c", RUN_ALL, json.dumps(HOSTILE)],
        capture_output=True,
        text=True,
        timeout=600,
        env={**os.environ, "PYTHONPATH": "src"},
    )
    lines = done.stdout.strip().splitlines()
    assert done.returncode == 0 and lines[-1:] == ["done"], (
        lines[-1:],
        done.returncode,
        done.stderr[-600:],
    )
    assert len(lines) == 3 * len(HOSTILE) + 3


def test_the_stack_a_file_is_parsed_on_grows_with_the_file(monkeypatch):
    asked: list[int] = []
    real = javascript._on_own_stack
    monkeypatch.setattr(
        javascript, "_on_own_stack", lambda size, work: asked.append(size) or real(size, work)
    )
    javascript.read("small.js", "const x = 1;\n", ".", Facts())
    javascript.read("large.js", "const x = 1;\n" * 100_000, ".", Facts())
    megabyte = 1024 * 1024
    assert asked == [javascript.MIN_STACK_BYTES, 318 * megabyte]
    assert (
        16 * megabyte == javascript.MIN_STACK_BYTES and javascript.STACK_BYTES_PER_INPUT_BYTE == 256
    )
    assert all(size % megabyte == 0 for size in asked)


def test_the_thread_gets_the_stack_asked_for_and_the_setting_is_put_back(monkeypatch):

    ran: list[str] = []
    before = threading.stack_size()
    assert (
        javascript._on_own_stack(
            32 * 1024 * 1024, lambda: ran.append(threading.current_thread().name)
        )
        is True
    )
    assert ran == ["keylineage-javascript"]
    assert threading.stack_size() == before
    sizes: list[int] = []
    real = threading.stack_size
    monkeypatch.setattr(
        threading, "stack_size", lambda *size: sizes.append(size[0] if size else -1) or real(*size)
    )
    javascript._on_own_stack(32 * 1024 * 1024, lambda: None)
    assert sizes == [32 * 1024 * 1024, before]


def test_a_thread_that_cannot_be_started_is_a_note_and_not_a_failure(monkeypatch):

    def refuse(self):
        raise RuntimeError("can't start new thread")

    before = threading.stack_size()
    monkeypatch.setattr(threading.Thread, "start", refuse)
    facts = Facts()
    javascript.read("app.js", "const x = process.env.API_KEY;\n", ".", facts)
    assert [(note.file, note.kind, note.detail) for note in facts.notes] == [
        (
            "app.js",
            "javascript-not-parsed",
            "no thread with a large enough stack could be started; line patterns still apply",
        )
    ]
    assert facts.nodes == {} and threading.stack_size() == before


def test_an_error_while_reading_is_raised_where_the_reader_was_called(monkeypatch):
    def fail(f, grammar, data):
        held = [0] * 10
        raise ValueError(f"reading failed with {len(held)} things held")

    monkeypatch.setattr(javascript, "_read_tree", fail)
    with pytest.raises(ValueError, match="reading failed with 10 things held") as raised:
        javascript.read("app.js", "const x = 1;\n", ".", Facts())
    # What the failing frame held is let go of on the thread that held it.
    last = raised.value.__traceback__
    while last.tb_next is not None:
        last = last.tb_next
    assert last.tb_frame.f_code.co_name == "fail" and "held" not in last.tb_frame.f_locals


def test_very_deep_and_very_wide_code_is_read_in_bounded_time(tmp_path):

    shapes = {
        "nested calls": "f(" * 20_000 + "process.env.API_KEY" + ")" * 20_000,
        "nested arrows": "const f = " + "() => " * 20_000 + "process.env.API_KEY;",
        "long member chain": "const x = a" + ".b" * 50_000 + "; const y = process.env.API_KEY;",
        "long plus chain": "const x = 'a'"
        + " + b" * 50_000
        + "; fetch(x, { headers: { Authorization: process.env.API_KEY } });",
        "many properties": "const o = {"
        + ", ".join(f"k{i}: {i}" for i in range(50_000))
        + "};"
        + "fetch('https://api.example.com', o);" * 2_000
        + "const y = process.env.API_KEY;",
        "many declarations": "\n".join(f"const k{i} = k{i - 1};" for i in range(1, 50_000))
        + "\nconst k0 = process.env.API_KEY;",
        "many routes": "const app = require('express')();\n"
        + "\n".join(
            f"app.get('/r{i}', (q, s) => s.json(process.env.API_KEY));" for i in range(5_000)
        ),
        "wrapped": "const x = " + "(" * 20_000 + "process.env.API_KEY" + ")" * 20_000 + ";",
        "many mounts": "const { Router } = require('express');\nconst r = Router();\n"
        + "\n".join("r.use('/p', r);" for _ in range(5_000))
        + "\nr.get('/x', () => process.env.API_KEY);",
    }
    for name, code in shapes.items():
        lines = (
            "\n".join(code[i : i + 8_000] for i in range(0, len(code), 8_000))
            if "\n" not in code
            else code
        )
        # The time this process spent reading (the reader's own thread included), not the clock's: the clock's
        # waiting under load does not count. Under load, the clock ran past the bound on code that took 1.5 s alone.
        started = time.process_time()
        document = scanned(tmp_path, lines + "\n")
        elapsed = time.process_time() - started
        assert elapsed < 20, (name, elapsed)
        assert KEY in node_ids(document, "env") or name == "nested arrows", name


# --- The bounds, from both sides ----------------------------------------------------------------------------


def wrapped(expression: str, times: int) -> str:
    return "(" * times + expression + ")" * times


def test_brackets_are_looked_through_as_far_as_the_bound(tmp_path):
    # Once where the key is taken, and once more where it is followed.
    code = 'import Stripe from "stripe";\nnew Stripe({});\n'
    assert sent(
        scanned(tmp_path, code.format(wrapped("process.env.API_KEY", 2 * javascript.MAX_WRAP)))
    ) == [(KEY, "provider:stripe")]
    document = scanned(
        tmp_path, code.format(wrapped("process.env.API_KEY", 2 * javascript.MAX_WRAP + 1))
    )
    assert sent(document) == [] and unresolved(document) == [
        (2, "javascript.key-sent", "stripe(argument 1=...)")
    ]
    assert reads(document) == [(KEY, 2)]


def nested(statement: str, times: int) -> str:
    return "(() => { " * times + statement + " })();" * times


def test_this_is_looked_for_as_far_out_as_the_bound(tmp_path):
    # The method and the class are two of the scopes looked at.
    code = "class A {{\n  env = process.env;\n  m() {{ {} }}\n}}\n"
    assert reads(
        scanned(tmp_path, code.format(nested("use(this.env.API_KEY);", javascript.MAX_SCOPES - 2)))
    ) == [(KEY, 3)]
    assert (
        reads(
            scanned(
                tmp_path, code.format(nested("use(this.env.API_KEY);", javascript.MAX_SCOPES - 1))
            )
        )
        == []
    )


def test_a_route_is_looked_for_as_far_out_as_the_bound(tmp_path):
    # `import.meta` is no name to look up, so the read is seen at any depth, and only the route is lost.
    code = 'const app = require("express")();\napp.get("/x", (req, res) => {{ {} }});\n'
    read = [("env:.:API_KEY", 2)]
    document = scanned(
        tmp_path,
        code.format(nested("use(import.meta.env.API_KEY);", javascript.MAX_SCOPES - 1)),
        "app.mjs",
    )
    assert (
        served(document) == [("route:.:GET:/x", "reads", KEY, "handler")]
        and reads(document) == read
    )
    document = scanned(
        tmp_path,
        code.format(nested("use(import.meta.env.API_KEY);", javascript.MAX_SCOPES)),
        "app.mjs",
    )
    assert served(document) == [] and reads(document) == read


def test_a_header_made_by_adding_is_looked_through_as_far_as_the_bound(tmp_path):
    def header(operands: int) -> str:
        added = " + ".join(["process.env.API_KEY", *[f'"{i}"' for i in range(operands - 1)]])
        return (
            f'fetch("https://api.example.com/v1", {{ headers: {{ Authorization: {added} }} }});\n'
        )

    assert sent(scanned(tmp_path, header(javascript.MAX_OPERANDS + 1))) == [
        (KEY, "endpoint:GET:api.example.com/v1")
    ]
    document = scanned(tmp_path, header(javascript.MAX_OPERANDS + 2))
    assert sent(document) == [] and unresolved(document) == [
        (1, "javascript.key-sent", "fetch(headers[Authorization]=...)")
    ]


def test_a_header_built_from_two_reads_records_both(tmp_path):
    document = scanned(
        tmp_path,
        "fetch('https://api.example.com/a', { headers: { 'X-Api-Key': `${process.env.KEY_ID}:${process.env.KEY_SECRET}` } });\n"
        "fetch('https://api.example.com/b', { headers: { Authorization: 'Basic ' + process.env.BASIC_USER + ':' + process.env.BASIC_PASS } });\n",
    )
    assert sent(document) == [
        ("env:.:BASIC_PASS", "endpoint:GET:api.example.com/b"),
        ("env:.:BASIC_USER", "endpoint:GET:api.example.com/b"),
        ("env:.:KEY_ID", "endpoint:GET:api.example.com/a"),
        ("env:.:KEY_SECRET", "endpoint:GET:api.example.com/a"),
    ]


def test_a_url_made_by_adding_is_read_as_far_as_the_bound(tmp_path):
    def call(operands: int) -> str:
        added = " + ".join(['"https://api.example.com"', *['"/a"'] * (operands - 1)])
        return f"fetch({added}, {{ headers: {{ Authorization: process.env.API_KEY }} }});\n"

    assert sent(scanned(tmp_path, call(javascript.MAX_OPERANDS + 1))) == [
        (KEY, "endpoint:GET:api.example.com" + "/a" * javascript.MAX_OPERANDS)
    ]
    document = scanned(tmp_path, call(javascript.MAX_OPERANDS + 2))
    assert sent(document) == [(KEY, "operation:http:GET")] and [
        u["reason"] for u in document["unresolved"]
    ] == ["a key is sent to a URL that is not written out"]


def test_a_chain_of_verbs_is_followed_to_its_path_as_far_as_the_bound(tmp_path):
    verbs = [*javascript.ROUTE_VERBS, "get", "post"]
    chain = "".join(
        f".{verb}((req, res) => res.json(process.env.KEY_{position}))"
        for position, verb in enumerate(verbs)
    )
    document = scanned(tmp_path, f'const app = require("express")();\napp.route("/x"){chain};\n')
    assert len(verbs) == 10 and sorted(target for _, _, target, _ in served(document)) == [
        f"env:.:KEY_{position}" for position in range(9)
    ]


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("const { API_KEY } = process.env;\nnew Stripe(API_KEY);", [(KEY, "provider:stripe")]),
        ("const { API_KEY: key } = process.env;\nnew Stripe(key);", [(KEY, "provider:stripe")]),
        (
            'const { API_KEY: key = "" } = process.env;\nnew Stripe(key || "");',
            [(KEY, "provider:stripe")],
        ),
        (
            "const { env } = process;\nconst { API_KEY } = env;\nnew Stripe(API_KEY);",
            [(KEY, "provider:stripe")],
        ),
        ("const { key } = config;\nnew Stripe(key);", []),
        ("const { key } = load();\nnew Stripe(key);", []),
        ('const { "NOT-A-NAME": key } = process.env;\nnew Stripe(key);', []),
        ("const { ...key } = process.env;\nnew Stripe(key);", []),
        ("const [key] = process.env;\nnew Stripe(key);", []),
    ],
)
def test_a_name_taken_out_of_the_environment_is_followed_to_that_one_name(tmp_path, code, expected):
    assert sent(scanned(tmp_path, f'import Stripe from "stripe";\n{code}\n')) == expected


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("let env = process.env;\n[obj.field, env] = other;\nconst x = env.API_KEY;", []),
        ("let env = process.env;\n[obj.field, other] = pair;\nconst x = env.API_KEY;", [(KEY, 3)]),
        (
            "let env = process.env;\n({ a: obj.field, b: { env } } = other);\nconst x = env.API_KEY;",
            [],
        ),
        (
            "const env = process.env;\ntry { run(); } catch { fail(); }\nconst x = env.API_KEY;",
            [(KEY, 3)],
        ),
        ("const env = process.env;\ntry { run(); } catch (env) { const x = env.API_KEY; }", []),
        (
            "const env = process.env;\nfunction f({ a = 1, b: [env] }, ...rest) { return env.API_KEY; }",
            [],
        ),
        (
            "const env = process.env;\nfunction f(a, b = 2, ...rest) { return env.API_KEY; }",
            [(KEY, 2)],
        ),
        ("const env = process.env;\nconst f = env => env.API_KEY;", []),
        ("const env = process.env;\nfor (const env in list) { use(env.API_KEY); }", []),
        ("const env = process.env;\nfor (const other of list) { use(env.API_KEY); }", [(KEY, 2)]),
    ],
)
def test_every_way_a_name_is_bound_is_seen(tmp_path, code, expected):
    assert reads(scanned(tmp_path, code + "\n")) == expected


def test_a_typescript_namespace_keeps_its_names_to_itself(tmp_path):
    document = scanned(
        tmp_path,
        """
        const env = process.env;
        namespace Inner { const env = other; export const lost = env.INNER_KEY; }
        module Old { export const found = env.OUTER_KEY; }
        export namespace Config { export const key = process.env.API_KEY; }
        const after = env.AFTER_KEY;
        """,
        "app.ts",
    )
    assert reads(document) == [("env:.:AFTER_KEY", 5), (KEY, 4), ("env:.:OUTER_KEY", 3)]


def test_an_export_inside_a_namespace_is_not_a_method_a_next_route_file_exports(tmp_path):
    document = scanned(
        tmp_path,
        """
        export namespace handlers { export function GET() { return process.env.INNER_KEY; } }
        export function POST() { return process.env.API_KEY; }
        """,
        "app/api/x/route.ts",
    )
    assert served(document) == [("route:.:POST:/api/x", "reads", KEY, "handler")]


def test_a_next_route_exported_without_a_function_serves_nothing(tmp_path):
    document = scanned(
        tmp_path,
        "export let GET;\nexport const POST = undefined, PUT = 1;\nexport class DELETE {}\nconst x = process.env.API_KEY;\n",
        "app/api/x/route.ts",
    )
    assert node_ids(document, "route") == [] and reads(document) == [(KEY, 4)]


def test_a_fastify_route_object_without_a_handler_of_this_file_serves_nothing_and_is_no_error(
    tmp_path,
):
    document = scanned(
        tmp_path,
        'const app = require("fastify")();\napp.route({ method: "GET", url: "/x" });\nconst x = process.env.API_KEY;\n',
    )
    assert node_ids(document, "route") == [] and document["unresolved"] == []


def test_classes_written_as_expressions_and_without_names_are_read_like_any_other(tmp_path):
    document = scanned(
        tmp_path,
        """
        import Stripe from "stripe";
        const Payments = class {
          key = process.env.FIRST_KEY;
          charge() { return new Stripe(this.key); }
        };
        export default class {
          key = process.env.SECOND_KEY;
          charge() { return new Stripe(this.key); }
        }
        """,
    )
    assert sent(document) == [
        ("env:.:FIRST_KEY", "provider:stripe"),
        ("env:.:SECOND_KEY", "provider:stripe"),
    ]


def test_a_call_whose_own_parts_are_broken_is_skipped_even_when_what_it_calls_can_be_made_out(
    tmp_path,
):
    document = scanned(
        tmp_path,
        'import Stripe from "stripe";\nnew (Stripe @)(process.env.API_KEY);\nnew Stripe @;\nnew Stripe(process.env.OTHER_KEY);\n',
    )
    assert notes(document) == [("app.js", "javascript-partly-parsed")]
    assert sent(document) == [("env:.:OTHER_KEY", "provider:stripe")]


# --- What nothing uses: a bound name is compared with JavaScript and TypeScript too ---------------------------

JOB = '{"env": {\n  "LEGACY_TOKEN": "{{secrets/ml-scope/legacy}}"\n}}\n'
NOT_NAMED = ("bound-not-named", "bound as LEGACY_TOKEN; no code read in this repository names it")
NOT_READ = (
    "bound-not-read",
    "bound as LEGACY_TOKEN; code in this repository names it, in no form read as a read",
)


@pytest.mark.parametrize(
    ("name", "code", "expected"),
    [
        ("app.ts", "const x = process.env.OTHER;\n", NOT_NAMED),
        ("app.js", "const LEGACY_TOKENS = 1, MY_LEGACY_TOKEN = 2;\n", NOT_NAMED),
        ("app.ts", "interface Settings { legacy_token: string }\n", NOT_READ),
        ("app.js", 'const x = config.get("LEGACY_TOKEN");\n', NOT_READ),
        ("app.mjs", "// was LEGACY_TOKEN\n", NOT_READ),
        ("app.tsx", "const x = +* Legacy_Token;\n", NOT_READ),
        (
            "env.d.ts",
            "declare namespace NodeJS { interface ProcessEnv { LEGACY_TOKEN: string } }\n",
            NOT_READ,
        ),
        ("bundle.min.js", "var a=b.LEGACY_TOKEN;\n", NOT_READ),
        (
            "schema.ts",
            "export const env = z.object({ LEGACY_TOKEN: z.string() }).parse(process.env);\n",
            NOT_READ,
        ),
        ("app.ts", "const x = process.env.LEGACY_TOKEN;\n", None),
        ("app.cjs", "const { LEGACY_TOKEN } = process.env;\n", None),
    ],
)
def test_a_bound_name_is_compared_with_the_javascript_and_typescript_of_its_repository(
    tmp_path, name, code, expected
):
    document = scan(write_tree(tmp_path, {name: code, "job.json": JOB}))
    found = [(g["kind"], g["detail"]) for g in document["gaps"] if g["kind"].startswith("bound-")]
    assert found == ([] if expected is None else [expected])
    assert [n for n in document["notes"] if n["kind"] == "bindings-not-compared"] == []
    if expected is None:
        assert [(e["src"], e["dst"]) for e in edges(document, "bound-to")] == [
            ("env:.:LEGACY_TOKEN", "databricks:ml-scope/legacy")
        ]


def test_a_name_held_by_either_language_of_a_repository_is_named(tmp_path):
    files = {
        "job.json": JOB,
        "api/main.py": "import os\nX = os.environ['OTHER']\n",
        "web/index.ts": "const x = process.env.ELSE;\n",
    }
    assert [
        g["kind"]
        for g in scan(write_tree(tmp_path / "neither", files))["gaps"]
        if g["kind"].startswith("bound-")
    ] == ["bound-not-named"]
    files["web/settings.ts"] = "export const names = ['LEGACY_TOKEN'];\n"
    assert [
        g["kind"]
        for g in scan(write_tree(tmp_path / "typescript", files))["gaps"]
        if g["kind"].startswith("bound-")
    ] == ["bound-not-read"]
    files["web/index.ts"] = "const x = process.env.LEGACY_TOKEN;\n"
    assert [
        g["kind"]
        for g in scan(write_tree(tmp_path / "read", files))["gaps"]
        if g["kind"].startswith("bound-")
    ] == []


def test_a_key_read_by_both_languages_in_one_repository_is_one_key_and_an_endpoint_both_call_is_one_endpoint(
    tmp_path,
):
    document = scan(
        write_tree(
            tmp_path,
            {
                "api.py": 'import os\nimport requests\nrequests.get("https://api.example.com/v1/items", headers={"X-API-Key": os.environ["API_KEY"]})\n',
                "web.ts": 'fetch("https://api.example.com/v1/items", { headers: { "X-API-Key": process.env.API_KEY } });\n',
            },
        )
    )
    assert node_ids(document, "env") == [KEY] and node_ids(document, "endpoint") == [
        "endpoint:GET:api.example.com/v1/items"
    ]
    assert sorted(
        (e["attrs"]["through"], e["evidence"][0]["file"], e["evidence"][0]["reader"])
        for e in edges(document, "sent-to")
    ) == [
        ("fetch(headers[X-API-Key]", "web.ts", "javascript.key-sent"),
        ("requests.get(headers[X-API-Key]", "api.py", "python.key-sent"),
    ]


def test_a_name_given_itself_ends(tmp_path):
    document = scanned(
        tmp_path,
        "const Client = Client;\nconst key = key;\nconst url = url;\nnew Client({ apiKey: key });\nfetch(url, { headers: { Authorization: key } });\n",
    )
    assert sent(document) == [] and edges(document, "reads") == []


def test_a_name_bound_out_of_reach_is_not_taken_for_the_global_of_that_name(tmp_path):
    code = (
        "const process = { env: {} };\n"
        + nested("use(process.env.API_KEY);", javascript.MAX_SCOPES + 2)
        + "\n"
    )
    assert reads(scanned(tmp_path, code)) == []


# --- Generated cases ----------------------------------------------------------------------------------------

CORPUS = [
    *ENV_READS,
    *FOLLOWED,
    NEST_CONTROLLER.format(controller='@UseGuards(ApiKeyGuard)\n@Controller("orders")'),
    'import axios from "axios";\nconst api = axios.create({ baseURL: "https://api.example.com/v1", headers: { "X-API-Key": process.env.API_KEY } });\napi.defaults.headers.common["Authorization"] = `Bearer ${process.env.TOKEN}`;\nexport const load = (id) => api.get(`/items/${id}`);\n',
    'import express, { Router } from "express";\nimport Stripe from "stripe";\nconst app = express(), api = Router();\nconst stripe = new Stripe(process.env.STRIPE_KEY!);\nfunction requireKey(q, s, next) { if (q.get("x-api-key") !== process.env.SERVICE_KEY) return s.sendStatus(401); next(); }\napi.route("/charges/:id").get(requireKey, async (q, s) => s.json(await stripe.charges.retrieve(q.params.id))).delete(requireKey, (q, s) => s.end());\napp.use("/v1", api);\n',
    'import { GetSecretValueCommand } from "@aws-sdk/client-secrets-manager";\nimport { SecretClient } from "@azure/keyvault-secrets";\nconst a = new GetSecretValueCommand({ SecretId: "prod/app" });\nconst b = await new SecretClient("https://kv.vault.azure.net", c).getSecret("name");\nconst v = require("node-vault")();\nconst s = await v.read("secret/data/app");\n',
    'export async function GET(request: Request) {\n  const found = await fetch(`https://api.example.com/v1?api_key=${process.env.API_KEY}`, { method: "POST", headers: new Headers({ Authorization: "Bearer " + process.env.TOKEN }) });\n  return Response.json(await found.json());\n}\nexport const POST = GET;\n',
    "class Service {\n  private key = process.env.API_KEY;\n  private config = { key: this.key };\n  constructor(private readonly http: Http) { this.client = new OpenAI({ apiKey: this.config.key }); }\n  ask = async () => this.client.chat.completions.create({});\n}\n",
]


def test_generated_damage_never_breaks_the_reader_or_what_a_graph_must_satisfy(tmp_path):

    extra = [
        "${",
        "`",
        "=>",
        "(",
        ")",
        "{",
        "}",
        "[",
        "]",
        "<",
        ">",
        "@",
        "?.",
        "...",
        "/*",
        "*/",
        "//",
        "\\",
        "\\u0041",
        "async ",
        "new ",
        "this.",
        "process.env.",
        "import ",
        " as ",
        "!",
        ";",
    ]
    cases = int(os.environ.get("KEYLINEAGE_FUZZ_CASES", "150"))
    for case in range(cases):
        rng = random.Random(f"javascript-{case}")
        files = {}
        for position in range(rng.randrange(1, 4)):
            text = rng.choice(CORPUS)
            for _ in range(rng.randrange(0, 4)):
                at = rng.randrange(len(text) + 1)
                text = (
                    text[:at] + rng.choice([*extra, *SNIPPETS]) + text[at:]
                    if rng.random() < 0.5
                    else mutate(rng, text)
                )
            folder = rng.choice(["", "src/", "app/api/x/", "repo/app/[id]/"])
            name = rng.choice(["a.js", "b.ts", "c.tsx", "d.mjs", "route.ts", "e.cts", "f.jsx"])
            files[f"{folder}{position}{name}" if name != "route.ts" else f"{folder}{name}"] = text
        root = tmp_path / str(case)
        for rel, text in files.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_bytes(
                text.encode("utf-8", "surrogatepass")
                if text.isascii()
                else text.encode("utf-8", "replace")
            )
        document = scan(str(root))
        check(document, str(root))
        assert to_json(scan(str(root))) == to_json(document), case


def test_a_comment_between_a_decorator_and_its_method_changes_nothing(tmp_path):
    code = 'import { Controller, Get } from "@nestjs/common";\n@Controller("a")\nclass C {\n  @Get("x")\n  // why this route exists\n  /* and more */\n  m() { return process.env.API_KEY; }\n}\n'
    assert served(scanned(tmp_path, code, "c.ts")) == [
        ("route:.:GET:/a/x", "reads", KEY, "handler")
    ]


def test_syntax_newer_than_the_grammar_is_noted_as_not_accepted_and_the_rest_is_read(tmp_path):
    # As found in real packages: the grammars of 2024 and 2025 do not know these forms.
    for name, line in (
        ("a.js", "export { _null as null };"),
        ("b.ts", "export interface Box<out T = unknown> { value: T }"),
        ("c.ts", "export type * from './types.js';"),
    ):
        document = scanned(tmp_path / name[0], f"const x = process.env.API_KEY;\n{line}\n", name)
        assert notes(document) == [(name, "javascript-partly-parsed")] and reads(document) == [
            (KEY, 1)
        ], name


# --- What was written once and changed later is not what was written ----------------------------------------

WRITTEN_AGAIN = [
    "config.key = process.env.OTHER_KEY;",
    'config["key"] = process.env.OTHER_KEY;',
    "config[name] = other;",
    "config.key += suffix;",
    "config.key++;",
    "delete config.key;",
    "delete config[name];",
    "Object.assign(config, overrides);",
    "Object.assign(config, { key: process.env.OTHER_KEY });",
    'Object.defineProperty(config, "key", { value: other });',
    "Object.defineProperties(config, descriptors);",
    "Object.setPrototypeOf(config, base);",
    "const same = config; same.key = process.env.OTHER_KEY;",
    "const same = config, again = same; delete again.key;",
    "const a = config, b = a, c = b, d = c, e = d, f = e; f.key = other;",
    "const loop = again2, again2 = loop; loop.key = 1; config.key = other;",
    "function later() { config.key = process.env.OTHER_KEY; }",
    "config.key = process.env.OTHER_KEY; config.other = 1;",
    "config.other = 1; config.key = process.env.OTHER_KEY;",
    "config[name] = other; config.other = 1;",
    "config.other = 1; config[name] = other;",
    "config.other = 1; config.more = 2; delete config.key; config.last = 3;",
    "({ key: config.key } = other);".replace(
        "({ key: config.key } = other);", "config.key ||= other;"
    ),
]
NOT_WRITTEN_AGAIN = [
    "config.other = 1;",
    'config["other-name"] = 1;',
    "delete config.other;",
    "config.other += 1;",
    "Object.assign(target, config);",
    "Object.assign({}, config);",
    "Object.keys(config);",
    "other.key = process.env.OTHER_KEY;",
    "function f(config) { config.key = process.env.OTHER_KEY; }",
    "const copy = { ...config }; copy.key = process.env.OTHER_KEY;",
    "use(config.key);",
    "typeof config.key;",
]


@pytest.mark.parametrize("change", WRITTEN_AGAIN)
def test_a_property_given_something_else_later_is_not_followed_to_what_the_literal_wrote(
    tmp_path, change
):
    document = scanned(
        tmp_path,
        f'import Stripe from "stripe";\nconst config = {{ key: process.env.API_KEY, other: 0 }};\n{change}\nnew Stripe(config.key);\n',
        "app.mjs",
    )
    assert sent(document) == [], change
    assert unresolved(document) == [(4, "javascript.key-sent", "stripe(argument 1=...)")]


@pytest.mark.parametrize("change", NOT_WRITTEN_AGAIN)
def test_a_write_that_is_to_something_else_changes_nothing(tmp_path, change):
    document = scanned(
        tmp_path,
        f'import Stripe from "stripe";\nconst config = {{ key: process.env.API_KEY, other: 0 }};\n{change}\nnew Stripe(config.key);\n',
        "app.mjs",
    )
    assert sent(document) == [(KEY, "provider:stripe")], change


def test_headers_keep_what_was_written_and_lose_only_what_is_written_again(tmp_path):
    code = """
        const kept = {{ Authorization: process.env.API_KEY }};
        kept["Content-Type"] = "application/json";
        const lost = {{ Authorization: process.env.API_KEY, "X-API-Key": process.env.SECOND_KEY }};
        {change}
        fetch("https://api.example.com/kept", {{ headers: kept }});
        fetch("https://api.example.com/lost", {{ headers: lost }});
        """
    for change, still in (
        ("lost.Authorization = token;", ["env:.:SECOND_KEY"]),
        ('lost["x-api-key"] = token;', ["env:.:API_KEY", "env:.:SECOND_KEY"]),
        ("lost[name] = token;", []),
        ("delete lost.Authorization;", ["env:.:SECOND_KEY"]),
        ("Object.assign(lost, more);", []),
    ):
        document = scanned(tmp_path / str(abs(hash(change))), code.format(change=change))
        assert sent(document) == [
            (KEY, "endpoint:GET:api.example.com/kept"),
            *[(key, "endpoint:GET:api.example.com/lost") for key in still],
        ], change


def test_a_field_of_this_that_is_an_object_is_no_longer_followed_once_it_is_written_to(tmp_path):
    code = 'import Stripe from "stripe";\nclass A {{\n  config = {{ key: process.env.API_KEY }};\n  {change}\n  use() {{ return new Stripe(this.config.key); }}\n}}\n'
    assert sent(
        scanned(
            tmp_path / "kept", code.format(change="rename() { this.config.label = 1; }"), "a.ts"
        )
    ) == [(KEY, "provider:stripe")]
    assert (
        sent(
            scanned(
                tmp_path / "lost",
                code.format(change="rotate() { this.config.key = load(); }"),
                "a.ts",
            )
        )
        == []
    )


def test_this_in_a_static_method_is_the_class_and_a_static_field_is_not_an_instances(tmp_path):
    document = scanned(
        tmp_path,
        """
        import Stripe from "stripe";
        class A {
          key = process.env.INSTANCE_KEY;
          static shared = process.env.STATIC_KEY;
          static make() { return new Stripe(this.key); }
          static async later() { return [1].map(() => new Stripe(this.key)); }
          use() { return new Stripe(this.shared); }
          fine() { return new Stripe(this.key); }
        }
        """,
        "a.ts",
    )
    assert sent(document) == [("env:.:INSTANCE_KEY", "provider:stripe")]
    assert [line for line, _, _ in unresolved(document)] == [5, 6, 7]
    assert [ev["line"] for e in edges(document, "sent-to") for ev in e["evidence"]] == [8]


def test_inside_itself_the_name_of_a_function_or_class_expression_is_that_function_or_class(
    tmp_path,
):
    document = scanned(
        tmp_path,
        """
        import Stripe from "stripe";
        const key = process.env.API_KEY;
        const a = function key() { return new Stripe(key); };
        const b = function* key() { yield new Stripe(key); };
        const c = class key { m() { return new Stripe(key); } };
        const d = function other() { return new Stripe(key); };
        """,
    )
    assert sent(document) == [(KEY, "provider:stripe")]
    assert [ev["line"] for e in edges(document, "sent-to") for ev in e["evidence"]] == [6]
    assert [line for line, _, _ in unresolved(document)] == [3, 4, 5]


# --- What a second reading found in this reader ---------------------------------------------------------------

AUTH = "headers: { Authorization: process.env.API_KEY }"


def test_a_field_of_this_is_followed_in_the_method_that_wrote_it_and_not_in_the_class_around_it(
    tmp_path,
):
    document = scanned(
        tmp_path,
        """
        import Stripe from "stripe";
        const key = process.env.MODULE_KEY;
        class Shadowed {
          constructor(key) { this.key = key; }
          use() { return new Stripe(this.key); }
        }
        class Local {
          constructor() { const local = process.env.LOCAL_KEY; this.key = local; }
          use() { return new Stripe(this.key); }
        }
        class Outer {
          constructor() { this.key = key; }
          use() { return new Stripe(this.key); }
        }
        """,
        "app.ts",
    )
    assert sent(document) == [
        ("env:.:LOCAL_KEY", "provider:stripe"),
        ("env:.:MODULE_KEY", "provider:stripe"),
    ]
    assert sorted(ev["line"] for e in edges(document, "sent-to") for ev in e["evidence"]) == [9, 13]
    assert unresolved(document) == [(5, "javascript.key-sent", "stripe(argument 1=...)")]


def test_this_inside_an_object_written_in_a_class_is_that_object(tmp_path):
    document = scanned(
        tmp_path,
        """
        import Stripe from "stripe";
        class A {
          key = process.env.API_KEY;
          api = { key: "other", make() { return new Stripe(this.key); }, arrow: () => new Stripe(this.key) };
          fine() { return { make: () => new Stripe(this.key) }; }
        }
        const free = { key: process.env.OTHER_KEY, make() { return new Stripe(this.key); } };
        """,
    )
    assert [ev["line"] for e in edges(document, "sent-to") for ev in e["evidence"]] == [4, 5]
    assert [line for line, _, _ in unresolved(document)] == [4, 7]


def test_a_static_block_keeps_its_names_and_its_this_to_itself(tmp_path):
    document = scanned(
        tmp_path,
        """
        import Stripe from "stripe";
        const key = process.env.OUTER_KEY;
        class A {
          field = process.env.FIELD_KEY;
          static { const key = process.env.BLOCK_KEY; new Stripe(this.field); }
          use() { return new Stripe(key); }
        }
        """,
    )
    assert sent(document) == [("env:.:OUTER_KEY", "provider:stripe")]
    assert unresolved(document) == [(5, "javascript.key-sent", "stripe(argument 1=...)")]


@pytest.mark.parametrize(
    ("call", "method"),
    [
        (f'fetch("https://api.example.com/x", {{ {AUTH} }})', "GET"),
        (f'fetch("https://api.example.com/x", {{ ...init, {AUTH} }})', "*"),
        (f'fetch("https://api.example.com/x", {{ {AUTH}, ...init }})', "*"),
        (f'fetch("https://api.example.com/x", {{ ...init, method: "PUT", {AUTH} }})', "PUT"),
        (f'fetch("https://api.example.com/x", {{ method: "PUT", ...init, {AUTH} }})', "*"),
        (f'fetch("https://api.example.com/x", {{ "method": "post", {AUTH} }})', "POST"),
        (f'const method = "PATCH"; fetch("https://api.example.com/x", {{ method, {AUTH} }})', "*"),
        ("fetch(`https://api.example.com/x?api_key=${process.env.API_KEY}`)", "GET"),
        ("fetch(`https://api.example.com/x?api_key=${process.env.API_KEY}`, init)", "*"),
        ("fetch(`https://api.example.com/x?api_key=${process.env.API_KEY}`, makeInit())", "*"),
        ("fetch(`https://api.example.com/x?api_key=${process.env.API_KEY}`, ...rest)", "*"),
        (f'axios({{ url: "https://api.example.com/x", {AUTH} }})', "GET"),
        (f'axios({{ ...config, url: "https://api.example.com/x", {AUTH} }})', "*"),
        (f'axios("https://api.example.com/x", {{ ...config, {AUTH} }})', "*"),
        (f'axios.post("https://api.example.com/x", body, {{ ...config, {AUTH} }})', "POST"),
        (f'got("https://api.example.com/x", {{ ...options, {AUTH} }})', "*"),
    ],
)
def test_a_method_that_may_be_set_where_it_cannot_be_seen_is_not_stated(tmp_path, call, method):
    document = scanned(
        tmp_path,
        f'import axios from "axios";\nimport got from "got";\nfunction go(init, config, options, body, rest) {{ return {call}; }}\n',
    )
    assert sent(document) == [(KEY, f"endpoint:{method}:api.example.com/x")], call


def test_what_a_call_states_itself_comes_before_what_its_instance_was_given(tmp_path):
    document = scanned(
        tmp_path,
        """
        import axios from "axios";
        const api = axios.create({ baseURL: "https://one.example.com", headers: { Authorization: process.env.INSTANCE_KEY, "X-API-Key": process.env.SECOND_KEY } });
        api.get("/plain");
        api.get("/moved", { baseURL: "https://other.example.com/v2" });
        api.get("/computed", { baseURL: where });
        api.get("/replaced", { headers: { authorization: process.env.CALL_KEY } });
        api.get("/added", { headers: { "X-Auth-Token": process.env.CALL_KEY } });
        axios.get("/alone", { baseURL: "https://alone.example.com", headers: { Authorization: process.env.CALL_KEY } });
        """,
    )
    assert sent(document) == [
        ("env:.:CALL_KEY", "endpoint:GET:alone.example.com/alone"),
        ("env:.:CALL_KEY", "endpoint:GET:one.example.com/added"),
        ("env:.:CALL_KEY", "endpoint:GET:one.example.com/replaced"),
        ("env:.:INSTANCE_KEY", "endpoint:GET:one.example.com/added"),
        ("env:.:INSTANCE_KEY", "endpoint:GET:one.example.com/plain"),
        ("env:.:INSTANCE_KEY", "endpoint:GET:other.example.com/v2/moved"),
        ("env:.:INSTANCE_KEY", "operation:http:GET"),
        ("env:.:SECOND_KEY", "endpoint:GET:one.example.com/added"),
        ("env:.:SECOND_KEY", "endpoint:GET:one.example.com/plain"),
        ("env:.:SECOND_KEY", "endpoint:GET:one.example.com/replaced"),
        ("env:.:SECOND_KEY", "endpoint:GET:other.example.com/v2/moved"),
        ("env:.:SECOND_KEY", "operation:http:GET"),
    ]
    assert sorted({(u["line"], u["reason"]) for u in document["unresolved"]}) == [
        (5, "a key is sent to a URL that is not written out")
    ]


@pytest.mark.parametrize(
    "code",
    [
        "delete process.env.API_KEY;",
        'delete process.env["API_KEY"];',
        'if (process.env.hasOwnProperty("X")) {}',
        "const text = process.env.toString();",
        "const has = process.env.API_KEY();",
        "({ a: process.env.API_KEY } = other);",
        "[process.env.API_KEY, process.env.OTHER] = pair;",
        "({ a: { b: [process.env.API_KEY] } } = other);",
        "let y = z as typeof process.env.API_KEY;",
        "let y = <typeof process.env.API_KEY>z;",
        "type T = (typeof process.env)['API_KEY'];",
        "declare const d: typeof process.env.API_KEY;",
        "function f(x: typeof process.env.API_KEY): typeof process.env.API_KEY { return x; }",
    ],
)
def test_what_names_a_variable_of_the_environment_without_reading_it_is_no_read(tmp_path, code):
    document = scanned(tmp_path, code + "\n", "app.ts")
    assert node_ids(document, "env") == [] and document["unresolved"] == []


def test_a_read_beside_what_is_no_read_is_still_read(tmp_path):
    document = scanned(
        tmp_path,
        "delete process.env.GONE;\nconst a = (process.env.KEPT as string), b = fn(process.env.ARGUMENT), [c] = [process.env.IN_A_LIST];\n({ d = process.env.DEFAULT } = other);\n",
        "app.ts",
    )
    assert node_ids(document, "env") == [
        "env:.:ARGUMENT",
        "env:.:DEFAULT",
        "env:.:IN_A_LIST",
        "env:.:KEPT",
    ]


@pytest.mark.parametrize(
    ("url", "target"),
    [
        ("`${BASE}/items`", "endpoint:GET:api.example.com/v1/items"),
        ("BASE + PATH", "endpoint:GET:api.example.com/v1/items"),
        ("`${BASE}${PATH}`", "endpoint:GET:api.example.com/v1/items"),
        ("`${BASE}/bot${TOKEN}/send`", "endpoint:GET:api.example.com/v1/bot{}/send"),
        ('BASE + "/bot" + TOKEN', "endpoint:GET:api.example.com/v1/bot{}"),
        ('"https://api.example.com/" + TOKEN + PATH', "endpoint:GET:api.example.com/{}/items"),
        (
            '"https://api.example.com/bot" + "123456:written-here"',
            "endpoint:GET:api.example.com/bot123456:written-here",
        ),
    ],
)
def test_a_name_bound_to_a_string_is_put_into_a_url_only_as_its_start_or_as_a_path(
    tmp_path, url, target
):
    code = f'const BASE = "https://api.example.com/v1", PATH = "/items", TOKEN = "123456:ABC-DEF";\nfetch({url}, {{ {AUTH} }});\n'
    document = scanned(tmp_path, code)
    assert sent(document) == [(KEY, target)]
    assert "ABC-DEF" not in to_json(document)


def test_a_router_under_a_path_that_is_a_named_string_is_under_that_path_and_what_is_used_under_a_path_is_not_used_by_all(
    tmp_path,
):
    document = scanned(
        tmp_path,
        """
        import express, { Router } from "express";
        const app = express(), api = Router(), top = Router(), unknown = Router();
        const PREFIX = "/api/v1";
        function requireKey(req, res, next) { check(process.env.ADMIN_KEY); next(); }
        function audit(req, res, next) { log(process.env.AUDIT_KEY); next(); }
        app.use(PREFIX, api);
        app.use(top);
        app.use(somewhere, unknown);
        app.use(adminPath, requireKey);
        app.use("/admin", requireKey);
        app.use(audit);
        api.get("/users", (req, res) => res.json(process.env.API_KEY));
        top.get("/health", (req, res) => res.json(process.env.API_KEY));
        unknown.get("/lost", (req, res) => res.json(process.env.API_KEY));
        app.get("/open", (req, res) => res.json(process.env.API_KEY));
        const port = app.get("port"), env = app.get(`env`);
        """,
    )
    assert served(document) == [
        ("route:.:GET:/api/v1/users", "reads", KEY, "handler"),
        ("route:.:GET:/health", "reads", KEY, "handler"),
        ("route:.:GET:/open", "reads", KEY, "handler"),
        ("route:.:GET:/open", "reads", "env:.:AUDIT_KEY", "depends on audit"),
    ]
    assert [(u["line"], u["text"]) for u in document["unresolved"]] == [(14, ".get(...)")]


def test_hono_puts_an_app_under_a_path_with_route_and_koa_may_name_a_route_before_its_path(
    tmp_path,
):
    document = scanned(
        tmp_path,
        """
        import { Hono } from "hono";
        import Router from "@koa/router";
        const app = new Hono(), sub = new Hono();
        const koa = new Router({ prefix: "/api" });
        sub.get("/items", (c) => c.json(process.env.SUB_KEY));
        app.route("/v1", sub).get("/chained", (c) => c.json(process.env.CHAINED_KEY));
        koa.get("user", "/users/:id", (ctx) => { ctx.body = process.env.NAMED_KEY; });
        koa.get("/plain", "not-a-path", (ctx) => { ctx.body = process.env.PLAIN_KEY; });
        koa.get("a", "b", (ctx) => { ctx.body = process.env.LOST_KEY; });
        """,
    )
    assert served(document) == [
        ("route:.:GET:/api/plain", "reads", "env:.:PLAIN_KEY", "handler"),
        ("route:.:GET:/api/users/:id", "reads", "env:.:NAMED_KEY", "handler"),
        ("route:.:GET:/v1/items", "reads", "env:.:SUB_KEY", "handler"),
    ]
    assert [(u["line"], u["text"]) for u in document["unresolved"]] == [(9, ".get(...)")]


def test_a_private_folder_of_next_serves_nothing():
    assert (
        next_path("app/_lib/route.ts", ".") is None
        and next_path("app/api/_internal/x/route.ts", ".") is None
    )
    assert next_path("app/api/under_score/route.ts", ".") == "/api/under_score"


def test_azure_entra_js_scopes_authority_and_downstream_client(tmp_path):
    document = scanned(
        tmp_path,
        """
        import { ClientSecretCredential } from "@azure/identity";
        import { SecretClient } from "@azure/keyvault-secrets";
        import { ConfidentialClientApplication } from "@azure/msal-node";

        const cred = new ClientSecretCredential(
            "11111111-1111-1111-1111-111111111111",
            "22222222-2222-2222-2222-222222222222",
            process.env.AZURE_CLIENT_SECRET,
            { authorityHost: "https://login.microsoftonline.us" }
        );
        cred.getToken("https://graph.microsoft.com/.default");
        const kv = new SecretClient("https://prod-kv.vault.azure.net", cred);

        const cca = new ConfidentialClientApplication({
            auth: {
                clientId: "33333333-3333-3333-3333-333333333333",
                clientSecret: process.env.MSAL_CLIENT_SECRET,
            }
        });
        cca.acquireTokenByClientCredential({ scopes: ["https://management.azure.com/.default"] });
        """,
    )
    sent_pairs = set(sent(document))
    assert ("env:.:AZURE_CLIENT_SECRET", "host:login.microsoftonline.us") in sent_pairs
    assert (
        "env:.:AZURE_CLIENT_SECRET",
        "entra-app:22222222-2222-2222-2222-222222222222",
    ) in sent_pairs
    assert (
        "env:.:AZURE_CLIENT_SECRET",
        "azure-scope:https://graph.microsoft.com/.default",
    ) in sent_pairs
    assert (
        "env:.:AZURE_CLIENT_SECRET",
        "azure-scope:https://prod-kv.vault.azure.net/.default",
    ) in sent_pairs
    assert (
        "env:.:MSAL_CLIENT_SECRET",
        "azure-scope:https://management.azure.com/.default",
    ) in sent_pairs


def test_azure_entra_js_token_provider_default_cred_and_crossfile(tmp_path):
    files = {
        "creds.ts": """
        import { ClientSecretCredential, EnvironmentCredential, getBearerTokenProvider } from "@azure/identity";
        import { SecretClient } from "@azure/keyvault-secrets";
        import { ConfidentialClientApplication } from "@azure/msal-node";
        import { AzureOpenAI } from "openai";

        const SCOPE = "https://graph.microsoft.com/.default";
        export const cred = new ClientSecretCredential(
            "11111111-1111-1111-1111-111111111111",
            "22222222-2222-2222-2222-222222222222",
            process.env.AZURE_CLIENT_SECRET,
            { authorityHost: "not-a-url" }
        );
        cred.getToken(SCOPE);
        cred.getToken("api://44444444-4444-4444-4444-444444444444/.default");
        cred.getToken("not a valid scope");
        cred.getToken(123);
        cred.getToken();
        cred.getToken({});
        cred.getToken(unknownScope);
        const tokenProvider = getBearerTokenProvider(cred, "https://cognitiveservices.azure.com/.default", "bad scope");
        getBearerTokenProvider(unknownCred, "https://graph.microsoft.com/.default");
        const oa = new AzureOpenAI({
            endpoint: "https://my-aoai.openai.azure.com",
            azureADTokenProvider: tokenProvider,
        });
        const oaNoEp = new AzureOpenAI({ azureADTokenProvider: tokenProvider });
        const kvBad = new SecretClient("not_a_host!", cred);
        const kvNone = new SecretClient();
        const kvOther = new SecretClient("https://x.vault.azure.net", unknownCred);
        const envCred = new EnvironmentCredential({ clientId: "55555555-5555-5555-5555-555555555555" });
        envCred.getToken("https://management.azure.com/.default");
        const envBadCid = new EnvironmentCredential({ clientId: "not-a-guid" });
        const ccaNoAuth = new ConfidentialClientApplication({ auth: unknownAuth });
        """,
        "worker.ts": """
        import { cred } from "./creds";
        cred.getToken("https://vault.azure.net/.default");
        cred.otherMethod();
        """,
    }
    document = scan(write_tree(tmp_path, files))
    sent_pairs = set(sent(document))
    assert (
        "env:.:AZURE_CLIENT_SECRET",
        "azure-scope:https://cognitiveservices.azure.com/.default",
    ) in sent_pairs
    assert (
        "env:.:AZURE_CLIENT_SECRET",
        "azure-scope:https://my-aoai.openai.azure.com/.default",
    ) in sent_pairs
    assert (
        "env:.:AZURE_CLIENT_SECRET",
        "azure-scope:https://vault.azure.net/.default",
    ) in sent_pairs
    assert (
        "env:.:AZURE_CLIENT_SECRET",
        "azure-scope:api://44444444-4444-4444-4444-444444444444/.default",
    ) in sent_pairs
    assert (
        "env:.:AZURE_CLIENT_SECRET",
        "entra-app:55555555-5555-5555-5555-555555555555",
    ) in sent_pairs


def test_a_credential_written_into_a_url_path_never_reaches_an_endpoint_id(tmp_path: Path):
    # Planted, fake values shaped as keys: the endpoint keeps its shape, each value put as `{}`.
    document = scanned(
        tmp_path,
        'fetch("https://api.example.com/bot123456789:AAPLANTEDPLANTEDPLANTEDPLANTED0000/sendMessage?token=zz", { headers: { "X-Api-Key": process.env.URL_HDR_KEY } });\n'
        'fetch("https://user:PLANTEDpass0rd@api.example.com/v1/tokens/ghp_PLANTEDPLANTEDPLANTEDPLANTED0001", { headers: { "X-Api-Key": process.env.GH_HDR_KEY } });\n',
    )
    assert sent(document) == [
        ("env:.:GH_HDR_KEY", "endpoint:GET:api.example.com/v1/tokens/{}"),
        ("env:.:URL_HDR_KEY", "endpoint:GET:api.example.com/{}/sendMessage"),
    ]
    for planted in ("AAPLANTED", "ghp_PLANTED", "PLANTEDpass"):
        assert planted not in to_json(document)


def test_additional_env_read_forms_and_whole_env_spread(tmp_path: Path):
    files = {
        "reads.js": """
const { env: { NESTED_PROCESS_KEY } } = process;
function withDefault(env = process.env) {
    return env.PARAM_DEFAULT_KEY;
}
function withDestructuredDefault({ DESTRUCTURED_DEFAULT_KEY } = process.env) {
    return DESTRUCTURED_DEFAULT_KEY;
}
const globalKey = globalThis.process.env.GLOBAL_THIS_KEY;
const hasKey = "IN_CHECK_KEY" in process.env;
const otherIn = "OTHER" in plainObj;
const dynamicIn = keyName in process.env;
const copy = { ...process.env };
""",
        "ts_reads.ts": """
function readTs(env: Record<string, string | undefined> = process.env) {
    return env.TS_PARAM_DEFAULT_KEY;
}
""",
    }
    document = scan(write_tree(tmp_path, files))
    read_names = {
        e["dst"].removeprefix("env:.:")
        for e in edges(document, "reads")
        if e["evidence"][0]["reader"] == "javascript.env-read"
    }
    assert read_names == {
        "NESTED_PROCESS_KEY",
        "PARAM_DEFAULT_KEY",
        "DESTRUCTURED_DEFAULT_KEY",
        "GLOBAL_THIS_KEY",
        "IN_CHECK_KEY",
        "TS_PARAM_DEFAULT_KEY",
    }
    assert sorted((u["file"], u["line"], u["text"]) for u in document["unresolved"]) == [
        ("reads.js", 11, "process.env[...]"),
        ("reads.js", 12, "{ ...process.env }"),
    ]
