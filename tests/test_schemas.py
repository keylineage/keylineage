"""JavaScript and TypeScript: a schema parsed over the environment, NestJS's ConfigService, and a client's own default."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import edges, node_ids, write_tree

from keylineage.audit import audit
from keylineage.providers import vendor_product_key
from keylineage.readers.javascript import (
    CLIENTS,
    DEFAULTS,
    ENVALID,
    T3_ENV,
    ZOD,
    ZOD_PARSERS,
    ZOD_RESHAPED,
    ZOD_SAME,
)
from keylineage.scan import scan, to_json

NOT_ALL = "a schema over the environment whose names are not all written out here"


def scanned(tmp_path: Path, code: str, name: str = "app.ts", **others: str) -> dict:
    return scan(
        write_tree(
            tmp_path,
            {name: code, **{other.replace("_", ".", 1): text for other, text in others.items()}},
        )
    )


def names(document: dict) -> list[str]:
    return [node_id.removeprefix("env:.:") for node_id in node_ids(document, "env")]


def read(document: dict) -> list[tuple[str, int, str]]:
    return sorted(
        (e["dst"].removeprefix("env:.:"), ev["line"], ev["text"])
        for e in edges(document, "reads")
        if e["src"].startswith("file:")
        for ev in e["evidence"]
    )


def sent(document: dict) -> list[tuple[str, str]]:
    return sorted((e["src"].removeprefix("env:.:"), e["dst"]) for e in edges(document, "sent-to"))


def unresolved(document: dict) -> list[tuple[int, str, str]]:
    return [(u["line"], u["reason"], u["text"]) for u in document["unresolved"]]


def job(**bound: str) -> str:
    return (
        '{"env": {\n'
        + ",\n".join(f'  "{name}": "{{{{secrets/scope/{key}}}}}"' for name, key in bound.items())
        + "\n}}\n"
    )


def imported(dotted: str) -> tuple[str, str]:
    """An import that makes a table entry reachable, and the expression that then names it."""
    module, _, path = dotted.partition(":")
    return (
        (f'import {{ {path} }} from "{module}";', path)
        if path
        else (f'import Client from "{module}";', "Client")
    )


# --- zod ---------------------------------------------------------------------------------------------------

ZOD_SCHEMA = """
import { z } from "zod";
import OpenAI from "openai";

const schema = z.object({
  OPENAI_API_KEY: z.string().min(1),
  "DATABASE_URL": z.string().url(),
  PORT: z.coerce.number().default(3000),
});
"""


@pytest.mark.parametrize(
    "parsed",
    [
        "const env = schema.parse(process.env);",
        "export const env = schema.parse(process.env, { reportInput: true });",
        "const env = await schema.parseAsync(process.env);",
        "const env = schema.strict().parse(process.env);",
        "const env = schema.passthrough().refine((v) => v.PORT > 0).parse(process.env);",
        "const checked = schema.readonly();\nconst env = checked.parse(process.env);",
        "const source = process.env;\nconst env = schema.parse(source);",
        "const env = schema.parse(import.meta.env);",
        "const env = (schema.parse(process.env) as Env)!;",
        "const result = schema.safeParse(process.env);\nconst env = result.data;",
        "const result = await schema.safeParseAsync(process.env);\nconst env = result.data!;",
    ],
)
def test_a_zod_object_parsed_over_the_environment_reads_each_name_it_writes_out(tmp_path, parsed):
    document = scanned(
        tmp_path,
        ZOD_SCHEMA + parsed + "\nconst client = new OpenAI({ apiKey: env.OPENAI_API_KEY });\n",
    )

    assert names(document) == ["DATABASE_URL", "OPENAI_API_KEY", "PORT"]
    # Each read is said where the schema writes the name, and names how the schema was run.
    assert [(name, line) for name, line, _ in read(document)] == [
        ("DATABASE_URL", 6),
        ("OPENAI_API_KEY", 5),
        ("PORT", 7),
    ]
    assert {e["evidence"][0]["reader"] for e in edges(document, "reads")} == {"javascript.env-read"}
    assert document["unresolved"] == []
    assert sent(document) == [("OPENAI_API_KEY", "provider:openai")]


def test_the_evidence_of_a_schema_read_names_the_call_and_never_a_value(tmp_path):
    document = scanned(
        tmp_path,
        ZOD_SCHEMA
        + "const env = schema.parse(process.env);\nnew OpenAI({ apiKey: env.OPENAI_API_KEY });\n",
    )

    assert read(document) == [
        ("DATABASE_URL", 6, "parse(process.env).DATABASE_URL"),
        ("OPENAI_API_KEY", 5, "parse(process.env).OPENAI_API_KEY"),
        ("PORT", 7, "parse(process.env).PORT"),
    ]
    (edge,) = edges(document, "sent-to")
    assert edge["evidence"] == [
        {
            "file": "app.ts",
            "line": 10,
            "reader": "javascript.key-sent",
            "text": "openai(apiKey=<parse(process.env).OPENAI_API_KEY>)",
        }
    ]


@pytest.mark.parametrize("module", sorted(ZOD))
@pytest.mark.parametrize(
    ("line", "made"),
    [
        ('import {{ z }} from "{}";', "z.object"),
        ('import * as z from "{}";', "z.object"),
        ('import z from "{}";', "z.object"),
        ('import {{ object }} from "{}";', "object"),
        ('const {{ z }} = require("{}");', "z.object"),
    ],
)
def test_zod_is_known_however_it_is_imported(tmp_path, module, line, made):
    document = scanned(
        tmp_path,
        line.format(module) + f"\nconst env = {made}({{ API_KEY: 1 }}).parse(process.env);\n",
    )

    assert read(document) == [("API_KEY", 2, "parse(process.env).API_KEY")]


@pytest.mark.parametrize("method", sorted(ZOD_PARSERS))
def test_each_way_of_running_a_schema_reads_the_same_names(tmp_path, method):
    document = scanned(
        tmp_path,
        f'import {{ z }} from "zod";\nconst got = z.object({{ API_KEY: z.string() }}).{method}(process.env);\n',
    )

    assert read(document) == [("API_KEY", 2, f"{method}(process.env).API_KEY")]


@pytest.mark.parametrize("method", sorted(ZOD_SAME | ZOD_RESHAPED))
def test_a_method_that_leaves_the_names_as_they_are_is_seen_through(tmp_path, method):
    document = scanned(
        tmp_path,
        f'import {{ z }} from "zod";\nimport OpenAI from "openai";\nconst env = z.object({{ API_KEY: z.string() }}).{method}(x).parse(process.env);\nnew OpenAI({{ apiKey: env.API_KEY }});\n',
    )

    assert names(document) == ["API_KEY"]
    if method in ZOD_SAME:
        assert sent(document) == [("API_KEY", "provider:openai")] and document["unresolved"] == []
    else:
        # What a transform gives back is something else: the names are read, and nothing is followed into it.
        assert sent(document) == [] and [u["text"] for u in document["unresolved"]] == [
            "openai(apiKey=...)"
        ]


@pytest.mark.parametrize(
    ("code", "kept"),
    [
        # A schema that is put together from parts, or comes from elsewhere, is said to be one that is not written out.
        (
            'import { z } from "zod";\nconst env = z.object({ A: z.string() }).extend({ B: z.string() }).parse(process.env);',
            [],
        ),
        (
            'import { z } from "zod";\nconst env = z.object({ A: z.string() }).pick({ A: true }).parse(process.env);',
            [],
        ),
        ('import { schema } from "./schema";\nconst env = schema.parse(process.env);', []),
        ('import { z } from "zod";\nconst env = z.string().parse(process.env);', []),
        ('import { z } from "zod";\nconst env = z.object(shape).parse(process.env);', []),
        ('import { z } from "zod";\nconst env = z.object().parse(process.env);', []),
        (
            'import { z } from "zod";\nlet schema = z.object({ A: z.string() });\nschema = other;\nconst env = schema.parse(process.env);',
            [],
        ),
        (
            'import { z } from "zod";\nconst env = wrap(z.object({ A: z.string() })).parse(process.env);',
            [],
        ),
        ('import { z } from "zod";\nconst env = schemas[0].parse(process.env);', []),
        (
            'import { z } from "zod";\nconst env = z.object({ A: z.string() })'
            + ".strict()" * 20
            + ".parse(process.env);",
            [],
        ),
        # What is written out is read all the same.
        (
            'import { z } from "zod";\nconst env = z.object({ A: z.string(), ...more }).parse(process.env);',
            ["A"],
        ),
        (
            'import { z } from "zod";\nconst env = z.object({ A: z.string(), [name]: z.string() }).parse(process.env);',
            ["A"],
        ),
        (
            'import { z } from "zod";\nconst shape = { A: z.string(), B: z.string() };\nshape.C = z.string();\nconst env = z.object(shape).parse(process.env);',
            ["A", "B"],
        ),
        (
            'import { z } from "zod";\nconst shape = { A: z.string(), B: z.string() };\ndelete shape.B;\nconst env = z.object(shape).parse(process.env);',
            ["A"],
        ),
    ],
)
def test_a_schema_that_is_not_written_out_in_full_is_unresolved(tmp_path, code, kept):
    document = scanned(tmp_path, code + "\n")

    assert names(document) == kept
    assert [(reason, text) for _, reason, text in unresolved(document)] == [
        (NOT_ALL, "parse(process.env)")
    ]


@pytest.mark.parametrize(
    "code",
    [
        'import { z } from "zod";\nconst data = z.object({ A: z.string() }).parse(input);',
        'import { z } from "zod";\nconst data = z.object({ A: z.string() }).parse(process.env.CONFIG);',
        'import { z } from "zod";\nconst data = z.object({ A: z.string() }).parse();',
        'import { z } from "zod";\nconst data = z.object({ A: z.string() }).check(process.env);',
        'import { z } from "zod";\nconst schema = z.object({ A: z.string() });',
        "const data = JSON.parse(text);",
        "const data = parse(process.env);",
    ],
)
def test_what_is_not_a_schema_run_over_the_environment_reads_nothing_of_it(tmp_path, code):
    document = scanned(tmp_path, code + "\n")

    assert [name for name in names(document) if name != "CONFIG"] == [] and document[
        "unresolved"
    ] == []


def test_a_name_no_environment_variable_can_have_is_unresolved_and_not_followed(tmp_path):
    document = scanned(
        tmp_path,
        'import { z } from "zod";\nconst env = z.object({ "my-key": z.string(), OK: z.string() }).parse(process.env);\n',
    )

    assert names(document) == ["OK"]
    assert unresolved(document) == [(2, "the name is computed", "parse(process.env)[...]")]


@pytest.mark.parametrize(
    "use",
    [
        "new OpenAI({ apiKey: env.MISSING });",
        "new OpenAI({ apiKey: env.data.OPENAI_API_KEY });",
        "new OpenAI({ apiKey: env[name] });",
        "new OpenAI({ apiKey: other.OPENAI_API_KEY });",
        "const result = schema.safeParse(process.env);\nnew OpenAI({ apiKey: result.OPENAI_API_KEY });",
        "const result = schema.safeParse(process.env);\nnew OpenAI({ apiKey: result.data.data.OPENAI_API_KEY });",
        "let later = env;\nlater = other;\nnew OpenAI({ apiKey: later.OPENAI_API_KEY });",
        "const a = env; const b = a; const c = b; const d = c; const e = d;\nnew OpenAI({ apiKey: e.OPENAI_API_KEY });",
        "const { MISSING } = env;\nnew OpenAI({ apiKey: MISSING });",
        "class Holder { #key = env.OPENAI_API_KEY; make() { return new OpenAI({ apiKey: this.#key }); } }",
    ],
)
def test_what_is_not_a_name_of_the_parsed_environment_is_not_followed(tmp_path, use):
    document = scanned(
        tmp_path, ZOD_SCHEMA + "const env = schema.parse(process.env);\n" + use + "\n"
    )

    assert sent(document) == []
    assert [u["text"] for u in document["unresolved"] if u["reader"] == "javascript.key-sent"] == [
        "openai(apiKey=...)"
    ]


@pytest.mark.parametrize(
    "use",
    [
        "const { OPENAI_API_KEY } = env;\nnew OpenAI({ apiKey: OPENAI_API_KEY });",
        "const { OPENAI_API_KEY: key } = env;\nnew OpenAI({ apiKey: key });",
        "const again = env;\nconst { OPENAI_API_KEY: key } = again;\nnew OpenAI({ apiKey: key.trim() });",
        "const config = { key: env.OPENAI_API_KEY };\nnew OpenAI({ apiKey: config.key });",
        "class Service { key = env.OPENAI_API_KEY; make() { return new OpenAI({ apiKey: this.key }); } }",
        "const result = schema.safeParse(process.env);\nnew OpenAI({ apiKey: result.data.OPENAI_API_KEY });",
        "const result = schema.safeParse(process.env);\nconst { OPENAI_API_KEY } = result.data;\nnew OpenAI({ apiKey: OPENAI_API_KEY });",
    ],
)
def test_a_name_taken_from_the_parsed_environment_is_followed_to_its_read(tmp_path, use):
    document = scanned(
        tmp_path, ZOD_SCHEMA + "const env = schema.parse(process.env);\n" + use + "\n"
    )

    assert sent(document) == [("OPENAI_API_KEY", "provider:openai")]
    assert [u for u in document["unresolved"] if u["reader"] == "javascript.key-sent"] == []


def test_a_route_that_uses_a_name_of_the_parsed_environment_reads_it(tmp_path):
    document = scanned(
        tmp_path,
        ZOD_SCHEMA
        + """
import express from "express";
const env = schema.parse(process.env);
const app = express();
app.get("/items", (req, res) => {
  if (req.get("x-api-key") !== env.OPENAI_API_KEY) return res.sendStatus(401);
  res.json(new OpenAI({ apiKey: env.OPENAI_API_KEY }).models.list());
});
""",
    )

    assert sorted(
        (e["kind"], e["dst"], e["attrs"].get("key", ""))
        for e in document["edges"]
        if e["src"] == "route:.:GET:/items"
    ) == [
        ("calls", "operation:openai:models.list", "env:.:OPENAI_API_KEY"),
    ]


# --- envalid -----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("called", sorted(ENVALID))
def test_envalid_reads_each_name_of_the_schema_it_is_given(tmp_path, called):
    function = called.rsplit(":", 1)[-1]
    document = scanned(
        tmp_path,
        f"""
        import {{ {function}, str, port }} from "envalid";
        import OpenAI from "openai";
        const env = {function}(process.env, {{
          OPENAI_API_KEY: str(),
          PORT: port({{ default: 3000 }}),
        }}, middleware);
        new OpenAI({{ apiKey: env.OPENAI_API_KEY }});
        """,
    )

    assert read(document) == [
        ("OPENAI_API_KEY", 4, f"{function}(process.env).OPENAI_API_KEY"),
        ("PORT", 5, f"{function}(process.env).PORT"),
    ]
    # What a middleware makes of the names is its own, so only the plain form is followed.
    assert sent(document) == (
        [("OPENAI_API_KEY", "provider:openai")] if function == "cleanEnv" else []
    )


@pytest.mark.parametrize(
    ("arguments", "kept", "noted"),
    [
        ("process.env, specs", [], True),
        ("process.env", [], True),
        ("process.env, { A: str(), ...more }", ["A"], True),
        ("config, { A: str() }", [], False),
        ("", [], False),
    ],
)
def test_envalid_over_something_else_or_with_a_schema_from_elsewhere(
    tmp_path, arguments, kept, noted
):
    document = scanned(
        tmp_path,
        f'import {{ cleanEnv, str }} from "envalid";\nconst env = cleanEnv({arguments});\n',
    )

    assert names(document) == kept
    assert [(reason, text) for _, reason, text in unresolved(document)] == (
        [(NOT_ALL, "cleanEnv(process.env)")] if noted else []
    )


# --- t3-env ------------------------------------------------------------------------------------------------

T3 = """
import {{ createEnv }} from "{module}";
import {{ z }} from "zod";
import OpenAI from "openai";

export const env = createEnv({{
  server: {{
    OPENAI_API_KEY: z.string(),
    DATABASE_URL: z.string().url(),
  }},
  shared: {{ NODE_ENV: z.string() }},
  client: {{
    NEXT_PUBLIC_KEY: z.string(),
  }},{more}
}});
new OpenAI({{ apiKey: env.OPENAI_API_KEY }});
"""


@pytest.mark.parametrize("called", sorted(T3_ENV))
@pytest.mark.parametrize(
    "more", ["", "\n  runtimeEnv: process.env,", "\n  emptyStringAsUndefined: true,"]
)
def test_t3_env_reads_each_name_of_its_shapes_from_the_environment(tmp_path, called, more):
    document = scanned(tmp_path, T3.format(module=called.split(":")[0], more=more))

    assert read(document) == [
        ("DATABASE_URL", 8, "createEnv(process.env).DATABASE_URL"),
        ("NEXT_PUBLIC_KEY", 12, "createEnv(process.env).NEXT_PUBLIC_KEY"),
        ("NODE_ENV", 10, "createEnv(process.env).NODE_ENV"),
        ("OPENAI_API_KEY", 7, "createEnv(process.env).OPENAI_API_KEY"),
    ]
    assert (
        sent(document) == [("OPENAI_API_KEY", "provider:openai")] and document["unresolved"] == []
    )


def test_t3_env_given_an_object_reads_what_each_name_is_given_there(tmp_path):
    more = "\n  runtimeEnv: {\n    OPENAI_API_KEY: process.env.OPENAI_SECRET,\n    NEXT_PUBLIC_KEY: process.env.NEXT_PUBLIC_KEY,\n    NODE_ENV: mode,\n  },"
    document = scanned(tmp_path, T3.format(module="@t3-oss/env-core", more=more))

    # A name the object does not give is not read at all; one it gives is whatever is written there.
    assert read(document) == [
        ("NEXT_PUBLIC_KEY", 16, "process.env.NEXT_PUBLIC_KEY"),
        ("OPENAI_SECRET", 15, "process.env.OPENAI_SECRET"),
    ]
    assert sent(document) == [("OPENAI_SECRET", "provider:openai")] and document["unresolved"] == []


def test_the_stricter_of_two_runtime_options_comes_first_in_the_core_library_only(tmp_path):
    more = "\n  runtimeEnv: process.env,\n  runtimeEnvStrict: { OPENAI_API_KEY: process.env.STRICT_KEY },"
    assert sent(scanned(tmp_path, T3.format(module="@t3-oss/env-core", more=more))) == [
        ("STRICT_KEY", "provider:openai")
    ]
    assert sent(scanned(tmp_path, T3.format(module="@t3-oss/env-nextjs", more=more))) == [
        ("OPENAI_API_KEY", "provider:openai")
    ]


def test_next_puts_the_names_it_is_given_over_those_of_the_environment(tmp_path):
    more = (
        "\n  experimental__runtimeEnv: {\n    NEXT_PUBLIC_KEY: process.env.NEXT_PUBLIC_OTHER,\n  },"
    )
    document = scanned(tmp_path, T3.format(module="@t3-oss/env-nextjs", more=more))

    assert names(document) == ["DATABASE_URL", "NEXT_PUBLIC_OTHER", "NODE_ENV", "OPENAI_API_KEY"]
    assert (
        sent(document) == [("OPENAI_API_KEY", "provider:openai")] and document["unresolved"] == []
    )

    # The core library has no such option: there it changes nothing.
    core = scanned(tmp_path, T3.format(module="@t3-oss/env-core", more=more))
    assert names(core) == [
        "DATABASE_URL",
        "NEXT_PUBLIC_KEY",
        "NEXT_PUBLIC_OTHER",
        "NODE_ENV",
        "OPENAI_API_KEY",
    ]


def test_next_given_the_environment_itself_to_put_over_the_environment_reads_each_name_from_it(
    tmp_path,
):
    # `experimental__runtimeEnv: process.env` (the review of 2026-11-29): no name is put over another.
    document = scanned(
        tmp_path,
        T3.format(module="@t3-oss/env-nextjs", more="\n  experimental__runtimeEnv: process.env,"),
    )
    assert names(document) == ["DATABASE_URL", "NEXT_PUBLIC_KEY", "NODE_ENV", "OPENAI_API_KEY"]
    assert (
        sent(document) == [("OPENAI_API_KEY", "provider:openai")] and document["unresolved"] == []
    )


@pytest.mark.parametrize(
    ("more", "kept"),
    [
        ("\n  runtimeEnv: runtime,", []),
        ("\n  runtimeEnv: { ...process.env, OPENAI_API_KEY: process.env.OTHER },", ["OTHER"]),
        ("\n  experimental__runtimeEnv: client,", []),
        ("\n  ...shared,", ["DATABASE_URL", "NEXT_PUBLIC_KEY", "NODE_ENV", "OPENAI_API_KEY"]),
        (
            "\n  extends: [vercel()],\n  server: { ...base, ONLY: z.string() },",
            ["NEXT_PUBLIC_KEY", "NODE_ENV", "ONLY"],
        ),
        ("\n  client: shapes.client,", ["DATABASE_URL", "NODE_ENV", "OPENAI_API_KEY"]),
    ],
)
def test_t3_env_that_is_not_written_out_in_full_is_unresolved(tmp_path, more, kept):
    document = scanned(tmp_path, T3.format(module="@t3-oss/env-nextjs", more=more))

    assert names(document) == kept
    assert (NOT_ALL, "createEnv(...)") in [
        (reason, text) for _, reason, text in unresolved(document)
    ]


def test_t3_env_given_options_from_elsewhere_reads_nothing_and_says_so(tmp_path):
    document = scanned(
        tmp_path,
        'import { createEnv } from "@t3-oss/env-core";\nexport const env = createEnv(options);\nexport const other = createEnv();\n',
    )

    assert names(document) == []
    assert unresolved(document) == [(2, NOT_ALL, "createEnv(...)"), (3, NOT_ALL, "createEnv(...)")]


# --- NestJS's ConfigService --------------------------------------------------------------------------------

NEST = """
import { Injectable, Inject } from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import OpenAI from "openai";
"""


@pytest.mark.parametrize(
    "code",
    [
        '@Injectable()\nexport class Ai {\n  constructor(private readonly config: ConfigService) {}\n  client() { return new OpenAI({ apiKey: this.config.get("OPENAI_API_KEY") }); }\n}',
        '@Injectable()\nexport class Ai {\n  constructor(private config: ConfigService<Env, true>) {}\n  client() { return new OpenAI({ apiKey: this.config.getOrThrow<string>("OPENAI_API_KEY")! }); }\n}',
        '@Injectable()\nexport class Ai {\n  private client: OpenAI;\n  constructor(config: ConfigService) { this.client = new OpenAI({ apiKey: config.get("OPENAI_API_KEY") }); }\n}',
        '@Injectable()\nexport class Ai {\n  @Inject() private readonly config: ConfigService;\n  client = () => new OpenAI({ apiKey: this.config.get("OPENAI_API_KEY", { infer: true }) });\n}',
        'export const provider = {\n  inject: [ConfigService],\n  useFactory: (config: ConfigService) =>\n    new OpenAI({ apiKey: config.get("OPENAI_API_KEY") }),\n};',
        'async function bootstrap(app) {\n  const config = app.get(ConfigService);\n  const key = config.get("OPENAI_API_KEY");\n  return new OpenAI({ apiKey: key });\n}',
        'async function bootstrap(app) {\n  const config = app.get<ConfigService>(ConfigService);\n\n  return new OpenAI({ apiKey: config.getOrThrow("OPENAI_API_KEY") });\n}',
        '@Injectable()\nexport class Ai {\n  readonly #config: ConfigService;\n  client() { return new OpenAI({ apiKey: this.#config.get("OPENAI_API_KEY") }); }\n}',
    ],
)
def test_a_name_asked_of_the_config_service_is_read_from_the_environment(tmp_path, code):
    document = scanned(tmp_path, NEST + code + "\n")

    assert names(document) == ["OPENAI_API_KEY"]
    assert sent(document) == [("OPENAI_API_KEY", "provider:openai")]
    (_name, _, text) = read(document)[0]
    assert text in ("ConfigService.get(OPENAI_API_KEY)", "ConfigService.getOrThrow(OPENAI_API_KEY)")
    assert document["unresolved"] == []


@pytest.mark.parametrize(
    "code",
    [
        # Only what is declared as, or taken from the application as, the service of `@nestjs/config`.
        'export class Ai {\n  constructor(private config: Other) {}\n  key() { return this.config.get("OPENAI_API_KEY"); }\n}',
        'export class Ai {\n  constructor(private config) {}\n  key() { return this.config.get("OPENAI_API_KEY"); }\n}',
        'export class Ai {\n  constructor(private config: ConfigService) {}\n  static key() { return this.config.get("OPENAI_API_KEY"); }\n}',
        'export class Ai {\n  constructor(private config: ConfigService) {}\n  key() { return this.other.get("OPENAI_API_KEY"); }\n}',
        'export class Ai {\n  constructor(private config: ConfigService) {}\n  key() { return this.config.read("OPENAI_API_KEY"); }\n}',
        'export class Ai {\n  constructor(private config: ConfigService | null) {}\n  key() { return this.config.get("OPENAI_API_KEY"); }\n}',
        'function f(config: ConfigService) {\n  const use = () => { const config = other; return config.get("OPENAI_API_KEY"); };\n}',
        'function f({ config }: { config: ConfigService }) {\n  return config.get("OPENAI_API_KEY");\n}',
        # Blocks are not told apart from their function, so a name declared again in one is no longer known to be the parameter.
        'function f(config: ConfigService) {\n  { const config = other; return config.get("OPENAI_API_KEY"); }\n}',
        'function f(config: ConfigService) {}\nfunction g(config) {\n  return config.get("OPENAI_API_KEY");\n}',
        'const config = app.get(Other);\nconst key = config.get("OPENAI_API_KEY");',
        'const config = app.find(ConfigService);\nconst key = config.get("OPENAI_API_KEY");',
        'const config = app.get(ConfigService, { strict: false });\nconst key = config.get("OPENAI_API_KEY");',
        'const { config } = { config: app.get(ConfigService) };\nconst key = config.get("OPENAI_API_KEY");',
        'const key = unknown.get("OPENAI_API_KEY");',
        'export class Ai {\n  ["config"]: ConfigService;\n  key() { return this["config"].get("OPENAI_API_KEY"); }\n}',
        'const key = make().get("OPENAI_API_KEY");',
        # A name in another form is a key of the application's own configuration.
        'function f(config: ConfigService) {\n  return [config.get("database.host"), config.get("port"), config.get("Mixed_Case"), config.get()];\n}',
    ],
)
def test_what_is_not_known_to_be_the_config_service_or_not_an_environment_name_reads_nothing(
    tmp_path, code
):
    document = scanned(tmp_path, NEST + code + "\n")

    assert names(document) == [] and edges(document, "reads") == []


def test_a_name_the_service_is_asked_for_that_is_not_written_out_is_unresolved(tmp_path):
    document = scanned(
        tmp_path,
        NEST
        + "function f(config: ConfigService) {\n  return config.get(name) + config.getOrThrow(`${prefix}_KEY`);\n}\n",
    )

    assert [(line, text) for line, _, text in unresolved(document)] == [
        (5, "ConfigService.get(...)"),
        (5, "ConfigService.getOrThrow(...)"),
    ]


def test_the_service_under_another_name_and_a_type_that_only_shares_its_name(tmp_path):
    renamed = 'import { ConfigService as Config } from "@nestjs/config";\nfunction f(config: Config) {\n  return config.get("API_KEY");\n}\n'
    assert names(scanned(tmp_path, renamed)) == ["API_KEY"]

    other = 'import { ConfigService } from "./config";\nfunction f(config: ConfigService) {\n  return config.get("API_KEY");\n}\n'
    assert names(scanned(tmp_path, other)) == []


# --- A client's own default --------------------------------------------------------------------------------


@pytest.mark.parametrize("dotted", sorted(DEFAULTS))
@pytest.mark.parametrize("made", ["new ", ""])
def test_a_client_made_with_no_key_reads_the_name_its_library_fixes(tmp_path, dotted, made):
    line, name = imported(dotted)
    provider = CLIENTS[dotted][0]
    first = DEFAULTS[dotted][0][0]
    short = dotted.rsplit(":", 1)[-1]
    document = scanned(tmp_path, f"{line}\nconst client = {made}{name}();\n")

    # Of the names a library tries, the one it documents is kept, and another only where something binds it.
    assert names(document) == [first]
    assert [(e["src"], e["dst"], e["attrs"], e["evidence"]) for e in edges(document, "reads")] == [
        (
            "file:app.ts",
            f"env:.:{first}",
            {"default": "first"},
            [
                {
                    "file": "app.ts",
                    "line": 2,
                    "reader": "javascript.default-read",
                    "text": f"{short}() reads {first}",
                }
            ],
        )
    ]
    assert [
        (e["src"], e["dst"], e["attrs"], e["evidence"][0]["text"])
        for e in edges(document, "sent-to")
    ] == [
        (
            f"env:.:{first}",
            f"provider:{provider}",
            {"through": f"{short}() by its own default"},
            f"{short}() by its own default",
        )
    ]
    catalog_entry = vendor_product_key(first)
    expected_gap = {
        "kind": "no-binding-read",
        "node": f"env:.:{first}",
        "detail": (
            f"a client reads it by its own default when it is given no key; default key name for {catalog_entry.provider}; nothing read in this repository binds that name"
            if catalog_entry is not None
            else "a client reads it by its own default when it is given no key; nothing read in this repository binds that name"
        ),
    }
    if catalog_entry is not None:
        expected_gap["vendor_default"] = catalog_entry.provider
    assert document["gaps"] == [expected_gap]
    assert document["unresolved"] == []


@pytest.mark.parametrize(
    "dotted", sorted(path for path, found in DEFAULTS.items() if len(found) > 1)
)
def test_a_further_name_a_library_tries_is_kept_where_something_binds_it(tmp_path, dotted):
    line, name = imported(dotted)
    first, other = (variable for variable, _ in DEFAULTS[dotted])
    document = scanned(
        tmp_path, f"{line}\nconst client = new {name}();\n", job_json=job(**{other: "k"})
    )

    assert names(document) == sorted([first, other])
    assert [(e["src"], e["dst"]) for e in edges(document, "bound-to")] == [
        (f"env:.:{other}", "databricks:scope/k")
    ]
    assert {e["dst"].removeprefix("env:.:"): e["attrs"] for e in edges(document, "reads")} == {
        first: {"default": "first"},
        other: {"default": "also"},
    }


def test_the_table_of_defaults_names_only_known_clients_and_plain_names():
    assert set(DEFAULTS) <= set(CLIENTS)
    for dotted, found in DEFAULTS.items():
        assert found and all(
            variable.isupper() and variable.replace("_", "").isalnum() for variable, _ in found
        ), dotted
        assert len({variable for variable, _ in found}) == len(found), dotted
        # An option that is itself the key is not one that only keeps the default from being read.
        assert not {option for _, unless in found for option in unless} & set(CLIENTS[dotted][1]), (
            dotted
        )
    # A default export and its named twin read the same.
    for dotted in DEFAULTS:
        module = dotted.split(":")[0]
        if module in CLIENTS and module in DEFAULTS:
            assert DEFAULTS[module] == DEFAULTS[dotted] or dotted.endswith(":AzureOpenAI"), dotted


@pytest.mark.parametrize(
    "made",
    [
        'import OpenAI from "openai";\nnew OpenAI({ provider });',
        'import OpenAI from "openai";\nnew OpenAI({ workloadIdentity: identity, organization: "o" });',
        'import OpenAI from "openai";\nnew OpenAI(options);',
        'import OpenAI from "openai";\nnew OpenAI(...args);',
        'import OpenAI from "openai";\nnew OpenAI({ ...options });',
        'import OpenAI from "openai";\nnew OpenAI({ [name]: value });',
        'import OpenAI from "openai";\nconst options = { organization: "o" };\noptions.apiKey = load();\nnew OpenAI(options);',
        'import OpenAI from "openai";\nconst options = { organization: "o" };\nObject.assign(options, more);\nnew OpenAI(options);',
        'import { AzureOpenAI } from "openai";\nnew AzureOpenAI({ azureADTokenProvider: provider, endpoint });',
        'import Anthropic from "@anthropic-ai/sdk";\nnew Anthropic({ profile: "work" });',
        # Pinecone reads the environment only when it is given no options at all.
        'import { Pinecone } from "@pinecone-database/pinecone";\nnew Pinecone({ maxRetries: 3 });',
        'import { Pinecone } from "@pinecone-database/pinecone";\nnew Pinecone({});',
        'import twilio from "twilio";\ntwilio(...credentials);',
        # No default is known for these: nothing is said.
        'import Stripe from "stripe";\nnew Stripe();',
        'import { WebClient } from "@slack/web-api";\nnew WebClient();',
        'import { App } from "@slack/bolt";\nnew App({ port: 3000 });',
        'import { createClient } from "@supabase/supabase-js";\ncreateClient(url);',
    ],
)
def test_no_default_is_read_where_an_option_gives_the_credential_or_may(tmp_path, made):
    document = scanned(tmp_path, made + "\n")

    assert document["nodes"] == [] and document["edges"] == [] and document["unresolved"] == []


@pytest.mark.parametrize(
    ("made", "name"),
    [
        (
            'import OpenAI from "openai";\nnew OpenAI({ organization: "o", project });',
            "OPENAI_API_KEY",
        ),
        (
            'import OpenAI from "openai";\nconst options = { maxRetries: 2 };\nnew OpenAI(options);',
            "OPENAI_API_KEY",
        ),
        (
            'import twilio from "twilio";\ntwilio(process.env.TWILIO_ACCOUNT_SID);',
            "TWILIO_AUTH_TOKEN",
        ),
        (
            'import { GoogleGenAI } from "@google/genai";\nnew GoogleGenAI({ vertexai: false });',
            "GOOGLE_API_KEY",
        ),
    ],
)
def test_options_that_are_written_out_and_hold_no_key_leave_the_default_in_place(
    tmp_path, made, name
):
    document = scanned(tmp_path, made + "\n")

    assert [n for n in names(document) if n != "TWILIO_ACCOUNT_SID"] == [name]


def test_a_key_given_is_followed_and_no_default_is_read_beside_it(tmp_path):
    document = scanned(
        tmp_path,
        'import Anthropic from "@anthropic-ai/sdk";\nnew Anthropic({ authToken: process.env.GATEWAY_TOKEN });\nnew Anthropic({ apiKey: undefined });\n',
    )

    assert sent(document) == [("GATEWAY_TOKEN", "provider:anthropic")]
    assert [(line, text) for line, _, text in unresolved(document)] == [
        (3, "@anthropic-ai/sdk(apiKey=...)")
    ]


def test_a_default_key_goes_to_each_call_made_on_the_client_and_a_route_that_makes_them_reads_it(
    tmp_path,
):
    document = scanned(
        tmp_path,
        """
        import Anthropic from "@anthropic-ai/sdk";
        import express from "express";
        import OpenAI from "openai";

        const app = express();
        const client = new OpenAI();

        app.post("/ask", async (req, res) => {
          const claude = new Anthropic();
          await claude.messages.create({ model: "m" });
          res.json(await client.chat.completions.create({ model: "m" }));
        });
        """,
    )

    assert sent(document) == [
        ("ANTHROPIC_API_KEY", "operation:anthropic:messages.create"),
        ("OPENAI_API_KEY", "operation:openai:chat.completions.create"),
    ]
    assert [
        (e["evidence"][0]["line"], e["evidence"][0]["text"]) for e in edges(document, "sent-to")
    ] == [
        (10, "@anthropic-ai/sdk() by its own default.messages.create"),
        (11, "openai() by its own default.chat.completions.create"),
    ]
    assert sorted((e["dst"], e["attrs"]["key"]) for e in edges(document, "calls")) == [
        ("operation:anthropic:messages.create", "env:.:ANTHROPIC_API_KEY"),
        ("operation:openai:chat.completions.create", "env:.:OPENAI_API_KEY"),
    ]
    assert [
        (e["dst"], e["attrs"]) for e in edges(document, "reads") if e["src"].startswith("route:")
    ] == [("env:.:ANTHROPIC_API_KEY", {"default": "first", "how": "handler"})]
    assert "ANTHROPIC_AUTH_TOKEN" not in to_json(document)


def test_a_name_bound_for_a_schema_or_a_default_is_in_use_and_not_dead(tmp_path):
    code = 'import { z } from "zod";\nimport Anthropic from "@anthropic-ai/sdk";\nexport const env = z.object({ DATABASE_URL: z.string() }).parse(process.env);\nexport const claude = new Anthropic();\n'
    document = scanned(
        tmp_path, code, job_json=job(DATABASE_URL="db", ANTHROPIC_API_KEY="claude", OLD_KEY="old")
    )

    assert sorted((e["src"], e["dst"]) for e in edges(document, "bound-to")) == [
        ("env:.:ANTHROPIC_API_KEY", "databricks:scope/claude"),
        ("env:.:DATABASE_URL", "databricks:scope/db"),
    ]
    text = audit(document)
    assert "2 store entries in use, 2 dead candidates, 0 broken references, 0 not known" in text
    assert "    databricks:scope/old   as OLD_KEY" in text
