"""Item 31: a client made in one file and used in another is joined, by each language's own rule for an import."""

from __future__ import annotations

import json

import pytest
from conftest import edges, write_tree

from keylineage import crossfile
from keylineage.lines import LineIndex
from keylineage.model import Facts
from keylineage.readers import javascript, python, tsconfig
from keylineage.report import summary
from keylineage.scan import scan

KEY = "env:.:OPENAI_API_KEY"
CREATE = "operation:openai:chat.completions.create"
CLIENTS_PY = """\
import os

from openai import OpenAI

client = OpenAI(api_key=os.environ["OPENAI_API_KEY"])
"""
MAIN_PY = """\
from fastapi import FastAPI

from app.clients import client

app = FastAPI()


@app.post("/chat")
def chat():
    return client.chat.completions.create(model="m", messages=[])
"""
CLIENTS_TS = """\
import OpenAI from "openai";

export const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
"""
ROUTE_TS = """\
import { openai } from "@/lib/clients";

export async function POST(request: Request) {
  return Response.json(await openai.chat.completions.create({ model: "m", messages: [] }));
}
"""
TSCONFIG = """\
{
  // What create-next-app writes: comments and a trailing comma are as TypeScript takes them.
  "compilerOptions": {
    "paths": { "@/*": ["./*"], },
  },
}
"""


def sent(document: dict, target: str = CREATE) -> list[tuple[str, str, int, dict]]:
    """Each key sent to a target: the key, and the file and line the call is made at, with what the edge says."""
    return sorted(
        (edge["src"], place["file"], place["line"], edge["attrs"])
        for edge in edges(document, "sent-to", target)
        for place in edge["evidence"]
    )


def use(tmp_path, files: dict[str, str], user: str, line: int, module: str) -> dict:
    """Scan a tree, and say that the one call in `user` at `line` is joined to the client `module` makes."""
    document = scan(write_tree(tmp_path, files))
    assert [(key, file, at, told.get("made_in")) for key, file, at, told in sent(document)] == [
        (KEY, user, line, module)
    ], document["unresolved"]
    return document


def test_a_fastapi_route_that_uses_a_client_another_file_makes_shows_the_operation_and_the_key(
    tmp_path,
):
    document = use(
        tmp_path,
        {"app/clients.py": CLIENTS_PY, "app/main.py": MAIN_PY},
        "app/main.py",
        10,
        "app/clients.py",
    )

    assert (
        f"Our routes\n  route:.:POST:/chat\n      calls  {CREATE}  with {KEY}   app/main.py:10\n"
    ) in summary(document)
    (edge,) = edges(document, "sent-to", CREATE)
    assert edge["attrs"] == {"through": "OpenAI(api_key", "made_in": "app/clients.py"}
    assert edge["evidence"] == [
        {
            "file": "app/main.py",
            "line": 10,
            "reader": "python.key-sent",
            "text": "OpenAI(api_key=<os.environ[OPENAI_API_KEY]>).chat.completions.create",
        }
    ]
    (on,) = [e for e in edges(document, "on") if e["src"] == CREATE]
    assert (on["dst"], on["evidence"][0]["file"], on["evidence"][0]["reader"]) == (
        "provider:openai",
        "app/main.py",
        "python.key-sent",
    )
    (calls,) = edges(document, "calls", CREATE)
    assert (calls["src"], calls["attrs"]) == ("route:.:POST:/chat", {"how": "handler", "key": KEY})
    assert calls["evidence"][0]["reader"] == "python.route"
    # Where the client is made, its key is still said to go to its provider.
    assert [(key, file) for key, file, _, _ in sent(document, "provider:openai")] == [
        (KEY, "app/clients.py")
    ]


def test_a_next_route_that_uses_a_client_imported_by_an_alias_shows_the_operation_and_the_key(
    tmp_path,
):
    files = {
        "tsconfig.json": TSCONFIG,
        "lib/clients.ts": CLIENTS_TS,
        "app/api/chat/route.ts": ROUTE_TS,
    }
    document = use(tmp_path, files, "app/api/chat/route.ts", 4, "lib/clients.ts")

    (edge,) = edges(document, "sent-to", CREATE)
    assert edge["attrs"] == {"through": "openai(apiKey", "made_in": "lib/clients.ts"}
    assert edge["evidence"][0] == {
        "file": "app/api/chat/route.ts",
        "line": 4,
        "reader": "javascript.key-sent",
        "text": "openai(apiKey=<process.env.OPENAI_API_KEY>).chat.completions.create",
    }
    (calls,) = edges(document, "calls", CREATE)
    assert (calls["src"], calls["attrs"], calls["evidence"][0]["reader"]) == (
        "route:.:POST:/api/chat",
        {"how": "handler", "key": KEY},
        "javascript.route",
    )
    assert document["unresolved"] == []


# --- Python: how an import is resolved ----------------------------------------------------------------

CALL = "client.chat.completions.create()\n"
PYTHON = [
    # (what, the importing file, how it imports and calls, where the client is made)
    (
        "the package of the file",
        "app/api/chat.py",
        "from .clients import client\n" + CALL,
        "app/api/clients.py",
    ),
    (
        "one package up",
        "app/api/chat.py",
        "from ..clients import client\n" + CALL,
        "app/clients.py",
    ),
    (
        "two packages up",
        "app/api/v1/chat.py",
        "from ...clients import client\n" + CALL,
        "app/clients.py",
    ),
    (
        "under another name",
        "app/chat.py",
        "from .clients import client as ai\nai.chat.completions.create()\n",
        "app/clients.py",
    ),
    (
        "a module of the package",
        "app/chat.py",
        "from . import clients\nclients." + CALL,
        "app/clients.py",
    ),
    (
        "a module beside a file at the root",
        "chat.py",
        "from . import clients\nclients." + CALL,
        "clients.py",
    ),
    (
        "a module of a package, in full",
        "app/chat.py",
        "from app import clients\nclients." + CALL,
        "app/clients.py",
    ),
    (
        "a module under another name",
        "app/chat.py",
        "import app.clients as made\nmade." + CALL,
        "app/clients.py",
    ),
    (
        "a package that is a folder",
        "app/chat.py",
        "from app.clients import client\n" + CALL,
        "app/clients/__init__.py",
    ),
    (
        "a folder above the file",
        "src/app/api/chat.py",
        "from app.clients import client\n" + CALL,
        "src/app/clients.py",
    ),
    (
        "the one module of that name",
        "tests/test_chat.py",
        "from app.clients import client\n" + CALL,
        "src/app/clients.py",
    ),
    (
        "a module beside the file",
        "scripts/run.py",
        "from clients import client\n" + CALL,
        "scripts/clients.py",
    ),
]


@pytest.mark.parametrize(("what", "user", "code", "made"), PYTHON, ids=[case[0] for case in PYTHON])
def test_a_python_import_is_resolved_as_python_resolves_it(tmp_path, what, user, code, made):
    use(tmp_path, {made: CLIENTS_PY, user: code}, user, 2, made)


def test_a_package_hands_on_what_its_init_imports(tmp_path):
    files = {
        "app/__init__.py": "from .clients import client\n",
        "app/clients.py": CLIENTS_PY,
        "worker.py": "from app import client\n" + CALL,
    }
    use(tmp_path, files, "worker.py", 2, "app/clients.py")


def test_a_client_made_with_no_key_carries_the_name_its_library_reads(tmp_path):
    files = {
        "app/clients.py": "from anthropic import Anthropic\n\nclaude = Anthropic()\n",
        "app/chat.py": "from .clients import claude\nclaude.messages.create()\n",
    }
    document = scan(write_tree(tmp_path, files))

    # The first name the library documents; the other it would try is bound nowhere, and is left out as ever.
    assert sent(document, "operation:anthropic:messages.create") == [
        (
            "env:.:ANTHROPIC_API_KEY",
            "app/chat.py",
            2,
            {"through": "Anthropic() by its own default", "made_in": "app/clients.py"},
        )
    ]
    (edge,) = edges(document, "sent-to", "operation:anthropic:messages.create")
    assert (edge["evidence"][0]["reader"], edge["evidence"][0]["text"]) == (
        "python.default-read",
        "Anthropic() by its own default.messages.create",
    )


NOT_JOINED = [
    (
        "a name a function takes",
        "from .clients import client\n\ndef run(client):\n    client.chat.completions.create()\n",
    ),
    ("a name given again", "from .clients import client\nclient = object()\n" + CALL),
    (
        "a name imported in a function",
        "def run():\n    from .clients import client\n    client.chat.completions.create()\n",
    ),
    ("a name of another module", "from .other import client\n" + CALL),
    ("another name of the module", "from .clients import other\nother.chat.completions.create()\n"),
    ("a module imported with no name of its own", "import app.clients\napp.clients." + CALL),
    ("a call of the client itself", "from . import clients\nclients.client()\n"),
    ("a module above the repository", "from ....clients import client\n" + CALL),
    ("every name of the module at once", "from .clients import *\n" + CALL),
]


@pytest.mark.parametrize(("what", "code"), NOT_JOINED, ids=[case[0] for case in NOT_JOINED])
def test_what_is_not_an_import_of_the_client_joins_nothing(tmp_path, what, code):
    files = {
        "app/clients.py": CLIENTS_PY,
        "app/other.py": "client = object()\n",
        "app/chat.py": code,
    }
    document = scan(write_tree(tmp_path, files))

    # No operation at all is said of a client another file makes, under any name.
    assert [e["dst"] for e in edges(document, "sent-to") if "made_in" in e["attrs"]] == []
    assert document["unresolved"] == []


def test_a_client_of_another_repository_is_never_joined(tmp_path):
    files = {
        "one/app/clients.py": CLIENTS_PY,
        "two/chat.py": "from app.clients import client\n" + CALL,
    }
    root = write_tree(tmp_path, files)
    for name in ("one", "two"):
        (tmp_path / name / ".git").mkdir()
    document = scan(root)

    assert edges(document, "sent-to", CREATE) == [] and document["unresolved"] == []
    # Within a repository of several, a folder above the file is looked in no further up than the repository.
    inside = {
        "one/app/clients.py": CLIENTS_PY,
        "one/jobs/chat.py": "from app.clients import client\n" + CALL,
    }
    assert [
        (file, told["made_in"]) for _, file, _, told in sent(scan(write_tree(tmp_path, inside)))
    ] == [("one/jobs/chat.py", "one/app/clients.py")]


def test_a_module_that_may_be_more_than_one_file_is_unresolved_where_each_makes_the_client(
    tmp_path,
):
    files = {
        "a/pkg/clients.py": CLIENTS_PY,
        "b/pkg/clients.py": CLIENTS_PY,
        "scripts/run.py": "from pkg.clients import client\n" + CALL,
    }
    document = scan(write_tree(tmp_path, files))

    assert sent(document) == []
    assert document["unresolved"] == [
        {
            "file": "scripts/run.py",
            "line": 2,
            "reader": "python.key-sent",
            "reason": "a client is imported from a module that may be more than one file of this repository",
            "text": "pkg.clients: client.chat.completions.create",
            "candidates": [],
        }
    ]
    # Where only one of them makes a client under that name, that is the one the import can mean.
    files["b/pkg/clients.py"] = "other = 1\n"
    use(tmp_path / "again", files, "scripts/run.py", 2, "a/pkg/clients.py")


def test_a_client_handed_on_through_more_files_than_are_followed_is_unresolved(tmp_path):
    chain = {f"app/m{n}.py": f"from .m{n + 1} import client\n" for n in range(6)}
    files = chain | {"app/m6.py": CLIENTS_PY, "app/chat.py": "from .m0 import client\n" + CALL}
    document = scan(write_tree(tmp_path, files))

    assert sent(document) == []
    assert [(u["file"], u["line"], u["reason"], u["text"]) for u in document["unresolved"]] == [
        (
            "app/chat.py",
            2,
            "a client is handed on through more files than are followed",
            ".m0: client.chat.completions.create",
        )
    ]
    # Four files deep is followed.
    near = {f"app/m{n}.py": f"from .m{n + 1} import client\n" for n in range(4)}
    files = near | {"app/m4.py": CLIENTS_PY, "app/chat.py": "from .m0 import client\n" + CALL}
    use(tmp_path / "near", files, "app/chat.py", 2, "app/m4.py")
    # Imports that go round in a ring, of a name no file makes a client under, are nothing to say.
    ring = {
        "app/a.py": "from .b import thing\n",
        "app/b.py": "from .a import thing\n",
        "app/chat.py": "from .a import thing\nthing.run()\n",
    }
    assert scan(write_tree(tmp_path / "ring", ring))["unresolved"] == []


def test_a_client_whose_key_is_not_traced_is_joined_to_nothing_and_breaks_nothing(tmp_path):
    files = {
        "app/clients.py": "from openai import OpenAI\n\nclient = OpenAI(api_key=make_key())\n",
        "app/chat.py": "from .clients import client\n" + CALL,
    }
    document = scan(write_tree(tmp_path, files))

    assert sent(document) == []
    assert [(u["file"], u["reason"]) for u in document["unresolved"]] == [
        ("app/clients.py", "the key passed here is computed or comes from further away")
    ]


def test_the_python_reader_keeps_what_the_linker_needs_and_nothing_of_the_standard_library():
    facts = Facts()
    code = (
        "from os import path\nimport json as j\nfrom .clients import client\n\n"
        "path.join('a')\nj.dumps({})\nclient.chat.completions.create()\n"
    )
    python.read("app/chat.py", code, ".", facts, LineIndex(code))
    python.read("app/clients.py", CLIENTS_PY, ".", facts, LineIndex(CLIENTS_PY))
    facts.file_words = {(".", "app/chat.py"): set(), (".", "app/clients.py"): set()}

    assert [(u.file, u.line, u.module, u.name, u.call) for u in facts.client_uses] == [
        ("app/chat.py", 7, ".clients", "client", ("chat", "completions", "create"))
    ]
    (made,) = facts.clients_made
    assert (made.file, made.name, made.provider, made.keys) == (
        "app/clients.py",
        "client",
        "openai",
        (
            (
                "env:.:OPENAI_API_KEY",
                "OpenAI(api_key",
                "python.key-sent",
                "os.environ[OPENAI_API_KEY]",
            ),
        ),
    )
    assert facts.handed_on[(".", "app/chat.py")] == {
        "client": [(".clients", "client")],
        "j": [("json", "")],
        "path": [("os", "path")],
    }
    crossfile.resolve(facts)
    assert [(e.src, e.dst, e.kind) for e in facts.edges if e.dst == CREATE] == [
        (KEY, CREATE, "sent-to")
    ]


# --- TypeScript and JavaScript: how an import is resolved ---------------------------------------------

USE = "openai.chat.completions.create({});\n"
SCRIPT = [
    # (what, the importing file, how it imports and calls, where the client is made, what else is in the tree)
    (
        "a path from the file",
        "app/chat.ts",
        'import { openai } from "../lib/clients";\n' + USE,
        "lib/clients.ts",
        {},
    ),
    (
        "a file beside it",
        "lib/chat.ts",
        'import { openai } from "./clients";\n' + USE,
        "lib/clients.ts",
        {},
    ),
    (
        "a JavaScript name for a TypeScript file",
        "lib/chat.ts",
        'import { openai } from "./clients.js";\n' + USE,
        "lib/clients.ts",
        {},
    ),
    (
        "a module name for a module file",
        "lib/chat.mts",
        'import { openai } from "./clients.mjs";\n' + USE,
        "lib/clients.mts",
        {},
    ),
    (
        "the extension written out",
        "lib/chat.ts",
        'import { openai } from "./clients.ts";\n' + USE,
        "lib/clients.ts",
        {},
    ),
    (
        "a component file",
        "lib/chat.ts",
        'import { openai } from "./clients";\n' + USE,
        "lib/clients.tsx",
        {},
    ),
    (
        "a JavaScript file",
        "lib/chat.js",
        'import { openai } from "./clients";\n' + USE,
        "lib/clients.js",
        {},
    ),
    (
        "the index of a folder",
        "app/chat.ts",
        'import { openai } from "../lib";\n' + USE,
        "lib/index.ts",
        {},
    ),
    (
        "the folder the file is in",
        "lib/chat.ts",
        'import { openai } from ".";\n' + USE,
        "lib/index.ts",
        {},
    ),
    (
        "under another name",
        "lib/chat.ts",
        'import { openai as ai } from "./clients";\nai.chat.completions.create({});\n',
        "lib/clients.ts",
        {},
    ),
    (
        "every export as one name",
        "lib/chat.ts",
        'import * as made from "./clients";\nmade.' + USE,
        "lib/clients.ts",
        {},
    ),
    (
        "required and taken apart",
        "lib/chat.js",
        'const { openai } = require("./clients");\n' + USE,
        "lib/clients.js",
        {},
    ),
    (
        "required whole",
        "lib/chat.js",
        'const made = require("./clients");\nmade.' + USE,
        "lib/clients.js",
        {},
    ),
    (
        "an alias with a star",
        "app/chat.ts",
        'import { openai } from "@/lib/clients";\n' + USE,
        "lib/clients.ts",
        {"tsconfig.json": TSCONFIG},
    ),
    (
        "an alias under src",
        "src/app/chat.ts",
        'import { openai } from "@/lib/clients";\n' + USE,
        "src/lib/clients.ts",
        {"tsconfig.json": '{"compilerOptions": {"paths": {"@/*": ["./src/*"]}}}'},
    ),
    (
        "an alias written out in full",
        "app/chat.ts",
        'import { openai } from "clients";\n' + USE,
        "lib/clients.ts",
        {"tsconfig.json": '{"compilerOptions": {"paths": {"clients": ["./lib/clients.ts"]}}}'},
    ),
    (
        "places written from the base",
        "app/chat.ts",
        'import { openai } from "@/clients";\n' + USE,
        "src/lib/clients.ts",
        {"tsconfig.json": '{"compilerOptions": {"baseUrl": "src", "paths": {"@/*": ["lib/*"]}}}'},
    ),
    (
        "a bare name under the base",
        "app/chat.ts",
        'import { openai } from "lib/clients";\n' + USE,
        "src/lib/clients.ts",
        {"tsconfig.json": '{"compilerOptions": {"baseUrl": "./src"}}'},
    ),
    (
        "the second place of a pattern",
        "app/chat.ts",
        'import { openai } from "@/clients";\n' + USE,
        "lib/clients.ts",
        {"tsconfig.json": '{"compilerOptions": {"paths": {"@/*": ["./gone/*", "./lib/*"]}}}'},
    ),
    (
        "the pattern that fits most",
        "app/chat.ts",
        'import { openai } from "@/lib/clients";\n' + USE,
        "packages/lib/clients.ts",
        {
            "tsconfig.json": '{"compilerOptions": {"paths": {"@/*": ["./app/*"], "@/lib/*": ["./packages/lib/*"], "*": ["./none/*"]}}}'
        },
    ),
    (
        "a pattern with text after its star",
        "app/chat.ts",
        'import { openai } from "made/clients/server";\n' + USE,
        "lib/clients.ts",
        {"tsconfig.json": '{"compilerOptions": {"paths": {"made/*/server": ["./lib/*"]}}}'},
    ),
    (
        "the configuration nearest the file",
        "web/app/chat.ts",
        'import { openai } from "@/lib/clients";\n' + USE,
        "web/lib/clients.ts",
        {
            "tsconfig.json": '{"compilerOptions": {"paths": {"@/*": ["./none/*"]}}}',
            "web/tsconfig.json": TSCONFIG,
        },
    ),
    (
        "a JavaScript project's configuration",
        "app/chat.js",
        'import { openai } from "@/lib/clients";\n' + USE,
        "lib/clients.js",
        {"jsconfig.json": TSCONFIG},
    ),
]


@pytest.mark.parametrize(
    ("what", "user", "code", "made", "more"), SCRIPT, ids=[case[0] for case in SCRIPT]
)
def test_a_typescript_import_is_resolved_as_typescript_resolves_it(
    tmp_path, what, user, code, made, more
):
    use(tmp_path, more | {made: CLIENTS_TS, user: code}, user, 2, made)


EXPORTS = [
    # (what, how the client is exported, how it is imported and called)
    (
        "exported after it is made",
        "const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });\nexport { openai };\n",
        'import { openai } from "./clients";\n' + USE,
    ),
    (
        "exported under another name",
        "const made = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });\nexport { made as openai };\n",
        'import { openai } from "./clients";\n' + USE,
    ),
    (
        "the default export, by its name",
        "const made = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });\nexport default made;\n",
        'import openai from "./clients";\n' + USE,
    ),
    (
        "the default export, made there",
        "export default new OpenAI({ apiKey: process.env.OPENAI_API_KEY });\n",
        'import openai from "./clients";\n' + USE,
    ),
    (
        "the default export, asked for by name",
        "export default new OpenAI({ apiKey: process.env.OPENAI_API_KEY });\n",
        'import { default as openai } from "./clients";\n' + USE,
    ),
    (
        "declared with var",
        "export var openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });\n",
        'import { openai } from "./clients";\n' + USE,
    ),
]


@pytest.mark.parametrize(("what", "exported", "code"), EXPORTS, ids=[case[0] for case in EXPORTS])
def test_each_way_a_file_exports_the_client_it_makes(tmp_path, what, exported, code):
    files = {"lib/clients.ts": 'import OpenAI from "openai";\n' + exported, "lib/chat.ts": code}
    use(tmp_path, files, "lib/chat.ts", 2, "lib/clients.ts")


HANDED = [
    ("named again from the file that makes it", 'export { openai } from "./clients";\n'),
    ("named again under another name", 'export { made as openai } from "./clients";\n'),
    (
        "every name of the file that makes it",
        'export * from "./none";\nexport * from "./clients";\nexport * from "./gone";\n',
    ),
    ("imported, then exported", 'import { made } from "./clients";\nexport { made as openai };\n'),
    (
        "the default, imported and then exported by name",
        'import made from "./clients";\nexport { made as openai };\n',
    ),
]


@pytest.mark.parametrize(("what", "index"), HANDED, ids=[case[0] for case in HANDED])
def test_an_index_file_hands_on_the_client_another_file_makes(tmp_path, what, index):
    made = (
        'import OpenAI from "openai";\n'
        "export const made = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });\n"
        "export const openai = made;\nexport default made;\n"
    )
    files = {
        "lib/clients.ts": made,
        "lib/index.ts": index,
        "app/chat.ts": 'import { openai } from "../lib";\n' + USE,
    }
    use(tmp_path, files, "app/chat.ts", 2, "lib/clients.ts")


NOTHING = [
    ("a package", 'import { openai } from "some-package";\n' + USE, {}),
    (
        "a package, though a configuration is read",
        'import { openai } from "some-package/made";\n' + USE,
        {"tsconfig.json": TSCONFIG},
    ),
    ("a file that is not there", 'import { openai } from "./gone/clients";\n' + USE, {}),
    (
        "another name of the file",
        'import { other } from "./clients";\nother.chat.completions.create({});\n',
        {},
    ),
    (
        "a name the file binds itself",
        'import { openai as made } from "./clients";\nfunction run(openai) {\n  ' + USE + "}\n",
        {},
    ),
    (
        "a client made in the file itself",
        'import OpenAI from "openai";\nconst openai = new OpenAI();\nopenai.chat.completions.create({});\n',
        {},
    ),
    (
        "a name further inside what is imported",
        'import { all } from "./clients";\nall.deep.openai.chat.completions.create({});\n',
        {},
    ),
    (
        "a whole module exported under one name",
        'import { ns } from "./index";\nns.' + USE,
        {"lib/index.ts": 'export * as ns from "./clients";\n'},
    ),
    (
        "a whole module imported and exported again",
        'import { ns } from "./index";\nns.' + USE,
        {"lib/index.ts": 'import * as ns from "./clients";\nexport { ns };\n'},
    ),
]


@pytest.mark.parametrize(("what", "code", "more"), NOTHING, ids=[case[0] for case in NOTHING])
def test_what_is_not_an_import_of_the_exported_client_joins_nothing(tmp_path, what, code, more):
    files = {"lib/clients.ts": CLIENTS_TS, "lib/chat.ts": code} | more
    document = scan(write_tree(tmp_path, files))

    assert [told for _, _, _, told in sent(document) if "made_in" in told] == []
    assert [u for u in document["unresolved"] if "import" in u["reason"]] == []


CONFIGURED = [
    ("no configuration", {}),
    ("a configuration that does not parse", {"tsconfig.json": "{ not json"}),
    ("a configuration with no options", {"tsconfig.json": "[1, 2]"}),
    ("options that are no object", {"tsconfig.json": '{"compilerOptions": 3}'}),
    (
        "paths in a file it extends",
        {"tsconfig.json": '{"extends": "./base.json", "compilerOptions": {"strict": true}}'},
    ),
    (
        "a pattern whose places hold no such file",
        {"tsconfig.json": '{"compilerOptions": {"paths": {"@/*": ["./gone/*", "./none/*"]}}}'},
    ),
    (
        "places that leave the tree",
        {
            "tsconfig.json": '{"compilerOptions": {"paths": {"@/*": ["../../*", "/abs/*", 7]}, "baseUrl": 3}}'
        },
    ),
    (
        "a pattern with two stars",
        {"tsconfig.json": '{"compilerOptions": {"paths": {"@/*/*": ["./*"], "@/x": "lib"}}}'},
    ),
]


@pytest.mark.parametrize(("what", "more"), CONFIGURED, ids=[case[0] for case in CONFIGURED])
def test_an_alias_nothing_resolves_is_unresolved_where_a_file_of_that_name_makes_the_client(
    tmp_path, what, more
):
    files = {"lib/clients.ts": CLIENTS_TS, "app/api/chat/route.ts": ROUTE_TS} | more
    document = scan(write_tree(tmp_path, files))

    assert sent(document) == []
    assert document["unresolved"] == [
        {
            "file": "app/api/chat/route.ts",
            "line": 4,
            "reader": "javascript.key-sent",
            "reason": "a client is imported by a name that no tsconfig.json or jsconfig.json read here resolves to a file",
            "text": "@/lib/clients: openai.chat.completions.create",
            "candidates": [],
        }
    ]
    assert document["notes"] == []


def test_an_alias_is_said_to_be_unresolved_only_of_a_file_of_that_name_and_a_client_of_that_name(
    tmp_path,
):
    route = ROUTE_TS.replace("@/lib/clients", "@/lib/other")
    other = scan(write_tree(tmp_path / "a", {"lib/clients.ts": CLIENTS_TS, "app/route.ts": route}))
    renamed = CLIENTS_TS.replace("const openai", "const client")
    name = scan(write_tree(tmp_path / "b", {"lib/clients.ts": renamed, "app/route.ts": ROUTE_TS}))

    assert other["unresolved"] == name["unresolved"] == []


def test_a_configuration_is_read_as_json_with_comments_and_keeps_only_what_stays_in_the_tree():
    facts = Facts()
    text = """\
/* a project */
{
  "compilerOptions": {
    "baseUrl": ".", // the folder of this file
    "paths": {
      "@/*": ["./src/*", "../../outside/*", "/absolute/*", "back\\\\slash/*", 3, "two/*/*", "../beside/*"],
      "say \\"//\\" /* here": ["./quoted",],
      "#bad": "not a list",
      "~/*": [],
    },
  },
}
"""
    tsconfig.read("web/tsconfig.json", text, facts)
    tsconfig.read("tsconfig.json", '{"compilerOptions": {"baseUrl": "./"}}', facts)
    tsconfig.read("lib/tsconfig.json", '{"compilerOptions": {"baseUrl": ".."}}', facts)
    tsconfig.read("other/tsconfig.json", '{"compilerOptions": {"baseUrl": "../.."}}', facts)
    tsconfig.read("none/tsconfig.json", '{"compilerOptions": {"paths": {}}}', facts)
    tsconfig.read(
        "open/tsconfig.json", '{"compilerOptions": {"baseUrl": "x" /* never closed', facts
    )

    assert facts.module_paths == {
        "web": ("web", (("@/*", ("web/src/*", "beside/*")), ('say "//" /* here', ("web/quoted",)))),
        "": ("", ()),
        "lib": ("", ()),
    }
    assert tsconfig.is_config("a/b/jsconfig.json") and not tsconfig.is_config(
        "a/tsconfig.base.json"
    )
    many = {f"p{n}/*": [f"./d{n}/*"] for n in range(300)}
    tsconfig.read(
        "big/tsconfig.json",
        json.dumps({"compilerOptions": {"paths": many}}),
        facts,
    )
    assert len(facts.module_paths["big"][1]) == 256


def test_the_javascript_reader_keeps_what_the_linker_needs():
    facts = Facts()
    made = (
        'import OpenAI from "openai";\nimport { helper } from "./helper";\nimport * as ns from "./ns";\n'
        "export const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });\n"
        "const quiet = new OpenAI();\nexport const other = make();\nexport { helper as h, ns, missing };\n"
        'export { a as b } from "./x";\nexport * from "./more";\nexport * as all from "./all";\n'
        "export function run() {}\nexport const [first] = list;\n"
    )
    javascript.read("lib/clients.ts", made, ".", facts)

    assert [(m.file, m.name, m.provider, m.keys) for m in facts.clients_made] == [
        (
            "lib/clients.ts",
            "openai",
            "openai",
            (
                (
                    "env:.:OPENAI_API_KEY",
                    "openai(apiKey",
                    "javascript.key-sent",
                    "process.env.OPENAI_API_KEY",
                ),
            ),
        )
    ]
    assert facts.handed_on == {
        (".", "lib/clients.ts"): {
            "b": [("./x", "a")],
            "*": [("./more", "*")],
            "h": [("./helper", "helper")],
        }
    }


TEMPLATES = [
    # (the key as written, whether it is the read itself)
    ("`${process.env.OPENAI_API_KEY}`", True),
    ("`${(process.env.OPENAI_API_KEY!)}`", True),
    ("`sk-${process.env.OPENAI_API_KEY}`", False),
    ("`${process.env.OPENAI_API_KEY}${process.env.SUFFIX}`", False),
    ("`${process.env.OPENAI_API_KEY}\\n`", False),
]


@pytest.mark.parametrize(("written", "traced"), TEMPLATES)
def test_a_key_written_as_a_template_of_one_read_and_no_text_is_that_read(
    tmp_path, written, traced
):
    made = f'import OpenAI from "openai";\n\nexport const openai = new OpenAI({{ apiKey: {written} }});\n'
    files = {"lib/clients.ts": made, "lib/chat.ts": 'import { openai } from "./clients";\n' + USE}
    document = scan(write_tree(tmp_path, files))

    assert [(key, file) for key, file, _, _ in sent(document)] == (
        [(KEY, "lib/chat.ts")] if traced else []
    )
    said = [u["reason"] for u in document["unresolved"] if u["file"] == "lib/clients.ts"]
    assert said == (
        [] if traced else ["the key passed here is computed or comes from further away"]
    )


def test_a_package_of_the_workspace_is_unresolved_where_the_index_of_that_folder_makes_the_client(
    tmp_path,
):
    # What a monorepo does: the client in one package's folder, imported by the package's name from another.
    files = {
        "packages/lib/server-only/openai/index.ts": CLIENTS_TS,
        "packages/lib/package.json": '{"name": "@acme/lib"}',
        "packages/ee/chat.ts": 'import { openai } from "@acme/lib/server-only/openai";\n' + USE,
    }
    document = scan(write_tree(tmp_path, files))

    assert sent(document) == []
    assert [(u["file"], u["line"], u["text"]) for u in document["unresolved"]] == [
        ("packages/ee/chat.ts", 2, "@acme/lib/server-only/openai: openai.chat.completions.create")
    ]


MORE_PYTHON = [
    (
        "a folder that is a package, found by its name",
        "tests/test_chat.py",
        "from app import clients\nclients." + CALL,
        "src/app/clients.py",
    ),
    (
        "a module that is a folder, of the package",
        "app/chat.py",
        "from . import clients\nclients." + CALL,
        "app/clients/__init__.py",
    ),
]


@pytest.mark.parametrize(
    ("what", "user", "code", "made"), MORE_PYTHON, ids=[case[0] for case in MORE_PYTHON]
)
def test_a_package_is_a_folder_with_or_without_a_file_of_its_own(tmp_path, what, user, code, made):
    use(tmp_path, {made: CLIENTS_PY, user: code}, user, 2, made)


ORDER = [
    (
        "a CommonJS name for a CommonJS file",
        "lib/chat.cts",
        'import { openai } from "./clients.cjs";\n' + USE,
        "lib/clients.cts",
        {},
    ),
    (
        "the TypeScript file before the JavaScript one, and before a folder of that name",
        "lib/chat.ts",
        'import { openai } from "./clients";\n' + USE,
        "lib/clients.ts",
        {
            "lib/clients.js": "export const openai = 1;\n",
            "lib/clients/index.ts": "export const openai = 1;\n",
        },
    ),
    (
        "the TypeScript file a JavaScript name stands for, before the JavaScript file",
        "lib/chat.ts",
        'import { openai } from "./clients.js";\n' + USE,
        "lib/clients.tsx",
        {"lib/clients.js": "export const openai = 1;\n"},
    ),
]


@pytest.mark.parametrize(
    ("what", "user", "code", "made", "more"), ORDER, ids=[case[0] for case in ORDER]
)
def test_of_several_files_an_import_could_name_typescript_takes_the_first_in_its_order(
    tmp_path, what, user, code, made, more
):
    use(tmp_path, more | {made: CLIENTS_TS, user: code}, user, 2, made)


def test_a_client_its_own_file_gives_a_name_twice_is_not_what_an_import_of_the_name_gets(tmp_path):
    files = {
        "app/clients.py": CLIENTS_PY + "client = None\n",
        "app/chat.py": "from .clients import client\n" + CALL,
    }
    document = scan(write_tree(tmp_path, files))

    assert [told for _, _, _, told in sent(document) if "made_in" in told] == []


def test_a_configuration_above_the_repository_is_not_the_repositorys(tmp_path):
    files = {
        "tsconfig.json": '{"compilerOptions": {"paths": {"@/*": ["./web/*"]}}}',
        "web/lib/clients.ts": CLIENTS_TS,
        "web/app/chat.ts": 'import { openai } from "@/lib/clients";\n' + USE,
        "api/main.py": "import os\n",
    }
    root = write_tree(tmp_path, files)
    for name in ("web", "api"):
        (tmp_path / name / ".git").mkdir()
    document = scan(root)

    assert edges(document, "sent-to", CREATE) == []
    assert [u["reason"] for u in document["unresolved"]] == [crossfile.NO_FILE]


@pytest.mark.parametrize(
    ("pattern", "module", "star"),
    [
        ("@/*", "@/lib/clients", "lib/clients"),
        ("@/*", "@/", ""),
        ("clients", "clients", ""),
        ("clients", "clients/more", None),
        ("made/*/server", "made/clients/server", "clients"),
        ("made/*/server", "made/server", None),
        ("made/*/server", "made/clients/other", None),
        ("made/*/server", "other/clients/server", None),
        ("ab*ba", "aba", None),
        ("*", "anything", "anything"),
        ("@/*", "lib/@/x", None),
    ],
)
def test_a_pattern_fits_a_name_where_its_text_stands_before_and_after_what_the_star_takes(
    pattern, module, star
):
    assert crossfile._fits(pattern, module) == star


def test_a_module_found_by_its_name_is_one_whose_whole_path_ends_as_the_import_is_written(tmp_path):
    # `pkg.clients` is `.../pkg/clients.py`: a `clients.py` of another package is another module.
    files = {
        "src/pkg/clients.py": CLIENTS_PY,
        "src/other/clients.py": CLIENTS_PY,
        "src/apkg/clients.py": CLIENTS_PY,
        "tests/test_chat.py": "from pkg.clients import client\n" + CALL,
    }
    use(tmp_path, files, "tests/test_chat.py", 2, "src/pkg/clients.py")


def test_every_call_on_an_imported_client_is_joined_each_at_its_own_line(tmp_path):
    files = {
        "app/clients.py": CLIENTS_PY,
        "app/chat.py": "from .clients import client\n"
        + CALL
        + "client.embeddings.create()\n"
        + CALL,
        "app/more.py": "from .clients import client\n\n" + CALL,
    }
    document = scan(write_tree(tmp_path, files))

    assert [(file, line) for _, file, line, _ in sent(document)] == [
        ("app/chat.py", 2),
        ("app/chat.py", 4),
        ("app/more.py", 3),
    ]
    assert [
        (file, line) for _, file, line, _ in sent(document, "operation:openai:embeddings.create")
    ] == [("app/chat.py", 3)]


def test_a_name_a_function_imports_is_not_the_name_the_top_of_the_file_gives(tmp_path):
    code = "client = make()\n\n\ndef run():\n    from .clients import client\n\n\n" + CALL
    files = {"app/clients.py": CLIENTS_PY, "app/chat.py": code}
    document = scan(write_tree(tmp_path, files))

    assert [e["dst"] for e in edges(document, "sent-to") if "made_in" in e["attrs"]] == []


def test_what_stands_between_an_imported_name_and_the_call_is_part_of_the_operation(tmp_path):
    code = (
        'import * as made from "./clients";\n'
        "const chat = made.openai.chat;\n"
        "chat.completions.create({});\n"
    )
    use(
        tmp_path,
        {"lib/clients.ts": CLIENTS_TS, "lib/chat.ts": code},
        "lib/chat.ts",
        3,
        "lib/clients.ts",
    )


def test_an_alias_is_not_said_of_a_client_another_repository_makes(tmp_path):
    files = {
        "one/lib/clients.ts": CLIENTS_TS,
        "two/app/chat.ts": 'import { openai } from "@/lib/clients";\n' + USE,
    }
    root = write_tree(tmp_path, files)
    for name in ("one", "two"):
        (tmp_path / name / ".git").mkdir()

    assert scan(root)["unresolved"] == []


def test_a_relative_import_that_climbs_past_the_top_of_the_tree_names_no_file(tmp_path):
    # Python refuses it ("attempted relative import beyond top-level package"): it is not the module at the top.
    files = {"clients.py": CLIENTS_PY, "app/chat.py": "from ....clients import client\n" + CALL}
    document = scan(write_tree(tmp_path, files))

    assert [e["dst"] for e in edges(document, "sent-to") if "made_in" in e["attrs"]] == []


def test_a_default_import_handed_on_is_the_default_export_and_not_a_name_like_the_call(tmp_path):
    made = (
        'import OpenAI from "openai";\nimport Anthropic from "@anthropic-ai/sdk";\n'
        "const made = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });\n"
        "export const chat = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY });\n"
        "export default made;\n"
    )
    files = {
        "lib/clients.ts": made,
        "lib/index.ts": 'import made from "./clients";\nexport { made as openai };\n',
        "app/chat.ts": 'import { openai } from "../lib";\n' + USE,
    }
    document = use(tmp_path, files, "app/chat.ts", 2, "lib/clients.ts")

    assert [e["dst"] for e in edges(document, "sent-to") if "made_in" in e["attrs"]] == [CREATE]


def test_a_pattern_with_more_than_one_star_is_not_kept():
    facts = Facts()
    text = '{"compilerOptions": {"paths": {"a/*/*": ["./x/*"], "b/*": ["./y/*/*"]}}}'
    tsconfig.read("p/tsconfig.json", text, facts)

    assert facts.module_paths == {}


def test_crossfile_entra_credential_propagates_token_scopes_and_handles_api_scopes(tmp_path):
    files = {
        "app/creds.py": (
            "import os\n"
            "from azure.identity import ClientSecretCredential\n"
            "cred = ClientSecretCredential('t', 'c', os.environ['AZURE_CLIENT_SECRET'])\n"
        ),
        "app/worker.py": (
            "from .creds import cred\n"
            "cred.get_token('https://graph.microsoft.com/.default')\n"
            "cred.get_token('api://11111111-1111-1111-1111-111111111111/.default')\n"
        ),
    }
    document = scan(write_tree(tmp_path, files))
    dsts = {e["dst"] for e in edges(document, "sent-to") if "made_in" in e["attrs"]}
    assert "azure-scope:https://graph.microsoft.com/.default" in dsts
    assert "azure-scope:api://11111111-1111-1111-1111-111111111111/.default" in dsts
    allow_edges = {(e["src"], e["dst"]) for e in document["edges"] if e["kind"] == "allows"}
    assert (
        "azure-scope:https://graph.microsoft.com/.default",
        "host:graph.microsoft.com",
    ) in allow_edges

    # Invalid scope string in ClientUse falls back cleanly to generic operation.
    facts = Facts()
    use_obj = crossfile.ClientUse(
        ".",
        "app/worker.py",
        2,
        "python",
        ".creds",
        "cred",
        ("get_token",),
        scopes=("",),
    )
    client_obj = crossfile.ClientMade(
        ".",
        "app/creds.py",
        "cred",
        "azure-entra",
        (
            (
                "env:.:AZURE_CLIENT_SECRET",
                "ClientSecretCredential(client_secret",
                "python.key-sent",
                "",
            ),
        ),
    )
    crossfile._join(facts, use_obj, client_obj, ("get_token",))
    assert any(e.dst == "operation:azure-entra:get_token" for e in facts.edges)


@pytest.mark.parametrize("credential", ["NOT_THERE", "config.MISSING", "DB_PASSWORD"])
def test_a_key_of_a_non_direct_sink_that_no_import_resolves_is_unresolved(tmp_path, credential):
    files = {
        "app/config.py": "DB_PASSWORD = make_password()\n",
        "app/main.py": (
            "import redis\nfrom app import config\nfrom app.config import DB_PASSWORD\n\n"
            f"redis.Redis(password={credential})\n"
        ),
    }
    document = scan(write_tree(tmp_path, files))

    assert [(u["file"], u["reason"]) for u in document["unresolved"]] == [
        ("app/main.py", "the key passed here is computed or comes from further away")
    ]


def test_a_package_is_imported_in_place_of_a_module_file_of_its_name(tmp_path):
    files = {
        "app/clients.py": CLIENTS_PY,
        "app/clients/__init__.py": CLIENTS_PY,
        "app/chat.py": "from app.clients import client\n" + CALL,
    }

    use(tmp_path, files, "app/chat.py", 2, "app/clients/__init__.py")


def test_a_name_that_two_folders_above_the_file_answer_to_joins_nothing(tmp_path):
    files = {
        "clients.py": CLIENTS_PY,
        "app/api/clients.py": CLIENTS_PY,
        "app/api/routes.py": "from clients import client\n" + CALL,
    }
    document = scan(write_tree(tmp_path, files))

    assert [told for _, _, _, told in sent(document) if "made_in" in told] == []


def test_a_folder_of_another_language_named_like_the_sdk_does_not_shadow_it(tmp_path):
    files = {
        "src/app.py": 'import os\n\nimport hubspot\n\nhubspot.Client.create(access_token=os.environ["HUBSPOT_TOKEN"])\n',
        "web/integrations/hubspot/index.ts": "export const x = 1;\n",
    }
    document = scan(write_tree(tmp_path, files))
    assert [e["src"] for e in edges(document, "sent-to", "provider:hubspot")] == [
        "env:.:HUBSPOT_TOKEN"
    ]


def test_a_key_read_under_a_computed_name_reaches_nothing_from_an_empty_source(tmp_path):
    """A read whose name is computed is a gap where it is read, never a `sent-to` from no node (found by the damaged-sample property)."""
    files = {
        "lib/keys.py": 'import os\nk = os.getenv("{{X")\nok = os.environ["GOOD_KEY"]\n',
        "app.py": (
            "import os, requests\n"
            "from lib.keys import k, ok\n"
            'here = os.getenv("{{Y")\n'
            'requests.post("https://a.example.com/k", headers={"X-API-Key": k})\n'
            'requests.post("https://a.example.com/ok", headers={"X-API-Key": ok})\n'
            'requests.post("https://a.example.com/here", headers={"X-API-Key": here})\n'
        ),
    }
    document = scan(write_tree(tmp_path, files))

    assert all(edge["src"] and edge["dst"] for edge in document["edges"])
    assert [(e["src"], e["dst"]) for e in edges(document, "sent-to")] == [
        ("env:.:GOOD_KEY", "endpoint:POST:a.example.com/ok")
    ]
    assert ("app.py", 4, "requests.post(headers[X-API-Key]=...)") in [
        (u["file"], u["line"], u["text"]) for u in document["unresolved"]
    ]


def test_a_key_held_in_a_variable_read_under_a_computed_name_starts_no_edge(tmp_path):
    # `os.getenv` given a name that is not one is a computed read: it names no node, so the key the
    # call sends is unresolved, not sent from an id that is not a node.
    root = write_tree(
        tmp_path,
        {
            "app.py": (
                "import os\n\nimport requests\n\n"
                'key = os.getenv("{{BAD_KEY")\n\n\n'
                "def send() -> None:\n"
                '    requests.post("https://api.example.com/runs", headers={"X-API-Key": key}, timeout=10)\n'
            )
        },
    )
    graph = scan(root)
    ids = {node["id"] for node in graph["nodes"]}
    assert all(edge["src"] in ids and edge["dst"] in ids for edge in graph["edges"])
    assert not [edge for edge in graph["edges"] if edge["kind"] == "sent-to"]
    assert ("app.py", 9, "the key passed here is computed or comes from further away") in {
        (item["file"], item["line"], item["reason"]) for item in graph["unresolved"]
    }
