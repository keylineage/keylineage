"""Python code: where a secret is read, where the key then goes, and how that joins to what binds its name."""

from __future__ import annotations

import itertools
import time
import warnings
from pathlib import Path

import pytest
from conftest import edges, node_ids, write_tree
from test_invariants import check

from keylineage import crossfile
from keylineage.lines import LineIndex
from keylineage.model import Facts, GenericSdkCall
from keylineage.readers import python as python_reader
from keylineage.readers.python import CLIENTS, HTTP_CALLS, KEY_ATTRIBUTES
from keylineage.readers.written import bound_name
from keylineage.report import explain, summary
from keylineage.scan import scan, to_json


def scanned(tmp_path: Path, code: str, name: str = "app.py", **others: str) -> dict:
    return scan(write_tree(tmp_path, {name: code, **others}))


def reads(document: dict) -> list[tuple[str, int]]:
    return sorted((e["dst"], ev["line"]) for e in edges(document, "reads") for ev in e["evidence"])


def sent(document: dict) -> list[tuple[str, str]]:
    return sorted((e["src"], e["dst"]) for e in edges(document, "sent-to"))


def unresolved(document: dict) -> list[tuple[int, str, str]]:
    return [(u["line"], u["reader"], u["text"]) for u in document["unresolved"]]


# --- Reads of the environment ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        'import os\nx = os.environ["API_KEY"]',
        'import os\nx = os.environ.get("API_KEY")',
        'import os\nx = os.environ.get("API_KEY", "fallback")',
        'import os\nx = os.getenv("API_KEY")',
        'import os\nx = os.getenv("API_KEY", None)',
        'from os import environ\nx = environ["API_KEY"]',
        'from os import environ\nx = environ.get("API_KEY")',
        'from os import getenv\nx = getenv("API_KEY")',
        'import os as o\nx = o.environ["API_KEY"]',
        'from os import environ as e\nx = e.get("API_KEY")',
        'from os import getenv as g\nx = g("API_KEY")',
        'import os\ndef f():\n    return os.environ["API_KEY"]',
        'import os\nclass C:\n    key = os.getenv("API_KEY")',
        'import os\nx = [os.environ["API_KEY"] for _ in range(1)]',
        'import os\nasync def f():\n    return await g(os.environ["API_KEY"])',
        'import os\nx = lambda: os.environ["API_KEY"]',
    ],
)
def test_every_way_of_reading_the_environment_is_one_read_of_that_name(tmp_path, code):
    document = scanned(tmp_path, code + "\n")

    assert node_ids(document, "env") == ["env:.:API_KEY"]
    (edge,) = edges(document, "reads")
    assert (edge["src"], edge["dst"]) == ("file:app.py", "env:.:API_KEY")
    assert len(edge["evidence"]) == 1 and edge["evidence"][0]["reader"] == "python.env-read"
    assert document["unresolved"] == []


@pytest.mark.parametrize(
    "code",
    [
        "import os\nx = os.environ",
        'import os\nx = os.path.join("API_KEY")',
        'x = environ["API_KEY"]',
        'x = getenv("API_KEY")',
        'import config\nx = config.environ["API_KEY"]',
        'import os\nx = os.environ.setdefault("API_KEY", "v")',
        'import os\nx = settings.get("API_KEY")',
        "import os\nx = os.environ.items()",
        'from mylib import os\nx = os.getenv("API_KEY")',
        'x = {"API_KEY": 1}["API_KEY"]',
        'def f(os):\n    return os.getenv("API_KEY")',
        'def f(os):\n    return os.environ["API_KEY"]',
        'import os\ndef f(os):\n    return os.environ.get("API_KEY")',
        'def f():\n    environ = {"API_KEY": "x"}\n    return environ["API_KEY"]',
        'from os import environ\ndef f():\n    environ = {"API_KEY": "x"}\n    return environ["API_KEY"]',
        'from os import environ\ndef f():\n    environ = {"API_KEY": "x"}\n    return environ.get("API_KEY")',
        'from os import environ\ndef f(environ):\n    return environ["API_KEY"]',
        'from os import environ\ndef f(environ):\n    return environ.get("API_KEY")',
        'from os import environ\ndef outer():\n    environ = {"API_KEY": "x"}\n    def inner():\n        return environ["API_KEY"]',
        'from os import environ\ndef outer():\n    environ = {"API_KEY": "x"}\n    def inner():\n        return environ.get("API_KEY")',
        'import os\ndef outer(os):\n    def inner():\n        return os.getenv("API_KEY")',
        'from os import environ\nenviron = {"API_KEY": "x"}\nx = environ["API_KEY"]',
        'from os import environ\nenviron = {"API_KEY": "x"}\ndef f():\n    return environ["API_KEY"]',
        'import os\nos = {"API_KEY": "x"}\ndef f():\n    return os.getenv("API_KEY")',
        'from os import environ\nxs = [environ["API_KEY"] for environ in [{}]]',
        'def f():\n    from os import environ\n    environ = {"API_KEY": "x"}\n    return environ["API_KEY"]',
    ],
)
def test_what_only_looks_like_a_read_is_not_one(tmp_path, code):
    document = scanned(tmp_path, code + "\n")

    assert document["nodes"] == [] and document["unresolved"] == []


@pytest.mark.parametrize(
    ("code", "text"),
    [
        ("import os\nx = os.environ[name]", "os.environ[...]"),
        ('import os\nx = os.environ["A" + "PLANTED"]', "os.environ[...]"),
        ('import os\nx = os.environ[f"{prefix}_KEY"]', "os.environ[...]"),
        ('import os\nx = os.environ["not a name"]', "os.environ[...]"),
        ("import os\nx = os.environ[7]", "os.environ[...]"),
        ("import os\nx = os.getenv(KEY)", "os.getenv(...)"),
        ("import os\nx = os.getenv()", "os.getenv(...)"),
        ('import os\nx = os.environ.get("PLANTED" % y)', "os.environ.get(...)"),
        ('import os\nx = os.getenv("has-dash")', "os.getenv(...)"),
    ],
)
def test_a_name_that_is_not_a_plain_literal_is_listed_and_nothing_of_it_is_quoted(
    tmp_path, code, text
):
    document = scanned(tmp_path, code + "\n")

    assert document["nodes"] == []
    assert unresolved(document) == [(2, "python.env-read", text)]
    assert "PLANTED" not in to_json(document)


def test_lines_are_exact_and_the_same_name_read_twice_is_one_edge_with_both_places(tmp_path):
    document = scanned(
        tmp_path,
        """
        import os

        A = os.environ["ONE"]


        def f():
            b = os.getenv("TWO")
            return os.environ.get(
                "ONE"
            )
        """,
    )

    assert reads(document) == [("env:.:ONE", 3), ("env:.:ONE", 8), ("env:.:TWO", 7)]


# --- Reads of a store ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("code", "node"),
    [
        ('x = dbutils.secrets.get(scope="ml-scope", key="hf-token")', "databricks:ml-scope/hf-token"),
        ('x = dbutils.secrets.get("ml-scope", "hf-token")', "databricks:ml-scope/hf-token"),
        ('x = dbutils.secrets.get("ml-scope", key="hf-token")', "databricks:ml-scope/hf-token"),
        ('x = client.get_secret_value(SecretId="prod/db")["SecretString"]', "aws-sm:prod/db"),
        ('x = boto3.client("secretsmanager").get_secret_value(SecretId="arn:aws:secretsmanager:eu-west-1:123456789012:secret:a-AbCdEf")',
         "aws-sm:arn:aws:secretsmanager:eu-west-1:123456789012:secret:a-AbCdEf"),
        ('x = ssm.get_parameter(Name="/prod/key", WithDecryption=True)', "aws-ssm:/prod/key"),
        ('x = client.secrets.kv.v2.read_secret_version(path="ml/app", mount_point="kv")', "vault:[kv]ml/app"),
        ('x = client.secrets.kv.v2.read_secret_version(path="ml/app")', "vault:[]ml/app"),
        ('x = client.secrets.kv.v1.read_secret("ml/app", mount_point="old")', "vault:[old]ml/app"),
        ('from azure.keyvault.secrets import SecretClient\nkv = SecretClient(vault_url="https://Example-KV.vault.azure.net", credential=c)\nx = kv.get_secret("pinecone-key").value',
         "azure-kv:example-kv/pinecone-key"),
        ('from azure.keyvault.secrets import SecretClient\nkv = SecretClient("https://example-kv.vault.azure.net/", c)\ndef f():\n    return kv.get_secret(name="pinecone-key")',
         "azure-kv:example-kv/pinecone-key"),
        ('import azure.keyvault.secrets as s\ndef f():\n    kv = s.SecretClient(vault_url="https://example-kv.vault.azure.net", credential=c)\n    return kv.get_secret("pinecone-key")',
         "azure-kv:example-kv/pinecone-key"),
    ],
)  # fmt: skip
def test_a_read_through_a_stores_own_library_names_the_store_entry(tmp_path, code, node):
    document = scanned(tmp_path, code + "\n")

    (edge,) = edges(document, "reads")
    assert (edge["src"], edge["dst"]) == ("file:app.py", node)
    assert edge["evidence"][0]["reader"] == "python.store-read" and document["unresolved"] == []


@pytest.mark.parametrize(
    ("code", "text"),
    [
        ('x = dbutils.secrets.get(scope=SCOPE, key="k")', "dbutils.secrets.get(...)"),
        ('x = dbutils.secrets.get("only-one")', "dbutils.secrets.get(...)"),
        ('x = dbutils.secrets.get("has space", "k")', "dbutils.secrets.get(...)"),
        ('x = c.get_secret_value(SecretId=name)', "get_secret_value(SecretId=...)"),
        ('x = c.get_secret_value(SecretId="has space")', "get_secret_value(SecretId=...)"),
        ('x = c.get_parameter(Name=f"/{env}/key", WithDecryption=True)', "get_parameter(Name=..., WithDecryption=True)"),
        ('x = c.secrets.kv.v2.read_secret_version(path=p)', "read_secret_version(...)"),
        ('x = c.secrets.kv.v2.read_secret_version(path="a", mount_point=m)', "read_secret_version(...)"),
        ('x = c.secrets.kv.v2.read_secret_version(path="a b")', "read_secret_version(...)"),
        ('x = c.secrets.kv.v2.read_secret_version(path="a", mount_point="b c")', "read_secret_version(...)"),
        ('from azure.keyvault.secrets import SecretClient\nkv = SecretClient(vault_url=URL, credential=c)\nx = kv.get_secret("k")', "SecretClient(...).get_secret(...)"),
        ('from azure.keyvault.secrets import SecretClient\nkv = SecretClient(vault_url="https://example-kv.vault.azure.net", credential=c)\nx = kv.get_secret(n)', "SecretClient(...).get_secret(...)"),
        ('from azure.keyvault.secrets import SecretClient\nkv = SecretClient(vault_url="https://example.com", credential=c)\nx = kv.get_secret("k")', "SecretClient(...).get_secret(...)"),
        ('from azure.keyvault.secrets import SecretClient\nkv = SecretClient(vault_url="https://example-kv.vault.azure.net", credential=c)\nx = kv.get_secret("under_score")', "SecretClient(...).get_secret(...)"),
    ],
)  # fmt: skip
def test_a_store_read_with_a_computed_name_is_listed(tmp_path, code, text):
    document = scanned(tmp_path, code + "\n")

    assert document["nodes"] == []
    assert [(u["reader"], u["text"]) for u in document["unresolved"]] == [
        ("python.store-read", text)
    ]


@pytest.mark.parametrize(
    "code",
    [
        'x = ssm.get_parameter(Name="/prod/plain")',
        'x = ssm.get_parameter(Name="/prod/plain", WithDecryption=False)',
        'x = ssm.get_parameter(Name="/prod/plain", WithDecryption=flag)',
        'x = thing.get_secret("k")',
        'kv = make_client()\nx = kv.get_secret("k")',
        'x = a.b.get_secret("k")',
        'x = client.read_secret_version(path="a")',
        'x = secrets.get("scope", "key")',
        "x = obj.get_secret_value()",
        'def f(kv):\n    return kv.get_secret("k")',
    ],
)
def test_calls_that_only_share_a_method_name_are_left_alone(tmp_path, code):
    document = scanned(tmp_path, code + "\n")

    assert document["nodes"] == [] and document["unresolved"] == []


# --- Where a key goes --------------------------------------------------------------------------------------


@pytest.mark.parametrize("path", sorted(CLIENTS))
def test_every_known_client_pairs_its_key_with_its_provider(tmp_path, path):
    module, name = path.rsplit(".", 1)
    provider, parameters, position = CLIENTS[path]
    code = [f"import os\nfrom {module} import {name}\nimport {module} as lib\n"]
    code.append(f'a = {name}({parameters[0]}=os.environ["KEY_A"])\n')
    code.append(f'b = lib.{name}({parameters[0]}=os.getenv("KEY_B"))\n')
    expected = [("env:.:KEY_A", f"provider:{provider}"), ("env:.:KEY_B", f"provider:{provider}")]
    if position is not None:
        code.append(f'c = {name}({"0, " * position}os.environ["KEY_C"])\n')
        expected.append(("env:.:KEY_C", f"provider:{provider}"))
    for extra in parameters[1:]:
        code.append(f'd = {name}({extra}=os.environ["KEY_D"])\n')
        expected.append(("env:.:KEY_D", f"provider:{provider}"))
    document = scanned(tmp_path, "".join(code))

    assert sent(document) == sorted(expected)
    assert document["unresolved"] == []
    (first,) = [e for e in edges(document, "sent-to") if e["src"] == "env:.:KEY_A"]
    assert first["attrs"] == {"through": f"{name}({parameters[0]}"}
    assert first["evidence"][0]["text"] == f"{name}({parameters[0]}=<os.environ[KEY_A]>)"


def test_the_key_is_followed_through_one_variable_and_the_usual_wrappers(tmp_path):
    document = scanned(
        tmp_path,
        """
        import os
        from openai import OpenAI
        from pinecone import Pinecone
        from anthropic import Anthropic

        MODULE_KEY = os.environ["MODULE_KEY"]
        late = OpenAI(api_key=USED_BEFORE_ITS_LINE)
        USED_BEFORE_ITS_LINE = os.getenv("EARLY_KEY")


        def one():
            local = os.getenv("LOCAL_KEY")
            a = OpenAI(api_key=local)
            b = OpenAI(api_key=MODULE_KEY)
            c = Pinecone(api_key=os.environ.get("OR_KEY") or "")
            d = Pinecone(api_key=os.environ["STRIP_KEY"].strip())
            e = Anthropic(api_key=str(os.getenv("STR_KEY")))
            first = os.environ["CHAIN_KEY"]
            second = first
            f = Anthropic(api_key=second)
            g = Anthropic(api_key=dbutils.secrets.get("ml-scope", "anthropic"))
        """,
    )

    assert sent(document) == [
        ("databricks:ml-scope/anthropic", "provider:anthropic"),
        ("env:.:CHAIN_KEY", "provider:anthropic"),
        ("env:.:EARLY_KEY", "provider:openai"),
        ("env:.:LOCAL_KEY", "provider:openai"),
        ("env:.:MODULE_KEY", "provider:openai"),
        ("env:.:OR_KEY", "provider:pinecone"),
        ("env:.:STRIP_KEY", "provider:pinecone"),
        ("env:.:STR_KEY", "provider:anthropic"),
    ]
    assert document["unresolved"] == []


def test_every_branch_of_an_or_is_sent_since_the_environment_picks_one(tmp_path):
    # Which name of `os.getenv("A") or os.getenv("B")` is sent depends on the environment:
    # both are recorded as reaching the sink, through a known client, an HTTP header, a
    # variable, a session, a route and a cataloged sink alike. Nothing is picked.
    document = scanned(
        tmp_path,
        """
        import os
        import psycopg2
        import requests
        from fastapi import FastAPI
        from openai import OpenAI

        app = FastAPI()
        ROUTE_KEY = os.getenv("ROUTE_A") or os.getenv("ROUTE_B")
        session = requests.Session()
        session.headers["Authorization"] = os.getenv("SESSION_A") or os.getenv("SESSION_B")

        a = OpenAI(api_key=os.getenv("PRIMARY_KEY") or os.getenv("LEGACY_KEY"))
        b = OpenAI(api_key=os.environ.get("ENVIRON_A") or os.environ["ENVIRON_B"])
        c = OpenAI(api_key=os.getenv("CHAIN_A") or os.getenv("CHAIN_B") or os.getenv("CHAIN_C"))
        requests.get("https://api.example.com/h", headers={"X-Api-Key": os.getenv("HDR_A") or os.getenv("HDR_B")})
        token = os.getenv("VAR_A") or os.getenv("VAR_B")
        requests.get("https://api.example.com/v", headers={"Authorization": f"Bearer {token}"})
        psycopg2.connect(host="db.example.com", password=os.getenv("PG_A") or os.getenv("PG_B"))


        @app.get("/r")
        def route():
            return requests.get("https://api.example.com/r", headers={"Authorization": ROUTE_KEY})


        def through_session():
            return session.get("https://api.example.com/s")
        """,
    )

    assert sent(document) == [
        ("env:.:CHAIN_A", "provider:openai"),
        ("env:.:CHAIN_B", "provider:openai"),
        ("env:.:CHAIN_C", "provider:openai"),
        ("env:.:ENVIRON_A", "provider:openai"),
        ("env:.:ENVIRON_B", "provider:openai"),
        ("env:.:HDR_A", "endpoint:GET:api.example.com/h"),
        ("env:.:HDR_B", "endpoint:GET:api.example.com/h"),
        ("env:.:LEGACY_KEY", "provider:openai"),
        ("env:.:PG_A", "provider:postgres"),
        ("env:.:PG_B", "provider:postgres"),
        ("env:.:PRIMARY_KEY", "provider:openai"),
        ("env:.:ROUTE_A", "endpoint:GET:api.example.com/r"),
        ("env:.:ROUTE_B", "endpoint:GET:api.example.com/r"),
        ("env:.:SESSION_A", "endpoint:GET:api.example.com/s"),
        ("env:.:SESSION_B", "endpoint:GET:api.example.com/s"),
        ("env:.:VAR_A", "endpoint:GET:api.example.com/v"),
        ("env:.:VAR_B", "endpoint:GET:api.example.com/v"),
    ]
    route_reads = sorted(e["dst"] for e in edges(document, "reads") if e["src"] == "route:.:GET:/r")
    assert route_reads == ["env:.:ROUTE_A", "env:.:ROUTE_B"]
    assert document["unresolved"] == []


def test_an_or_from_names_of_other_files_sends_each_of_them(tmp_path):
    document = scanned(
        tmp_path,
        """
        import psycopg2
        from config import PG_FIRST, PG_SECOND

        psycopg2.connect(host="db.example.com", password=PG_FIRST or PG_SECOND)
        """,
        **{
            "config.py": 'import os\nPG_FIRST = os.getenv("PG_FIRST")\nPG_SECOND = os.getenv("PG_SECOND")\n'
        },
    )

    assert sent(document) == [
        ("env:.:PG_FIRST", "provider:postgres"),
        ("env:.:PG_SECOND", "provider:postgres"),
    ]


def test_a_literal_in_an_or_is_a_value_in_the_code_only_when_it_is_the_one_sent(tmp_path):
    # A literal after a read is a fallback, like the default of `os.getenv("A", "...")`: not a
    # value in the code. A written non-empty literal first is always the value: what follows
    # it is never reached. No text of either literal is ever written out.
    document = scanned(
        tmp_path,
        """
        import os
        import psycopg2
        from openai import OpenAI

        a = OpenAI(api_key=os.getenv("FALLBACK_A") or "PLANTED-FALLBACK-ONE")
        b = OpenAI(api_key="PLANTED-FIRST-ONE" or os.getenv("NEVER_SENT_A"))
        psycopg2.connect(host="db.example.com", password=os.getenv("FALLBACK_B") or "PLANTED-FALLBACK-TWO")
        psycopg2.connect(host="db.example.com", password="PLANTED-FIRST-TWO" or os.getenv("NEVER_SENT_B"))
        """,
    )

    assert sent(document) == [
        ("env:.:FALLBACK_A", "provider:openai"),
        ("env:.:FALLBACK_B", "provider:postgres"),
    ]
    assert sorted(
        (e["dst"], ev["line"]) for e in edges(document, "value-in-code") for ev in e["evidence"]
    ) == [("provider:openai", 6), ("provider:postgres", 8)]
    assert document["unresolved"] == []
    assert "PLANTED" not in to_json(document)


def test_a_name_is_looked_for_in_its_own_function_and_then_in_the_module_only(tmp_path):
    document = scanned(
        tmp_path,
        """
        import os
        from openai import OpenAI

        MODULE_KEY = os.environ["MODULE_KEY"]


        class Service:
            class_level = os.environ["CLASS_LEVEL"]

            def method(self):
                def innermost():
                    return OpenAI(api_key=MODULE_KEY)

                return innermost


        def outer():
            closed_over = os.environ["CLOSED_OVER"]

            def inner():
                a = OpenAI(api_key=closed_over)
                b = OpenAI(api_key=class_level)

            return inner
        """,
    )

    # From three scopes down, the module's own name is found. A name in an enclosing function or a
    # class body is not followed: that is further than this reader goes, and it says so.
    assert sent(document) == [("env:.:MODULE_KEY", "provider:openai")]
    assert [u["line"] for u in document["unresolved"]] == [21, 22]


def test_a_name_bound_in_an_enclosing_function_is_not_taken_for_the_module_constant(tmp_path):
    document = scanned(
        tmp_path,
        """
        import os
        from openai import OpenAI

        KEY = os.environ["MODULE_KEY"]


        def outer(KEY):
            def inner():
                return OpenAI(api_key=KEY)


        def outer2():
            KEY = os.environ["LOCAL_KEY"]

            def inner():
                return OpenAI(api_key=KEY)

            return lambda: OpenAI(api_key=KEY)


        def outer3(KEY):
            class Holder:
                def method(self):
                    return OpenAI(api_key=KEY)
        """,
    )

    assert sent(document) == []
    assert [u["line"] for u in document["unresolved"]] == [9, 16, 18, 24]


def test_a_key_that_cannot_be_followed_to_one_read_is_unresolved_never_guessed(tmp_path):
    document = scanned(
        tmp_path,
        """
        import os
        from openai import OpenAI

        twice = os.environ["FIRST"]
        twice = os.environ["SECOND"]
        looped = os.environ["LOOPED"]
        for looped in range(2):
            pass
        grown = os.environ["GROWN"]
        grown += "x"


        def other():
            elsewhere = os.environ["ELSEWHERE"]


        def f(parameter, *args, keyword_only=None, **kwargs):
            a = OpenAI(api_key=twice)
            b = OpenAI(api_key=parameter)
            c = OpenAI(api_key=elsewhere)
            d = OpenAI(api_key=load())
            e = OpenAI(api_key=self.key)
            g = OpenAI(api_key=settings["key"])
            h = OpenAI(api_key=looped)
            i = OpenAI(api_key=grown)
            j = OpenAI(api_key=kwargs)
            k = OpenAI(api_key=keyword_only)
            l = OpenAI(api_key=args)
            if (walrus := os.environ["WALRUS"]):
                m = OpenAI(api_key=walrus)
            v1 = os.environ["DEEP"]
            v2 = v1
            v3 = v2
            v4 = v3
            v5 = v4
            n = OpenAI(api_key=v5)
            o = OpenAI(api_key=os.environ[computed])
            p = OpenAI()
            q = OpenAI(base_url="https://example.com")
            r = OpenAI(api_key="")
        """,
    )

    # The two made with no key at all read the library's own name for one; an empty key is no key and no default.
    assert sent(document) == [("env:.:OPENAI_API_KEY", "provider:openai")]
    assert sorted(e["line"] for edge in edges(document, "sent-to") for e in edge["evidence"]) == [
        38,
        39,
    ]
    keyed = [u for u in document["unresolved"] if u["reader"] == "python.key-sent"]
    assert [u["line"] for u in keyed] == [18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 30, 36, 37]
    assert {u["text"] for u in keyed} == {"OpenAI(api_key=...)"}
    assert {u["reason"] for u in keyed} == {
        "the key passed here is computed or comes from further away"
    }


def test_a_parameter_hides_a_module_name_and_is_not_followed_to_it(tmp_path):
    document = scanned(
        tmp_path,
        """
        import os
        from openai import OpenAI

        key = os.environ["MODULE_KEY"]


        def with_parameter(key):
            return OpenAI(api_key=key)


        def with_keyword_only(*, key):
            return OpenAI(api_key=key)


        def without():
            return OpenAI(api_key=key)
        """,
    )

    # Only the function that has no parameter of that name means the module's variable.
    assert [e["evidence"][0]["line"] for e in edges(document, "sent-to")] == [16]
    assert [u["line"] for u in document["unresolved"]] == [8, 12]


def test_a_positional_key_after_a_star_is_at_an_unknown_position_and_is_not_taken(tmp_path):
    document = scanned(
        tmp_path,
        """
        import os
        from twilio.rest import Client
        from slack_sdk import WebClient

        a = Client(*account, os.environ["AFTER_STAR"])
        b = WebClient(*[], os.environ["ALSO_AFTER"])
        """,
    )

    assert sent(document) == [] and document["unresolved"] == []
    assert node_ids(document, "env") == ["env:.:AFTER_STAR", "env:.:ALSO_AFTER"]


def test_a_literal_passed_as_a_key_is_recorded_by_place_and_nothing_of_it_is_kept(tmp_path):
    document = scanned(
        tmp_path,
        """
        from openai import OpenAI
        import stripe

        client = OpenAI(api_key="PLANTED-LITERAL-KEY", base_url="https://PLANTED-HOST.example.com")
        stripe.api_key = "PLANTED-STRIPE"
        """,
    )

    assert [
        (e["src"], e["dst"], e["evidence"][0]["line"], e["evidence"][0]["text"])
        for e in edges(document, "value-in-code")
    ] == [
        ("file:app.py", "provider:openai", 4, "OpenAI(api_key=<a literal>)"),
        ("file:app.py", "provider:stripe", 5, "stripe.api_key=<a literal>)"),
    ]
    assert "PLANTED" not in to_json(document)


@pytest.mark.parametrize("attribute", sorted(KEY_ATTRIBUTES))
def test_assigning_a_key_to_a_librarys_own_attribute_is_sending_it(tmp_path, attribute):
    module = attribute.split(".")[0]
    document = scanned(
        tmp_path,
        f'import os\nimport {module}\n{attribute} = os.environ["THE_KEY"]\nother.api_key = os.environ["NOT_SENT"]\n',
    )

    assert sent(document) == [("env:.:THE_KEY", f"provider:{KEY_ATTRIBUTES[attribute]}")]


def test_positional_arguments_are_counted_only_when_they_can_be(tmp_path):
    document = scanned(
        tmp_path,
        """
        import os
        from twilio.rest import Client
        from openai import OpenAI

        a = Client(os.environ["TWILIO_SID"], os.environ["TWILIO_TOKEN"])
        b = Client(*credentials)
        c = Client(os.environ["TWILIO_SID"])
        d = OpenAI(os.environ["NOT_THE_KEY"])
        """,
    )

    # Twilio's second argument is the secret; its first is an id. OpenAI takes its key by name only.
    # A client given no key reads its library's own name for one; a spread may hold the key, so nothing is said of it.
    assert sent(document) == [
        ("env:.:OPENAI_API_KEY", "provider:openai"),
        ("env:.:TWILIO_AUTH_TOKEN", "provider:twilio"),
        ("env:.:TWILIO_TOKEN", "provider:twilio"),
    ]
    assert [
        e["evidence"][0]["line"]
        for e in edges(document, "sent-to")
        if e["src"] == "env:.:TWILIO_AUTH_TOKEN"
    ] == [7]
    assert document["unresolved"] == []


# --- A key sent to an endpoint ------------------------------------------------------------------------------------


def on(document: dict) -> list[tuple[str, str]]:
    return sorted((e["src"], e["dst"]) for e in edges(document, "on"))


def calls(document: dict) -> list[tuple[str, str, str]]:
    return sorted((e["src"], e["dst"], e["attrs"].get("key", "")) for e in edges(document, "calls"))


def route_reads(document: dict) -> list[tuple[str, str, str]]:
    return sorted(
        (e["src"], e["dst"], e["attrs"]["how"])
        for e in edges(document, "reads")
        if e["src"].startswith("route:")
    )


@pytest.mark.parametrize("call", sorted(HTTP_CALLS))
def test_a_key_in_a_header_goes_to_the_endpoint_its_method_and_url_name(tmp_path, call):
    module, verb = call.split(".")
    url = (
        '"delete", "https://API.Example.com/v1/items"'
        if verb == "request"
        else '"https://API.Example.com/v1/items"'
    )
    method = "DELETE" if verb == "request" else verb.upper()
    document = scanned(
        tmp_path,
        f'import os\nimport {module}\n{call}({url}, headers={{"Authorization": os.environ["TOKEN"]}})\n',
    )

    assert sent(document) == [("env:.:TOKEN", f"endpoint:{method}:api.example.com/v1/items")]
    assert on(document) == [(f"endpoint:{method}:api.example.com/v1/items", "host:api.example.com")]
    (edge,) = edges(document, "sent-to")
    assert edge["evidence"][0]["text"] == f"{call}(headers[Authorization]=<os.environ[TOKEN]>)"
    (endpoint,) = [n for n in document["nodes"] if n["kind"] == "endpoint"]
    assert endpoint["attrs"] == {"method": method, "host": "api.example.com", "path": "/v1/items"}


def test_headers_and_parameters_of_every_kind_and_urls_of_every_shape(tmp_path):
    document = scanned(
        tmp_path,
        """
        import os
        import requests
        import httpx

        token = os.environ["BEARER"]
        key = os.getenv("NVD_KEY")
        requests.get("https://a.example.com/x", headers={"Authorization": f"Bearer {token}"})
        requests.get(url="https://b.example.com/x?page=2#top", headers={"apiKey": key, "Accept": "application/json"})
        requests.post(f"https://c.example.com/runs/{run_id}/steps/{step}?q={q}", headers={"X-API-Key": os.environ["RUN_KEY"]})
        httpx.get("https://d.example.com", headers={"x-auth-token": os.environ["AUTH"], "api-key": os.environ["SECOND"]})
        requests.get("https://e.example.com/x", headers={"Content-Type": os.environ["NOT_A_KEY"]})
        requests.get("https://f.example.com/x", headers=make_headers())
        requests.get("https://g.example.com/x")
        requests.get("https://h.example.com/x", headers={**base, "Authorization": os.environ["SPLAT"]})
        requests.get("https://i.example.com/x", headers={"Authorization": "Bearer PLANTED-LITERAL"})
        session.get("https://j.example.com/x", headers={"Authorization": os.environ["SESSION"]})
        requests.get("https://k.example.com/search", params={"api_key": os.environ["IN_QUERY"], "q": os.environ["NOT_A_KEY"]})
        requests.request(method, "https://l.example.com/x", headers={"Authorization": os.environ["ANY_METHOD"]})
        requests.get("https://user:PLANTED-PASSWORD@m.example.com/x?token=PLANTED-QUERY", headers={"Authorization": os.environ["WITH_USERINFO"]})
        """,
    )

    assert sent(document) == [
        ("env:.:ANY_METHOD", "endpoint:*:l.example.com/x"),
        ("env:.:AUTH", "endpoint:GET:d.example.com/"),
        ("env:.:BEARER", "endpoint:GET:a.example.com/x"),
        ("env:.:IN_QUERY", "endpoint:GET:k.example.com/search"),
        ("env:.:NVD_KEY", "endpoint:GET:b.example.com/x"),
        # A computed part of the path is a `{}`; the query string is never part of an endpoint.
        ("env:.:RUN_KEY", "endpoint:POST:c.example.com/runs/{}/steps/{}"),
        ("env:.:SECOND", "endpoint:GET:d.example.com/"),
        ("env:.:SPLAT", "endpoint:GET:h.example.com/x"),
        ("env:.:WITH_USERINFO", "endpoint:GET:m.example.com/x"),
    ]
    assert [(e["dst"], e["evidence"][0]["line"]) for e in edges(document, "value-in-code")] == [
        ("endpoint:GET:i.example.com/x", 15)
    ]
    assert [(u["line"], u["reader"], u["reason"], u["text"]) for u in document["unresolved"]] == [
        (
            12,
            "python.key-sent",
            "an HTTP call passes headers that cannot be read statically",
            "requests.get(headers)",
        )
    ] and "PLANTED" not in to_json(document)
    (in_query,) = [e for e in edges(document, "sent-to") if e["src"] == "env:.:IN_QUERY"]
    assert in_query["evidence"][0]["text"] == "requests.get(params[api_key]=<os.environ[IN_QUERY]>)"


@pytest.mark.parametrize(
    "url",
    ["BASE_URL", 'f"{base}/x"', 'f"https://{host}/x"', 'f"https://api.{region}.example.com/x"', '"https://" + host', '"/relative/path"', '"ftp://files.example.com/x"',
     # The written part alone would pass for a host; the real host runs on into something computed.
     'f"https://api.eu{n}.example.com/x"', 'f"https://tenant.example{suffix}/x"', 'f"https://a.example.com:{port}/x"',
     '"http://localhost:8080/x"', '"https://bad_host.example.com/x"', "settings.url", '"https://a.example.com/has space"', '"https://[bad/x"', "None"],
)  # fmt: skip
def test_a_key_sent_to_a_url_that_is_not_written_out_is_unresolved(tmp_path, url):
    document = scanned(
        tmp_path,
        f'import os\nimport requests\nrequests.get({url}, headers={{"Authorization": os.environ["TOKEN"]}})\n',
    )

    assert (
        sent(document) == [("env:.:TOKEN", "operation:http:GET")]
        and node_ids(document, "host") == []
        and node_ids(document, "endpoint") == []
        and node_ids(document, "provider") == ["provider:http"]
    )
    assert [(u["reader"], u["reason"], u["text"]) for u in document["unresolved"]] == [
        (
            "python.key-sent",
            "a key is sent to a URL that is not written out",
            "requests.get(headers[Authorization])",
        )
    ]


def test_a_header_value_that_leads_to_no_read_is_unresolved_and_makes_no_endpoint(tmp_path):
    document = scanned(
        tmp_path,
        'import requests\nrequests.get("https://a.example.com/x", headers={"Authorization": f"Bearer {load()}", "X-API-Key": compute()})\n',
    )

    assert document["nodes"] == []
    assert [u["text"] for u in document["unresolved"]] == [
        "requests.get(headers[Authorization]=...)",
        "requests.get(headers[X-API-Key]=...)",
    ]


def test_one_key_on_a_session_goes_to_every_endpoint_the_session_calls(tmp_path):
    document = scanned(
        tmp_path,
        """
        import os
        import requests
        import httpx

        nvd = requests.Session()
        nvd.headers.update({"apiKey": os.environ["NIST_KEY"], "Accept": "application/json"})
        nvd.headers["Authorization"] = os.environ["SECOND_KEY"]
        nvd.headers["User-Agent"] = os.environ["NOT_A_KEY"]
        nvd.get("https://services.nvd.nist.gov/rest/json/cves/2.0")
        nvd.post("https://services.nvd.nist.gov/rest/json/cpes/2.0", headers={"X-API-Key": os.environ["PER_CALL"]})
        nvd.request("PUT", "https://services.nvd.nist.gov/rest/json/source/2.0")


        def langsmith(run_id):
            with httpx.Client(base_url="https://api.smith.langchain.com/api/v1/", headers={"X-API-Key": os.environ["LS_KEY"]}) as client:
                client.delete(f"/runs/{run_id}")
                client.get("sessions")
                client.get("https://other.example.com/absolute")


        async def later():
            async with httpx.AsyncClient(base_url=BASE, headers={"Authorization": os.environ["ASYNC_KEY"]}) as client:
                await client.get("/needs-the-base")
                await client.get("https://written.example.com/x")
        """,
    )

    nvd = "services.nvd.nist.gov/rest/json"
    assert sent(document) == [
        ("env:.:ASYNC_KEY", "endpoint:GET:written.example.com/x"),
        ("env:.:ASYNC_KEY", "operation:http:GET"),
        ("env:.:LS_KEY", "endpoint:DELETE:api.smith.langchain.com/api/v1/runs/{}"),
        ("env:.:LS_KEY", "endpoint:GET:api.smith.langchain.com/api/v1/sessions"),
        ("env:.:LS_KEY", "endpoint:GET:other.example.com/absolute"),
        ("env:.:NIST_KEY", f"endpoint:GET:{nvd}/cves/2.0"),
        ("env:.:NIST_KEY", f"endpoint:POST:{nvd}/cpes/2.0"),
        ("env:.:NIST_KEY", f"endpoint:PUT:{nvd}/source/2.0"),
        # A key given on one call goes to that call's endpoint only.
        ("env:.:PER_CALL", f"endpoint:POST:{nvd}/cpes/2.0"),
        ("env:.:SECOND_KEY", f"endpoint:GET:{nvd}/cves/2.0"),
        ("env:.:SECOND_KEY", f"endpoint:POST:{nvd}/cpes/2.0"),
        ("env:.:SECOND_KEY", f"endpoint:PUT:{nvd}/source/2.0"),
    ]
    # A path under a base that is computed has no host: it is listed, not attached to a guess.
    assert [(u["line"], u["text"]) for u in document["unresolved"]] == [
        (23, "httpx.AsyncClient().get(headers[Authorization])")
    ]
    assert len(node_ids(document, "host")) == 4


def test_a_session_this_reader_cannot_see_being_made_is_not_followed(tmp_path):
    document = scanned(
        tmp_path,
        """
        import os
        import requests

        def f(session):
            session.headers.update({"Authorization": os.environ["PARAMETER"]})
            session.get("https://a.example.com/x")

        twice = requests.Session()
        twice = requests.Session()
        twice.headers.update({"Authorization": os.environ["TWICE"]})
        twice.get("https://b.example.com/x")
        other = make_session()
        other.headers["Authorization"] = os.environ["OTHER"]
        other.get("https://c.example.com/x")
        plain = requests.Session()
        plain.get("https://d.example.com/no-key")
        plain.headers.update(defaults)
        plain.cookies.update({"Authorization": os.environ["NOT_HEADERS"]})
        """,
    )

    assert (
        sent(document) == []
        and node_ids(document, "endpoint") == []
        and document["unresolved"] == []
    )


def test_a_clients_key_goes_to_each_call_made_on_it_and_to_the_provider_when_none_is_seen(tmp_path):
    document = scanned(
        tmp_path,
        """
        import os
        from openai import OpenAI
        from pinecone import Pinecone
        from anthropic import Anthropic

        llm = OpenAI(api_key=os.environ["OPENAI_KEY"])
        unused = Pinecone(api_key=os.environ["PINECONE_KEY"])
        literal = Anthropic(api_key="PLANTED-LITERAL")
        literal.messages.create(model="m")
        computed = Anthropic(api_key=load())
        computed.messages.create(model="m")


        def ask(question):
            answer = llm.chat.completions.create(model="m", messages=[])
            vector = llm.embeddings.create(model="e", input=question)
            again = llm.chat.completions.create(model="m", messages=[])
            inline = OpenAI(api_key=os.environ["INLINE_KEY"]).models.list()
            return llm
        """,
    )

    assert sent(document) == [
        ("env:.:INLINE_KEY", "operation:openai:models.list"),
        ("env:.:OPENAI_KEY", "operation:openai:chat.completions.create"),
        ("env:.:OPENAI_KEY", "operation:openai:embeddings.create"),
        # No call on it is seen, so the key is known to reach the provider and no more.
        ("env:.:PINECONE_KEY", "provider:pinecone"),
    ]
    assert on(document) == [
        ("operation:openai:chat.completions.create", "provider:openai"),
        ("operation:openai:embeddings.create", "provider:openai"),
        ("operation:openai:models.list", "provider:openai"),
    ]
    (chat,) = [
        e
        for e in edges(document, "sent-to")
        if e["dst"] == "operation:openai:chat.completions.create"
    ]
    assert [v["line"] for v in chat["evidence"]] == [15, 17]
    assert (
        chat["evidence"][0]["text"]
        == "OpenAI(api_key=<os.environ[OPENAI_KEY]>).chat.completions.create"
    )
    # A literal or a computed key is said once, where the client is made, whatever is called on it after.
    assert [(e["dst"], e["evidence"][0]["line"]) for e in edges(document, "value-in-code")] == [
        ("provider:anthropic", 8)
    ]
    assert [(u["line"], u["text"]) for u in document["unresolved"]] == [
        (10, "Anthropic(api_key=...)")
    ]
    assert "PLANTED" not in to_json(document)


# --- Our own API: the keys each route touches -----------------------------------------------------------------------

API = """
import os

import requests
from fastapi import APIRouter, Depends, FastAPI, Header, Security
from typing import Annotated
from openai import OpenAI

app = FastAPI()
admin = APIRouter(prefix="/admin/", dependencies=[Depends(require_admin)])
computed = APIRouter(prefix=PREFIX)
SERVICE_KEY = os.environ["SERVICE_KEY"]
llm = OpenAI(api_key=os.environ["OPENAI_KEY"])


def require_key(x_api_key: str = Header()):
    if x_api_key != SERVICE_KEY:
        raise PermissionError


def require_admin(x_api_key: str = Header(), _: None = Depends(require_key)):
    if x_api_key != os.environ["ADMIN_KEY"]:
        raise PermissionError


def audited(function):
    def wrapper(*args):
        requests.post("https://audit.example.com/events", headers={"Authorization": os.getenv("AUDIT_KEY")})
        return function(*args)

    return wrapper


@app.get("/open")
def open_route():
    return {"ok": True}


@app.get("/items/{item_id}", dependencies=[Depends(require_key)])
def item(item_id: str):
    return requests.get(f"https://inventory.example.com/items/{item_id}", headers={"X-API-Key": os.environ["INVENTORY_KEY"]}).json()


@app.post("/ask")
async def ask(question: str, _: Annotated[None, Security(require_key)]):
    return llm.chat.completions.create(model="m", messages=[])


@admin.delete("/items/{item_id}")
@audited
def remove(item_id: str):
    return None


@app.api_route("/both", methods=["GET", "post"])
def both(key: str = Depends(require_key)):
    return None


@computed.get("/x")
def under_a_computed_prefix():
    return os.environ["NEVER_ATTACHED"]


@app.get(PATH)
def no_written_path():
    return None


def helper_not_a_route():
    return os.environ["HELPER_ONLY"]
"""


def test_each_route_reads_the_keys_in_its_handler_and_in_what_it_depends_on(tmp_path):
    document = scanned(tmp_path, API, "api.py")

    assert node_ids(document, "route") == [
        "route:.:DELETE:/admin/items/{item_id}",
        "route:.:GET:/both",
        "route:.:GET:/items/{item_id}",
        "route:.:POST:/ask",
        "route:.:POST:/both",
    ]
    assert route_reads(document) == [
        ("route:.:DELETE:/admin/items/{item_id}", "env:.:ADMIN_KEY", "depends on require_admin"),
        # A decorator that is one of this file's own functions wraps the handler, so what it reads counts.
        ("route:.:DELETE:/admin/items/{item_id}", "env:.:AUDIT_KEY", "depends on audited"),
        # The router depends on require_admin, which itself depends on require_key.
        ("route:.:DELETE:/admin/items/{item_id}", "env:.:SERVICE_KEY", "depends on require_key"),
        ("route:.:GET:/both", "env:.:SERVICE_KEY", "depends on require_key"),
        ("route:.:GET:/items/{item_id}", "env:.:INVENTORY_KEY", "handler"),
        ("route:.:GET:/items/{item_id}", "env:.:SERVICE_KEY", "depends on require_key"),
        ("route:.:POST:/ask", "env:.:SERVICE_KEY", "depends on require_key"),
        ("route:.:POST:/both", "env:.:SERVICE_KEY", "depends on require_key"),
    ]
    # Each call names the key it carries: the endpoint is one node for everyone who calls it.
    assert calls(document) == [
        (
            "route:.:DELETE:/admin/items/{item_id}",
            "endpoint:POST:audit.example.com/events",
            "env:.:AUDIT_KEY",
        ),
        (
            "route:.:GET:/items/{item_id}",
            "endpoint:GET:inventory.example.com/items/{}",
            "env:.:INVENTORY_KEY",
        ),
        ("route:.:POST:/ask", "operation:openai:chat.completions.create", "env:.:OPENAI_KEY"),
    ]
    # A route with no key and no call is not in the graph: there is nothing to say about it.
    assert not any("/open" in node_id for node_id in node_ids(document))
    assert [(u["line"], u["reader"], u["reason"], u["text"]) for u in document["unresolved"]] == [
        (59, "python.route", "a route whose path or methods are not written out", "@get(...)"),
        (64, "python.route", "a route whose path or methods are not written out", "@get(...)"),
    ]
    # Code outside every route is still read, as the file's.
    assert ("env:.:HELPER_ONLY", 70) in reads(document) and ("env:.:NEVER_ATTACHED", 61) in reads(
        document
    )


def test_flask_routes_and_blueprints_are_read_the_same_way(tmp_path):
    document = scanned(
        tmp_path,
        """
        import os
        from flask import Blueprint, Flask

        app = Flask(__name__)
        v1 = Blueprint("v1", __name__, url_prefix="/v1")
        KEY = os.environ["FLASK_KEY"]


        def require_key(function):
            def wrapper(*args, **kwargs):
                check(KEY)
                return function(*args, **kwargs)
            return wrapper


        @app.route("/health")
        def health():
            return "ok"


        @v1.route(rule="/orders", methods=["POST", "PUT"])
        @require_key
        def orders():
            return os.environ["ORDERS_DB"]


        @app.route("/odd", methods=METHODS)
        def odd():
            return KEY


        @app.route("/none", methods=[])
        def none():
            return KEY
        """,
    )

    assert route_reads(document) == [
        ("route:.:POST:/v1/orders", "env:.:FLASK_KEY", "depends on require_key"),
        ("route:.:POST:/v1/orders", "env:.:ORDERS_DB", "handler"),
        ("route:.:PUT:/v1/orders", "env:.:FLASK_KEY", "depends on require_key"),
        ("route:.:PUT:/v1/orders", "env:.:ORDERS_DB", "handler"),
    ]
    assert [(u["line"], u["text"]) for u in document["unresolved"]] == [
        (27, "@route(...)"),
        (32, "@route(...)"),
    ]


def test_dependencies_are_followed_a_few_levels_and_no_further(tmp_path):
    chain = "".join(
        f"def d{i}(x=Depends(d{i + 1})):\n    return os.environ['LEVEL_{i}']\n\n\n"
        for i in range(1, 6)
    )
    code = (
        "import os\nfrom fastapi import Depends, FastAPI\n\napp = FastAPI()\n\n\n"
        + chain
        + "def d6():\n    return os.environ['LEVEL_6']\n\n\n"
    )
    code += "def twice():\n    return os.environ['FIRST_OF_TWO']\n\n\ndef twice():\n    return os.environ['SECOND_OF_TWO']\n\n\n"
    code += '@app.get("/deep")\ndef deep(a=Depends(d1), b=Depends(twice), c=Depends(not_in_this_file), d=Depends(d1)):\n    return None\n'
    document = scanned(tmp_path, code, "api.py")

    # Three levels down from the handler; a function defined twice is not chosen between: neither is the route's.
    assert [key for _, key, _ in route_reads(document)] == [
        "env:.:LEVEL_1",
        "env:.:LEVEL_2",
        "env:.:LEVEL_3",
    ]
    assert {"env:.:FIRST_OF_TWO", "env:.:SECOND_OF_TWO", "env:.:LEVEL_6"} <= {
        key for key, _ in reads(document)
    }


def test_a_route_inside_a_class_or_another_function_is_still_a_route(tmp_path):
    document = scanned(
        tmp_path,
        """
        import os

        def make(app):
            @app.get("/made")
            def made():
                return os.environ["MADE_KEY"]

            return made
        """,
        "api.py",
    )

    assert route_reads(document) == [("route:.:GET:/made", "env:.:MADE_KEY", "handler")]


def test_the_summary_lists_each_route_and_each_endpoint_with_its_keys(tmp_path):
    text = summary(scanned(tmp_path, API, "api.py"))

    assert (
        "Our routes\n"
        "  route:.:DELETE:/admin/items/{item_id}\n"
        "      calls  endpoint:POST:audit.example.com/events  with env:.:AUDIT_KEY (depends on audited)   api.py:27\n"
        "      reads  env:.:ADMIN_KEY (depends on require_admin)   api.py:21\n"
    ) in text
    assert (
        "Endpoints and the keys sent to each\n"
        "  endpoint:GET:inventory.example.com/items/{}\n"
        "      sent-to       <-  env:.:INVENTORY_KEY   api.py:40\n"
    ) in text
    assert (
        "  operation:openai:chat.completions.create\n      sent-to       <-  env:.:OPENAI_KEY   api.py:45\n"
        in text
    )
    assert "    calls  ->  operation:openai:chat.completions.create   api.py:45\n" in (
        explain(scanned(tmp_path, API, "api.py"), "route:.:POST:/ask") or ""
    )


# --- Files a parser refuses ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        'import os\nx = os.environ["KEY"\nENV = "{{secrets/s/k}}"\n',
        "x = " + "(" * 500 + ")" * 500 + '\nENV = "{{secrets/s/k}}"\n',
        "x = " + "-" * 100_000 + '1\nENV = "{{secrets/s/k}}"\n',
        'x = "\x00"\nENV = "{{secrets/s/k}}"\n',
        "def f(:\n    pass\n" + 'ENV = "{{secrets/s/k}}"\n',
    ],
)
def test_code_that_does_not_parse_is_noted_and_still_read_by_line(tmp_path, code):
    (tmp_path / "app.py").write_text(code, encoding="utf-8")
    document = scan(str(tmp_path))

    assert [(n["file"], n["kind"]) for n in document["notes"]] == [("app.py", "python-not-parsed")]
    assert (
        node_ids(document, "databricks") == ["databricks:s/k"] and node_ids(document, "env") == []
    )


def test_a_long_file_of_reads_costs_no_more_than_its_length(tmp_path):
    lines = ["import os", "from openai import OpenAI"]
    lines += [f'k{i} = os.environ["KEY_{i}"]\nc{i} = OpenAI(api_key=k{i})' for i in range(4000)]
    (tmp_path / "app.py").write_text("\n".join(lines) + "\n", encoding="utf-8")

    # The time spent, not the clock's: the clock's waiting under load does not count.
    started = time.process_time()
    document = scan(str(tmp_path))
    elapsed = time.process_time() - started

    assert len(node_ids(document, "env")) == 4000 and len(sent(document)) == 4000
    assert elapsed < 20, f"took {elapsed:.1f}s"


def test_windows_line_endings_and_a_stray_carriage_return_keep_the_same_lines(tmp_path):
    code = 'import os\n\nA = os.environ["ONE"]\nB = os.getenv("TWO")\n'
    (tmp_path / "u").mkdir()
    (tmp_path / "w").mkdir()
    (tmp_path / "u" / "app.py").write_text(code, encoding="utf-8", newline="")
    (tmp_path / "w" / "app.py").write_text(code.replace("\n", "\r\n"), encoding="utf-8", newline="")

    assert (
        reads(scan(str(tmp_path / "u")))
        == reads(scan(str(tmp_path / "w")))
        == [("env:.:ONE", 3), ("env:.:TWO", 4)]
    )

    (tmp_path / "c").mkdir()
    (tmp_path / "c" / "app.py").write_text(
        'import os\nX = 1  # a comment with a stray\rcarriage return\nA = os.environ["ONE"]\n',
        encoding="utf-8",
        newline="",
    )
    assert reads(scan(str(tmp_path / "c"))) == [("env:.:ONE", 3)]


# --- Joining code to what binds a name ------------------------------------------------------------------------------

CODE = 'import os\nfrom pinecone import Pinecone\npc = Pinecone(api_key=os.environ["PINECONE_API_KEY"])\n'
POD = """
apiVersion: v1
kind: Pod
metadata:
  name: api
spec:
  containers:
    - name: api
      env:
        - name: PINECONE_API_KEY
          valueFrom:
            secretKeyRef: {name: providers, key: pinecone}
"""


def bound(document: dict) -> list[tuple[str, str, list[tuple[str, int]]]]:
    return [
        (e["src"], e["dst"], [(v["file"], v["line"]) for v in e["evidence"]])
        for e in edges(document, "bound-to")
    ]


def test_a_name_code_reads_joins_the_one_place_that_binds_it(tmp_path):
    document = scanned(
        tmp_path,
        CODE,
        "src/app.py",
        **{
            "deploy/job.json": '{"env": {\n  "PINECONE_API_KEY": "{{secrets/ml-scope/pinecone}}"\n}}\n'
        },
    )

    assert bound(document) == [
        ("env:.:PINECONE_API_KEY", "databricks:ml-scope/pinecone", [("deploy/job.json", 2)])
    ]
    assert sent(document) == [("env:.:PINECONE_API_KEY", "provider:pinecone")]
    assert document["gaps"] == [] and document["unresolved"] == []
    assert summary(document).split("Keys read by code\n")[1].split("\n\n")[0].rstrip("\n") == (
        "  env:.:PINECONE_API_KEY\n"
        "      read by   file:src/app.py   src/app.py:3\n"
        "      bound to  databricks:ml-scope/pinecone   deploy/job.json:2\n"
        "      sent to   provider:pinecone   src/app.py:3"
    )
    assert "    bound-to  ->  databricks:ml-scope/pinecone   deploy/job.json:2\n" in (
        explain(document, "env:.:PINECONE") or ""
    )


def test_a_workloads_env_entry_is_a_binding_too(tmp_path):
    document = scanned(tmp_path, CODE, "src/app.py", **{"deploy/pod.yaml": POD})

    assert bound(document) == [
        (
            "env:.:PINECONE_API_KEY",
            "k8s-secret:deploy:_/providers#pinecone",
            [("deploy/pod.yaml", 11)],
        )
    ]


def test_the_same_place_bound_in_two_files_is_one_join_with_both_as_evidence(tmp_path):
    job = '{"env": {\n  "PINECONE_API_KEY": "{{secrets/ml-scope/pinecone}}"\n}}\n'
    document = scanned(
        tmp_path, CODE, "src/app.py", **{"deploy/dev.json": job, "deploy/prod.json": job}
    )

    assert bound(document) == [
        (
            "env:.:PINECONE_API_KEY",
            "databricks:ml-scope/pinecone",
            [("deploy/dev.json", 2), ("deploy/prod.json", 2)],
        )
    ]


def test_a_name_bound_to_two_places_keeps_each_link_and_marks_it_one_of_several(tmp_path):
    document = scanned(
        tmp_path, CODE, "src/app.py",
        **{"deploy/pod.yaml": POD, "deploy/job.json": '{"env": {\n  "PINECONE_API_KEY": "{{secrets/ml-scope/pinecone}}"\n}}\n'},
    )  # fmt: skip

    assert bound(document) == [
        ("env:.:PINECONE_API_KEY", "databricks:ml-scope/pinecone", [("deploy/job.json", 2)]),
        (
            "env:.:PINECONE_API_KEY",
            "k8s-secret:deploy:_/providers#pinecone",
            [("deploy/pod.yaml", 11)],
        ),
    ]
    assert [(e["dst"], e["attrs"]) for e in edges(document, "bound-to")] == [
        (
            "databricks:ml-scope/pinecone",
            {"binding": "one-of-several", "where": "deploy/job.json"},
        ),
        (
            "k8s-secret:deploy:_/providers#pinecone",
            {"binding": "one-of-several", "where": "workload:deploy:Pod/_/api"},
        ),
    ]
    assert [(u["file"], u["line"], u["reader"], u["reason"], u["text"], u["candidates"]) for u in document["unresolved"]] == [
        ("src/app.py", 3, "link.env-binding", "the name is bound to more than one place in this repository", "PINECONE_API_KEY",
         ["databricks:ml-scope/pinecone", "k8s-secret:deploy:_/providers#pinecone"])
    ]  # fmt: skip
    assert [
        (g["kind"], g["node"], g["targets"])
        for g in document["gaps"]
        if g["kind"] == "multiple-bindings"
    ] == [
        (
            "multiple-bindings",
            "env:.:PINECONE_API_KEY",
            ["databricks:ml-scope/pinecone", "k8s-secret:deploy:_/providers#pinecone"],
        )
    ]
    # Not knowing which is not the same as nothing binding it.
    assert not any(g["kind"] == "no-binding-read" for g in document["gaps"])


def test_a_name_nothing_binds_is_a_gap(tmp_path):
    document = scanned(
        tmp_path,
        CODE,
        "src/app.py",
        **{"deploy/job.json": '{"env": {\n  "OTHER_KEY": "{{secrets/ml-scope/other}}"\n}}\n'},
    )

    assert bound(document) == []
    # Each side of the join that did not happen is a gap: a name read and not bound, a name bound and not read.
    assert [(g["kind"], g["node"]) for g in document["gaps"]] == [
        ("no-binding-read", "env:.:PINECONE_API_KEY"),
        ("bound-not-named", "databricks:ml-scope/other"),
    ]


def test_a_binding_in_another_repository_is_never_joined(tmp_path):
    job = '{"env": {\n  "PINECONE_API_KEY": "{{secrets/ml-scope/pinecone}}"\n}}\n'
    write_tree(tmp_path, {"a/src/app.py": CODE, "b/deploy/job.json": job})
    (tmp_path / "a" / ".git").mkdir()
    (tmp_path / "b" / ".git").mkdir()
    document = scan(str(tmp_path))

    assert node_ids(document, "env") == ["env:a:PINECONE_API_KEY"] and bound(document) == []
    assert [(g["kind"], g["node"]) for g in document["gaps"]] == [
        ("no-binding-read", "env:a:PINECONE_API_KEY")
    ]


def test_a_binding_inside_a_nested_repository_does_not_reach_code_outside_it(tmp_path):
    job = '{"env": {\n  "PINECONE_API_KEY": "{{secrets/ml-scope/pinecone}}"\n}}\n'
    write_tree(tmp_path, {"src/app.py": CODE, "vendor/other/deploy/job.json": job})
    (tmp_path / "vendor" / "other" / ".git").mkdir()
    document = scan(str(tmp_path))

    # The code is in the tree being scanned; the binding is in another repository checked out inside it.
    assert node_ids(document, "env") == ["env:.:PINECONE_API_KEY"] and bound(document) == []
    assert [(g["kind"], g["node"]) for g in document["gaps"]] == [
        ("no-binding-read", "env:.:PINECONE_API_KEY")
    ]


def test_a_vault_inject_name_is_a_file_name_not_an_environment_name(tmp_path):
    values = 'podAnnotations:\n  vault.hashicorp.com/agent-inject-secret-PINECONE_API_KEY: "secret/data/ml/pinecone"\n'
    document = scanned(tmp_path, CODE, "src/app.py", **{"chart/values.yaml": values})

    assert bound(document) == []
    assert [g["kind"] for g in document["gaps"]] == ["no-binding-read"]


# --- A reference that is the whole value of a name ----------------------------------------------------------------

FORM = "{{secrets/s/k}}"


@pytest.mark.parametrize(
    ("line", "name"),
    [
        (f"PINECONE_API_KEY: '{FORM}'", "PINECONE_API_KEY"),
        (f'  "PINECONE_API_KEY": "{FORM}",', "PINECONE_API_KEY"),
        (f'PINECONE_API_KEY = "{FORM}"', "PINECONE_API_KEY"),
        (f"    - PINECONE_API_KEY: {FORM}", "PINECONE_API_KEY"),
        (f"A1: {FORM}   # why", "A1"),
        (f"\tDB_PASSWORD={FORM}", "DB_PASSWORD"),
        (f"value: '{FORM}'", ""),
        (f"Value: '{FORM}'", ""),
        (f"pinecone_api_key: '{FORM}'", ""),
        (f"A: '{FORM}'", ""),
        (f"PINECONE_API_KEY: 'prefix {FORM}'", ""),
        (f"PINECONE_API_KEY: '{FORM} suffix'", ""),
        (f"PINECONE_API_KEY: '{FORM}', OTHER: 1", ""),
        (f"x.PINECONE_API_KEY: '{FORM}'", ""),
        (f"export PINECONE_API_KEY={FORM}", ""),
        (f"{FORM}", ""),
        (f"PINECONE_API_KEY: {' ' * 500}'{FORM}'", ""),
        (f"PINECONE_API_KEY: '{FORM}'{' ' * 500}", ""),
    ],
)
def test_only_a_reference_that_is_the_whole_value_of_an_upper_case_name_binds_that_name(line, name):
    text = f"first line\n{line}\nlast line\n"
    start = text.index(FORM)

    assert bound_name(text, LineIndex(text), start, start + len(FORM)) == name


def test_a_reference_on_the_last_line_without_a_newline_is_read_the_same(tmp_path):
    text = f"NAME_X: '{FORM}'"
    assert (
        bound_name(text, LineIndex(text), text.index(FORM), text.index(FORM) + len(FORM))
        == "NAME_X"
    )

    (tmp_path / "job.yaml").write_text(
        "A_KEY: '{{secrets/s/a}}'\r\nB_KEY: '{{secrets/s/b}}'\r\n", encoding="utf-8", newline=""
    )
    assert sorted(e["name"] for e in scan(str(tmp_path))["edges"]) == ["A_KEY", "B_KEY"]


def test_the_line_index_knows_where_each_line_starts():
    index = LineIndex("ab\ncd\n\nef")

    assert [index.start_of(line) for line in (1, 2, 3, 4)] == [0, 3, 6, 7]
    assert [index.line_of(offset) for offset in (0, 2, 3, 6, 7, 8)] == [1, 1, 2, 3, 4, 4]


def test_the_table_of_clients_names_an_import_path_a_provider_and_its_key_parameters():
    for path, (name, parameters, position) in CLIENTS.items():
        assert (
            "." in path
            and name == name.lower()
            and parameters
            and all(p.isidentifier() for p in parameters)
        )
        assert position is None or position in (0, 1, 2)
    assert python_reader.provider("pinecone").id == "provider:pinecone"
    assert python_reader.host("API.Example.COM").id == "host:api.example.com"


def test_shapes_around_a_route_that_carry_nothing_are_passed_over(tmp_path):
    chain = ".".join("abcdefghijklmnop")
    document = scanned(
        tmp_path,
        f"""
        import functools
        import os
        import stripe
        from fastapi import FastAPI
        from openai import OpenAI

        app = FastAPI()
        llm = OpenAI(api_key=os.environ["OPENAI_KEY"])


        @app.get("/pay")
        @functools.lru_cache
        @staticmethod
        @not_in_this_file
        def pay():
            with open("receipt.txt"):
                pass
            with open("a") as (first, second):
                pass
            stripe.api_key = load_key()
            llm.{chain}()
            return os.environ["PAY_KEY"]
        """,
        "api.py",
    )

    # Decorators that are not this file's own functions add nothing, and a `with` that names nothing binds nothing.
    assert route_reads(document) == [("route:.:GET:/pay", "env:.:PAY_KEY", "handler")]
    # A key that leads to no read is listed, and reaches nothing; a call too long to be an operation's name is not one.
    assert [(u["line"], u["text"]) for u in document["unresolved"]] == [(20, "stripe.api_key=...)")]
    assert calls(document) == [] and sent(document) == [("env:.:OPENAI_KEY", "provider:openai")]


def test_what_the_parser_remarks_on_in_a_scanned_file_is_not_shown_to_whoever_runs_the_scan(
    tmp_path,
):

    with warnings.catch_warnings():
        warnings.simplefilter("error")
        document = scanned(tmp_path, 'import os\nx = 1if os.environ["API_KEY"] else 2\ny = "\\d"\n')
    assert reads(document) == [("env:.:API_KEY", 2)]


# --- A name bound again inside a function is that function's, however it is bound ---------------------------

SHADOWS = [
    "key, other = load()",
    "(key, other) = load()",
    "[key, *rest] = load()",
    "other, (inner, [key]) = load()",
    "*key, last = load()",
    "for key, other in pairs():\n        pass",
    "for other, (key, more) in pairs():\n        pass",
    "with opened() as (key, other):\n        pass",
    "with opened() as [key]:\n        pass",
    "try:\n        pass\n    except Error as key:\n        pass",
    "import other as key",
    "import key",
    "from other import thing as key",
    "from other import key",
    "def key():\n        pass",
    "async def key():\n        pass",
    "class key:\n        pass",
    "match value:\n        case [1, key]:\n            pass",
    "match value:\n        case [1, *key]:\n            pass",
    "match value:\n        case {'a': 1, **key}:\n            pass",
    "match value:\n        case str() as key:\n            pass",
    "values = [key for key in keys()]\n    key: str",
]


@pytest.mark.parametrize("statement", SHADOWS)
def test_a_name_bound_inside_a_function_is_not_followed_to_the_module_name_it_shadows(
    tmp_path, statement
):
    code = f'import os\nimport stripe\nkey = os.environ["API_KEY"]\ndef f(value):\n    {statement}\n    return stripe.StripeClient(key)\n'
    document = scanned(tmp_path, code)
    assert sent(document) == [], statement
    assert [u[2] for u in unresolved(document)] == ["StripeClient(api_key=...)"]


@pytest.mark.parametrize(
    "statement",
    [
        "other, more = load()",
        "obj.key, items[0] = load()",
        "for other in pairs():\n        pass",
        "with opened() as other:\n        pass",
        "import other",
        "def helper():\n        pass",
        "match value:\n        case [1, _]:\n            pass",
        "match value:\n        case {'a': 1}:\n            pass",
    ],
)
def test_a_statement_that_binds_another_name_changes_nothing(tmp_path, statement):
    code = f'import os\nimport stripe\nkey = os.environ["API_KEY"]\ndef f(value):\n    {statement}\n    return stripe.StripeClient(key)\n'
    assert sent(scanned(tmp_path, code)) == [("env:.:API_KEY", "provider:stripe")], statement


def test_a_name_another_function_rebinds_as_global_or_nonlocal_is_no_longer_bound_once(tmp_path):
    document = scanned(
        tmp_path,
        """
        import os
        import stripe
        key = os.environ["API_KEY"]
        kept = os.environ["KEPT_KEY"]
        token = os.environ["MODULE_TOKEN"]
        def rotate():
            global key
            key = load()
        def outer():
            token = os.environ["OUTER_KEY"]
            untouched = os.environ["UNTOUCHED_KEY"]
            def inner():
                nonlocal token
                token = load()
            return stripe.StripeClient(token), stripe.StripeClient(untouched)
        def use():
            return stripe.StripeClient(key), stripe.StripeClient(kept)
        def elsewhere():
            # `nonlocal` reaches the functions around it and stops there: the module's own name is untouched.
            return stripe.StripeClient(token)
        """,
    )
    assert sent(document) == [
        ("env:.:KEPT_KEY", "provider:stripe"),
        ("env:.:MODULE_TOKEN", "provider:stripe"),
        ("env:.:UNTOUCHED_KEY", "provider:stripe"),
    ]
    assert [u[0] for u in unresolved(document)] == [15, 17]


def test_a_comprehension_variable_named_like_a_module_name_makes_that_name_uncertain(tmp_path):
    document = scanned(
        tmp_path,
        'import os\nimport stripe\nkey = os.environ["API_KEY"]\nclients = [stripe.StripeClient(key) for key in keys()]\n',
    )
    assert sent(document) == []


@pytest.mark.parametrize(
    ("call", "method"),
    [
        ('requests.request(method="POST", url="https://api.example.com/x", headers=H)', "POST"),
        ('requests.request("put", url="https://api.example.com/x", headers=H)', "PUT"),
        ('requests.request(url="https://api.example.com/x", headers=H, method="delete")', "DELETE"),
        ('requests.request(method=verb, url="https://api.example.com/x", headers=H)', "*"),
        ('requests.request(url="https://api.example.com/x", headers=H)', "*"),
    ],
)
def test_the_method_of_a_request_is_read_wherever_it_is_given(tmp_path, call, method):
    document = scanned(
        tmp_path,
        f"import os\nimport requests\nH = None\ndef f(verb):\n    {call.replace('headers=H', 'headers={' + chr(39) + 'Authorization' + chr(39) + ': os.environ[' + chr(39) + 'API_KEY' + chr(39) + ']}')}\n",
    )
    assert sent(document) == [("env:.:API_KEY", f"endpoint:{method}:api.example.com/x")]


def test_mock_patch_in_a_test_is_no_patch_route_and_a_router_patch_still_is(tmp_path):
    # The review of 2026-11-29: `@mock.patch(...)` was taken for a PATCH route.
    code = (
        "import os\nimport unittest.mock\nfrom unittest import mock\nimport mock as standalone\nfrom fastapi import APIRouter\nrouter = APIRouter()\n\n"
        "@mock.patch('app.fetch')\n@unittest.mock.patch('app.other')\n@standalone.patch('app.third')\ndef test_a(m):\n    pass\n\n"
        "@router.patch('/items/{id}')\ndef update(id):\n    return os.environ['UPDATE_KEY']\n"
    )
    document = scan(write_tree(tmp_path, {"app.py": code}))
    assert [u for u in document["unresolved"] if u["reader"] == "python.route"] == []
    assert [n["id"] for n in document["nodes"] if n["kind"] == "route"] == [
        "route:.:PATCH:/items/{id}"
    ]


def test_pygithub_clients_auth_wrappers_and_base_url_hosts(tmp_path):
    document = scanned(
        tmp_path,
        """
        import os
        from github import Auth, Github, GithubIntegration
        from github.MainClass import Github as MainGithub

        CORP_URL = "https://corp.example.com/api/v3"

        plain = Github(os.environ["PLAIN_GH_TOKEN"])
        kw = Github(login_or_token=os.environ["KW_GH_TOKEN"])
        token_auth = Auth.Token(os.environ["CORP_GH_TOKEN"])
        corp = Github(auth=token_auth, base_url=CORP_URL)
        corp.get_repo("org/internal")

        public = MainGithub(
            auth=Auth.Token(os.environ["PUBLIC_GH_TOKEN"]),
            base_url="https://github.com/api/v3",
        )
        public.get_user()

        login_client = Github(
            auth=Auth.Login("bot", os.environ["LOGIN_GH_PASSWORD"]),
            base_url="https://api.github.com",
        )
        app_auth = Auth.AppAuth(12345, os.environ["APP_PRIVATE_KEY"])
        inst_client = Github(auth=app_auth.get_installation_auth(99))
        wrapped_inst = Github(auth=Auth.AppInstallationAuth(app_auth, 100))
        integ = GithubIntegration(12345, os.environ["INTEG_KEY"], base_url=CORP_URL)
        dyn = Github(os.environ["DYN_GH_TOKEN"], base_url=os.environ["GH_BASE_URL"])
        """,
    )

    assert sent(document) == [
        ("env:.:APP_PRIVATE_KEY", "provider:github"),
        ("env:.:CORP_GH_TOKEN", "operation:corp.example.com:get_repo"),
        ("env:.:DYN_GH_TOKEN", "provider:github"),
        ("env:.:INTEG_KEY", "host:corp.example.com"),
        ("env:.:KW_GH_TOKEN", "provider:github"),
        ("env:.:LOGIN_GH_PASSWORD", "host:api.github.com"),
        ("env:.:PLAIN_GH_TOKEN", "provider:github"),
        ("env:.:PUBLIC_GH_TOKEN", "operation:github.com:get_user"),
    ]
    assert sorted((e["src"], e["dst"]) for e in edges(document, "on")) == [
        ("operation:corp.example.com:get_repo", "host:corp.example.com"),
        ("operation:github.com:get_user", "host:github.com"),
    ]
    assert document["unresolved"] == []


def test_pygithub_literal_inside_auth_wrapper_is_recorded_without_leaking_value(tmp_path):
    document = scanned(
        tmp_path,
        """
        from github import Auth, Github

        client = Github(
            auth=Auth.Token("PLANTED-GH-TOKEN"),
            base_url="https://corp.example.com/api/v3",
        )
        """,
    )

    assert [
        (e["src"], e["dst"], e["evidence"][0]["text"]) for e in edges(document, "value-in-code")
    ] == [("file:app.py", "host:corp.example.com", "Github(auth=<a literal>)")]
    assert "PLANTED-GH-TOKEN" not in to_json(document)


def test_pygithub_crossfile_client_and_config_with_base_url_hosts(tmp_path):
    root = write_tree(
        tmp_path,
        {
            "config.py": (
                "import os\n"
                "from github import Auth\n"
                'GH_CORP_TOKEN = os.environ["GH_CORP_TOKEN"]\n'
                'PUB_AUTH = Auth.Token(os.environ["GH_PUB_TOKEN"])\n'
            ),
            "clients.py": (
                "import os\n"
                "from github import Auth, Github\n"
                'CORP_GH = Github(auth=Auth.Token(os.environ["EXPORTED_CORP_TOKEN"]), base_url="https://corp.example.com/api/v3")\n'
            ),
            "service.py": (
                "from github import Auth, Github\n"
                "from clients import CORP_GH\n"
                "from config import GH_CORP_TOKEN, PUB_AUTH\n"
                'CORP_GH.get_repo("org/app")\n'
                'g1 = Github(auth=Auth.Token(GH_CORP_TOKEN), base_url="https://corp.example.com/api/v3")\n'
                'g1.get_organization("org")\n'
                'g2 = Github(auth=PUB_AUTH, base_url="https://github.com/api/v3")\n'
                "g2.get_user()\n"
            ),
        },
    )
    document = scan(root)
    check(document, str(root))

    assert sent(document) == [
        ("env:.:EXPORTED_CORP_TOKEN", "host:corp.example.com"),
        ("env:.:EXPORTED_CORP_TOKEN", "operation:corp.example.com:get_repo"),
        ("env:.:GH_CORP_TOKEN", "operation:corp.example.com:get_organization"),
        ("env:.:GH_PUB_TOKEN", "operation:github.com:get_user"),
    ]
    assert sorted((e["src"], e["dst"]) for e in edges(document, "on")) == [
        ("operation:corp.example.com:get_organization", "host:corp.example.com"),
        ("operation:corp.example.com:get_repo", "host:corp.example.com"),
        ("operation:github.com:get_user", "host:github.com"),
    ]
    assert document["unresolved"] == []


def test_requests_resolves_safe_domain_ip_and_env_default_urls_without_leaking_secrets(tmp_path):
    document = scanned(
        tmp_path,
        """
        import os
        import requests

        HOST = "abc.com"
        IP_HOST = "10.0.1.5:8080"
        ENV_URL = os.getenv("ABC_URL", "https://abc.com/v1")
        OR_URL = os.environ.get("FALLBACK_URL") or "https://fallback.abc.com"
        ENV_HOST = os.environ.get("ABC_HOST", "api.abc.com")
        BAD_USERINFO = os.getenv("LEAK_URL", "https://user:PLANTED-PASS@secret.example.com")
        BAD_SECRET = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.PLANTEDSIGNATURE"

        requests.get(f"https://{HOST}/items", headers={"Authorization": f"Bearer {os.environ['K1']}"})
        requests.post(f"http://{IP_HOST}/ingest", headers={"X-API-Key": os.environ["K2"]})
        requests.get(f"{ENV_URL}/records", headers={"Authorization": os.environ["K3"]})
        requests.get(f"{OR_URL}/health", headers={"Authorization": os.environ["K4"]})
        requests.get(f"https://{ENV_HOST}/v2", headers={"Authorization": os.environ["K5"]})
        requests.get(BAD_USERINFO, headers={"Authorization": os.environ["K6"]})
        requests.get(f"https://{BAD_SECRET}/v1", headers={"Authorization": os.environ["K7"]})
        """,
    )
    check(document, str(tmp_path))

    assert sent(document) == [
        ("env:.:K1", "endpoint:GET:abc.com/items"),
        ("env:.:K2", "endpoint:POST:10.0.1.5/ingest"),
        ("env:.:K3", "endpoint:GET:abc.com/v1/records"),
        ("env:.:K4", "endpoint:GET:fallback.abc.com/health"),
        ("env:.:K5", "endpoint:GET:api.abc.com/v2"),
        ("env:.:K6", "operation:http:GET($LEAK_URL)"),
        ("env:.:K7", "operation:http:GET"),
    ]
    assert sorted((e["src"], e["dst"]) for e in edges(document, "on")) == [
        ("endpoint:GET:abc.com/items", "host:abc.com"),
        ("endpoint:GET:abc.com/v1/records", "host:abc.com"),
        ("endpoint:GET:api.abc.com/v2", "host:api.abc.com"),
        ("endpoint:GET:fallback.abc.com/health", "host:fallback.abc.com"),
        ("endpoint:POST:10.0.1.5/ingest", "host:10.0.1.5"),
        ("operation:http:GET", "provider:http"),
        ("operation:http:GET($LEAK_URL)", "provider:http"),
    ]
    assert "PLANTED-PASS" not in to_json(document)
    assert "PLANTEDSIGNATURE" not in to_json(document)


def test_audit_edge_cases_for_pygithub_username_and_url_fallbacks(tmp_path):
    document = scanned(
        tmp_path,
        """
        import os
        import requests
        from github import Github

        # Username with password= must not be flagged as a hardcoded credential literal.
        g = Github("bot-username", password=os.environ["GH_PASS"])

        # BinOp(+) URL concatenation must inline safe host and reject secret-named vars.
        SAFE_HOST = "concat.abc.com"
        API_KEY = "planted.secret.com"
        requests.get("https://" + SAFE_HOST + "/v1", headers={"Authorization": os.environ["K0"]})
        requests.get("https://" + API_KEY + "/v1", headers={"Authorization": os.environ["K_BAD"]})

        # Secret-named env var or credential-shaped path segments must not be inlined as URL fallbacks.
        SECRET_NAMED = os.getenv("API_SECRET_URL", "https://secret-named.example.com/v1")
        CRED_PATH = os.getenv("API_URL", "https://cred-path.example.com/sk-live-1234567890abcdef123456")
        EQ_PATH = os.getenv("EQ_URL", "https://eq-path.example.com/token=PLANTEDVAL")

        requests.get(SECRET_NAMED, headers={"Authorization": os.environ["K1"]})
        requests.get(CRED_PATH, headers={"Authorization": os.environ["K2"]})
        requests.get(EQ_PATH, headers={"Authorization": os.environ["K3"]})
        """,
    )
    check(document, str(tmp_path))

    assert edges(document, "value-in-code") == []
    assert sent(document) == [
        ("env:.:GH_PASS", "provider:github"),
        ("env:.:K0", "endpoint:GET:concat.abc.com/v1"),
        ("env:.:K1", "operation:http:GET($API_SECRET_URL)"),
        ("env:.:K2", "operation:http:GET($API_URL)"),
        ("env:.:K3", "operation:http:GET($EQ_URL)"),
        ("env:.:K_BAD", "operation:http:GET"),
    ]
    raw = to_json(document)
    assert "sk-live-1234567890abcdef123456" not in raw
    assert "PLANTEDVAL" not in raw
    assert "secret-named.example.com" not in raw
    assert "planted.secret.com" not in raw


def test_generic_third_party_sdk_fallback_and_local_module_exclusion(tmp_path):
    root = write_tree(
        tmp_path,
        {
            "helpers.py": "def make_client(api_key):\n    return api_key\n",
            "app.py": (
                "import os\n"
                "from mistralai import Mistral\n"
                "from gitlab import Gitlab\n"
                "from jira import JIRA\n"
                "from notion_client import Client as NotionClient\n"
                "from helpers import make_client\n"
                "\n"
                'Mistral(api_key=os.environ["MISTRAL_API_KEY"])\n'
                'Gitlab(private_token=os.environ["GITLAB_TOKEN"])\n'
                'Gitlab(url="https://gitlab.corp.example.com", private_token=os.environ["CORP_GITLAB_TOKEN"])\n'
                'Gitlab("https://pos.gitlab.example.com", private_token=os.environ["POS_GITLAB_TOKEN"])\n'
                'JIRA(server="https://jira.corp.example.com", token_auth=os.environ["JIRA_TOKEN"])\n'
                'NotionClient(auth=os.environ["NOTION_TOKEN"])\n'
                'NotionClient(auth="literal-not-flagged")\n'
                'make_client(api_key=os.environ["LOCAL_HELPER_KEY"])\n'
            ),
        },
    )
    document = scan(root)
    check(document, str(root))

    assert sent(document) == [
        ("env:.:CORP_GITLAB_TOKEN", "host:gitlab.corp.example.com"),
        ("env:.:GITLAB_TOKEN", "provider:gitlab"),
        ("env:.:JIRA_TOKEN", "host:jira.corp.example.com"),
        ("env:.:MISTRAL_API_KEY", "provider:mistral"),
        ("env:.:NOTION_TOKEN", "provider:notion-client"),
        ("env:.:POS_GITLAB_TOKEN", "host:pos.gitlab.example.com"),
    ]
    assert edges(document, "value-in-code") == []
    assert document["unresolved"] == []


def test_safe_host_and_url_helpers_and_edge_branches(tmp_path):
    assert not python_reader._is_safe_host("")
    assert not python_reader._is_safe_host("bad_host.com")
    assert not python_reader._is_safe_host("abc.com:0")
    assert not python_reader._is_safe_host("abc.com:99999")
    assert not python_reader._is_safe_host("abc.com:notaport")
    assert not python_reader._is_safe_host("localhost")
    assert not python_reader._is_safe_host(
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklm"
    )
    assert python_reader._is_safe_host("10.0.1.5:8080")
    assert not python_reader._is_safe_host_or_url("https://localhost/v1")

    root = write_tree(
        tmp_path,
        {
            "pkg/__init__.py": "",
            "app.py": (
                "import os\n"
                "import requests\n"
                "from fastapi import FastAPI\n"
                "from github import Auth, Github\n"
                "from gitlab import Gitlab\n"
                "from pkg.missing_sub import local_fn\n"
                "\n"
                "app = FastAPI()\n"
                "\n"
                "# Direct os.getenv fallback, non-env Or fallback, secret-named Or fallback, deep chain, BinOp(+) calls\n"
                'u1 = os.getenv("DEEP_URL", "https://deep.abc.com")\n'
                "u2 = u1\nu3 = u2\nu4 = u3\nu5 = u4\n"
                'requests.get(f"{u5}/x", headers={"Authorization": os.environ["K_DEEP"]})\n'
                'requests.get(os.getenv("DIRECT_URL", "https://direct.abc.com/v1"), headers={"Authorization": os.environ["K_DIR"]})\n'
                'requests.get(other_url() or "https://or-other.abc.com/v1", headers={"Authorization": os.environ["K_OR1"]})\n'
                'requests.get(os.environ.get("API_SECRET_URL") or "https://or-secret.abc.com/v1", headers={"Authorization": os.environ["K_OR2"]})\n'
                'requests.get(get_base() + "/v1", headers={"Authorization": os.environ["K_LEFT"]})\n'
                'requests.get("https://right.abc.com/" + get_path(), headers={"Authorization": os.environ["K_RIGHT"]})\n'
                "\n"
                "# Empty Auth.Token() and overly deep auth chain\n"
                "Github(auth=Auth.Token())\n"
                'a0 = Auth.Token(os.environ["K_AUTH_DEEP"])\n'
                "a1 = a0\na2 = a1\na3 = a2\na4 = a3\na5 = a4\na6 = a5\na7 = a6\na8 = a7\n"
                "Github(auth=a8)\n"
                "\n"
                "# Generic SDK: bare host, invalid bare host, **kwargs, local parent package, and route handler\n"
                'Gitlab(host="bare.gitlab.example.com", private_token=os.environ["K_BARE"], **extra)\n'
                'Gitlab(host="not-a-host", private_token=os.environ["K_BADHOST"])\n'
                'local_fn(api_key=os.environ["K_LOCAL_PKG"])\n'
                "\n"
                '@app.get("/sync")\n'
                "def sync():\n"
                '    return Gitlab(private_token=os.environ["K_ROUTE"])\n'
            ),
        },
    )
    document = scan(root)
    check(document, str(root))

    assert ("env:.:K_DIR", "endpoint:GET:direct.abc.com/v1") in sent(document)
    assert ("env:.:K_OR1", "endpoint:GET:or-other.abc.com/v1") in sent(document)
    assert ("env:.:K_OR2", "operation:http:GET($API_SECRET_URL)") in sent(document)
    assert ("env:.:K_RIGHT", "endpoint:GET:right.abc.com/{}") in sent(document)
    assert ("env:.:K_BARE", "host:bare.gitlab.example.com") in sent(document)
    assert ("env:.:K_BADHOST", "provider:gitlab") in sent(document)
    assert ("env:.:K_ROUTE", "provider:gitlab") in sent(document)
    assert not any(src == "env:.:K_LOCAL_PKG" for src, _ in sent(document))
    assert ("route:.:GET:/sync", "provider:gitlab") in [
        (e["src"], e["dst"]) for e in edges(document, "calls")
    ]
    assert "or-secret.abc.com" not in to_json(document)


def test_resolve_generic_sdk_skips_empty_slug():
    facts = Facts()
    facts.generic_sdk_calls.append(
        GenericSdkCall(
            "r", "a.py", 1, "python", "___", "___", "f(token", "env:r:K", "os.environ[K]"
        )
    )
    crossfile.resolve(facts)
    assert facts.edges == {}


def test_azure_entra_client_secret_scopes_authority_and_downstream_client(tmp_path):
    code = (
        "import os\n"
        "from azure.identity import ClientSecretCredential\n"
        "from azure.keyvault.secrets import SecretClient\n"
        "cred = ClientSecretCredential(\n"
        "    tenant_id='11111111-1111-1111-1111-111111111111',\n"
        "    client_id='22222222-2222-2222-2222-222222222222',\n"
        "    client_secret=os.environ['AZURE_CLIENT_SECRET'],\n"
        "    authority='https://login.microsoftonline.us',\n"
        ")\n"
        "cred.get_token('https://graph.microsoft.com/.default')\n"
        "client = SecretClient(vault_url='https://prod-kv.vault.azure.net', credential=cred)\n"
    )
    document = scanned(tmp_path, code)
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
    edges = {(e["src"], e["kind"], e["dst"]) for e in document["edges"]}
    assert (
        "azure-scope:https://graph.microsoft.com/.default",
        "allows",
        "host:graph.microsoft.com",
    ) in edges
    assert (
        "azure-scope:https://prod-kv.vault.azure.net/.default",
        "allows",
        "host:prod-kv.vault.azure.net",
    ) in edges


def test_malformed_url_literals_do_not_abort_the_scan(tmp_path):
    code = (
        "import os\n"
        "import urllib.parse\n"
        "import requests\n"
        "from azure.identity import ClientSecretCredential\n"
        "from azure.keyvault.secrets import SecretClient\n"
        "cred = ClientSecretCredential('t', 'c', os.environ['AZ_SECRET'], authority='https://[bad')\n"
        "SecretClient('https://[bad', credential=cred)\n"
        "requests.get(urllib.parse.urljoin('https://[bad', 'v1/x'),\n"
        "             headers={'Authorization': os.environ['API_KEY']})\n"
    )
    document = scanned(tmp_path, code)
    assert any(n["id"] == "env:.:AZ_SECRET" for n in document["nodes"])


def test_azure_entra_computed_scope_is_unresolved_and_msal_scopes_are_extracted(tmp_path):
    code = (
        "import os\n"
        "import msal\n"
        "from azure.identity import ClientSecretCredential\n"
        "def run(dynamic_scope):\n"
        "    cred = ClientSecretCredential('t', 'c', os.environ['ENTRA_SECRET'])\n"
        "    cred.get_token(dynamic_scope)\n"
        "    app = msal.ConfidentialClientApplication(\n"
        "        '33333333-3333-3333-3333-333333333333',\n"
        "        client_credential=os.environ['MSAL_SECRET'],\n"
        "    )\n"
        "    app.acquire_token_for_client(scopes=['https://management.azure.com/.default'])\n"
    )
    document = scanned(tmp_path, code)
    sent_pairs = set(sent(document))
    assert (
        "env:.:MSAL_SECRET",
        "azure-scope:https://management.azure.com/.default",
    ) in sent_pairs
    assert any(
        u["reader"] == "python.key-sent" and "get_token" in u["text"]
        for u in document["unresolved"]
    )


def test_azure_entra_token_provider_default_cred_and_edge_cases(tmp_path):
    code = (
        "import os\n"
        "from azure.identity import ClientSecretCredential, EnvironmentCredential, get_bearer_token_provider\n"
        "from azure.keyvault.secrets import SecretClient\n"
        "from openai import AzureOpenAI\n"
        "AUTH = 'https://login.microsoftonline.us'\n"
        "CID = '22222222-2222-2222-2222-222222222222'\n"
        "SCOPE = 'https://graph.microsoft.com/.default'\n"
        "VAULT = 'https://var-kv.vault.azure.net'\n"
        "cred = ClientSecretCredential('t', CID, os.environ['AZURE_CLIENT_SECRET'], authority=AUTH)\n"
        "cred.get_token(SCOPE)\n"
        "cred.get_token('api://44444444-4444-4444-4444-444444444444/.default')\n"
        "cred.get_token('not a valid scope')\n"
        "cred.get_token(123)\n"
        "cred.get_token()\n"
        "provider_fn = get_bearer_token_provider(cred, 'https://cognitiveservices.azure.com/.default', 'bad scope')\n"
        "oa = AzureOpenAI(azure_endpoint='https://my-aoai.openai.azure.com', azure_ad_token_provider=provider_fn)\n"
        "kv = SecretClient(vault_url=VAULT, credential=cred)\n"
        "kv_bad = SecretClient(vault_url='not_a_valid_host!', credential=cred)\n"
        "kv_none = SecretClient(credential=cred)\n"
        "env_cred = EnvironmentCredential(authority='not-a-url')\n"
        "env_cred.get_token('https://management.azure.com/.default')\n"
        "get_bearer_token_provider(not_a_cred, 'https://graph.microsoft.com/.default')\n"
    )
    document = scanned(tmp_path, code)
    sent_pairs = set(sent(document))
    assert ("env:.:AZURE_CLIENT_SECRET", "host:login.microsoftonline.us") in sent_pairs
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
        "azure-scope:https://var-kv.vault.azure.net/.default",
    ) in sent_pairs
    assert (
        "env:.:AZURE_CLIENT_SECRET",
        "azure-scope:api://44444444-4444-4444-4444-444444444444/.default",
    ) in sent_pairs
    assert (
        "env:.:AZURE_CLIENT_SECRET",
        "azure-scope:https://management.azure.com/.default",
    ) in sent_pairs


@pytest.mark.parametrize(
    "code",
    [
        'import socket\nsocket.create_connection(("db.example.com", 5432))\n',
        'from confluent_kafka import Producer\nProducer({"bootstrap.servers": "k.example.com:9092"})\n',
    ],
)
def test_a_plain_connection_with_no_key_in_it_is_not_listed_as_unresolved(tmp_path, code):
    document = scanned(tmp_path, code)

    assert unresolved(document) == []


def test_every_server_of_a_list_is_looked_at_for_a_key(tmp_path):
    # A list of servers is no `(user, password)` pair: the first URL carries the key as much as
    # the second, and a list of three is no more unresolved than one of two.
    document = scanned(
        tmp_path,
        """
        import os
        import nats
        from pymongo import MongoClient

        PLAIN = "nats://plain.example.com:4222"


        async def connect():
            first = f"nats://app:{os.environ['NATS_FIRST']}@a.example.com:4222"
            await nats.connect(servers=[first, PLAIN])
            await nats.connect(servers=(PLAIN, f"nats://app:{os.environ['NATS_SECOND']}@b.example.com"))
            await nats.connect(servers=[PLAIN, f"nats://app:{os.environ['NATS_MIDDLE']}@c.example.com", PLAIN])
            await nats.connect(servers=["nats://one.example.com", "nats://two.example.com"])


        MongoClient([f"mongodb://app:{os.environ['MONGO_FIRST']}@m.example.com", "mongodb://n.example.com"])
        """,
    )

    assert sent(document) == [
        ("env:.:MONGO_FIRST", "provider:mongodb"),
        ("env:.:NATS_FIRST", "provider:nats"),
        ("env:.:NATS_MIDDLE", "provider:nats"),
        ("env:.:NATS_SECOND", "provider:nats"),
    ]
    assert unresolved(document) == []


def test_the_host_of_an_address_pair_is_not_a_key_sent(tmp_path):
    # `address` takes one `(host, port)` pair, not a list of servers: its host is never a key.
    document = scanned(
        tmp_path,
        """
        import os
        import socket


        def go(port):
            socket.create_connection((os.environ["DB_HOST"], port))
        """,
    )

    assert sent(document) == []


# --- Expressions that nest or refer to themselves without end -----------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "import os\nX = 'a' + " + " + ".join(["y"] * 1000) + "\nk = os.environ['KEY']\n",
        "import os\nX = 'a' + f" + "()" * 1000 + "\nk = os.environ['KEY']\n",
        "import os\nX = 'a' + (" + "f()" + " + y" * 400 + ")\nk = os.environ['KEY']\n",
        "import os\nfrom azure.identity import ClientSecretCredential\n"
        "cred = ClientSecretCredential(tenant_id='11111111-1111-1111-1111-111111111111',"
        " client_id='22222222-2222-2222-2222-222222222222', client_secret=os.environ['S'])\n"
        "scopes = [scopes]\ncred.get_token(scopes)\n",
        "import os\nfrom azure.identity import ClientSecretCredential\n"
        "cred = ClientSecretCredential(tenant_id='11111111-1111-1111-1111-111111111111',"
        " client_id='22222222-2222-2222-2222-222222222222', client_secret=os.environ['S'])\n"
        "x = [y]\ny = [x]\ncred.get_token(x)\n",
    ],
)
def test_expressions_without_a_bottom_do_not_stop_the_scan(tmp_path, code):
    (tmp_path / "app.py").write_text(code, encoding="utf-8")
    document = scan(str(tmp_path))

    assert document["nodes"] is not None


def test_a_long_concatenation_is_still_flattened_below_the_limit():
    tree = python_reader.ast.parse("'a' + b + c + d", mode="eval").body
    pieces = python_reader._flatten_string_expr(tree)
    assert pieces is not None and pieces[0] == "a" and len(pieces) == 4


def test_the_name_of_an_expression_is_found_through_calls():
    def name(code: str) -> str:
        return python_reader._expr_name(python_reader.ast.parse(code, mode="eval").body)

    assert [name("a"), name("a.b()()"), name("a['k']()"), name("1")] == ["a", "b", "k", ""]


def test_a_chain_of_names_bound_many_times_is_traced_in_linear_work(tmp_path, monkeypatch):
    names = "abcdefg"
    lines = ["import os", "from openai import OpenAI", 'a = os.environ["KEY"]']
    for previous, name in itertools.pairwise(names):
        lines += [f"{name} = {previous}"] * 10
    lines.append(f"client = OpenAI(api_key={names[-1]})")
    (tmp_path / "app.py").write_text("\n".join(lines) + "\n", encoding="utf-8")

    calls = 0
    original = python_reader._follow_all

    def counting(*args, **kwargs):
        nonlocal calls
        calls += 1
        return original(*args, **kwargs)

    monkeypatch.setattr(python_reader, "_follow_all", counting)
    document = scan(str(tmp_path))

    assert node_ids(document, "env") == ["env:.:KEY"]
    assert calls < 1000, f"{calls} traces"
